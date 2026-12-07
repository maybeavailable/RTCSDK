#include "server/stun_turn_relay_server.h"

#include <algorithm>
#include <charconv>
#include <chrono>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include "rtc_base/json_utils.h"
#include "rtc_base/logging.h"

namespace rtc {
namespace {

using boost::asio::buffer;
using boost::asio::ip::address_v4;
using boost::asio::ip::udp;
using ErrCode = boost::system::error_code;
using SM = StunMessageType;
using Ep = udp::endpoint;
constexpr uint32_t kPermTtlSec = 300, kChanTtlSec = 600;
constexpr int64_t kNonceMaxAgeSec = 3600;
constexpr size_t kMaxPerAlloc = 256;
int64_t UnixNowSec() {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  return std::chrono::duration_cast<std::chrono::seconds>(now).count();
}
struct TurnAllocation {
  struct ChanBind {
    uint16_t ch = 0;
    Ep peer_ep;
    Timestamp expires_at = kNegInf;
  };
  Ep client_ep, adv_relay_ep, relay_sender_ep{};
  std::string username, ikey;
  StunTransactionId create_tx_id{};
  uint32_t lifetime_sec = 600;
  Timestamp expires_at = kNegInf;
  std::unique_ptr<udp::socket> relay_sock;
  uint16_t relay_port = 0;
  address_v4 bound_ipv4{};
  std::array<uint8_t, 16384> rx_buf{};
  bool closed = false;
  std::map<uint32_t, Timestamp> perms{};
  std::vector<ChanBind> channels{};
};
struct AuthCtx {
  StunMessage req;
  std::string user, ikey;
  std::optional<uint32_t> max_ttl;
  std::shared_ptr<TurnAllocation> alloc;
};

}  // namespace

struct StunTurnRelayServer::Impl {
  Clock* const clock = Clock::GetRealTimeClock();
  StunTurnServerConfig cfg;
  std::optional<address_v4> ext_ipv4;
  address_v4 ctrl_ipv4, relay_ipv4;
  bool has_ctrl_ip = false, has_relay_ip = false, valid_relay_bind = false;
  std::array<uint8_t, 16> nonce_secret{};
  mutable TaskQueueBoost queue{"stun-turn-srv", TaskQueuePriority::kHigh};
  udp::socket ctrl_sock{queue.io_context()};
  std::vector<uint8_t> rx_buf{std::vector<uint8_t>(65536, 0)};
  Ep sender_ep;
  std::atomic<uint16_t> bound_port{0};
  std::atomic<bool> stopped{true};
  std::map<Ep, std::shared_ptr<TurnAllocation>> by_client;
  std::map<uint16_t, std::shared_ptr<TurnAllocation>> by_port;
  StunTurnStatsSnapshot stats;
  ScopedTaskSafety safety{PendingTaskSafetyFlag::CreateDetached()};
  explicit Impl(StunTurnServerConfig c) : cfg(std::move(c)) {
    RAND_bytes(nonce_secret.data(), int(nonce_secret.size()));
    cfg.min_relay_port = cfg.min_relay_port ? cfg.min_relay_port : 49152;
    cfg.max_relay_port = std::max(cfg.max_relay_port, cfg.min_relay_port);
    ErrCode ec;
    if (const auto a = boost::asio::ip::make_address_v4(cfg.external_ip, ec);
        !cfg.external_ip.empty() && !ec)
      ext_ipv4 = a;
  }
  void SendCtrl(const StunMessage& m, const Ep& to, std::string_view ikey = "") {
    ErrCode ec;
    ctrl_sock.send_to(buffer(m.Serialize(ikey, true)), to, 0, ec);
  }
  void SendErr(SM et, const StunTransactionId& tx, int code, bool challenge, const Ep& to,
      std::string_view ikey = "") {
    StunMessage r(et, tx);
    r.set_error_code(code, code == 438 ? "Stale Nonce" : "Error");
    if (challenge)
      r.set_realm(cfg.realm).set_nonce(MakeNonce(UnixNowSec(), to.address()));
    SendCtrl(r, to, ikey);
  }
  void SendAllocResp(const StunTransactionId& tx, const Ep& relay_ep, const Ep& from, uint32_t ttl,
      std::string_view ikey, bool with_sw) {
    StunMessage r(SM::kAllocateResponse, tx);
    r.set_xor_relayed_address(relay_ep).set_xor_mapped_address(from).set_lifetime(ttl);
    SendCtrl(with_sw ? r.set_software("rtcsdk-turn") : r, from, ikey);
  }
  void ScheduleSweep() {
    queue.PostDelayedTask(SafeTask(safety.flag(), [this] { SweepExpired(); }), TdSec(5));
  }
  void DestroyAlloc(const Ep& cli_ep) {
    const auto it = by_client.find(cli_ep);
    if (it == by_client.end())
      return;
    auto a = it->second;
    a->closed = true;
    ErrCode ec;
    a->relay_sock ? (void)a->relay_sock->close(ec) : void();
    by_port.erase(a->relay_port), by_client.erase(it);
  }
  void SweepExpired(bool reschedule = true) {
    const Timestamp now = clock->CurrentTime();
    std::vector<Ep> exp;
    for (auto& [ep, a] : by_client) {
      if (now >= a->expires_at) {
        exp.push_back(ep);
        continue;
      }
      for (auto it = a->perms.begin(); it != a->perms.end();)
        it = (now >= it->second) ? a->perms.erase(it) : std::next(it);
      a->channels.erase(std::remove_if(a->channels.begin(), a->channels.end(),
          [now](const auto& c) { return now >= c.expires_at; }), a->channels.end());
    }
    for (const auto& ep : exp)
      DestroyAlloc(ep);
    reschedule ? ScheduleSweep() : void();
  }
  std::shared_ptr<TurnAllocation> LookupAlloc(const Ep& ep, Timestamp now) {
    const auto it = by_client.find(ep);
    return it == by_client.end() ? nullptr : ((now >= it->second->expires_at || it->second->closed)
        ? (DestroyAlloc(ep), nullptr) : it->second);
  }
  std::string MakeNonce(int64_t ts, const boost::asio::ip::address& ip) const {
    uint8_t be[8], mac[20]{};
    Wr64(be, uint64_t(ts));
    const std::string hex = FormatHexBytes(be, 8, false), in = hex + ":" + ip.to_string();
    unsigned int mlen = 0;
    HMAC(EVP_sha1(), nonce_secret.data(), int(nonce_secret.size()),
        reinterpret_cast<const unsigned char*>(in.data()), in.size(), mac, &mlen);
    return hex + "." + FormatHexBytes(mac, 8, false);
  }
  bool AuthTurn(ByteView raw, const Ep& from, SM et, bool req_alloc, Timestamp now, AuthCtx* out) {
    auto msg = StunMessage::Parse(raw);
    if (!msg)
      return false;
    const auto& tx = msg->transaction_id();
    if (!msg->has_message_integrity() || !msg->username() || !msg->realm() || !msg->nonce())
      return SendErr(et, tx, 401, true, from), false;
    const int64_t now_s = UnixNowSec();
    if (*msg->realm() != cfg.realm)
      return ++stats.auth_failures, SendErr(et, tx, 401, true, from), false;
    const std::string_view n = *msg->nonce(), user = *msg->username();
    uint64_t nts = 0;
    const auto [np, nec] = n.size() == 33 && n[16] == '.' ? std::from_chars(n.data(), n.data() + 16,
        nts, 16) : std::from_chars_result{nullptr, std::errc::invalid_argument};
    const int64_t age = now_s - int64_t(nts);
    const std::string nexp = (nec == std::errc() && np == n.data() + 16) ? MakeNonce(int64_t(nts),
        from.address()) : "";
    if (nexp.size() != n.size() || age < -60 || age > kNonceMaxAgeSec || CRYPTO_memcmp(nexp.data(),
        n.data(), n.size()) != 0)
      return SendErr(et, tx, 438, true, from), false;
    out->max_ttl.reset();
    std::optional<std::string> pwd;
    if (auto it = cfg.static_users.find(std::string(user)); it != cfg.static_users.end())
      pwd = it->second;
    else if (!cfg.rest_api_secret.empty()) {
      const auto ts_sv = user.substr(0, user.find(':'));
      int64_t exp_ts = 0;
      const auto [p, ec] = std::from_chars(ts_sv.data(), ts_sv.data() + ts_sv.size(), exp_ts);
      if (ec == std::errc() && p == ts_sv.data() + ts_sv.size() && exp_ts > now_s) {
        out->max_ttl = uint32_t(std::clamp<int64_t>(exp_ts - now_s, 1, cfg.max_lifetime_sec));
        pwd = StunTurnRelayServer::ComputeRestApiPassword(cfg.rest_api_secret, user);
      }
    }
    const std::string ikey = pwd ? StunMessage::ComputeLongTermKey(user, cfg.realm, *pwd) : "";
    if (!pwd || !msg->VerifyIntegrity(raw, ikey))
      return ++stats.auth_failures, SendErr(et, tx, 401, true, from), false;
    if (req_alloc && (!(out->alloc = LookupAlloc(from, now)) || out->alloc->username != user))
      return SendErr(et, tx, out->alloc ? 441 : 437, false, from, ikey), false;
    return out->user = std::string(user), out->ikey = ikey, out->req = std::move(*msg), true;
  }
  bool IsAllowedPeer(const Ep& peer_ep, const TurnAllocation* sa = nullptr) const {
    if (!peer_ep.address().is_v4() || peer_ep.port() == 0)
      return false;
    const auto ipv4 = peer_ep.address().to_v4();
    const uint32_t ip = ipv4.to_uint();
    const bool srv_ip = ipv4.is_loopback() || (has_ctrl_ip && ipv4 == ctrl_ipv4) || (has_relay_ip
        && ipv4 == relay_ipv4) || (ext_ipv4 && ipv4 == *ext_ipv4);
    const uint16_t cp = bound_port.load(kMemAcq);
    if ((ip >> 24) == 0u || (ip >> 16) == 0xA9FEu || ipv4.is_multicast()
        || (ip & 0xF0000000u) == 0xF0000000u || (cp != 0 && peer_ep.port() == cp && srv_ip) || (sa
        && peer_ep.port() == sa->relay_port && (srv_ip
        || ipv4 == sa->adv_relay_ep.address().to_v4() || (!sa->bound_ipv4.is_unspecified()
        && ipv4 == sa->bound_ipv4))) || (ipv4.is_loopback() && !cfg.allow_loopback_peers))
      return false;
    const bool lan = ((ip >> 24) == 10u) || ((ip & 0xFFF00000u) == 0xAC100000u)
        || ((ip & 0xFFFF0000u) == 0xC0A80000u) || ((ip & 0xFFC00000u) == 0x64400000u);
    return !lan || cfg.allow_private_lan_peers || (cfg.allow_loopback_peers
        && cfg.bind_ip == "127.0.0.1");
  }
  void ForwardToPeer(const std::shared_ptr<TurnAllocation>& sa, const Ep& peer_ep, ByteView payload,
      Timestamp now) {
    if (!sa || sa->closed || !sa->relay_sock || !IsAllowedPeer(peer_ep, sa.get()))
      return;
    if (auto it = by_port.find(peer_ep.port()); it != by_port.end() && !it->second->closed) {
      const auto ip = peer_ep.address().to_v4();
      const auto& a = *it->second;
      const bool lo = cfg.allow_loopback_peers && ip.is_loopback()
          && (a.bound_ipv4.is_unspecified() || a.bound_ipv4.is_loopback());
      if (ip == a.adv_relay_ep.address().to_v4() || (!a.bound_ipv4.is_unspecified()
          && ip == a.bound_ipv4) || lo) {
        if (it->second.get() != sa.get())
          ++stats.relayed_packets, stats.relayed_bytes += payload.size(),
              DeliverToClient(it->second, sa->adv_relay_ep, payload, now);
        return;
      }
    }
    ++stats.relayed_packets, stats.relayed_bytes += payload.size();
    ErrCode ec;
    sa->relay_sock->send_to(buffer(payload.data(), payload.size()), peer_ep, 0, ec);
  }
  void DeliverToClient(const std::shared_ptr<TurnAllocation>& ta, const Ep& peer_ep,
      ByteView payload, Timestamp now) {
    if (!ta || ta->closed || !peer_ep.address().is_v4())
      return;
    const auto pit = ta->perms.find(peer_ep.address().to_v4().to_uint());
    if (pit == ta->perms.end() || now >= pit->second)
      return;
    ++stats.relayed_packets, stats.relayed_bytes += payload.size();
    for (const auto& cb : ta->channels)
      if (cb.peer_ep == peer_ep && now < cb.expires_at)
        return (void)TurnChannelDataCodec::SendTo(ctrl_sock, cb.ch, payload, ta->client_ep);
    SendCtrl(StunMessage(SM::kDataIndication).set_xor_peer_address(peer_ep).set_data(payload),
        ta->client_ep);
  }
  void OnCtrl(ByteView dgram, const Ep& from) {
    if (!from.address().is_v4())
      return;
    const Timestamp now = clock->CurrentTime();
    if (TurnChannelDataCodec::IsChannelData(dgram)) {
      uint16_t ch = 0;
      ByteView inner;
      if (auto a = LookupAlloc(from, now); a && TurnChannelDataCodec::Unwrap(dgram, &ch, &inner)) {
        for (const auto& cb : a->channels)
          if (cb.ch == ch && now < cb.expires_at)
            return ForwardToPeer(a, cb.peer_ep, inner, now);
      }
      return;
    }
    if (!StunMessage::IsStunPacket(dgram))
      return;
    const uint16_t rt = Rd16(dgram.data());
    if (rt == uint16_t(SM::kBindingRequest)) {
      if (auto req = StunMessage::Parse(dgram)) {
        ++stats.stun_binding_requests;
        SendCtrl(StunMessage(SM::kBindingResponse,
            req->transaction_id()).set_xor_mapped_address(from).set_software("rtcsdk-turn"), from);
      }
      return;
    }
    if (rt == uint16_t(SM::kSendIndication)) {
      auto a = LookupAlloc(from, now);
      auto ind = a ? StunMessage::Parse(dgram) : std::nullopt;
      if (ind && ind->xor_peer_address() && ind->data() && IsAllowedPeer(*ind->xor_peer_address(),
          a.get())) {
        const auto pit = a->perms.find(ind->xor_peer_address()->address().to_v4().to_uint());
        if (pit != a->perms.end() && now < pit->second)
          ForwardToPeer(a, *ind->xor_peer_address(), *ind->data(), now);
      }
      return;
    }
    if (rt != 0x0003u && rt != 0x0004u && rt != 0x0008u && rt != 0x0009u)
      return;
    const auto et = SM(rt | 0x0110u);
    AuthCtx ctx;
    if (!AuthTurn(dgram, from, et, rt != 0x0003u, now, &ctx))
      return;
    const auto& tx = ctx.req.transaction_id();
    const uint32_t g_ttl = std::clamp<uint32_t>(
        ctx.req.lifetime().value_or(cfg.default_lifetime_sec), 60u, cfg.max_lifetime_sec);
    const uint32_t granted = ctx.max_ttl ? std::min<uint32_t>(g_ttl, std::max<uint32_t>(1u,
        *ctx.max_ttl)) : g_ttl;
    if (rt == uint16_t(SM::kAllocateRequest)) {
      if (auto ex = LookupAlloc(from, now))
        return ex->create_tx_id != tx ? SendErr(et, tx, 437, false, from, ctx.ikey)
            : SendAllocResp(tx, ex->adv_relay_ep, from, ex->lifetime_sec, ctx.ikey, false);
      if (!ctx.req.requested_transport() || *ctx.req.requested_transport() != 17)
        return SendErr(et, tx, ctx.req.requested_transport() ? 442 : 400, false, from, ctx.ikey);
      by_client.size() >= cfg.max_allocations ? SweepExpired(false) : void();
      if (by_client.size() >= cfg.max_allocations || !valid_relay_bind)
        return SendErr(et, tx, 508, false, from, ctx.ikey);
      size_t ip_cnt = 0;
      for (const auto& [ep, e] : by_client)
        ip_cnt += (!e->closed && now < e->expires_at && ep.address() == from.address()) ? 1 : 0;
      if (ip_cnt >= (from.address().is_loopback() ? 256u : 64u))
        return SendErr(et, tx, 486, false, from, ctx.ikey);
      ErrCode bec;
      auto rsock = std::make_unique<udp::socket>(queue.io_context());
      if (rsock->open(udp::v4(), bec); bec)
        return SendErr(et, tx, 508, false, from, ctx.ikey);
      TuneUdpSocket(*rsock);
      const uint32_t span = uint32_t(cfg.max_relay_port - cfg.min_relay_port) + 1u;
      const uint32_t rnd = RandNonZero32();
      uint16_t p_chosen = 0;
      for (uint32_t i = 0; i < span; ++i) {
        const auto cand = uint16_t(cfg.min_relay_port + ((rnd + i) % span));
        if (by_port.count(cand) == 0 && (rsock->bind({relay_ipv4, cand}, bec), !bec)) {
          p_chosen = cand;
          break;
        }
      }
      if (p_chosen == 0)
        return rsock->close(bec), SendErr(et, tx, 508, false, from, ctx.ikey);
      auto a = std::make_shared<TurnAllocation>(TurnAllocation{
          from, {[&]() -> address_v4 {
    if (ext_ipv4 || has_relay_ip || has_ctrl_ip)
      return ext_ipv4 ? *ext_ipv4 : (has_relay_ip ? relay_ipv4 : ctrl_ipv4);
    if (!from.address().is_loopback()) {
      ErrCode ec;
      udp::socket probe(queue.io_context());
      probe.open(udp::v4(), ec), probe.connect(from, ec);
      const auto lep = probe.local_endpoint(ec);
      if (!ec && lep.address().is_v4() && !lep.address().is_unspecified())
        return lep.address().to_v4();
    }
    return address_v4::loopback();
          }(), p_chosen}, {}, std::move(ctx.user), ctx.ikey, tx, granted, now + TdSec(granted),
              std::move(rsock), p_chosen, relay_ipv4});
      by_client[from] = by_port[p_chosen] = a, ++stats.total_allocations;
      PumpUdpSocket(a->relay_sock.get(), a->rx_buf.data(), a->rx_buf.size(), &a->relay_sender_ep,
          safety.flag(), [a] { return a && !a->closed && a->relay_sock; },
          [this, a](ByteView dg, const Ep& ep) {
            DeliverToClient(a, ep, dg, clock->CurrentTime());
          });
      return SendAllocResp(tx, a->adv_relay_ep, from, granted, ctx.ikey, true);
    }
    if (rt == uint16_t(SM::kRefreshRequest)) {
      const uint32_t ttl = ctx.req.lifetime().value_or(cfg.default_lifetime_sec) ? granted : 0;
      if (ttl > 0)
        ctx.alloc->lifetime_sec = ttl, ctx.alloc->expires_at = now + TdSec(ttl), ctx.alloc->ikey =
            ctx.ikey;
      SendCtrl(StunMessage(SM::kRefreshResponse, tx).set_lifetime(ttl), from, ctx.ikey);
      return ttl == 0 ? DestroyAlloc(from) : void();
    }
    if (rt == uint16_t(SM::kCreatePermissionRequest)) {
      if (ctx.req.xor_peer_addresses().empty())
        return SendErr(et, tx, 400, false, from, ctx.ikey);
      size_t new_ips = 0;
      for (const auto& p : ctx.req.xor_peer_addresses()) {
        if (!IsAllowedPeer(p, ctx.alloc.get()))
          return SendErr(et, tx, 403, false, from, ctx.ikey);
        new_ips += (ctx.alloc->perms.count(p.address().to_v4().to_uint()) == 0) ? 1 : 0;
      }
      if (ctx.alloc->perms.size() + new_ips > kMaxPerAlloc)
        return SendErr(et, tx, 508, false, from, ctx.ikey);
      for (const auto& p : ctx.req.xor_peer_addresses())
        ctx.alloc->perms[p.address().to_v4().to_uint()] = now + TdSec(kPermTtlSec);
      return SendCtrl(StunMessage(SM::kCreatePermissionResponse, tx), from, ctx.ikey);
    }
    const uint16_t ch = ctx.req.channel_number().value_or(0);
    if (ch < 0x4000u || ch > 0x4FFFu || !ctx.req.xor_peer_address())
      return SendErr(et, tx, 400, false, from, ctx.ikey);
    const auto peer_ep = *ctx.req.xor_peer_address();
    if (!IsAllowedPeer(peer_ep, ctx.alloc.get()))
      return SendErr(et, tx, 403, false, from, ctx.ikey);
    auto& a = *ctx.alloc;
    TurnAllocation::ChanBind* match = nullptr;
    for (auto& cb : a.channels) {
      if ((cb.ch == ch && now < cb.expires_at && cb.peer_ep != peer_ep) || (cb.ch != ch
          && cb.peer_ep == peer_ep && now < cb.expires_at))
        return SendErr(et, tx, 400, false, from, ctx.ikey);
      match = (cb.ch == ch) ? &cb : match;
    }
    const uint32_t pip = peer_ep.address().to_v4().to_uint();
    if ((!match && a.channels.size() >= kMaxPerAlloc) || (a.perms.count(pip) == 0
        && a.perms.size() >= kMaxPerAlloc))
      return SendErr(et, tx, 508, false, from, ctx.ikey);
    a.channels.erase(std::remove_if(a.channels.begin(), a.channels.end(),
        [&](const auto& c) { return c.ch != ch && c.peer_ep == peer_ep; }), a.channels.end());
    const Timestamp ch_exp = now + TdSec(kChanTtlSec);
    auto cit = std::find_if(a.channels.begin(), a.channels.end(),
        [ch](const auto& c) { return c.ch == ch; });
    cit != a.channels.end() ? (void)(*cit = {ch, peer_ep, ch_exp}) : a.channels.push_back({ch,
        peer_ep, ch_exp});
    a.perms[pip] = now + TdSec(kPermTtlSec);
    SendCtrl(StunMessage(SM::kChannelBindResponse, tx), from, ctx.ikey);
  }
};
StunTurnRelayServer::StunTurnRelayServer(StunTurnServerConfig config)
    : impl_(std::make_unique<Impl>(std::move(config))) {}
StunTurnRelayServer::~StunTurnRelayServer() {
  Stop();
}
uint16_t StunTurnRelayServer::port() const {
  return impl_->bound_port.load(kMemAcq);
}
std::string StunTurnRelayServer::ComputeRestApiPassword(std::string_view secret,
    std::string_view user) {
  unsigned char raw[20]{}, b64[32]{};
  unsigned int len = 0;
  HMAC(EVP_sha1(), secret.data(), int(secret.size()),
      reinterpret_cast<const unsigned char*>(user.data()), user.size(), raw, &len);
  const int n = EVP_EncodeBlock(b64, raw, 20);
  return n > 0 ? std::string(reinterpret_cast<const char*>(b64), size_t(n)) : "";
}
bool StunTurnRelayServer::Start() {
  auto* p = impl_.get();
  bool ok = false;
  p->queue.Invoke([p, &ok] {
    ErrCode ec, rec;
    p->ctrl_ipv4 = boost::asio::ip::make_address_v4(p->cfg.bind_ip, ec);
    if (ec)
      return;
    p->has_ctrl_ip = !p->ctrl_ipv4.is_unspecified();
    p->relay_ipv4 = boost::asio::ip::make_address_v4(p->cfg.relay_bind_ip, rec);
    p->valid_relay_bind = !rec, p->has_relay_ip = !rec && !p->relay_ipv4.is_unspecified();
    if (p->ctrl_sock.open(udp::v4(), ec); !ec)
      TuneUdpSocket(p->ctrl_sock), p->ctrl_sock.bind(Ep(p->ctrl_ipv4, p->cfg.port), ec);
    const uint16_t prt = ec ? 0 : p->ctrl_sock.local_endpoint(ec).port();
    if ((ok = (!ec && prt != 0))) {
      p->bound_port.store(prt, kMemRel), p->stopped.store(false, kMemRel), p->ScheduleSweep();
      PumpUdpSocket(&p->ctrl_sock, p->rx_buf.data(), p->rx_buf.size(), &p->sender_ep,
          p->safety.flag(), [p] { return p->ctrl_sock.is_open(); },
          [p](ByteView dg, const Ep& ep) { p->OnCtrl(dg, ep); });
    } else
      p->ctrl_sock.close(ec);
  });
  if (ok)
    RTC_LOG(kInfo) << "StunTurnRelayServer listening on udp://" << p->cfg.bind_ip << ":" << port();
  return ok;
}
void StunTurnRelayServer::Stop() {
  auto* p = impl_.get();
  if (p->stopped.exchange(true, kMemAcqRel) || p->queue.IsStopped())
    return;
  p->bound_port.store(0, kMemRel);
  p->queue.Invoke([p] {
    p->safety.flag()->SetNotAlive();
    ErrCode ec;
    p->ctrl_sock.close(ec);
    for (auto& [_, a] : p->by_client)
      a->closed = true, a->relay_sock ? (void)a->relay_sock->close(ec) : void();
    p->by_client.clear(), p->by_port.clear();
  });
  p->queue.Shutdown();
}
StunTurnStatsSnapshot StunTurnRelayServer::GetStatsSnapshot() const {
  auto* p = impl_.get();
  return (p->stopped.load(kMemAcq) || p->queue.IsStopped()) ? StunTurnStatsSnapshot{}
             : p->queue.Invoke([p] {
                 StunTurnStatsSnapshot snap = p->stats;
                 return snap.active_allocations = p->by_client.size(), snap;
               });
}

}  // namespace rtc
