#include "p2p/stun_turn_ice.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#ifdef __linux__
#include <sys/socket.h>
#include <cerrno>
#endif

#include <algorithm>
#include <condition_variable>
#include <cstring>
#include <map>
#include <mutex>
#include <set>

#include <boost/asio/ip/v6_only.hpp>
#include <boost/crc.hpp>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include "rtc_base/json_utils.h"
#include "rtc_base/logging.h"

namespace rtc {

namespace ip = boost::asio::ip;
using boost::asio::buffer;
using ip::udp;
using ErrCode = boost::system::error_code;
bool ConsumePrefix(std::string_view* sv, std::string_view prefix) {
  return sv->substr(0, prefix.size()) == prefix && (sv->remove_prefix(prefix.size()), true);
}
std::string_view NextWsToken(std::string_view* sv) {
  while (!sv->empty() && ((*sv)[0] == ' ' || (*sv)[0] == '\t'))
    sv->remove_prefix(1);
  const size_t end = sv->find_first_of(" \t");
  const std::string_view tok = sv->substr(0, end);
  return *sv = (end == std::string_view::npos) ? std::string_view{} : sv->substr(end), tok;
}
uint32_t RandNonZero32() {
  uint32_t v = 0;
  do {
    RAND_bytes(reinterpret_cast<uint8_t*>(&v), 4);
  } while (v == 0);
  return v;
}
std::string RandomToken(size_t len) {
  static constexpr char kA[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  std::string out(len, '0');
  RAND_bytes(reinterpret_cast<uint8_t*>(out.data()), int(len));
  for (char& c : out)
    c = kA[uint8_t(c) % (sizeof(kA) - 1)];
  return out;
}
void TuneUdpSocket(udp::socket& sock) {
  ErrCode ec;
  sock.set_option(boost::asio::socket_base::receive_buffer_size(4 * 1024 * 1024), ec);
  sock.set_option(boost::asio::socket_base::send_buffer_size(4 * 1024 * 1024), ec);
  sock.non_blocking(true, ec);
}

namespace {

namespace sa = stun_attr_type;
using SM = StunMessageType;
using IC = IceCandidateType;
using IS = IceTransportState;
using Ep = udp::endpoint;
constexpr uint32_t kStunFpXor = 0x5354554Eu;
constexpr TimeDelta kPermRefresh = TdSec(240), kChanRefresh = TdSec(480), kBindCd = TdMs(250);
constexpr const char* kCandTags[] = {"host", "srflx", "prflx", "relay"};
struct NullIceObs final : IceTransportObserver {
  void OnLocalCandidateGathered(const IceCandidate&) override {}
  void OnIceTransportStateChanged(IS) override {}
  void OnIcePacketReceived(ArrayView<uint8_t>, Timestamp) override {}
} g_null_ice_obs;
constexpr auto AnyEp = [](bool v6, uint16_t port = 0) {
  return v6 ? Ep{ip::address_v6::any(), port}
            : Ep{ip::address_v4::any(), port};
};
bool ParseCandHdr(std::string_view line, IceCandidate* out, std::string_view* host, uint16_t* port,
    std::string_view* rest) {
  line = TrimAscii(line);
  ConsumePrefix(&line, "a=");
  ConsumePrefix(&line, "candidate:");
  const auto fnd = NextWsToken(&line), cs = NextWsToken(&line), pr = NextWsToken(&line);
  const auto ps = NextWsToken(&line), hs = NextWsToken(&line), pts = NextWsToken(&line);
  const auto tk = NextWsToken(&line), tv = NextWsToken(&line);
  int ti = -1;
  for (int i = 0; i < 4; ++i)
    ti = (tv == kCandTags[i]) ? i : ti;
  if (fnd.empty() || hs.empty() || tk != "typ" || ti < 0 || !ParseUint32(cs, &out->component)
      || out->component != 1 || !EqualsIgnoreCase(pr, "udp") || !ParseUint32(ps, &out->priority)
      || !ParseUint16(pts, port) || *port == 0)
    return false;
  *out = {std::string(fnd), "udp", 1, out->priority, {}, {}, IC(ti)};
  return *host = hs, *rest = line, true;
}
void AppendAttr(uint16_t type, const void* val, size_t len, std::vector<uint8_t>* buf) {
  const size_t pos = buf->size();
  buf->resize(pos + 4 + ((len + 3) & ~size_t{3}), 0);
  Wr16(buf->data() + pos, type), Wr16(buf->data() + pos + 2, uint16_t(len));
  (len > 0 && val) ? (void)std::memcpy(buf->data() + pos + 4, val, len) : void();
}
void AppendXorEp(uint16_t type, const std::optional<Ep>& ep, const StunTransactionId& tx,
    std::vector<uint8_t>* buf) {
  if (!ep || (!ep->address().is_v4() && !ep->address().is_v6()))
    return;
  const bool v6 = ep->address().is_v6();
  uint8_t v[20]{0, uint8_t(v6 ? 0x02 : 0x01)}, mask[16];
  Wr32(mask, kStunMagicCookie), std::memcpy(mask + 4, tx.data(), 12);
  Wr16(v + 2, ep->port() ^ uint16_t(kStunMagicCookie >> 16));
  v6 ? (void)std::memcpy(v + 4, ep->address().to_v6().to_bytes().data(), 16) : Wr32(v + 4,
      ep->address().to_v4().to_uint());
  for (size_t i = 0, n = v6 ? 16 : 4; i < n; ++i)
    v[4 + i] ^= mask[i];
  AppendAttr(type, v, v6 ? 20 : 8, buf);
}
std::optional<Ep> ParseXorEp(const uint8_t* val, size_t len, const StunTransactionId& tx) {
  if (len < 8 || (val[1] != 0x01 && (val[1] != 0x02 || len < 20)))
    return std::nullopt;
  const uint16_t port = Rd16(val + 2) ^ uint16_t(kStunMagicCookie >> 16);
  if (val[1] == 0x01)
    return Ep(ip::address_v4(Rd32(val + 4) ^ kStunMagicCookie), port);
  uint8_t mask[16];
  Wr32(mask, kStunMagicCookie), std::memcpy(mask + 4, tx.data(), 12);
  ip::address_v6::bytes_type b;
  for (size_t i = 0; i < 16; ++i)
    b[i] = val[4 + i] ^ mask[i];
  return Ep(ip::address_v6(b), port);
}
bool VerifyMiAt(ByteView pkt, size_t off, std::string_view key) {
  if (key.empty() || off < 20 || off + 24 > pkt.size())
    return false;
  uint8_t sbuf[512], exp[20];
  std::vector<uint8_t> hbuf;
  uint8_t* pfx = off <= sizeof(sbuf) ? sbuf : (hbuf.resize(off), hbuf.data());
  std::memcpy(pfx, pkt.data(), off);
  Wr16(pfx + 2, uint16_t((off - 20) + 24));
  unsigned int elen = 0;
  HMAC(EVP_sha1(), key.data(), int(key.size()), pfx, off, exp, &elen);
  return CRYPTO_memcmp(exp, pkt.data() + off + 4, 20) == 0;
}

}  // namespace

bool StunMessage::IsStunPacket(ByteView packet) {
  return packet.size() >= 20 && (packet[0] & 0xC0u) == 0u && Rd32(packet.data()
      + 4) == kStunMagicCookie;
}
StunTransactionId StunMessage::GenerateTransactionId() {
  StunTransactionId id{};
  return RAND_bytes(id.data(), int(id.size())), id;
}
std::string StunMessage::ComputeLongTermKey(std::string_view u, std::string_view r,
    std::string_view p) {
  const std::string in = std::string(u) + ":" + std::string(r) + ":" + std::string(p);
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  EVP_Digest(in.data(), in.size(), md, &len, EVP_md5(), nullptr);
  return std::string(reinterpret_cast<const char*>(md), len);
}
std::vector<uint8_t> StunMessage::Serialize(std::string_view ikey, bool add_fp) const {
  std::vector<uint8_t> out(20, 0);
  out.reserve(128);
  Wr16(out.data(), uint16_t(type_)), Wr32(out.data() + 4, kStunMagicCookie);
  std::memcpy(out.data() + 8, tx_id_.data(), 12);
  auto put_s = [&](uint16_t t, const std::optional<std::string>& s) {
    s ? AppendAttr(t, s->data(), s->size(), &out) : void();
  };
  auto put_u32 = [&](uint16_t t, uint32_t v) {
    uint8_t b[4];
    Wr32(b, v), AppendAttr(t, b, 4, &out);
  };
  auto put_64 = [&](uint16_t t, const std::optional<uint64_t>& v) {
    uint8_t b[8];
    v ? (Wr64(b, *v), AppendAttr(t, b, 8, &out)) : void();
  };
  put_s(sa::kUsername, username_), put_s(sa::kRealm, realm_), put_s(sa::kNonce, nonce_);
  priority_ ? put_u32(sa::kPriority, *priority_) : void();
  use_cand_ ? AppendAttr(sa::kUseCandidate, nullptr, 0, &out) : void();
  put_64(sa::kIceControlling, ice_ctrl_), put_64(sa::kIceControlled, ice_ctrld_);
  ch_num_ ? put_u32(sa::kChannelNumber, uint32_t{*ch_num_} << 16) : void();
  lifetime_ ? put_u32(sa::kLifetime, *lifetime_) : void();
  req_tp_ ? put_u32(sa::kRequestedTransport, uint32_t{*req_tp_} << 24) : void();
  put_s(sa::kSoftware, software_);
  if (err_) {
    std::vector<uint8_t> err(4 + rsn_.size(), 0);
    err[2] = uint8_t(*err_ / 100), err[3] = uint8_t(*err_ % 100);
    std::memcpy(err.data() + 4, rsn_.data(), rsn_.size());
    AppendAttr(sa::kErrorCode, err.data(), err.size(), &out);
  }
  AppendXorEp(sa::kXorMappedAddress, xor_mapped_, tx_id_, &out);
  AppendXorEp(sa::kXorRelayedAddress, xor_relayed_, tx_id_, &out);
  for (const auto& xp : xor_peers_)
    AppendXorEp(sa::kXorPeerAddress, xp, tx_id_, &out);
  data_ ? AppendAttr(sa::kData, data_->data(), data_->size(), &out) : void();
  if (!ikey.empty()) {
    Wr16(out.data() + 2, uint16_t((out.size() - 20) + 24));
    unsigned char hmac[20];
    unsigned int hlen = 0;
    HMAC(EVP_sha1(), ikey.data(), int(ikey.size()), out.data(), out.size(), hmac, &hlen);
    AppendAttr(sa::kMessageIntegrity, hmac, 20, &out);
  }
  Wr16(out.data() + 2, uint16_t((out.size() - 20) + (add_fp ? 8 : 0)));
  if (add_fp) {
    boost::crc_32_type crc;
    crc.process_bytes(out.data(), out.size());
    put_u32(sa::kFingerprint, crc.checksum() ^ kStunFpXor);
  }
  return out;
}
bool StunMessage::VerifyIntegrity(Bytes raw_packet, std::string_view key) const {
  return has_mi_ && VerifyMiAt(raw_packet, mi_offset_, key);
}
std::optional<StunMessage> StunMessage::Parse(Bytes packet, std::string_view key) {
  if (!IsStunPacket(packet))
    return std::nullopt;
  const uint8_t* d = packet.data();
  const uint16_t msg_len = Rd16(d + 2);
  if ((msg_len & 3u) != 0u || size_t(20 + msg_len) > packet.size())
    return std::nullopt;
  StunMessage msg(SM(Rd16(d)), {});
  std::memcpy(msg.tx_id_.data(), d + 8, 12);
  bool mi_ok = key.empty(), saw_mi = false, saw_fp = false;
  for (size_t off = 20, end = 20 + msg_len, pad = 0; off + 4 <= end; off += 4 + pad) {
    const uint16_t at = Rd16(d + off), al = Rd16(d + off + 2);
    pad = (size_t{al} + 3) & ~size_t{3};
    if (saw_fp || off + 4 + pad > end)
      return std::nullopt;
    if (saw_mi && at != sa::kFingerprint)
      continue;
    const uint8_t* val = d + off + 4;
    const char* sv = reinterpret_cast<const char*>(val);
    auto* sdst = at == sa::kUsername ? &msg.username_ : at == sa::kRealm ? &msg.realm_
        : at == sa::kNonce ? &msg.nonce_ : at == sa::kSoftware ? &msg.software_ : nullptr;
    if (sdst)
      sdst->emplace(sv, al);
    else if ((at == sa::kPriority || at == sa::kLifetime) && al == 4)
      (at == sa::kPriority ? msg.priority_ : msg.lifetime_) = Rd32(val);
    else if (at == sa::kUseCandidate)
      msg.use_cand_ = true;
    else if ((at == sa::kIceControlling || at == sa::kIceControlled) && al == 8)
      (at == sa::kIceControlling ? msg.ice_ctrl_ : msg.ice_ctrld_) = Rd64(val);
    else if (at == sa::kChannelNumber && al >= 2)
      msg.ch_num_ = Rd16(val);
    else if (at == sa::kRequestedTransport && al >= 1)
      msg.req_tp_ = val[0];
    else if (at == sa::kData)
      msg.data_.emplace(val, val + al);
    else if (at == sa::kErrorCode && al >= 4)
      msg.set_error_code(int(val[2] & 0x07) * 100 + val[3], al > 4 ? std::string(sv + 4, al - 4)
          : "");
    else if (at == sa::kXorMappedAddress || at == sa::kXorRelayedAddress)
      (at == sa::kXorMappedAddress ? msg.xor_mapped_ : msg.xor_relayed_) = ParseXorEp(val, al,
          msg.tx_id_);
    else if (at == sa::kXorPeerAddress) {
      if (auto ep = ParseXorEp(val, al, msg.tx_id_))
        msg.xor_peers_.push_back(*ep);
    } else if (at == sa::kMessageIntegrity) {
      if (al != 20)
        return std::nullopt;
      saw_mi = msg.has_mi_ = true, msg.mi_offset_ = uint16_t(off);
      if (!key.empty() && !(mi_ok = VerifyMiAt(packet, off, key)))
        return std::nullopt;
    } else if (at == sa::kFingerprint) {
      uint8_t adj[2];
      Wr16(adj, uint16_t((off - 20) + 8));
      boost::crc_32_type crc;
      crc.process_bytes(d, 2), crc.process_bytes(adj, 2), crc.process_bytes(d + 4, off - 4);
      if (al != 4 || Rd32(val) != (crc.checksum() ^ kStunFpXor))
        return std::nullopt;
      saw_fp = true;
    }
  }
  return mi_ok ? std::make_optional(std::move(msg)) : std::nullopt;
}
std::vector<uint8_t> TurnChannelDataCodec::Wrap(uint16_t ch, ByteView payload) {
  std::vector<uint8_t> out(4 + ((payload.size() + 3) & ~size_t{3}), 0);
  Wr16(out.data(), ch), Wr16(out.data() + 2, uint16_t(payload.size()));
  !payload.empty() ? (void)std::memcpy(out.data() + 4, payload.data(), payload.size()) : void();
  return out;
}
bool TurnChannelDataCodec::Unwrap(ByteView pkt, uint16_t* out_ch, ByteView* out) {
  if (!IsChannelData(pkt))
    return false;
  const uint16_t ch = Rd16(pkt.data()), plen = Rd16(pkt.data() + 2);
  return ch >= 0x4000u && ch <= 0x4FFFu && size_t(4 + plen) <= pkt.size() && (*out_ch = ch, *out =
      pkt.subview(4, plen), true);
}
int TurnChannelDataCodec::SendTo(udp::socket& sock, uint16_t ch, ByteView payload, const Ep& dst) {
  uint8_t hdr[4], pad[4]{};
  Wr16(hdr, ch);
  Wr16(hdr + 2, uint16_t(payload.size()));
  const std::array<boost::asio::const_buffer, 3> bufs = {
      buffer(hdr, 4), buffer(payload.data(), payload.size()), buffer(pad, (4
          - (payload.size() & 3u)) & 3u)};
  ErrCode ec;
  return sock.send_to(bufs, dst, 0, ec), ec ? -1 : int(payload.size());
}
uint32_t IceCandidate::ComputePriority(IC type, uint16_t lpref, uint8_t comp_id) {
  static constexpr uint32_t kPrefs[] = {126, 100, 110, 0};
  return (kPrefs[size_t(type) & 3u] << 24) | (uint32_t{lpref} << 8) | uint32_t(256 - comp_id);
}
std::string IceCandidate::ComputeFoundation(IC type, const ip::address& base_ip, const Ep& srv_ep) {
  std::string seed = std::string(kCandTags[size_t(type) & 3u]) + "|udp|" + base_ip.to_string()
      + (srv_ep.port() ? "|" + srv_ep.address().to_string() + ":" + Ts(srv_ep.port()) : "");
  boost::crc_32_type crc;
  crc.process_bytes(seed.data(), seed.size());
  return Ts(crc.checksum() ? crc.checksum() : 1u);
}
std::string IceCandidate::ToSdpAttribute() const {
  std::string out = "candidate:" + foundation + " " + Ts(component) + " " + protocol + " "
      + Ts(priority) + " " + address.address().to_string() + " " + Ts(address.port()) + " typ "
      + kCandTags[size_t(type) & 3u];
  if (type != IC::kHost) {
    const uint16_t rp = related_address.port();
    const bool v6_u = address.address().is_v6() && related_address.address().is_v4()
        && related_address.address().is_unspecified() && rp == 0;
    out += " raddr " + (v6_u ? "::" : related_address.address().to_string()) + " rport " + Ts(rp);
  }
  return out;
}
std::optional<IceCandidate> IceCandidate::FromSdpAttribute(std::string_view line) {
  IceCandidate c;
  std::string_view host_sv, rest, raddr_sv;
  uint16_t port = 0, rport_val = 0;
  ErrCode ec;
  if (!ParseCandHdr(line, &c, &host_sv, &port, &rest))
    return std::nullopt;
  const auto addr = ip::make_address(std::string(host_sv), ec);
  if (ec)
    return std::nullopt;
  c.address = Ep(addr, port);
  c.related_address = AnyEp(addr.is_v6());
  bool has_rp = false;
  for (std::string_view k, v; !(k = NextWsToken(&rest)).empty() && !(v =
      NextWsToken(&rest)).empty();)
    k == "raddr" ? (void)(raddr_sv = v) : (void)(k == "rport" && ParseUint16(v, &rport_val)
        && (has_rp = true));
  if (!raddr_sv.empty()) {
    if (auto raddr = ip::make_address(std::string(raddr_sv), ec); !ec)
      c.related_address = Ep(raddr, has_rp ? rport_val : 0);
  } else if (has_rp)
    c.related_address.port(rport_val);
  return c;
}
bool IceTransportChannel::ParseIceServerUri(std::string_view uri, std::string_view user,
    std::string_view pwd, TurnServerSpec* out) {
  uri = TrimAscii(uri);
  const size_t colon = uri.find(':');
  if (!out || colon == std::string_view::npos || colon == 0)
    return false;
  const auto sch = uri.substr(0, colon);
  const bool is_turn = EqualsIgnoreCase(sch, "turn") || EqualsIgnoreCase(sch, "turns");
  const bool use_tls = EqualsIgnoreCase(sch, "stuns") || EqualsIgnoreCase(sch, "turns");
  if (!is_turn && !use_tls && !EqualsIgnoreCase(sch, "stun"))
    return false;
  std::string_view rest = uri.substr(colon + 1);
  ConsumePrefix(&rest, "//");
  if (const size_t q = rest.find('?'); q != std::string_view::npos) {
    for (std::string_view qv = rest.substr(q + 1); !qv.empty();) {
      const size_t amp = qv.find('&');
      const auto kv = qv.substr(0, amp);
      if (StartsWithIgnoreCase(kv, "transport=") && (!EqualsIgnoreCase(kv.substr(10), "udp")
          || use_tls))
        return false;
      qv = (amp == std::string_view::npos) ? std::string_view{} : qv.substr(amp + 1);
    }
    rest = rest.substr(0, q);
  }
  const uint16_t def_p = use_tls ? 5349 : 3478;
  std::string host;
  uint16_t port = def_p;
  const auto bad = [](unsigned char c) {
    return c <= 32 || c == '/' || c == '\\' || c == '@' || c == '#';
  };
  if (!ParseAuthorityHostPort(rest, def_p, &host, &port) || std::any_of(host.begin(), host.end(),
      bad))
    return false;
  *out = {{}, std::move(host), port, std::string(user), std::string(pwd), is_turn, use_tls};
  ErrCode ec;
  if (auto a = ip::make_address(out->host, ec); !ec)
    out->server_endpoint = Ep(a, port);
  return true;
}
struct IceTransportChannel::Impl {
  enum class PairState { kWaiting = 0, kInProgress = 1, kSucceeded = 2, kFailed = 3 };
  struct UdpPipe {
    static constexpr size_t kBatch = 64, kRxSlot = 4096, kTxSlot = 1536;
    std::unique_ptr<udp::socket> sock;
    std::vector<uint8_t> rx_buf{std::vector<uint8_t>(kBatch * kRxSlot)};
    Ep sender_ep;
    uint16_t port = 0;
    bool batch_tx = false;
#ifdef __linux__
    size_t tx_cnt = 0;
    std::array<std::array<uint8_t, kTxSlot>, kBatch> tx_bufs{};
    std::array<size_t, kBatch> tx_lens{};
    std::array<Ep, kBatch> tx_eps{};
#endif
    bool open() const { return sock && sock->is_open(); }
    void FlushTx() {
#ifdef __linux__
      const size_t n = std::exchange(tx_cnt, 0);
      if (n == 0 || !open()) {
        return;
      }
      if (n == 1) {
        ErrCode ec;
        sock->send_to(buffer(tx_bufs[0].data(), tx_lens[0]), tx_eps[0], 0, ec);
        return;
      }
      mmsghdr hdrs[kBatch]{};
      iovec iovs[kBatch]{};
      for (size_t i = 0; i < n; ++i) {
        iovs[i] = {tx_bufs[i].data(), tx_lens[i]};
        hdrs[i].msg_hdr.msg_name = tx_eps[i].data();
        hdrs[i].msg_hdr.msg_namelen = socklen_t(tx_eps[i].size());
        hdrs[i].msg_hdr.msg_iov = &iovs[i];
        hdrs[i].msg_hdr.msg_iovlen = 1;
      }
      (void)::sendmmsg(sock->native_handle(), hdrs, static_cast<unsigned int>(n), MSG_DONTWAIT);
#endif
    }
  };
  struct CandidatePair {
    IceCandidate local, remote;
    uint64_t priority = 0;
    PairState state = PairState::kWaiting;
    bool nominated = false, via_turn = false;
    Timestamp last_ping = kNegInf, last_resp = kNegInf;
    int unacked = 0;
  };
  struct TurnPeer {
    Ep peer_ep;
    uint16_t ch = 0;
    bool confirmed = false, pend_perm = false, pend_bind = false;
    StunTransactionId perm_tx{}, bind_tx{};
    Timestamp perm_ok_at = kNegInf, bind_ok_at = kNegInf, perm_tx_at = kNegInf, bind_tx_at =
        kNegInf;
  };
  struct ActiveTurn {
    TurnServerSpec spec;
    std::string realm, nonce, ikey;
    uint16_t next_ch = 0x4000;
    uint32_t lifetime_sec = 600;
    bool allocated = false, challenged = false, has_alloc_tx = false;
    int alloc_tx_cnt = 0;
    StunTransactionId alloc_tx{};
    std::optional<StunTransactionId> refresh_tx;
    Timestamp last_alloc_tx = kNegInf, last_refresh_tx = kNegInf;
    Ep relayed_ep;
    std::vector<TurnPeer> peers;
  };
  struct ServerEntry {
    TurnServerSpec spec;
    std::vector<Ep> eps;
    std::set<StunTransactionId> pend_stun;
    bool resolving = false, dns_failed = false, srflx_done = false, stun_exhausted = false,
        turn_failed = false;
    int stun_tx_cnt = 0;
    Timestamp last_stun_tx = kNegInf;
  };
  Clock* const clock;
  TaskQueueBoost* const net_q;
  std::atomic<IceTransportObserver*> obs;
  bool controlling;
  std::atomic<bool> all_settled{true};
  uint64_t tie_breaker = 0;
  Relaxed<double> rx_drop{0.0};
  UdpPipe pipes[2];
  std::unique_ptr<udp::resolver> resolver;
  std::atomic<uint16_t> bound_port{0};
  size_t check_cursor = 0;
  std::optional<size_t> active_turn_idx, selected_idx;
  IceParameters local_params, remote_params;
  std::vector<TurnServerSpec> servers;
  std::vector<ServerEntry> resolved;
  std::vector<IceCandidate> local_cands, remote_cands;
  std::vector<CandidatePair> pairs;
  std::map<StunTransactionId, std::pair<size_t, Timestamp>> pend_pings;
  std::optional<ActiveTurn> turn;
  std::atomic<IS> state{IS::kNew};
  std::atomic<int64_t> srtt_us{30'000};
  mutable std::mutex gather_mu;
  std::condition_variable gather_cv;
  ScopedTaskSafety safety{PendingTaskSafetyFlag::CreateDetached()};
  Impl(Clock* c, TaskQueueBoost* q, IceTransportObserver* o, bool ctrl) : clock(c), net_q(q), obs(o
      ? o : &g_null_ice_obs), controlling(ctrl) {
    RAND_bytes(reinterpret_cast<uint8_t*>(&tie_breaker), sizeof(tie_breaker));
  }
  template <typename Fn>
  void Post(Fn&& fn) { net_q->PostTask(SafeTask(safety.flag(), std::forward<Fn>(fn))); }
  static bool SamePair(const CandidatePair& a, const CandidatePair& b) {
    return a.local.address == b.local.address && a.remote.address == b.remote.address
        && a.via_turn == b.via_turn;
  }
  static IceCandidate MakeCand(IC t, const Ep& addr, const Ep& rel = {}, const Ep& srv = {},
      uint32_t prio = 0) {
    const auto& base = (t == IC::kHost || t == IC::kPrflx) ? addr.address() : rel.address();
    return {IceCandidate::ComputeFoundation(t, base, srv), "udp", 1, prio ? prio
        : IceCandidate::ComputePriority(t), addr, rel, t};
  }
  uint64_t PairPrio(const IceCandidate& l, const IceCandidate& r) const {
    return ComputeCandidatePairPriority(controlling ? l.priority : r.priority, controlling
        ? r.priority : l.priority);
  }
  Ep LocalBaseEp(bool v6) const {
    auto it = std::find_if(local_cands.begin(), local_cands.end(),
        [v6](const auto& c) { return c.type == IC::kHost && c.address.address().is_v6() == v6; });
    return it != local_cands.end() ? it->address : AnyEp(v6, v6 ? pipes[1].port
        : bound_port.load(kMemRlx));
  }
  bool IsAuthorizedPeer(const Ep& from, bool via_turn) const {
    if (selected_idx && *selected_idx < pairs.size()) {
      const auto& sp = pairs[*selected_idx];
      if (sp.remote.address == from && sp.via_turn == via_turn) {
        return true;
      }
    }
    return std::any_of(pairs.begin(), pairs.end(), [&](const auto& p) {
      return p.remote.address == from && p.via_turn == via_turn && (p.nominated
          || p.state == PairState::kSucceeded);
    }) || std::any_of(remote_cands.begin(), remote_cands.end(), [&](const auto& rc) {
      return rc.address == from;
    });
  }
  bool EmitCand(IC type, const Ep& addr, const Ep& rel = {}, const Ep& srv = {}, uint16_t pref =
      65535) {
    if (std::any_of(local_cands.begin(), local_cands.end(),
        [&](const auto& c) { return c.type == type && c.address == addr; }))
      return false;
    local_cands.push_back(MakeCand(type, addr, rel, srv, IceCandidate::ComputePriority(type,
        pref)));
    return obs.load(kMemAcq)->OnLocalCandidateGathered(local_cands.back()), true;
  }
  void SetState(IS ns) {
    const auto os = state.exchange(ns, kMemAcqRel);
    if (os == ns)
      return;
    static constexpr const char* kN[] = {"kNew", "kChecking", "kConnected", "kCompleted",
        "kDisconnected", "kFailed"};
    RTC_LOG(kInfo) << "ICE state: " << kN[size_t(os) % 6] << " -> " << kN[size_t(ns) % 6];
    obs.load(kMemAcq)->OnIceTransportStateChanged(ns);
  }
  int SendRawUdp(const Ep& dst, ByteView bytes) {
    auto& pipe = pipes[dst.address().is_v6() ? 1 : 0];
    if (!pipe.open()) {
      return -1;
    }
#ifdef __linux__
    if (pipe.batch_tx && bytes.size() <= UdpPipe::kTxSlot) {
      std::memcpy(pipe.tx_bufs[pipe.tx_cnt].data(), bytes.data(), bytes.size());
      pipe.tx_lens[pipe.tx_cnt] = bytes.size();
      pipe.tx_eps[pipe.tx_cnt] = dst;
      if (++pipe.tx_cnt == UdpPipe::kBatch) {
        pipe.FlushTx();
      }
      return int(bytes.size());
    }
    pipe.FlushTx();
#endif
    ErrCode ec;
    pipe.sock->send_to(buffer(bytes.data(), bytes.size()), dst, 0, ec);
    return ec ? -1 : int(bytes.size());
  }
  int SendToPeer(const Ep& d, bool t, ByteView b) { return t ? SendViaTurn(d, b) : SendRawUdp(d,
      b); }
  StunMessage MakeTurnReq(SM type) const {
    StunMessage m(type);
    return (turn && !turn->realm.empty())
        ? m.set_username(turn->spec.username).set_realm(turn->realm).set_nonce(turn->nonce) : m;
  }
  void SendTurnMsg(const StunMessage& m) {
    turn ? (void)SendRawUdp(turn->spec.server_endpoint, m.Serialize(turn->realm.empty() ? ""
        : turn->ikey)) : void();
  }
  void SendTurnAlloc(Timestamp now, bool new_tx) {
    StunMessage a = MakeTurnReq(SM::kAllocateRequest).set_requested_transport(17);
    if (!new_tx && turn->has_alloc_tx)
      a.set_transaction_id(turn->alloc_tx);
    turn->alloc_tx = a.transaction_id(), turn->has_alloc_tx = true;
    turn->alloc_tx_cnt = new_tx ? 1 : (turn->alloc_tx_cnt + 1), turn->last_alloc_tx = now;
    SendTurnMsg(a);
  }
  void SendTurnRefresh(Timestamp now, uint32_t ttl) {
    turn->last_refresh_tx = now;
    StunMessage r = MakeTurnReq(SM::kRefreshRequest).set_lifetime(ttl);
    if (ttl > 0)
      turn->refresh_tx = r.transaction_id();
    SendTurnMsg(r);
  }
  void FailTurnAndTryNext() {
    if (active_turn_idx && *active_turn_idx < resolved.size())
      resolved[*active_turn_idx].turn_failed = true;
    turn.reset(), active_turn_idx.reset(), TryStartNextTurn(), NotifyGatherProgress();
  }
  void TryStartNextTurn() {
    for (size_t i = 0; !turn && i < resolved.size(); ++i) {
      auto& e = resolved[i];
      if (e.spec.is_turn && !e.spec.use_tls && !e.dns_failed && !e.turn_failed && !e.eps.empty()) {
        e.spec.server_endpoint = e.eps.front(), active_turn_idx = i, turn.emplace().spec = e.spec;
        return SendTurnAlloc(clock->CurrentTime(), true);
      }
    }
  }
  void NotifyGatherProgress() {
    bool has_s = false, any_s = false, s_fail = true, has_t = false, t_fail = true;
    for (const auto& e : resolved) {
      if (!e.spec.is_turn)
        has_s = true, any_s |= e.srflx_done, s_fail &= (e.dns_failed || e.stun_exhausted);
      else
        has_t = true, t_fail &= (e.dns_failed || e.turn_failed);
    }
    const bool done = (!has_s || any_s || s_fail) && (!has_t || (turn && turn->allocated)
        || t_fail);
    {
      std::lock_guard<std::mutex> lk(gather_mu);
      all_settled.store(done, kMemRel);
    }
    done ? gather_cv.notify_all() : void();
  }
  void SendStunProbe(size_t idx, Timestamp now) {
    auto& e = resolved[idx];
    if (e.spec.is_turn || e.spec.use_tls || e.eps.empty())
      return;
    e.last_stun_tx = now, ++e.stun_tx_cnt;
    for (size_t k = 0; k < std::min<size_t>(e.eps.size(), 2); ++k) {
      StunMessage req(SM::kBindingRequest);
      if (e.pend_stun.size() >= 16)
        e.pend_stun.erase(e.pend_stun.begin());
      e.pend_stun.insert(req.transaction_id()), SendRawUdp(e.eps[k], req.Serialize());
    }
  }
  void ResolveServer(size_t idx) {
    if (!resolver || idx >= resolved.size())
      return;
    auto& e = resolved[idx];
    if (e.resolving || e.spec.host.empty() || e.spec.use_tls)
      return;
    e.resolving = true;
    resolver->async_resolve(e.spec.host, Ts(e.spec.port), SafeTask(safety.flag(),
        [this, idx](const ErrCode& ec, udp::resolver::results_type res) {
          if (idx >= resolved.size())
            return;
          auto& ent = resolved[idx];
          ent.resolving = false;
          if (!ec)
            for (const auto& r : res)
              if (const auto ep = r.endpoint();
                  ep.port() != 0 && pipes[ep.address().is_v6() ? 1 : 0].open()
                      && std::find(ent.eps.begin(), ent.eps.end(), ep) == ent.eps.end())
                ent.eps.push_back(ep);
          if (ent.eps.empty())
            return ent.dns_failed = true, NotifyGatherProgress();
          ent.spec.server_endpoint = ent.eps.front();
          ent.spec.is_turn ? TryStartNextTurn() : SendStunProbe(idx, clock->CurrentTime());
        }));
  }
  void ProbeStunServers() {
    const Timestamp now = clock->CurrentTime();
    for (size_t i = 0; i < resolved.size(); ++i)
      (!resolved[i].spec.use_tls && !resolved[i].spec.is_turn) ? (!resolved[i].eps.empty()
          ? SendStunProbe(i, now) : ResolveServer(i)) : void();
  }
  void EnsureTurnPeerBound(const Ep& peer_ep) {
    if (!turn || !turn->allocated || turn->ikey.empty() || peer_ep.port() == 0
        || peer_ep.address().is_v4() != turn->relayed_ep.address().is_v4())
      return;
    auto it = std::find_if(turn->peers.begin(), turn->peers.end(),
        [&](const auto& b) { return b.peer_ep == peer_ep; });
    if (it == turn->peers.end()) {
      if (turn->next_ch > 0x4FFFu || turn->peers.size() >= 256)
        return;
      turn->peers.push_back(TurnPeer{peer_ep, turn->next_ch++});
      it = std::prev(turn->peers.end());
    }
    const Timestamp now = clock->CurrentTime();
    auto due = [&](bool ok, Timestamp ok_at, TimeDelta ttl, Timestamp* tx_at) {
      return !(ok && ok_at.IsFinite() && (now - ok_at) < ttl) && (!tx_at->IsFinite() || (now
          - *tx_at) >= kBindCd) && (*tx_at = now, true);
    };
    if (due(true, it->perm_ok_at, kPermRefresh, &it->perm_tx_at)) {
      auto perm = MakeTurnReq(SM::kCreatePermissionRequest).set_xor_peer_address(peer_ep);
      it->perm_tx = perm.transaction_id(), it->pend_perm = true, SendTurnMsg(perm);
    }
    if (due(it->confirmed, it->bind_ok_at, kChanRefresh, &it->bind_tx_at)) {
      auto bind = MakeTurnReq(SM::kChannelBindRequest).set_channel_number(it->ch)
                      .set_xor_peer_address(peer_ep);
      it->bind_tx = bind.transaction_id(), it->pend_bind = true, SendTurnMsg(bind);
    }
  }
  int SendViaTurn(const Ep& peer_ep, ByteView payload) {
    if (!turn || !turn->allocated)
      return -1;
    EnsureTurnPeerBound(peer_ep);
    const auto& srv_ep = turn->spec.server_endpoint;
    for (const auto& b : turn->peers)
      if (b.peer_ep == peer_ep && b.confirmed) {
        auto& pipe = pipes[srv_ep.address().is_v6() ? 1 : 0];
        return pipe.open() ? TurnChannelDataCodec::SendTo(*pipe.sock, b.ch, payload, srv_ep) : -1;
      }
    auto wire = StunMessage(SM::kSendIndication).set_xor_peer_address(peer_ep)
                    .set_data(payload).Serialize();
    return SendRawUdp(srv_ep, wire) >= 0 ? int(payload.size()) : -1;
  }
  void RebuildPairs() {
    if (local_cands.empty())
      return;
    const auto prev_sel = (selected_idx && *selected_idx < pairs.size())
        ? std::make_optional(pairs[*selected_idx]) : std::nullopt;
    auto old = std::exchange(pairs, {});
    selected_idx.reset(), check_cursor = 0;
    for (const auto& lc : local_cands)
      for (const auto& rc : remote_cands) {
        if (lc.address.address().is_v4() != rc.address.address().is_v4() || (lc.type != IC::kRelay
            && rc.type != IC::kRelay
            && lc.address.address().is_loopback() != rc.address.address().is_loopback()))
          continue;
        CandidatePair p{lc, rc, PairPrio(lc, rc), PairState::kWaiting, false,
            lc.type == IC::kRelay};
        if (auto oit = std::find_if(old.begin(), old.end(),
            [&](const auto& o) { return SamePair(o, p); }); oit != old.end())
          p.state = oit->state, p.nominated = oit->nominated, p.last_ping = oit->last_ping,
              p.last_resp = oit->last_resp, p.unacked = oit->unacked;
        pairs.push_back(p);
      }
    for (auto op : old)
      if (op.remote.type == IC::kPrflx && std::none_of(pairs.begin(), pairs.end(),
          [&](const auto& np) { return SamePair(np, op); }))
        op.priority = PairPrio(op.local, op.remote), pairs.push_back(op);
    std::sort(pairs.begin(), pairs.end(),
        [](const CandidatePair& a, const CandidatePair& b) { return a.priority > b.priority; });
    if (pairs.size() > 256) {
      std::vector<CandidatePair> keep;
      for (size_t i = 256; i < pairs.size() && keep.size() < 64; ++i) {
        const auto& p = pairs[i];
        if ((prev_sel && SamePair(p, *prev_sel)) || p.nominated || p.via_turn
            || p.local.type == IC::kRelay || p.remote.type == IC::kRelay)
          keep.push_back(p);
      }
      pairs.resize(256 - keep.size()), pairs.insert(pairs.end(), keep.begin(), keep.end());
    }
    for (size_t i = 0; i < pairs.size(); ++i)
      selected_idx = (prev_sel && SamePair(pairs[i], *prev_sel)) ? std::make_optional(i)
          : selected_idx;
    for (auto it = pend_pings.begin(); it != pend_pings.end();) {
      auto pit = it->second.first < old.size() ? std::find_if(pairs.begin(), pairs.end(),
          [&](const auto& np) { return SamePair(np, old[it->second.first]); }) : pairs.end();
      pit == pairs.end() ? (void)(it = pend_pings.erase(it)) : (void)(it->second.first = size_t(pit
          - pairs.begin()), ++it);
    }
  }
  void SendCheck(size_t idx) {
    if (idx >= pairs.size() || remote_params.pwd.empty() || (!pipes[0].open() && !pipes[1].open()))
      return;
    auto& pair = pairs[idx];
    StunMessage req(SM::kBindingRequest);
    req.set_username(remote_params.ufrag + ":"
        + local_params.ufrag).set_priority(IceCandidate::ComputePriority(IC::kPrflx));
    controlling ? req.set_ice_controlling(tie_breaker).set_use_candidate(remote_params.ice_lite
        || pair.state == PairState::kSucceeded) : req.set_ice_controlled(tie_breaker);
    const Timestamp now = clock->CurrentTime();
    for (auto it = pend_pings.begin(); it != pend_pings.end();)
      it = ((now - it->second.second) > TdSec(5)) ? pend_pings.erase(it) : std::next(it);
    while (pend_pings.size() >= 256)
      pend_pings.erase(pend_pings.begin());
    pend_pings[req.transaction_id()] = {idx, now}, pair.last_ping = now, ++pair.unacked;
    pair.state = (pair.state == PairState::kWaiting) ? PairState::kInProgress : pair.state;
    SendToPeer(pair.remote.address, pair.via_turn, req.Serialize(remote_params.pwd));
  }
  void SelectPair(size_t idx, Timestamp now, bool nominate, bool ping_if_ctrl) {
    pairs[idx].state = PairState::kSucceeded, pairs[idx].last_resp = now;
    pairs[idx].nominated |= nominate, selected_idx = idx;
    SetState(IS::kConnected);
    (ping_if_ctrl && controlling) ? SendCheck(idx) : void();
  }
  void OnTick() {
    const Timestamp now = clock->CurrentTime();
    if (turn && !turn->allocated) {
      const TimeDelta rto = TdMs(250LL << std::clamp(turn->alloc_tx_cnt - 1, 0, 3));
      if (turn->last_alloc_tx.IsMinusInfinity() || (now - turn->last_alloc_tx) >= rto)
        turn->alloc_tx_cnt < 4 ? SendTurnAlloc(now, false) : FailTurnAndTryNext();
    } else if (turn && turn->allocated && !turn->ikey.empty()) {
      const TimeDelta half = TdSec(std::max<int64_t>(30, turn->lifetime_sec / 2));
      if (turn->lifetime_sec > 0 && (turn->last_refresh_tx.IsMinusInfinity() || (now
          - turn->last_refresh_tx) >= half))
        SendTurnRefresh(now, turn->lifetime_sec);
      for (size_t i = 0; i < turn->peers.size(); ++i)
        EnsureTurnPeerBound(turn->peers[i].peer_ep);
    }
    for (size_t i = 0; i < resolved.size(); ++i)
      if (auto& e = resolved[i]; !e.spec.is_turn && !e.srflx_done && !e.stun_exhausted
          && !e.eps.empty() && (e.last_stun_tx.IsMinusInfinity() || (now - e.last_stun_tx) >= TdMs(
          250LL << std::clamp(e.stun_tx_cnt - 1, 0, 3))))
        e.stun_tx_cnt < 4 ? SendStunProbe(i, now) : (e.stun_exhausted = true,
            NotifyGatherProgress());
    if (selected_idx && *selected_idx < pairs.size()) {
      auto& sel = pairs[*selected_idx];
      if (sel.last_ping.IsMinusInfinity() || (now - sel.last_ping) >= TdMs(500))
        SendCheck(*selected_idx);
      if (sel.last_resp.IsFinite() && (now - sel.last_resp) > TdSec(5)) {
        sel.nominated = false, sel.state = PairState::kInProgress;
        SetState(IS::kDisconnected), selected_idx.reset();
      }
    } else if (!pairs.empty() && !remote_params.pwd.empty()) {
      if (state.load(kMemRlx) == IS::kNew)
        SetState(IS::kChecking);
      bool sent = false, any_live = false;
      for (size_t step = 0, n = pairs.size(); step < n; ++step) {
        const size_t idx = (check_cursor + step) % n;
        auto& p = pairs[idx];
        if (p.state == PairState::kFailed)
          continue;
        if (p.unacked >= 16 && p.last_ping.IsFinite() && (now - p.last_ping) >= TdMs(500)) {
          p.state = PairState::kFailed;
          continue;
        }
        any_live = true;
        if (!sent && p.unacked < 16 && (p.last_ping.IsMinusInfinity() || (now
            - p.last_ping) >= TdMs(200)))
          SendCheck(idx), check_cursor = (idx + 1) % n, sent = true;
      }
      const auto st = state.load(kMemRlx);
      if (!any_live && all_settled.load(kMemAcq) && (st == IS::kChecking
          || st == IS::kDisconnected))
        SetState(IS::kFailed);
    }
    net_q->PostDelayedTask(SafeTask(safety.flag(), [this] { OnTick(); }), TdMs(50));
  }
  void OnUdp(ArrayView<uint8_t> dgram, const Ep& from, bool via_turn, Timestamp rx_now = kNegInf) {
    if (!via_turn && turn && from == turn->spec.server_endpoint
        && TurnChannelDataCodec::IsChannelData(dgram)) {
      uint16_t ch = 0;
      ByteView inner;
      if (turn->allocated && TurnChannelDataCodec::Unwrap(dgram, &ch, &inner))
        for (const auto& b : turn->peers)
          if (b.ch == ch && b.confirmed)
            return OnUdp(dgram.subview(4, inner.size()), b.peer_ep, true, rx_now);
      return;
    }
    if (StunMessage::IsStunPacket(dgram)) {
    const Timestamp now = rx_now.IsFinite() ? rx_now : clock->CurrentTime();
    if (!via_turn && turn && from == turn->spec.server_endpoint) {
    auto tm = StunMessage::Parse(dgram);
    if (!tm)
      return;
    const auto mt_e = tm->type();
    const uint16_t mt = uint16_t(mt_e);
    const auto& tx = tm->transaction_id();
    if (mt_e == SM::kDataIndication) {
      if (turn->allocated && tm->xor_peer_address() && tm->mutable_data())
        for (const auto& b : turn->peers)
          if (const auto pep = *tm->xor_peer_address(); b.peer_ep == pep
              || (b.perm_ok_at.IsFinite() && b.peer_ep.address() == pep.address()))
            return OnUdp(*tm->mutable_data(), pep, true);
      return;
    }
    auto find_peer = [&](bool bind) -> TurnPeer* {
      auto it = std::find_if(turn->peers.begin(), turn->peers.end(), [&](const auto& b) {
        return bind ? (b.pend_bind && b.bind_tx == tx) : (b.pend_perm && b.perm_tx == tx);
      });
      return it != turn->peers.end() ? &*it : nullptr;
    };
    const uint16_t bmt = mt & ~0x0010u;
    TurnPeer* tp = (bmt == 0x0108u || bmt == 0x0109u) ? find_peer(bmt == 0x0109u) : nullptr;
    const bool has_tx = (bmt == 0x0103u && turn->has_alloc_tx && turn->alloc_tx == tx)
        || (bmt == 0x0104u && turn->refresh_tx && *turn->refresh_tx == tx) || tp;
    const int err = tm->error_code().value_or(0);
    if ((mt & 0x0110u) == 0x0110u && (err == 401 || err == 438) && tm->realm() && tm->nonce()) {
      if (!has_tx)
        return;
      if (!turn->allocated) {
        if (turn->spec.username.empty() || turn->spec.password.empty() || (err == 401
            && turn->challenged))
          return FailTurnAndTryNext();
        turn->challenged = true, turn->realm = *tm->realm();
      } else if (err != 438)
        return;
      turn->nonce = *tm->nonce();
      if (!turn->realm.empty())
        turn->ikey = StunMessage::ComputeLongTermKey(turn->spec.username, turn->realm,
            turn->spec.password);
      if (!turn->allocated)
        return SendTurnAlloc(now, true);
      mt_e == SM::kRefreshErrorResponse ? SendTurnRefresh(now, turn->lifetime_sec) : void();
      for (auto& b : turn->peers)
        b = TurnPeer{b.peer_ep, b.ch};
      for (const auto& rc : remote_cands)
        EnsureTurnPeerBound(rc.address);
      return;
    }
    if (mt_e == SM::kAllocateErrorResponse)
      return (!turn->allocated && has_tx) ? FailTurnAndTryNext() : void();
    if (turn->ikey.empty() || !has_tx || !tm->VerifyIntegrity(dgram, turn->ikey))
      return;
    if (mt_e == SM::kAllocateResponse && !turn->allocated && tm->xor_relayed_address()) {
      turn->has_alloc_tx = false, turn->allocated = true;
      turn->relayed_ep = *tm->xor_relayed_address();
      turn->lifetime_sec = tm->lifetime().value_or(600), turn->last_refresh_tx = now;
      const auto& srv = turn->spec.server_endpoint;
      const bool rv6 = turn->relayed_ep.address().is_v6();
      const auto m = tm->xor_mapped_address();
      m ? (void)EmitCand(IC::kSrflx, *m, LocalBaseEp(m->address().is_v6()), srv) : void();
      EmitCand(IC::kRelay, turn->relayed_ep, (m && m->address().is_v6() == rv6) ? *m : AnyEp(rv6),
          srv);
      RebuildPairs(), NotifyGatherProgress();
      for (const auto& rc : remote_cands)
        EnsureTurnPeerBound(rc.address);
    } else if (mt_e == SM::kChannelBindResponse) {
      tp->confirmed = true, tp->pend_bind = false, tp->bind_ok_at = now;
      tp->perm_ok_at = tp->perm_ok_at.IsFinite() ? tp->perm_ok_at : now;
    } else if (mt_e == SM::kCreatePermissionResponse)
      tp->pend_perm = false, tp->perm_ok_at = now;
    else if (mt_e == SM::kRefreshResponse) {
      turn->refresh_tx.reset();
      if (tm->lifetime() && (turn->lifetime_sec = *tm->lifetime()) == 0)
        turn->allocated = false;
    }
      return;
    }
    const uint16_t rt = Rd16(dgram.data());
    if (rt == uint16_t(SM::kBindingRequest)) {
      auto req = local_params.pwd.empty() ? std::nullopt : StunMessage::Parse(dgram,
          local_params.pwd);
      if (!req || !req->has_message_integrity())
        return;
      const std::string pfx = local_params.ufrag + ":";
      if (!local_params.ufrag.empty() && (!req->username() || req->username()->rfind(pfx, 0) != 0
          || req->username()->size() <= pfx.size()))
        return;
      const bool cc = controlling && req->ice_controlling();
      if (cc || (!controlling && req->ice_controlled())) {
        if (cc ? (tie_breaker >= *req->ice_controlling()) : (tie_breaker < *req->ice_controlled()))
          return (void)SendToPeer(from, via_turn, StunMessage(SM::kBindingErrorResponse,
              req->transaction_id()).set_error_code(487,
              "Role Conflict").Serialize(local_params.pwd));
        controlling = !controlling, RebuildPairs();
      }
      SendToPeer(from, via_turn, StunMessage(SM::kBindingResponse,
          req->transaction_id()).set_xor_mapped_address(from).Serialize(local_params.pwd));
      auto pit = std::find_if(pairs.begin(), pairs.end(), [&](const auto& p) {
        return p.remote.address == from && p.via_turn == via_turn;
      });
      size_t idx = size_t(pit - pairs.begin());
      if (idx == pairs.size() && !local_cands.empty() && pairs.size() < 256) {
        const uint32_t pp = req->priority().value_or(IceCandidate::ComputePriority(IC::kPrflx));
        const auto prflx = MakeCand(IC::kPrflx, from, AnyEp(from.address().is_v6()), {}, pp);
        IceCandidate loc = (via_turn && turn) ? MakeCand(IC::kRelay, turn->relayed_ep,
            turn->relayed_ep, turn->spec.server_endpoint) : local_cands.front();
        if (!via_turn) {
          auto lit = std::find_if(local_cands.begin(), local_cands.end(), [&](const auto& c) {
            return c.type == IC::kHost && c.address.address().is_v4() == from.address().is_v4();
          });
          if (lit != local_cands.end())
            loc = *lit;
        }
        pairs.push_back({loc, prflx, PairPrio(loc, prflx), PairState::kSucceeded, false, via_turn,
            kNegInf, now, 0});
        idx = pairs.size() - 1;
      }
      if (idx < pairs.size()) {
        pairs[idx].state = PairState::kSucceeded, pairs[idx].last_resp = now;
        if ((!controlling && req->use_candidate()) || !selected_idx)
          SelectPair(idx, now, !controlling && req->use_candidate(), !selected_idx);
      }
    } else if (rt == uint16_t(SM::kBindingErrorResponse)) {
      auto err = remote_params.pwd.empty() ? std::nullopt : StunMessage::Parse(dgram,
          remote_params.pwd);
      if (err && err->error_code().value_or(0) == 487
          && pend_pings.erase(err->transaction_id()) > 0)
        controlling = !controlling, RebuildPairs();
    } else if (rt == uint16_t(SM::kBindingResponse)) {
      for (auto& e : resolved) {
        if (!e.spec.is_turn && !e.spec.use_tls && std::find(e.eps.begin(), e.eps.end(),
            from) != e.eps.end()) {
          auto sr = StunMessage::Parse(dgram);
          if (sr && e.pend_stun.erase(sr->transaction_id()) > 0 && sr->xor_mapped_address()) {
            e.srflx_done = true;
            const auto m = *sr->xor_mapped_address();
            EmitCand(IC::kSrflx, m, LocalBaseEp(m.address().is_v6()), from) ? RebuildPairs()
                : void();
            NotifyGatherProgress();
          }
          return;
        }
      }
      auto resp = remote_params.pwd.empty() ? std::nullopt : StunMessage::Parse(dgram,
          remote_params.pwd);
      const auto it = (resp && resp->has_message_integrity())
          ? pend_pings.find(resp->transaction_id()) : pend_pings.end();
      if (it == pend_pings.end())
        return;
      const size_t idx = it->second.first;
      if (idx >= pairs.size() || pairs[idx].via_turn != via_turn
          || pairs[idx].remote.address != from)
        return;
      const TimeDelta rtt = std::max(TdMs(1), now - it->second.second);
      pend_pings.erase(it);
      srtt_us.store(int64_t(0.8 * srtt_us.load(kMemRlx) + 0.2 * rtt.us()), kMemRel);
      pairs[idx].unacked = 0, pairs[idx].state = PairState::kSucceeded, pairs[idx].last_resp = now;
      if (!selected_idx || !pairs[*selected_idx].nominated
          || pairs[idx].priority > pairs[*selected_idx].priority)
        SelectPair(idx, now, controlling, true);
    }
      return;
    }
    if (!IsAuthorizedPeer(from, via_turn))
      return;
    if (const double dp = rx_drop; dp > 0.0) {
      thread_local uint32_t lcg = 0x13579BDFu;
      lcg = lcg * 1664525u + 1013904223u;
      if (double(lcg & 0x00FFFFFFu) / double(0x01000000u) < dp)
        return;
    }
    obs.load(kMemAcq)->OnIcePacketReceived(dgram, rx_now.IsFinite() ? rx_now : clock->CurrentTime());
  }
  void ArmPipeRx(int idx) {
    auto& pipe = pipes[idx];
    if (!pipe.open()) {
      return;
    }
#ifdef __linux__
    auto flag = safety.flag();
    pipe.sock->async_wait(udp::socket::wait_read, SafeTask(flag, [this, idx, flag](const ErrCode& ec) {
      auto& p = pipes[idx];
      if (ec || !p.open()) {
        return;
      }
      const bool prev0 = std::exchange(pipes[0].batch_tx, true);
      const bool prev1 = std::exchange(pipes[1].batch_tx, true);
      mmsghdr hdrs[UdpPipe::kBatch]{};
      iovec iovs[UdpPipe::kBatch]{};
      sockaddr_storage addrs[UdpPipe::kBatch]{};
      for (size_t i = 0; i < UdpPipe::kBatch; ++i) {
        iovs[i] = {p.rx_buf.data() + i * UdpPipe::kRxSlot, UdpPipe::kRxSlot};
        hdrs[i].msg_hdr.msg_name = &addrs[i];
        hdrs[i].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
        hdrs[i].msg_hdr.msg_iov = &iovs[i];
        hdrs[i].msg_hdr.msg_iovlen = 1;
      }
      for (int round = 0; round < 8 && flag->alive() && p.open(); ++round) {
        int rc = 0;
        do {
          rc = ::recvmmsg(p.sock->native_handle(), hdrs, UdpPipe::kBatch, MSG_DONTWAIT, nullptr);
        } while (rc < 0 && errno == EINTR);
        if (rc <= 0) {
          break;
        }
        const Timestamp batch_now = clock->CurrentTime();
        for (int i = 0; i < rc && flag->alive() && p.open(); ++i) {
          if (hdrs[i].msg_len == 0) {
            continue;
          }
          Ep from;
          if (addrs[i].ss_family == AF_INET) {
            const auto* s4 = reinterpret_cast<const sockaddr_in*>(&addrs[i]);
            ip::address_v4::bytes_type b;
            std::memcpy(b.data(), &s4->sin_addr, 4);
            from = Ep(ip::address_v4(b), ntohs(s4->sin_port));
          } else if (addrs[i].ss_family == AF_INET6) {
            const auto* s6 = reinterpret_cast<const sockaddr_in6*>(&addrs[i]);
            ip::address_v6::bytes_type b;
            std::memcpy(b.data(), &s6->sin6_addr, 16);
            from = Ep(ip::address_v6(b, s6->sin6_scope_id), ntohs(s6->sin6_port));
          }
          OnUdp(MakeArrayView(p.rx_buf.data() + size_t(i) * UdpPipe::kRxSlot, hdrs[i].msg_len),
                from, false, batch_now);
          hdrs[i].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
        }
        if (size_t(rc) < UdpPipe::kBatch) {
          break;
        }
      }
      pipes[0].batch_tx = prev0;
      pipes[1].batch_tx = prev1;
      if (!prev0) {
        pipes[0].FlushTx();
      }
      if (!prev1) {
        pipes[1].FlushTx();
      }
      ArmPipeRx(idx);
    }));
#else
    PumpUdpSocket(pipe.sock.get(), pipe.rx_buf.data(), pipe.rx_buf.size(), &pipe.sender_ep,
                  safety.flag(), [this, idx] { return pipes[idx].open(); },
                  [this](ArrayView<uint8_t> dg, const Ep& ep) { OnUdp(dg, ep, false); });
#endif
  }
  bool BindAndGather(uint16_t pref_port) {
    for (int idx = 0; idx < 2; ++idx) {
      const bool v6 = (idx == 1);
      pipes[idx].port = 0, pipes[idx].sock.reset();
      ErrCode ec;
      auto s = std::make_unique<udp::socket>(net_q->io_context());
      if (s->open(v6 ? udp::v6() : udp::v4(), ec); ec)
        continue;
      v6 ? (void)s->set_option(ip::v6_only(true), ec) : void();
      TuneUdpSocket(*s), ec.clear();
      s->bind(Ep(v6 ? udp::v6() : udp::v4(), (v6 && pipes[0].open()) ? 0 : pref_port), ec);
      if (const uint16_t bp = ec ? 0 : s->local_endpoint(ec).port(); !ec && bp != 0)
        pipes[idx].port = bp, pipes[idx].sock = std::move(s);
    }
    const bool v4_ok = pipes[0].open(), v6_ok = pipes[1].open();
    if (!v4_ok && !v6_ok)
      return false;
    bound_port.store(v4_ok ? pipes[0].port : pipes[1].port, kMemRel);
    local_cands.clear();
    ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) == 0 && ifaddr) {
      uint16_t pref = 65535;
      for (auto* ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || (ifa->ifa_flags & IFF_UP) == 0)
          continue;
        if (ifa->ifa_addr->sa_family == AF_INET && v4_ok) {
          const auto ip4 =
              ntohl(reinterpret_cast<const sockaddr_in*>(ifa->ifa_addr)->sin_addr.s_addr);
          EmitCand(IC::kHost, {ip::address_v4(ip4), pipes[0].port}, {}, {}, pref--);
        } else if (ifa->ifa_addr->sa_family == AF_INET6 && v6_ok) {
          const auto& a6 = reinterpret_cast<const sockaddr_in6*>(ifa->ifa_addr)->sin6_addr;
          if (!IN6_IS_ADDR_LINKLOCAL(&a6) && !IN6_IS_ADDR_UNSPECIFIED(&a6)) {
            ip::address_v6::bytes_type b6{};
            std::memcpy(b6.data(), a6.s6_addr, 16);
            EmitCand(IC::kHost, {ip::address_v6(b6), pipes[1].port}, {}, {}, pref--);
          }
        }
      }
      freeifaddrs(ifaddr);
    }
    if (local_cands.empty())
      EmitCand(IC::kHost, v4_ok ? Ep{ip::address_v4::loopback(), pipes[0].port}
                     : Ep{ip::address_v6::loopback(), pipes[1].port});
    resolver = std::make_unique<udp::resolver>(net_q->io_context());
    resolved.clear();
    for (const auto& srv : servers) {
      auto& ent = resolved.emplace_back();
      ent.spec = srv;
      if (srv.use_tls)
        ent.stun_exhausted = ent.turn_failed = true;
      else if (srv.server_endpoint.port() != 0 && pipes[srv.server_endpoint.address().is_v6() ? 1
          : 0].open())
        ent.eps.push_back(srv.server_endpoint);
      if (ent.eps.empty() && srv.is_turn && !srv.use_tls && !srv.host.empty())
        ResolveServer(resolved.size() - 1);
    }
    for (int idx : {0, 1}) {
      ArmPipeRx(idx);
    }
    NotifyGatherProgress(), ProbeStunServers(), TryStartNextTurn(), RebuildPairs(), OnTick();
    return true;
  }
  void AddRemoteOnNet(const IceCandidate& remote) {
    if (remote.address.port() == 0 || remote_cands.size() >= 64 || std::any_of(remote_cands.begin(),
        remote_cands.end(),
        [&](const auto& c) { return c.address == remote.address && c.type == remote.type; }))
      return;
    remote_cands.push_back(remote);
    (turn && turn->allocated) ? EnsureTurnPeerBound(remote.address) : void();
    RebuildPairs();
    const auto st = state.load(kMemRlx);
    if (st == IS::kNew || st == IS::kFailed)
      SetState(IS::kChecking);
    (!pairs.empty() && !selected_idx) ? SendCheck(0) : void();
  }
};
IceTransportChannel::IceTransportChannel(Clock* clock, TaskQueueBoost* net_q,
    IceTransportObserver* obs, bool controlling) : impl_(std::make_unique<Impl>(clock, net_q, obs,
    controlling)) {}
IceTransportChannel::~IceTransportChannel() {
  auto* p = impl_.get();
  p->net_q->Invoke([p]() {
    p->safety.flag()->SetNotAlive();
    (p->turn && p->turn->allocated) ? p->SendTurnRefresh(p->clock->CurrentTime(), 0) : void();
    p->turn.reset(), p->active_turn_idx.reset();
    p->resolver ? (p->resolver->cancel(), p->resolver.reset()) : void();
    ErrCode ec;
    for (auto& pipe : p->pipes)
      pipe.open() ? (void)pipe.sock->close(ec) : void();
  });
}
void IceTransportChannel::set_observer(IceTransportObserver* o) {
  impl_->obs.store(o ? o : &g_null_ice_obs, kMemRel);
}
void IceTransportChannel::SetSimulatedRxDropRate(double p) {
  impl_->rx_drop = p;
}
uint16_t IceTransportChannel::bound_local_port() const {
  return impl_->bound_port.load(kMemAcq);
}
TimeDelta IceTransportChannel::last_rtt() const {
  return TdUs(impl_->srtt_us.load(kMemAcq));
}
IS IceTransportChannel::state() const {
  return impl_->state.load(kMemAcq);
}
IceParameters IceTransportChannel::local_parameters() const {
  return impl_->net_q->Invoke([p = impl_.get()]() { return p->local_params; });
}
std::vector<IceCandidate> IceTransportChannel::LocalCandidatesSnapshot() const {
  return impl_->net_q->Invoke([p = impl_.get()]() { return p->local_cands; });
}
void IceTransportChannel::SetIceControlling(bool c) {
  impl_->Post(
      [p = impl_.get(), c] { c != std::exchange(p->controlling, c) ? p->RebuildPairs() : void(); });
}
void IceTransportChannel::SetLocalIceParameters(const IceParameters& params) {
  impl_->Post([p = impl_.get(), params]() { p->local_params = params; });
}
void IceTransportChannel::SetRemoteIceParameters(const IceParameters& params) {
  impl_->Post([p = impl_.get(), params]() { p->remote_params = params, p->RebuildPairs(); });
}
void IceTransportChannel::ConfigureServers(const std::vector<TurnServerSpec>& s) {
  impl_->Post([p = impl_.get(), s]() { p->servers = s; });
}
bool IceTransportChannel::StartGatheringAndBind(uint16_t port) {
  return impl_->net_q->Invoke([p = impl_.get(), port]() { return p->BindAndGather(port); });
}
bool IceTransportChannel::WaitForServerReflexiveGathering(TimeDelta max_wait) {
  auto* p = impl_.get();
  std::unique_lock<std::mutex> lk(p->gather_mu);
  return (p->all_settled.load(kMemRlx) || max_wait <= TimeDelta::Zero())
      ? p->all_settled.load(kMemRlx) : p->gather_cv.wait_for(lk,
      std::chrono::microseconds(max_wait.us()), [p] { return p->all_settled.load(kMemRlx); });
}
void IceTransportChannel::AddRemoteCandidate(const IceCandidate& r) {
  impl_->Post([p = impl_.get(), r] { p->AddRemoteOnNet(r); });
}
void IceTransportChannel::AddRemoteCandidateOrHostname(std::string_view candidate_sdp) {
  if (candidate_sdp.empty())
    return;
  if (auto parsed = IceCandidate::FromSdpAttribute(candidate_sdp))
    return AddRemoteCandidate(*parsed);
  IceCandidate tmpl;
  std::string_view host_sv, rest;
  uint16_t port = 0;
  if (!ParseCandHdr(candidate_sdp, &tmpl, &host_sv, &port, &rest) || host_sv.size() <= 6
      || !EqualsIgnoreCase(host_sv.substr(host_sv.size() - 6), ".local"))
    return;
  impl_->Post([p = impl_.get(), tmpl, h = std::string(host_sv), port] {
    if (!p->resolver)
      return;
    p->resolver->async_resolve(h, Ts(port), SafeTask(p->safety.flag(),
        [p, tmpl, port](const ErrCode& ec, udp::resolver::results_type res) {
          if (ec)
            return;
          for (const auto& r : res) {
            const auto a = r.endpoint().address();
            if ((p->pipes[0].open() && a.is_v4()) || (p->pipes[1].open() && a.is_v6()
                && !a.to_v6().is_link_local()))
              p->AddRemoteOnNet({tmpl.foundation, tmpl.protocol, tmpl.component, tmpl.priority,
                  Ep(a, port), tmpl.related_address, tmpl.type});
          }
        }));
  });
}
void IceTransportChannel::RestartIce(const IceParameters& new_local_params) {
  impl_->Post([p = impl_.get(), new_local_params] {
    p->local_params = new_local_params, p->remote_params = {}, p->check_cursor = 0;
    p->remote_cands.clear(), p->pairs.clear(), p->selected_idx.reset(), p->pend_pings.clear();
    if (p->turn)
      for (auto& b : p->turn->peers)
        b.perm_tx_at = b.bind_tx_at = kNegInf;
    for (auto& e : p->resolved)
      (!e.spec.is_turn && !e.spec.use_tls) ? (void)(e.srflx_done = e.stun_exhausted = false,
          e.stun_tx_cnt = 0, e.pend_stun.clear()) : void();
    p->ProbeStunServers(), p->SetState(IS::kChecking);
  });
}
int IceTransportChannel::SendPacket(ByteView packet) {
  auto* p = impl_.get();
  return p->selected_idx ? p->SendToPeer(p->pairs[*p->selected_idx].remote.address,
      p->pairs[*p->selected_idx].via_turn, packet) : -1;
}
void IceTransportChannel::SetTxBatching(bool enable) {
  auto* p = impl_.get();
  for (auto& pipe : p->pipes) {
    pipe.batch_tx = enable;
    if (!enable) {
      pipe.FlushTx();
    }
  }
}

}  // namespace rtc
