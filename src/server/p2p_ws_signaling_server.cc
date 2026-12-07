#include "server/p2p_ws_signaling_server.h"

#include <deque>
#include <initializer_list>

#include <boost/beast/core.hpp>
#include <boost/beast/websocket.hpp>
#include <openssl/crypto.h>
#include <openssl/sha.h>

#include "p2p/stun_turn_ice.h"
#include "rtc_base/json_utils.h"
#include "rtc_base/logging.h"

namespace rtc {
namespace {

namespace beast = boost::beast;
namespace ws = beast::websocket;
using tcp = boost::asio::ip::tcp;
using ErrCode = boost::system::error_code;
bool TokenEqCt(std::string_view a, std::string_view b) {
  unsigned char d1[SHA256_DIGEST_LENGTH], d2[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const unsigned char*>(a.data()), a.size(), d1);
  SHA256(reinterpret_cast<const unsigned char*>(b.data()), b.size(), d2);
  return ((CRYPTO_memcmp(d1, d2, SHA256_DIGEST_LENGTH) == 0) & (a.size() == b.size())) != 0;
}
std::string MakeJson(std::initializer_list<std::pair<std::string_view, std::string_view>> kv,
    int init = -1) {
  JsonObject o;
  for (const auto& [k, v] : kv)
    o.SetString(k, v);
  init >= 0 ? o.SetUint32("initiator", uint32_t(init)) : void();
  return o.Serialize();
}

}  // namespace

struct P2pWsSignalingServer::Impl {
  struct Conn : std::enable_shared_from_this<Conn> {
    uint64_t id;
    Impl* srv;
    ws::stream<beast::tcp_stream> s;
    beast::flat_buffer rx;
    std::deque<std::string> tx;
    bool writing = false, closing = false, closed = false, left_sent = false;
    std::string room, peer;
    Conn(uint64_t cid, Impl* sv, tcp::socket sock) : id(cid), srv(sv), s(std::move(sock)) {
      s.read_message_max(256 * 1024);
      s.set_option(ws::stream_base::timeout::suggested(beast::role_type::server));
    }
    void ForceClose() {
      if (std::exchange(closed, true))
        return;
      ErrCode ec;
      beast::get_lowest_layer(s).cancel(), (void)beast::get_lowest_layer(s).socket().close(ec);
    }
    void Send(const std::string& text, bool close_after = false) {
      if (closed || closing)
        return;
      if (!close_after && tx.size() >= 256)
        return ForceClose(), srv->q.PostTask(SafeTask(srv->safety.flag(),
            [s = srv, i = id] { s->Drop(i); }));
      closing = close_after, tx.push_back(text), Write();
    }
    void Write() {
      if (closed || writing || tx.empty())
        return;
      writing = true, s.text(true);
      s.async_write(boost::asio::buffer(tx.front()), [p = shared_from_this()](ErrCode ec, size_t) {
        p->writing = false;
        if (p->closed || ec)
          return ec ? p->srv->Drop(p->id) : void();
        p->tx.pop_front();
        !p->tx.empty() ? p->Write() : (p->closing ? p->s.async_close(ws::close_code::policy_error,
            [p](ErrCode) { !p->closed ? p->srv->Drop(p->id) : void(); }) : void());
      });
    }
    void Read() {
      if (closed || closing)
        return;
      s.async_read(rx, [p = shared_from_this()](ErrCode ec, size_t) {
        if (p->closed || p->closing || ec)
          return (!p->closed && !p->closing) ? p->srv->Drop(p->id) : void();
        const bool is_txt = p->s.got_text();
        std::string txt = is_txt ? beast::buffers_to_string(p->rx.data()) : "";
        p->rx.consume(p->rx.size());
        if (!is_txt || !IsValidUtf8(txt))
          return p->s.async_close(is_txt ? ws::close_code::bad_payload
              : ws::close_code::unknown_data,
              [p](ErrCode) { !p->closed ? p->srv->Drop(p->id) : void(); });
        [&] {
    const auto msg = JsonObject::Parse(txt);
    if (!msg)
      return p->srv->Err(p, "invalid_json", false);
    const std::string t = msg->GetString("type");
    if (t == "join") {
      std::string exp;
      {
        std::lock_guard<std::mutex> lk(p->srv->mu);
        exp = p->srv->req_tok;
      }
      if (!exp.empty() && !TokenEqCt(msg->GetString("token", msg->GetString("auth_token")), exp))
        return p->srv->Err(p, "unauthorized", true);
      const std::string rm = msg->GetString("room_id"), pr = msg->GetString("peer_id");
      if (rm.empty() || rm.size() > 256 || pr.empty() || pr.size() > 256)
        return p->srv->Err(p, "bad_request", true);
      if (p->room == rm && p->peer == pr)
        return;
      std::vector<std::shared_ptr<Conn>> peers;
      for (const auto& [oid, o] : p->srv->clients) {
        if (oid == p->id || o->closed || o->closing || o->room != rm || o->peer.empty())
          continue;
        if (o->peer == pr)
          return p->srv->Err(p, "duplicate_peer_id", true);
        peers.push_back(o);
      }
      if (peers.size() >= 2)
        return p->srv->Err(p, "room_full", true);
      if (!p->room.empty())
        p->srv->Bcast(p->room, p->id, "", MakeJson({{"type", "peer_left"}, {"room_id", p->room},
            {"peer_id", p->peer}}));
      p->room = rm, p->peer = pr, p->left_sent = false;
      for (const auto& o : peers) {
        o->Send(MakeJson({{"type", "peer_joined"}, {"peer_id", pr}}, 1));
        p->Send(MakeJson({{"type", "peer_joined"}, {"peer_id", o->peer}}, 0));
      }
      return;
    }
    if (t == "leave")
      return p->srv->Drop(p->id);
    const std::string clm = msg->GetString("peer_id");
    if (const char* err = (p->room.empty() || p->peer.empty()) ? "not_joined" : (t != "offer"
        && t != "answer" && t != "candidate") ? "unsupported_type" : (!clm.empty()
        && clm != p->peer) ? "peer_id_mismatch" : nullptr)
      return p->srv->Err(p, err, false);
    JsonObject st = *msg;
    st.SetString("peer_id", p->peer), st.SetString("room_id", p->room);
    p->srv->Bcast(p->room, p->id, msg->GetString("target_peer_id"), st.Serialize());
        }();
        p->Read();
      });
    }
  };
  std::string bind_ip, req_tok;
  mutable std::mutex mu;
  TaskQueueBoost q{"p2p-ws-sig", TaskQueuePriority::kNormal};
  tcp::acceptor acc{q.io_context()};
  std::atomic<uint16_t> bound_port{0};
  std::atomic<bool> stopped{true};
  uint64_t next_id = 1;
  std::map<uint64_t, std::shared_ptr<Conn>> clients;
  ScopedTaskSafety safety{PendingTaskSafetyFlag::CreateDetached()};
  explicit Impl(std::string ip) : bind_ip(std::move(ip)) {}
  void Err(const std::shared_ptr<Conn>& c, std::string_view code, bool kick) {
    c->Send(MakeJson({{"type", "error"}, {"code", code}, {"message", code}}), kick);
    kick ? q.PostDelayedTask(SafeTask(safety.flag(), [this, i = c->id] { Drop(i); }), TdMs(1000))
        : void();
  }
  void Bcast(std::string_view rm, uint64_t excl, std::string_view dst, const std::string& w) {
    for (const auto& [cid, o] : clients)
      (cid != excl && !o->closed && !o->closing && o->room == rm && !o->peer.empty()
          && (dst.empty() || o->peer == dst)) ? o->Send(w) : void();
  }
  void Accept() {
    acc.async_accept(SafeTask(safety.flag(), [this](ErrCode ec, tcp::socket sock) {
      if (ec)
        return;
      if (clients.size() >= 4096)
        sock.close(ec);
      else {
        const uint64_t cid = next_id++;
        auto c = clients.emplace(cid, std::make_shared<Conn>(cid, this,
            std::move(sock))).first->second;
        c->s.async_accept(
            [c](ErrCode e) { !c->closed ? (e ? c->srv->Drop(c->id) : c->Read()) : void(); });
      }
      Accept();
    }));
  }
  void Drop(uint64_t cid) {
    const auto it = clients.find(cid);
    if (it == clients.end())
      return;
    auto c = it->second;
    const bool notify = !std::exchange(c->left_sent, true) && !c->room.empty() && !c->peer.empty();
    const std::string rm = c->room, pr = c->peer;
    clients.erase(it), c->ForceClose();
    if (notify)
      Bcast(rm, cid, "", MakeJson({{"type", "peer_left"}, {"room_id", rm}, {"peer_id", pr}}));
  }
};
P2pWsSignalingServer::P2pWsSignalingServer(std::string ip)
    : impl_(std::make_unique<Impl>(std::move(ip))) {}
P2pWsSignalingServer::~P2pWsSignalingServer() {
  Stop();
}
uint16_t P2pWsSignalingServer::port() const {
  return impl_->bound_port.load(kMemAcq);
}
void P2pWsSignalingServer::SetRequiredAuthToken(std::string tok) {
  std::lock_guard<std::mutex> lk(impl_->mu);
  impl_->req_tok = std::move(tok);
}
bool P2pWsSignalingServer::Start(uint16_t tcp_port) {
  auto* p = impl_.get();
  bool ok = false;
  p->q.Invoke([p, tcp_port, &ok] {
    ErrCode ec;
    const tcp::endpoint ep(boost::asio::ip::make_address(p->bind_ip, ec), tcp_port);
    (!ec && (p->acc.open(ep.protocol(), ec), !ec)
        && (p->acc.set_option(boost::asio::socket_base::reuse_address(true), ec), !ec)
        && (p->acc.bind(ep, ec), !ec))
        ? (void)p->acc.listen(boost::asio::socket_base::max_listen_connections, ec) : void();
    const uint16_t prt = ec ? 0 : p->acc.local_endpoint(ec).port();
    if ((ok = (!ec && prt != 0)))
      p->bound_port.store(prt, kMemRel), p->stopped.store(false, kMemRel), p->Accept();
    else
      p->acc.close(ec);
  });
  if (ok)
    RTC_LOG(kInfo) << "P2pWsSignalingServer listening on ws://" << p->bind_ip << ":" << port();
  return ok;
}
void P2pWsSignalingServer::Stop() {
  auto* p = impl_.get();
  if (p->stopped.exchange(true, kMemAcqRel))
    return;
  p->bound_port.store(0, kMemRel);
  p->q.Invoke([p] {
    p->safety.flag()->SetNotAlive();
    for (auto& [_, c] : p->clients)
      c->ForceClose();
    ErrCode ec;
    p->acc.close(ec), p->clients.clear();
  });
  p->q.Shutdown();
}

}  // namespace rtc
