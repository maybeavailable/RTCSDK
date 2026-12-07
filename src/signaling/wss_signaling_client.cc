#include "signaling/wss_signaling_client.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <deque>

#include <boost/asio/steady_timer.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/ssl.hpp>
#include <boost/beast/websocket.hpp>
#include <openssl/evp.h>
#include <openssl/x509v3.h>

#include "rtc_base/json_utils.h"
#include "rtc_base/logging.h"
#include "rtc_base/task_queue.h"

namespace rtc {
namespace {

namespace beast = boost::beast;
namespace ssl = boost::asio::ssl;
namespace ws = beast::websocket;
using tcp = boost::asio::ip::tcp;
using ErrCode = beast::error_code;
struct ParsedUrl {
  bool tls = false;
  std::string host, port, host_hdr, target = "/";
};
bool ParseWsUrl(std::string_view url, ParsedUrl* u) {
  url = TrimAscii(url);
  const uint16_t def_p = StartsWithIgnoreCase(url, "wss://") ? 443 : (StartsWithIgnoreCase(url,
      "ws://") ? 80 : 0);
  if (!u || def_p == 0 || std::any_of(url.begin(), url.end(),
      [](unsigned char c) { return c <= 0x20 || c == 0x7F; }))
    return false;
  u->tls = (def_p == 443);
  const size_t pos = u->tls ? 6 : 5, dl = url.find_first_of("/?#", pos);
  const auto auth = dl == std::string_view::npos ? url.substr(pos) : url.substr(pos, dl - pos);
  uint16_t pnum = def_p;
  if (auth.empty() || auth.find_first_of("@\\") != std::string_view::npos
      || !ParseAuthorityHostPort(auth, def_p, &u->host, &pnum) || std::any_of(u->host.begin(),
      u->host.end(), [](unsigned char c) {
        return c <= 32 || c >= 127
            || std::string_view("@/\\?#[]").find(char(c)) != std::string_view::npos;
      }))
    return false;
  auto rest = dl == std::string_view::npos ? std::string_view{} : url.substr(dl);
  rest = rest.substr(0, rest.find('#'));
  u->target = rest.empty() ? "/" : (rest[0] == '/' ? std::string(rest) : "/" + std::string(rest));
  const bool v6 = (auth.front() == '[');
  boost::system::error_code ec;
  if (v6 && (u->host.find('%') == 0 || u->host.find('%') + 1 == u->host.size()
      || (boost::asio::ip::make_address_v6(u->host.substr(0, u->host.find('%')), ec), ec)))
    return false;
  u->port = std::to_string(pnum);
  const std::string bh = v6 ? ("[" + u->host + "]") : u->host;
  u->host_hdr = (pnum == def_p) ? bh : (bh + ":" + u->port);
  return true;
}

}  // namespace

struct BoostBeastSignalingClient::Session : std::enable_shared_from_this<Session> {
  BoostBeastSignalingClient* owner;
  Config cfg;
  ParsedUrl url;
  std::string pin_hex;
  bool verify_chain = false, connected = false, writing = false, closed = false;
  tcp::resolver resolver;
  boost::asio::steady_timer timer;
  ssl::context ssl_ctx{ssl::context::tls_client};
  std::unique_ptr<ws::stream<beast::tcp_stream>> ws_plain;
  std::unique_ptr<ws::stream<beast::ssl_stream<beast::tcp_stream>>> ws_tls;
  beast::flat_buffer rx_buf;
  std::deque<std::string> tx_q;
  Session(BoostBeastSignalingClient* o, Config c) : owner(o), cfg(std::move(c)),
      resolver(o->q_->io_context()), timer(o->q_->io_context()) {}
  template <typename Fn>
  void WithWs(Fn&& fn) {
    if (url.tls && ws_tls)
      fn(*ws_tls);
    else if (!url.tls && ws_plain)
      fn(*ws_plain);
  }
  bool Alive() const { return !closed && owner->safety_.flag()->alive(); }
  void Cancel() {
    if (std::exchange(closed, true))
      return;
    connected = false, timer.cancel(), resolver.cancel();
    WithWs([](auto& s) {
      ErrCode ec;
      beast::get_lowest_layer(s).cancel(), (void)beast::get_lowest_layer(s).socket().close(ec);
    });
  }
  void Fail(int code, std::string_view where) {
    if (closed)
      return;
    Cancel();
    if (owner->sess_.get() == this)
      owner->sess_.reset();
    RTC_LOG(kWarning) << "Signaling WS closed (" << where << ", code=" << code << ")";
    cfg.on_closed ? cfg.on_closed(code, std::string(where)) : void();
  }
  void Start() {
    for (unsigned char c : cfg.pinned_cert_sha256)
      (c != ':' && c != ' ' && c != '\t') ? pin_hex.push_back(std::isxdigit(c)
          ? char(std::toupper(c)) : '?') : void();
    if (!ParseWsUrl(cfg.url, &url) || (!cfg.pinned_cert_sha256.empty() && (pin_hex.size() != 64
        || pin_hex.find('?') != std::string::npos)))
      return Fail(-1, "Invalid ws/wss URL or pin");
    verify_chain = cfg.verify_peer && (pin_hex.empty() || !cfg.ca_cert_path.empty());
    if (url.tls) {
      boost::system::error_code ec;
      ssl_ctx.set_options(ssl::context::default_workarounds | ssl::context::no_sslv2
          | ssl::context::no_sslv3 | ssl::context::no_tlsv1 | ssl::context::no_tlsv1_1, ec);
      if (!ec && verify_chain) {
        cfg.ca_cert_path.empty() ? (void)ssl_ctx.set_default_verify_paths(ec)
            : (void)ssl_ctx.load_verify_file(cfg.ca_cert_path, ec);
        if (!ec)
          ssl_ctx.set_verify_mode(ssl::verify_peer, ec);
      } else if (!ec && !pin_hex.empty()) {
        ssl_ctx.set_verify_mode(ssl::verify_peer, ec);
        if (!ec)
          SSL_CTX_set_verify(ssl_ctx.native_handle(), SSL_VERIFY_PEER
              | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, [](int, X509_STORE_CTX*) { return 1; });
      } else if (!ec)
        ssl_ctx.set_verify_mode(ssl::verify_none, ec);
      if (ec)
        return Fail(ec.value(), "TLS setup failed");
    }
    auto self = shared_from_this();
    timer.expires_after(std::chrono::seconds(10));
    timer.async_wait([self](ErrCode ec) {
      (!ec && self->Alive()) ? self->Fail(boost::asio::error::timed_out, "DNS timed out") : void();
    });
    resolver.async_resolve(url.host, url.port, [self](ErrCode ec, tcp::resolver::results_type res) {
      if (!self->Alive())
        return;
      self->timer.cancel();
      if (ec)
        return self->Fail(ec.value(), "DNS failed");
      if (self->url.tls) {
        self->ws_tls = std::make_unique<ws::stream<beast::ssl_stream<beast::tcp_stream>>>(
            self->owner->q_->io_context(), self->ssl_ctx);
        SSL* s = self->ws_tls->next_layer().native_handle();
        const std::string h = self->url.host.substr(0, self->url.host.find('%'));
        boost::system::error_code iec;
        boost::asio::ip::make_address(h, iec);
        if (!s || (iec && SSL_set_tlsext_host_name(s, h.c_str()) != 1) || (self->verify_chain
            && (iec ? (SSL_set_hostflags(s, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS), SSL_set1_host(s,
            h.c_str()) != 1) : (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(s), h.c_str()) != 1))))
          return self->Fail(-2, "TLS host setup failed");
      } else
        self->ws_plain =
            std::make_unique<ws::stream<beast::tcp_stream>>(self->owner->q_->io_context());
      self->WithWs([&](auto& s) {
        s.read_message_max(256 * 1024);
        beast::get_lowest_layer(s).expires_after(std::chrono::seconds(10));
        beast::get_lowest_layer(s).async_connect(res, [self](ErrCode ec2, const tcp::endpoint&) {
          if (!self->Alive() || ec2)
            return self->Alive() ? self->Fail(ec2.value(), "TCP failed") : void();
          if (!self->url.tls)
            return self->StartWs();
          beast::get_lowest_layer(*self->ws_tls).expires_after(std::chrono::seconds(10));
          self->ws_tls->next_layer().async_handshake(ssl::stream_base::client, [self](ErrCode ec3) {
            if (!self->Alive() || ec3)
              return self->Alive() ? self->Fail(ec3.value(), "TLS handshake failed") : void();
            if (!self->pin_hex.empty()) {
              X509* cert = SSL_get1_peer_certificate(self->ws_tls->next_layer().native_handle());
              unsigned char md[EVP_MAX_MD_SIZE];
              unsigned int len = 0;
              const std::string act = (cert && X509_digest(cert, EVP_sha256(), md, &len) == 1
                  && len == 32) ? FormatHexBytes(md, len, true) : std::string{};
              X509_free(cert);
              if (act != self->pin_hex)
                return self->Fail(-3, "TLS pin mismatch");
            }
            self->StartWs();
          });
        });
      });
    });
  }
  void StartWs() {
    auto self = shared_from_this();
    WithWs([&](auto& s) {
      beast::get_lowest_layer(s).expires_never();
      auto t = ws::stream_base::timeout::suggested(beast::role_type::client);
      t.idle_timeout = std::chrono::seconds(60), t.keep_alive_pings = true, s.set_option(t);
      s.async_handshake(url.host_hdr, url.target, [self](ErrCode ec) {
        if (!self->Alive() || ec)
          return self->Alive() ? self->Fail(ec.value(), "WS handshake failed") : void();
        self->connected = true;
        self->cfg.on_connected ? self->cfg.on_connected() : void();
        self->Flush(), self->Read();
      });
    });
  }
  void Flush() {
    if (closed || !connected || writing || tx_q.empty())
      return;
    writing = true;
    auto self = shared_from_this();
    WithWs([&](auto& s) {
      s.text(true);
      s.async_write(boost::asio::buffer(tx_q.front()), [self](ErrCode ec, size_t) {
        if (!self->Alive())
          return;
        self->writing = false;
        ec ? self->Fail(ec.value(), "WS write error") : (self->tx_q.pop_front(), self->Flush());
      });
    });
  }
  void Read() {
    if (closed || !connected)
      return;
    auto self = shared_from_this();
    WithWs([&](auto& s) {
      s.async_read(rx_buf, [self, &s](ErrCode ec, size_t) {
        if (!self->Alive() || ec)
          return self->Alive() ? self->Fail(ec.value(), "WS closed") : void();
        const bool is_txt = s.got_text();
        std::string msg = is_txt ? beast::buffers_to_string(self->rx_buf.data()) : "";
        self->rx_buf.consume(self->rx_buf.size());
        if (!is_txt || !IsValidUtf8(msg))
          return self->Fail(is_txt ? 1007 : 1003, "WS invalid payload");
        self->cfg.on_message ? self->cfg.on_message(msg) : void();
        self->Read();
      });
    });
  }
};
void BoostBeastSignalingClient::Connect(Config config) {
  q_->PostTask(SafeTask(safety_.flag(), [this, c = std::move(config)]() mutable {
    sess_ ? sess_->Cancel() : void();
    sess_ = std::make_shared<Session>(this, std::move(c)), sess_->Start();
  }));
}
void BoostBeastSignalingClient::SendText(const std::string& payload) {
  if (payload.size() > 256 * 1024)
    return;
  q_->PostTask(SafeTask(safety_.flag(), [this, payload] {
    if (sess_ && !sess_->closed && sess_->tx_q.size() < 256)
      sess_->tx_q.push_back(payload), sess_->Flush();
  }));
}
void BoostBeastSignalingClient::Close() {
  q_->Invoke([this] {
    sess_ ? sess_->Cancel() : void();
    sess_.reset(), safety_.Reset(PendingTaskSafetyFlag::CreateDetached());
  });
}

}  // namespace rtc
