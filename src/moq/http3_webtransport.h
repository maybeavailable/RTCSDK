#ifndef SRC_MOQ_HTTP3_WEBTRANSPORT_H_
#define SRC_MOQ_HTTP3_WEBTRANSPORT_H_
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "api/array_view.h"
#include "api/session_backend_interface.h"
#include "moq/asio_quic_transport.h"

namespace rtc {

inline constexpr uint64_t kH3FrameData = 0x00, kH3FrameHeaders = 0x01, kH3FrameSettings = 0x04;
inline constexpr uint64_t kWtCapsuleCloseSession = 0x2843ULL;
inline constexpr uint64_t kWtVirtualSessionBit = uint64_t{1} << 62;
inline constexpr bool IsWtVirtualSessionId(uint64_t session_id) noexcept {
  return (session_id & kWtVirtualSessionBit) != 0;
}
inline uint64_t WebTransportCodeToHttp3Code(uint32_t app_code) {
  const uint64_t n = app_code;
  return 0x52E4A40FA8DBULL + n + (n / 0x1EULL);
}
inline std::optional<uint32_t> Http3CodeToWebTransportCode(uint64_t http3_code) {
  constexpr uint64_t kFirst = 0x52E4A40FA8DBULL, kLast = 0x52E5AC983162ULL;
  if (http3_code < kFirst || http3_code > kLast || (http3_code - 0x21ULL) % 0x1FULL == 0) {
    return std::nullopt;
  }
  const uint64_t sh = http3_code - kFirst;
  return uint32_t(sh - (sh / 0x1FULL));
}
std::string FormatWtAvailableProtocols(const std::vector<std::string>& protos);
std::vector<std::string> ParseWtAvailableProtocols(std::string_view field_val);
struct HttpHeaderField {
  std::string name, value;
};
struct Http3Request {
  std::string method = "GET", scheme = "https", authority, path = "/", protocol;
  std::vector<HttpHeaderField> headers;
  std::vector<uint8_t> body;
};
struct Http3Response {
  int status = 200;
  std::vector<HttpHeaderField> headers;
  std::vector<uint8_t> body;
};
class QpackCodec {
 public:
  static std::vector<uint8_t> HuffmanEncode(std::string_view plain);
  static bool HuffmanDecode(ArrayView<const uint8_t> encoded, std::string* out_plain);
  static std::vector<uint8_t> EncodeFieldSection(const std::vector<HttpHeaderField>& headers,
                                                 bool use_huffman = true);
  static bool DecodeFieldSection(ArrayView<const uint8_t> data, std::vector<HttpHeaderField>*
      out_headers, size_t max_field_section_size = 65536);
};
struct Http3Frame {
  uint64_t type = 0;
  std::vector<uint8_t> payload;
  static void Append(uint64_t type, ArrayView<const uint8_t> payload, std::vector<uint8_t>* out);
  static std::optional<Http3Frame> Decode(ArrayView<const uint8_t> data, size_t* consumed);
};
struct Http3Settings {
  uint64_t qpack_max_table_capacity = 0, max_field_section_size = 65536, qpack_blocked_streams = 0;
  bool enable_connect_protocol = true, h3_datagram = true;
  uint64_t wt_max_sessions = 16, wt_initial_max_data = 16 * 1024 * 1024;
  uint64_t wt_initial_max_streams_uni = 16384, wt_initial_max_streams_bidi = 1024;
  std::vector<uint8_t> EncodeFrame() const;
  static std::optional<Http3Settings> DecodePayload(ArrayView<const uint8_t> payload);
};
struct WebTransportCapsule {
  uint64_t type = 0;
  std::vector<uint8_t> value;
  static std::vector<uint8_t> Encode(uint64_t type, ArrayView<const uint8_t> value) {
    std::vector<uint8_t> out;
    Http3Frame::Append(type, value, &out);
    return out;
  }
  static std::optional<WebTransportCapsule> Decode(ArrayView<const uint8_t> data,
                                                   size_t* consumed) {
    auto f = Http3Frame::Decode(data, consumed);
    return f ? std::optional<WebTransportCapsule>({f->type, std::move(f->payload)}) : std::nullopt;
  }
  static std::vector<uint8_t> EncodeCloseSession(uint32_t app_error_code, std::string_view msg);
  static bool DecodeCloseSession(ArrayView<const uint8_t> value, uint32_t* out_error_code,
                                 std::string* out_error_msg);
};
class WebTransportClientEngine final : public IMoqQuicEngine {
 public:
  using Http3ResponseCallback = std::function<void(const Http3Response&)>;
  struct Impl {
    virtual ~Impl() = default;
    virtual std::string NegProto() const = 0;
    virtual int SendH3Req(const Http3Request& r, Http3ResponseCallback cb) = 0;
    virtual void SetObs(IMoqQuicEngineObserver* o) = 0;
    virtual int Connect(const std::string& h, uint16_t p) = 0;
    virtual void Close(uint64_t c) = 0;
    virtual uint64_t OpenWt(bool uni, uint8_t p, int64_t o) = 0;
    virtual int SendDg(ArrayView<const uint8_t> d) = 0;
    virtual size_t MaxDg() const = 0;
  };
  explicit WebTransportClientEngine(std::shared_ptr<IMoqQuicEngine> inner_quic);
  WebTransportClientEngine(std::shared_ptr<IMoqQuicEngine> inner_quic, std::string authority,
                           std::string path = "/moq",
                           std::vector<std::string> available_protocols = {"moqt-17"});
  ~WebTransportClientEngine() override = default;
  std::string negotiated_wt_protocol() const { return s_->NegProto(); }
  int SendHttp3Request(const Http3Request& r, Http3ResponseCallback cb) {
    return s_->SendH3Req(r, std::move(cb));
  }
  void SetObserver(IMoqQuicEngineObserver* o) override { s_->SetObs(o); }
  int Connect(const std::string& h, uint16_t p, const std::string&) override {
    return s_->Connect(h, p);
  }
  void Close(uint64_t c) override { s_->Close(c); }
  uint64_t OpenBidirectionalStream() override { return s_->OpenWt(false, 0, 0); }
  uint64_t OpenUnidirectionalStream(uint8_t p,
      int64_t o) override { return s_->OpenWt(true, p, o); }
  int WriteStream(uint64_t id, ArrayView<const uint8_t> d, bool f) override {
    return q_ ? q_->WriteStream(id, d, f) : RTC_ERR_NOT_INITIALIZED;
  }
  void ResetStream(uint64_t id, uint64_t e) override {
    if (q_) {
      q_->ResetStream(id, WebTransportCodeToHttp3Code(uint32_t(e)));
    }
  }
  void StopSending(uint64_t id, uint64_t e) override {
    if (q_) {
      q_->StopSending(id, WebTransportCodeToHttp3Code(uint32_t(e)));
    }
  }
  int SendDatagram(ArrayView<const uint8_t> d) override { return s_->SendDg(d); }
  size_t max_datagram_size() const override { return s_->MaxDg(); }
  std::string negotiated_alpn() const override { return q_ ? q_->negotiated_alpn() : "h3"; }
  bool is_webtransport() const override { return true; }
  QuicCongestionSnapshot GetCongestionSnapshot() const override {
    return q_ ? q_->GetCongestionSnapshot() : QuicCongestionSnapshot{};
  }
  int SetCongestionController(std::unique_ptr<IQuicCongestionController> c) override {
    return q_ ? q_->SetCongestionController(std::move(c)) : RTC_ERR_NOT_INITIALIZED;
  }
 private:
  std::shared_ptr<IMoqQuicEngine> q_;
  std::unique_ptr<Impl> s_;
};
class Http3ServerConnection final {
 public:
  using Http3RequestHandler = std::function<Http3Response(const Http3Request& request)>;
  struct Impl {
    virtual ~Impl() = default;
    virtual void Start() = 0;
    virtual void OnDisc(int err) = 0;
    virtual void OnOpen(uint64_t sid, bool uni) = 0;
    virtual void OnData(uint64_t sid, ArrayView<const uint8_t> d, bool fin) = 0;
    virtual void OnReset(uint64_t sid, uint64_t err) = 0;
    virtual void OnStop(uint64_t sid, uint64_t err) = 0;
    virtual void OnDgram(ArrayView<const uint8_t> d) = 0;
  };
  Http3ServerConnection(std::shared_ptr<QuicServerSessionHandle> raw_quic, IQuicServerVisitor*
      wt_visitor, std::vector<std::string> supported_wt_protocols, Http3RequestHandler
      http_handler, uint64_t virtual_session_id_base = 0, TaskQueueBoost* network_queue =
      nullptr);
  ~Http3ServerConnection() = default;
  void Start() { s_->Start(); }
  void OnQuicDisconnected(int e) { s_->OnDisc(e); }
  void OnQuicStreamOpened(uint64_t id, bool u) { s_->OnOpen(id, u); }
  void OnQuicStreamData(uint64_t id, ArrayView<const uint8_t> d, bool f) { s_->OnData(id, d, f); }
  void OnQuicStreamReset(uint64_t id, uint64_t e) { s_->OnReset(id, e); }
  void OnQuicStreamStopSending(uint64_t id, uint64_t e) { s_->OnStop(id, e); }
  void OnQuicDatagramReceived(ArrayView<const uint8_t> d) { s_->OnDgram(d); }
 private:
  std::shared_ptr<Impl> s_;
};
class AsioHttp3WebTransportServer final : public IQuicServerVisitor {
 public:
  AsioHttp3WebTransportServer(Clock* clock, TaskQueueBoost* net_q, IQuicServerVisitor* wt_vis,
                              std::string ip = "0.0.0.0",
                              std::vector<std::string> protos = {"moqt-17"},
                              Http3ServerConnection::Http3RequestHandler cb = {})
      : net_q_(net_q), wt_vis_(wt_vis), protos_(std::move(protos)), cb_(std::move(cb)),
        srv_(clock, net_q, this, std::move(ip), std::vector<std::string>{"h3"}) {}
  ~AsioHttp3WebTransportServer() override { Stop(); }
  bool Start(uint16_t port = 0) { return srv_.Start(port); }
  void Stop() {
    srv_.Stop();
    if (net_q_ && !net_q_->IsStopped() && !net_q_->IsCurrent()) {
      net_q_->Invoke([this]() { conns_.clear(); });
    } else {
      conns_.clear();
    }
  }
  uint16_t local_port() const { return srv_.local_port(); }
  std::array<uint8_t, 32> certificate_sha256() const { return srv_.certificate_sha256(); }
  std::string certificate_sha256_hex() const { return srv_.certificate_sha256_hex(); }
  void OnServerSessionConnected(std::shared_ptr<QuicServerSessionHandle> s) override {
    auto c = std::make_shared<Http3ServerConnection>(s, wt_vis_, protos_, cb_, 0, net_q_);
    conns_[s->session_id()] = c;
    c->Start();
  }
  void OnServerSessionDisconnected(uint64_t sid, int err) override {
    if (auto it = conns_.find(sid); it != conns_.end()) {
      it->second->OnQuicDisconnected(err);
      conns_.erase(it);
    }
  }
  void OnServerStreamOpened(uint64_t sid, uint64_t id, bool u) override {
    WithConn(sid, [&](auto& c) { c.OnQuicStreamOpened(id, u); });
  }
  void OnServerStreamData(uint64_t sid, uint64_t id, ArrayView<const uint8_t> d, bool f) override {
    WithConn(sid, [&](auto& c) { c.OnQuicStreamData(id, d, f); });
  }
  void OnServerStreamReset(uint64_t sid, uint64_t id, uint64_t e) override {
    WithConn(sid, [&](auto& c) { c.OnQuicStreamReset(id, e); });
  }
  void OnServerStreamStopSending(uint64_t sid, uint64_t id, uint64_t e) override {
    WithConn(sid, [&](auto& c) { c.OnQuicStreamStopSending(id, e); });
  }
  void OnServerDatagramReceived(uint64_t sid, ArrayView<const uint8_t> d) override {
    WithConn(sid, [&](auto& c) { c.OnQuicDatagramReceived(d); });
  }
 private:
  template <typename Fn> void WithConn(uint64_t sid, Fn&& fn) {
    if (auto it = conns_.find(sid); it != conns_.end()) {
      fn(*it->second);
    }
  }
  TaskQueueBoost* const net_q_;
  IQuicServerVisitor* const wt_vis_;
  std::vector<std::string> protos_;
  Http3ServerConnection::Http3RequestHandler cb_;
  AsioQuicServer srv_;
  std::map<uint64_t, std::shared_ptr<Http3ServerConnection>> conns_;
};

}  // namespace rtc

#endif  // SRC_MOQ_HTTP3_WEBTRANSPORT_H_
