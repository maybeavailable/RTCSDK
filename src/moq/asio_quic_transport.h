#ifndef SRC_MOQ_ASIO_QUIC_TRANSPORT_H_
#define SRC_MOQ_ASIO_QUIC_TRANSPORT_H_
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "api/array_view.h"
#include "api/session_backend_interface.h"
#include "moq/quic_congestion_control.h"
#include "rtc_base/task_queue.h"
#include "rtc_base/time_utils.h"

namespace rtc {
namespace quic_detail {
class SessionCore;
}  // namespace quic_detail

inline constexpr uint32_t kQuicVersion1 = 0x00000001u;
inline constexpr size_t kQuicCidLength = 8, kQuicMaxCidLength = 20;
inline constexpr size_t kQuicMaxDatagramSize = 1200, kQuicMinClientInitialSize = 1200;
inline constexpr size_t kQuicAeadTagLength = 16;
struct QuicCid {
  std::array<uint8_t, kQuicMaxCidLength> bytes{};
  uint8_t length = uint8_t(kQuicCidLength);
  QuicCid() = default;
  QuicCid(const uint8_t* src, size_t n) { Assign(src, n); }
  void Assign(const uint8_t* src, size_t n) {
    length = uint8_t(std::min(n, kQuicMaxCidLength));
    bytes.fill(0);
    if (length > 0 && src) {
      std::memcpy(bytes.data(), src, length);
    }
  }
  uint8_t* data() { return bytes.data(); }
  const uint8_t* data() const { return bytes.data(); }
  size_t size() const { return length; }
  bool empty() const { return length == 0; }
  const uint8_t* begin() const { return bytes.data(); }
  const uint8_t* end() const { return bytes.data() + length; }
  operator ArrayView<const uint8_t>() const { return {bytes.data(), length}; }
  bool operator==(const QuicCid& o) const {
    return length == o.length && std::memcmp(bytes.data(), o.bytes.data(), length) == 0;
  }
  bool operator!=(const QuicCid& o) const { return !(*this == o); }
  bool operator<(const QuicCid& o) const {
    return length != o.length ? length < o.length
                              : std::memcmp(bytes.data(), o.bytes.data(), length) < 0;
  }
};
enum class QuicEncryptionLevel : uint8_t { kInitial = 0, kHandshake = 1, kOneRtt = 2 };
struct QuicTrafficKeys {
  std::array<uint8_t, 32> secret{};
  std::array<uint8_t, 16> aead_key{}, hp_key{};
  std::array<uint8_t, 12> aead_iv{};
  bool valid = false;
};
class QuicCryptoUtils {
  using U8View = ArrayView<const uint8_t>;
 public:
  struct UnprotectedPacket {
    QuicEncryptionLevel level = QuicEncryptionLevel::kOneRtt;
    uint8_t unmasked_first_byte = 0;
    QuicCid dcid{}, scid{};
    uint64_t packet_number = 0;
    std::vector<uint8_t> plaintext;
    size_t consumed_datagram_bytes = 0;
  };
  static QuicCid GenerateRandomCid();
  static bool DeriveInitialKeys(U8View cli_dcid, QuicTrafficKeys* cli, QuicTrafficKeys* srv,
                                std::array<uint8_t, 32>* init_sec);
  static bool ProtectPacketInto(const QuicTrafficKeys& k, uint64_t pn, U8View hdr, bool is_long,
                                U8View pt, size_t min_dg, std::vector<uint8_t>* out);
  static std::vector<uint8_t> ProtectPacket(const QuicTrafficKeys& k, uint64_t pn, U8View hdr,
                                            bool is_long, U8View pt, size_t min_dg = 0) {
    std::vector<uint8_t> pkt;
    ProtectPacketInto(k, pn, hdr, is_long, pt, min_dg, &pkt);
    return pkt;
  }
  static std::optional<UnprotectedPacket> UnprotectPacket(U8View dgram, const QuicTrafficKeys& k,
      int64_t max_pn, size_t dcid_len = kQuicCidLength);
};
class QuicAckRangeSet {
 public:
  struct Range {
    uint64_t smallest = 0, largest = 0;
  };
  void RecordReceived(uint64_t pn, bool ack_eliciting);
  bool Contains(uint64_t pn) const {
    auto it = std::lower_bound(ranges_.begin(), ranges_.end(), pn,
                               [](const Range& r, uint64_t v) { return r.largest < v; });
    return it != ranges_.end() && pn >= it->smallest;
  }
  int64_t largest_received() const {
    return ranges_.empty() ? -1 : int64_t(ranges_.back().largest);
  }
  void EncodeAckFrame(uint64_t delay_us, std::vector<uint8_t>* out) const;
  static bool DecodeAckFrame(ArrayView<const uint8_t> d, size_t* off, uint64_t* delay_us,
                             std::vector<Range>* out, uint64_t exp = 3);
 private:
  friend class quic_detail::SessionCore;
  std::vector<Range> ranges_;
  uint64_t min_acceptable_pn_ = 0;
  bool ack_needed_ = false;
};
class QuicStreamReceiveBuffer {
 public:
  static constexpr size_t kMaxOutOfOrderChunks = 1024;
  void ConfigureFlowControlWindow(uint64_t max_d) {
    if (!fc_cfg_) {
      fc_cfg_ = true;
      window_size_ = max_rx_off_ = max_d;
    }
  }
  bool ValidateAndAccountReceive(uint64_t off, size_t len, bool fin, uint64_t* newly_rx,
                                 uint64_t* err);
  void InsertChunk(uint64_t off, ArrayView<const uint8_t> d, bool fin);
  bool ExtractContiguous(std::vector<uint8_t>* out, bool* fin);
  void Reset() {
    MarkStopSending();
    stop_req_ = false;
    reset_ = true;
  }
  bool is_reset() const { return reset_; }
 private:
  friend class quic_detail::SessionCore;
  bool CanDeliverInOrderDirect(uint64_t off) const {
    return !reset_ && !fin_delivered_ && !stop_req_ && contig_off_ == contig_buf_.size() &&
           chunks_.empty() && off == next_deliv_off_;
  }
  bool AdvanceInOrderDirect(size_t len, bool fin, bool* out_fin) {
    next_deliv_off_ += len;
    hi_rx_off_ = std::max(hi_rx_off_, next_deliv_off_);
    if (fin) {
      final_offset_ = next_deliv_off_;
    }
    *out_fin = final_offset_.has_value() && next_deliv_off_ >= *final_offset_;
    fin_delivered_ = fin_delivered_ || *out_fin;
    return len > 0 || *out_fin;
  }
  void MarkStopSending() {
    stop_req_ = true;
    contig_buf_.clear();
    contig_off_ = 0;
    chunks_.clear();
  }
  uint64_t next_deliv_off_ = 0, hi_rx_off_ = 0, max_rx_off_ = 0, window_size_ = 0;
  uint64_t accounted_consumed_offset_ = 0;
  std::optional<uint64_t> final_offset_;
  bool fc_cfg_ = false, fin_delivered_ = false, announced_ = false, reset_ = false,
      stop_req_ = false;
  std::vector<uint8_t> contig_buf_;
  size_t contig_off_ = 0;
  std::map<uint64_t, std::vector<uint8_t>> chunks_;
};
class AsioQuicClientEngine final : public IMoqQuicEngine {
  using U8View = ArrayView<const uint8_t>;
  using CcPtr = std::unique_ptr<IQuicCongestionController>;
  using StrCRef = const std::string&;
 public:
  struct Impl : IMoqQuicEngine {
    virtual void SetVerify(bool v, std::string ca, std::string pin) = 0;
    virtual void SetDrops(double tx, double rx) = 0;
  };
  AsioQuicClientEngine(Clock* clock, TaskQueueBoost* nq, CcPtr initial_cc = nullptr);
  ~AsioQuicClientEngine() override { Close(0); }
  AsioQuicClientEngine(const AsioQuicClientEngine&) = delete;
  AsioQuicClientEngine& operator=(const AsioQuicClientEngine&) = delete;
  void SetObserver(IMoqQuicEngineObserver* o) override { s_->SetObserver(o); }
  int Connect(StrCRef h, uint16_t p, StrCRef a) override { return s_->Connect(h, p, a); }
  void Close(uint64_t e) override { s_->Close(e); }
  uint64_t OpenBidirectionalStream() override { return s_->OpenBidirectionalStream(); }
  uint64_t OpenUnidirectionalStream(uint8_t p, int64_t o) override {
    return s_->OpenUnidirectionalStream(p, o);
  }
  int WriteStream(uint64_t id, U8View d, bool f) override { return s_->WriteStream(id, d, f); }
  void ResetStream(uint64_t id, uint64_t e) override { s_->ResetStream(id, e); }
  void StopSending(uint64_t id, uint64_t e) override { s_->StopSending(id, e); }
  int SendDatagram(U8View d) override { return s_->SendDatagram(d); }
  size_t max_datagram_size() const override { return s_->max_datagram_size(); }
  std::string negotiated_alpn() const override { return s_->negotiated_alpn(); }
  QuicCongestionSnapshot GetCongestionSnapshot() const override {
    return s_->GetCongestionSnapshot();
  }
  int SetCongestionController(CcPtr c) override
      { return s_->SetCongestionController(std::move(c)); }
  void SetTlsVerifyConfig(bool v, std::string ca, std::string pin) {
    s_->SetVerify(v, std::move(ca), std::move(pin));
  }
  void SetSimulatedDropRates(double tx, double rx) { s_->SetDrops(tx, rx); }
 private:
  std::shared_ptr<Impl> s_;
};
class QuicServerSessionHandle {
 public:
  virtual ~QuicServerSessionHandle() = default;
  virtual uint64_t session_id() const = 0;
  virtual std::string negotiated_alpn() const { return {}; }
  virtual uint64_t OpenBidirectionalStream() = 0;
  virtual uint64_t OpenUnidirectionalStream(uint8_t publisher_priority, int64_t send_order) = 0;
  virtual int WriteStream(uint64_t stream_id, ArrayView<const uint8_t> data, bool fin) = 0;
  virtual void ResetStream(uint64_t stream_id, uint64_t app_error_code) = 0;
  virtual void StopSending(uint64_t, uint64_t) {}
  virtual int SendDatagram(ArrayView<const uint8_t>) { return RTC_ERR_PROTOCOL; }
  virtual size_t max_datagram_size() const { return 0; }
  virtual void Close(uint64_t app_error_code) = 0;
  virtual QuicCongestionSnapshot GetCongestionSnapshot() const = 0;
};
class IQuicServerVisitor {
 public:
  virtual ~IQuicServerVisitor() = default;
  virtual void OnServerSessionConnected(std::shared_ptr<QuicServerSessionHandle> session) = 0;
  virtual void OnServerSessionDisconnected(uint64_t session_id, int error_code) = 0;
  virtual void OnServerStreamOpened(uint64_t session_id, uint64_t stream_id, bool is_uni) = 0;
  virtual void OnServerStreamData(uint64_t session_id, uint64_t stream_id,
                                  ArrayView<const uint8_t> data, bool fin) = 0;
  virtual void OnServerStreamReset(uint64_t session_id, uint64_t stream_id, uint64_t app_err) = 0;
  virtual void OnServerStreamStopSending(uint64_t, uint64_t, uint64_t) {}
  virtual void OnServerDatagramReceived(uint64_t, ArrayView<const uint8_t>) {}
};
class AsioQuicServer {
  using CcFac = std::shared_ptr<IQuicCongestionControllerFactory>;
 public:
  struct Impl {
    virtual ~Impl() = default;
    virtual bool Start(uint16_t port, uint16_t* out_port) = 0;
    virtual void Stop() = 0;
    virtual std::array<uint8_t, 32> CertSha() const = 0;
    virtual std::string CertHex() const = 0;
    virtual void SetDrops(double rx, double tx) = 0;
    virtual void SetCcFac(CcFac f) = 0;
  };
  AsioQuicServer(Clock* clock, TaskQueueBoost* nq, IQuicServerVisitor* vis,
                 std::string ip = "0.0.0.0", std::string alpn = "moqt-17");
  AsioQuicServer(Clock* clock, TaskQueueBoost* nq, IQuicServerVisitor* vis, std::string ip,
                 std::vector<std::string> alpns);
  ~AsioQuicServer() { Stop(); }
  AsioQuicServer(const AsioQuicServer&) = delete;
  AsioQuicServer& operator=(const AsioQuicServer&) = delete;
  bool Start(uint16_t port = 0) { return s_->Start(port, &port_); }
  void Stop() { s_->Stop(); }
  uint16_t local_port() const { return port_; }
  std::array<uint8_t, 32> certificate_sha256() const { return s_->CertSha(); }
  std::string certificate_sha256_hex() const { return s_->CertHex(); }
  void SetSimulatedDropRates(double rx, double tx) { s_->SetDrops(rx, tx); }
  void SetCongestionControllerFactory(CcFac f) { s_->SetCcFac(std::move(f)); }
 private:
  std::shared_ptr<Impl> s_;
  uint16_t port_ = 0;
};
}  // namespace rtc

#endif  // SRC_MOQ_ASIO_QUIC_TRANSPORT_H_
