#ifndef SRC_P2P_STUN_TURN_ICE_H_
#define SRC_P2P_STUN_TURN_ICE_H_

#include <array>
#include <atomic>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <boost/asio/ip/udp.hpp>

#include "api/array_view.h"
#include "api/units.h"
#include "modules/rtp_rtcp/byte_io.h"
#include "rtc_base/pending_task_safety_flag.h"
#include "rtc_base/task_queue.h"
#include "rtc_base/time_utils.h"

namespace rtc {

using ByteView = ArrayView<const uint8_t>;
constexpr auto Rd16 = ReadBigEndian16;
constexpr auto Rd32 = ReadBigEndian32;
constexpr auto Rd64 = ReadBigEndian64;
constexpr auto Wr16 = WriteBigEndian16;
constexpr auto Wr32 = WriteBigEndian32;
constexpr auto Wr64 = WriteBigEndian64;
constexpr uint32_t kStunMagicCookie = 0x2112A442u;
constexpr Timestamp kNegInf = Timestamp::MinusInfinity(), kPosInf = Timestamp::PlusInfinity();
constexpr auto kMemAcq = std::memory_order_acquire, kMemRel = std::memory_order_release;
constexpr auto kMemAcqRel = std::memory_order_acq_rel, kMemRlx = std::memory_order_relaxed;
constexpr auto SubClamp = [](size_t* a, size_t d) { *a -= *a < d ? *a : d; };
constexpr auto TdMs = [](int64_t v) { return TimeDelta::Millis(v); };
constexpr auto TdUs = [](int64_t v) { return TimeDelta::Micros(v); };
constexpr auto TdSec = [](int64_t v) { return TimeDelta::Seconds(v); };
constexpr auto Ts = [](auto v) { return std::to_string(v); };
constexpr auto OrStr = [](std::string_view s, std::string_view d) {
  return std::string(s.empty() ? d : s);
};
template <typename T>
struct Relaxed {
  std::atomic<T> v;
  constexpr Relaxed(T init = {}) : v(init) {}
  operator T() const { return v.load(kMemRlx); }
  T operator=(T x) { return v.store(x, kMemRlx), x; }
  T fetch_add(T d = 1) { return v.fetch_add(d, kMemRlx); }
};
bool ConsumePrefix(std::string_view* sv, std::string_view prefix);
std::string_view NextWsToken(std::string_view* sv);
uint32_t RandNonZero32();
std::string RandomToken(size_t len);
void TuneUdpSocket(boost::asio::ip::udp::socket& sock);
template <typename AliveFn, typename PktFn>
void PumpUdpSocket(boost::asio::ip::udp::socket* s, uint8_t* buf, size_t cap,
    boost::asio::ip::udp::endpoint* ep, PendingTaskSafetyFlag::Ptr flag, AliveFn al, PktFn fn) {
  if (!al() || !s || !s->is_open())
    return;
  s->async_receive_from(boost::asio::buffer(buf, cap), *ep, SafeTask(flag,
      [=](const boost::system::error_code& ec, size_t n) {
        if (!al())
          return;
        for (int i = 0; !ec && n > 0 && i < 65 && al() && s->is_open(); ++i) {
          fn(MakeArrayView(buf, n), *ep);
          boost::system::error_code rec;
          n = s->receive_from(boost::asio::buffer(buf, cap), *ep, 0, rec);
          if (rec)
            break;
        }
        PumpUdpSocket(s, buf, cap, ep, flag, al, fn);
      }));
}
enum class StunMessageType : uint16_t {
  kBindingRequest = 0x0001,
  kBindingResponse = 0x0101,
  kBindingErrorResponse = 0x0111,
  kAllocateRequest = 0x0003,
  kAllocateResponse = 0x0103,
  kAllocateErrorResponse = 0x0113,
  kRefreshRequest = 0x0004,
  kRefreshResponse = 0x0104,
  kRefreshErrorResponse = 0x0114,
  kSendIndication = 0x0016,
  kDataIndication = 0x0017,
  kCreatePermissionRequest = 0x0008,
  kCreatePermissionResponse = 0x0108,
  kCreatePermissionErrorResponse = 0x0118,
  kChannelBindRequest = 0x0009,
  kChannelBindResponse = 0x0109,
  kChannelBindErrorResponse = 0x0119,
};

namespace stun_attr_type {
constexpr uint16_t kUsername = 0x0006, kMessageIntegrity = 0x0008, kErrorCode = 0x0009;
constexpr uint16_t kChannelNumber = 0x000C, kLifetime = 0x000D, kXorPeerAddress = 0x0012;
constexpr uint16_t kData = 0x0013, kRealm = 0x0014, kNonce = 0x0015, kXorRelayedAddress = 0x0016;
constexpr uint16_t kRequestedTransport = 0x0019, kXorMappedAddress = 0x0020, kPriority = 0x0024;
constexpr uint16_t kUseCandidate = 0x0025, kSoftware = 0x8022, kFingerprint = 0x8028;
constexpr uint16_t kIceControlled = 0x8029, kIceControlling = 0x802A;
}  // namespace stun_attr_type

using StunTransactionId = std::array<uint8_t, 12>;
class StunMessage {
 public:
  using Endpoint = boost::asio::ip::udp::endpoint;
  using Bytes = ArrayView<const uint8_t>;
  StunMessage() = default;
  explicit StunMessage(StunMessageType type) : type_(type), tx_id_(GenerateTransactionId()) {}
  StunMessage(StunMessageType type, const StunTransactionId& tx) : type_(type), tx_id_(tx) {}
  static bool IsStunPacket(Bytes packet);
  static StunTransactionId GenerateTransactionId();
  StunMessageType type() const { return type_; }
  StunMessage& set_type(StunMessageType t) { return type_ = t, *this; }
  const StunTransactionId& transaction_id() const { return tx_id_; }
  StunMessage& set_transaction_id(const StunTransactionId& id) { return tx_id_ = id, *this; }
  StunMessage& set_username(std::string u) { return username_ = std::move(u), *this; }
  const std::optional<std::string>& username() const { return username_; }
  StunMessage& set_realm(std::string r) { return realm_ = std::move(r), *this; }
  const std::optional<std::string>& realm() const { return realm_; }
  StunMessage& set_nonce(std::string n) { return nonce_ = std::move(n), *this; }
  const std::optional<std::string>& nonce() const { return nonce_; }
  StunMessage& set_priority(uint32_t prio) { return priority_ = prio, *this; }
  std::optional<uint32_t> priority() const { return priority_; }
  StunMessage& set_use_candidate(bool use) { return use_cand_ = use, *this; }
  bool use_candidate() const { return use_cand_; }
  StunMessage& set_ice_controlling(uint64_t tb) { return ice_ctrl_ = tb, *this; }
  std::optional<uint64_t> ice_controlling() const { return ice_ctrl_; }
  StunMessage& set_ice_controlled(uint64_t tb) { return ice_ctrld_ = tb, *this; }
  std::optional<uint64_t> ice_controlled() const { return ice_ctrld_; }
  StunMessage& set_channel_number(uint16_t ch) { return ch_num_ = ch, *this; }
  std::optional<uint16_t> channel_number() const { return ch_num_; }
  StunMessage& set_lifetime(uint32_t s) { return lifetime_ = s, *this; }
  std::optional<uint32_t> lifetime() const { return lifetime_; }
  StunMessage& set_requested_transport(uint8_t p) { return req_tp_ = p, *this; }
  std::optional<uint8_t> requested_transport() const { return req_tp_; }
  StunMessage& set_data(Bytes p) { return data_.emplace(p.begin(), p.end()), *this; }
  const std::optional<std::vector<uint8_t>>& data() const { return data_; }
  std::optional<std::vector<uint8_t>>& mutable_data() { return data_; }
  StunMessage& set_software(std::string s) { return software_ = std::move(s), *this; }
  const std::optional<std::string>& software() const { return software_; }
  StunMessage& set_error_code(int c, std::string r = {}) { return err_ = c, rsn_ = r, *this; }
  std::optional<int> error_code() const { return err_; }
  const std::string& error_reason() const { return rsn_; }
  bool has_message_integrity() const { return has_mi_; }
  StunMessage& set_xor_mapped_address(const Endpoint& ep) { return xor_mapped_ = ep, *this; }
  std::optional<Endpoint> xor_mapped_address() const { return xor_mapped_; }
  StunMessage& set_xor_relayed_address(const Endpoint& ep) { return xor_relayed_ = ep, *this; }
  std::optional<Endpoint> xor_relayed_address() const { return xor_relayed_; }
  StunMessage& set_xor_peer_address(const Endpoint& ep) { return xor_peers_.assign(1, ep), *this; }
  StunMessage& add_xor_peer_address(const Endpoint& ep) { return xor_peers_.push_back(ep), *this; }
  std::optional<Endpoint> xor_peer_address() const {
    return xor_peers_.empty() ? std::nullopt : std::make_optional(xor_peers_.front());
  }
  const std::vector<Endpoint>& xor_peer_addresses() const { return xor_peers_; }
  std::vector<uint8_t> Serialize(std::string_view ikey = "", bool add_fp = true) const;
  bool VerifyIntegrity(Bytes raw_packet, std::string_view key) const;
  static std::optional<StunMessage> Parse(Bytes pkt, std::string_view key = "");
  static std::string ComputeLongTermKey(std::string_view u, std::string_view r, std::string_view p);
 private:
  StunMessageType type_ = StunMessageType::kBindingRequest;
  StunTransactionId tx_id_{};
  std::optional<std::string> username_, realm_, nonce_, software_;
  std::optional<uint32_t> priority_, lifetime_;
  bool use_cand_ = false, has_mi_ = false;
  uint16_t mi_offset_ = 0;
  std::optional<uint64_t> ice_ctrl_, ice_ctrld_;
  std::optional<uint16_t> ch_num_;
  std::optional<uint8_t> req_tp_;
  std::optional<std::vector<uint8_t>> data_;
  std::optional<int> err_;
  std::string rsn_;
  std::optional<Endpoint> xor_mapped_, xor_relayed_;
  std::vector<Endpoint> xor_peers_;
};
class TurnChannelDataCodec {
 public:
  static constexpr bool IsChannelData(ByteView packet) {
    return packet.size() >= 4 && (packet[0] & 0xF0u) == 0x40u;
  }
  static std::vector<uint8_t> Wrap(uint16_t channel_number, ByteView payload);
  static bool Unwrap(ByteView pkt, uint16_t* out_ch, ByteView* out);
  static int SendTo(boost::asio::ip::udp::socket& sock, uint16_t ch, ByteView payload,
      const boost::asio::ip::udp::endpoint& dst);
};
enum class IceCandidateType { kHost = 0, kSrflx = 1, kPrflx = 2, kRelay = 3 };
struct IceCandidate {
  using Endpoint = boost::asio::ip::udp::endpoint;
  std::string foundation = "1", protocol = "udp";
  uint32_t component = 1, priority = 0;
  Endpoint address, related_address;
  IceCandidateType type = IceCandidateType::kHost;
  static uint32_t ComputePriority(IceCandidateType t, uint16_t lpref = 65535, uint8_t cid = 1);
  static std::string ComputeFoundation(IceCandidateType type,
      const boost::asio::ip::address& base_ip, const Endpoint& server_ep = {});
  std::string ToSdpAttribute() const;
  static std::optional<IceCandidate> FromSdpAttribute(std::string_view line);
};
struct IceParameters {
  std::string ufrag, pwd;
  bool ice_lite = false;
};
enum class IceTransportState {
  kNew = 0,
  kChecking = 1,
  kConnected = 2,
  kCompleted = 3,
  kDisconnected = 4,
  kFailed = 5,
};
class IceTransportObserver {
 public:
  virtual ~IceTransportObserver() = default;
  virtual void OnLocalCandidateGathered(const IceCandidate& candidate) = 0;
  virtual void OnIceTransportStateChanged(IceTransportState state) = 0;
  virtual void OnIcePacketReceived(ArrayView<uint8_t> packet, Timestamp receive_time) = 0;
};
struct TurnServerSpec {
  boost::asio::ip::udp::endpoint server_endpoint;
  std::string host;
  uint16_t port = 3478;
  std::string username, password;
  bool is_turn = false, use_tls = false;
};
class IceTransportChannel {
 public:
  static bool ParseIceServerUri(std::string_view uri, std::string_view u, std::string_view p,
      TurnServerSpec* out);
  IceTransportChannel(Clock* clock, TaskQueueBoost* net_q, IceTransportObserver* obs,
      bool controlling = true);
  ~IceTransportChannel();
  void set_observer(IceTransportObserver* observer);
  void SetIceControlling(bool controlling);
  void SetLocalIceParameters(const IceParameters& params);
  void SetRemoteIceParameters(const IceParameters& params);
  void ConfigureServers(const std::vector<TurnServerSpec>& servers);
  bool StartGatheringAndBind(uint16_t preferred_local_port = 0);
  bool WaitForServerReflexiveGathering(TimeDelta max_wait);
  void AddRemoteCandidate(const IceCandidate& remote);
  void AddRemoteCandidateOrHostname(std::string_view candidate_sdp);
  void RestartIce(const IceParameters& new_local_params);
  int SendPacket(ArrayView<const uint8_t> packet);
  void SetTxBatching(bool enable);
  void SetSimulatedRxDropRate(double p);
  IceParameters local_parameters() const;
  std::vector<IceCandidate> LocalCandidatesSnapshot() const;
  uint16_t bound_local_port() const;
  TimeDelta last_rtt() const;
  IceTransportState state() const;
  static constexpr uint64_t ComputeCandidatePairPriority(uint32_t g, uint32_t d) {
    return (uint64_t{g < d ? g : d} << 32) + 2ULL * (g > d ? g : d) + (g > d ? 1ULL : 0ULL);
  }
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace rtc

#endif  // SRC_P2P_STUN_TURN_ICE_H_
