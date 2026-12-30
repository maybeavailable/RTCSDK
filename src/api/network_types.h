#ifndef SRC_API_NETWORK_TYPES_H_
#define SRC_API_NETWORK_TYPES_H_

// 1:1 参照 libwebrtc/api/transport/network_types.h 建模设计。

#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

#include "api/units.h"

namespace rtc {

enum class BandwidthUsage {
  kBwNormal = 0,
  kBwUnderusing = 1,
  kBwOverusing = 2,
};

enum class RtpPacketMediaType : uint8_t {
  kControlHighPriority = 0,
  kAudio = 1,
  kRetransmission = 2,
  kVideoKeyFrame = 3,
  kVideoDelta = 4,
  kForwardErrorCorrection = 5,
  kPadding = 6,
};

struct PacedPacketInfo {
  static constexpr int kNotAProbe = -1;

  int probe_cluster_id = kNotAProbe;
  int probe_cluster_min_probes = -1;
  int probe_cluster_min_bytes = -1;
  DataRate send_bitrate = DataRate::Zero();

  bool operator==(const PacedPacketInfo& o) const {
    return probe_cluster_id == o.probe_cluster_id;
  }
};

struct SentPacket {
  Timestamp send_time = Timestamp::MinusInfinity();
  DataSize size = DataSize::Zero();
  DataSize prior_unacked_data = DataSize::Zero();
  PacedPacketInfo pacing_info;
  int64_t sequence_number = -1;
  DataSize data_in_flight = DataSize::Zero();
  bool is_retransmission = false;
};

struct PacketResult {
  SentPacket sent_packet;
  Timestamp receive_time = Timestamp::PlusInfinity();  // PlusInfinity 表示数据包丢失

  bool IsReceived() const { return receive_time.IsFinite(); }
};

struct TransportPacketsFeedback {
  Timestamp feedback_time = Timestamp::MinusInfinity();
  Timestamp first_unacked_send_time = Timestamp::MinusInfinity();
  DataSize data_in_flight = DataSize::Zero();
  DataSize prior_in_flight = DataSize::Zero();
  std::vector<PacketResult> packet_feedbacks;

  std::vector<PacketResult> ReceivedWithSendInfo() const {
    std::vector<PacketResult> res;
    res.reserve(packet_feedbacks.size());
    for (const auto& pkt : packet_feedbacks) {
      if (pkt.IsReceived() && pkt.sent_packet.send_time.IsFinite()) {
        res.push_back(pkt);
      }
    }
    return res;
  }
};

struct NetworkStateEstimate {
  Timestamp update_time = Timestamp::MinusInfinity();
  DataRate link_capacity = DataRate::Zero();
  DataRate link_capacity_lower = DataRate::Zero();
  DataRate link_capacity_upper = DataRate::Zero();
  TimeDelta pre_link_buffer_delay = TimeDelta::Zero();
  double cross_traffic_ratio = 0.0;
};

struct TargetTransferRate {
  Timestamp at_time = Timestamp::MinusInfinity();
  NetworkStateEstimate network_estimate;
  DataRate target_rate = DataRate::Zero();
  DataRate stable_target_rate = DataRate::Zero();
  TimeDelta rtt = TimeDelta::Millis(50);
  double loss_rate_ratio = 0.0;
  DataRate video_limit = DataRate::Infinity();
};

struct PacerConfig {
  Timestamp at_time = Timestamp::MinusInfinity();
  TimeDelta time_window = TimeDelta::Seconds(1);
  DataSize data_window = DataSize::Zero();
  DataSize pad_window = DataSize::Zero();

  DataRate data_rate() const { return data_window / time_window; }
  DataRate pad_rate() const { return pad_window / time_window; }
};

struct ProbeClusterConfig {
  Timestamp at_time = Timestamp::MinusInfinity();
  DataRate target_data_rate = DataRate::Zero();
  TimeDelta target_duration = TimeDelta::Millis(15);
  int32_t target_probe_count = 5;
  int32_t id = 0;
};

struct NetworkControlUpdate {
  std::optional<DataSize> congestion_window;
  std::optional<PacerConfig> pacer_config;
  std::vector<ProbeClusterConfig> probe_cluster_configs;
  std::optional<TargetTransferRate> target_rate;

  bool has_updates() const {
    return congestion_window.has_value() || pacer_config.has_value() ||
           !probe_cluster_configs.empty() || target_rate.has_value();
  }
};

// WebRTC P2P 拥塞控制器在线热切换时的状态迁移快照。
struct P2pCcMigrationState {
  DataRate target_rate = DataRate::KilobitsPerSec(1500);
  DataRate receiver_limit = DataRate::Infinity();
  TimeDelta rtt = TimeDelta::Millis(50);
  double loss_ratio = 0.0;
  DataSize in_flight = DataSize::Zero();
  bool network_available = false;
};

// WebRTC P2P 发送端拥塞控制多态抽象接口（支持 GoogCC 与 RFC 8298 SCReAM 无损切换）。
class INetworkController {
 public:
  virtual ~INetworkController() = default;

  virtual std::string_view Name() const = 0;

  virtual NetworkControlUpdate OnNetworkAvailability(
      Timestamp at_time,
      bool network_available) = 0;
  virtual NetworkControlUpdate OnSentPacket(const SentPacket& sent_packet) = 0;
  virtual NetworkControlUpdate OnTransportPacketsFeedback(
      const TransportPacketsFeedback& report) = 0;
  virtual NetworkControlUpdate OnReceiverReport(Timestamp at_time,
                                                uint8_t fraction_lost,
                                                TimeDelta rtt) = 0;
  virtual NetworkControlUpdate OnRemoteBitrateReport(Timestamp /*at_time*/,
                                                     DataRate /*bitrate*/) {
    return {};
  }
  virtual NetworkControlUpdate OnRoundTripTimeUpdate(Timestamp at_time,
                                                     TimeDelta rtt) = 0;
  virtual NetworkControlUpdate OnProcessInterval(Timestamp at_time) = 0;

  // 同步发送端 RTP 平滑队列实时积压字节与预计排空延迟（供 SCReAM 媒体速率反压环路使用）。
  virtual void UpdateRtpQueueStatus(DataSize /*queued_bytes*/,
                                    TimeDelta /*expected_queue_delay*/) {}

  virtual DataRate TargetRate() const = 0;
  virtual P2pCcMigrationState ExportMigrationState() const = 0;
  virtual NetworkControlUpdate ImportMigrationState(
      const P2pCcMigrationState& state,
      Timestamp at_time) = 0;
};

}  // namespace rtc

#endif  // SRC_API_NETWORK_TYPES_H_
