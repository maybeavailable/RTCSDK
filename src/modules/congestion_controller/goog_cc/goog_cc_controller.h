#ifndef SRC_MODULES_CONGESTION_CONTROLLER_GOOG_CC_GOOG_CC_CONTROLLER_H_
#define SRC_MODULES_CONGESTION_CONTROLLER_GOOG_CC_GOOG_CC_CONTROLLER_H_

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>
#include <vector>

#include "api/network_types.h"
#include "api/units.h"
#include "modules/rtp_rtcp/rtcp_packets.h"
#include "rtc_base/seq_num_unwrapper.h"

namespace rtc {
class AckedBitrateEstimator {
 public:
  void IncomingPacketFeedbackVector(const std::vector<PacketResult>& pkts);
  std::optional<DataRate> bitrate() const {
    return est_kbps_ < 0.0f ? std::nullopt
                            : std::optional(DataRate::BitsPerSec(int64_t(est_kbps_ * 1000.0f)));
  }
  void set_alr_ended_time(Timestamp t) { alr_ended_ = t; }

 private:
  Timestamp alr_ended_ = Timestamp::MinusInfinity();
  Timestamp cur_win_ = Timestamp::MinusInfinity(), prev_ = Timestamp::MinusInfinity();
  int sum_bytes_ = 0;
  float est_kbps_ = -1.0f, var_ = 50.0f;
};
class TransportFeedbackAdapter {
 public:
  static constexpr size_t kHistorySize = 4096, kHistoryMask = 4095;
  TransportFeedbackAdapter() : slots_(kHistorySize) {}
  void AddPacket(uint16_t seq, DataSize sz, const PacedPacketInfo& pi, Timestamp);
  std::optional<SentPacket> ProcessSentPacket(uint16_t seq, Timestamp st);
  std::optional<TransportPacketsFeedback> ProcessTransportFeedback(
      const RtcpTransportFeedback& feedback, Timestamp feedback_receive_time);
  void CullExpiredInFlight(Timestamp now);
  DataSize outstanding_data() const { return in_flight_; }

 private:
  struct Rec {
    SentPacket sent;
    bool in_flight = false, acked = false, lost = false;
  };
  Rec* SlotAt(int64_t s) {
    auto& r = slots_[static_cast<size_t>(s) & kHistoryMask];
    return (s >= 0 && r.sent.sequence_number == s) ? &r : nullptr;
  }
  void DropInFlight(Rec* r) {
    in_flight_ -= r->in_flight ? r->sent.size : DataSize::Zero();
    r->in_flight = false;
  }
  void MarkLost(Rec* r, std::vector<PacketResult>* out) {
    r->lost = true;
    DropInFlight(r);
    if (out != nullptr) {
      out->push_back({r->sent, Timestamp::PlusInfinity()});
    }
  }
  RtpSeqUnwrapper unwrap_;
  std::optional<int64_t> ref_ticks_;
  int64_t newest_ = -1, cursor_ = -1, last_ack_ = -1;
  std::vector<Rec> slots_;
  DataSize in_flight_;
};
struct GoogCcConfig {
  DataRate min_bitrate = DataRate::KilobitsPerSec(150);
  DataRate start_bitrate = DataRate::KilobitsPerSec(1500);
  DataRate max_bitrate = DataRate::KilobitsPerSec(6000);
  double pacing_factor = 1.1;
};
class GoogCcNetworkController final : public INetworkController {
 public:
  explicit GoogCcNetworkController(const GoogCcConfig& config);
  ~GoogCcNetworkController() override;
  std::string_view Name() const override { return "GoogCC"; }
  NetworkControlUpdate OnNetworkAvailability(Timestamp at_time, bool network_available) override;
  NetworkControlUpdate OnSentPacket(const SentPacket& sent_packet) override;
  NetworkControlUpdate OnTransportPacketsFeedback(const TransportPacketsFeedback& report) override;
  NetworkControlUpdate OnReceiverReport(Timestamp at_time, uint8_t fl, TimeDelta rtt) override;
  NetworkControlUpdate OnRemoteBitrateReport(Timestamp at_time, DataRate bitrate) override;
  NetworkControlUpdate OnRoundTripTimeUpdate(Timestamp at_time, TimeDelta rtt) override;
  NetworkControlUpdate OnProcessInterval(Timestamp at_time) override;
  DataRate TargetRate() const override;
  BandwidthUsage DetectorState() const;
  P2pCcMigrationState ExportMigrationState() const override;
  NetworkControlUpdate ImportMigrationState(const P2pCcMigrationState& st, Timestamp t) override;

 private:
  struct Core;
  NetworkControlUpdate MakeUpdate(Timestamp t, bool step = true, NetworkControlUpdate u = {});
  GoogCcConfig config_;
  std::unique_ptr<Core> core_;
};
}  // namespace rtc

#endif  // SRC_MODULES_CONGESTION_CONTROLLER_GOOG_CC_GOOG_CC_CONTROLLER_H_
