#ifndef SRC_MODULES_CONGESTION_CONTROLLER_SCREAM_SCREAM_CONTROLLER_H_
#define SRC_MODULES_CONGESTION_CONTROLLER_SCREAM_SCREAM_CONTROLLER_H_

// 遵循爱立信 IETF RFC 8298（Self-Clocked Rate Adaptation for Multimedia）与
// SCReAMv2 无线改进标准的发送端实时多媒体拥塞控制器：
//   1. 网络拥塞控制环（RFC 8298 §4.1）：
//      - 基于 TWCC 批次最小单向时延的排队延迟（qdelay）估计，滤除 Wi-Fi A-MPDU 与 5G HARQ 微突发抖动
//      - 自时钟在途字节守恒窗口（cwnd）控制，空口骤降时毫秒级锁死发包防止调制解调器队列膨胀
//      - 无线空口随机误码丢包与真实拥塞丢包解耦判别，以及竞争流自适应排队目标调整
//   2. 媒体速率控制环（RFC 8298 §4.2）：
//      - 结合发送端平滑发包队列（RTP Queue）积压延迟对硬件编码器目标码率施加实时比例反压
//      - 快速递增（Fast Increase）与拐点缩放（scl_i）机制，支持遮挡恢复后亚秒级码率回升

#include <cstddef>
#include <cstdint>
#include <deque>

#include "api/network_types.h"
#include "api/units.h"
#include "modules/congestion_controller/goog_cc/goog_cc_controller.h"

namespace rtc {

struct ScreamConfig {
  DataRate min_bitrate = DataRate::KilobitsPerSec(150);
  DataRate start_bitrate = DataRate::KilobitsPerSec(1500);
  DataRate max_bitrate = DataRate::KilobitsPerSec(6000);
  size_t mss_bytes = 1200;
  // 无线低延迟图传默认排队时延目标（40ms），存在长驻竞争流时自动放宽至 80ms。
  TimeDelta qdelay_target = TimeDelta::Millis(40);
  // 发送端本地 RTP 平滑队列反压门限（超过该延迟即提前按比例压低编码器目标码率）。
  TimeDelta max_rtp_queue_delay = TimeDelta::Millis(45);
  double beta_loss = 0.75;
  double beta_qdelay = 0.82;
  double pacing_gain_normal = 1.20;
  double pacing_gain_fast = 1.38;
};

class ScreamNetworkController final : public INetworkController {
 public:
  explicit ScreamNetworkController(const ScreamConfig& config);
  ~ScreamNetworkController() override = default;

  ScreamNetworkController(const ScreamNetworkController&) = delete;
  ScreamNetworkController& operator=(const ScreamNetworkController&) = delete;

  std::string_view Name() const override { return "SCReAM"; }

  NetworkControlUpdate OnNetworkAvailability(Timestamp at_time,
                                             bool network_available) override;
  NetworkControlUpdate OnSentPacket(const SentPacket& sent_packet) override;
  NetworkControlUpdate OnTransportPacketsFeedback(
      const TransportPacketsFeedback& report) override;
  NetworkControlUpdate OnReceiverReport(Timestamp at_time,
                                        uint8_t fraction_lost,
                                        TimeDelta rtt) override;
  NetworkControlUpdate OnRemoteBitrateReport(Timestamp at_time,
                                             DataRate bitrate) override;
  NetworkControlUpdate OnRoundTripTimeUpdate(Timestamp at_time,
                                             TimeDelta rtt) override;
  NetworkControlUpdate OnProcessInterval(Timestamp at_time) override;
  void UpdateRtpQueueStatus(DataSize queued_bytes,
                            TimeDelta expected_queue_delay) override;

  DataRate TargetRate() const override { return target_rate_; }
  DataSize CongestionWindow() const { return DataSize::Bytes(cwnd_bytes_); }
  TimeDelta QueueDelay() const { return TimeDelta::Micros(qdelay_us_); }
  bool InFastIncrease() const { return in_fast_increase_; }

  P2pCcMigrationState ExportMigrationState() const override;
  NetworkControlUpdate ImportMigrationState(
      const P2pCcMigrationState& state,
      Timestamp at_time) override;

 private:
  struct OwdMinBucket {
    int64_t bucket_sec = 0;
    int64_t min_val_us = 0;
  };

  struct TimedSample {
    Timestamp time = Timestamp::MinusInfinity();
    int64_t value = 0;
  };

  void UpdateBaseOwd(Timestamp now, int64_t sample_owd_us);
  void UpdateMinRtt(Timestamp now, TimeDelta rtt_sample);
  void RecordInFlightSample(Timestamp now, int64_t in_flight_bytes);
  int64_t MaxRecentInFlightBytes(Timestamp now) const;
  void RecordAckedRateSample(Timestamp now, int64_t acked_bps);
  int64_t PeakRecentAckedBps(Timestamp now) const;
  void UpdateQueueTrendAndCompetingFlows(Timestamp now);
  void RecomputeTargetMediaRate(Timestamp now,
                                std::optional<DataRate> acked_bitrate);
  void PopulateControlUpdate(NetworkControlUpdate* update,
                             Timestamp at_time,
                             bool force_emit);

  ScreamConfig config_;
  int64_t mss_bytes_ = 1200;
  int64_t min_cwnd_bytes_ = 3600;
  int64_t max_cwnd_bytes_ = 8 * 1024 * 1024;

  bool network_available_ = false;
  bool in_fast_increase_ = true;
  bool has_received_twcc_ = false;

  int64_t base_qdelay_target_us_ = 40'000;
  int64_t effective_qdelay_target_us_ = 40'000;
  int64_t base_owd_us_ = 0;
  int64_t last_base_owd_sec_ = 0;
  bool has_base_owd_ = false;
  int64_t qdelay_us_ = 0;
  double qdelay_trend_ = 0.0;

  TimeDelta min_rtt_ = TimeDelta::Millis(35);
  TimeDelta smoothed_rtt_ = TimeDelta::Millis(40);
  bool has_rtt_sample_ = false;

  int64_t cwnd_bytes_ = 12'000;
  int64_t cwnd_last_max_bytes_ = 0;
  DataRate target_rate_;
  DataRate remb_limit_ = DataRate::Infinity();
  double loss_ratio_ = 0.0;

  DataSize rtp_queue_bytes_ = DataSize::Zero();
  TimeDelta rtp_queue_delay_ = TimeDelta::Zero();

  AckedBitrateEstimator acked_bitrate_estimator_;
  std::deque<OwdMinBucket> base_owd_bins_;
  std::deque<OwdMinBucket> min_rtt_bins_;
  std::deque<TimedSample> max_in_flight_hist_;
  std::deque<TimedSample> acked_rate_hist_;
  std::deque<double> qdelay_norm_hist_;

  Timestamp last_rate_update_time_ = Timestamp::MinusInfinity();
  Timestamp last_loss_event_time_ = Timestamp::MinusInfinity();
  Timestamp last_delay_backoff_time_ = Timestamp::MinusInfinity();
  Timestamp low_qdelay_since_ = Timestamp::MinusInfinity();
  Timestamp sustained_queue_since_ = Timestamp::MinusInfinity();

  DataRate last_emitted_target_ = DataRate::Zero();
  DataRate last_emitted_pacing_ = DataRate::Zero();
  int64_t last_emitted_cwnd_bytes_ = 0;
  TimeDelta last_emitted_rtt_ = TimeDelta::Zero();
};

}  // namespace rtc

#endif  // SRC_MODULES_CONGESTION_CONTROLLER_SCREAM_SCREAM_CONTROLLER_H_
