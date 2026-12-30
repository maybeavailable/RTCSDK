#ifndef SRC_MODULES_CONGESTION_CONTROLLER_RTP_CIRCUIT_BREAKER_H_
#define SRC_MODULES_CONGESTION_CONTROLLER_RTP_CIRCUIT_BREAKER_H_

#include <cstdint>
#include <deque>
#include <optional>
#include <utility>

#include "modules/rtp_rtcp/rtcp_packets.h"

namespace rtc {

// RFC 8083：每个发送源独立统计，由工作队列串行调用。
class RtpCircuitBreaker {
 public:
  enum class Result { kContinue, kRtcpTimeout, kMediaTimeout, kCongestion };

  void SetReportIntervals(TimeDelta sender, TimeDelta receiver,
                          TimeDelta minimum = TimeDelta::Zero());
  Result OnMediaPacket(Timestamp now, uint32_t rtp_timestamp, DataSize size);
  void OnSenderReportSent(Timestamp now, uint32_t compact_ntp);
  void OnEarlyFeedback(Timestamp now) { last_feedback_ = now; }
  Result OnReport(Timestamp now, const RtcpReportBlock& block, TimeDelta ice_rtt);
  std::optional<TimeDelta> rtt() const { return rtt_; }

 private:
  struct Traffic {
    int64_t bytes = 0;
    int64_t packets = 0;
  };
  struct Interval {
    TimeDelta duration;
    int64_t bytes;
    uint8_t fraction_lost;
  };

  void UpdateRtt(Timestamp now, const RtcpReportBlock& block);
  bool IsCongested(TimeDelta rtt, TimeDelta frame_interval) const;

  TimeDelta report_interval_ = TimeDelta::Seconds(1);
  TimeDelta congestion_interval_ = report_interval_;
  TimeDelta rtcp_timeout_ = TimeDelta::Seconds(15);
  std::deque<std::pair<uint32_t, Timestamp>> sender_reports_;
  std::optional<TimeDelta> rtt_;
  Timestamp last_feedback_;
  Timestamp last_packet_;
  Timestamp last_frame_;
  uint32_t frame_timestamp_ = 0;
  std::deque<std::pair<Timestamp, TimeDelta>> frame_intervals_;
  std::deque<Traffic> frames_;
  Traffic sent_;
  Timestamp last_report_;
  std::optional<uint32_t> highest_seq_;
  int64_t stalled_reports_ = 0;
  int64_t media_timeout_ = 0;
  std::deque<Interval> intervals_;
};

}  // 命名空间 rtc

#endif  // RTP 熔断器
