#ifndef SRC_MODULES_RTP_RTCP_RTCP_SESSION_H_
#define SRC_MODULES_RTP_RTCP_RTCP_SESSION_H_

#include <map>
#include <random>

#include "modules/rtp_rtcp/rtcp_packets.h"
#include "modules/rtp_rtcp/rtp_packet.h"
#include "rtc_base/seq_num_unwrapper.h"

namespace rtc {

struct RtcpBandwidth {
  std::optional<uint32_t> sender_bps, receiver_bps;
  uint32_t trr_int_ms = 0;
  void AddMedia(const RtcpBandwidth& media, DataRate rate);
};

// 每个线上 SSRC 使用独立的计数器。恢复后的媒体只进入解码和缺失队列。
struct RtpReception {
  RtpSeqUnwrapper unwrapper;
  std::optional<int64_t> base, highest;
  int64_t received = 0, reported = 0, expected = 0;
  Timestamp arrival = Timestamp::MinusInfinity();
  uint32_t remote_timestamp = 0;
  double jitter = 0;
  std::optional<RtcpSenderReport> sr;
  Timestamp last_sr = Timestamp::MinusInfinity();

  int64_t Record(const RtpPacket& packet, Timestamp now, int hz);
  void AppendReport(uint32_t ssrc, Timestamp now, std::vector<RtcpReportBlock>& blocks);
};

struct RtpTransmission {
  uint32_t packets = 0, octets = 0, last_timestamp = 0;
  Timestamp last_sent = Timestamp::MinusInfinity();
  int active_intervals = 0;
  void Record(const RtpPacket& packet, Timestamp now);
  RtcpSenderReport Report(uint32_t ssrc, Timestamp now, Timestamp utc, int hz);
};

// 同一 RTP 会话共用成员表和平均包长，每个本地 SSRC 独立调度常规报告和早期反馈。
class RtcpSession {
 public:
  void Configure(RtcpBandwidth bandwidth);
  void Observe(uint32_t ssrc, Timestamp now, bool sender);
  void Receive(const ParsedCompoundRtcp& rtcp, size_t bytes, Timestamp now);
  void Account(size_t bytes);
  void Expire(Timestamp now);
  TimeDelta Interval(bool sender) const;
  TimeDelta minimum() const { return minimum_; }
  TimeDelta ParticipantTimeout() const;
  TimeDelta FeedbackWait(uint32_t ssrc, Timestamp now) const;
  bool RegularDue(uint32_t ssrc, Timestamp now);
  bool EarlyAllowed(uint32_t ssrc, Timestamp now);
  struct Feedback {
    std::vector<uint8_t> notification, packets;
    bool empty() const { return notification.empty() && packets.empty(); }
  };
  Feedback& Pending(uint32_t ssrc) { return timers_[ssrc].pending; }
  bool enabled() const { return sender_bps_ + receiver_bps_ > 0; }

 private:
  struct Member {
    Timestamp seen = Timestamp::MinusInfinity(), sent = Timestamp::MinusInfinity();
  };
  struct Timer {
    Timestamp previous = Timestamp::MinusInfinity(), next = Timestamp::MinusInfinity();
    Timestamp last_regular = Timestamp::MinusInfinity();
    bool early = true;
    Feedback pending;
  };
  bool IsSender(uint32_t ssrc) const;
  void Reconsider(size_t old_count, Timestamp now);
  TimeDelta RandomInterval(bool sender);
  Timer& Start(uint32_t ssrc, Timestamp now);
  std::map<uint32_t, Member> members_;
  std::map<uint32_t, Timer> timers_;
  std::mt19937 random_{std::random_device{}()};
  double avg_bytes_ = 112;
  int64_t sender_bps_ = 0, receiver_bps_ = 0;
  TimeDelta minimum_ = TimeDelta::Zero();
};

}  // 命名空间 rtc
#endif
