#include "modules/rtp_rtcp/rtcp_session.h"

#include <algorithm>
#include <cmath>

namespace rtc {

void RtcpBandwidth::AddMedia(const RtcpBandwidth& media, DataRate rate) {
  // RFC 3556 缺省为会话带宽的 5%，发送方和接收方默认按 1:3 分配。
  const int64_t total = rate.bps() / 20;
  int64_t rs = media.sender_bps.value_or(total / 4);
  if (!media.sender_bps && media.receiver_bps)
    rs = std::max<int64_t>(0, total - *media.receiver_bps);
  const int64_t rr = media.receiver_bps.value_or(std::max<int64_t>(0, total - rs));
  sender_bps = std::min<int64_t>(UINT32_MAX, sender_bps.value_or(0) + rs);
  receiver_bps = std::min<int64_t>(UINT32_MAX, receiver_bps.value_or(0) + rr);
  trr_int_ms = std::max(trr_int_ms, media.trr_int_ms);
}

int64_t RtpReception::Record(const RtpPacket& packet, Timestamp now, int hz) {
  const auto seq = unwrapper.Unwrap(packet.sequence_number());
  base = std::min(base.value_or(seq), seq);
  highest = std::max(highest.value_or(seq), seq);
  ++received;
  if (arrival.IsFinite()) {
    int64_t delta = (now - arrival).us() * hz / 1000000 -
                    int32_t(packet.timestamp() - remote_timestamp);
    jitter += (std::abs(double(delta)) - jitter) / 16;
  }
  arrival = now;
  remote_timestamp = packet.timestamp();
  return seq;
}

void RtpReception::AppendReport(uint32_t ssrc, Timestamp now,
                                std::vector<RtcpReportBlock>& blocks) {
  if (received == reported)
    return;
  auto& b = blocks.emplace_back();
  b.source_ssrc = ssrc;
  b.extended_high_seq_num = *highest;
  int64_t count = *highest - *base + 1;
  int64_t total = count - expected;
  int64_t lost = total - (received - reported);
  b.cumulative_lost = std::clamp<int64_t>(count - received, -8388608, 8388607);
  if (total > 0 && lost > 0)
    b.fraction_lost = std::min<int64_t>(255, lost * 256 / total);
  expected = count;
  reported = received;
  b.jitter = static_cast<uint32_t>(std::min<double>(UINT32_MAX, jitter));
  if (sr) {
    b.last_sr = sr->CompactNtp();
    b.delay_since_last_sr = (now - last_sr).us() * 65536 / 1000000;
  }
}

void RtpTransmission::Record(const RtpPacket& packet, Timestamp now) {
  ++packets;
  octets += packet.payload_size();
  active_intervals = 2;
  if (!last_sent.IsFinite() || last_timestamp != packet.timestamp()) {
    last_timestamp = packet.timestamp();
    last_sent = now;
  }
}

RtcpSenderReport RtpTransmission::Report(uint32_t ssrc, Timestamp now, Timestamp utc, int hz) {
  RtcpSenderReport sr;
  sr.sender_ssrc = ssrc;
  sr.SetTiming(utc.us(), last_timestamp, now - last_sent, hz);
  sr.sender_packet_count = packets;
  sr.sender_octet_count = octets;
  --active_intervals;
  return sr;
}

void RtcpSession::Configure(RtcpBandwidth bandwidth) {
  if (sender_bps_ == bandwidth.sender_bps.value_or(0) &&
      receiver_bps_ == bandwidth.receiver_bps.value_or(0) &&
      minimum_ == TimeDelta::Millis(bandwidth.trr_int_ms))
    return;
  sender_bps_ = bandwidth.sender_bps.value_or(0);
  receiver_bps_ = bandwidth.receiver_bps.value_or(0);
  minimum_ = TimeDelta::Millis(bandwidth.trr_int_ms);
  // 调整带宽后按新参数重新计算定时器，保留尚未发出的反馈。
  for (auto& [ssrc, timer] : timers_)
    timer.next = Timestamp::MinusInfinity();
}

void RtcpSession::Observe(uint32_t ssrc, Timestamp now, bool sender) {
  auto& member = members_[ssrc];
  member.seen = now;
  if (sender)
    member.sent = now;
}

bool RtcpSession::IsSender(uint32_t ssrc) const {
  auto it = members_.find(ssrc);
  return it != members_.end() && it->second.sent.IsFinite();
}

void RtcpSession::Account(size_t bytes) {
  // 平均长度包括 IPv4、UDP 以及 SRTCP 索引和认证标签。
  avg_bytes_ += (bytes + 42. - avg_bytes_) / 16;
}

void RtcpSession::Receive(const ParsedCompoundRtcp& rtcp, size_t bytes, Timestamp now) {
  Account(bytes);
  rtcp.ForEachSource([&](uint32_t ssrc, bool sender) { Observe(ssrc, now, sender); });
  auto count = members_.size();
  for (auto ssrc : rtcp.bye_sources)
    members_.erase(ssrc);
  Reconsider(count, now);
}

TimeDelta RtcpSession::Interval(bool sender) const {
  double members = std::max<size_t>(2, members_.size());
  double senders = std::count_if(members_.begin(), members_.end(),
                                [](const auto& m) { return m.second.sent.IsFinite(); });
  double bps = sender_bps_ + receiver_bps_;
  if (senders * bps <= members * sender_bps_) {
    members = std::max(1., sender ? senders : members - senders);
    bps = sender ? sender_bps_ : receiver_bps_;
  }
  if (bps == 0)
    return TimeDelta::PlusInfinity();
  return TimeDelta::Micros(std::max<int64_t>(1, std::ceil(8e6 * avg_bytes_ * members / bps)));
}

TimeDelta RtcpSession::ParticipantTimeout() const {
  return std::max(TimeDelta::Seconds(5), Interval(false)) * 5;
}

void RtcpSession::Reconsider(size_t old_count, Timestamp now) {
  if (members_.size() >= old_count)
    return;
  // RFC 3550 §6.3.4 成员减少时按比例提前下一次报告。
  double ratio = double(members_.size()) / old_count;
  for (auto& [ssrc, t] : timers_) {
    if (t.next.IsFinite()) {
      t.next = now + (t.next - now) * ratio;
      t.previous = now - (now - t.previous) * ratio;
    }
  }
}

void RtcpSession::Expire(Timestamp now) {
  const auto timeout = ParticipantTimeout();
  const auto inactive = std::max(TimeDelta::Seconds(5), Interval(true)) * 2;
  auto count = members_.size();
  for (auto it = members_.begin(); it != members_.end();) {
    if (now - it->second.seen > timeout) {
      it = members_.erase(it);
      continue;
    }
    if (now - it->second.sent > inactive)
      it->second.sent = Timestamp::MinusInfinity();
    ++it;
  }
  Reconsider(count, now);
}

TimeDelta RtcpSession::RandomInterval(bool sender) {
  return Interval(sender) * (std::uniform_real_distribution<>(0.5, 1.5)(random_) / 1.21828);
}

RtcpSession::Timer& RtcpSession::Start(uint32_t ssrc, Timestamp now) {
  Observe(ssrc, now, false);
  auto& t = timers_[ssrc];
  if (!t.previous.IsFinite() || !t.next.IsFinite()) {
    t.previous = now;
    t.next = now + RandomInterval(IsSender(ssrc));
  }
  return t;
}

bool RtcpSession::RegularDue(uint32_t ssrc, Timestamp now) {
  auto& t = Start(ssrc, now);
  if (now < t.next || !enabled())
    return false;
  bool sender = IsSender(ssrc);
  auto interval = RandomInterval(sender);
  t.next = t.previous + interval;
  if (now < t.next)
    return false;
  t.early = true;
  t.previous = now;
  t.next = now + RandomInterval(sender);
  // RFC 4585 §3.5.3，常规报告被抑制时允许携带待发反馈，但不更新上次常规报告时间。
  if (minimum_ > TimeDelta::Zero() && t.last_regular.IsFinite() &&
      now - t.last_regular < minimum_ * std::uniform_real_distribution<>(0.5, 1.5)(random_))
    return !t.pending.empty();
  t.last_regular = now;
  return true;
}

bool RtcpSession::EarlyAllowed(uint32_t ssrc, Timestamp now) {
  auto& t = Start(ssrc, now);
  if (!enabled() || !t.early || !t.next.IsFinite() || t.next <= now)
    return false;
  // 点对点可立即反馈，每次早期反馈占用一次常规发送机会。
  t.early = false;
  auto interval = t.next - t.previous;
  t.previous = t.next;
  t.next = t.previous + interval;
  return true;
}

TimeDelta RtcpSession::FeedbackWait(uint32_t ssrc, Timestamp now) const {
  auto it = timers_.find(ssrc);
  if (it == timers_.end())
    return Interval(IsSender(ssrc));
  return std::max(TimeDelta::Zero(), it->second.next - now);
}

}  // 命名空间 rtc
