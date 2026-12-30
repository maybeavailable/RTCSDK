#include "modules/congestion_controller/rtp_circuit_breaker.h"

#include <algorithm>
#include <cmath>

#include "rtc_base/seq_num_unwrapper.h"

namespace rtc {

void RtpCircuitBreaker::SetReportIntervals(TimeDelta sender, TimeDelta receiver,
                                           TimeDelta minimum) {
  rtcp_timeout_ = std::max(TimeDelta::Seconds(5), sender) * 3;
  // RFC 8083 §4.2 使用接收端的 Tdr，§4.3 仅在拥塞窗口公式中应用 trr-int。
  report_interval_ = receiver;
  congestion_interval_ = std::max(receiver, minimum);
}

RtpCircuitBreaker::Result RtpCircuitBreaker::OnMediaPacket(
    Timestamp now, uint32_t rtp_timestamp, DataSize size) {
  // 高频反馈时两个报告周期可能短于一帧，不能把正常帧间隔当作暂停。
  if (!last_packet_.IsFinite() ||
      now - last_packet_ >= std::max(TimeDelta::Seconds(2), report_interval_ * 2)) {
    last_feedback_ = now;
    last_report_ = Timestamp::MinusInfinity();
    last_frame_ = Timestamp::MinusInfinity();
    highest_seq_.reset();
    intervals_.clear();
    frame_intervals_.clear();
    frames_.clear();
    sent_ = {};
  }
  if (now - last_feedback_ >= rtcp_timeout_) {
    return Result::kRtcpTimeout;
  }
  last_packet_ = now;
  if (!last_frame_.IsFinite() || frame_timestamp_ != rtp_timestamp) {
    if (last_frame_.IsFinite()) {
      const TimeDelta tf = now - last_frame_;
      while (!frame_intervals_.empty() && frame_intervals_.back().second <= tf) {
        frame_intervals_.pop_back();
      }
      frame_intervals_.emplace_back(now, tf);
    }
    last_frame_ = now;
    frame_timestamp_ = rtp_timestamp;
    // 编码器可逐帧调速，G = 1，包大小取最近四帧的平均值。
    frames_.emplace_back();
    if (frames_.size() > 4) {
      frames_.pop_front();
    }
  }
  frames_.back().bytes += size.bytes();
  ++frames_.back().packets;
  sent_.bytes += size.bytes();
  ++sent_.packets;
  return Result::kContinue;
}

void RtpCircuitBreaker::OnSenderReportSent(Timestamp now, uint32_t compact_ntp) {
  sender_reports_.emplace_back(compact_ntp, now);
  while (now - sender_reports_.front().second > rtcp_timeout_) {
    sender_reports_.pop_front();
  }
}

void RtpCircuitBreaker::UpdateRtt(Timestamp now, const RtcpReportBlock& block) {
  if (block.last_sr == 0) {
    return;
  }
  // RFC 3550 第 6.4.1 节：用匹配 LSR 的单调发送时间计算 A - LSR - DLSR。
  for (const auto& [lsr, sent] : sender_reports_) {
    if (lsr == block.last_sr) {
      const auto delay = TimeDelta::Micros(block.delay_since_last_sr * 1'000'000LL / 65536);
      const TimeDelta sample = now - sent - delay;
      if (sample > TimeDelta::Zero()) {
        rtt_ = rtt_ ? (*rtt_ * 4 + sample) / 5 : sample;
      }
      break;
    }
  }
}

RtpCircuitBreaker::Result RtpCircuitBreaker::OnReport(
    Timestamp now, const RtcpReportBlock& block, TimeDelta ice_rtt) {
  last_feedback_ = now;
  UpdateRtt(now, block);
  if (!report_interval_.IsFinite() || !rtcp_timeout_.IsFinite())
    return Result::kContinue;
  if (!last_packet_.IsFinite() || now <= last_report_) {
    return Result::kContinue;
  }
  while (!frame_intervals_.empty() &&
         now - frame_intervals_.front().first > TimeDelta::Seconds(10)) {
    frame_intervals_.pop_front();
  }
  const TimeDelta tf = frame_intervals_.empty() ? TimeDelta::Zero()
                                               : frame_intervals_.front().second;
  const TimeDelta tr = rtt_.value_or(ice_rtt);
  const auto stalled = std::max({tf, tr, report_interval_}) * 5;
  const int64_t timeout = 1 + (stalled.us() - 1) / report_interval_.us();
  const TimeDelta duration = now - last_report_;
  last_report_ = now;
  const Traffic sent = sent_;
  sent_ = {};

  // 第 4.2 节：有进展时重新计数，无进展时只能延长超时。
  if (!highest_seq_ || !sent.packets ||
      AheadOf(block.extended_high_seq_num, *highest_seq_)) {
    highest_seq_ = block.extended_high_seq_num;
    stalled_reports_ = 0;
    media_timeout_ = timeout;
  } else {
    media_timeout_ = std::max(media_timeout_, timeout);
    if (++stalled_reports_ >= media_timeout_) {
      return Result::kMediaTimeout;
    }
  }

  if (!duration.IsFinite() || duration > std::max(tr, report_interval_) * sent.packets) {
    intervals_.clear();
    return Result::kContinue;
  }
  intervals_.push_back({duration, sent.bytes, block.fraction_lost});
  const size_t maximum = 1 + (rtcp_timeout_.us() - 1) / congestion_interval_.us();
  while (intervals_.size() > maximum) {
    intervals_.pop_front();
  }
  return IsCongested(tr, tf) ? Result::kCongestion : Result::kContinue;
}

bool RtpCircuitBreaker::IsCongested(TimeDelta rtt, TimeDelta frame_interval) const {
  // 第 4.3 节：至少留出三次报告、十个往返和十个帧组供拥塞控制器调整。
  const auto window = std::min(rtcp_timeout_, std::max(
      {frame_interval * 10, rtt * 10, congestion_interval_ * 3}));
  const size_t count = 1 + (window.us() - 1) / congestion_interval_.us();
  if (rtt <= TimeDelta::Zero() || intervals_.size() < count) {
    return false;
  }
  double seconds = 0;
  double weighted_loss = 0;
  int64_t bytes = 0;
  for (size_t i = intervals_.size() - count; i < intervals_.size(); ++i) {
    const auto& sample = intervals_[i];
    seconds += sample.duration.seconds_double();
    weighted_loss += sample.duration.seconds_double() * sample.fraction_lost / 256.0;
    bytes += sample.bytes;
  }
  if (weighted_loss == 0) {
    return false;
  }
  Traffic recent;
  for (const auto& frame : frames_) {
    recent.bytes += frame.bytes;
    recent.packets += frame.packets;
  }
  const double s = static_cast<double>(recent.bytes) / recent.packets;
  const double p = weighted_loss / seconds;
  const double tcp_rate = s / (rtt.seconds_double() * std::sqrt(2 * p / 3));
  return bytes / seconds > 10 * tcp_rate;
}

}  // 命名空间 rtc
