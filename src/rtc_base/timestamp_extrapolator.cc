#include "rtc_base/timestamp_extrapolator.h"

#include <algorithm>
#include <cmath>

namespace rtc {

namespace {
constexpr uint32_t kStartUpDelayPackets = 2;
constexpr double kP00 = 1e-6;
constexpr double kP11 = 1e10;
}  // namespace

TimestampExtrapolator::TimestampExtrapolator(Timestamp start_time) { Reset(start_time); }

void TimestampExtrapolator::Reset(Timestamp start_time) {
  start_ = prev_ = start_time;
  first_unwrapped_timestamp_.reset();
  prev_unwrapped_timestamp_.reset();
  unwrapper_.Reset();
  w_[0] = 90.0;
  w_[1] = 0.0;
  p_[0][0] = kP00;
  p_[1][1] = kP11;
  p_[0][1] = p_[1][0] = 0.0;
  packet_count_ = 0;
  detector_pos_ = detector_neg_ = 0.0;
}

void TimestampExtrapolator::Update(Timestamp now, uint32_t ts90khz) {
  if (now - prev_ > TimeDelta::Seconds(10)) {
    Reset(now);
  } else {
    prev_ = now;
  }
  int64_t unwrapped = unwrapper_.Unwrap(ts90khz);
  if (prev_unwrapped_timestamp_.has_value()) {
    const int64_t jump = unwrapped - *prev_unwrapped_timestamp_;
    if (jump < -90'000LL || jump > 900'000LL) {
      Reset(now);
      unwrapped = unwrapper_.Unwrap(ts90khz);
    }
  }
  if (!first_unwrapped_timestamp_.has_value()) {
    start_ = prev_ = now;
    w_[1] = 0.0;
    first_unwrapped_timestamp_ = unwrapped;
  }

  const double t_ms = (now - start_).ms_double();
  const double residual =
      static_cast<double>(unwrapped - *first_unwrapped_timestamp_) - t_ms * w_[0] - w_[1];
  if (DelayChangeDetection(residual) && packet_count_ >= kStartUpDelayPackets) {
    p_[1][1] = kP11;
  }
  if (prev_unwrapped_timestamp_.has_value() && unwrapped < *prev_unwrapped_timestamp_) {
    return;
  }

  double k0 = p_[0][0] * t_ms + p_[0][1];
  double k1 = p_[1][0] * t_ms + p_[1][1];
  const double denom = 1.0 + t_ms * k0 + k1;
  k0 /= denom;
  k1 /= denom;
  w_[0] = std::clamp(w_[0] + k0 * residual, 85.0, 95.0);
  w_[1] += k1 * residual;

  const double p00 = p_[0][0] - (k0 * t_ms * p_[0][0] + k0 * p_[1][0]);
  const double p01 = p_[0][1] - (k0 * t_ms * p_[0][1] + k0 * p_[1][1]);
  p_[1][0] -= k1 * t_ms * p_[0][0] + k1 * p_[1][0];
  p_[1][1] -= k1 * t_ms * p_[0][1] + k1 * p_[1][1];
  p_[0][0] = p00;
  p_[0][1] = p01;

  prev_unwrapped_timestamp_ = unwrapped;
  if (packet_count_ < kStartUpDelayPackets) ++packet_count_;
}

std::optional<Timestamp> TimestampExtrapolator::ExtrapolateLocalTime(uint32_t ts90khz) const {
  if (!first_unwrapped_timestamp_.has_value()) return std::nullopt;
  constexpr double kMaxDeltaUs = 3.6e10;
  constexpr double kMaxUptimeUs = 9.0e15;
  const int64_t unwrapped = unwrapper_.PeekUnwrap(ts90khz);
  if (packet_count_ < kStartUpDelayPackets) {
    if (!prev_unwrapped_timestamp_.has_value() || !prev_.IsFinite()) return std::nullopt;
    const double raw_us = (static_cast<double>(unwrapped - *prev_unwrapped_timestamp_) / 90.0) * 1000.0;
    if (!std::isfinite(raw_us) || std::fabs(raw_us) > kMaxDeltaUs) return std::nullopt;
    const Timestamp res = prev_ + TimeDelta::Micros(static_cast<int64_t>(std::llround(raw_us)));
    return (res.IsFinite() && res.us() >= 0) ? std::optional<Timestamp>(res) : std::nullopt;
  }
  if (!std::isfinite(w_[0]) || w_[0] < 1e-3 || !start_.IsFinite()) return start_;
  const double raw_us =
      ((static_cast<double>(unwrapped - *first_unwrapped_timestamp_) - w_[1]) / w_[0]) * 1000.0;
  if (!std::isfinite(raw_us) || std::fabs(raw_us) > kMaxUptimeUs) return std::nullopt;
  const Timestamp res = start_ + TimeDelta::Micros(static_cast<int64_t>(std::llround(raw_us)));
  if (!res.IsFinite() || res.us() < 0) return std::nullopt;
  if (prev_.IsFinite() && std::fabs(static_cast<double>((res - prev_).us())) > kMaxDeltaUs) {
    return std::nullopt;
  }
  return res;
}

bool TimestampExtrapolator::DelayChangeDetection(double error) {
  error = std::clamp(error, -7000.0, 7000.0);
  detector_pos_ = std::max(detector_pos_ + error - 6600.0, 0.0);
  detector_neg_ = std::min(detector_neg_ + error + 6600.0, 0.0);
  if (detector_pos_ > 60e3 || detector_neg_ < -60e3) {
    detector_pos_ = detector_neg_ = 0.0;
    return true;
  }
  return false;
}

}  // namespace rtc
