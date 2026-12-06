#include "modules/congestion_controller/goog_cc/goog_cc_controller.h"

#include <algorithm>
#include <cmath>

#include "rtc_base/logging.h"

namespace rtc {

// ======================= 1. InterArrivalDelta 包组到达间隔差值计算 =======================

InterArrivalDelta::InterArrivalDelta(TimeDelta send_time_group_length)
    : send_time_group_length_(send_time_group_length) {}

void InterArrivalDelta::Reset() {
  current_timestamp_group_ = SendTimeGroup{};
  prev_timestamp_group_ = SendTimeGroup{};
  num_consecutive_reordered_packets_ = 0;
}

bool InterArrivalDelta::ComputeDeltas(Timestamp send_time,
                                      Timestamp arrival_time,
                                      Timestamp system_time,
                                      size_t packet_size,
                                      TimeDelta* send_time_delta,
                                      TimeDelta* arrival_time_delta,
                                      int* packet_size_delta) {
  bool calculated_deltas = false;
  if (current_timestamp_group_.first_send_time.IsMinusInfinity()) {
    current_timestamp_group_.send_time = send_time;
    current_timestamp_group_.first_send_time = send_time;
    current_timestamp_group_.first_arrival = arrival_time;
  } else if (current_timestamp_group_.first_send_time > send_time) {
    return false;
  } else if (NewTimestampGroup(arrival_time, send_time)) {
    if (prev_timestamp_group_.complete_time.IsFinite()) {
      *send_time_delta =
          current_timestamp_group_.send_time - prev_timestamp_group_.send_time;
      *arrival_time_delta = current_timestamp_group_.complete_time -
                            prev_timestamp_group_.complete_time;
      const TimeDelta system_time_delta =
          current_timestamp_group_.last_system_time -
          prev_timestamp_group_.last_system_time;

      if (*arrival_time_delta - system_time_delta >= TimeDelta::Millis(3000)) {
        RTC_LOG(kWarning)
            << "InterArrivalDelta reset due to arrival clock jump";
        Reset();
        return false;
      }
      if (*arrival_time_delta < TimeDelta::Zero()) {
        ++num_consecutive_reordered_packets_;
        if (num_consecutive_reordered_packets_ >= 3) {
          Reset();
        }
        return false;
      }
      num_consecutive_reordered_packets_ = 0;
      *packet_size_delta = static_cast<int>(current_timestamp_group_.size) -
                           static_cast<int>(prev_timestamp_group_.size);
      calculated_deltas = true;
    }
    prev_timestamp_group_ = current_timestamp_group_;
    current_timestamp_group_.first_send_time = send_time;
    current_timestamp_group_.send_time = send_time;
    current_timestamp_group_.first_arrival = arrival_time;
    current_timestamp_group_.size = 0;
  } else {
    current_timestamp_group_.send_time =
        std::max(current_timestamp_group_.send_time, send_time);
  }

  current_timestamp_group_.size += packet_size;
  current_timestamp_group_.complete_time = arrival_time;
  current_timestamp_group_.last_system_time = system_time;
  return calculated_deltas;
}

bool InterArrivalDelta::NewTimestampGroup(Timestamp arrival_time,
                                          Timestamp send_time) const {
  if (current_timestamp_group_.complete_time.IsMinusInfinity()) {
    return false;
  }
  if (BelongsToBurst(arrival_time, send_time)) {
    return false;
  }
  return (send_time - current_timestamp_group_.first_send_time) >
         send_time_group_length_;
}

bool InterArrivalDelta::BelongsToBurst(Timestamp arrival_time,
                                       Timestamp send_time) const {
  const TimeDelta arrival_time_delta =
      arrival_time - current_timestamp_group_.complete_time;
  const TimeDelta send_time_delta =
      send_time - current_timestamp_group_.send_time;
  if (send_time_delta.IsZero()) {
    return true;
  }
  const TimeDelta propagation_delta = arrival_time_delta - send_time_delta;
  return propagation_delta < TimeDelta::Zero() &&
         arrival_time_delta <= TimeDelta::Millis(5) &&
         (arrival_time - current_timestamp_group_.first_arrival) <
             TimeDelta::Millis(100);
}

// ======================= 2. TrendlineEstimator 趋势线延迟梯度估计 =======================

TrendlineEstimator::TrendlineEstimator(size_t window_size,
                                       double smoothing_coef,
                                       double threshold_gain)
    : window_size_(window_size),
      smoothing_coef_(smoothing_coef),
      threshold_gain_(threshold_gain) {}

std::optional<double> TrendlineEstimator::LinearFitSlope(
    const std::deque<PacketTiming>& packets) const {
  if (packets.size() < 2) {
    return std::nullopt;
  }
  double sum_x = 0.0;
  double sum_y = 0.0;
  for (const auto& pkt : packets) {
    sum_x += pkt.arrival_time_ms;
    sum_y += pkt.smoothed_delay_ms;
  }
  const double x_avg = sum_x / static_cast<double>(packets.size());
  const double y_avg = sum_y / static_cast<double>(packets.size());

  double numerator = 0.0;
  double denominator = 0.0;
  for (const auto& pkt : packets) {
    const double x = pkt.arrival_time_ms;
    const double y = pkt.smoothed_delay_ms;
    numerator += (x - x_avg) * (y - y_avg);
    denominator += (x - x_avg) * (x - x_avg);
  }
  if (denominator == 0.0) {
    return std::nullopt;
  }
  return numerator / denominator;
}

void TrendlineEstimator::Update(TimeDelta recv_delta,
                                TimeDelta send_delta,
                                Timestamp /*send_time*/,
                                Timestamp arrival_time,
                                size_t /*packet_size*/,
                                bool calculated_deltas) {
  if (!calculated_deltas) {
    return;
  }
  const double delta_ms = (recv_delta - send_delta).ms_double();
  num_of_deltas_ = std::min(num_of_deltas_ + 1, 1000);
  if (first_arrival_time_.IsMinusInfinity()) {
    first_arrival_time_ = arrival_time;
  }

  accumulated_delay_ms_ += delta_ms;
  smoothed_delay_ms_ = smoothing_coef_ * smoothed_delay_ms_ +
                       (1.0 - smoothing_coef_) * accumulated_delay_ms_;

  delay_hist_.push_back(
      PacketTiming{(arrival_time - first_arrival_time_).ms_double(),
                   smoothed_delay_ms_, accumulated_delay_ms_});
  if (delay_hist_.size() > window_size_) {
    delay_hist_.pop_front();
  }

  double trend = prev_trend_;
  if (delay_hist_.size() == window_size_) {
    trend = LinearFitSlope(delay_hist_).value_or(trend);
  }
  Detect(trend, send_delta.ms_double(), arrival_time);
}

void TrendlineEstimator::Detect(double trend, double ts_delta, Timestamp now) {
  if (num_of_deltas_ < 2) {
    hypothesis_ = BandwidthUsage::kBwNormal;
    return;
  }
  const double modified_trend =
      std::min(num_of_deltas_, 60) * trend * threshold_gain_;

  if (modified_trend > threshold_) {
    if (time_over_using_ms_ == -1.0) {
      time_over_using_ms_ = ts_delta / 2.0;
    } else {
      time_over_using_ms_ += ts_delta;
    }
    ++overuse_counter_;
    if (time_over_using_ms_ > overusing_time_threshold_ms_ &&
        overuse_counter_ > 1) {
      if (trend >= prev_trend_) {
        time_over_using_ms_ = 0.0;
        overuse_counter_ = 0;
        hypothesis_ = BandwidthUsage::kBwOverusing;
      } else if (trend <= 0.0) {
        hypothesis_ = BandwidthUsage::kBwNormal;
      }
    }
  } else if (modified_trend < -threshold_) {
    time_over_using_ms_ = -1.0;
    overuse_counter_ = 0;
    hypothesis_ = BandwidthUsage::kBwUnderusing;
  } else {
    time_over_using_ms_ = -1.0;
    overuse_counter_ = 0;
    hypothesis_ = BandwidthUsage::kBwNormal;
  }
  prev_trend_ = trend;
  UpdateThreshold(modified_trend, now);
}

void TrendlineEstimator::UpdateThreshold(double modified_trend, Timestamp now) {
  if (last_update_time_.IsMinusInfinity()) {
    last_update_time_ = now;
  }
  if (std::fabs(modified_trend) > threshold_ + 15.0) {
    last_update_time_ = now;
    return;
  }
  const double k = (std::fabs(modified_trend) < threshold_) ? k_down_ : k_up_;
  const int64_t time_delta_ms =
      std::clamp<int64_t>((now - last_update_time_).ms(), 0, 100);
  threshold_ += k * (std::fabs(modified_trend) - threshold_) *
                static_cast<double>(time_delta_ms);
  threshold_ = std::clamp(threshold_, 6.0, 600.0);
  last_update_time_ = now;
}

// ======================= 3. AckedBitrateEstimator 已确认码率估计与 AlrDetector =======================

void AckedBitrateEstimator::IncomingPacketFeedbackVector(
    const std::vector<PacketResult>& packet_feedback_vector) {
  for (const auto& pkt : packet_feedback_vector) {
    if (!pkt.IsReceived()) {
      continue;
    }
    if (alr_ended_time_.IsFinite() &&
        pkt.sent_packet.send_time > alr_ended_time_) {
      bitrate_estimate_var_ += 200.0f;
      alr_ended_time_ = Timestamp::MinusInfinity();
    }
    const int window_ms = (bitrate_estimate_kbps_ < 0.0f) ? 500 : 150;
    UpdateWindow(pkt.receive_time, pkt.sent_packet.size, window_ms);
  }
}

void AckedBitrateEstimator::UpdateWindow(Timestamp now,
                                         DataSize bytes,
                                         int rate_window_ms) {
  if (prev_time_.IsFinite() && now < prev_time_) {
    prev_time_ = Timestamp::MinusInfinity();
    sum_bytes_ = 0;
    current_window_ = Timestamp::Zero();
  }
  if (prev_time_.IsFinite()) {
    // 兼容 < 7 fps 低帧率监控/图传场景：仅当静默间隔超过 1 秒时才清空滑动窗口，杜绝 200ms 帧间隔永远无法累积样本。
    if (now - prev_time_ > TimeDelta::Seconds(1)) {
      sum_bytes_ = 0;
      current_window_ = Timestamp::Zero();
    } else {
      current_window_ = current_window_ + (now - prev_time_);
    }
  } else {
    current_window_ = Timestamp::Zero();
  }
  prev_time_ = now;
  sum_bytes_ += static_cast<int>(bytes.bytes());

  if (current_window_.us() < static_cast<int64_t>(rate_window_ms) * 1000) {
    return;
  }
  const float actual_window_ms =
      std::max(1.0f, static_cast<float>(current_window_.us()) / 1000.0f);
  const float bitrate_sample_kbps =
      8.0f * static_cast<float>(sum_bytes_) / actual_window_ms;
  current_window_ = Timestamp::Zero();
  sum_bytes_ = 0;

  if (bitrate_estimate_kbps_ < 0.0f) {
    bitrate_estimate_kbps_ = bitrate_sample_kbps;
    return;
  }

  const float sample_uncertainty =
      10.0f * std::fabs(bitrate_estimate_kbps_ - bitrate_sample_kbps) /
      std::max(bitrate_estimate_kbps_, 1.0f);
  const float sample_var = sample_uncertainty * sample_uncertainty;
  const float pred_var = bitrate_estimate_var_ + 5.0f;
  bitrate_estimate_kbps_ = (sample_var * bitrate_estimate_kbps_ +
                            pred_var * bitrate_sample_kbps) /
                           (sample_var + pred_var);
  bitrate_estimate_kbps_ = std::max(bitrate_estimate_kbps_, 10.0f);
  bitrate_estimate_var_ = (sample_var * pred_var) / (sample_var + pred_var);
}

std::optional<DataRate> AckedBitrateEstimator::bitrate() const {
  if (bitrate_estimate_kbps_ < 0.0f) {
    return std::nullopt;
  }
  return DataRate::BitsPerSec(
      static_cast<int64_t>(bitrate_estimate_kbps_ * 1000.0f));
}

std::optional<DataRate> AckedBitrateEstimator::PeekRate() const {
  return bitrate();
}

AlrDetector::AlrDetector() : alr_budget_(0, true) {}

void AlrDetector::SetEstimatedBitrate(DataRate bitrate) {
  const int target_kbps = static_cast<int>(bitrate.kbps() * 0.65);
  alr_budget_.set_target_rate_kbps(target_kbps);
}

void AlrDetector::OnBytesSent(size_t bytes_sent, Timestamp send_time) {
  if (last_send_time_.IsMinusInfinity()) {
    last_send_time_ = send_time;
    return;
  }
  const int64_t delta_us =
      std::max<int64_t>(0, (send_time - last_send_time_).us());
  last_send_time_ = send_time;

  alr_budget_.UseBudget(bytes_sent);
  alr_budget_.IncreaseBudgetUs(delta_us);

  if (alr_budget_.budget_ratio() > 0.80 && !alr_started_time_.has_value()) {
    alr_started_time_ = send_time;
    RTC_LOG(kVerbose) << "Entered Application-Limited Region (ALR)";
  } else if (alr_budget_.budget_ratio() < 0.50 &&
             alr_started_time_.has_value()) {
    alr_started_time_.reset();
    RTC_LOG(kVerbose) << "Exited Application-Limited Region (ALR)";
  }
}

// ======================= 4. AimdRateControl AIMD 码率控制 =======================

AimdRateControl::AimdRateControl(DataRate min_bitrate,
                                 DataRate max_bitrate,
                                 DataRate start_bitrate)
    : min_configured_bitrate_(std::max(DataRate::Zero(), min_bitrate)),
      max_configured_bitrate_(std::max(min_configured_bitrate_, max_bitrate)),
      current_bitrate_(std::clamp(start_bitrate,
                                  min_configured_bitrate_,
                                  max_configured_bitrate_)),
      bitrate_is_initialized_(start_bitrate > DataRate::Zero()) {}

void AimdRateControl::SetStartBitrate(DataRate start_bitrate) {
  current_bitrate_ =
      std::clamp(start_bitrate, min_configured_bitrate_, max_configured_bitrate_);
  bitrate_is_initialized_ = true;
}

void AimdRateControl::SetCapacityEstimate(DataRate link_capacity) {
  if (link_capacity > DataRate::Zero()) {
    link_capacity_estimate_kbps_ = link_capacity;
  }
}

void AimdRateControl::SetEstimate(DataRate bitrate, Timestamp at_time) {
  bitrate_is_initialized_ = true;
  const DataRate prev = current_bitrate_;
  current_bitrate_ =
      std::clamp(bitrate, min_configured_bitrate_, max_configured_bitrate_);
  time_last_bitrate_change_ = at_time;
  if (current_bitrate_ < prev) {
    time_last_bitrate_decrease_ = at_time;
  } else if (link_capacity_estimate_kbps_.has_value() &&
             current_bitrate_ > *link_capacity_estimate_kbps_) {
    link_capacity_estimate_kbps_.reset();
  }
}

void AimdRateControl::SetMinMaxBitrate(DataRate min_bitrate,
                                       DataRate max_bitrate) {
  min_configured_bitrate_ = std::max(DataRate::Zero(), min_bitrate);
  max_configured_bitrate_ = std::max(min_configured_bitrate_, max_bitrate);
  current_bitrate_ = std::clamp(current_bitrate_, min_configured_bitrate_,
                                max_configured_bitrate_);
}

bool AimdRateControl::TimeToReduceFurther(
    Timestamp at_time,
    DataRate estimated_throughput) const {
  const TimeDelta reduction_interval =
      std::clamp(rtt_, TimeDelta::Millis(10), TimeDelta::Millis(200));
  if (at_time - time_last_bitrate_change_ >= reduction_interval) {
    return true;
  }
  return estimated_throughput < current_bitrate_ * 0.5;
}

DataRate AimdRateControl::Update(BandwidthUsage bw_state,
                                 std::optional<DataRate> estimated_throughput,
                                 Timestamp at_time) {
  if (!bitrate_is_initialized_ && estimated_throughput.has_value()) {
    if (time_first_throughput_estimate_.IsMinusInfinity()) {
      time_first_throughput_estimate_ = at_time;
    } else if (at_time - time_first_throughput_estimate_ >
               TimeDelta::Seconds(3)) {
      current_bitrate_ = *estimated_throughput;
      bitrate_is_initialized_ = true;
    }
  }

  ChangeState(bw_state, at_time);
  if (time_last_bitrate_change_.IsMinusInfinity()) {
    time_last_bitrate_change_ = at_time;
  }

  const DataRate throughput = estimated_throughput.value_or(current_bitrate_);

  switch (rate_control_state_) {
    case RateControlState::kRcHold:
      break;

    case RateControlState::kRcIncrease: {
      if (link_capacity_estimate_kbps_.has_value() &&
          throughput >
              *link_capacity_estimate_kbps_ +
                  DataRate::KilobitsPerSec(static_cast<int64_t>(
                      3.0 * std::sqrt(var_max_bitrate_kbps_) *
                      link_capacity_estimate_kbps_->kbps()))) {
        link_capacity_estimate_kbps_.reset();
      }

      DataRate increased = current_bitrate_;
      if (link_capacity_estimate_kbps_.has_value()) {
        increased += AdditiveRateIncrease(at_time, time_last_bitrate_change_);
      } else {
        increased = MultiplicativeRateIncrease(
            at_time, time_last_bitrate_change_, current_bitrate_);
      }
      if (estimated_throughput.has_value()) {
        const DataRate upper_bound =
            (*estimated_throughput * 1.5) + DataRate::KilobitsPerSec(20);
        if (increased > current_bitrate_ && increased > upper_bound) {
          increased = std::max(current_bitrate_, upper_bound);
        }
      }
      current_bitrate_ = std::min(increased, max_configured_bitrate_);
      time_last_bitrate_change_ = at_time;
      break;
    }

    case RateControlState::kRcDecrease: {
      DataRate decreased = throughput * beta_;
      if (decreased > current_bitrate_) {
        if (link_capacity_estimate_kbps_.has_value()) {
          decreased = *link_capacity_estimate_kbps_ * beta_;
        }
        decreased = std::min(decreased, current_bitrate_ * beta_);
      }

      const double sample_kbps = static_cast<double>(throughput.kbps());
      if (!link_capacity_estimate_kbps_.has_value()) {
        link_capacity_estimate_kbps_ = throughput;
      } else {
        const double norm =
            std::max<double>(link_capacity_estimate_kbps_->kbps(), 1.0);
        const double err =
            (link_capacity_estimate_kbps_->kbps() - sample_kbps) / norm;
        var_max_bitrate_kbps_ =
            std::clamp(0.95 * var_max_bitrate_kbps_ + 0.05 * err * err, 0.01,
                       0.5);
        link_capacity_estimate_kbps_ = DataRate::KilobitsPerSec(
            static_cast<int64_t>(0.90 * link_capacity_estimate_kbps_->kbps() +
                                 0.10 * sample_kbps));
      }

      const DataRate prev_rate = current_bitrate_;
      bitrate_is_initialized_ = true;
      current_bitrate_ = std::clamp(decreased, min_configured_bitrate_,
                                    max_configured_bitrate_);
      RTC_LOG(kInfo) << "GoogCC AIMD delay-overuse backoff: "
                     << prev_rate.kbps() << " kbps -> "
                     << current_bitrate_.kbps()
                     << " kbps (acked=" << throughput.kbps() << " kbps)";
      rate_control_state_ = RateControlState::kRcHold;
      time_last_bitrate_change_ = at_time;
      time_last_bitrate_decrease_ = at_time;
      break;
    }
  }
  return current_bitrate_;
}

DataRate AimdRateControl::MultiplicativeRateIncrease(
    Timestamp at_time,
    Timestamp last_time,
    DataRate current_bitrate) const {
  double alpha = 1.08;
  double seconds = 1.0;
  if (last_time.IsFinite()) {
    seconds = std::clamp((at_time - last_time).seconds_double(), 0.0, 1.0);
    alpha = std::pow(alpha, seconds);
  }
  const DataRate min_inc =
      DataRate::BitsPerSec(static_cast<int64_t>(1000.0 * seconds));
  const DataRate inc = std::max(current_bitrate * (alpha - 1.0), min_inc);
  return current_bitrate + inc;
}

DataRate AimdRateControl::AdditiveRateIncrease(Timestamp at_time,
                                               Timestamp last_time) const {
  const double time_delta_s =
      last_time.IsFinite()
          ? std::clamp((at_time - last_time).seconds_double(), 0.0, 1.0)
          : 0.0;
  const double response_time_s = 0.100 + std::max(0.0, rtt_.seconds_double());
  constexpr double kAvgPacketBits = 1100.0 * 8.0;
  const double bits_per_second_rate =
      std::max(4000.0, kAvgPacketBits / response_time_s);
  return DataRate::BitsPerSec(
      static_cast<int64_t>(bits_per_second_rate * time_delta_s));
}

void AimdRateControl::ChangeState(BandwidthUsage bw_state, Timestamp at_time) {
  switch (bw_state) {
    case BandwidthUsage::kBwNormal:
      if (rate_control_state_ == RateControlState::kRcHold) {
        time_last_bitrate_change_ = at_time;
        rate_control_state_ = RateControlState::kRcIncrease;
      }
      break;
    case BandwidthUsage::kBwOverusing:
      if (rate_control_state_ != RateControlState::kRcDecrease) {
        rate_control_state_ = RateControlState::kRcDecrease;
      }
      break;
    case BandwidthUsage::kBwUnderusing:
      rate_control_state_ = RateControlState::kRcHold;
      break;
  }
}

// ======================= 5. SendSideBandwidthEstimation 发送端带宽估计 =======================

SendSideBandwidthEstimation::SendSideBandwidthEstimation(DataRate min_bitrate,
                                                         DataRate max_bitrate,
                                                         DataRate start_bitrate)
    : min_bitrate_(std::max(DataRate::Zero(), min_bitrate)),
      max_bitrate_(std::max(min_bitrate_, max_bitrate)),
      current_target_(std::clamp(start_bitrate, min_bitrate_, max_bitrate_)) {}

void SendSideBandwidthEstimation::UpdateReceiverReport(Timestamp at_time,
                                                       uint8_t fraction_lost,
                                                       TimeDelta rtt) {
  last_fraction_loss_ = fraction_lost;
  if (rtt > TimeDelta::Zero()) {
    last_rtt_ = rtt;
  }
  last_loss_feedback_ = at_time;
  last_loss_packet_report_ = at_time;
  UpdateEstimate(at_time);
}

void SendSideBandwidthEstimation::UpdatePacketsLost(int64_t packets_lost,
                                                    int64_t number_of_packets,
                                                    Timestamp at_time) {
  last_loss_feedback_ = at_time;
  lost_packets_since_last_loss_update_ += packets_lost;
  expected_packets_since_last_loss_update_ += number_of_packets;

  if (expected_packets_since_last_loss_update_ < 12) {
    return;
  }
  const int64_t lost_q8 = std::clamp<int64_t>(
      (lost_packets_since_last_loss_update_ * 256) /
          expected_packets_since_last_loss_update_,
      0, 255);
  last_fraction_loss_ = static_cast<uint8_t>(lost_q8);
  last_loss_packet_report_ = at_time;
  lost_packets_since_last_loss_update_ = 0;
  expected_packets_since_last_loss_update_ = 0;
  UpdateEstimate(at_time);
}

void SendSideBandwidthEstimation::UpdateDelayBasedEstimate(Timestamp at_time,
                                                           DataRate bitrate) {
  delay_based_limit_ =
      bitrate > DataRate::Zero() ? bitrate : DataRate::Infinity();
  UpdateEstimate(at_time);
}

void SendSideBandwidthEstimation::UpdateReceiverEstimate(Timestamp at_time,
                                                         DataRate bandwidth) {
  receiver_limit_ =
      bandwidth > DataRate::Zero() ? bandwidth : DataRate::Infinity();
  UpdateEstimate(at_time);
}

void SendSideBandwidthEstimation::ApplyProbeBitrate(Timestamp at_time,
                                                    DataRate bitrate) {
  delay_based_limit_ =
      bitrate > DataRate::Zero() ? bitrate : DataRate::Infinity();
  const DataRate effective_max = std::max(
      min_bitrate_,
      receiver_limit_.IsFinite() ? std::min(max_bitrate_, receiver_limit_)
                                 : max_bitrate_);
  // 当主动探测簇在当前低丢包条件下实测到更高的可用带宽时，解除陈旧的丢包限速状态并对齐目标码率。
  if (last_fraction_loss_ <= 12 && bitrate > current_target_) {
    is_loss_limited_ = false;
    current_target_ = std::clamp(bitrate, min_bitrate_, effective_max);
    time_last_loss_ramp_ = at_time;
    return;
  }
  UpdateEstimate(at_time);
}

void SendSideBandwidthEstimation::SetAcknowledgedRate(
    std::optional<DataRate> acked_rate,
    Timestamp /*at_time*/) {
  acknowledged_rate_ = acked_rate;
}

void SendSideBandwidthEstimation::UpdateEstimate(Timestamp at_time) {
  // 若超过 1.5 秒未收到新的高丢包统计，自动衰减陈旧丢包率，防止定时器基于旧丢包率锁死码率。
  if (last_loss_packet_report_.IsFinite() &&
      (at_time - last_loss_packet_report_) > TimeDelta::Millis(1500) &&
      last_fraction_loss_ > 0) {
    last_fraction_loss_ = 0;
  }

  const DataRate effective_max = std::max(
      min_bitrate_,
      receiver_limit_.IsFinite() ? std::min(max_bitrate_, receiver_limit_)
                                 : max_bitrate_);

  if (!is_loss_limited_ &&
      (!last_loss_feedback_.IsFinite() || last_fraction_loss_ <= 26)) {
    const DataRate uncapped = delay_based_limit_.IsFinite()
                                  ? delay_based_limit_
                                  : current_target_;
    current_target_ = std::clamp(uncapped, min_bitrate_, effective_max);
    time_last_loss_ramp_ = at_time;
    return;
  }

  DataRate new_target = current_target_;
  if (last_loss_feedback_.IsFinite()) {
    const bool has_fresh_loss_report =
        last_loss_packet_report_.IsFinite() &&
        (time_last_decrease_.IsMinusInfinity() ||
         last_loss_packet_report_ > time_last_decrease_);
    if (last_fraction_loss_ > 26 && has_fresh_loss_report) {
      const TimeDelta min_decrease_interval =
          TimeDelta::Millis(300) + last_rtt_;
      if (time_last_decrease_.IsMinusInfinity() ||
          (at_time - time_last_decrease_) >= min_decrease_interval) {
        const double loss = static_cast<double>(last_fraction_loss_) / 256.0;
        DataRate base = current_target_;
        if (acknowledged_rate_.has_value()) {
          base = std::max(*acknowledged_rate_, current_target_ * 0.7);
        }
        // 高丢包退避分支严禁反向上调目标码率（防止过时的历史吞吐峰值在丢包率 > 10% 时把码率推高）。
        new_target =
            std::min(current_target_, base * std::max(0.5, 1.0 - 0.5 * loss));
        is_loss_limited_ = true;
        time_last_decrease_ = at_time;
        time_last_loss_ramp_ = at_time;
        RTC_LOG(kWarning) << "SendSideBWE high packet loss ("
                          << static_cast<int>(loss * 100.0)
                          << "%), reducing target to " << new_target.kbps()
                          << " kbps";
      }
    } else if (last_fraction_loss_ <= 12) {
      // 丢包缓解后，按时间步进执行乘性加性码率恢复。
      const double dt_sec =
          time_last_loss_ramp_.IsFinite()
              ? std::clamp((at_time - time_last_loss_ramp_).seconds_double(),
                           0.0, 1.0)
              : 0.0;
      if (dt_sec >= 0.025) {
        time_last_loss_ramp_ = at_time;
        const DataRate stepped =
            current_target_ * std::pow(1.08, dt_sec) +
            DataRate::BitsPerSec(static_cast<int64_t>(4000.0 * dt_sec));
        new_target = std::min(delay_based_limit_, stepped);
        if (delay_based_limit_.IsFinite() && new_target >= delay_based_limit_) {
          is_loss_limited_ = false;
        }
      }
    }
  }

  new_target = std::min(new_target, delay_based_limit_);
  current_target_ = std::clamp(new_target, min_bitrate_, effective_max);
}

// ======================= 5b. ProbeBitrateEstimator 探测码率估计 =======================

void ProbeBitrateEstimator::EraseOldClusters(Timestamp timestamp) {
  for (auto it = clusters_.begin(); it != clusters_.end();) {
    if (it->second.last_receive.IsFinite() &&
        it->second.last_receive + TimeDelta::Seconds(1) < timestamp) {
      it = clusters_.erase(it);
    } else {
      ++it;
    }
  }
  while (clusters_.size() > 32) {
    clusters_.erase(clusters_.begin());
  }
}

std::optional<DataRate> ProbeBitrateEstimator::HandleProbeAndEstimateBitrate(
    const PacketResult& packet_feedback) {
  const int cluster_id = packet_feedback.sent_packet.pacing_info.probe_cluster_id;
  if (cluster_id == PacedPacketInfo::kNotAProbe ||
      cluster_id <= max_consumed_cluster_id_ ||
      !packet_feedback.IsReceived()) {
    return std::nullopt;
  }

  EraseOldClusters(packet_feedback.receive_time);
  AggregatedCluster* cluster = &clusters_[cluster_id];

  if (packet_feedback.sent_packet.send_time < cluster->first_send) {
    cluster->first_send = packet_feedback.sent_packet.send_time;
  }
  if (!cluster->last_send.IsFinite() ||
      packet_feedback.sent_packet.send_time >
          cluster->last_send + TimeDelta::Micros(250)) {
    cluster->last_send = packet_feedback.sent_packet.send_time;
    cluster->size_last_send = packet_feedback.sent_packet.size;
  } else if (packet_feedback.sent_packet.send_time >=
             cluster->last_send - TimeDelta::Micros(250)) {
    cluster->last_send =
        std::max(cluster->last_send, packet_feedback.sent_packet.send_time);
    cluster->size_last_send += packet_feedback.sent_packet.size;
  }
  if (!cluster->first_receive.IsFinite() ||
      packet_feedback.receive_time + TimeDelta::Micros(250) <
          cluster->first_receive) {
    cluster->first_receive = packet_feedback.receive_time;
    cluster->size_first_receive = packet_feedback.sent_packet.size;
  } else if (packet_feedback.receive_time <=
             cluster->first_receive + TimeDelta::Micros(250)) {
    cluster->first_receive =
        std::min(cluster->first_receive, packet_feedback.receive_time);
    cluster->size_first_receive += packet_feedback.sent_packet.size;
  }
  if (packet_feedback.receive_time > cluster->last_receive) {
    cluster->last_receive = packet_feedback.receive_time;
  }
  cluster->size_total += packet_feedback.sent_packet.size;
  cluster->num_probes += 1;

  const int min_probes =
      std::max(3, packet_feedback.sent_packet.pacing_info.probe_cluster_min_probes);
  const DataSize min_bytes = DataSize::Bytes(std::max(
      400, packet_feedback.sent_packet.pacing_info.probe_cluster_min_bytes));
  if (cluster->num_probes < min_probes || cluster->size_total < min_bytes) {
    return std::nullopt;
  }

  const TimeDelta send_interval = cluster->last_send - cluster->first_send;
  const TimeDelta receive_interval =
      cluster->last_receive - cluster->first_receive;
  if (send_interval <= TimeDelta::Zero() ||
      receive_interval <= TimeDelta::Zero()) {
    return std::nullopt;
  }

  const DataSize send_size = cluster->size_total - cluster->size_last_send;
  const DataSize receive_size =
      cluster->size_total - cluster->size_first_receive;
  if (send_size <= DataSize::Zero() || receive_size <= DataSize::Zero()) {
    return std::nullopt;
  }

  const DataRate send_rate = send_size / send_interval;
  const DataRate receive_rate = receive_size / receive_interval;
  const double ratio =
      static_cast<double>(receive_rate.bps()) /
      std::max<double>(1.0, static_cast<double>(send_rate.bps()));
  if (ratio > 2.0) {
    return std::nullopt;
  }

  DataRate res = std::min(send_rate, receive_rate);
  if (receive_rate < send_rate * 0.85) {
    // 探测期间链路饱和：此时接收速率即反映瓶颈链路容量。
    res = receive_rate * 0.95;
    last_probe_saturated_ = true;
  } else {
    last_probe_saturated_ = false;
  }

  estimated_data_rate_ = res;
  last_estimated_cluster_id_ = cluster_id;
  RTC_LOG(kVerbose) << "ProbeBitrateEstimator cluster=" << cluster_id
                    << " send_kbps=" << send_rate.kbps()
                    << " recv_kbps=" << receive_rate.kbps()
                    << " estimated_kbps=" << res.kbps();
  return res;
}

std::optional<DataRate>
ProbeBitrateEstimator::FetchAndResetLastEstimatedBitrate() {
  std::optional<DataRate> est = estimated_data_rate_;
  if (last_estimated_cluster_id_.has_value()) {
    max_consumed_cluster_id_ =
        std::max(max_consumed_cluster_id_, *last_estimated_cluster_id_);
    clusters_.erase(*last_estimated_cluster_id_);
    last_estimated_cluster_id_.reset();
  }
  estimated_data_rate_.reset();
  return est;
}

// ======================= 6. ProbeController 带宽探测控制器 =======================

std::vector<ProbeClusterConfig> ProbeController::SetBitrates(
    DataRate /*min_bitrate*/,
    DataRate start_bitrate,
    DataRate max_bitrate,
    Timestamp at_time) {
  start_bitrate_ = start_bitrate;
  max_bitrate_ = max_bitrate;
  if (state_ == State::kInit && start_bitrate_ > DataRate::Zero()) {
    return InitiateProbing(
        at_time, {start_bitrate_ * 3.0, start_bitrate_ * 6.0}, true);
  }
  return {};
}

std::vector<ProbeClusterConfig> ProbeController::SetEstimatedBitrate(
    DataRate bitrate,
    bool bwe_limited_due_to_packet_loss,
    Timestamp at_time) {
  estimated_bitrate_ = bitrate;
  if (bwe_limited_due_to_packet_loss) {
    state_ = State::kProbingComplete;
    return {};
  }
  if (state_ == State::kWaitingForProbingResult &&
      bitrate >= min_bitrate_to_probe_further_) {
    return InitiateProbing(at_time, {bitrate * 2.0}, true);
  }
  return {};
}

void ProbeController::set_alr_start_time(
    std::optional<Timestamp> alr_start_time) {
  if (alr_start_time.has_value()) {
    alr_end_time_.reset();
    pending_alr_exit_probe_ = false;
  } else if (alr_start_time_.has_value()) {
    pending_alr_exit_probe_ = true;
  }
  alr_start_time_ = alr_start_time;
}

std::vector<ProbeClusterConfig> ProbeController::RequestProbe(
    Timestamp at_time) {
  const bool in_alr_or_recently_exited =
      alr_start_time_.has_value() || pending_alr_exit_probe_ ||
      (alr_end_time_.has_value() && at_time.IsFinite() &&
       alr_end_time_->IsFinite() &&
       (at_time - *alr_end_time_) < TimeDelta::Seconds(3));
  if (in_alr_or_recently_exited && estimated_bitrate_ > DataRate::Zero()) {
    pending_alr_exit_probe_ = false;
    alr_end_time_.reset();
    if (state_ == State::kWaitingForProbingResult) {
      return {};
    }
    const DataRate suggested = std::min(max_bitrate_, estimated_bitrate_ * 2.0);
    if (suggested > estimated_bitrate_) {
      return InitiateProbing(at_time, {suggested}, true);
    }
  }
  return {};
}

void ProbeController::NotifyProbeResult(DataRate probe_rate, bool saturated) {
  if (probe_rate <= DataRate::Zero()) {
    return;
  }
  if (!saturated &&
      (last_saturated_probe_rate_ <= DataRate::Zero() ||
       probe_rate > last_saturated_probe_rate_ * 1.12)) {
    // 探测未饱和且显著突破前次瓶颈上限，说明物理容量已恢复，立即清零退避计数加速连环探测。
    consecutive_saturated_probes_ = 0;
    last_saturated_probe_rate_ = DataRate::Zero();
    return;
  }
  if (saturated) {
    if (last_saturated_probe_rate_ > DataRate::Zero() &&
        std::abs((probe_rate - last_saturated_probe_rate_).bps()) <=
            last_saturated_probe_rate_.bps() * 18 / 100) {
      consecutive_saturated_probes_ =
          std::min(consecutive_saturated_probes_ + 1, 4);
    } else {
      consecutive_saturated_probes_ = 1;
    }
    last_saturated_probe_rate_ = probe_rate;
  }
}

std::vector<ProbeClusterConfig> ProbeController::Process(Timestamp at_time) {
  // 对齐上游 WebRTC kMaxWaitingTimeForProbingResult (1s)：防止探测包丢失或过载抑制导致状态永久卡在等待态。
  if (state_ == State::kWaitingForProbingResult &&
      time_last_probing_initiated_.IsFinite() &&
      (at_time - time_last_probing_initiated_) >= TimeDelta::Seconds(1)) {
    state_ = State::kProbingComplete;
    min_bitrate_to_probe_further_ = DataRate::Infinity();
  }

  if (alr_start_time_.has_value() && estimated_bitrate_ > DataRate::Zero() &&
      (time_last_probing_initiated_.IsMinusInfinity() ||
       (at_time - time_last_probing_initiated_) >= TimeDelta::Seconds(5))) {
    const DataRate probe_rate =
        std::min(max_bitrate_, estimated_bitrate_ * 2.0);
    if (probe_rate > estimated_bitrate_ * 1.15) {
      return InitiateProbing(at_time, {probe_rate}, true);
    }
  }
  // 拥塞降码率后的自适应退避恢复探测：
  //   - 初次探测采用 1.2s / 1.85x 快速验证链路是否已恢复；
  //   - 若连续探测均卡在同一饱和容量上限，则自动退避间隔（1.2s -> 1.7s -> 2.2s -> 2.6s）
  //     并收敛探测幅度至温和微探（1.30x / 10ms / 4包），彻底消除窄带稳态下每 1.2s 一次的人为过载锯齿；
  //   - 一旦微探未饱和（物理带宽打开），NotifyProbeResult 立即清零退避并链式触发 2.0x 快速拉起。
  if (state_ == State::kProbingComplete &&
      estimated_bitrate_ > DataRate::Zero() &&
      estimated_bitrate_ < max_bitrate_ * 0.75) {
    int64_t interval_ms = 1200;
    double probe_gain = 1.85;
    TimeDelta probe_dur = TimeDelta::Millis(15);
    int probe_cnt = 5;
    if (consecutive_saturated_probes_ == 1) {
      interval_ms = 1700;
      probe_gain = 1.38;
      probe_dur = TimeDelta::Millis(10);
      probe_cnt = 4;
    } else if (consecutive_saturated_probes_ == 2) {
      interval_ms = 2200;
      probe_gain = 1.30;
      probe_dur = TimeDelta::Millis(10);
      probe_cnt = 4;
    } else if (consecutive_saturated_probes_ >= 3) {
      interval_ms = 2600;
      probe_gain = 1.26;
      probe_dur = TimeDelta::Millis(10);
      probe_cnt = 4;
    }
    if (time_last_probing_initiated_.IsMinusInfinity() ||
        (at_time - time_last_probing_initiated_) >=
            TimeDelta::Millis(interval_ms)) {
      const DataRate probe_rate =
          std::min(max_bitrate_, estimated_bitrate_ * probe_gain);
      if (probe_rate > estimated_bitrate_ * 1.15) {
        return InitiateProbing(at_time, {probe_rate}, true, probe_dur,
                               probe_cnt);
      }
    }
  }
  return {};
}

std::vector<ProbeClusterConfig> ProbeController::InitiateProbing(
    Timestamp now,
    std::vector<DataRate> bitrates_to_probe,
    bool probe_further,
    TimeDelta cluster_duration,
    int probe_count) {
  std::vector<ProbeClusterConfig> pending;
  for (DataRate rate : bitrates_to_probe) {
    rate = std::min(rate, max_bitrate_);
    if (rate <= DataRate::Zero()) {
      continue;
    }

    ProbeClusterConfig cfg;
    cfg.at_time = now;
    cfg.target_data_rate = rate;
    cfg.target_duration = cluster_duration;
    cfg.target_probe_count = probe_count;
    cfg.id = next_probe_cluster_id_++;
    pending.push_back(cfg);
  }
  time_last_probing_initiated_ = now;
  if (probe_further && !pending.empty()) {
    state_ = State::kWaitingForProbingResult;
    min_bitrate_to_probe_further_ = pending.back().target_data_rate * 0.7;
  } else {
    state_ = State::kProbingComplete;
    min_bitrate_to_probe_further_ = DataRate::Infinity();
  }
  return pending;
}

// ======================= 7. TransportFeedbackAdapter 传输反馈适配器 =======================

void TransportFeedbackAdapter::AddPacket(uint16_t transport_seq_num,
                                         DataSize packet_size,
                                         const PacedPacketInfo& pacing_info,
                                         Timestamp /*creation_time*/) {
  const int64_t unwrapped = seq_unwrapper_.Unwrap(transport_seq_num);
  PacketFeedbackRecord rec;
  rec.sent.sequence_number = unwrapped;
  rec.sent.size = packet_size;
  rec.sent.pacing_info = pacing_info;
  history_[unwrapped] = rec;

  while (history_.size() > 4096) {
    if (history_.begin()->second.in_flight) {
      in_flight_bytes_ =
          std::max(DataSize::Zero(),
                   in_flight_bytes_ - history_.begin()->second.sent.size);
    }
    history_.erase(history_.begin());
  }
}

std::optional<SentPacket> TransportFeedbackAdapter::ProcessSentPacket(
    uint16_t transport_seq_num,
    Timestamp send_time) {
  const int64_t unwrapped = seq_unwrapper_.PeekUnwrap(transport_seq_num);
  const auto it = history_.find(unwrapped);
  if (it == history_.end()) {
    return std::nullopt;
  }
  auto& rec = it->second;
  const bool first_send = rec.sent.send_time.IsMinusInfinity();
  rec.sent.send_time = send_time;
  rec.sent.prior_unacked_data = in_flight_bytes_;
  if (first_send && !rec.has_been_acked && !rec.reported_lost) {
    rec.in_flight = true;
    in_flight_bytes_ += rec.sent.size;
  }
  rec.sent.data_in_flight = in_flight_bytes_;
  return rec.sent;
}

std::optional<TransportPacketsFeedback>
TransportFeedbackAdapter::ProcessTransportFeedback(
    const RtcpTransportFeedback& feedback,
    Timestamp feedback_receive_time) {
  if (feedback.num_seq_no() == 0) {
    return std::nullopt;
  }
  TransportPacketsFeedback msg;
  msg.feedback_time = feedback_receive_time;
  msg.prior_in_flight = in_flight_bytes_;

  // 对 24 位 TWCC 基准时间刻度（单位 64ms）执行模 2^24 单调展开，消除跨 6.21 天边界的时间跳变。
  constexpr int64_t kTwccBaseTickUs = 64000;
  constexpr int64_t kTwccMod = int64_t{1} << 24;
  const int64_t wire_ref_ticks =
      (feedback.BaseTime().us() / kTwccBaseTickUs) & (kTwccMod - 1);
  if (!last_unwrapped_ref_ticks_.has_value()) {
    last_unwrapped_ref_ticks_ = wire_ref_ticks;
  } else {
    int64_t diff =
        (wire_ref_ticks - (*last_unwrapped_ref_ticks_ & (kTwccMod - 1))) &
        (kTwccMod - 1);
    if (diff >= (kTwccMod / 2)) {
      diff -= kTwccMod;
    }
    *last_unwrapped_ref_ticks_ += diff;
  }
  const TimeDelta base_offset =
      Timestamp::Micros(*last_unwrapped_ref_ticks_ * kTwccBaseTickUs) -
      feedback.BaseTime();

  const auto statuses = feedback.AllPacketStatuses();
  if (statuses.empty()) {
    return std::nullopt;
  }
  msg.packet_feedbacks.reserve(statuses.size() + 16);

  // 回收两次 TWCC 报告之间因尾部丢包被跳过的未确认序列号区间，彻底防止 in_flight_bytes_ 泄漏导致 Pacer 拥塞窗口死锁。
  const int64_t first_seq_unwrapped =
      seq_unwrapper_.PeekUnwrap(statuses.front().sequence_number);
  const int64_t last_seq_unwrapped =
      seq_unwrapper_.PeekUnwrap(statuses.back().sequence_number);
  const bool window_matches_history =
      !history_.empty() &&
      history_.lower_bound(first_seq_unwrapped) != history_.end() &&
      history_.lower_bound(first_seq_unwrapped)->first <= last_seq_unwrapped;
  if (window_matches_history && last_ack_seq_num_ >= 0 &&
      first_seq_unwrapped > last_ack_seq_num_ + 1) {
    auto gap_it = history_.upper_bound(last_ack_seq_num_);
    while (gap_it != history_.end() && gap_it->first < first_seq_unwrapped) {
      auto& rec = gap_it->second;
      if (rec.sent.send_time.IsFinite() && !rec.has_been_acked &&
          !rec.reported_lost) {
        rec.reported_lost = true;
        if (rec.in_flight) {
          rec.in_flight = false;
          in_flight_bytes_ =
              std::max(DataSize::Zero(), in_flight_bytes_ - rec.sent.size);
        }
        PacketResult lost_res;
        lost_res.sent_packet = rec.sent;
        lost_res.receive_time = Timestamp::PlusInfinity();
        msg.packet_feedbacks.push_back(lost_res);
      }
      ++gap_it;
    }
  }

  for (const auto& st : statuses) {
    const int64_t unwrapped = seq_unwrapper_.PeekUnwrap(st.sequence_number);
    const auto it = history_.find(unwrapped);
    if (it == history_.end() ||
        it->second.sent.send_time.IsMinusInfinity()) {
      continue;
    }
    last_ack_seq_num_ = std::max(last_ack_seq_num_, unwrapped);
    auto& rec = it->second;
    if (st.receive_time.IsFinite()) {
      if (rec.has_been_acked) {
        continue;
      }
      rec.has_been_acked = true;
      if (rec.in_flight) {
        rec.in_flight = false;
        in_flight_bytes_ =
            std::max(DataSize::Zero(), in_flight_bytes_ - rec.sent.size);
      }
      PacketResult res;
      res.sent_packet = rec.sent;
      res.receive_time = st.receive_time + base_offset;
      msg.packet_feedbacks.push_back(res);
    } else if (st.receive_time.IsMinusInfinity()) {
      // 符号 3（已收包但无到达时间增量）：正常核销在途字节，不误判为丢包且不注入虚假到达时间戳。
      if (rec.has_been_acked) {
        continue;
      }
      rec.has_been_acked = true;
      if (rec.in_flight) {
        rec.in_flight = false;
        in_flight_bytes_ =
            std::max(DataSize::Zero(), in_flight_bytes_ - rec.sent.size);
      }
    } else {
      if (rec.has_been_acked || rec.reported_lost) {
        continue;
      }
      rec.reported_lost = true;
      if (rec.in_flight) {
        rec.in_flight = false;
        in_flight_bytes_ =
            std::max(DataSize::Zero(), in_flight_bytes_ - rec.sent.size);
      }
      PacketResult res;
      res.sent_packet = rec.sent;
      res.receive_time = Timestamp::PlusInfinity();
      msg.packet_feedbacks.push_back(res);
    }
  }

  CullExpiredInFlight(feedback_receive_time);

  msg.data_in_flight = in_flight_bytes_;
  for (const auto& [seq, rec] : history_) {
    (void)seq;
    if (rec.in_flight && rec.sent.send_time.IsFinite()) {
      msg.first_unacked_send_time = rec.sent.send_time;
      break;
    }
  }
  if (msg.packet_feedbacks.empty()) {
    return std::nullopt;
  }
  return msg;
}

void TransportFeedbackAdapter::CullExpiredInFlight(Timestamp now) {
  if (!now.IsFinite()) {
    return;
  }
  // 回收超过 1000ms 仍未收到任何反馈的超时在途字节，配合 Pacer 60ms 保活探测彻底消除死锁且不误伤深队列报文。
  for (auto& [seq, rec] : history_) {
    (void)seq;
    if (rec.sent.send_time.IsFinite() &&
        (now - rec.sent.send_time) > TimeDelta::Millis(1000)) {
      if (rec.in_flight) {
        rec.in_flight = false;
        rec.reported_lost = true;
        in_flight_bytes_ =
            std::max(DataSize::Zero(), in_flight_bytes_ - rec.sent.size);
      }
    } else if (rec.sent.send_time.IsFinite()) {
      break;
    }
  }
}

// ======================= 8. GoogCcNetworkController 拥塞控制器 =======================

namespace {
GoogCcConfig SanitizeGoogCcConfig(const GoogCcConfig& cfg) {
  GoogCcConfig out = cfg;
  out.min_bitrate = std::max(DataRate::BitsPerSec(1000), cfg.min_bitrate);
  out.max_bitrate = std::max(out.min_bitrate, cfg.max_bitrate);
  out.start_bitrate =
      std::clamp(cfg.start_bitrate, out.min_bitrate, out.max_bitrate);
  if (!std::isfinite(cfg.pacing_factor) || cfg.pacing_factor <= 0.0) {
    out.pacing_factor = 1.1;
  } else {
    out.pacing_factor = std::clamp(cfg.pacing_factor, 0.5, 4.0);
  }
  return out;
}
}  // namespace

GoogCcNetworkController::GoogCcNetworkController(const GoogCcConfig& config)
    : config_(SanitizeGoogCcConfig(config)),
      delay_based_bwe_(config_.min_bitrate,
                       config_.max_bitrate,
                       config_.start_bitrate),
      bandwidth_estimation_(config_.min_bitrate,
                            config_.max_bitrate,
                            config_.start_bitrate) {
  alr_detector_.SetEstimatedBitrate(config_.start_bitrate);
}

NetworkControlUpdate GoogCcNetworkController::OnNetworkAvailability(
    Timestamp at_time,
    bool network_available) {
  network_available_ = network_available;
  NetworkControlUpdate update;
  if (network_available) {
    update.probe_cluster_configs = probe_controller_.SetBitrates(
        config_.min_bitrate, config_.start_bitrate, config_.max_bitrate,
        at_time);
    MaybeTriggerOnNetworkChanged(&update, at_time);
  }
  return update;
}

NetworkControlUpdate GoogCcNetworkController::OnSentPacket(
    const SentPacket& sent_packet) {
  alr_detector_.OnBytesSent(static_cast<size_t>(sent_packet.size.bytes()),
                            sent_packet.send_time);
  const auto alr_start = alr_detector_.GetApplicationLimitedRegionStartTime();
  acked_bitrate_estimator_.set_alr(alr_start.has_value());
  if (!previously_in_alr_ && alr_start.has_value()) {
    previously_in_alr_ = true;
  }
  probe_controller_.set_alr_start_time(alr_start);
  return NetworkControlUpdate{};
}

NetworkControlUpdate GoogCcNetworkController::OnTransportPacketsFeedback(
    const TransportPacketsFeedback& report) {
  NetworkControlUpdate update;
  if (report.packet_feedbacks.empty()) {
    return update;
  }

  const bool currently_in_alr =
      alr_detector_.GetApplicationLimitedRegionStartTime().has_value();
  if (previously_in_alr_ && !currently_in_alr) {
    acked_bitrate_estimator_.set_alr_ended_time(report.feedback_time);
    probe_controller_.set_alr_ended_time(report.feedback_time);
    auto probes = probe_controller_.RequestProbe(report.feedback_time);
    update.probe_cluster_configs.insert(update.probe_cluster_configs.end(),
                                        probes.begin(), probes.end());
  }
  previously_in_alr_ = currently_in_alr;

  auto received = report.ReceivedWithSendInfo();
  std::stable_sort(received.begin(), received.end(),
                   [](const PacketResult& a, const PacketResult& b) {
                     return a.receive_time < b.receive_time;
                   });
  const int64_t lost_count =
      static_cast<int64_t>(report.packet_feedbacks.size()) -
      static_cast<int64_t>(received.size());
  bandwidth_estimation_.UpdatePacketsLost(
      lost_count, static_cast<int64_t>(report.packet_feedbacks.size()),
      report.feedback_time);

  acked_bitrate_estimator_.IncomingPacketFeedbackVector(received);
  const auto acked_bitrate = acked_bitrate_estimator_.bitrate();
  bandwidth_estimation_.SetAcknowledgedRate(acked_bitrate, report.feedback_time);

  Timestamp latest_packet_send_time = Timestamp::MinusInfinity();
  bool has_probe_feedback = false;
  for (const auto& fb : received) {
    latest_packet_send_time =
        std::max(latest_packet_send_time, fb.sent_packet.send_time);
    if (fb.sent_packet.pacing_info.probe_cluster_id !=
        PacedPacketInfo::kNotAProbe) {
      has_probe_feedback = true;
    }
    probe_bitrate_estimator_.HandleProbeAndEstimateBitrate(fb);

    TimeDelta send_delta = TimeDelta::Zero();
    TimeDelta recv_delta = TimeDelta::Zero();
    int size_delta = 0;
    const bool has_deltas = inter_arrival_delta_.ComputeDeltas(
        fb.sent_packet.send_time, fb.receive_time, report.feedback_time,
        static_cast<size_t>(fb.sent_packet.size.bytes()), &send_delta,
        &recv_delta, &size_delta);
    trendline_estimator_.Update(
        recv_delta, send_delta, fb.sent_packet.send_time, fb.receive_time,
        static_cast<size_t>(fb.sent_packet.size.bytes()), has_deltas);
  }

  if (latest_packet_send_time.IsFinite() &&
      report.feedback_time > latest_packet_send_time) {
    const TimeDelta fb_rtt = report.feedback_time - latest_packet_send_time;
    delay_based_bwe_.set_rtt(fb_rtt);
  }

  const std::optional<DataRate> probe_bitrate =
      probe_bitrate_estimator_.FetchAndResetLastEstimatedBitrate();
  BandwidthUsage state = trendline_estimator_.State();

  // 拥塞窗口回推：若在途数据量顶满拥塞窗口，且实际吞吐量明显低于当前估计值，
  // 则触发过载信号以排空驻留队列；但在主动探测刚提速后的吞吐量滑窗预热期内跳过回推，避免误杀新探测结果。
  const bool in_probe_grace_window =
      has_probe_feedback || probe_bitrate.has_value() ||
      (last_probe_result_time_.IsFinite() &&
       (report.feedback_time - last_probe_result_time_) <
           TimeDelta::Millis(550));
  const DataSize current_cwnd = std::max(
      DataSize::Bytes(4800),
      bandwidth_estimation_.target_rate() *
          (bandwidth_estimation_.rtt() + TimeDelta::Millis(150)));
  if (!in_probe_grace_window && state == BandwidthUsage::kBwNormal &&
      acked_bitrate.has_value() &&
      report.prior_in_flight.bytes() * 10 >= current_cwnd.bytes() * 8 &&
      *acked_bitrate < delay_based_bwe_.LatestEstimate() * 0.82) {
    state = BandwidthUsage::kBwOverusing;
  }

  if (probe_bitrate.has_value()) {
    const bool probe_sat = probe_bitrate_estimator_.last_probe_saturated();
    if (state != BandwidthUsage::kBwOverusing) {
      probe_controller_.NotifyProbeResult(*probe_bitrate, probe_sat);
      last_probe_result_time_ = report.feedback_time;
      delay_based_bwe_.SetEstimate(*probe_bitrate, report.feedback_time);
      if (probe_sat) {
        delay_based_bwe_.SetCapacityEstimate(*probe_bitrate * (1.0 / 0.95));
      }
      bandwidth_estimation_.ApplyProbeBitrate(
          report.feedback_time, delay_based_bwe_.LatestEstimate());
      const bool stop_further_probing =
          (bandwidth_estimation_.target_rate() < *probe_bitrate) ||
          probe_sat || (*probe_bitrate < bandwidth_estimation_.target_rate());
      auto probes = probe_controller_.SetEstimatedBitrate(
          bandwidth_estimation_.target_rate(), stop_further_probing,
          report.feedback_time);
      update.probe_cluster_configs.insert(update.probe_cluster_configs.end(),
                                          probes.begin(), probes.end());
    } else {
      // 探测簇期间处于过载状态，记为饱和探测并结束本轮等待。
      probe_controller_.NotifyProbeResult(bandwidth_estimation_.target_rate(),
                                          /*saturated=*/true);
      probe_controller_.SetEstimatedBitrate(bandwidth_estimation_.target_rate(),
                                            /*bwe_limited_due_to_packet_loss=*/true,
                                            report.feedback_time);
    }
  }

  const bool fresh_packets_since_last_decrease =
      delay_based_bwe_.LastDecreaseTime().IsMinusInfinity() ||
      (latest_packet_send_time.IsFinite() &&
       latest_packet_send_time > delay_based_bwe_.LastDecreaseTime());

  bool should_update_delay_bwe = false;
  if (state == BandwidthUsage::kBwOverusing) {
    if (prev_detector_state_ != BandwidthUsage::kBwOverusing &&
        fresh_packets_since_last_decrease) {
      should_update_delay_bwe = true;
    } else if (fresh_packets_since_last_decrease && acked_bitrate.has_value() &&
               delay_based_bwe_.TimeToReduceFurther(report.feedback_time,
                                                    *acked_bitrate)) {
      should_update_delay_bwe = true;
    }
  } else if (state == BandwidthUsage::kBwNormal) {
    should_update_delay_bwe = !probe_bitrate.has_value();
  } else {
    should_update_delay_bwe = (state != prev_detector_state_);
  }

  if (should_update_delay_bwe) {
    const DataRate new_delay_rate =
        delay_based_bwe_.Update(state, acked_bitrate, report.feedback_time);
    bandwidth_estimation_.UpdateDelayBasedEstimate(report.feedback_time,
                                                   new_delay_rate);

    const bool loss_limited =
        bandwidth_estimation_.target_rate() < new_delay_rate;
    auto probes = probe_controller_.SetEstimatedBitrate(
        bandwidth_estimation_.target_rate(), loss_limited,
        report.feedback_time);
    update.probe_cluster_configs.insert(update.probe_cluster_configs.end(),
                                        probes.begin(), probes.end());
  }

  if (prev_detector_state_ == BandwidthUsage::kBwOverusing &&
      state == BandwidthUsage::kBwNormal) {
    auto probes = probe_controller_.RequestProbe(report.feedback_time);
    update.probe_cluster_configs.insert(update.probe_cluster_configs.end(),
                                        probes.begin(), probes.end());
  }
  prev_detector_state_ = state;

  MaybeTriggerOnNetworkChanged(&update, report.feedback_time);
  return update;
}

NetworkControlUpdate GoogCcNetworkController::OnReceiverReport(
    Timestamp at_time,
    uint8_t fraction_lost,
    TimeDelta rtt) {
  NetworkControlUpdate update;
  if (rtt > TimeDelta::Zero()) {
    delay_based_bwe_.set_rtt(rtt);
  }
  bandwidth_estimation_.UpdateReceiverReport(at_time, fraction_lost, rtt);
  MaybeTriggerOnNetworkChanged(&update, at_time);
  return update;
}

NetworkControlUpdate GoogCcNetworkController::OnRoundTripTimeUpdate(
    Timestamp at_time,
    TimeDelta rtt) {
  NetworkControlUpdate update;
  if (rtt > TimeDelta::Zero() && rtt.IsFinite()) {
    delay_based_bwe_.set_rtt(rtt);
    bandwidth_estimation_.UpdateRtt(rtt);
    MaybeTriggerOnNetworkChanged(&update, at_time);
  }
  return update;
}

NetworkControlUpdate GoogCcNetworkController::OnProcessInterval(
    Timestamp at_time) {
  NetworkControlUpdate update;
  bandwidth_estimation_.UpdateEstimate(at_time);
  auto probes = probe_controller_.Process(at_time);
  update.probe_cluster_configs.insert(update.probe_cluster_configs.end(),
                                      probes.begin(), probes.end());
  MaybeTriggerOnNetworkChanged(&update, at_time);
  return update;
}

PacerConfig GoogCcNetworkController::GetPacerRates(Timestamp at_time) const {
  const DataRate pacing_rate =
      std::max(config_.min_bitrate, bandwidth_estimation_.target_rate()) *
      config_.pacing_factor;
  PacerConfig cfg;
  cfg.at_time = at_time;
  cfg.time_window = TimeDelta::Seconds(1);
  cfg.data_window = pacing_rate * TimeDelta::Seconds(1);
  cfg.pad_window = DataSize::Zero();
  return cfg;
}

void GoogCcNetworkController::MaybeTriggerOnNetworkChanged(
    NetworkControlUpdate* update,
    Timestamp at_time) {
  const DataRate target = bandwidth_estimation_.target_rate();
  const uint8_t loss = bandwidth_estimation_.fraction_loss();
  const TimeDelta rtt = bandwidth_estimation_.rtt();

  if (target != last_reported_target_rate_ ||
      loss != last_reported_fraction_loss_ ||
      std::abs((rtt - last_reported_rtt_).ms()) >= 5) {
    last_reported_target_rate_ = target;
    last_reported_fraction_loss_ = loss;
    last_reported_rtt_ = rtt;

    alr_detector_.SetEstimatedBitrate(target);

    TargetTransferRate msg;
    msg.at_time = at_time;
    msg.target_rate = target;
    msg.stable_target_rate =
        std::min(target, delay_based_bwe_.LatestEstimate());
    msg.rtt = rtt;
    msg.loss_rate_ratio = bandwidth_estimation_.loss_ratio();
    msg.network_estimate.update_time = at_time;
    msg.network_estimate.link_capacity = target;

    update->target_rate = msg;
    update->pacer_config = GetPacerRates(at_time);
    update->congestion_window =
        std::max(DataSize::Bytes(4800), target * (rtt + TimeDelta::Millis(150)));
  }
}

P2pCcMigrationState GoogCcNetworkController::ExportMigrationState() const {
  P2pCcMigrationState st;
  st.target_rate = bandwidth_estimation_.target_rate();
  st.receiver_limit = bandwidth_estimation_.receiver_limit();
  st.rtt = bandwidth_estimation_.rtt();
  st.loss_ratio = bandwidth_estimation_.loss_ratio();
  st.network_available = network_available_;
  return st;
}

NetworkControlUpdate GoogCcNetworkController::OnRemoteBitrateReport(
    Timestamp at_time,
    DataRate bitrate) {
  bandwidth_estimation_.UpdateReceiverEstimate(at_time, bitrate);
  NetworkControlUpdate update;
  MaybeTriggerOnNetworkChanged(&update, at_time);
  return update;
}

NetworkControlUpdate GoogCcNetworkController::ImportMigrationState(
    const P2pCcMigrationState& state,
    Timestamp at_time) {
  network_available_ = state.network_available;
  bandwidth_estimation_.UpdateReceiverEstimate(
      at_time, state.receiver_limit.IsFinite() ? state.receiver_limit
                                               : DataRate::Zero());
  const DataRate effective_max = std::max(
      config_.min_bitrate,
      state.receiver_limit.IsFinite()
          ? std::min(config_.max_bitrate, state.receiver_limit)
          : config_.max_bitrate);
  const DataRate clamped_rate =
      std::clamp(state.target_rate, config_.min_bitrate, effective_max);
  if (state.rtt > TimeDelta::Zero() && state.rtt.IsFinite()) {
    delay_based_bwe_.set_rtt(state.rtt);
    bandwidth_estimation_.UpdateRtt(state.rtt);
  }
  delay_based_bwe_.SetEstimate(clamped_rate, at_time);
  bandwidth_estimation_.UpdateDelayBasedEstimate(at_time, clamped_rate);

  last_reported_target_rate_ = DataRate::Zero();
  NetworkControlUpdate update;
  MaybeTriggerOnNetworkChanged(&update, at_time);
  return update;
}

}  // namespace rtc
