#include "modules/congestion_controller/scream/scream_controller.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>

#include "rtc_base/logging.h"

namespace rtc {

namespace {

constexpr int64_t kBaseDelayWindowSec = 60;
constexpr size_t kMaxHistoryBuckets = 64;
constexpr size_t kMaxTimedSamples = 96;
constexpr size_t kMaxTrendSamples = 20;

ScreamConfig SanitizeScreamConfig(const ScreamConfig& cfg) {
  ScreamConfig out = cfg;
  constexpr DataRate kMinFloor = DataRate::KilobitsPerSec(30);
  constexpr DataRate kMaxCeil = DataRate::KilobitsPerSec(500'000);
  out.min_bitrate = std::clamp(
      cfg.min_bitrate.IsFinite() ? cfg.min_bitrate : kMinFloor, kMinFloor,
      kMaxCeil);
  out.max_bitrate = std::clamp(
      cfg.max_bitrate.IsFinite() ? cfg.max_bitrate : DataRate::KilobitsPerSec(6000),
      out.min_bitrate, kMaxCeil);
  out.start_bitrate = std::clamp(
      cfg.start_bitrate.IsFinite() ? cfg.start_bitrate : out.min_bitrate,
      out.min_bitrate, out.max_bitrate);
  out.mss_bytes = std::clamp<size_t>(cfg.mss_bytes, 512, 1500);
  out.qdelay_target = std::clamp(cfg.qdelay_target, TimeDelta::Millis(15),
                                 TimeDelta::Millis(150));
  out.max_rtp_queue_delay = std::clamp(
      cfg.max_rtp_queue_delay, TimeDelta::Millis(15), TimeDelta::Millis(200));
  out.beta_loss = std::clamp(
      std::isfinite(cfg.beta_loss) ? cfg.beta_loss : 0.75, 0.50, 0.92);
  out.beta_qdelay = std::clamp(
      std::isfinite(cfg.beta_qdelay) ? cfg.beta_qdelay : 0.82, 0.55, 0.95);
  out.pacing_gain_normal = std::clamp(
      std::isfinite(cfg.pacing_gain_normal) ? cfg.pacing_gain_normal : 1.20,
      1.05, 2.0);
  out.pacing_gain_fast = std::clamp(
      std::isfinite(cfg.pacing_gain_fast) ? cfg.pacing_gain_fast : 1.38,
      out.pacing_gain_normal, 2.5);
  return out;
}

}  // namespace

ScreamNetworkController::ScreamNetworkController(const ScreamConfig& config)
    : config_(SanitizeScreamConfig(config)),
      mss_bytes_(static_cast<int64_t>(config_.mss_bytes)),
      min_cwnd_bytes_(2 * mss_bytes_),
      base_qdelay_target_us_(config_.qdelay_target.us()),
      effective_qdelay_target_us_(config_.qdelay_target.us()),
      target_rate_(config_.start_bitrate) {
  const int64_t init_cwnd =
      ((config_.start_bitrate * 1.25) * (min_rtt_ + config_.qdelay_target / 2))
          .bytes();
  cwnd_bytes_ = std::clamp(init_cwnd, min_cwnd_bytes_, max_cwnd_bytes_);
}

void ScreamNetworkController::UpdateBaseOwd(Timestamp now,
                                            int64_t sample_owd_us) {
  const int64_t sec = now.us() / 1'000'000;
  if (base_owd_bins_.empty() || base_owd_bins_.back().bucket_sec != sec) {
    base_owd_bins_.push_back(OwdMinBucket{sec, sample_owd_us});
    while (!base_owd_bins_.empty() &&
           (sec - base_owd_bins_.front().bucket_sec > kBaseDelayWindowSec ||
            base_owd_bins_.size() > kMaxHistoryBuckets)) {
      base_owd_bins_.pop_front();
    }
  } else {
    base_owd_bins_.back().min_val_us =
        std::min(base_owd_bins_.back().min_val_us, sample_owd_us);
  }

  int64_t win_min = base_owd_bins_.front().min_val_us;
  for (const auto& b : base_owd_bins_) {
    win_min = std::min(win_min, b.min_val_us);
  }

  if (!has_base_owd_ || sample_owd_us <= base_owd_us_) {
    base_owd_us_ = sample_owd_us;
    last_base_owd_sec_ = sec;
    has_base_owd_ = true;
    return;
  }

  // 基线漂移保护：
  //   - 空载或低排队期正常跟随 60 秒滑窗最小值（兼容路由切换与晶振正向温漂）；
  //   - 持续满载排队期限制每秒上移不超过 250us（覆盖 ±250ppm 石英晶振温漂，同时彻底杜绝长时驻留队列被误吸收进 base_owd）。
  const bool actively_queued =
      (qdelay_us_ > base_qdelay_target_us_ / 3) ||
      (rtp_queue_delay_ > TimeDelta::Millis(10));
  if (!actively_queued) {
    base_owd_us_ = win_min;
    last_base_owd_sec_ = sec;
  } else if (win_min > base_owd_us_ && sec > last_base_owd_sec_) {
    const int64_t elapsed_sec = std::min<int64_t>(10, sec - last_base_owd_sec_);
    const int64_t max_drift_step_us = elapsed_sec * 250;
    base_owd_us_ = std::min(win_min, base_owd_us_ + max_drift_step_us);
    last_base_owd_sec_ = sec;
  }
}

void ScreamNetworkController::UpdateMinRtt(Timestamp now,
                                           TimeDelta rtt_sample) {
  if (rtt_sample <= TimeDelta::Zero() || !rtt_sample.IsFinite()) {
    return;
  }
  const int64_t rtt_us = std::max<int64_t>(1'000, rtt_sample.us());
  if (!has_rtt_sample_) {
    smoothed_rtt_ = TimeDelta::Micros(rtt_us);
    min_rtt_ = smoothed_rtt_;
    has_rtt_sample_ = true;
  } else {
    const int64_t srtt_us =
        (smoothed_rtt_.us() * 7 + rtt_us) / 8;
    smoothed_rtt_ = TimeDelta::Micros(std::max<int64_t>(1'000, srtt_us));
  }

  const int64_t sec = now.us() / 1'000'000;
  if (min_rtt_bins_.empty() || min_rtt_bins_.back().bucket_sec != sec) {
    min_rtt_bins_.push_back(OwdMinBucket{sec, rtt_us});
    while (!min_rtt_bins_.empty() &&
           (sec - min_rtt_bins_.front().bucket_sec > kBaseDelayWindowSec ||
            min_rtt_bins_.size() > kMaxHistoryBuckets)) {
      min_rtt_bins_.pop_front();
    }
  } else {
    min_rtt_bins_.back().min_val_us =
        std::min(min_rtt_bins_.back().min_val_us, rtt_us);
  }

  int64_t win_min = min_rtt_bins_.front().min_val_us;
  for (const auto& b : min_rtt_bins_) {
    win_min = std::min(win_min, b.min_val_us);
  }
  min_rtt_ = TimeDelta::Micros(std::max<int64_t>(1'000, win_min));
}

void ScreamNetworkController::RecordInFlightSample(Timestamp now,
                                                   int64_t in_flight_bytes) {
  const TimeDelta window =
      std::clamp(smoothed_rtt_ * 3, TimeDelta::Millis(80), TimeDelta::Millis(800));
  while (!max_in_flight_hist_.empty() &&
         ((now - max_in_flight_hist_.front().time) > window ||
          max_in_flight_hist_.size() >= kMaxTimedSamples)) {
    max_in_flight_hist_.pop_front();
  }
  max_in_flight_hist_.push_back(TimedSample{now, in_flight_bytes});
}

int64_t ScreamNetworkController::MaxRecentInFlightBytes(Timestamp now) const {
  const TimeDelta window =
      std::clamp(smoothed_rtt_ * 3, TimeDelta::Millis(80), TimeDelta::Millis(800));
  int64_t peak = 0;
  for (const auto& s : max_in_flight_hist_) {
    if ((now - s.time) <= window) {
      peak = std::max(peak, s.value);
    }
  }
  return peak;
}

void ScreamNetworkController::RecordAckedRateSample(Timestamp now,
                                                    int64_t acked_bps) {
  const TimeDelta window = std::clamp(smoothed_rtt_ * 6, TimeDelta::Millis(250),
                                      TimeDelta::Millis(1500));
  while (!acked_rate_hist_.empty() &&
         ((now - acked_rate_hist_.front().time) > window ||
          acked_rate_hist_.size() >= kMaxTimedSamples)) {
    acked_rate_hist_.pop_front();
  }
  acked_rate_hist_.push_back(TimedSample{now, acked_bps});
}

int64_t ScreamNetworkController::PeakRecentAckedBps(Timestamp now) const {
  const TimeDelta window = std::clamp(smoothed_rtt_ * 6, TimeDelta::Millis(250),
                                      TimeDelta::Millis(1500));
  int64_t peak = 0;
  for (const auto& s : acked_rate_hist_) {
    if ((now - s.time) <= window) {
      peak = std::max(peak, s.value);
    }
  }
  return peak;
}

void ScreamNetworkController::UpdateQueueTrendAndCompetingFlows(Timestamp now) {
  const double norm_q =
      static_cast<double>(qdelay_us_) /
      static_cast<double>(std::max<int64_t>(1'000, base_qdelay_target_us_));
  qdelay_norm_hist_.push_back(std::clamp(norm_q, 0.0, 4.0));
  while (qdelay_norm_hist_.size() > kMaxTrendSamples) {
    qdelay_norm_hist_.pop_front();
  }

  // 利用最近半窗口均值相对前半窗口均值的抬升计算排队趋势因子。
  if (qdelay_norm_hist_.size() >= 6) {
    const size_t half = qdelay_norm_hist_.size() / 2;
    double first_sum = 0.0;
    double second_sum = 0.0;
    for (size_t i = 0; i < half; ++i) {
      first_sum += qdelay_norm_hist_[i];
    }
    for (size_t i = half; i < qdelay_norm_hist_.size(); ++i) {
      second_sum += qdelay_norm_hist_[i];
    }
    const double first_avg = first_sum / static_cast<double>(half);
    const double second_avg =
        second_sum / static_cast<double>(qdelay_norm_hist_.size() - half);
    const double raw_trend =
        std::clamp(0.6 * second_avg + 0.8 * std::max(0.0, second_avg - first_avg),
                   0.0, 1.0);
    qdelay_trend_ = 0.7 * qdelay_trend_ + 0.3 * raw_trend;
  } else {
    qdelay_trend_ = std::clamp(norm_q * 0.5, 0.0, 1.0);
  }

  // RFC 8298 §4.1.2.3：竞争流检测——若瓶颈队列长期不排空且无高丢包，适度放宽排队目标避免被背景 TCP 饿死；
  // 一旦队列重新排空，立即恢复低延迟目标。
  if (qdelay_us_ < base_qdelay_target_us_ * 3 / 10) {
    sustained_queue_since_ = Timestamp::MinusInfinity();
    effective_qdelay_target_us_ = base_qdelay_target_us_;
  } else if (qdelay_us_ >= base_qdelay_target_us_ / 2 &&
             qdelay_us_ <= base_qdelay_target_us_ * 5 / 2 &&
             loss_ratio_ < 0.05) {
    if (!sustained_queue_since_.IsFinite()) {
      sustained_queue_since_ = now;
    } else if ((now - sustained_queue_since_) >= TimeDelta::Millis(1500)) {
      effective_qdelay_target_us_ =
          std::min<int64_t>(100'000, base_qdelay_target_us_ * 18 / 10);
    }
  }
}

NetworkControlUpdate ScreamNetworkController::OnNetworkAvailability(
    Timestamp at_time,
    bool network_available) {
  network_available_ = network_available;
  if (!network_available) {
    last_twcc_time_ = Timestamp::MinusInfinity();
  }
  NetworkControlUpdate update;
  if (network_available) {
    PopulateControlUpdate(&update, at_time, /*force_emit=*/true);
  }
  return update;
}

NetworkControlUpdate ScreamNetworkController::OnSentPacket(
    const SentPacket& sent_packet) {
  const int64_t cur_inflight = std::max(
      sent_packet.data_in_flight.bytes(),
      sent_packet.prior_unacked_data.bytes() + sent_packet.size.bytes());
  if (sent_packet.send_time.IsFinite()) {
    RecordInFlightSample(sent_packet.send_time, cur_inflight);
  }
  return NetworkControlUpdate{};
}

void ScreamNetworkController::UpdateRtpQueueStatus(
    DataSize queued_bytes,
    TimeDelta expected_queue_delay) {
  rtp_queue_bytes_ = std::max(DataSize::Zero(), queued_bytes);
  rtp_queue_delay_ = std::max(TimeDelta::Zero(), expected_queue_delay);
}

NetworkControlUpdate ScreamNetworkController::OnTransportPacketsFeedback(
    const TransportPacketsFeedback& report) {
  NetworkControlUpdate update;
  if (report.packet_feedbacks.empty()) {
    return update;
  }
  const Timestamp now = report.feedback_time;
  last_twcc_time_ = now;
  RecordInFlightSample(
      now, std::max(report.prior_in_flight.bytes(), report.data_in_flight.bytes()));

  auto received = report.ReceivedWithSendInfo();
  std::stable_sort(received.begin(), received.end(),
                   [](const PacketResult& a, const PacketResult& b) {
                     return a.receive_time < b.receive_time;
                   });

  const size_t total_count = report.packet_feedbacks.size();
  const size_t acked_count = received.size();
  const size_t lost_count = total_count - acked_count;
  const double batch_loss =
      total_count > 0
          ? (static_cast<double>(lost_count) / static_cast<double>(total_count))
          : 0.0;
  loss_ratio_ = 0.80 * loss_ratio_ + 0.20 * batch_loss;

  acked_bitrate_estimator_.IncomingPacketFeedbackVector(received);
  const auto acked_bitrate = acked_bitrate_estimator_.bitrate();
  if (acked_bitrate.has_value()) {
    RecordAckedRateSample(now, acked_bitrate->bps());
  }

  int64_t newly_acked_bytes = 0;
  Timestamp latest_send_time = Timestamp::MinusInfinity();
  int64_t batch_min_qdelay_us = INT64_MAX;

  for (const auto& fb : received) {
    newly_acked_bytes += fb.sent_packet.size.bytes();
    latest_send_time = std::max(latest_send_time, fb.sent_packet.send_time);

    const int64_t owd_us =
        fb.receive_time.us() - fb.sent_packet.send_time.us();
    UpdateBaseOwd(now, owd_us);
    const int64_t pkt_qdelay_us = std::max<int64_t>(0, owd_us - base_owd_us_);
    batch_min_qdelay_us = std::min(batch_min_qdelay_us, pkt_qdelay_us);
  }

  if (latest_send_time.IsFinite() && now > latest_send_time) {
    UpdateMinRtt(now, now - latest_send_time);
  }

  // 采用批次最小单向排队时延：精确剥离单帧多包序列化突发与 Wi-Fi A-MPDU / 5G HARQ 空口聚合抖动，
  // 仅当发送速率真正超过瓶颈容量导致跨帧驻留队列形成时，batch_min_qdelay_us 才会持续抬升。
  if (batch_min_qdelay_us != INT64_MAX) {
    const double alpha = (batch_min_qdelay_us < qdelay_us_) ? 0.35 : 0.25;
    qdelay_us_ = static_cast<int64_t>(
        (1.0 - alpha) * static_cast<double>(qdelay_us_) +
        alpha * static_cast<double>(batch_min_qdelay_us));
    UpdateQueueTrendAndCompetingFlows(now);
  }

  const TimeDelta cooldown_rtt =
      std::max(TimeDelta::Millis(25), smoothed_rtt_);

  // RFC 8298 第 4.1.2.1、4.1.3 节：每个往返周期只退避一次，
  // 同一份反馈中已确认的字节不能再触发增窗或上调媒体码率。
  if (lost_count > 0 &&
      (!last_loss_event_time_.IsFinite() ||
       (now - last_loss_event_time_) >= cooldown_rtt)) {
    in_fast_increase_ = false;
    low_qdelay_since_ = Timestamp::MinusInfinity();
    cwnd_last_max_bytes_ = std::max(cwnd_last_max_bytes_, cwnd_bytes_);
    const bool light_loss = qdelay_us_ < effective_qdelay_target_us_ * 3 / 10 &&
                            batch_loss <= 0.10;
    const double beta = light_loss ? 0.95 : config_.beta_loss;
    cwnd_bytes_ = std::max(min_cwnd_bytes_, static_cast<int64_t>(cwnd_bytes_ * beta));
    target_rate_ = std::max(config_.min_bitrate, target_rate_ * (light_loss ? 0.95 : 0.9));
    last_loss_event_time_ = now;
    PopulateControlUpdate(&update, now, true);
    return update;
  }

  // 2. 无线带宽断崖骤降保护：当单向排队时延突破 1.5 倍目标值时，按实际管道承载量立即收敛 cwnd。
  if (qdelay_us_ > effective_qdelay_target_us_ * 3 / 2) {
    in_fast_increase_ = false;
    cwnd_last_max_bytes_ = std::max(cwnd_last_max_bytes_, cwnd_bytes_);
    if (!last_delay_backoff_time_.IsFinite() ||
        (now - last_delay_backoff_time_) >= cooldown_rtt) {
      const TimeDelta base_rtt = std::max(TimeDelta::Millis(8), min_rtt_);
      const int64_t acked_bdp =
          acked_bitrate.has_value()
              ? (*acked_bitrate *
                 (base_rtt + TimeDelta::Micros(effective_qdelay_target_us_)))
                    .bytes()
              : cwnd_bytes_;
      const int64_t pipe_anchor = std::max(
          min_cwnd_bytes_,
          std::min(cwnd_bytes_,
                   std::max(report.prior_in_flight.bytes(), acked_bdp)));
      cwnd_bytes_ = std::max(
          min_cwnd_bytes_,
          static_cast<int64_t>(static_cast<double>(pipe_anchor) *
                               config_.beta_qdelay));
      last_delay_backoff_time_ = now;
    }
  }

  // 3. RFC 8298 第 4.1.2.7 节的快速递增状态切换。
  if (qdelay_us_ < effective_qdelay_target_us_ * 35 / 100 &&
      qdelay_trend_ < 0.25) {
    if (!low_qdelay_since_.IsFinite()) {
      low_qdelay_since_ = now;
    } else if ((now - low_qdelay_since_) >= TimeDelta::Millis(320) &&
               (!last_loss_event_time_.IsFinite() ||
                (now - last_loss_event_time_) >= TimeDelta::Millis(300))) {
      in_fast_increase_ = true;
    }
  } else {
    low_qdelay_since_ = Timestamp::MinusInfinity();
    if (qdelay_trend_ >= 0.2 ||
        qdelay_us_ >= effective_qdelay_target_us_ * 65 / 100) {
      if (in_fast_increase_) {
        cwnd_last_max_bytes_ = std::max(cwnd_last_max_bytes_, cwnd_bytes_);
      }
      in_fast_increase_ = false;
    }
  }

  // 4. RFC 8298 公式 (2)-(5) 基于 off_target 的比例窗口调节与拐点缩放（scl_i）。
  if (newly_acked_bytes > 0) {
    const double target_q_us =
        static_cast<double>(std::max<int64_t>(5'000, effective_qdelay_target_us_));
    const double off_target = std::clamp(
        (target_q_us - static_cast<double>(qdelay_us_)) / target_q_us, -1.5,
        1.0);

    if (off_target > 0.0) {
      const int64_t max_inflight = std::max(
          {report.prior_in_flight.bytes(), report.data_in_flight.bytes(),
           MaxRecentInFlightBytes(now)});
      // 30fps 离散视频帧在 RTT <= 40ms 时单帧在途量约为 0.4~0.5 个窗口，按 RFC 8298 放宽在途门限为 38% 防止视距爬升受阻；
      // 同时当排队已显现（qdelay >= 25% 目标）且已知实测吞吐时，限制 cwnd 虚涨超过 1.32 倍实测 BDP。
      bool can_grow =
          (max_inflight + 2 * mss_bytes_ >= cwnd_bytes_ * 38 / 100);
      if (can_grow && acked_bitrate.has_value() &&
          qdelay_us_ >= effective_qdelay_target_us_ * 38 / 100) {
        const TimeDelta base_rtt = std::max(TimeDelta::Millis(8), min_rtt_);
        const int64_t acked_bdp_ceil =
            ((*acked_bitrate * 1.35) *
             (base_rtt + TimeDelta::Micros(effective_qdelay_target_us_)))
                .bytes();
        if (cwnd_bytes_ >= std::max(min_cwnd_bytes_ * 2, acked_bdp_ceil)) {
          can_grow = false;
        }
      }
      if (can_grow) {
        double scl_i = 1.0;
        if (cwnd_last_max_bytes_ > min_cwnd_bytes_) {
          const double rel_diff =
              std::abs(static_cast<double>(cwnd_bytes_ - cwnd_last_max_bytes_)) /
              static_cast<double>(cwnd_last_max_bytes_);
          scl_i = std::clamp(0.2 + 2.5 * rel_diff * rel_diff, 0.2, 1.0);
        }
        if (in_fast_increase_) {
          const double gain = off_target * (0.50 + 0.50 * scl_i);
          cwnd_bytes_ += static_cast<int64_t>(
              gain * static_cast<double>(newly_acked_bytes));
        } else {
          const double inc =
              (2.4 * off_target * static_cast<double>(newly_acked_bytes) *
               static_cast<double>(mss_bytes_)) /
              static_cast<double>(std::max(mss_bytes_, cwnd_bytes_));
          cwnd_bytes_ += static_cast<int64_t>(std::max(1.0, inc));
        }
      }
    } else if (off_target < 0.0) {
      // RFC 8298 第 4.1.2 节的负反馈同样按 MSS / 窗口缩放，避免多个
      // 延迟反馈在同一轮 RTT 内反复扣掉整个窗口。
      cwnd_bytes_ += static_cast<int64_t>(
          off_target * static_cast<double>(newly_acked_bytes) *
          static_cast<double>(mss_bytes_) / static_cast<double>(cwnd_bytes_));
    }
    cwnd_bytes_ = std::clamp(cwnd_bytes_, min_cwnd_bytes_, max_cwnd_bytes_);
  }

  RecomputeTargetMediaRate(now, acked_bitrate);
  PopulateControlUpdate(&update, now, /*force_emit=*/false);
  return update;
}

void ScreamNetworkController::RecomputeTargetMediaRate(
    Timestamp now,
    std::optional<DataRate> acked_bitrate) {
  const TimeDelta base_rtt = std::max(TimeDelta::Millis(8), min_rtt_);
  const TimeDelta bounded_qdelay = TimeDelta::Micros(
      std::min(qdelay_us_, effective_qdelay_target_us_));
  const TimeDelta window_rtt = base_rtt + bounded_qdelay;
  const DataRate cwnd_rate = DataSize::Bytes(cwnd_bytes_) / window_rtt;

  const bool queue_congested =
      (qdelay_us_ > effective_qdelay_target_us_) ||
      (rtp_queue_delay_ > config_.max_rtp_queue_delay);

  if (queue_congested) {
    // 预留 RTP 包头与 FlexFEC 冗余开销余量，结合已确认吞吐率快速压降编码器码率。
    DataRate ceiling = cwnd_rate * 0.88;
    if (acked_bitrate.has_value()) {
      ceiling = std::min(ceiling, *acked_bitrate * 0.92);
    }
    // RFC 8298 §4.2：当本地平滑队列积压超过门限时，立即按超调比例下压编码器目标码率。
    if (rtp_queue_delay_ > config_.max_rtp_queue_delay) {
      const double excess_ms = static_cast<double>(
          (rtp_queue_delay_ - config_.max_rtp_queue_delay).ms());
      const double q_scale =
          std::clamp(1.0 - 0.55 * (excess_ms / 100.0), 0.45, 1.0);
      ceiling = ceiling * q_scale;
    }

    ceiling = std::min(ceiling, target_rate_);
    if (qdelay_us_ > effective_qdelay_target_us_ * 3 / 2 ||
        rtp_queue_delay_ > TimeDelta::Millis(100)) {
      target_rate_ = std::min(target_rate_, ceiling);
    } else {
      target_rate_ = DataRate::BitsPerSec(static_cast<int64_t>(
          0.35 * static_cast<double>(target_rate_.bps()) +
          0.65 * static_cast<double>(ceiling.bps())));
    }
  } else {
    const double norm_q = std::clamp(
        static_cast<double>(qdelay_us_) /
            static_cast<double>(std::max<int64_t>(5'000, effective_qdelay_target_us_)),
        0.0, 1.0);
    const double fec_headroom = (norm_q >= 0.35) ? 0.90 : 0.95;
    DataRate desired = cwnd_rate * fec_headroom;
    // RFC 8298 §4.2 实测确认吞吐（rate_ack）闭环限幅：
    //   - 当排队显著形成（norm_q >= 0.38）说明已触及物理瓶颈，按排队深度将目标码率平滑锚定在 acked_bitrate 的 1.18x~0.95x，消除过载超调；
    //   - 当队列较低（norm_q < 0.38，如视距爬升或空口微抖动期），放行 1.65x + 280kbps 快速爬升裕量。
    if (acked_bitrate.has_value() && norm_q >= 0.38) {
      const double ack_headroom =
          1.18 - 0.23 * ((norm_q - 0.38) / 0.62);
      desired = std::min(desired, *acked_bitrate * ack_headroom);
    } else {
      const int64_t peak_acked = PeakRecentAckedBps(now);
      if (peak_acked > 0) {
        const DataRate app_idle_cap = std::max(
            config_.start_bitrate,
            DataRate::BitsPerSec(
                static_cast<int64_t>(static_cast<double>(peak_acked) * 1.65 +
                                     280'000.0)));
        desired = std::min(desired, app_idle_cap);
      }
    }
    target_rate_ = DataRate::BitsPerSec(static_cast<int64_t>(
        0.40 * static_cast<double>(target_rate_.bps()) +
        0.60 * static_cast<double>(desired.bps())));
  }

  const DataRate effective_max = std::max(
      config_.min_bitrate,
      remb_limit_.IsFinite() ? std::min(config_.max_bitrate, remb_limit_)
                             : config_.max_bitrate);
  target_rate_ = std::clamp(target_rate_, config_.min_bitrate, effective_max);
}

NetworkControlUpdate ScreamNetworkController::OnReceiverReport(
    Timestamp at_time,
    uint8_t fraction_lost,
    TimeDelta rtt) {
  NetworkControlUpdate update;
  UpdateMinRtt(at_time, rtt);
  const double rr_loss = static_cast<double>(fraction_lost) / 256.0;
  // 当会话已建立细粒度 TWCC 传输反馈时，仅使用 RTCP RR 更新 RTT，不覆盖逐包计算的 cwnd_bytes_ 与 target_rate_。
  const bool twcc_active =
      last_twcc_time_.IsFinite() &&
      (at_time - last_twcc_time_) <= TimeDelta::Seconds(2);
  if (!twcc_active) {
    loss_ratio_ = 0.7 * loss_ratio_ + 0.3 * rr_loss;
    if (rr_loss > 0.08) {
      in_fast_increase_ = false;
      target_rate_ = std::max(
          config_.min_bitrate,
          target_rate_ * std::max(0.65, 1.0 - 0.5 * rr_loss));
    } else if (rr_loss < 0.02) {
      const DataRate limit = std::max(
          config_.min_bitrate, std::min(config_.max_bitrate, remb_limit_));
      target_rate_ = std::min(
          limit, target_rate_ * 1.05 + DataRate::KilobitsPerSec(20));
    }
    const TimeDelta win_rtt =
        std::max(TimeDelta::Millis(10), min_rtt_ + config_.qdelay_target / 2);
    cwnd_bytes_ = std::clamp(((target_rate_ * 1.25) * win_rtt).bytes(),
                             min_cwnd_bytes_, max_cwnd_bytes_);
  }
  PopulateControlUpdate(&update, at_time, /*force_emit=*/false);
  return update;
}

NetworkControlUpdate ScreamNetworkController::OnRemoteBitrateReport(
    Timestamp at_time,
    DataRate bitrate) {
  remb_limit_ = bitrate > DataRate::Zero() ? bitrate : DataRate::Infinity();
  const DataRate effective_max = std::max(
      config_.min_bitrate,
      remb_limit_.IsFinite() ? std::min(config_.max_bitrate, remb_limit_)
                             : config_.max_bitrate);
  target_rate_ = std::clamp(target_rate_, config_.min_bitrate, effective_max);
  NetworkControlUpdate update;
  PopulateControlUpdate(&update, at_time, /*force_emit=*/false);
  return update;
}

NetworkControlUpdate ScreamNetworkController::OnRoundTripTimeUpdate(
    Timestamp at_time,
    TimeDelta rtt) {
  NetworkControlUpdate update;
  if (rtt > TimeDelta::Zero() && rtt.IsFinite()) {
    UpdateMinRtt(at_time, rtt);
    PopulateControlUpdate(&update, at_time, /*force_emit=*/false);
  }
  return update;
}

NetworkControlUpdate ScreamNetworkController::OnProcessInterval(
    Timestamp at_time) {
  NetworkControlUpdate update;
  if (!network_available_) {
    return update;
  }
  // 周期性检查本地 RTP 平滑发包队列反压：即便空口断流导致 TWCC 暂时未到达，
  // 只要本地队列开始积压，也立即主动下压硬件编码器目标码率防止过载扩大。
  if (rtp_queue_delay_ > config_.max_rtp_queue_delay) {
    RecomputeTargetMediaRate(at_time, acked_bitrate_estimator_.bitrate());
  }
  PopulateControlUpdate(&update, at_time, /*force_emit=*/false);
  return update;
}

void ScreamNetworkController::PopulateControlUpdate(
    NetworkControlUpdate* update,
    Timestamp at_time,
    bool force_emit) {
  // 接收方给出的上限可以低于本地编码下限，切换算法后也要保留。
  target_rate_ = std::min(target_rate_, remb_limit_);
  double pacing_gain = in_fast_increase_ ? config_.pacing_gain_fast
                                         : config_.pacing_gain_normal;
  if (qdelay_us_ >= effective_qdelay_target_us_) {
    // 空口队列已达目标值时收紧 Pacer 倍率，加速远端空口缓冲区排空。
    pacing_gain = 1.06;
  } else if (rtp_queue_delay_ > config_.max_rtp_queue_delay) {
    pacing_gain = std::max(pacing_gain, 1.30);
  }
  DataRate pacing_rate = target_rate_ * pacing_gain;
  if (rtp_queue_delay_ > config_.max_rtp_queue_delay &&
      qdelay_us_ < effective_qdelay_target_us_ * 65 / 100) {
    // 发送队列积压但网络队列已排空时，降低新帧码率的同时继续发送旧包。
    // 若同步收紧发包速率，预计排队时间反而增加，编码器会被持续压在下限。
    const DataRate drain_rate = rtp_queue_bytes_ / config_.max_rtp_queue_delay;
    const DataRate window_rate = DataSize::Bytes(cwnd_bytes_) /
        (std::max(min_rtt_, TimeDelta::Millis(8)) + TimeDelta::Micros(qdelay_us_));
    const DataRate limit = std::min({window_rate, config_.max_bitrate, remb_limit_});
    pacing_rate = std::max(pacing_rate, std::min(drain_rate, limit));
  }

  const bool target_changed =
      last_emitted_target_ > remb_limit_ ||
      std::abs(target_rate_.bps() - last_emitted_target_.bps()) >= 8'000;
  const bool pacing_changed =
      std::abs(pacing_rate.bps() - last_emitted_pacing_.bps()) >= 12'000;
  const bool cwnd_changed =
      std::abs(cwnd_bytes_ - last_emitted_cwnd_bytes_) >= (mss_bytes_ / 2);
  const bool rtt_changed =
      std::abs((smoothed_rtt_ - last_emitted_rtt_).ms()) >= 5;

  if (!force_emit && !target_changed && !pacing_changed && !cwnd_changed &&
      !rtt_changed) {
    return;
  }

  last_emitted_target_ = target_rate_;
  last_emitted_pacing_ = pacing_rate;
  last_emitted_cwnd_bytes_ = cwnd_bytes_;
  last_emitted_rtt_ = smoothed_rtt_;

  TargetTransferRate msg;
  msg.at_time = at_time;
  msg.target_rate = target_rate_;
  msg.stable_target_rate = target_rate_ * 0.92;
  msg.rtt = smoothed_rtt_;
  msg.loss_rate_ratio = std::clamp(loss_ratio_, 0.0, 1.0);
  msg.network_estimate.update_time = at_time;
  msg.network_estimate.link_capacity = target_rate_;
  msg.network_estimate.pre_link_buffer_delay = TimeDelta::Micros(qdelay_us_);

  PacerConfig pacer_cfg;
  pacer_cfg.at_time = at_time;
  pacer_cfg.time_window = TimeDelta::Seconds(1);
  pacer_cfg.data_window = pacing_rate * TimeDelta::Seconds(1);
  pacer_cfg.pad_window = DataSize::Zero();

  update->target_rate = msg;
  update->pacer_config = pacer_cfg;
  update->congestion_window = DataSize::Bytes(cwnd_bytes_);
}

P2pCcMigrationState ScreamNetworkController::ExportMigrationState() const {
  P2pCcMigrationState st;
  st.target_rate = target_rate_;
  st.receiver_limit = remb_limit_;
  st.rtt = smoothed_rtt_;
  st.loss_ratio = loss_ratio_;
  st.in_flight = DataSize::Bytes(cwnd_bytes_);
  st.network_available = network_available_;
  return st;
}

NetworkControlUpdate ScreamNetworkController::ImportMigrationState(
    const P2pCcMigrationState& state,
    Timestamp at_time) {
  network_available_ = state.network_available;
  remb_limit_ = (state.receiver_limit.IsFinite() &&
                 state.receiver_limit > DataRate::Zero())
                    ? state.receiver_limit
                    : DataRate::Infinity();
  const DataRate effective_max = std::max(
      config_.min_bitrate,
      remb_limit_.IsFinite() ? std::min(config_.max_bitrate, remb_limit_)
                             : config_.max_bitrate);
  target_rate_ =
      std::clamp(state.target_rate, config_.min_bitrate, effective_max);
  loss_ratio_ = std::clamp(state.loss_ratio, 0.0, 1.0);
  if (state.rtt > TimeDelta::Zero() && state.rtt.IsFinite()) {
    UpdateMinRtt(at_time, state.rtt);
  }
  const TimeDelta win_rtt =
      std::max(TimeDelta::Millis(10), min_rtt_ + config_.qdelay_target / 2);
  cwnd_bytes_ = std::clamp(((target_rate_ * 1.25) * win_rtt).bytes(),
                           min_cwnd_bytes_, max_cwnd_bytes_);
  last_twcc_time_ = Timestamp::MinusInfinity();

  NetworkControlUpdate update;
  PopulateControlUpdate(&update, at_time, /*force_emit=*/true);
  return update;
}

}  // namespace rtc
