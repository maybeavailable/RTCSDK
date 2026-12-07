#ifndef SRC_MODULES_CONGESTION_CONTROLLER_SCREAM_SCREAM_CONTROLLER_H_
#define SRC_MODULES_CONGESTION_CONTROLLER_SCREAM_SCREAM_CONTROLLER_H_

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <optional>
#include <string_view>

#include "api/network_types.h"
#include "api/units.h"
#include "modules/congestion_controller/goog_cc/goog_cc_controller.h"

namespace rtc {
struct ScreamConfig {
  DataRate min_bitrate = DataRate::KilobitsPerSec(150);
  DataRate start_bitrate = DataRate::KilobitsPerSec(1500);
  DataRate max_bitrate = DataRate::KilobitsPerSec(6000);
  size_t mss_bytes = 1200;
  TimeDelta qdelay_target = TimeDelta::Millis(40), max_rtp_queue_delay = TimeDelta::Millis(45);
  double beta_loss = 0.75, beta_qdelay = 0.82, pacing_gain_normal = 1.20, pacing_gain_fast = 1.38;
};
class ScreamNetworkController final : public INetworkController {
 public:
  explicit ScreamNetworkController(const ScreamConfig& c) : cfg_(c) {
    constexpr DataRate kLo = DataRate::KilobitsPerSec(30), kHi = DataRate::KilobitsPerSec(500'000);
    const auto cf = [](double v, double d, double lo, double hi) {
      return std::clamp(std::isfinite(v) ? v : d, lo, hi);
    };
    const auto cr = [](DataRate v, DataRate d, DataRate lo, DataRate hi) {
      return std::clamp(v.IsFinite() ? v : d, lo, hi);
    };
    cfg_.min_bitrate = cr(c.min_bitrate, kLo, kLo, kHi);
    cfg_.max_bitrate = cr(c.max_bitrate, DataRate::KilobitsPerSec(6000), cfg_.min_bitrate, kHi);
    cfg_.start_bitrate = cr(c.start_bitrate, cfg_.min_bitrate, cfg_.min_bitrate, cfg_.max_bitrate);
    cfg_.mss_bytes = std::clamp<size_t>(c.mss_bytes, 512, 1500);
    cfg_.qdelay_target = std::clamp(c.qdelay_target, TimeDelta::Millis(15), TimeDelta::Millis(150));
    cfg_.max_rtp_queue_delay =
        std::clamp(c.max_rtp_queue_delay, TimeDelta::Millis(15), TimeDelta::Millis(200));
    cfg_.beta_loss = cf(c.beta_loss, 0.75, 0.50, 0.92);
    cfg_.beta_qdelay = cf(c.beta_qdelay, 0.82, 0.55, 0.95);
    cfg_.pacing_gain_normal = cf(c.pacing_gain_normal, 1.20, 1.05, 2.0);
    cfg_.pacing_gain_fast = cf(c.pacing_gain_fast, 1.38, cfg_.pacing_gain_normal, 2.5);
    mss_b_ = static_cast<int64_t>(cfg_.mss_bytes);
    min_cwnd_b_ = 2 * mss_b_;
    base_qtarget_us_ = eff_qtarget_us_ = cfg_.qdelay_target.us();
    target_rate_ = cfg_.start_bitrate;
    SyncCwndFromTarget();
  }
  ~ScreamNetworkController() override = default;
  std::string_view Name() const override { return "SCReAM"; }
  NetworkControlUpdate OnNetworkAvailability(Timestamp at_time, bool avail) override {
    net_avail_ = avail;
    has_twcc_ = avail && has_twcc_;
    return avail ? (last_upd_t_ = at_time, MakeUpdate(at_time, true)) : NetworkControlUpdate{};
  }
  NetworkControlUpdate OnSentPacket(const SentPacket& sp) override {
    if (sp.send_time.IsFinite()) {
      PushHist(&max_inf_hist_, sp.send_time,
               std::max(sp.data_in_flight.bytes(), sp.prior_unacked_data.bytes() + sp.size.bytes()),
               InfWin());
    }
    return {};
  }
  NetworkControlUpdate OnTransportPacketsFeedback(
      const TransportPacketsFeedback& report) override {
    if (report.packet_feedbacks.empty()) {
      return {};
    }
    has_twcc_ = true;
    const Timestamp now = report.feedback_time;
    PushHist(&max_inf_hist_, now,
             std::max(report.prior_in_flight.bytes(), report.data_in_flight.bytes()), InfWin());
    auto received = report.ReceivedWithSendInfo();
    std::stable_sort(received.begin(), received.end(),
                     [](const auto& a, const auto& b) { return a.receive_time < b.receive_time; });
    const size_t total_cnt = report.packet_feedbacks.size(), lost_cnt = total_cnt - received.size();
    const double batch_loss = static_cast<double>(lost_cnt) / static_cast<double>(total_cnt);
    loss_ratio_ = 0.80 * loss_ratio_ + 0.20 * batch_loss;
    acked_est_.IncomingPacketFeedbackVector(received);
    const auto acked = acked_est_.bitrate();
    if (acked) {
      PushHist(&acked_rate_hist_, now, acked->bps(), AckWin());
    }
    int64_t acked_b = 0, min_qd_us = INT64_MAX;
    Timestamp latest_send = Timestamp::MinusInfinity();
    const int64_t sec = now.us() / 1'000'000;
    for (const auto& fb : received) {
      acked_b += fb.sent_packet.size.bytes();
      latest_send = std::max(latest_send, fb.sent_packet.send_time);
      const int64_t owd_us = fb.receive_time.us() - fb.sent_packet.send_time.us();
      const int64_t win_min = PushMin(&base_owd_bins_, sec, owd_us);
      if (!has_base_owd_ || owd_us <= base_owd_us_ ||
          (qdelay_us_ <= base_qtarget_us_ / 3 && rtp_qdelay_ <= TimeDelta::Millis(10))) {
        base_owd_us_ = (!has_base_owd_ || owd_us <= base_owd_us_) ? owd_us : win_min;
        last_base_owd_sec_ = sec;
        has_base_owd_ = true;
      } else if (win_min > base_owd_us_ && sec > last_base_owd_sec_) {
        base_owd_us_ =
            std::min(win_min, base_owd_us_ + std::min<int64_t>(10, sec - last_base_owd_sec_) * 250);
        last_base_owd_sec_ = sec;
      }
      min_qd_us = std::min(min_qd_us, std::max<int64_t>(0, owd_us - base_owd_us_));
    }
    UpdateMinRtt(now, (latest_send.IsFinite() && now > latest_send) ? (now - latest_send)
                                                                    : TimeDelta::Zero());
    if (min_qd_us != INT64_MAX) {
      const double alpha = (min_qd_us < qdelay_us_) ? 0.35 : 0.25;
      qdelay_us_ = static_cast<int64_t>((1.0 - alpha) * qdelay_us_ + alpha * min_qd_us);
      const double norm_q = double(qdelay_us_) / std::max<int64_t>(1'000, base_qtarget_us_);
      qdelay_norm_hist_.push_back(std::clamp(norm_q, 0.0, 4.0));
      if (qdelay_norm_hist_.size() > 20) {
        qdelay_norm_hist_.pop_front();
      }
      double s1 = 0.0, s2 = 0.0;
      const size_t n_qh = qdelay_norm_hist_.size(), half = n_qh / 2;
      for (size_t i = 0; n_qh >= 6 && i < n_qh; ++i) {
        (i < half ? s1 : s2) += qdelay_norm_hist_[i];
      }
      const double a2 = n_qh >= 6 ? (s2 / (n_qh - half)) : 0.0;
      qdelay_trend_ =
          n_qh >= 6 ? (0.7 * qdelay_trend_ +
                       0.3 * std::clamp(0.6 * a2 + 0.8 * std::max(0.0, a2 - s1 / half), 0.0, 1.0))
                    : std::clamp(norm_q * 0.5, 0.0, 1.0);
      if (qdelay_us_ < base_qtarget_us_ * 3 / 10) {
        sust_q_since_ = Timestamp::MinusInfinity();
        eff_qtarget_us_ = base_qtarget_us_;
      } else if (qdelay_us_ >= base_qtarget_us_ / 2 && qdelay_us_ <= base_qtarget_us_ * 5 / 2 &&
                 loss_ratio_ < 0.05) {
        sust_q_since_ = sust_q_since_.IsFinite() ? sust_q_since_ : now;
        eff_qtarget_us_ = ((now - sust_q_since_) >= TimeDelta::Millis(1500))
                              ? std::min<int64_t>(100'000, base_qtarget_us_ * 18 / 10)
                              : eff_qtarget_us_;
      }
    }
    const TimeDelta cd_rtt = std::max(TimeDelta::Millis(25), srtt_);
    const TimeDelta bdp_win =
        std::max(TimeDelta::Millis(8), min_rtt_) + TimeDelta::Micros(eff_qtarget_us_);
    if (lost_cnt > 0 && (!last_loss_t_.IsFinite() || (now - last_loss_t_) >= cd_rtt)) {
      const bool mild =
          qdelay_us_ < eff_qtarget_us_ * 3 / 10 && (lost_cnt == 1 || batch_loss <= 0.10);
      cwnd_max_b_ = mild ? cwnd_max_b_ : std::max(cwnd_max_b_, cwnd_b_);
      fast_inc_ = mild && fast_inc_;
      cwnd_b_ = std::max(min_cwnd_b_, int64_t(cwnd_b_ * (mild ? 0.95 : cfg_.beta_loss)));
      last_loss_t_ = now;
    }
    if (qdelay_us_ > eff_qtarget_us_ * 3 / 2) {
      fast_inc_ = false;
      cwnd_max_b_ = std::max(cwnd_max_b_, cwnd_b_);
      if (!last_backoff_t_.IsFinite() || (now - last_backoff_t_) >= cd_rtt) {
        const int64_t bdp = acked ? (*acked * bdp_win).bytes() : cwnd_b_;
        const int64_t anchor =
            std::max(min_cwnd_b_, std::min(cwnd_b_, std::max(report.prior_in_flight.bytes(), bdp)));
        cwnd_b_ = std::max(min_cwnd_b_, static_cast<int64_t>(anchor * cfg_.beta_qdelay));
        last_backoff_t_ = now;
      }
    }
    if (qdelay_us_ < eff_qtarget_us_ * 35 / 100 && qdelay_trend_ < 0.25) {
      low_q_since_ = low_q_since_.IsFinite() ? low_q_since_ : now;
      fast_inc_ |= (now - low_q_since_) >= TimeDelta::Millis(320) &&
                   (!last_loss_t_.IsFinite() || (now - last_loss_t_) >= TimeDelta::Millis(300));
    } else {
      low_q_since_ = Timestamp::MinusInfinity();
      cwnd_max_b_ = (qdelay_us_ >= eff_qtarget_us_ * 65 / 100 && fast_inc_)
                        ? std::max(cwnd_max_b_, cwnd_b_)
                        : cwnd_max_b_;
      fast_inc_ = (qdelay_us_ < eff_qtarget_us_ * 65 / 100) && fast_inc_;
    }
    if (acked_b > 0) {
      const double tq = static_cast<double>(std::max<int64_t>(5'000, eff_qtarget_us_));
      const double off_t = std::clamp((tq - qdelay_us_) / tq, -1.5, 1.0);
      const int64_t max_inf =
          std::max({report.prior_in_flight.bytes(), report.data_in_flight.bytes(),
                    PeakHist(max_inf_hist_, now, InfWin())});
      const bool ceil_hit =
          acked && qdelay_us_ >= eff_qtarget_us_ * 38 / 100 &&
          cwnd_b_ >= std::max(min_cwnd_b_ * 2, ((*acked * 1.35) * bdp_win).bytes());
      if (off_t > 0.0 && max_inf + 2 * mss_b_ >= cwnd_b_ * 38 / 100 && !ceil_hit) {
        const double rel = (cwnd_max_b_ > min_cwnd_b_)
                               ? (std::abs(double(cwnd_b_ - cwnd_max_b_)) / cwnd_max_b_)
                               : 1.0;
        const double scl = std::clamp(0.2 + 2.5 * rel * rel, 0.2, 1.0);
        const double lin = (2.4 * off_t * acked_b * mss_b_) / std::max(mss_b_, cwnd_b_);
        cwnd_b_ += int64_t(fast_inc_ ? (off_t * (0.50 + 0.50 * scl) * acked_b)
                                     : std::max(1.0, lin));
      } else if (off_t < 0.0) {
        cwnd_b_ += static_cast<int64_t>(0.65 * off_t * acked_b);
      }
      cwnd_b_ = std::clamp(cwnd_b_, min_cwnd_b_, max_cwnd_b_);
    }
    RecomputeTargetMediaRate(now, acked);
    return MakeUpdate(now, false);
  }
  NetworkControlUpdate OnReceiverReport(Timestamp at_time, uint8_t fl, TimeDelta rtt) override {
    UpdateMinRtt(at_time, rtt);
    const double rr_loss = static_cast<double>(fl) / 256.0;
    const bool twcc_ok =
        has_twcc_ && last_upd_t_.IsFinite() && (at_time - last_upd_t_) <= TimeDelta::Seconds(2);
    if (!twcc_ok) {
      loss_ratio_ = 0.7 * loss_ratio_ + 0.3 * rr_loss;
      fast_inc_ = (rr_loss <= 0.08) && fast_inc_;
      const DataRate inc =
          std::min(cfg_.max_bitrate, target_rate_ * 1.05 + DataRate::KilobitsPerSec(20));
      target_rate_ =
          rr_loss > 0.08
              ? std::max(cfg_.min_bitrate, target_rate_ * std::max(0.65, 1.0 - 0.5 * rr_loss))
              : (rr_loss < 0.02 ? inc : target_rate_);
      SyncCwndFromTarget();
    }
    return MakeUpdate(at_time, false);
  }
  NetworkControlUpdate OnRemoteBitrateReport(Timestamp at_time, DataRate bitrate) override {
    remb_limit_ = bitrate > DataRate::Zero() ? bitrate : DataRate::Infinity();
    target_rate_ = std::clamp(target_rate_, cfg_.min_bitrate, EffectiveMax());
    return MakeUpdate(at_time, false);
  }
  NetworkControlUpdate OnRoundTripTimeUpdate(Timestamp at_time, TimeDelta rtt) override {
    UpdateMinRtt(at_time, rtt);
    return (rtt > TimeDelta::Zero() && rtt.IsFinite()) ? MakeUpdate(at_time, false)
                                                       : NetworkControlUpdate{};
  }
  NetworkControlUpdate OnProcessInterval(Timestamp at_time) override {
    if (net_avail_ && rtp_qdelay_ > cfg_.max_rtp_queue_delay) {
      RecomputeTargetMediaRate(at_time, acked_est_.bitrate());
    }
    return net_avail_ ? MakeUpdate(at_time, false) : NetworkControlUpdate{};
  }
  void UpdateRtpQueueStatus(DataSize, TimeDelta d) override {
    rtp_qdelay_ = std::max(TimeDelta::Zero(), d);
  }
  DataRate TargetRate() const override { return target_rate_; }
  DataSize CongestionWindow() const { return DataSize::Bytes(cwnd_b_); }
  TimeDelta QueueDelay() const { return TimeDelta::Micros(qdelay_us_); }
  bool InFastIncrease() const { return fast_inc_; }
  P2pCcMigrationState ExportMigrationState() const override {
    return {target_rate_, remb_limit_, srtt_, loss_ratio_, DataSize::Bytes(cwnd_b_), net_avail_};
  }
  NetworkControlUpdate ImportMigrationState(const P2pCcMigrationState& st, Timestamp t) override {
    net_avail_ = st.network_available;
    remb_limit_ = (st.receiver_limit.IsFinite() && st.receiver_limit > DataRate::Zero())
                      ? st.receiver_limit
                      : DataRate::Infinity();
    target_rate_ = std::clamp(st.target_rate, cfg_.min_bitrate, EffectiveMax());
    loss_ratio_ = std::clamp(st.loss_ratio, 0.0, 1.0);
    UpdateMinRtt(t, st.rtt);
    SyncCwndFromTarget();
    last_upd_t_ = t;
    return MakeUpdate(t, true);
  }

 private:
  struct MinBucket {
    int64_t sec = 0, val = 0;
  };
  struct TimedSample {
    Timestamp time = Timestamp::MinusInfinity();
    int64_t value = 0;
  };
  TimeDelta InfWin() const {
    return std::clamp(srtt_ * 3, TimeDelta::Millis(80), TimeDelta::Millis(800));
  }
  TimeDelta AckWin() const {
    return std::clamp(srtt_ * 6, TimeDelta::Millis(250), TimeDelta::Millis(1500));
  }
  DataRate EffectiveMax() const {
    return std::max(cfg_.min_bitrate, remb_limit_.IsFinite()
                                          ? std::min(cfg_.max_bitrate, remb_limit_)
                                          : cfg_.max_bitrate);
  }
  void SyncCwndFromTarget() {
    const TimeDelta w = std::max(TimeDelta::Millis(10), min_rtt_ + cfg_.qdelay_target / 2);
    cwnd_b_ = std::clamp(((target_rate_ * 1.25) * w).bytes(), min_cwnd_b_, max_cwnd_b_);
  }
  static int64_t PushMin(std::deque<MinBucket>* bins, int64_t sec, int64_t val) {
    if (bins->empty() || bins->back().sec != sec) {
      bins->push_back({sec, val});
      while (!bins->empty() && (sec - bins->front().sec > 60 || bins->size() > 64)) {
        bins->pop_front();
      }
    } else {
      bins->back().val = std::min(bins->back().val, val);
    }
    int64_t m = bins->front().val;
    for (const auto& b : *bins) {
      m = std::min(m, b.val);
    }
    return m;
  }
  static void PushHist(std::deque<TimedSample>* hist, Timestamp now, int64_t val, TimeDelta win) {
    while (!hist->empty() && ((now - hist->front().time) > win || hist->size() >= 96)) {
      hist->pop_front();
    }
    hist->push_back({now, val});
  }
  static int64_t PeakHist(const std::deque<TimedSample>& hist, Timestamp now, TimeDelta win) {
    int64_t peak = 0;
    for (const auto& s : hist) {
      peak = ((now - s.time) <= win) ? std::max(peak, s.value) : peak;
    }
    return peak;
  }
  void UpdateMinRtt(Timestamp now, TimeDelta rtt_sample) {
    if (rtt_sample <= TimeDelta::Zero() || !rtt_sample.IsFinite()) {
      return;
    }
    const int64_t rtt_us = std::max<int64_t>(1'000, rtt_sample.us());
    srtt_ = TimeDelta::Micros(has_rtt_ ? std::max<int64_t>(1'000, (srtt_.us() * 7 + rtt_us) / 8)
                                       : rtt_us);
    has_rtt_ = true;
    min_rtt_ = TimeDelta::Micros(
        std::max<int64_t>(1'000, PushMin(&min_rtt_bins_, now.us() / 1'000'000, rtt_us)));
  }
  void RecomputeTargetMediaRate(Timestamp now, std::optional<DataRate> acked) {
    last_upd_t_ = now;
    const TimeDelta q_win = std::max(TimeDelta::Millis(8), min_rtt_) +
                            TimeDelta::Micros(std::min(qdelay_us_, eff_qtarget_us_));
    const DataRate cwnd_rate = DataSize::Bytes(cwnd_b_) / q_win;
    if (qdelay_us_ > eff_qtarget_us_ || rtp_qdelay_ > cfg_.max_rtp_queue_delay) {
      DataRate ceil = acked ? std::min(cwnd_rate * 0.88, *acked * 0.92) : (cwnd_rate * 0.88);
      if (rtp_qdelay_ > cfg_.max_rtp_queue_delay) {
        const double ex_ms = (rtp_qdelay_ - cfg_.max_rtp_queue_delay).ms();
        ceil = ceil * std::clamp(1.0 - 0.55 * (ex_ms / 100.0), 0.45, 1.0);
      }
      const DataRate blend =
          DataRate::BitsPerSec(int64_t(0.35 * target_rate_.bps() + 0.65 * ceil.bps()));
      target_rate_ = (qdelay_us_ > eff_qtarget_us_ * 3 / 2 || rtp_qdelay_ > TimeDelta::Millis(100))
                         ? std::min(target_rate_, ceil)
                         : blend;
    } else {
      const double norm_q =
          std::clamp(double(qdelay_us_) / std::max<int64_t>(5'000, eff_qtarget_us_), 0.0, 1.0);
      DataRate des = cwnd_rate * (norm_q >= 0.35 ? 0.90 : 0.95);
      const int64_t peak = PeakHist(acked_rate_hist_, now, AckWin());
      if (acked && norm_q >= 0.38) {
        des = std::min(des, *acked * (1.18 - 0.23 * ((norm_q - 0.38) / 0.62)));
      } else if (peak > 0) {
        des = std::min(des, std::max(cfg_.start_bitrate,
                                     DataRate::BitsPerSec(int64_t(peak * 1.65 + 280'000.0))));
      }
      target_rate_ = DataRate::BitsPerSec(int64_t(0.40 * target_rate_.bps() + 0.60 * des.bps()));
    }
    target_rate_ = std::clamp(target_rate_, cfg_.min_bitrate, EffectiveMax());
  }
  NetworkControlUpdate MakeUpdate(Timestamp at_time, bool force_emit) {
    const double bg = fast_inc_ ? cfg_.pacing_gain_fast : cfg_.pacing_gain_normal;
    const double gain = (qdelay_us_ >= eff_qtarget_us_)
                            ? 1.06
                            : (rtp_qdelay_ > cfg_.max_rtp_queue_delay ? std::max(bg, 1.30) : bg);
    const DataRate pacing_rate = std::max(cfg_.min_bitrate, target_rate_) * gain;
    if (!force_emit && std::abs((target_rate_ - emit_target_).bps()) < 8'000 &&
        std::abs((pacing_rate - emit_pacing_).bps()) < 12'000 &&
        std::abs(cwnd_b_ - emit_cwnd_b_) < (mss_b_ / 2) &&
        std::abs((srtt_ - emit_rtt_).ms()) < 5) {
      return {};
    }
    emit_target_ = target_rate_;
    emit_pacing_ = pacing_rate;
    emit_cwnd_b_ = cwnd_b_;
    emit_rtt_ = srtt_;
    NetworkControlUpdate upd;
    upd.target_rate = {at_time, {at_time, target_rate_, TimeDelta::Micros(qdelay_us_)},
                       target_rate_, target_rate_ * 0.92, srtt_, std::clamp(loss_ratio_, 0.0, 1.0)};
    upd.pacer_config = {at_time, TimeDelta::Seconds(1), pacing_rate * TimeDelta::Seconds(1),
                        DataSize::Zero()};
    upd.congestion_window = DataSize::Bytes(cwnd_b_);
    return upd;
  }
  ScreamConfig cfg_;
  int64_t mss_b_ = 1200, min_cwnd_b_ = 2400, max_cwnd_b_ = 8 * 1024 * 1024;
  bool net_avail_ = false, fast_inc_ = true, has_twcc_ = false;
  bool has_base_owd_ = false, has_rtt_ = false;
  int64_t base_qtarget_us_ = 40'000, eff_qtarget_us_ = 40'000;
  int64_t base_owd_us_ = 0, last_base_owd_sec_ = 0, qdelay_us_ = 0;
  int64_t cwnd_b_ = 12'000, cwnd_max_b_ = 0, emit_cwnd_b_ = 0;
  double qdelay_trend_ = 0.0, loss_ratio_ = 0.0;
  TimeDelta min_rtt_ = TimeDelta::Millis(35), srtt_ = TimeDelta::Millis(40);
  TimeDelta rtp_qdelay_ = TimeDelta::Zero(), emit_rtt_ = TimeDelta::Zero();
  DataRate target_rate_, remb_limit_ = DataRate::Infinity(), emit_target_, emit_pacing_;
  AckedBitrateEstimator acked_est_;
  std::deque<MinBucket> base_owd_bins_, min_rtt_bins_;
  std::deque<TimedSample> max_inf_hist_, acked_rate_hist_;
  std::deque<double> qdelay_norm_hist_;
  Timestamp last_upd_t_ = Timestamp::MinusInfinity(), last_loss_t_ = Timestamp::MinusInfinity();
  Timestamp last_backoff_t_ = Timestamp::MinusInfinity(), low_q_since_ = Timestamp::MinusInfinity();
  Timestamp sust_q_since_ = Timestamp::MinusInfinity();
};
}  // namespace rtc

#endif  // SRC_MODULES_CONGESTION_CONTROLLER_SCREAM_SCREAM_CONTROLLER_H_
