#include "moq/quic_congestion_control.h"

#include <algorithm>
#include <cmath>
#include <deque>
#include <limits>
#include <memory>
#include <string_view>
#include <vector>

namespace rtc {
namespace {

constexpr size_t kMaxCwnd = 8 * 1024 * 1024;
constexpr int64_t kRtpropExpUs = 10'000'000, kProbeRttDurUs = 200'000;
constexpr double kBbrHighGain = 2.88539008178, kBbrDrainGain = 1.0 / kBbrHighGain;
constexpr double kBbrGainCycle[8] = {1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0};
int64_t RateFromCwnd(size_t cwnd, int64_t rtt_us, double gain = 1.0) {
  const double bps = (double(cwnd) * 8'000'000.0 * gain) / double(std::max<int64_t>(1000, rtt_us));
  return std::max<int64_t>(100'000, static_cast<int64_t>(bps));
}
bool IsCwndLimited(size_t pif, size_t cwnd, size_t mss) {
  return pif >= cwnd || (cwnd - pif <= 3 * mss) || pif * 2 >= cwnd;
}
template <typename Vec> size_t SumPktBytes(const Vec& pkts) {
  size_t s = 0;
  for (const auto& p : pkts) {
    s += p.bytes;
  }
  return s;
}
class WindowedMaxFilter {
 public:
  explicit WindowedMaxFilter(uint64_t win) : win_(win) {}
  void Reset(int64_t v, uint64_t t) { s_[0] = s_[1] = s_[2] = {v, t}; }
  int64_t GetBest() const { return s_[0].v; }
  void Update(int64_t v, uint64_t t) {
    if (s_[0].v == 0 || v >= s_[0].v || t - s_[2].t > win_) {
      return Reset(v, t);
    }
    s_[1] = v >= s_[1].v ? (s_[2] = {v, t}) : s_[1];
    s_[2] = v >= s_[2].v ? Slot{v, t} : s_[2];
    if (t - s_[0].t > win_) {
      s_[0] = s_[1];
      s_[1] = s_[2];
      s_[2] = {v, t};
      if (t - s_[0].t > win_) {
        s_[0] = s_[1];
        s_[1] = s_[2];
      }
    } else if (s_[1].v == s_[0].v && t - s_[1].t > win_ / 4) {
      s_[1] = s_[2] = {v, t};
    } else if (s_[2].v == s_[1].v && t - s_[2].t > win_ / 2) {
      s_[2] = {v, t};
    }
  }
 private:
  struct Slot {
    int64_t v = 0;
    uint64_t t = 0;
  };
  uint64_t win_;
  Slot s_[3]{};
};
class TimedWindow {
 public:
  void Push(int64_t now_us, int64_t val, int64_t win_us, size_t cap = 0) {
    while (!q_.empty() && (q_.front().first + win_us < now_us || (cap > 0 && q_.size() >= cap))) {
      q_.pop_front();
    }
    q_.emplace_back(now_us, val);
  }
  int64_t Min(int64_t fb = 0) const {
    if (q_.empty()) {
      return fb;
    }
    int64_t b = q_.front().second;
    for (const auto& e : q_) {
      b = std::min(b, e.second);
    }
    return fb > 0 ? std::min(b, fb) : b;
  }
  int64_t Max(int64_t init_v = 0, int64_t min_t = INT64_MIN) const {
    int64_t b = init_v;
    for (const auto& e : q_) {
      b = e.first >= min_t ? std::max(b, e.second) : b;
    }
    return b;
  }
 private:
  std::deque<std::pair<int64_t, int64_t>> q_;
};
struct DeliveryTracker {
  explicit DeliveryTracker(uint64_t filter_win) : max_bw(filter_win) {}
  WindowedMaxFilter max_bw;
  uint64_t delivered = 0, next_r_deliv = 0, round_count = 0;
  int64_t deliv_us = 0;
  bool round_start = false, last_applim = false;
  size_t OnAcked(const std::vector<QuicAckedPacket>& acked, int64_t now_us, int64_t min_iv,
                 size_t* r_acked = nullptr, size_t* r_lost_rst = nullptr) {
    round_start = false;
    size_t newly_acked = 0;
    for (const auto& p : acked) {
      if (delivered < p.delivered_bytes_at_send) {
        delivered = next_r_deliv = p.delivered_bytes_at_send;
      }
      newly_acked += p.bytes;
      if (r_acked) {
        *r_acked += p.bytes;
      }
      delivered += p.bytes;
      deliv_us = now_us;
      if (p.delivered_bytes_at_send >= next_r_deliv) {
        next_r_deliv = delivered;
        ++round_count;
        round_start = true;
        if (r_lost_rst) {
          *r_acked = p.bytes;
          *r_lost_rst = 0;
        }
      }
      const int64_t iv = std::max(p.sent_time_us - p.first_sent_time_us_at_send,
                                  now_us - p.delivered_time_us_at_send);
      if (iv >= min_iv && delivered > p.delivered_bytes_at_send) {
        const auto bps =
            int64_t((double(delivered - p.delivered_bytes_at_send) * 8'000'000.0) / double(iv));
        last_applim = p.is_app_limited;
        if (!p.is_app_limited || bps > max_bw.GetBest()) {
          max_bw.Update(bps, round_count);
        }
      }
    }
    return newly_acked;
  }
};
class QuicCcBase : public IQuicCongestionController {
 public:
  explicit QuicCcBase(size_t mss) : mss_(std::max<size_t>(512, mss)), cwnd_(10 * mss_) {}
  size_t GetCongestionWindowBytes() const override { return cwnd_; }
 protected:
  using AckVec = std::vector<QuicAckedPacket>;
  using LostVec = std::vector<QuicLostPacket>;
  static QuicCcMigrationState BuildMig(size_t cwnd, size_t ss, int64_t pace, int64_t bw,
                                       int64_t min_r, int64_t srtt, uint64_t deliv) {
    return {cwnd, ss, pace, bw, min_r, srtt, 0, deliv};
  }
  const size_t mss_;
  size_t cwnd_ = 0;
};
class BbrController final : public QuicCcBase {
 public:
  BbrController(size_t mss, bool is_v2) : QuicCcBase(mss), is_v2_(is_v2) {}
  std::string_view Name() const override { return is_v2_ ? "BBRv2" : "BBRv1"; }
  size_t GetCongestionWindowBytes() const override {
    return state_ == State::kProbeRtt ? 4 * mss_ : cwnd_;
  }
  size_t GetSlowStartThresholdBytes() const override { return is_v2_ ? inflight_hi_ : ssthresh_; }
  int64_t GetPacingRateBps(int64_t srtt_us) const override {
    return pace_bps_ > 0 ? pace_bps_ : RateFromCwnd(cwnd_, srtt_us, kBbrHighGain);
  }
  int64_t GetBandwidthEstimateBps() const override {
    const int64_t bw = EffBw(), cbps = RateFromCwnd(cwnd_, min_rtt_us_ > 0 ? min_rtt_us_ : 30'000);
    return !full_bw_ ? std::max(bw, cbps) : (bw > 0 ? bw : cbps);
  }
  void OnPacketSent(int64_t, uint64_t, size_t bytes, bool in_flight, size_t pif) override {
    if (in_flight && is_v2_) {
      max_if_round_ = std::max(max_if_round_, pif + bytes);
    } else if (in_flight && pif == 0 && state_ == State::kProbeBwCycle) {
      idle_restart_ = true;
      pacing_gain_ = 1.0;
    }
  }
  void OnCongestionEvent(int64_t now_us, size_t pif, size_t inf, const QuicRttSample& rtt,
                         const AckVec& acked, const LostVec& lost) override {
    const size_t newly_acked = dt_.OnAcked(acked, now_us, 1, is_v2_ ? &round_acked_ : nullptr);
    round_lost_ += is_v2_ ? SumPktBytes(lost) : 0;
    round_lost_pkts_ += is_v2_ ? uint32_t(lost.size()) : 0;
    const int64_t srtt = rtt.latest_rtt_us > 0 ? rtt.latest_rtt_us : rtt.smoothed_rtt_us;
    const bool rtt_exp = min_rtt_us_ > 0 && now_us > min_rtt_ts_ + kRtpropExpUs;
    if (!is_v2_) {
      CheckStartupGrowth();
      CheckStartupAndDrain(inf, now_us);
      const int64_t el = now_us - cycle_stamp_us_, ref = std::max<int64_t>(4000, min_rtt_us_);
      const bool adv = pacing_gain_ > 1.0 ? (el > ref && (inf >= BdpBytes(pacing_gain_) || el > 2
          * ref)) : ((pacing_gain_ < 1.0 && inf <= BdpBytes(1.0)) || el > ref);
      if (state_ == State::kProbeBwCycle && !std::exchange(idle_restart_, false) && adv) {
        cycle_idx_ = (cycle_idx_ + 1) % 8;
        SetState(State::kProbeBwCycle, kBbrGainCycle[cycle_idx_], cwnd_gain_, now_us);
      }
      UpdateMinRtt(now_us, srtt, rtt_exp);
      UpdateProbeRtt(now_us, inf, srtt, rtt_exp);
    } else {
      UpdateMinRtt(now_us, srtt, rtt_exp);
      const size_t rtot = round_acked_ + round_lost_;
      if (!lost.empty() && !loss_handled_ && rtot >= 8 * mss_ && round_lost_ * 100 > rtot * 2) {
        if (state_ == State::kStartup && round_lost_pkts_ >= 4) {
          full_bw_ = loss_handled_ = true;
          inflight_hi_ = std::max(BdpBytes(1.0), max_if_round_);
          SetState(State::kDrain, kBbrDrainGain, cwnd_gain_, now_us);
        } else if (state_ == State::kProbeBwUp) {
          inflight_hi_ = std::max({BdpBytes(1.0), pif, inf});
          SetState(State::kProbeBwDown, 0.90, 2.0, now_us);
          loss_handled_ = true;
        } else if (state_ != State::kStartup) {
          bw_lo_bps_ = std::max<int64_t>(
              100'000, int64_t(double(std::min(GetBandwidthEstimateBps(), bw_lo_bps_)) * 0.8));
          inflight_lo_ = std::max(4 * mss_, size_t(double(std::min(cwnd_, inflight_lo_)) * 0.8));
          loss_handled_ = true;
        }
      }
      if (dt_.round_start) {
        CheckStartupGrowth();
        probe_up_rounds_ += uint32_t(state_ == State::kProbeBwUp);
        round_acked_ = round_lost_ = round_lost_pkts_ = 0;
        max_if_round_ = inf;
        loss_handled_ = false;
      }
      CheckStartupAndDrain(inf, now_us);
      const int64_t ref = std::max<int64_t>(4000, min_rtt_us_), el = now_us - cycle_stamp_us_;
      if (state_ == State::kProbeBwDown &&
          (inf <= std::min(BdpBytes(1.0), Headroom()) || el > 2 * ref)) {
        SetState(State::kProbeBwCruise, 1.0, 2.0, now_us);
      } else if (state_ == State::kProbeBwCruise && el >= std::max<int64_t>(320'000, 8 * ref)) {
        bw_lo_bps_ = INT64_MAX;
        inflight_lo_ = kMaxCwnd;
        probe_up_cnt_ = 4;
        probe_up_acked_ = 0;
        SetState(State::kProbeBwRefill, 1.0, 2.0, now_us);
      } else if (state_ == State::kProbeBwRefill && dt_.round_start && el >= ref) {
        probe_up_rounds_ = 0;
        SetState(State::kProbeBwUp, 1.25, 2.25, now_us);
        inflight_hi_ = inflight_hi_ >= kMaxCwnd ? std::max(BdpBytes(1.25), cwnd_) : inflight_hi_;
      } else if (state_ == State::kProbeBwUp) {
        if (newly_acked > 0 && inf + mss_ >= inflight_hi_) {
          probe_up_acked_ += newly_acked;
          const size_t step = probe_up_cnt_ * mss_;
          if (probe_up_acked_ >= step) {
            inflight_hi_ = std::min(kMaxCwnd, inflight_hi_ + (probe_up_acked_ / step) * mss_);
            probe_up_acked_ %= step;
            probe_up_cnt_ = std::min<size_t>(64, probe_up_cnt_ * 2);
          }
        }
        if ((dt_.last_applim && (probe_up_rounds_ >= 2 || el >= 2 * ref)) ||
            (el >= 2 * ref && inf > BdpBytes(1.25) + 2 * mss_)) {
          SetState(State::kProbeBwDown, 0.90, 2.0, now_us);
        }
      }
      UpdateProbeRtt(now_us, inf, ref, rtt_exp);
    }
    const int64_t ebw = EffBw();
    if (ebw > 0) {
      const int64_t init_p =
          RateFromCwnd(10 * mss_, min_rtt_us_ > 0 ? min_rtt_us_ : 30'000, kBbrHighGain);
      const int64_t cand =
          std::max<int64_t>(100'000, int64_t(std::clamp(double(ebw) * pacing_gain_, 0.0, 1.0e12)));
      pace_bps_ = full_bw_ ? cand : std::max({pace_bps_, init_p, cand});
    }
    if (state_ == State::kProbeRtt) {
      cwnd_ = 4 * mss_;
      return;
    }
    const size_t min_c = (ebw > 0 && ebw < 250'000) ? 2 * mss_ : 4 * mss_;
    size_t tgt =
        BdpBytes(cwnd_gain_) + ((ebw > 0 && ebw < 250'000) ? mss_ : (is_v2_ ? 2 * mss_ : 3 * mss_));
    if (is_v2_) {
      tgt = (state_ == State::kProbeBwCruise || state_ == State::kProbeBwDown) ? std::min(tgt,
          Headroom()) : (state_ == State::kProbeBwUp || state_ == State::kProbeBwRefill) ?
          std::min(tgt, inflight_hi_) : tgt;
      tgt = std::min(tgt, inflight_lo_);
      cwnd_ = std::clamp(full_bw_ ? tgt : std::max(cwnd_ + newly_acked, tgt), min_c, kMaxCwnd);
    } else {
      const size_t raw = full_bw_ ? tgt : ((cwnd_ < tgt || dt_.delivered < 10 * mss_)
                                         ? std::min(kMaxCwnd, cwnd_ + newly_acked) : cwnd_);
      cwnd_ = std::clamp(raw, min_c, kMaxCwnd);
    }
  }
  void OnPersistentCongestion(int64_t now_us) override {
    cwnd_ = 4 * mss_;
    inflight_lo_ = inflight_hi_ = kMaxCwnd;
    bw_lo_bps_ = INT64_MAX;
    fbw_base_ = prtt_done_ = nogrow_r_ = 0;
    full_bw_ = loss_handled_ = prtt_rdone_ = false;
    SetState(State::kStartup, kBbrHighGain, 2.0, now_us);
  }
  QuicCcMigrationState ExportMigrationState() const override {
    return BuildMig(GetCongestionWindowBytes(), GetSlowStartThresholdBytes(), pace_bps_,
                    GetBandwidthEstimateBps(), min_rtt_us_, min_rtt_us_, dt_.delivered);
  }
  void ImportMigrationState(const QuicCcMigrationState& s, int64_t now_us) override {
    cwnd_ = std::clamp(s.cwnd_bytes, 4 * mss_, kMaxCwnd);
    if (is_v2_) {
      inflight_hi_ = (s.ssthresh_bytes > 4 * mss_ && s.ssthresh_bytes < kMaxCwnd) ? s.ssthresh_bytes
                                                                                  : inflight_hi_;
    } else {
      ssthresh_ = std::max(4 * mss_, s.ssthresh_bytes);
    }
    dt_.delivered = dt_.next_r_deliv = s.delivered_bytes;
    dt_.deliv_us = now_us;
    loss_handled_ = prtt_rdone_ = false;
    prtt_done_ = 0;
    if (const int64_t r = s.min_rtt_us > 0 ? s.min_rtt_us : s.smoothed_rtt_us; r > 0) {
      min_rtt_us_ = r;
      min_rtt_ts_ = now_us;
    }
    if (s.bandwidth_estimate_bps > 0) {
      dt_.max_bw.Reset(s.bandwidth_estimate_bps, dt_.round_count);
      fbw_base_ = pace_bps_ = s.bandwidth_estimate_bps;
      full_bw_ = true;
      cycle_idx_ = 2;
      SetState(is_v2_ ? State::kProbeBwCruise : State::kProbeBwCycle, 1.0, 2.0, now_us);
    }
  }
 private:
  enum class State : uint8_t {
    kStartup, kDrain, kProbeBwCycle, kProbeBwDown, kProbeBwCruise, kProbeBwRefill, kProbeBwUp,
    kProbeRtt };
  int64_t EffBw() const {
    const int64_t bw = is_v2_ ? std::min(dt_.max_bw.GetBest(), bw_lo_bps_) : dt_.max_bw.GetBest();
    return bw < INT64_MAX ? bw : 0;
  }
  size_t BdpBytes(double g) const {
    const int64_t bw = EffBw();
    if (bw <= 0 || min_rtt_us_ <= 0) {
      return is_v2_ ? 10 * mss_ : size_t(10.0 * double(mss_) * std::max(1.0, g * 0.5));
    }
    return std::clamp<size_t>(size_t((double(bw) * double(min_rtt_us_) * g) / 8e6),
                              bw < 250'000 ? 2 * mss_ : 4 * mss_, kMaxCwnd);
  }
  size_t Headroom() const {
    if (inflight_hi_ >= kMaxCwnd) {
      return kMaxCwnd;
    }
    const size_t hr = std::max(mss_, size_t(double(inflight_hi_) * 0.15));
    return inflight_hi_ > hr + 4 * mss_ ? inflight_hi_ - hr : 4 * mss_;
  }
  void SetState(State s, double pg, double cg, int64_t now_us) {
    state_ = s;
    pacing_gain_ = pg;
    cwnd_gain_ = cg;
    cycle_stamp_us_ = now_us;
  }
  void CheckStartupAndDrain(size_t inf, int64_t now_us) {
    if (state_ == State::kStartup && full_bw_) {
      SetState(State::kDrain, kBbrDrainGain, 2.0, now_us);
    }
    if (state_ == State::kDrain && inf <= BdpBytes(1.0)) {
      cycle_idx_ = 0;
      SetState(is_v2_ ? State::kProbeBwCruise : State::kProbeBwCycle,
               is_v2_ ? 1.0 : kBbrGainCycle[0], 2.0, now_us);
    }
  }
  void CheckStartupGrowth() {
    const int64_t bw = (!full_bw_ && dt_.round_start && !dt_.last_applim) ?
        dt_.max_bw.GetBest() : 0;
    if (bw <= 0) {
      return;
    }
    if (double(bw) >= double(fbw_base_) * 1.25) {
      fbw_base_ = bw;
      nogrow_r_ = 0;
    } else if (++nogrow_r_ >= 3) {
      full_bw_ = true;
      ssthresh_ = is_v2_ ? ssthresh_ : BdpBytes(2.0);
    }
  }
  void UpdateMinRtt(int64_t now_us, int64_t srtt, bool exp) {
    if (srtt > 0 && (min_rtt_us_ == 0 || srtt <= min_rtt_us_ || exp)) {
      min_rtt_us_ = srtt;
      min_rtt_ts_ = now_us;
    } else if (!full_bw_ && min_rtt_us_ > 0 && dt_.delivered >= 4 * mss_ &&
               srtt > min_rtt_us_ * 2 + 30'000) {
      full_bw_ = true;
      ssthresh_ = is_v2_ ? ssthresh_ : BdpBytes(1.5);
    }
  }
  void UpdateProbeRtt(int64_t now_us, size_t inf, int64_t dur_rtt, bool exp) {
    if (state_ != State::kProbeRtt && exp && full_bw_) {
      state_ = State::kProbeRtt;
      pacing_gain_ = 1.0;
      prtt_done_ = 0;
      prtt_rdone_ = false;
    }
    if (state_ != State::kProbeRtt) {
      return;
    }
    if (prtt_done_ == 0 && inf <= (is_v2_ ? 4 * mss_ : 5 * mss_)) {
      prtt_done_ = now_us + std::max(kProbeRttDurUs, dur_rtt);
      prtt_rdone_ = false;
      dt_.next_r_deliv = dt_.delivered;
    } else if (prtt_done_ != 0) {
      prtt_rdone_ = prtt_rdone_ || dt_.round_start;
      if ((prtt_rdone_ || (is_v2_ && inf == 0)) && now_us >= prtt_done_) {
        min_rtt_ts_ = now_us;
        cycle_idx_ = 2;
        SetState(is_v2_ ? State::kProbeBwCruise : (full_bw_ ? State::kProbeBwCycle :
            State::kStartup), (!is_v2_ && !full_bw_) ? kBbrHighGain : 1.0, 2.0, now_us);
      }
    }
  }
  const bool is_v2_;
  State state_ = State::kStartup;
  DeliveryTracker dt_{10};
  bool idle_restart_ = false, loss_handled_ = false, full_bw_ = false, prtt_rdone_ = false;
  size_t round_acked_ = 0, round_lost_ = 0, max_if_round_ = 0;
  size_t inflight_hi_ = kMaxCwnd, inflight_lo_ = kMaxCwnd, ssthresh_ = kMaxCwnd;
  size_t probe_up_cnt_ = 4, probe_up_acked_ = 0, cycle_idx_ = 0;
  uint32_t round_lost_pkts_ = 0, probe_up_rounds_ = 0, nogrow_r_ = 0;
  int64_t bw_lo_bps_ = INT64_MAX, fbw_base_ = 0, pace_bps_ = 0;
  int64_t min_rtt_us_ = 0, min_rtt_ts_ = 0, cycle_stamp_us_ = 0, prtt_done_ = 0;
  double pacing_gain_ = kBbrHighGain, cwnd_gain_ = 2.0;
};
class LossBasedController final : public QuicCcBase {
 public:
  LossBasedController(size_t mss, bool is_cubic) : QuicCcBase(mss), is_cubic_(is_cubic) {}
  std::string_view Name() const override { return is_cubic_ ? "CUBIC" : "NewReno"; }
  size_t GetSlowStartThresholdBytes() const override { return ssthresh_; }
  int64_t GetBandwidthEstimateBps() const override { return RateFromCwnd(cwnd_, srtt_us_, 1.0); }
  int64_t GetPacingRateBps(int64_t srtt_us) const override {
    const double g = cwnd_ < ssthresh_ ? ((is_cubic_ && in_css_) ? 1.25 : 2.0) : 1.25;
    return RateFromCwnd(cwnd_, srtt_us > 0 ? srtt_us : srtt_us_, g);
  }
  void OnPacketSent(int64_t now_us, uint64_t pn, size_t, bool in_flight, size_t pif) override {
    if (is_cubic_ && in_flight) {
      highest_pn_ = std::max(highest_pn_, pn);
      if (pif == 0 && epoch_us_ >= 0 && app_lim_us_ < 0 && cwnd_lim_us_ > 0 &&
          now_us > cwnd_lim_us_ + srtt_us_) { app_lim_us_ = cwnd_lim_us_; }
    }
  }
  void OnCongestionEvent(int64_t now_us, size_t pif, size_t, const QuicRttSample& rtt,
                         const AckVec& acked, const LostVec& lost) override {
    srtt_us_ = rtt.smoothed_rtt_us > 0 ? rtt.smoothed_rtt_us : srtt_us_;
    for (int64_t c : {rtt.min_rtt_us, rtt.latest_rtt_us}) {
      min_rtt_us_ = (c > 0 && (min_rtt_us_ == 0 || c < min_rtt_us_)) ? c : min_rtt_us_;
    }
    deliv_b_ += SumPktBytes(acked);
    if (is_cubic_ && !acked.empty()) {
      if (cwnd_ < ssthresh_ && rtt.latest_rtt_us > 0) {
        curr_min_rtt_ = (curr_min_rtt_ == 0 || rtt.latest_rtt_us < curr_min_rtt_)
                            ? rtt.latest_rtt_us : curr_min_rtt_;
        if (++rtt_samples_ >= 8 && !in_css_ && last_min_rtt_ > 0 &&
            curr_min_rtt_ >= last_min_rtt_ + std::clamp<int64_t>(last_min_rtt_ / 8, 4000, 16'000)) {
          in_css_ = true;
          css_base_rtt_ = curr_min_rtt_;
          css_rounds_ = 0;
        }
      }
      if (acked.back().packet_number >= round_end_pn_) {
        if (in_css_ && cwnd_ < ssthresh_) {
          if (rtt_samples_ >= 8 && curr_min_rtt_ > 0 && curr_min_rtt_ < css_base_rtt_) {
            ExitCss();
          } else if (++css_rounds_ >= 5) {
            ssthresh_ = cwnd_;
            ExitCss();
          }
        }
        round_end_pn_ = highest_pn_;
        last_min_rtt_ = curr_min_rtt_ > 0 ? curr_min_rtt_ : last_min_rtt_;
        curr_min_rtt_ = rtt_samples_ = 0;
      }
    }
    int64_t max_lost_us = -1;
    for (const auto& l : lost) {
      max_lost_us = std::max(max_lost_us, l.sent_time_us);
    }
    if (max_lost_us >= 0 && (recovery_us_ < 0 || max_lost_us > recovery_us_)) {
      recovery_us_ = now_us;
      if (is_cubic_) {
        ResetCubic();
        const double segs = double(cwnd_) / double(mss_);
        w_max_ = segs < w_max_ ? segs * 0.85 : segs;
        cwnd_ = std::max(2 * mss_, size_t(double(cwnd_) * 0.70));
      } else {
        cwnd_ = std::max(2 * mss_, cwnd_ / 2);
        ca_accum_ = 0;
      }
      ssthresh_ = cwnd_;
    }
    if (acked.empty() || !IsCwndLimited(pif, cwnd_, mss_)) {
      if (!acked.empty() && is_cubic_ && epoch_us_ >= 0 && app_lim_us_ < 0) {
        app_lim_us_ = cwnd_lim_us_ > 0 ? cwnd_lim_us_ : now_us;
      }
      return;
    }
    if (!is_cubic_) {
      for (const auto& p : acked) {
        if (recovery_us_ < 0 || p.sent_time_us > recovery_us_) {
          if (cwnd_ < ssthresh_) {
            cwnd_ = std::min(kMaxCwnd, cwnd_ + p.bytes);
          } else {
            ca_accum_ += mss_ * p.bytes;
            cwnd_ = std::min(kMaxCwnd, cwnd_ + ca_accum_ / cwnd_);
            ca_accum_ %= cwnd_;
          }
        }
      }
      return;
    }
    if (app_lim_us_ >= 0) {
      epoch_us_ += (epoch_us_ >= 0 && now_us > app_lim_us_) ? (now_us - app_lim_us_) : 0;
      app_lim_us_ = -1;
    } else if (epoch_us_ >= 0 && cwnd_lim_us_ > 0 &&
               now_us - cwnd_lim_us_ > std::max<int64_t>(200'000, 4 * srtt_us_)) {
      epoch_us_ += now_us - cwnd_lim_us_ - srtt_us_;
    }
    cwnd_lim_us_ = now_us;
    if (recovery_us_ >= 0 && acked.back().sent_time_us <= recovery_us_) {
      return;
    }
    size_t newly_acked = 0;
    for (const auto& p : acked) {
      newly_acked += (recovery_us_ < 0 || p.sent_time_us > recovery_us_) ? p.bytes : 0;
    }
    if (cwnd_ < ssthresh_) {
      if (in_css_) {
        FlushFrac(double(newly_acked) * 0.25);
      } else {
        cwnd_ = std::min(kMaxCwnd, cwnd_ + newly_acked);
      }
      return;
    }
    const double cwnd_s = double(cwnd_) / double(mss_), ack_s = double(newly_acked) / double(mss_);
    if (epoch_us_ < 0) {
      epoch_us_ = now_us;
      w_est_ = cwnd_s;
      k_sec_ = w_max_ <= cwnd_s ? (w_max_ = cwnd_s, 0.0) : std::cbrt((w_max_ - cwnd_s) / 0.4);
    }
    const int64_t crtt = min_rtt_us_ > 0 ? min_rtt_us_ : srtt_us_;
    const double dt = double(std::max<int64_t>(0, now_us - epoch_us_ + crtt)) / 1e6 - k_sec_;
    w_est_ += (0.9 / 1.7) * (ack_s / std::max(1.0, cwnd_s));
    const double tgt = std::min(std::max(0.4 * dt * dt * dt + w_max_, w_est_), cwnd_s * 1.5);
    FlushFrac(((tgt > cwnd_s ? (tgt - cwnd_s) : 0.01) * ack_s / std::max(1.0, cwnd_s)) *
              double(mss_));
  }
  void OnPersistentCongestion(int64_t) override {
    ssthresh_ = std::max(2 * mss_, is_cubic_ ? size_t(double(cwnd_) * 0.70) : cwnd_ / 2);
    if (is_cubic_) {
      w_max_ = double(cwnd_) / double(mss_);
      ResetCubic();
    } else {
      ca_accum_ = 0;
    }
    cwnd_ = 2 * mss_;
    recovery_us_ = -1;
  }
  QuicCcMigrationState ExportMigrationState() const override {
    return BuildMig(cwnd_, ssthresh_, GetPacingRateBps(srtt_us_), GetBandwidthEstimateBps(),
                    is_cubic_ ? (min_rtt_us_ > 0 ? min_rtt_us_ : srtt_us_) : 0, srtt_us_, deliv_b_);
  }
  void ImportMigrationState(const QuicCcMigrationState& s, int64_t) override {
    cwnd_ = std::clamp(s.cwnd_bytes, 2 * mss_, kMaxCwnd);
    ssthresh_ = std::clamp(s.ssthresh_bytes, 2 * mss_, kMaxCwnd);
    deliv_b_ = s.delivered_bytes;
    min_rtt_us_ = s.min_rtt_us > 0 ? s.min_rtt_us : min_rtt_us_;
    const int64_t sr = s.smoothed_rtt_us > 0 ? s.smoothed_rtt_us : s.min_rtt_us;
    srtt_us_ = sr > 0 ? sr : srtt_us_;
    if (is_cubic_) {
      w_max_ = double(cwnd_) / double(mss_);
      ResetCubic();
    }
  }
 private:
  void ExitCss() {
    in_css_ = false;
    css_base_rtt_ = css_rounds_ = 0;
  }
  void ResetCubic() {
    epoch_us_ = app_lim_us_ = cwnd_lim_us_ = -1;
    ExitCss();
  }
  void FlushFrac(double add_fp) {
    frac_accum_ += add_fp;
    if (frac_accum_ >= 1.0) {
      const auto add = static_cast<size_t>(frac_accum_);
      frac_accum_ -= double(add);
      cwnd_ = std::min(kMaxCwnd, cwnd_ + add);
    }
  }
  const bool is_cubic_;
  size_t ssthresh_ = kMaxCwnd, ca_accum_ = 0;
  int64_t recovery_us_ = -1, epoch_us_ = -1, app_lim_us_ = -1, cwnd_lim_us_ = -1;
  int64_t last_min_rtt_ = 0, curr_min_rtt_ = 0, css_base_rtt_ = 0;
  int64_t min_rtt_us_ = 0, srtt_us_ = 30'000;
  double w_max_ = 0.0, k_sec_ = 0.0, w_est_ = 0.0, frac_accum_ = 0.0;
  uint64_t highest_pn_ = 0, round_end_pn_ = 0, deliv_b_ = 0;
  uint32_t rtt_samples_ = 0, css_rounds_ = 0;
  bool in_css_ = false;
};
class DelayCcBase : public QuicCcBase {
 protected:
  explicit DelayCcBase(size_t mss) : QuicCcBase(mss), cwnd_fp_(double(10 * mss_)) {}
  void SetCwndFp(double fp, size_t min_c) {
    cwnd_fp_ = std::clamp(fp, double(min_c), double(kMaxCwnd));
    cwnd_ = static_cast<size_t>(cwnd_fp_);
  }
  void UpdateBaseStanding(int64_t now_us, int64_t s, int64_t win_us, size_t cap, int64_t exp_us,
                          int64_t max_bump = 0) {
    if (s <= 0) {
      return;
    }
    if (base_rtt_ == 0 || s <= base_rtt_ || now_us > base_stamp_ + exp_us) {
      base_rtt_ = (base_rtt_ > 0 && s > base_rtt_ && max_bump > 0) ? std::min(s,
          base_rtt_ + max_bump) : s;
      base_stamp_ = now_us;
    }
    rtt_win_.Push(now_us, s, win_us, cap);
    standing_rtt_ = rtt_win_.Min() > 0 ? rtt_win_.Min() : standing_rtt_;
  }
  void ImportDelayBase(const QuicCcMigrationState& s, int64_t now_us, size_t min_c,
                       uint64_t* deliv) {
    SetCwndFp(double(s.cwnd_bytes), min_c);
    *deliv = s.delivered_bytes;
    if (s.min_rtt_us > 0) {
      base_rtt_ = standing_rtt_ = s.min_rtt_us;
      base_stamp_ = now_us;
    }
  }
  size_t round_acked_ = 0, round_lost_ = 0;
  double cwnd_fp_ = 0.0;
  int64_t base_rtt_ = 0, base_stamp_ = 0, standing_rtt_ = 30'000;
  TimedWindow rtt_win_;
};
class CopaController final : public DelayCcBase {
 public:
  explicit CopaController(size_t mss) : DelayCcBase(mss), cwnd_rs_(10 * mss_) {}
  std::string_view Name() const override { return "Copa"; }
  size_t GetSlowStartThresholdBytes() const override { return slow_start_ ? kMaxCwnd : cwnd_; }
  int64_t GetPacingRateBps(int64_t srtt_us) const override {
    return RateFromCwnd(cwnd_, standing_rtt_ > 0 ? standing_rtt_ : srtt_us,
                        slow_start_ ? 2.0 : 1.15);
  }
  int64_t GetBandwidthEstimateBps() const override { return RateFromCwnd(cwnd_, standing_rtt_); }
  void OnPacketSent(int64_t, uint64_t pn, size_t, bool in_flight, size_t) override {
    highest_pn_ = in_flight ? std::max(highest_pn_, pn) : highest_pn_;
  }
  void OnCongestionEvent(int64_t now_us, size_t pif, size_t, const QuicRttSample& rtt,
                         const AckVec& acked, const LostVec& lost) override {
    if (const int64_t srtt = rtt.latest_rtt_us > 0 ? rtt.latest_rtt_us : rtt.smoothed_rtt_us;
        srtt > 0) {
      UpdateBaseStanding(now_us, srtt, std::max<int64_t>(4000, rtt.smoothed_rtt_us / 2), 0,
                         kRtpropExpUs);
      const int64_t w5 = std::max<int64_t>(20'000, 5 * std::max(standing_rtt_,
          rtt.smoothed_rtt_us));
      five_win_.Push(now_us, srtt, w5);
      qd_win_.Push(now_us, std::max<int64_t>(0, standing_rtt_ - base_rtt_), w5);
    }
    const size_t newly_acked = SumPktBytes(acked);
    round_acked_ += newly_acked;
    delivered_ += newly_acked;
    round_lost_ += SumPktBytes(lost);
    const size_t rtot = round_acked_ + round_lost_;
    if (!lost.empty() && !loss_reduced_ && rtot >= 4 * mss_ && round_lost_ * 10 > rtot) {
      slow_start_ = false;
      velocity_ = 1.0;
      dir_ = -1;
      sdir_r_ = 0;
      SetCwndFp(cwnd_fp_ * 0.75, 2 * mss_);
      loss_reduced_ = true;
    }
    if (acked.empty()) {
      return;
    }
    const int64_t qd = std::max<int64_t>(0, standing_rtt_ - base_rtt_);
    const double cur_r =
        (double(cwnd_) / double(mss_)) / (double(std::max<int64_t>(1000, standing_rtt_)) / 1e6);
    const bool inc =
        cur_r <= (qd > 250 ? 1e6 / (delta_ * double(qd)) : std::numeric_limits<double>::infinity());
    slow_start_ = inc && slow_start_;
    if (acked.back().packet_number >= round_end_pn_) {
      round_end_pn_ = highest_pn_;
      const double min_qd = double(qd_win_.Min(qd));
      const double rng_th =
          0.1 * double(std::max<int64_t>(0, five_win_.Max(standing_rtt_) - base_rtt_));
      const double ser_us =
          (double(mss_) * 8e6) / double(std::max<int64_t>(100'000, GetBandwidthEstimateBps()));
      if (qd > 0 && min_qd > rng_th && min_qd > 2.0 * ser_us) {
        delta_ = (++unemp_r_ >= 5) ? std::max(0.125, delta_ * 0.85) : delta_;
      } else {
        unemp_r_ = 0;
        delta_ = 0.5;
      }
      if (!slow_start_) {
        const int nd = cwnd_ == cwnd_rs_ ? 0 : (cwnd_ > cwnd_rs_ ? 1 : -1);
        velocity_ = (nd != 0 && nd == dir_) ? ((++sdir_r_ >= 3) ? std::min(32.0, velocity_ * 2.0)
            : velocity_) : 1.0;
        if (nd == 0 || nd != dir_) {
          dir_ = nd;
          sdir_r_ = nd == 0 ? 0 : 1;
        }
      }
      cwnd_rs_ = cwnd_;
      round_acked_ = round_lost_ = 0;
      loss_reduced_ = false;
    }
    const bool lim = IsCwndLimited(pif, cwnd_, mss_);
    if (slow_start_) {
      if (lim) {
        SetCwndFp(cwnd_fp_ + double(newly_acked), 2 * mss_);
      }
      return;
    }
    const double step =
        (velocity_ * double(newly_acked)) / (delta_ * std::max(2.0, cwnd_fp_ / double(mss_)));
    SetCwndFp(!inc ? cwnd_fp_ - step : (lim ? cwnd_fp_ + step : cwnd_fp_), 2 * mss_);
  }
  void OnPersistentCongestion(int64_t) override {
    SetCwndFp(double(2 * mss_), 2 * mss_);
    cwnd_rs_ = cwnd_;
    dir_ = 0;
    sdir_r_ = unemp_r_ = 0;
    velocity_ = 1.0;
    delta_ = 0.5;
    round_acked_ = round_lost_ = 0;
    loss_reduced_ = false;
    slow_start_ = true;
  }
  QuicCcMigrationState ExportMigrationState() const override {
    return BuildMig(cwnd_, GetSlowStartThresholdBytes(), GetPacingRateBps(standing_rtt_),
                    GetBandwidthEstimateBps(), base_rtt_, standing_rtt_, delivered_);
  }
  void ImportMigrationState(const QuicCcMigrationState& s, int64_t now_us) override {
    ImportDelayBase(s, now_us, 2 * mss_, &delivered_);
    cwnd_rs_ = cwnd_;
    slow_start_ = false;
    dir_ = 0;
    sdir_r_ = 0;
    velocity_ = 1.0;
    standing_rtt_ = (s.min_rtt_us <= 0 && s.smoothed_rtt_us > 0) ? s.smoothed_rtt_us :
        standing_rtt_;
  }
 private:
  size_t cwnd_rs_ = 0;
  double delta_ = 0.5, velocity_ = 1.0;
  bool slow_start_ = true, loss_reduced_ = false;
  TimedWindow five_win_, qd_win_;
  int dir_ = 0;
  uint32_t sdir_r_ = 0, unemp_r_ = 0;
  uint64_t highest_pn_ = 0, round_end_pn_ = 0, delivered_ = 0;
};
class ScreamController final : public DelayCcBase {
 public:
  explicit ScreamController(size_t mss) : DelayCcBase(mss) {}
  std::string_view Name() const override { return "SCReAM"; }
  size_t GetSlowStartThresholdBytes() const override { return fast_inc_ ? kMaxCwnd : cwnd_; }
  int64_t GetBandwidthEstimateBps() const override {
    const int64_t brtt = base_rtt_ > 0 ? base_rtt_ : srtt_;
    const int64_t cbps =
        RateFromCwnd(cwnd_, std::max<int64_t>(5'000, brtt + std::min(qdelay_, eff_tqd_)));
    const int64_t bdeliv = dt_.max_bw.GetBest();
    return (qdelay_ > eff_tqd_ && bdeliv > 0) ? std::min<int64_t>(cbps, int64_t(bdeliv * 1.08))
                                              : cbps;
  }
  int64_t GetPacingRateBps(int64_t) const override {
    const double g = qdelay_ >= eff_tqd_ ? 1.06 : (fast_inc_ ? 1.35 : 1.20);
    return std::max<int64_t>(100'000, int64_t(double(GetBandwidthEstimateBps()) * g));
  }
  void OnPacketSent(int64_t now_us, uint64_t, size_t bytes, bool in_flight, size_t pif) override {
    if (in_flight) {
      inflight_win_.Push(now_us, int64_t(pif + bytes),
                         std::clamp<int64_t>(3 * srtt_, 60'000, 800'000), 96);
    }
  }
  void OnCongestionEvent(int64_t now_us, size_t pif, size_t inf, const QuicRttSample& rtt,
                         const AckVec& acked, const LostVec& lost) override {
    srtt_ = rtt.smoothed_rtt_us > 0 ? rtt.smoothed_rtt_us : srtt_;
    if (const int64_t s = rtt.latest_rtt_us > 0 ? rtt.latest_rtt_us : rtt.smoothed_rtt_us; s > 0) {
      UpdateBaseStanding(now_us, s, std::max<int64_t>(8'000, srtt_ / 2), 65, 60'000'000,
                         qdelay_ <= base_tqd_ / 3 ? 0 : 15'000);
      const int64_t rqd = std::max<int64_t>(0, standing_rtt_ - base_rtt_);
      const double a = rqd < qdelay_ ? 0.35 : 0.25;
      qdelay_ = int64_t((1.0 - a) * double(qdelay_) + a * double(rqd));
    }
    const size_t newly_acked = dt_.OnAcked(acked, now_us, 1000, &round_acked_, &round_lost_);
    round_lost_ += SumPktBytes(lost);
    const size_t rtot = round_acked_ + round_lost_;
    const double lratio = rtot > 0 ? double(round_lost_) / double(rtot) : 0.0;
    if (qdelay_ < base_tqd_ * 3 / 10) {
      queue_since_ = -1;
      eff_tqd_ = base_tqd_;
    } else if (qdelay_ >= base_tqd_ / 2 && qdelay_ <= base_tqd_ * 5 / 2 && lratio < 0.05) {
      queue_since_ = queue_since_ < 0 ? now_us : queue_since_;
      eff_tqd_ = (now_us - queue_since_ >= 1'500'000) ? std::min<int64_t>(90'000,
          base_tqd_ * 18 / 10) : eff_tqd_;
    }
    const int64_t cd = std::max<int64_t>(25'000, srtt_);
    if (!lost.empty() && (last_loss_bo_ < 0 || now_us - last_loss_bo_ >= cd)) {
      const bool mild = qdelay_ < eff_tqd_ / 4 && lratio <= 0.08;
      if (!mild) {
        fast_inc_ = false;
        cwnd_max_ = std::max(cwnd_max_, cwnd_);
      }
      SetCwndFp(cwnd_fp_ * (mild ? 0.95 : 0.75), 3 * mss_);
      last_loss_bo_ = now_us;
    }
    if (qdelay_ > eff_tqd_ * 3 / 2) {
      fast_inc_ = false;
      cwnd_max_ = std::max(cwnd_max_, cwnd_);
      if (last_delay_bo_ < 0 || now_us - last_delay_bo_ >= cd) {
        const int64_t brtt = std::max<int64_t>(8'000, base_rtt_ > 0 ? base_rtt_ : srtt_);
        const int64_t bb = dt_.max_bw.GetBest();
        const size_t anc = std::max({pif, inf, bb > 0 ?
            size_t((double(bb) * double(brtt + eff_tqd_)) / 8e6) : 0});
        SetCwndFp(double(std::max(3 * mss_, std::min(cwnd_, anc))) * 0.82, 3 * mss_);
        last_delay_bo_ = now_us;
      }
    }
    if (qdelay_ < eff_tqd_ * 35 / 100) {
      low_qd_since_ = low_qd_since_ < 0 ? now_us : low_qd_since_;
      if (now_us - low_qd_since_ >= 320'000 &&
          (last_loss_bo_ < 0 || now_us - last_loss_bo_ >= 300'000)) { fast_inc_ = true; }
    } else {
      low_qd_since_ = -1;
      if (qdelay_ >= eff_tqd_ * 65 / 100) {
        cwnd_max_ = fast_inc_ ? std::max(cwnd_max_, cwnd_) : cwnd_max_;
        fast_inc_ = false;
      }
    }
    if (newly_acked == 0) {
      return;
    }
    const double tq = double(std::max<int64_t>(5'000, eff_tqd_));
    const double off = std::clamp((tq - double(qdelay_)) / tq, -1.5, 1.0);
    if (off > 0.0) {
      const auto rpeak =
          size_t(inflight_win_.Max(0, now_us - std::clamp<int64_t>(3 * srtt_, 60'000, 800'000)));
      if (std::max({pif, inf, rpeak}) + 2 * mss_ >= (cwnd_ * 55) / 100) {
        const double d =
            cwnd_max_ > 3 * mss_ ? std::abs(cwnd_fp_ - double(cwnd_max_)) / double(cwnd_max_) : 1.0;
        const double scl = cwnd_max_ > 3 * mss_ ? std::clamp(0.2 + 2.5 * d * d, 0.2, 1.0) : 1.0;
        const double inc = fast_inc_ ? off * (0.45 + 0.55 * scl) * double(newly_acked) : (2.2 *
            off * double(newly_acked) * double(mss_)) / std::max<double>(double(mss_), cwnd_fp_);
        SetCwndFp(cwnd_fp_ + inc, 3 * mss_);
      }
    } else if (off < 0.0) {
      SetCwndFp(cwnd_fp_ + 0.55 * off * double(newly_acked), 3 * mss_);
    }
  }
  void OnPersistentCongestion(int64_t) override {
    cwnd_max_ = std::max(cwnd_max_, cwnd_);
    SetCwndFp(double(3 * mss_), 3 * mss_);
    fast_inc_ = true;
    qdelay_ = 0;
    low_qd_since_ = -1;
  }
  QuicCcMigrationState ExportMigrationState() const override {
    return BuildMig(cwnd_, GetSlowStartThresholdBytes(), GetPacingRateBps(srtt_),
                    GetBandwidthEstimateBps(), base_rtt_, srtt_, dt_.delivered);
  }
  void ImportMigrationState(const QuicCcMigrationState& s, int64_t now_us) override {
    ImportDelayBase(s, now_us, 3 * mss_, &dt_.delivered);
    cwnd_max_ = cwnd_;
    dt_.deliv_us = now_us;
    fast_inc_ = false;
    const int64_t sr = s.smoothed_rtt_us > 0 ? s.smoothed_rtt_us : s.min_rtt_us;
    srtt_ = sr > 0 ? sr : srtt_;
    if (s.bandwidth_estimate_bps > 0) {
      dt_.max_bw.Reset(s.bandwidth_estimate_bps, dt_.round_count);
    }
  }
 private:
  size_t cwnd_max_ = 0;
  bool fast_inc_ = true;
  int64_t srtt_ = 30'000, qdelay_ = 0, base_tqd_ = 40'000, eff_tqd_ = 40'000;
  int64_t last_loss_bo_ = -1, last_delay_bo_ = -1, low_qd_since_ = -1, queue_since_ = -1;
  DeliveryTracker dt_{8};
  TimedWindow inflight_win_;
};

}  // namespace

std::unique_ptr<IQuicCongestionController> CreateBuiltinQuicCongestionController(
    rtc_quic_cc_algo_e algo, size_t mss) {
  switch (algo) {
    case RTC_QUIC_CC_BBR:
      return std::make_unique<BbrController>(mss, false);
    case RTC_QUIC_CC_BBR2:
      return std::make_unique<BbrController>(mss, true);
    case RTC_QUIC_CC_CUBIC:
      return std::make_unique<LossBasedController>(mss, true);
    case RTC_QUIC_CC_COPA:
      return std::make_unique<CopaController>(mss);
    case RTC_QUIC_CC_NEWRENO:
      return std::make_unique<LossBasedController>(mss, false);
    case RTC_QUIC_CC_SCREAM:
      return std::make_unique<ScreamController>(mss);
    default:
      return nullptr;
  }
}
std::shared_ptr<IQuicCongestionControllerFactory> CreateBuiltinQuicCcFactory(
    rtc_quic_cc_algo_e algo) {
  struct Factory final : IQuicCongestionControllerFactory {
    explicit Factory(rtc_quic_cc_algo_e a) : algo(a) {}
    std::unique_ptr<IQuicCongestionController> Create(size_t m) override {
      return CreateBuiltinQuicCongestionController(algo, m);
    }
    rtc_quic_cc_algo_e algo;
  };
  return CreateBuiltinQuicCongestionController(algo, 1200) ? std::make_shared<Factory>(algo)
                                                           : nullptr;
}

}  // namespace rtc
