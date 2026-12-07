#include "modules/congestion_controller/goog_cc/goog_cc_controller.h"

#include <array>
#include <cmath>
#include <cstdlib>

namespace rtc {
void AckedBitrateEstimator::IncomingPacketFeedbackVector(const std::vector<PacketResult>& pkts) {
  for (const auto& pkt : pkts) {
    if (!pkt.IsReceived()) {
      continue;
    }
    if (alr_ended_.IsFinite() && pkt.sent_packet.send_time > alr_ended_) {
      var_ += 200.0f;
      alr_ended_ = Timestamp::MinusInfinity();
    }
    const Timestamp now = pkt.receive_time;
    const bool contig = prev_.IsFinite() && now >= prev_ && (now - prev_) <= TimeDelta::Seconds(1);
    cur_win_ = contig ? (cur_win_ + (now - prev_)) : Timestamp::Zero();
    sum_bytes_ = (contig ? sum_bytes_ : 0) + static_cast<int>(pkt.sent_packet.size.bytes());
    prev_ = now;
    if (cur_win_.us() >= static_cast<int64_t>(est_kbps_ < 0.0f ? 500 : 150) * 1000) {
      const float sample = 8.0f * float(sum_bytes_) / std::max(1.0f, cur_win_.us() / 1000.0f);
      cur_win_ = Timestamp::Zero();
      sum_bytes_ = 0;
      const float u = 10.0f * std::fabs(est_kbps_ - sample) / std::max(est_kbps_, 1.0f);
      const float sv = u * u, pv = var_ + 5.0f;
      var_ = est_kbps_ < 0.0f ? var_ : (sv * pv) / (sv + pv);
      est_kbps_ =
          est_kbps_ < 0.0f ? sample : std::max(10.0f, (sv * est_kbps_ + pv * sample) / (sv + pv));
    }
  }
}
namespace {
struct InterArrivalDelta {
  struct Group {
    size_t size = 0;
    Timestamp s0 = Timestamp::MinusInfinity(), st = s0, a0 = s0, ct = s0, sys = s0;
  } cur, prev;
  int reordered = 0;
  bool ComputeDeltas(Timestamp send_t, Timestamp arr_t, Timestamp sys_t, size_t sz,
                     TimeDelta* send_d, TimeDelta* recv_d) {
    if (!cur.s0.IsMinusInfinity() && cur.s0 > send_t) {
      return false;
    }
    if (cur.s0.IsMinusInfinity()) {
      cur = {sz, send_t, send_t, arr_t, arr_t, sys_t};
      return false;
    }
    bool ok = false;
    const TimeDelta ad = arr_t - cur.ct, sd = send_t - cur.st;
    const bool burst = sd.IsZero() || (ad < sd && ad <= TimeDelta::Millis(5) &&
                                       (arr_t - cur.a0) < TimeDelta::Millis(100));
    if (!cur.ct.IsMinusInfinity() && !burst && (send_t - cur.s0) > TimeDelta::Millis(5)) {
      if (prev.ct.IsFinite()) {
        *send_d = cur.st - prev.st;
        *recv_d = cur.ct - prev.ct;
        if (*recv_d - (cur.sys - prev.sys) >= TimeDelta::Millis(3000) ||
            (*recv_d < TimeDelta::Zero() && ++reordered >= 3)) {
          return (*this = {}, false);
        }
        if (*recv_d < TimeDelta::Zero()) {
          return false;
        }
        reordered = 0;
        ok = true;
      }
      prev = cur;
      cur = {0, send_t, send_t, arr_t};
    } else {
      cur.st = std::max(cur.st, send_t);
    }
    cur.size += sz;
    cur.ct = arr_t;
    cur.sys = sys_t;
    return ok;
  }
};
struct TrendlineEstimator {
  struct Pt {
    double x = 0.0, y = 0.0;
  };
  int n_d = 0, over_cnt = 0;
  Timestamp a0 = Timestamp::MinusInfinity(), last_upd = a0;
  double acc_ms = 0.0, sm_ms = 0.0, th = 12.5, prev_tr = 0.0, over_ms = -1.0;
  std::array<Pt, 20> hist{};
  size_t h_len = 0, h_pos = 0;
  BandwidthUsage hyp = BandwidthUsage::kBwNormal;
  void Update(TimeDelta recv_d, TimeDelta send_d, Timestamp arr_t, bool has_deltas) {
    if (!has_deltas) {
      return;
    }
    n_d = std::min(n_d + 1, 1000);
    a0 = a0.IsMinusInfinity() ? arr_t : a0;
    acc_ms += (recv_d - send_d).ms_double();
    sm_ms = 0.9 * sm_ms + 0.1 * acc_ms;
    hist[h_pos] = {(arr_t - a0).ms_double(), sm_ms};
    h_pos = (h_pos + 1) % 20;
    h_len = std::min<size_t>(h_len + 1, 20);
    double tr = prev_tr, sx = 0.0, sy = 0.0, sxy = 0.0, sxx = 0.0;
    for (size_t i = 0; h_len == 20 && i < 20; ++i) {
      const double dx = hist[i].x - hist[0].x, dy = hist[i].y - hist[0].y;
      sx += dx;
      sy += dy;
      sxy += dx * dy;
      sxx += dx * dx;
    }
    const double den = 20.0 * sxx - sx * sx;
    tr = (h_len == 20 && std::fabs(den) > 1e-12) ? ((20.0 * sxy - sx * sy) / den) : tr;
    if (n_d < 2) {
      hyp = BandwidthUsage::kBwNormal;
      return;
    }
    const double mt = std::min(n_d, 60) * tr * 4.0, ts_d = send_d.ms_double();
    if (mt > th) {
      over_ms = (over_ms == -1.0) ? (ts_d / 2.0) : (over_ms + ts_d);
      if (++over_cnt > 1 && over_ms > 10.0 && (tr >= prev_tr || tr <= 0.0)) {
        hyp = (tr >= prev_tr) ? (over_ms = 0.0, over_cnt = 0, BandwidthUsage::kBwOverusing)
                              : BandwidthUsage::kBwNormal;
      }
    } else {
      over_ms = -1.0;
      over_cnt = 0;
      hyp = (mt < -th) ? BandwidthUsage::kBwUnderusing : BandwidthUsage::kBwNormal;
    }
    prev_tr = tr;
    last_upd = last_upd.IsMinusInfinity() ? arr_t : last_upd;
    if (std::fabs(mt) <= th + 15.0) {
      const double k = (std::fabs(mt) < th) ? 0.039 : 0.0087;
      const int64_t dt = std::clamp<int64_t>((arr_t - last_upd).ms(), 0, 100);
      th = std::clamp(th + k * (std::fabs(mt) - th) * dt, 6.0, 600.0);
    }
    last_upd = arr_t;
  }
};
struct AlrDetector {
  int rate_kbps = 0;
  int64_t max_b = 0, rem_b = 0, sub_rem = 0;
  Timestamp last_send = Timestamp::MinusInfinity();
  std::optional<Timestamp> alr_start;
  void SetEstimatedBitrate(DataRate bitrate) {
    rate_kbps = std::max(0, static_cast<int>(bitrate.kbps() * 0.65));
    max_b = (500 * static_cast<int64_t>(rate_kbps)) / 8;
    rem_b = std::clamp(rem_b, -max_b, max_b);
  }
  void OnBytesSent(size_t bytes, Timestamp send_time) {
    if (last_send.IsFinite()) {
      const int64_t dt_us = std::clamp<int64_t>((send_time - last_send).us(), 0, 2'000'000);
      const int64_t tot = int64_t{rate_kbps} * dt_us + sub_rem;
      sub_rem = tot % 8000;
      rem_b = std::min(std::max(rem_b - int64_t(bytes), -max_b) + tot / 8000, max_b);
      const double ratio = max_b > 0 ? double(rem_b) / max_b : 0.0;
      alr_start = (ratio > 0.80 && !alr_start) ? std::optional(send_time)
                                               : (ratio < 0.50 ? std::nullopt : alr_start);
    }
    last_send = send_time;
  }
};
struct AimdRateControl {
  enum State { kHold, kIncrease, kDecrease };
  DataRate min_r, max_r, cur_r;
  std::optional<DataRate> cap_est;
  double var_max = 0.4;
  State state = kHold;
  Timestamp last_chg = Timestamp::MinusInfinity(), last_dec = last_chg, first_tp = last_chg;
  bool inited = false;
  TimeDelta rtt = TimeDelta::Millis(60);
  AimdRateControl(DataRate lo, DataRate hi, DataRate s)
      : min_r(std::max(DataRate::Zero(), lo)), max_r(std::max(min_r, hi)),
        cur_r(std::clamp(s, min_r, max_r)), inited(s > DataRate::Zero()) {}
  void SetEstimate(DataRate r, Timestamp t) {
    inited = true;
    const DataRate prev = cur_r;
    cur_r = std::clamp(r, min_r, max_r);
    last_chg = t;
    last_dec = (cur_r < prev) ? t : last_dec;
    cap_est = (cur_r >= prev && cap_est && cur_r > *cap_est) ? std::nullopt : cap_est;
  }
  DataRate Update(BandwidthUsage bw, std::optional<DataRate> est_tp, Timestamp t) {
    first_tp = (!inited && est_tp && first_tp.IsMinusInfinity()) ? t : first_tp;
    if (!inited && est_tp && t - first_tp > TimeDelta::Seconds(3)) {
      cur_r = *est_tp;
      inited = true;
    }
    state = (bw == BandwidthUsage::kBwNormal)
                ? (state == kHold ? (last_chg = t, kIncrease) : state)
                : (bw == BandwidthUsage::kBwOverusing ? kDecrease : kHold);
    last_chg = last_chg.IsMinusInfinity() ? t : last_chg;
    const DataRate tp = est_tp.value_or(cur_r);
    if (state == kIncrease) {
      if (cap_est && tp > *cap_est + DataRate::KilobitsPerSec(
                                         int64_t(3.0 * std::sqrt(var_max) * cap_est->kbps()))) {
        cap_est.reset();
      }
      const double dt =
          last_chg.IsFinite() ? std::clamp((t - last_chg).seconds_double(), 0.0, 1.0) : 1.0;
      const double resp = 0.100 + std::max(0.0, rtt.seconds_double());
      const DataRate step =
          cap_est ? DataRate::BitsPerSec(int64_t(std::max(4000.0, 8800.0 / resp) * dt))
                  : std::max(cur_r * (std::pow(1.08, dt) - 1.0),
                             DataRate::BitsPerSec(int64_t(1000.0 * dt)));
      const DataRate inc = cur_r + step;
      const DataRate ub = est_tp ? ((*est_tp * 1.5) + DataRate::KilobitsPerSec(20)) : max_r;
      cur_r = std::min(max_r, (est_tp && inc > cur_r && inc > ub) ? std::max(cur_r, ub) : inc);
      last_chg = t;
    } else if (state == kDecrease) {
      const DataRate t85 = tp * 0.85;
      const DataRate dec =
          (t85 > cur_r) ? std::min(cap_est.value_or(t85) * 0.85, cur_r * 0.85) : t85;
      const double ck = cap_est ? double(cap_est->kbps()) : double(tp.kbps());
      const double sk = double(tp.kbps()), err = (ck - sk) / std::max(ck, 1.0);
      var_max = cap_est ? std::clamp(0.95 * var_max + 0.05 * err * err, 0.01, 0.5) : var_max;
      cap_est = cap_est ? DataRate::KilobitsPerSec(int64_t(0.90 * ck + 0.10 * sk)) : tp;
      inited = true;
      cur_r = std::clamp(dec, min_r, max_r);
      state = kHold;
      last_chg = last_dec = t;
    }
    return cur_r;
  }
};
struct SendSideBwe {
  DataRate min_r, max_r, target, delay_lim = DataRate::Infinity(), rx_lim = DataRate::Infinity();
  std::optional<DataRate> acked;
  uint8_t last_fl = 0;
  bool loss_limited = false;
  TimeDelta rtt = TimeDelta::Millis(50);
  Timestamp last_fb = Timestamp::MinusInfinity(), last_pkt_rep = last_fb;
  Timestamp last_dec = last_fb, last_ramp = last_fb;
  int64_t lost_acc = 0, exp_acc = 0;
  SendSideBwe(DataRate lo, DataRate hi, DataRate s)
      : min_r(std::max(DataRate::Zero(), lo)), max_r(std::max(min_r, hi)),
        target(std::clamp(s, min_r, max_r)) {}
  DataRate EffectiveMax() const {
    return std::max(min_r, rx_lim.IsFinite() ? std::min(max_r, rx_lim) : max_r);
  }
  double LossRatio() const { return static_cast<double>(last_fl) / 256.0; }
  void UpdateEstimate(Timestamp t) {
    last_fl =
        (last_pkt_rep.IsFinite() && (t - last_pkt_rep) > TimeDelta::Millis(1500)) ? 0 : last_fl;
    const DataRate eff_max = EffectiveMax();
    if (!loss_limited && (!last_fb.IsFinite() || last_fl <= 26)) {
      target = std::clamp(delay_lim.IsFinite() ? delay_lim : target, min_r, eff_max);
      last_ramp = t;
      return;
    }
    DataRate next = target;
    const bool fresh = last_fb.IsFinite() && last_pkt_rep.IsFinite() &&
                       (last_dec.IsMinusInfinity() || last_pkt_rep > last_dec);
    if (last_fl > 26 && fresh &&
        (last_dec.IsMinusInfinity() || (t - last_dec) >= TimeDelta::Millis(300) + rtt)) {
      const DataRate base = acked ? std::max(*acked, target * 0.7) : target;
      next = std::min(target, base * std::max(0.5, 1.0 - 0.5 * LossRatio()));
      loss_limited = true;
      last_dec = last_ramp = t;
    } else if (last_fb.IsFinite() && last_fl <= 12) {
      const double dt =
          last_ramp.IsFinite() ? std::clamp((t - last_ramp).seconds_double(), 0.0, 1.0) : 0.0;
      if (dt >= 0.025) {
        last_ramp = t;
        next = std::min(delay_lim,
                        target * std::pow(1.08, dt) + DataRate::BitsPerSec(int64_t(4000.0 * dt)));
        loss_limited = !(delay_lim.IsFinite() && next >= delay_lim) && loss_limited;
      }
    }
    target = std::clamp(std::min(next, delay_lim), min_r, eff_max);
  }
};
struct ProbeEstimator {
  struct Cluster {
    int id = -1, num_probes = 0;
    Timestamp s0 = Timestamp::PlusInfinity(), s1 = Timestamp::MinusInfinity();
    Timestamp r0 = Timestamp::PlusInfinity(), r1 = Timestamp::MinusInfinity();
    DataSize sz_s1, sz_r0, sz_total;
  };
  std::array<Cluster, 16> clusters{};
  std::optional<DataRate> est_rate;
  int last_cid = -1, max_consumed_id = -1;
  bool saturated = false;
  void HandleProbe(const PacketResult& fb) {
    const auto& pi = fb.sent_packet.pacing_info;
    const int cid = pi.probe_cluster_id;
    if (cid == PacedPacketInfo::kNotAProbe || cid <= max_consumed_id || !fb.IsReceived()) {
      return;
    }
    Cluster& c = clusters[static_cast<size_t>(cid) & 15];
    if (c.id != cid || (c.r1.IsFinite() && c.r1 + TimeDelta::Seconds(1) < fb.receive_time)) {
      c = Cluster{};
      c.id = cid;
    }
    const Timestamp st = fb.sent_packet.send_time, rt = fb.receive_time;
    const DataSize sz = fb.sent_packet.size;
    c.s0 = std::min(c.s0, st);
    c.r1 = std::max(c.r1, rt);
    const bool ns = !c.s1.IsFinite() || st > c.s1 + TimeDelta::Micros(250);
    c.sz_s1 = ns ? sz : (st >= c.s1 - TimeDelta::Micros(250) ? c.sz_s1 + sz : c.sz_s1);
    c.s1 = ns ? st : std::max(c.s1, st);
    const bool nr = !c.r0.IsFinite() || rt + TimeDelta::Micros(250) < c.r0;
    c.sz_r0 = nr ? sz : (rt <= c.r0 + TimeDelta::Micros(250) ? c.sz_r0 + sz : c.sz_r0);
    c.r0 = nr ? rt : std::min(c.r0, rt);
    c.sz_total += sz;
    const TimeDelta si = c.s1 - c.s0, ri = c.r1 - c.r0;
    const DataSize ss = c.sz_total - c.sz_s1, rs = c.sz_total - c.sz_r0;
    if (++c.num_probes >= std::max(3, pi.probe_cluster_min_probes) &&
        c.sz_total >= DataSize::Bytes(std::max(400, pi.probe_cluster_min_bytes)) &&
        si > TimeDelta::Zero() && ri > TimeDelta::Zero() && ss > DataSize::Zero() &&
        rs > DataSize::Zero()) {
      const DataRate sr = ss / si, rr = rs / ri;
      if (static_cast<double>(rr.bps()) / std::max<double>(1.0, sr.bps()) <= 2.0) {
        saturated = (rr < sr * 0.85);
        est_rate = saturated ? (rr * 0.95) : std::min(sr, rr);
        last_cid = cid;
      }
    }
  }
  std::optional<DataRate> TakeResult() {
    if (last_cid >= 0) {
      max_consumed_id = std::max(max_consumed_id, last_cid);
      clusters[static_cast<size_t>(last_cid) & 15] = {};
      last_cid = -1;
    }
    return std::exchange(est_rate, std::nullopt);
  }
};
struct ProbeController {
  enum State { kInit, kWaiting, kDone };
  State state = kInit;
  DataRate start_r, max_r = DataRate::Infinity(), est_r, min_further = DataRate::Infinity();
  DataRate last_sat_r;
  int sat_cnt = 0, next_id = 1;
  Timestamp last_init = Timestamp::MinusInfinity();
  std::optional<Timestamp> alr_start, alr_end;
  bool pending_exit = false;
  std::vector<ProbeClusterConfig> Initiate(Timestamp now, std::initializer_list<DataRate> rates,
                                           TimeDelta dur = TimeDelta::Millis(15), int cnt = 5) {
    std::vector<ProbeClusterConfig> out;
    for (DataRate r : rates) {
      if ((r = std::min(r, max_r)) > DataRate::Zero()) {
        out.push_back({now, r, dur, cnt, next_id++});
      }
    }
    last_init = now;
    state = out.empty() ? kDone : kWaiting;
    min_further = out.empty() ? DataRate::Infinity() : (out.back().target_data_rate * 0.7);
    return out;
  }
  std::vector<ProbeClusterConfig> SetEstimatedBitrate(DataRate r, bool loss_lim, Timestamp t) {
    est_r = r;
    state = loss_lim ? kDone : state;
    return (!loss_lim && state == kWaiting && r >= min_further) ? Initiate(t, {r * 2.0})
                                                                : std::vector<ProbeClusterConfig>{};
  }
  std::vector<ProbeClusterConfig> RequestProbe(Timestamp t) {
    const bool active =
        alr_start || pending_exit ||
        (alr_end && t.IsFinite() && alr_end->IsFinite() && (t - *alr_end) < TimeDelta::Seconds(3));
    if (!active || est_r <= DataRate::Zero()) {
      return {};
    }
    pending_exit = false;
    alr_end.reset();
    const DataRate sug = std::min(max_r, est_r * 2.0);
    return (state != kWaiting && sug > est_r) ? Initiate(t, {sug})
                                              : std::vector<ProbeClusterConfig>{};
  }
  void NotifyProbeResult(DataRate r, bool sat) {
    if (!sat && r > DataRate::Zero() && (last_sat_r <= DataRate::Zero() || r > last_sat_r * 1.12)) {
      sat_cnt = 0;
      last_sat_r = DataRate::Zero();
    } else if (sat && r > DataRate::Zero()) {
      const bool near = last_sat_r > DataRate::Zero() &&
                        std::abs((r - last_sat_r).bps()) <= last_sat_r.bps() * 18 / 100;
      sat_cnt = near ? std::min(sat_cnt + 1, 4) : 1;
      last_sat_r = r;
    }
  }
  std::vector<ProbeClusterConfig> Process(Timestamp t) {
    if (state == kWaiting && last_init.IsFinite() && (t - last_init) >= TimeDelta::Seconds(1)) {
      state = kDone;
      min_further = DataRate::Infinity();
    }
    if (alr_start && est_r > DataRate::Zero() &&
        (last_init.IsMinusInfinity() || (t - last_init) >= TimeDelta::Seconds(5)) &&
        std::min(max_r, est_r * 2.0) > est_r * 1.15) {
      return Initiate(t, {std::min(max_r, est_r * 2.0)});
    }
    if (state == kDone && est_r > DataRate::Zero() && est_r < max_r * 0.75) {
      static constexpr int64_t kIv[4] = {1200, 1700, 2200, 2600};
      static constexpr double kGn[4] = {1.85, 1.38, 1.30, 1.26};
      const int idx = std::clamp(sat_cnt, 0, 3);
      const DataRate p = std::min(max_r, est_r * kGn[idx]);
      if ((last_init.IsMinusInfinity() || (t - last_init) >= TimeDelta::Millis(kIv[idx])) &&
          p > est_r * 1.15) {
        return Initiate(t, {p}, TimeDelta::Millis(idx == 0 ? 15 : 10), idx == 0 ? 5 : 4);
      }
    }
    return {};
  }
};
}  // namespace

void TransportFeedbackAdapter::AddPacket(uint16_t seq, DataSize sz, const PacedPacketInfo& pi,
                                         Timestamp) {
  const int64_t uw = unwrap_.Unwrap(seq), kCap = int64_t{kHistorySize};
  if (newest_ >= 0 && uw <= newest_ - kCap) {
    return;
  }
  if (newest_ >= 0 && uw - newest_ >= kCap) {
    std::fill(slots_.begin(), slots_.end(), Rec{});
    in_flight_ = DataSize::Zero();
    cursor_ = uw;
  }
  newest_ = std::max(newest_, uw);
  cursor_ = (cursor_ < 0) ? uw : std::max(std::min(cursor_, uw), newest_ - kCap + 1);
  auto& r = slots_[static_cast<size_t>(uw) & kHistoryMask];
  DropInFlight(&r);
  r = {{Timestamp::MinusInfinity(), sz, {}, pi, uw, {}, false}, false, false, false};
}
std::optional<SentPacket> TransportFeedbackAdapter::ProcessSentPacket(uint16_t seq, Timestamp st) {
  auto* r = (newest_ >= 0) ? SlotAt(unwrap_.PeekUnwrap(seq)) : nullptr;
  if (r == nullptr) {
    return std::nullopt;
  }
  const bool first = r->sent.send_time.IsMinusInfinity();
  r->sent.send_time = st;
  r->sent.prior_unacked_data = in_flight_;
  if (first && !r->acked && !r->lost) {
    r->in_flight = true;
    in_flight_ += r->sent.size;
    cursor_ = std::min(cursor_, r->sent.sequence_number);
  }
  r->sent.data_in_flight = in_flight_;
  return r->sent;
}
std::optional<TransportPacketsFeedback> TransportFeedbackAdapter::ProcessTransportFeedback(
    const RtcpTransportFeedback& fb, Timestamp fb_rx) {
  const auto statuses = (fb.num_seq_no() > 0 && newest_ >= 0)
                            ? fb.AllPacketStatuses()
                            : std::vector<RtcpTransportFeedback::PacketStatus>{};
  if (statuses.empty()) {
    return std::nullopt;
  }
  TransportPacketsFeedback msg;
  msg.feedback_time = fb_rx;
  msg.prior_in_flight = in_flight_;
  constexpr int64_t kMod = int64_t{1} << 24;
  const int64_t wt = (fb.BaseTime().us() / 64000) & (kMod - 1);
  const int64_t d = ref_ticks_ ? ((wt - (*ref_ticks_ & (kMod - 1))) & (kMod - 1)) : 0;
  ref_ticks_ = ref_ticks_ ? (*ref_ticks_ + ((d >= kMod / 2) ? (d - kMod) : d)) : wt;
  const TimeDelta base_off = Timestamp::Micros(*ref_ticks_ * 64000) - fb.BaseTime();
  msg.packet_feedbacks.reserve(statuses.size() + 16);
  const int64_t lo_seq = std::max<int64_t>(0, newest_ - 4095);
  const int64_t s0 = unwrap_.PeekUnwrap(statuses.front().sequence_number);
  const int64_t s1 = std::min(newest_, unwrap_.PeekUnwrap(statuses.back().sequence_number));
  bool matches = false;
  for (int64_t s = std::max(lo_seq, s0); s <= s1 && !matches; ++s) {
    matches = (SlotAt(s) != nullptr);
  }
  for (int64_t g = std::max(lo_seq, last_ack_ + 1), ge = std::min(s0, newest_ + 1);
       matches && last_ack_ >= 0 && g < ge; ++g) {
    auto* r = SlotAt(g);
    if (r && r->sent.send_time.IsFinite() && !r->acked && !r->lost) {
      MarkLost(r, &msg.packet_feedbacks);
    }
  }
  for (const auto& st : statuses) {
    auto* r = SlotAt(unwrap_.PeekUnwrap(st.sequence_number));
    if (!r || r->sent.send_time.IsMinusInfinity()) {
      continue;
    }
    last_ack_ = std::max(last_ack_, r->sent.sequence_number);
    if (!r->acked && !st.receive_time.IsPlusInfinity()) {
      r->acked = true;
      DropInFlight(r);
      if (st.receive_time.IsFinite()) {
        msg.packet_feedbacks.push_back({r->sent, st.receive_time + base_off});
      }
    } else if (!r->acked && !r->lost) {
      MarkLost(r, &msg.packet_feedbacks);
    }
  }
  CullExpiredInFlight(fb_rx);
  msg.data_in_flight = in_flight_;
  for (int64_t s = cursor_;
       s >= 0 && s <= newest_ && msg.first_unacked_send_time.IsMinusInfinity(); ++s) {
    const auto* r = SlotAt(s);
    if (r && r->in_flight && r->sent.send_time.IsFinite()) {
      msg.first_unacked_send_time = r->sent.send_time;
    }
  }
  return msg.packet_feedbacks.empty() ? std::nullopt : std::optional(std::move(msg));
}
void TransportFeedbackAdapter::CullExpiredInFlight(Timestamp now) {
  for (int64_t s = (cursor_ = std::max({int64_t{0}, cursor_, newest_ - 4095}));
       now.IsFinite() && newest_ >= 0 && s <= newest_; ++s) {
    auto* r = SlotAt(s);
    if (!r || (!r->in_flight && (r->acked || r->lost))) {
      cursor_ += (s == cursor_) ? 1 : 0;
    } else if (r->sent.send_time.IsFinite()) {
      if ((now - r->sent.send_time) <= TimeDelta::Millis(1000)) {
        break;
      }
      if (r->in_flight) {
        MarkLost(r, nullptr);
      }
      cursor_ += (s == cursor_) ? 1 : 0;
    }
  }
}

struct GoogCcNetworkController::Core {
  explicit Core(const GoogCcConfig& c)
      : delay_bwe(c.min_bitrate, c.max_bitrate, c.start_bitrate),
        bwe(c.min_bitrate, c.max_bitrate, c.start_bitrate) {
    alr.SetEstimatedBitrate(c.start_bitrate);
  }
  static void AddProbes(NetworkControlUpdate* u, const std::vector<ProbeClusterConfig>& p) {
    u->probe_cluster_configs.insert(u->probe_cluster_configs.end(), p.begin(), p.end());
  }
  void SetRtt(TimeDelta r) {
    if (r > TimeDelta::Zero() && r.IsFinite()) {
      delay_bwe.rtt = bwe.rtt = r;
    }
  }
  InterArrivalDelta inter_arrival;
  TrendlineEstimator trendline;
  AckedBitrateEstimator acked_est;
  AlrDetector alr;
  AimdRateControl delay_bwe;
  SendSideBwe bwe;
  ProbeEstimator probe_est;
  ProbeController probe_ctrl;
  bool prev_in_alr = false, net_avail = false;
  BandwidthUsage prev_state = BandwidthUsage::kBwNormal;
  Timestamp last_probe_res = Timestamp::MinusInfinity();
  DataRate last_rep_target;
  uint8_t last_rep_loss = 0;
  TimeDelta last_rep_rtt;
};

GoogCcNetworkController::GoogCcNetworkController(const GoogCcConfig& raw) : config_(raw) {
  config_.min_bitrate = std::max(DataRate::BitsPerSec(1000), raw.min_bitrate);
  config_.max_bitrate = std::max(config_.min_bitrate, raw.max_bitrate);
  config_.start_bitrate = std::clamp(raw.start_bitrate, config_.min_bitrate, config_.max_bitrate);
  config_.pacing_factor = (!std::isfinite(raw.pacing_factor) || raw.pacing_factor <= 0.0)
                              ? 1.1
                              : std::clamp(raw.pacing_factor, 0.5, 4.0);
  core_ = std::make_unique<Core>(config_);
}
GoogCcNetworkController::~GoogCcNetworkController() = default;
DataRate GoogCcNetworkController::TargetRate() const {
  return core_->bwe.target;
}
BandwidthUsage GoogCcNetworkController::DetectorState() const {
  return core_->trendline.hyp;
}
NetworkControlUpdate GoogCcNetworkController::OnNetworkAvailability(Timestamp t, bool avail) {
  if (!(core_->net_avail = avail)) {
    return {};
  }
  auto& pc = core_->probe_ctrl;
  pc.start_r = config_.start_bitrate;
  pc.max_r = config_.max_bitrate;
  NetworkControlUpdate upd;
  if (pc.state == ProbeController::kInit && pc.start_r > DataRate::Zero()) {
    upd.probe_cluster_configs = pc.Initiate(t, {pc.start_r * 3.0, pc.start_r * 6.0});
  }
  return MakeUpdate(t, false, std::move(upd));
}
NetworkControlUpdate GoogCcNetworkController::OnSentPacket(const SentPacket& sp) {
  core_->alr.OnBytesSent(static_cast<size_t>(sp.size.bytes()), sp.send_time);
  const auto t = core_->alr.alr_start;
  core_->prev_in_alr |= t.has_value();
  auto& pc = core_->probe_ctrl;
  pc.pending_exit = !t && (pc.pending_exit || pc.alr_start.has_value());
  pc.alr_end = t ? std::nullopt : pc.alr_end;
  pc.alr_start = t;
  return {};
}
NetworkControlUpdate GoogCcNetworkController::OnTransportPacketsFeedback(
    const TransportPacketsFeedback& report) {
  if (report.packet_feedbacks.empty()) {
    return {};
  }
  auto& c = *core_;
  NetworkControlUpdate upd;
  const Timestamp fb_t = report.feedback_time;
  const bool in_alr = c.alr.alr_start.has_value();
  if (c.prev_in_alr && !in_alr) {
    c.acked_est.set_alr_ended_time(fb_t);
    c.probe_ctrl.alr_end = fb_t;
    Core::AddProbes(&upd, c.probe_ctrl.RequestProbe(fb_t));
  }
  c.prev_in_alr = in_alr;
  auto received = report.ReceivedWithSendInfo();
  std::stable_sort(received.begin(), received.end(),
                   [](const auto& a, const auto& b) { return a.receive_time < b.receive_time; });
  auto& bwe = c.bwe;
  bwe.last_fb = fb_t;
  bwe.lost_acc += static_cast<int64_t>(report.packet_feedbacks.size() - received.size());
  bwe.exp_acc += static_cast<int64_t>(report.packet_feedbacks.size());
  if (bwe.exp_acc >= 12) {
    bwe.last_fl = uint8_t(std::clamp<int64_t>((bwe.lost_acc * 256) / bwe.exp_acc, 0, 255));
    bwe.last_pkt_rep = fb_t;
    bwe.lost_acc = bwe.exp_acc = 0;
    bwe.UpdateEstimate(fb_t);
  }
  c.acked_est.IncomingPacketFeedbackVector(received);
  const auto acked = bwe.acked = c.acked_est.bitrate();
  Timestamp latest_send = Timestamp::MinusInfinity();
  bool has_probe_fb = false;
  for (const auto& fb : received) {
    latest_send = std::max(latest_send, fb.sent_packet.send_time);
    has_probe_fb |= (fb.sent_packet.pacing_info.probe_cluster_id != PacedPacketInfo::kNotAProbe);
    c.probe_est.HandleProbe(fb);
    TimeDelta sd, rd;
    const bool ok = c.inter_arrival.ComputeDeltas(fb.sent_packet.send_time, fb.receive_time, fb_t,
                                                  size_t(fb.sent_packet.size.bytes()), &sd, &rd);
    c.trendline.Update(rd, sd, fb.receive_time, ok);
  }
  c.delay_bwe.rtt =
      (latest_send.IsFinite() && fb_t > latest_send) ? (fb_t - latest_send) : c.delay_bwe.rtt;
  const auto probe_rate = c.probe_est.TakeResult();
  BandwidthUsage state = c.trendline.hyp;
  const bool grace =
      has_probe_fb || probe_rate ||
      (c.last_probe_res.IsFinite() && (fb_t - c.last_probe_res) < TimeDelta::Millis(550));
  const DataSize cwnd =
      std::max(DataSize::Bytes(4800), bwe.target * (bwe.rtt + TimeDelta::Millis(150)));
  if (!grace && state == BandwidthUsage::kBwNormal && acked &&
      report.prior_in_flight.bytes() * 10 >= cwnd.bytes() * 8 &&
      *acked < c.delay_bwe.cur_r * 0.82) {
    state = BandwidthUsage::kBwOverusing;
  }
  if (probe_rate && state != BandwidthUsage::kBwOverusing) {
    const bool sat = c.probe_est.saturated;
    c.probe_ctrl.NotifyProbeResult(*probe_rate, sat);
    c.last_probe_res = fb_t;
    c.delay_bwe.SetEstimate(*probe_rate, fb_t);
    c.delay_bwe.cap_est = sat ? std::optional(*probe_rate * (1.0 / 0.95)) : c.delay_bwe.cap_est;
    const DataRate dr = c.delay_bwe.cur_r;
    bwe.delay_lim = dr > DataRate::Zero() ? dr : DataRate::Infinity();
    if (bwe.last_fl <= 12 && dr > bwe.target) {
      bwe.loss_limited = false;
      bwe.target = std::clamp(dr, bwe.min_r, bwe.EffectiveMax());
      bwe.last_ramp = fb_t;
    } else {
      bwe.UpdateEstimate(fb_t);
    }
    Core::AddProbes(
        &upd, c.probe_ctrl.SetEstimatedBitrate(bwe.target, sat || bwe.target != *probe_rate, fb_t));
  } else if (probe_rate) {
    c.probe_ctrl.NotifyProbeResult(bwe.target, true);
    c.probe_ctrl.SetEstimatedBitrate(bwe.target, true, fb_t);
  }
  const auto& db = c.delay_bwe;
  const bool fresh =
      db.last_dec.IsMinusInfinity() || (latest_send.IsFinite() && latest_send > db.last_dec);
  const TimeDelta rtt_lim = std::clamp(db.rtt, TimeDelta::Millis(10), TimeDelta::Millis(200));
  const bool can_red = acked && ((fb_t - db.last_chg) >= rtt_lim || *acked < db.cur_r * 0.5);
  const bool do_upd =
      (state == BandwidthUsage::kBwOverusing)
          ? (fresh && (c.prev_state != BandwidthUsage::kBwOverusing || can_red))
          : (state == BandwidthUsage::kBwNormal ? !probe_rate : (state != c.prev_state));
  if (do_upd) {
    const DataRate dr = c.delay_bwe.Update(state, acked, fb_t);
    bwe.delay_lim = dr > DataRate::Zero() ? dr : DataRate::Infinity();
    bwe.UpdateEstimate(fb_t);
    Core::AddProbes(&upd, c.probe_ctrl.SetEstimatedBitrate(bwe.target, bwe.target < dr, fb_t));
  }
  if (c.prev_state == BandwidthUsage::kBwOverusing && state == BandwidthUsage::kBwNormal) {
    Core::AddProbes(&upd, c.probe_ctrl.RequestProbe(fb_t));
  }
  c.prev_state = state;
  return MakeUpdate(fb_t, false, std::move(upd));
}
NetworkControlUpdate GoogCcNetworkController::OnReceiverReport(Timestamp t, uint8_t fl,
                                                               TimeDelta rtt) {
  core_->SetRtt(rtt);
  core_->bwe.last_fl = fl;
  core_->bwe.last_fb = core_->bwe.last_pkt_rep = t;
  return MakeUpdate(t);
}
NetworkControlUpdate GoogCcNetworkController::OnRemoteBitrateReport(Timestamp t, DataRate r) {
  core_->bwe.rx_lim = r > DataRate::Zero() ? r : DataRate::Infinity();
  return MakeUpdate(t);
}
NetworkControlUpdate GoogCcNetworkController::OnRoundTripTimeUpdate(Timestamp t, TimeDelta rtt) {
  core_->SetRtt(rtt);
  return (rtt > TimeDelta::Zero() && rtt.IsFinite()) ? MakeUpdate(t, false)
                                                     : NetworkControlUpdate{};
}
NetworkControlUpdate GoogCcNetworkController::OnProcessInterval(Timestamp t) {
  NetworkControlUpdate upd;
  Core::AddProbes(&upd, core_->probe_ctrl.Process(t));
  return MakeUpdate(t, true, std::move(upd));
}
NetworkControlUpdate GoogCcNetworkController::MakeUpdate(Timestamp at_time, bool step,
                                                         NetworkControlUpdate upd) {
  auto& c = *core_;
  if (step) {
    c.bwe.UpdateEstimate(at_time);
  }
  const DataRate t = c.bwe.target;
  if (t != c.last_rep_target || c.bwe.last_fl != c.last_rep_loss ||
      std::abs((c.bwe.rtt - c.last_rep_rtt).ms()) >= 5) {
    c.last_rep_target = t;
    c.last_rep_loss = c.bwe.last_fl;
    c.last_rep_rtt = c.bwe.rtt;
    c.alr.SetEstimatedBitrate(t);
    upd.target_rate = {at_time, {at_time, t, TimeDelta::Zero()}, t, std::min(t, c.delay_bwe.cur_r),
                       c.bwe.rtt, c.bwe.LossRatio()};
    const DataRate pr = std::max(config_.min_bitrate, t) * config_.pacing_factor;
    upd.pacer_config = {at_time, TimeDelta::Seconds(1), pr * TimeDelta::Seconds(1),
                        DataSize::Zero()};
    upd.congestion_window =
        std::max(DataSize::Bytes(4800), t * (c.bwe.rtt + TimeDelta::Millis(150)));
  }
  return upd;
}
P2pCcMigrationState GoogCcNetworkController::ExportMigrationState() const {
  return {core_->bwe.target, core_->bwe.rx_lim, core_->bwe.rtt, core_->bwe.LossRatio(),
          DataSize::Zero(), core_->net_avail};
}
NetworkControlUpdate GoogCcNetworkController::ImportMigrationState(const P2pCcMigrationState& st,
                                                                   Timestamp t) {
  auto& c = *core_;
  c.net_avail = st.network_available;
  c.bwe.rx_lim = (st.receiver_limit.IsFinite() && st.receiver_limit > DataRate::Zero())
                     ? st.receiver_limit
                     : DataRate::Infinity();
  c.SetRtt(st.rtt);
  c.delay_bwe.SetEstimate(std::clamp(st.target_rate, config_.min_bitrate, c.bwe.EffectiveMax()), t);
  c.bwe.delay_lim = c.delay_bwe.cur_r;
  c.last_rep_target = DataRate::Zero();
  return MakeUpdate(t);
}
}  // namespace rtc
