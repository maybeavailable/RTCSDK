#ifndef SRC_MODULES_PACING_PACING_MODULE_H_
#define SRC_MODULES_PACING_PACING_MODULE_H_

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <utility>
#include <vector>

#include "api/network_types.h"
#include "api/units.h"
#include "modules/rtp_rtcp/rtp_packet.h"
#include "rtc_base/pending_task_safety_flag.h"
#include "rtc_base/sequence_checker.h"
#include "rtc_base/task_queue.h"
#include "rtc_base/time_utils.h"

namespace rtc {
class PacingPacketSender {
 public:
  virtual ~PacingPacketSender() = default;
  virtual void SendPacedPacket(std::unique_ptr<RtpPacket> packet,
                               const PacedPacketInfo& cluster_info) = 0;
  virtual std::vector<std::unique_ptr<RtpPacket>> GeneratePadding(DataSize target_size) = 0;
};
class PacingController {
 public:
  static constexpr TimeDelta kMaxEarlyProbeProcessing = TimeDelta::Millis(1);
  static constexpr TimeDelta kMinSleepTime = TimeDelta::Millis(1);
  static constexpr TimeDelta kMaxElapsedTime = TimeDelta::Seconds(2);
  PacingController(Clock* clock, PacingPacketSender* sender)
      : clock_(clock), sender_(sender), last_proc_(clock->CurrentTime()), qt_upd_(last_proc_) {}
  void CreateProbeClusters(const std::vector<ProbeClusterConfig>& configs) {
    for (const auto& cfg : configs) {
      if (clusters_.size() >= 5) {
        clusters_.pop_front();
      }
      const int min_b = static_cast<int>((cfg.target_data_rate * cfg.target_duration).bytes());
      clusters_.push_back({{cfg.id, cfg.target_probe_count, min_b, cfg.target_data_rate}, 0, 0});
      if (!probing_) {
        probing_ = true;
        next_probe_ = cfg.at_time;
      }
    }
  }
  void SetPacingRates(DataRate pacing_rate, DataRate padding_rate) {
    const DataRate lo = DataRate::KilobitsPerSec(50), hi = DataRate::KilobitsPerSec(1'000'000);
    adj_rate_ = pacing_rate_ = std::clamp(pacing_rate.IsFinite() ? pacing_rate : hi, lo, hi);
    pad_rate_ = std::clamp(padding_rate.IsFinite() ? padding_rate : hi, DataRate::Zero(), hi);
    const int64_t max_debt = (adj_rate_ * TimeDelta::Millis(500)).bytes();
    media_debt_.bytes = std::clamp<int64_t>(media_debt_.bytes, -max_debt, max_debt);
    pad_debt_.bytes = std::min(pad_debt_.bytes, (pad_rate_ * TimeDelta::Millis(500)).bytes());
  }
  void SetCongestionWindow(DataSize cwnd) { cwnd_ = cwnd; }
  void UpdateOutstandingData(DataSize in_flight) { in_flight_ = in_flight; }
  void set_queue_time_limit(TimeDelta limit) { qt_lim_ = limit; }
  void EnqueuePacket(std::unique_ptr<RtpPacket> packet, RtpPacketMediaType type) {
    const Timestamp now = clock_->CurrentTime();
    if (type == RtpPacketMediaType::kRetransmission &&
        ExpectedQueueTime() > TimeDelta::Millis(150)) {
      return;
    }
    if (type == RtpPacketMediaType::kVideoKeyFrame && n_pkts_ > 0 &&
        ExpectedQueueTime() > TimeDelta::Millis(180)) {
      Timestamp oldest = Timestamp::PlusInfinity();
      for (const auto& l : lanes_) {
        oldest = (!l.empty() && l.front().enqueue_time < oldest) ? l.front().enqueue_time : oldest;
      }
      if ((now - oldest) > TimeDelta::Millis(80)) {
        UpdateQueueTime(now);
        n_pkts_ = 0;
        size_data_ = DataSize::Zero();
        qt_sum_ = TimeDelta::Zero();
        for (size_t p = 0; p < 6; ++p) {
          auto drop = [&](const QueuedPacket& qp) {
            const TimeDelta age = std::max(TimeDelta::Zero(), now - qp.enqueue_time);
            const bool keep = p == 0 || age <= TimeDelta::Millis(5) ||
                              (qp.packet && qp.packet->ssrc() == packet->ssrc() &&
                               qp.packet->timestamp() == packet->timestamp());
            n_pkts_ += keep ? 1 : 0;
            size_data_ += keep ? DataSize::Bytes(qp.bytes) : DataSize::Zero();
            qt_sum_ += keep ? age : TimeDelta::Zero();
            return !keep;
          };
          lanes_[p].erase(std::remove_if(lanes_[p].begin(), lanes_[p].end(), drop),
                          lanes_[p].end());
        }
      }
    }
    if (n_pkts_ == 0 && media_debt_.bytes <= 0 && last_proc_ < now) {
      media_debt_.Reset();
      last_proc_ = now;
    }
    const size_t pkt_bytes = packet->SerializedSize();
    if (!probing_ && !clusters_.empty() && pkt_bytes >= std::min<size_t>(MinProbeSize(), 200)) {
      probing_ = true;
      next_probe_ = Timestamp::MinusInfinity();
    }
    UpdateQueueTime(now);
    lanes_[std::min<size_t>(size_t(type), 5)].push_back({now, pkt_bytes, std::move(packet)});
    ++n_pkts_;
    size_data_ += DataSize::Bytes(pkt_bytes);
  }
  void Clear() {
    for (auto& lane : lanes_) {
      lane.clear();
    }
    n_pkts_ = 0;
    size_data_ = in_flight_ = DataSize::Zero();
    qt_sum_ = TimeDelta::Zero();
    qt_upd_ = clock_->CurrentTime();
    media_debt_.Reset();
    pad_debt_.Reset();
    last_send_ = Timestamp::MinusInfinity();
  }
  Timestamp NextSendTime() const {
    const Timestamp now = clock_->CurrentTime(), pt = NextProbeTime(now);
    if (!pt.IsPlusInfinity() || Congested()) {
      return (!pt.IsPlusInfinity() || n_pkts_ == 0) ? pt : (last_proc_ + TimeDelta::Millis(5));
    }
    return n_pkts_ > 0 ? media_debt_.ReadyAt(last_proc_, now, adj_rate_)
                       : (pad_rate_ > DataRate::Zero()
                              ? pad_debt_.ReadyAt(last_proc_, now, pad_rate_)
                              : pt);
  }
  void ProcessPackets() {
    const Timestamp now = clock_->CurrentTime();
    const int64_t dt_us = (now > last_proc_) ? std::min(now - last_proc_, kMaxElapsedTime).us() : 0;
    last_proc_ = std::max(last_proc_, now);
    UpdateQueueTime(now);
    const TimeDelta w =
        n_pkts_ > 0 ? std::max(TimeDelta::Millis(50), qt_lim_ - qt_sum_ / int64_t(n_pkts_))
                    : TimeDelta::Millis(500);
    adj_rate_ = n_pkts_ > 0 ? std::min(pacing_rate_ * 1.35, std::max(pacing_rate_, size_data_ / w))
                            : pacing_rate_;
    if (dt_us > 0 && adj_rate_.bps() > 0 && (media_debt_.bytes > 0 || n_pkts_ > 0)) {
      const int64_t burst = std::max<int64_t>(1200, (adj_rate_ * TimeDelta::Millis(5)).bytes());
      media_debt_.Pay(adj_rate_.bps(), dt_us, n_pkts_ == 0 ? 0 : -burst, false);
    }
    if (dt_us > 0 && pad_debt_.bytes > 0 && pad_rate_.bps() > 0) {
      pad_debt_.Pay(pad_rate_.bps(), dt_us, 0, true);
    }
    DataSize data_sent = DataSize::Zero();
    while (true) {
      const bool is_probing = probing_;
      PacedPacketInfo pacing_info;
      if (is_probing) {
        if (NextProbeTime(now) > now + kMaxEarlyProbeProcessing) {
          break;
        }
        if (!clusters_.empty()) {
          const auto& f = clusters_.front();
          if ((next_probe_.IsFinite() && (now - next_probe_) > TimeDelta::Millis(20)) ||
              (f.started_at.IsFinite() && (now - f.started_at) > TimeDelta::Millis(100))) {
            clusters_.pop_front();
            probing_ = !clusters_.empty();
            next_probe_ = probing_ ? Timestamp::MinusInfinity() : Timestamp::PlusInfinity();
          }
          if (!clusters_.empty()) {
            auto& c = clusters_.front();
            c.started_at = c.started_at.IsMinusInfinity() ? now : c.started_at;
            pacing_info = c.pace_info;
          }
        }
      }
      auto emit = [&](std::unique_ptr<RtpPacket> pkt, DataSize sz, bool probe_step) {
        sender_->SendPacedPacket(std::move(pkt), pacing_info);
        data_sent += sz;
        OnDataSent(sz);
        if (is_probing && probe_step) {
          ProbeSent(now, sz);
        }
      };
      const bool ka = last_send_.IsFinite() && (now - last_send_) >= TimeDelta::Millis(60);
      if (n_pkts_ > 0 && (pacing_info.probe_cluster_id != PacedPacketInfo::kNotAProbe ||
                          (media_debt_.bytes <= 0 && (!Congested() || ka)))) {
        for (auto& lane : lanes_) {
          if (!lane.empty()) {
            QueuedPacket qp = std::move(lane.front());
            lane.pop_front();
            qt_sum_ = std::max(TimeDelta::Zero(),
                               qt_sum_ - std::max(TimeDelta::Zero(), qt_upd_ - qp.enqueue_time));
            const DataSize sz = DataSize::Bytes(qp.bytes);
            size_data_ -= sz;
            --n_pkts_;
            emit(std::move(qp.packet), sz, true);
            break;
          }
        }
        continue;
      }
      const DataSize min_p = DataSize::Bytes(MinProbeSize());
      const bool do_pad =
          n_pkts_ == 0 && !Congested() && pad_rate_ > DataRate::Zero() && pad_debt_.bytes == 0;
      const DataSize pad_target = (is_probing && data_sent < min_p)
                                      ? (min_p - data_sent)
                                      : (do_pad ? DataSize::Bytes(224) : DataSize::Zero());
      if (pad_target <= DataSize::Zero()) {
        break;
      }
      auto pad_pkts = sender_->GeneratePadding(pad_target);
      if (pad_pkts.empty()) {
        if (is_probing && data_sent == DataSize::Zero()) {
          while (!clusters_.empty() && clusters_.front().sent_probes > 0) {
            clusters_.pop_front();
          }
          probing_ = false;
          next_probe_ = Timestamp::PlusInfinity();
        } else if (!is_probing && pad_rate_ > DataRate::Zero()) {
          pad_debt_.bytes = std::max<int64_t>(32, (pad_rate_ * TimeDelta::Millis(50)).bytes());
        }
        break;
      }
      DataSize pad_batch = DataSize::Zero();
      for (auto& pad : pad_pkts) {
        const DataSize sz = DataSize::Bytes(pad->SerializedSize());
        pad_batch += sz;
        emit(std::move(pad), sz, false);
      }
      if (is_probing && pad_batch > DataSize::Zero()) {
        ProbeSent(now, pad_batch);
      }
    }
    if (n_pkts_ == 0 && media_debt_.bytes < 0) {
      media_debt_.Reset();
    }
  }
  size_t QueueSizePackets() const { return n_pkts_; }
  DataSize QueueSizeData() const { return size_data_; }
  TimeDelta ExpectedQueueTime() const {
    return adj_rate_.bps() > 0 ? (size_data_ / adj_rate_) : TimeDelta::Zero();
  }

 private:
  struct QueuedPacket {
    Timestamp enqueue_time = Timestamp::MinusInfinity();
    size_t bytes = 0;
    std::unique_ptr<RtpPacket> packet;
  };
  struct ProbeCluster {
    PacedPacketInfo pace_info;
    int sent_probes = 0, sent_bytes = 0;
    Timestamp started_at = Timestamp::MinusInfinity();
  };
  struct DebtBudget {
    int64_t bytes = 0, rem = 0;
    void Reset() { bytes = rem = 0; }
    void Pay(int64_t bps, int64_t dt_us, int64_t floor, bool zero_at_floor) {
      const int64_t bit_us = bps * dt_us + rem;
      bytes -= bit_us / 8'000'000;
      const bool hit = bytes < floor || (zero_at_floor && bytes == floor);
      bytes = hit ? floor : bytes;
      rem = hit ? 0 : (bit_us % 8'000'000);
    }
    Timestamp ReadyAt(Timestamp base, Timestamp now, DataRate rate) const {
      const int64_t bps = std::max<int64_t>(1, rate.bps());
      const int64_t bits = std::max<int64_t>(0, bytes * 8'000'000 - rem);
      return bytes <= 0 ? now : (base + TimeDelta::Micros((bits + bps - 1) / bps));
    }
  };
  void UpdateQueueTime(Timestamp now) {
    qt_sum_ += (now > qt_upd_) ? (now - qt_upd_) * int64_t(n_pkts_) : TimeDelta::Zero();
    qt_upd_ = std::max(qt_upd_, now);
  }
  Timestamp NextProbeTime(Timestamp now) const {
    return (!probing_ || clusters_.empty()) ? Timestamp::PlusInfinity()
                                            : (next_probe_.IsMinusInfinity() ? now : next_probe_);
  }
  size_t MinProbeSize() const {
    if (clusters_.empty()) {
      return 0;
    }
    const int64_t b = (clusters_.front().pace_info.send_bitrate * TimeDelta::Millis(2)).bytes();
    return static_cast<size_t>(std::clamp<int64_t>(b, 200, 1200));
  }
  bool Congested() const { return cwnd_.IsFinite() && in_flight_ >= cwnd_; }
  void ProbeSent(Timestamp now, DataSize size) {
    if (!probing_ || clusters_.empty()) {
      return;
    }
    auto& cur = clusters_.front();
    cur.started_at = cur.started_at.IsMinusInfinity() ? now : cur.started_at;
    cur.sent_bytes += static_cast<int>(size.bytes());
    next_probe_ =
        (cur.pace_info.send_bitrate.bps() > 0 && cur.started_at.IsFinite())
            ? (cur.started_at + DataSize::Bytes(cur.sent_bytes) / cur.pace_info.send_bitrate)
            : Timestamp::PlusInfinity();
    if (++cur.sent_probes >= cur.pace_info.probe_cluster_min_probes &&
        cur.sent_bytes >= cur.pace_info.probe_cluster_min_bytes) {
      clusters_.pop_front();
      probing_ = !clusters_.empty();
      next_probe_ = probing_ ? now : Timestamp::PlusInfinity();
    }
  }
  void OnDataSent(DataSize sz) {
    last_send_ = clock_->CurrentTime();
    in_flight_ += sz;
    const TimeDelta cap = TimeDelta::Millis(500);
    media_debt_.bytes = std::min(media_debt_.bytes + sz.bytes(), (adj_rate_ * cap).bytes());
    pad_debt_.bytes = pad_rate_ > DataRate::Zero()
                          ? std::min(pad_debt_.bytes + sz.bytes(), (pad_rate_ * cap).bytes())
                          : pad_debt_.bytes;
  }
  Clock* const clock_;
  PacingPacketSender* const sender_;
  Timestamp last_proc_, qt_upd_;
  Timestamp last_send_ = Timestamp::MinusInfinity(), next_probe_ = Timestamp::PlusInfinity();
  std::array<std::deque<QueuedPacket>, 6> lanes_;
  size_t n_pkts_ = 0;
  DataSize size_data_, in_flight_, cwnd_ = DataSize::Infinity();
  TimeDelta qt_sum_ = TimeDelta::Zero(), qt_lim_ = TimeDelta::Millis(500);
  DebtBudget media_debt_, pad_debt_;
  bool probing_ = false;
  std::deque<ProbeCluster> clusters_;
  DataRate pacing_rate_ = DataRate::KilobitsPerSec(1500), adj_rate_ = pacing_rate_, pad_rate_;
};
class TaskQueuePacedSender {
 public:
  TaskQueuePacedSender(Clock* clock, PacingPacketSender* sender, TaskQueueBoost* queue)
      : clock_(clock),
        pq_(queue),
        checker_(queue),
        pacer_(clock, sender),
        timer_(std::make_unique<boost::asio::steady_timer>(queue->io_context())),
        safety_(PendingTaskSafetyFlag::CreateDetached()) {}
  ~TaskQueuePacedSender() {
    Sync([this] {
      safety_.flag()->SetNotAlive();
      timer_.reset();
    });
  }
  void EnsureStarted() { Post([] {}); }
  void Clear() {
    Sync([this] {
      next_proc_ = Timestamp::MinusInfinity();
      pacer_.Clear();
      RefreshMetrics();
    });
  }
  void SetPacingRates(DataRate r, DataRate p) {
    Post([this, r, p] { pacer_.SetPacingRates(r, p); });
  }
  void CreateProbeClusters(std::vector<ProbeClusterConfig> c) {
    Post([this, c = std::move(c)] { pacer_.CreateProbeClusters(c); });
  }
  void SetCongestionWindow(DataSize c) { Post([this, c] { pacer_.SetCongestionWindow(c); }); }
  void UpdateOutstandingData(DataSize d) { Post([this, d] { pacer_.UpdateOutstandingData(d); }); }
  void EnqueuePackets(std::vector<std::pair<RtpPacketMediaType, std::unique_ptr<RtpPacket>>> pkts) {
    Post([this, pkts = std::move(pkts)]() mutable {
      for (auto& item : pkts) {
        if (item.second) {
          pacer_.EnqueuePacket(std::move(item.second), item.first);
        }
      }
      RefreshMetrics();
    });
  }
  DataSize QueueSizeData() const {
    return DataSize::Bytes(q_bytes_.load(std::memory_order_relaxed));
  }
  TimeDelta ExpectedQueueTime() const {
    return TimeDelta::Micros(q_us_.load(std::memory_order_relaxed));
  }

 private:
  template <typename F>
  void Sync(F&& fn) {
    pq_->Invoke([this, &fn] {
      RTC_DCHECK_RUN_ON(&checker_);
      CancelTimer();
      fn();
    });
  }
  template <typename F>
  void Post(F&& fn) {
    pq_->PostTask(SafeTask(safety_.flag(), [this, f = std::forward<F>(fn)]() mutable {
      RTC_DCHECK_RUN_ON(&checker_);
      f();
      MaybeProcessPackets(Timestamp::MinusInfinity());
    }));
  }
  void CancelTimer() {
    if (timer_) {
      boost::system::error_code ec;
      timer_->cancel(ec);
    }
  }
  void RefreshMetrics() {
    q_bytes_.store(pacer_.QueueSizeData().bytes(), std::memory_order_relaxed);
    q_us_.store(pacer_.ExpectedQueueTime().us(), std::memory_order_relaxed);
  }
  void MaybeProcessPackets(Timestamp scheduled_time) {
    RTC_DCHECK_RUN_ON(&checker_);
    if (scheduled_time.IsFinite() && scheduled_time != next_proc_) {
      return;
    }
    const Timestamp now = clock_->CurrentTime();
    Timestamp next_send = pacer_.NextSendTime();
    for (int guard = 0; next_send <= now + PacingController::kMinSleepTime / 2;) {
      pacer_.ProcessPackets();
      const Timestamp updated = pacer_.NextSendTime();
      if (updated <= next_send && ++guard >= 4) {
        next_send = now + PacingController::kMinSleepTime;
        break;
      }
      next_send = updated;
    }
    RefreshMetrics();
    if (next_send.IsPlusInfinity()) {
      CancelTimer();
      next_proc_ = Timestamp::MinusInfinity();
      return;
    }
    const int64_t delay_us = std::clamp<int64_t>((next_send - now).us(),
                                                 PacingController::kMinSleepTime.us(), 60'000'000);
    const Timestamp wakeup = now + TimeDelta::Micros(delay_us);
    if (timer_ &&
        (next_proc_.IsMinusInfinity() || wakeup < next_proc_ || scheduled_time.IsFinite())) {
      next_proc_ = wakeup;
      CancelTimer();
      timer_->expires_after(std::chrono::microseconds(delay_us));
      auto flag = safety_.flag();
      timer_->async_wait([this, flag, pq = pq_, wakeup](const boost::system::error_code& ec) {
        if (!ec && flag->alive() && !pq->IsStopped()) {
          MaybeProcessPackets(wakeup);
        }
      });
    }
  }
  Clock* const clock_;
  TaskQueueBoost* const pq_;
  SequenceChecker checker_;
  PacingController pacer_;
  std::unique_ptr<boost::asio::steady_timer> timer_;
  Timestamp next_proc_ = Timestamp::MinusInfinity();
  std::atomic<int64_t> q_bytes_{0}, q_us_{0};
  ScopedTaskSafety safety_;
};
}  // namespace rtc

#endif  // SRC_MODULES_PACING_PACING_MODULE_H_
