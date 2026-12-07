#ifndef SRC_MODULES_VIDEO_CODING_VIDEO_CODING_MODULE_H_
#define SRC_MODULES_VIDEO_CODING_VIDEO_CODING_MODULE_H_

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <utility>
#include <vector>

#include "api/units.h"
#include "api/video_types.h"
#include "modules/rtp_rtcp/rtp_packet.h"
#include "modules/rtp_rtcp/rtp_video_packetizer.h"
#include "rtc_base/logging.h"
#include "rtc_base/seq_num_unwrapper.h"
#include "rtc_base/timestamp_extrapolator.h"

namespace rtc {
struct AssembledRtpFrame {
  uint16_t first_seq_num = 0, last_seq_num = 0;
  uint32_t rtp_timestamp = 0;
  Timestamp received_time = Timestamp::MinusInfinity(), sender_capture_time = received_time;
  VideoCodec codec = VideoCodec::kH264;
  bool is_keyframe = false;
  std::optional<PlayoutDelayLimits> playout_delay;
  std::optional<CompactDependencyExtension> dependency_ext;
  FrameDependencyMetadata dep;
  std::vector<uint8_t> annexb_bitstream;
};
class PacketBuffer {
 public:
  explicit PacketBuffer(VideoCodec codec, size_t start_size = 512, size_t max_size = 2048)
      : codec_(codec),
        max_size_(Pow2(std::max(start_size, max_size))),
        buf_(std::min(max_size_, Pow2(start_size))) {}
  std::vector<AssembledRtpFrame> InsertPacket(const RtpPacket& packet, Timestamp rx_t) {
    const uint16_t seq = packet.sequence_number();
    const uint32_t ts = packet.timestamp();
    if (!DepacketizeToSlot(codec_, packet.payload(), &scratch_) ||
        std::any_of(recent_.begin(), recent_.end(), [&](const auto& sp) {
          return sp.ts == ts && AheadOrAt<uint16_t>(seq, sp.s0) && AheadOrAt<uint16_t>(sp.s1, seq);
        })) {
      return {};
    }
    if (!has_first_) {
      first_seq_ = seq;
      has_first_ = true;
    } else if (AheadOf<uint16_t>(first_seq_, seq)) {
      if (cleared_ || uint16_t(first_seq_ - seq) >= buf_.size() / 4) {
        return {};
      }
      first_seq_ = seq;
    } else if (uint16_t(seq - first_seq_) >= buf_.size() / 2) {
      ClearTo(uint16_t(seq - buf_.size() / 4));
    }
    size_t idx = seq & (buf_.size() - 1);
    if (buf_[idx].used && buf_[idx].seq == seq) {
      return {};
    }
    if (buf_[idx].used && buf_.size() < max_size_) {
      std::vector<Slot> next(std::min(max_size_, buf_.size() * 2));
      for (auto& s : buf_) {
        if (s.used) {
          next[s.seq & (next.size() - 1)] = std::move(s);
        }
      }
      buf_ = std::move(next);
      idx = seq & (buf_.size() - 1);
    }
    if (buf_[idx].used) {
      Clear();
      first_seq_ = seq;
      has_first_ = true;
    }
    const size_t mask = buf_.size() - 1;
    const auto& dep = packet.dependency_descriptor();
    std::swap(buf_[idx].u, scratch_);
    Slot& slot = buf_[idx];
    slot = {true, false, packet.marker(), seq, ts, rx_t, packet.playout_delay(), dep,
            std::move(slot.u)};
    const uint16_t pseq = uint16_t(seq - 1), nseq = uint16_t(seq + 1);
    const Slot& prev = buf_[pseq & mask];
    const bool mid_fu = slot.u.is_fu && !slot.u.is_fu_start;
    slot.u.is_first_in_frame =
        !mid_fu && (dep ? dep->is_first_in_frame
                        : (slot.u.is_first_in_frame &&
                           !(prev.used && prev.seq == pseq && prev.ts == ts && !prev.is_last)));
    slot.u.is_keyframe = dep ? dep->is_keyframe : slot.u.is_keyframe;
    Slot& next = buf_[nseq & mask];
    if (!packet.marker() && next.used && next.seq == nseq && next.ts == ts && !next.dep) {
      next.u.is_first_in_frame = false;
    }
    return FindFrames(seq);
  }
  void ClearTo(uint16_t seq_num) {
    if (!has_first_) {
      return;
    }
    cleared_ = true;
    const size_t mask = buf_.size() - 1;
    for (; AheadOrAt<uint16_t>(seq_num, first_seq_); ++first_seq_) {
      Slot& s = buf_[first_seq_ & mask];
      if (s.used && s.seq == first_seq_) {
        ResetSlot(&s);
      }
    }
    for (size_t k = 0; k < buf_.size(); ++k) {
      const uint16_t cs = uint16_t(first_seq_ + k);
      Slot& s = buf_[cs & mask];
      if (!s.used || s.seq != cs || s.u.is_first_in_frame || !s.continuous) {
        break;
      }
      s.continuous = false;
    }
  }
  void Clear() {
    for (auto& s : buf_) {
      ResetSlot(&s);
    }
    has_first_ = cleared_ = false;
    last_end_.reset();
    recent_.clear();
  }

 private:
  struct Slot {
    bool used = false, continuous = false, is_last = false;
    uint16_t seq = 0;
    uint32_t ts = 0;
    Timestamp rx = Timestamp::MinusInfinity();
    std::optional<PlayoutDelayLimits> delay;
    std::optional<CompactDependencyExtension> dep;
    DepacketizedUnit u;
  };
  struct Span {
    uint16_t s0 = 0, s1 = 0;
    uint32_t ts = 0;
  };
  static size_t Pow2(size_t n) {
    return n <= 16 ? 16 : std::min<size_t>(32768, size_t{1} << (64 - __builtin_clzll(n - 1)));
  }
  static void ResetSlot(Slot* s) {
    s->used = s->continuous = false;
    s->u.annexb_bytes.clear();
  }
  static bool Compatible(const Slot& p, const Slot& c) {
    return p.ts == c.ts && !p.is_last &&
           ((p.u.is_fu && !p.u.is_fu_end)
                ? (c.u.is_fu && !c.u.is_fu_start && c.u.nalu_type == p.u.nalu_type)
                : !(c.u.is_fu && !c.u.is_fu_start));
  }
  std::vector<AssembledRtpFrame> FindFrames(uint16_t seq_num) {
    std::vector<AssembledRtpFrame> found;
    const size_t mask = buf_.size() - 1;
    auto can_adv = [&](uint16_t s) {
      const uint16_t ps = uint16_t(s - 1);
      const Slot &cur = buf_[s & mask], &prev = buf_[ps & mask];
      return cur.used && cur.seq == s &&
             (cur.u.is_first_in_frame
                  ? !(cur.u.is_fu && !cur.u.is_fu_start)
                  : (prev.used && prev.seq == ps && prev.continuous && Compatible(prev, cur)));
    };
    for (size_t i = 0; i < buf_.size() && can_adv(seq_num); ++i, ++seq_num) {
      Slot& tail = buf_[seq_num & mask];
      tail.continuous = true;
      if (!tail.is_last) {
        continue;
      }
      if (tail.u.is_fu && !tail.u.is_fu_end) {
        tail.continuous = false;
        break;
      }
      const uint32_t frame_ts = tail.ts;
      uint16_t s0 = seq_num;
      Timestamp max_rx = tail.rx;
      uint8_t flags = 0;
      bool valid = false;
      size_t total_b = 0;
      for (size_t steps = 0; steps < buf_.size(); ++steps, --s0) {
        const Slot& s = buf_[s0 & mask];
        if (!s.used || s.seq != s0 || s.ts != frame_ts ||
            (s0 != seq_num && !Compatible(s, buf_[uint16_t(s0 + 1) & mask]))) {
          break;
        }
        total_b += s.u.annexb_bytes.size();
        max_rx = std::max(max_rx, s.rx);
        flags |= uint8_t((s.u.is_keyframe ? 1 : 0) | (s.u.has_sps ? 2 : 0) | (s.u.has_pps ? 4 : 0) |
                         (s.u.has_vps ? 8 : 0));
        if (s.u.is_first_in_frame) {
          valid = !(s.u.is_fu && !s.u.is_fu_start);
          break;
        }
      }
      const uint8_t req_ps = (codec_ == VideoCodec::kH264) ? 6 : 14;
      if (valid && !buf_[s0 & mask].dep && (flags & 1) != 0 && (flags & req_ps) != req_ps) {
        const uint16_t pseq = uint16_t(s0 - 1);
        const Slot& prev = buf_[pseq & mask];
        valid = (last_end_ && pseq == *last_end_) ||
                (prev.used && prev.seq == pseq && (prev.is_last || prev.ts != frame_ts)) ||
                (!last_end_ && !cleared_) || !AheadOrAt<uint16_t>(pseq, first_seq_);
      }
      if (!valid) {
        tail.continuous = false;
        break;
      }
      AssembledRtpFrame f{s0, seq_num, frame_ts, max_rx, Timestamp::MinusInfinity(), codec_,
                          (flags & 1) != 0, {}, {}, {}, {}};
      f.annexb_bitstream.reserve(total_b);
      for (uint16_t sn = s0; AheadOrAt<uint16_t>(seq_num, sn); ++sn) {
        Slot& s = buf_[sn & mask];
        f.playout_delay = f.playout_delay ? f.playout_delay : s.delay;
        f.dependency_ext = f.dependency_ext ? f.dependency_ext : s.dep;
        f.annexb_bitstream.insert(f.annexb_bitstream.end(), s.u.annexb_bytes.begin(),
                                  s.u.annexb_bytes.end());
        ResetSlot(&s);
      }
      first_seq_ = (s0 == first_seq_) ? uint16_t(seq_num + 1) : first_seq_;
      last_end_ = seq_num;
      recent_.push_back({s0, seq_num, frame_ts});
      while (recent_.size() > 128 ||
             (!recent_.empty() && uint16_t(seq_num - recent_.front().s1) >= 0x2000u)) {
        recent_.pop_front();
      }
      found.push_back(std::move(f));
    }
    return found;
  }
  const VideoCodec codec_;
  const size_t max_size_;
  std::vector<Slot> buf_;
  DepacketizedUnit scratch_;
  bool has_first_ = false, cleared_ = false;
  uint16_t first_seq_ = 0;
  std::optional<uint16_t> last_end_;
  std::deque<Span> recent_;
};
class NackModule2 {
 public:
  static constexpr size_t kMaxNackPackets = 512;
  static constexpr int kMaxNackRetries = 10;
  NackModule2() { nacks_.reserve(kMaxNackPackets); }
  void UpdateRtt(TimeDelta r) {
    rtt_ = r > TimeDelta::Zero() ? std::clamp(r, TimeDelta::Millis(20), TimeDelta::Millis(1000))
                                 : rtt_;
  }
  std::vector<uint16_t> OnReceivedPacket(uint16_t seq, bool is_kf, bool is_rec, Timestamp now,
                                         bool* out_kf_req) {
    bool dummy = false, &kf_req = *(out_kf_req ? out_kf_req : &dummy);
    kf_req = false;
    if (init_ && AheadOrAt<uint16_t>(newest_seq_, seq)) {
      const int64_t uw = (seq == newest_seq_ || nacks_.empty()) ? -1 : unwrap_.PeekUnwrap(seq);
      auto it = std::lower_bound(nacks_.begin(), nacks_.end(), uw,
                                 [](const auto& kv, int64_t s) { return kv.first < s; });
      if (uw >= 0 && it != nacks_.end() && it->first == uw) {
        if (!is_rec && it->second.retries == 0) {
          if (hist_cnt_ >= 200) {
            hist_cnt_ = 0;
            for (int& v : hist_) {
              hist_cnt_ += static_cast<size_t>(v = (v * 3) / 4);
            }
          }
          ++hist_[std::min<size_t>(uint16_t(newest_seq_ - seq), 63)];
          ++hist_cnt_;
        }
        nacks_.erase(it);
      }
      return {};
    }
    const int64_t uw = unwrap_.Unwrap(seq);
    auto set_head = [&] {
      init_ = true;
      newest_seq_ = seq;
      newest_uw_ = uw;
    };
    if (is_kf && (kf_list_.push_back(uw), kf_list_.size() > 64)) {
      kf_list_.pop_front();
    }
    if (!init_ || (uw == newest_uw_ + 1 && nacks_.empty())) {
      set_head();
      return {};
    }
    const int64_t span = uw - newest_uw_ - 1;
    if (span > 0 && size_t(span) + nacks_.size() > kMaxNackPackets) {
      while (!kf_list_.empty() && size_t(span) + nacks_.size() > kMaxNackPackets) {
        ClearToUw(kf_list_.front());
        kf_list_.pop_front();
      }
      if (size_t(span) + nacks_.size() > kMaxNackPackets) {
        RTC_LOG(kWarning) << "NackModule2 sequence jump/overflow (missing_span=" << span
                          << ", pending=" << nacks_.size() << "), requesting IDR";
        nacks_.clear();
        set_head();
        kf_req = true;
        return {};
      }
    }
    uint16_t wait = 0;
    for (size_t i = 0, acc = 0; hist_cnt_ >= 10 && i < 64; ++i) {
      if ((acc += static_cast<size_t>(hist_[i])) * 2 >= hist_cnt_) {
        wait = static_cast<uint16_t>(i);
        break;
      }
    }
    for (int64_t m = newest_uw_ + 1; m < uw; ++m) {
      const uint16_t ms = uint16_t(m & 0xFFFF);
      nacks_.emplace_back(m, Info{ms, uint16_t(ms + wait + 1), now, Timestamp::MinusInfinity(), 0});
    }
    set_head();
    std::vector<uint16_t> imm;
    for (auto& kv : nacks_) {
      if (kv.second.sent.IsMinusInfinity() && AheadOrAt<uint16_t>(newest_seq_, kv.second.send_at)) {
        kv.second.sent = now;
        kv.second.retries = 1;
        imm.push_back(kv.second.seq);
      }
    }
    return imm;
  }
  std::vector<uint16_t> ProcessNacks(Timestamp now, bool* out_kf_req) {
    bool dummy = false, &kf_req = *(out_kf_req ? out_kf_req : &dummy);
    kf_req = false;
    std::vector<uint16_t> batch;
    auto drop = [&](auto& kv) {
      if (kv.second.retries >= kMaxNackRetries) {
        return kf_req = true;
      }
      if (kv.second.sent.IsMinusInfinity() || (now - kv.second.sent) >= rtt_) {
        kv.second.sent = now;
        ++kv.second.retries;
        batch.push_back(kv.second.seq);
      }
      return false;
    };
    nacks_.erase(std::remove_if(nacks_.begin(), nacks_.end(), drop), nacks_.end());
    return batch;
  }
  void ClearUpTo(uint16_t seq_num) {
    if (init_) {
      ClearToUw(unwrap_.PeekUnwrap(seq_num));
    }
  }
  size_t PendingNackCount() const { return nacks_.size(); }

 private:
  struct Info {
    uint16_t seq = 0, send_at = 0;
    Timestamp created = Timestamp::MinusInfinity(), sent = Timestamp::MinusInfinity();
    int retries = 0;
  };
  void ClearToUw(int64_t t) {
    auto it = std::lower_bound(nacks_.begin(), nacks_.end(), t,
                               [](const auto& kv, int64_t s) { return kv.first < s; });
    nacks_.erase(nacks_.begin(), it);
  }
  bool init_ = false;
  uint16_t newest_seq_ = 0;
  int64_t newest_uw_ = 0;
  size_t hist_cnt_ = 0;
  RtpSeqUnwrapper unwrap_;
  TimeDelta rtt_ = TimeDelta::Millis(60);
  std::vector<std::pair<int64_t, Info>> nacks_;
  std::deque<int64_t> kf_list_;
  std::array<int, 64> hist_{};
};
class RtpFrameReferenceFinder {
 public:
  std::vector<AssembledRtpFrame> ManageFrame(AssembledRtpFrame frame) {
    std::vector<AssembledRtpFrame> ready;
    const Decision dec = ResolveFrame(&frame);
    if (dec == Decision::kStash && (stash_.push_back(std::move(frame)), stash_.size() > 64)) {
      stash_.pop_front();
    }
    for (bool prog = (dec == Decision::kHandOff && (ready.push_back(std::move(frame)), true));
         prog && !stash_.empty();) {
      prog = false;
      for (auto it = stash_.begin(); it != stash_.end();) {
        const Decision d = ResolveFrame(&(*it));
        if (d == Decision::kHandOff) {
          ready.push_back(std::move(*it));
          prog = true;
        }
        it = (d == Decision::kStash) ? std::next(it) : stash_.erase(it);
      }
    }
    return ready;
  }
  bool HasStalledFrames(Timestamp now, TimeDelta max_wait) const {
    return std::any_of(stash_.begin(), stash_.end(), [&](const auto& f) {
      return f.received_time.IsFinite() && (now - f.received_time) >= max_wait;
    });
  }
  void ClearTo(uint16_t) { stash_.clear(); }

 private:
  enum class Decision { kStash, kHandOff, kDrop };
  Decision ResolveFrame(AssembledRtpFrame* f) {
    if (f->dependency_ext) {
      const auto& ext = *f->dependency_ext;
      const bool is_kf = ext.is_keyframe || f->is_keyframe;
      const uint8_t nr = is_kf ? 0 : std::min<uint8_t>(ext.num_fdiffs, 4);
      const int64_t pfid = unwrap_.PeekUnwrap(ext.frame_number) + (int64_t{1} << 16);
      if ((!is_kf && ext.num_fdiffs > 4) || pfid < 0 ||
          std::any_of(ext.fdiffs, ext.fdiffs + nr,
                      [pfid](uint8_t d) { return d == 0 || pfid < d; })) {
        return Decision::kDrop;
      }
      if (!is_kf && !last_kf_) {
        return Decision::kStash;
      }
      const int64_t min_id = first_kf_.value_or(0);
      if (std::find(dd_ids_.begin(), dd_ids_.end(), pfid) != dd_ids_.end() ||
          (first_kf_ && std::any_of(ext.fdiffs, ext.fdiffs + nr,
                                    [pfid, min_id](uint8_t d) { return pfid - d < min_id; }))) {
        return Decision::kDrop;
      }
      const int64_t fid = unwrap_.Unwrap(ext.frame_number) + (int64_t{1} << 16);
      f->dep = {fid,   ext.frame_number, ext.spatial_id, ext.temporal_id,
                is_kf, ext.discardable,  nr,             {}};
      for (uint8_t i = 0; i < nr; ++i) {
        f->dep.references[i] = fid - ext.fdiffs[i];
      }
      if (is_kf) {
        first_kf_ = std::min(first_kf_.value_or(fid), fid);
        last_kf_ = std::max(last_kf_.value_or(fid), fid);
      }
      dd_ids_.push_back(fid);
      if (dd_ids_.size() > 128) {
        dd_ids_.pop_front();
      }
      return Decision::kHandOff;
    }
    if (!f->is_keyframe && (!last_kf_ || !last_seq_end_)) {
      return Decision::kStash;
    }
    if (f->is_keyframe || f->first_seq_num == uint16_t(last_seq_end_.value_or(0) + 1)) {
      if (f->is_keyframe && last_seq_end_ && AheadOrAt<uint16_t>(*last_seq_end_, f->last_seq_num)) {
        return Decision::kDrop;
      }
      const int64_t fid = ++syn_id_;
      f->dep = {fid, 0, 0, 0, f->is_keyframe, false, uint8_t(f->is_keyframe ? 0 : 1),
                {f->is_keyframe ? 0 : *last_tl0_}};
      last_kf_ = f->is_keyframe ? std::optional(fid) : last_kf_;
      last_tl0_ = fid;
      last_seq_end_ = f->last_seq_num;
      return Decision::kHandOff;
    }
    return (AheadOrAt<uint16_t>(*last_seq_end_, f->last_seq_num) ||
            AheadOrAt<uint16_t>(*last_seq_end_, f->first_seq_num))
               ? Decision::kDrop
               : Decision::kStash;
  }
  RtpSeqUnwrapper unwrap_;
  int64_t syn_id_ = 0;
  std::optional<int64_t> first_kf_, last_kf_, last_tl0_;
  std::optional<uint16_t> last_seq_end_;
  std::deque<int64_t> dd_ids_;
  std::deque<AssembledRtpFrame> stash_;
};
class DecodedFramesHistory {
 public:
  explicit DecodedFramesHistory(size_t w = 1024) : win_(std::min<size_t>(w, 1024)) {}
  void InsertDecoded(int64_t fid, uint32_t) {
    if (fid < 0 || win_ == 0) {
      return;
    }
    const bool wipe = !last_id_ || size_t(std::abs(fid - *last_id_)) >= win_;
    if (wipe) {
      bits_.fill(0);
    }
    for (int64_t id = wipe ? fid : (*last_id_ + 1); id < fid; ++id) {
      const size_t q = static_cast<size_t>(id % static_cast<int64_t>(win_));
      bits_[q >> 6] &= ~(uint64_t{1} << (q & 63));
    }
    const size_t p = static_cast<size_t>(fid % static_cast<int64_t>(win_));
    bits_[p >> 6] |= (uint64_t{1} << (p & 63));
    last_id_ = (wipe || fid > *last_id_) ? fid : *last_id_;
  }
  bool WasDecoded(int64_t fid) const {
    const size_t p = (fid >= 0 && win_ > 0) ? size_t(fid % int64_t(win_)) : 0;
    return fid >= 0 && win_ > 0 && last_id_ && fid <= *last_id_ &&
           size_t(*last_id_ - fid) < win_ && (bits_[p >> 6] & (uint64_t{1} << (p & 63))) != 0;
  }
  void Clear() { *this = DecodedFramesHistory(win_); }

 private:
  size_t win_;
  std::array<uint64_t, 16> bits_{};
  std::optional<int64_t> last_id_;
};
class VCMJitterEstimator {
 public:
  VCMJitterEstimator() = default;
  void Reset() { *this = {}; }
  void UpdateEstimate(TimeDelta delay_d, DataSize size_d, DataSize cur_sz, bool inc = false) {
    if (inc) {
      return;
    }
    const double fs = double(cur_sz.bytes()), ds = double(size_d.bytes());
    avg_fs_ = 0.96 * avg_fs_ + 0.04 * fs;
    const double dev = fs - avg_fs_;
    var_fs_ = std::max(0.96 * var_fs_ + 0.04 * dev * dev, 1.0);
    max_fs_ = std::max(0.999 * max_fs_, fs);
    cov_[0][0] += 2.5e-10;
    cov_[1][1] += 1e-10;
    const double res = delay_d.ms_double() - (theta_[0] * ds + theta_[1]);
    const double mh0 = cov_[0][0] * ds + cov_[0][1], mh1 = cov_[1][0] * ds + cov_[1][1];
    const double den = ds * mh0 + mh1 + std::max(300.0, var_n_);
    if (den > 1e-9) {
      const double k0 = mh0 / den, k1 = mh1 / den;
      theta_[0] = std::max(theta_[0] + k0 * res, 1e-7);
      theta_[1] += k1 * res;
      const double p00 = (1.0 - k0 * ds) * cov_[0][0] - k0 * cov_[1][0];
      const double p01 = (1.0 - k0 * ds) * cov_[0][1] - k0 * cov_[1][1];
      cov_[1][0] = -k1 * ds * cov_[0][0] + (1.0 - k1) * cov_[1][0];
      cov_[1][1] = -k1 * ds * cov_[0][1] + (1.0 - k1) * cov_[1][1];
      cov_[0][0] = p00;
      cov_[0][1] = p01;
    }
    const double a = (startup_++ < 30) ? 0.90 : 0.995;
    if (std::fabs(dev) < 2.0 * std::sqrt(var_fs_)) {
      avg_n_ = a * avg_n_ + (1.0 - a) * res;
      var_n_ = std::max(1.0, a * var_n_ + (1.0 - a) * (res - avg_n_) * (res - avg_n_));
    }
    if (++clean_ >= 30 && nacks_ > 0) {
      --nacks_;
      clean_ = 0;
    }
  }
  void FrameNacked() {
    nacks_ = std::min(nacks_ + 1, 5);
    clean_ = 0;
  }
  int nack_count() const { return nacks_; }
  TimeDelta GetJitterEstimate(double rtt_mult, TimeDelta rtt) const {
    const double ms = theta_[0] * std::max(0.0, max_fs_ - avg_fs_) + 2.33 * std::sqrt(var_n_) +
                      (nacks_ >= 3 ? rtt.ms_double() * rtt_mult : 0.0);
    return TimeDelta::Micros(static_cast<int64_t>(std::clamp(ms, 5.0, 2000.0) * 1000.0));
  }

 private:
  double theta_[2]{1.0 / 64000.0, 0.0}, cov_[2][2]{{1e-4, 0.0}, {0.0, 1e2}};
  double avg_fs_ = 500.0, var_fs_ = 100.0, max_fs_ = 500.0, avg_n_ = 0.0, var_n_ = 4.0;
  uint32_t startup_ = 0, clean_ = 0;
  int nacks_ = 0;
};
class VCMTiming {
 public:
  explicit VCMTiming(Timestamp start_time, bool zero_delay = false)
      : extrap_(start_time),
        zero_delay_(zero_delay),
        max_delay_(zero_delay ? TimeDelta::Zero() : TimeDelta::Millis(1000)) {}
  void Reset(Timestamp now) { extrap_.Reset(now); }
  void SetJitterDelay(TimeDelta d) { jitter_delay_ = std::max(TimeDelta::Zero(), d); }
  void SetPlayoutDelay(PlayoutDelayLimits lim) {
    min_delay_ = TimeDelta::Millis(lim.min_ms);
    max_delay_ = std::max(min_delay_, TimeDelta::Millis(lim.max_ms));
    zero_delay_ = (lim.min_ms == 0 && lim.max_ms == 0);
  }
  void StopDecodeTimer(TimeDelta decode_time) {
    samples_us_.push_back(std::clamp<int64_t>(decode_time.us(), 200, 50'000));
    if (samples_us_.size() > 30) {
      samples_us_.pop_front();
    }
    int64_t sorted[30];
    const size_t n = samples_us_.size();
    std::copy(samples_us_.begin(), samples_us_.end(), sorted);
    std::sort(sorted, sorted + n);
    est_decode_ = TimeDelta::Micros(sorted[std::min(n - 1, (n * 95 - 1) / 100)]);
  }
  void IncomingTimestamp(uint32_t rtp_ts, Timestamp now) { extrap_.Update(now, rtp_ts); }
  Timestamp RenderTime(uint32_t frame_ts, Timestamp now) const {
    const auto est = IsZeroPlayoutDelay() ? std::nullopt : extrap_.ExtrapolateLocalTime(frame_ts);
    return est ? (*est + TargetVideoDelay()) : now;
  }
  TimeDelta MaxWaitingTime(Timestamp rt, Timestamp now) const {
    return IsZeroPlayoutDelay() ? TimeDelta::Zero() : (rt - now - est_decode_);
  }
  TimeDelta TargetVideoDelay() const {
    const TimeDelta hi = std::max(min_delay_, max_delay_);
    return IsZeroPlayoutDelay() ? TimeDelta::Zero()
                                : std::clamp(jitter_delay_ + est_decode_, min_delay_, hi);
  }
  TimeDelta EstimatedDecodeTime() const { return est_decode_; }
  bool IsZeroPlayoutDelay() const { return zero_delay_ || max_delay_.IsZero(); }

 private:
  TimestampExtrapolator extrap_;
  bool zero_delay_ = false;
  TimeDelta jitter_delay_ = TimeDelta::Millis(20), min_delay_ = TimeDelta::Zero();
  TimeDelta max_delay_ = TimeDelta::Millis(1000), est_decode_ = TimeDelta::Millis(5);
  std::deque<int64_t> samples_us_;
};
class FrameBuffer3 {
 public:
  explicit FrameBuffer3(size_t max_sz = 256) : max_size_(max_sz) { frames_.reserve(64); }
  void InsertFrame(AssembledRtpFrame frame) {
    const int64_t fid = frame.dep.frame_id;
    if (fid < 0 || hist_.WasDecoded(fid)) {
      return;
    }
    if (last_id_ && fid <= *last_id_) {
      if (frame.dep.is_keyframe && (*last_id_ - fid) >= 1024) {
        Clear();
      } else if (frame.dep.discardable || frame.dep.temporal_id == 0 || (*last_id_ - fid) > 8) {
        return;
      }
    }
    auto it = std::lower_bound(frames_.begin(), frames_.end(), fid,
                               [](const auto& a, int64_t id) { return a.dep.frame_id < id; });
    if (it != frames_.end() && it->dep.frame_id == fid) {
      *it = std::move(frame);
    } else {
      frames_.insert(it, std::move(frame));
    }
    if (frames_.size() > max_size_) {
      frames_.erase(frames_.begin(), frames_.begin() + ptrdiff_t(frames_.size() - max_size_));
    }
  }
  std::optional<AssembledRtpFrame> ExtractNextDecodableFrame() {
    const int i = FindDecodable();
    return i >= 0 ? std::optional(CommitFrame(static_cast<size_t>(i))) : std::nullopt;
  }
  std::optional<AssembledRtpFrame> FastForwardToLatestKeyframe() {
    auto it = std::find_if(frames_.rbegin(), frames_.rend(),
                           [](const auto& f) { return f.dep.is_keyframe; });
    return it != frames_.rend() ? std::optional(CommitFrame(size_t(&(*it) - frames_.data())))
                                : std::nullopt;
  }
  std::optional<uint32_t> NextDecodableRtpTimestamp() const {
    const int i = FindDecodable();
    return i >= 0 ? std::optional(frames_[static_cast<size_t>(i)].rtp_timestamp) : std::nullopt;
  }
  bool HasContinuousKeyframe() const {
    return std::any_of(frames_.begin(), frames_.end(), [](auto& f) { return f.dep.is_keyframe; });
  }
  bool IsCorruptedOrStalled(Timestamp now, TimeDelta max_wait) const {
    return !frames_.empty() && FindDecodable() < 0 && frames_.front().received_time.IsFinite() &&
           (now - frames_.front().received_time) >= max_wait;
  }
  size_t Size() const { return frames_.size(); }
  void Clear() {
    frames_.clear();
    hist_.Clear();
    last_id_.reset();
  }

 private:
  int FindDecodable() const {
    auto it = std::find_if(frames_.begin(), frames_.end(), [this](const auto& f) {
      return f.dep.is_keyframe ||
             std::all_of(f.dep.references.data(), f.dep.references.data() + f.dep.num_references,
                         [this](int64_t r) { return hist_.WasDecoded(r); });
    });
    return it == frames_.end() ? -1 : static_cast<int>(it - frames_.begin());
  }
  AssembledRtpFrame CommitFrame(size_t idx) {
    AssembledRtpFrame out = std::move(frames_[idx]);
    const int64_t id = out.dep.frame_id;
    frames_.erase(frames_.begin(), frames_.begin() + static_cast<ptrdiff_t>(idx + 1));
    last_id_ = std::max(last_id_.value_or(id), id);
    hist_.InsertDecoded(id, out.rtp_timestamp);
    return out;
  }
  size_t max_size_;
  std::vector<AssembledRtpFrame> frames_;
  DecodedFramesHistory hist_;
  std::optional<int64_t> last_id_;
};
struct SimulcastAllocatorConfig {
  bool enable_simulcast = true;
  uint32_t min_total_bps = 150'000, low_min_bps = 120'000, low_max_bps = 450'000;
  uint32_t high_min_bps = 400'000, high_hysteresis_bps = 80'000, max_total_bps = 6'000'000;
};
class SimulcastRateAllocator {
 public:
  explicit SimulcastRateAllocator(const SimulcastAllocatorConfig& cfg) : cfg_(cfg) {}
  VideoBitrateAllocation Allocate(DataRate target, double overhead) {
    VideoBitrateAllocation alloc{};
    overhead = std::clamp(overhead, 0.0, 1.0);
    const int64_t lo_t = cfg_.min_total_bps, hi_t = std::max<int64_t>(lo_t, cfg_.max_total_bps);
    const double raw = target.IsFinite() ? double(target.bps()) : double(hi_t) * (1.0 + overhead);
    const uint32_t b = uint32_t(std::clamp<int64_t>(int64_t(raw / (1.0 + overhead)), lo_t, hi_t));
    if (!cfg_.enable_simulcast) {
      alloc.layers[1] = {true, b, b < 350'000 ? 15u : 30u};
      return alloc;
    }
    const uint32_t l_lo = cfg_.low_min_bps, l_hi = std::max(l_lo, cfg_.low_max_bps);
    const uint64_t en =
        uint64_t{l_hi} + cfg_.high_min_bps + (hi_on_ ? 0ULL : cfg_.high_hysteresis_bps);
    hi_on_ = hi_on_ ? (b >= uint64_t{l_lo} + std::max<uint32_t>(1, cfg_.high_min_bps)) : (b >= en);
    const uint32_t low = hi_on_ ? std::min(b, std::clamp(b / 5, l_lo, l_hi)) : std::min(b, l_hi);
    const uint32_t hi = (hi_on_ && b > low) ? (b - low) : 0;
    alloc.layers[0] = {true, low, hi_on_ ? 20u : (b < 200'000 ? 15u : 25u)};
    if (hi_on_) {
      alloc.layers[1] = {hi > 0, hi, hi < 700'000 ? 20u : 30u};
    }
    return alloc;
  }

 private:
  SimulcastAllocatorConfig cfg_;
  bool hi_on_ = false;
};
}  // namespace rtc

#endif  // SRC_MODULES_VIDEO_CODING_VIDEO_CODING_MODULE_H_
