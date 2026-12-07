#ifndef SRC_MODULES_RTP_RTCP_FLEXFEC_CODEC_H_
#define SRC_MODULES_RTP_RTCP_FLEXFEC_CODEC_H_

#include <algorithm>
#include <climits>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "api/units.h"
#include "modules/rtp_rtcp/rtp_packet.h"
#include "rtc_base/seq_num_unwrapper.h"

namespace rtc {
struct FecProtectionParams {
  uint8_t fec_rate = 0;
  int max_fec_frames = 1;
  bool use_burst_interleaving = false, use_fixed_matrix_f1 = false;
};
class FecControllerDefault {
 public:
  void UpdateNetworkMetrics(DataRate bitrate, TimeDelta rtt, double loss) {
    loss = std::clamp(loss, 0.0, 0.5);
    if ((bitrate < DataRate::KilobitsPerSec(110) && loss < 0.12) ||
        (loss < 0.02 && rtt < TimeDelta::Millis(70))) {
      kf_ = {64, 1, false, false};
      delta_ = {0, 1, false, false};
      return;
    }
    const double d = std::clamp(loss * (rtt >= TimeDelta::Millis(80) ? 1.89 : 1.4), 0.05, 0.40);
    delta_ = {uint8_t(std::lround(d * 255.0)), 1, loss >= 0.08, false};
    kf_ = {uint8_t(std::lround(std::clamp(d * 1.35 + 0.08, 0.12, 0.50) * 255.0)), 1, loss >= 0.08,
           false};
  }
  FecProtectionParams keyframe_params() const { return kf_; }
  FecProtectionParams delta_params() const { return delta_; }

 private:
  FecProtectionParams kf_{}, delta_{};
};
class FlexfecSender {
 public:
  FlexfecSender(uint8_t flexfec_payload_type, uint32_t flexfec_ssrc, uint32_t protected_media_ssrc,
                std::string mid = "", uint32_t repair_window_us = 10'000'000);
  void SetProtectionParameters(const FecProtectionParams& params) {
    if ((params_ = params).fec_rate == 0) {
      pending_.clear();
      budget_ = 0;
    }
  }
  void set_repair_window_us(uint32_t w) { win_us_ = w > 0 ? w : 10'000'000; }
  void set_use_flexfec_03(bool enable) { ver03_ = enable; }
  bool use_flexfec_03() const { return ver03_; }
  void AddRtpPacketAndGenerateFec(const RtpPacket& media_packet);
  std::optional<RtpPacket> BuildFlexibleMaskParityPacket(const std::vector<const RtpPacket*>& grp);
  std::optional<RtpPacket> BuildFixedMatrixParityPacket(
      const std::vector<const RtpPacket*>& group, uint16_t sn_base, uint8_t cols, uint8_t rows);
  std::optional<RtpPacket> BuildRetransmissionPacket(const RtpPacket& media_packet) {
    std::vector<uint8_t> w =
        media_packet.ssrc() == media_ssrc_ ? media_packet.WireBytes() : std::vector<uint8_t>{};
    if (w.size() < RtpPacket::kFixedHeaderSize) {
      return std::nullopt;
    }
    w[0] = static_cast<uint8_t>(0x80u | (w[0] & 0x3Fu));
    return MakeFec(media_packet.timestamp(), false, std::move(w));
  }
  std::vector<RtpPacket> GetFecPackets() { return std::exchange(ready_, {}); }
  uint32_t ssrc() const { return ssrc_; }
  uint8_t payload_type() const { return pt_; }

 private:
  RtpPacket MakeFec(uint32_t rtp_ts, bool csrc, std::vector<uint8_t> payload) {
    RtpPacket pkt;
    pkt.set_payload_type(pt_);
    pkt.set_ssrc(ssrc_);
    if (csrc) {
      pkt.set_csrcs({media_ssrc_});
    }
    pkt.set_sequence_number(seq_++);
    pkt.set_timestamp(rtp_ts);
    pkt.SetMid(mid_);
    *pkt.mutable_payload() = std::move(payload);
    return pkt;
  }
  const uint8_t pt_;
  const uint32_t ssrc_, media_ssrc_;
  const std::string mid_;
  uint32_t win_us_ = 10'000'000;
  uint16_t seq_ = 0;
  std::optional<uint16_t> last_seq_;
  bool ver03_ = false;
  int budget_ = 0;
  FecProtectionParams params_{};
  std::vector<RtpPacket> pending_, ready_;
};
class FlexfecReceiver {
 public:
  FlexfecReceiver(uint32_t flexfec_ssrc, uint32_t protected_media_ssrc, uint32_t win = 10'000'000)
      : fec_ssrc_(flexfec_ssrc),
        media_ssrc_(protected_media_ssrc),
        win_us_(win > 0 ? win : 10'000'000),
        ring_(512) {}
  void set_extension_map(const RtpHeaderExtensionMap& ext_map) { ext_map_ = ext_map; }
  void set_repair_window_us(uint32_t w) { win_us_ = w > 0 ? w : 10'000'000; }
  std::vector<RtpPacket> OnRtpPacket(const RtpPacket& packet);
  size_t CachedMediaCountForTest() const {
    return size_t(std::count_if(ring_.begin(), ring_.end(), [this](const MediaSlot& s) {
      return newest_ != INT64_MIN && s.uw >= newest_ - 511;
    }));
  }
  size_t PendingFecCountForTest() const { return fecs_.size(); }

 private:
  struct MediaSlot {
    int64_t uw = INT64_MIN;
    std::vector<uint8_t> wire;
  };
  struct ParityRecord {
    uint32_t outer_ts = 0, ts_rec = 0;
    uint8_t h0_rec = 0, h1_rec = 0;
    uint16_t len_rec = 0;
    std::vector<uint16_t> seqs;
    std::vector<uint8_t> repair;
  };
  enum class Status { kRecovered = 0, kDone = 1, kWait = 2 };
  const std::vector<uint8_t>* FindMedia(int64_t uw) const {
    const MediaSlot& s = ring_[static_cast<size_t>(uw) & 511];
    return (newest_ != INT64_MIN && uw >= newest_ - 511 && uw <= newest_ && s.uw == uw) ? &s.wire
                                                                                        : nullptr;
  }
  void StoreMedia(const RtpPacket& pkt) {
    const int64_t uw = unwrap_.Unwrap(pkt.sequence_number());
    if (newest_ == INT64_MIN || uw >= newest_ - 511) {
      newest_ = std::max(newest_, uw);
      ring_[static_cast<size_t>(uw) & 511] = {uw, pkt.WireBytes()};
    }
  }
  bool AcceptWire(ArrayView<const uint8_t> wire, std::vector<RtpPacket>* out) {
    RtpPacket rec;
    if (!rec.Parse(wire, ext_map_)) {
      return false;
    }
    StoreMedia(rec);
    out->push_back(std::move(rec));
    return true;
  }
  bool ParseParityPacket(const RtpPacket& packet, ParityRecord* rec) const;
  Status TryRecover(const ParityRecord& fec, std::vector<RtpPacket>* out);
  const uint32_t fec_ssrc_, media_ssrc_;
  uint32_t win_us_ = 10'000'000;
  RtpHeaderExtensionMap ext_map_{};
  SeqNumUnwrapper<uint16_t> unwrap_;
  int64_t newest_ = INT64_MIN;
  std::vector<MediaSlot> ring_;
  std::deque<ParityRecord> fecs_;
};
}  // namespace rtc

#endif  // SRC_MODULES_RTP_RTCP_FLEXFEC_CODEC_H_
