#ifndef SRC_MODULES_RTP_RTCP_RTP_PACKET_HISTORY_H_
#define SRC_MODULES_RTP_RTCP_RTP_PACKET_HISTORY_H_

#include <algorithm>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "api/units.h"
#include "modules/rtp_rtcp/byte_io.h"
#include "modules/rtp_rtcp/rtp_packet.h"
#include "rtc_base/seq_num_unwrapper.h"

namespace rtc {
class RtpPacketHistory {
 public:
  static constexpr size_t kMaxCapacity = 4096;
  explicit RtpPacketHistory(size_t n = 1024)
      : cap_(std::clamp<size_t>(n, 64, kMaxCapacity)),
        mask_((size_t{1} << (64 - __builtin_clzll(cap_ - 1))) - 1),
        ring_(mask_ + 1) {}
  void SetRtt(TimeDelta r) {
    rtt_ = r > TimeDelta::Zero() ? std::clamp(r, TimeDelta::Millis(20), TimeDelta::Seconds(2))
                                 : rtt_;
  }
  void PutRtpPacket(const RtpPacket& packet, Timestamp send_time) {
    if (packet.payload_size() == 0) {
      return;
    }
    const int64_t uw = unwrap_.Unwrap(packet.sequence_number());
    if (newest_ == INT64_MIN || uw > newest_ - static_cast<int64_t>(cap_)) {
      newest_ = std::max(newest_, uw);
      ring_[static_cast<size_t>(uw) & mask_] = {uw, packet, send_time, send_time, 0};
    }
  }
  std::optional<RtpPacket> GetPacketAndMarkAsSent(uint16_t seq, Timestamp now) {
    const int64_t uw = unwrap_.PeekUnwrap(seq);
    if (newest_ == INT64_MIN || uw > newest_ || newest_ - uw >= static_cast<int64_t>(cap_)) {
      return std::nullopt;
    }
    Slot& s = ring_[static_cast<size_t>(uw) & mask_];
    if (s.uw != uw || (now - s.t_in) > MaxAge() || s.tx_cnt >= 5 ||
        (s.tx_cnt > 0 && (now - s.t_tx) < rtt_)) {
      return std::nullopt;
    }
    s.t_tx = now;
    ++s.tx_cnt;
    return s.pkt;
  }
  std::optional<RtpPacket> GetPayloadPaddingPacket(Timestamp now) {
    for (int64_t uw = newest_; newest_ != INT64_MIN && uw > newest_ - int64_t(cap_); --uw) {
      const auto& s = ring_[static_cast<size_t>(uw) & mask_];
      if (s.uw == uw && (now - s.t_in) <= MaxAge()) {
        return s.pkt;
      }
    }
    return std::nullopt;
  }
  void Clear() {
    ring_.assign(ring_.size(), {});
    newest_ = INT64_MIN;
    unwrap_.Reset();
  }
  size_t Size() const {
    const int64_t floor = newest_ - static_cast<int64_t>(cap_);
    return newest_ == INT64_MIN
               ? 0
               : size_t(std::count_if(ring_.begin(), ring_.end(),
                                      [floor](const auto& s) { return s.uw > floor; }));
  }

 private:
  struct Slot {
    int64_t uw = INT64_MIN;
    RtpPacket pkt;
    Timestamp t_in = Timestamp::MinusInfinity(), t_tx = Timestamp::MinusInfinity();
    size_t tx_cnt = 0;
  };
  TimeDelta MaxAge() const { return std::max(rtt_ * 3, TimeDelta::Millis(1000)); }
  size_t cap_, mask_;
  TimeDelta rtt_ = TimeDelta::Millis(60);
  RtpSeqUnwrapper unwrap_;
  std::vector<Slot> ring_;
  int64_t newest_ = INT64_MIN;
};
class RtxCodec {
 public:
  static RtpPacket BuildRtxPacket(const RtpPacket& orig, uint32_t rtx_ssrc, uint8_t rtx_pt,
                                  uint16_t rtx_seq) {
    RtpPacket rtx = CloneHdr(orig, rtx_ssrc, rtx_pt, rtx_seq);
    if (orig.rid()) {
      rtx.SetRepairedRid(*orig.rid());
      rtx.ClearRid();
    }
    auto* dst = rtx.mutable_payload();
    dst->resize(2 + orig.payload_size());
    WriteBigEndian16(dst->data(), orig.sequence_number());
    std::copy_n(orig.payload().data(), orig.payload_size(), dst->data() + 2);
    return rtx;
  }
  static std::optional<RtpPacket> ParseRtxPacket(const RtpPacket& rtx, uint32_t media_ssrc,
                                                 uint8_t media_pt) {
    if (rtx.payload_size() < 2) {
      return std::nullopt;
    }
    RtpPacket media = CloneHdr(rtx, media_ssrc, media_pt, ReadBigEndian16(rtx.payload().data()));
    if (rtx.repaired_rid()) {
      media.SetRid(*rtx.repaired_rid());
      media.ClearRepairedRid();
    }
    media.SetPayload(MakeArrayView(rtx.payload().data() + 2, rtx.payload_size() - 2));
    return media;
  }

 private:
  static RtpPacket CloneHdr(const RtpPacket& src, uint32_t ssrc, uint8_t pt, uint16_t seq) {
    RtpPacket out;
    out.CopyHeaderAndExtensionsFrom(src);
    out.set_ssrc(ssrc);
    out.set_payload_type(pt);
    out.set_sequence_number(seq);
    return out;
  }
};
}  // namespace rtc

#endif  // SRC_MODULES_RTP_RTCP_RTP_PACKET_HISTORY_H_
