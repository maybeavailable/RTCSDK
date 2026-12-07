#ifndef SRC_MODULES_RTP_RTCP_RTP_VIDEO_PACKETIZER_H_
#define SRC_MODULES_RTP_RTCP_RTP_VIDEO_PACKETIZER_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

#include "api/array_view.h"
#include "api/video_types.h"

namespace rtc {
std::vector<ArrayView<const uint8_t>> ParseAnnexBNalus(ArrayView<const uint8_t> bitstream);
struct PacketizedPayload {
  std::vector<uint8_t> bytes;
  bool is_first_in_frame = false, is_last_in_frame = false;
};
struct DepacketizedUnit {
  std::vector<uint8_t> annexb_bytes;
  bool is_first_in_frame = false, is_keyframe = false;
  bool is_fu = false, is_fu_start = false, is_fu_end = false;
  uint8_t nalu_type = 0;
  bool has_sps = false, has_pps = false, has_vps = false;
};
bool DepacketizeToSlot(VideoCodec codec, ArrayView<const uint8_t> payload, DepacketizedUnit* out);
std::vector<PacketizedPayload> PacketizeAnnexBCached(
    bool h265, ArrayView<const uint8_t> bs, size_t max_len, std::vector<uint8_t>* vps,
    std::vector<uint8_t>* sps, std::vector<uint8_t>* pps, bool* out_kf);

template <bool kH265>
class AnnexBPacketizer {
 public:
  explicit AnnexBPacketizer(size_t max_len = 1160) : max_len_(max_len < 256 ? 256 : max_len) {}
  std::vector<PacketizedPayload> PacketizeAnnexB(ArrayView<const uint8_t> bs,
                                                 bool* out_kf = nullptr) {
    return PacketizeAnnexBCached(kH265, bs, max_len_, kH265 ? &vps_ : nullptr, &sps_, &pps_,
                                 out_kf);
  }

 private:
  size_t max_len_;
  std::vector<uint8_t> vps_, sps_, pps_;
};
template <VideoCodec kCodec>
class AnnexBDepacketizer {
 public:
  static std::optional<DepacketizedUnit> ParsePayload(ArrayView<const uint8_t> payload) {
    DepacketizedUnit out;
    return DepacketizeToSlot(kCodec, payload, &out) ? std::optional(std::move(out)) : std::nullopt;
  }
};
using H264Packetizer = AnnexBPacketizer<false>;
using H265Packetizer = AnnexBPacketizer<true>;
using H264Depacketizer = AnnexBDepacketizer<VideoCodec::kH264>;
using H265Depacketizer = AnnexBDepacketizer<VideoCodec::kH265>;
}  // namespace rtc

#endif  // SRC_MODULES_RTP_RTCP_RTP_VIDEO_PACKETIZER_H_
