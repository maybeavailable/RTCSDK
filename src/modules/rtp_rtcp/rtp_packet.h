#ifndef SRC_MODULES_RTP_RTCP_RTP_PACKET_H_
#define SRC_MODULES_RTP_RTCP_RTP_PACKET_H_

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "api/array_view.h"
#include "api/units.h"
#include "api/video_types.h"
#include "modules/rtp_rtcp/byte_io.h"

namespace rtc {
namespace rtp_ext_id {
constexpr uint8_t kTransportSequenceNumber = 1, kAbsoluteSendTime = 2, kRtpMid = 3;
constexpr uint8_t kRtpStreamId = 4, kRepairedRtpStreamId = 5, kPlayoutDelay = 6;
constexpr uint8_t kDependencyDescriptor = 7;
}  // namespace rtp_ext_id
struct RtpHeaderExtensionMap {
  uint8_t transport_sequence_number_id = rtp_ext_id::kTransportSequenceNumber;
  uint8_t absolute_send_time_id = rtp_ext_id::kAbsoluteSendTime;
  uint8_t mid_id = rtp_ext_id::kRtpMid, rid_id = rtp_ext_id::kRtpStreamId;
  uint8_t repaired_rid_id = rtp_ext_id::kRepairedRtpStreamId;
  uint8_t playout_delay_id = rtp_ext_id::kPlayoutDelay;
  uint8_t dependency_descriptor_id = rtp_ext_id::kDependencyDescriptor;
  static constexpr RtpHeaderExtensionMap Empty() { return {0, 0, 0, 0, 0, 0, 0}; }
  static constexpr RtpHeaderExtensionMap BrowserDefault() { return {1, 2, 3, 0, 0, 6, 7}; }
};
struct PlayoutDelayLimits {
  uint16_t min_ms = 0, max_ms = 0;
};
struct CompactDependencyExtension {
  bool is_first_in_frame = false, is_last_in_frame = false;
  bool is_keyframe = false, discardable = false;
  uint8_t spatial_id = 0, temporal_id = 0;
  uint16_t frame_number = 0;
  uint8_t num_fdiffs = 0, fdiffs[4]{};
};
class RtpPacket {
 public:
  static constexpr size_t kFixedHeaderSize = 12, kDefaultMaxPacketSize = 1200;
  static constexpr uint16_t kOneByteExtensionProfile = 0xBEDE;
  static constexpr uint16_t kTwoByteExtensionProfileMask = 0xFFF0;
  static constexpr uint16_t kTwoByteExtensionProfile = 0x1000;
  bool Parse(ArrayView<const uint8_t> buffer) { return Parse(buffer, hdr_.ext_map); }
  bool Parse(const uint8_t* buffer, size_t size) { return Parse(MakeArrayView(buffer, size)); }
  bool Parse(ArrayView<const uint8_t> buffer, const RtpHeaderExtensionMap& ext_map_in) {
    const size_t size = buffer.size();
    const uint8_t* raw = buffer.data();
    const uint8_t cc = size >= kFixedHeaderSize ? (raw[0] & 0x0F) : 0;
    size_t off = kFixedHeaderSize + static_cast<size_t>(cc) * 4, ext_start = 0, ext_len = 0;
    if (size < kFixedHeaderSize || ((raw[0] >> 6) & 0x03) != 2 || off > size) {
      return false;
    }
    uint16_t profile = 0;
    if ((raw[0] & 0x10) != 0) {
      ext_len = (off + 4 <= size) ? static_cast<size_t>(ReadBigEndian16(raw + off + 2)) * 4 : 0;
      profile = (off + 4 <= size) ? ReadBigEndian16(raw + off) : 0;
      ext_start = off + 4;
      if (off + 4 > size || ext_start + ext_len > size ||
          !WalkExtensions(raw + ext_start, ext_len, profile, nullptr)) {
        return false;
      }
      off = ext_start + ext_len;
    }
    const size_t pad_len = ((raw[0] & 0x20) != 0 && off < size) ? raw[size - 1] : 0;
    if (((raw[0] & 0x20) != 0) && (pad_len == 0 || off + pad_len > size)) {
      return false;
    }
    const RtpHeaderExtensionMap ext_map = ext_map_in;
    auto csrcs = std::move(hdr_.csrcs);
    csrcs.resize(cc);
    for (uint8_t i = 0; i < cc; ++i) {
      csrcs[i] = ReadBigEndian32(raw + kFixedHeaderSize + static_cast<size_t>(i) * 4);
    }
    hdr_ = {ext_map, (raw[1] & 0x80) != 0, uint8_t(raw[1] & 0x7F), ReadBigEndian16(raw + 2),
            ReadBigEndian32(raw + 4), ReadBigEndian32(raw + 8), std::move(csrcs), {}, {}, {}, {},
            {}, {}, {}};
    if ((raw[0] & 0x10) != 0) {
      WalkExtensions(raw + ext_start, ext_len, profile, &ext_map);
    }
    padding_size_ = pad_len;
    const auto alias = [raw](const std::vector<uint8_t>& v) {
      return raw >= v.data() && raw < v.data() + v.size();
    };
    const std::vector<uint8_t> tmp = (alias(raw_wire_) || alias(payload_))
                                         ? std::vector<uint8_t>(raw, raw + size)
                                         : std::vector<uint8_t>{};
    raw = tmp.empty() ? raw : tmp.data();
    payload_.assign(raw + off, raw + size - pad_len);
    raw_wire_.assign(raw, raw + size);
    return true;
  }
  std::vector<uint8_t> Serialize() const {
    std::vector<uint8_t> out(SerializedSize());
    SerializeTo(out.data(), out.size());
    return out;
  }
  size_t SerializeTo(uint8_t* dst, size_t capacity) const {
    if (!raw_wire_.empty()) {
      if (dst == nullptr || capacity < raw_wire_.size()) {
        return 0;
      }
      std::copy_n(raw_wire_.data(), raw_wire_.size(), dst);
      return raw_wire_.size();
    }
    const uint8_t cc = static_cast<uint8_t>(std::min<size_t>(hdr_.csrcs.size(), 15));
    const size_t ext_len = LayoutExtensions(nullptr);
    const size_t total = kFixedHeaderSize + cc * 4 + ext_len + payload_.size() + padding_size_;
    if (dst == nullptr || capacity < total) {
      return 0;
    }
    dst[0] = uint8_t(0x80 | (padding_size_ > 0 ? 0x20 : 0) | (ext_len > 0 ? 0x10 : 0) | cc);
    dst[1] = uint8_t((hdr_.marker ? 0x80 : 0) | (hdr_.payload_type & 0x7F));
    WriteBigEndian16(dst + 2, hdr_.sequence_number);
    WriteBigEndian32(dst + 4, hdr_.timestamp);
    WriteBigEndian32(dst + 8, hdr_.ssrc);
    size_t off = kFixedHeaderSize;
    for (uint8_t i = 0; i < cc; ++i, off += 4) {
      WriteBigEndian32(dst + off, hdr_.csrcs[i]);
    }
    off += (ext_len > 0) ? LayoutExtensions(dst + off) : 0;
    std::copy_n(payload_.data(), payload_.size(), dst + off);
    off += payload_.size();
    if (padding_size_ > 0) {
      std::memset(dst + off, 0, padding_size_ - 1);
      dst[off + padding_size_ - 1] = static_cast<uint8_t>(padding_size_);
    }
    return off + padding_size_;
  }
  size_t SerializeToBuffer(uint8_t* dst, size_t cap) const { return SerializeTo(dst, cap); }
  size_t SerializedSize() const {
    return !raw_wire_.empty() ? raw_wire_.size()
                              : (kFixedHeaderSize + std::min<size_t>(hdr_.csrcs.size(), 15) * 4 +
                                 LayoutExtensions(nullptr) + payload_.size() + padding_size_);
  }
  std::vector<uint8_t> WireBytes() const { return !raw_wire_.empty() ? raw_wire_ : Serialize(); }
  ArrayView<const uint8_t> WireView() const { return raw_wire_; }
  void set_extension_map(const RtpHeaderExtensionMap& m) { Set(&hdr_.ext_map, m); }
  const RtpHeaderExtensionMap& extension_map() const { return hdr_.ext_map; }
  bool marker() const { return hdr_.marker; }
  void set_marker(bool m) { Set(&hdr_.marker, m); }
  uint8_t payload_type() const { return hdr_.payload_type; }
  void set_payload_type(uint8_t pt) { Set(&hdr_.payload_type, uint8_t(pt & 0x7F)); }
  uint16_t sequence_number() const { return hdr_.sequence_number; }
  void set_sequence_number(uint16_t seq) { Set(&hdr_.sequence_number, seq); }
  uint32_t timestamp() const { return hdr_.timestamp; }
  void set_timestamp(uint32_t ts) { Set(&hdr_.timestamp, ts); }
  uint32_t ssrc() const { return hdr_.ssrc; }
  void set_ssrc(uint32_t ssrc) { Set(&hdr_.ssrc, ssrc); }
  const std::vector<uint32_t>& csrcs() const { return hdr_.csrcs; }
  void set_csrcs(std::vector<uint32_t> list) {
    list.resize(std::min<size_t>(list.size(), 15));
    Set(&hdr_.csrcs, std::move(list));
  }
  void add_csrc(uint32_t csrc) {
    if (hdr_.csrcs.size() < 15) {
      Dirty(&hdr_.csrcs)->push_back(csrc);
    }
  }
  std::optional<uint16_t> transport_sequence_number() const { return hdr_.transport_seq; }
  void set_transport_sequence_number(uint16_t seq) { Set(&hdr_.transport_seq, seq); }
  std::optional<uint32_t> absolute_send_time() const { return hdr_.abs_send_time; }
  void SetAbsoluteSendTime(Timestamp t) { Set(&hdr_.abs_send_time, ToAbsoluteSendTime24(t)); }
  const std::optional<std::string>& mid() const { return hdr_.mid; }
  void SetMid(std::string_view v) { SetStr(&hdr_.mid, v); }
  void ClearMid() { SetStr(&hdr_.mid, {}); }
  const std::optional<std::string>& rid() const { return hdr_.rid; }
  void SetRid(std::string_view v) { SetStr(&hdr_.rid, v); }
  void ClearRid() { SetStr(&hdr_.rid, {}); }
  const std::optional<std::string>& repaired_rid() const { return hdr_.rrid; }
  void SetRepairedRid(std::string_view v) { SetStr(&hdr_.rrid, v); }
  void ClearRepairedRid() { SetStr(&hdr_.rrid, {}); }
  std::optional<PlayoutDelayLimits> playout_delay() const { return hdr_.playout_delay; }
  void set_playout_delay(PlayoutDelayLimits l) { Set(&hdr_.playout_delay, l); }
  std::optional<CompactDependencyExtension> dependency_descriptor() const { return hdr_.dep_ext; }
  void set_dependency_descriptor(const CompactDependencyExtension& d) { Set(&hdr_.dep_ext, d); }
  void CopyHeaderAndExtensionsFrom(const RtpPacket& o) { Set(&hdr_, this == &o ? hdr_ : o.hdr_); }
  const std::vector<uint8_t>& payload() const { return payload_; }
  std::vector<uint8_t>* mutable_payload() { return Dirty(&payload_); }
  void SetPayload(ArrayView<const uint8_t> b) {
    if (b.data() >= payload_.data() && b.data() < payload_.data() + payload_.size()) {
      std::memmove(payload_.data(), b.data(), b.size());
      payload_.resize(b.size());
    } else {
      payload_.assign(b.begin(), b.end());
    }
    raw_wire_.clear();
  }
  size_t payload_size() const { return payload_.size(); }
  size_t padding_size() const { return padding_size_; }
  void set_padding_size(size_t n) { Set(&padding_size_, std::min<size_t>(n, 255)); }
  static constexpr uint32_t ToAbsoluteSendTime24(Timestamp t) {
    return uint32_t(((uint64_t(t.us() > 0 ? t.us() : 0) << 18) / 1'000'000ULL) & 0xFFFFFFULL);
  }

 private:
  struct HeaderState {
    RtpHeaderExtensionMap ext_map{};
    bool marker = false;
    uint8_t payload_type = 96;
    uint16_t sequence_number = 0;
    uint32_t timestamp = 0, ssrc = 0;
    std::vector<uint32_t> csrcs;
    std::optional<uint16_t> transport_seq;
    std::optional<uint32_t> abs_send_time;
    std::optional<std::string> mid, rid, rrid;
    std::optional<PlayoutDelayLimits> playout_delay;
    std::optional<CompactDependencyExtension> dep_ext;
  } hdr_;
  template <typename T>
  T* Dirty(T* p) {
    raw_wire_.clear();
    return p;
  }
  template <typename T, typename V>
  void Set(T* dst, V&& val) { *Dirty(dst) = std::forward<V>(val); }
  void SetStr(std::optional<std::string>* s, std::string_view v) {
    if (v.empty() || v.size() <= 255) {
      Set(s, v.empty() ? std::nullopt : std::optional<std::string>(v));
    }
  }
  size_t LayoutExtensions(uint8_t* dst) const {
    struct Item {
      uint8_t id = 0, len = 0;
      const uint8_t* ptr = nullptr;
      uint8_t buf[8]{};
    } items[8];
    size_t n = 0, sum_len = 0;
    bool two_b = false;
    const auto& m = hdr_.ext_map;
    auto push = [&](bool on, uint8_t id, const void* ptr, size_t len) -> uint8_t* {
      if (!on || id == 0 || len == 0 || len > 255) {
        return nullptr;
      }
      two_b |= (id > 14 || len > 16);
      sum_len += len;
      items[n] = {id, uint8_t(len), ptr ? static_cast<const uint8_t*>(ptr) : items[n].buf, {}};
      return items[n++].buf;
    };
    auto push_be = [&](bool on, uint8_t id, uint32_t v, size_t len) {
      if (uint8_t* b = push(on, id, nullptr, len)) {
        len == 2 ? WriteBigEndian16(b, uint16_t(v)) : WriteBigEndian24(b, v);
      }
    };
    push_be(hdr_.transport_seq.has_value(), m.transport_sequence_number_id,
            hdr_.transport_seq.value_or(0), 2);
    push_be(hdr_.abs_send_time.has_value(), m.absolute_send_time_id,
            hdr_.abs_send_time.value_or(0), 3);
    for (auto [id, s] :
         {std::pair{m.mid_id, &hdr_.mid}, {m.rid_id, &hdr_.rid}, {m.repaired_rid_id, &hdr_.rrid}}) {
      push(s->has_value(), id, *s ? (*s)->data() : nullptr, *s ? (*s)->size() : 0);
    }
    const auto pd = hdr_.playout_delay.value_or(PlayoutDelayLimits{});
    push_be(hdr_.playout_delay.has_value(), m.playout_delay_id,
            (std::min<uint32_t>(pd.min_ms / 10, 0xFFF) << 12) |
                std::min<uint32_t>(pd.max_ms / 10, 0xFFF),
            3);
    if (hdr_.dep_ext) {
      const auto& d = *hdr_.dep_ext;
      const uint8_t refs = std::min<uint8_t>(d.num_fdiffs, 4);
      if (uint8_t* b = push(true, m.dependency_descriptor_id, nullptr, 4 + refs)) {
        b[0] = uint8_t((d.is_first_in_frame ? 0x80 : 0) | (d.is_last_in_frame ? 0x40 : 0) |
                       (d.is_keyframe ? 0x20 : 0) | (d.discardable ? 0x10 : 0) |
                       ((d.spatial_id & 3) << 2) | (d.temporal_id & 3));
        WriteBigEndian16(b + 1, d.frame_number);
        b[3] = refs;
        std::memcpy(b + 4, d.fdiffs, refs);
      }
    }
    if (n == 0) {
      return 0;
    }
    const size_t content = sum_len + n * (two_b ? 2 : 1), padded = (content + 3) & ~size_t{3};
    if (dst != nullptr) {
      WriteBigEndian16(dst, two_b ? kTwoByteExtensionProfile : kOneByteExtensionProfile);
      WriteBigEndian16(dst + 2, static_cast<uint16_t>(padded / 4));
      uint8_t* p = dst + 4;
      for (size_t i = 0; i < n; ++i) {
        *p++ = two_b ? items[i].id : uint8_t((items[i].id << 4) | (items[i].len - 1));
        if (two_b) {
          *p++ = items[i].len;
        }
        std::memcpy(p, items[i].ptr, items[i].len);
        p += items[i].len;
      }
      std::memset(p, 0, padded - content);
    }
    return 4 + padded;
  }
  bool WalkExtensions(const uint8_t* p, size_t len_bytes, uint16_t profile,
                      const RtpHeaderExtensionMap* m) {
    const bool one_b = (profile == kOneByteExtensionProfile);
    if (!one_b && ((profile & kTwoByteExtensionProfileMask) != kTwoByteExtensionProfile)) {
      return true;
    }
    for (const uint8_t* end = p + len_bytes; p < end;) {
      if (*p == 0) {
        ++p;
        continue;
      }
      if (!one_b && p + 2 > end) {
        return false;
      }
      const uint8_t id = one_b ? ((*p >> 4) & 0x0F) : p[0];
      const size_t len = one_b ? (size_t(*p & 0x0F) + 1) : p[1];
      p += one_b ? 1 : 2;
      if (one_b && id == 15) {
        break;
      }
      if (p + len > end) {
        return false;
      }
      if (m != nullptr && id != 0) {
        if (id == m->transport_sequence_number_id && len == 2) {
          hdr_.transport_seq = ReadBigEndian16(p);
        } else if (id == m->absolute_send_time_id && len == 3) {
          hdr_.abs_send_time = ReadBigEndian24(p);
        } else if ((id == m->mid_id || id == m->rid_id || id == m->repaired_rid_id) && len > 0 &&
                   len <= 255) {
          ((id == m->mid_id) ? hdr_.mid : (id == m->rid_id ? hdr_.rid : hdr_.rrid))
              .emplace(reinterpret_cast<const char*>(p), len);
        } else if (id == m->playout_delay_id && len == 3) {
          const uint32_t v = ReadBigEndian24(p);
          const uint16_t lo = uint16_t(((v >> 12) & 0x0FFF) * 10), hi = uint16_t((v & 0x0FFF) * 10);
          hdr_.playout_delay =
              (lo <= hi) ? std::optional(PlayoutDelayLimits{lo, hi}) : hdr_.playout_delay;
        } else if (id == m->dependency_descriptor_id && len >= 4 && p[3] <= 4 &&
                   len >= size_t(4 + p[3])) {
          const uint8_t f = p[0], nr = p[3];
          hdr_.dep_ext = CompactDependencyExtension{
              (f & 0x80) != 0,       (f & 0x40) != 0,          (f & 0x20) != 0, (f & 0x10) != 0,
              uint8_t((f >> 2) & 3), uint8_t(f & 3), ReadBigEndian16(p + 1), nr, {}};
          std::memcpy(hdr_.dep_ext->fdiffs, p + 4, nr);
        }
      }
      p += len;
    }
    return true;
  }
  std::vector<uint8_t> payload_, raw_wire_;
  size_t padding_size_ = 0;
};
constexpr bool IsRtcpPacketWire(ArrayView<const uint8_t> p) {
  return p.size() >= 8 && ((p[0] >> 6) & 3) == 2 && p[1] >= 192 && p[1] <= 223;
}
}  // namespace rtc

#endif  // SRC_MODULES_RTP_RTCP_RTP_PACKET_H_
