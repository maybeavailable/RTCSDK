#include "modules/rtp_rtcp/rtp_video_packetizer.h"

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif

#include <algorithm>
#include <cstring>

#include "modules/rtp_rtcp/byte_io.h"

namespace rtc {
namespace {
constexpr uint8_t kStartCode[4] = {0, 0, 0, 1};
constexpr uint8_t kH264Idr = 5, kH264Sps = 7, kH264Pps = 8, kH264StapA = 24, kH264FuA = 28;
constexpr uint8_t kH265Vps = 32, kH265Sps = 33, kH265Pps = 34, kH265Ap = 48, kH265Fu = 49;
#if defined(__x86_64__) || defined(_M_X64)
__attribute__((target("avx2"))) bool ScanStartCodeAvx2(const uint8_t* d, size_t sz, size_t* k) {
  const __m256i one = _mm256_set1_epi8(0x01);
  for (; *k + 32 <= sz; *k += 32) {
    uint32_t m = static_cast<uint32_t>(_mm256_movemask_epi8(
        _mm256_cmpeq_epi8(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(d + *k)), one)));
    for (; m != 0; m &= m - 1) {
      const size_t idx = *k + static_cast<size_t>(__builtin_ctz(m));
      if (d[idx - 1] == 0 && d[idx - 2] == 0) {
        *k = idx;
        return true;
      }
    }
  }
  return false;
}
#endif
size_t FindStartCode(const uint8_t* d, size_t sz, size_t pos, size_t* sc_len) {
  if (pos + 3 > sz) {
    return sz;
  }
  size_t k = pos + 2;
  bool hit = false;
#if defined(__x86_64__) || defined(_M_X64)
  static const bool kHasAvx2 = __builtin_cpu_supports("avx2");
  hit = kHasAvx2 && ScanStartCodeAvx2(d, sz, &k);
#endif
  for (; !hit && k < sz; ++k) {
    const void* p = std::memchr(d + k, 0x01, sz - k);
    if (p == nullptr) {
      return sz;
    }
    k = static_cast<size_t>(static_cast<const uint8_t*>(p) - d);
    if (d[k - 1] == 0 && d[k - 2] == 0) {
      break;
    }
  }
  *sc_len = (k < sz && k >= pos + 3 && d[k - 3] == 0) ? 4 : 3;
  return k < sz ? (k + 1 - *sc_len) : sz;
}
}  // namespace

std::vector<ArrayView<const uint8_t>> ParseAnnexBNalus(ArrayView<const uint8_t> bitstream) {
  const uint8_t* d = bitstream.data();
  const size_t sz = bitstream.size();
  if (d == nullptr || sz < 4) {
    return {};
  }
  size_t sc_len = 0, sc_pos = FindStartCode(d, sz, 0, &sc_len);
  if (sc_pos == sz) {
    return {{d, sz}};
  }
  std::vector<ArrayView<const uint8_t>> nalus;
  nalus.reserve(8);
  for (size_t next_len = 0; sc_pos < sz; sc_len = next_len) {
    const size_t start = sc_pos + sc_len, next_pos = FindStartCode(d, sz, start, &next_len);
    if (next_pos > start) {
      nalus.emplace_back(d + start, next_pos - start);
    }
    sc_pos = next_pos;
  }
  return nalus;
}
std::vector<PacketizedPayload> PacketizeAnnexBCached(
    bool h265, ArrayView<const uint8_t> bs, size_t max_len, std::vector<uint8_t>* vps,
    std::vector<uint8_t>* sps, std::vector<uint8_t>* pps, bool* out_kf) {
  const auto raw = ParseAnnexBNalus(bs);
  const size_t min_nal = h265 ? 2 : 1, agg_hdr = h265 ? 2 : 1, fu_hdr = h265 ? 3 : 2;
  uint8_t ps_mask = h265 ? 0 : 1;
  bool has_kf = false;
  for (const auto& n : raw) {
    const uint8_t t = n.size() < min_nal ? 255 : (h265 ? ((n[0] >> 1) & 0x3F) : (n[0] & 0x1F));
    auto* dst = (h265 && t == kH265Vps) ? vps
                : (t == (h265 ? kH265Sps : kH264Sps))
                    ? sps
                    : (t == (h265 ? kH265Pps : kH264Pps) ? pps : nullptr);
    if (dst != nullptr) {
      dst->assign(n.begin(), n.end());
      ps_mask |= (dst == vps ? 1 : (dst == sps ? 2 : 4));
    } else if (t != 255) {
      has_kf |= h265 ? (t >= 16 && t <= 21) : (t == kH264Idr);
    }
  }
  std::vector<ArrayView<const uint8_t>> nalus;
  nalus.reserve(raw.size() + 3);
  for (auto [bit, buf] : {std::pair{1, vps}, {2, sps}, {4, pps}}) {
    if (has_kf && (ps_mask & bit) == 0 && buf && !buf->empty()) {
      nalus.emplace_back(*buf);
    }
  }
  for (const auto& n : raw) {
    if (n.size() >= min_nal) {
      nalus.push_back(n);
    }
  }
  if (out_kf != nullptr) {
    *out_kf = has_kf;
  }
  const auto lid_of = [](ArrayView<const uint8_t> x) {
    return uint8_t(((x[0] & 1) << 5) | ((x[1] >> 3) & 0x1F));
  };
  std::vector<PacketizedPayload> pkts;
  pkts.reserve(bs.size() / max_len + 4);
  for (size_t i = 0; i < nalus.size();) {
    const auto& cur = nalus[i];
    if (cur.size() <= max_len) {
      size_t agg = 1, total = agg_hdr + 2 + cur.size();
      uint8_t nri = h265 ? 0 : (cur[0] & 0x60), lid = h265 ? lid_of(cur) : 0;
      uint8_t tid = h265 ? (cur[1] & 0x07) : 0;
      while (i + agg < nalus.size() && total + 2 + nalus[i + agg].size() <= max_len) {
        const auto& nx = nalus[i + agg++];
        total += 2 + nx.size();
        lid = h265 ? std::min(lid, lid_of(nx)) : 0;
        tid = h265 ? std::min<uint8_t>(tid, nx[1] & 0x07) : 0;
        nri = h265 ? 0 : std::max<uint8_t>(nri, nx[0] & 0x60);
      }
      PacketizedPayload pkt;
      if (agg > 1) {
        pkt.bytes.resize(total);
        pkt.bytes[0] =
            h265 ? uint8_t((kH265Ap << 1) | ((lid >> 5) & 1)) : uint8_t(nri | kH264StapA);
        pkt.bytes[1] = h265 ? uint8_t(((lid & 0x1F) << 3) | tid) : pkt.bytes[1];
        for (size_t k = 0, off = agg_hdr; k < agg; ++k) {
          WriteBigEndian16(pkt.bytes.data() + off, static_cast<uint16_t>(nalus[i + k].size()));
          std::memcpy(pkt.bytes.data() + off + 2, nalus[i + k].data(), nalus[i + k].size());
          off += 2 + nalus[i + k].size();
        }
      } else {
        pkt.bytes.assign(cur.begin(), cur.end());
      }
      pkts.push_back(std::move(pkt));
      i += agg;
    } else {
      const uint8_t orig = h265 ? ((cur[0] >> 1) & 0x3F) : (cur[0] & 0x1F);
      const uint8_t h0 =
          h265 ? uint8_t((cur[0] & 0x81) | (kH265Fu << 1)) : uint8_t((cur[0] & 0xE0) | kH264FuA);
      const size_t body = cur.size() - min_nal, max_f = max_len - fu_hdr;
      const size_t n_f = (body + max_f - 1) / max_f, base_sz = body / n_f;
      for (size_t f = 0, rem = body % n_f, off = min_nal; f < n_f; ++f) {
        const size_t chunk = base_sz + (rem > 0 ? 1 : 0);
        rem -= (rem > 0 ? 1 : 0);
        PacketizedPayload pkt{std::vector<uint8_t>(fu_hdr + chunk)};
        const uint8_t fh = uint8_t(orig | (f == 0 ? 0x80 : 0) | (f + 1 == n_f ? 0x40 : 0));
        pkt.bytes[0] = h0;
        pkt.bytes[1] = h265 ? cur[1] : fh;
        pkt.bytes[h265 ? 2 : 1] = fh;
        std::memcpy(pkt.bytes.data() + fu_hdr, cur.data() + off, chunk);
        pkts.push_back(std::move(pkt));
        off += chunk;
      }
      ++i;
    }
  }
  if (!pkts.empty()) {
    pkts.front().is_first_in_frame = pkts.back().is_last_in_frame = true;
  }
  return pkts;
}
bool DepacketizeToSlot(VideoCodec codec, ArrayView<const uint8_t> payload, DepacketizedUnit* out) {
  std::vector<uint8_t> saved = std::move(out->annexb_bytes);
  saved.clear();
  *out = DepacketizedUnit{std::move(saved)};
  const bool h265 = (codec == VideoCodec::kH265);
  const size_t min_nal = h265 ? 2 : 1;
  const uint8_t lim = h265 ? 48 : 24;
  auto valid_hdr = [&](ArrayView<const uint8_t> b) {
    return b.size() >= min_nal && (b[0] & 0x80u) == 0 && (!h265 || (b[1] & 0x07u) != 0);
  };
  if (!valid_hdr(payload)) {
    return false;
  }
  auto mark = [&](uint8_t t, bool kf) {
    out->has_vps |= (h265 && t == kH265Vps);
    out->has_sps |= (t == (h265 ? kH265Sps : kH264Sps));
    out->has_pps |= (t == (h265 ? kH265Pps : kH264Pps));
    out->is_keyframe |= (kf && (h265 ? (t >= 16 && t <= 21) : (t == kH264Idr)));
  };
  auto push_single = [&](ArrayView<const uint8_t> b) {
    const uint8_t t = h265 ? ((b[0] >> 1) & 0x3F) : (b[0] & 0x1F);
    if (!valid_hdr(b) || (!h265 && t == 0) || t >= lim) {
      return false;
    }
    mark(t, true);
    out->annexb_bytes.insert(out->annexb_bytes.end(), kStartCode, kStartCode + 4);
    out->annexb_bytes.insert(out->annexb_bytes.end(), b.begin(), b.end());
    return true;
  };
  const uint8_t nt = h265 ? ((payload[0] >> 1) & 0x3F) : (payload[0] & 0x1F);
  out->nalu_type = nt;
  if ((h265 || nt >= 1) && nt < lim) {
    out->is_first_in_frame = true;
    out->annexb_bytes.reserve(4 + payload.size());
    return push_single(payload);
  }
  if (nt == (h265 ? kH265Ap : kH264StapA) && payload.size() > min_nal + 2) {
    out->is_first_in_frame = true;
    out->annexb_bytes.reserve(payload.size() + 16);
    size_t off = min_nal;
    for (; off + 2 <= payload.size(); off += 2 + ReadBigEndian16(payload.data() + off)) {
      const uint16_t len = ReadBigEndian16(payload.data() + off);
      if (off + 2 + len > payload.size() || !push_single(payload.subview(off + 2, len))) {
        return false;
      }
    }
    return off == payload.size();
  }
  if (nt == (h265 ? kH265Fu : kH264FuA) && payload.size() > min_nal + 1) {
    const uint8_t fb = payload[min_nal], orig = fb & (h265 ? 0x3F : 0x1F);
    const bool s_bit = (fb & 0x80) != 0, e_bit = (fb & 0x40) != 0;
    if ((s_bit && e_bit) || (!h265 && orig == 0) || orig >= lim) {
      return false;
    }
    out->is_fu = true;
    out->is_fu_start = out->is_first_in_frame = s_bit;
    out->is_fu_end = e_bit;
    out->nalu_type = orig;
    mark(orig, s_bit);
    out->annexb_bytes.reserve(payload.size() + 4);
    if (s_bit) {
      const uint8_t hdr[6] = {
          0, 0, 0, 1,
          h265 ? uint8_t((payload[0] & 1) | (orig << 1)) : uint8_t((payload[0] & 0x60) | orig),
          static_cast<uint8_t>(h265 ? payload[1] : 0)};
      out->annexb_bytes.insert(out->annexb_bytes.end(), hdr, hdr + (h265 ? 6 : 5));
    }
    out->annexb_bytes.insert(out->annexb_bytes.end(), payload.data() + min_nal + 1,
                             payload.data() + payload.size());
    return true;
  }
  return false;
}
}  // namespace rtc
