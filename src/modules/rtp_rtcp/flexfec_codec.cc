#include "modules/rtp_rtcp/flexfec_codec.h"

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif

#include <openssl/rand.h>

#include <cstring>

#include "modules/rtp_rtcp/byte_io.h"

namespace rtc {
namespace {
constexpr size_t kRtpHdr = RtpPacket::kFixedHeaderSize, kFecHdr = 8, kMaxCache = 512;
#if defined(__x86_64__) || defined(_M_X64)
__attribute__((target("avx2"))) size_t XorAvx2(uint8_t* dst, const uint8_t* src, size_t len) {
  size_t i = 0;
  for (; i + 32 <= len; i += 32) {
    const __m256i a = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i));
    const __m256i b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i), _mm256_xor_si256(a, b));
  }
  return i;
}
#endif
struct FecUtil {
  static bool TsWithin(uint32_t a, uint32_t b, uint32_t w) {
    return std::min(a - b, b - a) <= (uint64_t{w} * 90ULL) / 1000ULL;
  }
  static void AppendMask(uint64_t mask, uint16_t base_seq, std::vector<uint16_t>* out) {
    for (; mask != 0; mask &= ~(uint64_t{1} << (63 - __builtin_clzll(mask)))) {
      out->push_back(static_cast<uint16_t>(base_seq + __builtin_clzll(mask)));
    }
  }
  static void XorBytes(uint8_t* dst, const uint8_t* src, size_t len) {
    size_t i = 0;
#if defined(__x86_64__) || defined(_M_X64)
    static const bool kHasAvx2 = __builtin_cpu_supports("avx2");
    i = kHasAvx2 ? XorAvx2(dst, src, len) : 0;
#endif
    for (uint64_t a = 0, b = 0; i + 8 <= len; i += 8) {
      std::memcpy(&a, dst + i, 8);
      std::memcpy(&b, src + i, 8);
      a ^= b;
      std::memcpy(dst + i, &a, 8);
    }
    for (; i < len; ++i) {
      dst[i] ^= src[i];
    }
  }
  static void XorRtp(ArrayView<const uint8_t> wv, uint8_t* h0, uint8_t* h1, uint16_t* len_rec,
                     uint32_t* ts_rec, uint8_t* payload_dst) {
    *h0 ^= static_cast<uint8_t>(wv[0] & 0x3Fu);
    *h1 ^= wv[1];
    const size_t post = wv.size() - kRtpHdr;
    *len_rec ^= static_cast<uint16_t>(post);
    *ts_rec ^= ReadBigEndian32(wv.data() + 4);
    XorBytes(payload_dst, wv.data() + kRtpHdr, post);
  }
  static bool ComputeXor(const std::vector<const RtpPacket*>& grp, size_t hdr_off, uint8_t rf_bits,
                         std::vector<uint8_t>* out) {
    out->reserve(hdr_off + 1500);
    out->assign(hdr_off, 0);
    uint8_t h0 = 0, h1 = 0, sbuf[2048];
    uint16_t len_rec = 0;
    uint32_t ts_rec = 0;
    std::vector<uint8_t> hbuf;
    for (const RtpPacket* p : grp) {
      ArrayView<const uint8_t> wv = p ? p->WireView() : ArrayView<const uint8_t>{};
      if (p != nullptr && wv.empty()) {
        const size_t sz = p->SerializedSize();
        uint8_t* tmp = sz <= sizeof(sbuf) ? sbuf : (hbuf.resize(sz), hbuf.data());
        wv = MakeArrayView(static_cast<const uint8_t*>(tmp), p->SerializeTo(tmp, sz));
      }
      if (wv.size() < kRtpHdr) {
        return false;
      }
      out->resize(std::max(out->size(), hdr_off + wv.size() - kRtpHdr), 0);
      XorRtp(wv, &h0, &h1, &len_rec, &ts_rec, out->data() + hdr_off);
    }
    (*out)[0] = static_cast<uint8_t>(rf_bits | h0);
    (*out)[1] = h1;
    WriteBigEndian16(out->data() + 2, len_rec);
    WriteBigEndian32(out->data() + 4, ts_rec);
    return true;
  }
};
}  // namespace

FlexfecSender::FlexfecSender(uint8_t pt, uint32_t ssrc, uint32_t media_ssrc, std::string mid,
                             uint32_t win_us)
    : pt_(pt), ssrc_(ssrc), media_ssrc_(media_ssrc), mid_(std::move(mid)) {
  win_us_ = win_us > 0 ? win_us : 10'000'000;
  uint8_t rnd[2] = {0x13, 0x57};
  (void)RAND_bytes(rnd, sizeof(rnd));
  seq_ = ReadBigEndian16(rnd);
}
void FlexfecSender::AddRtpPacketAndGenerateFec(const RtpPacket& mp) {
  const uint16_t nseq = mp.sequence_number();
  if (mp.ssrc() != media_ssrc_ || (last_seq_ && !AheadOf<uint16_t>(nseq, *last_seq_))) {
    return;
  }
  last_seq_ = nseq;
  if (params_.fec_rate == 0) {
    return;
  }
  const uint16_t max_span = ver03_ ? 109 : 110;
  pending_.erase(std::remove_if(pending_.begin(), pending_.end(),
                                [&](const RtpPacket& p) {
                                  return !AheadOf<uint16_t>(nseq, p.sequence_number()) ||
                                         uint16_t(nseq - p.sequence_number()) >= max_span ||
                                         !FecUtil::TsWithin(mp.timestamp(), p.timestamp(), win_us_);
                                }),
                 pending_.end());
  pending_.push_back(mp);
  budget_ = std::min(budget_ + static_cast<int>(params_.fec_rate), 510);
  const size_t gsz = std::clamp<size_t>((255 + params_.fec_rate / 2) / params_.fec_rate, 2, 48);
  const size_t need = params_.use_burst_interleaving ? (gsz * 2) : gsz;
  const bool eof = mp.marker() &&
                   std::count_if(pending_.begin(), pending_.end(),
                                 [](const RtpPacket& p) { return p.marker(); }) >=
                       std::max(1, params_.max_fec_frames);
  if (pending_.size() < need && !eof) {
    return;
  }
  const size_t count = (pending_.size() >= need) ? need : pending_.size();
  const bool burst = params_.use_burst_interleaving &&
                     (pending_.size() >= need || (count >= 4 && budget_ >= 510));
  if (pending_.size() < need && !burst && budget_ < 255) {
    pending_.clear();
    return;
  }
  const bool contig =
      size_t(uint16_t(pending_[count - 1].sequence_number() - pending_[0].sequence_number())) + 1 ==
      count;
  const size_t stride = burst ? 2 : 1;
  const uint8_t l = burst ? ((contig && count % 2 == 0) ? 2 : 0)
                          : ((contig && count <= 255) ? uint8_t(count) : 0);
  const uint8_t d = (burst && l > 0) ? static_cast<uint8_t>(count / 2) : 0;
  for (size_t ph = 0; ph < stride; ++ph) {
    std::vector<const RtpPacket*> grp;
    for (size_t i = ph; i < count; i += stride) {
      grp.push_back(&pending_[i]);
    }
    const bool fixed = !ver03_ && params_.use_fixed_matrix_f1 && l > 0;
    if (auto pkt = fixed ? BuildFixedMatrixParityPacket(grp, grp[0]->sequence_number(), l, d)
                         : BuildFlexibleMaskParityPacket(grp)) {
      ready_.push_back(std::move(*pkt));
    }
  }
  budget_ = std::max(-255, budget_ - 255 * static_cast<int>(stride));
  pending_.erase(pending_.begin(), pending_.begin() + ptrdiff_t(count));
}
std::optional<RtpPacket> FlexfecSender::BuildFlexibleMaskParityPacket(
    const std::vector<const RtpPacket*>& group) {
  if (group.empty() || std::find(group.begin(), group.end(), nullptr) != group.end()) {
    return std::nullopt;
  }
  uint16_t a0 = group.front()->sequence_number();
  for (const RtpPacket* p : group) {
    a0 = AheadOf<uint16_t>(a0, p->sequence_number()) ? p->sequence_number() : a0;
  }
  auto sorted = group;
  std::sort(sorted.begin(), sorted.end(), [a0](const RtpPacket* a, const RtpPacket* b) {
    return uint16_t(a->sequence_number() - a0) < uint16_t(b->sequence_number() - a0);
  });
  sorted.erase(std::unique(sorted.begin(), sorted.end(),
                           [](const RtpPacket* a, const RtpPacket* b) {
                             return a->sequence_number() == b->sequence_number();
                           }),
               sorted.end());
  const uint16_t base_seq = sorted.front()->sequence_number(), max_j2 = ver03_ ? 108 : 109;
  uint16_t max_off = 0, w0 = 0;
  uint32_t w1 = 0;
  uint64_t w2 = 0;
  for (const RtpPacket* p : sorted) {
    const uint16_t j = static_cast<uint16_t>(p->sequence_number() - base_seq);
    if (j > max_j2 || !FecUtil::TsWithin(p->timestamp(), sorted.front()->timestamp(), win_us_)) {
      return std::nullopt;
    }
    max_off = std::max(max_off, j);
    w0 |= (j <= 14) ? uint16_t(uint16_t{1} << (14 - j)) : 0;
    w1 |= (j >= 15 && j <= 45) ? (uint32_t{1} << (45 - j)) : 0;
    w2 |= (j >= 46) ? (uint64_t{1} << (max_j2 - j)) : 0;
  }
  const bool nw1 = (max_off >= 15), nw2 = (max_off >= 46);
  const size_t off = ver03_ ? 16 : 8;
  std::vector<uint8_t> fec;
  if (!FecUtil::ComputeXor(sorted, off + 4 + (nw1 ? 4 : 0) + (nw2 ? 8 : 0), 0x00u, &fec)) {
    return std::nullopt;
  }
  if (ver03_) {
    fec[8] = 1;
    WriteBigEndian32(fec.data() + 12, media_ssrc_);
  }
  WriteBigEndian16(fec.data() + off, base_seq);
  WriteBigEndian16(fec.data() + off + 2, static_cast<uint16_t>(w0 | (nw1 ? 0x8000u : 0)));
  if (nw1) {
    WriteBigEndian32(fec.data() + off + 4, w1 | (nw2 ? 0x80000000u : 0));
  }
  if (nw2) {
    WriteBigEndian64(fec.data() + off + 8, w2);
  }
  return MakeFec(sorted.back()->timestamp(), !ver03_, std::move(fec));
}
std::optional<RtpPacket> FlexfecSender::BuildFixedMatrixParityPacket(
    const std::vector<const RtpPacket*>& group, uint16_t sn_base, uint8_t cols, uint8_t rows) {
  std::vector<uint8_t> fec;
  if (group.empty() || cols == 0 || !FecUtil::ComputeXor(group, 12, 0x40u, &fec) ||
      std::any_of(group.begin(), group.end(), [&](const RtpPacket* p) {
        return !FecUtil::TsWithin(p->timestamp(), group.front()->timestamp(), win_us_);
      })) {
    return std::nullopt;
  }
  WriteBigEndian16(fec.data() + 8, sn_base);
  fec[10] = cols;
  fec[11] = rows;
  return MakeFec(group.back()->timestamp(), true, std::move(fec));
}
bool FlexfecReceiver::ParseParityPacket(const RtpPacket& packet, ParityRecord* rec) const {
  const uint8_t* p = packet.payload().data();
  const size_t sz = packet.payload_size();
  const bool f_bit = (p[0] & 0x40u) != 0, is_03 = packet.csrcs().empty();
  if (is_03 && (f_bit || sz < 12 || p[8] == 0)) {
    return false;
  }
  *rec = {packet.timestamp(), ReadBigEndian32(p + 4), uint8_t(p[0] & 0x3Fu), p[1],
          ReadBigEndian16(p + 2), {}, {}};
  size_t off = is_03 ? 12 : kFecHdr;
  const size_t n_streams = is_03 ? p[8] : packet.csrcs().size();
  bool matched = false;
  for (size_t i = 0; i < n_streams; ++i) {
    if (off + (is_03 ? 8 : 4) > sz) {
      return false;
    }
    const uint32_t ssrc_i = is_03 ? ReadBigEndian32(p + off) : packet.csrcs()[i];
    off += is_03 ? 4 : 0;
    const uint16_t sn_base = ReadBigEndian16(p + off), w0 = ReadBigEndian16(p + off + 2);
    const bool keep = (n_streams == 1 && ssrc_i == media_ssrc_);
    matched |= keep;
    off += 4;
    if (!f_bit) {
      const bool k0 = (w0 & 0x8000u) != 0;
      const uint32_t w1 = (k0 && off + 4 <= sz) ? ReadBigEndian32(p + off) : 0;
      const bool k1 = k0 && (w1 & 0x80000000u) != 0;
      const size_t m_extra = (k0 ? 4 : 0) + (k1 ? 8 : 0);
      const uint64_t w2 = (k1 && off + m_extra <= sz) ? ReadBigEndian64(p + off + 4) : 0;
      if (off + m_extra > sz || (k1 && is_03 && (w2 >> 63) != 0)) {
        return false;
      }
      off += m_extra;
      if (keep) {
        FecUtil::AppendMask(uint64_t(w0 & 0x7FFFu) << 49, sn_base, &rec->seqs);
        FecUtil::AppendMask(uint64_t(w1 & 0x7FFFFFFFu) << 33, sn_base + 15, &rec->seqs);
        FecUtil::AppendMask(is_03 ? (w2 << 1) : w2, sn_base + 46, &rec->seqs);
      }
    } else {
      const uint8_t cols = uint8_t(w0 >> 8), rows = uint8_t(w0 & 0xFF);
      if (cols == 0 || (keep && rows > 1 && uint32_t(rows - 1) * cols >= kMaxCache)) {
        return false;
      }
      for (uint16_t k = 0; keep && k < (rows <= 1 ? cols : rows); ++k) {
        rec->seqs.push_back(uint16_t(sn_base + k * (rows <= 1 ? 1 : cols)));
      }
    }
  }
  rec->repair.assign(p + off, p + sz);
  return matched && !rec->seqs.empty();
}
std::vector<RtpPacket> FlexfecReceiver::OnRtpPacket(const RtpPacket& packet) {
  std::vector<RtpPacket> recovered;
  bool drain = false;
  if (packet.ssrc() == media_ssrc_) {
    StoreMedia(packet);
    drain = true;
  } else {
    const uint8_t* p = packet.payload().data();
    const size_t sz = packet.payload_size();
    if ((fec_ssrc_ != 0 && packet.ssrc() != fec_ssrc_) || sz < kFecHdr || (p[0] & 0xC0u) == 0xC0u) {
      return recovered;
    }
    if ((p[0] & 0x80u) != 0) {
      const int64_t uw = sz >= 12 ? unwrap_.PeekUnwrap(ReadBigEndian16(p + 2)) : 0;
      if (sz >= 12 && ReadBigEndian32(p + 8) == media_ssrc_ &&
          FecUtil::TsWithin(packet.timestamp(), ReadBigEndian32(p + 4), win_us_) &&
          (newest_ == INT64_MIN || uw >= newest_ - 511) && FindMedia(uw) == nullptr) {
        std::vector<uint8_t> wire(p, p + sz);
        wire[0] = static_cast<uint8_t>(0x80u | (p[0] & 0x3Fu));
        drain = AcceptWire(wire, &recovered);
      }
    } else {
      ParityRecord rec;
      if (ParseParityPacket(packet, &rec)) {
        fecs_.push_back(std::move(rec));
        drain = true;
      }
    }
  }
  for (bool prog = drain; prog && !fecs_.empty();) {
    prog = false;
    for (auto it = fecs_.begin(); it != fecs_.end();) {
      const Status st = TryRecover(*it, &recovered);
      prog |= (st == Status::kRecovered);
      it = (st == Status::kWait) ? std::next(it) : fecs_.erase(it);
    }
  }
  if (drain && newest_ != INT64_MIN) {
    fecs_.erase(std::remove_if(fecs_.begin(), fecs_.end(),
                               [this](const ParityRecord& r) {
                                 return r.seqs.empty() ||
                                        unwrap_.PeekUnwrap(r.seqs.front()) < newest_ - 511;
                               }),
                fecs_.end());
  }
  while (fecs_.size() > 64) {
    fecs_.pop_front();
  }
  return recovered;
}
FlexfecReceiver::Status FlexfecReceiver::TryRecover(const ParityRecord& fec,
                                                    std::vector<RtpPacket>* out) {
  const std::vector<uint8_t>* known[128];
  size_t n_known = 0;
  int missing = 0;
  uint16_t miss_seq = 0;
  for (uint16_t seq : fec.seqs) {
    if (const auto* kw = FindMedia(unwrap_.PeekUnwrap(seq))) {
      if (kw->size() < kRtpHdr || n_known >= 128) {
        return Status::kDone;
      }
      known[n_known++] = kw;
    } else if ((miss_seq = seq, ++missing) > 1) {
      return Status::kWait;
    }
  }
  if (missing == 0 || (newest_ != INT64_MIN && unwrap_.PeekUnwrap(miss_seq) < newest_ - 511)) {
    return Status::kDone;
  }
  uint8_t h0 = fec.h0_rec, h1 = fec.h1_rec;
  uint16_t post_len = fec.len_rec;
  uint32_t ts = fec.ts_rec;
  std::vector<uint8_t> post = fec.repair;
  for (size_t i = 0; i < n_known; ++i) {
    post.resize(std::max(post.size(), known[i]->size() - kRtpHdr), 0);
    FecUtil::XorRtp(*known[i], &h0, &h1, &post_len, &ts, post.data());
  }
  if (post_len > post.size() || !FecUtil::TsWithin(fec.outer_ts, ts, win_us_)) {
    return Status::kDone;
  }
  std::vector<uint8_t> wire(kRtpHdr + post_len, 0);
  wire[0] = static_cast<uint8_t>(0x80u | (h0 & 0x3Fu));
  wire[1] = h1;
  WriteBigEndian16(wire.data() + 2, miss_seq);
  WriteBigEndian32(wire.data() + 4, ts);
  WriteBigEndian32(wire.data() + 8, media_ssrc_);
  std::copy_n(post.data(), post_len, wire.data() + kRtpHdr);
  return AcceptWire(wire, out) ? Status::kRecovered : Status::kDone;
}
}  // namespace rtc
