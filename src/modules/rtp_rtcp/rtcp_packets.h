#ifndef SRC_MODULES_RTP_RTCP_RTCP_PACKETS_H_
#define SRC_MODULES_RTP_RTCP_RTCP_PACKETS_H_

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <limits>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "api/array_view.h"
#include "api/units.h"
#include "modules/rtp_rtcp/byte_io.h"
#include "rtc_base/seq_num_unwrapper.h"

namespace rtc {
namespace rtcp_type {
constexpr uint8_t kSenderReport = 200, kReceiverReport = 201, kSdes = 202;
constexpr uint8_t kRtpfb = 205, kPsfb = 206;
}  // namespace rtcp_type
struct RtcpReportBlock {
  uint32_t source_ssrc = 0;
  uint8_t fraction_lost = 0;
  int32_t cumulative_lost = 0;
  uint32_t extended_high_seq_num = 0, jitter = 0, last_sr = 0, delay_since_last_sr = 0;
};
namespace detail {
struct RtcpIo {
  static int32_t Sign24(uint32_t r) {
    return int32_t(((r &= 0xFFFFFFu) & 0x800000u) ? (r | 0xFF000000u) : r);
  }
  template <typename T, typename F>
  static void TryPush(bool ok, std::vector<T>* dst, F&& fn) {
    if (ok) {
      if (auto val = fn()) {
        dst->push_back(std::move(*val));
      }
    }
  }
  static void Put32s(uint8_t* p, std::initializer_list<uint32_t> vals) {
    for (uint32_t v : vals) {
      WriteBigEndian32(p, v);
      p += 4;
    }
  }
  static std::vector<uint8_t> Make(uint8_t fmt, uint8_t pt, uint32_t ssrc, size_t total,
                                   bool with_ssrc = true) {
    std::vector<uint8_t> out(total, 0);
    out[0] = static_cast<uint8_t>(0x80 | (fmt & 0x1F));
    out[1] = pt;
    WriteBigEndian16(out.data() + 2, static_cast<uint16_t>((total / 4) - 1));
    if (with_ssrc && total >= 8) {
      WriteBigEndian32(out.data() + 4, ssrc);
    }
    return out;
  }
  static std::vector<uint8_t> BuildRep(uint8_t pt, uint32_t ssrc, const uint8_t* extra,
                                       size_t extra_len, const std::vector<RtcpReportBlock>& blks) {
    const size_t rc = std::min<size_t>(blks.size(), 31);
    auto out = Make(static_cast<uint8_t>(rc), pt, ssrc, 8 + extra_len + rc * 24);
    std::copy_n(extra, extra_len, out.data() + 8);
    for (size_t i = 0; i < rc; ++i) {
      const auto& rb = blks[i];
      const uint32_t cl = uint32_t(std::clamp(rb.cumulative_lost, -0x800000, 0x7FFFFF)) & 0xFFFFFFu;
      Put32s(out.data() + 8 + extra_len + i * 24,
             {rb.source_ssrc, (uint32_t{rb.fraction_lost} << 24) | cl, rb.extended_high_seq_num,
              rb.jitter, rb.last_sr, rb.delay_since_last_sr});
    }
    return out;
  }
  static void ReadBlks(const uint8_t* src, uint8_t rc, std::vector<RtcpReportBlock>* out) {
    out->reserve(rc);
    for (uint8_t i = 0; i < rc; ++i, src += 24) {
      out->push_back({ReadBigEndian32(src), src[4], Sign24(ReadBigEndian24(src + 5)),
                      ReadBigEndian32(src + 8), ReadBigEndian32(src + 12),
                      ReadBigEndian32(src + 16), ReadBigEndian32(src + 20)});
    }
  }
};
}  // namespace detail
class RtcpSenderReport {
 public:
  uint32_t sender_ssrc = 0, ntp_seconds = 0, ntp_fractions = 0, rtp_timestamp = 0;
  uint32_t sender_packet_count = 0, sender_octet_count = 0;
  std::vector<RtcpReportBlock> report_blocks;
  std::vector<uint8_t> Build() const {
    uint8_t info[20];
    detail::RtcpIo::Put32s(info, {ntp_seconds, ntp_fractions, rtp_timestamp, sender_packet_count,
                                  sender_octet_count});
    return detail::RtcpIo::BuildRep(rtcp_type::kSenderReport, sender_ssrc, info, 20, report_blocks);
  }
  static std::optional<RtcpSenderReport> Parse(ArrayView<const uint8_t> p, uint8_t rc) {
    if (p.size() < 24 + static_cast<size_t>(rc) * 24) {
      return std::nullopt;
    }
    const uint8_t* r = p.data();
    RtcpSenderReport sr{ReadBigEndian32(r),      ReadBigEndian32(r + 4),  ReadBigEndian32(r + 8),
                        ReadBigEndian32(r + 12), ReadBigEndian32(r + 16), ReadBigEndian32(r + 20),
                        {}};
    detail::RtcpIo::ReadBlks(r + 24, rc, &sr.report_blocks);
    return sr;
  }
  constexpr uint32_t CompactNtp() const {
    return ((ntp_seconds & 0xFFFFu) << 16) | ((ntp_fractions >> 16) & 0xFFFFu);
  }
  static constexpr uint32_t CompactNtpFromTimestamp(Timestamp t) {
    const uint64_t us = static_cast<uint64_t>(t.us() >= 0 ? t.us() : 0);
    return (static_cast<uint32_t>((us / 1'000'000ULL) & 0xFFFFULL) << 16) |
           (static_cast<uint32_t>(((us % 1'000'000ULL) * 65536ULL) / 1'000'000ULL) & 0xFFFFu);
  }
};
class RtcpReceiverReport {
 public:
  uint32_t sender_ssrc = 0;
  std::vector<RtcpReportBlock> report_blocks;
  std::vector<uint8_t> Build() const {
    return detail::RtcpIo::BuildRep(201, sender_ssrc, nullptr, 0, report_blocks);
  }
  static std::optional<RtcpReceiverReport> Parse(ArrayView<const uint8_t> p, uint8_t rc) {
    if (p.size() < 4 + static_cast<size_t>(rc) * 24) {
      return std::nullopt;
    }
    RtcpReceiverReport rr{ReadBigEndian32(p.data()), {}};
    detail::RtcpIo::ReadBlks(p.data() + 4, rc, &rr.report_blocks);
    return rr;
  }
};
class RtcpSdes {
 public:
  struct Chunk {
    uint32_t ssrc = 0;
    std::string cname;
  };
  std::vector<Chunk> chunks;
  std::vector<uint8_t> Build() const {
    const size_t sc = std::min<size_t>(chunks.size(), 31);
    if (sc == 0) {
      return {};
    }
    auto out = detail::RtcpIo::Make(static_cast<uint8_t>(sc), rtcp_type::kSdes, 0, 4, false);
    for (size_t i = 0; i < sc; ++i) {
      const size_t off = out.size(), n = std::min<size_t>(chunks[i].cname.size(), 255);
      out.resize((off + 7 + n + 3) & ~size_t{3}, 0);
      WriteBigEndian32(out.data() + off, chunks[i].ssrc);
      out[off + 4] = 1;
      out[off + 5] = static_cast<uint8_t>(n);
      std::copy_n(chunks[i].cname.data(), n, reinterpret_cast<char*>(out.data() + off + 6));
    }
    WriteBigEndian16(out.data() + 2, static_cast<uint16_t>((out.size() / 4) - 1));
    return out;
  }
  static std::optional<RtcpSdes> Parse(ArrayView<const uint8_t> p, uint8_t source_count) {
    RtcpSdes sdes;
    for (uint8_t i = 0; i < source_count; ++i) {
      if (p.size() < 5) {
        return std::nullopt;
      }
      Chunk chunk{ReadBigEndian32(p.data()), {}};
      size_t off = 4;
      for (; off < p.size() && p[off] != 0; off += 2 + p[off + 1]) {
        if (off + 1 >= p.size() || off + 2 + p[off + 1] > p.size()) {
          return std::nullopt;
        }
        if (p[off] == 1) {
          chunk.cname.assign(reinterpret_cast<const char*>(p.data() + off + 2), p[off + 1]);
        }
      }
      if (off >= p.size() || ((off + 4) & ~size_t{3}) > p.size()) {
        return std::nullopt;
      }
      sdes.chunks.push_back(std::move(chunk));
      p = p.subview((off + 4) & ~size_t{3});
    }
    return sdes;
  }
};
class RtcpNack {
 public:
  uint32_t sender_ssrc = 0, media_ssrc = 0;
  std::vector<uint16_t> packet_ids;
  std::vector<uint8_t> Build() const {
    if (packet_ids.empty()) {
      return {};
    }
    std::vector<uint16_t> s = packet_ids;
    uint16_t a0 = s.front();
    for (uint16_t id : s) {
      a0 = AheadOf<uint16_t>(a0, id) ? id : a0;
    }
    std::sort(s.begin(), s.end(),
              [a0](uint16_t a, uint16_t b) { return uint16_t(a - a0) < uint16_t(b - a0); });
    s.erase(std::unique(s.begin(), s.end()), s.end());
    auto out = detail::RtcpIo::Make(1, rtcp_type::kRtpfb, sender_ssrc, 12);
    WriteBigEndian32(out.data() + 8, media_ssrc);
    for (size_t idx = 0, n_fci = 0; idx < s.size() && n_fci < 250; ++n_fci) {
      const uint16_t pid = s[idx++];
      uint16_t blp = 0;
      for (; idx < s.size() && uint16_t(s[idx] - pid) <= 16; ++idx) {
        blp |= static_cast<uint16_t>(1u << (uint16_t(s[idx] - pid) - 1));
      }
      out.resize(out.size() + 4);
      WriteBigEndian32(out.data() + out.size() - 4, (uint32_t{pid} << 16) | blp);
    }
    WriteBigEndian16(out.data() + 2, static_cast<uint16_t>((out.size() / 4) - 1));
    return out;
  }
  static std::optional<RtcpNack> Parse(ArrayView<const uint8_t> p) {
    if (p.size() < 12 || ((p.size() - 8) % 4) != 0) {
      return std::nullopt;
    }
    RtcpNack nack{ReadBigEndian32(p.data()), ReadBigEndian32(p.data() + 4), {}};
    for (size_t off = 8; off + 4 <= p.size() && nack.packet_ids.size() < 512; off += 4) {
      const uint16_t pid = ReadBigEndian16(p.data() + off);
      uint16_t blp = ReadBigEndian16(p.data() + off + 2);
      nack.packet_ids.push_back(pid);
      for (; blp != 0 && nack.packet_ids.size() < 512; blp &= uint16_t(blp - 1)) {
        nack.packet_ids.push_back(static_cast<uint16_t>(pid + __builtin_ctz(blp) + 1));
      }
    }
    return nack;
  }
};
class RtcpPli {
 public:
  uint32_t sender_ssrc = 0, media_ssrc = 0;
  std::vector<uint8_t> Build() const {
    auto out = detail::RtcpIo::Make(1, rtcp_type::kPsfb, sender_ssrc, 12);
    WriteBigEndian32(out.data() + 8, media_ssrc);
    return out;
  }
  static std::optional<RtcpPli> Parse(ArrayView<const uint8_t> p) {
    return p.size() == 8
               ? std::optional(RtcpPli{ReadBigEndian32(p.data()), ReadBigEndian32(p.data() + 4)})
               : std::nullopt;
  }
};
class RtcpFir {
 public:
  struct Request {
    uint32_t ssrc = 0;
    uint8_t command_seq_num = 0;
  };
  uint32_t sender_ssrc = 0, media_ssrc = 0;
  uint8_t command_seq_num = 0;
  std::vector<Request> requests;
  std::vector<uint8_t> Build() const {
    const size_t count = requests.empty() ? 1 : std::min<size_t>(requests.size(), 250);
    auto out = detail::RtcpIo::Make(4, rtcp_type::kPsfb, sender_ssrc, 12 + count * 8);
    for (size_t i = 0; i < count; ++i) {
      const Request req = requests.empty() ? Request{media_ssrc, command_seq_num} : requests[i];
      WriteBigEndian32(out.data() + 12 + i * 8, req.ssrc);
      out[16 + i * 8] = req.command_seq_num;
    }
    return out;
  }
  static std::optional<RtcpFir> Parse(ArrayView<const uint8_t> p) {
    if (p.size() < 16 || ((p.size() - 8) % 8) != 0) {
      return std::nullopt;
    }
    RtcpFir fir{ReadBigEndian32(p.data()), ReadBigEndian32(p.data() + 8), p[12], {}};
    for (size_t off = 8; off + 8 <= p.size(); off += 8) {
      fir.requests.push_back({ReadBigEndian32(p.data() + off), p[off + 4]});
    }
    return fir;
  }
};
class RtcpRemb {
 public:
  uint32_t sender_ssrc = 0;
  uint64_t bitrate_bps = 0;
  std::vector<uint32_t> ssrcs;
  std::vector<uint8_t> Build() const {
    const size_t count = std::min<size_t>(ssrcs.size(), 255);
    auto out = detail::RtcpIo::Make(15, rtcp_type::kPsfb, sender_ssrc, 20 + count * 4);
    std::memcpy(out.data() + 12, "REMB", 4);
    out[16] = static_cast<uint8_t>(count);
    const uint8_t exp = bitrate_bps > 0x3FFFFULL ? uint8_t(46 - __builtin_clzll(bitrate_bps)) : 0;
    WriteBigEndian24(out.data() + 17,
                     (uint32_t(exp) << 18) | uint32_t((bitrate_bps >> exp) & 0x3FFFFULL));
    for (size_t i = 0; i < count; ++i) {
      WriteBigEndian32(out.data() + 20 + i * 4, ssrcs[i]);
    }
    return out;
  }
  static std::optional<RtcpRemb> Parse(ArrayView<const uint8_t> p) {
    if (p.size() < 16 || std::memcmp(p.data() + 8, "REMB", 4) != 0 ||
        p.size() < 16 + static_cast<size_t>(p[12]) * 4) {
      return std::nullopt;
    }
    const uint32_t br = ReadBigEndian24(p.data() + 13);
    const uint8_t n = p[12], exp = static_cast<uint8_t>((br >> 18) & 0x3Fu);
    const uint64_t m = br & 0x3FFFFu;
    RtcpRemb remb{ReadBigEndian32(p.data()),
                  (exp >= 46 && m > 0) ? std::numeric_limits<uint64_t>::max() : (m << exp),
                  {}};
    remb.ssrcs.reserve(n);
    for (uint8_t i = 0; i < n; ++i) {
      remb.ssrcs.push_back(ReadBigEndian32(p.data() + 16 + i * 4));
    }
    return remb;
  }
};
class RtcpTransportFeedback {
 public:
  struct ReceivedPacket {
    uint16_t sequence_number = 0;
    Timestamp receive_time = Timestamp::MinusInfinity();
  };
  struct PacketStatus {
    uint16_t sequence_number = 0;
    Timestamp receive_time = Timestamp::PlusInfinity();
  };
  uint32_t sender_ssrc = 0, media_ssrc = 0;
  uint8_t feedback_seq = 0;
  void SetBase(uint16_t base_sequence, Timestamp ref_timestamp) {
    base_seq_ = base_sequence;
    full_ticks_ = ref_timestamp.us() / 64'000;
    base_ticks_ = detail::RtcpIo::Sign24(static_cast<uint32_t>(full_ticks_));
    has_base_ = true;
    num_seq_ = 0;
    pkts_.clear();
    slots_.clear();
  }
  bool AddReceivedPacket(uint16_t seq, Timestamp ts) {
    if (!has_base_) {
      SetBase(seq, ts);
    }
    const uint16_t off = static_cast<uint16_t>(seq - base_seq_);
    const int64_t qt = ts.us() / 250;
    const int64_t ref =
        pkts_.empty() ? (full_ticks_ * 256) : (pkts_.back().receive_time.us() / 250);
    if (off >= 8192 || qt - ref < -32768 || qt - ref > 32767) {
      return false;
    }
    const Timestamp q_ts = Timestamp::Micros(qt * 250);
    if (off >= slots_.size()) {
      slots_.resize(static_cast<size_t>(off) + 1, -1);
    }
    if (slots_[off] >= 0) {
      auto& ex = pkts_[static_cast<size_t>(slots_[off])];
      ex.receive_time = std::min(ex.receive_time, q_ts);
    } else {
      slots_[off] = static_cast<int32_t>(pkts_.size());
      pkts_.push_back({seq, q_ts});
      num_seq_ = std::max<uint16_t>(num_seq_, static_cast<uint16_t>(off + 1));
    }
    return true;
  }
  uint16_t base_seq_no() const { return base_seq_; }
  uint16_t num_seq_no() const { return num_seq_; }
  Timestamp BaseTime() const { return Timestamp::Micros(int64_t{base_ticks_} * 64'000); }
  const std::vector<ReceivedPacket>& received_packets() const { return pkts_; }
  std::vector<PacketStatus> AllPacketStatuses() const {
    std::vector<PacketStatus> out;
    out.reserve(num_seq_);
    for (uint16_t i = 0; i < num_seq_; ++i) {
      const int32_t idx = (i < slots_.size()) ? slots_[i] : -1;
      out.push_back({static_cast<uint16_t>(base_seq_ + i),
                     idx >= 0 ? pkts_[size_t(idx)].receive_time : Timestamp::PlusInfinity()});
    }
    return out;
  }
  std::vector<uint8_t> Build() const {
    if (!has_base_ || num_seq_ == 0 || num_seq_ > 8192) {
      return {};
    }
    uint8_t symbols[8192], deltas[16384];
    size_t d_len = 0;
    int64_t prev = full_ticks_ * 256;
    for (uint16_t i = 0; i < num_seq_; ++i) {
      const int32_t ridx = (i < slots_.size()) ? slots_[i] : -1;
      const Timestamp rx = ridx >= 0 ? pkts_[size_t(ridx)].receive_time : Timestamp::PlusInfinity();
      const int64_t d = rx.IsFinite() ? ((rx.us() / 250) - prev) : 99999;
      const bool big = !rx.IsFinite() || d < -32768 || d > 32767;
      const uint8_t s = ridx < 0 ? 0 : (big ? 3 : (uint8_t(d) == d ? 1 : 2));
      symbols[i] = s;
      if (s == 1) {
        deltas[d_len++] = static_cast<uint8_t>(d);
      } else if (s == 2) {
        WriteBigEndian16(deltas + d_len, static_cast<uint16_t>(static_cast<int16_t>(d)));
        d_len += 2;
      }
      prev += (s == 1 || s == 2) ? d : 0;
    }
    auto out = detail::RtcpIo::Make(15, rtcp_type::kRtpfb, sender_ssrc, 20);
    out.reserve(24 + num_seq_ / 2 + d_len);
    detail::RtcpIo::Put32s(out.data() + 8,
                           {media_ssrc, (uint32_t{base_seq_} << 16) | num_seq_,
                            ((uint32_t(base_ticks_) & 0xFFFFFFu) << 8) | feedback_seq});
    for (size_t idx = 0; idx < num_seq_;) {
      const size_t rem = num_seq_ - idx, v1 = std::min<size_t>(14, rem);
      size_t run = 1;
      while (run < rem && run < 0x1FFFu && symbols[idx + run] == symbols[idx]) {
        ++run;
      }
      const bool one_b =
          std::all_of(symbols + idx, symbols + idx + v1, [](uint8_t s) { return s <= 1; });
      const size_t v_cap = one_b ? v1 : std::min<size_t>(7, rem);
      uint16_t c = (run > v_cap || (run == rem && run >= v_cap))
                       ? uint16_t(((symbols[idx] & 3u) << 13) | run)
                       : (one_b ? 0x8000u : 0xC000u);
      if ((c & 0x8000u) == 0) {
        idx += run;
      } else {
        for (size_t k = 0; k < v_cap; ++k) {
          const size_t sh = one_b ? (13 - k) : (12 - k * 2);
          c |= uint16_t((symbols[idx + k] & (one_b ? 1u : 3u)) << sh);
        }
        idx += v_cap;
      }
      out.push_back(static_cast<uint8_t>(c >> 8));
      out.push_back(static_cast<uint8_t>(c & 0xFF));
    }
    out.insert(out.end(), deltas, deltas + d_len);
    const size_t pad = (4 - (out.size() & 3)) & 3;
    if (pad > 0) {
      out.resize(out.size() + pad, 0);
      out[0] |= 0x20;
      out.back() = static_cast<uint8_t>(pad);
    }
    WriteBigEndian16(out.data() + 2, static_cast<uint16_t>((out.size() / 4) - 1));
    return out;
  }
  static std::optional<RtcpTransportFeedback> Parse(ArrayView<const uint8_t> p) {
    const uint8_t* raw = p.data();
    const uint16_t n_seq = p.size() >= 16 ? ReadBigEndian16(raw + 10) : 0;
    if (n_seq == 0 || n_seq > 8192) {
      return std::nullopt;
    }
    RtcpTransportFeedback fb;
    fb.sender_ssrc = ReadBigEndian32(raw);
    fb.media_ssrc = ReadBigEndian32(raw + 4);
    fb.SetBase(ReadBigEndian16(raw + 8),
               Timestamp::Micros(int64_t{detail::RtcpIo::Sign24(ReadBigEndian24(raw + 12))} *
                                 64'000));
    fb.num_seq_ = n_seq;
    fb.feedback_seq = raw[15];
    uint8_t symbols[8192];
    size_t n_sym = 0, off = 16;
    while (n_sym < n_seq) {
      if (off + 2 > p.size()) {
        return std::nullopt;
      }
      const uint16_t chunk = ReadBigEndian16(raw + off);
      off += 2;
      if ((chunk & 0x8000u) == 0) {
        const size_t run = std::min<size_t>(chunk & 0x1FFFu, n_seq - n_sym);
        if (run == 0) {
          return std::nullopt;
        }
        std::memset(symbols + n_sym, static_cast<uint8_t>((chunk >> 13) & 3u), run);
        n_sym += run;
      } else {
        const bool one_b = (chunk & 0x4000u) == 0;
        const size_t cnt = std::min<size_t>(one_b ? 14 : 7, n_seq - n_sym);
        for (size_t k = 0; k < cnt; ++k) {
          const size_t sh = one_b ? (13 - k) : (12 - k * 2);
          symbols[n_sym++] = uint8_t((chunk >> sh) & (one_b ? 1u : 3u));
        }
      }
    }
    fb.slots_.assign(n_seq, -1);
    fb.pkts_.reserve(n_seq);
    int64_t cur = static_cast<int64_t>(fb.base_ticks_) * 256;
    for (uint16_t i = 0; i < n_seq; ++i) {
      if (symbols[i] == 0) {
        continue;
      }
      const size_t step = symbols[i] <= 2 ? symbols[i] : 0;
      if (off + step > p.size()) {
        return std::nullopt;
      }
      cur += (step == 1) ? int64_t{raw[off]} : (step == 2 ? ReadBigEndianSigned16(raw + off) : 0);
      off += step;
      fb.slots_[i] = static_cast<int32_t>(fb.pkts_.size());
      fb.pkts_.push_back({static_cast<uint16_t>(fb.base_seq_ + i),
                          step > 0 ? Timestamp::Micros(cur * 250) : Timestamp::MinusInfinity()});
    }
    return fb;
  }

 private:
  uint16_t base_seq_ = 0, num_seq_ = 0;
  int32_t base_ticks_ = 0;
  int64_t full_ticks_ = 0;
  bool has_base_ = false;
  std::vector<ReceivedPacket> pkts_;
  std::vector<int32_t> slots_;
};
struct ParsedCompoundRtcp {
  std::vector<RtcpSenderReport> sender_reports;
  std::vector<RtcpReceiverReport> receiver_reports;
  std::vector<RtcpSdes> sdes_packets;
  std::vector<RtcpNack> nacks;
  std::vector<RtcpPli> plis;
  std::vector<RtcpFir> firs;
  std::vector<RtcpRemb> rembs;
  std::vector<RtcpTransportFeedback> transport_feedbacks;
};
inline ParsedCompoundRtcp ParseCompoundRtcp(ArrayView<const uint8_t> data) {
  using Io = detail::RtcpIo;
  ParsedCompoundRtcp r;
  const uint8_t* raw = data.data();
  for (size_t off = 0; off + 4 <= data.size();) {
    const uint8_t b0 = raw[off], fmt = b0 & 0x1F, pt = raw[off + 1];
    const size_t len = (static_cast<size_t>(ReadBigEndian16(raw + off + 2)) + 1) * 4;
    if (((b0 >> 6) & 0x03) != 2 || off + len > data.size()) {
      break;
    }
    const uint8_t pad = ((b0 & 0x20) != 0 && len > 4) ? raw[off + len - 1] : 0;
    if (((b0 & 0x20) == 0) || (pad > 0 && pad <= len - 4)) {
      const ArrayView<const uint8_t> b(raw + off + 4, len - 4 - pad);
      Io::TryPush(pt == 200, &r.sender_reports, [&] { return RtcpSenderReport::Parse(b, fmt); });
      Io::TryPush(pt == 201, &r.receiver_reports,
                  [&] { return RtcpReceiverReport::Parse(b, fmt); });
      Io::TryPush(pt == 202, &r.sdes_packets, [&] { return RtcpSdes::Parse(b, fmt); });
      Io::TryPush(pt == 205 && fmt == 1, &r.nacks, [&] { return RtcpNack::Parse(b); });
      Io::TryPush(pt == 205 && fmt == 15, &r.transport_feedbacks,
                  [&] { return RtcpTransportFeedback::Parse(b); });
      Io::TryPush(pt == 206 && fmt == 1, &r.plis, [&] { return RtcpPli::Parse(b); });
      Io::TryPush(pt == 206 && fmt == 4, &r.firs, [&] { return RtcpFir::Parse(b); });
      Io::TryPush(pt == 206 && fmt == 15, &r.rembs, [&] { return RtcpRemb::Parse(b); });
    }
    off += len;
  }
  return r;
}
}  // namespace rtc

#endif  // SRC_MODULES_RTP_RTCP_RTCP_PACKETS_H_
