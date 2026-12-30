#include "modules/rtp_rtcp/rtcp_packets.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>

#include "api/video_types.h"
#include "modules/rtp_rtcp/byte_io.h"
#include "rtc_base/seq_num_unwrapper.h"

namespace rtc {

namespace {
constexpr int64_t kTwccDeltaScaleUs = 250;
constexpr int64_t kTwccBaseScaleUs = 64'000;

void WriteRtcpHeader(uint8_t* dst,
                     uint8_t fmt_or_count,
                     uint8_t pt,
                     size_t total_bytes) {
  dst[0] = static_cast<uint8_t>(0x80 | (fmt_or_count & 0x1F));
  dst[1] = pt;
  WriteBigEndian16(dst + 2, static_cast<uint16_t>((total_bytes / 4) - 1));
}

void WriteReportBlock(uint8_t* dst, const RtcpReportBlock& rb) {
  WriteBigEndian32(dst, rb.source_ssrc);
  dst[4] = rb.fraction_lost;
  const int32_t clamped_lost =
      std::clamp(rb.cumulative_lost, -0x800000, 0x7FFFFF);
  WriteBigEndian24(dst + 5, static_cast<uint32_t>(clamped_lost) & 0xFFFFFFu);
  WriteBigEndian32(dst + 8, rb.extended_high_seq_num);
  WriteBigEndian32(dst + 12, rb.jitter);
  WriteBigEndian32(dst + 16, rb.last_sr);
  WriteBigEndian32(dst + 20, rb.delay_since_last_sr);
}

RtcpReportBlock ReadReportBlock(const uint8_t* src) {
  RtcpReportBlock rb;
  rb.source_ssrc = ReadBigEndian32(src);
  rb.fraction_lost = src[4];
  uint32_t raw24 = ReadBigEndian24(src + 5);
  if ((raw24 & 0x800000u) != 0) {
    raw24 |= 0xFF000000u;
  }
  rb.cumulative_lost = static_cast<int32_t>(raw24);
  rb.extended_high_seq_num = ReadBigEndian32(src + 8);
  rb.jitter = ReadBigEndian32(src + 12);
  rb.last_sr = ReadBigEndian32(src + 16);
  rb.delay_since_last_sr = ReadBigEndian32(src + 20);
  return rb;
}
}  // namespace

// ======================= SR / RR 发送端与接收端报告 =======================

void RtcpSenderReport::SetVideoTiming(uint64_t unix_time_us, uint32_t anchor_timestamp,
                                      TimeDelta since_anchor) {
  SetTiming(unix_time_us, anchor_timestamp, since_anchor, 90000);
}

int64_t RtcpSenderReport::MediaTimeUs(uint32_t timestamp, int clock_rate) const {
  return int64_t(ntp_seconds) * 1000000 + ((uint64_t(ntp_fractions) * 1000000) >> 32) +
         int64_t(int32_t(timestamp - rtp_timestamp)) * 1000000 / clock_rate;
}

void RtcpSenderReport::SetTiming(uint64_t unix_time_us, uint32_t anchor_timestamp,
                                 TimeDelta since_anchor, int clock_rate) {
  // RFC 3550 第 6.4.1 节要求 NTP 和 RTP 两时钟指向同一时刻。
  ntp_seconds = static_cast<uint32_t>(unix_time_us / 1'000'000 + 2'208'988'800ULL);
  ntp_fractions = static_cast<uint32_t>(((unix_time_us % 1'000'000) << 32) / 1'000'000);
  rtp_timestamp =
      anchor_timestamp + (clock_rate == 90000 ? MicrosToRtp90kHz(since_anchor.us())
                                              : uint32_t(since_anchor.us() * clock_rate / 1000000));
}

std::vector<uint8_t> RtcpSenderReport::Build() const {
  const size_t rc = std::min<size_t>(report_blocks.size(), 31);
  const size_t total = 4 + 24 + rc * 24;
  std::vector<uint8_t> out(total, 0);
  WriteRtcpHeader(out.data(), static_cast<uint8_t>(rc),
                  rtcp_type::kSenderReport, total);
  WriteBigEndian32(out.data() + 4, sender_ssrc);
  WriteBigEndian32(out.data() + 8, ntp_seconds);
  WriteBigEndian32(out.data() + 12, ntp_fractions);
  WriteBigEndian32(out.data() + 16, rtp_timestamp);
  WriteBigEndian32(out.data() + 20, sender_packet_count);
  WriteBigEndian32(out.data() + 24, sender_octet_count);
  for (size_t i = 0; i < rc; ++i) {
    WriteReportBlock(out.data() + 28 + i * 24, report_blocks[i]);
  }
  return out;
}

std::optional<RtcpSenderReport> RtcpSenderReport::Parse(
    ArrayView<const uint8_t> payload,
    uint8_t report_count) {
  if (payload.size() < 24 + static_cast<size_t>(report_count) * 24) {
    return std::nullopt;
  }
  const uint8_t* raw = payload.data();
  RtcpSenderReport sr;
  sr.sender_ssrc = ReadBigEndian32(raw);
  sr.ntp_seconds = ReadBigEndian32(raw + 4);
  sr.ntp_fractions = ReadBigEndian32(raw + 8);
  sr.rtp_timestamp = ReadBigEndian32(raw + 12);
  sr.sender_packet_count = ReadBigEndian32(raw + 16);
  sr.sender_octet_count = ReadBigEndian32(raw + 20);
  for (uint8_t i = 0; i < report_count; ++i) {
    sr.report_blocks.push_back(ReadReportBlock(raw + 24 + i * 24));
  }
  return sr;
}

std::vector<uint8_t> RtcpReceiverReport::Build() const {
  const size_t rc = std::min<size_t>(report_blocks.size(), 31);
  const size_t total = 4 + 4 + rc * 24;
  std::vector<uint8_t> out(total, 0);
  WriteRtcpHeader(out.data(), static_cast<uint8_t>(rc),
                  rtcp_type::kReceiverReport, total);
  WriteBigEndian32(out.data() + 4, sender_ssrc);
  for (size_t i = 0; i < rc; ++i) {
    WriteReportBlock(out.data() + 8 + i * 24, report_blocks[i]);
  }
  return out;
}

std::optional<RtcpReceiverReport> RtcpReceiverReport::Parse(
    ArrayView<const uint8_t> payload,
    uint8_t report_count) {
  if (payload.size() < 4 + static_cast<size_t>(report_count) * 24) {
    return std::nullopt;
  }
  const uint8_t* raw = payload.data();
  RtcpReceiverReport rr;
  rr.sender_ssrc = ReadBigEndian32(raw);
  for (uint8_t i = 0; i < report_count; ++i) {
    rr.report_blocks.push_back(ReadReportBlock(raw + 4 + i * 24));
  }
  return rr;
}

std::vector<uint8_t> RtcpSdes::Build() const {
  const size_t sc = std::min<size_t>(chunks.size(), 31);
  if (sc == 0) {
    return {};
  }
  std::vector<uint8_t> out(4);
  auto item = [&](uint8_t type, const std::string& value) {
    const size_t n = std::min<size_t>(value.size(), 255);
    out.push_back(type);
    out.push_back(static_cast<uint8_t>(n));
    out.insert(out.end(), value.begin(), value.begin() + n);
  };
  for (size_t i = 0; i < sc; ++i) {
    const auto& chunk = chunks[i];
    out.resize(out.size() + 4);
    WriteBigEndian32(out.data() + out.size() - 4, chunk.ssrc);
    item(1, chunk.cname);
    if (!chunk.mid.empty())
      item(15, chunk.mid);
    // 每块至少包含一个结束字节，并补齐到 32 位。
    out.resize((out.size() + 4) & ~size_t{3});
  }
  WriteRtcpHeader(out.data(), static_cast<uint8_t>(sc), rtcp_type::kSdes, out.size());
  return out;
}

std::optional<RtcpSdes> RtcpSdes::Parse(ArrayView<const uint8_t> payload,
                                        uint8_t source_count) {
  RtcpSdes sdes;
  const uint8_t* raw = payload.data();
  const size_t len = payload.size();
  size_t off = 0;
  for (uint8_t i = 0; i < source_count; ++i) {
    if (off + 4 > len) {
      return std::nullopt;
    }
    Chunk chunk;
    chunk.ssrc = ReadBigEndian32(raw + off);
    off += 4;
    bool terminated = false;
    while (off < len) {
      const uint8_t item_type = raw[off++];
      if (item_type == 0) {
        // 每个描述块必须以零字节补齐到 32 位边界。
        while (off % 4 != 0) {
          if (off >= len || raw[off++] != 0) {
            return std::nullopt;
          }
        }
        terminated = true;
        break;
      }
      if (off >= len) {
        return std::nullopt;
      }
      const uint8_t item_len = raw[off++];
      if (off + item_len > len) {
        return std::nullopt;
      }
      if (item_type == 1) {
        chunk.cname.assign(reinterpret_cast<const char*>(raw + off), item_len);
      } else if (item_type == 15) {
        chunk.mid.assign(reinterpret_cast<const char*>(raw + off), item_len);
      }
      off += item_len;
    }
    if (!terminated || off > len) {
      return std::nullopt;
    }
    sdes.chunks.push_back(std::move(chunk));
  }
  if (off != len) {
    return std::nullopt;
  }
  return sdes;
}

// ======================= 通用 NACK 丢包重传请求（RFC 4585） =======================

std::vector<uint8_t> RtcpTmmb::Build() const {
  if ((!notification && items.empty()) || items.size() > (UINT16_MAX - 2) / 2)
    return {};
  std::vector<uint8_t> packet(12 + 8 * items.size());
  WriteRtcpHeader(packet.data(), notification ? 4 : 3, rtcp_type::kRtpfb, packet.size());
  WriteBigEndian32(packet.data() + 4, sender_ssrc);
  uint8_t* entry = packet.data() + 12;
  for (auto item : items) {
    if (item.overhead > 511)
      return {};
    uint32_t exponent = 0;
    while (item.bitrate_bps > 0x1ffff) {
      item.bitrate_bps >>= 1;
      ++exponent;
    }
    WriteBigEndian32(entry, item.ssrc);
    WriteBigEndian32(entry + 4, (exponent << 26) |
                                      (uint32_t(item.bitrate_bps) << 9) | item.overhead);
    entry += 8;
  }
  return packet;
}

std::optional<RtcpTmmb> RtcpTmmb::Parse(ArrayView<const uint8_t> payload, bool notification) {
  if (payload.size() < (notification ? 8u : 16u) || payload.size() % 8 ||
      ReadBigEndian32(payload.data() + 4) != 0)
    return std::nullopt;
  RtcpTmmb packet{ReadBigEndian32(payload.data()), notification, {}};
  for (size_t i = 8; i < payload.size(); i += 8) {
    const uint32_t word = ReadBigEndian32(payload.data() + i + 4);
    const uint32_t exponent = word >> 26;
    const uint64_t mantissa = (word >> 9) & 0x1ffff;
    const uint64_t bps = mantissa > (UINT64_MAX >> exponent) ? UINT64_MAX : mantissa << exponent;
    packet.items.push_back({ReadBigEndian32(payload.data() + i), bps, uint16_t(word & 511)});
  }
  return packet;
}

std::vector<uint8_t> RtcpNack::Build() const {
  if (packet_ids.empty()) {
    return {};
  }

  std::vector<uint16_t> sorted = packet_ids;
  uint16_t anchor = sorted.front();
  for (uint16_t id : sorted) {
    if (AheadOf<uint16_t>(anchor, id)) {
      anchor = id;
    }
  }
  std::sort(sorted.begin(), sorted.end(), [anchor](uint16_t a, uint16_t b) {
    return static_cast<uint16_t>(a - anchor) <
           static_cast<uint16_t>(b - anchor);
  });
  sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());

  struct FciItem {
    uint16_t pid;
    uint16_t blp;
  };
  std::vector<FciItem> fcis;
  size_t idx = 0;
  while (idx < sorted.size() && fcis.size() < 250) {
    const uint16_t pid = sorted[idx];
    uint16_t blp = 0;
    ++idx;
    while (idx < sorted.size()) {
      const uint16_t diff = static_cast<uint16_t>(sorted[idx] - pid);
      if (diff >= 1 && diff <= 16) {
        blp |= static_cast<uint16_t>(1u << (diff - 1));
        ++idx;
      } else {
        break;
      }
    }
    fcis.push_back(FciItem{pid, blp});
  }

  const size_t total = 12 + fcis.size() * 4;
  std::vector<uint8_t> out(total, 0);
  WriteRtcpHeader(out.data(), 1, rtcp_type::kRtpfb, total);
  WriteBigEndian32(out.data() + 4, sender_ssrc);
  WriteBigEndian32(out.data() + 8, media_ssrc);
  for (size_t i = 0; i < fcis.size(); ++i) {
    WriteBigEndian16(out.data() + 12 + i * 4, fcis[i].pid);
    WriteBigEndian16(out.data() + 14 + i * 4, fcis[i].blp);
  }
  return out;
}

std::optional<RtcpNack> RtcpNack::Parse(ArrayView<const uint8_t> payload) {
  if (payload.size() < 12 || ((payload.size() - 8) % 4) != 0) {
    return std::nullopt;
  }
  constexpr size_t kMaxParsedNackIds = 512;
  const uint8_t* raw = payload.data();
  RtcpNack nack;
  nack.sender_ssrc = ReadBigEndian32(raw);
  nack.media_ssrc = ReadBigEndian32(raw + 4);
  for (size_t off = 8;
       off + 4 <= payload.size() && nack.packet_ids.size() < kMaxParsedNackIds;
       off += 4) {
    const uint16_t pid = ReadBigEndian16(raw + off);
    const uint16_t blp = ReadBigEndian16(raw + off + 2);
    nack.packet_ids.push_back(pid);
    for (uint16_t bit = 0;
         bit < 16 && nack.packet_ids.size() < kMaxParsedNackIds; ++bit) {
      if ((blp & (1u << bit)) != 0) {
        nack.packet_ids.push_back(static_cast<uint16_t>(pid + bit + 1));
      }
    }
  }
  return nack;
}

// ======================= PLI / FIR 关键帧请求 =======================

std::vector<uint8_t> RtcpPli::Build() const {
  std::vector<uint8_t> out(12, 0);
  WriteRtcpHeader(out.data(), 1, rtcp_type::kPsfb, 12);
  WriteBigEndian32(out.data() + 4, sender_ssrc);
  WriteBigEndian32(out.data() + 8, media_ssrc);
  return out;
}

std::optional<RtcpPli> RtcpPli::Parse(ArrayView<const uint8_t> payload) {
  // RFC 4585 第 6.3.1 节：PLI 不携带额外 FCI，载荷长度固定为 8 字节（sender_ssrc + media_ssrc）。
  if (payload.size() != 8) {
    return std::nullopt;
  }
  RtcpPli pli;
  pli.sender_ssrc = ReadBigEndian32(payload.data());
  pli.media_ssrc = ReadBigEndian32(payload.data() + 4);
  return pli;
}

std::vector<uint8_t> RtcpFir::Build() const {
  if (requests.empty()) {
    std::vector<uint8_t> out(20, 0);
    WriteRtcpHeader(out.data(), 4, rtcp_type::kPsfb, 20);
    WriteBigEndian32(out.data() + 4, sender_ssrc);
    WriteBigEndian32(out.data() + 8, 0);
    WriteBigEndian32(out.data() + 12, media_ssrc);
    out[16] = command_seq_num;
    return out;
  }
  const size_t count = std::min<size_t>(requests.size(), 250);
  const size_t total = 12 + count * 8;
  std::vector<uint8_t> out(total, 0);
  WriteRtcpHeader(out.data(), 4, rtcp_type::kPsfb, total);
  WriteBigEndian32(out.data() + 4, sender_ssrc);
  WriteBigEndian32(out.data() + 8, 0);
  for (size_t i = 0; i < count; ++i) {
    WriteBigEndian32(out.data() + 12 + i * 8, requests[i].ssrc);
    out[16 + i * 8] = requests[i].command_seq_num;
  }
  return out;
}

std::optional<RtcpFir> RtcpFir::Parse(ArrayView<const uint8_t> payload) {
  if (payload.size() < 16 || ((payload.size() - 8) % 8) != 0 ||
      ReadBigEndian32(payload.data() + 4) != 0) {
    return std::nullopt;
  }
  RtcpFir fir;
  fir.sender_ssrc = ReadBigEndian32(payload.data());
  for (size_t off = 8; off + 8 <= payload.size(); off += 8) {
    Request req;
    req.ssrc = ReadBigEndian32(payload.data() + off);
    req.command_seq_num = payload[off + 4];
    fir.requests.push_back(req);
  }
  if (fir.requests.empty()) {
    return std::nullopt;
  }
  fir.media_ssrc = fir.requests.front().ssrc;
  fir.command_seq_num = fir.requests.front().command_seq_num;
  return fir;
}

std::vector<uint8_t> RtcpRemb::Build() const {
  const size_t count = std::min<size_t>(ssrcs.size(), 255);
  const size_t total = 20 + count * 4;
  std::vector<uint8_t> out(total, 0);
  WriteRtcpHeader(out.data(), 15, rtcp_type::kPsfb, total);
  WriteBigEndian32(out.data() + 4, sender_ssrc);
  WriteBigEndian32(out.data() + 8, 0);
  out[12] = 'R';
  out[13] = 'E';
  out[14] = 'M';
  out[15] = 'B';
  out[16] = static_cast<uint8_t>(count);

  uint64_t mantissa = bitrate_bps;
  uint8_t exp = 0;
  while (mantissa > 0x3FFFFULL && exp < 63) {
    mantissa >>= 1;
    ++exp;
  }
  if (mantissa > 0x3FFFFULL) {
    mantissa = 0x3FFFFULL;
  }
  const uint32_t br_word =
      (static_cast<uint32_t>(exp & 0x3Fu) << 18) |
      static_cast<uint32_t>(mantissa & 0x3FFFFULL);
  out[17] = static_cast<uint8_t>((br_word >> 16) & 0xFFu);
  out[18] = static_cast<uint8_t>((br_word >> 8) & 0xFFu);
  out[19] = static_cast<uint8_t>(br_word & 0xFFu);
  for (size_t i = 0; i < count; ++i) {
    WriteBigEndian32(out.data() + 20 + i * 4, ssrcs[i]);
  }
  return out;
}

std::optional<RtcpRemb> RtcpRemb::Parse(ArrayView<const uint8_t> payload) {
  if (payload.size() < 16) {
    return std::nullopt;
  }
  if (payload[8] != 'R' || payload[9] != 'E' || payload[10] != 'M' ||
      payload[11] != 'B') {
    return std::nullopt;
  }
  const uint8_t num_ssrc = payload[12];
  if (payload.size() != 16 + static_cast<size_t>(num_ssrc) * 4 ||
      ReadBigEndian32(payload.data() + 4) != 0) {
    return std::nullopt;
  }
  const uint8_t exp = (payload[13] >> 2) & 0x3Fu;
  const uint64_t mantissa =
      (static_cast<uint64_t>(payload[13] & 0x03u) << 16) |
      (static_cast<uint64_t>(payload[14]) << 8) |
      static_cast<uint64_t>(payload[15]);

  RtcpRemb remb;
  remb.sender_ssrc = ReadBigEndian32(payload.data());
  if (mantissa > (std::numeric_limits<uint64_t>::max() >> exp)) {
    remb.bitrate_bps = std::numeric_limits<uint64_t>::max();
  } else {
    remb.bitrate_bps = mantissa << exp;
  }
  remb.ssrcs.reserve(num_ssrc);
  for (uint8_t i = 0; i < num_ssrc; ++i) {
    remb.ssrcs.push_back(ReadBigEndian32(payload.data() + 16 + i * 4));
  }
  return remb;
}

// ======================= TWCC TransportFeedback 传输层反馈（FMT=15） =======================

void RtcpTransportFeedback::SetBase(uint16_t base_sequence,
                                    Timestamp ref_timestamp) {
  base_seq_no_ = base_sequence;
  full_base_ticks_ = ref_timestamp.us() / kTwccBaseScaleUs;
  uint32_t raw_ref = static_cast<uint32_t>(full_base_ticks_) & 0xFFFFFFu;
  if ((raw_ref & 0x800000u) != 0) {
    raw_ref |= 0xFF000000u;
  }
  base_time_ticks_ = static_cast<int32_t>(raw_ref);
  has_base_ = true;
  num_seq_no_ = 0;
  received_packets_.clear();
}

Timestamp RtcpTransportFeedback::BaseTime() const {
  return Timestamp::Micros(static_cast<int64_t>(base_time_ticks_) *
                           kTwccBaseScaleUs);
}

bool RtcpTransportFeedback::AddReceivedPacket(uint16_t sequence_number,
                                              Timestamp timestamp) {
  if (!has_base_) {
    SetBase(sequence_number, timestamp);
  }
  const uint16_t offset = static_cast<uint16_t>(sequence_number - base_seq_no_);
  if (offset >= 8192) {
    return false;
  }
  const int64_t quantized_us =
      (timestamp.us() / kTwccDeltaScaleUs) * kTwccDeltaScaleUs;
  const Timestamp quantized_ts = Timestamp::Micros(quantized_us);
  const auto pos = std::lower_bound(
      received_packets_.begin(), received_packets_.end(), offset,
      [this](const ReceivedPacket& pkt, uint16_t index) {
        return static_cast<uint16_t>(pkt.sequence_number - base_seq_no_) < index;
      });
  const bool duplicate = pos != received_packets_.end() &&
                         pos->sequence_number == sequence_number;
  if (duplicate && quantized_ts >= pos->receive_time) {
    return true;
  }
  // 乱序插入会同时改变两侧的增量，超出有符号 16 位时须另起报告。
  const int64_t prev_ticks = pos == received_packets_.begin()
                                 ? full_base_ticks_ * (kTwccBaseScaleUs / kTwccDeltaScaleUs)
                                 : (pos - 1)->receive_time.us() / kTwccDeltaScaleUs;
  const int64_t ticks = quantized_us / kTwccDeltaScaleUs;
  const auto next = duplicate ? pos + 1 : pos;
  auto fits = [](int64_t delta) { return delta >= -32768 && delta <= 32767; };
  if (!fits(ticks - prev_ticks) ||
      (next != received_packets_.end() &&
       !fits(next->receive_time.us() / kTwccDeltaScaleUs - ticks))) {
    return false;
  }
  if (duplicate) {
    pos->receive_time = quantized_ts;
    return true;
  }
  received_packets_.insert(pos, ReceivedPacket{sequence_number, quantized_ts});
  num_seq_no_ = std::max<uint16_t>(num_seq_no_, static_cast<uint16_t>(offset + 1));
  return true;
}

std::vector<RtcpTransportFeedback::PacketStatus>
RtcpTransportFeedback::AllPacketStatuses() const {
  std::vector<PacketStatus> out;
  out.reserve(num_seq_no_);
  for (uint16_t i = 0; i < num_seq_no_; ++i) {
    out.push_back({static_cast<uint16_t>(base_seq_no_ + i),
                   Timestamp::PlusInfinity()});
  }
  for (const auto& pkt : received_packets_) {
    out[static_cast<uint16_t>(pkt.sequence_number - base_seq_no_)].receive_time =
        pkt.receive_time;
  }
  return out;
}

std::vector<uint8_t> RtcpTransportFeedback::Build() const {
  if (!has_base_ || num_seq_no_ == 0) {
    return {};
  }

  std::vector<uint8_t> symbols;
  symbols.reserve(num_seq_no_);
  std::vector<uint8_t> deltas;
  deltas.reserve(received_packets_.size() * 2);

  // 使用未截断的 64 位基准刻度计算相邻包到达增量，避免主机运行超过 6.21 天时发生 24 位回绕溢出。
  int64_t prev_ticks =
      full_base_ticks_ * (kTwccBaseScaleUs / kTwccDeltaScaleUs);

  for (const auto& status : AllPacketStatuses()) {
    if (!status.receive_time.IsFinite()) {
      symbols.push_back(0);
      continue;
    }
    const int64_t cur_ticks = status.receive_time.us() / kTwccDeltaScaleUs;
    const int64_t raw_delta = cur_ticks - prev_ticks;
    if (raw_delta < -32768 || raw_delta > 32767) {
      return {};
    }
    prev_ticks = cur_ticks;
    if (raw_delta >= 0 && raw_delta <= 255) {
      symbols.push_back(1);
      deltas.push_back(static_cast<uint8_t>(raw_delta));
    } else {
      symbols.push_back(2);
      uint8_t b[2];
      WriteBigEndian16(b, static_cast<uint16_t>(raw_delta));
      deltas.push_back(b[0]);
      deltas.push_back(b[1]);
    }
  }

  std::vector<uint16_t> chunks;
  size_t idx = 0;
  while (idx < symbols.size()) {
    const size_t rem = symbols.size() - idx;
    const uint8_t first_sym = symbols[idx];
    size_t run_len = 1;
    while (run_len < rem && run_len < 0x1FFFu &&
           symbols[idx + run_len] == first_sym) {
      ++run_len;
    }

    const size_t vec1_cap = std::min<size_t>(14, rem);
    bool can_use_1bit = true;
    for (size_t k = 0; k < vec1_cap; ++k) {
      if (symbols[idx + k] > 1) {
        can_use_1bit = false;
        break;
      }
    }

    const size_t vector_cap = can_use_1bit ? vec1_cap : std::min<size_t>(7, rem);
    if (run_len > vector_cap || (run_len == rem && run_len >= vector_cap)) {
      // Run-Length Chunk: [0 (1b) | S (2b) | Run Length (13b)]
      const uint16_t chunk = static_cast<uint16_t>(
          ((static_cast<uint16_t>(first_sym) & 0x03u) << 13) |
          static_cast<uint16_t>(run_len));
      chunks.push_back(chunk);
      idx += run_len;
    } else if (can_use_1bit) {
      // 1-bit Status Vector Chunk: [10 (2b) | S_0..S_13 (14b)]
      uint16_t chunk = 0x8000u;
      for (size_t k = 0; k < vec1_cap; ++k) {
        chunk |=
            static_cast<uint16_t>((symbols[idx + k] & 0x01u) << (13 - k));
      }
      chunks.push_back(chunk);
      idx += vec1_cap;
    } else {
      // 2-bit Status Vector Chunk: [11 (2b) | S_0..S_6 (14b)]
      const size_t vec2_cap = std::min<size_t>(7, rem);
      uint16_t chunk = 0xC000u;
      for (size_t k = 0; k < vec2_cap; ++k) {
        chunk |= static_cast<uint16_t>((symbols[idx + k] & 0x03u)
                                       << (12 - k * 2));
      }
      chunks.push_back(chunk);
      idx += vec2_cap;
    }
  }

  const size_t unpadded = 20 + chunks.size() * 2 + deltas.size();
  const size_t total = (unpadded + 3) & ~size_t{3};
  const size_t pad_bytes = total - unpadded;

  std::vector<uint8_t> out(total, 0);
  WriteRtcpHeader(out.data(), 15, rtcp_type::kRtpfb, total);
  if (pad_bytes > 0) {
    out[0] |= 0x20;
    out[total - 1] = static_cast<uint8_t>(pad_bytes);
  }
  WriteBigEndian32(out.data() + 4, sender_ssrc);
  WriteBigEndian32(out.data() + 8, media_ssrc);
  WriteBigEndian16(out.data() + 12, base_seq_no_);
  WriteBigEndian16(out.data() + 14, num_seq_no_);
  WriteBigEndian24(out.data() + 16,
                   static_cast<uint32_t>(base_time_ticks_) & 0xFFFFFFu);
  out[19] = feedback_seq;

  size_t offset = 20;
  for (uint16_t c : chunks) {
    WriteBigEndian16(out.data() + offset, c);
    offset += 2;
  }
  if (!deltas.empty()) {
    std::memcpy(out.data() + offset, deltas.data(), deltas.size());
  }
  return out;
}

std::optional<RtcpTransportFeedback> RtcpTransportFeedback::Parse(
    ArrayView<const uint8_t> payload) {
  if (payload.size() < 16) {
    return std::nullopt;
  }
  const uint8_t* raw = payload.data();
  const size_t len = payload.size();

  RtcpTransportFeedback fb;
  fb.sender_ssrc = ReadBigEndian32(raw);
  fb.media_ssrc = ReadBigEndian32(raw + 4);
  fb.base_seq_no_ = ReadBigEndian16(raw + 8);
  fb.num_seq_no_ = ReadBigEndian16(raw + 10);
  // 限制单包 TWCC 最大状态跨度为 8192，防御恶意 Run-Length=65535 报文放大攻击。
  if (fb.num_seq_no_ == 0 || fb.num_seq_no_ > 8192) {
    return std::nullopt;
  }

  uint32_t raw_ref = ReadBigEndian24(raw + 12);
  if ((raw_ref & 0x800000u) != 0) {
    raw_ref |= 0xFF000000u;
  }
  fb.base_time_ticks_ = static_cast<int32_t>(raw_ref);
  fb.full_base_ticks_ = fb.base_time_ticks_;
  fb.feedback_seq = raw[15];
  fb.has_base_ = true;

  std::vector<uint8_t> symbols;
  symbols.reserve(fb.num_seq_no_);
  size_t offset = 16;

  while (symbols.size() < fb.num_seq_no_) {
    if (offset + 2 > len) {
      return std::nullopt;
    }
    const uint16_t chunk = ReadBigEndian16(raw + offset);
    offset += 2;

    if ((chunk & 0x8000u) == 0) {
      const uint8_t sym = static_cast<uint8_t>((chunk >> 13) & 0x03u);
      const size_t run_len = chunk & 0x1FFFu;
      if (run_len == 0 || run_len > fb.num_seq_no_ - symbols.size()) {
        return std::nullopt;
      }
      symbols.insert(symbols.end(), run_len, sym);
    } else if ((chunk & 0x4000u) == 0) {
      const size_t count =
          std::min<size_t>(14, fb.num_seq_no_ - symbols.size());
      for (size_t k = 0; k < count; ++k) {
        const uint8_t sym = (chunk >> (13 - k)) & 0x01u;
        symbols.push_back(sym);
      }
    } else {
      const size_t count = std::min<size_t>(7, fb.num_seq_no_ - symbols.size());
      for (size_t k = 0; k < count; ++k) {
        const uint8_t sym =
            static_cast<uint8_t>((chunk >> (12 - k * 2)) & 0x03u);
        symbols.push_back(sym);
      }
    }
  }

  int64_t cur_ticks = static_cast<int64_t>(fb.base_time_ticks_) *
                      (kTwccBaseScaleUs / kTwccDeltaScaleUs);

  for (uint16_t i = 0; i < fb.num_seq_no_; ++i) {
    const uint8_t sym = symbols[i];
    const uint16_t seq = static_cast<uint16_t>(fb.base_seq_no_ + i);
    if (sym == 0) {
      continue;
    } else if (sym == 1) {
      if (offset + 1 > len) {
        return std::nullopt;
      }
      cur_ticks += raw[offset];
      offset += 1;
      fb.received_packets_.push_back(
          ReceivedPacket{seq, Timestamp::Micros(cur_ticks * kTwccDeltaScaleUs)});
    } else if (sym == 2) {
      if (offset + 2 > len) {
        return std::nullopt;
      }
      const int16_t delta = ReadBigEndianSigned16(raw + offset);
      offset += 2;
      cur_ticks += delta;
      fb.received_packets_.push_back(
          ReceivedPacket{seq, Timestamp::Micros(cur_ticks * kTwccDeltaScaleUs)});
    } else {
      // 传输层反馈草案第 3.1.1 节将状态 11 保留。
      return std::nullopt;
    }
  }
  if (len - offset > 3 ||
      !std::all_of(raw + offset, raw + len, [](uint8_t b) { return b == 0; })) {
    return std::nullopt;
  }
  return fb;
}

// ======================= 复合 RTCP 报文解析器 =======================

ParsedCompoundRtcp ParseCompoundRtcp(ArrayView<const uint8_t> data) {
  ParsedCompoundRtcp res;
  const uint8_t* raw = data.data();
  const size_t len = data.size();
  size_t offset = 0;

  while (offset + 4 <= len) {
    const uint8_t b0 = raw[offset];
    const uint8_t version = (b0 >> 6) & 0x03;
    if (version != 2) {
      return {};
    }

    const bool has_padding = (b0 & 0x20) != 0;
    const uint8_t fmt_or_rc = b0 & 0x1F;
    const uint8_t pt = raw[offset + 1];
    const size_t pkt_bytes =
        (static_cast<size_t>(ReadBigEndian16(raw + offset + 2)) + 1) * 4;
    if (offset + pkt_bytes > len) {
      return {};
    }

    size_t payload_len = pkt_bytes - 4;
    if (has_padding) {
      if (payload_len == 0 || offset + pkt_bytes != len) {
        return {};
      }
      const uint8_t pad = raw[offset + pkt_bytes - 1];
      if (pad == 0 || pad > payload_len) {
        return {};
      }
      payload_len -= pad;
    }
    const ArrayView<const uint8_t> body(raw + offset + 4, payload_len);

    // 跳过无法识别的扩展类型。已知报文格式不完整时不交付前缀的控制指令。
    auto append = [](auto& items, auto parsed) {
      if (!parsed) {
        return false;
      }
      items.push_back(std::move(*parsed));
      return true;
    };
    bool valid = true;
    switch (pt) {
      case rtcp_type::kSenderReport:
        valid = append(res.sender_reports, RtcpSenderReport::Parse(body, fmt_or_rc));
        break;
      case rtcp_type::kReceiverReport:
        valid = append(res.receiver_reports, RtcpReceiverReport::Parse(body, fmt_or_rc));
        break;
      case rtcp_type::kSdes:
        valid = append(res.sdes_packets, RtcpSdes::Parse(body, fmt_or_rc));
        break;
      case rtcp_type::kBye: {
        const size_t bytes = 4u * fmt_or_rc;
        valid = body.size() >= bytes &&
                (body.size() == bytes || body[bytes] < body.size() - bytes);
        if (valid)
          for (size_t i = 0; i < bytes; i += 4)
            res.bye_sources.push_back(ReadBigEndian32(body.data() + i));
        break;
      }
      case rtcp_type::kRtpfb:
        if (fmt_or_rc == 1) {
          valid = append(res.nacks, RtcpNack::Parse(body));
        } else if (fmt_or_rc == 3 || fmt_or_rc == 4) {
          valid = append(res.tmmb, RtcpTmmb::Parse(body, fmt_or_rc == 4));
        } else if (fmt_or_rc == 15) {
          valid = append(res.transport_feedbacks, RtcpTransportFeedback::Parse(body));
        }
        break;
      case rtcp_type::kPsfb:
        if (fmt_or_rc == 1) {
          valid = append(res.plis, RtcpPli::Parse(body));
        } else if (fmt_or_rc == 4) {
          valid = append(res.firs, RtcpFir::Parse(body));
        } else if (fmt_or_rc == 15 && body.size() >= 12 &&
                   std::memcmp(body.data() + 8, "REMB", 4) == 0) {
          valid = append(res.rembs, RtcpRemb::Parse(body));
        }
        break;
      default:
        break;
    }
    if (!valid) {
      return {};
    }
    offset += pkt_bytes;
  }
  if (offset != len) {
    return {};
  }
  return res;
}

}  // namespace rtc
