#include "modules/audio_coding/audio_codec.h"

#include <g722_codec.h>
#include <opus_multistream.h>

#include <algorithm>
#include <cmath>
#include <numeric>

#include "modules/rtp_rtcp/byte_io.h"

namespace rtc {
namespace {
constexpr unsigned char kSurround[] = {0, 4, 1, 2, 3, 5};
constexpr unsigned char kStereo[] = {0, 1};
constexpr int kTaps = 32;

// G.711 对数压扩，分别使用 A 律交替反转和 μ 律偏置。
uint8_t Compand(int x, bool alaw) {
  int mask = (x < 0 ? 0x7f : 0xff) ^ (alaw ? 0x2a : 0);
  int a = std::min(32767, (x < 0 ? -x - int(alaw) : x) + (alaw ? 0 : 132));
  int seg = 0;
  while (a >= (256 << seg))
    ++seg;
  return mask ^ ((seg << 4) | ((a >> (seg + 3 + int(alaw && !seg))) & 15));
}
int16_t Decompand(uint8_t code, bool alaw) {
  code ^= alaw ? 0x55 : 0xff;
  int seg = (code >> 4) & 7;
  int x = alaw ? (((code & 15) * 16 + 8 + (seg ? 256 : 0)) << std::max(0, seg - 1))
               : (((code & 15) * 8 + 132) << seg) - 132;
  return (bool(code & 128) == alaw) ? x : -x;
}
}  // 匿名命名空间

bool ValidAudioConfig(const AudioConfig& c) {
  return c.direction >= RTC_AUDIO_DISABLED && c.direction <= RTC_AUDIO_SEND_RECV &&
         (c.playout == RTC_AUDIO_PULL || c.playout == RTC_AUDIO_CALLBACK) &&
         c.codec >= RTC_AUDIO_OPUS && c.codec <= RTC_AUDIO_MULTIOPUS &&
         (c.sample_rate_hz == 8000 || c.sample_rate_hz == 16000 || c.sample_rate_hz == 32000 ||
          c.sample_rate_hz == 48000) &&
         (c.channels == 1 || c.channels == 2 || c.channels == 6) && c.bitrate_bps >= 6000 &&
         c.bitrate_bps <= 510000 &&
         (c.packet_ms == 10 || c.packet_ms == 20 || c.packet_ms == 40 || c.packet_ms == 60) &&
         c.min_delay_ms >= 0 && c.min_delay_ms <= 10000 && c.max_delay_ms <= 10000 &&
         (!c.max_delay_ms || c.max_delay_ms >= c.min_delay_ms) && c.max_packets > 0 &&
         c.max_packets <= 10000;
}

int16_t ClipSample(double value) {
  return static_cast<int16_t>(std::lround(std::clamp(value, -32768., 32767.)));
}
uint8_t AudioLevel(ArrayView<const int16_t> samples) {
  if (samples.empty())
    return 127;
  double sum = 0;
  for (double v : samples)
    sum += v * v;
  return sum == 0
             ? 127
             : static_cast<uint8_t>(std::clamp(
                   std::lround(10 * std::log10(1073741824. * samples.size() / sum)), 0L, 127L));
}

std::vector<int16_t> PcmConverter::Convert(ArrayView<const int16_t> in, const AudioFormat& f,
                                           int rate, int ch) {
  int n = static_cast<int>(in.size()) / f.channels;
  std::vector<int16_t> remix(n * ch);
  for (int i = 0; i < n; ++i) {
    const auto* s = in.data() + i * f.channels;
    if (ch == 1)
      remix[i] = std::accumulate(s, s + f.channels, 0) / f.channels;
    else
      for (int j = 0; j < ch; ++j)
        remix[i * ch + j] = s[j % f.channels];
  }
  if (rate == f.rate) {
    from_ = 0;
    return remix;
  }
  int phases = rate / std::gcd(rate, f.rate);
  if (from_ != f.rate || to_ != rate || channels_ != ch) {
    from_ = f.rate;
    to_ = rate;
    channels_ = ch;
    history_.assign(kTaps * ch, 0);
    taps_.resize(phases * kTaps);
    double cutoff = std::min(1., double(rate) / f.rate) * 0.95;
    for (int p = 0; p < phases; ++p) {
      auto* h = taps_.data() + kTaps * p;
      double gain = 0;
      for (int k = 0; k < kTaps; ++k) {
        double x = 3.141592653589793 * (k - 16. + double(p) / phases);
        h[k] = (std::abs(x) < 1e-10 ? cutoff : std::sin(x * cutoff) / x) *
               (.5 + .5 * std::cos(x / 16));
        gain += h[k];
      }
      for (int k = 0; k < kTaps; ++k)
        h[k] /= gain;
    }
  }
  history_.insert(history_.end(), remix.begin(), remix.end());
  int frames = n * rate / f.rate;
  std::vector<int16_t> result(frames * ch);
  for (int i = 0; i < frames; ++i) {
    int pos = (i * f.rate) / rate + kTaps;
    int phase = (i * f.rate % rate) * phases / rate;
    for (int j = 0; j < ch; ++j) {
      double value = 0;
      for (int k = 0; k < kTaps; ++k)
        value += history_[(pos - k) * ch + j] * taps_[phase * kTaps + k];
      result[i * ch + j] = ClipSample(value);
    }
  }
  history_.erase(history_.begin(), history_.begin() + n * ch);
  return result;
}

int AudioDuration(const AudioPacket& p) {
  if (p.data.empty() || p.data.size() > 65535)
    return 0;
  int n = static_cast<int>(p.data.size());
  if (p.format.opus())
    return std::max(0, opus_packet_get_nb_samples(p.data.data(), n, 48000));
  if (p.format.codec == RTC_AUDIO_G722)
    return n * 2;
  if (p.format.codec == RTC_AUDIO_L16)
    return n % (2 * p.format.channels) ? 0 : n / (2 * p.format.channels);
  if (p.format.codec == RTC_AUDIO_CN) {
    // RFC 3389 保留最高电平位与反射系数索引 255。
    if ((p.data[0] & 128) ||
        std::find(p.data.begin() + 1, p.data.end(), 255) != p.data.end())
      return 0;
    return p.format.rate / 100;
  }
  return n;
}

bool HasOpusFec(const AudioPacket& p) {
  return p.format.opus() && !p.data.empty() &&
         opus_packet_has_lbrr(p.data.data(), p.data.size()) == 1;
}

AudioCodec::AudioCodec(AudioFormat format) : format_(format) {}
AudioCodec::~AudioCodec() {
  if (format_.opus()) {
    if (encoder_)
      opus_multistream_encoder_destroy(static_cast<OpusMSEncoder*>(encoder_));
    if (decoder_)
      opus_multistream_decoder_destroy(static_cast<OpusMSDecoder*>(decoder_));
  } else if (format_.codec == RTC_AUDIO_G722) {
    if (encoder_)
      g722_encoder_destroy(encoder_);
    if (decoder_)
      g722_decoder_destroy(decoder_);
  }
}
bool AudioCodec::Encode(ArrayView<const int16_t> pcm, int bitrate, int loss, bool fec, bool dtx,
                        std::vector<uint8_t>* out, int max_playback_rate, bool cbr,
                        int max_bitrate) {
  int n = static_cast<int>(pcm.size());
  if (format_.opus()) {
    int c = format_.channels;
    if (!encoder_)
      encoder_ = opus_multistream_encoder_create(48000, c, c == 6 ? 4 : 1, c == 6 ? 2 : c - 1,
                                                 c == 6 ? kSurround : kStereo,
                                                 OPUS_APPLICATION_VOIP, nullptr);
    auto* enc = static_cast<OpusMSEncoder*>(encoder_);
    if (!enc)
      return false;
    int bandwidth = max_playback_rate < 12000   ? OPUS_BANDWIDTH_NARROWBAND
                    : max_playback_rate < 16000 ? OPUS_BANDWIDTH_MEDIUMBAND
                    : max_playback_rate < 24000 ? OPUS_BANDWIDTH_WIDEBAND
                    : max_playback_rate < 48000 ? OPUS_BANDWIDTH_SUPERWIDEBAND
                                                : OPUS_BANDWIDTH_FULLBAND;
    opus_multistream_encoder_ctl(enc, OPUS_SET_MAX_BANDWIDTH(bandwidth));
    opus_multistream_encoder_ctl(enc, OPUS_SET_VBR(int(!cbr)));
    opus_multistream_encoder_ctl(enc, OPUS_SET_BITRATE(bitrate));
    opus_multistream_encoder_ctl(enc, OPUS_SET_PACKET_LOSS_PERC(loss));
    opus_multistream_encoder_ctl(enc, OPUS_SET_INBAND_FEC(int(fec)));
    opus_multistream_encoder_ctl(enc, OPUS_SET_DTX(int(dtx)));
    // 限制每个分包的最大字节数，避免可变码率在短会话内超出协商的平均上限。
    int max_bytes = int(int64_t(max_bitrate) * (n / c) / (48000 * 8));
    out->resize(std::min(1050, max_bytes));
    int bytes = opus_multistream_encode(enc, pcm.data(), n / c, out->data(), out->size());
    if (bytes <= 0)
      return false;
    out->resize(bytes);
  } else if (format_.codec == RTC_AUDIO_G722) {
    if (!encoder_)
      encoder_ = g722_encoder_new(64000, G722_DEFAULT);
    out->resize(n / 2);
    if (!encoder_ || n % 2 || g722_encode(encoder_, pcm.data(), n, out->data()) != n / 2)
      return false;
  } else if (format_.codec == RTC_AUDIO_L16) {
    out->resize(2 * n);
    for (int i = 0; i < n; ++i)
      WriteBigEndian16(out->data() + 2 * i, pcm[i]);
  } else {
    out->resize(n);
    for (int i = 0; i < n; ++i)
      (*out)[i] = Compand(pcm[i], format_.codec == RTC_AUDIO_PCMA);
  }
  return true;
}

bool AudioCodec::Decode(ArrayView<const uint8_t> data, int samples, bool fec,
                        std::vector<int16_t>* out) {
  int c = format_.channels;
  if (samples <= 0 || samples > format_.rate * 120 / 1000)
    return false;
  out->resize(samples * c);
  if (format_.opus()) {
    if (!decoder_)
      decoder_ = opus_multistream_decoder_create(48000, c, c == 6 ? 4 : 1, c == 6 ? 2 : c - 1,
                                                 c == 6 ? kSurround : kStereo, nullptr);
    auto* dec = static_cast<OpusMSDecoder*>(decoder_);
    return dec && opus_multistream_decode(dec, data.data(), data.size(), out->data(), samples,
                                          fec) == samples;
  }
  if (format_.codec == RTC_AUDIO_G722) {
    if (!decoder_)
      decoder_ = g722_decoder_new(64000, G722_DEFAULT);
    return decoder_ && data.size() * 2 == out->size() &&
           g722_decode(decoder_, data.data(), data.size(), out->data()) == samples;
  }
  if (format_.codec == RTC_AUDIO_L16) {
    if (data.size() != out->size() * 2)
      return false;
    for (size_t i = 0; i < out->size(); ++i)
      (*out)[i] = ReadBigEndianSigned16(data.data() + 2 * i);
  } else {
    if (data.size() != out->size())
      return false;
    for (size_t i = 0; i < data.size(); ++i)
      (*out)[i] = Decompand(data[i], format_.codec == RTC_AUDIO_PCMA);
  }
  return true;
}

std::vector<AudioPacket> TelephoneEventReports(uint8_t event, int rate, uint32_t timestamp,
                                               int elapsed_ms, int step_ms, bool final) {
  std::vector<AudioPacket> reports;
  int start = elapsed_ms * (rate / 1000);
  int end = (elapsed_ms + step_ms) * (rate / 1000);
  for (int base = start / UINT16_MAX * UINT16_MAX; base < end; base += UINT16_MAX) {
    AudioPacket p;
    p.timestamp = timestamp + base;
    p.format = {RTC_AUDIO_TELEPHONE_EVENT, rate, 1};
    p.marker = start == 0 && base == 0;
    int duration = std::min(end - base, int(UINT16_MAX));
    p.data = {event, uint8_t(final && base + duration == end ? 138 : 10), 0, 0};
    WriteBigEndian16(p.data.data() + 2, duration);
    reports.push_back(std::move(p));
  }
  return reports;
}

std::vector<uint8_t> PackRed(uint8_t pt, const AudioPacket& current, const AudioPacket* previous) {
  std::vector<uint8_t> result;
  uint32_t offset = previous ? current.timestamp - previous->timestamp : 0;
  if (previous && offset && offset < 16384 && previous->data.size() < 1024 &&
      current.data.size() + previous->data.size() + 5 <= 1100) {
    result.resize(4);
    result[0] = 0x80 | pt;
    WriteBigEndian24(result.data() + 1, (offset << 10) | previous->data.size());
  }
  result.push_back(pt);
  if (result.size() > 1)
    result.insert(result.end(), previous->data.begin(), previous->data.end());
  result.insert(result.end(), current.data.begin(), current.data.end());
  return result;
}

bool UnpackRed(const std::map<uint8_t, AudioFormat>& formats, const AudioPacket& p,
               std::vector<AudioPacket>* out) {
  struct Block {
    AudioFormat format;
    uint32_t offset;
    size_t len;
  };
  std::vector<Block> blocks;
  size_t pos = 0;
  for (;;) {
    if (pos >= p.data.size() || blocks.size() >= 32)
      return false;
    uint8_t tag = p.data[pos++];
    auto it = formats.find(tag & 127);
    if (it == formats.end() || it->second.codec == RTC_AUDIO_RED ||
        it->second.clock() != p.format.clock())
      return false;
    if (tag < 128) {
      blocks.push_back({it->second, 0, 0});
      break;
    }
    if (pos + 3 > p.data.size())
      return false;
    uint32_t v = ReadBigEndian24(p.data.data() + pos);
    pos += 3;
    blocks.push_back({it->second, v >> 10, v & 1023});
  }
  size_t start = out->size();
  for (size_t i = 0; i < blocks.size(); ++i) {
    const auto& b = blocks[i];
    size_t len = i + 1 == blocks.size() ? p.data.size() - pos : b.len;
    if (!len || len > p.data.size() - pos) {
      out->resize(start);
      return false;
    }
    AudioPacket a = p;
    a.format = b.format;
    a.redundant = i + 1 != blocks.size();
    a.timestamp -= b.offset;
    a.data.assign(p.data.begin() + pos, p.data.begin() + pos + len);
    out->push_back(std::move(a));
    pos += len;
  }
  // 先按主帧建立到达时钟，冗余块从近到远填补缺失的时间戳。
  std::reverse(out->begin() + start, out->end());
  return true;
}
}  // 命名空间 rtc
