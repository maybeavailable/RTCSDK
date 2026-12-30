#ifndef SRC_API_AUDIO_TYPES_H_
#define SRC_API_AUDIO_TYPES_H_

#include <algorithm>
#include <map>
#include <optional>
#include <vector>

#include "api/units.h"
#include "rtc_video_types.hpp"

namespace rtc {

struct AudioFormat {
  rtc_audio_codec_e codec = RTC_AUDIO_OPUS;
  int rate = 48000;
  int channels = 1;
  int clock() const { return codec == RTC_AUDIO_G722 ? 8000 : rate; }
  bool opus() const { return codec == RTC_AUDIO_OPUS || codec == RTC_AUDIO_MULTIOPUS; }
  bool operator==(const AudioFormat& rhs) const {
    return codec == rhs.codec && rate == rhs.rate && channels == rhs.channels;
  }
};

inline AudioFormat DefaultAudioFormat(rtc_audio_codec_e codec, int channels) {
  switch (codec) {
    case RTC_AUDIO_PCMA:
    case RTC_AUDIO_PCMU:
    case RTC_AUDIO_CN:
      return {codec, 8000, 1};
    case RTC_AUDIO_G722:
      return {codec, 16000, 1};
    case RTC_AUDIO_L16:
      return {codec, 16000, 1};
    case RTC_AUDIO_MULTIOPUS:
      return {codec, 48000, 6};
    default:
      return {codec, 48000, std::min(2, channels)};
  }
}

struct AudioSendConfig {
  AudioFormat format;
  int packet_ms = 20;
  int max_bitrate = 510000;
  int max_playback_rate = 48000;
  bool cbr = false;
  uint16_t dtmf_mask = 0xffff;
  bool fec = true;
  bool dtx = false;
  bool red = false;
  bool cn = false;
  bool dtmf = false;
  bool adaptive_ptime = false;
};

struct AudioPacket {
  AudioFormat format;
  uint32_t timestamp = 0;
  uint16_t sequence = 0;
  uint64_t capture_us = 0;
  Timestamp arrival = Timestamp::MinusInfinity();
  std::vector<uint8_t> data;
  bool redundant = false;
  bool inband_fec = false;
  bool marker = false;
  uint8_t level = 127;
  bool voice = false;
};

inline uint32_t AudioTimestamp(uint64_t us, int hz) {
  return static_cast<uint32_t>((us / 1000000) * hz + (us % 1000000) * hz / 1000000);
}

}  // 命名空间 rtc
#endif
