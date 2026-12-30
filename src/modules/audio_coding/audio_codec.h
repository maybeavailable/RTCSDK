#ifndef SRC_MODULES_AUDIO_CODING_AUDIO_CODEC_H_
#define SRC_MODULES_AUDIO_CODING_AUDIO_CODEC_H_

#include <memory>

#include "api/array_view.h"
#include "api/audio_types.h"
#include "rtc_video_engine.hpp"

namespace rtc {

bool ValidAudioConfig(const AudioConfig& cfg);
int16_t ClipSample(double value);
uint8_t AudioLevel(ArrayView<const int16_t> samples);
int AudioDuration(const AudioPacket& packet);
bool HasOpusFec(const AudioPacket& packet);

// 有状态窗函数低通重采样器。每次处理完整的十毫秒块，保留上一块滤波历史。
class PcmConverter {
 public:
  std::vector<int16_t> Convert(ArrayView<const int16_t> input, const AudioFormat& from, int rate,
                               int channels);

 private:
  std::vector<int16_t> history_;
  int from_ = 0, to_ = 0, channels_ = 0;
  std::vector<double> taps_;
};

class AudioCodec {
 public:
  explicit AudioCodec(AudioFormat format);
  ~AudioCodec();
  AudioCodec(const AudioCodec&) = delete;
  AudioCodec& operator=(const AudioCodec&) = delete;
  bool Encode(ArrayView<const int16_t> pcm, int bitrate, int loss, bool fec, bool dtx,
              std::vector<uint8_t>* out, int max_playback_rate = 48000, bool cbr = false,
              int max_bitrate = 510000);
  bool Decode(ArrayView<const uint8_t> bytes, int samples, bool fec, std::vector<int16_t>* pcm);
  AudioFormat format() const { return format_; }

 private:
  const AudioFormat format_;
  void* encoder_ = nullptr;
  void* decoder_ = nullptr;
};

std::vector<AudioPacket> TelephoneEventReports(uint8_t event, int rate, uint32_t timestamp,
                                               int elapsed_ms, int step_ms, bool final);
std::vector<uint8_t> PackRed(uint8_t pt, const AudioPacket& current, const AudioPacket* previous);
bool UnpackRed(const std::map<uint8_t, AudioFormat>& formats, const AudioPacket& packet,
               std::vector<AudioPacket>* out);
}  // 命名空间 rtc
#endif
