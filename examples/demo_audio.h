#ifndef EXAMPLES_DEMO_AUDIO_H_
#define EXAMPLES_DEMO_AUDIO_H_

#include <cmath>

#include "rtc_video_engine.hpp"

// 用每秒一次的短测试音标记媒体时钟。实际应用从设备取得 10 毫秒的交错 PCM。
class DemoAudio {
 public:
  void PushUntil(rtc::RtcVideoEngine* engine, uint64_t end_us) {
#if RTC_ENABLE_AUDIO
    if (!next_us_ || next_us_ + 120000 < end_us)
      next_us_ = end_us;
    while (next_us_ <= end_us) {
      rtc_audio_frame_t block;
      block.capture_ts_us = next_us_;
      block.samples.resize(480);
      for (int i = 0; i < 480; ++i) {
        double t = (next_us_ % 1000000) / 1e6 + i / 48000.;
        if (t < .12)
          block.samples[i] = static_cast<int16_t>(2000 * std::sin(6.283185307179586 * 440 * t) *
                                                  std::sin(3.141592653589793 * t / .12));
      }
      engine->PushAudioFrame(block);
      next_us_ += 10000;
    }
#endif
  }

 private:
  uint64_t next_us_ = 0;
};

#endif
