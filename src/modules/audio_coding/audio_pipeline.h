#ifndef SRC_MODULES_AUDIO_CODING_AUDIO_PIPELINE_H_
#define SRC_MODULES_AUDIO_CODING_AUDIO_PIPELINE_H_

#include "api/session_backend_interface.h"
#include "modules/audio_coding/neteq.h"
#include "rtc_base/pending_task_safety_flag.h"
#include "rtc_base/task_queue.h"
#include "rtc_base/time_utils.h"

namespace rtc {
class AudioPipeline {
 public:
  AudioPipeline(const EngineConfig& cfg, ISessionBackend* backend, IRtcEventObserver* observer,
                TaskQueueBoost* callback, ScopedTaskSafety* safety);
  ~AudioPipeline();
  void Stop();
  void Configure(std::optional<AudioSendConfig> format);
  void Receive(std::string peer, std::string id, AudioPacket packet);
  void Remove(const std::string& id);
  int Push(const rtc_audio_frame_t& frame);
  int Pull(rtc_audio_frame_t* mix, std::vector<rtc_audio_frame_t>* tracks);
  int SetGain(const std::string& id, std::optional<bool> mute, std::optional<float> gain);
  int SetDelay(int low, int high);
  int Dtmf(uint8_t event, int duration, int gap);
  int Network(int64_t available, double loss);
  Timestamp VideoRender(const std::string& peer, int64_t capture_us, Timestamp fallback);

 private:
  struct Gain {
    float level = 1;
    bool muted = false;
  };
  struct Stream {
    explicit Stream(const AudioConfig& cfg) : neteq(cfg) {}
    std::string peer;
    NetEq neteq;
    PcmConverter converter;
    std::optional<uint32_t> last_event;
  };
  struct SyncPoint {
    int64_t media_us;
    Timestamp rendered;
  };
  void Mix(rtc_audio_frame_t* mix, std::vector<rtc_audio_frame_t>* tracks);
  void Tick(Timestamp next);
  void Encode();
  void SendEvent();
  void RepeatEvent(AudioPacket packet, TimeDelta interval, Timestamp resume, int copies);
  void Report();
  const bool moq_;
  AudioConfig config_;
  ISessionBackend* const backend_;
  IRtcEventObserver* const observer_;
  TaskQueueBoost* const callback_;
  ScopedTaskSafety* const safety_;
  Clock* const clock_ = Clock::GetRealTimeClock();
  TaskQueueBoost queue_{"rtc-audio", TaskQueuePriority::kHigh};
  ScopedTaskSafety timers_{PendingTaskSafetyFlag::CreateDetached()};
  std::map<std::string, Stream> streams_;
  std::map<std::string, Gain> gains_;
  std::mutex sync_mu_;
  std::map<std::string, SyncPoint> sync_;
  std::optional<AudioSendConfig> send_;
  std::unique_ptr<AudioCodec> encoder_;
  PcmConverter converter_;
  std::vector<int16_t> pending_;
  uint64_t capture_us_ = 0;
  bool sending_voice_ = false, ticking_ = false;
  Timestamp last_cn_ = Timestamp::MinusInfinity(), last_stats_ = Timestamp::MinusInfinity();
  std::atomic<int> reserved_{0};
  int loss_ = 0, bitrate_ = 0, packet_ms_ = 20;
  rtc_audio_stats_t stats_;
  int dtmf_left_ = 0, dtmf_len_ = 0, dtmf_gap_ = 0;
  uint8_t dtmf_event_ = 0;
  uint32_t tone_ts_ = 0;
  std::shared_ptr<std::atomic<bool>> queued_ = std::make_shared<std::atomic<bool>>(false);
};
}  // 命名空间 rtc
#endif
