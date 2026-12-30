#ifndef SRC_MODULES_AUDIO_CODING_NETEQ_H_
#define SRC_MODULES_AUDIO_CODING_NETEQ_H_

#include <array>
#include <deque>
#include <set>

#include "modules/audio_coding/audio_codec.h"
#include "rtc_base/seq_num_unwrapper.h"

namespace rtc {

// 将到达时间与媒体时钟的差值投影到滑动窗口，分别估算欠载与乱序代价。
class AudioDelayManager {
 public:
  int Update(int64_t arrival_ms, int64_t media_ms);
  int target() const { return target_ms_; }
  int peak() const { return peak_ms_; }
  int PlayoutDelay(int64_t arrival_ms, int64_t media_ms) const {
    return static_cast<int>(std::clamp<int64_t>(arrival_ms - media_ms - origin_, 0, 60000));
  }

 private:
  std::set<int64_t> arrivals_;
  std::deque<std::pair<int64_t, int64_t>> extrema_min_, extrema_max_;
  std::array<int32_t, 100> late_{}, reorder_{};
  int64_t latest_ = -1, start_ms_ = -1, origin_ = 0;
  bool started_ = false;
  int late_updates_ = 0, reorder_updates_ = 0;
  int peak_ms_ = 0, target_ms_ = 80, interval_max_ = 0, base_ms_ = 80;
};

// 单轨实例由音频队列独占。时间线内部按每声道采样数展开。
class NetEq {
 public:
  explicit NetEq(const AudioConfig& config);
  struct CompletedEvent {
    uint32_t timestamp;
    uint8_t event;
    int duration_ms;
  };
  bool InsertPacket(AudioPacket packet, int* ended_event_ms = nullptr,
                    std::vector<CompletedEvent>* completed = nullptr);
  rtc_audio_frame_t GetAudio(Timestamp now, std::optional<rtc_audio_operation_e> force = {});
  bool SetDelay(int min_ms, int max_ms);
  void SetMaximumBufferPackets(size_t count);
  void SetFastAccelerate(bool enable) { cfg_.enable_fast_accelerate = enable; }
  void FlushBuffers();
  rtc_audio_stats_t Statistics() const;
  int TargetDelayMs() const;
  enum class PlayoutClock { kRtp, kNetEq };
  std::optional<uint32_t> GetPlayoutTimestamp(PlayoutClock clock = PlayoutClock::kRtp) const;
  int SyncBufferSizeMs() const;
  const AudioFormat& format() const { return format_; }

 private:
  struct Tone {
    int event = 0, volume = 0;
    int64_t duration = 0, position = 0;
    bool ended = false, packed = false;
    std::array<int, 2> coeff{}, prev{}, last{};
  };
  bool InsertBlock(AudioPacket packet, int* ended_event_ms, bool first, bool packed = false);
  void ChangeFormat(AudioFormat format);
  void DecodeNext(Timestamp now);
  void Conceal(int n);
  void GenerateNoise(int n);
  void PlayTone(int64_t start);
  void AnalyzeLoss();
  void Merge(std::vector<int16_t>* pcm);
  void RecoverLate(std::vector<int16_t>* pcm);
  std::vector<int16_t> Synthesize(int n, bool recovering);
  // 预测系数为 Q12，语音混合及音量为 Q14，包络衰减为 Q20。
  struct Prediction {
    std::array<int16_t, 7> coefficients{};
    std::array<int16_t, 6> state{};
    int excitation = 0, shift = 0;
    int gain = 16384, decay = 0, pitch_ratio = 0;
    int voice = 16384, target_voice = 0;
    bool onset = false;
  };
  struct NoiseEstimate {
    int energy = 2500, maximum = 0;
    int64_t threshold = 500000LL << 16;
  };
  std::vector<NoiseEstimate> noise_;
  bool noise_ready_ = false, update_noise_ = false;
  std::vector<Prediction> predictions_;
  struct ComfortNoise {
    uint32_t seed = 7777;
    int energy = 0, target = 0;
    std::array<int16_t, 12> reflection{}, desired{};
    std::array<int32_t, 12> state{};
    void Set(const std::vector<uint8_t>& sid);
    std::vector<int16_t> Generate(int count, bool start);
  } comfort_;
  std::vector<int16_t> pitch_history_;
  std::array<int, 3> lags_{};
  uint8_t excitation_index_ = 777 & 255, excitation_step_ = 1;
  bool recovering_ = false;
  int lag_index_ = 0, longest_lag_ = 0, loss_periods_ = 0;
  int64_t loss_ticks_ = 0, lost_samples_ = 0, noise_samples_ = 0;
  int Stretch(bool accelerate, bool fast, int decoded);
  int QueuedMs() const;
  AudioConfig cfg_;
  AudioFormat format_;
  std::unique_ptr<AudioCodec> codec_;
  RtpTimestampUnwrapper timestamps_;
  std::map<int64_t, AudioPacket> packets_;
  std::map<int64_t, Tone> tones_;
  std::vector<int16_t> sync_, history_;
  AudioDelayManager delay_;
  rtc_audio_stats_t stats_;
  std::deque<int> waits_;
  std::optional<int64_t> cursor_, playout_;
  std::optional<uint32_t> first_rtp_ts_;
  int64_t anchor_ = 0, capture_us_ = 0, last_packet_ts_ = 0;
  int packet_samples_ = 0, next_stretch_ = 7;
  bool cng_ = false, dtx_ = false;
  double filtered_ = 0;
  void EstimateNoise();
  rtc_audio_operation_e operation_ = RTC_AUDIO_NORMAL;
};

}  // 命名空间 rtc
#endif
