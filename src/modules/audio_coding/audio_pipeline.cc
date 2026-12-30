#include "modules/audio_coding/audio_pipeline.h"

#include <algorithm>
#include <cmath>

#include "modules/rtp_rtcp/byte_io.h"

namespace rtc {
AudioPipeline::AudioPipeline(const EngineConfig& cfg, ISessionBackend* backend,
                             IRtcEventObserver* obs, TaskQueueBoost* cb, ScopedTaskSafety* safety)
    : moq_(cfg.transport_mode != RTC_TRANSPORT_MODE_WEBRTC_P2P),
      config_(cfg.audio),
      backend_(backend),
      observer_(obs),
      callback_(cb),
      safety_(safety) {}
AudioPipeline::~AudioPipeline() {
  Stop();
  queue_.Shutdown();
}

void AudioPipeline::Stop() {
  queue_.Invoke([this] {
    timers_.Reset(PendingTaskSafetyFlag::CreateDetached());
    ticking_ = false;
    streams_.clear();
    gains_.clear();
    send_.reset();
    encoder_.reset();
    pending_.clear();
    converter_ = {};
    dtmf_left_ = 0;
    capture_us_ = 0;
    reserved_ = 0;
    stats_ = {};
    loss_ = 0;
    last_stats_ = last_cn_ = Timestamp::MinusInfinity();
    queued_ = std::make_shared<std::atomic<bool>>(false);
    std::lock_guard<std::mutex> lock(sync_mu_);
    sync_.clear();
  });
}

void AudioPipeline::Configure(std::optional<AudioSendConfig> cfg) {
  queue_.PostTask([this, cfg] {
    if (!cfg || !send_ || !(cfg->format == send_->format) || cfg->packet_ms != send_->packet_ms) {
      pending_.clear();
      encoder_.reset();
      converter_ = {};
      dtmf_left_ = 0;
      capture_us_ = 0;
      sending_voice_ = false;
    }
    send_ = cfg;
    if (!cfg) {
      reserved_ = 0;
      last_cn_ = Timestamp::MinusInfinity();
      return;
    }
    if (!encoder_)
      encoder_ = std::make_unique<AudioCodec>(cfg->format);
    packet_ms_ = cfg->packet_ms;
    bitrate_ = std::min(config_.bitrate_bps, cfg->max_bitrate);
    if (!cfg->format.opus())
      bitrate_ =
          cfg->format.codec == RTC_AUDIO_L16 ? cfg->format.rate * cfg->format.channels * 16 : 64000;
    if (bitrate_ < 6000 || bitrate_ > cfg->max_bitrate)
      bitrate_ = 0;
    reserved_ = bitrate_ ? bitrate_ * (send_->red ? 2 : 1) + 400000 / packet_ms_ : 0;
  });
}

int AudioPipeline::Network(int64_t available, double loss) {
  int budget = reserved_.load();
  queue_.PostTask([this, available, loss] {
    if (!send_)
      return;
    loss_ = std::clamp<int>(std::lround(loss * 100), 0, 100);
    if (send_->format.opus()) {
      if (pending_.empty())
        packet_ms_ = send_->adaptive_ptime && available < 48000 ? 40 : send_->packet_ms;
      int64_t net = std::max<int64_t>(available - 400000 / packet_ms_, 0);
      bitrate_ =
          std::min<int64_t>({config_.bitrate_bps, send_->max_bitrate, net / (send_->red ? 2 : 1)});
      if (bitrate_ < 6000)
        bitrate_ = 0;
    }
    reserved_ = bitrate_ ? bitrate_ * (send_->red ? 2 : 1) + 400000 / packet_ms_ : 0;
  });
  return static_cast<int>(std::clamp<int64_t>(budget, 0, available));
}

int AudioPipeline::Push(const rtc_audio_frame_t& frame) {
  if (!config_.sends())
    return RTC_ERR_PROTOCOL;
  if (frame.sample_rate_hz != config_.sample_rate_hz || frame.channels != config_.channels ||
      frame.samples.empty() ||
      frame.samples.size() % (frame.channels * (frame.sample_rate_hz / 100)) ||
      frame.samples.size() > size_t(frame.channels * frame.sample_rate_hz * 120 / 1000))
    return RTC_ERR_INVALID_ARG;
  return queue_.Invoke([&]() -> int {
    if (!send_)
      return RTC_ERR_NOT_CONNECTED;
    if (!bitrate_ || dtmf_left_) {
      pending_.clear();
      if (!bitrate_)
        capture_us_ = 0;
      return RTC_OK;
    }
    const auto& f = send_->format;
    const size_t block = frame.channels * frame.sample_rate_hz / 100;
    auto gain = gains_[""];
    uint64_t start = frame.capture_ts_us ? frame.capture_ts_us
                                         : (capture_us_ ? capture_us_ : clock_->CurrentTime().us());
    if (frame.capture_ts_us && !pending_.empty()) {
      int64_t expected = capture_us_ + pending_.size() * 1000000ULL / f.channels / f.rate;
      if (std::abs(int64_t(start) - expected) > 5000)
        pending_.clear();
    }
    if (pending_.empty() &&
        (!capture_us_ || std::abs(int64_t(start) - int64_t(capture_us_)) > 5000))
      capture_us_ = start;
    for (size_t i = 0; i < frame.samples.size(); i += block) {
      auto pcm = converter_.Convert({frame.samples.data() + i, block},
                                    {RTC_AUDIO_L16, frame.sample_rate_hz, frame.channels}, f.rate,
                                    f.channels);
      for (auto s : pcm)
        pending_.push_back(gain.muted ? 0 : ClipSample(s * gain.level));
      if (pending_.size() >= size_t(packet_ms_ * f.rate / 1000 * f.channels))
        Encode();
    }
    Report();
    return RTC_OK;
  });
}

void AudioPipeline::Encode() {
  auto f = send_->format;
  int samples = static_cast<int>(pending_.size()) / f.channels;
  AudioPacket p;
  p.format = f;
  p.capture_us = capture_us_;
  p.timestamp = AudioTimestamp(capture_us_, f.clock());
  capture_us_ += uint64_t(samples) * 1000000 / f.rate;
  p.level = AudioLevel(pending_);
  p.voice = p.level < 50;
  p.marker = send_->dtx && (f.opus() || send_->cn) && p.voice && !sending_voice_;
  sending_voice_ = p.voice;
  if (!p.voice && send_->dtx && send_->cn) {
    auto now = clock_->CurrentTime();
    if (!last_cn_.IsFinite() || (now - last_cn_).ms() >= 100) {
      p.format = {RTC_AUDIO_CN, f.clock(), 1};
      p.data = {p.level};
      last_cn_ = now;
    }
  } else if (!encoder_->Encode(pending_, bitrate_, loss_, send_->fec, send_->dtx, &p.data,
                               send_->max_playback_rate, send_->cbr, send_->max_bitrate)) {
    ++stats_.decode_errors;
    p.data.clear();
  }
  pending_.clear();
  if (p.data.empty())
    return;
  if (p.format.opus() && send_->dtx && p.data.size() == 1) {
    if (last_cn_.IsFinite() && p.capture_us < static_cast<uint64_t>(last_cn_.us()) + 200000)
      return;
    last_cn_ = Timestamp::Micros(p.capture_us);
  }
  stats_.level_dbov = p.level;
  stats_.bitrate_bps = bitrate_;
  auto size = p.data.size();
  if (backend_->SendAudioPacket(std::move(p)) == RTC_OK) {
    ++stats_.packets_sent;
    stats_.bytes_sent += size;
  }
}

int AudioPipeline::Dtmf(uint8_t event, int duration, int gap) {
  if (event > 15 || duration < 40 || duration > 8000 || gap < 30 || gap > 60000)
    return RTC_ERR_INVALID_ARG;
  return queue_.Invoke([&]() -> int {
    if (moq_ || !send_ || !send_->dtmf || !(send_->dtmf_mask & (1u << event)) || dtmf_left_)
      return RTC_ERR_PROTOCOL;
    pending_.clear();
    dtmf_left_ = dtmf_len_ = duration;
    dtmf_gap_ = gap;
    dtmf_event_ = event;
    if (!capture_us_)
      capture_us_ = clock_->CurrentTime().us();
    tone_ts_ = AudioTimestamp(capture_us_, send_->format.clock());
    SendEvent();
    return RTC_OK;
  });
}
void AudioPipeline::SendEvent() {
  if (!send_ || !dtmf_left_)
    return;
  const int interval = std::min(send_->packet_ms, 50);
  int step = std::min(interval, dtmf_left_);
  int elapsed = dtmf_len_ - dtmf_left_;
  int hz = send_->format.clock();
  dtmf_left_ -= step;
  for (auto& p : TelephoneEventReports(dtmf_event_, hz, tone_ts_, elapsed, step, !dtmf_left_)) {
    backend_->SendAudioPacket(p);
    if ((p.data[1] & 128) || ReadBigEndian16(p.data.data() + 2) == UINT16_MAX) {
      // 每段末包共发送三次，重复报告不再标记事件开始。
      p.marker = false;
      RepeatEvent(std::move(p), TimeDelta::Millis(interval),
                  clock_->CurrentTime() + TimeDelta::Millis(step + dtmf_gap_), 2);
    }
  }
  if (!dtmf_left_) {
    capture_us_ += 1000ULL * (dtmf_len_ + dtmf_gap_);
    dtmf_left_ = -1;
  } else {
    queue_.PostDelayedHighPrecisionTask(SafeTask(timers_.flag(), [this] {
      if (dtmf_left_ > 0)
        SendEvent();
    }), TimeDelta::Millis(step));
  }
}

void AudioPipeline::RepeatEvent(AudioPacket packet, TimeDelta interval, Timestamp resume,
                                int copies) {
  // 以实际发送时间为基准，队列唤醒延迟时也不压缩相邻两次结束报告的间隔。
  queue_.PostDelayedHighPrecisionTask(
      SafeTask(timers_.flag(), [this, packet = std::move(packet), interval, resume, copies,
                                 start = tone_ts_]() mutable {
        if (!send_ || !dtmf_left_ || tone_ts_ != start)
          return;
        backend_->SendAudioPacket(packet);
        if (copies > 1) {
          RepeatEvent(std::move(packet), interval, resume, copies - 1);
        } else if (packet.data[1] & 128) {
          queue_.PostDelayedTask(SafeTask(timers_.flag(), [this] {
            if (dtmf_left_ < 0)
              dtmf_left_ = 0;
          }), resume - clock_->CurrentTime());
        }
      }),
      interval);
}

void AudioPipeline::Receive(std::string peer, std::string id, AudioPacket p) {
  if (!config_.receives())
    return;
  queue_.PostTask([this, peer = std::move(peer), id = std::move(id), p = std::move(p)]() mutable {
    auto& stream = streams_.try_emplace(id, config_).first->second;
    stream.peer = peer;
    std::vector<NetEq::CompletedEvent> events;
    bool accepted = stream.neteq.InsertPacket(std::move(p), nullptr, &events);
    // 即使媒体包已经迟到，它仍可能改变后续重传的播放截止时间。
    if (!moq_ && backend_)
      backend_->UpdateAudioTargetDelay(stream.neteq.TargetDelayMs());
    if (!accepted)
      return;
    for (const auto& event : events) {
      if (!observer_ || (stream.last_event && !IsNewerTimestamp(event.timestamp, *stream.last_event)))
        continue;
      stream.last_event = event.timestamp;
      callback_->PostTask(SafeTask(safety_->flag(), [obs = observer_, peer, event] {
        obs->OnDtmf(peer, event.event, event.duration_ms);
      }));
    }
    if (!ticking_ && config_.playout == RTC_AUDIO_CALLBACK) {
      ticking_ = true;
      auto wait = TimeDelta::Millis(config_.max_delay_ms ? std::min(config_.max_delay_ms, 40) : 40);
      auto next = clock_->CurrentTime() + wait;
      queue_.PostDelayedHighPrecisionTask(SafeTask(timers_.flag(), [this, next] { Tick(next); }),
                                          wait);
    }
  });
}

void AudioPipeline::Remove(const std::string& id) {
  queue_.PostTask([this, id] {
    auto it = streams_.find(id);
    if (it == streams_.end())
      return;
    std::lock_guard<std::mutex> lock(sync_mu_);
    sync_.erase(it->second.peer);
    streams_.erase(it);
  });
}

int AudioPipeline::Pull(rtc_audio_frame_t* mix, std::vector<rtc_audio_frame_t>* tracks) {
  if (!mix)
    return RTC_ERR_INVALID_ARG;
  if (!config_.receives() || config_.playout != RTC_AUDIO_PULL)
    return RTC_ERR_PROTOCOL;
  queue_.Invoke([&] { Mix(mix, tracks); });
  return RTC_OK;
}

void AudioPipeline::Tick(Timestamp next) {
  if (streams_.empty()) {
    ticking_ = false;
    return;
  }
  rtc_audio_frame_t mix;
  std::vector<rtc_audio_frame_t> tracks;
  Mix(&mix, config_.include_track_pcm ? &tracks : nullptr);
  // 回调线程阻塞时不累积历史播放块。
  if (observer_ && !queued_->exchange(true)) {
    callback_->PostTask(SafeTask(safety_->flag(), [obs = observer_, pending = queued_,
                                                   m = std::move(mix), t = std::move(tracks)] {
      pending->store(false);
      obs->OnAudioPlayout(m, t);
    }));
  }
  auto now = clock_->CurrentTime();
  next = next + TimeDelta::Millis(10);
  if (next < now)
    next = now + TimeDelta::Millis(10);
  queue_.PostDelayedHighPrecisionTask(SafeTask(timers_.flag(), [this, next] { Tick(next); }),
                                      next - now);
}

void AudioPipeline::Mix(rtc_audio_frame_t* mix, std::vector<rtc_audio_frame_t>* tracks) {
  auto now = clock_->CurrentTime();
  *mix = {};
  mix->sample_rate_hz = config_.sample_rate_hz;
  mix->channels = config_.channels;
  mix->render_ts_us = now.us();
  mix->muted = true;
  if (tracks)
    tracks->clear();
  std::vector<double> sum(config_.sample_rate_hz / 100 * config_.channels);
  double peak = 32767;
  for (auto& [id, s] : streams_) {
    auto f = s.neteq.GetAudio(now);
    f.samples =
        s.converter.Convert(f.samples, s.neteq.format(), config_.sample_rate_hz, config_.channels);
    f.sample_rate_hz = config_.sample_rate_hz;
    f.channels = config_.channels;
    f.peer_id = s.peer;
    f.track_id = id;
    auto gain = gains_[id];
    f.muted |= gain.muted || gain.level == 0;
    for (size_t i = 0; i < sum.size(); ++i) {
      f.samples[i] = f.muted ? 0 : ClipSample(f.samples[i] * gain.level);
      sum[i] += f.samples[i];
    }
    mix->muted &= f.muted;
    mix->voice_active |= f.voice_active && !f.muted;
    if (f.capture_ts_us) {
      std::lock_guard<std::mutex> lock(sync_mu_);
      sync_[s.peer] = {static_cast<int64_t>(f.capture_ts_us), now};
      if (streams_.size() == 1) {
        mix->capture_ts_us = f.capture_ts_us;
        mix->operation = f.operation;
      }
    }
    if (tracks)
      tracks->push_back(std::move(f));
  }
  for (double v : sum)
    peak = std::max(peak, std::abs(v));
  mix->samples.reserve(sum.size());
  for (double v : sum)
    mix->samples.push_back(ClipSample(v * 32767 / peak));
  Report();
}
Timestamp AudioPipeline::VideoRender(const std::string& peer, int64_t capture, Timestamp fallback) {
  if (!capture)
    return fallback;
  std::lock_guard<std::mutex> lock(sync_mu_);
  auto it = sync_.find(peer);
  if (it == sync_.end() || std::abs(capture - it->second.media_us) > 1000000)
    return fallback;
  return std::max(clock_->CurrentTime(),
                  it->second.rendered + TimeDelta::Micros(capture - it->second.media_us));
}
void AudioPipeline::Report() {
  auto now = clock_->CurrentTime();
  if (!observer_ || (last_stats_.IsFinite() && now - last_stats_ < TimeDelta::Seconds(1)))
    return;
  last_stats_ = now;
  auto emit = [this](std::string peer, std::string id, rtc_audio_stats_t stats) {
    callback_->PostTask(SafeTask(safety_->flag(), [obs = observer_, peer, id, stats] {
      obs->OnAudioStats(peer, id, stats);
    }));
  };
  if (send_)
    emit("", "", stats_);
  for (auto& [id, s] : streams_)
    emit(s.peer, id, s.neteq.Statistics());
}
int AudioPipeline::SetGain(const std::string& id, std::optional<bool> mute,
                           std::optional<float> gain) {
  if (gain && (!std::isfinite(*gain) || *gain < 0 || *gain > 10))
    return RTC_ERR_INVALID_ARG;
  queue_.Invoke([&] {
    if (mute)
      gains_[id].muted = *mute;
    if (gain)
      gains_[id].level = *gain;
  });
  return RTC_OK;
}
int AudioPipeline::SetDelay(int low, int high) {
  if (low < 0 || low > 10000 || high > 10000 || (high && high < low))
    return RTC_ERR_INVALID_ARG;
  queue_.Invoke([&] {
    config_.min_delay_ms = low;
    config_.max_delay_ms = high;
    for (auto& [_, s] : streams_)
      s.neteq.SetDelay(low, high);
  });
  return RTC_OK;
}
}  // 命名空间 rtc
