#include "modules/audio_coding/neteq.h"

#include <algorithm>
#include <cmath>
#include <numeric>

#include "modules/rtp_rtcp/byte_io.h"
#include "rtc_base/time_utils.h"

namespace rtc {
int AudioDelayManager::Update(int64_t arrival, int64_t media) {
  int64_t delta = arrival - media;
  if (!started_) {
    started_ = true;
    origin_ = delta;
    return 0;
  }
  // 主帧与冗余帧共用到达历史，每个媒体时刻只计入第一次到达。
  if (media < latest_ - 2000 || !arrivals_.insert(media).second)
    return 0;
  bool reordered = media < latest_;
  if (!reordered) {
    latest_ = media;
    while (media - *arrivals_.begin() > 2000 || arrivals_.size() > 1000)
      arrivals_.erase(arrivals_.begin());
    // 两个单调队列只统计按序到达的包。乱序包单独参与重排代价估计。
    auto update = [&](auto& queue, auto compare) {
      while (!queue.empty() && queue.front().first < *arrivals_.begin())
        queue.pop_front();
      while (!queue.empty() && compare(delta, queue.back().second))
        queue.pop_back();
      queue.emplace_back(media, delta);
    };
    update(extrema_min_, std::less_equal<>{});
    update(extrema_max_, std::greater_equal<>{});
    origin_ = extrema_min_.front().second;
    peak_ms_ = std::min<int64_t>(2000, extrema_max_.front().second - origin_);
  }
  int delay = std::clamp<int64_t>(delta - origin_, 0, 2000);
  if (arrivals_.size() < 2)
    return delay;
  // 启动阶段按样本数快速收敛。稳定后维持两个不同时间尺度的衰减直方图。
  // 固定版对照使用 Q15 权重和 Q30 概率，浮点权重会在重排代价相近时提前降档。
  constexpr int kOne = 1 << 30;
  auto observe = [](auto& histogram, int& updates, double decay, int value) {
    if (value >= 2000)
      return;
    updates = std::min(updates + 1, 10000);
    int weight = int(32768 * std::clamp(1. - 2. / updates, 0., decay));
    int mass = 0;
    for (auto& bucket : histogram) {
      bucket = (int64_t(bucket) * weight) >> 15;
      mass += bucket;
    }
    histogram[value / 20] += kOne - (weight << 15);
    int remainder = (weight << 15) - mass;
    for (auto& bucket : histogram) {
      if (!remainder)
        break;
      int correction = std::min(remainder, bucket >> 4);
      bucket += correction;
      remainder -= correction;
    }
  };
  if (!reordered) {
    if (start_ms_ < 0)
      start_ms_ = arrival;
    if (arrival - start_ms_ > 500) {
      observe(late_, late_updates_, .983, interval_max_);
      int q = int(.95 * kOne);
      size_t i = 0;
      while (i < 99 && (q -= late_[i]) > 0)
        ++i;
      base_ms_ = (i + 1) * 20;
      start_ms_ = arrival;
      interval_max_ = 0;
    }
    interval_max_ = std::max(interval_max_, delay);
  }
  observe(reorder_, reorder_updates_, .9993, reordered ? delay : 0);
  int64_t remaining = kOne, best = INT64_MAX;
  for (int i = 0; i < int(reorder_.size()); ++i) {
    remaining -= reorder_[i];
    int64_t cost = int64_t(std::max(0, i * 20 - base_ms_)) * kOne + 2000 * remaining;
    if (cost < best) {
      target_ms_ = std::max(base_ms_, (i + 1) * 20);
      best = cost;
    }
  }
  return delay;
}

NetEq::NetEq(const AudioConfig& config) : cfg_(config) {
  ChangeFormat(DefaultAudioFormat(cfg_.codec, cfg_.channels));
}
void NetEq::ChangeFormat(AudioFormat format) {
  format_ = format;
  noise_.assign(format.channels, {});
  noise_ready_ = update_noise_ = false;
  excitation_index_ = 777 & 255;
  packet_samples_ = format.rate * cfg_.packet_ms / 1000;
  codec_ = std::make_unique<AudioCodec>(format_);
}
void NetEq::FlushBuffers() {
  packets_.clear();
  tones_.clear();
  sync_.clear();
  history_.clear();
  pitch_history_.clear();
  timestamps_.Reset();
  last_packet_ts_ = 0;
  first_rtp_ts_.reset();
  cursor_.reset();
  playout_.reset();
  loss_ticks_ = 0;
  delay_ = {};
  lost_samples_ = noise_samples_ = 0;
  filtered_ = 0;
  next_stretch_ = 7;
  recovering_ = cng_ = dtx_ = update_noise_ = false;
  comfort_ = {};
  operation_ = RTC_AUDIO_NORMAL;
  ChangeFormat(format_);
  ++stats_.packet_buffer_flushes;
}
void NetEq::SetMaximumBufferPackets(size_t count) {
  cfg_.max_packets = std::clamp<size_t>(count, 1, 10000);
  if (packets_.size() > cfg_.max_packets)
    FlushBuffers();
}
bool NetEq::SetDelay(int low, int high) {
  if (low < 0 || low > 10000 || high > 10000 || (high && high < low))
    return false;
  cfg_.min_delay_ms = low;
  cfg_.max_delay_ms = high;
  return true;
}
int NetEq::TargetDelayMs() const {
  int cap = std::max<int>(10, cfg_.max_packets * packet_samples_ * 750ULL / format_.rate);
  if (cfg_.max_delay_ms)
    cap = std::min(cap, cfg_.max_delay_ms);
  return std::min(cap, std::max(cfg_.min_delay_ms, delay_.target()));
}
int NetEq::SyncBufferSizeMs() const {
  return sync_.size() * 1000 / format_.channels / format_.rate;
}
int NetEq::QueuedMs() const {
  if (packets_.empty())
    return SyncBufferSizeMs();
  int64_t origin = cursor_.value_or(packets_.begin()->first);
  return SyncBufferSizeMs() +
         static_cast<int>(std::clamp<int64_t>(
             (packets_.rbegin()->first + AudioDuration(packets_.rbegin()->second) - origin) * 1000 /
                 format_.rate,
             0, 60000));
}
std::optional<uint32_t> NetEq::GetPlayoutTimestamp(PlayoutClock clock) const {
  if (!playout_ || cng_ || dtx_)
    return {};
  // G.722 按最近的 RTP 包做相对换算，负的半个时钟单位向零取整。
  if (format_.clock() != format_.rate) {
    int64_t offset = *playout_ - last_packet_ts_;
    if (clock == PlayoutClock::kNetEq && first_rtp_ts_) {
      // NetEq 的 32 位内部采样时钟从首包的 RTP 数值开始，先回绕再求差。
      // 传输时钟则保持展开状态，避免在两个不同速率的时钟回绕之间引入跳变。
      auto internal = [this](int64_t position) {
        return static_cast<uint32_t>(position - *first_rtp_ts_);
      };
      offset = int64_t(internal(*playout_)) - internal(last_packet_ts_);
    }
    int64_t delta = offset * format_.clock() / format_.rate;
    return static_cast<uint32_t>(last_packet_ts_ * format_.clock() / format_.rate + delta);
  }
  return static_cast<uint32_t>(*playout_);
}
rtc_audio_stats_t NetEq::Statistics() const {
  auto result = stats_;
  result.target_delay_ms = TargetDelayMs();
  result.current_buffer_ms = QueuedMs();
  result.filtered_delay_ms = std::lround(filtered_);
  result.next_packet_available = cursor_ && packets_.count(*cursor_);
  result.playout_timestamp = GetPlayoutTimestamp().value_or(0);
  result.neteq_playout_timestamp = GetPlayoutTimestamp(PlayoutClock::kNetEq).value_or(0);
  if (!waits_.empty()) {
    auto sorted = waits_;
    std::sort(sorted.begin(), sorted.end());
    result.mean_waiting_ms =
        std::accumulate(sorted.begin(), sorted.end(), int64_t{0}) / sorted.size();
    result.min_waiting_ms = sorted.front();
    result.max_waiting_ms = sorted.back();
    result.median_waiting_ms = sorted[sorted.size() / 2];
  }
  return result;
}
bool NetEq::InsertPacket(AudioPacket p, int* ended_event_ms,
                         std::vector<CompletedEvent>* completed) {
  if (p.format.codec == RTC_AUDIO_TELEPHONE_EVENT) {
    // RFC 4733 打包的连续事件没有间隙，后续起点由前面各事件的时长累加得到。
    if (p.data.empty() || p.data.size() % 4 || p.data.size() > 64 * 4)
      return false;
    for (size_t i = 0; i < p.data.size(); i += 4) {
      if (p.data[i] > 15 || !ReadBigEndian16(p.data.data() + i + 2) ||
          (i + 4 < p.data.size() && !(p.data[i + 1] & 128)))
        return false;
    }
    auto data = std::move(p.data);
    bool accepted = false;
    for (size_t i = 0; i < data.size(); i += 4) {
      p.data.assign(data.begin() + i, data.begin() + i + 4);
      int duration = 0;
      if (InsertBlock(p, &duration, true, data.size() > 4)) {
        accepted = true;
        if (duration && completed)
          completed->push_back({p.timestamp, data[i], duration});
        if (ended_event_ms && i == 0)
          *ended_event_ms = duration;
      }
      p.timestamp += ReadBigEndian16(data.data() + i + 2);
      p.marker = true;
    }
    return accepted;
  }
  // 定长载荷按完整采样点拆成 20 至 40 毫秒的小块，让每一块独立参与延迟估计。
  const auto& format = p.format;
  if (!format.opus() && format.codec <= RTC_AUDIO_L16) {
    int n = AudioDuration(p);
    if (n >= format.rate / 25 && n <= format.rate * 120 / 1000) {
      int chunk = n;
      while (chunk >= format.rate / 25)
        chunk /= 2;
      if (format.codec == RTC_AUDIO_G722)
        chunk &= ~1;
      std::vector<uint8_t> payload = std::move(p.data);
      bool accepted = false;
      for (int i = 0; i < n; i += chunk) {
        AudioPacket block = p;
        block.timestamp += i * format.clock() / format.rate;
        if (block.capture_us)
          block.capture_us += int64_t(i) * 1000000 / format.rate;
        block.marker = !i && p.marker;
        block.data.assign(payload.begin() + payload.size() * i / n,
                          payload.begin() + payload.size() * std::min(n, i + chunk) / n);
        accepted |= InsertBlock(std::move(block), nullptr, !i);
      }
      return accepted;
    }
  }
  return InsertBlock(std::move(p), ended_event_ms, true);
}

bool NetEq::InsertBlock(AudioPacket p, int* ended_event_ms, bool first, bool packed) {
  if (!p.arrival.IsFinite() || p.data.empty())
    return false;
  bool tone = p.format.codec == RTC_AUDIO_TELEPHONE_EVENT;
  bool cn = p.format.codec == RTC_AUDIO_CN;
  int duration = tone ? 0 : AudioDuration(p);
  if (!tone && (!duration || duration > p.format.rate * 120 / 1000)) {
    ++stats_.packets_discarded;
    return false;
  }
  if (tone && !cursor_ && packets_.empty() && format_.clock() != p.format.clock())
    ChangeFormat({RTC_AUDIO_L16, p.format.rate, 1});
  if (!tone && !cn && !(p.format == format_)) {
    if (cursor_ || !packets_.empty())
      FlushBuffers();
    ChangeFormat(p.format);
  }
  if (cn && p.format.clock() != format_.clock()) {
    FlushBuffers();
    ChangeFormat({RTC_AUDIO_PCMU, p.format.rate, 1});
  }
  // G.722 的 CN 与主载荷共用 8 kHz 时钟，缓冲区内部仍按 16 kHz 计数。
  if (cn)
    p.format.rate = format_.rate;
  auto unwrapped = timestamps_.PeekUnwrap(p.timestamp);
  const int clock = cn ? format_.clock() : p.format.clock();
  int64_t ts = unwrapped * format_.rate / clock;
  if (tone) {
    timestamps_.Unwrap(p.timestamp);
    // 长事件每满 65535 个时钟单位换时间戳，音调相位和对外时长仍按一次按键处理。
    int64_t start = ts;
    auto prior = tones_.lower_bound(ts);
    if (!p.marker && prior != tones_.begin()) {
      --prior;
      int64_t distance = ts - prior->first;
      int64_t segment = int64_t(UINT16_MAX) * format_.rate / clock;
      if (prior->second.event == p.data[0] && distance % segment == 0 &&
          (!prior->second.ended || distance < prior->second.duration) &&
          distance <= prior->second.duration + format_.rate / 10)
        start = prior->first;
    }
    if (tones_.size() >= 64 && !tones_.count(start))
      return false;
    auto& t = tones_[start];
    if (t.ended || (t.duration && t.event != p.data[0]))
      return false;
    t.packed |= packed;
    t.event = p.data[0];
    t.volume = p.data[1] & 63;
    int64_t end = ts - start + int64_t(ReadBigEndian16(p.data.data() + 2)) * format_.rate / clock;
    if (end < t.duration)
      return false;
    t.duration = end;
    t.ended = (p.data[1] & 128) != 0;
    if (t.ended && ended_event_ms)
      *ended_event_ms = int(end * 1000 / format_.rate);
    return true;
  }
  // 播放队列的去重不能屏蔽首次到达的迟到帧或该帧携带的带内冗余。
  const bool has_fec = HasOpusFec(p);
  auto observe = [&] {
    if (has_fec && (cursor_ || !packets_.empty()))
      stats_.relative_packet_arrival_delay_ms +=
          delay_.Update(p.arrival.ms(), (ts - duration) * 1000 / format_.rate);
    if (!cn && p.data.size() > 2 && (first || cursor_))
      stats_.relative_packet_arrival_delay_ms +=
          delay_.Update(p.arrival.ms(), ts * 1000 / format_.rate);
  };
  if (cursor_ && ts + duration <= *cursor_ - lost_samples_ && !cn) {
    observe();
    ++stats_.packets_discarded;
    return false;
  }
  auto existing = packets_.find(ts);
  if (existing != packets_.end()) {
    ++stats_.duplicates;
    // 完整语音优先于带内 FEC，同为完整帧时优先选原包。
    if (!existing->second.inband_fec && (p.redundant || !existing->second.redundant)) {
      observe();
      return false;
    }
    if (existing->second.inband_fec)
      ++stats_.fec_packets_discarded;
    packets_.erase(existing);
  }
  if (packets_.size() >= cfg_.max_packets ||
      (cursor_ && ts - *cursor_ > format_.rate * 5LL && !cng_ && !dtx_)) {
    FlushBuffers();
    ts = int64_t(p.timestamp) * format_.rate / clock;
  }
  timestamps_.Unwrap(p.timestamp);
  last_packet_ts_ = ts;
  if (!first_rtp_ts_)
    first_rtp_ts_ = p.timestamp;
  if (first && !p.redundant)
    ++stats_.packets_received;
  observe();
  if (has_fec) {
    ++stats_.fec_packets_received;
    // 在同一个解码器中先解码带内冗余。重传的原包到达时可替换冗余。
    if ((!cursor_ || ts - duration >= *cursor_ - lost_samples_) && !packets_.count(ts - duration) &&
        packets_.size() + 1 < cfg_.max_packets) {
      auto fec = p;
      fec.inband_fec = true;
      fec.timestamp -= duration;
      auto interval = uint64_t(duration) * 1000000 / format_.rate;
      if (fec.capture_us >= interval)
        fec.capture_us -= interval;
      packets_.emplace(ts - duration, std::move(fec));
    } else {
      ++stats_.fec_packets_discarded;
    }
  }
  if (!cursor_ && (packets_.empty() || ts < packets_.begin()->first)) {
    anchor_ = ts;
    capture_us_ = p.capture_us ? static_cast<int64_t>(p.capture_us) : p.arrival.us();
  }
  packets_.emplace(ts, std::move(p));
  return true;
}

void NetEq::GenerateNoise(int n) {
  update_noise_ = true;
  std::vector<int16_t> pcm;
  if (dtx_ && codec_->Decode({}, n, false, &pcm)) {
    sync_.insert(sync_.end(), pcm.begin(), pcm.end());
  } else {
    const int ch = format_.channels;
    int overlap = noise_samples_ ? 0 : std::min<int>(format_.rate / 1600, sync_.size() / ch);
    auto noise = comfort_.Generate(n + overlap, noise_samples_ == 0);
    int step = int(std::lround(32768. / (overlap + 1)));
    for (int i = 0; i < overlap; ++i) {
      for (int j = 0; j < ch; ++j) {
        auto& x = sync_[sync_.size() - (overlap - i) * ch + j];
        x += ((noise[i] - x) * (i + 1LL) * step + 16384) >> 15;
      }
    }
    for (int i = overlap; i < n + overlap; ++i)
      sync_.insert(sync_.end(), ch, noise[i]);
  }
  operation_ = cng_ ? RTC_AUDIO_CONTINUE_CNG : RTC_AUDIO_CODEC_CNG;
  noise_samples_ += n;
  stats_.generated_noise_samples += n;
}
void NetEq::Conceal(int n) {
  update_noise_ = false;
  int ch = format_.channels, rate = format_.rate;
  if (!lost_samples_) {
    ++stats_.concealment_events;
    if (pitch_history_.empty())
      AnalyzeLoss();
  }
  lost_samples_ += n;
  stats_.concealed_samples += n;
  if (cfg_.enable_muted_state && lost_samples_ > rate * 2) {
    operation_ = RTC_AUDIO_MUTED;
    sync_.insert(sync_.end(), n * ch, 0);
    stats_.silent_concealed_samples += n;
    return;
  }
  std::vector<int16_t> plc;
  if (cfg_.enable_codec_plc && format_.opus() && codec_->Decode({}, n, false, &plc)) {
    operation_ = RTC_AUDIO_CODEC_PLC;
    sync_.insert(sync_.end(), plc.begin(), plc.end());
    return;
  }
  operation_ = RTC_AUDIO_EXPAND;
  auto generated = Synthesize(n, false);
  sync_.insert(sync_.end(), generated.begin(), generated.end());
}

void NetEq::DecodeNext(Timestamp now) {
  const int tick = format_.rate / 100, ch = format_.channels;
  while (!packets_.empty() &&
         packets_.begin()->first + AudioDuration(packets_.begin()->second) <= *cursor_) {
    if (packets_.begin()->second.inband_fec)
      ++stats_.fec_packets_discarded;
    ++stats_.packets_discarded;
    packets_.erase(packets_.begin());
  }
  auto it = packets_.begin();
  std::vector<int16_t> pcm;
  int n = tick;
  bool decoded = false;
  if (it != packets_.end() && it->first <= *cursor_) {
    int collected = 0;
    do {
      const int late_samples = static_cast<int>(*cursor_ + collected - it->first);
      AudioPacket p = std::move(it->second);
      it = packets_.erase(it);
      int wait = std::max<int64_t>(0, (now - p.arrival).ms());
      stats_.last_waiting_ms = wait;
      waits_.push_back(wait);
      if (waits_.size() > 100)
        waits_.pop_front();
      if (p.format.codec == RTC_AUDIO_CN) {
        if (!cng_)
          noise_samples_ = 0;
        cng_ = true;
        dtx_ = false;
        comfort_.Set(p.data);
        // 首包即为噪声时没有上一段的能量估计，用半功率启动以免首拍过弱。
        if (history_.empty() && !noise_samples_)
          comfort_.energy = comfort_.target / 2;
        GenerateNoise(tick);
        operation_ = RTC_AUDIO_RFC3389_CNG;
        *cursor_ += tick;
        return;
      }
      n = AudioDuration(p);
      std::vector<int16_t> block;
      decoded = codec_->Decode(p.data, n, p.inband_fec, &block);
      if (decoded && p.inband_fec)
        ++stats_.fec_recovered;
      if (late_samples) {
        if (decoded)
          block.erase(block.begin(), block.begin() + late_samples * ch);
        n -= late_samples;
        if (p.capture_us)
          p.capture_us += late_samples * 1000000LL / format_.rate;
      }
      stats_.total_samples_received += n;
      stats_.frame_size_ms = n * 1000 / format_.rate;
      stats_.jitter_buffer_delay_ms += uint64_t(wait) * n;
      stats_.jitter_buffer_emitted_count += n;
      stats_.jitter_buffer_target_delay_ms += uint64_t(TargetDelayMs()) * n;
      stats_.jitter_buffer_minimum_delay_ms += uint64_t(delay_.target()) * n;
      if (decoded && p.redundant)
        ++stats_.red_recovered;
      if (!decoded)
        ++stats_.decode_errors;
      // 恢复语音时用 1 毫秒继续生成的舒适噪声平滑交接。
      if (cng_ && decoded) {
        auto noise = comfort_.Generate(48, false);
        int length = std::min(n, format_.rate / 1000);
        for (int i = 0; i < length; ++i)
          for (int j = 0; j < ch; ++j) {
            int weight = (i + 1) * (16384 / length);
            int16_t& v = block[i * ch + j];
            v = (v * weight + noise[i] * (16384 - weight) + 8192) >> 14;
          }
      }
      cng_ = false;
      dtx_ = format_.opus() && p.data.size() <= 2;
      noise_samples_ = 0;
      packet_samples_ = n;
      if (p.capture_us) {
        anchor_ = *cursor_ + collected;
        capture_us_ = p.capture_us;
      }
      if (!decoded) {
        if (collected)
          decoded = true;
        break;
      }
      if (pcm.empty())
        pcm.swap(block);
      else
        pcm.insert(pcm.end(), block.begin(), block.end());
      collected += n;
      // 多声道合并时收集连续的完整帧，避免在同一个过渡窗中途再次解码。
    } while (lost_samples_ && !cfg_.enable_codec_plc && !dtx_ && collected < tick * ch &&
             it != packets_.end() && it->first == *cursor_ + collected &&
             it->second.format.codec != RTC_AUDIO_CN);
    if (collected)
      n = collected;
  } else {
    if (it != packets_.end()) {
      int64_t gap = it->first - *cursor_;
      n = std::min<int64_t>(gap, tick);
    }
    if (cng_ || (dtx_ && noise_samples_ <= format_.rate)) {
      GenerateNoise(n);
      *cursor_ += n;
      return;
    }
    dtx_ = false;
  }
  if (recovering_) {
    if (decoded)
      RecoverLate(&pcm);
    pitch_history_.clear();
    recovering_ = false;
  }
  if (!decoded) {
    if (!cfg_.enable_codec_plc && !cng_ && !dtx_ && tones_.empty() &&
        (it == packets_.end() || it->first - *cursor_ >= tick || lost_samples_)) {
      if (!lost_samples_)
        AnalyzeLoss();
      n = lags_[lag_index_ == 3 ? 1 : lag_index_];
    }
    Conceal(n);
  } else {
    // 首个静音描述包仍由正常解码产生，后续无包时才请求内部舒适噪声。
    operation_ = RTC_AUDIO_NORMAL;
    if (lost_samples_) {
      if (lost_samples_ >= 15 * tick) {
        ++stats_.interruption_count;
        stats_.total_interruption_duration_ms += int64_t(lost_samples_) * 1000 / format_.rate;
      }
      stats_.delayed_packet_outage_samples += lost_samples_;
      ++stats_.delayed_packet_outage_events;
      if (!(cfg_.enable_codec_plc && format_.opus()) && !history_.empty() && tones_.empty()) {
        operation_ = RTC_AUDIO_MERGE;
        Merge(&pcm);
      }
      loss_ticks_ = 0;
      lost_samples_ = 0;
      pitch_history_.clear();
    }
    update_noise_ = operation_ != RTC_AUDIO_MERGE;
    if (dtx_)
      stats_.generated_noise_samples += n;
    sync_.insert(sync_.end(), pcm.begin(), pcm.end());
  }
  *cursor_ += n;
}

void NetEq::PlayTone(int64_t start) {
  static constexpr int frequencies[][2] = {{941, 1336}, {697, 1209}, {697, 1336}, {697, 1477},
                                           {770, 1209}, {770, 1336}, {770, 1477}, {852, 1209},
                                           {852, 1336}, {852, 1477}, {941, 1209}, {941, 1477},
                                           {697, 1633}, {770, 1633}, {852, 1633}, {941, 1633}};
  for (auto it = tones_.begin(); it != tones_.end();) {
    auto& tone = it->second;
    if (start >= it->first + tone.duration + (tone.ended ? 0 : format_.rate / 10)) {
      it = tones_.erase(it);
      continue;
    }
    // 两个二阶振荡器跨播放块保存相位，低频分量衰减 3 dB。
    if (!tone.position)
      for (int j = 0; j < 2; ++j) {
        double phase = 6.283185307179586 * frequencies[tone.event][j] / format_.rate;
        tone.coeff[j] = std::lround(32768 * std::cos(phase));
        tone.prev[j] = std::lround(16384 * std::sin(phase));
      }
    int amplitude = std::lround(16141 * std::pow(10., -tone.volume / 20.));
    // 预先生成同步缓冲区中的重叠区，下一拍直接沿用已生成的采样。
    int overlap = format_.rate / 1600;
    for (int i = 0; i < format_.rate / 100 + overlap; ++i) {
      int64_t offset = start + i - it->first;
      if (offset < tone.position || offset >= tone.duration)
        continue;
      while (tone.position <= offset) {
        for (int j = 0; j < 2; ++j) {
          int sample = ((tone.coeff[j] * tone.last[j] + 8192) >> 14) - tone.prev[j];
          tone.prev[j] = tone.last[j];
          tone.last[j] = sample;
        }
        ++tone.position;
      }
      int mix = tone.last[1] + ((tone.last[0] * 23171 + 16384) >> 15);
      int16_t v = static_cast<int16_t>((mix * amplitude + 8192) >> 14);
      std::fill_n(sync_.data() + i * format_.channels, format_.channels, v);
      operation_ = RTC_AUDIO_DTMF;
      update_noise_ = false;
    }
    // 连续打包的按键必须在同一采样时钟上无缝衔接。单事件沿用参考版的播放块长度。
    int block = (tone.packed ? format_.rate : cfg_.sample_rate_hz) / 100;
    if (tone.ended && start + overlap + block >= it->first + tone.duration)
      it = tones_.erase(it);
    else
      ++it;
  }
}

rtc_audio_frame_t NetEq::GetAudio(Timestamp now, std::optional<rtc_audio_operation_e> force) {
  const int ch = format_.channels, tick = format_.rate / 100;
  auto begin = Clock::GetRealTimeClock()->CurrentTime();
  rtc_audio_frame_t result;
  result.sample_rate_hz = format_.rate;
  result.channels = ch;
  result.render_ts_us = now.us();
  if (!cursor_) {
    if (!packets_.empty() && (now - packets_.begin()->second.arrival).ms() >= cfg_.min_delay_ms)
      cursor_ = packets_.begin()->first;
    else if (!tones_.empty()) {
      cursor_ = tones_.begin()->first;
      anchor_ = *cursor_;
      capture_us_ = now.us();
    } else {
      result.samples.assign(tick * ch, 0);
      result.muted = true;
      result.operation = RTC_AUDIO_MUTED;
      return result;
    }
    // 保留 0.625 毫秒重叠区，播放跨帧拼接时使用相同的时间基准。
    sync_.assign(format_.rate / 1600 * ch, 0);
  }
  const int before = sync_.size() / ch;
  const int overlap = format_.rate / 1600;
  const int available = std::max(0, before - overlap);
  const int target = TargetDelayMs();
  const int level = delay_.PlayoutDelay(now.ms() + 10, (*cursor_ - before) * 1000 / format_.rate);
  int factor = target <= 20 ? 251 : target <= 60 ? 252 : target <= 140 ? 253 : 254;
  if (!cng_ && !dtx_ && !lost_samples_)
    filtered_ += (QueuedMs() - filtered_) * (256 - factor) / 256.;
  operation_ = RTC_AUDIO_NORMAL;
  if (next_stretch_ > 0)
    --next_stretch_;
  auto choice = RTC_AUDIO_NORMAL;
  const bool expected = !packets_.empty() && packets_.begin()->first == *cursor_;
  if (expected && !lost_samples_ && !dtx_ && !cng_ && tones_.empty()) {
    int high = target + delay_.peak() + 20;
    if (level >= 4 * high)
      choice = RTC_AUDIO_FAST_ACCELERATE;
    else if (next_stretch_ <= 0) {
      if (level >= high)
        choice = RTC_AUDIO_ACCELERATE;
      else if (level < target)
        choice = RTC_AUDIO_PREEMPTIVE_EXPAND;
    }
  }
  if (force)
    choice = *force;
  bool accelerate = choice == RTC_AUDIO_ACCELERATE || choice == RTC_AUDIO_FAST_ACCELERATE;
  bool stretch = accelerate || choice == RTC_AUDIO_PREEMPTIVE_EXPAND;
  int required = available < tick ? tick : 0;
  const bool prepare = stretch;
  if (stretch) {
    if (available >= 3 * tick || (available >= tick && packet_samples_ >= 3 * tick)) {
      required = 0;
      if (accelerate && available < 3 * tick)
        stretch = false;
    } else if (available < 2 * tick && packet_samples_ < 3 * tick) {
      required = 2 * tick;
      if (accelerate)
        stretch = false;
    } else
      required = tick;
  }
  const size_t needed = (tick + overlap) * ch;
  auto expand = [&] {
    if (!lost_samples_)
      AnalyzeLoss();
    while (sync_.size() < needed) {
      int n = cfg_.enable_codec_plc ? tick : lags_[lag_index_ == 3 ? 1 : lag_index_];
      Conceal(n);
      *cursor_ += n;
    }
  };
  if (choice == RTC_AUDIO_EXPAND && available < tick)
    expand();
  // 单独的电话事件无需调用语音解码器或将其统计为丢包。
  if (!tones_.empty() && !packets_.count(*cursor_) && sync_.size() < needed) {
    auto tone = tones_.upper_bound(*cursor_);
    if (tone != tones_.begin()) {
      --tone;
      if (tone->first + tone->second.duration > *cursor_) {
        sync_.insert(sync_.end(), tick * ch, 0);
        *cursor_ += tick;
      }
    }
  }
  if (!packets_.empty() && (lost_samples_ || cng_ || dtx_) && choice != RTC_AUDIO_EXPAND) {
    auto next = packets_.begin()->first;
    int64_t end = *cursor_ - lost_samples_;
    bool late = next == end;
    int span = static_cast<int>((packets_.rbegin()->first - next) * 1000 / format_.rate);
    span += std::max<int64_t>(0, (now - packets_.rbegin()->second.arrival).ms() + 10);
    // 退出静音或长丢包前先积累半个目标延迟，避免刚恢复又欠载。
    bool wait = !force && span < target / 2 && tones_.empty() &&
                std::none_of(packets_.begin(), packets_.end(), [](const auto& entry) {
                  const auto& p = entry.second;
                  return p.format.codec == RTC_AUDIO_CN || (p.format.opus() && p.data.size() <= 2);
                });
    if (cng_ || dtx_) {
      if (wait && next <= *cursor_ && sync_.size() < needed)
        GenerateNoise(tick);
    } else if (wait && !predictions_.empty() && predictions_[0].gain < 8192) {
      expand();
    } else if (next >= end && (!late || sync_.size() < needed) &&
               (next - end <= loss_ticks_ * tick || span > target + 50)) {
      *cursor_ = next;
      if (late && choice != RTC_AUDIO_MERGE) {
        if (!cfg_.enable_codec_plc && !pitch_history_.empty()) {
          recovering_ = true;
        } else {
          pitch_history_.clear();
        }
        lost_samples_ = 0;
        loss_ticks_ = 0;
      } else if (!cfg_.enable_codec_plc && tones_.empty()) {
        // 合并使用尚未播放的补偿尾段，即使尾段本身已足够播放一拍。
        DecodeNext(now);
      }
    }
  }
  while (sync_.size() < needed) {
    if (lost_samples_ && operation_ == RTC_AUDIO_EXPAND && !cfg_.enable_codec_plc &&
        !packets_.empty() && tones_.empty()) {
      expand();
    } else
      DecodeNext(now);
  }
  while (int(sync_.size() / ch) - before < required && packets_.count(*cursor_) && !cng_ && !dtx_ &&
         operation_ == RTC_AUDIO_NORMAL && prepare)
    DecodeNext(now);
  if (stretch && operation_ == RTC_AUDIO_NORMAL && !cng_ && !dtx_ &&
      (!accelerate || int(sync_.size() / ch) >= 3 * tick)) {
    int delta =
        Stretch(accelerate, choice == RTC_AUDIO_FAST_ACCELERATE && cfg_.enable_fast_accelerate,
                int(sync_.size() / ch) - before);
    operation_ = choice;
    update_noise_ = !delta;
    if (delta) {
      filtered_ = std::max(0., filtered_ + delta * 10. / tick);
      next_stretch_ = 6;
    }
  }
  int64_t start = *cursor_ - int64_t(sync_.size() / ch);
  result.capture_ts_us =
      std::max<int64_t>(0, capture_us_ + (start - anchor_) * 1000000 / format_.rate);
  PlayTone(start);
  result.samples.assign(sync_.begin(), sync_.begin() + tick * ch);
  result.operation = operation_;
  sync_.erase(sync_.begin(), sync_.begin() + tick * ch);
  history_.insert(history_.end(), result.samples.begin(), result.samples.end());
  if (history_.size() > size_t(6 * tick * ch))
    history_.erase(history_.begin(), history_.end() - 6 * tick * ch);
  if (lost_samples_) {
    ++loss_ticks_;
    playout_ = playout_.value_or(start) + tick;
  } else
    playout_ = std::max(playout_.value_or(start), start + tick);
  // 未解码新包时沿用上次写入同步缓冲的模式，跳过剩余的变速及合并波形。
  if (update_noise_ && !lost_samples_)
    EstimateNoise();
  stats_.level_dbov = AudioLevel(result.samples);
  result.muted = result.operation == RTC_AUDIO_MUTED;
  result.voice_active = stats_.level_dbov < 50 && !cng_ && !dtx_;
  stats_.last_operation = result.operation;
  stats_.total_processing_delay_us += (Clock::GetRealTimeClock()->CurrentTime() - begin).us();
  return result;
}
}  // 命名空间 rtc
