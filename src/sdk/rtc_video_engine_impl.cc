#include "sdk/rtc_video_engine_impl.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <new>

#include "call/webrtc_p2p_backend.h"
#include "moq/moq_transport.h"
#if RTC_ENABLE_AUDIO
#include "modules/audio_coding/audio_pipeline.h"
#endif
#include "rtc_base/logging.h"

namespace rtc {

namespace {

SimulcastAllocatorConfig MakeSafeAllocatorConfig(const EngineConfig& config,
                                                 bool use_simulcast) {
  const uint32_t min_total = std::max<uint32_t>(30'000, config.min_bitrate_bps);
  const uint32_t max_total = std::max<uint32_t>(min_total, config.max_bitrate_bps);
  const uint32_t low_max =
      std::min(max_total, std::max<uint32_t>(config.low_layer_max_bps, 60'000));
  const uint32_t low_min = std::min<uint32_t>(120'000, low_max);
  return SimulcastAllocatorConfig{
      use_simulcast, min_total, low_min, low_max, 400'000, 80'000, max_total};
}

}  // namespace

std::unique_ptr<RtcVideoEngine> RtcVideoEngine::Create(
    const EngineConfig& config,
    IRtcEventObserver* observer,
    std::shared_ptr<IMoqQuicEngine> custom_moq_quic_engine) {
  if (!config.enable_video && config.audio.direction == RTC_AUDIO_DISABLED &&
      !config.enable_datachannel)
    return nullptr;
  if (config.audio.direction != RTC_AUDIO_DISABLED) {
#if RTC_ENABLE_AUDIO
    if (!ValidAudioConfig(config.audio) ||
        (config.transport_mode != RTC_TRANSPORT_MODE_WEBRTC_P2P &&
         (config.audio.codec != RTC_AUDIO_OPUS || config.audio.channels > 2)))
      return nullptr;
#else
    return nullptr;
#endif
  }
  if (config.enable_video && config.publish_codec != RTC_CODEC_H264 &&
      config.publish_codec != RTC_CODEC_H265) {
    RTC_LOG(kError) << "RtcVideoEngine::Create failed: unsupported codec="
                    << static_cast<int>(config.publish_codec);
    return nullptr;
  }
  if (config.transport_mode != RTC_TRANSPORT_MODE_WEBRTC_P2P &&
      config.transport_mode != RTC_TRANSPORT_MODE_MOQ &&
      config.transport_mode != RTC_TRANSPORT_MODE_MOQ_WEBTRANSPORT) {
    RTC_LOG(kError) << "RtcVideoEngine::Create failed: invalid transport_mode="
                    << static_cast<int>(config.transport_mode);
    return nullptr;
  }
  try {
    return std::make_unique<RtcVideoEngineImpl>(
        config, observer, std::move(custom_moq_quic_engine));
  } catch (const std::bad_alloc&) {
    RTC_LOG(kError) << "RtcVideoEngine::Create failed: out of memory";
    return nullptr;
  }
}

void RtcVideoEngine::SetMinLogSeverity(LoggingSeverity severity) {
  LogMessage::SetMinLogSeverity(severity);
}

void RtcVideoEngine::SetLogToStderr(bool enable) {
  LogMessage::SetLogToStderr(enable);
}

void RtcVideoEngine::AddLogSink(LogSink* sink, LoggingSeverity min_severity) {
  LogMessage::AddLogSink(sink, min_severity);
}

void RtcVideoEngine::RemoveLogSink(LogSink* sink) {
  LogMessage::RemoveLogSink(sink);
}

RtcVideoEngineImpl::RtcVideoEngineImpl(
    const EngineConfig& config,
    IRtcEventObserver* observer,
    std::shared_ptr<IMoqQuicEngine> custom_moq_quic_engine)
    : clock_(Clock::GetRealTimeClock()),
      config_(config),
      use_simulcast_(
          (config.transport_mode == RTC_TRANSPORT_MODE_MOQ ||
           config.transport_mode == RTC_TRANSPORT_MODE_MOQ_WEBTRANSPORT) &&
          config.enable_simulcast),
      observer_(observer),
      queues_(std::make_unique<SdkTaskQueues>()),
      rate_allocator_(MakeSafeAllocatorConfig(config, use_simulcast_)),
      cb_checker_(queues_->callback()),
      cb_safety_(PendingTaskSafetyFlag::CreateDetached()) {
  const bool is_moq =
      (config_.transport_mode == RTC_TRANSPORT_MODE_MOQ ||
       config_.transport_mode == RTC_TRANSPORT_MODE_MOQ_WEBTRANSPORT);
  RTC_LOG(kInfo) << "RtcVideoEngine created (mode="
                 << (config_.transport_mode ==
                             RTC_TRANSPORT_MODE_MOQ_WEBTRANSPORT
                         ? "IETF_MoQ_WebTransport_H3"
                         : (is_moq ? "IETF_MoQ_Draft17" : "WebRTC_P2P"))
                 << ", codec="
                 << (config_.publish_codec == RTC_CODEC_H265 ? "H265" : "H264")
                 << ", simulcast=" << (use_simulcast_ ? "on" : "off") << ")";
  if (is_moq) {
    backend_ = std::make_unique<MoqRelayBackend>(
        clock_, queues_.get(), config_, this,
        std::move(custom_moq_quic_engine));
  } else {
    backend_ =
        std::make_unique<WebRtcP2pBackend>(clock_, queues_.get(), config_, this);
  }
#if RTC_ENABLE_AUDIO
  if (config_.audio.direction != RTC_AUDIO_DISABLED)
    audio_ = std::make_unique<AudioPipeline>(config_, backend_.get(), observer_,
                                             queues_->callback(), &cb_safety_);
#endif
}

RtcVideoEngineImpl::~RtcVideoEngineImpl() {
  LeaveRoom();
  queues_->callback()->Invoke([this]() {
    RTC_DCHECK_RUN_ON(&cb_checker_);
    cb_safety_.flag()->SetNotAlive();
  });
#if RTC_ENABLE_AUDIO
  audio_.reset();
#endif
  backend_.reset();
  queues_->ShutdownAll();
  RTC_LOG(kInfo) << "RtcVideoEngine destroyed cleanly";
}

int RtcVideoEngineImpl::JoinRoom(const std::string& room_id,
                                 const std::string& local_peer_id) {
  if (room_id.empty() || local_peer_id.empty()) {
    return RTC_ERR_INVALID_ARG;
  }
  std::lock_guard<std::mutex> lock(lifecycle_mu_);
  if (joined_.load(std::memory_order_acquire) ||
      direct_sdp_active_.load(std::memory_order_acquire)) {
    return RTC_ERR_ALREADY_CONNECTED;
  }
  joined_.store(true, std::memory_order_release);
  const int rc = backend_->StartSession(room_id, local_peer_id);
  if (rc != RTC_OK) {
    joined_.store(false, std::memory_order_release);
  }
  return rc;
}

int RtcVideoEngineImpl::LeaveRoom() {
  {
    std::lock_guard<std::mutex> lock(lifecycle_mu_);
    const bool was_joined = joined_.exchange(false, std::memory_order_acq_rel);
    const bool was_direct =
        direct_sdp_active_.exchange(false, std::memory_order_acq_rel);
    if (!was_joined && !was_direct) {
      return RTC_OK;
    }
    RTC_LOG(kInfo) << "Leaving session";
    if (backend_) {
      backend_->StopSession();
#if RTC_ENABLE_AUDIO
      if (audio_)
        audio_->Stop();
#endif
    }
    // 立即使旧会话排入 callback 队列但尚未执行的事件失效，防止残留回调泄漏至下一轮 JoinRoom 会话。
    cb_safety_.Reset(PendingTaskSafetyFlag::CreateDetached());
    {
      std::lock_guard<std::mutex> bwe_lock(bwe_alloc_mu_);
      rate_allocator_ = SimulcastRateAllocator(
          MakeSafeAllocatorConfig(config_, use_simulcast_));
      has_last_allocation_ = false;
      last_allocation_ = VideoBitrateAllocation{};
    }
  }
  if (!queues_->callback()->IsCurrent()) {
    queues_->callback()->Invoke([]() {});
  }
  return RTC_OK;
}

int RtcVideoEngineImpl::PushAudioFrame(const rtc_audio_frame_t& frame) {
#if RTC_ENABLE_AUDIO
  if (!joined_.load() && !direct_sdp_active_.load())
    return RTC_ERR_NOT_CONNECTED;
  if (audio_)
    return audio_->Push(frame);
#endif
  return RTC_ERR_CODEC_UNSUPPORTED;
}

int RtcVideoEngineImpl::PullAudioFrame(rtc_audio_frame_t* mix,
                                       std::vector<rtc_audio_frame_t>* tracks) {
#if RTC_ENABLE_AUDIO
  if (!joined_.load() && !direct_sdp_active_.load())
    return RTC_ERR_NOT_CONNECTED;
  if (audio_)
    return audio_->Pull(mix, tracks);
#endif
  return RTC_ERR_CODEC_UNSUPPORTED;
}

int RtcVideoEngineImpl::SetAudioMuted(bool muted, const std::string& id) {
#if RTC_ENABLE_AUDIO
  if (audio_)
    return audio_->SetGain(id, muted, {});
#endif
  return RTC_ERR_CODEC_UNSUPPORTED;
}

int RtcVideoEngineImpl::SetAudioVolume(float gain, const std::string& id) {
#if RTC_ENABLE_AUDIO
  if (audio_)
    return audio_->SetGain(id, {}, gain);
#endif
  return RTC_ERR_CODEC_UNSUPPORTED;
}

int RtcVideoEngineImpl::SetAudioPlayoutDelay(int low, int high) {
#if RTC_ENABLE_AUDIO
  if (audio_)
    return audio_->SetDelay(low, high);
#endif
  return RTC_ERR_CODEC_UNSUPPORTED;
}

int RtcVideoEngineImpl::SendDtmf(uint8_t event, int duration, int gap) {
#if RTC_ENABLE_AUDIO
  if (!joined_.load() && !direct_sdp_active_.load())
    return RTC_ERR_NOT_CONNECTED;
  if (audio_)
    return audio_->Dtmf(event, duration, gap);
#endif
  return RTC_ERR_CODEC_UNSUPPORTED;
}

int RtcVideoEngineImpl::SetAudioSubscription(const std::string& peer,
                                             rtc_audio_subscription_e mode) {
  if (peer.empty() || mode < RTC_AUDIO_FOLLOW_VIDEO || mode > RTC_AUDIO_UNSUBSCRIBE)
    return RTC_ERR_INVALID_ARG;
  if (!config_.audio.receives())
    return RTC_ERR_PROTOCOL;
  return backend_->SetAudioSubscription(peer, mode);
}

void RtcVideoEngineImpl::OnBackendAudioSendConfig(std::optional<AudioSendConfig> cfg) {
#if RTC_ENABLE_AUDIO
  if (audio_)
    audio_->Configure(cfg);
#endif
}

void RtcVideoEngineImpl::OnBackendAudioReset(const std::string& id) {
#if RTC_ENABLE_AUDIO
  if (audio_)
    audio_->Remove(id);
#endif
}

void RtcVideoEngineImpl::OnBackendAudioTrack(const std::string& peer, const std::string& id,
                                             std::optional<AudioFormat> format) {
  if (!format)
    OnBackendAudioReset(id);
  if (observer_)
    queues_->callback()->PostTask(SafeTask(cb_safety_.flag(), [obs = observer_, peer, id, format] {
      if (format)
        obs->OnRemoteAudioTrackPublished(peer, id, format->codec);
      else
        obs->OnRemoteAudioTrackUnpublished(peer, id);
    }));
}

void RtcVideoEngineImpl::OnBackendAudioPacket(const std::string& peer, const std::string& id,
                                              AudioPacket p) {
#if RTC_ENABLE_AUDIO
  if (audio_)
    audio_->Receive(peer, id, std::move(p));
#endif
}

int RtcVideoEngineImpl::PushVideoFrame(const rtc_encoded_frame_t& frame) {
  if (!config_.enable_video) return RTC_ERR_PROTOCOL;
  if (frame.data == nullptr || frame.size == 0) {
    return RTC_ERR_INVALID_ARG;
  }
  if (config_.publish_codec != RTC_CODEC_H264 &&
      config_.publish_codec != RTC_CODEC_H265) {
    return RTC_ERR_CODEC_UNSUPPORTED;
  }
  if (!joined_.load(std::memory_order_acquire) &&
      !direct_sdp_active_.load(std::memory_order_acquire)) {
    return RTC_ERR_NOT_CONNECTED;
  }
  // WebRTC P2P 单 SSRC 模式下若业务同时开启了双码流（enable_simulcast=true），
  // 忽略低清子码流帧，避免双分辨率 SPS/PPS 与参考帧交织污染同一 SSRC。
  if (!use_simulcast_ && config_.enable_simulcast &&
      frame.layer == RTC_STREAM_LAYER_LOW) {
    return RTC_OK;
  }

  constexpr uint64_t kMaxSafeCaptureUs =
      static_cast<uint64_t>(std::numeric_limits<int64_t>::max() - 1);
  const uint64_t clamped_ts_us = std::min(frame.capture_ts_us, kMaxSafeCaptureUs);

  EncodedVideoFrame internal;
  internal.data.assign(frame.data, frame.data + frame.size);
  internal.capture_time =
      Timestamp::Micros(static_cast<int64_t>(clamped_ts_us));
  internal.rtp_timestamp = MicrosToRtp90kHzU64(frame.capture_ts_us);
  internal.codec = static_cast<VideoCodec>(config_.publish_codec);
  internal.layer =
      (use_simulcast_ && frame.layer == RTC_STREAM_LAYER_LOW)
          ? SpatialLayer::kLow
          : SpatialLayer::kHigh;
  internal.dep.is_keyframe = frame.is_keyframe;
  internal.dep.spatial_id = static_cast<uint8_t>(internal.layer);
  internal.dep.temporal_id = frame.is_keyframe ? 0 : frame.temporal_id;
  internal.dep.discardable = frame.is_keyframe ? false : frame.discardable;

  return backend_->SendEncodedFrame(std::move(internal));
}

int RtcVideoEngineImpl::ReportDecodeTime(uint32_t decode_time_us) {
  if (!backend_) {
    return RTC_ERR_NOT_INITIALIZED;
  }
  const int64_t clamped_us =
      std::clamp<int64_t>(static_cast<int64_t>(decode_time_us), 0, 50'000);
  backend_->ReportDecodeTime(TimeDelta::Micros(clamped_us));
  return RTC_OK;
}

int RtcVideoEngineImpl::SubscribeTrack(const std::string& remote_track_id,
                                       rtc_stream_layer_e preferred_layer) {
  if (remote_track_id.empty()) {
    return RTC_ERR_INVALID_ARG;
  }
  return backend_->SubscribeRemoteTrack(
      remote_track_id, preferred_layer == RTC_STREAM_LAYER_LOW
                           ? SpatialLayer::kLow
                           : SpatialLayer::kHigh);
}

int RtcVideoEngineImpl::SwitchSubscribedLayer(
    const std::string& remote_track_id,
    rtc_stream_layer_e preferred_layer) {
  if (remote_track_id.empty()) {
    return RTC_ERR_INVALID_ARG;
  }
  return backend_->SwitchSubscribedLayer(
      remote_track_id, preferred_layer == RTC_STREAM_LAYER_LOW
                           ? SpatialLayer::kLow
                           : SpatialLayer::kHigh);
}

int RtcVideoEngineImpl::UnsubscribeTrack(const std::string& remote_track_id) {
  if (remote_track_id.empty()) {
    return RTC_ERR_INVALID_ARG;
  }
  return backend_->UnsubscribeRemoteTrack(remote_track_id);
}

int RtcVideoEngineImpl::RequestRemoteIdr(const std::string& remote_track_id) {
  return backend_->RequestRemoteKeyFrame(remote_track_id);
}

int RtcVideoEngineImpl::SetP2pCongestionControl(rtc_p2p_cc_algo_e algo) {
  if (algo != RTC_P2P_CC_GOOG_CC && algo != RTC_P2P_CC_SCREAM) {
    return RTC_ERR_INVALID_ARG;
  }
  return backend_->SetP2pCongestionControl(algo);
}

int RtcVideoEngineImpl::SetQuicCongestionControl(rtc_quic_cc_algo_e algo) {
  return backend_->SetQuicCongestionControl(algo);
}

int RtcVideoEngineImpl::SetCustomQuicCongestionController(
    std::shared_ptr<IQuicCongestionControllerFactory> factory) {
  return backend_->SetCustomQuicCongestionController(std::move(factory));
}

int RtcVideoEngineImpl::CreateLocalOffer(std::string* out_sdp) {
  if (out_sdp == nullptr) {
    return RTC_ERR_INVALID_ARG;
  }
  std::lock_guard<std::mutex> lock(lifecycle_mu_);
  if (joined_.load(std::memory_order_acquire) &&
      !config_.signaling_or_moq_url.empty()) {
    return RTC_ERR_ALREADY_CONNECTED;
  }
  const int rc = backend_->CreateLocalOffer(out_sdp);
  if (rc == RTC_OK) {
    direct_sdp_active_.store(true, std::memory_order_release);
  }
  return rc;
}

int RtcVideoEngineImpl::SetRemoteDescription(std::string_view sdp_type,
                                             std::string_view remote_sdp,
                                             std::string* out_answer_sdp) {
  if (sdp_type.empty() || remote_sdp.empty()) {
    return RTC_ERR_INVALID_ARG;
  }
  std::lock_guard<std::mutex> lock(lifecycle_mu_);
  if (joined_.load(std::memory_order_acquire) &&
      !config_.signaling_or_moq_url.empty()) {
    return RTC_ERR_ALREADY_CONNECTED;
  }
  const int rc =
      backend_->SetRemoteDescription(sdp_type, remote_sdp, out_answer_sdp);
  if (rc == RTC_OK) {
    direct_sdp_active_.store(true, std::memory_order_release);
  }
  return rc;
}

int RtcVideoEngineImpl::AddRemoteIceCandidate(std::string_view candidate_sdp) {
  return backend_->AddRemoteIceCandidate(candidate_sdp);
}

int RtcVideoEngineImpl::CreateDataChannel(const DataChannelConfig& config) {
  return backend_->CreateDataChannel(config);
}

int RtcVideoEngineImpl::SendData(int channel_id,
                                 const uint8_t* data,
                                 size_t size,
                                 bool is_binary) {
  if (size > 0 && data == nullptr) {
    return RTC_ERR_INVALID_ARG;
  }
  return backend_->SendData(channel_id, MakeArrayView(data, size), is_binary);
}

int RtcVideoEngineImpl::CloseDataChannel(int channel_id) {
  return backend_->CloseDataChannel(channel_id);
}

// ======================= 隔离队列事件回调分发 =======================

void RtcVideoEngineImpl::OnBackendConnectionState(rtc_connection_state_e state,
                                                  int reason_code) {
  IRtcEventObserver* const obs = observer_;
  if (obs == nullptr) {
    return;
  }
  queues_->callback()->PostTask(
      SafeTask(cb_safety_.flag(), [this, obs, state, reason_code]() {
        RTC_DCHECK_RUN_ON(&cb_checker_);
        obs->OnConnectionState(state, reason_code);
      }));
}

void RtcVideoEngineImpl::OnBackendTargetTransferRate(
    const TargetTransferRate& rate) {
  if (!config_.enable_video && !config_.audio.sends())
    return;
  const double raw_loss =
      std::isnan(rate.loss_rate_ratio) ? 0.0 : rate.loss_rate_ratio;
  const double loss = std::clamp(raw_loss, 0.0, 0.45);
  double overhead_ratio = 0.0;
  if (config_.transport_mode == RTC_TRANSPORT_MODE_MOQ ||
      config_.transport_mode == RTC_TRANSPORT_MODE_MOQ_WEBTRANSPORT) {
    // 每个视频分片还包括 QUIC 包头、认证标签和流帧头；小对象及帧尾包也占用预算。
    // 低延迟模式将部分带宽留给控制流和瞬时帧大小波动。
    const double header_ratio = config_.zero_playout_delay ? 0.08 : 0.045;
    overhead_ratio = (1.0 + header_ratio) / (1.0 - loss) - 1.0;
  } else {
    // RTP 固定头 + RFC 8285 头部扩展 + RTCP TWCC/RR 反馈开销（约 3.0%）。
    constexpr double kRtpHeaderOverhead = 0.030;
    double fec_ratio = 0.0;
    if (config_.enable_flexfec) {
      if (rate.target_rate < DataRate::KilobitsPerSec(200) ||
          (loss < 0.02 && rate.rtt < TimeDelta::Millis(70))) {
        fec_ratio = 0.005;  // 仅分摊稀疏 IDR 关键帧冗余校验开销。
      } else {
        const double rtt_factor =
            (rate.rtt >= TimeDelta::Millis(80)) ? 1.35 : 1.0;
        fec_ratio = std::clamp(loss * 1.4 * rtt_factor, 0.05, 0.40) + 0.01;
      }
    }
    const double rtx_ratio =
        loss * ((config_.enable_flexfec && fec_ratio >= 0.05) ? 0.55 : 1.05);
    overhead_ratio = kRtpHeaderOverhead + fec_ratio + rtx_ratio;
  }

  DataRate budget = rate.target_rate;
#if RTC_ENABLE_AUDIO
  if (audio_ && config_.audio.sends() && budget.IsFinite()) {
    budget = DataRate::BitsPerSec(budget.bps() - audio_->Network(budget.bps(), loss));
  }
#endif
  if (!config_.enable_video)
    return;
  budget = std::min(budget, rate.video_limit);
  VideoBitrateAllocation alloc;
  bool notify_layers[2] = {false, false};
  {
    std::lock_guard<std::mutex> bwe_lock(bwe_alloc_mu_);
    alloc = rate_allocator_.Allocate(budget, overhead_ratio);
    if ((config_.audio.sends() || rate.video_limit.IsFinite()) &&
        alloc.TotalBitrateBps() > budget.bps()) {
      uint32_t remaining = static_cast<uint32_t>(budget.bps());
      for (auto& layer : alloc.layers) {
        layer.target_bitrate_bps = std::min(remaining, layer.target_bitrate_bps);
        remaining -= layer.target_bitrate_bps;
        if (!layer.target_bitrate_bps)
          layer = {};
      }
    }
    // 对端协商上限和 RTP 熔断优先于本地编码器最低码率。
    const bool p2p = config_.transport_mode == RTC_TRANSPORT_MODE_WEBRTC_P2P;
    if (p2p && alloc.layers[1].target_bitrate_bps > rate.target_rate.bps()) {
      alloc.layers[1].target_bitrate_bps = static_cast<uint32_t>(rate.target_rate.bps());
      if (rate.target_rate.IsZero()) {
        alloc.layers[1] = {};
      }
    }
    for (int i = 0; i < 2; ++i) {
      if (!use_simulcast_ && i == 0) {
        continue;
      }
      const auto& cur = alloc.layers[i];
      const auto& prev = last_allocation_.layers[i];
      notify_layers[i] =
          !has_last_allocation_ || (cur.active != prev.active) ||
          ((p2p || config_.audio.sends()) && prev.target_bitrate_bps > budget.bps()) ||
          (cur.target_fps != prev.target_fps) ||
          (std::abs(static_cast<int64_t>(cur.target_bitrate_bps) -
                    static_cast<int64_t>(prev.target_bitrate_bps)) >= 25'000);
      // 以实际通知过的码率为基准，避免连续小步调整永远达不到通知阈值。
      if (notify_layers[i]) {
        last_allocation_.layers[i] = cur;
      }
    }
    has_last_allocation_ = true;
    for (int i = 0; i < 2; ++i) {
      const SpatialLayer sl =
          (i == 0) ? SpatialLayer::kLow : SpatialLayer::kHigh;
      backend_->SetLayerActive(sl, alloc.layers[i].active);
    }
  }

  IRtcEventObserver* const obs = observer_;
  if (obs == nullptr) {
    return;
  }
  for (int i = 0; i < 2; ++i) {
    if (notify_layers[i]) {
      const auto cur = alloc.layers[i];
      const rtc_stream_layer_e c_layer =
          (i == 0) ? RTC_STREAM_LAYER_LOW : RTC_STREAM_LAYER_HIGH;
      queues_->callback()->PostTask(
          SafeTask(cb_safety_.flag(), [this, obs, c_layer, cur]() {
            RTC_DCHECK_RUN_ON(&cb_checker_);
            obs->OnEncoderBitrateAllocation(
                c_layer, cur.active, cur.target_bitrate_bps, cur.target_fps);
          }));
    }
  }
}

void RtcVideoEngineImpl::OnBackendForceKeyFrame(SpatialLayer layer) {
  IRtcEventObserver* const obs = observer_;
  if (obs == nullptr) {
    return;
  }
  const rtc_stream_layer_e c_layer =
      (layer == SpatialLayer::kLow) ? RTC_STREAM_LAYER_LOW
                                    : RTC_STREAM_LAYER_HIGH;
  queues_->callback()->PostTask(SafeTask(cb_safety_.flag(), [this, obs, c_layer]() {
    RTC_DCHECK_RUN_ON(&cb_checker_);
    obs->OnEncoderForceIdr(c_layer);
  }));
}

void RtcVideoEngineImpl::OnBackendRemoteTrackPublished(
    const std::string& peer_id,
    const std::string& track_id,
    VideoCodec codec) {
  IRtcEventObserver* const obs = observer_;
  if (obs == nullptr) {
    return;
  }
  queues_->callback()->PostTask(
      SafeTask(cb_safety_.flag(), [this, obs, peer_id, track_id, codec]() {
        RTC_DCHECK_RUN_ON(&cb_checker_);
        obs->OnRemoteTrackPublished(
            peer_id, track_id, static_cast<rtc_video_codec_e>(codec));
      }));
}

void RtcVideoEngineImpl::OnBackendRemoteTrackUnpublished(
    const std::string& peer_id,
    const std::string& track_id) {
  IRtcEventObserver* const obs = observer_;
  if (obs == nullptr) {
    return;
  }
  queues_->callback()->PostTask(
      SafeTask(cb_safety_.flag(), [this, obs, peer_id, track_id]() {
        RTC_DCHECK_RUN_ON(&cb_checker_);
        obs->OnRemoteTrackUnpublished(peer_id, track_id);
      }));
}

void RtcVideoEngineImpl::OnBackendDecodableFrame(const std::string& peer_id,
                                                 const std::string& track_id,
                                                 EncodedVideoFrame frame) {
#if RTC_ENABLE_AUDIO
  if (audio_ && !config_.zero_playout_delay) {
    const int64_t capture = config_.transport_mode == RTC_TRANSPORT_MODE_WEBRTC_P2P
                                ? frame.sync_time_us
                                : frame.capture_time.us();
    frame.render_time = audio_->VideoRender(peer_id, capture, frame.render_time);
  }
#endif
  IRtcEventObserver* const obs = observer_;
  if (obs == nullptr) {
    return;
  }
  queues_->callback()->PostTask(SafeTask(
      cb_safety_.flag(), [this, obs, peer_id, track_id, f = std::move(frame)]() {
        RTC_DCHECK_RUN_ON(&cb_checker_);
        rtc_encoded_frame_t c_frame{};
        c_frame.data = f.data.data();
        c_frame.size = f.data.size();
        c_frame.capture_ts_us = static_cast<uint64_t>(
            f.capture_time.IsFinite() ? std::max<int64_t>(0, f.capture_time.us())
                                      : 0);
        c_frame.is_keyframe = f.dep.is_keyframe;
        c_frame.layer = (f.layer == SpatialLayer::kLow) ? RTC_STREAM_LAYER_LOW
                                                        : RTC_STREAM_LAYER_HIGH;
        c_frame.temporal_id = f.dep.temporal_id;
        c_frame.discardable = f.dep.discardable;
        c_frame.render_ts_us = static_cast<uint64_t>(
            f.render_time.IsFinite() ? std::max<int64_t>(0, f.render_time.us())
                                     : 0);
        obs->OnRemoteEncodedFrame(peer_id, track_id, c_frame);
      }));
}

void RtcVideoEngineImpl::OnBackendStatsSnapshot(
    const rtc_network_stats_t& stats) {
  IRtcEventObserver* const obs = observer_;
  if (obs == nullptr) {
    return;
  }
  queues_->callback()->PostTask(SafeTask(cb_safety_.flag(), [this, obs, stats]() {
    RTC_DCHECK_RUN_ON(&cb_checker_);
    obs->OnNetworkStats(stats);
  }));
}

void RtcVideoEngineImpl::OnBackendLocalIceCandidate(
    const std::string& sdp_mid,
    int sdp_mline_index,
    const std::string& candidate) {
  IRtcEventObserver* const obs = observer_;
  if (obs == nullptr) {
    return;
  }
  queues_->callback()->PostTask(
      SafeTask(cb_safety_.flag(), [this, obs, sdp_mid, sdp_mline_index, candidate]() {
        RTC_DCHECK_RUN_ON(&cb_checker_);
        obs->OnLocalIceCandidate(sdp_mid, sdp_mline_index, candidate);
      }));
}

void RtcVideoEngineImpl::OnBackendDataChannelState(
    const std::string& peer_id,
    int channel_id,
    const std::string& label,
    rtc_data_channel_state_e state) {
  IRtcEventObserver* const obs = observer_;
  if (obs == nullptr) {
    return;
  }
  queues_->callback()->PostTask(
      SafeTask(cb_safety_.flag(),
               [this, obs, peer_id, channel_id, label, state]() {
                 RTC_DCHECK_RUN_ON(&cb_checker_);
                 obs->OnDataChannelState(peer_id, channel_id, label, state);
               }));
}

void RtcVideoEngineImpl::OnBackendDataChannelMessage(
    const std::string& peer_id,
    int channel_id,
    bool is_binary,
    std::vector<uint8_t> payload) {
  IRtcEventObserver* const obs = observer_;
  if (obs == nullptr) {
    return;
  }
  queues_->callback()->PostTask(SafeTask(
      cb_safety_.flag(),
      [this, obs, peer_id, channel_id, is_binary, buf = std::move(payload)]() {
        RTC_DCHECK_RUN_ON(&cb_checker_);
        static constexpr uint8_t kEmptyByte = 0;
        const uint8_t* ptr = buf.empty() ? &kEmptyByte : buf.data();
        obs->OnDataChannelMessage(peer_id, channel_id, is_binary, ptr,
                                  buf.size());
      }));
}

}  // namespace rtc