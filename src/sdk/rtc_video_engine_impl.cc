#include "sdk/rtc_video_engine_impl.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "api/session_backend_interface.h"
#include "call/webrtc_p2p_backend.h"
#include "modules/video_coding/video_coding_module.h"
#include "moq/moq_transport.h"
#include "rtc_base/logging.h"
#include "rtc_base/pending_task_safety_flag.h"
#include "rtc_base/task_queue.h"
#include "rtc_base/time_utils.h"

namespace rtc {
namespace {

SimulcastAllocatorConfig MakeSafeAllocCfg(const EngineConfig& cfg, bool sim) {
  const uint32_t min_b = std::max<uint32_t>(30'000, cfg.min_bitrate_bps);
  const uint32_t max_b = std::max<uint32_t>(min_b, cfg.max_bitrate_bps);
  const uint32_t low_max = std::clamp<uint32_t>(cfg.low_layer_max_bps, 60'000, max_b);
  return {sim, min_b, std::min<uint32_t>(120'000, low_max), low_max, 400'000, 80'000, max_b};
}
constexpr SpatialLayer ToSpatial(rtc_stream_layer_e l) {
  return l == RTC_STREAM_LAYER_LOW ? SpatialLayer::kLow : SpatialLayer::kHigh;
}
constexpr rtc_stream_layer_e FromSpatial(SpatialLayer l) {
  return l == SpatialLayer::kLow ? RTC_STREAM_LAYER_LOW : RTC_STREAM_LAYER_HIGH;
}
class RtcVideoEngineImpl final : public RtcVideoEngine, public ISessionBackendObserver {
 public:
  RtcVideoEngineImpl(const EngineConfig& cfg, IRtcEventObserver* obs,
      std::shared_ptr<IMoqQuicEngine> custom_quic) : clock_(Clock::GetRealTimeClock()), cfg_(cfg),
      is_moq_(cfg.transport_mode == RTC_TRANSPORT_MODE_MOQ || cfg.transport_mode ==
      RTC_TRANSPORT_MODE_MOQ_WEBTRANSPORT), use_sim_(is_moq_ && cfg.enable_simulcast), obs_(obs),
      queues_(std::make_unique<SdkTaskQueues>()), alloc_(MakeSafeAllocCfg(cfg, use_sim_)),
      cb_flag_(PendingTaskSafetyFlag::CreateDetached()) {
    if (is_moq_) {
      backend_ = std::make_unique<MoqRelayBackend>(clock_, queues_.get(), cfg_, this,
                                                   std::move(custom_quic));
    } else {
      backend_ = std::make_unique<WebRtcP2pBackend>(clock_, queues_.get(), cfg_, this);
    }
    RTC_LOG(kInfo) << "RtcVideoEngine created (mode=" << int(cfg.transport_mode) << ")";
  }
  ~RtcVideoEngineImpl() override {
    LeaveRoom();
    queues_->callback()->Invoke([this]() {
      std::lock_guard<std::mutex> lk(cb_mu_);
      cb_flag_->SetNotAlive();
    });
    backend_.reset();
    queues_->ShutdownAll();
  }
  int JoinRoom(const std::string& room, const std::string& peer) override {
    if (room.empty() || peer.empty()) {
      return RTC_ERR_INVALID_ARG;
    }
    std::lock_guard<std::mutex> lock(life_mu_);
    if (joined_.load(std::memory_order_acquire) || direct_sdp_.load(std::memory_order_acquire)) {
      return RTC_ERR_ALREADY_CONNECTED;
    }
    joined_.store(true, std::memory_order_release);
    const int rc = backend_->StartSession(room, peer);
    if (rc != RTC_OK) {
      joined_.store(false, std::memory_order_release);
    }
    return rc;
  }
  int LeaveRoom() override {
    {
      std::lock_guard<std::mutex> lock(life_mu_);
      if (!joined_.exchange(false, std::memory_order_acq_rel) &&
          !direct_sdp_.exchange(false, std::memory_order_acq_rel)) { return RTC_OK; }
      if (backend_) {
        backend_->StopSession();
      }
      {
        std::lock_guard<std::mutex> lk(cb_mu_);
        dc_rx_q_.clear();
        dc_rx_sched_ = false;
        cb_flag_->SetNotAlive();
        cb_flag_ = PendingTaskSafetyFlag::CreateDetached();
      }
      std::lock_guard<std::mutex> bwe_lock(bwe_mu_);
      has_last_alloc_ = false;
      last_alloc_ = {};
    }
    if (!queues_->callback()->IsCurrent()) {
      queues_->callback()->Invoke([]() {});
    }
    return RTC_OK;
  }
  int PushVideoFrame(const rtc_encoded_frame_t& frame) override {
    if (!frame.data || frame.size == 0) {
      return RTC_ERR_INVALID_ARG;
    }
    if (cfg_.publish_codec != RTC_CODEC_H264 && cfg_.publish_codec != RTC_CODEC_H265) {
      return RTC_ERR_CODEC_UNSUPPORTED;
    }
    if (!joined_.load(std::memory_order_acquire) && !direct_sdp_.load(std::memory_order_acquire)) {
      return RTC_ERR_NOT_CONNECTED;
    }
    if (!use_sim_ && cfg_.enable_simulcast && frame.layer == RTC_STREAM_LAYER_LOW) {
      return RTC_OK;
    }
    constexpr auto kMaxUs = uint64_t(INT64_MAX - 1);
    EncodedVideoFrame f;
    f.data.assign(frame.data, frame.data + frame.size);
    f.capture_time = Timestamp::Micros(int64_t(std::min(frame.capture_ts_us, kMaxUs)));
    f.rtp_timestamp = MicrosToRtp90kHzU64(frame.capture_ts_us);
    f.codec = static_cast<VideoCodec>(cfg_.publish_codec);
    f.layer = (use_sim_ && frame.layer == RTC_STREAM_LAYER_LOW) ? SpatialLayer::kLow
                                                                : SpatialLayer::kHigh;
    f.dep.spatial_id = static_cast<uint8_t>(f.layer);
    f.dep.temporal_id = frame.is_keyframe ? 0 : frame.temporal_id;
    f.dep.is_keyframe = frame.is_keyframe;
    f.dep.discardable = frame.is_keyframe ? false : frame.discardable;
    return backend_->SendEncodedFrame(std::move(f));
  }
  int ReportDecodeTime(uint32_t us) override {
    if (!backend_) {
      return RTC_ERR_NOT_INITIALIZED;
    }
    backend_->ReportDecodeTime(TimeDelta::Micros(std::clamp<int64_t>(us, 0, 50'000)));
    return RTC_OK;
  }
  int SubscribeTrack(const std::string& id, rtc_stream_layer_e l) override {
    return id.empty() ? RTC_ERR_INVALID_ARG : backend_->SubscribeRemoteTrack(id, ToSpatial(l));
  }
  int SwitchSubscribedLayer(const std::string& id, rtc_stream_layer_e l) override {
    return id.empty() ? RTC_ERR_INVALID_ARG : backend_->SwitchSubscribedLayer(id, ToSpatial(l));
  }
  int UnsubscribeTrack(const std::string& id) override {
    return id.empty() ? RTC_ERR_INVALID_ARG : backend_->UnsubscribeRemoteTrack(id);
  }
  int RequestRemoteIdr(const std::string& id) override {
    return backend_->RequestRemoteKeyFrame(id);
  }
  int SetP2pCongestionControl(rtc_p2p_cc_algo_e a) override {
    return (a == RTC_P2P_CC_GOOG_CC || a == RTC_P2P_CC_SCREAM)
               ? backend_->SetP2pCongestionControl(a) : RTC_ERR_INVALID_ARG;
  }
  int SetQuicCongestionControl(rtc_quic_cc_algo_e a) override {
    return backend_->SetQuicCongestionControl(a);
  }
  int SetCustomQuicCongestionController(
      std::shared_ptr<IQuicCongestionControllerFactory> f) override {
    return backend_->SetCustomQuicCongestionController(std::move(f));
  }
  int CreateLocalOffer(std::string* sdp) override {
    return DirectSdpOp(sdp != nullptr, [&]() { return backend_->CreateLocalOffer(sdp); });
  }
  int SetRemoteDescription(std::string_view t, std::string_view s, std::string* ans) override {
    return DirectSdpOp(!t.empty() && !s.empty(),
                       [&]() { return backend_->SetRemoteDescription(t, s, ans); });
  }
  int AddRemoteIceCandidate(std::string_view c) override {
    return backend_->AddRemoteIceCandidate(c);
  }
  int CreateDataChannel(const DataChannelConfig& c) override {
    return backend_->CreateDataChannel(c);
  }
  int SendData(int id, const uint8_t* d, size_t sz, bool bin) override {
    return (sz > 0 && !d) ? RTC_ERR_INVALID_ARG : backend_->SendData(id, MakeArrayView(d, sz), bin);
  }
  int CloseDataChannel(int id) override { return backend_->CloseDataChannel(id); }
  void OnBackendConnectionState(rtc_connection_state_e s, int r) override {
    PostObs([s, r](IRtcEventObserver* o) { o->OnConnectionState(s, r); });
  }
  void OnBackendTargetTransferRate(const TargetTransferRate& rate) override {
    const double loss =
        std::clamp(std::isnan(rate.loss_rate_ratio) ? 0.0 : rate.loss_rate_ratio, 0.0, 0.45);
    double ovh = 0.025 + (loss / (1.0 - loss));
    if (!is_moq_) {
      double fec = 0.0;
      if (cfg_.enable_flexfec) {
        fec = (rate.target_rate < DataRate::KilobitsPerSec(200) || (loss < 0.02 && rate.rtt <
            TimeDelta::Millis(70))) ? 0.005 : std::clamp(loss * 1.4 * (rate.rtt >=
            TimeDelta::Millis(80) ? 1.35 : 1.0), 0.05, 0.40) + 0.01;
      }
      ovh = 0.030 + fec + loss * ((cfg_.enable_flexfec && fec >= 0.05) ? 0.55 : 1.05);
    }
    VideoBitrateAllocation a;
    bool notify[2]{};
    {
      std::lock_guard<std::mutex> lk(bwe_mu_);
      a = alloc_.Allocate(rate.target_rate, ovh);
      for (int i = 0; i < 2; ++i) {
        if (use_sim_ || i == 1) {
          const auto &c = a.layers[i], &p = last_alloc_.layers[i];
          notify[i] = !has_last_alloc_ || c.active != p.active || c.target_fps != p.target_fps ||
                      std::abs(int64_t{c.target_bitrate_bps} - int64_t{p.target_bitrate_bps}) >=
                          25'000;
        }
        backend_->SetLayerActive(i == 0 ? SpatialLayer::kLow : SpatialLayer::kHigh,
                                 a.layers[i].active);
      }
      last_alloc_ = a;
      has_last_alloc_ = true;
    }
    for (int i = 0; i < 2; ++i) {
      if (notify[i]) {
        const auto cur = a.layers[i];
        const auto cl = i == 0 ? RTC_STREAM_LAYER_LOW : RTC_STREAM_LAYER_HIGH;
        PostObs([cl, cur](IRtcEventObserver* o) {
          o->OnEncoderBitrateAllocation(cl, cur.active, cur.target_bitrate_bps, cur.target_fps);
        });
      }
    }
  }
  void OnBackendForceKeyFrame(SpatialLayer l) override {
    PostObs([cl = FromSpatial(l)](IRtcEventObserver* o) { o->OnEncoderForceIdr(cl); });
  }
  void OnBackendRemoteTrackPublished(const std::string& p, const std::string& t,
                                     VideoCodec c) override {
    PostObs([p, t, c](IRtcEventObserver* o) {
      o->OnRemoteTrackPublished(p, t, static_cast<rtc_video_codec_e>(c));
    });
  }
  void OnBackendRemoteTrackUnpublished(const std::string& p, const std::string& t) override {
    PostObs([p, t](IRtcEventObserver* o) { o->OnRemoteTrackUnpublished(p, t); });
  }
  void OnBackendDecodableFrame(const std::string& p, const std::string& t,
                               EncodedVideoFrame frame) override {
    PostObs([p, t, f = std::move(frame)](IRtcEventObserver* o) {
      auto u64 = [](Timestamp ts) {
        return uint64_t(ts.IsFinite() ? std::max<int64_t>(0, ts.us()) : 0);
      };
      o->OnRemoteEncodedFrame(
          p, t, {f.data.data(), f.data.size(), u64(f.capture_time), f.dep.is_keyframe,
                 FromSpatial(f.layer), f.dep.temporal_id, f.dep.discardable, u64(f.render_time)});
    });
  }
  void OnBackendStatsSnapshot(const rtc_network_stats_t& s) override {
    PostObs([s](IRtcEventObserver* o) { o->OnNetworkStats(s); });
  }
  void OnBackendLocalIceCandidate(const std::string& m, int idx, const std::string& c) override {
    PostObs([m, idx, c](IRtcEventObserver* o) { o->OnLocalIceCandidate(m, idx, c); });
  }
  void OnBackendDataChannelState(const std::string& p, int id,
                                 const std::string& l, rtc_data_channel_state_e s) override {
    PostObs([p, id, l, s](IRtcEventObserver* o) { o->OnDataChannelState(p, id, l, s); });
  }
  void OnBackendDataChannelMessage(const std::string& p, int id,
                                   bool bin, std::vector<uint8_t> b) override {
    if (!obs_) {
      return;
    }
    PendingTaskSafetyFlag::Ptr flag;
    {
      std::lock_guard<std::mutex> lk(cb_mu_);
      dc_rx_q_.push_back({p, id, bin, std::move(b)});
      if (dc_rx_sched_) {
        return;
      }
      dc_rx_sched_ = true;
      flag = cb_flag_;
    }
    queues_->callback()->PostTask(SafeTask(std::move(flag), [this]() {
      std::vector<DcRxItem> batch;
      {
        std::lock_guard<std::mutex> lk(cb_mu_);
        batch.swap(dc_rx_q_);
        dc_rx_sched_ = false;
      }
      static constexpr uint8_t kZero = 0;
      for (const auto& m : batch) {
        obs_->OnDataChannelMessage(m.peer, m.id, m.bin, m.data.empty() ? &kZero : m.data.data(),
                                   m.data.size());
      }
    }));
  }
 private:
  struct DcRxItem {
    std::string peer;
    int id = 0;
    bool bin = true;
    std::vector<uint8_t> data;
  };
  template <typename Op> int DirectSdpOp(bool ok, Op&& op) {
    if (!ok) {
      return RTC_ERR_INVALID_ARG;
    }
    std::lock_guard<std::mutex> lock(life_mu_);
    if (joined_.load(std::memory_order_acquire) && !cfg_.signaling_or_moq_url.empty()) {
      return RTC_ERR_ALREADY_CONNECTED;
    }
    const int rc = op();
    if (rc == RTC_OK) {
      direct_sdp_.store(true, std::memory_order_release);
    }
    return rc;
  }
  template <typename Fn> void PostObs(Fn&& fn) {
    if (!obs_) {
      return;
    }
    PendingTaskSafetyFlag::Ptr flag;
    {
      std::lock_guard<std::mutex> lk(cb_mu_);
      flag = cb_flag_;
    }
    queues_->callback()->PostTask(
        SafeTask(std::move(flag), [o = obs_, cb = std::forward<Fn>(fn)]() mutable { cb(o); }));
  }
  Clock* const clock_;
  const EngineConfig cfg_;
  const bool is_moq_, use_sim_;
  IRtcEventObserver* const obs_;
  std::unique_ptr<SdkTaskQueues> queues_;
  std::mutex life_mu_, bwe_mu_, cb_mu_;
  SimulcastRateAllocator alloc_;
  VideoBitrateAllocation last_alloc_{};
  bool has_last_alloc_ = false;
  std::unique_ptr<ISessionBackend> backend_;
  std::atomic<bool> joined_{false}, direct_sdp_{false};
  PendingTaskSafetyFlag::Ptr cb_flag_;
  std::vector<DcRxItem> dc_rx_q_;
  bool dc_rx_sched_ = false;
};

}  // namespace

std::unique_ptr<RtcVideoEngine> RtcVideoEngine::Create(const EngineConfig& cfg,
    IRtcEventObserver* obs, std::shared_ptr<IMoqQuicEngine> custom_quic) {
  if ((cfg.publish_codec != RTC_CODEC_H264 && cfg.publish_codec != RTC_CODEC_H265) ||
      (cfg.transport_mode != RTC_TRANSPORT_MODE_WEBRTC_P2P &&
       cfg.transport_mode != RTC_TRANSPORT_MODE_MOQ &&
       cfg.transport_mode != RTC_TRANSPORT_MODE_MOQ_WEBTRANSPORT)) { return nullptr; }
  try {
    return std::make_unique<RtcVideoEngineImpl>(cfg, obs, std::move(custom_quic));
  } catch (const std::bad_alloc&) { return nullptr; }
}
void RtcVideoEngine::SetMinLogSeverity(LoggingSeverity s) {
  LogMessage::SetMinLogSeverity(s);
}
void RtcVideoEngine::SetLogToStderr(bool e) {
  LogMessage::SetLogToStderr(e);
}
void RtcVideoEngine::AddLogSink(LogSink* s, LoggingSeverity m) {
  LogMessage::AddLogSink(s, m);
}
void RtcVideoEngine::RemoveLogSink(LogSink* s) {
  LogMessage::RemoveLogSink(s);
}

}  // namespace rtc
