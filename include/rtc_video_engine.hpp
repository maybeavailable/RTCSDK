#ifndef INCLUDE_RTC_VIDEO_ENGINE_HPP_
#define INCLUDE_RTC_VIDEO_ENGINE_HPP_

#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "rtc_quic_congestion_control.hpp"
#include "rtc_video_types.hpp"

namespace rtc {

enum class LoggingSeverity : int {
  kVerbose = 0,
  kInfo = 1,
  kWarning = 2,
  kError = 3,
  kNone = 4,
};

struct LogEntryView {
  LoggingSeverity severity = LoggingSeverity::kInfo;
  int64_t timestamp_us = 0;
  std::string_view queue_name;
  std::string_view file_name;
  int line = 0;
  std::string_view message;
};

class RTC_SDK_API LogSink {
 public:
  virtual ~LogSink();
  // 注意：`entry` 内的 `string_view` 字段及 `formatted_line` 仅在本次回调栈帧内有效；
  // 回调在无全局日志锁状态下调用，若需跨线程保留文本请拷贝为 `std::string`。
  virtual void OnLogMessage(const LogEntryView& entry,
                            std::string_view formatted_line) = 0;
};

// 用于嵌入式事后故障诊断的有界内存环形日志接收器。
class RTC_SDK_API RingBufferLogSink final : public LogSink {
 public:
  explicit RingBufferLogSink(size_t capacity = 256);
  ~RingBufferLogSink() override;

  RingBufferLogSink(const RingBufferLogSink&) = delete;
  RingBufferLogSink& operator=(const RingBufferLogSink&) = delete;

  void OnLogMessage(const LogEntryView& entry,
                    std::string_view formatted_line) override;

  std::vector<std::string> Snapshot() const;
  void Clear();
  size_t Size() const;

 private:
  const size_t capacity_;
  mutable std::mutex mutex_;
  std::deque<std::string> lines_;
};

struct IceServerConfig {
  std::string uri;
  std::string username;
  std::string password;
};

// 双模通用数据通道配置（兼容 RFC 8831/8832 WebRTC DataChannel 与 IETF MoQ 数据轨道）。
struct DataChannelConfig {
  std::string label = "data";
  std::string protocol;
  bool ordered = true;
  int32_t max_retransmits = -1;
  int32_t max_packet_lifetime_ms = -1;
  bool negotiated = false;
  int32_t id = -1;
};

struct AudioConfig {
  rtc_audio_direction_e direction = RTC_AUDIO_DISABLED;
  rtc_audio_playout_e playout = RTC_AUDIO_PULL;
  rtc_audio_codec_e codec = RTC_AUDIO_OPUS;
  int sample_rate_hz = 48000;
  int channels = 1;
  int bitrate_bps = 32000;
  int packet_ms = 20;
  int min_delay_ms = 0;
  int max_delay_ms = 0;  // 零表示仅受包缓冲容量约束。
  size_t max_packets = 200;
  bool enable_fec = true;
  bool enable_dtx = false;
  bool enable_red = false;
  bool enable_fast_accelerate = false;
  bool enable_muted_state = false;
  bool enable_codec_plc = false;  // Opus 丢包时优先用解码器补偿。
  bool include_track_pcm = false;

  bool sends() const {
    return direction == RTC_AUDIO_SEND_ONLY || direction == RTC_AUDIO_SEND_RECV;
  }
  bool receives() const {
    return direction == RTC_AUDIO_RECV_ONLY || direction == RTC_AUDIO_SEND_RECV;
  }
};

struct EngineConfig {
  rtc_transport_mode_e transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
  std::string signaling_or_moq_url;
  std::string auth_token;
  std::vector<IceServerConfig> ice_servers;

  rtc_video_codec_e publish_codec = RTC_CODEC_H264;
  bool enable_simulcast = false;
  bool enable_flexfec = true;
  bool zero_playout_delay = false;
  bool enable_datachannel = true;

  uint32_t min_bitrate_bps = 150'000;
  uint32_t start_bitrate_bps = 1'500'000;
  uint32_t max_bitrate_bps = 6'000'000;
  uint32_t low_layer_max_bps = 450'000;
  // MoQ 投递时限，设为 0 表示不因超时丢弃对象。
  uint32_t moq_delivery_timeout_ms = 250;

  // WebRTC P2P 拥塞控制配置（默认 GoogCC；无线图传等快变抖动信道推荐设为 RTC_P2P_CC_SCREAM）。
  rtc_p2p_cc_algo_e p2p_cc_algo = RTC_P2P_CC_GOOG_CC;

  // 可插拔 QUIC 拥塞控制配置（用于 MoQ 传输模式）。
  // 若 `custom_quic_cc_factory` 非空，则优先于 `quic_cc_algo` 生效。
  rtc_quic_cc_algo_e quic_cc_algo = RTC_QUIC_CC_BBR;
  std::shared_ptr<IQuicCongestionControllerFactory> custom_quic_cc_factory;

  // TLS 证书校验配置（用于 WSS 信令与 QUIC / WebTransport TLS 1.3 握手）：
  // - 若 `tls_pinned_cert_sha256` 非空，强制校验对端叶子证书 SHA-256 指纹；
  // - 若 `tls_verify_peer == true` 或 `tls_ca_cert_path` 非空，强制校验 X.509 信任链与 SAN 主机名/IP。
  // - 两种校验同时配置时必须均通过。启用任何证书校验的信令连接必须使用 wss://。
  bool tls_verify_peer = false;
  std::string tls_ca_cert_path;
  std::string tls_pinned_cert_sha256;
  bool enable_video = true;
  AudioConfig audio;
};

// 引擎异步事件观察者接口。
// 线程与生命周期约定：
//   1. 所有回调均在 SDK 独立的串行 `callback` 线程上顺序触发。
//   2. `OnRemoteEncodedFrame` 中的 `frame.data` 以及 `OnDataChannelMessage` 中的
//      `data` 指针仅在当次回调返回前有效，异步消费时请自行拷贝负载字节。
//   3. 建议在外部业务线程析构 `RtcVideoEngine`（底层亦对回调内自析构做了生命周期兜底保护）。
class RTC_SDK_API IRtcEventObserver {
 public:
  virtual ~IRtcEventObserver() = default;

  virtual void OnEncoderBitrateAllocation(rtc_stream_layer_e layer,
                                          bool layer_active,
                                          uint32_t target_bitrate_bps,
                                          uint32_t target_fps) = 0;

  virtual void OnEncoderForceIdr(rtc_stream_layer_e layer) = 0;

  virtual void OnRemoteTrackPublished(const std::string& peer_id,
                                      const std::string& track_id,
                                      rtc_video_codec_e codec) = 0;

  virtual void OnRemoteTrackUnpublished(const std::string& peer_id,
                                        const std::string& track_id) = 0;

  virtual void OnRemoteEncodedFrame(const std::string& peer_id,
                                    const std::string& track_id,
                                    const rtc_encoded_frame_t& frame) = 0;

  virtual void OnConnectionState(rtc_connection_state_e state,
                                 int reason_code) = 0;

  virtual void OnRemoteAudioTrackPublished(const std::string&, const std::string&,
                                           rtc_audio_codec_e) {}
  virtual void OnRemoteAudioTrackUnpublished(const std::string&, const std::string&) {}
  virtual void OnAudioPlayout(const rtc_audio_frame_t&, const std::vector<rtc_audio_frame_t>&) {}
  virtual void OnAudioStats(const std::string&, const std::string&, const rtc_audio_stats_t&) {}
  virtual void OnDtmf(const std::string&, uint8_t, int) {}

  virtual void OnNetworkStats(const rtc_network_stats_t& /*stats*/) {}

  virtual void OnLocalIceCandidate(const std::string& /*sdp_mid*/,
                                   int /*sdp_mline_index*/,
                                   const std::string& /*candidate*/) {}

  virtual void OnDataChannelState(const std::string& /*peer_id*/,
                                  int /*channel_id*/,
                                  const std::string& /*label*/,
                                  rtc_data_channel_state_e /*state*/) {}

  virtual void OnDataChannelMessage(const std::string& /*peer_id*/,
                                    int /*channel_id*/,
                                    bool /*is_binary*/,
                                    const uint8_t* /*data*/,
                                    size_t /*size*/) {}
};

class IMoqQuicEngine;

class RTC_SDK_API RtcVideoEngine {
 public:
  static std::unique_ptr<RtcVideoEngine> Create(
      const EngineConfig& config,
      IRtcEventObserver* observer,
      std::shared_ptr<IMoqQuicEngine> custom_moq_quic_engine = nullptr);

  static void SetMinLogSeverity(LoggingSeverity severity);
  static void SetLogToStderr(bool enable);
  static void AddLogSink(LogSink* sink,
                         LoggingSeverity min_severity = LoggingSeverity::kInfo);
  static void RemoveLogSink(LogSink* sink);

  RtcVideoEngine() = default;
  virtual ~RtcVideoEngine() = default;

  RtcVideoEngine(const RtcVideoEngine&) = delete;
  RtcVideoEngine& operator=(const RtcVideoEngine&) = delete;

  virtual int JoinRoom(const std::string& room_id,
                       const std::string& local_peer_id) = 0;
  virtual int LeaveRoom() = 0;

  // 每次提交 10 毫秒或其整数倍。拉取只推进一次播放时钟，逐轨输出与混音同拍。
  virtual int PushAudioFrame(const rtc_audio_frame_t& frame) = 0;
  virtual int PullAudioFrame(rtc_audio_frame_t* mix,
                             std::vector<rtc_audio_frame_t>* tracks = nullptr) = 0;
  virtual int SetAudioSubscription(const std::string& peer_id, rtc_audio_subscription_e mode) = 0;
  // 空轨道标识针对本地采集，有标识时针对远端对应轨道。
  virtual int SetAudioMuted(bool muted, const std::string& track_id = {}) = 0;
  virtual int SetAudioVolume(float gain, const std::string& track_id = {}) = 0;
  virtual int SetAudioPlayoutDelay(int min_ms, int max_ms) = 0;
  virtual int SendDtmf(uint8_t event, int duration_ms = 100, int gap_ms = 70) = 0;

  virtual int PushVideoFrame(const rtc_encoded_frame_t& frame) = 0;

  // 向接收端时序控制器上报最近一帧的实际解码耗时（微秒），用于动态修正 P95 解码缓冲余量。
  virtual int ReportDecodeTime(uint32_t decode_time_us) = 0;

  // MoQ 多路流拉取控制接口（在 WebRTC P2P 模式下，单对端视频流会在
  // SDP/ICE/DTLS 协商完成后自动传输）。
  virtual int SubscribeTrack(const std::string& remote_track_id,
                             rtc_stream_layer_e preferred_layer) = 0;
  virtual int SwitchSubscribedLayer(const std::string& remote_track_id,
                                    rtc_stream_layer_e preferred_layer) = 0;
  virtual int UnsubscribeTrack(const std::string& remote_track_id) = 0;
  virtual int RequestRemoteIdr(const std::string& remote_track_id) = 0;

  // 在 WebRTC P2P 会话运行时热切换拥塞控制模块（无缝迁移目标码率、RTT 与在途字节状态）。
  virtual int SetP2pCongestionControl(rtc_p2p_cc_algo_e algo) = 0;

  // 在 MoQ 会话运行时热切换 QUIC 拥塞控制模块。
  virtual int SetQuicCongestionControl(rtc_quic_cc_algo_e algo) = 0;
  virtual int SetCustomQuicCongestionController(
      std::shared_ptr<IQuicCongestionControllerFactory> factory) = 0;

  // 兼容 W3C 浏览器的直连 WebRTC P2P SDP 与 Trickle-ICE 控制接口。
  virtual int CreateLocalOffer(std::string* out_sdp) = 0;
  virtual int SetRemoteDescription(std::string_view sdp_type,
                                   std::string_view remote_sdp,
                                   std::string* out_answer_sdp = nullptr) = 0;
  virtual int AddRemoteIceCandidate(std::string_view candidate_sdp) = 0;

  // 双模通用数据通道接口（WebRTC P2P 模式使用 SCTP over DTLS / DCEP，
  // IETF MoQ 模式使用 QUIC v1 MoQ 数据轨道）。成功创建返回 >= 0 的 channel_id。
  virtual int CreateDataChannel(const DataChannelConfig& config) = 0;
  virtual int SendData(int channel_id,
                       const uint8_t* data,
                       size_t size,
                       bool is_binary = true) = 0;
  int SendTextData(int channel_id, std::string_view text) {
    return SendData(channel_id, reinterpret_cast<const uint8_t*>(text.data()),
                    text.size(), /*is_binary=*/false);
  }
  virtual int CloseDataChannel(int channel_id) = 0;
};

}  // namespace rtc

#endif  // INCLUDE_RTC_VIDEO_ENGINE_HPP_