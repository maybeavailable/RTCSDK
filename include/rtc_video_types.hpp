#ifndef INCLUDE_RTC_VIDEO_TYPES_HPP_
#define INCLUDE_RTC_VIDEO_TYPES_HPP_

// C++17 实时音视频与数据通道 SDK 公共基础类型定义。

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <string>
#include <vector>

#if defined(_WIN32)
#if defined(RTC_SDK_SHARED_BUILD)
#define RTC_SDK_API __declspec(dllexport)
#elif defined(RTC_SDK_SHARED_CONSUME)
#define RTC_SDK_API __declspec(dllimport)
#else
#define RTC_SDK_API
#endif
#elif defined(__GNUC__) && __GNUC__ >= 4
#define RTC_SDK_API __attribute__((visibility("default")))
#else
#define RTC_SDK_API
#endif

// SDK 统一返回错误码。
enum rtc_error_e : int {
  RTC_OK = 0,
  RTC_ERR_INVALID_ARG = -1,
  RTC_ERR_NOT_INITIALIZED = -2,
  RTC_ERR_ALREADY_CONNECTED = -3,
  RTC_ERR_NOT_CONNECTED = -4,
  RTC_ERR_NO_MEMORY = -5,
  RTC_ERR_CODEC_UNSUPPORTED = -6,
  RTC_ERR_PROTOCOL = -7,
  RTC_ERR_INTERNAL = -100,
};

// 底层实时媒体与数据通道传输模式。
enum rtc_transport_mode_e : int {
  // 1 对 1 纯 WebRTC P2P 模式（完整 ICE + DTLS-SRTP + SCTP，兼容 W3C 浏览器）。
  RTC_TRANSPORT_MODE_WEBRTC_P2P = 0,
  // 1 对多 / 多路拉流 IETF Media over QUIC（draft-ietf-moq-transport-17）中继模式
  // （moqt:// 默认走原生 QUIC ALPN "moqt-17"；https:// 或 wt:// 自动切换至 HTTP/3 + WebTransport）。
  RTC_TRANSPORT_MODE_MOQ = 1,
  // 显式通过 HTTP/3 + WebTransport（RFC 9114 + QPACK + draft-ietf-webtrans-http3，ALPN "h3"）
  // 承载 IETF MoQ（draft-17，WT-Protocol: "moqt-17"）的中继模式。
  RTC_TRANSPORT_MODE_MOQ_WEBTRANSPORT = 2,
};

// 视频编码格式。
enum rtc_video_codec_e : int {
  RTC_CODEC_H264 = 1,
  RTC_CODEC_H265 = 2,
};

// 视频空间层标识（用于 MoQ Simulcast 高低双流与码率分配）。
enum rtc_stream_layer_e : int {
  RTC_STREAM_LAYER_LOW = 0,   // 硬件 VENC 子码流（MoQ Simulcast 低清层）
  RTC_STREAM_LAYER_HIGH = 1,  // 硬件 VENC 主码流（高清层）
};

// 会话连接状态机枚举。
enum rtc_connection_state_e : int {
  RTC_CONN_STATE_IDLE = 0,
  RTC_CONN_STATE_CONNECTING = 1,
  RTC_CONN_STATE_CONNECTED = 2,
  RTC_CONN_STATE_RECONNECTING = 3,
  RTC_CONN_STATE_DISCONNECTED = 4,
  RTC_CONN_STATE_FAILED = 5,
};

// 面向 WebRTC P2P 传输的可切换拥塞控制算法（兼容标准 RTCP TWCC 反馈，无需修改对端协议）。
enum rtc_p2p_cc_algo_e : int {
  RTC_P2P_CC_GOOG_CC = 0,  // 标准 WebRTC GoogCC（Trendline 延迟梯度 + AIMD，默认算法）
  RTC_P2P_CC_SCREAM = 1,   // 参考实验性 RFC 8298，使用 TWCC 反馈和发送队列时延
};

// 面向 IETF MoQ 传输的可热插拔 QUIC 拥塞控制算法。
enum rtc_quic_cc_algo_e : int {
  RTC_QUIC_CC_BBR = 0,      // Google BBRv1（默认低延迟媒体拥塞控制算法）
  RTC_QUIC_CC_BBR2 = 1,     // IETF BBRv2（感知丢包与 inflight_hi 容量余量）
  RTC_QUIC_CC_CUBIC = 2,    // 基于 RFC 9438 CUBIC + RFC 9406 HyStart++ 的拥塞控制算法
  RTC_QUIC_CC_COPA = 3,     // MIT / Meta mvfst Copa 面向目标延迟的拥塞控制算法
  RTC_QUIC_CC_NEWRENO = 4,  // 基于 RFC 9002 第 7 节的 NewReno AIMD 拥塞控制算法
  RTC_QUIC_CC_SCREAM = 5,   // 参考实验性 RFC 8298 的 QUIC 适配实现
};

// 通用数据通道生命周期状态（兼容 W3C RTCDataChannelState 与 IETF MoQ 数据轨道）。
enum rtc_data_channel_state_e : int {
  RTC_DATA_CHANNEL_CONNECTING = 0,
  RTC_DATA_CHANNEL_OPEN = 1,
  RTC_DATA_CHANNEL_CLOSING = 2,
  RTC_DATA_CHANNEL_CLOSED = 3,
};

// 编码后 Annex-B 视频帧零拷贝视图与帧级依赖元数据。
struct rtc_encoded_frame_t {
  const uint8_t* data = nullptr;                     // Annex-B NALU 码流数据指针（00 00 00 01 ...）
  size_t size = 0;                                   // 码流字节长度
  uint64_t capture_ts_us = 0;                        // 单调递增采集时间戳（微秒）
  bool is_keyframe = false;                          // 是否为 IDR / CRA 关键帧
  rtc_stream_layer_e layer = RTC_STREAM_LAYER_HIGH;  // 空间层（低清层或高清层）
  uint8_t temporal_id = 0;                           // 时域层 ID（0 表示基础层，1..3 表示 SVC 增强层）
  bool discardable = false;                          // 是否为非参考帧（MoQ 拥塞时可安全丢弃）
  uint64_t render_ts_us = 0;                         // 接收端预计本地平滑播放/上屏单调时间戳（微秒；推流侧忽略）
};

enum rtc_audio_codec_e : int {
  RTC_AUDIO_OPUS,
  RTC_AUDIO_PCMU,
  RTC_AUDIO_PCMA,
  RTC_AUDIO_G722,
  RTC_AUDIO_L16,
  RTC_AUDIO_MULTIOPUS,
  RTC_AUDIO_CN,
  RTC_AUDIO_TELEPHONE_EVENT,
  RTC_AUDIO_RED
};

enum rtc_audio_direction_e : int {
  RTC_AUDIO_DISABLED,
  RTC_AUDIO_SEND_ONLY,
  RTC_AUDIO_RECV_ONLY,
  RTC_AUDIO_SEND_RECV
};

enum rtc_audio_playout_e : int { RTC_AUDIO_PULL, RTC_AUDIO_CALLBACK };
enum rtc_audio_subscription_e : int {
  RTC_AUDIO_FOLLOW_VIDEO,
  RTC_AUDIO_SUBSCRIBE,
  RTC_AUDIO_UNSUBSCRIBE
};

enum rtc_audio_operation_e : int {
  RTC_AUDIO_NORMAL,
  RTC_AUDIO_MERGE,
  RTC_AUDIO_EXPAND,
  RTC_AUDIO_ACCELERATE,
  RTC_AUDIO_FAST_ACCELERATE,
  RTC_AUDIO_PREEMPTIVE_EXPAND,
  RTC_AUDIO_RFC3389_CNG,
  RTC_AUDIO_CONTINUE_CNG,
  RTC_AUDIO_CODEC_CNG,
  RTC_AUDIO_DTMF,
  RTC_AUDIO_CODEC_PLC,
  RTC_AUDIO_MUTED
};

// 交错有符号 PCM。输入时间戳使用与视频一致的单调时钟，标记首个采样点。
struct rtc_audio_frame_t {
  std::vector<int16_t> samples;
  int sample_rate_hz = 48000;
  int channels = 1;
  uint64_t capture_ts_us = 0;
  uint64_t render_ts_us = 0;
  std::string peer_id;
  std::string track_id;
  bool voice_active = false;
  bool muted = false;
  rtc_audio_operation_e operation = RTC_AUDIO_NORMAL;
};

struct rtc_audio_stats_t {
  uint64_t packets_received = 0, packets_discarded = 0, duplicates = 0;
  uint64_t packets_sent = 0, bytes_sent = 0, packet_buffer_flushes = 0;
  uint64_t fec_packets_received = 0, fec_packets_discarded = 0;
  uint64_t fec_recovered = 0, red_recovered = 0, decode_errors = 0;
  uint64_t total_samples_received = 0, concealed_samples = 0;
  uint64_t silent_concealed_samples = 0, concealment_events = 0;
  uint64_t inserted_samples_for_deceleration = 0, removed_samples_for_acceleration = 0;
  uint64_t jitter_buffer_delay_ms = 0, jitter_buffer_emitted_count = 0;
  uint64_t jitter_buffer_target_delay_ms = 0, jitter_buffer_minimum_delay_ms = 0;
  uint64_t generated_noise_samples = 0, total_processing_delay_us = 0;
  uint64_t interruption_count = 0, total_interruption_duration_ms = 0;
  uint64_t relative_packet_arrival_delay_ms = 0, delayed_packet_outage_samples = 0;
  uint64_t delayed_packet_outage_events = 0;
  int current_buffer_ms = 0, target_delay_ms = 0, filtered_delay_ms = 0;
  int last_waiting_ms = 0, min_waiting_ms = 0, max_waiting_ms = 0;
  int mean_waiting_ms = 0, median_waiting_ms = 0, frame_size_ms = 0;
  int bitrate_bps = 0, level_dbov = 127;
  uint32_t playout_timestamp = 0;  // 连续的 RTP 播放时钟。
  uint32_t neteq_playout_timestamp = 0;  // NetEq 内部采样时钟按上游规则映射到 RTP。
  bool next_packet_available = false;
  rtc_audio_operation_e last_operation = RTC_AUDIO_NORMAL;
};

// 周期性实时网络与媒体传输统计快照。
struct rtc_network_stats_t {
  int64_t rtt_ms = 0;
  uint32_t target_bitrate_bps = 0;
  uint32_t pacing_bitrate_bps = 0;
  float uplink_packet_loss = 0.0f;
  float downlink_packet_loss = 0.0f;
  uint64_t packets_sent = 0;
  uint64_t packets_retransmitted = 0;
  uint64_t fec_packets_sent = 0;
  uint64_t frames_decoded = 0;
  uint64_t keyframe_requests_sent = 0;
};

namespace rtc {

using ErrorCode = rtc_error_e;
using TransportMode = rtc_transport_mode_e;
using VideoCodecType = rtc_video_codec_e;
using StreamLayer = rtc_stream_layer_e;
using ConnectionState = rtc_connection_state_e;
using P2pCcAlgorithm = rtc_p2p_cc_algo_e;
using QuicCcAlgorithm = rtc_quic_cc_algo_e;
using DataChannelState = rtc_data_channel_state_e;
using EncodedFrameView = rtc_encoded_frame_t;
using NetworkStats = rtc_network_stats_t;

// 返回内置 WebRTC P2P 拥塞控制算法的可读名称（零分配编译期常量视图）。
constexpr std::string_view P2pCcAlgoName(rtc_p2p_cc_algo_e algo) noexcept {
  switch (algo) {
    case RTC_P2P_CC_GOOG_CC:
      return "GoogCC";
    case RTC_P2P_CC_SCREAM:
      return "SCReAM";
  }
  return "Unknown";
}

// 返回内置 QUIC 拥塞控制算法的可读名称（零分配编译期常量视图）。
constexpr std::string_view QuicCcAlgoName(rtc_quic_cc_algo_e algo) noexcept {
  switch (algo) {
    case RTC_QUIC_CC_BBR:
      return "BBRv1";
    case RTC_QUIC_CC_BBR2:
      return "BBRv2";
    case RTC_QUIC_CC_CUBIC:
      return "CUBIC";
    case RTC_QUIC_CC_COPA:
      return "Copa";
    case RTC_QUIC_CC_NEWRENO:
      return "NewReno";
    case RTC_QUIC_CC_SCREAM:
      return "SCReAM";
  }
  return "Unknown";
}

}  // namespace rtc

#endif  // INCLUDE_RTC_VIDEO_TYPES_HPP_
