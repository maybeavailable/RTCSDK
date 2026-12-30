// 实时屏幕拉流播放与双拥塞控制曲线示波器客户端（`screen_pull_client.cc`）
//
// 功能特性：
//   1. 默认监听本地双端口（`9090` 接收爱立信 RFC 8298 SCReAM 流，`9091` 接收 WebRTC GoogCC 流）
//   2. 开启 `zero_playout_delay = true` 组齐完整帧后 0ms 立即交由 `libavcodec` 单线程低延迟解码
//   3. SDL2 硬件加速分屏工作台：上半屏实时播放远程桌面画面，下半屏同步绘制 SCReAM 与 WebRTC GoogCC 码率控制曲线与 RTT 柱状对比
//   4. 交互热键：`0~4` 实时切换真实网络/限速/抖动/丢包/阶梯波形工况，`V` 切换主副算法视频画面，`G` 切换全屏曲线模式，`I` 请求关键帧，`Q`/`ESC` 退出

#include "screen_share_common.hpp"

#include <csignal>
#include <cstdlib>
#include <fstream>
#include <iomanip>

#include <SDL2/SDL.h>

namespace {

std::atomic<bool> g_stop_requested{false};

void SignalHandler(int /*sig*/) {
  g_stop_requested.store(true, std::memory_order_release);
}

struct SharedDecodedVideoFrame {
  uint64_t seq = 0;
  uint64_t render_ts_us = 0;
  int width = 0;
  int height = 0;
  std::vector<uint8_t> y_plane;
  std::vector<uint8_t> u_plane;
  std::vector<uint8_t> v_plane;
};

class PullClientObserver final : public rtc::IRtcEventObserver {
 public:
  PullClientObserver(std::string tag,
                     screen_demo::UdpDirectP2pSignaler* udp_sig,
                     screen_demo::DualCcHistoryBuffer* shared_history,
                     bool clear_history_on_reset,
                     bool smooth_playout,
                     const std::string& dump_path)
      : tag_(std::move(tag)),
        udp_sig_(udp_sig),
        shared_history_(shared_history),
        clear_history_on_reset_(clear_history_on_reset),
        smooth_playout_(smooth_playout) {
    if (!dump_path.empty()) {
      dump_file_.open(dump_path, std::ios::binary | std::ios::trunc);
    }
  }

  void BindEngine(rtc::RtcVideoEngine* eng, bool is_moq) {
    std::lock_guard<std::mutex> lock(mu_);
    engine_ = eng;
    is_moq_ = is_moq;
  }

  void ResetForNewSession(rtc::RtcVideoEngine* eng, bool is_moq) {
    {
      std::lock_guard<std::mutex> lock(mu_);
      engine_ = eng;
      is_moq_ = is_moq;
      remote_track_id_.clear();
    }
    {
      std::lock_guard<std::mutex> f_lock(frame_mu_);
      render_queue_.clear();
    }
    dc_open_id_.store(-1, std::memory_order_release);
    reset_decoder_.store(true, std::memory_order_release);
    if (clear_history_on_reset_ && shared_history_ != nullptr) {
      shared_history_->Clear();
    }
  }

  void OnRemoteTrackPublished(const std::string& peer_id,
                              const std::string& track_id,
                              rtc_video_codec_e codec) override {
    rtc::RtcVideoEngine* eng_to_sub = nullptr;
    {
      std::lock_guard<std::mutex> lock(mu_);
      remote_track_id_ = track_id;
      remote_codec_ = codec;
      if (is_moq_) {
        eng_to_sub = engine_;
      }
    }
    if (eng_to_sub != nullptr) {
      eng_to_sub->SubscribeTrack(track_id, RTC_STREAM_LAYER_HIGH);
    }
    std::cout << "[PullClient][" << tag_ << "] 发现远端轨道: peer=" << peer_id
              << " track=" << track_id
              << " 编码=" << (codec == RTC_CODEC_H265 ? "H.265" : "H.264")
              << "\n";
  }

  void OnRemoteTrackUnpublished(const std::string& peer_id,
                                const std::string& track_id) override {
    std::cout << "[PullClient][" << tag_ << "] 远端轨道下线: peer=" << peer_id
              << " track=" << track_id << "\n";
  }

  void OnRemoteEncodedFrame(const std::string& /*peer_id*/,
                            const std::string& track_id,
                            const rtc_encoded_frame_t& frame) override {
    if (frame.data == nullptr || frame.size == 0) {
      return;
    }
    {
      std::lock_guard<std::mutex> lock(mu_);
      if (remote_track_id_.empty()) {
        remote_track_id_ = track_id;
      }
      if (dump_file_.is_open()) {
        dump_file_.write(reinterpret_cast<const char*>(frame.data),
                         static_cast<std::streamsize>(frame.size));
      }
    }

    rx_bytes_win_.fetch_add(frame.size, std::memory_order_relaxed);

    const rtc_video_codec_e target_codec = GetRemoteCodec();
    if (reset_decoder_.exchange(false, std::memory_order_acq_rel) ||
        !decoder_.is_initialized() || decoder_.codec_type() != target_codec) {
      if (!decoder_.Init(target_codec)) {
        return;
      }
    }

    const auto dec_t0 = std::chrono::steady_clock::now();
    const uint64_t target_render_us = frame.render_ts_us;
    decoder_.DecodeAnnexB(
        frame.data, frame.size, [this, target_render_us](const AVFrame* avf) {
          if (avf->width <= 0 || avf->height <= 0 || avf->data[0] == nullptr ||
              avf->data[1] == nullptr || avf->data[2] == nullptr) {
            return;
          }
          const int w = avf->width;
          const int h = avf->height;
          const int uv_w = (w + 1) / 2;
          const int uv_h = (h + 1) / 2;

          SharedDecodedVideoFrame built;
          built.render_ts_us = target_render_us;
          built.width = w;
          built.height = h;
          built.y_plane.resize(static_cast<size_t>(w) * h);
          built.u_plane.resize(static_cast<size_t>(uv_w) * uv_h);
          built.v_plane.resize(static_cast<size_t>(uv_w) * uv_h);

          for (int r = 0; r < h; ++r) {
            std::memcpy(
                built.y_plane.data() + static_cast<size_t>(r) * w,
                avf->data[0] + static_cast<size_t>(r) * avf->linesize[0],
                static_cast<size_t>(w));
          }
          for (int r = 0; r < uv_h; ++r) {
            std::memcpy(
                built.u_plane.data() + static_cast<size_t>(r) * uv_w,
                avf->data[1] + static_cast<size_t>(r) * avf->linesize[1],
                static_cast<size_t>(uv_w));
            std::memcpy(
                built.v_plane.data() + static_cast<size_t>(r) * uv_w,
                avf->data[2] + static_cast<size_t>(r) * avf->linesize[2],
                static_cast<size_t>(uv_w));
          }

          {
            std::lock_guard<std::mutex> lock(frame_mu_);
            built.seq = ++next_frame_seq_;
            if (smooth_playout_) {
              while (render_queue_.size() >= 8) {
                render_queue_.pop_front();
              }
              render_queue_.push_back(std::move(built));
            } else {
              latest_frame_ = std::move(built);
            }
          }
          decoded_frames_.fetch_add(1, std::memory_order_release);
        });
    const auto dec_t1 = std::chrono::steady_clock::now();
    const uint32_t dec_us = static_cast<uint32_t>(std::max<int64_t>(
        1,
        std::chrono::duration_cast<std::chrono::microseconds>(dec_t1 - dec_t0)
            .count()));
    rtc::RtcVideoEngine* eng_for_dec = nullptr;
    {
      std::lock_guard<std::mutex> lock(mu_);
      eng_for_dec = engine_;
    }
    if (eng_for_dec != nullptr) {
      eng_for_dec->ReportDecodeTime(dec_us);
    }
  }

  void OnConnectionState(rtc_connection_state_e state,
                         int /*reason_code*/) override {
    if (state == RTC_CONN_STATE_CONNECTED) {
      if (udp_sig_ != nullptr) {
        udp_sig_->NotifyConnected();
      }
      std::cout << "[PullClient][" << tag_
                << "] P2P 媒体连接已建立，等待实时桌面流...\n";
    }
  }

  void OnLocalIceCandidate(const std::string& /*sdp_mid*/,
                           int /*sdp_mline_index*/,
                           const std::string& candidate) override {
    if (udp_sig_ != nullptr) {
      udp_sig_->OnLocalCandidate(candidate);
    }
  }

  void OnDataChannelState(const std::string& /*peer_id*/,
                          int channel_id,
                          const std::string& /*label*/,
                          rtc_data_channel_state_e state) override {
    if (state == RTC_DATA_CHANNEL_OPEN) {
      dc_open_id_.store(channel_id, std::memory_order_release);
    } else if (state == RTC_DATA_CHANNEL_CLOSED) {
      dc_open_id_.store(-1, std::memory_order_release);
    }
  }

  void OnDataChannelMessage(const std::string& /*peer_id*/,
                            int /*channel_id*/,
                            bool /*is_binary*/,
                            const uint8_t* data,
                            size_t size) override {
    const std::string_view sv(reinterpret_cast<const char*>(data), size);
    screen_demo::DualCcTelemetrySample sample{};
    if (screen_demo::ParseDualCcSample(sv, &sample)) {
      if (shared_history_ != nullptr) {
        shared_history_->PushSample(sample);
      }
    }
  }

  void OnNetworkStats(const rtc_network_stats_t& stats) override {
    rtt_ms_.store(stats.rtt_ms, std::memory_order_release);
    loss_pct_.store(stats.downlink_packet_loss * 100.0f,
                    std::memory_order_release);
  }

  void OnEncoderBitrateAllocation(rtc_stream_layer_e,
                                  bool,
                                  uint32_t,
                                  uint32_t) override {}
  void OnEncoderForceIdr(rtc_stream_layer_e) override {}

  bool CopyLatestFrameIfNew(uint64_t* io_last_seq,
                            SharedDecodedVideoFrame* out) {
    const uint64_t now_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    std::lock_guard<std::mutex> lock(frame_mu_);
    if (smooth_playout_) {
      if (render_queue_.empty()) {
        return false;
      }
      // 平滑上屏模式：按预计播放时间 render_ts_us 到期出队（队列超 4 帧积压时立即快进释放最老帧）。
      if (render_queue_.front().render_ts_us > now_us &&
          render_queue_.size() <= 4) {
        return false;
      }
      *out = std::move(render_queue_.front());
      render_queue_.pop_front();
      *io_last_seq = out->seq;
      return true;
    }
    if (latest_frame_.seq == 0 || latest_frame_.seq == *io_last_seq) {
      return false;
    }
    *out = latest_frame_;
    *io_last_seq = latest_frame_.seq;
    return true;
  }

  void RequestKeyFrame() {
    rtc::RtcVideoEngine* eng = nullptr;
    std::string tid;
    {
      std::lock_guard<std::mutex> lock(mu_);
      eng = engine_;
      tid = remote_track_id_;
    }
    if (eng != nullptr) {
      eng->RequestRemoteIdr(tid);
    }
  }

  void SendControlCommand(const std::string& cmd) {
    const int dc_id = dc_open_id_.load(std::memory_order_acquire);
    rtc::RtcVideoEngine* eng = nullptr;
    {
      std::lock_guard<std::mutex> lock(mu_);
      eng = engine_;
    }
    if (eng != nullptr && dc_id >= 0) {
      eng->SendTextData(dc_id, cmd);
    }
  }

  void SetInitialCodecHint(rtc_video_codec_e c) {
    std::lock_guard<std::mutex> lock(mu_);
    remote_codec_ = c;
  }

  uint64_t decoded_frames() const {
    return decoded_frames_.load(std::memory_order_acquire);
  }
  uint64_t ConsumeRxBytesWindow() {
    return rx_bytes_win_.exchange(0, std::memory_order_acq_rel);
  }
  int64_t rtt_ms() const { return rtt_ms_.load(std::memory_order_acquire); }

 private:
  rtc_video_codec_e GetRemoteCodec() {
    std::lock_guard<std::mutex> lock(mu_);
    return remote_codec_;
  }

  std::string tag_;
  screen_demo::UdpDirectP2pSignaler* udp_sig_ = nullptr;
  screen_demo::DualCcHistoryBuffer* shared_history_ = nullptr;
  bool clear_history_on_reset_ = false;
  bool smooth_playout_ = false;
  std::ofstream dump_file_;

  std::mutex mu_;
  rtc::RtcVideoEngine* engine_ = nullptr;
  bool is_moq_ = false;
  std::string remote_track_id_;
  rtc_video_codec_e remote_codec_ = RTC_CODEC_H264;

  screen_demo::LowLatencyH26xDecoder decoder_;
  std::mutex frame_mu_;
  uint64_t next_frame_seq_ = 0;
  SharedDecodedVideoFrame latest_frame_;
  std::deque<SharedDecodedVideoFrame> render_queue_;

  std::atomic<int> dc_open_id_{-1};
  std::atomic<bool> reset_decoder_{false};
  std::atomic<uint64_t> decoded_frames_{0};
  std::atomic<uint64_t> rx_bytes_win_{0};
  std::atomic<int64_t> rtt_ms_{0};
  std::atomic<float> loss_pct_{0.0f};
};

// 计算保持原始宽高比的居中渲染矩形。
SDL_Rect FitAspectRect(const SDL_Rect& bounds, int src_w, int src_h) {
  if (src_w <= 0 || src_h <= 0 || bounds.w <= 0 || bounds.h <= 0) {
    return bounds;
  }
  const double scale =
      std::min(static_cast<double>(bounds.w) / static_cast<double>(src_w),
               static_cast<double>(bounds.h) / static_cast<double>(src_h));
  const int dw = std::max(1, static_cast<int>(std::round(src_w * scale)));
  const int dh = std::max(1, static_cast<int>(std::round(src_h * scale)));
  return SDL_Rect{bounds.x + (bounds.w - dw) / 2,
                  bounds.y + (bounds.h - dh) / 2, dw, dh};
}

void PrintUsage(const char* prog) {
  std::cout
      << "用法: " << prog
      << " [选项] (实时桌面拉流 + SCReAM vs WebRTC GoogCC 码率控制曲线同屏对比)\n"
      << "  --listen <ip:port>         本地 P2P 首监听地址 (默认 0.0.0.0:9090，副通道自动监听 port+1)\n"
      << "  --ws <ws://host:port/ws>   可选：改用 WebSocket 信令模式\n"
      << "  --moq <moqt://host:port>   可选：改用 IETF MoQ 拉流模式\n"
      << "  --room <id>                房间号前缀 (默认 screen_room)\n"
      << "  --codec <h264|h265>        无信令直连时的初始解码器提示 (默认 h264)\n"
      << "  --smooth-playout           启用 VCMTiming 抖动缓冲与 render_ts_us 平滑定时上屏 (默认关闭以保持 0ms 极低延迟)\n"
      << "  --headless                 不弹出 SDL2 窗口，仅执行实时解码与双算法指标打印\n"
      << "  --dump <path.h264>         同时将主通道收到的裸码流录制保存至文件\n"
      << "  --min-frames <n>           退出时要求主通道至少成功解码 N 帧\n"
      << "  --max-frames <n>           主通道成功解码满 N 帧后自动退出 (默认 0=持续运行)\n";
}

}  // namespace

int main(int argc, char* argv[]) {
  std::signal(SIGINT, SignalHandler);
  std::signal(SIGTERM, SignalHandler);

  std::string listen_ep = "0.0.0.0:9090";
  std::string ws_url;
  std::string moq_url;
  std::string room_id = "screen_room";
  std::string dump_path;
  rtc_video_codec_e codec_hint = RTC_CODEC_H264;
  bool smooth_playout = false;
  bool headless = false;
  uint64_t min_frames = 0;
  uint64_t max_frames = 0;

  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    auto next_val = [&]() -> std::string {
      return (i + 1 < argc) ? argv[++i] : "";
    };
    if (arg == "--help" || arg == "-h") {
      PrintUsage(argv[0]);
      return 0;
    } else if (arg == "--listen") {
      listen_ep = next_val();
    } else if (arg == "--ws") {
      ws_url = next_val();
    } else if (arg == "--moq") {
      moq_url = next_val();
    } else if (arg == "--room") {
      room_id = next_val();
    } else if (arg == "--codec") {
      codec_hint = (next_val() == "h265") ? RTC_CODEC_H265 : RTC_CODEC_H264;
    } else if (arg == "--smooth-playout") {
      smooth_playout = true;
    } else if (arg == "--headless") {
      headless = true;
    } else if (arg == "--dump") {
      dump_path = next_val();
    } else if (arg == "--min-frames") {
      min_frames = static_cast<uint64_t>(std::atoll(next_val().c_str()));
    } else if (arg == "--max-frames") {
      max_frames = static_cast<uint64_t>(std::atoll(next_val().c_str()));
    }
  }

  const bool is_moq = !moq_url.empty();
  const bool use_direct_udp = ws_url.empty() && moq_url.empty();

  rtc::EngineConfig cfg_scream;
  if (is_moq) {
    cfg_scream.transport_mode = RTC_TRANSPORT_MODE_MOQ;
    cfg_scream.signaling_or_moq_url = moq_url;
    cfg_scream.quic_cc_algo = RTC_QUIC_CC_SCREAM;
  } else {
    cfg_scream.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
    cfg_scream.signaling_or_moq_url = ws_url;
    cfg_scream.p2p_cc_algo = RTC_P2P_CC_SCREAM;
  }
  cfg_scream.publish_codec = codec_hint;
  cfg_scream.enable_flexfec = true;
  cfg_scream.zero_playout_delay = !smooth_playout;
  cfg_scream.enable_datachannel = true;

  rtc::EngineConfig cfg_googcc = cfg_scream;
  if (is_moq) {
    cfg_googcc.quic_cc_algo = RTC_QUIC_CC_BBR2;
  } else {
    cfg_googcc.p2p_cc_algo = RTC_P2P_CC_GOOG_CC;
  }

  screen_demo::DualCcHistoryBuffer history(300);
  screen_demo::UdpDirectP2pSignaler udp_sig_scream;
  screen_demo::UdpDirectP2pSignaler udp_sig_googcc;

  PullClientObserver obs_scream("SCReAM",
                                use_direct_udp ? &udp_sig_scream : nullptr,
                                &history, true, smooth_playout, dump_path);
  PullClientObserver obs_googcc("WebRTC-GoogCC",
                                use_direct_udp ? &udp_sig_googcc : nullptr,
                                &history, false, smooth_playout, "");
  obs_scream.SetInitialCodecHint(codec_hint);
  obs_googcc.SetInitialCodecHint(codec_hint);

  std::mutex eng_scream_mu;
  std::mutex eng_googcc_mu;
  auto engine_scream = rtc::RtcVideoEngine::Create(cfg_scream, &obs_scream);
  auto engine_googcc = rtc::RtcVideoEngine::Create(cfg_googcc, &obs_googcc);
  if (!engine_scream || !engine_googcc) {
    std::cerr << "[PullClient] 创建双路对比拉流引擎失败\n";
    return 1;
  }
  obs_scream.BindEngine(engine_scream.get(), is_moq);
  obs_googcc.BindEngine(engine_googcc.get(), is_moq);

  if (use_direct_udp) {
    std::string bind_ip;
    uint16_t bind_port = 0;
    if (!screen_demo::ParseHostPort(listen_ep, &bind_ip, &bind_port)) {
      std::cerr << "[PullClient] 无效的监听地址: " << listen_ep << "\n";
      return 1;
    }
    const uint16_t googcc_port = static_cast<uint16_t>(bind_port + 1);

    auto on_new_scream = [&]() -> rtc::RtcVideoEngine* {
      std::lock_guard<std::mutex> lock(eng_scream_mu);
      std::cout << "[PullClient][SCReAM] 检测到新推流端接入，自动重置拉流会话...\n";
      obs_scream.BindEngine(nullptr, is_moq);
      engine_scream.reset();
      engine_scream = rtc::RtcVideoEngine::Create(cfg_scream, &obs_scream);
      obs_scream.ResetForNewSession(engine_scream.get(), is_moq);
      return engine_scream.get();
    };
    auto on_new_googcc = [&]() -> rtc::RtcVideoEngine* {
      std::lock_guard<std::mutex> lock(eng_googcc_mu);
      obs_googcc.BindEngine(nullptr, is_moq);
      engine_googcc.reset();
      engine_googcc = rtc::RtcVideoEngine::Create(cfg_googcc, &obs_googcc);
      obs_googcc.ResetForNewSession(engine_googcc.get(), is_moq);
      return engine_googcc.get();
    };

    if (!udp_sig_scream.StartAsResponder(engine_scream.get(), bind_ip,
                                         bind_port, on_new_scream)) {
      std::cerr << "[PullClient] 绑定主通道 UDP 端口失败: " << listen_ep << "\n";
      return 1;
    }
    if (!udp_sig_googcc.StartAsResponder(engine_googcc.get(), bind_ip,
                                         googcc_port, on_new_googcc)) {
      std::cerr << "[PullClient] 警告：副通道端口 " << googcc_port
                << " 已被占用，仅启用主通道监听\n";
    }
    std::cout << "[PullClient] 双路对比拉流工作台已就绪，监听 UDP " << bind_ip
              << ":" << udp_sig_scream.bound_port() << " (SCReAM) 与 :"
              << udp_sig_googcc.bound_port()
              << " (WebRTC-GoogCC)，等待推流端接入...\n";
  } else {
    engine_scream->JoinRoom(room_id, "screen_puller_scream");
    engine_googcc->JoinRoom(room_id + "_googcc", "screen_puller_googcc");
    std::cout << "[PullClient] 双路对比拉流已加入房间 " << room_id << "\n";
  }

  // 初始化 SDL2 分屏仪表盘窗口（上半屏实时桌面视频 + 下半屏双算法码率控制曲线示波器）
  bool sdl_active = false;
  SDL_Window* window = nullptr;
  SDL_Renderer* renderer = nullptr;
  SDL_Texture* texture = nullptr;
  int tex_w = 0;
  int tex_h = 0;

  if (!headless &&
      (std::getenv("DISPLAY") != nullptr ||
       std::getenv("WAYLAND_DISPLAY") != nullptr)) {
    if (SDL_Init(SDL_INIT_VIDEO) == 0) {
      SDL_SetHint(SDL_HINT_RENDER_SCALE_QUALITY, "1");
      window = SDL_CreateWindow(
          "RTCSDK 实时桌面图传 & 拥塞控制曲线对比 (SCReAM vs WebRTC GoogCC)",
          SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED, 1100, 740,
          SDL_WINDOW_SHOWN | SDL_WINDOW_RESIZABLE);
      if (window != nullptr) {
        renderer = SDL_CreateRenderer(
            window, -1, SDL_RENDERER_ACCELERATED | SDL_RENDERER_PRESENTVSYNC);
        if (renderer == nullptr) {
          renderer = SDL_CreateRenderer(window, -1, SDL_RENDERER_SOFTWARE);
        }
        sdl_active = (renderer != nullptr);
      }
    }
    if (!sdl_active) {
      std::cout << "[PullClient] SDL2 图形窗口不可用，已自动切换为无头解码模式\n";
    }
  }

  int active_video_src = 0;  // 0 = 爱立信 SCReAM 画面，1 = WebRTC GoogCC 画面
  bool full_chart_mode = false;
  uint64_t rendered_seq = 0;
  uint64_t last_drawn_bwe_seq = 0;
  uint64_t prev_sc_dec = 0;
  int cur_w = 0;
  int cur_h = 0;
  SharedDecodedVideoFrame yuv;
  auto stat_start = std::chrono::steady_clock::now();
  auto last_ui_redraw = stat_start - std::chrono::milliseconds(200);

  while (!g_stop_requested.load(std::memory_order_acquire)) {
    bool force_redraw = false;
    if (sdl_active) {
      SDL_Event ev;
      while (SDL_PollEvent(&ev)) {
        if (ev.type == SDL_QUIT) {
          g_stop_requested.store(true, std::memory_order_release);
        } else if (ev.type == SDL_WINDOWEVENT) {
          force_redraw = true;
        } else if (ev.type == SDL_KEYDOWN) {
          const SDL_Keycode sym = ev.key.keysym.sym;
          if (sym == SDLK_ESCAPE || sym == SDLK_q) {
            g_stop_requested.store(true, std::memory_order_release);
          } else if (sym == SDLK_i) {
            {
              std::lock_guard<std::mutex> lock(eng_scream_mu);
              obs_scream.RequestKeyFrame();
            }
            {
              std::lock_guard<std::mutex> lock(eng_googcc_mu);
              obs_googcc.RequestKeyFrame();
            }
            std::cout << "[PullClient] 已向双通道推流端请求 IDR 关键帧\n";
          } else if (sym == SDLK_v) {
            active_video_src = 1 - active_video_src;
            rendered_seq = 0;
            if (active_video_src == 0) {
              std::lock_guard<std::mutex> lock(eng_scream_mu);
              obs_scream.RequestKeyFrame();
            } else {
              std::lock_guard<std::mutex> lock(eng_googcc_mu);
              obs_googcc.RequestKeyFrame();
            }
            force_redraw = true;
            std::cout << "[PullClient] 已切换上方实时预览源 -> "
                      << (active_video_src == 0 ? "SCReAM (RFC 8298)"
                                                : "WebRTC GoogCC")
                      << "\n";
          } else if (sym == SDLK_g) {
            full_chart_mode = !full_chart_mode;
            force_redraw = true;
          } else if (sym >= SDLK_0 && sym <= SDLK_4) {
            const int prof = static_cast<int>(sym - SDLK_0);
            const std::string cmd = "set_profile=" + std::to_string(prof);
            {
              std::lock_guard<std::mutex> lock(eng_scream_mu);
              obs_scream.SendControlCommand(cmd);
            }
            {
              std::lock_guard<std::mutex> lock(eng_googcc_mu);
              obs_googcc.SendControlCommand(cmd);
            }
            force_redraw = true;
          }
        }
      }
    }

    PullClientObserver& cur_vid_obs =
        (active_video_src == 0) ? obs_scream : obs_googcc;
    const bool got_new_video =
        cur_vid_obs.CopyLatestFrameIfNew(&rendered_seq, &yuv);
    if (got_new_video) {
      cur_w = yuv.width;
      cur_h = yuv.height;
      if (sdl_active) {
        if (texture == nullptr || tex_w != yuv.width || tex_h != yuv.height) {
          if (texture != nullptr) {
            SDL_DestroyTexture(texture);
          }
          tex_w = yuv.width;
          tex_h = yuv.height;
          texture = SDL_CreateTexture(renderer, SDL_PIXELFORMAT_IYUV,
                                      SDL_TEXTUREACCESS_STREAMING, tex_w, tex_h);
        }
        if (texture != nullptr) {
          SDL_UpdateYUVTexture(texture, nullptr, yuv.y_plane.data(), tex_w,
                               yuv.u_plane.data(), (tex_w + 1) / 2,
                               yuv.v_plane.data(), (tex_w + 1) / 2);
        }
      }
    }

    screen_demo::DualCcTelemetrySample latest_bwe{};
    const bool has_bwe = history.Latest(&latest_bwe);
    const bool got_new_bwe = has_bwe && (latest_bwe.seq != last_drawn_bwe_seq);
    if (got_new_bwe) {
      last_drawn_bwe_seq = latest_bwe.seq;
    }

    const auto now_tp = std::chrono::steady_clock::now();
    const bool idle_due =
        std::chrono::duration_cast<std::chrono::milliseconds>(now_tp -
                                                              last_ui_redraw)
            .count() >= 80;

    if (sdl_active && (got_new_video || got_new_bwe || force_redraw || idle_due)) {
      last_ui_redraw = now_tp;
      int win_w = 1100;
      int win_h = 740;
      SDL_GetWindowSize(window, &win_w, &win_h);

      SDL_SetRenderDrawColor(renderer, 10, 13, 18, 255);
      SDL_RenderClear(renderer);

      const auto hist_snap = history.Snapshot();
      if (full_chart_mode) {
        SDL_Rect chart_rect{0, 0, win_w, win_h};
        screen_demo::DualCcChartRenderer::Render(
            renderer, chart_rect, hist_snap, active_video_src, true);
      } else {
        const int video_h = std::max(140, (win_h * 56) / 100);
        SDL_Rect video_bounds{0, 0, win_w, video_h};
        if (texture != nullptr && tex_w > 0 && tex_h > 0) {
          const SDL_Rect dst = FitAspectRect(video_bounds, tex_w, tex_h);
          SDL_RenderCopy(renderer, texture, nullptr, &dst);
        } else {
          screen_demo::DualCcChartRenderer::DrawText(
              renderer, win_w / 2 - 120, video_h / 2 - 6,
              "WAITING FOR LIVE DESKTOP VIDEO...", 1, 140, 160, 190, 255);
        }

        // 左上角半透明视频源角标
        SDL_SetRenderDrawBlendMode(renderer, SDL_BLENDMODE_BLEND);
        SDL_Rect badge{10, 8, 252, 18};
        SDL_SetRenderDrawColor(renderer, 10, 14, 22, 205);
        SDL_RenderFillRect(renderer, &badge);
        if (active_video_src == 0) {
          screen_demo::DualCcChartRenderer::DrawText(
              renderer, 16, 13, "LIVE VIDEO: SCREAM (PRESS V SWITCH)", 1, 0,
              228, 255, 255);
        } else {
          screen_demo::DualCcChartRenderer::DrawText(
              renderer, 16, 13, "LIVE VIDEO: WEBRTC (PRESS V SWITCH)", 1, 255,
              175, 45, 255);
        }

        SDL_Rect chart_rect{0, video_h, win_w, win_h - video_h};
        screen_demo::DualCcChartRenderer::Render(
            renderer, chart_rect, hist_snap, active_video_src, false);
      }

      SDL_RenderPresent(renderer);
    } else if (!got_new_video) {
      std::this_thread::sleep_for(std::chrono::milliseconds(4));
    }

    const uint64_t total_sc_dec = obs_scream.decoded_frames();
    if (max_frames > 0 && total_sc_dec >= max_frames) {
      break;
    }

    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(now_tp -
                                                              stat_start)
            .count();
    if (elapsed_ms >= 1000) {
      const uint64_t sc_rx = obs_scream.ConsumeRxBytesWindow();
      const uint64_t gc_rx = obs_googcc.ConsumeRxBytesWindow();
      const double sc_rx_kbps =
          (static_cast<double>(sc_rx) * 8.0) / static_cast<double>(elapsed_ms);
      const double gc_rx_kbps =
          (static_cast<double>(gc_rx) * 8.0) / static_cast<double>(elapsed_ms);
      const double sc_fps =
          (static_cast<double>(total_sc_dec - prev_sc_dec) * 1000.0) /
          static_cast<double>(elapsed_ms);
      prev_sc_dec = total_sc_dec;
      stat_start = now_tp;

      if (total_sc_dec > 0 || obs_googcc.decoded_frames() > 0) {
        std::ostringstream status;
        status << "RTCSDK 图传曲线对比 [" << cur_w << "x" << cur_h << "@"
               << std::fixed << std::setprecision(1) << sc_fps
               << "fps | SCReAM目标=" << latest_bwe.scream_target_kbps
               << "k(收" << std::setprecision(0) << sc_rx_kbps
               << "k) vs WebRTC目标=" << latest_bwe.googcc_target_kbps
               << "k(收" << gc_rx_kbps << "k)]";
        std::cout << "[PullClient] " << status.str() << "\n";
        if (sdl_active && window != nullptr) {
          SDL_SetWindowTitle(window, status.str().c_str());
        }
      }
    }
  }

  if (texture != nullptr) {
    SDL_DestroyTexture(texture);
  }
  if (renderer != nullptr) {
    SDL_DestroyRenderer(renderer);
  }
  if (window != nullptr) {
    SDL_DestroyWindow(window);
  }
  if (sdl_active) {
    SDL_Quit();
  }

  udp_sig_scream.Stop();
  udp_sig_googcc.Stop();
  if (!use_direct_udp) {
    engine_scream->LeaveRoom();
    engine_googcc->LeaveRoom();
  }
  const uint64_t final_sc = obs_scream.decoded_frames();
  const uint64_t final_gc = obs_googcc.decoded_frames();
  std::cout << "[PullClient] 已退出，累计解码帧数: SCReAM=" << final_sc
            << " / WebRTC-GoogCC=" << final_gc << "\n";
  return final_sc < std::max(min_frames, max_frames) ? 1 : 0;
}
