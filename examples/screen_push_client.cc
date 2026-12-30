// 桌面屏幕内容实时采集推流客户端示例（`screen_push_client.cc`）
//
// 功能特性：
//   1. 支持三种桌面采集后端自动降级（Wayland Portal PipeWire / X11 XShm 共享内存 / 无头动态桌面 HUD）
//   2. 默认采用零中间服务器的纯 P2P 原生 UDP 直连（`--peer 127.0.0.1:9090`），亦可选 `--ws` 或 `--moq`
//   3. 全链路固定启用爱立信 IETF RFC 8298 `SCReAM` 无线多媒体拥塞控制与 `RFC 8627 FlexFEC`，
//      实时闭环联动调整编码器目标码率、采集帧率（FPS）与按需 IDR 关键帧
//   4. 通过无序零重传 DataChannel 同步推送实时鼠标坐标与 SCReAM 遥测元数据

#include "screen_share_common.hpp"

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <iomanip>
#include <sys/ipc.h>
#include <sys/shm.h>

#include <gio/gio.h>
#include <gio/gunixfdlist.h>

#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/extensions/XShm.h>
#undef Status
#undef None
#undef Bool
#undef True
#undef False
#undef Success

namespace {

std::atomic<bool> g_stop_requested{false};

void SignalHandler(int /*sig*/) {
  g_stop_requested.store(true, std::memory_order_release);
}

// 统一屏幕帧采集抽象接口（输出紧凑排列的 BGRx 32 位像素缓冲）。
class IScreenCapturer {
 public:
  virtual ~IScreenCapturer() = default;
  virtual const char* BackendName() const = 0;
  virtual bool CaptureFrame(std::vector<uint8_t>* out_bgrx,
                            int* out_cursor_x,
                            int* out_cursor_y) = 0;
};

// 1. Wayland 桌面门户（org.freedesktop.portal.ScreenCast + PipeWire）全屏采集器。
class WaylandPortalCapturer final : public IScreenCapturer {
 public:
  WaylandPortalCapturer(int target_w, int target_h, int fps)
      : target_w_(target_w), target_h_(target_h), fps_(fps) {}

  ~WaylandPortalCapturer() override { Close(); }

  const char* BackendName() const override { return "Wayland-Portal-PipeWire"; }

  bool Init() {
    if (std::getenv("WAYLAND_DISPLAY") == nullptr &&
        std::getenv("DISPLAY") == nullptr) {
      return false;
    }
    GError* err = nullptr;
    conn_ = g_bus_get_sync(G_BUS_TYPE_SESSION, nullptr, &err);
    if (conn_ == nullptr) {
      if (err != nullptr) {
        g_error_free(err);
      }
      return false;
    }

    const gchar* unique_name = g_dbus_connection_get_unique_name(conn_);
    if (unique_name == nullptr) {
      Close();
      return false;
    }
    std::string sender_tok(unique_name[0] == ':' ? unique_name + 1 : unique_name);
    std::replace(sender_tok.begin(), sender_tok.end(), '.', '_');
    const std::string pid_str = std::to_string(::getpid());

    // 步骤 A：创建 ScreenCast 会话
    const std::string tok1 = "rtcsdk_req1_" + pid_str;
    const std::string sess_tok = "rtcsdk_sess_" + pid_str;
    GVariant* create_res = CallPortalRequest(
        "CreateSession",
        g_variant_new_parsed(
            "({'handle_token': <%s>, 'session_handle_token': <%s>},)",
            tok1.c_str(), sess_tok.c_str()),
        sender_tok, tok1);
    if (create_res == nullptr) {
      Close();
      return false;
    }
    const gchar* sess_path_c = nullptr;
    if (!g_variant_lookup(create_res, "session_handle", "&s", &sess_path_c) ||
        sess_path_c == nullptr) {
      g_variant_unref(create_res);
      Close();
      return false;
    }
    session_handle_ = sess_path_c;
    g_variant_unref(create_res);

    // 步骤 B：弹出桌面/窗口选择器并嵌入系统光标（cursor_mode = 2）
    const std::string tok2 = "rtcsdk_req2_" + pid_str;
    GVariant* select_res = CallPortalRequest(
        "SelectSources",
        g_variant_new_parsed(
            "(%o, {'handle_token': <%s>, 'types': <uint32 3>, "
            "'multiple': <false>, 'cursor_mode': <uint32 2>})",
            session_handle_.c_str(), tok2.c_str()),
        sender_tok, tok2);
    if (select_res == nullptr) {
      Close();
      return false;
    }
    g_variant_unref(select_res);

    // 步骤 C：提示用户在系统门户弹窗中确认共享，随后获取 PipeWire 节点 ID
    std::cout << "[PushClient] 正在请求 Wayland 桌面共享授权，请在弹出的系统窗口中选择屏幕或应用并点击“共享”...\n"
              << std::flush;
    const std::string tok3 = "rtcsdk_req3_" + pid_str;
    GVariant* start_res = CallPortalRequest(
        "Start",
        g_variant_new_parsed("(%o, '', {'handle_token': <%s>})",
                             session_handle_.c_str(), tok3.c_str()),
        sender_tok, tok3);
    if (start_res == nullptr) {
      Close();
      return false;
    }
    uint32_t node_id = 0;
    GVariant* streams_var =
        g_variant_lookup_value(start_res, "streams", G_VARIANT_TYPE("a(ua{sv})"));
    if (streams_var != nullptr) {
      GVariantIter iter;
      g_variant_iter_init(&iter, streams_var);
      GVariant* child = g_variant_iter_next_value(&iter);
      if (child != nullptr) {
        g_variant_get_child(child, 0, "u", &node_id);
        g_variant_unref(child);
      }
      g_variant_unref(streams_var);
    }
    g_variant_unref(start_res);
    if (node_id == 0) {
      Close();
      return false;
    }

    // 步骤 D：获取 PipeWire 远端文件描述符并拉起异步零积压 GStreamer 采集子进程
    GUnixFDList* out_fds = nullptr;
    GVariant* fd_ret = g_dbus_connection_call_with_unix_fd_list_sync(
        conn_, "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop", "org.freedesktop.portal.ScreenCast",
        "OpenPipeWireRemote",
        g_variant_new_parsed("(%o, @a{sv} {})", session_handle_.c_str()),
        G_VARIANT_TYPE("(h)"), G_DBUS_CALL_FLAGS_NONE, 5000, nullptr, &out_fds,
        nullptr, &err);
    if (fd_ret == nullptr || out_fds == nullptr) {
      if (err != nullptr) g_error_free(err);
      if (fd_ret != nullptr) g_variant_unref(fd_ret);
      if (out_fds != nullptr) g_object_unref(out_fds);
      Close();
      return false;
    }
    gint32 fd_idx = 0;
    g_variant_get(fd_ret, "(h)", &fd_idx);
    pw_fd_ = g_unix_fd_list_get(out_fds, fd_idx, nullptr);
    g_variant_unref(fd_ret);
    g_object_unref(out_fds);
    if (pw_fd_ < 0) {
      Close();
      return false;
    }

    if (!StartPipeWireGStreamer(node_id)) {
      std::cerr << "[PushClient] Wayland PipeWire 画面管线未能产出首帧，尝试降级至其他采集源...\n";
      Close();
      return false;
    }
    return true;
  }

  bool CaptureFrame(std::vector<uint8_t>* out_bgrx,
                    int* out_cursor_x,
                    int* out_cursor_y) override {
    std::lock_guard<std::mutex> lock(frame_mu_);
    if (!has_frame_ || reader_eof_) {
      return false;
    }
    *out_bgrx = latest_frame_;
    *out_cursor_x = -1;
    *out_cursor_y = -1;
    return true;
  }

 private:
  struct PortalWaitCtx {
    bool done = false;
    uint32_t response_code = 1;
    GVariant* results = nullptr;
  };

  bool StartPipeWireGStreamer(uint32_t node_id) {
    int pfd[2] = {-1, -1};
    if (::pipe(pfd) != 0) {
      return false;
    }
    // 清除 FD_CLOEXEC 以便子进程继承 PipeWire 套接字描述符
    ::fcntl(pw_fd_, F_SETFD, 0);

    const std::string fd_arg = "fd=" + std::to_string(pw_fd_);
    const std::string path_arg = "path=" + std::to_string(node_id);
    const int keepalive_ms = std::clamp(1000 / std::max(1, fps_), 15, 100);
    const std::string keepalive_arg =
        "keepalive-time=" + std::to_string(keepalive_ms);
    // 注意：GNOME Mutter Wayland 屏幕流输出可变帧率（framerate=0/1），
    // 此处严禁在 caps 中硬编码固定 framerate，否则会导致 PipeWire 格式协商失败；
    // 静态桌面画面由 keepalive-time 周期重发结合后台最新帧缓存平滑供给编码器。
    const std::string caps_arg = "video/x-raw,format=BGRx,width=" +
                                 std::to_string(target_w_) +
                                 ",height=" + std::to_string(target_h_);

    const pid_t pid = ::fork();
    if (pid < 0) {
      ::close(pfd[0]);
      ::close(pfd[1]);
      return false;
    }
    if (pid == 0) {
      ::close(pfd[0]);
      if (::dup2(pfd[1], STDOUT_FILENO) < 0) {
        ::_exit(126);
      }
      if (pfd[1] != STDOUT_FILENO) {
        ::close(pfd[1]);
      }
      ::execlp("gst-launch-1.0", "gst-launch-1.0", "-q", "pipewiresrc",
               fd_arg.c_str(), path_arg.c_str(), "do-timestamp=true",
               "always-copy=true", keepalive_arg.c_str(), "!", "queue",
               "leaky=downstream", "max-size-buffers=2", "!", "videoconvert",
               "!", "videoscale", "!", caps_arg.c_str(), "!", "fdsink", "fd=1",
               "sync=false", static_cast<char*>(nullptr));
      ::_exit(127);
    }

    ::close(pfd[1]);
    ::close(pw_fd_);
    pw_fd_ = -1;
    pipe_read_fd_ = pfd[0];
    gst_pid_ = pid;
    stop_reader_.store(false, std::memory_order_release);
    {
      std::lock_guard<std::mutex> lock(frame_mu_);
      has_frame_ = false;
      reader_eof_ = false;
    }
    reader_thread_ = std::thread([this]() { ReaderLoop(); });

    // 等待首帧真实桌面像素就绪，确保后续 P2P 连通后立即可编码出流
    std::unique_lock<std::mutex> lock(frame_mu_);
    frame_cv_.wait_for(lock, std::chrono::milliseconds(4000), [this]() {
      return has_frame_ || reader_eof_ ||
             g_stop_requested.load(std::memory_order_acquire);
    });
    return has_frame_ && !reader_eof_;
  }

  void ReaderLoop() {
    const size_t frame_bytes =
        static_cast<size_t>(target_w_) * static_cast<size_t>(target_h_) * 4u;
    std::vector<uint8_t> scratch(frame_bytes);
    size_t offset = 0;

    while (!stop_reader_.load(std::memory_order_acquire)) {
      pollfd pfd{};
      pfd.fd = pipe_read_fd_;
      pfd.events = POLLIN;
      const int prc = ::poll(&pfd, 1, 100);
      if (prc < 0) {
        if (errno == EINTR) {
          continue;
        }
        break;
      }
      if (prc == 0) {
        continue;
      }
      if ((pfd.revents & POLLIN) != 0) {
        const ssize_t n = ::read(pipe_read_fd_, scratch.data() + offset,
                                 frame_bytes - offset);
        if (n < 0) {
          if (errno == EINTR || errno == EAGAIN) {
            continue;
          }
          break;
        }
        if (n == 0) {
          break;
        }
        offset += static_cast<size_t>(n);
        if (offset == frame_bytes) {
          offset = 0;
          {
            std::lock_guard<std::mutex> lock(frame_mu_);
            latest_frame_ = scratch;
            has_frame_ = true;
          }
          frame_cv_.notify_all();
        }
      } else if ((pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
        break;
      }
    }

    {
      std::lock_guard<std::mutex> lock(frame_mu_);
      reader_eof_ = true;
    }
    frame_cv_.notify_all();
  }

  static void OnPortalResponseSignal(GDBusConnection* /*connection*/,
                                     const gchar* /*sender_name*/,
                                     const gchar* /*object_path*/,
                                     const gchar* /*interface_name*/,
                                     const gchar* /*signal_name*/,
                                     GVariant* parameters,
                                     gpointer user_data) {
    auto* ctx = static_cast<PortalWaitCtx*>(user_data);
    if (ctx->done) {
      return;
    }
    uint32_t code = 1;
    GVariant* res_dict = nullptr;
    g_variant_get(parameters, "(u@a{sv})", &code, &res_dict);
    ctx->response_code = code;
    ctx->results = res_dict;
    ctx->done = true;
  }

  GVariant* CallPortalRequest(const char* method_name,
                              GVariant* params,
                              const std::string& sender_tok,
                              const std::string& handle_tok) {
    const std::string req_path =
        "/org/freedesktop/portal/desktop/request/" + sender_tok + "/" +
        handle_tok;
    PortalWaitCtx wait_ctx{};
    const guint sub_id = g_dbus_connection_signal_subscribe(
        conn_, "org.freedesktop.portal.Desktop",
        "org.freedesktop.portal.Request", "Response", req_path.c_str(), nullptr,
        G_DBUS_SIGNAL_FLAGS_NO_MATCH_RULE, &OnPortalResponseSignal, &wait_ctx,
        nullptr);

    GError* err = nullptr;
    GVariant* call_ret = g_dbus_connection_call_sync(
        conn_, "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop", "org.freedesktop.portal.ScreenCast",
        method_name, params, G_VARIANT_TYPE("(o)"), G_DBUS_CALL_FLAGS_NONE,
        15000, nullptr, &err);
    if (call_ret == nullptr) {
      if (err != nullptr) g_error_free(err);
      g_dbus_connection_signal_unsubscribe(conn_, sub_id);
      return nullptr;
    }
    g_variant_unref(call_ret);

    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(60);
    while (!wait_ctx.done && !g_stop_requested.load(std::memory_order_acquire) &&
           std::chrono::steady_clock::now() < deadline) {
      g_main_context_iteration(nullptr, TRUE);
    }
    g_dbus_connection_signal_unsubscribe(conn_, sub_id);

    if (!wait_ctx.done || wait_ctx.response_code != 0) {
      if (wait_ctx.results != nullptr) {
        g_variant_unref(wait_ctx.results);
      }
      return nullptr;
    }
    return wait_ctx.results;
  }

  void Close() {
    stop_reader_.store(true, std::memory_order_release);
    if (gst_pid_ > 0) {
      ::kill(gst_pid_, SIGTERM);
    }
    if (reader_thread_.joinable()) {
      reader_thread_.join();
    }
    if (pipe_read_fd_ >= 0) {
      ::close(pipe_read_fd_);
      pipe_read_fd_ = -1;
    }
    if (gst_pid_ > 0) {
      int status = 0;
      ::waitpid(gst_pid_, &status, 0);
      gst_pid_ = -1;
    }
    if (pw_fd_ >= 0) {
      ::close(pw_fd_);
      pw_fd_ = -1;
    }
    if (conn_ != nullptr) {
      g_object_unref(conn_);
      conn_ = nullptr;
    }
  }

  int target_w_ = 1280;
  int target_h_ = 720;
  int fps_ = 30;
  GDBusConnection* conn_ = nullptr;
  std::string session_handle_;
  int pw_fd_ = -1;
  int pipe_read_fd_ = -1;
  pid_t gst_pid_ = -1;
  std::atomic<bool> stop_reader_{false};
  std::thread reader_thread_;
  std::mutex frame_mu_;
  std::condition_variable frame_cv_;
  std::vector<uint8_t> latest_frame_;
  bool has_frame_ = false;
  bool reader_eof_ = false;
};

// 2. X11 高速共享内存（XShmGetImage）屏幕采集器（含实时鼠标光标叠加）。
class X11ScreenCapturer final : public IScreenCapturer {
 public:
  X11ScreenCapturer(int target_w, int target_h)
      : target_w_(target_w), target_h_(target_h) {}

  ~X11ScreenCapturer() override { Close(); }

  const char* BackendName() const override {
    return use_shm_ ? "X11-XShm" : "X11-XGetImage";
  }

  bool Init() {
    dpy_ = XOpenDisplay(nullptr);
    if (dpy_ == nullptr) {
      return false;
    }
    const int screen = DefaultScreen(dpy_);
    root_ = RootWindow(dpy_, screen);
    src_w_ = DisplayWidth(dpy_, screen);
    src_h_ = DisplayHeight(dpy_, screen);
    if (src_w_ <= 0 || src_h_ <= 0) {
      Close();
      return false;
    }

    Visual* vis = DefaultVisual(dpy_, screen);
    const unsigned int depth = static_cast<unsigned int>(DefaultDepth(dpy_, screen));
    if (XShmQueryExtension(dpy_)) {
      ximg_ = XShmCreateImage(dpy_, vis, depth, ZPixmap, nullptr, &shminfo_,
                              static_cast<unsigned int>(src_w_),
                              static_cast<unsigned int>(src_h_));
      if (ximg_ != nullptr) {
        shminfo_.shmid = ::shmget(
            IPC_PRIVATE,
            static_cast<size_t>(ximg_->bytes_per_line) *
                static_cast<size_t>(ximg_->height),
            IPC_CREAT | 0600);
        if (shminfo_.shmid >= 0) {
          shminfo_.shmaddr = ximg_->data =
              static_cast<char*>(::shmat(shminfo_.shmid, nullptr, 0));
          shminfo_.readOnly = 0;
          if (shminfo_.shmaddr != reinterpret_cast<char*>(-1) &&
              XShmAttach(dpy_, &shminfo_)) {
            XSync(dpy_, 0);
            ::shmctl(shminfo_.shmid, IPC_RMID, nullptr);
            use_shm_ = true;
          } else {
            if (shminfo_.shmaddr != reinterpret_cast<char*>(-1)) {
              ::shmdt(shminfo_.shmaddr);
            }
            ::shmctl(shminfo_.shmid, IPC_RMID, nullptr);
            XDestroyImage(ximg_);
            ximg_ = nullptr;
          }
        } else {
          XDestroyImage(ximg_);
          ximg_ = nullptr;
        }
      }
    }

    scale_ctx_ = sws_getContext(src_w_, src_h_, AV_PIX_FMT_BGR0, target_w_,
                                target_h_, AV_PIX_FMT_BGR0, SWS_FAST_BILINEAR,
                                nullptr, nullptr, nullptr);
    if (scale_ctx_ == nullptr) {
      Close();
      return false;
    }
    return true;
  }

  bool CaptureFrame(std::vector<uint8_t>* out_bgrx,
                    int* out_cursor_x,
                    int* out_cursor_y) override {
    if (dpy_ == nullptr || scale_ctx_ == nullptr) {
      return false;
    }
    XImage* frame_img = nullptr;
    if (use_shm_) {
      if (!XShmGetImage(dpy_, root_, ximg_, 0, 0, AllPlanes)) {
        return false;
      }
      frame_img = ximg_;
    } else {
      frame_img = XGetImage(dpy_, root_, 0, 0, static_cast<unsigned int>(src_w_),
                            static_cast<unsigned int>(src_h_), AllPlanes, ZPixmap);
      if (frame_img == nullptr) {
        return false;
      }
    }

    out_bgrx->resize(static_cast<size_t>(target_w_) *
                     static_cast<size_t>(target_h_) * 4u);
    const uint8_t* src_slices[1] = {
        reinterpret_cast<const uint8_t*>(frame_img->data)};
    const int src_strides[1] = {frame_img->bytes_per_line};
    uint8_t* dst_slices[1] = {out_bgrx->data()};
    const int dst_strides[1] = {target_w_ * 4};
    sws_scale(scale_ctx_, src_slices, src_strides, 0, src_h_, dst_slices,
              dst_strides);

    if (!use_shm_) {
      XDestroyImage(frame_img);
    }

    // 查询鼠标指针坐标并在缩放后的画面上叠加醒目红白准星光标
    Window ret_root = 0;
    Window ret_child = 0;
    int root_x = 0;
    int root_y = 0;
    int win_x = 0;
    int win_y = 0;
    unsigned int mask = 0;
    if (XQueryPointer(dpy_, root_, &ret_root, &ret_child, &root_x, &root_y,
                      &win_x, &win_y, &mask)) {
      const int cx = (root_x * target_w_) / std::max(1, src_w_);
      const int cy = (root_y * target_h_) / std::max(1, src_h_);
      *out_cursor_x = cx;
      *out_cursor_y = cy;
      DrawCursorCrosshair(out_bgrx->data(), target_w_, target_h_, cx, cy);
    } else {
      *out_cursor_x = -1;
      *out_cursor_y = -1;
    }
    return true;
  }

  static void DrawCursorCrosshair(uint8_t* bgrx,
                                  int w,
                                  int h,
                                  int cx,
                                  int cy) {
    for (int dy = -8; dy <= 8; ++dy) {
      for (int dx = -8; dx <= 8; ++dx) {
        if (dx != 0 && dy != 0 && (dx * dx + dy * dy > 16)) {
          continue;
        }
        const int px = cx + dx;
        const int py = cy + dy;
        if (px < 0 || px >= w || py < 0 || py >= h) {
          continue;
        }
        uint8_t* p = bgrx + (py * w + px) * 4;
        const bool inner = (dx * dx + dy * dy <= 9);
        p[0] = inner ? 40 : 255;   // 蓝色分量
        p[1] = inner ? 40 : 255;   // 绿色分量
        p[2] = 255;                // 红色分量
        p[3] = 255;
      }
    }
  }

 private:
  void Close() {
    if (scale_ctx_ != nullptr) {
      sws_freeContext(scale_ctx_);
      scale_ctx_ = nullptr;
    }
    if (dpy_ != nullptr) {
      if (use_shm_ && ximg_ != nullptr) {
        XShmDetach(dpy_, &shminfo_);
        ::shmdt(shminfo_.shmaddr);
        ximg_->data = nullptr;
        XDestroyImage(ximg_);
        ximg_ = nullptr;
      }
      XCloseDisplay(dpy_);
      dpy_ = nullptr;
    }
    use_shm_ = false;
  }

  int target_w_ = 1280;
  int target_h_ = 720;
  int src_w_ = 0;
  int src_h_ = 0;
  Display* dpy_ = nullptr;
  Window root_ = 0;
  XImage* ximg_ = nullptr;
  XShmSegmentInfo shminfo_{};
  bool use_shm_ = false;
  SwsContext* scale_ctx_ = nullptr;
};

// 3. 无头终端（SSH / CI 自测）动态模拟桌面与图传 HUD 画面生成器。
class SyntheticScreenCapturer final : public IScreenCapturer {
 public:
  SyntheticScreenCapturer(int target_w, int target_h)
      : target_w_(target_w), target_h_(target_h) {}

  const char* BackendName() const override { return "Synthetic-Desktop-HUD"; }

  bool CaptureFrame(std::vector<uint8_t>* out_bgrx,
                    int* out_cursor_x,
                    int* out_cursor_y) override {
    out_bgrx->resize(static_cast<size_t>(target_w_) *
                     static_cast<size_t>(target_h_) * 4u);
    const int t = static_cast<int>(frame_idx_++);
    for (int y = 0; y < target_h_; ++y) {
      uint8_t* row = out_bgrx->data() + static_cast<size_t>(y) * target_w_ * 4u;
      for (int x = 0; x < target_w_; ++x) {
        // 模拟桌面背景网格、活动窗口色块与滚动扫描条
        const bool grid = ((x + t * 2) % 64 == 0) || ((y + t) % 64 == 0);
        const bool win_box =
            (x >= target_w_ / 6 && x <= (target_w_ * 5) / 6 &&
             y >= target_h_ / 5 && y <= (target_h_ * 4) / 5);
        uint8_t b = static_cast<uint8_t>(45 + (y * 120) / std::max(1, target_h_));
        uint8_t g = static_cast<uint8_t>(35 + ((x + t * 3) % 140));
        uint8_t r = static_cast<uint8_t>(30 + ((y + t * 2) % 120));
        if (win_box) {
          b = static_cast<uint8_t>((b + 80) & 0xFF);
          g = static_cast<uint8_t>((g + 50) & 0xFF);
        }
        if (grid) {
          b = 200;
          g = 220;
          r = 90;
        }
        row[x * 4 + 0] = b;
        row[x * 4 + 1] = g;
        row[x * 4 + 2] = r;
        row[x * 4 + 3] = 255;
      }
    }
    const int cx = (target_w_ / 2) + ((t * 9) % (target_w_ / 3)) - target_w_ / 6;
    const int cy = (target_h_ / 2) + ((t * 5) % (target_h_ / 3)) - target_h_ / 6;
    *out_cursor_x = cx;
    *out_cursor_y = cy;
    X11ScreenCapturer::DrawCursorCrosshair(out_bgrx->data(), target_w_,
                                           target_h_, cx, cy);
    return true;
  }

 private:
  int target_w_ = 1280;
  int target_h_ = 720;
  uint64_t frame_idx_ = 0;
};

class PushClientObserver final : public rtc::IRtcEventObserver {
 public:
  PushClientObserver(std::string tag,
                     screen_demo::LowLatencyAnnexBEncoder* encoder,
                     screen_demo::UdpDirectP2pSignaler* udp_sig,
                     std::atomic<int>* shared_profile_req,
                     uint32_t initial_bps)
      : tag_(std::move(tag)),
        encoder_(encoder),
        udp_sig_(udp_sig),
        shared_profile_req_(shared_profile_req),
        target_bps_(initial_bps) {}

  void OnEncoderBitrateAllocation(rtc_stream_layer_e layer,
                                  bool layer_active,
                                  uint32_t target_bitrate_bps,
                                  uint32_t target_fps) override {
    if (layer == RTC_STREAM_LAYER_HIGH) {
      layer_active_.store(layer_active, std::memory_order_release);
      if (layer_active && encoder_ != nullptr) {
        target_bps_.store(target_bitrate_bps, std::memory_order_release);
        if (target_fps > 0) {
          algo_target_fps_.store(target_fps, std::memory_order_release);
        }
        encoder_->UpdateTargetBitrate(target_bitrate_bps);
      }
    }
  }

  void OnEncoderForceIdr(rtc_stream_layer_e /*layer*/) override {
    if (encoder_ != nullptr) {
      encoder_->ForceNextIdr();
    }
  }

  void OnConnectionState(rtc_connection_state_e state,
                         int reason_code) override {
    if (state == RTC_CONN_STATE_CONNECTED) {
      connected_.store(true, std::memory_order_release);
      if (udp_sig_ != nullptr) {
        udp_sig_->NotifyConnected();
      }
      if (encoder_ != nullptr) {
        encoder_->ForceNextIdr();
      }
      std::cout << "[PushClient][" << tag_
                << "] P2P 实时媒体通道已连通，开始推送桌面流...\n";
    } else if (state == RTC_CONN_STATE_DISCONNECTED ||
               state == RTC_CONN_STATE_FAILED) {
      connected_.store(false, std::memory_order_release);
      if (state == RTC_CONN_STATE_DISCONNECTED && reason_code == RTC_OK) {
        peer_closed_.store(true, std::memory_order_release);
      }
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
    if (sv.rfind("set_profile=", 0) == 0 && shared_profile_req_ != nullptr) {
      const int p = std::clamp(std::atoi(std::string(sv.substr(12)).c_str()), 0, 4);
      shared_profile_req_->store(p, std::memory_order_release);
    }
  }

  void OnNetworkStats(const rtc_network_stats_t& stats) override {
    rtt_ms_.store(stats.rtt_ms, std::memory_order_release);
    pacing_bps_.store(stats.pacing_bitrate_bps, std::memory_order_release);
    fec_pkts_.store(stats.fec_packets_sent, std::memory_order_release);
    loss_pct_.store(stats.uplink_packet_loss * 100.0f,
                    std::memory_order_release);
  }

  void OnRemoteTrackPublished(const std::string&,
                              const std::string&,
                              rtc_video_codec_e) override {}
  void OnRemoteTrackUnpublished(const std::string&,
                                const std::string&) override {}
  void OnRemoteEncodedFrame(const std::string&,
                            const std::string&,
                            const rtc_encoded_frame_t&) override {}

  bool peer_closed() const {
    return peer_closed_.load(std::memory_order_acquire);
  }

  bool is_connected() const {
    return connected_.load(std::memory_order_acquire);
  }
  bool is_layer_active() const {
    return layer_active_.load(std::memory_order_acquire);
  }
  int open_dc_id() const {
    return dc_open_id_.load(std::memory_order_acquire);
  }
  uint32_t target_bps() const {
    return target_bps_.load(std::memory_order_acquire);
  }
  uint32_t algo_target_fps() const {
    return algo_target_fps_.load(std::memory_order_acquire);
  }
  uint32_t pacing_bps() const {
    return pacing_bps_.load(std::memory_order_acquire);
  }
  uint64_t fec_pkts() const {
    return fec_pkts_.load(std::memory_order_acquire);
  }
  int64_t rtt_ms() const { return rtt_ms_.load(std::memory_order_acquire); }
  float loss_pct() const { return loss_pct_.load(std::memory_order_acquire); }

 private:
  std::string tag_;
  screen_demo::LowLatencyAnnexBEncoder* encoder_ = nullptr;
  screen_demo::UdpDirectP2pSignaler* udp_sig_ = nullptr;
  std::atomic<int>* shared_profile_req_ = nullptr;
  std::atomic<bool> connected_{false};
  std::atomic<bool> peer_closed_{false};
  std::atomic<bool> layer_active_{true};
  std::atomic<int> dc_open_id_{-1};
  std::atomic<uint32_t> target_bps_{0};
  std::atomic<uint32_t> algo_target_fps_{0};
  std::atomic<uint32_t> pacing_bps_{0};
  std::atomic<uint64_t> fec_pkts_{0};
  std::atomic<int64_t> rtt_ms_{0};
  std::atomic<float> loss_pct_{0.0f};
};

void PrintUsage(const char* prog) {
  std::cout
      << "用法: " << prog
      << " [选项] (双引擎同步推流对比：爱立信 RFC 8298 SCReAM vs WebRTC GoogCC)\n"
      << "  --peer <ip:port>           拉流端 P2P 监听首地址 (默认 127.0.0.1:9090，副通道自动用 port+1)\n"
      << "  --ws <ws://host:port/ws>   可选：改用 WebSocket 信令模式\n"
      << "  --moq <moqt://host:port>   可选：改用 IETF MoQ 传输模式\n"
      << "  --room <id>                房间号前缀 (默认 screen_room)\n"
      << "  --capture <auto|wayland|x11|synthetic>  采集源 (默认 auto)\n"
      << "  --width <px>               推流宽度 (默认 1280)\n"
      << "  --height <px>              推流高度 (默认 720)\n"
      << "  --fps <n>                  最大推流帧率 (默认 30)\n"
      << "  --bitrate-kbps <kbps>      双算法起始码率 (默认 2500)\n"
      << "  --codec <h264|h265>        编码格式 (默认 h264)\n"
      << "  --profile <0..4>           初始链路工况 (0=真实无限制, 1=2.5M限速, 2=1.2M抖动, 3=4M丢包, 4=阶梯演练)\n"
      << "  --plot                     在推流端额外弹出独立 SDL2 双算法码率曲线示波器窗口\n"
      << "  --max-frames <n>           主通道推送满 N 帧后自动退出 (默认 0=持续运行)\n";
}

}  // namespace

int main(int argc, char* argv[]) {
  std::signal(SIGINT, SignalHandler);
  std::signal(SIGTERM, SignalHandler);

  std::string peer_ep = "127.0.0.1:9090";
  std::string ws_url;
  std::string moq_url;
  std::string room_id = "screen_room";
  std::string capture_mode = "auto";
  int width = 1280;
  int height = 720;
  int fps = 30;
  uint32_t start_kbps = 2500;
  rtc_video_codec_e codec = RTC_CODEC_H264;
  int init_profile = 0;
  bool open_local_plot = false;
  uint64_t max_frames = 0;

  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    auto next_val = [&]() -> std::string {
      return (i + 1 < argc) ? argv[++i] : "";
    };
    if (arg == "--help" || arg == "-h") {
      PrintUsage(argv[0]);
      return 0;
    } else if (arg == "--peer") {
      peer_ep = next_val();
    } else if (arg == "--ws") {
      ws_url = next_val();
    } else if (arg == "--moq") {
      moq_url = next_val();
    } else if (arg == "--room") {
      room_id = next_val();
    } else if (arg == "--capture") {
      capture_mode = next_val();
    } else if (arg == "--width") {
      width = std::max(160, std::atoi(next_val().c_str()));
    } else if (arg == "--height") {
      height = std::max(120, std::atoi(next_val().c_str()));
    } else if (arg == "--fps") {
      fps = std::clamp(std::atoi(next_val().c_str()), 1, 120);
    } else if (arg == "--bitrate-kbps") {
      start_kbps = static_cast<uint32_t>(
          std::clamp(std::atoi(next_val().c_str()), 200, 25000));
    } else if (arg == "--codec") {
      codec = (next_val() == "h265") ? RTC_CODEC_H265 : RTC_CODEC_H264;
    } else if (arg == "--profile") {
      init_profile = std::clamp(std::atoi(next_val().c_str()), 0, 4);
    } else if (arg == "--plot") {
      open_local_plot = true;
    } else if (arg == "--max-frames") {
      max_frames = static_cast<uint64_t>(std::atoll(next_val().c_str()));
    }
  }

  width = (width / 2) * 2;
  height = (height / 2) * 2;

  // 1. 初始化单一屏幕采集源（同一真实桌面画面同步喂给 SCReAM 与 WebRTC GoogCC 两条独立闭环链路）
  std::unique_ptr<IScreenCapturer> capturer;
  if (capture_mode == "wayland" ||
      (capture_mode == "auto" && std::getenv("WAYLAND_DISPLAY") != nullptr)) {
    auto wl = std::make_unique<WaylandPortalCapturer>(width, height, fps);
    if (wl->Init()) {
      capturer = std::move(wl);
    } else if (capture_mode == "wayland") {
      std::cerr << "[PushClient] Wayland 桌面门户屏幕采集初始化失败\n";
      return 1;
    }
  }
  if (!capturer &&
      (capture_mode == "x11" ||
       (capture_mode == "auto" && std::getenv("DISPLAY") != nullptr))) {
    auto x11 = std::make_unique<X11ScreenCapturer>(width, height);
    if (x11->Init()) {
      capturer = std::move(x11);
    } else if (capture_mode == "x11") {
      std::cerr << "[PushClient] X11 屏幕采集初始化失败，请检查 DISPLAY 环境变量\n";
      return 1;
    }
  }
  if (!capturer) {
    capturer = std::make_unique<SyntheticScreenCapturer>(width, height);
  }

  // 2. 初始化两套完全独立的零延迟编码器（分别受 SCReAM 与 WebRTC GoogCC 目标码率闭环驱动）
  screen_demo::LowLatencyAnnexBEncoder encoder_scream;
  screen_demo::LowLatencyAnnexBEncoder encoder_googcc;
  if (!encoder_scream.Init(width, height, fps, start_kbps * 1000u, codec) ||
      !encoder_googcc.Init(width, height, fps, start_kbps * 1000u, codec)) {
    return 1;
  }

  // 3. 构建 SCReAM 引擎与 WebRTC GoogCC 对照引擎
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
  cfg_scream.publish_codec = codec;
  cfg_scream.enable_flexfec = true;
  cfg_scream.enable_datachannel = true;
  cfg_scream.min_bitrate_bps = 250'000;
  cfg_scream.start_bitrate_bps = start_kbps * 1000u;
  cfg_scream.max_bitrate_bps = std::max<uint32_t>(start_kbps * 2500u, 8'000'000u);

  rtc::EngineConfig cfg_googcc = cfg_scream;
  if (is_moq) {
    cfg_googcc.quic_cc_algo = RTC_QUIC_CC_BBR2;
  } else {
    cfg_googcc.p2p_cc_algo = RTC_P2P_CC_GOOG_CC;
  }

  std::atomic<int> requested_profile{init_profile};
  screen_demo::UdpDirectP2pSignaler udp_sig_scream;
  screen_demo::UdpDirectP2pSignaler udp_sig_googcc;
  screen_demo::LocalUdpBottleneckShaper shaper_scream;
  screen_demo::LocalUdpBottleneckShaper shaper_googcc;

  PushClientObserver obs_scream("SCReAM", &encoder_scream,
                                use_direct_udp ? &udp_sig_scream : nullptr,
                                &requested_profile, start_kbps * 1000u);
  PushClientObserver obs_googcc("WebRTC-GoogCC", &encoder_googcc,
                                use_direct_udp ? &udp_sig_googcc : nullptr,
                                &requested_profile, start_kbps * 1000u);

  auto engine_scream = rtc::RtcVideoEngine::Create(cfg_scream, &obs_scream);
  auto engine_googcc = rtc::RtcVideoEngine::Create(cfg_googcc, &obs_googcc);
  if (!engine_scream || !engine_googcc) {
    std::cerr << "[PushClient] 创建双路拥塞控制对比引擎失败\n";
    return 1;
  }
  if (is_moq) {
    engine_scream->SetQuicCongestionControl(RTC_QUIC_CC_SCREAM);
    engine_googcc->SetQuicCongestionControl(RTC_QUIC_CC_BBR2);
  } else {
    engine_scream->SetP2pCongestionControl(RTC_P2P_CC_SCREAM);
    engine_googcc->SetP2pCongestionControl(RTC_P2P_CC_GOOG_CC);
  }

  rtc::DataChannelConfig dc_cfg;
  dc_cfg.label = "screen_telemetry";
  dc_cfg.ordered = false;
  dc_cfg.max_retransmits = 1;
  engine_scream->CreateDataChannel(dc_cfg);
  engine_googcc->CreateDataChannel(dc_cfg);

  bool shaper_enabled = false;
  if (use_direct_udp) {
    std::string peer_ip;
    uint16_t peer_port = 0;
    if (!screen_demo::ParseHostPort(peer_ep, &peer_ip, &peer_port)) {
      std::cerr << "[PushClient] 无效的拉流端地址: " << peer_ep << "\n";
      return 1;
    }
    const uint16_t googcc_port = static_cast<uint16_t>(peer_port + 1);
    if (peer_ip == "127.0.0.1") {
      shaper_enabled = shaper_scream.Start() && shaper_googcc.Start();
      if (shaper_enabled) {
        const auto init_spec = screen_demo::GetLinkProfileSpec(init_profile, 0);
        shaper_scream.ApplySpec(init_spec);
        shaper_googcc.ApplySpec(init_spec);
      }
    }
    if (!udp_sig_scream.StartAsInitiator(
            engine_scream.get(), peer_ip, peer_port,
            shaper_enabled ? &shaper_scream : nullptr) ||
        !udp_sig_googcc.StartAsInitiator(
            engine_googcc.get(), peer_ip, googcc_port,
            shaper_enabled ? &shaper_googcc : nullptr)) {
      std::cerr << "[PushClient] 启动双通道 P2P 配对失败: " << peer_ep << "\n";
      return 1;
    }
    std::cout << "[PushClient] 已启动双路真实推流同步对比 (采集源="
              << capturer->BackendName() << " " << width << "x" << height << "@"
              << fps << "fps):\n"
              << "  -> 主通道 [SCReAM RFC8298] 对接 " << peer_ip << ":"
              << peer_port << "\n"
              << "  -> 对照通道 [WebRTC GoogCC] 对接 " << peer_ip << ":"
              << googcc_port << "\n";
  } else {
    engine_scream->JoinRoom(room_id, "screen_pusher_scream");
    engine_googcc->JoinRoom(room_id + "_googcc", "screen_pusher_googcc");
    std::cout << "[PushClient] 双路对比推流已加入房间: " << room_id << " / "
              << room_id << "_googcc\n";
  }

#ifdef RTC_SCREEN_HAS_SDL2
  bool plot_active = false;
  SDL_Window* plot_win = nullptr;
  SDL_Renderer* plot_ren = nullptr;
  if (open_local_plot &&
      (std::getenv("DISPLAY") != nullptr ||
       std::getenv("WAYLAND_DISPLAY") != nullptr)) {
    if (SDL_Init(SDL_INIT_VIDEO) == 0) {
      plot_win = SDL_CreateWindow(
          "RTCSDK 推流端实时码率曲线对比 (SCReAM vs WebRTC GoogCC)",
          SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED, 920, 420,
          SDL_WINDOW_SHOWN | SDL_WINDOW_RESIZABLE);
      if (plot_win != nullptr) {
        plot_ren = SDL_CreateRenderer(
            plot_win, -1, SDL_RENDERER_ACCELERATED | SDL_RENDERER_PRESENTVSYNC);
        if (plot_ren == nullptr) {
          plot_ren = SDL_CreateRenderer(plot_win, -1, SDL_RENDERER_SOFTWARE);
        }
        plot_active = (plot_ren != nullptr);
      }
    }
  }
#else
  (void)open_local_plot;
#endif

  // 4. 主循环：单次屏幕采集 -> SCReAM 与 WebRTC GoogCC 双编码器独立闭环 -> 10Hz 同步采样绘曲线
  std::vector<uint8_t> bgrx_buf;
  std::vector<uint8_t> annexb_scream;
  std::vector<uint8_t> annexb_googcc;
  screen_demo::SlidingBitrateMeter meter_scream(500'000ULL);
  screen_demo::SlidingBitrateMeter meter_googcc(500'000ULL);
  screen_demo::DualCcHistoryBuffer history(300);

  uint64_t pushed_scream_frames = 0;
  uint64_t pushed_googcc_frames = 0;
  uint64_t telemetry_seq = 0;
  uint64_t last_scream_enc_us = 0;
  uint64_t last_googcc_enc_us = 0;
  uint64_t last_sample_us = 0;
  int active_profile = init_profile;
  int last_auto_stage = -1;
  auto profile_started_tp = std::chrono::steady_clock::now();
  auto next_tick = profile_started_tp;
  auto stat_start = profile_started_tp;

  while (!g_stop_requested.load(std::memory_order_acquire)) {
#ifdef RTC_SCREEN_HAS_SDL2
    if (plot_active) {
      SDL_Event ev;
      while (SDL_PollEvent(&ev)) {
        if (ev.type == SDL_QUIT) {
          g_stop_requested.store(true, std::memory_order_release);
        } else if (ev.type == SDL_KEYDOWN) {
          const SDL_Keycode sym = ev.key.keysym.sym;
          if (sym == SDLK_ESCAPE || sym == SDLK_q) {
            g_stop_requested.store(true, std::memory_order_release);
          } else if (sym >= SDLK_0 && sym <= SDLK_4) {
            requested_profile.store(static_cast<int>(sym - SDLK_0),
                                    std::memory_order_release);
          } else if (sym == SDLK_i) {
            encoder_scream.ForceNextIdr();
            encoder_googcc.ForceNextIdr();
          }
        }
      }
    }
#endif

    // 检查是否收到用户按键或拉流端发来的实时网络工况档位切换指令
    const int req_p = requested_profile.load(std::memory_order_acquire);
    if (req_p != active_profile) {
      active_profile = req_p;
      last_auto_stage = -1;
      profile_started_tp = std::chrono::steady_clock::now();
      const auto spec = screen_demo::GetLinkProfileSpec(active_profile, 0);
      if (shaper_enabled) {
        shaper_scream.ApplySpec(spec);
        shaper_googcc.ApplySpec(spec);
      }
      std::cout << "[PushClient] 切换实时对比链路工况 -> " << spec.label << "\n";
    }

    const uint64_t mode_elapsed_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - profile_started_tp)
            .count());
    const auto cur_spec =
        screen_demo::GetLinkProfileSpec(active_profile, mode_elapsed_ms);
    if (active_profile == 4 && shaper_enabled) {
      const int cur_stage = static_cast<int>((mode_elapsed_ms / 7000ULL) % 5ULL);
      if (cur_stage != last_auto_stage) {
        last_auto_stage = cur_stage;
        shaper_scream.ApplySpec(cur_spec);
        shaper_googcc.ApplySpec(cur_spec);
        std::cout << "[PushClient] 自动演练阶段切换 -> " << cur_spec.label
                  << "\n";
      }
    }

    next_tick += std::chrono::microseconds(1'000'000 / fps);

    // 有限帧数推流时，主通道已正常关闭就无法继续完成剩余帧。
    if (max_frames > 0 && obs_scream.peer_closed()) {
      break;
    }
    if (!obs_scream.is_connected() && !obs_googcc.is_connected()) {
      std::this_thread::sleep_for(std::chrono::milliseconds(15));
      next_tick = std::chrono::steady_clock::now();
      stat_start = next_tick;
      continue;
    }

    int cur_x = -1;
    int cur_y = -1;
    if (!capturer->CaptureFrame(&bgrx_buf, &cur_x, &cur_y)) {
      std::cerr << "[PushClient] 屏幕采集结束或中断\n";
      break;
    }

    const uint64_t now_us = screen_demo::NowSteadyUs();

    // (A) 驱动爱立信 RFC 8298 SCReAM 独立编码与发送流水线（遵循 SCReAM 动态目标帧率）
    if (obs_scream.is_connected() && obs_scream.is_layer_active()) {
      const uint32_t sc_fps_hint = obs_scream.algo_target_fps();
      const int sc_eff_fps =
          (sc_fps_hint > 0) ? std::clamp(static_cast<int>(sc_fps_hint), 5, fps)
                            : fps;
      const uint64_t sc_interval_us = 1'000'000ULL / static_cast<uint64_t>(sc_eff_fps);
      if (last_scream_enc_us == 0 ||
          (now_us - last_scream_enc_us) >= (sc_interval_us * 85ULL) / 100ULL) {
        last_scream_enc_us = now_us;
        bool is_kf = false;
        if (encoder_scream.EncodeBgrxFrame(bgrx_buf.data(), width * 4,
                                           &annexb_scream, &is_kf)) {
          rtc_encoded_frame_t frame{};
          frame.data = annexb_scream.data();
          frame.size = annexb_scream.size();
          frame.capture_ts_us = now_us;
          frame.is_keyframe = is_kf;
          frame.layer = RTC_STREAM_LAYER_HIGH;
          engine_scream->PushVideoFrame(frame);
          meter_scream.RecordBytes(now_us, annexb_scream.size());
          ++pushed_scream_frames;
        }
      }
    }

    // (B) 驱动 WebRTC 原生 GoogCC 独立编码与发送流水线（同一帧原始屏幕像素输入）
    if (obs_googcc.is_connected() && obs_googcc.is_layer_active()) {
      const uint32_t gc_fps_hint = obs_googcc.algo_target_fps();
      const int gc_eff_fps =
          (gc_fps_hint > 0) ? std::clamp(static_cast<int>(gc_fps_hint), 5, fps)
                            : fps;
      const uint64_t gc_interval_us = 1'000'000ULL / static_cast<uint64_t>(gc_eff_fps);
      if (last_googcc_enc_us == 0 ||
          (now_us - last_googcc_enc_us) >= (gc_interval_us * 85ULL) / 100ULL) {
        last_googcc_enc_us = now_us;
        bool is_kf = false;
        if (encoder_googcc.EncodeBgrxFrame(bgrx_buf.data(), width * 4,
                                           &annexb_googcc, &is_kf)) {
          rtc_encoded_frame_t frame{};
          frame.data = annexb_googcc.data();
          frame.size = annexb_googcc.size();
          frame.capture_ts_us = now_us;
          frame.is_keyframe = is_kf;
          frame.layer = RTC_STREAM_LAYER_HIGH;
          engine_googcc->PushVideoFrame(frame);
          meter_googcc.RecordBytes(now_us, annexb_googcc.size());
          ++pushed_googcc_frames;
        }
      }
    }

    // (C) 每 100ms (10Hz) 同步采样双算法码率曲线点并广播至拉流端仪表盘
    if (last_sample_us == 0 || (now_us - last_sample_us) >= 100'000ULL) {
      last_sample_us = now_us;
      screen_demo::DualCcTelemetrySample sample{};
      sample.seq = ++telemetry_seq;
      sample.scream_target_kbps = obs_scream.target_bps() / 1000u;
      sample.scream_enc_kbps = meter_scream.CurrentKbps(now_us);
      sample.scream_rtt_ms = obs_scream.rtt_ms();
      sample.scream_loss_pct = obs_scream.loss_pct();

      sample.googcc_target_kbps = obs_googcc.target_bps() / 1000u;
      sample.googcc_enc_kbps = meter_googcc.CurrentKbps(now_us);
      sample.googcc_rtt_ms = obs_googcc.rtt_ms();
      sample.googcc_loss_pct = obs_googcc.loss_pct();

      sample.link_cap_kbps =
          (shaper_enabled && !cur_spec.unlimited) ? cur_spec.uplink_kbps : 0u;
      sample.profile_id = shaper_enabled ? active_profile : 0;
      sample.cursor_x = cur_x;
      sample.cursor_y = cur_y;

      history.PushSample(sample);
      const std::string wire = screen_demo::SerializeDualCcSample(sample);
      const int dc_sc = obs_scream.open_dc_id();
      if (dc_sc >= 0) {
        engine_scream->SendTextData(dc_sc, wire);
      }
      const int dc_gc = obs_googcc.open_dc_id();
      if (dc_gc >= 0) {
        engine_googcc->SendTextData(dc_gc, wire);
      }

#ifdef RTC_SCREEN_HAS_SDL2
      if (plot_active) {
        int pw = 920;
        int ph = 420;
        SDL_GetWindowSize(plot_win, &pw, &ph);
        SDL_Rect full_area{0, 0, pw, ph};
        screen_demo::DualCcChartRenderer::Render(
            plot_ren, full_area, history.Snapshot(), 0, true);
        SDL_RenderPresent(plot_ren);
      }
#endif
    }

    if (max_frames > 0 && pushed_scream_frames >= max_frames) {
      std::this_thread::sleep_for(std::chrono::milliseconds(150));
      break;
    }

    const auto now = std::chrono::steady_clock::now();
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(now - stat_start)
            .count();
    if (elapsed_ms >= 1000) {
      stat_start = now;
      std::cout << "[PushClient] SCReAM[目标=" << (obs_scream.target_bps() / 1000)
                << "k 实编=" << meter_scream.CurrentKbps(now_us)
                << "k RTT=" << obs_scream.rtt_ms() << "ms 丢包=" << std::fixed
                << std::setprecision(1) << obs_scream.loss_pct()
                << "%] | WebRTC-GoogCC[目标=" << (obs_googcc.target_bps() / 1000)
                << "k 实编=" << meter_googcc.CurrentKbps(now_us)
                << "k RTT=" << obs_googcc.rtt_ms()
                << "ms 丢包=" << obs_googcc.loss_pct() << "%] | 链路=["
                << (shaper_enabled ? cur_spec.label : "REAL-NIC") << "]\n";
    }

    if (now < next_tick) {
      std::this_thread::sleep_until(next_tick);
    } else {
      next_tick = now;
    }
  }

#ifdef RTC_SCREEN_HAS_SDL2
  if (plot_ren != nullptr) {
    SDL_DestroyRenderer(plot_ren);
  }
  if (plot_win != nullptr) {
    SDL_DestroyWindow(plot_win);
  }
  if (plot_active) {
    SDL_Quit();
  }
#endif

  udp_sig_scream.Stop();
  udp_sig_googcc.Stop();
  shaper_scream.Stop();
  shaper_googcc.Stop();
  if (!use_direct_udp) {
    engine_scream->LeaveRoom();
    engine_googcc->LeaveRoom();
  }
  std::cout << "[PushClient] 已退出，累计推送帧数: SCReAM="
            << pushed_scream_frames << " / WebRTC-GoogCC="
            << pushed_googcc_frames << "\n";
  return (max_frames > 0 && pushed_scream_frames < max_frames) ? 1 : 0;
}
