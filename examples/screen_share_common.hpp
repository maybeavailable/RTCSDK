#ifndef EXAMPLES_SCREEN_SHARE_COMMON_HPP_
#define EXAMPLES_SCREEN_SHARE_COMMON_HPP_

// 屏幕内容实时推拉流测试示例公共头文件：
//   1. UdpDirectP2pSignaler：零中间服务器的纯 UDP 点对点 SDP/ICE 自动配对器
//   2. LowLatencyAnnexBEncoder：基于 libavcodec(libx264/libx265) 的零延迟编码器
//      （支持动态响应 SCReAM / GoogCC 码率调整与强制 IDR 关键帧）
//   3. LowLatencyH26xDecoder：基于 libavcodec 的零缓冲低延迟解码器

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <functional>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <queue>
#include <random>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#ifdef RTC_SCREEN_HAS_SDL2
#include <SDL2/SDL.h>
#endif

extern "C" {
#include <libavcodec/avcodec.h>
#include <libavutil/imgutils.h>
#include <libavutil/opt.h>
#include <libswscale/swscale.h>
}

#include "rtc_video_engine.hpp"

namespace screen_demo {

inline uint64_t NowSteadyUs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

inline bool ParseHostPort(const std::string& input,
                          std::string* out_ip,
                          uint16_t* out_port) {
  const size_t colon = input.rfind(':');
  if (colon == std::string::npos || colon == 0 || colon + 1 >= input.size()) {
    return false;
  }
  *out_ip = input.substr(0, colon);
  const int p = std::atoi(input.substr(colon + 1).c_str());
  if (p <= 0 || p > 65535) {
    return false;
  }
  *out_port = static_cast<uint16_t>(p);
  return true;
}

// 链路信道特征配置（支持 0=真实无限制直通，以及 1~4 实时弱网/窄带/阶梯带宽演练档位）。
struct LinkProfileSpec {
  int profile_id = 0;
  bool unlimited = true;
  uint32_t uplink_kbps = 0;
  int64_t one_way_delay_ms = 0;
  int64_t jitter_ms = 0;
  double loss_pct = 0.0;
  const char* label = "0:REAL-LINK(UNLIMITED)";
};

inline LinkProfileSpec GetLinkProfileSpec(int profile_id,
                                          uint64_t mode_elapsed_ms) {
  LinkProfileSpec s{};
  s.profile_id = std::clamp(profile_id, 0, 4);
  switch (s.profile_id) {
    case 1:
      s.unlimited = false;
      s.uplink_kbps = 2500;
      s.one_way_delay_ms = 20;
      s.jitter_ms = 0;
      s.loss_pct = 0.0;
      s.label = "1:BOTTLENECK 2500K/20MS";
      break;
    case 2:
      s.unlimited = false;
      s.uplink_kbps = 1200;
      s.one_way_delay_ms = 35;
      s.jitter_ms = 15;
      s.loss_pct = 0.0;
      s.label = "2:NARROW 1200K+15MS-JIT";
      break;
    case 3:
      s.unlimited = false;
      s.uplink_kbps = 4000;
      s.one_way_delay_ms = 20;
      s.jitter_ms = 3;
      s.loss_pct = 3.0;
      s.label = "3:WIRELESS 4000K+3%LOSS";
      break;
    case 4: {
      s.unlimited = false;
      const uint64_t stage = (mode_elapsed_ms / 7000ULL) % 5ULL;
      if (stage == 0) {
        s.uplink_kbps = 5500;
        s.one_way_delay_ms = 15;
        s.label = "4:AUTO-WAVE(5500K)";
      } else if (stage == 1) {
        s.uplink_kbps = 2200;
        s.one_way_delay_ms = 25;
        s.label = "4:AUTO-WAVE(2200K-DROP)";
      } else if (stage == 2) {
        s.uplink_kbps = 1100;
        s.one_way_delay_ms = 35;
        s.jitter_ms = 10;
        s.label = "4:AUTO-WAVE(1100K-FADE)";
      } else if (stage == 3) {
        s.uplink_kbps = 3800;
        s.one_way_delay_ms = 20;
        s.loss_pct = 2.5;
        s.label = "4:AUTO-WAVE(3800K+LOSS)";
      } else {
        s.uplink_kbps = 7500;
        s.one_way_delay_ms = 12;
        s.label = "4:AUTO-WAVE(7500K-RECOV)";
      }
      break;
    }
    case 0:
    default:
      s.unlimited = true;
      s.uplink_kbps = 0;
      s.one_way_delay_ms = 0;
      s.jitter_ms = 0;
      s.loss_pct = 0.0;
      s.label = "0:REAL-LINK(UNLIMITED)";
      break;
  }
  return s;
}

// 解析 SDP 中的首个 IPv4 host 候选端口，并将候选重写为指向本地瓶颈整形端口 127.0.0.1:proxy_port。
inline std::string RewriteSdpCandidatesToLocalPort(const std::string& sdp,
                                                   uint16_t proxy_port,
                                                   uint16_t* out_real_port) {
  std::istringstream iss(sdp);
  std::ostringstream oss;
  std::string line;
  bool rewrote_one = false;

  while (std::getline(iss, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.rfind("a=candidate:", 0) == 0) {
      std::istringstream ls(line);
      std::string tok_cand, comp, proto, prio, ip, typ_kw, typ_val;
      uint16_t port = 0;
      if ((ls >> tok_cand >> comp >> proto >> prio >> ip >> port >> typ_kw >>
           typ_val) &&
          ip == "127.0.0.1") {
        if (!rewrote_one) {
          if (out_real_port != nullptr) {
            *out_real_port = port;
          }
          oss << "a=candidate:1 1 UDP 2130706431 127.0.0.1 " << proxy_port
              << " typ host\r\n";
          rewrote_one = true;
        }
      }
      continue;
    }
    oss << line << "\r\n";
  }
  return rewrote_one ? oss.str() : sdp;
}

// 纯 POSIX 双端口本地 UDP 瓶颈链路仿真器：
//   - 默认 Profile 0 为零排队零时延直通（完整保留物理网卡真实特性）
//   - 切换至 Profile 1~4 时为单条流独立提供精确物理带宽串行化、路由器队列尾丢包、时延抖动与随机丢包
class LocalUdpBottleneckShaper {
 public:
  LocalUdpBottleneckShaper() = default;
  ~LocalUdpBottleneckShaper() { Stop(); }

  LocalUdpBottleneckShaper(const LocalUdpBottleneckShaper&) = delete;
  LocalUdpBottleneckShaper& operator=(const LocalUdpBottleneckShaper&) = delete;

  bool Start() {
    sock_a_ = BindLocalLoopback(&port_a_);
    sock_b_ = BindLocalLoopback(&port_b_);
    if (sock_a_ < 0 || sock_b_ < 0) {
      Stop();
      return false;
    }
    running_.store(true, std::memory_order_release);
    worker_ = std::thread([this]() { RunLoop(); });
    return true;
  }

  void Stop() {
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
      if (sock_a_ >= 0) {
        ::close(sock_a_);
        sock_a_ = -1;
      }
      if (sock_b_ >= 0) {
        ::close(sock_b_);
        sock_b_ = -1;
      }
      return;
    }
    if (worker_.joinable()) {
      worker_.join();
    }
    if (sock_a_ >= 0) {
      ::close(sock_a_);
      sock_a_ = -1;
    }
    if (sock_b_ >= 0) {
      ::close(sock_b_);
      sock_b_ = -1;
    }
  }

  void SetEndpointA(uint16_t port) {
    std::lock_guard<std::mutex> lock(mu_);
    std::memset(&ep_a_, 0, sizeof(ep_a_));
    ep_a_.sin_family = AF_INET;
    ep_a_.sin_port = htons(port);
    ::inet_pton(AF_INET, "127.0.0.1", &ep_a_.sin_addr);
    has_ep_a_ = (port > 0);
  }

  void SetEndpointB(uint16_t port) {
    std::lock_guard<std::mutex> lock(mu_);
    std::memset(&ep_b_, 0, sizeof(ep_b_));
    ep_b_.sin_family = AF_INET;
    ep_b_.sin_port = htons(port);
    ::inet_pton(AF_INET, "127.0.0.1", &ep_b_.sin_addr);
    has_ep_b_ = (port > 0);
  }

  void ApplySpec(const LinkProfileSpec& spec) {
    std::lock_guard<std::mutex> lock(mu_);
    spec_ = spec;
  }

  uint16_t port_a() const { return port_a_; }
  uint16_t port_b() const { return port_b_; }

 private:
  struct ScheduledPkt {
    uint64_t release_us = 0;
    uint64_t seq = 0;
    bool a_to_b = true;
    std::vector<uint8_t> data;
    bool operator>(const ScheduledPkt& o) const {
      if (release_us != o.release_us) {
        return release_us > o.release_us;
      }
      return seq > o.seq;
    }
  };

  static int BindLocalLoopback(uint16_t* out_port) {
    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
      return -1;
    }
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
      ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    int buf_sz = 2 * 1024 * 1024;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = 0;
    ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) !=
        0) {
      ::close(fd);
      return -1;
    }
    sockaddr_in bound{};
    socklen_t blen = sizeof(bound);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
      *out_port = ntohs(bound.sin_port);
    }
    return fd;
  }

  uint64_t NextRand() {
    prng_ ^= prng_ >> 12;
    prng_ ^= prng_ << 25;
    prng_ ^= prng_ >> 27;
    return prng_ * 2685821657736338717ULL;
  }

  void EnqueueOrForward(bool a_to_b, const uint8_t* data, size_t len) {
    sockaddr_in fast_dst{};
    bool do_fast_send = false;
    {
      std::lock_guard<std::mutex> lock(mu_);
      if (spec_.unlimited && pq_.empty()) {
        if (a_to_b && has_ep_b_) {
          fast_dst = ep_b_;
          do_fast_send = true;
        } else if (!a_to_b && has_ep_a_) {
          fast_dst = ep_a_;
          do_fast_send = true;
        }
      } else {
        const uint64_t now_us = NowSteadyUs();
        if (spec_.unlimited) {
          ScheduledPkt item;
          item.release_us = now_us;
          item.seq = ++seq_;
          item.a_to_b = a_to_b;
          item.data.assign(data, data + len);
          pq_.push(std::move(item));
        } else if (a_to_b) {
          if (spec_.loss_pct > 0.0) {
            const double r =
                static_cast<double>(NextRand() % 10000ULL) / 100.0;
            if (r < spec_.loss_pct) {
              return;
            }
          }
          const uint64_t bps =
              std::max<uint64_t>(100'000ULL, spec_.uplink_kbps * 1000ULL);
          const uint64_t ser_us =
              std::max<uint64_t>(1ULL, (len * 8'000'000ULL) / bps);
          const uint64_t queue_wait_us =
              (uplink_virt_dep_us_ > now_us) ? (uplink_virt_dep_us_ - now_us) : 0;
          // 120ms 有限路由器缓冲尾丢包（驱动丢包/延迟混合拥塞响应）
          if (queue_wait_us > 120'000ULL) {
            return;
          }
          const uint64_t start_tx = std::max(now_us, uplink_virt_dep_us_);
          const uint64_t finish_tx = start_tx + ser_us;
          uplink_virt_dep_us_ = finish_tx;

          uint64_t jit_us = 0;
          if (spec_.jitter_ms > 0) {
            jit_us = NextRand() %
                     static_cast<uint64_t>(spec_.jitter_ms * 1000 + 1);
          }
          uint64_t rel = finish_tx +
                         static_cast<uint64_t>(spec_.one_way_delay_ms * 1000) +
                         jit_us;
          rel = std::max(rel, last_uplink_rel_us_);
          last_uplink_rel_us_ = rel;

          ScheduledPkt item;
          item.release_us = rel;
          item.seq = ++seq_;
          item.a_to_b = true;
          item.data.assign(data, data + len);
          pq_.push(std::move(item));
        } else {
          // 反向 RTCP/TWCC 反馈通道（对称传播时延，充足回传带宽）
          const uint64_t rel =
              now_us + static_cast<uint64_t>(spec_.one_way_delay_ms * 1000);
          ScheduledPkt item;
          item.release_us = rel;
          item.seq = ++seq_;
          item.a_to_b = false;
          item.data.assign(data, data + len);
          pq_.push(std::move(item));
        }
      }
    }

    if (do_fast_send) {
      const int out_fd = a_to_b ? sock_b_ : sock_a_;
      ::sendto(out_fd, data, len, 0,
               reinterpret_cast<const sockaddr*>(&fast_dst), sizeof(fast_dst));
    }
  }

  void DrainDuePackets() {
    while (true) {
      ScheduledPkt pkt;
      sockaddr_in dst{};
      bool valid_dst = false;
      {
        std::lock_guard<std::mutex> lock(mu_);
        if (pq_.empty()) {
          break;
        }
        const uint64_t now_us = NowSteadyUs();
        if (!spec_.unlimited && pq_.top().release_us > now_us) {
          break;
        }
        pkt = std::move(const_cast<ScheduledPkt&>(pq_.top()));
        pq_.pop();
        if (pkt.a_to_b && has_ep_b_) {
          dst = ep_b_;
          valid_dst = true;
        } else if (!pkt.a_to_b && has_ep_a_) {
          dst = ep_a_;
          valid_dst = true;
        }
      }
      if (valid_dst) {
        const int out_fd = pkt.a_to_b ? sock_b_ : sock_a_;
        ::sendto(out_fd, pkt.data.data(), pkt.data.size(), 0,
                 reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
      }
    }
  }

  void RunLoop() {
    std::array<uint8_t, 2048> rx_buf{};
    while (running_.load(std::memory_order_acquire)) {
      int timeout_ms = 2;
      {
        std::lock_guard<std::mutex> lock(mu_);
        if (!pq_.empty()) {
          const uint64_t now_us = NowSteadyUs();
          if (spec_.unlimited || pq_.top().release_us <= now_us) {
            timeout_ms = 0;
          } else {
            const uint64_t diff_us = pq_.top().release_us - now_us;
            timeout_ms = static_cast<int>(
                std::min<uint64_t>(2ULL, diff_us / 1000ULL));
          }
        }
      }

      pollfd pfds[2]{};
      pfds[0].fd = sock_a_;
      pfds[0].events = POLLIN;
      pfds[1].fd = sock_b_;
      pfds[1].events = POLLIN;
      ::poll(pfds, 2, timeout_ms);

      if ((pfds[0].revents & POLLIN) != 0) {
        while (true) {
          sockaddr_in src{};
          socklen_t slen = sizeof(src);
          const ssize_t n = ::recvfrom(
              sock_a_, rx_buf.data(), rx_buf.size(), 0,
              reinterpret_cast<sockaddr*>(&src), &slen);
          if (n <= 0) {
            break;
          }
          {
            std::lock_guard<std::mutex> lock(mu_);
            if (!has_ep_a_) {
              ep_a_ = src;
              has_ep_a_ = true;
            }
          }
          EnqueueOrForward(true, rx_buf.data(), static_cast<size_t>(n));
        }
      }

      if ((pfds[1].revents & POLLIN) != 0) {
        while (true) {
          sockaddr_in src{};
          socklen_t slen = sizeof(src);
          const ssize_t n = ::recvfrom(
              sock_b_, rx_buf.data(), rx_buf.size(), 0,
              reinterpret_cast<sockaddr*>(&src), &slen);
          if (n <= 0) {
            break;
          }
          {
            std::lock_guard<std::mutex> lock(mu_);
            if (!has_ep_b_) {
              ep_b_ = src;
              has_ep_b_ = true;
            }
          }
          EnqueueOrForward(false, rx_buf.data(), static_cast<size_t>(n));
        }
      }

      DrainDuePackets();
    }
  }

  int sock_a_ = -1;
  int sock_b_ = -1;
  uint16_t port_a_ = 0;
  uint16_t port_b_ = 0;
  std::atomic<bool> running_{false};
  std::thread worker_;

  std::mutex mu_;
  sockaddr_in ep_a_{};
  sockaddr_in ep_b_{};
  bool has_ep_a_ = false;
  bool has_ep_b_ = false;
  LinkProfileSpec spec_{};
  uint64_t uplink_virt_dep_us_ = 0;
  uint64_t last_uplink_rel_us_ = 0;
  uint64_t seq_ = 0;
  uint64_t prng_ = 0x9E3779B97F4A7C15ULL;
  std::priority_queue<ScheduledPkt,
                      std::vector<ScheduledPkt>,
                      std::greater<ScheduledPkt>>
      pq_;
};

// 零中间服务器的纯 UDP 点对点 SDP / Trickle-ICE 自动配对辅助类：
// 拉流端监听本地 UDP 端口（如 0.0.0.0:9090），推流端向该端口周期重发本地 Offer，
// 完成一次 Offer/Answer 与候选交换后，媒体流直接走 RTCSDK 原生 P2P UDP 通道。
class UdpDirectP2pSignaler {
 public:
  UdpDirectP2pSignaler() = default;
  ~UdpDirectP2pSignaler() { Stop(); }

  UdpDirectP2pSignaler(const UdpDirectP2pSignaler&) = delete;
  UdpDirectP2pSignaler& operator=(const UdpDirectP2pSignaler&) = delete;

  bool StartAsInitiator(rtc::RtcVideoEngine* engine,
                        const std::string& peer_ip,
                        uint16_t peer_port,
                        LocalUdpBottleneckShaper* shaper = nullptr) {
    engine_ = engine;
    is_initiator_ = true;
    shaper_ = shaper;

    sock_fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (sock_fd_ < 0) {
      return false;
    }
    SetNonBlocking(sock_fd_);

    std::memset(&peer_addr_, 0, sizeof(peer_addr_));
    peer_addr_.sin_family = AF_INET;
    peer_addr_.sin_port = htons(peer_port);
    if (::inet_pton(AF_INET, peer_ip.c_str(), &peer_addr_.sin_addr) != 1) {
      ::close(sock_fd_);
      sock_fd_ = -1;
      return false;
    }
    has_peer_addr_ = true;

    std::random_device rd;
    session_token_ = std::to_string((static_cast<uint64_t>(rd()) << 32) | rd());

    std::string raw_offer;
    if (engine_->CreateLocalOffer(&raw_offer) != RTC_OK || raw_offer.empty()) {
      ::close(sock_fd_);
      sock_fd_ = -1;
      return false;
    }
    if (shaper_ != nullptr) {
      uint16_t pub_real_port = 0;
      local_offer_sdp_ = RewriteSdpCandidatesToLocalPort(
          raw_offer, shaper_->port_b(), &pub_real_port);
      if (pub_real_port > 0) {
        shaper_->SetEndpointA(pub_real_port);
      } else {
        shaper_ = nullptr;
        local_offer_sdp_ = std::move(raw_offer);
      }
    } else {
      local_offer_sdp_ = std::move(raw_offer);
    }

    running_.store(true, std::memory_order_release);
    worker_ = std::thread([this]() { RunLoop(); });
    return true;
  }

  bool StartAsResponder(
      rtc::RtcVideoEngine* engine,
      const std::string& bind_ip,
      uint16_t listen_port,
      std::function<rtc::RtcVideoEngine*()> on_new_peer_session = nullptr) {
    engine_ = engine;
    is_initiator_ = false;
    on_new_peer_session_ = std::move(on_new_peer_session);

    sock_fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (sock_fd_ < 0) {
      return false;
    }
    int reuse = 1;
    ::setsockopt(sock_fd_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    SetNonBlocking(sock_fd_);

    sockaddr_in local_addr{};
    local_addr.sin_family = AF_INET;
    local_addr.sin_port = htons(listen_port);
    if (::inet_pton(AF_INET, bind_ip.c_str(), &local_addr.sin_addr) != 1 ||
        ::bind(sock_fd_, reinterpret_cast<const sockaddr*>(&local_addr),
               sizeof(local_addr)) != 0) {
      ::close(sock_fd_);
      sock_fd_ = -1;
      return false;
    }

    sockaddr_in bound{};
    socklen_t blen = sizeof(bound);
    if (::getsockname(sock_fd_, reinterpret_cast<sockaddr*>(&bound), &blen) ==
        0) {
      bound_port_ = ntohs(bound.sin_port);
    } else {
      bound_port_ = listen_port;
    }

    running_.store(true, std::memory_order_release);
    worker_ = std::thread([this]() { RunLoop(); });
    return true;
  }

  void Stop() {
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
      return;
    }
    if (worker_.joinable()) {
      worker_.join();
    }
    if (sock_fd_ >= 0) {
      ::close(sock_fd_);
      sock_fd_ = -1;
    }
  }

  void NotifyConnected() {
    paired_.store(true, std::memory_order_release);
  }

  void OnLocalCandidate(const std::string& cand) {
    if (cand.empty() || shaper_ != nullptr) {
      return;
    }
    std::lock_guard<std::mutex> lock(mu_);
    local_candidates_.push_back(cand);
    if (has_peer_addr_ && sock_fd_ >= 0) {
      SendPacketLocked("CAND\n" + session_token_ + "\n" + cand);
    }
  }

  uint16_t bound_port() const { return bound_port_; }

 private:
  static void SetNonBlocking(int fd) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
      ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
  }

  void SendPacketLocked(const std::string& msg) {
    if (sock_fd_ < 0 || !has_peer_addr_) {
      return;
    }
    ::sendto(sock_fd_, msg.data(), msg.size(), 0,
             reinterpret_cast<const sockaddr*>(&peer_addr_),
             sizeof(peer_addr_));
  }

  void RunLoop() {
    std::vector<char> rx_buf(65536);
    uint64_t last_offer_tx_us = 0;

    while (running_.load(std::memory_order_acquire)) {
      sockaddr_in src{};
      socklen_t slen = sizeof(src);
      const ssize_t n = ::recvfrom(sock_fd_, rx_buf.data(), rx_buf.size(), 0,
                                   reinterpret_cast<sockaddr*>(&src), &slen);
      if (n > 0) {
        HandlePacket(std::string_view(rx_buf.data(), static_cast<size_t>(n)),
                     src);
      }

      const uint64_t now_us = NowSteadyUs();
      if (is_initiator_ && !answer_applied_.load(std::memory_order_acquire) &&
          !paired_.load(std::memory_order_acquire) &&
          (last_offer_tx_us == 0 || now_us - last_offer_tx_us >= 250'000)) {
        last_offer_tx_us = now_us;
        std::lock_guard<std::mutex> lock(mu_);
        SendPacketLocked("OFFER\n" + session_token_ + "\n" + local_offer_sdp_);
      }

      std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
  }

  void HandlePacket(std::string_view pkt, const sockaddr_in& src) {
    const size_t nl1 = pkt.find('\n');
    if (nl1 == std::string_view::npos) {
      return;
    }
    const size_t nl2 = pkt.find('\n', nl1 + 1);
    if (nl2 == std::string_view::npos) {
      return;
    }
    const std::string_view kind = pkt.substr(0, nl1);
    const std::string token(pkt.substr(nl1 + 1, nl2 - nl1 - 1));
    const std::string payload(pkt.substr(nl2 + 1));

    if (!is_initiator_ && kind == "OFFER") {
      bool is_new_session = false;
      bool had_prev_session = false;
      rtc::RtcVideoEngine* target_engine = nullptr;
      {
        std::lock_guard<std::mutex> lock(mu_);
        peer_addr_ = src;
        has_peer_addr_ = true;
        if (token != session_token_) {
          had_prev_session = !session_token_.empty();
          session_token_ = token;
          paired_.store(false, std::memory_order_release);
          local_answer_sdp_.clear();
          if (had_prev_session) {
            local_candidates_.clear();
          }
          is_new_session = true;
        }
        target_engine = engine_;
      }

      if (is_new_session) {
        if (had_prev_session && on_new_peer_session_) {
          // 推流端重启发起全新会话时，重建拉流端引擎以刷新 DTLS 证书指纹与解码上下文。
          target_engine = on_new_peer_session_();
          std::lock_guard<std::mutex> lock(mu_);
          engine_ = target_engine;
        }
        if (target_engine == nullptr) {
          return;
        }
        std::string generated_answer;
        if (target_engine->SetRemoteDescription("offer", payload,
                                                &generated_answer) != RTC_OK) {
          return;
        }
        std::lock_guard<std::mutex> lock(mu_);
        if (token == session_token_) {
          local_answer_sdp_ = std::move(generated_answer);
        }
      }

      {
        std::lock_guard<std::mutex> lock(mu_);
        if (token == session_token_ && !local_answer_sdp_.empty()) {
          SendPacketLocked("ANSWER\n" + session_token_ + "\n" +
                           local_answer_sdp_);
          for (const auto& c : local_candidates_) {
            SendPacketLocked("CAND\n" + session_token_ + "\n" + c);
          }
        }
      }
    } else if (is_initiator_ && kind == "ANSWER") {
      std::vector<std::string> cands_to_flush;
      bool should_apply = false;
      {
        std::lock_guard<std::mutex> lock(mu_);
        if (token == session_token_ &&
            !answer_applied_.load(std::memory_order_relaxed)) {
          answer_applied_.store(true, std::memory_order_release);
          should_apply = true;
          cands_to_flush = local_candidates_;
        }
      }
      if (should_apply) {
        std::string sdp_to_apply = payload;
        if (shaper_ != nullptr) {
          uint16_t sub_real_port = 0;
          sdp_to_apply = RewriteSdpCandidatesToLocalPort(
              payload, shaper_->port_a(), &sub_real_port);
          if (sub_real_port > 0) {
            shaper_->SetEndpointB(sub_real_port);
          }
        }
        engine_->SetRemoteDescription("answer", sdp_to_apply, nullptr);
        if (shaper_ == nullptr) {
          std::lock_guard<std::mutex> lock(mu_);
          for (const auto& c : cands_to_flush) {
            SendPacketLocked("CAND\n" + session_token_ + "\n" + c);
          }
        }
      }
    } else if (kind == "CAND") {
      if (shaper_ != nullptr) {
        return;
      }
      bool valid_tok = false;
      rtc::RtcVideoEngine* target_engine = nullptr;
      {
        std::lock_guard<std::mutex> lock(mu_);
        valid_tok = (!session_token_.empty() && token == session_token_);
        target_engine = engine_;
      }
      if (valid_tok && target_engine != nullptr) {
        target_engine->AddRemoteIceCandidate(payload);
      }
    }
  }

  rtc::RtcVideoEngine* engine_ = nullptr;
  LocalUdpBottleneckShaper* shaper_ = nullptr;
  std::function<rtc::RtcVideoEngine*()> on_new_peer_session_;
  bool is_initiator_ = false;
  int sock_fd_ = -1;
  uint16_t bound_port_ = 0;

  std::mutex mu_;
  sockaddr_in peer_addr_{};
  bool has_peer_addr_ = false;
  std::string session_token_;
  std::string local_offer_sdp_;
  std::string local_answer_sdp_;
  std::vector<std::string> local_candidates_;

  std::atomic<bool> running_{false};
  std::atomic<bool> answer_applied_{false};
  std::atomic<bool> paired_{false};
  std::thread worker_;
};

// 超低延迟 H.264 / H.265 Annex-B 编码器封装（BGRx 桌面像素输入 -> Annex-B NALU 输出）。
class LowLatencyAnnexBEncoder {
 public:
  LowLatencyAnnexBEncoder() = default;
  ~LowLatencyAnnexBEncoder() { Close(); }

  LowLatencyAnnexBEncoder(const LowLatencyAnnexBEncoder&) = delete;
  LowLatencyAnnexBEncoder& operator=(const LowLatencyAnnexBEncoder&) = delete;

  bool Init(int width,
            int height,
            int fps,
            uint32_t initial_bitrate_bps,
            rtc_video_codec_e codec_type) {
    Close();
    width_ = (width / 2) * 2;
    height_ = (height / 2) * 2;
    fps_ = std::max(1, fps);
    codec_type_ = codec_type;
    current_bitrate_bps_ = std::max<uint32_t>(150'000, initial_bitrate_bps);

    const AVCodec* codec = nullptr;
    if (codec_type == RTC_CODEC_H265) {
      codec = avcodec_find_encoder_by_name("libx265");
      if (codec == nullptr) {
        codec = avcodec_find_encoder(AV_CODEC_ID_HEVC);
      }
    } else {
      codec = avcodec_find_encoder_by_name("libx264");
      if (codec == nullptr) {
        codec = avcodec_find_encoder(AV_CODEC_ID_H264);
      }
    }
    if (codec == nullptr) {
      std::cerr << "[Encoder] 未找到可用的 H.264/H.265 编码器\n";
      return false;
    }

    ctx_ = avcodec_alloc_context3(codec);
    if (ctx_ == nullptr) {
      return false;
    }
    ctx_->width = width_;
    ctx_->height = height_;
    ctx_->time_base = AVRational{1, fps_};
    ctx_->framerate = AVRational{fps_, 1};
    ctx_->pix_fmt = AV_PIX_FMT_YUV420P;
    ctx_->bit_rate = current_bitrate_bps_;
    ctx_->rc_max_rate = current_bitrate_bps_;
    ctx_->rc_buffer_size = static_cast<int>(current_bitrate_bps_ / 2);
    ctx_->gop_size = fps_ * 2;
    ctx_->max_b_frames = 0;  // 严禁 B 帧，保证 IPPP 零重排延迟
    ctx_->thread_count = 2;

    // 关键：不设置 AV_CODEC_FLAG_GLOBAL_HEADER，确保每个 IDR 关键帧自带 Annex-B SPS/PPS/VPS。
    av_opt_set(ctx_->priv_data, "preset", "ultrafast", 0);
    av_opt_set(ctx_->priv_data, "tune", "zerolatency", 0);
    if (codec_type == RTC_CODEC_H264) {
      av_opt_set(ctx_->priv_data, "profile", "baseline", 0);
      av_opt_set(ctx_->priv_data, "repeat-headers", "1", 0);
    } else {
      av_opt_set(ctx_->priv_data, "x265-params",
                 "bframes=0:repeat-headers=1:rc-lookahead=0", 0);
    }

    if (avcodec_open2(ctx_, codec, nullptr) < 0) {
      std::cerr << "[Encoder] 打开编码器失败\n";
      Close();
      return false;
    }

    yuv_frame_ = av_frame_alloc();
    pkt_ = av_packet_alloc();
    if (yuv_frame_ == nullptr || pkt_ == nullptr) {
      Close();
      return false;
    }
    yuv_frame_->format = AV_PIX_FMT_YUV420P;
    yuv_frame_->width = width_;
    yuv_frame_->height = height_;
    if (av_frame_get_buffer(yuv_frame_, 32) < 0) {
      Close();
      return false;
    }

    sws_ = sws_getContext(width_, height_, AV_PIX_FMT_BGR0, width_, height_,
                          AV_PIX_FMT_YUV420P, SWS_FAST_BILINEAR, nullptr,
                          nullptr, nullptr);
    if (sws_ == nullptr) {
      Close();
      return false;
    }
    return true;
  }

  void UpdateTargetBitrate(uint32_t target_bps) {
    pending_bitrate_bps_.store(std::clamp<uint32_t>(target_bps, 150'000, 25'000'000),
                               std::memory_order_release);
  }

  void ForceNextIdr() {
    force_idr_.store(true, std::memory_order_release);
  }

  bool EncodeBgrxFrame(const uint8_t* bgrx_data,
                       int bgrx_stride,
                       std::vector<uint8_t>* out_annexb,
                       bool* out_is_keyframe) {
    if (ctx_ == nullptr || yuv_frame_ == nullptr || sws_ == nullptr) {
      return false;
    }

    const uint32_t target_bps =
        pending_bitrate_bps_.load(std::memory_order_acquire);
    if (target_bps > 0) {
      const int64_t diff = std::abs(static_cast<int64_t>(target_bps) -
                                    static_cast<int64_t>(current_bitrate_bps_));
      // 遵循爱立信 RFC 8298 SCReAM 第 4.2 节媒体速率控制环：3% 以上码率变化立即同步至编码器 VBV，
      // 并采用 250ms 紧凑码率控制缓冲防止单帧突发冲破 SCReAM 拥塞窗口 cwnd。
      if (codec_type_ == RTC_CODEC_H264 &&
          diff > static_cast<int64_t>(current_bitrate_bps_ * 3 / 100)) {
        current_bitrate_bps_ = target_bps;
        ctx_->bit_rate = current_bitrate_bps_;
        ctx_->rc_max_rate = current_bitrate_bps_;
        ctx_->rc_buffer_size = static_cast<int>(current_bitrate_bps_ / 4);
      } else if (codec_type_ == RTC_CODEC_H265 &&
                 diff > static_cast<int64_t>(current_bitrate_bps_ / 4)) {
        // libx265 不支持在不重建上下文的情况下热改 ABR 目标码率，大幅跳变时快速重配编码器。
        const int saved_w = width_;
        const int saved_h = height_;
        const int saved_fps = fps_;
        const rtc_video_codec_e saved_codec = codec_type_;
        if (!Init(saved_w, saved_h, saved_fps, target_bps, saved_codec)) {
          return false;
        }
      }
    }

    if (av_frame_make_writable(yuv_frame_) < 0) {
      return false;
    }
    const uint8_t* src_slices[1] = {bgrx_data};
    const int src_strides[1] = {bgrx_stride};
    sws_scale(sws_, src_slices, src_strides, 0, height_, yuv_frame_->data,
              yuv_frame_->linesize);

    yuv_frame_->pts = next_pts_++;
    if (force_idr_.exchange(false, std::memory_order_acq_rel)) {
      yuv_frame_->pict_type = AV_PICTURE_TYPE_I;
      yuv_frame_->key_frame = 1;
    } else {
      yuv_frame_->pict_type = AV_PICTURE_TYPE_NONE;
      yuv_frame_->key_frame = 0;
    }

    if (avcodec_send_frame(ctx_, yuv_frame_) < 0) {
      return false;
    }

    out_annexb->clear();
    *out_is_keyframe = false;
    while (true) {
      const int rc = avcodec_receive_packet(ctx_, pkt_);
      if (rc == AVERROR(EAGAIN) || rc == AVERROR_EOF) {
        break;
      }
      if (rc < 0) {
        return false;
      }
      if ((pkt_->flags & AV_PKT_FLAG_KEY) != 0) {
        *out_is_keyframe = true;
      }
      out_annexb->insert(out_annexb->end(), pkt_->data,
                         pkt_->data + pkt_->size);
      av_packet_unref(pkt_);
    }
    return !out_annexb->empty();
  }

  void Close() {
    if (sws_ != nullptr) {
      sws_freeContext(sws_);
      sws_ = nullptr;
    }
    if (pkt_ != nullptr) {
      av_packet_free(&pkt_);
    }
    if (yuv_frame_ != nullptr) {
      av_frame_free(&yuv_frame_);
    }
    if (ctx_ != nullptr) {
      avcodec_free_context(&ctx_);
    }
  }

  int width() const { return width_; }
  int height() const { return height_; }

 private:
  int width_ = 0;
  int height_ = 0;
  int fps_ = 30;
  rtc_video_codec_e codec_type_ = RTC_CODEC_H264;
  uint32_t current_bitrate_bps_ = 2'500'000;
  std::atomic<uint32_t> pending_bitrate_bps_{0};
  std::atomic<bool> force_idr_{true};
  int64_t next_pts_ = 0;

  AVCodecContext* ctx_ = nullptr;
  AVFrame* yuv_frame_ = nullptr;
  AVPacket* pkt_ = nullptr;
  SwsContext* sws_ = nullptr;
};

// 零延迟 H.264 / H.265 解码器封装（Annex-B 输入 -> YUV420P AVFrame 立即输出）。
class LowLatencyH26xDecoder {
 public:
  LowLatencyH26xDecoder() = default;
  ~LowLatencyH26xDecoder() { Close(); }

  LowLatencyH26xDecoder(const LowLatencyH26xDecoder&) = delete;
  LowLatencyH26xDecoder& operator=(const LowLatencyH26xDecoder&) = delete;

  bool Init(rtc_video_codec_e codec_type) {
    Close();
    const AVCodecID cid =
        (codec_type == RTC_CODEC_H265) ? AV_CODEC_ID_HEVC : AV_CODEC_ID_H264;
    const AVCodec* codec = avcodec_find_decoder(cid);
    if (codec == nullptr) {
      return false;
    }
    ctx_ = avcodec_alloc_context3(codec);
    if (ctx_ == nullptr) {
      return false;
    }
    ctx_->flags |= AV_CODEC_FLAG_LOW_DELAY;
    ctx_->thread_count = 1;  // 单线程立即出帧，避免多线程帧级流水线积压 2~4 帧延迟
    if (avcodec_open2(ctx_, codec, nullptr) < 0) {
      Close();
      return false;
    }
    frame_ = av_frame_alloc();
    pkt_ = av_packet_alloc();
    if (frame_ == nullptr || pkt_ == nullptr) {
      Close();
      return false;
    }
    initialized_ = true;
    codec_type_ = codec_type;
    return true;
  }

  bool DecodeAnnexB(const uint8_t* data,
                    size_t size,
                    const std::function<void(const AVFrame*)>& on_yuv_frame) {
    if (!initialized_ || data == nullptr || size == 0) {
      return false;
    }
    pkt_->data = const_cast<uint8_t*>(data);
    pkt_->size = static_cast<int>(size);
    if (avcodec_send_packet(ctx_, pkt_) < 0) {
      return false;
    }
    bool decoded_any = false;
    while (true) {
      const int rc = avcodec_receive_frame(ctx_, frame_);
      if (rc == AVERROR(EAGAIN) || rc == AVERROR_EOF) {
        break;
      }
      if (rc < 0) {
        return false;
      }
      decoded_any = true;
      if (on_yuv_frame) {
        on_yuv_frame(frame_);
      }
      av_frame_unref(frame_);
    }
    return decoded_any;
  }

  void Close() {
    initialized_ = false;
    if (pkt_ != nullptr) {
      av_packet_free(&pkt_);
    }
    if (frame_ != nullptr) {
      av_frame_free(&frame_);
    }
    if (ctx_ != nullptr) {
      avcodec_free_context(&ctx_);
    }
  }

  bool is_initialized() const { return initialized_; }
  rtc_video_codec_e codec_type() const { return codec_type_; }

 private:
  bool initialized_ = false;
  rtc_video_codec_e codec_type_ = RTC_CODEC_H264;
  AVCodecContext* ctx_ = nullptr;
  AVFrame* frame_ = nullptr;
  AVPacket* pkt_ = nullptr;
};

// 500ms 滑动窗口实时编码输出码率计（消除单帧边界量化跳变，提供平滑准确的实际编码码率曲线）。
class SlidingBitrateMeter {
 public:
  explicit SlidingBitrateMeter(uint64_t window_us = 500'000ULL)
      : window_us_(window_us) {}

  void RecordBytes(uint64_t now_us, size_t bytes) {
    std::lock_guard<std::mutex> lock(mu_);
    PruneLocked(now_us);
    events_.emplace_back(now_us, bytes);
    sum_bytes_ += bytes;
  }

  uint32_t CurrentKbps(uint64_t now_us) {
    std::lock_guard<std::mutex> lock(mu_);
    PruneLocked(now_us);
    if (events_.empty() || window_us_ == 0) {
      return 0;
    }
    return static_cast<uint32_t>((sum_bytes_ * 8'000ULL) / window_us_);
  }

 private:
  void PruneLocked(uint64_t now_us) {
    while (!events_.empty() && now_us > events_.front().first &&
           (now_us - events_.front().first) > window_us_) {
      sum_bytes_ -= events_.front().second;
      events_.pop_front();
    }
  }

  uint64_t window_us_ = 500'000ULL;
  std::mutex mu_;
  std::deque<std::pair<uint64_t, size_t>> events_;
  uint64_t sum_bytes_ = 0;
};

// 同步对比单点采样结构：记录同一时刻爱立信 SCReAM 与 WebRTC GoogCC 的目标码率、实际编码码率、RTT 与丢包率。
struct DualCcTelemetrySample {
  uint64_t seq = 0;
  uint32_t scream_target_kbps = 0;
  uint32_t scream_enc_kbps = 0;
  int64_t scream_rtt_ms = 0;
  float scream_loss_pct = 0.0f;

  uint32_t googcc_target_kbps = 0;
  uint32_t googcc_enc_kbps = 0;
  int64_t googcc_rtt_ms = 0;
  float googcc_loss_pct = 0.0f;

  uint32_t link_cap_kbps = 0;  // 0 表示无人工限速的真实网卡直通
  int profile_id = 0;
  int cursor_x = -1;
  int cursor_y = -1;
};

inline std::string SerializeDualCcSample(const DualCcTelemetrySample& s) {
  std::ostringstream oss;
  oss << "bwe|" << s.seq << "|" << s.scream_target_kbps << "|"
      << s.scream_enc_kbps << "|" << s.scream_rtt_ms << "|" << std::fixed
      << std::setprecision(1) << s.scream_loss_pct << "|"
      << s.googcc_target_kbps << "|" << s.googcc_enc_kbps << "|"
      << s.googcc_rtt_ms << "|" << s.googcc_loss_pct << "|" << s.link_cap_kbps
      << "|" << s.profile_id << "|" << s.cursor_x << "," << s.cursor_y;
  return oss.str();
}

inline bool ParseDualCcSample(std::string_view sv, DualCcTelemetrySample* out) {
  if (sv.rfind("bwe|", 0) != 0 || out == nullptr) {
    return false;
  }
  std::vector<std::string> fields;
  fields.reserve(13);
  size_t pos = 0;
  while (pos <= sv.size()) {
    const size_t next = sv.find('|', pos);
    if (next == std::string_view::npos) {
      fields.emplace_back(sv.substr(pos));
      break;
    }
    fields.emplace_back(sv.substr(pos, next - pos));
    pos = next + 1;
  }
  if (fields.size() < 13) {
    return false;
  }
  DualCcTelemetrySample s{};
  s.seq = static_cast<uint64_t>(std::strtoull(fields[1].c_str(), nullptr, 10));
  s.scream_target_kbps =
      static_cast<uint32_t>(std::strtoul(fields[2].c_str(), nullptr, 10));
  s.scream_enc_kbps =
      static_cast<uint32_t>(std::strtoul(fields[3].c_str(), nullptr, 10));
  s.scream_rtt_ms = std::strtoll(fields[4].c_str(), nullptr, 10);
  s.scream_loss_pct = std::strtof(fields[5].c_str(), nullptr);
  s.googcc_target_kbps =
      static_cast<uint32_t>(std::strtoul(fields[6].c_str(), nullptr, 10));
  s.googcc_enc_kbps =
      static_cast<uint32_t>(std::strtoul(fields[7].c_str(), nullptr, 10));
  s.googcc_rtt_ms = std::strtoll(fields[8].c_str(), nullptr, 10);
  s.googcc_loss_pct = std::strtof(fields[9].c_str(), nullptr);
  s.link_cap_kbps =
      static_cast<uint32_t>(std::strtoul(fields[10].c_str(), nullptr, 10));
  s.profile_id = std::atoi(fields[11].c_str());

  const size_t comma = fields[12].find(',');
  if (comma != std::string::npos) {
    s.cursor_x = std::atoi(fields[12].substr(0, comma).c_str());
    s.cursor_y = std::atoi(fields[12].substr(comma + 1).c_str());
  }
  *out = s;
  return true;
}

// 30 秒滚动双算法码率时序缓存（10Hz 采样 = 300 点）。
class DualCcHistoryBuffer {
 public:
  explicit DualCcHistoryBuffer(size_t max_points = 300)
      : max_points_(max_points) {}

  void PushSample(const DualCcTelemetrySample& s) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!samples_.empty() && s.seq != 0 && s.seq <= samples_.back().seq) {
      return;
    }
    samples_.push_back(s);
    while (samples_.size() > max_points_) {
      samples_.pop_front();
    }
  }

  void Clear() {
    std::lock_guard<std::mutex> lock(mu_);
    samples_.clear();
  }

  std::vector<DualCcTelemetrySample> Snapshot() const {
    std::lock_guard<std::mutex> lock(mu_);
    return std::vector<DualCcTelemetrySample>(samples_.begin(), samples_.end());
  }

  bool Latest(DualCcTelemetrySample* out) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (samples_.empty() || out == nullptr) {
      return false;
    }
    *out = samples_.back();
    return true;
  }

 private:
  size_t max_points_ = 300;
  mutable std::mutex mu_;
  std::deque<DualCcTelemetrySample> samples_;
};

#ifdef RTC_SCREEN_HAS_SDL2
// 零外部字体依赖的 SDL2 硬件加速双算法码率控制曲线示波器渲染器：
//   - 青色主曲线：爱立信 RFC 8298 SCReAM 目标码率（粗线）与实际编码码率（细线+柔光）
//   - 橙金主曲线：WebRTC 原生 GoogCC 目标码率（粗线）与实际编码码率（细线+柔光）
//   - 绯红虚线：激活瓶颈演练档位（1~4）时的物理链路容量基准线
//   - 右侧独立双柱状图：SCReAM 与 WebRTC GoogCC 实时 RTT 排队时延对比仪
class DualCcChartRenderer {
 public:
  static void Render(SDL_Renderer* ren,
                     const SDL_Rect& area,
                     const std::vector<DualCcTelemetrySample>& history,
                     int active_video_source,
                     bool full_chart_mode) {
    if (ren == nullptr || area.w < 240 || area.h < 120) {
      return;
    }
    SDL_SetRenderDrawBlendMode(ren, SDL_BLENDMODE_BLEND);

    // 1. 面板底色与外框
    SDL_SetRenderDrawColor(ren, 13, 17, 24, 255);
    SDL_RenderFillRect(ren, &area);
    SDL_SetRenderDrawColor(ren, 42, 54, 74, 255);
    SDL_RenderDrawRect(ren, &area);

    const DualCcTelemetrySample latest =
        history.empty() ? DualCcTelemetrySample{} : history.back();
    const LinkProfileSpec prof_spec = GetLinkProfileSpec(latest.profile_id, 0);
    std::string prof_title = prof_spec.label;
    if (latest.profile_id == 4 && latest.link_cap_kbps > 0) {
      prof_title =
          "4:AUTO-WAVE(" + std::to_string(latest.link_cap_kbps) + "K)";
    }

    // 2. 顶部双算法实时读数仪表栏
    const int pad_x = 12;
    int hdr_y = area.y + 8;
    std::ostringstream title_ss;
    title_ss << "BITRATE CONTROL CURVES (30S LIVE) | LINK [" << prof_title
             << "] | VIDEO ["
             << (active_video_source == 0 ? "SCREAM" : "WEBRTC-GOOGCC") << "]";
    DrawText(ren, area.x + pad_x, hdr_y, title_ss.str(), 1, 210, 222, 240, 255);
    hdr_y += 13;

    // SCReAM 图例色块与实时指标
    SDL_Rect sc_swatch{area.x + pad_x, hdr_y + 1, 14, 6};
    SDL_SetRenderDrawColor(ren, 0, 228, 255, 255);
    SDL_RenderFillRect(ren, &sc_swatch);
    std::ostringstream sc_ss;
    sc_ss << "SCREAM (RFC8298)  TGT:" << std::setw(5) << latest.scream_target_kbps
          << "K  ENC:" << std::setw(5) << latest.scream_enc_kbps
          << "K  RTT:" << std::setw(3) << latest.scream_rtt_ms << "MS  LOSS:"
          << std::fixed << std::setprecision(1) << latest.scream_loss_pct << "%";
    DrawText(ren, area.x + pad_x + 20, hdr_y, sc_ss.str(), 1, 0, 228, 255, 255);
    hdr_y += 12;

    // WebRTC GoogCC 图例色块与实时指标
    SDL_Rect gc_swatch{area.x + pad_x, hdr_y + 1, 14, 6};
    SDL_SetRenderDrawColor(ren, 255, 170, 36, 255);
    SDL_RenderFillRect(ren, &gc_swatch);
    std::ostringstream gc_ss;
    gc_ss << "WEBRTC (GOOGCC)   TGT:" << std::setw(5) << latest.googcc_target_kbps
          << "K  ENC:" << std::setw(5) << latest.googcc_enc_kbps
          << "K  RTT:" << std::setw(3) << latest.googcc_rtt_ms << "MS  LOSS:"
          << std::fixed << std::setprecision(1) << latest.googcc_loss_pct << "%";
    DrawText(ren, area.x + pad_x + 20, hdr_y, gc_ss.str(), 1, 255, 180, 60, 255);
    hdr_y += 14;

    // 底部快捷键提示栏高度预留
    const int footer_h = 18;
    const int rtt_box_w = (area.w >= 680) ? 116 : 0;
    const int y_axis_label_w = 50;

    SDL_Rect plot{
        area.x + y_axis_label_w,
        hdr_y + 2,
        area.w - y_axis_label_w - rtt_box_w - 16,
        area.y + area.h - footer_h - (hdr_y + 6)};
    if (plot.w < 100 || plot.h < 50) {
      return;
    }

    // 3. 计算 Y 轴自适应量程（向上对齐到 2000 kbps 网格，默认不低于 8500 kbps）
    uint32_t peak_kbps = 8500;
    for (const auto& pt : history) {
      peak_kbps = std::max({peak_kbps, pt.scream_target_kbps, pt.scream_enc_kbps,
                            pt.googcc_target_kbps, pt.googcc_enc_kbps,
                            pt.link_cap_kbps});
    }
    const uint32_t max_y_kbps = ((peak_kbps + 1999u) / 2000u) * 2000u;

    // 绘图区深色背景与坐标网格线
    SDL_SetRenderDrawColor(ren, 8, 11, 17, 255);
    SDL_RenderFillRect(ren, &plot);

    const uint32_t y_step = (max_y_kbps > 12000u) ? 4000u : 2000u;
    for (uint32_t kv = 0; kv <= max_y_kbps; kv += y_step) {
      const int py = ValueToY(kv, max_y_kbps, plot);
      SDL_SetRenderDrawColor(ren, 28, 37, 52, 255);
      SDL_RenderDrawLine(ren, plot.x, py, plot.x + plot.w, py);
      const std::string lbl = std::to_string(kv / 1000u) + "." +
                              std::to_string((kv % 1000u) / 100u) + "M";
      DrawText(ren, area.x + 6, py - 3, lbl, 1, 130, 146, 170, 255);
    }

    // X 轴 30 秒时间网格（每 5 秒一条竖线，共 6 段）
    for (int sec = 0; sec <= 30; sec += 5) {
      const int px = plot.x + (plot.w * sec) / 30;
      SDL_SetRenderDrawColor(ren, 24, 32, 46, 255);
      SDL_RenderDrawLine(ren, px, plot.y, px, plot.y + plot.h);
      if (sec < 30) {
        const std::string t_lbl = "-" + std::to_string(30 - sec) + "S";
        DrawText(ren, px + 2, plot.y + plot.h - 9, t_lbl, 1, 88, 102, 124, 255);
      } else {
        DrawText(ren, px - 20, plot.y + plot.h - 9, "NOW", 1, 120, 138, 165, 255);
      }
    }

    SDL_SetRenderDrawColor(ren, 52, 66, 90, 255);
    SDL_RenderDrawRect(ren, &plot);

    // 4. 绘制多条同步实时曲线（按 300 个采样槽位右对齐滚动展示）
    constexpr size_t kWindowSlots = 300;
    const size_t n = history.size();
    if (n >= 2) {
      auto slot_to_x = [&](size_t idx) -> int {
        const size_t right_aligned_slot =
            (n >= kWindowSlots) ? idx : (kWindowSlots - n + idx);
        return plot.x +
               static_cast<int>((static_cast<uint64_t>(right_aligned_slot) *
                                 static_cast<uint64_t>(plot.w - 1)) /
                                (kWindowSlots - 1));
      };

      // (a) 半透明编码码率阴影带（呈现编码器对目标码率的实际贴合度）
      for (size_t i = 0; i < n; ++i) {
        const int x = slot_to_x(i);
        const int y_sc = ValueToY(history[i].scream_enc_kbps, max_y_kbps, plot);
        SDL_SetRenderDrawColor(ren, 0, 210, 245, 26);
        SDL_RenderDrawLine(ren, x, y_sc, x, plot.y + plot.h - 1);

        const int y_gc = ValueToY(history[i].googcc_enc_kbps, max_y_kbps, plot);
        SDL_SetRenderDrawColor(ren, 255, 165, 35, 22);
        SDL_RenderDrawLine(ren, x, y_gc, x, plot.y + plot.h - 1);
      }

      // (b) 物理瓶颈上限参考曲线（绯红虚线，仅当限速档位启用时绘制）
      for (size_t i = 1; i < n; ++i) {
        if (history[i].link_cap_kbps > 0 && history[i - 1].link_cap_kbps > 0 &&
            (i % 2 == 0)) {
          const int x0 = slot_to_x(i - 1);
          const int y0 =
              ValueToY(history[i - 1].link_cap_kbps, max_y_kbps, plot);
          const int x1 = slot_to_x(i);
          const int y1 = ValueToY(history[i].link_cap_kbps, max_y_kbps, plot);
          DrawThickSegment(ren, x0, y0, x1, y1, 2, 255, 78, 95, 235);
        }
      }

      // (c) 双方实际编码输出码率细曲线（1px）
      for (size_t i = 1; i < n; ++i) {
        const int x0 = slot_to_x(i - 1);
        const int x1 = slot_to_x(i);
        SDL_SetRenderDrawColor(ren, 85, 185, 210, 200);
        SDL_RenderDrawLine(
            ren, x0, ValueToY(history[i - 1].scream_enc_kbps, max_y_kbps, plot),
            x1, ValueToY(history[i].scream_enc_kbps, max_y_kbps, plot));

        SDL_SetRenderDrawColor(ren, 215, 132, 58, 200);
        SDL_RenderDrawLine(
            ren, x0, ValueToY(history[i - 1].googcc_enc_kbps, max_y_kbps, plot),
            x1, ValueToY(history[i].googcc_enc_kbps, max_y_kbps, plot));
      }

      // (d) WebRTC GoogCC 目标码率控制主曲线（3px 亮橙金）
      for (size_t i = 1; i < n; ++i) {
        const int x0 = slot_to_x(i - 1);
        const int y0 =
            ValueToY(history[i - 1].googcc_target_kbps, max_y_kbps, plot);
        const int x1 = slot_to_x(i);
        const int y1 =
            ValueToY(history[i].googcc_target_kbps, max_y_kbps, plot);
        DrawThickSegment(ren, x0, y0, x1, y1, 3, 255, 170, 36, 255);
      }

      // (e) 爱立信 RFC 8298 SCReAM 目标码率控制主曲线（3px 亮电光青）
      for (size_t i = 1; i < n; ++i) {
        const int x0 = slot_to_x(i - 1);
        const int y0 =
            ValueToY(history[i - 1].scream_target_kbps, max_y_kbps, plot);
        const int x1 = slot_to_x(i);
        const int y1 =
            ValueToY(history[i].scream_target_kbps, max_y_kbps, plot);
        DrawThickSegment(ren, x0, y0, x1, y1, 3, 0, 228, 255, 255);
      }
    } else {
      DrawText(ren, plot.x + 16, plot.y + plot.h / 2 - 4,
               "WAITING FOR LIVE STREAM TELEMETRY...", 1, 130, 148, 175, 255);
    }

    // 5. 右侧实时 RTT 排队时延双柱对比仪（直观展示拥塞时 SCReAM 低排队时延优势）
    if (rtt_box_w > 0) {
      SDL_Rect rbox{plot.x + plot.w + 8, plot.y, rtt_box_w - 8, plot.h};
      SDL_SetRenderDrawColor(ren, 8, 11, 17, 255);
      SDL_RenderFillRect(ren, &rbox);
      SDL_SetRenderDrawColor(ren, 52, 66, 90, 255);
      SDL_RenderDrawRect(ren, &rbox);

      DrawText(ren, rbox.x + 10, rbox.y + 6, "RTT DELAY", 1, 185, 200, 225, 255);
      const int64_t max_rtt =
          std::max<int64_t>({160, latest.scream_rtt_ms, latest.googcc_rtt_ms});
      const int bar_bottom = rbox.y + rbox.h - 20;
      const int bar_max_h = std::max(20, bar_bottom - (rbox.y + 26));

      const int sc_h = static_cast<int>(
          (std::min(max_rtt, std::max<int64_t>(0, latest.scream_rtt_ms)) *
           bar_max_h) /
          max_rtt);
      const int gc_h = static_cast<int>(
          (std::min(max_rtt, std::max<int64_t>(0, latest.googcc_rtt_ms)) *
           bar_max_h) /
          max_rtt);

      SDL_Rect sc_bar{rbox.x + 16, bar_bottom - sc_h, 28, sc_h};
      SDL_SetRenderDrawColor(ren, 0, 220, 250, 230);
      SDL_RenderFillRect(ren, &sc_bar);
      DrawText(ren, rbox.x + 12, bar_bottom - sc_h - 10,
               std::to_string(latest.scream_rtt_ms) + "M", 1, 0, 228, 255, 255);
      DrawText(ren, rbox.x + 12, bar_bottom + 5, "SCRM", 1, 0, 228, 255, 255);

      SDL_Rect gc_bar{rbox.x + 62, bar_bottom - gc_h, 28, gc_h};
      SDL_SetRenderDrawColor(ren, 255, 170, 36, 230);
      SDL_RenderFillRect(ren, &gc_bar);
      DrawText(ren, rbox.x + 58, bar_bottom - gc_h - 10,
               std::to_string(latest.googcc_rtt_ms) + "M", 1, 255, 180, 60, 255);
      DrawText(ren, rbox.x + 58, bar_bottom + 5, "WEBR", 1, 255, 180, 60, 255);
    }

    // 6. 底部交互热键提示栏
    std::string hint =
        "KEYS [0]REAL [1]2.5M-CAP [2]1.2M+JIT [3]4M+LOSS [4]AUTO-WAVE [V]VIDEO [G]";
    hint += (full_chart_mode ? "SPLIT" : "FULL-CHART");
    hint += " [I]IDR [Q]QUIT";
    DrawText(ren, area.x + pad_x, area.y + area.h - 13, hint, 1, 145, 162, 188,
             255);
  }

  static void DrawText(SDL_Renderer* ren,
                       int x,
                       int y,
                       std::string_view text,
                       int scale,
                       uint8_t r,
                       uint8_t g,
                       uint8_t b,
                       uint8_t a) {
    SDL_SetRenderDrawColor(ren, r, g, b, a);
    int cx = x;
    const int s = std::max(1, scale);
    for (char ch : text) {
      const uint8_t* glyph = GetGlyph5x7(ch);
      for (int row = 0; row < 7; ++row) {
        const uint8_t bits = glyph[row];
        if (bits == 0) {
          continue;
        }
        for (int col = 0; col < 5; ++col) {
          if ((bits & (1u << (4 - col))) != 0) {
            SDL_Rect px{cx + col * s, y + row * s, s, s};
            SDL_RenderFillRect(ren, &px);
          }
        }
      }
      cx += 6 * s;
    }
  }

 private:
  static int ValueToY(uint32_t val, uint32_t max_val, const SDL_Rect& plot) {
    const uint32_t clamped = std::min(val, std::max<uint32_t>(1u, max_val));
    const double ratio =
        static_cast<double>(clamped) / static_cast<double>(max_val);
    return plot.y + plot.h - 1 -
           static_cast<int>(std::round(ratio * static_cast<double>(plot.h - 2)));
  }

  static void DrawThickSegment(SDL_Renderer* ren,
                               int x0,
                               int y0,
                               int x1,
                               int y1,
                               int thickness,
                               uint8_t r,
                               uint8_t g,
                               uint8_t b,
                               uint8_t a) {
    SDL_SetRenderDrawColor(ren, r, g, b, a);
    const int half = thickness / 2;
    for (int d = -half; d <= half; ++d) {
      SDL_RenderDrawLine(ren, x0, y0 + d, x1, y1 + d);
    }
  }

  static const uint8_t* GetGlyph5x7(char raw_ch) {
    static const uint8_t kSpace[7] = {0, 0, 0, 0, 0, 0, 0};
    static const uint8_t kDot[7] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C};
    static const uint8_t kColon[7] = {0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00};
    static const uint8_t kPct[7] = {0x19, 0x19, 0x02, 0x04, 0x08, 0x13, 0x13};
    static const uint8_t kDash[7] = {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00};
    static const uint8_t kPlus[7] = {0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00};
    static const uint8_t kSlash[7] = {0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10};
    static const uint8_t kPipe[7] = {0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04};
    static const uint8_t kLParen[7] = {0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02};
    static const uint8_t kRParen[7] = {0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08};
    static const uint8_t kLBrack[7] = {0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E};
    static const uint8_t kRBrack[7] = {0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E};
    static const uint8_t kDigits[10][7] = {
        {0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E},
        {0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E},
        {0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F},
        {0x1F, 0x02, 0x04, 0x06, 0x01, 0x11, 0x0E},
        {0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02},
        {0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E},
        {0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E},
        {0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08},
        {0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E},
        {0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C},
    };
    static const uint8_t kAlpha[26][7] = {
        {0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},  // A
        {0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E},  // B
        {0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E},  // C
        {0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C},  // D
        {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F},  // E
        {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10},  // F
        {0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F},  // G
        {0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},  // H
        {0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E},  // I
        {0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C},  // J
        {0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11},  // K
        {0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F},  // L
        {0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11},  // M
        {0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11},  // N
        {0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},  // O
        {0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10},  // P
        {0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D},  // Q
        {0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11},  // R
        {0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E},  // S
        {0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04},  // T
        {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},  // U
        {0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04},  // V
        {0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11},  // W
        {0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11},  // X
        {0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04},  // Y
        {0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F},  // Z
    };

    const char ch = static_cast<char>(
        std::toupper(static_cast<unsigned char>(raw_ch)));
    if (ch >= '0' && ch <= '9') {
      return kDigits[ch - '0'];
    }
    if (ch >= 'A' && ch <= 'Z') {
      return kAlpha[ch - 'A'];
    }
    switch (ch) {
      case '.':
      case ',':
        return kDot;
      case ':':
        return kColon;
      case '%':
        return kPct;
      case '-':
      case '_':
      case '=':
        return kDash;
      case '+':
        return kPlus;
      case '/':
        return kSlash;
      case '|':
        return kPipe;
      case '(':
        return kLParen;
      case ')':
        return kRParen;
      case '[':
        return kLBrack;
      case ']':
        return kRBrack;
      default:
        return kSpace;
    }
  }
};
#endif  // SDL2 曲线示波器渲染模块结束

}  // namespace screen_demo

#endif  // EXAMPLES_SCREEN_SHARE_COMMON_HPP_
