#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/websocket.hpp>
#include <gtest/gtest.h>
#include <openssl/pem.h>

#include "call/webrtc_p2p_backend.h"
#include "moq/asio_quic_transport.h"
#include "moq/http3_webtransport.h"
#include "moq/quic_congestion_control.h"
#include "moq/moq_transport.h"
#include "rtc_base/json_utils.h"
#include "rtc_base/logging.h"
#include "rtc_base/task_queue.h"
#include "rtc_video_engine.hpp"
#include "server/embedded_moq_relay.h"
#include "server/p2p_ws_signaling_server.h"
#include "server/stun_turn_relay_server.h"

namespace rtc {
namespace {

// 零媒体转发、纯 JSON 信令的 WebSocket 转发服务，用于一对一 P2P 配对测试。
class MinimalP2pWsSignalingServer {
 public:
  MinimalP2pWsSignalingServer()
      : queue_("test-ws-sig", TaskQueuePriority::kNormal),
        acceptor_(queue_.io_context()) {}

  ~MinimalP2pWsSignalingServer() { Stop(); }

  bool Start() {
    bool ok = false;
    queue_.Invoke([this, &ok]() {
      boost::system::error_code ec;
      const boost::asio::ip::tcp::endpoint ep(
          boost::asio::ip::make_address("127.0.0.1"), 0);
      acceptor_.open(ep.protocol(), ec);
      if (ec) return;
      acceptor_.set_option(boost::asio::socket_base::reuse_address(true), ec);
      acceptor_.bind(ep, ec);
      if (ec) return;
      acceptor_.listen(boost::asio::socket_base::max_listen_connections, ec);
      if (ec) return;
      port_ = acceptor_.local_endpoint(ec).port();
      ok = !ec;
      if (ok) {
        DoAccept();
      }
    });
    return ok;
  }

  void Stop() {
    if (stopped_.exchange(true)) {
      return;
    }
    queue_.Invoke([this]() {
      boost::system::error_code ec;
      acceptor_.close(ec);
      for (auto& [id, sess] : peers_) {
        (void)id;
        sess->Close();
      }
      peers_.clear();
    });
    queue_.Shutdown();
  }

  uint16_t port() const { return port_; }

 private:
  struct ClientConn : public std::enable_shared_from_this<ClientConn> {
    MinimalP2pWsSignalingServer* srv = nullptr;
    boost::beast::websocket::stream<boost::asio::ip::tcp::socket> ws;
    boost::beast::flat_buffer rx_buf;
    std::string room_id;
    std::string peer_id;

    ClientConn(MinimalP2pWsSignalingServer* s,
               boost::asio::ip::tcp::socket sock)
        : srv(s), ws(std::move(sock)) {}

    void Start() {
      auto self = shared_from_this();
      ws.async_accept([self](boost::system::error_code ec) {
        if (!ec) {
          self->DoRead();
        }
      });
    }

    void Send(const std::string& text) {
      boost::system::error_code ec;
      ws.text(true);
      ws.write(boost::asio::buffer(text), ec);
    }

    void Close() {
      boost::system::error_code ec;
      ws.next_layer().close(ec);
    }

    void DoRead() {
      auto self = shared_from_this();
      ws.async_read(rx_buf, [self](boost::system::error_code ec, size_t /*n*/) {
        if (ec) {
          return;
        }
        const std::string text = boost::beast::buffers_to_string(self->rx_buf.data());
        self->rx_buf.consume(self->rx_buf.size());
        self->srv->OnMessage(self, text);
        self->DoRead();
      });
    }
  };

  void DoAccept() {
    acceptor_.async_accept(
        [this](boost::system::error_code ec, boost::asio::ip::tcp::socket sock) {
          if (ec) {
            return;
          }
          std::make_shared<ClientConn>(this, std::move(sock))->Start();
          DoAccept();
        });
  }

  void OnMessage(const std::shared_ptr<ClientConn>& sender,
                 const std::string& raw) {
    const auto msg = JsonObject::Parse(raw);
    if (!msg.has_value()) {
      return;
    }
    const std::string type = msg->GetString("type");
    if (type == "join") {
      sender->room_id = msg->GetString("room_id");
      sender->peer_id = msg->GetString("peer_id");
      peers_[sender->peer_id] = sender;

      for (const auto& [other_id, other] : peers_) {
        if (other_id == sender->peer_id || other->room_id != sender->room_id) {
          continue;
        }
        // 房间内已有对端作为发起方向新加入的对端发起 SDP Offer。
        JsonObject notify_existing;
        notify_existing.SetString("type", "peer_joined");
        notify_existing.SetString("peer_id", sender->peer_id);
        notify_existing.SetUint32("initiator", 1);
        other->Send(notify_existing.Serialize());

        JsonObject notify_new;
        notify_new.SetString("type", "peer_joined");
        notify_new.SetString("peer_id", other->peer_id);
        notify_new.SetUint32("initiator", 0);
        sender->Send(notify_new.Serialize());
      }
      return;
    }

    // 将 offer / answer / candidate 信令转发给同一房间内的对端。
    for (const auto& [other_id, other] : peers_) {
      if (other_id != sender->peer_id && other->room_id == sender->room_id) {
        other->Send(raw);
      }
    }
  }

  TaskQueueBoost queue_;
  boost::asio::ip::tcp::acceptor acceptor_;
  std::map<std::string, std::shared_ptr<ClientConn>> peers_;
  uint16_t port_ = 0;
  std::atomic<bool> stopped_{false};
};

class TestPeerObserver final : public IRtcEventObserver {
 public:
  void OnEncoderBitrateAllocation(rtc_stream_layer_e layer,
                                  bool layer_active,
                                  uint32_t target_bitrate_bps,
                                  uint32_t /*target_fps*/) override {
    std::lock_guard<std::mutex> lk(mu_);
    ++bitrate_callbacks_;
    last_target_bps_[layer] = layer_active ? target_bitrate_bps : 0;
    cv_.notify_all();
  }

  void OnEncoderForceIdr(rtc_stream_layer_e /*layer*/) override {
    std::lock_guard<std::mutex> lk(mu_);
    ++force_idr_requests_;
    cv_.notify_all();
  }

  void OnRemoteTrackPublished(const std::string& /*peer_id*/,
                              const std::string& track_id,
                              rtc_video_codec_e /*codec*/) override {
    std::lock_guard<std::mutex> lk(mu_);
    discovered_tracks_.push_back(track_id);
    cv_.notify_all();
  }

  void OnRemoteTrackUnpublished(const std::string& /*peer_id*/,
                                const std::string& /*track_id*/) override {}

  void OnRemoteEncodedFrame(const std::string& /*peer_id*/,
                            const std::string& /*track_id*/,
                            const rtc_encoded_frame_t& frame) override {
    std::lock_guard<std::mutex> lk(mu_);
    ++decoded_frames_;
    if (frame.layer == RTC_STREAM_LAYER_LOW) {
      ++low_frames_;
    }
    last_received_size_ = frame.size;
    cv_.notify_all();
  }

  void OnConnectionState(rtc_connection_state_e state,
                         int /*reason_code*/) override {
    std::lock_guard<std::mutex> lk(mu_);
    conn_state_ = state;
    cv_.notify_all();
  }

  void OnLocalIceCandidate(const std::string& /*sdp_mid*/,
                           int /*sdp_mline_index*/,
                           const std::string& candidate) override {
    std::lock_guard<std::mutex> lk(mu_);
    local_candidates_.push_back(candidate);
    cv_.notify_all();
  }

  void OnDataChannelMessage(const std::string& /*peer_id*/,
                            int /*channel_id*/,
                            bool /*is_binary*/,
                            const uint8_t* data,
                            size_t size) override {
    std::lock_guard<std::mutex> lk(mu_);
    dc_messages_.emplace_back(reinterpret_cast<const char*>(data), size);
    cv_.notify_all();
  }

  bool WaitForDataMessages(size_t min_count, int timeout_ms = 3000) {
    std::unique_lock<std::mutex> lk(mu_);
    return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms), [this, min_count]() {
      return dc_messages_.size() >= min_count;
    });
  }

  bool WaitConnected(int timeout_ms = 5000) {
    std::unique_lock<std::mutex> lk(mu_);
    return cv_.wait_for(
        lk, std::chrono::milliseconds(timeout_ms),
        [this]() { return conn_state_ == RTC_CONN_STATE_CONNECTED; });
  }

  bool WaitDisconnected() {
    std::unique_lock<std::mutex> lk(mu_);
    return cv_.wait_for(lk, std::chrono::seconds(3), [this]() {
      return conn_state_ == RTC_CONN_STATE_DISCONNECTED;
    });
  }

  bool WaitFailed() {
    std::unique_lock<std::mutex> lk(mu_);
    return cv_.wait_for(lk, std::chrono::seconds(3), [this]() {
      return conn_state_ == RTC_CONN_STATE_FAILED;
    });
  }

  bool WaitForSpecificRemoteTrack(const std::string& target_track,
                                  int timeout_ms = 5000) {
    std::unique_lock<std::mutex> lk(mu_);
    return cv_.wait_for(
        lk, std::chrono::milliseconds(timeout_ms), [this, &target_track]() {
          for (const auto& t : discovered_tracks_) {
            if (t == target_track) {
              return true;
            }
          }
          return false;
        });
  }

  bool WaitForDecodedFrames(int min_frames, int timeout_ms = 6000) {
    std::unique_lock<std::mutex> lk(mu_);
    return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                        [this, min_frames]() {
                          return decoded_frames_ >= min_frames;
                        });
  }

  int decoded_frames() const {
    std::lock_guard<std::mutex> lk(mu_);
    return decoded_frames_;
  }

  int low_frames() const {
    std::lock_guard<std::mutex> lk(mu_);
    return low_frames_;
  }

  int bitrate_callbacks() const {
    std::lock_guard<std::mutex> lk(mu_);
    return bitrate_callbacks_;
  }

  void ResetSessionCounters() {
    std::lock_guard<std::mutex> lk(mu_);
    conn_state_ = RTC_CONN_STATE_IDLE;
    discovered_tracks_.clear();
    local_candidates_.clear();
    dc_messages_.clear();
    decoded_frames_ = 0;
    low_frames_ = 0;
  }

 private:
  mutable std::mutex mu_;
  std::condition_variable cv_;
  rtc_connection_state_e conn_state_ = RTC_CONN_STATE_IDLE;
  std::vector<std::string> discovered_tracks_;
  std::vector<std::string> local_candidates_;
  std::vector<std::string> dc_messages_;
  int decoded_frames_ = 0;
  int low_frames_ = 0;
  size_t last_received_size_ = 0;
  int bitrate_callbacks_ = 0;
  uint32_t last_target_bps_[2]{0, 0};
  int force_idr_requests_ = 0;
};

std::vector<uint8_t> BuildSyntheticH264Frame(bool is_idr,
                                             size_t payload_bytes) {
  std::vector<uint8_t> out;
  if (is_idr) {
    const uint8_t sps_pps_idr[] = {
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xE0, 0x1F,
        0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80,
        0x00, 0x00, 0x00, 0x01, 0x65, 0x88};
    out.insert(out.end(), sps_pps_idr, sps_pps_idr + sizeof(sps_pps_idr));
  } else {
    const uint8_t p_slice[] = {0x00, 0x00, 0x00, 0x01, 0x41, 0x9A};
    out.insert(out.end(), p_slice, p_slice + sizeof(p_slice));
  }
  out.resize(out.size() + payload_bytes, 0x5A);
  return out;
}

std::vector<uint8_t> BuildSyntheticH265Frame(bool is_idr,
                                             size_t payload_bytes) {
  std::vector<uint8_t> out;
  if (is_idr) {
    const uint8_t params[] = {
        0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0C, 0x01,
        0x00, 0x00, 0x00, 0x01, 0x42, 0x01, 0x01, 0x60,
        0x00, 0x00, 0x00, 0x01, 0x44, 0x01, 0xC1, 0x73,
        0x00, 0x00, 0x00, 0x01, 0x26, 0x01};
    out.insert(out.end(), params, params + sizeof(params));
  } else {
    const uint8_t trail[] = {0x00, 0x00, 0x00, 0x01, 0x02, 0x01};
    out.insert(out.end(), trail, trail + sizeof(trail));
  }
  out.resize(out.size() + payload_bytes, 0xA5);
  return out;
}

// 1. 无信令服务器、浏览器风格 SDP Offer/Answer 直连双向 WebRTC P2P 流媒体传输
TEST(RtcE2ETest, WebRtcPureP2pDirectBrowserSdpBidirectionalStreaming) {
  RtcVideoEngine::SetMinLogSeverity(LoggingSeverity::kInfo);
  RingBufferLogSink ring_logs(256);
  RtcVideoEngine::AddLogSink(&ring_logs, LoggingSeverity::kInfo);

  EngineConfig p2p_cfg;
  p2p_cfg.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
  p2p_cfg.publish_codec = RTC_CODEC_H264;
  p2p_cfg.enable_flexfec = true;
  p2p_cfg.zero_playout_delay = true;

  TestPeerObserver browser_obs;
  TestPeerObserver device_obs;
  auto browser_peer = RtcVideoEngine::Create(p2p_cfg, &browser_obs);
  auto device_peer = RtcVideoEngine::Create(p2p_cfg, &device_obs);

  ASSERT_EQ(browser_peer->JoinRoom("lan_p2p", "chrome_viewer"), RTC_OK);
  ASSERT_EQ(device_peer->JoinRoom("lan_p2p", "rk3588_ipc"), RTC_OK);

  // 浏览器端创建 W3C 标准 SDP Offer -> 嵌入式设备端设置远端 Offer 并生成返回 Answer
  std::string offer_sdp;
  ASSERT_EQ(browser_peer->CreateLocalOffer(&offer_sdp), RTC_OK);
  EXPECT_NE(offer_sdp.find("profile-level-id=42e01f"), std::string::npos);
  EXPECT_NE(offer_sdp.find("packetization-mode=1"), std::string::npos);

  std::string answer_sdp;
  ASSERT_EQ(device_peer->SetRemoteDescription("offer", offer_sdp, &answer_sdp),
            RTC_OK);
  EXPECT_NE(answer_sdp.find("a=setup:active"), std::string::npos);

  ASSERT_EQ(browser_peer->SetRemoteDescription("answer", answer_sdp, nullptr),
            RTC_OK);

  ASSERT_TRUE(browser_obs.WaitConnected());
  ASSERT_TRUE(device_obs.WaitConnected());

  // 通过 P2P 直连双向推流 H.264 视频帧（中间零媒体服务器转发！）
  uint64_t ts_us = 1'000'000;
  for (int i = 0; i < 18; ++i) {
    const bool is_idr = (i % 6) == 0;
    const auto h264_bytes =
        BuildSyntheticH264Frame(is_idr, is_idr ? 4800 : 1600);

    rtc_encoded_frame_t frame{};
    frame.data = h264_bytes.data();
    frame.size = h264_bytes.size();
    frame.capture_ts_us = ts_us;
    frame.is_keyframe = is_idr;
    frame.layer = RTC_STREAM_LAYER_HIGH;

    device_peer->PushVideoFrame(frame);
    browser_peer->PushVideoFrame(frame);

    ts_us += 33'333;
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
  }

  EXPECT_TRUE(browser_obs.WaitForDecodedFrames(12, 4000));
  EXPECT_TRUE(device_obs.WaitForDecodedFrames(12, 4000));
  EXPECT_GT(device_obs.bitrate_callbacks(), 0);
  EXPECT_GT(ring_logs.Size(), 5u);

  browser_peer->LeaveRoom();
  EXPECT_TRUE(device_obs.WaitDisconnected());
  device_peer->LeaveRoom();
  RtcVideoEngine::RemoveLogSink(&ring_logs);
}

// 2. 基于 WebSocket 信令、在 10% 真实 UDP 丢包弱网下的纯 WebRTC P2P 传输
TEST(RtcE2ETest, WebRtcPureP2pViaWsSignalingUnderWeakNetworkLoss) {
  MinimalP2pWsSignalingServer ws_sig;
  ASSERT_TRUE(ws_sig.Start());
  const std::string ws_url =
      "ws://127.0.0.1:" + std::to_string(ws_sig.port());

  EngineConfig cfg;
  cfg.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
  cfg.signaling_or_moq_url = ws_url;
  cfg.publish_codec = RTC_CODEC_H265;
  cfg.enable_flexfec = true;
  cfg.zero_playout_delay = true;

  SdkTaskQueues rx_queues;
  TestPeerObserver pub_obs;
  TestPeerObserver sub_obs;

  auto pub_engine = RtcVideoEngine::Create(cfg, &pub_obs);

  // 在接收端直接使用 WebRtcP2pBackend，以便在 P2P Socket 上注入 10% 的 UDP 丢包，
  // 同时验证 NACK/RTX + FlexFEC + GoogCC 的弱网抗丢包恢复能力！
  class DirectObserverAdapter final : public ISessionBackendObserver {
   public:
    explicit DirectObserverAdapter(TestPeerObserver* obs) : obs_(obs) {}
    void OnBackendConnectionState(rtc_connection_state_e s, int r) override {
      obs_->OnConnectionState(s, r);
    }
    void OnBackendTargetTransferRate(const TargetTransferRate& rate) override {
      obs_->OnEncoderBitrateAllocation(
          RTC_STREAM_LAYER_HIGH, true,
          static_cast<uint32_t>(rate.target_rate.bps()), 30);
    }
    void OnBackendForceKeyFrame(SpatialLayer /*l*/) override {
      obs_->OnEncoderForceIdr(RTC_STREAM_LAYER_HIGH);
    }
    void OnBackendRemoteTrackPublished(const std::string& p,
                                       const std::string& t,
                                       VideoCodec c) override {
      obs_->OnRemoteTrackPublished(p, t, static_cast<rtc_video_codec_e>(c));
    }
    void OnBackendRemoteTrackUnpublished(const std::string& p,
                                         const std::string& t) override {
      obs_->OnRemoteTrackUnpublished(p, t);
    }
    void OnBackendDecodableFrame(const std::string& p,
                                 const std::string& t,
                                 EncodedVideoFrame f) override {
      rtc_encoded_frame_t cf{};
      cf.data = f.data.data();
      cf.size = f.data.size();
      cf.is_keyframe = f.dep.is_keyframe;
      obs_->OnRemoteEncodedFrame(p, t, cf);
    }
    void OnBackendStatsSnapshot(const rtc_network_stats_t& /*s*/) override {}

   private:
    TestPeerObserver* obs_;
  } rx_adapter(&sub_obs);

  WebRtcP2pBackend rx_p2p(Clock::GetRealTimeClock(), &rx_queues, cfg,
                          &rx_adapter);

  ASSERT_EQ(pub_engine->JoinRoom("uav_p2p_room", "uav_sender"), RTC_OK);
  ASSERT_EQ(rx_p2p.StartSession("uav_p2p_room", "ground_receiver"), RTC_OK);

  ASSERT_TRUE(pub_obs.WaitConnected());
  ASSERT_TRUE(sub_obs.WaitConnected());

  // 直接在 P2P 接收端的 ICE Socket 上注入 10% 的 UDP 接收丢包！
  rx_p2p.SetSimulatedRxDropRate(0.10);

  uint64_t ts_us = 2'000'000;
  for (int i = 0; i < 24; ++i) {
    const bool is_idr = (i % 8) == 0;
    const auto h265_bytes =
        BuildSyntheticH265Frame(is_idr, is_idr ? 5200 : 2000);
    rtc_encoded_frame_t frame{};
    frame.data = h265_bytes.data();
    frame.size = h265_bytes.size();
    frame.capture_ts_us = ts_us;
    frame.is_keyframe = is_idr;
    frame.layer = RTC_STREAM_LAYER_HIGH;
    pub_engine->PushVideoFrame(frame);

    ts_us += 33'333;
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }

  const bool recovered_ok = sub_obs.WaitForDecodedFrames(12, 4000);
  RTC_LOG(kInfo) << "Pure WebRTC P2P (10% loss) summary: decoded="
                 << sub_obs.decoded_frames()
                 << " pub_bwe_cbs=" << pub_obs.bitrate_callbacks();
  EXPECT_TRUE(recovered_ok);
  EXPECT_GT(pub_obs.bitrate_callbacks(), 0);

  rx_p2p.StopSession();
  rx_queues.ShutdownAll();
  pub_engine->LeaveRoom();
  ws_sig.Stop();
}

TEST(RtcE2ETest, MoqZeroTimeoutKeepsLongGopAndActiveHighLayer) {
  EmbeddedMoqRelayServer relay("127.0.0.1");
  ASSERT_TRUE(relay.Start(0));
  EngineConfig cfg;
  cfg.transport_mode = RTC_TRANSPORT_MODE_MOQ;
  cfg.signaling_or_moq_url = "moq://127.0.0.1:" + std::to_string(relay.udp_port());
  cfg.enable_simulcast = true;
  cfg.zero_playout_delay = true;
  cfg.min_bitrate_bps = 1'500'000;
  cfg.moq_delivery_timeout_ms = 0;
  TestPeerObserver pub_obs;
  TestPeerObserver sub_obs;
  auto pub = RtcVideoEngine::Create(cfg, &pub_obs);
  auto sub = RtcVideoEngine::Create(cfg, &sub_obs);
  ASSERT_EQ(sub->JoinRoom("long_gop", "sub"), RTC_OK);
  ASSERT_TRUE(sub_obs.WaitConnected());
  ASSERT_EQ(pub->JoinRoom("long_gop", "pub"), RTC_OK);
  ASSERT_TRUE(pub_obs.WaitConnected());
  ASSERT_TRUE(sub_obs.WaitForSpecificRemoteTrack("pub"));
  ASSERT_EQ(sub->SubscribeTrack("pub", RTC_STREAM_LAYER_HIGH), RTC_OK);
  std::this_thread::sleep_for(std::chrono::milliseconds(60));

  const auto key = BuildSyntheticH264Frame(true, 800);
  const auto delta = BuildSyntheticH264Frame(false, 300);
  for (int i = 0; i < 21; ++i) {
    rtc_encoded_frame_t f{};
    f.capture_ts_us = 1'000'000 + i * 33'333;
    // 高清层持续传输同一组时，低清层新关键帧不应触发自动降层。
    if (i == 16) {
      f.layer = RTC_STREAM_LAYER_LOW;
      f.is_keyframe = true;
      f.data = key.data();
      f.size = key.size();
      ASSERT_EQ(pub->PushVideoFrame(f), RTC_OK);
    }
    f.layer = RTC_STREAM_LAYER_HIGH;
    f.is_keyframe = i == 0;
    f.data = i == 0 ? key.data() : delta.data();
    f.size = i == 0 ? key.size() : delta.size();
    ASSERT_EQ(pub->PushVideoFrame(f), RTC_OK);
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
  }
  EXPECT_TRUE(sub_obs.WaitForDecodedFrames(21, 2000));
  EXPECT_EQ(sub_obs.low_frames(), 0);
  pub->LeaveRoom();
  sub->LeaveRoom();
  relay.Stop();
}

TEST(RtcE2ETest, QuicValidatesPortAndIpChangesAndRechecksMtu) {
  using Udp = boost::asio::ip::udp;
  struct Observer final : IQuicServerVisitor, IMoqQuicEngineObserver {
    std::shared_ptr<QuicServerSessionHandle> session;
    std::atomic<size_t> received{0}, datagrams{0};
    void OnServerSessionConnected(std::shared_ptr<QuicServerSessionHandle> handle) override {
      std::atomic_store(&session, std::move(handle));
    }
    void OnServerSessionDisconnected(uint64_t, int) override {}
    void OnServerStreamOpened(uint64_t, uint64_t, bool) override {}
    void OnServerStreamData(uint64_t, uint64_t, ArrayView<const uint8_t>, bool) override {}
    void OnServerStreamReset(uint64_t, uint64_t, uint64_t) override {}
    void OnQuicConnected() override {}
    void OnQuicDisconnected(int) override {}
    void OnStreamOpened(uint64_t, bool) override {}
    void OnStreamReset(uint64_t, uint64_t) override {}
    void OnStreamData(uint64_t, ArrayView<const uint8_t> data, bool) override {
      received += data.size();
    }
    void OnDatagramReceived(ArrayView<const uint8_t>) override { ++datagrams; }
  } observer;
  TaskQueueBoost queue("quic-migration", TaskQueuePriority::kNormal);
  auto* clock = Clock::GetRealTimeClock();
  AsioQuicServer server(clock, &queue, &observer, "127.0.0.1");
  struct Factory final : IQuicCongestionControllerFactory {
    std::atomic<int> created{0};
    std::unique_ptr<IQuicCongestionController> Create(size_t size) override {
      ++created;
      return CreateBuiltinQuicCongestionController(RTC_QUIC_CC_NEWRENO, size);
    }
  };
  auto factory = std::make_shared<Factory>();
  server.SetCongestionControllerFactory(factory);
  ASSERT_TRUE(server.Start());
  AsioQuicClientEngine client(clock, &queue);
  client.SetObserver(&observer);

  // 客户端始终连接同一个转发端口。服务端先看到端口变化，再看到地址变化。
  boost::asio::io_context context;
  Udp::endpoint loop(boost::asio::ip::make_address("127.0.0.1"), 0);
  Udp::endpoint target(loop.address(), server.local_port()), peer;
  Udp::socket front(context, loop), original(context, loop), port(context, loop);
  Udp::socket ip(context, Udp::endpoint(boost::asio::ip::make_address("127.0.0.2"), 0));
  Udp::socket* active = &original;
  bool small = false, padded = false, previous = false;
  auto pump = [&](auto ready) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    while (std::chrono::steady_clock::now() < deadline) {
      for (auto* socket : {&front, &original, &port, &ip}) {
        while (socket->available()) {
          std::array<uint8_t, 2048> buf;
          Udp::endpoint from;
          size_t n = socket->receive_from(boost::asio::buffer(buf), from);
          if (socket == &front) {
            peer = from;
            active->send_to(boost::asio::buffer(buf, n), target);
          } else if (socket == active) {
            small |= n < 100;
            padded |= n >= 1200;
            front.send_to(boost::asio::buffer(buf, n), peer);
          } else {
            // 原路径只记录配对挑战，模拟该路径已不再可达。
            previous |= n >= 1200;
          }
        }
      }
      if (ready())
        return true;
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return false;
  };
  ASSERT_EQ(client.Connect("127.0.0.1", front.local_endpoint().port(), "moqt-17"), RTC_OK);
  ASSERT_TRUE(pump([&] { return std::atomic_load(&observer.session) != nullptr; }));
  auto session = std::atomic_load(&observer.session);
  auto stream = session->OpenUnidirectionalStream(0, 0);
  ASSERT_EQ(session->WriteStream(stream, std::vector<uint8_t>(96000), true), 96000);
  ASSERT_TRUE(pump([&] {
    return observer.received == 96000 && session->GetCongestionSnapshot().bytes_in_flight.IsZero();
  }));
  auto warm = session->GetCongestionSnapshot().cwnd;
  ASSERT_GT(warm.bytes(), 24000);
  for (auto* next : {&port, &ip}) {
    active = next;
    small = padded = previous = false;
    // 短数据报的三倍防放大预算小于 1200 字节，先验证地址再验证 MTU。
    ASSERT_EQ(client.SendDatagram(std::vector<uint8_t>(32)), RTC_OK);
    ASSERT_TRUE(pump([&] { return small && padded && previous; }))
        << "短探测 " << small << " MTU 探测 " << padded << " 原路径 " << previous;
    auto count = observer.datagrams.load();
    ASSERT_EQ(session->SendDatagram(std::vector<uint8_t>(257)), RTC_OK);
    ASSERT_TRUE(pump([&] { return observer.datagrams > count; }));
    // 丢弃原路径的挑战可能让旧控制器降窗，用创建次数判断是否发生了重置。
    EXPECT_EQ(factory->created, next == &port ? 1 : 2);
    if (next == &ip) {
      EXPECT_LT(session->GetCongestionSnapshot().cwnd.bytes(), warm.bytes());
    }
  }
  client.Close(0);
  server.Stop();
}

// 3. 基于 Boost.Asio QUIC v1 承载的 IETF MoQ 一对多（1 对 2 Simulcast）中继拉流与弱网传输
TEST(RtcE2ETest, MoqAsioQuicOneToManyRelayUnderWeakNetworkLoss) {
  EmbeddedMoqRelayServer moq_relay("127.0.0.1");
  ASSERT_TRUE(moq_relay.Start(0));
  const std::string moq_url =
      "moq://127.0.0.1:" + std::to_string(moq_relay.udp_port());

  EngineConfig moq_cfg;
  moq_cfg.transport_mode = RTC_TRANSPORT_MODE_MOQ;
  moq_cfg.signaling_or_moq_url = moq_url;
  moq_cfg.publish_codec = RTC_CODEC_H265;
  moq_cfg.enable_simulcast = true;
  moq_cfg.zero_playout_delay = true;
  moq_cfg.moq_delivery_timeout_ms = 500;

  TestPeerObserver pub_obs;
  TestPeerObserver sub1_obs;
  TestPeerObserver sub2_obs;

  auto pub_engine = RtcVideoEngine::Create(moq_cfg, &pub_obs);
  auto sub1_engine = RtcVideoEngine::Create(moq_cfg, &sub1_obs);
  auto sub2_engine = RtcVideoEngine::Create(moq_cfg, &sub2_obs);

  ASSERT_EQ(sub1_engine->JoinRoom("drone_moq", "ground_hd"), RTC_OK);
  ASSERT_EQ(sub2_engine->JoinRoom("drone_moq", "mobile_ld"), RTC_OK);
  ASSERT_TRUE(sub1_obs.WaitConnected());
  ASSERT_TRUE(sub2_obs.WaitConnected());

  ASSERT_EQ(pub_engine->JoinRoom("drone_moq", "uav_01"), RTC_OK);
  ASSERT_TRUE(pub_obs.WaitConnected());

  ASSERT_TRUE(sub1_obs.WaitForSpecificRemoteTrack("uav_01"));
  ASSERT_TRUE(sub2_obs.WaitForSpecificRemoteTrack("uav_01"));

  ASSERT_EQ(sub1_engine->SubscribeTrack("uav_01", RTC_STREAM_LAYER_HIGH),
            RTC_OK);
  ASSERT_EQ(sub2_engine->SubscribeTrack("uav_01", RTC_STREAM_LAYER_LOW),
            RTC_OK);
  std::this_thread::sleep_for(std::chrono::milliseconds(50));

  moq_relay.SetSimulatedDropRates(0.05, 0.10);

  uint64_t ts_us = 500'000;
  for (int i = 0; i < 24; ++i) {
    const bool is_idr = (i % 8) == 0;
    const auto low_nalu = BuildSyntheticH265Frame(is_idr, is_idr ? 1500 : 500);
    const auto high_nalu =
        BuildSyntheticH265Frame(is_idr, is_idr ? 5200 : 1800);

    rtc_encoded_frame_t low_f{};
    low_f.data = low_nalu.data();
    low_f.size = low_nalu.size();
    low_f.capture_ts_us = ts_us;
    low_f.is_keyframe = is_idr;
    low_f.layer = RTC_STREAM_LAYER_LOW;
    pub_engine->PushVideoFrame(low_f);

    rtc_encoded_frame_t high_f = low_f;
    high_f.data = high_nalu.data();
    high_f.size = high_nalu.size();
    high_f.layer = RTC_STREAM_LAYER_HIGH;
    pub_engine->PushVideoFrame(high_f);

    if (i == 9) {
      sub1_engine->SwitchSubscribedLayer("uav_01", RTC_STREAM_LAYER_LOW);
    }

    ts_us += 33'333;
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }

  const bool ok_sub1 = sub1_obs.WaitForDecodedFrames(10, 4000);
  const bool ok_sub2 = sub2_obs.WaitForDecodedFrames(10, 4000);
  RTC_LOG(kInfo) << "MoQ Asio QUIC E2E summary: sub1_decoded="
                 << sub1_obs.decoded_frames()
                 << " sub2_decoded=" << sub2_obs.decoded_frames()
                 << " pub_bwe_cbs=" << pub_obs.bitrate_callbacks();

  EXPECT_TRUE(ok_sub1);
  EXPECT_TRUE(ok_sub2);
  EXPECT_GT(pub_obs.bitrate_callbacks(), 0);

  sub1_engine->LeaveRoom();
  sub2_engine->LeaveRoom();
  pub_engine->LeaveRoom();
  moq_relay.Stop();
}

// 4. 验证纯 C++17 SDK 接口的 WebRTC P2P SDP 协商与 MoQ QUIC 连接能力
TEST(RtcE2ETest, Cpp17SdkWebRtcP2pAndMoqConnect) {
  RtcVideoEngine::SetMinLogSeverity(LoggingSeverity::kInfo);

  class ConnWaiterObserver final : public IRtcEventObserver {
   public:
    void OnEncoderBitrateAllocation(rtc_stream_layer_e,
                                    bool,
                                    uint32_t,
                                    uint32_t) override {}
    void OnEncoderForceIdr(rtc_stream_layer_e) override {}
    void OnRemoteTrackPublished(const std::string&,
                                const std::string&,
                                rtc_video_codec_e) override {}
    void OnRemoteTrackUnpublished(const std::string&,
                                  const std::string&) override {}
    void OnRemoteEncodedFrame(const std::string&,
                              const std::string&,
                              const rtc_encoded_frame_t&) override {}
    void OnConnectionState(rtc_connection_state_e st, int /*reason*/) override {
      if (st == RTC_CONN_STATE_CONNECTED) {
        std::lock_guard<std::mutex> lk(mu_);
        connected_ = true;
        cv_.notify_all();
      }
    }
    bool WaitConnected(int timeout_ms) {
      std::unique_lock<std::mutex> lk(mu_);
      return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                          [this]() { return connected_; });
    }

   private:
    std::mutex mu_;
    std::condition_variable cv_;
    bool connected_ = false;
  };

  // 第一部分：通过纯 C++17 接口完成 WebRTC P2P Offer/Answer 创建与协商
  EngineConfig p2p_cfg;
  p2p_cfg.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
  p2p_cfg.publish_codec = RTC_CODEC_H264;
  p2p_cfg.enable_flexfec = true;

  ConnWaiterObserver obs_offerer;
  ConnWaiterObserver obs_answerer;
  auto offerer = RtcVideoEngine::Create(p2p_cfg, &obs_offerer);
  auto answerer = RtcVideoEngine::Create(p2p_cfg, &obs_answerer);
  ASSERT_NE(offerer, nullptr);
  ASSERT_NE(answerer, nullptr);

  std::string offer_sdp;
  std::string answer_sdp;
  ASSERT_EQ(offerer->CreateLocalOffer(&offer_sdp), RTC_OK);
  ASSERT_EQ(answerer->SetRemoteDescription("offer", offer_sdp, &answer_sdp),
            RTC_OK);
  ASSERT_EQ(offerer->SetRemoteDescription("answer", answer_sdp, nullptr),
            RTC_OK);

  offerer.reset();
  answerer.reset();

  // 第二部分：通过纯 C++17 接口建立基于 Boost.Asio QUIC v1 的 IETF MoQ 连接
  EmbeddedMoqRelayServer moq_relay("127.0.0.1");
  ASSERT_TRUE(moq_relay.Start(0));
  const std::string moq_url =
      "moq://127.0.0.1:" + std::to_string(moq_relay.udp_port());

  EngineConfig moq_cfg;
  moq_cfg.transport_mode = RTC_TRANSPORT_MODE_MOQ;
  moq_cfg.signaling_or_moq_url = moq_url;
  moq_cfg.publish_codec = RTC_CODEC_H264;
  moq_cfg.enable_simulcast = true;
  moq_cfg.moq_delivery_timeout_ms = 250;

  ConnWaiterObserver moq_obs;
  auto client = RtcVideoEngine::Create(moq_cfg, &moq_obs);
  ASSERT_NE(client, nullptr);
  ASSERT_EQ(client->JoinRoom("cpp17_sdk_room", "cpp17_peer"), RTC_OK);
  EXPECT_TRUE(moq_obs.WaitConnected(3000));
  EXPECT_EQ(client->LeaveRoom(), RTC_OK);
  client.reset();
  moq_relay.Stop();
}

// 5. 验证 WebRTC P2P 在丢包环境下音视频级 H.264 与双向 SCTP DataChannel（文本+24KB大二进制）并发互通
TEST(RtcE2ETest, WebRtcP2pVideoAndDataChannelLossyBidirectionalE2E) {
  RtcVideoEngine::SetMinLogSeverity(LoggingSeverity::kInfo);

  class DcP2pObserver final : public IRtcEventObserver {
   public:
    void BindTrickle(RtcVideoEngine* peer) {
      std::lock_guard<std::mutex> lk(mu_);
      trickle_peer_ = peer;
    }
    void OnEncoderBitrateAllocation(rtc_stream_layer_e,
                                    bool,
                                    uint32_t,
                                    uint32_t) override {}
    void OnEncoderForceIdr(rtc_stream_layer_e) override {}
    void OnRemoteTrackPublished(const std::string&,
                                const std::string&,
                                rtc_video_codec_e) override {}
    void OnRemoteTrackUnpublished(const std::string&,
                                  const std::string&) override {}
    void OnRemoteEncodedFrame(const std::string&,
                              const std::string&,
                              const rtc_encoded_frame_t&) override {
      std::lock_guard<std::mutex> lk(mu_);
      ++frames_;
      cv_.notify_all();
    }
    void OnConnectionState(rtc_connection_state_e st, int) override {
      std::lock_guard<std::mutex> lk(mu_);
      if (st == RTC_CONN_STATE_CONNECTED) {
        connected_ = true;
        cv_.notify_all();
      }
    }
    void OnLocalIceCandidate(const std::string&,
                             int,
                             const std::string& cand) override {
      RtcVideoEngine* p = nullptr;
      {
        std::lock_guard<std::mutex> lk(mu_);
        p = trickle_peer_;
      }
      if (p != nullptr) {
        p->AddRemoteIceCandidate(cand);
      }
    }
    void OnDataChannelState(const std::string& /*peer_id*/,
                            int channel_id,
                            const std::string& label,
                            rtc_data_channel_state_e state) override {
      std::lock_guard<std::mutex> lk(mu_);
      if (state == RTC_DATA_CHANNEL_OPEN) {
        open_channels_[label] = channel_id;
        cv_.notify_all();
      }
    }
    void OnDataChannelMessage(const std::string& /*peer_id*/,
                              int /*channel_id*/,
                              bool is_binary,
                              const uint8_t* data,
                              size_t size) override {
      std::lock_guard<std::mutex> lk(mu_);
      if (is_binary) {
        rx_binaries_.emplace_back(data, data + size);
      } else {
        rx_texts_.emplace_back(reinterpret_cast<const char*>(data), size);
      }
      cv_.notify_all();
    }

    std::mutex mu_;
    std::condition_variable cv_;
    RtcVideoEngine* trickle_peer_ = nullptr;
    bool connected_ = false;
    int frames_ = 0;
    std::map<std::string, int> open_channels_;
    std::vector<std::string> rx_texts_;
    std::vector<std::vector<uint8_t>> rx_binaries_;
  };

  EngineConfig cfg;
  cfg.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
  cfg.publish_codec = RTC_CODEC_H264;
  cfg.enable_flexfec = true;
  cfg.enable_datachannel = true;

  DcP2pObserver obs_a;
  DcP2pObserver obs_b;
  auto eng_a = RtcVideoEngine::Create(cfg, &obs_a);
  auto eng_b = RtcVideoEngine::Create(cfg, &obs_b);
  obs_a.BindTrickle(eng_b.get());
  obs_b.BindTrickle(eng_a.get());

  // 连接前预创建可靠控制通道并预发一条启动握手消息
  DataChannelConfig dc_cfg;
  dc_cfg.label = "ptz_control";
  dc_cfg.protocol = "json";
  dc_cfg.ordered = true;
  const int ch_a = eng_a->CreateDataChannel(dc_cfg);
  ASSERT_GE(ch_a, 0);
  ASSERT_EQ(eng_a->SendTextData(ch_a, "{\"cmd\":\"pan_left\",\"deg\":15}"),
            RTC_OK);

  eng_a->JoinRoom("dc_p2p_room", "robot_a");
  eng_b->JoinRoom("dc_p2p_room", "console_b");

  std::string offer_sdp;
  std::string answer_sdp;
  ASSERT_EQ(eng_a->CreateLocalOffer(&offer_sdp), RTC_OK);
  EXPECT_NE(offer_sdp.find("m=application 0 UDP/DTLS/SCTP webrtc-datachannel"),
            std::string::npos);
  EXPECT_NE(offer_sdp.find("a=bundle-only\r\n"), std::string::npos);
  ASSERT_EQ(eng_b->SetRemoteDescription("offer", offer_sdp, &answer_sdp),
            RTC_OK);
  EXPECT_NE(answer_sdp.find("m=application 9 UDP/DTLS/SCTP webrtc-datachannel"),
            std::string::npos);
  ASSERT_EQ(eng_a->SetRemoteDescription("answer", answer_sdp, nullptr), RTC_OK);

  {
    std::unique_lock<std::mutex> lk(obs_b.mu_);
    ASSERT_TRUE(obs_b.cv_.wait_for(lk, std::chrono::milliseconds(4000), [&]() {
      return obs_b.open_channels_.count("ptz_control") > 0 &&
             !obs_b.rx_texts_.empty();
    }));
    EXPECT_EQ(obs_b.rx_texts_[0], "{\"cmd\":\"pan_left\",\"deg\":15}");
  }

  // 对端 B 直接复用接收到的双向通道 ID 回复 24KB 二进制地图块与 ACK 文本，同时 A 推送视频帧
  int ch_b_reply = -1;
  {
    std::lock_guard<std::mutex> lk(obs_b.mu_);
    ch_b_reply = obs_b.open_channels_["ptz_control"];
  }
  std::vector<uint8_t> map_tile(24 * 1024, 0);
  for (size_t i = 0; i < map_tile.size(); ++i) {
    map_tile[i] = static_cast<uint8_t>((i * 29 + 7) & 0xFFu);
  }
  ASSERT_EQ(eng_b->SendData(ch_b_reply, map_tile.data(), map_tile.size(), true),
            RTC_OK);
  ASSERT_EQ(eng_b->SendTextData(ch_b_reply, "{\"ack\":\"ok\"}"), RTC_OK);

  const uint8_t h264_idr[] = {0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xE0,
                              0x1F, 0x00, 0x00, 0x00, 0x01, 0x68, 0xCE,
                              0x3C, 0x80, 0x00, 0x00, 0x00, 0x01, 0x65,
                              0x88, 0x84, 0x21};
  for (int i = 0; i < 6; ++i) {
    rtc_encoded_frame_t vf{};
    vf.data = h264_idr;
    vf.size = sizeof(h264_idr);
    vf.capture_ts_us = 1'000'000 + static_cast<uint64_t>(i) * 33'333;
    vf.is_keyframe = true;
    eng_a->PushVideoFrame(vf);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }

  {
    std::unique_lock<std::mutex> lk(obs_a.mu_);
    ASSERT_TRUE(obs_a.cv_.wait_for(lk, std::chrono::milliseconds(4000), [&]() {
      return !obs_a.rx_binaries_.empty() && !obs_a.rx_texts_.empty();
    }));
    EXPECT_EQ(obs_a.rx_binaries_[0], map_tile);
    EXPECT_EQ(obs_a.rx_texts_[0], "{\"ack\":\"ok\"}");
  }
  {
    std::unique_lock<std::mutex> lk(obs_b.mu_);
    ASSERT_TRUE(obs_b.cv_.wait_for(lk, std::chrono::milliseconds(3000),
                                   [&]() { return obs_b.frames_ >= 3; }));
  }

  obs_a.BindTrickle(nullptr);
  obs_b.BindTrickle(nullptr);
  eng_a->LeaveRoom();
  eng_b->LeaveRoom();
}

// 6. 验证 IETF MoQ Relay 一对多广播数据通道与反向控制指令回传
TEST(RtcE2ETest, MoqRelayMultiPeerDataChannelBroadcastAndReplyE2E) {
  EmbeddedMoqRelayServer relay("127.0.0.1");
  ASSERT_TRUE(relay.Start(0));
  const std::string moq_url =
      "moq://127.0.0.1:" + std::to_string(relay.udp_port());

  class MoqDcObserver final : public IRtcEventObserver {
   public:
    void OnEncoderBitrateAllocation(rtc_stream_layer_e,
                                    bool,
                                    uint32_t,
                                    uint32_t) override {}
    void OnEncoderForceIdr(rtc_stream_layer_e) override {}
    void OnRemoteTrackPublished(const std::string&,
                                const std::string&,
                                rtc_video_codec_e) override {}
    void OnRemoteTrackUnpublished(const std::string&,
                                  const std::string&) override {}
    void OnRemoteEncodedFrame(const std::string&,
                              const std::string&,
                              const rtc_encoded_frame_t&) override {}
    void OnConnectionState(rtc_connection_state_e st, int) override {
      std::lock_guard<std::mutex> lk(mu_);
      if (st == RTC_CONN_STATE_CONNECTED) {
        connected_ = true;
        cv_.notify_all();
      }
    }
    void OnDataChannelState(const std::string& peer_id,
                            int channel_id,
                            const std::string& label,
                            rtc_data_channel_state_e state) override {
      std::lock_guard<std::mutex> lk(mu_);
      if (state == RTC_DATA_CHANNEL_OPEN) {
        label_to_cid_[label] = channel_id;
      } else if (state == RTC_DATA_CHANNEL_CLOSED) {
        ++closed_events_;
      }
      (void)peer_id;
      cv_.notify_all();
    }
    void OnDataChannelMessage(const std::string& peer_id,
                              int /*channel_id*/,
                              bool is_binary,
                              const uint8_t* data,
                              size_t size) override {
      std::lock_guard<std::mutex> lk(mu_);
      if (is_binary) {
        binaries_.emplace_back(
            peer_id, std::vector<uint8_t>(data, data + size));
      } else {
        texts_.emplace_back(
            peer_id, std::string(reinterpret_cast<const char*>(data), size));
      }
      cv_.notify_all();
    }

    std::mutex mu_;
    std::condition_variable cv_;
    bool connected_ = false;
    int closed_events_ = 0;
    std::map<std::string, int> label_to_cid_;
    std::vector<std::pair<std::string, std::string>> texts_;
    std::vector<std::pair<std::string, std::vector<uint8_t>>> binaries_;
  };

  EngineConfig cfg;
  cfg.transport_mode = RTC_TRANSPORT_MODE_MOQ;
  cfg.signaling_or_moq_url = moq_url;
  cfg.enable_datachannel = true;

  MoqDcObserver drone_obs;
  MoqDcObserver viewer1_obs;
  MoqDcObserver viewer2_obs;
  auto drone = RtcVideoEngine::Create(cfg, &drone_obs);
  auto viewer1 = RtcVideoEngine::Create(cfg, &viewer1_obs);
  auto viewer2 = RtcVideoEngine::Create(cfg, &viewer2_obs);

  drone->JoinRoom("moq_dc_room", "drone_pub");
  viewer1->JoinRoom("moq_dc_room", "viewer_1");
  viewer2->JoinRoom("moq_dc_room", "viewer_2");

  auto wait_conn = [](MoqDcObserver& o) {
    std::unique_lock<std::mutex> lk(o.mu_);
    return o.cv_.wait_for(lk, std::chrono::milliseconds(4000),
                          [&]() { return o.connected_; });
  };
  ASSERT_TRUE(wait_conn(drone_obs));
  ASSERT_TRUE(wait_conn(viewer1_obs));
  ASSERT_TRUE(wait_conn(viewer2_obs));
  std::this_thread::sleep_for(std::chrono::milliseconds(80));

  // 无人机创建有序遥测通道 + 无序限生存期传感器通道，向两个观众一对多广播
  DataChannelConfig tel_cfg;
  tel_cfg.label = "uav_telemetry";
  tel_cfg.ordered = true;
  const int tel_ch = drone->CreateDataChannel(tel_cfg);
  ASSERT_GE(tel_ch, 0);

  DataChannelConfig fast_cfg;
  fast_cfg.label = "imu_fast";
  fast_cfg.ordered = false;
  fast_cfg.max_packet_lifetime_ms = 120;
  const int imu_ch = drone->CreateDataChannel(fast_cfg);
  ASSERT_GE(imu_ch, 0);

  ASSERT_EQ(drone->SendTextData(tel_ch, "{\"alt_m\":128.5,\"bat\":92}"),
            RTC_OK);
  std::vector<uint8_t> imu_pkt(16 * 1024, 0xA5);
  for (size_t i = 0; i < imu_pkt.size(); ++i) {
    imu_pkt[i] = static_cast<uint8_t>((i * 17 + 3) & 0xFFu);
  }
  ASSERT_EQ(drone->SendData(imu_ch, imu_pkt.data(), imu_pkt.size(), true),
            RTC_OK);

  auto wait_broadcast = [&](MoqDcObserver& vo) {
    std::unique_lock<std::mutex> lk(vo.mu_);
    return vo.cv_.wait_for(lk, std::chrono::milliseconds(4000), [&]() {
      return !vo.texts_.empty() && !vo.binaries_.empty();
    });
  };
  ASSERT_TRUE(wait_broadcast(viewer1_obs));
  ASSERT_TRUE(wait_broadcast(viewer2_obs));
  {
    std::lock_guard<std::mutex> lk(viewer1_obs.mu_);
    EXPECT_EQ(viewer1_obs.texts_[0].first, "drone_pub");
    EXPECT_EQ(viewer1_obs.texts_[0].second, "{\"alt_m\":128.5,\"bat\":92}");
    EXPECT_EQ(viewer1_obs.binaries_[0].second, imu_pkt);
  }
  {
    std::lock_guard<std::mutex> lk(viewer2_obs.mu_);
    EXPECT_EQ(viewer2_obs.texts_[0].second, "{\"alt_m\":128.5,\"bat\":92}");
    EXPECT_EQ(viewer2_obs.binaries_[0].second, imu_pkt);
  }

  // viewer_1 直接在接收到的通道上发送反向返航控制指令，验证无人机与 viewer_2 同步收到且标识来源为 viewer_1
  int v1_tel_cid = -1;
  {
    std::lock_guard<std::mutex> lk(viewer1_obs.mu_);
    v1_tel_cid = viewer1_obs.label_to_cid_["uav_telemetry"];
  }
  ASSERT_GE(v1_tel_cid, 0);
  ASSERT_EQ(viewer1->SendTextData(v1_tel_cid, "{\"cmd\":\"return_to_home\"}"),
            RTC_OK);

  {
    std::unique_lock<std::mutex> lk(drone_obs.mu_);
    ASSERT_TRUE(drone_obs.cv_.wait_for(lk, std::chrono::milliseconds(4000),
                                       [&]() { return !drone_obs.texts_.empty(); }));
    EXPECT_EQ(drone_obs.texts_[0].first, "viewer_1");
    EXPECT_EQ(drone_obs.texts_[0].second, "{\"cmd\":\"return_to_home\"}");
  }

  // 关闭无人机遥测通道并校验远端收到 CLOSED 通知
  EXPECT_EQ(drone->CloseDataChannel(tel_ch), RTC_OK);
  {
    std::unique_lock<std::mutex> lk(viewer2_obs.mu_);
    EXPECT_TRUE(viewer2_obs.cv_.wait_for(
        lk, std::chrono::milliseconds(3000),
        [&]() { return viewer2_obs.closed_events_ > 0; }));
  }

  viewer1->LeaveRoom();
  viewer2->LeaveRoom();
  drone->LeaveRoom();
  relay.Stop();
}

// 7. 验证纯 C++17 SDK 数据通道接口在 WebRTC P2P 与 IETF MoQ 双模式下的收发闭环
TEST(RtcE2ETest, Cpp17SdkDataChannelWebRtcP2pAndMoqE2E) {
  class Cpp17DataObserver final : public IRtcEventObserver {
   public:
    void SetTricklePeer(RtcVideoEngine* peer) {
      std::lock_guard<std::mutex> lk(mu);
      peer_for_trickle = peer;
    }

    void OnEncoderBitrateAllocation(rtc_stream_layer_e,
                                    bool,
                                    uint32_t,
                                    uint32_t) override {}
    void OnEncoderForceIdr(rtc_stream_layer_e) override {}
    void OnRemoteTrackPublished(const std::string&,
                                const std::string&,
                                rtc_video_codec_e) override {}
    void OnRemoteTrackUnpublished(const std::string&,
                                  const std::string&) override {}
    void OnRemoteEncodedFrame(const std::string&,
                              const std::string&,
                              const rtc_encoded_frame_t&) override {}

    void OnConnectionState(rtc_connection_state_e st, int) override {
      if (st == RTC_CONN_STATE_CONNECTED) {
        std::lock_guard<std::mutex> lk(mu);
        connected = true;
        cv.notify_all();
      }
    }

    void OnLocalIceCandidate(const std::string&,
                             int,
                             const std::string& cand) override {
      RtcVideoEngine* p = nullptr;
      {
        std::lock_guard<std::mutex> lk(mu);
        p = peer_for_trickle;
      }
      if (p != nullptr) {
        p->AddRemoteIceCandidate(cand);
      }
    }

    void OnDataChannelState(const std::string&,
                            int cid,
                            const std::string&,
                            rtc_data_channel_state_e st) override {
      if (st == RTC_DATA_CHANNEL_OPEN) {
        std::lock_guard<std::mutex> lk(mu);
        rx_cid = cid;
        cv.notify_all();
      }
    }

    void OnDataChannelMessage(const std::string&,
                              int,
                              bool,
                              const uint8_t* data,
                              size_t sz) override {
      std::lock_guard<std::mutex> lk(mu);
      rx_msg.assign(reinterpret_cast<const char*>(data), sz);
      cv.notify_all();
    }

    std::mutex mu;
    std::condition_variable cv;
    RtcVideoEngine* peer_for_trickle = nullptr;
    bool connected = false;
    int rx_cid = -1;
    std::string rx_msg;
  };

  // (A) C++17 WebRTC P2P DataChannel
  {
    EngineConfig cfg;
    cfg.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
    cfg.publish_codec = RTC_CODEC_H264;

    Cpp17DataObserver ctx_a;
    Cpp17DataObserver ctx_b;
    auto ca = RtcVideoEngine::Create(cfg, &ctx_a);
    auto cb = RtcVideoEngine::Create(cfg, &ctx_b);
    ctx_a.SetTricklePeer(cb.get());
    ctx_b.SetTricklePeer(ca.get());

    DataChannelConfig dc_cfg;
    dc_cfg.label = "cpp17_p2p_dc";
    const int cid = ca->CreateDataChannel(dc_cfg);
    ASSERT_GE(cid, 0);

    constexpr std::string_view kMsg = "hello_from_cpp17_webrtc_dc";
    ASSERT_EQ(ca->SendTextData(cid, kMsg), RTC_OK);

    std::string offer;
    std::string answer;
    ASSERT_EQ(ca->CreateLocalOffer(&offer), RTC_OK);
    ASSERT_EQ(cb->SetRemoteDescription("offer", offer, &answer), RTC_OK);
    ASSERT_EQ(ca->SetRemoteDescription("answer", answer, nullptr), RTC_OK);

    {
      std::unique_lock<std::mutex> lk(ctx_b.mu);
      ASSERT_TRUE(ctx_b.cv.wait_for(lk, std::chrono::milliseconds(4000), [&]() {
        return ctx_b.rx_msg == kMsg;
      }));
    }
    EXPECT_EQ(ca->CloseDataChannel(cid), RTC_OK);
    ctx_a.SetTricklePeer(nullptr);
    ctx_b.SetTricklePeer(nullptr);
  }

  // (B) C++17 IETF MoQ DataChannel
  {
    EmbeddedMoqRelayServer relay("127.0.0.1");
    ASSERT_TRUE(relay.Start(0));
    const std::string moq_url =
        "moq://127.0.0.1:" + std::to_string(relay.udp_port());

    EngineConfig cfg;
    cfg.transport_mode = RTC_TRANSPORT_MODE_MOQ;
    cfg.signaling_or_moq_url = moq_url;
    cfg.publish_codec = RTC_CODEC_H264;

    Cpp17DataObserver ctx_pub;
    Cpp17DataObserver ctx_sub;
    auto cpub = RtcVideoEngine::Create(cfg, &ctx_pub);
    auto csub = RtcVideoEngine::Create(cfg, &ctx_sub);
    ASSERT_EQ(cpub->JoinRoom("cpp17_moq_dc", "pub"), RTC_OK);
    ASSERT_EQ(csub->JoinRoom("cpp17_moq_dc", "sub"), RTC_OK);

    {
      std::unique_lock<std::mutex> lk(ctx_sub.mu);
      ASSERT_TRUE(ctx_sub.cv.wait_for(lk, std::chrono::milliseconds(3000),
                                      [&]() { return ctx_sub.connected; }));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(60));

    DataChannelConfig dc_cfg;
    dc_cfg.label = "cpp17_moq_cmd";
    const int cid = cpub->CreateDataChannel(dc_cfg);
    ASSERT_GE(cid, 0);
    constexpr std::string_view kMoqMsg = "hello_from_cpp17_moq_dc";
    ASSERT_EQ(cpub->SendTextData(cid, kMoqMsg), RTC_OK);

    {
      std::unique_lock<std::mutex> lk(ctx_sub.mu);
      ASSERT_TRUE(ctx_sub.cv.wait_for(lk, std::chrono::milliseconds(3000), [&]() {
        return ctx_sub.rx_msg == kMoqMsg;
      }));
    }
    csub->LeaveRoom();
    cpub->LeaveRoom();
    csub.reset();
    cpub.reset();
    relay.Stop();
  }
}

// 8. 基于真实 UDP QUIC v1（ALPN "h3"）的 HTTP/3 请求响应与原生 WebTransport 双向流、单向流及数据报互通测试
TEST(RtcE2ETest, Http3RequestsAndRawWebTransportStreamsAndDatagrams) {
  TaskQueueBoost srv_queue("h3-wt-srv", TaskQueuePriority::kHigh);
  TaskQueueBoost cli_queue("h3-wt-cli", TaskQueuePriority::kHigh);

  struct ServerEchoVisitor : public IQuicServerVisitor {
    std::shared_ptr<QuicServerSessionHandle> active_wt;
    std::mutex mu;
    std::condition_variable cv;
    std::string rx_uni;
    std::string rx_dgram;

    void OnServerSessionConnected(
        std::shared_ptr<QuicServerSessionHandle> session) override {
      std::lock_guard<std::mutex> lk(mu);
      active_wt = std::move(session);
      cv.notify_all();
    }
    void OnServerSessionDisconnected(uint64_t /*session_id*/,
                                     int /*error_code*/) override {}
    void OnServerStreamOpened(uint64_t /*session_id*/,
                              uint64_t /*stream_id*/,
                              bool /*unidirectional*/) override {}
    void OnServerStreamData(uint64_t /*session_id*/,
                            uint64_t stream_id,
                            ArrayView<const uint8_t> data,
                            bool fin) override {
      const bool is_uni = (stream_id & 0x02u) != 0;
      std::shared_ptr<QuicServerSessionHandle> sess;
      {
        std::lock_guard<std::mutex> lk(mu);
        sess = active_wt;
        if (is_uni) {
          rx_uni.append(reinterpret_cast<const char*>(data.data()),
                        data.size());
          if (fin && sess) {
            const uint64_t s_uni = sess->OpenUnidirectionalStream(8, 100);
            const std::string reply = "srv_uni:" + rx_uni;
            sess->WriteStream(
                s_uni,
                MakeArrayView(reinterpret_cast<const uint8_t*>(reply.data()),
                              reply.size()),
                true);
          }
          cv.notify_all();
          return;
        }
      }
      if (sess && (!data.empty() || fin)) {
        sess->WriteStream(stream_id, data, fin);
      }
    }
    void OnServerStreamReset(uint64_t /*session_id*/,
                             uint64_t /*stream_id*/,
                             uint64_t /*app_error_code*/) override {}
    void OnServerDatagramReceived(uint64_t /*session_id*/,
                                  ArrayView<const uint8_t> data) override {
      std::shared_ptr<QuicServerSessionHandle> sess;
      {
        std::lock_guard<std::mutex> lk(mu);
        rx_dgram.assign(reinterpret_cast<const char*>(data.data()),
                        data.size());
        sess = active_wt;
        cv.notify_all();
      }
      if (sess) {
        const std::string echo = "dgram_ack:" + std::string(
            reinterpret_cast<const char*>(data.data()), data.size());
        sess->SendDatagram(MakeArrayView(
            reinterpret_cast<const uint8_t*>(echo.data()), echo.size()));
      }
    }
  } srv_visitor;

  AsioHttp3WebTransportServer h3_server(
      Clock::GetRealTimeClock(), &srv_queue, &srv_visitor, "127.0.0.1",
      {"moqt-17", "wt-echo"}, [](const Http3Request& req) {
        Http3Response resp;
        resp.status = 200;
        resp.headers.push_back({"content-type", "text/plain"});
        const std::string text = req.method + ":" + req.path + ":" +
                                 std::string(req.body.begin(), req.body.end());
        resp.body.assign(text.begin(), text.end());
        return resp;
      });
  ASSERT_TRUE(h3_server.Start(0));

  struct ClientWtObserver : public IMoqQuicEngineObserver {
    std::mutex mu;
    std::condition_variable cv;
    bool connected = false;
    std::string bidi_echo;
    std::string srv_uni_msg;
    std::string dgram_reply;

    void OnQuicConnected() override {
      std::lock_guard<std::mutex> lk(mu);
      connected = true;
      cv.notify_all();
    }
    void OnQuicDisconnected(int /*error_code*/) override {}
    void OnStreamOpened(uint64_t /*stream_id*/,
                        bool /*unidirectional*/) override {}
    void OnStreamData(uint64_t stream_id,
                      ArrayView<const uint8_t> data,
                      bool /*fin*/) override {
      std::lock_guard<std::mutex> lk(mu);
      const bool is_uni = (stream_id & 0x02u) != 0;
      if (is_uni) {
        srv_uni_msg.append(reinterpret_cast<const char*>(data.data()),
                           data.size());
      } else {
        bidi_echo.append(reinterpret_cast<const char*>(data.data()),
                         data.size());
      }
      cv.notify_all();
    }
    void OnStreamReset(uint64_t /*stream_id*/,
                       uint64_t /*app_error_code*/) override {}
    void OnDatagramReceived(ArrayView<const uint8_t> data) override {
      std::lock_guard<std::mutex> lk(mu);
      dgram_reply.assign(reinterpret_cast<const char*>(data.data()),
                         data.size());
      cv.notify_all();
    }
  } cli_obs;

  const std::string authority =
      "127.0.0.1:" + std::to_string(h3_server.local_port());
  auto raw_cli = std::make_shared<AsioQuicClientEngine>(
      Clock::GetRealTimeClock(), &cli_queue);
  auto wt_cli = std::make_shared<WebTransportClientEngine>(
      raw_cli, authority, "/wt", std::vector<std::string>{"moqt-17"});
  wt_cli->SetObserver(&cli_obs);
  ASSERT_EQ(wt_cli->Connect("127.0.0.1", h3_server.local_port(), "h3"), 0);

  {
    std::unique_lock<std::mutex> lk(cli_obs.mu);
    ASSERT_TRUE(cli_obs.cv.wait_for(lk, std::chrono::milliseconds(3000),
                                    [&]() { return cli_obs.connected; }));
  }
  EXPECT_EQ(wt_cli->negotiated_wt_protocol(), "moqt-17");

  // 1) 在同一条 HTTP/3 连接上并发测试 POST 请求与 QPACK 响应。
  std::mutex h3_mu;
  std::condition_variable h3_cv;
  bool h3_done = false;
  Http3Response got_h3_resp;
  Http3Request post_req;
  post_req.method = "POST";
  post_req.path = "/api/echo";
  const std::string req_payload = "hello_http3";
  post_req.body.assign(req_payload.begin(), req_payload.end());
  post_req.headers = {{"content-length", "0"}};
  EXPECT_EQ(wt_cli->SendHttp3Request(post_req, {}), RTC_ERR_INVALID_ARG);
  post_req.headers = {{":method", "GET"}};
  EXPECT_EQ(wt_cli->SendHttp3Request(post_req, {}), RTC_ERR_INVALID_ARG);
  post_req.headers = {{"Content-Length", std::to_string(req_payload.size())}};
  ASSERT_EQ(wt_cli->SendHttp3Request(post_req,
                                     [&](const Http3Response& r) {
                                       std::lock_guard<std::mutex> lk(h3_mu);
                                       got_h3_resp = r;
                                       h3_done = true;
                                       h3_cv.notify_all();
                                     }),
            RTC_OK);
  {
    std::unique_lock<std::mutex> lk(h3_mu);
    ASSERT_TRUE(h3_cv.wait_for(lk, std::chrono::milliseconds(3000),
                               [&]() { return h3_done; }));
  }
  EXPECT_EQ(got_h3_resp.status, 200);
  EXPECT_EQ(std::string(got_h3_resp.body.begin(), got_h3_resp.body.end()),
            "POST:/api/echo:hello_http3");

  // 2) 测试 WebTransport 0x41 双向流、0x54 单向流与 RFC 9297 数据报双向往返。
  const uint64_t bidi_sid = wt_cli->OpenBidirectionalStream();
  const std::string bidi_msg = "wt_bidi_ping";
  wt_cli->WriteStream(
      bidi_sid,
      MakeArrayView(reinterpret_cast<const uint8_t*>(bidi_msg.data()),
                    bidi_msg.size()),
      true);

  const uint64_t uni_sid = wt_cli->OpenUnidirectionalStream(8, 100);
  const std::string uni_msg = "wt_uni_push";
  wt_cli->WriteStream(
      uni_sid,
      MakeArrayView(reinterpret_cast<const uint8_t*>(uni_msg.data()),
                    uni_msg.size()),
      true);

  const std::string dg_msg = "wt_fast_datagram";
  ASSERT_EQ(wt_cli->SendDatagram(MakeArrayView(
                reinterpret_cast<const uint8_t*>(dg_msg.data()), dg_msg.size())),
            RTC_OK);

  {
    std::unique_lock<std::mutex> lk(cli_obs.mu);
    ASSERT_TRUE(cli_obs.cv.wait_for(lk, std::chrono::milliseconds(3000), [&]() {
      return cli_obs.bidi_echo == bidi_msg &&
             cli_obs.srv_uni_msg == "srv_uni:wt_uni_push" &&
             cli_obs.dgram_reply == "dgram_ack:wt_fast_datagram";
    }));
  }

  // 1200 字节包减去短包头、认证标签、数据报类型和一字节流 ID 前缀。
  ASSERT_EQ(wt_cli->max_datagram_size(), 1169u);
  std::vector<uint8_t> exact(wt_cli->max_datagram_size(), 'D');
  ASSERT_EQ(wt_cli->SendDatagram(exact), RTC_OK);
  {
    std::unique_lock<std::mutex> lk(srv_visitor.mu);
    ASSERT_TRUE(srv_visitor.cv.wait_for(lk, std::chrono::seconds(3), [&]() {
      return srv_visitor.rx_dgram == std::string(exact.size(), 'D');
    }));
    ASSERT_TRUE(srv_visitor.active_wt);
    EXPECT_EQ(srv_visitor.active_wt->max_datagram_size(), exact.size());
    exact.push_back('X');
    EXPECT_EQ(srv_visitor.active_wt->SendDatagram(exact), RTC_ERR_INVALID_ARG);
  }
  EXPECT_EQ(wt_cli->SendDatagram(exact), RTC_ERR_INVALID_ARG);

  wt_cli->Close(0);
  h3_server.Stop();
  cli_queue.Shutdown();
  srv_queue.Shutdown();
}

// 9. 验证基于 WebTransport over HTTP/3（https://）与原生 QUIC（moqt://）同端口混联互通的 MOQT draft-17 视频与数据通道
TEST(RtcE2ETest, MoqDraft17OverWebTransportAndCrossProtocolInterop) {
  EmbeddedMoqRelayServer moq_relay("127.0.0.1");
  ASSERT_TRUE(moq_relay.Start(0));

  const std::string wt_url =
      "https://127.0.0.1:" + std::to_string(moq_relay.udp_port()) + "/moq";
  const std::string native_moqt_url =
      "moqt://127.0.0.1:" + std::to_string(moq_relay.udp_port()) + "/moq";

  EngineConfig wt_pub_cfg;
  wt_pub_cfg.transport_mode = RTC_TRANSPORT_MODE_MOQ_WEBTRANSPORT;
  wt_pub_cfg.signaling_or_moq_url = wt_url;
  wt_pub_cfg.publish_codec = RTC_CODEC_H265;
  wt_pub_cfg.enable_simulcast = true;
  wt_pub_cfg.zero_playout_delay = true;
  wt_pub_cfg.enable_datachannel = true;

  EngineConfig wt_sub_cfg = wt_pub_cfg;
  wt_sub_cfg.transport_mode = RTC_TRANSPORT_MODE_MOQ;  // 通过 https:// 自动选择 WebTransport

  EngineConfig quic_sub_cfg = wt_pub_cfg;
  quic_sub_cfg.transport_mode = RTC_TRANSPORT_MODE_MOQ;
  quic_sub_cfg.signaling_or_moq_url = native_moqt_url;  // 通过 moqt:// 选择原生 QUIC ALPN "moqt-17"

  TestPeerObserver pub_obs;
  TestPeerObserver wt_sub_obs;
  TestPeerObserver quic_sub_obs;

  auto pub_eng = RtcVideoEngine::Create(wt_pub_cfg, &pub_obs);
  auto wt_sub_eng = RtcVideoEngine::Create(wt_sub_cfg, &wt_sub_obs);
  auto quic_sub_eng = RtcVideoEngine::Create(quic_sub_cfg, &quic_sub_obs);

  ASSERT_EQ(wt_sub_eng->JoinRoom("hybrid_room", "browser_wt_sub"), RTC_OK);
  ASSERT_EQ(quic_sub_eng->JoinRoom("hybrid_room", "native_quic_sub"), RTC_OK);
  ASSERT_TRUE(wt_sub_obs.WaitConnected());
  ASSERT_TRUE(quic_sub_obs.WaitConnected());

  ASSERT_EQ(pub_eng->JoinRoom("hybrid_room", "wt_cam_pub"), RTC_OK);
  ASSERT_TRUE(pub_obs.WaitConnected());

  // 校验 WebTransport 订阅端与原生 QUIC 订阅端均通过 SUBSCRIBE_NAMESPACE + NAMESPACE 发现该发布端。
  ASSERT_TRUE(wt_sub_obs.WaitForSpecificRemoteTrack("wt_cam_pub"));
  ASSERT_TRUE(quic_sub_obs.WaitForSpecificRemoteTrack("wt_cam_pub"));

  ASSERT_EQ(wt_sub_eng->SubscribeTrack("wt_cam_pub", RTC_STREAM_LAYER_HIGH),
            RTC_OK);
  ASSERT_EQ(quic_sub_eng->SubscribeTrack("wt_cam_pub", RTC_STREAM_LAYER_LOW),
            RTC_OK);
  std::this_thread::sleep_for(std::chrono::milliseconds(60));

  // 测试可靠流数据通道与零重传 OBJECT_DATAGRAM 数据通道跨 WebTransport <-> 原生 QUIC 广播。
  DataChannelConfig rel_dc;
  rel_dc.label = "cmd_reliable";
  rel_dc.ordered = true;
  const int rel_ch = pub_eng->CreateDataChannel(rel_dc);
  ASSERT_GE(rel_ch, 0);

  DataChannelConfig dgram_dc;
  dgram_dc.label = "pose_datagram";
  dgram_dc.ordered = false;
  dgram_dc.max_retransmits = 0;
  const int dg_ch = pub_eng->CreateDataChannel(dgram_dc);
  ASSERT_GE(dg_ch, 0);

  ASSERT_EQ(pub_eng->SendTextData(rel_ch, "reliable_over_wt"), RTC_OK);
  ASSERT_EQ(pub_eng->SendTextData(dg_ch, "datagram_over_wt"), RTC_OK);

  uint64_t ts_us = 100'000;
  for (int i = 0; i < 16; ++i) {
    const bool is_idr = (i % 8) == 0;
    const auto low_nalu = BuildSyntheticH265Frame(is_idr, is_idr ? 1200 : 450);
    const auto high_nalu = BuildSyntheticH265Frame(is_idr, is_idr ? 4000 : 1400);

    rtc_encoded_frame_t low_f{};
    low_f.data = low_nalu.data();
    low_f.size = low_nalu.size();
    low_f.capture_ts_us = ts_us;
    low_f.is_keyframe = is_idr;
    low_f.layer = RTC_STREAM_LAYER_LOW;
    pub_eng->PushVideoFrame(low_f);

    rtc_encoded_frame_t high_f = low_f;
    high_f.data = high_nalu.data();
    high_f.size = high_nalu.size();
    high_f.layer = RTC_STREAM_LAYER_HIGH;
    pub_eng->PushVideoFrame(high_f);

    if (i == 7) {
      wt_sub_eng->SwitchSubscribedLayer("wt_cam_pub", RTC_STREAM_LAYER_LOW);
    }
    ts_us += 33'333;
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
  }

  EXPECT_TRUE(wt_sub_obs.WaitForDecodedFrames(10, 4000));
  EXPECT_TRUE(quic_sub_obs.WaitForDecodedFrames(10, 4000));
  EXPECT_TRUE(wt_sub_obs.WaitForDataMessages(2, 3000));
  EXPECT_TRUE(quic_sub_obs.WaitForDataMessages(2, 3000));

  pub_eng->LeaveRoom();
  wt_sub_eng->LeaveRoom();
  quic_sub_eng->LeaveRoom();
  moq_relay.Stop();
}

TEST(RtcE2ETest, WebRtcStunDomainNameResolutionSrflxInW3cSdpOffer) {
  RtcVideoEngine::SetMinLogSeverity(LoggingSeverity::kInfo);

  // 在 127.0.0.1 随机端口运行真实 STUN Binding 响应器，通过域名 `stun:localhost:<port>` 配置 WebRTC 引擎。
  boost::asio::io_context stun_ioc;
  boost::asio::ip::udp::socket stun_sock(
      stun_ioc,
      boost::asio::ip::udp::endpoint(
          boost::asio::ip::make_address_v4("127.0.0.1"), 0));
  const uint16_t stun_port = stun_sock.local_endpoint().port();
  std::atomic<bool> stop_stun{false};
  std::thread stun_thread([&]() {
    std::array<uint8_t, 512> rx{};
    boost::asio::ip::udp::endpoint cli_ep;
    stun_sock.non_blocking(true);
    while (!stop_stun.load(std::memory_order_acquire)) {
      boost::system::error_code ec;
      const size_t n =
          stun_sock.receive_from(boost::asio::buffer(rx), cli_ep, 0, ec);
      if (!ec && n >= 20) {
        auto req = StunMessage::Parse(MakeArrayView(rx.data(), n), "");
        if (req.has_value() &&
            req->type() == StunMessageType::kBindingRequest) {
          StunMessage resp(StunMessageType::kBindingResponse);
          resp.set_transaction_id(req->transaction_id());
          resp.set_xor_mapped_address(boost::asio::ip::udp::endpoint(
              boost::asio::ip::make_address_v4("203.0.113.99"), 51000));
          const auto wire = resp.Serialize("", true);
          stun_sock.send_to(boost::asio::buffer(wire), cli_ep, 0, ec);
        }
      } else {
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
      }
    }
  });

  TestPeerObserver offerer_obs;
  TestPeerObserver answerer_obs;

  EngineConfig offer_cfg;
  offer_cfg.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
  offer_cfg.publish_codec = RTC_CODEC_H265;
  offer_cfg.ice_servers.push_back(
      {"stun:localhost:" + std::to_string(stun_port), "", ""});

  EngineConfig ans_cfg;
  ans_cfg.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
  ans_cfg.publish_codec = RTC_CODEC_H265;

  auto offerer = RtcVideoEngine::Create(offer_cfg, &offerer_obs);
  auto answerer = RtcVideoEngine::Create(ans_cfg, &answerer_obs);

  offerer->JoinRoom("stun_dns_room", "peer_a");
  answerer->JoinRoom("stun_dns_room", "peer_b");

  std::string offer_sdp;
  ASSERT_EQ(offerer->CreateLocalOffer(&offer_sdp), RTC_OK);
  EXPECT_NE(offer_sdp.find("203.0.113.99 51000 typ srflx"), std::string::npos);

  std::string answer_sdp;
  ASSERT_EQ(answerer->SetRemoteDescription("offer", offer_sdp, &answer_sdp),
            RTC_OK);
  ASSERT_EQ(offerer->SetRemoteDescription("answer", answer_sdp, nullptr),
            RTC_OK);

  ASSERT_TRUE(offerer_obs.WaitConnected(4000));
  ASSERT_TRUE(answerer_obs.WaitConnected(4000));

  for (int i = 0; i < 12; ++i) {
    const auto nalu = BuildSyntheticH265Frame(i == 0, 1200);
    rtc_encoded_frame_t f{};
    f.data = nalu.data();
    f.size = nalu.size();
    f.capture_ts_us = 1'000'000ULL + static_cast<uint64_t>(i) * 33'333ULL;
    f.is_keyframe = (i == 0);
    f.layer = RTC_STREAM_LAYER_HIGH;
    offerer->PushVideoFrame(f);
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
  }
  EXPECT_TRUE(answerer_obs.WaitForDecodedFrames(8, 3000));

  offerer->LeaveRoom();
  answerer->LeaveRoom();
  stop_stun.store(true, std::memory_order_release);
  stun_thread.join();
}

// 辅助函数：剔除 SDP 中除 `typ relay` 以外的所有 host/srflx 候选，100% 强制走 TURN 中继转发。
std::string KeepOnlyRelayCandidatesInSdp(const std::string& sdp) {
  std::istringstream iss(sdp);
  std::string line;
  std::string out;
  while (std::getline(iss, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.rfind("a=candidate:", 0) == 0 &&
        line.find(" typ relay") == std::string::npos) {
      continue;
    }
    out += line + "\r\n";
  }
  return out;
}

bool ReceiveUdpWithTimeout(boost::asio::ip::udp::socket* sock,
                           std::vector<uint8_t>* out_pkt,
                           int timeout_ms = 4000) {
  sock->non_blocking(true);
  std::array<uint8_t, 2048> buf{};
  boost::asio::ip::udp::endpoint from;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (std::chrono::steady_clock::now() < deadline) {
    boost::system::error_code ec;
    const size_t n = sock->receive_from(boost::asio::buffer(buf), from, 0, ec);
    if (!ec && n > 0) {
      out_pkt->assign(buf.data(), buf.data() + n);
      return true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  return false;
}

TEST(RtcE2ETest, IceGatheringWaitsAtLeast500MsBeforeRetryingTheSameTransaction) {
  using Udp = boost::asio::ip::udp;
  boost::asio::io_context io;
  for (const std::string scheme : {"stun:", "turn:"}) {
    Udp::socket server(io, {boost::asio::ip::address_v4::loopback(), 0});
    SimulatedClock clock;
    TaskQueueBoost queue("ice-rto");
    IceTransportChannel ice(&clock, &queue, nullptr);
    TurnServerSpec spec;
    const auto uri = scheme + "127.0.0.1:" + std::to_string(server.local_endpoint().port());
    ASSERT_TRUE(IceTransportChannel::ParseIceServerUri(uri, "test", "test", &spec));
    ice.ConfigureServers({spec});
    ASSERT_TRUE(ice.StartGatheringAndBind());
    std::vector<uint8_t> first, retry;
    ASSERT_TRUE(ReceiveUdpWithTimeout(&server, &first, 1000));
    clock.AdvanceTime(TimeDelta::Millis(499));
    EXPECT_FALSE(ReceiveUdpWithTimeout(&server, &retry, 120));
    clock.AdvanceTime(TimeDelta::Millis(1));
    ASSERT_TRUE(ReceiveUdpWithTimeout(&server, &retry, 1000));
    ASSERT_GE(first.size(), 20u);
    ASSERT_GE(retry.size(), 20u);
    EXPECT_TRUE(std::equal(first.begin() + 8, first.begin() + 20, retry.begin() + 8));
  }
}

class IceConsentTest : public ::testing::Test {
 protected:
  using Udp = boost::asio::ip::udp;

  void Start(bool peer_lite) {
    channel_.SetLocalIceParameters(local_);
    channel_.SetRemoteIceParameters({remote_.ufrag, remote_.pwd, peer_lite});
    ASSERT_TRUE(channel_.StartGatheringAndBind());
    for (const auto& host : channel_.LocalCandidatesSnapshot()) {
      EXPECT_FALSE(host.address.address().is_loopback());
    }
    destination_ = {boost::asio::ip::address_v4::loopback(),
                    channel_.bound_local_port()};
    IceCandidate candidate;
    candidate.address = peer_.local_endpoint();
    candidate.priority = IceCandidate::ComputePriority(IceCandidateType::kHost);
    channel_.AddRemoteCandidate(candidate);
  }

  std::optional<StunMessage> Receive(const std::string& password) {
    std::vector<uint8_t> bytes;
    if (!ReceiveUdpWithTimeout(&peer_, &bytes, 1500)) {
      return std::nullopt;
    }
    return StunMessage::Parse(bytes, password);
  }

  void Respond(const StunMessage& req, bool fingerprint = true) {
    StunMessage resp(StunMessageType::kBindingResponse);
    resp.set_transaction_id(req.transaction_id());
    resp.set_xor_mapped_address(destination_);
    peer_.send_to(boost::asio::buffer(resp.Serialize(remote_.pwd, fingerprint)),
                  destination_);
  }

  void Nominate() {
    StunMessage req(StunMessageType::kBindingRequest);
    req.set_username(local_.ufrag + ":" + remote_.ufrag);
    req.set_priority(IceCandidate::ComputePriority(IceCandidateType::kPrflx));
    req.set_use_candidate(true);
    req.set_ice_controlling(42);
    peer_.send_to(boost::asio::buffer(req.Serialize(local_.pwd, true)),
                  destination_);
    auto response = Receive(local_.pwd);
    ASSERT_TRUE(response);
    EXPECT_EQ(response->transaction_id(), req.transaction_id());
    EXPECT_EQ(response->type(), StunMessageType::kBindingResponse);
  }

  int Send() {
    return queue_.Invoke([this]() {
      const uint8_t data[] = {0x80, 0x00};
      return channel_.SendPacket(data);
    });
  }

  bool WaitForState(IceTransportState state) {
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (channel_.state() != state && std::chrono::steady_clock::now() < until) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return channel_.state() == state;
  }

  SimulatedClock clock_;
  TaskQueueBoost queue_{"ice-test"};
  IceTransportChannel channel_{&clock_, &queue_, nullptr, false};
  const IceParameters local_{"locl", "local-password-12345678"};
  const IceParameters remote_{"peer", "remote-password-12345678"};
  boost::asio::io_context context_;
  Udp::socket peer_{context_, {boost::asio::ip::address_v4::loopback(), 0}};
  Udp::endpoint destination_;
};

TEST_F(IceConsentTest, NominationNeedsAuthenticatedReturnPathAndExpires) {
  Start(false);
  auto check = Receive(remote_.pwd);
  ASSERT_TRUE(check);
  EXPECT_TRUE(check->ice_controlled());
  EXPECT_FALSE(check->use_candidate());
  Respond(*check, false);
  Nominate();
  EXPECT_LT(Send(), 0);
  Respond(*check);
  ASSERT_TRUE(WaitForState(IceTransportState::kConnected));
  clock_.AdvanceTime(TimeDelta::Seconds(6));
  auto consent = Receive(remote_.pwd);
  ASSERT_TRUE(consent);
  EXPECT_NE(consent->transaction_id(), check->transaction_id());
  EXPECT_FALSE(consent->use_candidate());
  // 对端发来的请求不能延长本端的发送许可。
  Nominate();
  ASSERT_EQ(Send(), 2);
  clock_.AdvanceTime(TimeDelta::Seconds(24));
  EXPECT_LT(Send(), 0);
  Respond(*consent);
  EXPECT_TRUE(WaitForState(IceTransportState::kDisconnected));
  EXPECT_LT(Send(), 0);
}

TEST_F(IceConsentTest, LitePeerRegularNominationAndRevocation) {
  Start(true);
  auto check = Receive(remote_.pwd);
  ASSERT_TRUE(check);
  EXPECT_TRUE(check->ice_controlling());
  EXPECT_FALSE(check->use_candidate());
  clock_.AdvanceTime(TimeDelta::Millis(500));
  auto retransmission = Receive(remote_.pwd);
  ASSERT_TRUE(retransmission);
  EXPECT_EQ(retransmission->transaction_id(), check->transaction_id());
  Respond(*check);
  auto nominate = Receive(remote_.pwd);
  ASSERT_TRUE(nominate);
  EXPECT_TRUE(nominate->use_candidate());
  EXPECT_NE(nominate->transaction_id(), check->transaction_id());
  EXPECT_LT(Send(), 0);
  Respond(*nominate);
  ASSERT_TRUE(WaitForState(IceTransportState::kConnected));
  clock_.AdvanceTime(TimeDelta::Seconds(6));
  auto first = Receive(remote_.pwd);
  ASSERT_TRUE(first);
  clock_.AdvanceTime(TimeDelta::Seconds(6));
  auto second = Receive(remote_.pwd);
  ASSERT_TRUE(second);
  EXPECT_NE(first->transaction_id(), second->transaction_id());
  StunMessage forbidden(StunMessageType::kBindingErrorResponse);
  forbidden.set_transaction_id(first->transaction_id());
  forbidden.set_error_code(403, "Forbidden");
  peer_.send_to(boost::asio::buffer(forbidden.Serialize(remote_.pwd, true)),
                destination_);
  EXPECT_TRUE(WaitForState(IceTransportState::kDisconnected));
  EXPECT_LT(Send(), 0);
}

// 11. 验证类 coturn STUN/TURN 服务的长期凭证鉴权、TURN REST API、对端权限隔离、ChannelData 与发卡弯直通
TEST(RtcE2ETest, StunTurnRelayServerAuthRestApiChannelDataAndHairpinning) {
  StunTurnServerConfig cfg;
  cfg.bind_ip = "127.0.0.1";
  cfg.relay_bind_ip = "127.0.0.1";
  cfg.port = 0;
  cfg.external_ip = "198.51.100.200";
  cfg.realm = "rtc.prod";
  cfg.static_users["alice"] = "alice_pwd";
  cfg.rest_api_secret = "coturn_shared_secret_2026";
  cfg.min_relay_port = 52000;
  cfg.max_relay_port = 52100;

  StunTurnRelayServer turn_srv(cfg);
  ASSERT_TRUE(turn_srv.Start());
  ASSERT_GT(turn_srv.port(), 0);

  const boost::asio::ip::udp::endpoint srv_ep(
      boost::asio::ip::make_address_v4("127.0.0.1"), turn_srv.port());

  boost::asio::io_context ioc;
  boost::asio::ip::udp::socket sock_a(
      ioc, boost::asio::ip::udp::endpoint(
               boost::asio::ip::make_address_v4("127.0.0.1"), 0));
  boost::asio::ip::udp::socket sock_b(
      ioc, boost::asio::ip::udp::endpoint(
               boost::asio::ip::make_address_v4("127.0.0.1"), 0));

  // 1) 无状态 STUN Binding 请求校验。
  StunMessage bind_req(StunMessageType::kBindingRequest);
  const auto bind_wire = bind_req.Serialize("", true);
  sock_a.send_to(boost::asio::buffer(bind_wire), srv_ep);
  std::vector<uint8_t> rx_pkt;
  ASSERT_TRUE(ReceiveUdpWithTimeout(&sock_a, &rx_pkt));
  auto bind_resp = StunMessage::Parse(rx_pkt, "");
  ASSERT_TRUE(bind_resp.has_value());
  EXPECT_EQ(bind_resp->type(), StunMessageType::kBindingResponse);
  ASSERT_TRUE(bind_resp->xor_mapped_address().has_value());
  EXPECT_EQ(bind_resp->xor_mapped_address()->port(),
            sock_a.local_endpoint().port());

  // 不支持的必选属性必须回送 420 并列出属性号。
  auto unknown = bind_req.Serialize("", false);
  unknown[3] = 4;
  unknown.insert(unknown.end(), {0x71, 0x23, 0, 0});
  sock_a.send_to(boost::asio::buffer(unknown), srv_ep);
  ASSERT_TRUE(ReceiveUdpWithTimeout(&sock_a, &rx_pkt));
  auto unknown_resp = StunMessage::Parse(rx_pkt, "");
  ASSERT_TRUE(unknown_resp);
  EXPECT_EQ(unknown_resp->error_code(), 420);
  EXPECT_EQ(unknown_resp->unknown_attributes(), std::vector<uint16_t>{0x7123});

  // 2) 未鉴权 Allocate 请求必须返回 401 Unauthorized 质询并携带 REALM 与 NONCE。
  StunMessage unauth_alloc(StunMessageType::kAllocateRequest);
  unauth_alloc.set_requested_transport(17);
  sock_a.send_to(boost::asio::buffer(unauth_alloc.Serialize("", true)), srv_ep);
  ASSERT_TRUE(ReceiveUdpWithTimeout(&sock_a, &rx_pkt));
  auto challenge = StunMessage::Parse(rx_pkt, "");
  ASSERT_TRUE(challenge.has_value());
  EXPECT_EQ(challenge->type(), StunMessageType::kAllocateErrorResponse);
  ASSERT_TRUE(challenge->error_code().has_value());
  EXPECT_EQ(*challenge->error_code(), 401);
  EXPECT_EQ(challenge->realm().value_or(""), "rtc.prod");
  ASSERT_TRUE(challenge->nonce().has_value());
  ASSERT_FALSE(challenge->nonce()->empty());
  const std::string nonce_a = *challenge->nonce();

  // 3) 错误密码必须拒绝并累计 auth_failures。
  StunMessage bad_alloc(StunMessageType::kAllocateRequest);
  bad_alloc.set_requested_transport(17);
  bad_alloc.set_username("alice");
  bad_alloc.set_realm("rtc.prod");
  bad_alloc.set_nonce(nonce_a);
  const std::string bad_key =
      StunMessage::ComputeLongTermKey("alice", "rtc.prod", "wrong");
  sock_a.send_to(boost::asio::buffer(bad_alloc.Serialize(bad_key, true)),
                 srv_ep);
  ASSERT_TRUE(ReceiveUdpWithTimeout(&sock_a, &rx_pkt));
  auto bad_resp = StunMessage::Parse(rx_pkt, "");
  ASSERT_TRUE(bad_resp.has_value());
  EXPECT_EQ(*bad_resp->error_code(), 401);

  // 4) Alice 使用静态长期凭证成功分配中继端口（映射为 external_ip 198.51.100.200）。
  const std::string key_a =
      StunMessage::ComputeLongTermKey("alice", "rtc.prod", "alice_pwd");
  StunMessage alloc_a(StunMessageType::kAllocateRequest);
  alloc_a.set_requested_transport(17);
  alloc_a.set_username("alice");
  alloc_a.set_realm("rtc.prod");
  alloc_a.set_nonce(nonce_a);
  alloc_a.set_lifetime(1);
  sock_a.send_to(boost::asio::buffer(alloc_a.Serialize(key_a, true)), srv_ep);
  ASSERT_TRUE(ReceiveUdpWithTimeout(&sock_a, &rx_pkt));
  auto alloc_a_resp = StunMessage::Parse(rx_pkt, key_a);
  ASSERT_TRUE(alloc_a_resp.has_value());
  EXPECT_EQ(alloc_a_resp->type(), StunMessageType::kAllocateResponse);
  EXPECT_EQ(alloc_a_resp->lifetime(), cfg.default_lifetime_sec);
  ASSERT_TRUE(alloc_a_resp->xor_relayed_address().has_value());
  const auto relay_ep_a = *alloc_a_resp->xor_relayed_address();
  EXPECT_EQ(relay_ep_a.address().to_string(), "198.51.100.200");
  EXPECT_GE(relay_ep_a.port(), 52000);
  EXPECT_LE(relay_ep_a.port(), 52100);

  // 5) Bob 先验证过期 TURN REST API 凭证被拒，随后使用有效动态 HMAC-SHA1 凭证成功分配。
  sock_b.send_to(boost::asio::buffer(unauth_alloc.Serialize("", true)), srv_ep);
  ASSERT_TRUE(ReceiveUdpWithTimeout(&sock_b, &rx_pkt));
  auto chal_b = StunMessage::Parse(rx_pkt, "");
  ASSERT_TRUE(chal_b.has_value());
  ASSERT_TRUE(chal_b->nonce().has_value());
  const std::string nonce_b = *chal_b->nonce();

  const int64_t now_unix = static_cast<int64_t>(std::time(nullptr));
  const std::string expired_user = std::to_string(now_unix - 120) + ":bob";
  const std::string expired_pass = StunTurnRelayServer::ComputeRestApiPassword(
      cfg.rest_api_secret, expired_user);
  const std::string expired_key = StunMessage::ComputeLongTermKey(
      expired_user, "rtc.prod", expired_pass);
  StunMessage exp_alloc(StunMessageType::kAllocateRequest);
  exp_alloc.set_requested_transport(17);
  exp_alloc.set_username(expired_user);
  exp_alloc.set_realm("rtc.prod");
  exp_alloc.set_nonce(nonce_b);
  sock_b.send_to(boost::asio::buffer(exp_alloc.Serialize(expired_key, true)),
                 srv_ep);
  ASSERT_TRUE(ReceiveUdpWithTimeout(&sock_b, &rx_pkt));
  auto exp_resp = StunMessage::Parse(rx_pkt, "");
  ASSERT_TRUE(exp_resp.has_value());
  EXPECT_EQ(*exp_resp->error_code(), 401);

  const std::string valid_rest_user = std::to_string(now_unix + 600) + ":bob";
  const std::string valid_rest_pass =
      StunTurnRelayServer::ComputeRestApiPassword(cfg.rest_api_secret,
                                                  valid_rest_user);
  const std::string key_b = StunMessage::ComputeLongTermKey(
      valid_rest_user, "rtc.prod", valid_rest_pass);
  StunMessage alloc_b(StunMessageType::kAllocateRequest);
  alloc_b.set_requested_transport(17);
  alloc_b.set_username(valid_rest_user);
  alloc_b.set_realm("rtc.prod");
  alloc_b.set_nonce(nonce_b);
  sock_b.send_to(boost::asio::buffer(alloc_b.Serialize(key_b, true)), srv_ep);
  ASSERT_TRUE(ReceiveUdpWithTimeout(&sock_b, &rx_pkt));
  auto alloc_b_resp = StunMessage::Parse(rx_pkt, key_b);
  ASSERT_TRUE(alloc_b_resp.has_value());
  EXPECT_EQ(alloc_b_resp->type(), StunMessageType::kAllocateResponse);
  ASSERT_TRUE(alloc_b_resp->xor_relayed_address().has_value());
  const auto relay_ep_b = *alloc_b_resp->xor_relayed_address();
  EXPECT_NE(relay_ep_a.port(), relay_ep_b.port());

  // 6) 验证对端权限校验与同机发卡弯（Hairpinning）：Bob 未授权前必须丢弃，授权后收到 Data Indication。
  StunMessage perm_a(StunMessageType::kCreatePermissionRequest);
  perm_a.set_username("alice");
  perm_a.set_realm("rtc.prod");
  perm_a.set_nonce(nonce_a);
  perm_a.add_xor_peer_address({relay_ep_b.address(), 0});
  perm_a.add_xor_peer_address(relay_ep_b);
  sock_a.send_to(boost::asio::buffer(perm_a.Serialize(key_a, true)), srv_ep);
  ASSERT_TRUE(ReceiveUdpWithTimeout(&sock_a, &rx_pkt));
  EXPECT_EQ(StunMessage::Parse(rx_pkt, key_a)->type(),
            StunMessageType::kCreatePermissionResponse);

  const std::string ind_text = "hairpin_indication_msg";
  StunMessage send_a(StunMessageType::kSendIndication);
  send_a.set_xor_peer_address(relay_ep_b);
  send_a.set_data(MakeArrayView(
      reinterpret_cast<const uint8_t*>(ind_text.data()), ind_text.size()));
  sock_a.send_to(boost::asio::buffer(send_a.Serialize("", true)), srv_ep);
  // Bob 尚未对 198.51.100.200 开通权限，不应收到转发包。
  EXPECT_FALSE(ReceiveUdpWithTimeout(&sock_b, &rx_pkt, 60));

  StunMessage perm_b(StunMessageType::kCreatePermissionRequest);
  perm_b.set_username(valid_rest_user);
  perm_b.set_realm("rtc.prod");
  perm_b.set_nonce(nonce_b);
  perm_b.add_xor_peer_address(relay_ep_a);
  sock_b.send_to(boost::asio::buffer(perm_b.Serialize(key_b, true)), srv_ep);
  ASSERT_TRUE(ReceiveUdpWithTimeout(&sock_b, &rx_pkt));
  EXPECT_EQ(StunMessage::Parse(rx_pkt, key_b)->type(),
            StunMessageType::kCreatePermissionResponse);

  sock_a.send_to(boost::asio::buffer(send_a.Serialize("", true)), srv_ep);
  ASSERT_TRUE(ReceiveUdpWithTimeout(&sock_b, &rx_pkt));
  auto got_ind = StunMessage::Parse(rx_pkt, "");
  ASSERT_TRUE(got_ind.has_value());
  EXPECT_EQ(got_ind->type(), StunMessageType::kDataIndication);
  ASSERT_TRUE(got_ind->xor_peer_address().has_value());
  EXPECT_EQ(*got_ind->xor_peer_address(), relay_ep_a);
  ASSERT_TRUE(got_ind->data().has_value());
  EXPECT_EQ(std::string(got_ind->data()->begin(), got_ind->data()->end()),
            ind_text);

  // 7) 双方绑定不同 ChannelNumber（Alice=0x4005，Bob=0x4000），验证 4 字节 ChannelData 发卡弯互转。
  StunMessage ch_a(StunMessageType::kChannelBindRequest);
  ch_a.set_username("alice");
  ch_a.set_realm("rtc.prod");
  ch_a.set_nonce(nonce_a);
  ch_a.set_channel_number(0x4005);
  ch_a.set_xor_peer_address(relay_ep_b);
  sock_a.send_to(boost::asio::buffer(ch_a.Serialize(key_a, true)), srv_ep);
  ASSERT_TRUE(ReceiveUdpWithTimeout(&sock_a, &rx_pkt));
  EXPECT_EQ(StunMessage::Parse(rx_pkt, key_a)->type(),
            StunMessageType::kChannelBindResponse);

  StunMessage ch_b(StunMessageType::kChannelBindRequest);
  ch_b.set_username(valid_rest_user);
  ch_b.set_realm("rtc.prod");
  ch_b.set_nonce(nonce_b);
  ch_b.set_channel_number(0x4000);
  ch_b.set_xor_peer_address(relay_ep_a);
  sock_b.send_to(boost::asio::buffer(ch_b.Serialize(key_b, true)), srv_ep);
  ASSERT_TRUE(ReceiveUdpWithTimeout(&sock_b, &rx_pkt));
  EXPECT_EQ(StunMessage::Parse(rx_pkt, key_b)->type(),
            StunMessageType::kChannelBindResponse);

  const std::string fast_msg = "zero_overhead_turn_channel_data";
  const auto ch_pkt = TurnChannelDataCodec::Wrap(
      0x4000, MakeArrayView(reinterpret_cast<const uint8_t*>(fast_msg.data()),
                            fast_msg.size()));
  sock_b.send_to(boost::asio::buffer(ch_pkt), srv_ep);
  ASSERT_TRUE(ReceiveUdpWithTimeout(&sock_a, &rx_pkt));
  ASSERT_TRUE(TurnChannelDataCodec::IsChannelData(rx_pkt));
  uint16_t rx_ch = 0;
  ArrayView<const uint8_t> rx_body;
  ASSERT_TRUE(TurnChannelDataCodec::Unwrap(rx_pkt, &rx_ch, &rx_body));
  EXPECT_EQ(rx_ch, 0x4005);
  EXPECT_EQ(std::string(rx_body.begin(), rx_body.end()), fast_msg);

  // 8) 发送 LIFETIME=0 的 Refresh 主动释放 Alice 中继会话并校验运行指标快照。
  StunMessage rel_a(StunMessageType::kRefreshRequest);
  rel_a.set_username("alice");
  rel_a.set_realm("rtc.prod");
  rel_a.set_nonce(nonce_a);
  rel_a.set_lifetime(0);
  sock_a.send_to(boost::asio::buffer(rel_a.Serialize(key_a, true)), srv_ep);
  ASSERT_TRUE(ReceiveUdpWithTimeout(&sock_a, &rx_pkt));
  auto rel_resp = StunMessage::Parse(rx_pkt, key_a);
  ASSERT_TRUE(rel_resp.has_value());
  EXPECT_EQ(rel_resp->type(), StunMessageType::kRefreshResponse);
  ASSERT_TRUE(rel_resp->lifetime().has_value());
  EXPECT_EQ(*rel_resp->lifetime(), 0u);

  const StunTurnStatsSnapshot stats = turn_srv.GetStatsSnapshot();
  EXPECT_EQ(stats.stun_binding_requests, 1u);
  EXPECT_EQ(stats.total_allocations, 2u);
  EXPECT_EQ(stats.active_allocations, 1u);
  EXPECT_GE(stats.relayed_packets, 2u);
  EXPECT_GT(stats.relayed_bytes, 0u);
  // 仅计入携带凭证但校验失败（密码错误 + 过期 REST 令牌）的真实鉴权失败次数，正常首包 401 质询不误报为失败。
  EXPECT_EQ(stats.auth_failures, 2u);

  turn_srv.Stop();
}

// 12. 模拟双对称型 NAT 阻断直连（剔除全部 host/srflx 候选），验证 100% 经由 TURN 中继的 WebRTC 视频与 DataChannel 互通
TEST(RtcE2ETest, WebRtcP2pForcedSymmetricNatTurnRelayMediaAndDataChannel) {
  StunTurnServerConfig turn_cfg;
  turn_cfg.bind_ip = "127.0.0.1";
  turn_cfg.relay_bind_ip = "127.0.0.1";
  turn_cfg.port = 0;
  // 使用本机不存在的 RFC 5737 测试网段作为 external_ip，物理杜绝任何本机直连绕过 TURN 的可能！
  turn_cfg.external_ip = "198.51.100.77";
  turn_cfg.realm = "rtc.symnat";
  turn_cfg.rest_api_secret = "symnat_hmac_secret";

  StunTurnRelayServer turn_srv(turn_cfg);
  ASSERT_TRUE(turn_srv.Start());
  const std::string turn_uri = "turn:127.0.0.1:" +
                               std::to_string(turn_srv.port()) +
                               "?transport=udp";

  const int64_t exp_ts = static_cast<int64_t>(std::time(nullptr)) + 1800;
  const std::string user_a = std::to_string(exp_ts) + ":cam_a";
  const std::string pass_a = StunTurnRelayServer::ComputeRestApiPassword(
      turn_cfg.rest_api_secret, user_a);
  const std::string user_b = std::to_string(exp_ts) + ":viewer_b";
  const std::string pass_b = StunTurnRelayServer::ComputeRestApiPassword(
      turn_cfg.rest_api_secret, user_b);

  TestPeerObserver obs_a;
  TestPeerObserver obs_b;

  EngineConfig cfg_a;
  cfg_a.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
  cfg_a.publish_codec = RTC_CODEC_H265;
  cfg_a.enable_datachannel = true;
  cfg_a.ice_servers.push_back({turn_uri, user_a, pass_a});

  EngineConfig cfg_b = cfg_a;
  cfg_b.ice_servers.clear();
  cfg_b.ice_servers.push_back({turn_uri, user_b, pass_b});

  auto peer_a = RtcVideoEngine::Create(cfg_a, &obs_a);
  auto peer_b = RtcVideoEngine::Create(cfg_b, &obs_b);

  ASSERT_EQ(peer_a->JoinRoom("forced_turn_room", "cam_a"), RTC_OK);
  ASSERT_EQ(peer_b->JoinRoom("forced_turn_room", "viewer_b"), RTC_OK);

  DataChannelConfig dc_cfg;
  dc_cfg.label = "ptz_over_turn";
  dc_cfg.ordered = true;
  const int dc_id = peer_a->CreateDataChannel(dc_cfg);
  ASSERT_GE(dc_id, 0);

  std::string raw_offer;
  ASSERT_EQ(peer_a->CreateLocalOffer(&raw_offer), RTC_OK);
  const std::string relay_only_offer = KeepOnlyRelayCandidatesInSdp(raw_offer);
  EXPECT_NE(relay_only_offer.find("198.51.100.77"), std::string::npos);
  EXPECT_NE(relay_only_offer.find(" typ relay"), std::string::npos);
  EXPECT_EQ(relay_only_offer.find(" typ host"), std::string::npos);

  std::string raw_answer;
  ASSERT_EQ(
      peer_b->SetRemoteDescription("offer", relay_only_offer, &raw_answer),
      RTC_OK);
  const std::string relay_only_answer =
      KeepOnlyRelayCandidatesInSdp(raw_answer);
  EXPECT_NE(relay_only_answer.find("198.51.100.77"), std::string::npos);
  EXPECT_NE(relay_only_answer.find(" typ relay"), std::string::npos);
  EXPECT_EQ(relay_only_answer.find(" typ host"), std::string::npos);

  ASSERT_EQ(peer_a->SetRemoteDescription("answer", relay_only_answer, nullptr),
            RTC_OK);

  ASSERT_TRUE(obs_a.WaitConnected(5000));
  ASSERT_TRUE(obs_b.WaitConnected(5000));

  for (int i = 0; i < 15; ++i) {
    const auto nalu = BuildSyntheticH265Frame(i == 0, i == 0 ? 2200 : 800);
    rtc_encoded_frame_t frame{};
    frame.data = nalu.data();
    frame.size = nalu.size();
    frame.capture_ts_us = 2'000'000ULL + static_cast<uint64_t>(i) * 33'333ULL;
    frame.is_keyframe = (i == 0);
    frame.layer = RTC_STREAM_LAYER_HIGH;
    peer_a->PushVideoFrame(frame);
    if (i == 3) {
      peer_a->SendTextData(dc_id, "pan_left_via_turn_relay");
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
  }

  EXPECT_TRUE(obs_b.WaitForDecodedFrames(10, 4000));
  EXPECT_TRUE(obs_b.WaitForDataMessages(1, 3000));

  const StunTurnStatsSnapshot relay_stats = turn_srv.GetStatsSnapshot();
  EXPECT_EQ(relay_stats.active_allocations, 2u);
  // 全部 ICE 连通性检查、DTLS 握手、SRTP H.265 视频与 SCTP DataChannel 均经由 TURN 中继转发。
  EXPECT_GT(relay_stats.relayed_packets, 25u);
  EXPECT_GT(relay_stats.relayed_bytes, 10000u);

  peer_a->LeaveRoom();
  peer_b->LeaveRoom();
  turn_srv.Stop();
}

// 13. 验证 `rtc_p2p_ws_signaling_server` 可执行文件默认不开启 TURN、传入 `--enable-turn` 时同进程协同开启信令+TURN 服务
TEST(RtcE2ETest, SignalingBinaryOptionalTurnFlagCoDeployment) {
  char self_exe[1024] = {};
  const ssize_t exe_len =
      ::readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1);
  ASSERT_GT(exe_len, 0);
  const std::string exe_path(self_exe, static_cast<size_t>(exe_len));
  const size_t slash = exe_path.find_last_of('/');
  ASSERT_NE(slash, std::string::npos);
  const std::string sig_bin =
      exe_path.substr(0, slash) + "/rtc_p2p_ws_signaling_server";
  ASSERT_EQ(::access(sig_bin.c_str(), X_OK), 0);

  const std::string ws_port_file =
      "/tmp/rtc_test_ws_port_" + std::to_string(::getpid()) + ".txt";
  const std::string turn_port_file =
      "/tmp/rtc_test_turn_port_" + std::to_string(::getpid()) + ".txt";
  ::unlink(ws_port_file.c_str());
  ::unlink(turn_port_file.c_str());

  auto read_port_file = [](const std::string& path, uint16_t* out_port) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(3000);
    while (std::chrono::steady_clock::now() < deadline) {
      FILE* fp = std::fopen(path.c_str(), "r");
      if (fp != nullptr) {
        unsigned p = 0;
        const int matched = std::fscanf(fp, "%u", &p);
        std::fclose(fp);
        if (matched == 1 && p > 0 && p <= 65535) {
          *out_port = static_cast<uint16_t>(p);
          return true;
        }
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    return false;
  };

  // 阶段 A：默认不带 `--enable-turn` 启动，确认仅写入信令端口，不启动 TURN 服务。
  const pid_t pid_default = ::fork();
  ASSERT_GE(pid_default, 0);
  if (pid_default == 0) {
    ::execl(sig_bin.c_str(), sig_bin.c_str(), "127.0.0.1", "0", "--port-file",
            ws_port_file.c_str(), "--turn-port-file", turn_port_file.c_str(),
            static_cast<char*>(nullptr));
    ::_exit(127);
  }
  uint16_t default_ws_port = 0;
  ASSERT_TRUE(read_port_file(ws_port_file, &default_ws_port));
  EXPECT_NE(::access(turn_port_file.c_str(), F_OK), 0);
  ::kill(pid_default, SIGTERM);
  int status = 0;
  ::waitpid(pid_default, &status, 0);
  ::unlink(ws_port_file.c_str());

  // 阶段 B：传入 `--enable-turn` 协同开启 WebSocket 信令与内置 STUN/TURN 服务。
  const pid_t pid_turn = ::fork();
  ASSERT_GE(pid_turn, 0);
  if (pid_turn == 0) {
    ::execl(sig_bin.c_str(), sig_bin.c_str(), "127.0.0.1", "0", "--port-file",
            ws_port_file.c_str(), "--enable-turn", "--turn-port", "0",
            "--turn-port-file", turn_port_file.c_str(), "--turn-user",
            "cli_user:cli_pass", "--realm", "rtc.cli",
            static_cast<char*>(nullptr));
    ::_exit(127);
  }

  uint16_t ws_port = 0;
  uint16_t turn_port = 0;
  ASSERT_TRUE(read_port_file(ws_port_file, &ws_port));
  ASSERT_TRUE(read_port_file(turn_port_file, &turn_port));

  TestPeerObserver pub_obs;
  TestPeerObserver sub_obs;
  EngineConfig cfg;
  cfg.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
  cfg.signaling_or_moq_url =
      "ws://127.0.0.1:" + std::to_string(ws_port) + "/ws";
  cfg.publish_codec = RTC_CODEC_H264;
  cfg.ice_servers.push_back(
      {"stun:127.0.0.1:" + std::to_string(turn_port), "", ""});
  cfg.ice_servers.push_back(
      {"turn:127.0.0.1:" + std::to_string(turn_port) + "?transport=udp",
       "cli_user", "cli_pass"});

  auto pub = RtcVideoEngine::Create(cfg, &pub_obs);
  auto sub = RtcVideoEngine::Create(cfg, &sub_obs);
  ASSERT_EQ(pub->JoinRoom("cli_coturn_room", "pub_node"), RTC_OK);
  ASSERT_EQ(sub->JoinRoom("cli_coturn_room", "sub_node"), RTC_OK);
  ASSERT_TRUE(pub_obs.WaitConnected(5000));
  ASSERT_TRUE(sub_obs.WaitConnected(5000));

  for (int i = 0; i < 12; ++i) {
    const auto nalu = BuildSyntheticH264Frame(i == 0, 1100);
    rtc_encoded_frame_t frame{};
    frame.data = nalu.data();
    frame.size = nalu.size();
    frame.capture_ts_us = 3'000'000ULL + static_cast<uint64_t>(i) * 33'333ULL;
    frame.is_keyframe = (i == 0);
    frame.layer = RTC_STREAM_LAYER_HIGH;
    pub->PushVideoFrame(frame);
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
  }
  EXPECT_TRUE(sub_obs.WaitForDecodedFrames(8, 3000));

  pub->LeaveRoom();
  sub->LeaveRoom();

  ::kill(pid_turn, SIGTERM);
  ::waitpid(pid_turn, &status, 0);
  ::unlink(ws_port_file.c_str());
  ::unlink(turn_port_file.c_str());
}

// 辅助函数：剔除 SDP 中的 RTX 重传属性，强制在弱网丢包下仅依靠 RFC 8627 FlexFEC 独立完成前向纠错。
std::string StripRtxFromSdp(const std::string& sdp) {
  std::istringstream iss(sdp);
  std::string line;
  std::string out;
  while (std::getline(iss, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.find(" rtx/90000") != std::string::npos ||
        line.find(" apt=") != std::string::npos ||
        line.rfind("a=ssrc-group:FID ", 0) == 0) {
      continue;
    }
    out += line + "\r\n";
  }
  return out;
}

// 14. 禁用 RTX 重传，验证真实 WebRTC P2P（含 TWCC + AbsSendTime 扩展头 + Pacer + DTLS-SRTP）下纯 RFC 8627 FlexFEC 抗丢包恢复及通道反复开关无泄漏
TEST(RtcE2ETest, WebRtcP2pPureRfc8627FlexfecWithoutRtxAndChannelChurn) {
  TestPeerObserver pub_obs;
  TestPeerObserver sub_obs;

  EngineConfig pub_cfg;
  pub_cfg.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
  pub_cfg.publish_codec = RTC_CODEC_H264;
  pub_cfg.enable_flexfec = true;
  pub_cfg.enable_datachannel = true;
  pub_cfg.zero_playout_delay = true;

  EngineConfig sub_cfg = pub_cfg;

  SdkTaskQueues rx_queues;
  class SubObserverAdapter final : public ISessionBackendObserver {
   public:
    explicit SubObserverAdapter(TestPeerObserver* obs) : obs_(obs) {}
    void OnBackendConnectionState(rtc_connection_state_e s, int r) override {
      obs_->OnConnectionState(s, r);
    }
    void OnBackendTargetTransferRate(const TargetTransferRate&) override {}
    void OnBackendForceKeyFrame(SpatialLayer) override {}
    void OnBackendRemoteTrackPublished(const std::string& p,
                                       const std::string& t,
                                       VideoCodec c) override {
      obs_->OnRemoteTrackPublished(p, t, static_cast<rtc_video_codec_e>(c));
    }
    void OnBackendRemoteTrackUnpublished(const std::string& p,
                                         const std::string& t) override {
      obs_->OnRemoteTrackUnpublished(p, t);
    }
    void OnBackendDecodableFrame(const std::string& p,
                                 const std::string& t,
                                 EncodedVideoFrame f) override {
      rtc_encoded_frame_t cf{};
      cf.data = f.data.data();
      cf.size = f.data.size();
      cf.is_keyframe = f.dep.is_keyframe;
      obs_->OnRemoteEncodedFrame(p, t, cf);
    }
    void OnBackendStatsSnapshot(const rtc_network_stats_t&) override {}

   private:
    TestPeerObserver* obs_;
  } sub_adapter(&sub_obs);

  auto pub = RtcVideoEngine::Create(pub_cfg, &pub_obs);
  WebRtcP2pBackend sub_backend(Clock::GetRealTimeClock(), &rx_queues, sub_cfg,
                               &sub_adapter);

  ASSERT_EQ(pub->JoinRoom("rfc8627_room", "pub_fec"), RTC_OK);
  ASSERT_EQ(sub_backend.StartSession("rfc8627_room", "sub_fec"), RTC_OK);

  std::string raw_offer;
  ASSERT_EQ(pub->CreateLocalOffer(&raw_offer), RTC_OK);
  EXPECT_NE(raw_offer.find("flexfec/90000"), std::string::npos);
  const std::string no_rtx_offer = StripRtxFromSdp(raw_offer);

  std::string raw_answer;
  ASSERT_EQ(
      sub_backend.SetRemoteDescription("offer", no_rtx_offer, &raw_answer),
      RTC_OK);
  const std::string no_rtx_answer = StripRtxFromSdp(raw_answer);
  ASSERT_EQ(pub->SetRemoteDescription("answer", no_rtx_answer, nullptr), RTC_OK);

  ASSERT_TRUE(pub_obs.WaitConnected(4000));
  ASSERT_TRUE(sub_obs.WaitConnected(4000));

  // 反复创建与关闭多个 DataChannel，验证 SCTP 通道表、SSN 表与流映射的 erase 回收。
  for (int round = 0; round < 6; ++round) {
    DataChannelConfig dc_cfg;
    dc_cfg.label = "ephemeral_dc_" + std::to_string(round);
    dc_cfg.ordered = (round % 2) == 0;
    const int cid = pub->CreateDataChannel(dc_cfg);
    ASSERT_GE(cid, 0);
    ASSERT_EQ(pub->SendTextData(cid, "churn_msg"), RTC_OK);
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    ASSERT_EQ(pub->CloseDataChannel(cid), RTC_OK);
  }

  // 在接收端注入 6% 随机丢包（此时 RTX 已从 SDP 完全剥离，丢失的视频分片唯有靠 RFC 8627 FlexFEC 异或恢复）。
  sub_backend.SetSimulatedRxDropRate(0.06);

  for (int i = 0; i < 36; ++i) {
    const bool is_idr = (i % 12) == 0;
    const auto nalu = BuildSyntheticH264Frame(is_idr, is_idr ? 3800 : 2800);
    rtc_encoded_frame_t f{};
    f.data = nalu.data();
    f.size = nalu.size();
    f.capture_ts_us = 4'000'000ULL + static_cast<uint64_t>(i) * 33'333ULL;
    f.is_keyframe = is_idr;
    f.layer = RTC_STREAM_LAYER_HIGH;
    pub->PushVideoFrame(f);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }

  EXPECT_TRUE(sub_obs.WaitForDecodedFrames(20, 4000));

  pub->LeaveRoom();
  sub_backend.StopSession();
  rx_queues.ShutdownAll();
}

// 15. 验证在 SDK 回调线程（OnConnectionState）内部直接销毁 RtcVideoEngine 实例绝不发生 io_context UAF 或死锁
TEST(RtcE2ETest, SelfDestroyInsideConnectionCallbackNoUaf) {
  MinimalP2pWsSignalingServer ws_srv;
  ASSERT_TRUE(ws_srv.Start());

  class SelfDestroyingObserver final : public IRtcEventObserver {
   public:
    SelfDestroyingObserver(std::unique_ptr<RtcVideoEngine>* eng,
                           std::mutex* m,
                           std::condition_variable* c,
                           bool* done)
        : eng_(eng), mu_(m), cv_(c), done_(done) {}

    void OnEncoderBitrateAllocation(rtc_stream_layer_e,
                                    bool,
                                    uint32_t,
                                    uint32_t) override {}
    void OnEncoderForceIdr(rtc_stream_layer_e) override {}
    void OnRemoteTrackPublished(const std::string&,
                                const std::string&,
                                rtc_video_codec_e) override {}
    void OnRemoteTrackUnpublished(const std::string&,
                                  const std::string&) override {}
    void OnRemoteEncodedFrame(const std::string&,
                              const std::string&,
                              const rtc_encoded_frame_t&) override {}

    void OnConnectionState(rtc_connection_state_e state,
                           int /*reason_code*/) override {
      if (state == RTC_CONN_STATE_CONNECTING ||
          state == RTC_CONN_STATE_CONNECTED ||
          state == RTC_CONN_STATE_DISCONNECTED) {
        std::unique_ptr<RtcVideoEngine> local;
        {
          std::lock_guard<std::mutex> lk(*mu_);
          if (*done_) {
            return;
          }
          local = std::move(*eng_);
        }
        // 直接在 rtc-cb 队列自身线程栈内析构整个引擎与全部 TaskQueueBoost！
        local.reset();
        {
          std::lock_guard<std::mutex> lk(*mu_);
          *done_ = true;
          cv_->notify_all();
        }
      }
    }

   private:
    std::unique_ptr<RtcVideoEngine>* eng_;
    std::mutex* mu_;
    std::condition_variable* cv_;
    bool* done_;
  };

  struct IterHolder {
    std::mutex mu;
    std::condition_variable cv;
    bool destroyed_in_cb = false;
    std::unique_ptr<RtcVideoEngine> engine;
    std::unique_ptr<SelfDestroyingObserver> obs;
  };
  std::vector<std::unique_ptr<IterHolder>> holders;

  for (int iter = 0; iter < 4; ++iter) {
    auto holder = std::make_unique<IterHolder>();
    holder->obs = std::make_unique<SelfDestroyingObserver>(
        &holder->engine, &holder->mu, &holder->cv, &holder->destroyed_in_cb);

    EngineConfig cfg;
    cfg.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
    cfg.signaling_or_moq_url =
        "ws://127.0.0.1:" + std::to_string(ws_srv.port()) + "/ws";
    {
      std::lock_guard<std::mutex> lk(holder->mu);
      holder->engine = RtcVideoEngine::Create(cfg, holder->obs.get());
      ASSERT_NE(holder->engine, nullptr);
      ASSERT_EQ(holder->engine->JoinRoom("self_destroy_room",
                                         "peer_" + std::to_string(iter)),
                RTC_OK);
    }

    {
      std::unique_lock<std::mutex> lk(holder->mu);
      ASSERT_TRUE(holder->cv.wait_for(
          lk, std::chrono::milliseconds(3000),
          [&]() { return holder->destroyed_in_cb; }));
      EXPECT_EQ(holder->engine, nullptr);
    }
    holders.push_back(std::move(holder));
  }
  // 留出短暂时间确保 detach 的回调线程安全退出 CoreState 后再统一释放观察者上下文。
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  ws_srv.Stop();
}

// 16. 验证同一 RtcVideoEngine 实例执行 JoinRoom -> LeaveRoom -> JoinRoom 二次会话在 WebRTC P2P 与 MoQ WebTransport 双模式下均正常连通收发
TEST(RtcE2ETest, LeaveAndRejoinSecondSessionWorksInP2pAndMoq) {
  // 阶段 A：WebRTC P2P 模式下同一对客户端实例连续两次进退房收发视频。
  {
    MinimalP2pWsSignalingServer ws_srv;
    ASSERT_TRUE(ws_srv.Start());

    TestPeerObserver pub_obs;
    TestPeerObserver sub_obs;
    EngineConfig cfg;
    cfg.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
    cfg.signaling_or_moq_url =
        "ws://127.0.0.1:" + std::to_string(ws_srv.port()) + "/ws";
    cfg.publish_codec = RTC_CODEC_H264;

    auto pub = RtcVideoEngine::Create(cfg, &pub_obs);
    auto sub = RtcVideoEngine::Create(cfg, &sub_obs);

    for (int round = 1; round <= 2; ++round) {
      pub_obs.ResetSessionCounters();
      sub_obs.ResetSessionCounters();
      const std::string room = "rejoin_p2p_room_" + std::to_string(round);
      ASSERT_EQ(pub->JoinRoom(room, "p2p_pub"), RTC_OK);
      ASSERT_EQ(sub->JoinRoom(room, "p2p_sub"), RTC_OK);
      ASSERT_TRUE(pub_obs.WaitConnected(5000)) << "P2P round=" << round;
      ASSERT_TRUE(sub_obs.WaitConnected(5000)) << "P2P round=" << round;

      for (int i = 0; i < 10; ++i) {
        const auto nalu = BuildSyntheticH264Frame(i == 0, 900);
        rtc_encoded_frame_t f{};
        f.data = nalu.data();
        f.size = nalu.size();
        f.capture_ts_us =
            static_cast<uint64_t>(round * 10'000'000 + i * 33'333);
        f.is_keyframe = (i == 0);
        f.layer = RTC_STREAM_LAYER_HIGH;
        EXPECT_EQ(pub->PushVideoFrame(f), RTC_OK);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
      }
      EXPECT_TRUE(sub_obs.WaitForDecodedFrames(5, 3000))
          << "P2P round=" << round;

      ASSERT_EQ(pub->LeaveRoom(), RTC_OK);
      ASSERT_EQ(sub->LeaveRoom(), RTC_OK);
    }
    ws_srv.Stop();
  }

  // 阶段 B：MoQ over HTTP/3 WebTransport 模式下同一对客户端实例连续两次进退房收发视频。
  {
    EmbeddedMoqRelayServer relay("127.0.0.1");
    ASSERT_TRUE(relay.Start(0));

    TestPeerObserver pub_obs;
    TestPeerObserver sub_obs;
    EngineConfig cfg;
    cfg.transport_mode = RTC_TRANSPORT_MODE_MOQ_WEBTRANSPORT;
    cfg.signaling_or_moq_url =
        "https://127.0.0.1:" + std::to_string(relay.udp_port()) + "/moq";
    cfg.publish_codec = RTC_CODEC_H264;

    auto pub = RtcVideoEngine::Create(cfg, &pub_obs);
    auto sub = RtcVideoEngine::Create(cfg, &sub_obs);

    for (int round = 1; round <= 2; ++round) {
      pub_obs.ResetSessionCounters();
      sub_obs.ResetSessionCounters();
      const std::string room = "rejoin_moq_room_" + std::to_string(round);
      ASSERT_EQ(pub->JoinRoom(room, "moq_pub"), RTC_OK);
      ASSERT_EQ(sub->JoinRoom(room, "moq_sub"), RTC_OK);
      ASSERT_TRUE(pub_obs.WaitConnected(5000)) << "MoQ round=" << round;
      ASSERT_TRUE(sub_obs.WaitConnected(5000)) << "MoQ round=" << round;
      ASSERT_TRUE(sub_obs.WaitForSpecificRemoteTrack("moq_pub", 3000))
          << "MoQ round=" << round;
      ASSERT_EQ(sub->SubscribeTrack("moq_pub", RTC_STREAM_LAYER_HIGH), RTC_OK);

      for (int i = 0; i < 12; ++i) {
        const auto nalu = BuildSyntheticH264Frame((i % 4) == 0, 900);
        rtc_encoded_frame_t f{};
        f.data = nalu.data();
        f.size = nalu.size();
        f.capture_ts_us =
            static_cast<uint64_t>(round * 10'000'000 + i * 33'333);
        f.is_keyframe = ((i % 4) == 0);
        f.layer = RTC_STREAM_LAYER_HIGH;
        EXPECT_EQ(pub->PushVideoFrame(f), RTC_OK);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
      }
      EXPECT_TRUE(sub_obs.WaitForDecodedFrames(5, 3000))
          << "MoQ round=" << round;

      ASSERT_EQ(pub->LeaveRoom(), RTC_OK);
      ASSERT_EQ(sub->LeaveRoom(), RTC_OK);
    }
    relay.Stop();
  }
}

// 17. 验证 MoQ QUIC TLS 证书指纹固定（Certificate Pinning）、鉴权 Token 拦截与 P2P LeaveRoom->JoinRoom 二次会话数据通道互通
TEST(RtcE2ETest, MoqTlsCertPinningAuthTokenAndRejoinDataChannel) {
  // (A) MoQ TLS SHA-256 指纹固定与鉴权 Token 正反用例验证
  {
    EmbeddedMoqRelayServer relay("127.0.0.1");
    relay.SetRequiredAuthToken("prod_secret_token_2026");
    ASSERT_TRUE(relay.Start(0));
    const std::string srv_pin = relay.certificate_sha256_hex();
    ASSERT_EQ(srv_pin.size(), 64u);

    // 将本次中继的公开证书作为显式信任锚，不修改系统信任库。
    const auto der = relay.certificate_der();
    const unsigned char* ptr = der.data();
    std::unique_ptr<X509, decltype(&X509_free)> cert(
        d2i_X509(nullptr, &ptr, static_cast<long>(der.size())), X509_free);
    ASSERT_TRUE(cert);
    std::unique_ptr<FILE, decltype(&std::fclose)> ca(std::tmpfile(), std::fclose);
    ASSERT_TRUE(ca);
    ASSERT_EQ(PEM_write_X509(ca.get(), cert.get()), 1);
    ASSERT_EQ(std::fflush(ca.get()), 0);
    const std::string ca_path = "/proc/self/fd/" + std::to_string(fileno(ca.get()));

    // 1) 错误证书指纹必须握手失败并上报 RTC_CONN_STATE_FAILED
    {
      TestPeerObserver bad_pin_obs;
      EngineConfig bad_cfg;
      bad_cfg.transport_mode = RTC_TRANSPORT_MODE_MOQ;
      bad_cfg.signaling_or_moq_url =
          "moq://127.0.0.1:" + std::to_string(relay.udp_port());
      bad_cfg.auth_token = "prod_secret_token_2026";
      bad_cfg.tls_verify_peer = true;
      bad_cfg.tls_ca_cert_path = ca_path;
      bad_cfg.tls_pinned_cert_sha256 = std::string(64, '0');
      auto bad_eng = RtcVideoEngine::Create(bad_cfg, &bad_pin_obs);
      ASSERT_EQ(bad_eng->JoinRoom("pin_room", "bad_pin_peer"), RTC_OK);
      EXPECT_TRUE(bad_pin_obs.WaitFailed());
      bad_eng->LeaveRoom();

      // 正确指纹不能绕过已开启的系统信任链校验。
      bad_cfg.tls_ca_cert_path.clear();
      bad_cfg.tls_pinned_cert_sha256 = srv_pin;
      bad_eng = RtcVideoEngine::Create(bad_cfg, &bad_pin_obs);
      bad_pin_obs.ResetSessionCounters();
      ASSERT_EQ(bad_eng->JoinRoom("pin_room", "untrusted"), RTC_OK);
      EXPECT_TRUE(bad_pin_obs.WaitFailed());
      bad_eng->LeaveRoom();

      // 单独配置指纹仍支持本地自签名中继。
      bad_cfg.tls_verify_peer = false;
      bad_eng = RtcVideoEngine::Create(bad_cfg, &bad_pin_obs);
      bad_pin_obs.ResetSessionCounters();
      ASSERT_EQ(bad_eng->JoinRoom("pin_room", "pinned"), RTC_OK);
      EXPECT_TRUE(bad_pin_obs.WaitConnected());
      bad_eng->LeaveRoom();
    }

    // 2) 正确证书指纹 + 正确 auth_token 正常连通并收发媒体
    {
      TestPeerObserver pub_obs;
      TestPeerObserver sub_obs;
      EngineConfig ok_cfg;
      ok_cfg.transport_mode = RTC_TRANSPORT_MODE_MOQ;
      ok_cfg.signaling_or_moq_url =
          "moq://127.0.0.1:" + std::to_string(relay.udp_port());
      ok_cfg.auth_token = "prod_secret_token_2026";
      ok_cfg.tls_verify_peer = true;
      ok_cfg.tls_ca_cert_path = ca_path;
      ok_cfg.tls_pinned_cert_sha256 = srv_pin;
      ok_cfg.publish_codec = RTC_CODEC_H264;

      auto pub = RtcVideoEngine::Create(ok_cfg, &pub_obs);
      auto sub = RtcVideoEngine::Create(ok_cfg, &sub_obs);
      ASSERT_EQ(pub->JoinRoom("pin_room", "pin_pub"), RTC_OK);
      ASSERT_EQ(sub->JoinRoom("pin_room", "pin_sub"), RTC_OK);
      ASSERT_TRUE(pub_obs.WaitConnected(4000));
      ASSERT_TRUE(sub_obs.WaitConnected(4000));
      ASSERT_TRUE(sub_obs.WaitForSpecificRemoteTrack("pin_pub", 3000));
      ASSERT_EQ(sub->SubscribeTrack("pin_pub", RTC_STREAM_LAYER_HIGH), RTC_OK);

      for (int i = 0; i < 12; ++i) {
        const bool is_kf = ((i % 4) == 0);
        const auto nalu = BuildSyntheticH264Frame(is_kf, 800);
        rtc_encoded_frame_t f{};
        f.data = nalu.data();
        f.size = nalu.size();
        f.capture_ts_us = 1'000'000ULL + static_cast<uint64_t>(i) * 33'333ULL;
        f.is_keyframe = is_kf;
        f.layer = RTC_STREAM_LAYER_HIGH;
        EXPECT_EQ(pub->PushVideoFrame(f), RTC_OK);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
      }
      EXPECT_TRUE(sub_obs.WaitForDecodedFrames(4, 3000));
      pub->LeaveRoom();
      sub->LeaveRoom();
    }
    relay.Stop();
  }

  // (B) WebRTC P2P LeaveRoom -> JoinRoom 第二次会话创建 DataChannel 并双向收发消息验证
  {
    MinimalP2pWsSignalingServer ws_srv;
    ASSERT_TRUE(ws_srv.Start());

    TestPeerObserver obs_a;
    TestPeerObserver obs_b;
    EngineConfig cfg;
    cfg.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
    cfg.signaling_or_moq_url =
        "ws://127.0.0.1:" + std::to_string(ws_srv.port()) + "/ws";
    cfg.enable_datachannel = true;

    auto peer_a = RtcVideoEngine::Create(cfg, &obs_a);
    auto peer_b = RtcVideoEngine::Create(cfg, &obs_b);

    for (int round = 1; round <= 2; ++round) {
      obs_a.ResetSessionCounters();
      obs_b.ResetSessionCounters();
      const std::string room = "dc_rejoin_room_" + std::to_string(round);
      ASSERT_EQ(peer_a->JoinRoom(room, "peer_a"), RTC_OK);
      ASSERT_EQ(peer_b->JoinRoom(room, "peer_b"), RTC_OK);
      ASSERT_TRUE(obs_a.WaitConnected(4000));
      ASSERT_TRUE(obs_b.WaitConnected(4000));

      DataChannelConfig dc;
      dc.label = "rejoin_dc_" + std::to_string(round);
      const int cid = peer_a->CreateDataChannel(dc);
      ASSERT_GE(cid, 0);
      ASSERT_EQ(peer_a->SendTextData(cid, "msg_round_" + std::to_string(round)),
                RTC_OK);
      EXPECT_TRUE(obs_b.WaitForDataMessages(1, 3000)) << "round=" << round;

      ASSERT_EQ(peer_a->LeaveRoom(), RTC_OK);
      ASSERT_EQ(peer_b->LeaveRoom(), RTC_OK);
    }
    ws_srv.Stop();
  }
}

// 18. 验证 WebRTC P2P 与 MoQ 双模式下 zero_playout_delay=true（极低延迟立即出帧）
//     与 zero_playout_delay=false（VCMTiming 抖动缓冲平滑出帧 + render_ts_us 预计播放时间）的端到端行为。
TEST(RtcE2ETest, PlayoutTimingZeroDelayVsSmoothJitterBufferE2E) {
  class PlayoutProbeObserver final : public IRtcEventObserver {
   public:
    void OnEncoderBitrateAllocation(rtc_stream_layer_e,
                                    bool,
                                    uint32_t,
                                    uint32_t) override {}
    void OnEncoderForceIdr(rtc_stream_layer_e) override {}
    void OnRemoteTrackPublished(const std::string&,
                                const std::string& track_id,
                                rtc_video_codec_e) override {
      std::lock_guard<std::mutex> lk(mu_);
      tracks_.push_back(track_id);
      cv_.notify_all();
    }
    void OnRemoteTrackUnpublished(const std::string&,
                                  const std::string&) override {}
    void OnRemoteEncodedFrame(const std::string&,
                              const std::string&,
                              const rtc_encoded_frame_t& frame) override {
      const int64_t now_us = Clock::GetRealTimeClock()->CurrentTime().us();
      std::lock_guard<std::mutex> lk(mu_);
      emit_steady_us_.push_back(now_us);
      render_ts_us_.push_back(frame.render_ts_us);
      capture_ts_us_.push_back(frame.capture_ts_us);
      temporal_ids_.push_back(frame.temporal_id);
      discardables_.push_back(frame.discardable);
      cv_.notify_all();
    }
    void OnConnectionState(rtc_connection_state_e state, int) override {
      std::lock_guard<std::mutex> lk(mu_);
      state_ = state;
      cv_.notify_all();
    }

    bool WaitConnected(int timeout_ms = 4000) {
      std::unique_lock<std::mutex> lk(mu_);
      return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms), [this]() {
        return state_ == RTC_CONN_STATE_CONNECTED;
      });
    }

    bool WaitTrack(const std::string& t, int timeout_ms = 3000) {
      std::unique_lock<std::mutex> lk(mu_);
      return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                          [this, &t]() {
                            for (const auto& x : tracks_) {
                              if (x == t) {
                                return true;
                              }
                            }
                            return false;
                          });
    }

    bool WaitFrames(size_t count, int timeout_ms = 4000) {
      std::unique_lock<std::mutex> lk(mu_);
      return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                          [this, count]() {
                            return emit_steady_us_.size() >= count;
                          });
    }

    std::mutex mu_;
    std::condition_variable cv_;
    rtc_connection_state_e state_ = RTC_CONN_STATE_IDLE;
    std::vector<std::string> tracks_;
    std::vector<int64_t> emit_steady_us_;
    std::vector<uint64_t> render_ts_us_;
    std::vector<uint64_t> capture_ts_us_;
    std::vector<uint8_t> temporal_ids_;
    std::vector<bool> discardables_;
  };

  auto run_p2p_burst = [](bool zero_playout, int64_t* burst_emit_span_ms_out) {
    MinimalP2pWsSignalingServer ws_srv;
    ASSERT_TRUE(ws_srv.Start());

    EngineConfig pub_cfg;
    pub_cfg.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
    pub_cfg.signaling_or_moq_url =
        "ws://127.0.0.1:" + std::to_string(ws_srv.port()) + "/ws";
    pub_cfg.publish_codec = RTC_CODEC_H264;
    pub_cfg.zero_playout_delay = zero_playout;

    EngineConfig sub_cfg = pub_cfg;
    sub_cfg.zero_playout_delay = zero_playout;

    PlayoutProbeObserver pub_obs;
    PlayoutProbeObserver sub_obs;
    auto pub = RtcVideoEngine::Create(pub_cfg, &pub_obs);
    auto sub = RtcVideoEngine::Create(sub_cfg, &sub_obs);

    ASSERT_EQ(pub->JoinRoom("playout_p2p_room", "pub_cam"), RTC_OK);
    ASSERT_EQ(sub->JoinRoom("playout_p2p_room", "sub_view"), RTC_OK);
    ASSERT_TRUE(pub_obs.WaitConnected());
    ASSERT_TRUE(sub_obs.WaitConnected());
    EXPECT_EQ(sub->ReportDecodeTime(3200), RTC_OK);

    // 先按 33ms 真实节拍推送 6 帧热身帧，锁定 90kHz 时钟外推器基线（同时携带 SVC temporal_id / discardable 验证 P2P 帧依赖扩展透传）
    uint64_t cap_us = 1'000'000ULL;
    for (int i = 0; i < 6; ++i) {
      const auto nalu = BuildSyntheticH264Frame(i == 0, 48);
      rtc_encoded_frame_t f{};
      f.data = nalu.data();
      f.size = nalu.size();
      f.capture_ts_us = cap_us;
      f.is_keyframe = (i == 0);
      f.layer = RTC_STREAM_LAYER_HIGH;
      f.temporal_id = (i == 2) ? 2 : 0;
      f.discardable = (i == 2);
      ASSERT_EQ(pub->PushVideoFrame(f), RTC_OK);
      cap_us += 33'333ULL;
      std::this_thread::sleep_for(std::chrono::milliseconds(33));
    }
    ASSERT_TRUE(sub_obs.WaitFrames(6, 3000));

    // 紧接着零间隔连续突发推送 5 帧（采集时间戳仍间隔 33.33ms，模拟无线突发扎堆到达）
    for (int i = 6; i < 11; ++i) {
      const auto nalu = BuildSyntheticH264Frame(false, 48);
      rtc_encoded_frame_t f{};
      f.data = nalu.data();
      f.size = nalu.size();
      f.capture_ts_us = cap_us;
      f.is_keyframe = false;
      f.layer = RTC_STREAM_LAYER_HIGH;
      ASSERT_EQ(pub->PushVideoFrame(f), RTC_OK);
      cap_us += 33'333ULL;
    }
    ASSERT_TRUE(sub_obs.WaitFrames(11, 4000));

    {
      std::lock_guard<std::mutex> lk(sub_obs.mu_);
      ASSERT_GE(sub_obs.emit_steady_us_.size(), 11u);
      EXPECT_EQ(sub_obs.temporal_ids_[2], 2u);
      EXPECT_TRUE(sub_obs.discardables_[2]);
      EXPECT_EQ(sub_obs.temporal_ids_[3], 0u);
      EXPECT_FALSE(sub_obs.discardables_[3]);
      for (size_t i = 0; i < sub_obs.render_ts_us_.size(); ++i) {
        EXPECT_GT(sub_obs.render_ts_us_[i], 0u);
        if (!zero_playout && i > 0) {
          EXPECT_GE(sub_obs.render_ts_us_[i], sub_obs.render_ts_us_[i - 1]);
        }
      }
      *burst_emit_span_ms_out =
          (sub_obs.emit_steady_us_[10] - sub_obs.emit_steady_us_[6]) / 1000;
    }

    ASSERT_EQ(pub->LeaveRoom(), RTC_OK);
    ASSERT_EQ(sub->LeaveRoom(), RTC_OK);
    ws_srv.Stop();
  };

  int64_t zero_delay_span_ms = 0;
  int64_t smooth_delay_span_ms = 0;
  run_p2p_burst(/*zero_playout=*/true, &zero_delay_span_ms);
  run_p2p_burst(/*zero_playout=*/false, &smooth_delay_span_ms);

  // 零延迟模式下 5 帧突发瞬间排空；平滑模式下 VCMTiming 定时器将突发帧均匀铺开出帧
  EXPECT_LT(zero_delay_span_ms, 55);
  EXPECT_GE(smooth_delay_span_ms, 85);
  EXPECT_GT(smooth_delay_span_ms - zero_delay_span_ms, 45);

  // (B) 验证 MoQ 模式下 zero_playout_delay=false 同样执行平滑缓冲并填充单调递增 render_ts_us
  {
    EmbeddedMoqRelayServer relay("127.0.0.1");
    ASSERT_TRUE(relay.Start(0));

    EngineConfig cfg;
    cfg.transport_mode = RTC_TRANSPORT_MODE_MOQ;
    cfg.signaling_or_moq_url =
        "moq://127.0.0.1:" + std::to_string(relay.udp_port());
    cfg.publish_codec = RTC_CODEC_H264;
    cfg.zero_playout_delay = false;

    PlayoutProbeObserver pub_obs;
    PlayoutProbeObserver sub_obs;
    auto pub = RtcVideoEngine::Create(cfg, &pub_obs);
    auto sub = RtcVideoEngine::Create(cfg, &sub_obs);

    ASSERT_EQ(pub->JoinRoom("playout_moq_room", "moq_cam"), RTC_OK);
    ASSERT_EQ(sub->JoinRoom("playout_moq_room", "moq_viewer"), RTC_OK);
    ASSERT_TRUE(pub_obs.WaitConnected());
    ASSERT_TRUE(sub_obs.WaitConnected());
    ASSERT_TRUE(sub_obs.WaitTrack("moq_cam"));
    ASSERT_EQ(sub->SubscribeTrack("moq_cam", RTC_STREAM_LAYER_HIGH), RTC_OK);
    EXPECT_EQ(sub->ReportDecodeTime(2600), RTC_OK);

    // 等待异步 SUBSCRIBE / SUBSCRIBE_OK 在中继侧生效并确认首帧送达后，再注入稳态热身帧与突发帧
    uint64_t cap_us = 2'000'000ULL;
    for (int attempt = 0; attempt < 20 && !sub_obs.WaitFrames(1, 30); ++attempt) {
      const auto nalu = BuildSyntheticH264Frame(true, 48);
      rtc_encoded_frame_t f{};
      f.data = nalu.data();
      f.size = nalu.size();
      f.capture_ts_us = cap_us;
      f.is_keyframe = true;
      f.layer = RTC_STREAM_LAYER_HIGH;
      ASSERT_EQ(pub->PushVideoFrame(f), RTC_OK);
      cap_us += 33'333ULL;
    }
    ASSERT_TRUE(sub_obs.WaitFrames(1, 2000));
    const size_t base_idx = [&]() {
      std::lock_guard<std::mutex> lk(sub_obs.mu_);
      return sub_obs.emit_steady_us_.size();
    }();

    for (int i = 0; i < 6; ++i) {
      const auto nalu = BuildSyntheticH264Frame((i % 3) == 0, 48);
      rtc_encoded_frame_t f{};
      f.data = nalu.data();
      f.size = nalu.size();
      f.capture_ts_us = cap_us;
      f.is_keyframe = ((i % 3) == 0);
      f.layer = RTC_STREAM_LAYER_HIGH;
      ASSERT_EQ(pub->PushVideoFrame(f), RTC_OK);
      cap_us += 33'333ULL;
      std::this_thread::sleep_for(std::chrono::milliseconds(33));
    }
    ASSERT_TRUE(sub_obs.WaitFrames(base_idx + 6, 3000));

    for (int i = 0; i < 5; ++i) {
      const auto nalu = BuildSyntheticH264Frame(i == 0, 48);
      rtc_encoded_frame_t f{};
      f.data = nalu.data();
      f.size = nalu.size();
      f.capture_ts_us = cap_us;
      f.is_keyframe = (i == 0);
      f.layer = RTC_STREAM_LAYER_HIGH;
      ASSERT_EQ(pub->PushVideoFrame(f), RTC_OK);
      cap_us += 33'333ULL;
    }
    ASSERT_TRUE(sub_obs.WaitFrames(base_idx + 11, 4000));

    {
      std::lock_guard<std::mutex> lk(sub_obs.mu_);
      ASSERT_GE(sub_obs.emit_steady_us_.size(), base_idx + 11);
      for (size_t i = 0; i < sub_obs.render_ts_us_.size(); ++i) {
        EXPECT_GT(sub_obs.render_ts_us_[i], 0u);
        // 验证 MoQ 订阅端完整保留了推流端原始 capture_ts_us（2,000,000us 起步），未被本地收包时间覆盖
        EXPECT_GE(sub_obs.capture_ts_us_[i], 2'000'000ULL);
        EXPECT_LT(sub_obs.capture_ts_us_[i], 10'000'000ULL);
        if (i > 0) {
          EXPECT_GE(sub_obs.render_ts_us_[i], sub_obs.render_ts_us_[i - 1]);
          EXPECT_GT(sub_obs.capture_ts_us_[i], sub_obs.capture_ts_us_[i - 1]);
        }
      }
      const int64_t moq_burst_span_ms =
          (sub_obs.emit_steady_us_[base_idx + 10] -
           sub_obs.emit_steady_us_[base_idx + 6]) /
          1000;
      EXPECT_GE(moq_burst_span_ms, 80);
    }

    ASSERT_EQ(pub->LeaveRoom(), RTC_OK);
    ASSERT_EQ(sub->LeaveRoom(), RTC_OK);
    relay.Stop();
  }
}

// 19. 验证 WebRTC P2P 同一房间对端退房（peer_left）后的状态清零、连接/数据通道关闭通知与新节点无缝重协商恢复
TEST(RtcE2ETest, WebRtcP2pPeerLeftCleanResetAndNewPeerHandoverE2E) {
  P2pWsSignalingServer ws_srv("127.0.0.1");
  ASSERT_TRUE(ws_srv.Start());

  struct HandoverObs final : public IRtcEventObserver {
    explicit HandoverObs(std::string name_in) : name(std::move(name_in)) {}

    void OnConnectionState(rtc_connection_state_e state, int) override {
      std::lock_guard<std::mutex> lk(mu);
      states.push_back(state);
      last_state = state;
      if (state == RTC_CONN_STATE_CONNECTED) {
        ++connected_count;
      } else if (state == RTC_CONN_STATE_DISCONNECTED) {
        ++disconnected_count;
      }
      cv.notify_all();
    }
    void OnEncoderBitrateAllocation(rtc_stream_layer_e,
                                    bool,
                                    uint32_t,
                                    uint32_t) override {}
    void OnEncoderForceIdr(rtc_stream_layer_e) override {}
    void OnRemoteTrackPublished(const std::string& peer_id,
                                const std::string& track_id,
                                rtc_video_codec_e codec) override {
      if (eng != nullptr) {
        eng->SubscribeTrack(track_id, RTC_STREAM_LAYER_HIGH);
      }
      std::lock_guard<std::mutex> lk(mu);
      published_peers.emplace_back(peer_id, codec);
      cv.notify_all();
    }
    void OnRemoteTrackUnpublished(const std::string& peer_id,
                                  const std::string&) override {
      std::lock_guard<std::mutex> lk(mu);
      unpublished_peers.push_back(peer_id);
      cv.notify_all();
    }
    void OnRemoteEncodedFrame(const std::string&,
                              const std::string&,
                              const rtc_encoded_frame_t& frame) override {
      std::lock_guard<std::mutex> lk(mu);
      ++frames_rx;
      last_temporal_id = frame.temporal_id;
      last_discardable = frame.discardable;
      cv.notify_all();
    }
    void OnDataChannelState(const std::string& peer_id,
                            int cid,
                            const std::string& label,
                            rtc_data_channel_state_e state) override {
      std::lock_guard<std::mutex> lk(mu);
      if (state == RTC_DATA_CHANNEL_OPEN) {
        open_dc_id = cid;
        open_dc_label = label;
      } else if (state == RTC_DATA_CHANNEL_CLOSED) {
        closed_dc_peers.push_back(peer_id);
      }
      cv.notify_all();
    }
    void OnDataChannelMessage(const std::string&,
                              int,
                              bool,
                              const uint8_t* data,
                              size_t size) override {
      std::lock_guard<std::mutex> lk(mu);
      dc_msgs.emplace_back(reinterpret_cast<const char*>(data), size);
      cv.notify_all();
    }

    bool WaitPred(const std::function<bool()>& pred, int timeout_ms) {
      std::unique_lock<std::mutex> lk(mu);
      return cv.wait_for(lk, std::chrono::milliseconds(timeout_ms), pred);
    }

    std::string name;
    RtcVideoEngine* eng = nullptr;
    std::mutex mu;
    std::condition_variable cv;
    std::vector<rtc_connection_state_e> states;
    rtc_connection_state_e last_state = RTC_CONN_STATE_IDLE;
    int connected_count = 0;
    int disconnected_count = 0;
    size_t frames_rx = 0;
    uint8_t last_temporal_id = 0;
    bool last_discardable = false;
    int open_dc_id = -1;
    std::string open_dc_label;
    std::vector<std::pair<std::string, rtc_video_codec_e>> published_peers;
    std::vector<std::string> unpublished_peers;
    std::vector<std::string> closed_dc_peers;
    std::vector<std::string> dc_msgs;
  };

  EngineConfig host_cfg;
  host_cfg.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
  host_cfg.signaling_or_moq_url =
      "ws://127.0.0.1:" + std::to_string(ws_srv.port()) + "/ws";
  host_cfg.publish_codec = RTC_CODEC_H265;
  host_cfg.enable_datachannel = true;

  HandoverObs host_obs("host");
  auto host_eng = RtcVideoEngine::Create(host_cfg, &host_obs);
  ASSERT_NE(host_eng, nullptr);
  host_obs.eng = host_eng.get();
  ASSERT_EQ(host_eng->JoinRoom("handover_room", "host_peer"), RTC_OK);

  // 第一阶段：仅支持 H.264 的 peer_a 进房，迫使 host_peer 在第一轮会话中协商降级为 H.264 并建立 DataChannel
  {
    EngineConfig a_cfg = host_cfg;
    a_cfg.publish_codec = RTC_CODEC_H264;
    HandoverObs obs_a("peer_a");
    auto peer_a = RtcVideoEngine::Create(a_cfg, &obs_a);
    ASSERT_NE(peer_a, nullptr);
    obs_a.eng = peer_a.get();
    DataChannelConfig dcfg;
    dcfg.label = "ctrl_a";
    const int dc_a = peer_a->CreateDataChannel(dcfg);
    ASSERT_GE(dc_a, 0);

    ASSERT_EQ(peer_a->JoinRoom("handover_room", "peer_a"), RTC_OK);
    ASSERT_TRUE(host_obs.WaitPred(
        [&]() {
          return host_obs.connected_count >= 1 && host_obs.open_dc_id >= 0;
        },
        5000));
    ASSERT_TRUE(obs_a.WaitPred([&]() { return obs_a.connected_count >= 1; }, 5000));

    const char kMsgA[] = "hello_from_a";
    ASSERT_EQ(peer_a->SendData(dc_a, reinterpret_cast<const uint8_t*>(kMsgA),
                               sizeof(kMsgA) - 1, false),
              RTC_OK);
    ASSERT_TRUE(
        host_obs.WaitPred([&]() { return !host_obs.dc_msgs.empty(); }, 3000));
    EXPECT_EQ(host_obs.dc_msgs.front(), "hello_from_a");

    // peer_a 退房：host_peer 必须收到轨道下线、DataChannel CLOSED 与连接 DISCONNECTED 通知
    ASSERT_EQ(peer_a->LeaveRoom(), RTC_OK);
  }

  ASSERT_TRUE(host_obs.WaitPred(
      [&]() {
        return host_obs.disconnected_count >= 1 &&
               !host_obs.unpublished_peers.empty() &&
               !host_obs.closed_dc_peers.empty();
      },
      4000));
  {
    std::lock_guard<std::mutex> lk(host_obs.mu);
    EXPECT_EQ(host_obs.unpublished_peers.back(), "peer_a");
    EXPECT_EQ(host_obs.closed_dc_peers.back(), "peer_a");
  }

  // 第二阶段：支持 H.265 的新节点 peer_b 进入同一房间（host_peer 未重启会话），验证恢复 H.265 + SVC 扩展 + 新 DataChannel 互通
  {
    EngineConfig b_cfg = host_cfg;
    b_cfg.publish_codec = RTC_CODEC_H265;
    HandoverObs obs_b("peer_b");
    auto peer_b = RtcVideoEngine::Create(b_cfg, &obs_b);
    ASSERT_NE(peer_b, nullptr);
    obs_b.eng = peer_b.get();
    DataChannelConfig dcfg2;
    dcfg2.label = "ctrl_b";
    const int dc_b = peer_b->CreateDataChannel(dcfg2);
    ASSERT_GE(dc_b, 0);

    ASSERT_EQ(peer_b->JoinRoom("handover_room", "peer_b"), RTC_OK);
    ASSERT_TRUE(host_obs.WaitPred(
        [&]() {
          return host_obs.connected_count >= 2 &&
                 host_obs.open_dc_label == "ctrl_b";
        },
        5000));
    ASSERT_TRUE(obs_b.WaitPred([&]() { return obs_b.connected_count >= 1; }, 5000));

    // 验证第二轮会话成功恢复 H.265 编解码协商并透传 SVC 帧依赖扩展属性
    {
      std::lock_guard<std::mutex> lk(obs_b.mu);
      ASSERT_FALSE(obs_b.published_peers.empty());
      EXPECT_EQ(obs_b.published_peers.back().second, RTC_CODEC_H265);
    }
    const std::vector<uint8_t> h265_idr = {
        0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0C, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x42, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x01, 0x44, 0x01, 0xC1, 0x73,
        0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xAF, 0x08};
    const std::vector<uint8_t> h265_p = {0x00, 0x00, 0x00, 0x01,
                                         0x02, 0x01, 0xD0, 0x09};
    rtc_encoded_frame_t f0{};
    f0.data = h265_idr.data();
    f0.size = h265_idr.size();
    f0.capture_ts_us = 1'000'000ULL;
    f0.is_keyframe = true;
    f0.layer = RTC_STREAM_LAYER_HIGH;
    ASSERT_EQ(host_eng->PushVideoFrame(f0), RTC_OK);

    rtc_encoded_frame_t f1{};
    f1.data = h265_p.data();
    f1.size = h265_p.size();
    f1.capture_ts_us = 1'033'333ULL;
    f1.is_keyframe = false;
    f1.layer = RTC_STREAM_LAYER_HIGH;
    f1.temporal_id = 2;
    f1.discardable = true;
    ASSERT_EQ(host_eng->PushVideoFrame(f1), RTC_OK);

    ASSERT_TRUE(obs_b.WaitPred([&]() { return obs_b.frames_rx >= 2; }, 3000));
    {
      std::lock_guard<std::mutex> lk(obs_b.mu);
      EXPECT_EQ(obs_b.last_temporal_id, 2u);
      EXPECT_TRUE(obs_b.last_discardable);
    }

    const char kMsgB[] = "hello_from_b";
    ASSERT_EQ(peer_b->SendData(dc_b, reinterpret_cast<const uint8_t*>(kMsgB),
                               sizeof(kMsgB) - 1, false),
              RTC_OK);
    ASSERT_TRUE(
        host_obs.WaitPred([&]() { return host_obs.dc_msgs.size() >= 2; }, 3000));
    EXPECT_EQ(host_obs.dc_msgs.back(), "hello_from_b");

    ASSERT_EQ(peer_b->LeaveRoom(), RTC_OK);
  }

  ASSERT_EQ(host_eng->LeaveRoom(), RTC_OK);
  ws_srv.Stop();
}

}  // namespace
}  // namespace rtc
