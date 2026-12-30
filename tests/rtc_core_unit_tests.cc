#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include "api/units.h"
#include "modules/congestion_controller/goog_cc/goog_cc_controller.h"
#include "modules/congestion_controller/scream/scream_controller.h"
#include "modules/pacing/pacing_module.h"
#include "modules/rtp_rtcp/byte_io.h"
#include "modules/rtp_rtcp/flexfec_codec.h"
#include "modules/rtp_rtcp/rtcp_packets.h"
#include "modules/rtp_rtcp/rtp_packet.h"
#include "modules/rtp_rtcp/rtp_packet_history.h"
#include "modules/rtp_rtcp/rtp_video_packetizer.h"
#include "modules/video_coding/video_coding_module.h"
#include "moq/asio_quic_transport.h"
#include "moq/http3_webtransport.h"
#include "moq/moq_transport.h"
#include "p2p/stun_turn_ice.h"
#include "pc/dtls_srtp_transport.h"
#include "pc/sctp_data_channel.h"
#include "rtc_base/json_utils.h"
#include "rtc_base/logging.h"
#include "rtc_base/packet_slab_pool.h"
#include "rtc_base/pending_task_safety_flag.h"
#include "rtc_base/task_queue.h"
#include "rtc_base/time_utils.h"
#include "rtc_base/timestamp_extrapolator.h"

namespace rtc {
namespace {

// 0. 验证统一日志类（TaskQueue 标签、RingBufferLogSink、自定义 C++17 LogSink 与级别过滤）
TEST(LoggingTest, UnifiedLoggerTaskQueueTagAndSinks) {
  LogMessage::SetLogToStderr(false);
  LogMessage::SetMinLogSeverity(LoggingSeverity::kInfo);

  RingBufferLogSink ring_sink(8);
  LogMessage::AddLogSink(&ring_sink, LoggingSeverity::kInfo);

  class CustomSinkCapture final : public LogSink {
   public:
    void OnLogMessage(const LogEntryView& entry,
                      std::string_view /*formatted_line*/) override {
      ++count;
      last_queue = std::string(entry.queue_name);
      last_msg = std::string(entry.message);
    }
    int count = 0;
    std::string last_queue;
    std::string last_msg;
  } custom_cap;

  RtcVideoEngine::AddLogSink(&custom_cap, LoggingSeverity::kInfo);

  // 在 kInfo 阈值下，kVerbose 级别日志必须被过滤掉
  RTC_LOG(kVerbose) << "should_not_appear";
  EXPECT_EQ(ring_sink.Size(), 0u);
  EXPECT_EQ(custom_cap.count, 0);

  SdkTaskQueues queues;
  queues.worker()->Invoke([]() {
    RTC_LOG(kInfo) << "worker_pipeline_event=" << 42;
  });

  const auto lines = ring_sink.Snapshot();
  ASSERT_GE(lines.size(), 1u);
  EXPECT_NE(lines.back().find("[rtc-work]"), std::string::npos);
  EXPECT_NE(lines.back().find("worker_pipeline_event=42"), std::string::npos);

  EXPECT_EQ(custom_cap.last_queue, "rtc-work");
  EXPECT_EQ(custom_cap.last_msg, "worker_pipeline_event=42");

  RtcVideoEngine::RemoveLogSink(&custom_cap);
  LogMessage::RemoveLogSink(&ring_sink);
  LogMessage::SetLogToStderr(true);
}

// 1. 验证 TaskQueue 五域线程隔离、SequenceChecker 以及 ScopedTaskSafety 零释放后使用（UAF）保护
TEST(RtcBaseTest, TaskQueueIsolationAndSafetyFlag) {
  SdkTaskQueues queues;

  const auto sig_tid = queues.signaling()->Invoke([]() {
    EXPECT_NE(TaskQueueBase::Current(), nullptr);
    return std::this_thread::get_id();
  });
  const auto work_tid =
      queues.worker()->Invoke([]() { return std::this_thread::get_id(); });
  const auto pace_tid =
      queues.pacer()->Invoke([]() { return std::this_thread::get_id(); });
  const auto net_tid =
      queues.network()->Invoke([]() { return std::this_thread::get_id(); });
  const auto cb_tid =
      queues.callback()->Invoke([]() { return std::this_thread::get_id(); });

  EXPECT_NE(sig_tid, work_tid);
  EXPECT_NE(work_tid, pace_tid);
  EXPECT_NE(pace_tid, net_tid);
  EXPECT_NE(net_tid, cb_tid);

  std::atomic<int> counter{0};
  queues.worker()->Invoke([&]() {
    ScopedTaskSafety safety;
    queues.worker()->PostDelayedTask(
        SafeTask(safety.flag(), [&]() { counter.fetch_add(1); }),
        TimeDelta::Millis(30));
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(60));
  EXPECT_EQ(counter.load(), 0);
}

TEST(RtcBaseTest, PacketSlabPoolAndJsonUtilsZeroException) {
  auto pool = PacketSlabPool::Create(16);
  EXPECT_EQ(pool->FreeSlots(), 16u);
  {
    auto p1 = pool->Acquire();
    auto p2 = pool->Acquire();
    EXPECT_EQ(pool->FreeSlots(), 14u);
    const uint8_t sample[4] = {1, 2, 3, 4};
    p1->Assign(MakeArrayView(sample, 4));
    EXPECT_EQ(p1->size, 4u);
  }
  EXPECT_EQ(pool->FreeSlots(), 16u);

  JsonObject obj;
  obj.SetString("sdp", "v=0\r\nm=video 9\r\n");
  obj.SetUint32("ssrc", 0x12345678u);
  const std::string encoded = obj.Serialize();
  const auto decoded = JsonObject::Parse(encoded);
  ASSERT_TRUE(decoded.has_value());
  EXPECT_EQ(decoded->GetString("sdp"), "v=0\r\nm=video 9\r\n");
  EXPECT_EQ(decoded->GetUint32("ssrc"), 0x12345678u);
  EXPECT_FALSE(JsonObject::Parse("{malformed_json").has_value());
}

// 2. 验证 H.264（RFC 6184）与 H.265（RFC 7798）RTP 打包器及 RTP 头部扩展
TEST(RtpRtcpTest, H264AndH265PacketizerAndExtensionsRoundTrip) {
  const std::vector<uint8_t> sps_pps = {
      0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1F, 0xAA,
      0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80};
  H264Packetizer h264_pkt(1000);
  bool is_kf = false;
  auto param_slices = h264_pkt.PacketizeAnnexB(sps_pps, &is_kf);
  ASSERT_EQ(param_slices.size(), 1u);
  EXPECT_EQ(param_slices[0].bytes[0] & 0x1F, 24);

  std::vector<uint8_t> large_idr = {0x00, 0x00, 0x00, 0x01, 0x65};
  large_idr.resize(3505, 0x5A);
  auto idr_slices = h264_pkt.PacketizeAnnexB(large_idr, &is_kf);
  EXPECT_TRUE(is_kf);
  ASSERT_GE(idr_slices.size(), 5u);

  PacketBuffer pb(VideoCodec::kH264);
  uint16_t seq = 500;
  std::vector<AssembledRtpFrame> out_frames;
  for (size_t i = 0; i < idr_slices.size(); ++i) {
    RtpPacket pkt;
    pkt.set_sequence_number(seq++);
    pkt.set_timestamp(90000);
    pkt.set_ssrc(0x11223344);
    pkt.set_marker(idr_slices[i].is_last_in_frame);
    pkt.set_transport_sequence_number(static_cast<uint16_t>(10 + i));
    pkt.SetMid("0");
    pkt.SetRid("h");
    pkt.set_playout_delay(PlayoutDelayLimits{0, 0});

    CompactDependencyExtension dep;
    dep.is_first_in_frame = idr_slices[i].is_first_in_frame;
    dep.is_last_in_frame = idr_slices[i].is_last_in_frame;
    dep.is_keyframe = true;
    dep.frame_number = 1;
    pkt.set_dependency_descriptor(dep);
    *pkt.mutable_payload() = idr_slices[i].bytes;

    const auto wire = pkt.Serialize();
    RtpPacket parsed;
    ASSERT_TRUE(parsed.Parse(wire));
    EXPECT_EQ(parsed.rid().value_or(""), "h");
    EXPECT_EQ(parsed.transport_sequence_number().value_or(0), 10 + i);

    auto f = pb.InsertPacket(parsed, Timestamp::Millis(1000));
    out_frames.insert(out_frames.end(), f.begin(), f.end());
  }
  ASSERT_EQ(out_frames.size(), 1u);
  EXPECT_TRUE(out_frames[0].is_keyframe);
  EXPECT_EQ(out_frames[0].annexb_bitstream.size(),
            sps_pps.size() + large_idr.size());

  std::vector<uint8_t> h265_irap = {
      0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0xAA, 0xBB,
      0x00, 0x00, 0x00, 0x01, 0x42, 0x01, 0xCC, 0xDD,
      0x00, 0x00, 0x00, 0x01, 0x44, 0x01, 0xEE, 0xFF,
      0x00, 0x00, 0x00, 0x01, 0x26, 0x01};
  h265_irap.resize(2800, 0x77);
  H265Packetizer h265_pkt(900);
  bool h265_kf = false;
  auto h265_slices = h265_pkt.PacketizeAnnexB(h265_irap, &h265_kf);
  EXPECT_TRUE(h265_kf);
  PacketBuffer pb265(VideoCodec::kH265);
  std::vector<AssembledRtpFrame> f265;
  for (const auto& s : h265_slices) {
    RtpPacket pkt;
    pkt.set_sequence_number(seq++);
    pkt.set_timestamp(180000);
    pkt.set_marker(s.is_last_in_frame);
    *pkt.mutable_payload() = s.bytes;
    auto res = pb265.InsertPacket(pkt, Timestamp::Millis(2000));
    f265.insert(f265.end(), res.begin(), res.end());
  }
  ASSERT_EQ(f265.size(), 1u);
  EXPECT_EQ(f265[0].annexb_bitstream, h265_irap);
}

// 3. 验证 FlexFEC 擦除恢复以及 RtxCodec 与 RtpPacketHistory 的 RTT 重传门控机制
TEST(RtpRtcpTest, FlexfecAndRtxRecovery) {
  FlexfecSender fec_tx(118, 0x9999, 0x1111, "0");
  fec_tx.SetProtectionParameters(FecProtectionParams{85, 1, false});
  FlexfecReceiver fec_rx(0x9999, 0x1111);

  std::vector<RtpPacket> media;
  for (int i = 0; i < 3; ++i) {
    RtpPacket p;
    p.set_ssrc(0x1111);
    p.set_sequence_number(static_cast<uint16_t>(100 + i));
    p.set_timestamp(9000);
    std::vector<uint8_t> body(200 + i * 30, static_cast<uint8_t>(0x30 + i));
    *p.mutable_payload() = body;
    fec_tx.AddRtpPacketAndGenerateFec(p);
    media.push_back(p);
  }
  auto fec_pkts = fec_tx.GetFecPackets();
  ASSERT_EQ(fec_pkts.size(), 1u);

  EXPECT_TRUE(fec_rx.OnRtpPacket(media[0]).empty());
  EXPECT_TRUE(fec_rx.OnRtpPacket(media[2]).empty());
  auto recovered = fec_rx.OnRtpPacket(fec_pkts[0]);
  ASSERT_EQ(recovered.size(), 1u);
  EXPECT_EQ(recovered[0].sequence_number(), 101);
  EXPECT_EQ(recovered[0].payload(), media[1].payload());

  RtpPacketHistory hist(128);
  hist.SetRtt(TimeDelta::Millis(50));
  hist.PutRtpPacket(media[1], Timestamp::Millis(1000));

  auto first_rtx_hit = hist.GetPacketAndMarkAsSent(101, Timestamp::Millis(1010));
  ASSERT_TRUE(first_rtx_hit.has_value());
  EXPECT_FALSE(
      hist.GetPacketAndMarkAsSent(101, Timestamp::Millis(1015)).has_value());
  EXPECT_TRUE(
      hist.GetPacketAndMarkAsSent(101, Timestamp::Millis(1065)).has_value());

  RtpPacket rtx_pkt = RtxCodec::BuildRtxPacket(*first_rtx_hit, 0x2222, 97, 777);
  auto unwrapped = RtxCodec::ParseRtxPacket(rtx_pkt, 0x1111, 96);
  ASSERT_TRUE(unwrapped.has_value());
  EXPECT_EQ(unwrapped->sequence_number(), 101);
  EXPECT_EQ(unwrapped->payload(), media[1].payload());
}

// 4. 验证 TWCC RtcpTransportFeedback 与 RtcpNack BLP 位掩码线速编解码
TEST(RtpRtcpTest, TwccFeedbackAndNackCodec) {
  RtcpNack nack;
  nack.sender_ssrc = 1;
  nack.media_ssrc = 2;
  nack.packet_ids = {1000, 1001, 1005, 1016, 1020};
  const auto nack_wire = nack.Build();
  const auto parsed_rtcp = ParseCompoundRtcp(nack_wire);
  ASSERT_EQ(parsed_rtcp.nacks.size(), 1u);
  EXPECT_EQ(parsed_rtcp.nacks[0].packet_ids, nack.packet_ids);

  RtcpTransportFeedback fb;
  fb.sender_ssrc = 10;
  fb.media_ssrc = 20;
  const Timestamp t0 = Timestamp::Millis(1280);
  fb.SetBase(300, t0);
  fb.AddReceivedPacket(300, t0);
  fb.AddReceivedPacket(302, t0 + TimeDelta::Millis(5));
  fb.AddReceivedPacket(303, t0 + TimeDelta::Millis(120));

  const auto fb_wire = fb.Build();
  const auto parsed_fb = ParseCompoundRtcp(fb_wire);
  ASSERT_EQ(parsed_fb.transport_feedbacks.size(), 1u);
  const auto statuses = parsed_fb.transport_feedbacks[0].AllPacketStatuses();
  ASSERT_EQ(statuses.size(), 4u);
  EXPECT_TRUE(statuses[0].receive_time.IsFinite());
  EXPECT_FALSE(statuses[1].receive_time.IsFinite());
  EXPECT_EQ((statuses[2].receive_time - statuses[0].receive_time).ms(), 5);
  EXPECT_EQ((statuses[3].receive_time - statuses[0].receive_time).ms(), 120);
}

// 5. 验证 GoogCcNetworkController 闭环拥塞检测与码率退避
TEST(GoogCcTest, DetectsBottleneckQueueingAndReducesBitrate) {
  GoogCcConfig cfg;
  cfg.min_bitrate = DataRate::KilobitsPerSec(150);
  cfg.start_bitrate = DataRate::KilobitsPerSec(2000);
  cfg.max_bitrate = DataRate::KilobitsPerSec(5000);

  GoogCcNetworkController goog_cc(cfg);
  TransportFeedbackAdapter adapter;

  Timestamp now = Timestamp::Millis(10'000);
  goog_cc.OnNetworkAvailability(now, true);

  Timestamp bottleneck_free_at = now + TimeDelta::Millis(25);
  uint16_t twcc_seq = 1;

  for (int step = 0; step < 30; ++step) {
    RtcpTransportFeedback fb;
    fb.SetBase(twcc_seq, bottleneck_free_at);
    for (int p = 0; p < 10; ++p) {
      const uint16_t seq = twcc_seq++;
      adapter.AddPacket(seq, DataSize::Bytes(1200), PacedPacketInfo{}, now);
      auto sent = adapter.ProcessSentPacket(seq, now);
      ASSERT_TRUE(sent.has_value());
      goog_cc.OnSentPacket(*sent);

      const Timestamp wire_arrival =
          std::max(now + TimeDelta::Millis(25), bottleneck_free_at) +
          TimeDelta::Micros(13'714);
      bottleneck_free_at = wire_arrival;
      fb.AddReceivedPacket(seq, wire_arrival);
      now += TimeDelta::Micros(4800);
    }
    auto report = adapter.ProcessTransportFeedback(
        fb, bottleneck_free_at + TimeDelta::Millis(25));
    if (report.has_value()) {
      goog_cc.OnTransportPacketsFeedback(*report);
    }
  }

  EXPECT_LT(goog_cc.TargetRate().kbps(), 1100);
  EXPECT_GE(goog_cc.TargetRate().kbps(), 150);
}

// 6. 验证 FrameBuffer3 严格参考帧连续性门控
TEST(VideoCodingTest, FrameBuffer3BlocksBrokenReferencesAndRecoversOnIdr) {
  FrameBuffer3 fb(64);
  auto make_frame = [](int64_t fid, bool is_key, int64_t ref_id) {
    AssembledRtpFrame f;
    f.rtp_timestamp = static_cast<uint32_t>(fid * 3000);
    f.received_time = Timestamp::Millis(fid * 33);
    f.is_keyframe = is_key;
    f.dep.frame_id = fid;
    f.dep.is_keyframe = is_key;
    f.dep.num_references = is_key ? 0 : 1;
    if (!is_key) {
      f.dep.references[0] = ref_id;
    }
    f.annexb_bitstream = {0, 0, 0, 1, 0x65};
    return f;
  };

  fb.InsertFrame(make_frame(1, true, 0));
  auto d1 = fb.ExtractNextDecodableFrame();
  ASSERT_TRUE(d1.has_value());
  EXPECT_EQ(d1->dep.frame_id, 1);

  fb.InsertFrame(make_frame(3, false, 2));
  fb.InsertFrame(make_frame(4, false, 3));
  EXPECT_FALSE(fb.ExtractNextDecodableFrame().has_value());

  fb.InsertFrame(make_frame(5, true, 0));
  fb.InsertFrame(make_frame(6, false, 5));

  auto d5 = fb.ExtractNextDecodableFrame();
  ASSERT_TRUE(d5.has_value());
  EXPECT_EQ(d5->dep.frame_id, 5);

  auto d6 = fb.ExtractNextDecodableFrame();
  ASSERT_TRUE(d6.has_value());
  EXPECT_EQ(d6->dep.frame_id, 6);
}

// 7. 验证 STUN HMAC-SHA1 消息完整性 + CRC32 指纹校验及 libsrtp2 AEAD-AES-128-GCM 加解密
TEST(TransportCryptoTest, StunIntegrityAndLibsrtpGcmRoundTrip) {
  StunMessage req(StunMessageType::kBindingRequest);
  req.set_username("serverUfrag:clientUfrag");
  req.set_priority(1853824767u);
  req.set_ice_controlling(0x1122334455667788ULL);
  req.set_use_candidate(true);
  const boost::asio::ip::udp::endpoint mapped(
      boost::asio::ip::make_address_v4("192.168.10.55"), 54321);
  req.set_xor_mapped_address(mapped);

  const auto wire = req.Serialize("secret_ice_password", true);
  EXPECT_TRUE(StunMessage::IsStunPacket(wire));
  EXPECT_FALSE(StunMessage::Parse(wire, "wrong_password").has_value());

  const auto parsed = StunMessage::Parse(wire, "secret_ice_password");
  ASSERT_TRUE(parsed.has_value());
  EXPECT_TRUE(parsed->use_candidate());
  ASSERT_TRUE(parsed->xor_mapped_address().has_value());
  EXPECT_EQ(*parsed->xor_mapped_address(), mapped);

  const std::vector<uint8_t> key_a(28, 0x42);
  const std::vector<uint8_t> key_b(28, 0x99);
  SrtpSessionPair alice;
  SrtpSessionPair bob;
  ASSERT_TRUE(alice.SetupKeys(SrtpCipherProfile::kAeadAes128Gcm, key_a, key_b));
  ASSERT_TRUE(bob.SetupKeys(SrtpCipherProfile::kAeadAes128Gcm, key_b, key_a));

  RtpPacket rtp;
  rtp.set_ssrc(0xCAFEBABE);
  rtp.set_sequence_number(42);
  rtp.set_timestamp(90000);
  const uint8_t payload[] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
  rtp.SetPayload(MakeArrayView(payload, sizeof(payload)));

  auto cipher_buf = rtp.Serialize();
  const auto plain_orig = cipher_buf;
  ASSERT_TRUE(alice.ProtectRtp(&cipher_buf));
  EXPECT_GT(cipher_buf.size(), plain_orig.size());

  ASSERT_TRUE(bob.UnprotectRtp(&cipher_buf));
  EXPECT_EQ(cipher_buf, plain_orig);
}

TEST(TransportCryptoTest, InPlaceSrtpAndSrtcpAtSlabCapacity) {
  auto pool = PacketSlabPool::Create(1);
  SrtpSessionPair sender;
  SrtpSessionPair receiver;
  const std::vector<uint8_t> key(28, 0x42);
  ASSERT_TRUE(sender.SetupKeys(SrtpCipherProfile::kAeadAes128Gcm, key, key));
  ASSERT_TRUE(receiver.SetupKeys(SrtpCipherProfile::kAeadAes128Gcm, key, key));

  for (auto type : {SrtpPacketType::kRtp, SrtpPacketType::kRtcp}) {
    auto slab = pool->Acquire();
    const auto storage = MakeArrayView(slab->MutableData(), slab->Tailroom());
    const bool rtcp = type == SrtpPacketType::kRtcp;
    const size_t trailer = SRTP_MAX_TRAILER_LEN + (rtcp ? 4 : 0);
    const size_t plaintext_size = storage.size() - trailer;
    std::vector<uint8_t> plaintext(plaintext_size, 0x5a);
    plaintext[0] = 0x80;
    plaintext[1] = rtcp ? 204 : 96;
    if (rtcp) {
      // RTCP APP 报文要求按 32 位字对齐长度。
      plaintext.resize(plaintext_size - plaintext_size % 4);
      WriteBigEndian16(plaintext.data() + 2, plaintext.size() / 4 - 1);
    }
    ASSERT_TRUE(slab->Assign(plaintext));
    const size_t required = plaintext.size() + trailer;
    EXPECT_EQ(sender.Protect(type, storage.subview(0, required - 1),
                             plaintext.size()), 0u);
    const size_t encrypted = sender.Protect(type, storage.subview(0, required),
                                            plaintext.size());
    ASSERT_EQ(encrypted, plaintext.size() + (rtcp ? 20u : 16u));
    ASSERT_EQ(receiver.Unprotect(type, storage.subview(0, encrypted)),
              plaintext.size());
    EXPECT_EQ(std::memcmp(storage.data(), plaintext.data(), plaintext.size()), 0);
  }
  EXPECT_EQ(pool->FreeSlots(), 1u);
}

// 8. 验证 IETF MoQ 变长整数（VarInt）、控制消息编解码器及 LOC 帧封装器
TEST(MoqTransportTest, VarIntControlAndLocPackagerRoundTrip) {
  std::vector<uint8_t> varints;
  const uint64_t values[] = {0, 63, 64, 16383, 16384, 1073741823ULL,
                             9876543210123ULL};
  for (uint64_t v : values) {
    QuicVarInt::Append(v, &varints);
  }
  size_t off = 0;
  for (uint64_t expected : values) {
    uint64_t actual = 0;
    ASSERT_TRUE(QuicVarInt::Read(varints, &off, &actual));
    EXPECT_EQ(actual, expected);
  }

  MoqControlMessage sub;
  sub.type = MoqControlMessageType::kSubscribe;
  sub.request_id = 42;
  sub.required_request_id_delta = 1;
  sub.track_namespace = MoqtTrackNamespace::MakePeerNamespace("room1", "cam_01");
  sub.track_name = "video/high";
  sub.parameters.delivery_timeout_ms = 250;
  sub.parameters.forward = 1;
  sub.parameters.subscriber_priority = 64;
  sub.parameters.subscription_filter =
      MoqtSubscriptionFilter{MoqFilterType::kNextGroupStart, {}, 0};
  sub.parameters.new_group_request = 0;
  const auto sub_wire = sub.Encode();
  size_t sub_consumed = 0;
  bool sub_violation = false;
  const auto parsed_sub =
      MoqControlMessage::Decode(sub_wire, &sub_consumed, &sub_violation);
  ASSERT_TRUE(parsed_sub.has_value());
  EXPECT_FALSE(sub_violation);
  EXPECT_EQ(parsed_sub->request_id, 42u);
  EXPECT_EQ(parsed_sub->required_request_id_delta, 1u);
  EXPECT_EQ(parsed_sub->track_namespace.ToSlashString(), "rtc/room1/cam_01");
  EXPECT_EQ(parsed_sub->track_name, "video/high");
  EXPECT_EQ(parsed_sub->parameters.subscriber_priority, 64);
  ASSERT_TRUE(parsed_sub->parameters.subscription_filter.has_value());
  EXPECT_EQ(parsed_sub->parameters.subscription_filter->type,
            MoqFilterType::kNextGroupStart);
  EXPECT_EQ(parsed_sub->parameters.new_group_request, 0u);

  EncodedVideoFrame orig;
  orig.capture_time = Timestamp::Micros(1234567);
  orig.rtp_timestamp = 90000;
  orig.codec = VideoCodec::kH265;
  orig.layer = SpatialLayer::kHigh;
  orig.dep.frame_id = 15;
  orig.dep.is_keyframe = false;
  orig.dep.temporal_id = 1;
  orig.dep.num_references = 1;
  orig.dep.references[0] = 14;
  orig.data = {0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0xAA, 0xBB};

  const auto loc_wire = LocFramePackager::PackObject(7, orig);
  size_t loc_consumed = 0;
  uint64_t obj_id = 0;
  const auto unpacked =
      LocFramePackager::UnpackObject(loc_wire, &loc_consumed, &obj_id);
  ASSERT_TRUE(unpacked.has_value());
  EXPECT_EQ(obj_id, 7u);
  EXPECT_EQ(unpacked->codec, VideoCodec::kH265);
  EXPECT_EQ(unpacked->layer, SpatialLayer::kHigh);
  EXPECT_EQ(unpacked->dep.frame_id, 15);
  EXPECT_EQ(unpacked->dep.references[0], 14);
  EXPECT_EQ(unpacked->data, orig.data);
}

// 9. 验证 RFC 9001 附录 A.1 初始密钥测试向量、数据包/头部保护、
//    选择性确认（Selective ACK）区间编解码，以及乱序流重组与 RESET_STREAM 丢弃
TEST(QuicTransportTest, Rfc9001InitialVectorAndPacketProtectionAndReassembly) {
  // RFC 9001 附录 A.1 官方客户端初始目标连接 ID（DCID）：0x8394c8f03e515708
  const uint8_t rfc_dcid[8] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
  QuicTrafficKeys client_keys;
  QuicTrafficKeys server_keys;
  std::array<uint8_t, 32> init_secret{};
  ASSERT_TRUE(QuicCryptoUtils::DeriveInitialKeys(
      MakeArrayView(rfc_dcid, 8), &client_keys, &server_keys, &init_secret));

  const uint8_t expected_client_key[16] = {
      0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46,
      0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2, 0x2d};
  const uint8_t expected_client_iv[12] = {0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3,
                                          0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c};
  const uint8_t expected_client_hp[16] = {
      0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10,
      0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed, 0xd2};
  const uint8_t expected_server_key[16] = {
      0xcf, 0x3a, 0x53, 0x31, 0x65, 0x3c, 0x36, 0x4c,
      0x88, 0xf0, 0xf3, 0x79, 0xb6, 0x06, 0x7e, 0x37};

  EXPECT_EQ(0, std::memcmp(client_keys.aead_key.data(), expected_client_key, 16));
  EXPECT_EQ(0, std::memcmp(client_keys.aead_iv.data(), expected_client_iv, 12));
  EXPECT_EQ(0, std::memcmp(client_keys.hp_key.data(), expected_client_hp, 16));
  EXPECT_EQ(0, std::memcmp(server_keys.aead_key.data(), expected_server_key, 16));

  // 验证长包头 Initial 包的 1200 字节最小填充及头部保护/AEAD 加密。
  std::vector<uint8_t> init_hdr = {0xC3, 0x00, 0x00, 0x00, 0x01, 0x08};
  init_hdr.insert(init_hdr.end(), rfc_dcid, rfc_dcid + 8);
  init_hdr.push_back(0x08);
  init_hdr.insert(init_hdr.end(), rfc_dcid, rfc_dcid + 8);
  init_hdr.push_back(0x00);  // Token 长度 = 0

  const uint8_t ping_frame[] = {0x01};
  auto protected_init = QuicCryptoUtils::ProtectPacket(
      client_keys, 2, init_hdr, /*is_long_header=*/true,
      MakeArrayView(ping_frame, 1), kQuicMinClientInitialSize);
  ASSERT_GE(protected_init.size(), kQuicMinClientInitialSize);

  auto unprot = QuicCryptoUtils::UnprotectPacket(protected_init, client_keys, 1);
  ASSERT_TRUE(unprot.has_value());
  EXPECT_EQ(unprot->level, QuicEncryptionLevel::kInitial);
  EXPECT_EQ(unprot->packet_number, 2u);
  EXPECT_EQ(unprot->plaintext[0], 0x01);

  // 篡改密文必须干脆地触发 GCM 认证失败。
  protected_init.back() ^= 0x55;
  EXPECT_FALSE(
      QuicCryptoUtils::UnprotectPacket(protected_init, client_keys, 1).has_value());

  // 验证选择性确认（Selective ACK）多区间空洞（Gap）的编码与解码。
  QuicAckRangeSet ack_set;
  ack_set.RecordReceived(0, true);
  ack_set.RecordReceived(1, true);
  ack_set.RecordReceived(4, true);
  ack_set.RecordReceived(7, true);
  ack_set.RecordReceived(8, true);
  std::vector<uint8_t> ack_wire;
  ack_set.EncodeAckFrame(240, &ack_wire);
  size_t ack_off = 0;
  uint64_t decoded_delay = 0;
  std::vector<QuicAckRangeSet::Range> decoded_ranges;
  ASSERT_TRUE(QuicAckRangeSet::DecodeAckFrame(ack_wire, &ack_off, &decoded_delay,
                                              &decoded_ranges));
  ASSERT_EQ(decoded_ranges.size(), 3u);
  EXPECT_EQ(decoded_ranges[0].smallest, 7u);
  EXPECT_EQ(decoded_ranges[0].largest, 8u);
  EXPECT_EQ(decoded_ranges[1].smallest, 4u);
  EXPECT_EQ(decoded_ranges[1].largest, 4u);
  EXPECT_EQ(decoded_ranges[2].smallest, 0u);
  EXPECT_EQ(decoded_ranges[2].largest, 1u);

  // 验证 QuicStreamReceiveBuffer 乱序流重组及 RESET_STREAM 数据丢弃。
  QuicStreamReceiveBuffer rx_stream;
  const uint8_t part2[] = {'W', 'o', 'r', 'l', 'd'};
  const uint8_t part1[] = {'H', 'e', 'l', 'l', 'o', ' '};
  rx_stream.InsertChunk(6, MakeArrayView(part2, 5), /*fin=*/true);
  std::vector<uint8_t> out_bytes;
  bool out_fin = false;
  EXPECT_FALSE(rx_stream.ExtractContiguous(&out_bytes, &out_fin));

  rx_stream.InsertChunk(0, MakeArrayView(part1, 6), /*fin=*/false);
  ASSERT_TRUE(rx_stream.ExtractContiguous(&out_bytes, &out_fin));
  EXPECT_TRUE(out_fin);
  const std::string assembled(out_bytes.begin(), out_bytes.end());
  EXPECT_EQ(assembled, "Hello World");

  QuicStreamReceiveBuffer reset_stream;
  reset_stream.InsertChunk(10, MakeArrayView(part2, 5), false);
  reset_stream.Reset();
  EXPECT_TRUE(reset_stream.is_reset());
  EXPECT_FALSE(reset_stream.ExtractContiguous(&out_bytes, &out_fin));
}

// 10. 验证 W3C 浏览器（Chrome/Firefox/Safari）SDP Offer 解析、动态负载类型（PT）
//     选择，以及 RFC 8285 双字节 RTP 头部扩展（扩展 ID >= 15）
TEST(BrowserCompatibilityTest,
     ChromeOfferSdpNegotiationAndTwoByteRtpExtensions) {
  const std::string chrome_offer_sdp =
      "v=0\r\n"
      "o=- 70123456789 2 IN IP4 127.0.0.1\r\n"
      "s=-\r\n"
      "t=0 0\r\n"
      "a=group:BUNDLE 0 video_mid\r\n"
      "a=extmap-allow-mixed\r\n"
      "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
      "a=mid:0\r\n"
      "a=rtpmap:111 opus/48000/2\r\n"
      "m=video 9 UDP/TLS/RTP/SAVPF 96 97 100 101 102 103 49\r\n"
      "c=IN IP4 0.0.0.0\r\n"
      "a=ice-ufrag:chromeUf\r\n"
      "a=ice-pwd:chromePassword1234567890\r\n"
      "a=fingerprint:SHA-256 aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:"
      "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99\r\n"
      "a=setup:actpass\r\n"
      "a=mid:video_mid\r\n"
      "a=sendrecv\r\n"
      "a=rtcp-mux\r\n"
      "a=extmap:4/sendrecv urn:ietf:params:rtp-hdrext:sdes:mid\r\n"
      "a=extmap:15 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01\r\n"
      "a=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\r\n"
      "a=rtpmap:96 VP8/90000\r\n"
      "a=rtpmap:97 rtx/90000\r\n"
      "a=fmtp:97 apt=96\r\n"
      "a=rtpmap:100 H264/90000\r\n"
      "a=fmtp:100 level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42001f\r\n"
      "a=rtpmap:101 rtx/90000\r\n"
      "a=fmtp:101 apt=100\r\n"
      "a=rtpmap:102 H264/90000\r\n"
      "a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f\r\n"
      "a=rtpmap:103 rtx/90000\r\n"
      "a=fmtp:103 apt=102\r\n"
      "a=rtpmap:49 flexfec-03/90000\r\n"
      "a=fmtp:49 repair-window=10000000\r\n"
      "a=candidate:1 1 UDP 2122260223 192c88a1-9999.local 51234 typ host\r\n"
      "a=candidate:2 1 UDP 2122194687 192.168.1.88 51234 typ host\r\n";

  const auto parsed =
      PureVideoSdpDescription::Parse(chrome_offer_sdp, VideoCodec::kH264);
  ASSERT_TRUE(parsed.has_value());
  ASSERT_EQ(parsed->video_m_sections.size(), 1u);
  EXPECT_EQ(parsed->candidates.size(), 1u);

  const auto& vm = parsed->video_m_sections[0];
  EXPECT_EQ(vm.mid, "video_mid");
  EXPECT_EQ(vm.codec, VideoCodec::kH264);
  EXPECT_EQ(vm.video_pt, 102);
  EXPECT_TRUE(vm.has_rtx);
  EXPECT_EQ(vm.rtx_pt, 103);
  EXPECT_TRUE(vm.has_flexfec);
  EXPECT_EQ(vm.flexfec_pt, 49);
  EXPECT_EQ(vm.ext_map.mid_id, 4);
  EXPECT_EQ(vm.ext_map.transport_sequence_number_id, 15);
  EXPECT_EQ(vm.ext_map.absolute_send_time_id, 2);
  EXPECT_EQ(vm.ext_map.dependency_descriptor_id, 0);

  // 验证当扩展 ID 为 15 时启用 RFC 8285 双字节头部扩展（0x1000）。
  RtpPacket pkt;
  pkt.set_extension_map(vm.ext_map);
  pkt.set_payload_type(vm.video_pt);
  pkt.set_ssrc(0x12345678);
  pkt.set_sequence_number(500);
  pkt.set_timestamp(90000);
  pkt.set_transport_sequence_number(888);
  pkt.SetMid("video_mid");
  const uint8_t nalu[] = {0x65, 0x88, 0x84};
  pkt.SetPayload(nalu);

  const auto wire = pkt.Serialize();
  // 偏移量 12..13 处的扩展标识字节必须为 0x1000（RFC 8285 双字节扩展格式）。
  ASSERT_GT(wire.size(), 16u);
  EXPECT_EQ(wire[12], 0x10);
  EXPECT_EQ(wire[13], 0x00);

  RtpPacket rx_pkt;
  ASSERT_TRUE(rx_pkt.Parse(wire, vm.ext_map));
  ASSERT_TRUE(rx_pkt.transport_sequence_number().has_value());
  EXPECT_EQ(*rx_pkt.transport_sequence_number(), 888);
  ASSERT_TRUE(rx_pkt.mid().has_value());
  EXPECT_EQ(*rx_pkt.mid(), "video_mid");
}

// 11. 验证亚毫秒级 PacingController 时间债务核算（200 微秒步进）
//     实现约 100% 码率利用率且无整数截断损耗。
TEST(GoogCcTest, SubMillisecondPacerPrecisionAndZeroBudgetStarvation) {
  class CountingPacketSender final : public PacingPacketSender {
   public:
    void SendPacedPacket(std::unique_ptr<RtpPacket> packet,
                         const PacedPacketInfo& /*cluster_info*/) override {
      ++packets_sent;
      bytes_sent += packet->SerializedSize();
    }

    std::vector<std::unique_ptr<RtpPacket>> GeneratePadding(
        DataSize target_size) override {
      std::vector<std::unique_ptr<RtpPacket>> out;
      auto pad = std::make_unique<RtpPacket>();
      pad->set_ssrc(0x5555);
      pad->set_padding_size(
          static_cast<size_t>(std::clamp<int64_t>(target_size.bytes() - 12, 24, 224)));
      out.push_back(std::move(pad));
      return out;
    }

    size_t packets_sent = 0;
    size_t bytes_sent = 0;
  };

  SimulatedClock sim_clock(Timestamp::Millis(50'000));
  CountingPacketSender sender;
  PacingController pacer(&sim_clock, &sender);
  // 4.0 Mbps = 500,000 字节/秒；禁用紧急队列排空，以便严格测量
  // 纯粹的令牌/时间债务平滑发送精度。
  pacer.set_queue_time_limit(TimeDelta::Seconds(10));
  pacer.SetPacingRates(DataRate::KilobitsPerSec(4000), DataRate::Zero());

  for (int i = 0; i < 550; ++i) {
    auto pkt = std::make_unique<RtpPacket>();
    pkt->set_ssrc(0x1111);
    pkt->set_sequence_number(static_cast<uint16_t>(i));
    std::vector<uint8_t> body(1000 - RtpPacket::kFixedHeaderSize, 0xAA);
    *pkt->mutable_payload() = std::move(body);
    ASSERT_EQ(pkt->SerializedSize(), 1000u);
    pacer.EnqueuePacket(std::move(pkt), RtpPacketMediaType::kVideoDelta);
  }

  // 以 200 微秒为步长推进 1.000 秒（共 5000 次亚毫秒级唤醒）。
  for (int tick = 0; tick < 5000; ++tick) {
    pacer.ProcessPackets();
    sim_clock.AdvanceTime(TimeDelta::Micros(200));
  }

  const double achieved_kbps = (static_cast<double>(sender.bytes_sent) * 8.0) / 1000.0;
  const double utilization = achieved_kbps / 4000.0;
  RTC_LOG(kInfo) << "Sub-ms Pacer benchmark: sent=" << sender.packets_sent
                 << " pkts (" << achieved_kbps
                 << " kbps, utilization=" << (utilization * 100.0) << "%)";
  EXPECT_GE(utilization, 0.995);
  EXPECT_LE(utilization, 1.005);
}

// 12. 闭环瓶颈链路仿真器：验证 GoogCC + ProbeBitrateEstimator
//     快速带宽探测爬升、不崩溃的阶跃降速退避以及物理链路利用率。
TEST(GoogCcTest, ClosedLoopProbeConvergenceBackoffAndWireUtilization) {
  struct InFlightFeedbackEvent {
    Timestamp feedback_arrival_time;
    uint16_t twcc_seq;
    Timestamp wire_arrival_time;
  };

  class ClosedLoopHarness final : public PacingPacketSender {
   public:
    ClosedLoopHarness(SimulatedClock* clk, GoogCcNetworkController* cc)
        : clock_(clk), goog_cc_(cc) {}

    void SendPacedPacket(std::unique_ptr<RtpPacket> packet,
                         const PacedPacketInfo& cluster_info) override {
      const Timestamp now = clock_->CurrentTime();
      const uint16_t seq = next_twcc_seq_++;
      const DataSize sz = DataSize::Bytes(packet->SerializedSize());
      phase_wire_bytes += packet->SerializedSize();

      adapter.AddPacket(seq, sz, cluster_info, now);
      auto sent = adapter.ProcessSentPacket(seq, now);
      if (sent.has_value()) {
        ApplyUpdate(goog_cc_->OnSentPacket(*sent));
      }

      const TimeDelta tx_time = sz / link_capacity;
      bottleneck_free_at = std::max(now, bottleneck_free_at) + tx_time;
      const Timestamp wire_arrival = bottleneck_free_at + one_way_delay;
      max_queue_delay = std::max(max_queue_delay, bottleneck_free_at - now);
      pending_rx.push_back(
          InFlightFeedbackEvent{wire_arrival + one_way_delay, seq, wire_arrival});
    }

    std::vector<std::unique_ptr<RtpPacket>> GeneratePadding(
        DataSize target_size) override {
      std::vector<std::unique_ptr<RtpPacket>> pad_pkts;
      int64_t rem = target_size.bytes();
      while (rem > 24) {
        auto p = std::make_unique<RtpPacket>();
        p->set_ssrc(0x2222);
        p->set_sequence_number(pad_seq_++);
        const size_t pad =
            static_cast<size_t>(std::clamp<int64_t>(rem - 12, 24, 224));
        p->set_padding_size(pad);
        rem -= static_cast<int64_t>(p->SerializedSize());
        pad_pkts.push_back(std::move(p));
      }
      return pad_pkts;
    }

    void ApplyUpdate(const NetworkControlUpdate& upd) {
      if (upd.congestion_window.has_value() && pacer != nullptr) {
        pacer->SetCongestionWindow(*upd.congestion_window);
      }
      if (upd.pacer_config.has_value() && pacer != nullptr) {
        pacer->SetPacingRates(upd.pacer_config->data_rate(),
                              upd.pacer_config->pad_rate());
      }
      if (!upd.probe_cluster_configs.empty() && pacer != nullptr) {
        pacer->CreateProbeClusters(upd.probe_cluster_configs);
      }
    }

    SimulatedClock* clock_;
    GoogCcNetworkController* goog_cc_;
    PacingController* pacer = nullptr;
    TransportFeedbackAdapter adapter;

    DataRate link_capacity = DataRate::KilobitsPerSec(3000);
    TimeDelta one_way_delay = TimeDelta::Millis(20);
    Timestamp bottleneck_free_at = Timestamp::MinusInfinity();
    TimeDelta max_queue_delay = TimeDelta::Zero();

    uint16_t next_twcc_seq_ = 1;
    uint16_t pad_seq_ = 1;
    size_t phase_wire_bytes = 0;
    std::vector<InFlightFeedbackEvent> pending_rx;
  };

  SimulatedClock clk(Timestamp::Millis(100'000));
  GoogCcConfig cfg;
  cfg.min_bitrate = DataRate::KilobitsPerSec(150);
  cfg.start_bitrate = DataRate::KilobitsPerSec(800);
  cfg.max_bitrate = DataRate::KilobitsPerSec(6000);

  GoogCcNetworkController goog_cc(cfg);
  ClosedLoopHarness harness(&clk, &goog_cc);
  PacingController pacer(&clk, &harness);
  harness.pacer = &pacer;

  SimulcastRateAllocator allocator(
      SimulcastAllocatorConfig{false, 150'000, 120'000, 500'000, 400'000, 80'000,
                               6'000'000});

  harness.ApplyUpdate(goog_cc.OnNetworkAvailability(clk.CurrentTime(), true));

  uint16_t media_seq = 100;
  auto run_simulation_ms = [&](int duration_ms) {
    for (int ms = 0; ms < duration_ms; ++ms) {
      const Timestamp now = clk.CurrentTime();
      // 30 fps 编码器严格按照分配的媒体码率预算生成对应大小的视频帧
      if ((ms % 33) == 0) {
        const DataRate target = goog_cc.TargetRate();
        // 无丢包链路下的 WebRTC 协议开销约为 3.5%（RTP 包头 + 稀疏 IDR 帧冗余校验）
        const auto alloc = allocator.Allocate(target, 0.035);
        const size_t frame_bytes = static_cast<size_t>(
            (static_cast<uint64_t>(alloc.layers[1].target_bitrate_bps) * 33) /
            8000);
        size_t rem = frame_bytes;
        while (rem > 0) {
          const size_t chunk = std::min<size_t>(rem, 1150);
          rem -= chunk;
          auto pkt = std::make_unique<RtpPacket>();
          pkt->set_ssrc(0x1111);
          pkt->set_sequence_number(media_seq++);
          pkt->mutable_payload()->assign(chunk, 0x5A);
          pacer.EnqueuePacket(std::move(pkt), RtpPacketMediaType::kVideoDelta);
        }
      }

      pacer.ProcessPackets();
      pacer.UpdateOutstandingData(harness.adapter.outstanding_data());

      // 每 30ms 投递一次 TWCC 传输层反馈报文
      if ((ms % 30) == 0 && !harness.pending_rx.empty()) {
        std::vector<InFlightFeedbackEvent> ready;
        std::vector<InFlightFeedbackEvent> future;
        for (const auto& ev : harness.pending_rx) {
          if (ev.feedback_arrival_time <= now) {
            ready.push_back(ev);
          } else {
            future.push_back(ev);
          }
        }
        harness.pending_rx = std::move(future);
        if (!ready.empty()) {
          RtcpTransportFeedback fb;
          fb.SetBase(ready.front().twcc_seq, ready.front().wire_arrival_time);
          for (const auto& ev : ready) {
            fb.AddReceivedPacket(ev.twcc_seq, ev.wire_arrival_time);
          }
          if (auto rep = harness.adapter.ProcessTransportFeedback(fb, now)) {
            harness.ApplyUpdate(goog_cc.OnTransportPacketsFeedback(*rep));
          }
        }
      }

      if ((ms % 25) == 0) {
        harness.ApplyUpdate(goog_cc.OnProcessInterval(now));
      }
      clk.AdvanceTime(TimeDelta::Millis(1));
    }
  };

  // 阶段 1a（0..594ms，共 18 帧）：启动带宽探测从 800 kbps 快速爬升至 3000 kbps。
  run_simulation_ms(594);
  const int64_t est_after_probe_kbps = goog_cc.TargetRate().kbps();
  EXPECT_GE(est_after_probe_kbps, 2400);
  EXPECT_LE(est_after_probe_kbps, 3100);

  // 阶段 1b（随后 990ms，按 33ms 间隔共精确 30 帧）：测量稳态链路利用率。
  harness.phase_wire_bytes = 0;
  run_simulation_ms(990);
  const double steady_3m_wire_kbps =
      (static_cast<double>(harness.phase_wire_bytes) * 8.0) / 0.990 / 1000.0;
  const double util_3m = steady_3m_wire_kbps / 3000.0;
  RTC_LOG(kInfo) << "[BWE Phase 1] 3000 kbps link -> est="
                 << goog_cc.TargetRate().kbps()
                 << " kbps, wire=" << steady_3m_wire_kbps
                 << " kbps (utilization=" << (util_3m * 100.0) << "%)";
  EXPECT_GE(util_3m, 0.90);
  EXPECT_LE(util_3m, 1.02);

  // 阶段 2：瓶颈链路容量从 3000 kbps 骤降至 1000 kbps。
  harness.link_capacity = DataRate::KilobitsPerSec(1000);
  run_simulation_ms(1188);
  const int64_t est_after_drop_kbps = goog_cc.TargetRate().kbps();
  // 绝不能崩溃跌落至最小码率 min_bitrate（150 kbps），而应稳定收敛在约 850~1000 kbps 附近。
  EXPECT_GE(est_after_drop_kbps, 750);
  EXPECT_LE(est_after_drop_kbps, 1050);

  harness.phase_wire_bytes = 0;
  run_simulation_ms(990);
  const double steady_1m_wire_kbps =
      (static_cast<double>(harness.phase_wire_bytes) * 8.0) / 0.990 / 1000.0;
  const double util_1m = steady_1m_wire_kbps / 1000.0;
  RTC_LOG(kInfo) << "[BWE Phase 2] 1000 kbps link -> est="
                 << goog_cc.TargetRate().kbps()
                 << " kbps, wire=" << steady_1m_wire_kbps
                 << " kbps (utilization=" << (util_1m * 100.0) << "%)";
  EXPECT_GE(util_1m, 0.85);
  EXPECT_LE(util_1m, 1.02);

  // 阶段 3：验证丢包 + FlexFEC + RTX 总带宽守恒定律（90ms RTT 下 10% 丢包率），
  // 确保物理链路总发送码率不会超出 target_rate。
  const double loss = 0.10;
  const double fec_ratio = std::clamp(loss * 1.4 * 1.35, 0.05, 0.40) + 0.01;
  const double rtx_ratio = loss * 0.55;
  const double overhead_ratio = 0.030 + fec_ratio + rtx_ratio;
  const DataRate lossy_target = DataRate::KilobitsPerSec(2000);
  const auto lossy_alloc = allocator.Allocate(lossy_target, overhead_ratio);
  const double expected_wire_bps =
      static_cast<double>(lossy_alloc.layers[1].target_bitrate_bps) *
      (1.0 + overhead_ratio);
  EXPECT_NEAR(expected_wire_bps, static_cast<double>(lossy_target.bps()),
              5000.0);
}

// 13. 验证 MoqBweAdapter 按 1.0 倍 BDP（cwnd / RTT）映射目标码率，避免 1.25 倍 Pacing
//     增益导致码率超调，并准确追踪近期滑动窗口丢包率。
TEST(MoqQuicTest, MoqBweBdpAndSlidingLossAccuracy) {
  MoqBweAdapter adapter(DataRate::KilobitsPerSec(150),
                        DataRate::KilobitsPerSec(8000));
  QuicCongestionSnapshot snap;
  snap.timestamp = Timestamp::Millis(5000);
  snap.smoothed_rtt = TimeDelta::Millis(40);
  // 15,000 字节 / 40ms = 375,000 字节/秒 = 精确 3,000 kbps 带宽时延积（BDP）。
  snap.cwnd = DataSize::Bytes(15'000);
  snap.bytes_in_flight = DataSize::Bytes(12'000);
  snap.pacing_rate = DataRate::KilobitsPerSec(3750);  // 1.25 倍突发平滑发送速率
  snap.delivery_rate = DataRate::KilobitsPerSec(2900);
  snap.recent_loss_ratio = 0.08;
  snap.packets_sent = 100'000;
  snap.packets_lost = 80;  // 被全生命周期总包数稀释后的累计丢包率仅为 0.0008，必须忽略！

  const TargetTransferRate rate = adapter.ConvertSnapshot(snap);
  // 即使 pacing_rate 为 3,750 kbps，目标码率也绝不能超过 3,000 kbps（1.0 倍 BDP）！
  EXPECT_LE(rate.target_rate.kbps(), 3000);
  EXPECT_GE(rate.target_rate.kbps(), 2850);
  EXPECT_NEAR(rate.loss_rate_ratio, 0.08, 1e-6);
}

// 14. 验证全部 6 种主流可插拔 QUIC 拥塞控制模块
//     （BBRv1、BBRv2、CUBIC+HyStart++、Copa、NewReno、SCReAM）及热切换状态平滑继承。
TEST(MoqQuicTest, PluggableCongestionControlAllFiveAlgorithmsAndHotSwap) {
  constexpr size_t kMss = 1200;
  const rtc_quic_cc_algo_e algos[] = {
      RTC_QUIC_CC_BBR,  RTC_QUIC_CC_BBR2,    RTC_QUIC_CC_CUBIC,
      RTC_QUIC_CC_COPA, RTC_QUIC_CC_NEWRENO, RTC_QUIC_CC_SCREAM,
  };

  // 第一部分：对全部 5 种拥塞控制算法分别进行闭环瓶颈链路仿真
  // （3.0 Mbps 瓶颈带宽，30ms 基础 RTT）。
  for (rtc_quic_cc_algo_e algo : algos) {
    auto cc = CreateBuiltinQuicCongestionController(algo, kMss);
    ASSERT_NE(cc, nullptr);
    EXPECT_FALSE(cc->Name().empty());

    int64_t now_us = 1'000'000;
    uint64_t next_pn = 1;
    uint64_t delivered_bytes = 0;
    int64_t delivered_time_us = now_us;
    int64_t first_sent_us = now_us;

    // 模拟在 3.0 Mbps 链路上进行 25 个 RTT 轮次的 BDP 饱和传输（30ms RTT 对应 BDP = 11,250 字节）。
    for (int round = 0; round < 25; ++round) {
      const size_t cwnd = cc->GetCongestionWindowBytes();
      const size_t pkts_in_round = std::clamp<size_t>(cwnd / kMss, 2, 24);
      size_t in_flight = pkts_in_round * kMss;

      std::vector<QuicAckedPacket> acked;
      const int64_t round_send_start = now_us;
      for (size_t i = 0; i < pkts_in_round; ++i) {
        const uint64_t pn = next_pn++;
        cc->OnPacketSent(now_us, pn, kMss, true, i * kMss);
        QuicAckedPacket ap;
        ap.packet_number = pn;
        ap.bytes = kMss;
        ap.sent_time_us = now_us;
        ap.prior_in_flight_bytes = in_flight;
        ap.delivered_bytes_at_send = delivered_bytes;
        ap.delivered_time_us_at_send = delivered_time_us;
        ap.first_sent_time_us_at_send = first_sent_us;
        ap.is_app_limited = false;
        acked.push_back(ap);
        now_us += 3200;  // 1200 字节在 3.0 Mbps 速率下的串行化发送间隔为 3200 微秒
      }

      // 当 cwnd 超过 BDP（11,250 字节）时计算排队时延
      const int64_t excess_bytes =
          (in_flight > 11'250) ? static_cast<int64_t>(in_flight - 11'250) : 0;
      const int64_t queue_delay_us = (excess_bytes * 8'000'000) / 3'000'000;
      const int64_t rtt_us = 30'000 + queue_delay_us;
      now_us = std::max(now_us, round_send_start + rtt_us);

      delivered_bytes += in_flight;
      delivered_time_us = now_us;
      first_sent_us = round_send_start;

      std::vector<QuicLostPacket> lost;
      // 当排队积压超过 24 KB 时模拟浅缓冲区尾部丢包（Tail Drop）
      if (excess_bytes > 24'000) {
        lost.push_back(
            QuicLostPacket{acked.back().packet_number, kMss, acked.back().sent_time_us});
        acked.pop_back();
      }

      QuicRttSample rtt_sample{rtt_us, rtt_us, 30'000, 3000};
      cc->OnCongestionEvent(now_us, in_flight, 0, rtt_sample, acked, lost);
    }

    const int64_t bw_kbps = cc->GetBandwidthEstimateBps() / 1000;
    const int64_t pace_kbps = cc->GetPacingRateBps(30'000) / 1000;
    RTC_LOG(kInfo) << "[QUIC-CC Benchmark] algo=" << cc->Name()
                   << " cwnd=" << cc->GetCongestionWindowBytes()
                   << "B, est_kbps=" << bw_kbps
                   << ", pacing_kbps=" << pace_kbps;
    EXPECT_GE(cc->GetCongestionWindowBytes(), 2 * kMss);
    EXPECT_GT(bw_kbps, 500);
    EXPECT_GT(pace_kbps, 500);
  }

  // 第二部分：验证无缝热切换状态迁移链：
  // BBRv1 -> BBRv2 -> CUBIC -> Copa -> NewReno -> BBRv1（循环平滑交接）
  auto active_cc = CreateBuiltinQuicCongestionController(RTC_QUIC_CC_BBR, kMss);
  QuicCcMigrationState seed;
  seed.cwnd_bytes = 24'000;
  seed.ssthresh_bytes = 30'000;
  seed.bandwidth_estimate_bps = 4'800'000;
  seed.pacing_rate_bps = 4'800'000;
  seed.min_rtt_us = 40'000;
  seed.smoothed_rtt_us = 42'000;
  active_cc->ImportMigrationState(seed, 2'000'000);

  const rtc_quic_cc_algo_e swap_chain[] = {
      RTC_QUIC_CC_BBR2,    RTC_QUIC_CC_CUBIC,  RTC_QUIC_CC_COPA,
      RTC_QUIC_CC_NEWRENO, RTC_QUIC_CC_SCREAM, RTC_QUIC_CC_BBR,
  };
  int64_t t_us = 2'100'000;
  for (rtc_quic_cc_algo_e next_algo : swap_chain) {
    const QuicCcMigrationState exported = active_cc->ExportMigrationState();
    EXPECT_GE(exported.cwnd_bytes, 4 * kMss);
    EXPECT_GT(exported.bandwidth_estimate_bps, 2'000'000);

    auto next_cc = CreateBuiltinQuicCongestionController(next_algo, kMss);
    ASSERT_NE(next_cc, nullptr);
    next_cc->ImportMigrationState(exported, t_us);
    EXPECT_EQ(next_cc->GetCongestionWindowBytes(), exported.cwnd_bytes);
    active_cc = std::move(next_cc);
    t_us += 50'000;
  }
}

// 14b. 验证爱立信 RFC 8298 / SCReAMv2 P2P 拥塞控制器：
//      无线 HARQ 微突发滤波、自时钟 cwnd 增长、断崖排队收敛、RTP 队列反压及与 GoogCC 双向热迁移。
TEST(ScreamControllerTest, WirelessJitterFilteringCliffBackoffAndMigration) {
  ScreamConfig cfg;
  cfg.min_bitrate = DataRate::KilobitsPerSec(150);
  cfg.start_bitrate = DataRate::KilobitsPerSec(1000);
  cfg.max_bitrate = DataRate::KilobitsPerSec(5000);
  cfg.qdelay_target = TimeDelta::Millis(40);
  cfg.max_rtp_queue_delay = TimeDelta::Millis(45);

  ScreamNetworkController scream(cfg);
  int64_t now_us = 1'000'000;
  auto init_upd =
      scream.OnNetworkAvailability(Timestamp::Micros(now_us), /*available=*/true);
  ASSERT_TRUE(init_upd.congestion_window.has_value());
  ASSERT_TRUE(init_upd.target_rate.has_value());

  // 阶段 1：模拟 3.5 Mbps 低延迟无线信道，附带 8ms Wi-Fi A-MPDU 帧聚合微抖动，码率应快速爬升且不被抖动误杀。
  int64_t seq = 1;
  for (int round = 0; round < 18; ++round) {
    TransportPacketsFeedback fb;
    const int64_t cwnd_b = scream.CongestionWindow().bytes();
    const size_t n_pkts =
        static_cast<size_t>(std::clamp<int64_t>(cwnd_b / 1200, 3, 24));
    fb.prior_in_flight = DataSize::Bytes(static_cast<int64_t>(n_pkts * 1200));
    fb.data_in_flight = DataSize::Zero();

    const int64_t burst_send_base = now_us;
    // 模拟同一无线 A-MPDU 聚簇内包同时到达（首包带聚合等待微抖动，末包反映真实空口基准时延 18ms）。
    const int64_t ampdu_arrival_us =
        burst_send_base + static_cast<int64_t>(n_pkts) * 2600 + 18'000;
    for (size_t i = 0; i < n_pkts; ++i) {
      SentPacket sp;
      sp.sequence_number = seq++;
      sp.size = DataSize::Bytes(1200);
      sp.send_time = Timestamp::Micros(burst_send_base + static_cast<int64_t>(i) * 2600);
      sp.prior_unacked_data = DataSize::Bytes(static_cast<int64_t>(i * 1200));
      sp.data_in_flight = DataSize::Bytes(static_cast<int64_t>((i + 1) * 1200));
      scream.OnSentPacket(sp);

      PacketResult pr;
      pr.sent_packet = sp;
      pr.receive_time = Timestamp::Micros(ampdu_arrival_us);
      fb.packet_feedbacks.push_back(pr);
    }
    now_us = ampdu_arrival_us + 18'000;
    fb.feedback_time = Timestamp::Micros(now_us);
    scream.UpdateRtpQueueStatus(DataSize::Zero(), TimeDelta::Zero());
    scream.OnTransportPacketsFeedback(fb);
  }

  const DataRate high_rate = scream.TargetRate();
  EXPECT_GT(high_rate.kbps(), 2000);
  EXPECT_LT(scream.QueueDelay().ms(), 15);

  // 阶段 2：模拟进入楼宇遮挡，单向排队时延飙升至 110ms 且本地 RTP 平滑队列积压 95ms，应立即收敛 cwnd 与码率。
  for (int round = 0; round < 4; ++round) {
    TransportPacketsFeedback fb;
    fb.prior_in_flight = scream.CongestionWindow();
    fb.data_in_flight = DataSize::Bytes(scream.CongestionWindow().bytes() / 2);
    for (int i = 0; i < 6; ++i) {
      SentPacket sp;
      sp.sequence_number = seq++;
      sp.size = DataSize::Bytes(1200);
      sp.send_time = Timestamp::Micros(now_us + i * 8000);
      sp.data_in_flight = fb.prior_in_flight;
      PacketResult pr;
      pr.sent_packet = sp;
      pr.receive_time = Timestamp::Micros(now_us + i * 16'000 + 18'000 + 110'000);
      fb.packet_feedbacks.push_back(pr);
    }
    now_us += 140'000;
    fb.feedback_time = Timestamp::Micros(now_us);
    scream.UpdateRtpQueueStatus(DataSize::Bytes(16'000), TimeDelta::Millis(95));
    scream.OnTransportPacketsFeedback(fb);
  }

  EXPECT_LT(scream.TargetRate().kbps(), high_rate.kbps() * 65 / 100);
  EXPECT_FALSE(scream.InFastIncrease());

  // 阶段 3：验证 SCReAM <-> GoogCC 状态无损迁移。
  const P2pCcMigrationState exported = scream.ExportMigrationState();
  GoogCcConfig gcfg;
  gcfg.min_bitrate = cfg.min_bitrate;
  gcfg.start_bitrate = cfg.start_bitrate;
  gcfg.max_bitrate = cfg.max_bitrate;
  GoogCcNetworkController goog_cc(gcfg);
  const auto mig_upd =
      goog_cc.ImportMigrationState(exported, Timestamp::Micros(now_us));
  EXPECT_EQ(goog_cc.TargetRate().kbps(), exported.target_rate.kbps());
  EXPECT_TRUE(mig_upd.congestion_window.has_value());
}

// 17. 验证 RFC 3309 第 3 节标准 SCTP Castagnoli CRC-32c 测试向量
TEST(SctpDataChannelTest, Rfc3309Crc32cVectorsAndCorruptionCheck) {
  const std::vector<uint8_t> zeros32(32, 0x00);
  EXPECT_EQ(ComputeSctpCrc32c(zeros32), 0x8A9136AAu);

  const std::vector<uint8_t> ones32(32, 0xFF);
  EXPECT_EQ(ComputeSctpCrc32c(ones32), 0x62A8AB43u);

  std::vector<uint8_t> inc32(32, 0);
  for (size_t i = 0; i < 32; ++i) {
    inc32[i] = static_cast<uint8_t>(i);
  }
  EXPECT_EQ(ComputeSctpCrc32c(inc32), 0x46DD794Eu);
}

// 18. 验证 RFC 8841 WebRTC DataChannel SDP 解析、序列化与 RFC 3264 m= 段保序
TEST(SctpDataChannelTest, SdpApplicationNegotiationAndMsectionOrder) {
  // 模拟浏览器先调用 createDataChannel 再 addTransceiver('video') 生成的 Offer
  const char* app_first_offer =
      "v=0\r\n"
      "o=- 12345 2 IN IP4 127.0.0.1\r\n"
      "s=-\r\n"
      "t=0 0\r\n"
      "a=group:BUNDLE dc_mid vid_mid\r\n"
      "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
      "c=IN IP4 0.0.0.0\r\n"
      "a=ice-ufrag:ufrag123\r\n"
      "a=ice-pwd:password1234567890123456\r\n"
      "a=fingerprint:sha-256 AA:BB:CC:DD\r\n"
      "a=setup:actpass\r\n"
      "a=mid:dc_mid\r\n"
      "a=sctp-port:5002\r\n"
      "a=max-message-size:131072\r\n"
      "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
      "c=IN IP4 0.0.0.0\r\n"
      "a=mid:vid_mid\r\n"
      "a=sendrecv\r\n"
      "a=rtpmap:96 H264/90000\r\n"
      "a=fmtp:96 packetization-mode=1;profile-level-id=42e01f\r\n";

  const auto parsed =
      PureVideoSdpDescription::Parse(app_first_offer, VideoCodec::kH264);
  ASSERT_TRUE(parsed.has_value());
  ASSERT_TRUE(parsed->data_m_section.has_value());
  EXPECT_EQ(parsed->data_m_section->mid, "dc_mid");
  EXPECT_EQ(parsed->data_m_section->sctp_port, 5002);
  EXPECT_EQ(parsed->data_m_section->max_message_size, 131072u);
  ASSERT_EQ(parsed->m_section_order.size(), 2u);
  EXPECT_EQ(parsed->m_section_order[0], SdpMediaKind::kApplication);
  EXPECT_EQ(parsed->m_section_order[1], SdpMediaKind::kVideo);

  const std::string serialized = parsed->Serialize();
  const size_t app_pos = serialized.find("m=application ");
  const size_t vid_pos = serialized.find("m=video ");
  ASSERT_NE(app_pos, std::string::npos);
  ASSERT_NE(vid_pos, std::string::npos);
  EXPECT_LT(app_pos, vid_pos);
  EXPECT_NE(serialized.find("a=group:BUNDLE dc_mid vid_mid"),
            std::string::npos);

  // 验证纯 DataChannel（无 m=video）SDP Offer 的解析兼容性
  const char* dc_only_offer =
      "v=0\r\n"
      "o=- 999 2 IN IP4 127.0.0.1\r\n"
      "s=-\r\n"
      "t=0 0\r\n"
      "m=application 9 DTLS/SCTP 5000\r\n"
      "a=ice-ufrag:dc_u\r\n"
      "a=ice-pwd:dc_pwd_1234567890123456\r\n"
      "a=fingerprint:sha-256 11:22:33:44\r\n"
      "a=mid:0\r\n"
      "a=sctpmap:5000 webrtc-datachannel 1024\r\n";
  const auto dc_only = PureVideoSdpDescription::Parse(dc_only_offer);
  ASSERT_TRUE(dc_only.has_value());
  EXPECT_TRUE(dc_only->video_m_sections.empty());
  ASSERT_TRUE(dc_only->data_m_section.has_value());
  EXPECT_EQ(dc_only->data_m_section->sctp_port, 5000);
}

// 19. 验证完整 SCTP 四次握手、DCEP 通道建立、32KB 大包分片丢包重传与 PR-SCTP FORWARD-TSN
TEST(SctpDataChannelTest, DcepFragmentationLossRecoveryAndPrSctpForwardTsn) {
  SimulatedClock sim_clock(Timestamp::Micros(1'000'000));

  struct SctpHarness final : public SctpDataChannelObserver {
    SctpHarness* peer = nullptr;
    SctpDataChannelManager* mgr = nullptr;
    SimulatedClock* clock = nullptr;
    bool drop_next_tx = false;
    std::deque<std::vector<uint8_t>> wire_queue;

    struct RxMsg {
      int cid = -1;
      bool is_binary = false;
      std::vector<uint8_t> data;
    };
    std::vector<std::pair<int, rtc_data_channel_state_e>> states;
    std::vector<RxMsg> messages;

    bool SendSctpPacketOverDtls(ArrayView<const uint8_t> packet) override {
      if (drop_next_tx) {
        drop_next_tx = false;
        return true;
      }
      wire_queue.emplace_back(packet.begin(), packet.end());
      return true;
    }
    void OnSctpDataChannelState(int channel_id,
                                const std::string& /*label*/,
                                rtc_data_channel_state_e state) override {
      states.emplace_back(channel_id, state);
    }
    void OnSctpDataChannelMessage(int channel_id,
                                  bool is_binary,
                                  std::vector<uint8_t> payload) override {
      messages.push_back(RxMsg{channel_id, is_binary, std::move(payload)});
    }
  };

  SctpHarness ha;
  SctpHarness hb;
  SctpDataChannelManager sctp_a(&sim_clock, &ha);
  SctpDataChannelManager sctp_b(&sim_clock, &hb);
  ha.peer = &hb;
  ha.mgr = &sctp_a;
  ha.clock = &sim_clock;
  hb.peer = &ha;
  hb.mgr = &sctp_b;
  hb.clock = &sim_clock;

  auto pump_wire = [&]() {
    bool progressed = true;
    while (progressed) {
      progressed = false;
      while (!ha.wire_queue.empty()) {
        auto pkt = std::move(ha.wire_queue.front());
        ha.wire_queue.pop_front();
        sctp_b.OnInboundSctpPacket(pkt, sim_clock.CurrentTime());
        progressed = true;
      }
      while (!hb.wire_queue.empty()) {
        auto pkt = std::move(hb.wire_queue.front());
        hb.wire_queue.pop_front();
        sctp_a.OnInboundSctpPacket(pkt, sim_clock.CurrentTime());
        progressed = true;
      }
    }
  };

  // 在握手前预先创建可靠有序通道与 PR-SCTP 限次重传（max_retransmits=0）通道
  DataChannelConfig reliable_cfg;
  reliable_cfg.label = "ctrl_reliable";
  reliable_cfg.ordered = true;
  const int ch_rel = sctp_a.CreateDataChannel(reliable_cfg);
  ASSERT_GE(ch_rel, 0);

  DataChannelConfig pr_cfg;
  pr_cfg.label = "telemetry_pr";
  pr_cfg.ordered = true;
  pr_cfg.max_retransmits = 0;
  const int ch_pr = sctp_a.CreateDataChannel(pr_cfg);
  ASSERT_GE(ch_pr, 0);

  // 预入队空文本消息（验证 RFC 8831 PPID 56 空负载编码）
  EXPECT_EQ(sctp_a.SendData(ch_rel, ArrayView<const uint8_t>(), false), RTC_OK);

  sctp_a.ConfigureAndStart(DtlsRole::kClient, 5000, 5000);
  sctp_b.ConfigureAndStart(DtlsRole::kServer, 5000, 5000);
  pump_wire();

  ASSERT_TRUE(sctp_a.IsAssociationEstablished());
  ASSERT_TRUE(sctp_b.IsAssociationEstablished());
  ASSERT_EQ(hb.messages.size(), 1u);
  EXPECT_FALSE(hb.messages[0].is_binary);
  EXPECT_TRUE(hb.messages[0].data.empty());

  // 测试 32 KB 多分片大二进制报文在丢包触发 T3 重传下的比特级精确恢复
  std::vector<uint8_t> big_blob(32 * 1024, 0);
  for (size_t i = 0; i < big_blob.size(); ++i) {
    big_blob[i] = static_cast<uint8_t>((i * 37 + 13) & 0xFFu);
  }
  ha.drop_next_tx = true;  // 故意丢弃首个分片包
  ASSERT_EQ(sctp_a.SendData(ch_rel, big_blob, true), RTC_OK);
  pump_wire();
  for (int step = 0; step < 30 && hb.messages.size() < 2; ++step) {
    sim_clock.AdvanceTime(TimeDelta::Millis(30));
    sctp_a.OnPeriodicTick(sim_clock.CurrentTime());
    sctp_b.OnPeriodicTick(sim_clock.CurrentTime());
    pump_wire();
  }
  ASSERT_EQ(hb.messages.size(), 2u);
  EXPECT_TRUE(hb.messages[1].is_binary);
  EXPECT_EQ(hb.messages[1].data, big_blob);

  // 测试 PR-SCTP（max_retransmits=0）：第一条报文丢失后通过 FORWARD-TSN 自动跳过，不阻塞第二条报文
  const std::string msg_lost = "stale_telemetry_1";
  const std::string msg_fresh = "fresh_telemetry_2";
  ha.drop_next_tx = true;
  ASSERT_EQ(
      sctp_a.SendData(
          ch_pr,
          MakeArrayView(reinterpret_cast<const uint8_t*>(msg_lost.data()),
                        msg_lost.size()),
          false),
      RTC_OK);
  ASSERT_EQ(
      sctp_a.SendData(
          ch_pr,
          MakeArrayView(reinterpret_cast<const uint8_t*>(msg_fresh.data()),
                        msg_fresh.size()),
          false),
      RTC_OK);
  pump_wire();
  for (int step = 0; step < 20 && hb.messages.size() < 3; ++step) {
    sim_clock.AdvanceTime(TimeDelta::Millis(40));
    sctp_a.OnPeriodicTick(sim_clock.CurrentTime());
    sctp_b.OnPeriodicTick(sim_clock.CurrentTime());
    pump_wire();
  }
  ASSERT_EQ(hb.messages.size(), 3u);
  const std::string delivered_str(hb.messages[2].data.begin(),
                                  hb.messages[2].data.end());
  EXPECT_EQ(delivered_str, msg_fresh);

  // 测试 RFC 6525 RE-CONFIG 流关闭通知
  EXPECT_EQ(sctp_a.CloseDataChannel(ch_rel), RTC_OK);
  pump_wire();
  bool saw_remote_close = false;
  for (const auto& [cid, st] : hb.states) {
    (void)cid;
    if (st == RTC_DATA_CHANNEL_CLOSED) {
      saw_remote_close = true;
    }
  }
  EXPECT_TRUE(saw_remote_close);

  // RFC 8832 第 6 节：收到确认前后分别核对 DATA 的有序标志和流序号。
  DataChannelConfig unordered;
  unordered.label = "telemetry";
  unordered.ordered = false;
  const int dc = sctp_a.CreateDataChannel(unordered);
  ASSERT_GE(dc, 0);
  const uint8_t byte[] = {42};
  ASSERT_EQ(sctp_a.SendData(dc, byte, true), RTC_OK);
  ASSERT_EQ(ha.wire_queue.size(), 2u);
  const auto& first = ha.wire_queue.back();
  ASSERT_GE(first.size(), 29u);
  EXPECT_EQ(first[13] & 4u, 0u);
  EXPECT_EQ(ReadBigEndian16(first.data() + 22), 1);
  // 模拟业务数据先于 OPEN 到达，排序完成后应仅投递一次。
  std::swap(ha.wire_queue[0], ha.wire_queue[1]);
  const size_t received = hb.messages.size();
  pump_wire();
  ASSERT_EQ(hb.messages.size(), received + 1);
  ASSERT_EQ(sctp_a.SendData(dc, byte, true), RTC_OK);
  ASSERT_FALSE(ha.wire_queue.empty());
  EXPECT_EQ(ha.wire_queue.back()[13] & 4u, 4u);
  pump_wire();

  // 从客户端收到奇数流的 OPEN 时，服务端只能返回重置，不得确认开流。
  const size_t old_states = hb.states.size();
  ASSERT_GE(sctp_a.CreateDataChannel(unordered), 0);
  ASSERT_FALSE(ha.wire_queue.empty());
  auto open = std::move(ha.wire_queue.back());
  ha.wire_queue.pop_back();
  ASSERT_GE(open.size(), 40u);
  WriteBigEndian16(open.data() + 20, 13);
  const uint32_t crc = ComputeSctpPacketCrc32c(open);
  for (size_t i = 0; i < 4; ++i) {
    open[8 + i] = static_cast<uint8_t>(crc >> (8 * i));
  }
  sctp_b.OnInboundSctpPacket(open, sim_clock.CurrentTime());
  EXPECT_EQ(hb.states.size(), old_states);
  EXPECT_TRUE(std::any_of(hb.wire_queue.begin(), hb.wire_queue.end(),
                           [](const auto& wire) {
                             return wire.size() > 12 && wire[12] == 130;
                           }));
  const uint8_t invalid_text[] = {0xc0, 0x80};
  EXPECT_EQ(sctp_a.SendData(dc, invalid_text, false), RTC_ERR_INVALID_ARG);
  unordered.label.assign(1, static_cast<char>(0xff));
  EXPECT_EQ(sctp_a.CreateDataChannel(unordered), RTC_ERR_INVALID_ARG);
}

// 20. 验证 IETF MoQ 数据对象封包器在逐字节流式分块到达与零字节负载下的解包准确性
TEST(MoqDataChannelTest, MoqDataPackagerStreamingUnpackAndZeroLengthPayload) {
  MoqDataObject obj_empty;
  obj_empty.object_id = 0;
  obj_empty.sender_peer_id = "drone_01";
  obj_empty.label = "heartbeat";
  obj_empty.is_binary = false;
  obj_empty.ordered = true;

  MoqDataObject obj_bin;
  obj_bin.object_id = 1;
  obj_bin.sender_peer_id = "drone_01";
  obj_bin.label = "lidar_scan";
  obj_bin.protocol = "raw_v1";
  obj_bin.timestamp_us = 987654321ULL;
  obj_bin.is_binary = true;
  obj_bin.ordered = false;
  obj_bin.payload.resize(4096);
  for (size_t i = 0; i < obj_bin.payload.size(); ++i) {
    obj_bin.payload[i] = static_cast<uint8_t>((i * 19) & 0xFFu);
  }

  std::vector<uint8_t> stream_bytes = MoqDataPackager::PackObject(obj_empty);
  const auto bin_bytes = MoqDataPackager::PackObject(obj_bin);
  stream_bytes.insert(stream_bytes.end(), bin_bytes.begin(), bin_bytes.end());

  std::vector<uint8_t> rx_buf;
  std::vector<MoqDataObject> decoded;
  for (size_t off = 0; off < stream_bytes.size(); off += 137) {
    const size_t chunk = std::min<size_t>(137, stream_bytes.size() - off);
    rx_buf.insert(rx_buf.end(), stream_bytes.begin() + off,
                  stream_bytes.begin() + off + chunk);
    while (!rx_buf.empty()) {
      size_t consumed = 0;
      auto parsed = MoqDataPackager::UnpackObject(rx_buf, &consumed);
      if (!parsed.has_value()) {
        break;
      }
      decoded.push_back(std::move(*parsed));
      rx_buf.erase(rx_buf.begin(),
                   rx_buf.begin() + static_cast<ptrdiff_t>(consumed));
    }
  }

  ASSERT_EQ(decoded.size(), 2u);
  EXPECT_EQ(decoded[0].sender_peer_id, "drone_01");
  EXPECT_EQ(decoded[0].label, "heartbeat");
  EXPECT_FALSE(decoded[0].is_binary);
  EXPECT_TRUE(decoded[0].payload.empty());

  EXPECT_EQ(decoded[1].object_id, 1u);
  EXPECT_EQ(decoded[1].label, "lidar_scan");
  EXPECT_EQ(decoded[1].protocol, "raw_v1");
  EXPECT_TRUE(decoded[1].is_binary);
  EXPECT_FALSE(decoded[1].ordered);
  EXPECT_EQ(decoded[1].payload, obj_bin.payload);
}

// 21. 验证 IETF draft-ietf-moq-transport-17 官方 vi64 测试向量（表 2）、SETUP、SUBGROUP_HEADER 与 OBJECT_DATAGRAM
TEST(MoqDraft17WireTest, Vi64Table2TestVectorsAndSubgroupAndDatagramCodec) {
  // 校验 draft-17 第 1.4.1 节表 2 官方字节序列测试向量。
  struct Vi64Vector {
    std::vector<uint8_t> wire;
    uint64_t expected;
    bool canonical;
  };
  const std::vector<Vi64Vector> vectors = {
      {{0x25}, 37ULL, true},
      {{0x80, 0x25}, 37ULL, false},
      {{0xbb, 0xbd}, 15293ULL, true},
      {{0xfa, 0xa1, 0xa0, 0xe4, 0x03, 0xd8}, 2893212287960ULL, true},
      {{0xfe, 0xfa, 0x31, 0x8f, 0xa8, 0xe3, 0xca, 0x11},
       70423237261249041ULL,
       true},
      {{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
       18446744073709551615ULL,
       true},
  };
  for (const auto& vec : vectors) {
    size_t off = 0;
    uint64_t decoded_val = 0;
    bool bad = false;
    ASSERT_TRUE(MoqtVarInt::Read(vec.wire, &off, &decoded_val, &bad));
    EXPECT_FALSE(bad);
    EXPECT_EQ(off, vec.wire.size());
    EXPECT_EQ(decoded_val, vec.expected);
    if (vec.canonical) {
      std::vector<uint8_t> reencoded;
      MoqtVarInt::Append(vec.expected, &reencoded);
      EXPECT_EQ(reencoded, vec.wire);
    }
  }

  // 校验 0xFC 与 0xFD 非法编码点必须触发 PROTOCOL_VIOLATION。
  for (uint8_t invalid_b : {uint8_t{0xFC}, uint8_t{0xFD}}) {
    const std::vector<uint8_t> bad_wire = {invalid_b, 0x01, 0x02, 0x03,
                                           0x04,      0x05, 0x06, 0x07};
    size_t off = 0;
    uint64_t val = 0;
    bool bad_cp = false;
    EXPECT_FALSE(MoqtVarInt::Read(bad_wire, &off, &val, &bad_cp));
    EXPECT_TRUE(bad_cp);
  }

  // 校验 SETUP (0x2F00) 与 Key-Value-Pair 升序差分编码。
  MoqControlMessage setup;
  setup.type = MoqControlMessageType::kSetup;
  setup.setup_options.push_back(
      MoqtKeyValuePair::MakeString(kMoqtSetupOptionImplementation, "RTCSDK-17"));
  setup.setup_options.push_back(
      MoqtKeyValuePair::MakeString(kMoqtSetupOptionPath, "/moq"));
  setup.setup_options.push_back(
      MoqtKeyValuePair::MakeVarInt(kMoqtSetupOptionMaxAuthTokenCacheSize, 4096));
  const auto setup_wire = setup.Encode();
  size_t s_consumed = 0;
  const auto parsed_setup = MoqControlMessage::Decode(setup_wire, &s_consumed);
  ASSERT_TRUE(parsed_setup.has_value());
  EXPECT_EQ(parsed_setup->type, MoqControlMessageType::kSetup);
  ASSERT_EQ(parsed_setup->setup_options.size(), 3u);
  EXPECT_EQ(parsed_setup->setup_options[0].type, kMoqtSetupOptionPath);
  EXPECT_EQ(parsed_setup->setup_options[1].type,
            kMoqtSetupOptionMaxAuthTokenCacheSize);
  EXPECT_EQ(parsed_setup->setup_options[1].int_value, 4096u);
  EXPECT_EQ(parsed_setup->setup_options[2].type,
            kMoqtSetupOptionImplementation);

  // 校验 SUBGROUP_HEADER (0x14) 与连续对象 Object ID Delta 等于 0 的紧凑编码。
  MoqSubgroupHeader shdr;
  shdr.track_alias = 2;
  shdr.group_id = 9;
  shdr.subgroup_id = 1;
  shdr.publisher_priority = 32;
  shdr.has_properties = true;
  std::vector<uint8_t> sg_stream = shdr.Encode();

  MoqtSubgroupObject obj0;
  obj0.object_id = 0;
  obj0.properties.push_back(MoqtKeyValuePair::MakeVarInt(0x02, 100));
  obj0.payload = {'a', 'b', 'c', 'd'};
  const auto w0 = obj0.Encode(std::nullopt, true);

  MoqtSubgroupObject obj1;
  obj1.object_id = 1;
  obj1.payload = {'e', 'f', 'g', 'h'};
  const auto w1 = obj1.Encode(0, true);
  // 连续递增 Object ID (0 -> 1) 的首字节 Object ID Delta 必须为 0x00。
  ASSERT_FALSE(w1.empty());
  EXPECT_EQ(w1[0], 0x00u);

  MoqtSubgroupObject obj_eog;
  obj_eog.object_id = 2;
  obj_eog.status = MoqtObjectStatus::kEndOfGroup;
  const auto w2 = obj_eog.Encode(1, true);

  sg_stream.insert(sg_stream.end(), w0.begin(), w0.end());
  sg_stream.insert(sg_stream.end(), w1.begin(), w1.end());
  sg_stream.insert(sg_stream.end(), w2.begin(), w2.end());

  size_t off = 0;
  auto dec_hdr = MoqSubgroupHeader::Decode(sg_stream, &off);
  ASSERT_TRUE(dec_hdr.has_value());
  EXPECT_EQ(dec_hdr->track_alias, 2u);
  EXPECT_EQ(dec_hdr->group_id, 9u);
  EXPECT_EQ(dec_hdr->subgroup_id, 1u);
  EXPECT_TRUE(dec_hdr->has_properties);

  size_t c0 = 0;
  auto dec0 = MoqtSubgroupObject::Decode(
      MakeArrayView(sg_stream.data() + off, sg_stream.size() - off),
      std::nullopt, true, &c0);
  ASSERT_TRUE(dec0.has_value());
  EXPECT_EQ(dec0->object_id, 0u);
  EXPECT_EQ(dec0->payload, obj0.payload);
  off += c0;

  size_t c1 = 0;
  auto dec1 = MoqtSubgroupObject::Decode(
      MakeArrayView(sg_stream.data() + off, sg_stream.size() - off),
      dec0->object_id, true, &c1);
  ASSERT_TRUE(dec1.has_value());
  EXPECT_EQ(dec1->object_id, 1u);
  EXPECT_EQ(dec1->payload, obj1.payload);
  off += c1;

  size_t c2 = 0;
  auto dec2 = MoqtSubgroupObject::Decode(
      MakeArrayView(sg_stream.data() + off, sg_stream.size() - off),
      dec1->object_id, true, &c2);
  ASSERT_TRUE(dec2.has_value());
  EXPECT_EQ(dec2->object_id, 2u);
  EXPECT_EQ(dec2->status, MoqtObjectStatus::kEndOfGroup);

  // 校验非法 SUBGROUP_HEADER 类型 0x16（SUBGROUP_ID_MODE == 0b11）触发协议违规。
  const std::vector<uint8_t> bad_sg = {0x16, 0x01, 0x01, 0x20};
  size_t bad_c = 0;
  bool sg_viol = false;
  EXPECT_FALSE(MoqSubgroupHeader::Decode(bad_sg, &bad_c, &sg_viol).has_value());
  EXPECT_TRUE(sg_viol);

  // 校验 OBJECT_DATAGRAM 往返与非法组合（0x22 = STATUS | END_OF_GROUP）拒绝。
  MoqtObjectDatagram dgram;
  dgram.track_alias = 50;
  dgram.group_id = 3;
  dgram.object_id = 7;
  dgram.publisher_priority = 10;
  dgram.end_of_group = true;
  dgram.payload = {0xDE, 0xAD, 0xBE, 0xEF};
  const auto dg_wire = dgram.Encode();
  const auto dg_dec = MoqtObjectDatagram::Decode(dg_wire);
  ASSERT_TRUE(dg_dec.has_value());
  EXPECT_EQ(dg_dec->track_alias, 50u);
  EXPECT_EQ(dg_dec->group_id, 3u);
  EXPECT_EQ(dg_dec->object_id, 7u);
  EXPECT_TRUE(dg_dec->end_of_group);
  EXPECT_EQ(dg_dec->payload, dgram.payload);

  const std::vector<uint8_t> bad_dg = {0x22, 0x01, 0x00, 0x01, 0x10, 0x03};
  bool dg_viol = false;
  EXPECT_FALSE(MoqtObjectDatagram::Decode(bad_dg, &dg_viol).has_value());
  EXPECT_TRUE(dg_viol);
}

// 22. 验证 HTTP/3 QPACK（静态表 + RFC 7541 Huffman）、SETTINGS、Capsule 与 WebTransport 错误码映射
TEST(Http3WebTransportUnitTest,
     QpackHuffmanSettingsCapsulesAndErrorCodeMapping) {
  const std::string sample =
      "https://rtc.example.com:4433/moq?room=alpha&token=xyz_123";
  const auto huff = QpackCodec::HuffmanEncode(sample);
  EXPECT_LT(huff.size(), sample.size());
  std::string plain;
  ASSERT_TRUE(QpackCodec::HuffmanDecode(huff, &plain));
  EXPECT_EQ(plain, sample);

  const std::vector<HttpHeaderField> req_headers = {
      {":method", "CONNECT"},
      {":scheme", "https"},
      {":authority", "127.0.0.1:4433"},
      {":path", "/moq"},
      {":protocol", "webtransport"},
      {"wt-available-protocols", FormatWtAvailableProtocols({"moqt-17", "h3"})},
  };
  const auto qpack_bytes = QpackCodec::EncodeFieldSection(req_headers, true);
  std::vector<HttpHeaderField> decoded_headers;
  ASSERT_TRUE(QpackCodec::DecodeFieldSection(qpack_bytes, &decoded_headers));
  ASSERT_EQ(decoded_headers.size(), req_headers.size());
  for (size_t i = 0; i < req_headers.size(); ++i) {
    EXPECT_EQ(decoded_headers[i].name, req_headers[i].name);
    EXPECT_EQ(decoded_headers[i].value, req_headers[i].value);
  }
  const auto parsed_protos =
      ParseWtAvailableProtocols(decoded_headers[5].value);
  ASSERT_EQ(parsed_protos.size(), 2u);
  EXPECT_EQ(parsed_protos[0], "moqt-17");
  EXPECT_EQ(parsed_protos[1], "h3");

  // 校验 HTTP/3 SETTINGS 帧往返。
  Http3Settings settings;
  settings.wt_max_sessions = 8;
  const auto settings_frame = settings.EncodeFrame();
  size_t f_consumed = 0;
  const auto parsed_frame = Http3Frame::Decode(settings_frame, &f_consumed);
  ASSERT_TRUE(parsed_frame.has_value());
  EXPECT_EQ(parsed_frame->type, kH3FrameSettings);
  const auto parsed_settings =
      Http3Settings::DecodePayload(parsed_frame->payload);
  ASSERT_TRUE(parsed_settings.has_value());
  EXPECT_TRUE(parsed_settings->enable_connect_protocol);
  EXPECT_TRUE(parsed_settings->h3_datagram);
  EXPECT_EQ(parsed_settings->wt_max_sessions, 8u);

  // 校验 WT_CLOSE_SESSION Capsule 往返。
  const auto close_cap =
      WebTransportCapsule::EncodeCloseSession(42, "graceful shutdown");
  size_t cap_consumed = 0;
  const auto dec_cap = WebTransportCapsule::Decode(close_cap, &cap_consumed);
  ASSERT_TRUE(dec_cap.has_value());
  EXPECT_EQ(dec_cap->type, kWtCapsuleCloseSession);
  uint32_t err_code = 0;
  std::string err_msg;
  ASSERT_TRUE(WebTransportCapsule::DecodeCloseSession(dec_cap->value, &err_code,
                                                      &err_msg));
  EXPECT_EQ(err_code, 42u);
  EXPECT_EQ(err_msg, "graceful shutdown");

  // 校验 draft-ietf-webtrans-http3-14 图 4 应用错误码首尾边界与跳过 grease 槽位映射。
  EXPECT_EQ(WebTransportCodeToHttp3Code(0u), 0x52E4A40FA8DBULL);
  EXPECT_EQ(WebTransportCodeToHttp3Code(0xFFFFFFFFu), 0x52E5AC983162ULL);
  for (uint32_t code : {0u, 1u, 29u, 30u, 31u, 1024u, 0xFFFFFFFFu}) {
    const uint64_t h3_code = WebTransportCodeToHttp3Code(code);
    EXPECT_NE((h3_code - 0x21ULL) % 0x1FULL, 0u);
    const auto back = Http3CodeToWebTransportCode(h3_code);
    ASSERT_TRUE(back.has_value());
    EXPECT_EQ(*back, code);
  }
}

TEST(IceStunDnsResolutionTest, UriParsingAndAsyncDomainNameSrflxGathering) {
  TurnServerSpec spec{};
  ASSERT_TRUE(IceTransportChannel::ParseIceServerUri(
      "stun:stun.l.google.com:19302", "", "", &spec));
  EXPECT_FALSE(spec.is_turn);
  EXPECT_EQ(spec.host, "stun.l.google.com");
  EXPECT_EQ(spec.port, 19302);
  EXPECT_EQ(spec.server_endpoint.port(), 0);

  ASSERT_TRUE(IceTransportChannel::ParseIceServerUri(
      "stun:stun.cloudflare.com", "", "", &spec));
  EXPECT_FALSE(spec.is_turn);
  EXPECT_EQ(spec.host, "stun.cloudflare.com");
  EXPECT_EQ(spec.port, 3478);

  ASSERT_TRUE(IceTransportChannel::ParseIceServerUri(
      "stuns:stun.example.org", "", "", &spec));
  EXPECT_FALSE(spec.is_turn);
  EXPECT_EQ(spec.port, 5349);

  ASSERT_TRUE(IceTransportChannel::ParseIceServerUri(
      "turn:turn.example.com:3479?transport=udp", "alice", "secret", &spec));
  EXPECT_TRUE(spec.is_turn);
  EXPECT_EQ(spec.host, "turn.example.com");
  EXPECT_EQ(spec.port, 3479);
  EXPECT_EQ(spec.username, "alice");
  EXPECT_EQ(spec.password, "secret");

  ASSERT_TRUE(IceTransportChannel::ParseIceServerUri(
      "stun://localhost:19302", "", "", &spec));
  EXPECT_EQ(spec.host, "localhost");
  EXPECT_EQ(spec.port, 19302);

  ASSERT_TRUE(IceTransportChannel::ParseIceServerUri(
      "stun:[2001:4860:4860::8888]:19302", "", "", &spec));
  EXPECT_EQ(spec.host, "2001:4860:4860::8888");
  EXPECT_EQ(spec.port, 19302);
  EXPECT_TRUE(spec.server_endpoint.address().is_v6());

  EXPECT_FALSE(IceTransportChannel::ParseIceServerUri(
      "turn:turn.example.com:3478?transport=tcp", "u", "p", &spec));
  EXPECT_FALSE(IceTransportChannel::ParseIceServerUri(
      "http://example.com:3478", "", "", &spec));
  EXPECT_FALSE(
      IceTransportChannel::ParseIceServerUri("stun::3478", "", "", &spec));

  // 启动本地真实 UDP STUN 反射服务，并通过域名 `stun:localhost:<port>` 验证异步 DNS 解析与 srflx 收集。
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
              boost::asio::ip::make_address_v4("198.51.100.88"), 49152));
          const auto wire = resp.Serialize("", true);
          stun_sock.send_to(boost::asio::buffer(wire), cli_ep, 0, ec);
        }
      } else {
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
      }
    }
  });

  TaskQueueBoost net_q("test-ice-dns", TaskQueuePriority::kHigh);
  IceTransportChannel ice(Clock::GetRealTimeClock(), &net_q, nullptr, true);

  TurnServerSpec bad_dns_spec{};
  ASSERT_TRUE(IceTransportChannel::ParseIceServerUri(
      "stun:nonexistent.invalid:3478", "", "", &bad_dns_spec));
  TurnServerSpec localhost_spec{};
  ASSERT_TRUE(IceTransportChannel::ParseIceServerUri(
      "stun:localhost:" + std::to_string(stun_port), "", "", &localhost_spec));
  EXPECT_EQ(localhost_spec.server_endpoint.port(), 0);

  ice.ConfigureServers({bad_dns_spec, localhost_spec});
  ASSERT_TRUE(ice.StartGatheringAndBind(0));
  EXPECT_TRUE(ice.WaitForServerReflexiveGathering(TimeDelta::Millis(1500)));

  const auto cands = ice.LocalCandidatesSnapshot();
  bool found_srflx = false;
  for (const auto& c : cands) {
    if (c.type == IceCandidateType::kSrflx &&
        c.address.address().to_string() == "198.51.100.88" &&
        c.address.port() == 49152) {
      found_srflx = true;
    }
  }
  EXPECT_TRUE(found_srflx);

  stop_stun.store(true, std::memory_order_release);
  stun_thread.join();
  net_q.Shutdown();
}

TEST(QuicTransportTest, VariableLengthCidAndW3cWebTransportCertHash) {
  // 模拟浏览器发送 16 字节 DCID + 0 字节 SCID 的 QUIC Initial 数据包。
  const uint8_t browser_dcid[16] = {0x10, 0x21, 0x32, 0x43, 0x54, 0x65,
                                    0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb,
                                    0xdc, 0xed, 0xfe, 0x0f};
  QuicTrafficKeys client_keys;
  QuicTrafficKeys server_keys;
  ASSERT_TRUE(QuicCryptoUtils::DeriveInitialKeys(
      MakeArrayView(browser_dcid, 16), &client_keys, &server_keys, nullptr));

  std::vector<uint8_t> hdr = {0xC3, 0x00, 0x00, 0x00, 0x01, 0x10};
  hdr.insert(hdr.end(), browser_dcid, browser_dcid + 16);
  hdr.push_back(0x00);  // SCID 长度 = 0（如 Firefox neqo 默认行为）
  hdr.push_back(0x00);  // Token 长度 = 0

  const uint8_t ping[] = {0x01};
  const auto pkt = QuicCryptoUtils::ProtectPacket(
      client_keys, 0, hdr, /*is_long_header=*/true, MakeArrayView(ping, 1),
      kQuicMinClientInitialSize);
  ASSERT_GE(pkt.size(), kQuicMinClientInitialSize);

  const auto unprot = QuicCryptoUtils::UnprotectPacket(pkt, client_keys, -1);
  ASSERT_TRUE(unprot.has_value());
  EXPECT_EQ(unprot->dcid.size(), 16u);
  EXPECT_TRUE(unprot->scid.empty());
  EXPECT_EQ(0, std::memcmp(unprot->dcid.data(), browser_dcid, 16));

  // 验证 QUIC 服务端生成的 W3C WebTransport 自定义证书指纹非空且格式合规。
  TaskQueueBoost q("test-quic-cert", TaskQueuePriority::kNormal);
  class DummyVisitor final : public IQuicServerVisitor {
   public:
    void OnServerSessionConnected(
        std::shared_ptr<QuicServerSessionHandle>) override {}
    void OnServerSessionDisconnected(uint64_t, int) override {}
    void OnServerStreamOpened(uint64_t, uint64_t, bool) override {}
    void OnServerStreamData(uint64_t,
                            uint64_t,
                            ArrayView<const uint8_t>,
                            bool) override {}
    void OnServerStreamReset(uint64_t, uint64_t, uint64_t) override {}
  } dummy;
  AsioQuicServer srv(Clock::GetRealTimeClock(), &q, &dummy, "127.0.0.1", "h3");
  EXPECT_EQ(srv.certificate_sha256_hex().size(), 64u);
  q.Shutdown();
}

TEST(StunTurnCodecUnitTest, Rfc5766AttributesMultiPeerDataAndChannelData) {
  const std::string realm = "rtc.turn.local";
  const std::string user = "device_01";
  const std::string pass = "turn_secret_key";
  const std::string key = StunMessage::ComputeLongTermKey(user, realm, pass);
  ASSERT_EQ(key.size(), 16u);

  // 1. 验证 TURN Allocate 请求属性（REQUESTED-TRANSPORT、LIFETIME、SOFTWARE、长期凭证完整性）。
  StunMessage alloc_req(StunMessageType::kAllocateRequest);
  alloc_req.set_requested_transport(17);
  alloc_req.set_lifetime(1200);
  alloc_req.set_username(user);
  alloc_req.set_realm(realm);
  alloc_req.set_nonce("1700000000:abcdef0123456789");
  alloc_req.set_software("RTCSDK-UnitTest");

  const auto alloc_wire = alloc_req.Serialize(key, true);
  const auto parsed_alloc = StunMessage::Parse(alloc_wire, key);
  ASSERT_TRUE(parsed_alloc.has_value());
  EXPECT_EQ(parsed_alloc->type(), StunMessageType::kAllocateRequest);
  EXPECT_TRUE(parsed_alloc->has_message_integrity());
  ASSERT_TRUE(parsed_alloc->requested_transport().has_value());
  EXPECT_EQ(*parsed_alloc->requested_transport(), 17u);
  ASSERT_TRUE(parsed_alloc->lifetime().has_value());
  EXPECT_EQ(*parsed_alloc->lifetime(), 1200u);
  EXPECT_EQ(parsed_alloc->username().value_or(""), user);
  EXPECT_EQ(parsed_alloc->realm().value_or(""), realm);
  EXPECT_EQ(parsed_alloc->software().value_or(""), "RTCSDK-UnitTest");
  // 使用错误密钥解析必须拒绝。
  EXPECT_FALSE(StunMessage::Parse(alloc_wire, "wrong_16byte_key").has_value());

  // 2. 验证 CreatePermission 携带多个 XOR-PEER-ADDRESS 属性的编解码保序性。
  StunMessage perm_req(StunMessageType::kCreatePermissionRequest);
  const boost::asio::ip::udp::endpoint peer1(
      boost::asio::ip::make_address_v4("198.51.100.10"), 50000);
  const boost::asio::ip::udp::endpoint peer2(
      boost::asio::ip::make_address_v4("203.0.113.25"), 50002);
  perm_req.add_xor_peer_address(peer1);
  perm_req.add_xor_peer_address(peer2);
  const auto perm_wire = perm_req.Serialize(key, true);
  const auto parsed_perm = StunMessage::Parse(perm_wire, key);
  ASSERT_TRUE(parsed_perm.has_value());
  ASSERT_EQ(parsed_perm->xor_peer_addresses().size(), 2u);
  EXPECT_EQ(parsed_perm->xor_peer_addresses()[0], peer1);
  EXPECT_EQ(parsed_perm->xor_peer_addresses()[1], peer2);

  // 3. 验证非 4 字节对齐负载的 Send Indication（DATA 属性 4 字节填充边界）与错误码原因短语。
  StunMessage send_ind(StunMessageType::kSendIndication);
  send_ind.set_xor_peer_address(peer1);
  const std::vector<uint8_t> odd_payload = {0x01, 0x02, 0x03, 0x04, 0x05,
                                            0x06, 0x07, 0x08, 0x09, 0x0A,
                                            0x0B, 0x0C, 0x0D};
  send_ind.set_data(odd_payload);
  const auto ind_wire = send_ind.Serialize("", true);
  const auto parsed_ind = StunMessage::Parse(ind_wire, "");
  ASSERT_TRUE(parsed_ind.has_value());
  EXPECT_EQ(parsed_ind->type(), StunMessageType::kSendIndication);
  ASSERT_TRUE(parsed_ind->xor_peer_address().has_value());
  EXPECT_EQ(*parsed_ind->xor_peer_address(), peer1);
  ASSERT_TRUE(parsed_ind->data().has_value());
  EXPECT_EQ(*parsed_ind->data(), odd_payload);

  StunMessage err_resp(StunMessageType::kAllocateErrorResponse);
  err_resp.set_error_code(438, "Stale Nonce");
  const auto err_wire = err_resp.Serialize("", true);
  const auto parsed_err = StunMessage::Parse(err_wire, "");
  ASSERT_TRUE(parsed_err.has_value());
  ASSERT_TRUE(parsed_err->error_code().has_value());
  EXPECT_EQ(*parsed_err->error_code(), 438);
  EXPECT_EQ(parsed_err->error_reason(), "Stale Nonce");

  // 4. 验证 RFC 5766 4 字节 ChannelData 封装与解封装。
  const auto ch_wire = TurnChannelDataCodec::Wrap(0x4003, odd_payload);
  EXPECT_TRUE(TurnChannelDataCodec::IsChannelData(ch_wire));
  uint16_t ch_num = 0;
  ArrayView<const uint8_t> unwrapped;
  ASSERT_TRUE(TurnChannelDataCodec::Unwrap(ch_wire, &ch_num, &unwrapped));
  EXPECT_EQ(ch_num, 0x4003);
  EXPECT_EQ(std::vector<uint8_t>(unwrapped.begin(), unwrapped.end()),
            odd_payload);
}

// 验证 RFC 8627 全变体线速格式（15/46/110 位柔性掩码、F=1 2-D 矩阵剥离纠错、R=1 单包重传、R=1,F=1 忽略）及跨 65535->0 缓存淘汰无泄漏
TEST(RtpRtcpTest, Rfc8627AllVariantsWrapAroundAnd2DPeeling) {
  constexpr uint32_t kMediaSsrc = 0xAABBCCDDu;
  constexpr uint32_t kFecSsrc = 0x11223344u;
  constexpr uint8_t kMediaPt = 96;
  constexpr uint8_t kFecPt = 118;

  RtpHeaderExtensionMap ext_map = RtpHeaderExtensionMap::BrowserDefault();
  FlexfecSender sender(kFecPt, kFecSsrc, kMediaSsrc, "0", 10'000'000);
  FlexfecReceiver receiver(kFecSsrc, kMediaSsrc, 10'000'000);
  receiver.set_extension_map(ext_map);

  auto make_media_pkt = [&](uint16_t seq, uint32_t ts, size_t payload_len,
                            bool marker, uint16_t twcc) {
    RtpPacket p;
    p.set_extension_map(ext_map);
    p.set_payload_type(kMediaPt);
    p.set_ssrc(kMediaSsrc);
    p.set_sequence_number(seq);
    p.set_timestamp(ts);
    p.set_marker(marker);
    p.SetMid("0");
    p.set_transport_sequence_number(twcc);
    p.SetAbsoluteSendTime(Timestamp::Millis(1000 + (seq % 500)));
    std::vector<uint8_t> body(payload_len);
    for (size_t i = 0; i < payload_len; ++i) {
      body[i] = static_cast<uint8_t>((seq * 13u + i * 7u) & 0xFFu);
    }
    p.SetPayload(body);
    return p;
  };

  // 1) 校验 RFC 8627 第 4.2.1 / 4.2.2.1 节（R=0, F=0）15 位掩码头部字段字节布局。
  const RtpPacket p0 = make_media_pkt(500, 90000, 120, false, 10);
  const RtpPacket p1 = make_media_pkt(501, 90000, 185, true, 11);
  auto fec_15 = sender.BuildFlexibleMaskParityPacket({&p0, &p1});
  ASSERT_TRUE(fec_15.has_value());
  // Marker 必须为 false，且 RTP 头 CSRC[0] 等于受保护源 SSRC。
  EXPECT_FALSE(fec_15->marker());
  ASSERT_EQ(fec_15->csrcs().size(), 1u);
  EXPECT_EQ(fec_15->csrcs()[0], kMediaSsrc);
  ASSERT_GE(fec_15->payload_size(), 12u);
  const uint8_t* f15 = fec_15->payload().data();
  EXPECT_EQ(f15[0] & 0xC0u, 0x00u);  // R=0, F=0
  const uint16_t expected_len_rec =
      static_cast<uint16_t>((p0.SerializedSize() - 12) ^
                            (p1.SerializedSize() - 12));
  EXPECT_EQ(ReadBigEndian16(f15 + 2), expected_len_rec);
  EXPECT_EQ(ReadBigEndian16(f15 + 8), 500u);
  // j=0 (MSB bit14) 与 j=1 (bit13) 置 1，k0=0 -> 0x6000。
  EXPECT_EQ(ReadBigEndian16(f15 + 10), 0x6000u);

  // 2) 校验 46 位（偏移 30）与 110 位（偏移 95）级联 k-bit 掩码丢包精确恢复（含扩展头）。
  const RtpPacket p_wide_a = make_media_pkt(1000, 180000, 140, false, 20);
  const RtpPacket p_wide_b = make_media_pkt(1030, 183000, 210, false, 21);
  const RtpPacket p_wide_c = make_media_pkt(1095, 189000, 95, true, 22);
  auto fec_110 =
      sender.BuildFlexibleMaskParityPacket({&p_wide_a, &p_wide_b, &p_wide_c});
  ASSERT_TRUE(fec_110.has_value());
  ASSERT_GE(fec_110->payload_size(), 24u);
  // 首掩码字 k0=1 (0x8000)，次掩码字 k1=1 (0x80000000)。
  EXPECT_NE(ReadBigEndian16(fec_110->payload().data() + 10) & 0x8000u, 0u);
  EXPECT_NE(ReadBigEndian32(fec_110->payload().data() + 12) & 0x80000000u, 0u);

  EXPECT_TRUE(receiver.OnRtpPacket(p_wide_a).empty());
  EXPECT_TRUE(receiver.OnRtpPacket(*fec_110).empty());
  auto rec_110 = receiver.OnRtpPacket(p_wide_c);
  ASSERT_EQ(rec_110.size(), 1u);
  EXPECT_EQ(rec_110[0].sequence_number(), 1030u);
  EXPECT_EQ(rec_110[0].payload(), p_wide_b.payload());
  EXPECT_EQ(rec_110[0].transport_sequence_number(),
            p_wide_b.transport_sequence_number());
  EXPECT_EQ(rec_110[0].mid(), p_wide_b.mid());

  // 3) 校验 R=0, F=1（固定 2×2 矩阵）双丢包级联剥离纠错与非法 L=0,D=0 拒绝。
  EXPECT_FALSE(
      sender.BuildFixedMatrixParityPacket({&p0}, 500, 0, 0).has_value());
  const RtpPacket m00 = make_media_pkt(2000, 270000, 100, false, 30);
  const RtpPacket m01 = make_media_pkt(2001, 270000, 130, false, 31);
  const RtpPacket m10 = make_media_pkt(2002, 273000, 110, false, 32);
  const RtpPacket m11 = make_media_pkt(2003, 273000, 150, true, 33);
  auto row0_fec = sender.BuildFixedMatrixParityPacket({&m00, &m01}, 2000, 2, 1);
  auto col1_fec = sender.BuildFixedMatrixParityPacket({&m01, &m11}, 2001, 2, 2);
  ASSERT_TRUE(row0_fec.has_value());
  ASSERT_TRUE(col1_fec.has_value());
  // 同时丢失 m01 (2001) 与 m11 (2003)：收到 m00、col1_fec、row0_fec 后应一次性级联恢复 m01 与 m11！
  EXPECT_TRUE(receiver.OnRtpPacket(m00).empty());
  EXPECT_TRUE(receiver.OnRtpPacket(m10).empty());
  EXPECT_TRUE(receiver.OnRtpPacket(*col1_fec).empty());
  auto peeled = receiver.OnRtpPacket(*row0_fec);
  ASSERT_EQ(peeled.size(), 2u);
  EXPECT_EQ(peeled[0].sequence_number(), 2001u);
  EXPECT_EQ(peeled[0].payload(), m01.payload());
  EXPECT_EQ(peeled[1].sequence_number(), 2003u);
  EXPECT_EQ(peeled[1].payload(), m11.payload());
  EXPECT_EQ(receiver.PendingFecCountForTest(), 0u);

  // 4) 校验 R=1, F=0 单包重传恢复，以及 R=1, F=1 保留位严格忽略。
  const RtpPacket lost_single = make_media_pkt(3000, 360000, 160, true, 40);
  auto rtx_fec = sender.BuildRetransmissionPacket(lost_single);
  ASSERT_TRUE(rtx_fec.has_value());
  EXPECT_TRUE(rtx_fec->csrcs().empty());
  EXPECT_EQ(rtx_fec->payload()[0] & 0xC0u, 0x80u);  // R=1, F=0

  RtpPacket reserved_rf11 = *rtx_fec;
  (*reserved_rf11.mutable_payload())[0] |= 0xC0u;  // R=1, F=1 必须被忽略
  EXPECT_TRUE(receiver.OnRtpPacket(reserved_rf11).empty());

  auto rec_single = receiver.OnRtpPacket(*rtx_fec);
  ASSERT_EQ(rec_single.size(), 1u);
  EXPECT_EQ(rec_single[0].sequence_number(), 3000u);
  EXPECT_EQ(rec_single[0].payload(), lost_single.payload());

  // 5) 校验跨 65535 -> 0 序列号回绕与超过 600 包后的缓存精确淘汰（无泄漏、无回绕误删）。
  FlexfecReceiver wrap_rx(kFecSsrc, kMediaSsrc);
  wrap_rx.set_extension_map(ext_map);
  for (int step = 0; step < 620; ++step) {
    const uint16_t seq = static_cast<uint16_t>(65200u + step);
    const RtpPacket mp = make_media_pkt(seq, 400000 + step * 3000, 80, true,
                                        static_cast<uint16_t>(step));
    EXPECT_TRUE(wrap_rx.OnRtpPacket(mp).empty());
  }
  EXPECT_LE(wrap_rx.CachedMediaCountForTest(), 512u);

  // 在回绕边界 65535 -> 0 构造一组 4 包（丢弃 seq=0），验证回绕后最新报文未被 begin() 误删！
  FlexfecReceiver boundary_rx(kFecSsrc, kMediaSsrc);
  boundary_rx.set_extension_map(ext_map);
  for (int pre = 0; pre < 520; ++pre) {
    const uint16_t seq = static_cast<uint16_t>(65014u + pre);
    boundary_rx.OnRtpPacket(
        make_media_pkt(seq, 500000 + pre * 90, 64, false, pre));
  }
  const RtpPacket w_65534 = make_media_pkt(65534, 600000, 90, false, 600);
  const RtpPacket w_65535 = make_media_pkt(65535, 600000, 95, false, 601);
  const RtpPacket w_0 = make_media_pkt(0, 600000, 100, false, 602);
  const RtpPacket w_1 = make_media_pkt(1, 600000, 105, true, 603);
  auto wrap_fec =
      sender.BuildFlexibleMaskParityPacket({&w_65534, &w_65535, &w_0, &w_1});
  ASSERT_TRUE(wrap_fec.has_value());
  boundary_rx.OnRtpPacket(w_65534);
  boundary_rx.OnRtpPacket(w_65535);
  boundary_rx.OnRtpPacket(w_1);
  auto rec_wrap = boundary_rx.OnRtpPacket(*wrap_fec);
  ASSERT_EQ(rec_wrap.size(), 1u);
  EXPECT_EQ(rec_wrap[0].sequence_number(), 0u);
  EXPECT_EQ(rec_wrap[0].payload(), w_0.payload());
  EXPECT_LE(boundary_rx.CachedMediaCountForTest(), 512u);
  EXPECT_EQ(boundary_rx.PendingFecCountForTest(), 0u);

  // 6) 验证 SDP 默认序列化标准 RFC 8627 `flexfec/90000` 与 `a=ssrc-group:FEC-FR` 往返解析。
  PureVideoSdpDescription desc;
  desc.ice_params = {"ufrag1", "pwd1234567890123456789012"};
  desc.dtls_fingerprint_sha256 =
      "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:"
      "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";
  VideoMediaTrackDesc vm;
  vm.has_flexfec = true;
  vm.flexfec_pt = 118;
  vm.flexfec_repair_window_us = 8'000'000;
  vm.primary_ssrc = kMediaSsrc;
  vm.primary_rtx_ssrc = kMediaSsrc + 1;
  vm.flexfec_ssrc = kFecSsrc;
  desc.video_m_sections.push_back(vm);
  const std::string sdp_text = desc.Serialize();
  EXPECT_NE(sdp_text.find("a=rtpmap:118 flexfec/90000\r\n"), std::string::npos);
  EXPECT_NE(sdp_text.find("a=fmtp:118 repair-window=8000000\r\n"),
            std::string::npos);
  EXPECT_NE(sdp_text.find("a=ssrc-group:FEC-FR "), std::string::npos);
  const auto reparsed =
      PureVideoSdpDescription::Parse(sdp_text, VideoCodec::kH264);
  ASSERT_TRUE(reparsed.has_value());
  ASSERT_EQ(reparsed->video_m_sections.size(), 1u);
  EXPECT_TRUE(reparsed->video_m_sections[0].has_flexfec);
  EXPECT_EQ(reparsed->video_m_sections[0].flexfec_subtype, "flexfec");
  EXPECT_EQ(reparsed->video_m_sections[0].flexfec_repair_window_us, 8'000'000u);
  EXPECT_EQ(reparsed->video_m_sections[0].flexfec_ssrc, kFecSsrc);
}

// 验证负 frame_id 与畸形 DependencyDescriptor (fdiffs > fid / fdiffs == 0) 绝不触发越界读写或崩溃
TEST(DefectRegressionTest, NegativeFrameIdAndMalformedDependencyDiffs) {
  DecodedFramesHistory history(256);
  EXPECT_FALSE(history.WasDecoded(-1));
  EXPECT_FALSE(history.WasDecoded(-999999));
  history.InsertDecoded(-42, 90000);
  EXPECT_FALSE(history.WasDecoded(-42));
  history.InsertDecoded(0, 90000);
  EXPECT_TRUE(history.WasDecoded(0));

  RtpFrameReferenceFinder finder;
  AssembledRtpFrame malformed;
  malformed.first_seq_num = 10;
  malformed.last_seq_num = 10;
  malformed.rtp_timestamp = 90000;
  malformed.is_keyframe = false;
  CompactDependencyExtension bad_ext;
  bad_ext.frame_number = 2;
  bad_ext.spatial_id = 0;
  bad_ext.temporal_id = 0;
  bad_ext.discardable = false;
  bad_ext.num_fdiffs = 1;
  bad_ext.fdiffs[0] = 50;  // fdiffs > unwrapped frame_number -> 必须安全丢弃
  malformed.dependency_ext = bad_ext;
  EXPECT_TRUE(finder.ManageFrame(std::move(malformed)).empty());

  AssembledRtpFrame zero_diff;
  zero_diff.first_seq_num = 11;
  zero_diff.last_seq_num = 11;
  zero_diff.rtp_timestamp = 93000;
  bad_ext.frame_number = 3;
  bad_ext.fdiffs[0] = 0;  // fdiff == 0 自引用 -> 必须安全丢弃
  zero_diff.dependency_ext = bad_ext;
  EXPECT_TRUE(finder.ManageFrame(std::move(zero_diff)).empty());
}

// 验证 NackModule2 在跨度 >32768 或超大跳变时无 std::map 比较器 UB 且无万级节点瞬时尖峰
TEST(DefectRegressionTest, NackModule2WideSpanAndHugeJump) {
  NackModule2 nack;
  bool kf_req = false;
  nack.OnReceivedPacket(10, true, false, Timestamp::Millis(100), &kf_req);
  EXPECT_FALSE(kf_req);

  // 1) 构造同时包含跨度 >32768 的两个未恢复丢包（seq=11 与 seq=35011，跨度 35000 > 32768）：
  //    旧环形 SeqNumLess 比较器在此场景下违反严格弱序破坏红黑树，展开为 int64_t 后严格有序无 UB。
  nack.OnReceivedPacket(12, false, false, Timestamp::Millis(105), &kf_req);
  EXPECT_EQ(nack.PendingNackCount(), 1u);
  for (uint16_t s = 13; s <= 35010; ++s) {
    nack.OnReceivedPacket(s, false, false, Timestamp::Millis(110), &kf_req);
  }
  nack.OnReceivedPacket(35012, false, false, Timestamp::Millis(115), &kf_req);
  EXPECT_EQ(nack.PendingNackCount(), 2u);

  // 2) 单步前向跳变 20000（>kMaxNackPackets=512）：应 O(1) 清空并请求关键帧，绝不瞬时插入两万个节点。
  kf_req = false;
  auto jump_batch =
      nack.OnReceivedPacket(55012, false, false, Timestamp::Millis(120), &kf_req);
  EXPECT_TRUE(kf_req);
  EXPECT_TRUE(jump_batch.empty());
  EXPECT_EQ(nack.PendingNackCount(), 0u);

  // 3) 随后正常丢 1 包（55013），应立即恢复精确跟踪。
  kf_req = false;
  nack.OnReceivedPacket(55014, false, false, Timestamp::Millis(140), &kf_req);
  EXPECT_FALSE(kf_req);
  EXPECT_EQ(nack.PendingNackCount(), 1u);
}

// 验证日志回调内重入打日志以及在回调内移除自身 Sink 不会死锁或无限递归
TEST(DefectRegressionTest, ReentrantLogSinkAndSelfRemoveNoDeadlock) {
  class ReentrantSelfRemovingSink final : public LogSink {
   public:
    void OnLogMessage(const LogEntryView& /*entry*/,
                      std::string_view /*formatted_line*/) override {
      const int prev = calls.fetch_add(1, std::memory_order_relaxed);
      if (prev == 0) {
        RTC_LOG(kInfo) << "nested_log_inside_sink_callback";
        RtcVideoEngine::RemoveLogSink(this);
      }
    }
    std::atomic<int> calls{0};
  } sink;

  LogMessage::SetLogToStderr(false);
  RtcVideoEngine::AddLogSink(&sink, LoggingSeverity::kInfo);
  RTC_LOG(kInfo) << "outer_trigger_log_message";
  EXPECT_EQ(sink.calls.load(), 1);
  LogMessage::SetLogToStderr(true);
}

// 验证 PacketSlabPool 分配的 PacketPtr 生命周期长于池本身时安全释放无悬垂/泄漏
TEST(DefectRegressionTest, PacketSlabPoolPacketOutlivesPool) {
  PacketSlabPool::PacketPtr held_pkt;
  {
    auto pool = PacketSlabPool::Create(4);
    ASSERT_NE(pool, nullptr);
    held_pkt = pool->Acquire();
    ASSERT_NE(held_pkt, nullptr);
    held_pkt->size = 32;
    held_pkt->MutableData()[0] = 0x5Au;
  }
  EXPECT_EQ(held_pkt->Data()[0], 0x5Au);
  held_pkt.reset();
}

// 验证超过 16 字节的 mid / rid 自动切换 RFC 8285 双字节扩展头且 SerializedSize 与实际字节数严格一致
TEST(DefectRegressionTest, LongMidRidTwoByteHeaderExtensionRoundTrip) {
  RtpHeaderExtensionMap ext_map;  // 完整启用 mid_id=3, rid_id=4, repaired_rid_id=5
  RtpPacket pkt;
  pkt.set_extension_map(ext_map);
  pkt.set_payload_type(96);
  pkt.set_ssrc(0xCAFEBABEu);
  pkt.set_sequence_number(1024);
  pkt.set_timestamp(180000);

  const std::string long_mid = "video_mid_exceeding_sixteen_bytes_36";
  const std::string long_rid = "simulcast_rid_exceeding_16_bytes";
  ASSERT_GT(long_mid.size(), 16u);
  ASSERT_GT(long_rid.size(), 16u);
  pkt.SetMid(long_mid);
  pkt.SetRid(long_rid);
  const uint8_t payload[] = {0x01, 0x02, 0x03, 0x04};
  pkt.SetPayload(payload);

  const size_t predicted_size = pkt.SerializedSize();
  const auto wire = pkt.Serialize();
  EXPECT_EQ(wire.size(), predicted_size);

  RtpPacket parsed;
  parsed.set_extension_map(ext_map);
  ASSERT_TRUE(parsed.Parse(wire));
  EXPECT_EQ(parsed.mid(), long_mid);
  EXPECT_EQ(parsed.rid(), long_rid);
}

// 验证 QUIC 流级流控校验、HTTP/3 QPACK max_field_section_size 强制上限与 IPv6 MoQ URL 解析
TEST(DefectRegressionTest, QuicFlowControlHttp3FieldLimitAndMoqUrlIpv6) {
  QuicStreamReceiveBuffer rx_buf;
  rx_buf.ConfigureFlowControlWindow(1024);
  uint64_t newly_rx = 0;
  uint64_t quic_err = 0;
  EXPECT_TRUE(
      rx_buf.ValidateAndAccountReceive(0, 512, false, &newly_rx, &quic_err));
  EXPECT_EQ(newly_rx, 512u);

  // 超出单流接收窗口 -> FLOW_CONTROL_ERROR (0x03)
  EXPECT_FALSE(
      rx_buf.ValidateAndAccountReceive(512, 600, false, &newly_rx, &quic_err));
  EXPECT_EQ(quic_err, 0x03u);

  // FIN 声明的最终偏移小于已收到的最大偏移 -> FINAL_SIZE_ERROR (0x06)
  EXPECT_FALSE(
      rx_buf.ValidateAndAccountReceive(0, 256, true, &newly_rx, &quic_err));
  EXPECT_EQ(quic_err, 0x06u);

  // HTTP/3 QPACK 头部块尺寸超限拒绝
  std::vector<HttpHeaderField> big_hdrs = {
      {":method", "POST"},
      {"x-large-custom-header", std::string(400, 'A')},
  };
  const auto encoded_hdrs = QpackCodec::EncodeFieldSection(big_hdrs, false);
  std::vector<HttpHeaderField> decoded_hdrs;
  EXPECT_FALSE(QpackCodec::DecodeFieldSection(encoded_hdrs, &decoded_hdrs, 128));
  EXPECT_TRUE(
      QpackCodec::DecodeFieldSection(encoded_hdrs, &decoded_hdrs, 65536));
  EXPECT_EQ(decoded_hdrs.size(), 2u);

  // IPv6 方括号 MoQ URL 解析
  const ParsedMoqUrl v6 =
      MoqRelayBackend::ParseMoqUrl("https://[2001:db8::1]:8443/moq");
  EXPECT_TRUE(v6.use_webtransport);
  EXPECT_EQ(v6.host, "2001:db8::1");
  EXPECT_EQ(v6.port, 8443u);
  EXPECT_EQ(v6.authority, "[2001:db8::1]:8443");
  EXPECT_EQ(v6.path, "/moq");
}

// 验证 SCTP 忽略越界伪造 SACK cum_ack（不丢失未确认分片）以及 RFC 8831 Partial PPID 54/51 消息重组
TEST(DefectRegressionTest, SctpBogusCumAckIgnoredAndPartialPpidReassembled) {
  SimulatedClock sim_clock;

  struct LoopbackSctpEndpoint final : public SctpDataChannelObserver {
    SctpDataChannelManager* peer = nullptr;
    SimulatedClock* clk = nullptr;
    bool drop_tx = false;
    uint32_t last_seen_peer_vtag = 0;
    uint32_t last_seen_data_tsn = 0;
    std::vector<std::string> rx_messages;

    bool SendSctpPacketOverDtls(ArrayView<const uint8_t> packet) override {
      if (packet.size() >= 16) {
        const uint8_t chunk_type = packet[12];
        if (chunk_type == 0x01u && packet.size() >= 20) {
          // INIT chunk: initiate_tag 位于偏移 16..19
          last_seen_peer_vtag = ReadBigEndian32(packet.data() + 16);
        } else if (chunk_type == 0x00u && packet.size() >= 20) {
          // DATA chunk: TSN 位于偏移 16..19
          last_seen_data_tsn = ReadBigEndian32(packet.data() + 16);
        }
      }
      if (drop_tx || peer == nullptr) {
        return true;
      }
      peer->OnInboundSctpPacket(packet, clk->CurrentTime());
      return true;
    }
    void OnSctpDataChannelState(int,
                                const std::string&,
                                rtc_data_channel_state_e) override {}
    void OnSctpDataChannelMessage(int,
                                  bool,
                                  std::vector<uint8_t> payload) override {
      rx_messages.emplace_back(payload.begin(), payload.end());
    }
  };

  LoopbackSctpEndpoint cli_obs;
  LoopbackSctpEndpoint srv_obs;
  cli_obs.clk = &sim_clock;
  srv_obs.clk = &sim_clock;
  SctpDataChannelManager cli(&sim_clock, &cli_obs);
  SctpDataChannelManager srv(&sim_clock, &srv_obs);
  cli_obs.peer = &srv;
  srv_obs.peer = &cli;

  DataChannelConfig dc_cfg;
  dc_cfg.label = "sec_test";
  dc_cfg.negotiated = true;
  dc_cfg.id = 0;
  dc_cfg.ordered = true;
  ASSERT_EQ(cli.CreateDataChannel(dc_cfg), 0);
  ASSERT_EQ(srv.CreateDataChannel(dc_cfg), 0);

  cli.ConfigureAndStart(DtlsRole::kClient, 5000, 5000);
  srv.ConfigureAndStart(DtlsRole::kServer, 5000, 5000);
  ASSERT_TRUE(cli.IsAssociationEstablished());
  ASSERT_TRUE(srv.IsAssociationEstablished());
  ASSERT_NE(cli_obs.last_seen_peer_vtag, 0u);

  // 1) 阻断客户端发送并入队一条消息，使其停留在未确认队列；随后向客户端注入越界 cum_ack SACK。
  cli_obs.drop_tx = true;
  const std::string msg1 = "must_survive_bogus_sack";
  ASSERT_EQ(cli.SendData(0,
                         MakeArrayView(reinterpret_cast<const uint8_t*>(
                                           msg1.data()),
                                       msg1.size()),
                         false),
            RTC_OK);
  EXPECT_TRUE(srv_obs.rx_messages.empty());

  // 构造带合法 CRC32c、但 cum_tsn_ack 越界 (+50000) 的 SACK 报文注入客户端。
  std::vector<uint8_t> bogus_sack(12 + 16, 0);
  WriteBigEndian16(bogus_sack.data(), 5000);
  WriteBigEndian16(bogus_sack.data() + 2, 5000);
  WriteBigEndian32(bogus_sack.data() + 4, cli_obs.last_seen_peer_vtag);
  bogus_sack[12] = 0x03u;  // SACK 数据块
  WriteBigEndian16(bogus_sack.data() + 14, 16);
  WriteBigEndian32(bogus_sack.data() + 16, cli_obs.last_seen_data_tsn + 50000u);
  WriteBigEndian32(bogus_sack.data() + 20, 1024 * 1024);
  const uint32_t sack_crc = ComputeSctpPacketCrc32c(bogus_sack);
  bogus_sack[8] = static_cast<uint8_t>(sack_crc & 0xFFu);
  bogus_sack[9] = static_cast<uint8_t>((sack_crc >> 8) & 0xFFu);
  bogus_sack[10] = static_cast<uint8_t>((sack_crc >> 16) & 0xFFu);
  bogus_sack[11] = static_cast<uint8_t>((sack_crc >> 24) & 0xFFu);

  cli.OnInboundSctpPacket(bogus_sack, sim_clock.CurrentTime());

  // 恢复链路并触发 T3-rtx 超时重传：若越界 SACK 误删了未确认分片则永远无法送达！
  cli_obs.drop_tx = false;
  sim_clock.AdvanceTime(TimeDelta::Millis(300));
  cli.OnPeriodicTick(sim_clock.CurrentTime());
  ASSERT_EQ(srv_obs.rx_messages.size(), 1u);
  EXPECT_EQ(srv_obs.rx_messages[0], msg1);
}

TEST(DefectRegressionTest, SecondPassDeepAuditRegressions) {
  // 1) Units 正负无穷取反与饱和整数算术无 UB 校验
  EXPECT_EQ(-TimeDelta::PlusInfinity(), TimeDelta::MinusInfinity());
  EXPECT_EQ(-TimeDelta::MinusInfinity(), TimeDelta::PlusInfinity());
  const TimeDelta near_max =
      TimeDelta::Micros(std::numeric_limits<int64_t>::max() - 10);
  const TimeDelta saturated = near_max + TimeDelta::Micros(100);
  EXPECT_TRUE(saturated.IsPlusInfinity());
  const TimeDelta finite_sum =
      TimeDelta::Micros(1'000'000) + TimeDelta::Micros(2'500'000);
  EXPECT_TRUE(finite_sum.IsFinite());
  EXPECT_EQ(finite_sum.us(), 3'500'000);

  // 2) SeqNumUnwrapper 乱序旧包不回退最高水位基准校验
  RtpSeqUnwrapper unwrapper;
  EXPECT_EQ(unwrapper.Unwrap(1000), 1000);
  EXPECT_EQ(unwrapper.Unwrap(995), 995);
  EXPECT_EQ(unwrapper.Unwrap(33767), 33767);

  // 3) PacketBuffer 非 2 的幂容量对齐及孤立 FU-A 尾包不跨空洞组帧校验
  PacketBuffer pbuf(VideoCodec::kH264, /*start_size=*/300, /*max_size=*/1000);
  RtpPacket fua_tail;
  fua_tail.set_payload_type(96);
  fua_tail.set_sequence_number(500);
  fua_tail.set_timestamp(90000);
  fua_tail.set_marker(true);
  const uint8_t fua_tail_payload[] = {0x7C, 0x45, 0xAA, 0xBB};
  fua_tail.SetPayload(fua_tail_payload);
  auto orphan_frames = pbuf.InsertPacket(fua_tail, Timestamp::Millis(10));
  EXPECT_TRUE(orphan_frames.empty());
  pbuf.ClearTo(500);

  // 4) MoqtSubgroupObject::Decode 64 位 0xFF 长度回绕越界读拦截校验
  const uint8_t wraparound_obj[] = {
      0x00,
      0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
      0x01, 0x02};
  size_t obj_consumed = 0;
  bool obj_violation = false;
  auto bad_obj = MoqtSubgroupObject::Decode(
      wraparound_obj, std::nullopt, /*header_has_properties=*/false,
      &obj_consumed, &obj_violation);
  EXPECT_FALSE(bad_obj.has_value());
  EXPECT_TRUE(obj_violation);

  // 5) RFC 5389 §15.4 MESSAGE-INTEGRITY 之后未签名注入属性必须忽略校验
  StunMessage stun_req(StunMessageType::kBindingRequest);
  stun_req.set_transaction_id(StunMessage::GenerateTransactionId());
  stun_req.set_username("srv_u:cli_u");
  stun_req.set_priority(12345);
  auto stun_wire = stun_req.Serialize("secret_pwd", /*add_fingerprint=*/false);
  const uint8_t injected_attr[] = {0x00, 0x09, 0x00, 0x04,
                                   0x00, 0x00, 0x04, 0x57};
  stun_wire.insert(stun_wire.end(), injected_attr,
                   injected_attr + sizeof(injected_attr));
  WriteBigEndian16(stun_wire.data() + 2,
                   static_cast<uint16_t>(stun_wire.size() - 20));
  auto parsed_stun = StunMessage::Parse(stun_wire, "secret_pwd");
  ASSERT_TRUE(parsed_stun.has_value());
  EXPECT_TRUE(parsed_stun->has_message_integrity());
  EXPECT_EQ(parsed_stun->priority(), 12345u);
  EXPECT_FALSE(parsed_stun->error_code().has_value());

  // 6) RFC 3264 多媒体行 Offer 中未支持 m=audio 的端口置 0 拒绝保留校验
  const std::string multi_m_offer =
      "v=0\r\n"
      "o=- 1 1 IN IP4 127.0.0.1\r\n"
      "s=-\r\n"
      "t=0 0\r\n"
      "a=group:BUNDLE audio0 video0\r\n"
      "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
      "a=mid:audio0\r\n"
      "a=ice-ufrag:ufrag1\r\n"
      "a=ice-pwd:password1234567890123456\r\n"
      "a=fingerprint:sha-256 "
      "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:"
      "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\n"
      "a=setup:actpass\r\n"
      "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
      "a=mid:video0\r\n"
      "a=ice-ufrag:ufrag1\r\n"
      "a=ice-pwd:password1234567890123456\r\n"
      "a=fingerprint:sha-256 "
      "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:"
      "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\n"
      "a=setup:actpass\r\n"
      "a=rtpmap:96 H264/90000\r\n"
      "a=sendrecv\r\n";
  auto parsed_sdp = PureVideoSdpDescription::Parse(multi_m_offer);
  ASSERT_TRUE(parsed_sdp.has_value());
  ASSERT_EQ(parsed_sdp->rejected_m_sections.size(), 1u);
  EXPECT_EQ(parsed_sdp->rejected_m_sections[0].kind, "audio");
  parsed_sdp->session_type = "answer";
  parsed_sdp->dtls_setup = "active";
  EXPECT_EQ(parsed_sdp->video_m_sections[0].ext_map.transport_sequence_number_id,
            0);
  EXPECT_EQ(parsed_sdp->video_m_sections[0].ext_map.dependency_descriptor_id, 0);
  const std::string answer_sdp = parsed_sdp->Serialize();
  EXPECT_EQ(answer_sdp.find("a=extmap:"), std::string::npos);
  EXPECT_NE(answer_sdp.find("m=audio 0 UDP/TLS/RTP/SAVPF 111\r\n"),
            std::string::npos);
  EXPECT_LT(answer_sdp.find("m=audio 0"), answer_sdp.find("m=video 9"));
}

// 全面覆盖全仓审计修复项的单元回归测试（DataSize 负值钳位、flexfec-03 + 乱序回绕、ICE/BUNDLE 多媒体行、SCTP 0字节/PR-SCTP/Shutdown、QUIC 热切与抖动 BWE）
TEST(DefectRegressionTest, FullCodebaseAuditFixesRegressions) {
  // 1) DataSize 负字节数钳位至 0，确保 frame_size 差分绝不误判为 !IsFinite()
  EXPECT_TRUE(DataSize::Bytes(-128).IsZero());
  EXPECT_TRUE(DataSize::Bytes(-128).IsFinite());
  const DataSize small = DataSize::Bytes(120);
  const DataSize large = DataSize::Bytes(480);
  EXPECT_TRUE((small - large).IsZero());
  EXPECT_TRUE((small - large).IsFinite());

  // 2) FlexFEC `flexfec-03` 线速格式 + 跨 65535->0 乱序输入组按模 2^16 排序纠错恢复
  {
    RtpHeaderExtensionMap ext_map = RtpHeaderExtensionMap::BrowserDefault();
    FlexfecSender sender_03(118, 0x22334455u, 0x8899AABBu, "0", 10'000'000);
    sender_03.set_use_flexfec_03(true);
    EXPECT_TRUE(sender_03.use_flexfec_03());

    FlexfecReceiver rx_auto(0x22334455u, 0x8899AABBu, 10'000'000);
    rx_auto.set_extension_map(ext_map);

    auto make_pkt = [&](uint16_t seq, uint32_t ts, size_t len) {
      RtpPacket p;
      p.set_extension_map(ext_map);
      p.set_payload_type(96);
      p.set_ssrc(0x8899AABBu);
      p.set_sequence_number(seq);
      p.set_timestamp(ts);
      p.SetMid("0");
      std::vector<uint8_t> body(len);
      for (size_t i = 0; i < len; ++i) {
        body[i] = static_cast<uint8_t>((seq * 31u + i * 11u) & 0xFFu);
      }
      p.SetPayload(body);
      return p;
    };

    const RtpPacket p_65535 = make_pkt(65535, 90000, 110);
    const RtpPacket p_0 = make_pkt(0, 90000, 145);
    const RtpPacket p_1 = make_pkt(1, 90000, 92);
    // 故意以乱序 {&p_1, &p_65535, &p_0} 传入，验证模 2^16 最小锚点排序（sn_base 应为 65535）及 flexfec-03 20 字节固定头布局
    auto fec_03 =
        sender_03.BuildFlexibleMaskParityPacket({&p_1, &p_65535, &p_0});
    ASSERT_TRUE(fec_03.has_value());
    EXPECT_TRUE(fec_03->csrcs().empty());
    ASSERT_GE(fec_03->payload_size(), 20u);
    EXPECT_EQ(ReadBigEndian32(fec_03->payload().data() + 12), 0x8899AABBu);
    EXPECT_EQ(ReadBigEndian16(fec_03->payload().data() + 16), 65535u);

    EXPECT_TRUE(rx_auto.OnRtpPacket(p_65535).empty());
    EXPECT_TRUE(rx_auto.OnRtpPacket(p_1).empty());
    auto rec_03 = rx_auto.OnRtpPacket(*fec_03);
    ASSERT_EQ(rec_03.size(), 1u);
    EXPECT_EQ(rec_03[0].sequence_number(), 0u);
    EXPECT_EQ(rec_03[0].payload(), p_0.payload());
  }

  // 3) ICE `raddr`/`rport` RFC 8839 序列化、BUNDLE 首 `m=audio` 节候选提取与多 `m=video` 附加节端口置 0 拒绝
  {
    IceCandidate srflx_cand;
    srflx_cand.type = IceCandidateType::kSrflx;
    srflx_cand.address = boost::asio::ip::udp::endpoint(
        boost::asio::ip::make_address_v4("203.0.113.77"), 54321);
    srflx_cand.related_address = boost::asio::ip::udp::endpoint(
        boost::asio::ip::make_address_v4("192.168.1.20"), 41000);
    srflx_cand.foundation = IceCandidate::ComputeFoundation(
        IceCandidateType::kSrflx, srflx_cand.related_address.address());
    srflx_cand.priority = IceCandidate::ComputePriority(IceCandidateType::kSrflx);
    const std::string cand_attr = srflx_cand.ToSdpAttribute();
    EXPECT_NE(cand_attr.find(" typ srflx raddr 192.168.1.20 rport 41000"),
              std::string::npos);
    const auto reparsed_cand = IceCandidate::FromSdpAttribute(cand_attr);
    ASSERT_TRUE(reparsed_cand.has_value());
    EXPECT_EQ(reparsed_cand->related_address, srflx_cand.related_address);

    const std::string bundle_offer =
        "v=0\r\n"
        "o=- 9 2 IN IP4 127.0.0.1\r\n"
        "s=-\r\n"
        "t=0 0\r\n"
        "a=group:BUNDLE audio0 cam0 screen1\r\n"
        "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
        "a=mid:audio0\r\n"
        "a=ice-ufrag:ufragB\r\n"
        "a=ice-pwd:password1234567890123456\r\n"
        "a=fingerprint:sha-256 "
        "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:"
        "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\n"
        "a=setup:actpass\r\n"
        "a=candidate:1 1 udp 2122260223 192.0.2.55 50123 typ host\r\n"
        "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
        "a=mid:cam0\r\n"
        "a=rtcp-mux\r\n"
        "a=rtpmap:96 H264/90000\r\n"
        "a=sendrecv\r\n"
        "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
        "a=mid:screen1\r\n"
        "a=rtpmap:96 H264/90000\r\n"
        "a=sendonly\r\n";
    auto parsed_bundle = PureVideoSdpDescription::Parse(bundle_offer);
    ASSERT_TRUE(parsed_bundle.has_value());
    ASSERT_EQ(parsed_bundle->candidates.size(), 1u);
    EXPECT_EQ(parsed_bundle->candidates[0].address.port(), 50123);
    // 验证真实引擎 Answer 保留首个活跃视频 m= 节，并将 m=audio 与第二路额外 m=video 均置端口 0 拒绝
    EngineConfig p2p_cfg;
    p2p_cfg.transport_mode = RTC_TRANSPORT_MODE_WEBRTC_P2P;
    p2p_cfg.publish_codec = RTC_CODEC_H264;
    auto p2p_eng = RtcVideoEngine::Create(p2p_cfg, nullptr);
    ASSERT_NE(p2p_eng, nullptr);
    std::string ans_text;
    ASSERT_EQ(p2p_eng->SetRemoteDescription("offer", bundle_offer, &ans_text),
              RTC_OK);
    EXPECT_NE(ans_text.find("m=audio 0 "), std::string::npos);
    EXPECT_NE(ans_text.find("m=video 9 "), std::string::npos);
    EXPECT_NE(ans_text.find("m=video 0 "), std::string::npos);
  }

  // 4) SCTP 0字节 DATA 块拦截、PR-SCTP max_retransmits=0 多分片无损重组 + 丢包 FORWARD-TSN 重传恢复，以及 Shutdown 后二次复用
  {
    SimulatedClock clk;
    struct SctpHarness final : public SctpDataChannelObserver {
      SctpDataChannelManager* peer = nullptr;
      SimulatedClock* clock = nullptr;
      bool drop_data = false;
      bool drop_forward_tsn_once = false;
      uint32_t peer_vtag = 0;
      std::vector<std::vector<uint8_t>> rx_msgs;

      bool SendSctpPacketOverDtls(ArrayView<const uint8_t> pkt) override {
        if (pkt.size() >= 20 && pkt[12] == 0x01u) {
          peer_vtag = ReadBigEndian32(pkt.data() + 16);
        }
        if (pkt.size() >= 16) {
          const uint8_t ctype = pkt[12];
          if (drop_data && ctype == 0x00u) {
            return true;
          }
          if (drop_forward_tsn_once && ctype == 0xC0u) {
            drop_forward_tsn_once = false;
            return true;
          }
        }
        if (peer != nullptr) {
          peer->OnInboundSctpPacket(pkt, clock->CurrentTime());
        }
        return true;
      }
      void OnSctpDataChannelState(int,
                                  const std::string&,
                                  rtc_data_channel_state_e) override {}
      void OnSctpDataChannelMessage(int,
                                    bool,
                                    std::vector<uint8_t> payload) override {
        rx_msgs.push_back(std::move(payload));
      }
    };

    SctpHarness obs_a;
    SctpHarness obs_b;
    obs_a.clock = &clk;
    obs_b.clock = &clk;
    SctpDataChannelManager sctp_a(&clk, &obs_a);
    SctpDataChannelManager sctp_b(&clk, &obs_b);
    obs_a.peer = &sctp_b;
    obs_b.peer = &sctp_a;

    DataChannelConfig pr_cfg;
    pr_cfg.label = "pr_zero_rtx";
    pr_cfg.negotiated = true;
    pr_cfg.id = 2;
    pr_cfg.ordered = true;
    pr_cfg.max_retransmits = 0;
    const int ch_a = sctp_a.CreateDataChannel(pr_cfg);
    const int ch_b = sctp_b.CreateDataChannel(pr_cfg);
    ASSERT_GE(ch_a, 0);
    ASSERT_GE(ch_b, 0);

    sctp_a.ConfigureAndStart(DtlsRole::kClient, 5000, 5000);
    sctp_b.ConfigureAndStart(DtlsRole::kServer, 5000, 5000);
    ASSERT_TRUE(sctp_a.IsAssociationEstablished());
    ASSERT_TRUE(sctp_b.IsAssociationEstablished());

    // 4a) 注入 0 字节负载的非法 DATA chunk（chunk length = 16），必须安全拒绝且不触发空消息投递
    std::vector<uint8_t> empty_data_pkt(12 + 16, 0);
    WriteBigEndian16(empty_data_pkt.data(), 5000);
    WriteBigEndian16(empty_data_pkt.data() + 2, 5000);
    WriteBigEndian32(empty_data_pkt.data() + 4, obs_a.peer_vtag);
    empty_data_pkt[12] = 0x00u;  // DATA 数据块类型
    empty_data_pkt[13] = 0x03u;  // 首尾分片标志位 B|E
    WriteBigEndian16(empty_data_pkt.data() + 14, 16);  // 0 字节用户数据（RFC 4960 禁止）
    WriteBigEndian32(empty_data_pkt.data() + 24, 51);  // WebRTC 字符串负载协议标识
    const uint32_t crc = ComputeSctpPacketCrc32c(empty_data_pkt);
    empty_data_pkt[8] = static_cast<uint8_t>(crc & 0xFFu);
    empty_data_pkt[9] = static_cast<uint8_t>((crc >> 8) & 0xFFu);
    empty_data_pkt[10] = static_cast<uint8_t>((crc >> 16) & 0xFFu);
    empty_data_pkt[11] = static_cast<uint8_t>((crc >> 24) & 0xFFu);
    sctp_a.OnInboundSctpPacket(empty_data_pkt, clk.CurrentTime());
    EXPECT_TRUE(obs_a.rx_msgs.empty());

    // 4b) PR-SCTP max_retransmits=0 多分片大消息（3200B）在无丢包链路上必须完整送达
    std::vector<uint8_t> multi_frag(3200, 0x5Cu);
    ASSERT_EQ(sctp_a.SendData(ch_a, multi_frag, true), RTC_OK);
    ASSERT_EQ(obs_b.rx_msgs.size(), 1u);
    EXPECT_EQ(obs_b.rx_msgs[0], multi_frag);

    // 4c) 丢弃下一条 max_retransmits=0 有序消息且同时丢弃首个 FORWARD-TSN 包，验证 T3-rtx 重传 FORWARD-TSN 后后续消息不卡死
    obs_a.drop_data = true;
    const std::vector<uint8_t> dropped_msg(600, 0xEEu);
    ASSERT_EQ(sctp_a.SendData(ch_a, dropped_msg, true), RTC_OK);
    obs_a.drop_data = false;
    obs_a.drop_forward_tsn_once = true;
    clk.AdvanceTime(TimeDelta::Millis(300));
    sctp_a.OnPeriodicTick(clk.CurrentTime());  // 首次 FORWARD-TSN 被丢弃

    const std::vector<uint8_t> follow_msg = {0x11, 0x22, 0x33, 0x44};
    ASSERT_EQ(sctp_a.SendData(ch_a, follow_msg, true), RTC_OK);
    // 推进时钟使丢失的 FORWARD-TSN 经 T3-rtx 重传到达，解锁有序流后续 SSN！
    clk.AdvanceTime(TimeDelta::Millis(600));
    sctp_a.OnPeriodicTick(clk.CurrentTime());
    ASSERT_EQ(obs_b.rx_msgs.size(), 2u);
    EXPECT_EQ(obs_b.rx_msgs[1], follow_msg);

    // 4d) Shutdown() 清空全部关联状态并支持同一实例二次握手连通
    sctp_a.Shutdown();
    sctp_b.Shutdown();
    EXPECT_FALSE(sctp_a.IsAssociationEstablished());
    ASSERT_GE(sctp_a.CreateDataChannel(pr_cfg), 0);
    ASSERT_GE(sctp_b.CreateDataChannel(pr_cfg), 0);
    sctp_a.ConfigureAndStart(DtlsRole::kClient, 5000, 5000);
    sctp_b.ConfigureAndStart(DtlsRole::kServer, 5000, 5000);
    EXPECT_TRUE(sctp_a.IsAssociationEstablished());
    EXPECT_TRUE(sctp_b.IsAssociationEstablished());
  }

  // 5) MoqBweAdapter 在 ±60ms 网络抖动（smoothed_rtt 抬高但应用受限、0% 丢包）下绝不发生 0.90^k 指数坍塌
  {
    MoqBweAdapter adapter(DataRate::KilobitsPerSec(150),
                          DataRate::KilobitsPerSec(4000));
    QuicCongestionSnapshot snap;
    snap.min_rtt = TimeDelta::Millis(30);
    snap.smoothed_rtt = TimeDelta::Millis(95);  // ±60ms 乱序抖动抬高 SRTT
    snap.pacing_rate = DataRate::KilobitsPerSec(1500);
    snap.delivery_rate = DataRate::KilobitsPerSec(1200);
    snap.cwnd = DataSize::Bytes(32'000);
    snap.bytes_in_flight = DataSize::Bytes(8'000);  // 低于 0.5 倍拥塞窗口（应用受限）
    snap.packets_sent = 500;
    snap.packets_lost = 0;

    TargetTransferRate last_rate;
    for (int i = 0; i < 40; ++i) {
      snap.timestamp = Timestamp::Millis(1000 + i * 50);
      last_rate = adapter.ConvertSnapshot(snap);
    }
    EXPECT_GE(last_rate.target_rate.kbps(), 1100);
  }
}

// 31. 验证 VCMJitterEstimator 帧间延迟抖动估计与 VCMTiming 零延迟直通 vs 平滑缓冲等待调度。
TEST(VideoCodingTest, VcmJitterAndPlayoutTimingZeroVsSmoothBuffer) {
  // (A) 零抖动链路 vs ±25ms 抖动链路 + NACK 重传 RTT 扩展余量验证
  VCMJitterEstimator clean_est;
  VCMJitterEstimator noisy_est;
  const DataSize fsize = DataSize::Bytes(1500);
  for (int i = 0; i < 40; ++i) {
    clean_est.UpdateEstimate(TimeDelta::Zero(), DataSize::Zero(), fsize, false);
    const TimeDelta jitter_sample =
        (i % 2 == 0) ? TimeDelta::Millis(25) : TimeDelta::Millis(-25);
    noisy_est.UpdateEstimate(jitter_sample, DataSize::Zero(), fsize, false);
  }
  const TimeDelta rtt = TimeDelta::Millis(40);
  const TimeDelta clean_delay = clean_est.GetJitterEstimate(1.0, rtt);
  const TimeDelta noisy_delay = noisy_est.GetJitterEstimate(1.0, rtt);
  EXPECT_LE(clean_delay.ms(), 12);
  EXPECT_GE(noisy_delay.ms(), 35);
  EXPECT_GT((noisy_delay - clean_delay).ms(), 20);

  noisy_est.FrameNacked();
  noisy_est.FrameNacked();
  noisy_est.FrameNacked();
  EXPECT_EQ(noisy_est.nack_count(), 3);
  const TimeDelta nack_delay = noisy_est.GetJitterEstimate(1.0, rtt);
  EXPECT_GE((nack_delay - noisy_delay).ms(), 39);

  // 连续输入 90 帧无重传正常帧后，nack_count_ 必须逐步衰减清零并卸除额外 RTT 延迟
  for (int i = 0; i < 90; ++i) {
    noisy_est.UpdateEstimate(TimeDelta::Zero(), DataSize::Zero(), fsize, false);
  }
  EXPECT_EQ(noisy_est.nack_count(), 0);
  EXPECT_LT(noisy_est.GetJitterEstimate(1.0, rtt), nack_delay - TimeDelta::Millis(25));

  // 验证 VCMTiming::StopDecodeTimer P95 滑动窗口动态修正预计解码耗时
  VCMTiming dec_timing(Timestamp::Millis(1000), /*zero_playout_delay=*/false);
  dec_timing.SetJitterDelay(TimeDelta::Millis(20));
  EXPECT_EQ(dec_timing.EstimatedDecodeTime(), TimeDelta::Millis(5));
  for (int i = 0; i < 20; ++i) {
    dec_timing.StopDecodeTimer(TimeDelta::Millis(i == 19 ? 28 : 14));
  }
  EXPECT_EQ(dec_timing.EstimatedDecodeTime(), TimeDelta::Millis(14));
  EXPECT_EQ(dec_timing.TargetVideoDelay(), TimeDelta::Millis(34));

  // 验证 FrameBuffer3::HasContinuousKeyframe 与 FastForwardToLatestKeyframe 积压快进
  {
    FrameBuffer3 fb(64);
    for (int i = 1; i <= 5; ++i) {
      AssembledRtpFrame f;
      f.rtp_timestamp = static_cast<uint32_t>(i * 3000);
      f.received_time = Timestamp::Millis(100 + i * 10);
      f.is_keyframe = (i == 1 || i == 4);
      f.dep.frame_id = i;
      f.dep.is_keyframe = f.is_keyframe;
      f.dep.num_references = f.is_keyframe ? 0 : 1;
      f.dep.references[0] = i - 1;
      fb.InsertFrame(std::move(f));
    }
    EXPECT_TRUE(fb.HasContinuousKeyframe());
    const auto jumped = fb.FastForwardToLatestKeyframe();
    ASSERT_TRUE(jumped.has_value());
    EXPECT_EQ(jumped->dep.frame_id, 4);
    // 快进至 IDR(4) 后，依赖 4 的 P 帧(5) 必须立即可解
    const auto next_p = fb.ExtractNextDecodableFrame();
    ASSERT_TRUE(next_p.has_value());
    EXPECT_EQ(next_p->dep.frame_id, 5);
  }

  // 验证 RTCP REMB 编解码及 GoogCC / SCReAM 远端码率上限联动，以及 MoQ start_bitrate 冷启动锚定
  {
    RtcpRemb remb_tx;
    remb_tx.sender_ssrc = 0x11223344u;
    remb_tx.bitrate_bps = 420'000ULL;
    remb_tx.ssrcs = {0xAABBCCDDu};
    const auto remb_wire = remb_tx.Build();
    const auto parsed_rtcp = ParseCompoundRtcp(remb_wire);
    ASSERT_EQ(parsed_rtcp.rembs.size(), 1u);
    EXPECT_EQ(parsed_rtcp.rembs[0].sender_ssrc, 0x11223344u);
    EXPECT_EQ(parsed_rtcp.rembs[0].ssrcs, std::vector<uint32_t>{0xAABBCCDDu});
    EXPECT_NEAR(static_cast<double>(parsed_rtcp.rembs[0].bitrate_bps), 420'000.0,
                2000.0);

    const Timestamp t_cc = Timestamp::Millis(5000);
    GoogCcConfig g_cfg;
    g_cfg.start_bitrate = DataRate::KilobitsPerSec(1500);
    GoogCcNetworkController goog_cc(g_cfg);
    (void)goog_cc.OnNetworkAvailability(t_cc, true);
    EXPECT_EQ(goog_cc.TargetRate().kbps(), 1500);
    (void)goog_cc.OnRemoteBitrateReport(t_cc, DataRate::KilobitsPerSec(420));
    EXPECT_LE(goog_cc.TargetRate().kbps(), 420);

    ScreamConfig s_cfg;
    s_cfg.start_bitrate = DataRate::KilobitsPerSec(1500);
    ScreamNetworkController scream_cc(s_cfg);
    (void)scream_cc.OnNetworkAvailability(t_cc, true);
    EXPECT_EQ(scream_cc.TargetRate().kbps(), 1500);
    // 验证从已受 REMB 限速的 GoogCC 热迁移至 SCReAM 时完整继承 receiver_limit 上限
    const P2pCcMigrationState mig = goog_cc.ExportMigrationState();
    EXPECT_EQ(mig.receiver_limit.kbps(), 420);
    (void)scream_cc.ImportMigrationState(mig, t_cc);
    EXPECT_LE(scream_cc.TargetRate().kbps(), 420);
    (void)scream_cc.OnRemoteBitrateReport(t_cc, DataRate::KilobitsPerSec(360));
    EXPECT_LE(scream_cc.TargetRate().kbps(), 360);

    MoqBweAdapter moq_bwe(DataRate::KilobitsPerSec(150),
                          DataRate::KilobitsPerSec(6000),
                          DataRate::KilobitsPerSec(1250));
    QuicCongestionSnapshot cold_snap;
    cold_snap.timestamp = t_cc;
    cold_snap.packets_sent = 0;
    cold_snap.delivery_rate = DataRate::Zero();
    EXPECT_EQ(moq_bwe.ConvertSnapshot(cold_snap).target_rate.kbps(), 1250);
  }

  // (B) 稳态流突发到达下 zero_playout_delay=true（0ms 等待）与 false（平滑排空）对比
  const Timestamp t0 = Timestamp::Millis(10'000);
  VCMTiming zero_timing(t0, /*zero_playout_delay=*/true);
  VCMTiming smooth_timing(t0, /*zero_playout_delay=*/false);
  smooth_timing.SetJitterDelay(TimeDelta::Millis(25));
  EXPECT_EQ(zero_timing.TargetVideoDelay(), TimeDelta::Zero());
  EXPECT_EQ(smooth_timing.TargetVideoDelay(), TimeDelta::Millis(30));

  // 先输入 8 帧平稳 30fps（每帧 33ms / 3000 ticks）建立 90kHz 时钟映射基准
  for (int i = 0; i < 8; ++i) {
    const Timestamp rx = t0 + TimeDelta::Millis(i * 33);
    const uint32_t rtp_ts = static_cast<uint32_t>(90'000u + i * 3000u);
    zero_timing.IncomingTimestamp(rtp_ts, rx);
    smooth_timing.IncomingTimestamp(rtp_ts, rx);
  }

  // 第 8、9、10 帧（RTP 间隔各 33.33ms）在 2ms 内突发扎堆到达
  const Timestamp burst_rx0 = t0 + TimeDelta::Millis(8 * 33);
  const Timestamp burst_rx1 = burst_rx0 + TimeDelta::Millis(1);
  const Timestamp burst_rx2 = burst_rx0 + TimeDelta::Millis(2);
  const uint32_t ts8 = 90'000u + 8u * 3000u;
  const uint32_t ts9 = 90'000u + 9u * 3000u;
  const uint32_t ts10 = 90'000u + 10u * 3000u;

  zero_timing.IncomingTimestamp(ts8, burst_rx0);
  zero_timing.IncomingTimestamp(ts9, burst_rx1);
  zero_timing.IncomingTimestamp(ts10, burst_rx2);

  smooth_timing.IncomingTimestamp(ts8, burst_rx0);
  smooth_timing.IncomingTimestamp(ts9, burst_rx1);
  smooth_timing.IncomingTimestamp(ts10, burst_rx2);

  // 零延迟模式下所有突发帧立即放行（等待严格为 0）
  const Timestamp zr9 = zero_timing.RenderTime(ts9, burst_rx1);
  const Timestamp zr10 = zero_timing.RenderTime(ts10, burst_rx2);
  EXPECT_EQ(zr9, burst_rx1);
  EXPECT_EQ(zr10, burst_rx2);
  EXPECT_EQ(zero_timing.MaxWaitingTime(zr9, burst_rx1), TimeDelta::Zero());
  EXPECT_EQ(zero_timing.MaxWaitingTime(zr10, burst_rx2), TimeDelta::Zero());

  // 平滑模式下提前到达的突发帧按 33ms 采集节拍拉开预计播放时间并产生正向等待时间
  const Timestamp sr8 = smooth_timing.RenderTime(ts8, burst_rx0);
  const Timestamp sr9 = smooth_timing.RenderTime(ts9, burst_rx1);
  const Timestamp sr10 = smooth_timing.RenderTime(ts10, burst_rx2);
  EXPECT_GE((sr9 - sr8).ms(), 25);
  EXPECT_GE((sr10 - sr9).ms(), 25);
  EXPECT_GT(smooth_timing.MaxWaitingTime(sr9, burst_rx1), TimeDelta::Millis(35));
  EXPECT_GT(smooth_timing.MaxWaitingTime(sr10, burst_rx2),
            TimeDelta::Millis(60));

  // 验证发送端重启导致 RTP 时间戳大幅回跳（例如回退 30 秒）时外推器自动重锚定而不冻结
  const Timestamp restart_rx0 = burst_rx2 + TimeDelta::Millis(40);
  const Timestamp restart_rx1 = restart_rx0 + TimeDelta::Millis(5);
  const uint32_t restart_ts0 = 3000u;
  const uint32_t restart_ts1 = 6000u;
  smooth_timing.IncomingTimestamp(restart_ts0, restart_rx0);
  smooth_timing.IncomingTimestamp(restart_ts1, restart_rx1);
  const Timestamp rr1 = smooth_timing.RenderTime(restart_ts1, restart_rx1);
  EXPECT_GT(smooth_timing.MaxWaitingTime(rr1, restart_rx1),
            TimeDelta::Millis(15));
}

// 39. 验证 SDP 会话/媒体级 extmap 继承覆写、乱序 fmtp/rtpmap 解析、T0 跳帧 ClearTo 与 SCTP 关闭通知
TEST(VideoCodingTest, SdpExtmapInheritanceFmtpOrderAndSvcT0ClearTo) {
  // (A) 会话级 a=extmap 继承 + 媒体级同 ID 覆写 + a=fmtp 先于 a=rtpmap 乱序声明
  const char* kSdp =
      "v=0\r\n"
      "o=- 12345 2 IN IP4 127.0.0.1\r\n"
      "s=-\r\n"
      "t=0 0\r\n"
      "a=extmap:3 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01\r\n"
      "a=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\r\n"
      "m=video 9 UDP/TLS/RTP/SAVPF 96 102\r\n"
      "c=IN IP4 0.0.0.0\r\n"
      "a=ice-ufrag:ufrag1\r\n"
      "a=ice-pwd:012345678901234567890123\r\n"
      "a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n"
      "a=setup:actpass\r\n"
      "a=mid:0\r\n"
      "a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid\r\n"
      "a=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/playout-delay\r\n"
      "a=fmtp:96 packetization-mode=1;profile-level-id=42e01f\r\n"
      "a=fmtp:102 packetization-mode=1;profile-level-id=42e01f\r\n"
      "a=rtpmap:96 VP8/90000\r\n"
      "a=rtpmap:102 H264/90000\r\n";

  const auto parsed = PureVideoSdpDescription::Parse(kSdp, VideoCodec::kH264);
  ASSERT_TRUE(parsed.has_value());
  ASSERT_EQ(parsed->video_m_sections.size(), 1u);
  const auto& vm = parsed->video_m_sections.front();
  EXPECT_EQ(vm.codec, VideoCodec::kH264);
  EXPECT_EQ(vm.video_pt, 102u);
  EXPECT_EQ(vm.ext_map.transport_sequence_number_id, 3u);
  EXPECT_EQ(vm.ext_map.mid_id, 4u);
  EXPECT_EQ(vm.ext_map.playout_delay_id, 2u);
  EXPECT_EQ(vm.ext_map.absolute_send_time_id, 0u);

  // (B) SVC T0 跨越丢失的 discardable T1 包后调用 ClearTo(last_seq_num) 淘汰迟到旧包并顺畅推进后续帧
  RtpHeaderExtensionMap ext = RtpHeaderExtensionMap::BrowserDefault();
  PacketBuffer pbuf(VideoCodec::kH264, 64);
  NackModule2 nack;
  RtpFrameReferenceFinder ref_finder;
  FrameBuffer3 fbuf(64);
  const Timestamp now = Timestamp::Millis(5000);

  auto make_h264_pkt = [&](uint16_t seq, uint32_t ts, bool is_idr,
                           uint16_t fnum, uint8_t tid, bool disc,
                           uint8_t fdiff) {
    RtpPacket pkt;
    pkt.set_extension_map(ext);
    pkt.set_payload_type(96);
    pkt.set_ssrc(0x11223344u);
    pkt.set_sequence_number(seq);
    pkt.set_timestamp(ts);
    pkt.set_marker(true);
    const uint8_t nal_hdr = is_idr ? 0x65u : 0x41u;
    const uint8_t raw_nal[4] = {nal_hdr, 0x88, 0x99, 0xAA};
    pkt.SetPayload(MakeArrayView(raw_nal, sizeof(raw_nal)));
    CompactDependencyExtension d;
    d.is_first_in_frame = true;
    d.is_last_in_frame = true;
    d.is_keyframe = is_idr;
    d.discardable = disc;
    d.temporal_id = tid;
    d.frame_number = fnum;
    d.num_fdiffs = is_idr ? 0 : 1;
    d.fdiffs[0] = fdiff;
    pkt.set_dependency_descriptor(d);
    return pkt;
  };

  bool kf = false;
  // 帧 0（IDR, seq=1000）到达并解码
  const RtpPacket p0 = make_h264_pkt(1000, 90'000, true, 10, 0, false, 0);
  EXPECT_TRUE(nack.OnReceivedPacket(1000, true, false, now, &kf).empty());
  for (auto& af : pbuf.InsertPacket(p0, now)) {
    for (auto& rf : ref_finder.ManageFrame(std::move(af))) {
      fbuf.InsertFrame(std::move(rf));
    }
  }
  ASSERT_TRUE(fbuf.ExtractNextDecodableFrame().has_value());

  // 帧 1（T1 discardable, seq=1001）网络丢失；帧 2（T0, seq=1002, fdiff=2 -> 帧 0）到达
  const RtpPacket p2 = make_h264_pkt(1002, 96'000, false, 12, 0, false, 2);
  const auto nacks_on_gap =
      nack.OnReceivedPacket(1002, false, false, now + TimeDelta::Millis(66), &kf);
  EXPECT_EQ(nacks_on_gap.size(), 1u);
  for (auto& af : pbuf.InsertPacket(p2, now + TimeDelta::Millis(66))) {
    for (auto& rf : ref_finder.ManageFrame(std::move(af))) {
      fbuf.InsertFrame(std::move(rf));
    }
  }
  auto dec2 = fbuf.ExtractNextDecodableFrame();
  ASSERT_TRUE(dec2.has_value());
  EXPECT_EQ(dec2->last_seq_num, 1002u);

  // 对齐 DrainDecodableFramesOnWorker：推进至 dec2->last_seq_num
  nack.ClearUpTo(static_cast<uint16_t>(dec2->last_seq_num + 1));
  pbuf.ClearTo(dec2->last_seq_num);
  EXPECT_TRUE(nack.ProcessNacks(now + TimeDelta::Millis(200), &kf).empty());
  EXPECT_FALSE(kf);

  // 迟到重传的旧 T1 包（seq=1001）必须被已推进游标的 PacketBuffer 拒绝，且后续帧 3（seq=1003）正常出帧
  const RtpPacket late_p1 = make_h264_pkt(1001, 93'000, false, 11, 1, true, 1);
  EXPECT_TRUE(pbuf.InsertPacket(late_p1, now + TimeDelta::Millis(80)).empty());

  const RtpPacket p3 = make_h264_pkt(1003, 99'000, false, 13, 0, false, 1);
  EXPECT_EQ(pbuf.InsertPacket(p3, now + TimeDelta::Millis(99)).size(), 1u);

  // (C) SctpDataChannelManager::Shutdown(notify_closed) 状态通知控制校验
  struct DummySctpObs final : public SctpDataChannelObserver {
    bool SendSctpPacketOverDtls(ArrayView<const uint8_t>) override {
      return true;
    }
    void OnSctpDataChannelState(int cid,
                                const std::string& label,
                                rtc_data_channel_state_e st) override {
      if (st == RTC_DATA_CHANNEL_CLOSED) {
        closed_events.emplace_back(cid, label);
      }
    }
    void OnSctpDataChannelMessage(int, bool, std::vector<uint8_t>) override {}
    std::vector<std::pair<int, std::string>> closed_events;
  } sctp_obs;

  SctpDataChannelManager sctp(Clock::GetRealTimeClock(), &sctp_obs);
  DataChannelConfig dcfg;
  dcfg.label = "ctrl_chan";
  const int cid1 = sctp.CreateDataChannel(dcfg);
  ASSERT_GE(cid1, 0);
  sctp.Shutdown(/*notify_closed=*/true);
  ASSERT_EQ(sctp_obs.closed_events.size(), 1u);
  EXPECT_EQ(sctp_obs.closed_events[0].first, cid1);
  EXPECT_EQ(sctp_obs.closed_events[0].second, "ctrl_chan");

  const int cid2 = sctp.CreateDataChannel(dcfg);
  ASSERT_GE(cid2, 0);
  sctp.Shutdown(/*notify_closed=*/false);
  EXPECT_EQ(sctp_obs.closed_events.size(), 1u);
}

}  // namespace
}  // namespace rtc
