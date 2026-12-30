#include <atomic>
#include <chrono>
#include <cstdint>
#include <future>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include "modules/congestion_controller/goog_cc/goog_cc_controller.h"
#include "modules/congestion_controller/rtp_circuit_breaker.h"
#include "modules/congestion_controller/scream/scream_controller.h"
#include "modules/congestion_controller/tmmbr.h"
#include "modules/rtp_rtcp/byte_io.h"
#include "modules/rtp_rtcp/rtcp_session.h"
#include "modules/rtp_rtcp/rtp_packet_history.h"
#include "modules/rtp_rtcp/rtp_video_packetizer.h"
#include "modules/video_coding/video_coding_module.h"
#include "moq/asio_quic_transport.h"
#include "moq/http3_webtransport.h"
#include "moq/moq_transport.h"
#include "moq/quic_congestion_control.h"
#include "p2p/stun_turn_ice.h"
#include "pc/dtls_srtp_transport.h"
#include "pc/sctp_data_channel.h"
#include "rtc_base/json_utils.h"
#include "rtc_base/packet_slab_pool.h"
#include "rtc_base/task_queue.h"
#include "sdk/rtc_video_engine_impl.h"
#include "signaling/wss_signaling_client.h"

namespace rtc {
namespace {

TEST(TmmbrTest, WireFormatAndInvalidFeedback) {
  // 码率 256000 = 128000 × 2，传输开销为 40 字节。
  const std::vector<uint8_t> wire = {0x83, 205, 0, 4, 0, 0, 0, 2, 0, 0, 0, 0,
                                     0, 0, 0, 9, 0x07, 0xe8, 0, 40};
  auto parsed = ParseCompoundRtcp(wire);
  ASSERT_EQ(parsed.tmmb.size(), 1u);
  const auto& req = parsed.tmmb.front();
  ASSERT_FALSE(req.notification);
  ASSERT_EQ(req.items.size(), 1u);
  EXPECT_EQ(req.items[0].ssrc, 9u);
  EXPECT_EQ(req.items[0].overhead, 40);
  EXPECT_EQ(req.items[0].bitrate_bps, 256000u);
  EXPECT_EQ(req.Build(), wire);
  RtcpTmmb reply{9, true, {}};
  auto empty = reply.Build();
  EXPECT_EQ(empty, std::vector<uint8_t>({0x84, 205, 0, 2, 0, 0, 0, 9, 0, 0, 0, 0}));
  EXPECT_EQ(ParseCompoundRtcp(empty).tmmb.size(), 1u);
  empty[0] = 0x83;
  EXPECT_TRUE(ParseCompoundRtcp(empty).tmmb.empty());
  auto malformed = wire;
  malformed[11] = 1;
  EXPECT_TRUE(ParseCompoundRtcp(malformed).tmmb.empty());
  malformed = wire;
  malformed.pop_back();
  EXPECT_TRUE(ParseCompoundRtcp(malformed).tmmb.empty());
  malformed = wire;
  std::fill(malformed.end() - 4, malformed.end(), 0xff);
  auto large = ParseCompoundRtcp(malformed);
  ASSERT_EQ(large.tmmb.size(), 1u);
  EXPECT_EQ(large.tmmb.front().items.front().bitrate_bps, UINT64_MAX);
}

TEST(TmmbrTest, IndependentSourcesBoundingSetAndDelayedIncrease) {
  Tmmbr video, audio;
  auto rtt = TimeDelta::Millis(75);
  auto start = Timestamp::Zero();
  ParsedCompoundRtcp rtcp;
  rtcp.tmmb = {{1, false, {{9, 64000, 20}}}, {2, false, {{9, 80000, 40}}},
               {3, false, {{9, 96000, 20}}}};
  EXPECT_FALSE(video.Update(10, start, rtt, rtcp));
  EXPECT_FALSE(video.PayloadRate(50).IsFinite());
  auto bounds = audio.Update(9, start, rtt, rtcp);
  ASSERT_TRUE(bounds && bounds->notification);
  ASSERT_EQ(bounds->items.size(), 2u);
  EXPECT_EQ(bounds->items[0].ssrc, 1u);
  EXPECT_EQ(bounds->items[1].ssrc, 2u);
  EXPECT_EQ(audio.PayloadRate(50).bps(), 56000);
  EXPECT_EQ(audio.PayloadRate(150).bps(), 32000);
  EXPECT_TRUE(audio.Admit(start, 140));
  EXPECT_FALSE(audio.Admit(Timestamp::Millis(15), 140));
  EXPECT_TRUE(audio.Admit(Timestamp::Millis(20), 140));
  rtcp.tmmb = {{1, false, {{9, 128000, 20}}}};
  bounds = audio.Update(9, Timestamp::Millis(50), rtt, rtcp);
  ASSERT_TRUE(bounds);
  ASSERT_EQ(bounds->items.size(), 1u);
  EXPECT_EQ(bounds->items[0].ssrc, 2u);
  EXPECT_FALSE(audio.Expire(Timestamp::Millis(1199)));
  EXPECT_EQ(audio.PayloadRate(50).bps(), 56000);
  EXPECT_TRUE(audio.Expire(Timestamp::Millis(1200)));
  EXPECT_EQ(audio.PayloadRate(50).bps(), 64000);
  auto bye = ParseCompoundRtcp(std::vector<uint8_t>{0x81, 203, 0, 1, 0, 0, 0, 2});
  bounds = audio.Update(9, Timestamp::Seconds(2), rtt, bye);
  ASSERT_TRUE(bounds && bounds->items.empty());
  EXPECT_TRUE(audio.Expire(Timestamp::Seconds(4)));
  EXPECT_FALSE(audio.PayloadRate(50).IsFinite());
}

TEST(TmmbrTest, ZeroRateAndOwnerTimeout) {
  Tmmbr limits;
  auto rtt = TimeDelta::Millis(25);
  ParsedCompoundRtcp rtcp;
  rtcp.tmmb = {{7, false, {{4, 0, 0}}}};
  ASSERT_TRUE(limits.Update(4, Timestamp::Zero(), rtt, rtcp));
  EXPECT_FALSE(limits.Admit(Timestamp::Seconds(1), 100));
  limits.OnPacket(7, Timestamp::Seconds(4));
  EXPECT_FALSE(limits.Update(4, Timestamp::Seconds(5), rtt, {}));
  rtcp.tmmb[0].notification = true;
  EXPECT_FALSE(limits.Update(4, Timestamp::Seconds(6), rtt, rtcp));
  EXPECT_FALSE(limits.Update(4, Timestamp::Seconds(10), rtt, {}));
  EXPECT_FALSE(limits.Update(4, Timestamp::Seconds(11), rtt, {}));
  EXPECT_FALSE(limits.Update(4, Timestamp::Millis(30999), rtt, {}));
  EXPECT_FALSE(limits.Admit(Timestamp::Millis(30999), 100));
  auto reply = limits.Update(4, Timestamp::Seconds(31), rtt, {});
  ASSERT_TRUE(reply && reply->items.empty());
  EXPECT_FALSE(limits.Admit(Timestamp::Seconds(32), 100));
  EXPECT_TRUE(limits.Expire(Timestamp::Seconds(33)));
  EXPECT_TRUE(limits.Admit(Timestamp::Seconds(33), 100));
}

TEST(TmmbrTest, LongerSessionTimeoutAndDelayedNotification) {
  Tmmbr limits;
  ParsedCompoundRtcp rtcp;
  rtcp.tmmb = {{7, false, {{4, 0, 0}}}};
  auto update = [&](int s) {
    return limits.Update(4, Timestamp::Seconds(s), TimeDelta::Millis(50), rtcp,
                         TimeDelta::Seconds(40), TimeDelta::Millis(200));
  };
  ASSERT_TRUE(update(0));
  rtcp = {};
  EXPECT_FALSE(update(39));
  ASSERT_TRUE(update(40));
  limits.DeferNotification();
  EXPECT_FALSE(limits.Expire(Timestamp::Seconds(41)));
  limits.NotificationSent(Timestamp::Seconds(42), TimeDelta::Seconds(2));
  EXPECT_FALSE(limits.Expire(Timestamp::Millis(44099)));
  EXPECT_TRUE(limits.Expire(Timestamp::Millis(44100)));
}

TEST(RtpCircuitBreakerTest, UsesNegotiatedRtcpIntervals) {
  using Result = RtpCircuitBreaker::Result;
  for (int interval : {1000, 2000}) {
    RtpCircuitBreaker breaker;
    breaker.SetReportIntervals(TimeDelta::Seconds(5), TimeDelta::Seconds(1),
                               TimeDelta::Millis(interval));
    RtcpReportBlock block;
    block.fraction_lost = 128;
    int count = interval == 1000 ? 4 : 3;
    for (int i = 0; i <= interval * count; i += 20) {
      auto now = Timestamp::Millis(i);
      breaker.OnMediaPacket(now, 90 * i, DataSize::Bytes(1000));
      if (i % interval == 0) {
        block.extended_high_seq_num = i / 20 + 1;
        EXPECT_EQ(breaker.OnReport(now, block, TimeDelta::Millis(400)),
                  i == interval * count ? Result::kCongestion : Result::kContinue);
      }
    }
  }
}

TEST(RtpCircuitBreakerTest, FastFeedbackAndRegularMinimumHaveDistinctTimeouts) {
  using Result = RtpCircuitBreaker::Result;
  RtpCircuitBreaker breaker;
  breaker.SetReportIntervals(TimeDelta::Seconds(1), TimeDelta::Millis(5));
  for (int i = 0; i <= 15000; i += 20) {
    EXPECT_EQ(breaker.OnMediaPacket(Timestamp::Millis(i), i * 90, DataSize::Bytes(1000)),
              i == 15000 ? Result::kRtcpTimeout : Result::kContinue);
  }

  RtpCircuitBreaker stalled;
  stalled.SetReportIntervals(TimeDelta::Seconds(5), TimeDelta::Millis(100), TimeDelta::Seconds(2));
  RtcpReportBlock block;
  for (int i = 0; i <= 20; ++i) {
    auto now = Timestamp::Millis(100 * i);
    stalled.OnMediaPacket(now, i * 9000, DataSize::Bytes(100));
    EXPECT_EQ(stalled.OnReport(now, block, TimeDelta::Millis(400)),
              i == 20 ? Result::kMediaTimeout : Result::kContinue);
  }
}

TEST(RtpCircuitBreakerTest, MissingRtcpExcludesPausesAndCountsEarlyFeedback) {
  using Result = RtpCircuitBreaker::Result;
  RtpCircuitBreaker breaker;
  auto send = [&](int second) {
    return breaker.OnMediaPacket(Timestamp::Seconds(second), second * 90000,
                                 DataSize::Bytes(1000));
  };
  EXPECT_EQ(send(0), Result::kContinue);
  for (int t = 20; t < 35; ++t) {
    EXPECT_EQ(send(t), Result::kContinue);
  }
  breaker.OnEarlyFeedback(Timestamp::Seconds(34));
  for (int t = 35; t < 49; ++t) {
    EXPECT_EQ(send(t), Result::kContinue);
  }
  EXPECT_EQ(send(49), Result::kRtcpTimeout);
}

TEST(RtpCircuitBreakerTest, SequenceWrapAndLongRttExtendMediaTimeout) {
  using Result = RtpCircuitBreaker::Result;
  RtpCircuitBreaker breaker;
  RtcpReportBlock block;
  auto report = [&](int second, uint32_t seq, int rtt_ms = 100) {
    const auto now = Timestamp::Seconds(second);
    EXPECT_EQ(breaker.OnMediaPacket(now, second * 90000, DataSize::Bytes(800)),
              Result::kContinue);
    block.extended_high_seq_num = seq;
    return breaker.OnReport(now, block, TimeDelta::Millis(rtt_ms));
  };
  for (int t = 0; t < 5; ++t) {
    EXPECT_EQ(report(t, 0xffffffff), Result::kContinue);
  }
  EXPECT_EQ(report(5, 1), Result::kContinue);
  EXPECT_EQ(report(6, 1, 1200), Result::kContinue);
  for (int t = 7; t <= 10; ++t) {
    EXPECT_EQ(report(t, 1), Result::kContinue);
  }
  EXPECT_EQ(report(11, 1), Result::kMediaTimeout);
}

TEST(RtpCircuitBreakerTest, OnlyMatchedSenderReportsUpdateSmoothedRtt) {
  RtpCircuitBreaker breaker;
  breaker.OnSenderReportSent(Timestamp::Zero(), 1234);
  RtcpReportBlock block;
  block.last_sr = 1235;
  block.delay_since_last_sr = 32768;
  auto report = [&](int ms) {
    breaker.OnReport(Timestamp::Millis(ms), block, TimeDelta::Millis(30));
  };
  report(600);
  EXPECT_FALSE(breaker.rtt());
  block.last_sr = 1234;
  report(400);
  EXPECT_FALSE(breaker.rtt());
  report(600);
  EXPECT_EQ(breaker.rtt(), TimeDelta::Millis(100));
  breaker.OnSenderReportSent(Timestamp::Seconds(1), 5678);
  block.last_sr = 5678;
  report(1700);
  EXPECT_EQ(breaker.rtt(), TimeDelta::Millis(120));
}

TEST(RtpCircuitBreakerTest, CongestionUsesDurationWeightedLossAndActualRate) {
  using Result = RtpCircuitBreaker::Result;
  auto run = [](int lossy_interval, int packet_ms) {
    RtpCircuitBreaker breaker;
    RtcpReportBlock block;
    const int times[] = {0, 250, 500, 2000};
    int next_packet_ms = 0;
    Result result = Result::kContinue;
    for (int i = 0; i < 4; ++i) {
      while (next_packet_ms <= times[i]) {
        breaker.OnMediaPacket(Timestamp::Millis(next_packet_ms),
                              next_packet_ms * 90, DataSize::Bytes(1000));
        next_packet_ms += packet_ms;
      }
      block.extended_high_seq_num = i;
      block.fraction_lost = i == lossy_interval ? 128 : 0;
      result = breaker.OnReport(Timestamp::Millis(times[i]), block,
                                TimeDelta::Millis(200));
      if (i < 3) {
        EXPECT_EQ(result, Result::kContinue);
      }
    }
    return result;
  };
  EXPECT_EQ(run(1, 9), Result::kContinue);
  EXPECT_EQ(run(3, 12), Result::kContinue);
  EXPECT_EQ(run(3, 9), Result::kCongestion);
}

TEST(QueueShutdownTest, WorkerAndExternalShutdownCanOverlap) {
  TaskQueueBoost queue("shutdown");
  std::promise<void> entered;
  std::atomic<int> calls{0};
  queue.PostTask([&]() {
    entered.set_value();
    while (!queue.IsStopped()) {
      std::this_thread::yield();
    }
    queue.Shutdown();
    queue.Invoke([&]() { queue.Invoke([&]() { ++calls; }); });
  });
  entered.get_future().wait();
  queue.Shutdown();
  EXPECT_TRUE(queue.IsShutdownComplete());
  EXPECT_EQ(calls, 1);
  EXPECT_EQ(queue.Invoke([&]() { return queue.Invoke([]() { return 7; }); }), 7);
}

TEST(RtcBaseTest, FailedSlabAssignmentDoesNotExposeTruncatedData) {
  SlabPacketBuffer slab;
  const uint8_t bytes[] = {1, 2, 3, 4};
  ASSERT_TRUE(slab.Assign(bytes));
  ASSERT_TRUE(slab.Assign(MakeArrayView(slab.Data() + 1, 3)));
  EXPECT_EQ(slab.Data()[0], 2);
  EXPECT_EQ(slab.Data()[2], 4);
  EXPECT_FALSE(slab.Assign(std::vector<uint8_t>(slab.Tailroom() + 1)));
  EXPECT_EQ(slab.size, 0u);
  EXPECT_FALSE(slab.Assign(ArrayView<const uint8_t>(nullptr, 1)));
  EXPECT_EQ(slab.size, 0u);
}

TEST(SignalingTest, Rfc8259WhitespaceAndUnambiguousFields) {
  EXPECT_TRUE(JsonObject::Parse(" \t{\n\"x\": 0\r}").has_value());
  EXPECT_FALSE(JsonObject::Parse("\v{}").has_value());
  EXPECT_FALSE(JsonObject::Parse("{\"x\": 0\f}").has_value());
  EXPECT_FALSE(JsonObject::Parse(R"({"peer_id":"a","peer\u005fid":"b"})"));
}

TEST(ScreamControllerTest, ReductionNotifiesEncoderAndSurvivesReceiverReport) {
  ScreamConfig cfg;
  cfg.start_bitrate = DataRate::KilobitsPerSec(1500);
  ScreamNetworkController cc(cfg);
  const Timestamp t = Timestamp::Millis(1000);
  cc.OnNetworkAvailability(t, true);
  const auto cap = DataRate::KilobitsPerSec(400);
  const auto update = cc.OnRemoteBitrateReport(t, cap);
  ASSERT_TRUE(update.target_rate);
  EXPECT_EQ(update.target_rate->target_rate, cap);
  cc.OnReceiverReport(t + TimeDelta::Seconds(1), 0, TimeDelta::Millis(40));
  EXPECT_LE(cc.TargetRate(), cap);
}

class SdkRegressionObserver final : public IRtcEventObserver {
 public:
  void OnEncoderBitrateAllocation(rtc_stream_layer_e, bool, uint32_t bps, uint32_t) override {
    rates.push_back(bps);
  }
  void OnEncoderForceIdr(rtc_stream_layer_e) override {}
  void OnRemoteTrackPublished(const std::string&, const std::string&, rtc_video_codec_e) override {}
  void OnRemoteTrackUnpublished(const std::string&, const std::string&) override {}
  void OnRemoteEncodedFrame(const std::string&, const std::string&,
                            const rtc_encoded_frame_t&) override {}
  void OnConnectionState(rtc_connection_state_e, int) override {}
  std::vector<uint32_t> rates;
  void OnLocalIceCandidate(const std::string& mid, int index, const std::string&) override {
    candidates.emplace_back(mid, index);
  }
  std::vector<std::pair<std::string, int>> candidates;
};

TEST(SdkAllocationTest, SmallStepsAccumulateRelativeToLastNotification) {
  SdkRegressionObserver observer;
  EngineConfig cfg;
  cfg.enable_flexfec = false;
  RtcVideoEngineImpl engine(cfg, &observer);
  TargetTransferRate rate;
  for (int kbps : {1000, 1010, 1020, 1030, 1020, 1010, 1000}) {
    rate.target_rate = DataRate::KilobitsPerSec(kbps);
    engine.OnBackendTargetTransferRate(rate);
  }
  engine.task_queues()->callback()->Invoke([]() {});
  ASSERT_EQ(observer.rates.size(), 3u);
  EXPECT_GT(observer.rates[1], observer.rates[0]);
  EXPECT_EQ(observer.rates[2], observer.rates[0]);
}

TEST(StunWireTest, Rfc5769RequestWithNonzeroPadding) {
  // RFC 5769 第 2.1 节的独立报文包含三个空格填充字节。
  const uint8_t request[] = {
      0x00, 0x01, 0x00, 0x58, 0x21, 0x12, 0xa4, 0x42, 0xb7, 0xe7, 0xa7, 0x01,
      0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae, 0x80, 0x22, 0x00, 0x10,
      0x53, 0x54, 0x55, 0x4e, 0x20, 0x74, 0x65, 0x73, 0x74, 0x20, 0x63, 0x6c,
      0x69, 0x65, 0x6e, 0x74, 0x00, 0x24, 0x00, 0x04, 0x6e, 0x00, 0x01, 0xff,
      0x80, 0x29, 0x00, 0x08, 0x93, 0x2f, 0xf9, 0xb1, 0x51, 0x26, 0x3b, 0x36,
      0x00, 0x06, 0x00, 0x09, 0x65, 0x76, 0x74, 0x6a, 0x3a, 0x68, 0x36, 0x76,
      0x59, 0x20, 0x20, 0x20, 0x00, 0x08, 0x00, 0x14, 0x9a, 0xea, 0xa7, 0x0c,
      0xbf, 0xd8, 0xcb, 0x56, 0x78, 0x1e, 0xf2, 0xb5, 0xb2, 0xd3, 0xf2, 0x49,
      0xc1, 0xb5, 0x71, 0xa2, 0x80, 0x28, 0x00, 0x04, 0xe5, 0x7a, 0x3b, 0xcf};
  const std::string password = "VOkJxbRl1RmTxUk/WvJxBt";
  auto msg = StunMessage::Parse(request, password);
  ASSERT_TRUE(msg);
  EXPECT_TRUE(msg->has_fingerprint());
  EXPECT_TRUE(msg->has_message_integrity());
  EXPECT_EQ(msg->username(), "evtj:h6vY");
  EXPECT_EQ(msg->priority(), 0x6e0001ffu);
  EXPECT_EQ(msg->ice_controlled(), 0x932ff9b151263b36ull);
  EXPECT_FALSE(StunMessage::Parse(request, "wrong-password"));
  std::vector<uint8_t> extended(std::begin(request), std::end(request));
  extended.insert(extended.end(), 4, 0);
  EXPECT_FALSE(StunMessage::Parse(extended, password));
  WriteBigEndian16(extended.data() + 2, extended.size() - 20);
  EXPECT_FALSE(StunMessage::Parse(extended, password));
}

TEST(StunWireTest, FirstOccurrenceAndRequiredAttributes) {
  StunMessage request(StunMessageType::kBindingRequest);
  request.set_username("first");
  auto bytes = request.Serialize("", false);
  bytes.insert(bytes.end(), {0, 6, 0, 4, 'l', 'a', 's', 't',
                             0x71, 0x23, 0, 0, 0xf1, 0x23, 0, 0});
  WriteBigEndian16(bytes.data() + 2, bytes.size() - 20);
  auto parsed = StunMessage::Parse(bytes, "");
  ASSERT_TRUE(parsed);
  EXPECT_EQ(parsed->username(), "first");
  EXPECT_EQ(parsed->unknown_required_attributes(), std::vector<uint16_t>{0x7123});
  const auto wire = parsed->UnknownAttributeError().Serialize("key", true);
  auto error = StunMessage::Parse(wire, "key");
  ASSERT_TRUE(error);
  EXPECT_EQ(error->transaction_id(), request.transaction_id());
  EXPECT_EQ(error->type(), StunMessageType::kBindingErrorResponse);
  EXPECT_EQ(error->error_code(), 420);
  EXPECT_EQ(error->unknown_attributes(), std::vector<uint16_t>{0x7123});
  WriteBigEndian16(bytes.data(), static_cast<uint16_t>(StunMessageType::kBindingResponse));
  EXPECT_FALSE(StunMessage::Parse(bytes, ""));
}

TEST(StunWireTest, TurnLimitsAndCandidateNumbers) {
  std::vector<uint8_t> payload(65536);
  EXPECT_TRUE(TurnChannelDataCodec::Wrap(0x4000, payload).empty());
  payload.resize(5);
  EXPECT_TRUE(TurnChannelDataCodec::Wrap(0x5000, payload).empty());
  EXPECT_TRUE(TurnChannelDataCodec::Wrap(0x3fff, payload).empty());
  EXPECT_FALSE(TurnChannelDataCodec::Wrap(0x4fff, payload).empty());
  StunMessage request(StunMessageType::kBindingRequest);
  request.set_username(std::string(65520, 'x'));
  EXPECT_TRUE(request.Serialize("key", true).empty());
  EXPECT_FALSE(IceCandidate::FromSdpAttribute("1 1 udp 1 127.0.0.1 -1 typ host"));
  EXPECT_FALSE(IceCandidate::FromSdpAttribute("1 1 udp -1 127.0.0.1 9 typ host"));
  EXPECT_FALSE(IceCandidate::FromSdpAttribute("1 1 udp 2147483648 ::1 9 typ host"));
  EXPECT_TRUE(IceCandidate::FromSdpAttribute("1 1 UDP 2147483647 ::1 9 typ host"));
}

TEST(PacingTest, VideoBudgetDefersFragmentsAndLeavesAudioRunnable) {
  struct Sender final : PacingPacketSender {
    std::vector<uint32_t> sources;
    void SendPacedPacket(std::unique_ptr<RtpPacket> packet, const PacedPacketInfo&) override {
      sources.push_back(packet->ssrc());
    }
    std::vector<std::unique_ptr<RtpPacket>> GeneratePadding(DataSize) override { return {}; }
  } sender;
  SimulatedClock clock;
  PacingController pacer(&clock, &sender);
  auto rates = [&](int video) {
    pacer.SetPacingRates(DataRate::KilobitsPerSec(2000), DataRate::Zero(), DataRate::Infinity(),
                         DataRate::KilobitsPerSec(video));
  };
  auto enqueue = [&](uint32_t ssrc, RtpPacketMediaType type) {
    auto packet = std::make_unique<RtpPacket>();
    packet->set_ssrc(ssrc);
    packet->mutable_payload()->resize(type == RtpPacketMediaType::kAudio ? 160 : 1000);
    pacer.EnqueuePacket(std::move(packet), type);
  };
  rates(80);
  enqueue(1, RtpPacketMediaType::kVideoKeyFrame);
  enqueue(1, RtpPacketMediaType::kVideoKeyFrame);
  pacer.ProcessPackets();
  EXPECT_EQ(pacer.QueueSizePackets(), 1u);
  EXPECT_GE(pacer.NextSendTime() - clock.CurrentTime(), TimeDelta::Millis(95));
  clock.AdvanceTime(TimeDelta::Millis(20));
  enqueue(2, RtpPacketMediaType::kAudio);
  pacer.ProcessPackets();
  EXPECT_EQ(sender.sources, (std::vector<uint32_t>{1, 2}));
  EXPECT_EQ(pacer.QueueSizePackets(), 1u);
  clock.AdvanceTime(TimeDelta::Millis(80));
  pacer.ProcessPackets();
  EXPECT_EQ(sender.sources, (std::vector<uint32_t>{1, 2, 1}));
  rates(0);
  enqueue(1, RtpPacketMediaType::kVideoDelta);
  enqueue(2, RtpPacketMediaType::kAudio);
  clock.AdvanceTime(TimeDelta::Millis(20));
  pacer.ProcessPackets();
  EXPECT_EQ(sender.sources, (std::vector<uint32_t>{1, 2, 1, 2}));
}

TEST(PacingTest, LateWakeupPaysOnlyActiveTimeAndClearResetsProbes) {
  class Sender final : public PacingPacketSender {
   public:
    void SendPacedPacket(std::unique_ptr<RtpPacket> packet,
                         const PacedPacketInfo& probe) override {
      bytes += packet->SerializedSize();
      last_probe_id = probe.probe_cluster_id;
    }
    std::vector<std::unique_ptr<RtpPacket>> GeneratePadding(DataSize) override {
      return {};
    }
    size_t bytes = 0;
    int last_probe_id = PacedPacketInfo::kNotAProbe;
  } sender;
  SimulatedClock clock;
  PacingController pacer(&clock, &sender);
  pacer.SetPacingRates(DataRate::KilobitsPerSec(2000), DataRate::Zero());
  pacer.set_queue_time_limit(TimeDelta::Seconds(5));
  auto enqueue = [&]() {
    auto pkt = std::make_unique<RtpPacket>();
    pkt->mutable_payload()->resize(1000 - RtpPacket::kFixedHeaderSize);
    pacer.EnqueuePacket(std::move(pkt), RtpPacketMediaType::kVideoDelta);
  };
  ProbeClusterConfig probe;
  probe.id = 7;
  probe.at_time = clock.CurrentTime();
  probe.target_data_rate = DataRate::KilobitsPerSec(4000);
  probe.target_probe_count = 5;
  probe.target_duration = TimeDelta::Millis(15);
  pacer.CreateProbeClusters({probe});
  EXPECT_TRUE(pacer.NextSendTime().IsPlusInfinity());
  pacer.Clear();
  clock.AdvanceTime(TimeDelta::Seconds(10));
  for (int i = 0; i < 120; ++i) {
    enqueue();
  }
  pacer.ProcessPackets();
  EXPECT_EQ(sender.last_probe_id, PacedPacketInfo::kNotAProbe);
  EXPECT_EQ(sender.bytes, 1000u);
  for (int i = 0; i < 20; ++i) {
    clock.AdvanceTime(TimeDelta::Millis(15));
    pacer.ProcessPackets();
  }
  EXPECT_GE(sender.bytes, 75000u);
  EXPECT_LE(sender.bytes, 76000u);

  pacer.Clear();
  pacer.SetCongestionWindow(DataSize::Bytes(1000));
  pacer.UpdateOutstandingData(DataSize::Bytes(1000));
  pacer.CreateProbeClusters({probe});
  enqueue();
  const auto before = sender.bytes;
  pacer.ProcessPackets();
  EXPECT_EQ(sender.bytes, before);
  EXPECT_GT(pacer.NextSendTime(), clock.CurrentTime());
  pacer.UpdateOutstandingData(DataSize::Zero());
  pacer.ProcessPackets();
  EXPECT_EQ(sender.bytes, before + 1000);
  EXPECT_EQ(sender.last_probe_id, probe.id);

  // 协商上限低于本地最低节奏时，排队加速和旧探测都不能绕过限制。
  pacer.Clear();
  pacer.CreateProbeClusters({probe});
  pacer.SetPacingRates(DataRate::KilobitsPerSec(500), DataRate::Zero(),
                        DataRate::KilobitsPerSec(8));
  pacer.set_queue_time_limit(TimeDelta::Millis(50));
  pacer.CreateProbeClusters({probe});
  enqueue();
  enqueue();
  pacer.ProcessPackets();
  EXPECT_EQ(sender.last_probe_id, PacedPacketInfo::kNotAProbe);
  EXPECT_EQ(pacer.NextSendTime() - clock.CurrentTime(), TimeDelta::Seconds(1));
  clock.AdvanceTime(TimeDelta::Millis(999));
  pacer.ProcessPackets();
  EXPECT_EQ(sender.bytes, before + 2000);
  clock.AdvanceTime(TimeDelta::Millis(1));
  pacer.ProcessPackets();
  EXPECT_EQ(sender.bytes, before + 3000);
  pacer.SetPacingRates(DataRate::KilobitsPerSec(500), DataRate::Zero(),
                        DataRate::Zero());
  EXPECT_TRUE(pacer.NextSendTime().IsPlusInfinity());
}

TEST(GoogCcTest, LostFeedbackReleasesFlightBytesWithoutInventingMediaLoss) {
  TransportFeedbackAdapter adapter;
  const Timestamp now = Timestamp::Millis(50000);
  for (uint16_t seq = 1; seq <= 6; ++seq) {
    adapter.AddPacket(seq, DataSize::Bytes(1000), {}, now);
    ASSERT_TRUE(adapter.ProcessSentPacket(seq, now));
  }
  auto ack = [&](uint16_t seq, uint8_t report) {
    RtcpTransportFeedback fb;
    fb.feedback_seq = report;
    fb.SetBase(seq, now);
    EXPECT_TRUE(fb.AddReceivedPacket(seq, now));
    return adapter.ProcessTransportFeedback(fb, now + TimeDelta::Millis(50));
  };
  ASSERT_TRUE(ack(1, 254));
  const auto skipped = ack(4, 0);
  ASSERT_TRUE(skipped);
  ASSERT_EQ(skipped->packet_feedbacks.size(), 1u);
  EXPECT_TRUE(skipped->packet_feedbacks.front().IsReceived());
  EXPECT_EQ(adapter.outstanding_data(), DataSize::Bytes(2000));
  const auto late = ack(3, 255);
  ASSERT_TRUE(late);
  EXPECT_EQ(late->packet_feedbacks.size(), 1u);
  EXPECT_EQ(adapter.outstanding_data(), DataSize::Bytes(2000));
  const auto next = ack(6, 1);
  ASSERT_TRUE(next);
  ASSERT_EQ(next->packet_feedbacks.size(), 2u);
  EXPECT_FALSE(next->packet_feedbacks.front().IsReceived());
  EXPECT_EQ(adapter.outstanding_data(), DataSize::Zero());
}

TEST(GoogCcTest, HighLossBacksOffDespiteOldThroughputAndSilence) {
  const auto t = Timestamp::Seconds(1);
  SendSideBandwidthEstimation bwe(DataRate::KilobitsPerSec(100),
                                  DataRate::KilobitsPerSec(6000),
                                  DataRate::KilobitsPerSec(1000));
  bwe.UpdatePacketsLost(5, 20, t);
  bwe.UpdateDelayBasedEstimate(t, DataRate::KilobitsPerSec(3000));
  EXPECT_EQ(bwe.target_rate().kbps(), 875);
  const auto reduced = bwe.target_rate();
  bwe.UpdateEstimate(t + TimeDelta::Seconds(3));
  EXPECT_EQ(bwe.target_rate(), reduced);
  bwe.UpdateReceiverReport(t + TimeDelta::Seconds(4), 0, TimeDelta::Millis(25));
  EXPECT_GT(bwe.target_rate(), reduced);
}

TEST(GoogCcTest, ModerateLossCannotBeOverriddenByProbeOrStaleDelayEstimate) {
  const auto t = Timestamp::Seconds(1);
  const auto initial = DataRate::KilobitsPerSec(1000);
  SendSideBandwidthEstimation bwe(DataRate::KilobitsPerSec(100),
                                  DataRate::KilobitsPerSec(6000), initial);
  bwe.UpdatePacketsLost(1, 20, t);
  bwe.ApplyProbeBitrate(t, initial * 3);
  EXPECT_EQ(bwe.target_rate(), initial);
  bwe.UpdateReceiverReport(t + TimeDelta::Seconds(3), 0, TimeDelta::Millis(25));
  EXPECT_EQ(bwe.target_rate(), initial * 1.05);
}

TEST(GoogCcTest, DelayDipDoesNotOverwriteLossEstimate) {
  const auto t = Timestamp::Seconds(1);
  const auto initial = DataRate::KilobitsPerSec(1000);
  SendSideBandwidthEstimation bwe(DataRate::KilobitsPerSec(100),
                                  DataRate::KilobitsPerSec(6000), initial);
  bwe.UpdatePacketsLost(2, 100, t);
  bwe.ApplyProbeBitrate(t, initial * 2);
  EXPECT_EQ(bwe.target_rate(), initial);
  bwe.UpdateDelayBasedEstimate(t, initial * 0.6);
  EXPECT_EQ(bwe.target_rate(), initial * 0.6);
  bwe.UpdatePacketsLost(10, 100, t + TimeDelta::Seconds(1));
  bwe.UpdateDelayBasedEstimate(t + TimeDelta::Seconds(1), initial * 2);
  EXPECT_EQ(bwe.target_rate(), initial);
  bwe.UpdatePacketsLost(101, 1000, t + TimeDelta::Seconds(2));
  EXPECT_EQ(bwe.target_rate(), initial * (1.0 - 0.101 / 2));
  const auto reduced = bwe.target_rate();
  bwe.UpdatePacketsLost(1, 100, t + TimeDelta::Seconds(3));
  EXPECT_EQ(bwe.target_rate(), reduced * 1.05);
}

TEST(GoogCcTest, FirstLossWindowIncludesFeedbackAfterTheInitialBurst) {
  const auto t = Timestamp::Seconds(1);
  const auto initial = DataRate::KilobitsPerSec(1000);
  SendSideBandwidthEstimation bwe(DataRate::KilobitsPerSec(100),
                                  DataRate::KilobitsPerSec(6000), initial);
  bwe.OnPacketSent(t);
  bwe.UpdatePacketsLost(5, 20, t + TimeDelta::Millis(75));
  EXPECT_EQ(bwe.target_rate(), initial);
  bwe.OnPacketSent(t + TimeDelta::Millis(350));
  bwe.UpdatePacketsLost(1, 20, t + TimeDelta::Millis(400));
  EXPECT_DOUBLE_EQ(bwe.loss_ratio(), 0.15);
  EXPECT_EQ(bwe.target_rate(), initial * 0.925);
}

TEST(GoogCcTest, WindowPushbackUsesActualSendTarget) {
  const auto t = Timestamp::Seconds(1);
  GoogCcConfig cfg;
  cfg.start_bitrate = DataRate::KilobitsPerSec(1500);
  GoogCcNetworkController cc(cfg);
  cc.OnNetworkAvailability(t, true);
  const auto limit = DataRate::KilobitsPerSec(1000);
  cc.OnRemoteBitrateReport(t, limit);
  TransportPacketsFeedback report;
  report.feedback_time = t + TimeDelta::Millis(550);
  report.prior_in_flight = DataSize::Bytes(25000);
  // 窗口已满，但吞吐达到实际发送目标的九成，收发间隔一致。
  for (int i = 0; i <= 50; ++i) {
    PacketResult packet;
    packet.sent_packet.send_time = t + TimeDelta::Millis(i * 10);
    packet.sent_packet.size = DataSize::Bytes(1100);
    packet.receive_time = packet.sent_packet.send_time + TimeDelta::Millis(25);
    report.packet_feedbacks.push_back(packet);
  }
  cc.OnTransportPacketsFeedback(report);
  EXPECT_EQ(cc.TargetRate(), limit);
}

TEST(GoogCcTest, RemoteEstimateBelowLocalFloorSurvivesMigration) {
  const auto t = Timestamp::Seconds(1);
  GoogCcNetworkController gcc(GoogCcConfig{});
  ScreamNetworkController scream(ScreamConfig{});
  gcc.OnNetworkAvailability(t, true);
  const auto limit = DataRate::KilobitsPerSec(15);
  auto update = gcc.OnRemoteBitrateReport(t, limit);
  ASSERT_TRUE(update.target_rate);
  EXPECT_EQ(update.target_rate->target_rate, limit);
  update = scream.ImportMigrationState(gcc.ExportMigrationState(), t);
  ASSERT_TRUE(update.target_rate);
  EXPECT_EQ(update.target_rate->target_rate, limit);
  update = scream.OnRemoteBitrateReport(t, DataRate::KilobitsPerSec(14));
  ASSERT_TRUE(update.target_rate);
  EXPECT_EQ(update.target_rate->target_rate.kbps(), 14);
}

TEST(ScreamControllerTest, LossAndAckInSameReportCannotUndoBackoff) {
  const auto t = Timestamp::Seconds(1);
  ScreamConfig cfg;
  ScreamNetworkController cc(cfg);
  cc.OnNetworkAvailability(t, true);
  TransportPacketsFeedback report;
  report.feedback_time = t + TimeDelta::Millis(25);
  report.prior_in_flight = cc.CongestionWindow();
  for (int i = 0; i < 10; ++i) {
    PacketResult packet;
    packet.sent_packet.send_time = t;
    packet.sent_packet.size = DataSize::Bytes(1200);
    if (i >= 3) {
      packet.receive_time = t + TimeDelta::Millis(12);
    }
    report.packet_feedbacks.push_back(packet);
  }
  cc.OnTransportPacketsFeedback(report);
  EXPECT_FALSE(cc.InFastIncrease());
  EXPECT_LE(cc.CongestionWindow().bytes(), report.prior_in_flight.bytes() * cfg.beta_loss);
  EXPECT_LE(cc.TargetRate(), cfg.start_bitrate * 0.9);
  cc.UpdateRtpQueueStatus(DataSize::Bytes(16000), TimeDelta::Millis(60));
  cc.OnProcessInterval(t + TimeDelta::Seconds(3));
  const auto before_rr = cc.TargetRate();
  cc.OnReceiverReport(t + TimeDelta::Seconds(3), 128, TimeDelta::Millis(30));
  EXPECT_LT(cc.TargetRate(), before_rr);
}

TEST(RtcpWireTest, MidRoundTripAndChunkPadding) {
  std::vector<uint8_t> wire{0x81, 202, 0, 3, 0, 0, 0, 21, 1, 1, 'a', 15, 1, '0', 0, 0};
  auto parsed = ParseCompoundRtcp(wire);
  ASSERT_EQ(parsed.sdes_packets.size(), 1u);
  auto& sdes = parsed.sdes_packets.front();
  ASSERT_EQ(sdes.chunks.size(), 1u);
  EXPECT_EQ(sdes.chunks[0].mid, "0");
  EXPECT_EQ(sdes.Build(), wire);
  sdes.chunks.push_back({22, "name", "audio"});
  auto mixed = ParseCompoundRtcp(sdes.Build());
  ASSERT_EQ(mixed.sdes_packets.size(), 1u);
  ASSERT_EQ(mixed.sdes_packets.front().chunks.size(), 2u);
  EXPECT_EQ(mixed.sdes_packets.front().chunks[1].mid, "audio");
}

TEST(RtcpWireTest, SeparateRtxSourcesAndIdleReports) {
  RtpReception main, rtx;
  RtpTransmission sent;
  auto make = [](int seq) {
    RtpPacket p;
    p.set_ssrc(21);
    p.set_sequence_number(seq);
    p.set_timestamp(160 * (seq - 100));
    p.mutable_payload()->assign(160, 255);
    return p;
  };
  main.Record(make(100), Timestamp::Millis(1000), 8000);
  main.Record(make(102), Timestamp::Millis(1040), 8000);
  auto repair = RtxCodec::BuildRtxPacket(make(101), 22, 115, 200);
  rtx.Record(repair, Timestamp::Millis(1060), 8000);
  sent.Record(repair, Timestamp::Millis(1060));
  std::vector<RtcpReportBlock> blocks;
  for (int ms : {1100, 2100}) {
    auto now = Timestamp::Millis(ms);
    main.AppendReport(21, now, blocks);
    rtx.AppendReport(22, now, blocks);
    ASSERT_EQ(blocks.size(), 2u);
    EXPECT_EQ(blocks[0].source_ssrc, 21u);
    EXPECT_EQ(blocks[0].cumulative_lost, 1);
    EXPECT_EQ(blocks[0].fraction_lost, 85);
    EXPECT_EQ(blocks[0].jitter, 0u);
    EXPECT_EQ(blocks[1].source_ssrc, 22u);
    EXPECT_EQ(blocks[1].extended_high_seq_num, 200u);
    ASSERT_GT(sent.active_intervals, 0);
    auto sr = sent.Report(22, now, now, 8000);
    EXPECT_EQ(sr.sender_ssrc, 22u);
    EXPECT_EQ(sr.sender_packet_count, 1u);
    EXPECT_EQ(sr.sender_octet_count, 162u);
  }
  EXPECT_EQ(sent.active_intervals, 0);
}

TEST(RtcpWireTest, FeedbackSharesBudgetAndMembersReconsiderReports) {
  RtcpSession rtcp;
  rtcp.Configure({256, 256, 0});
  auto start = Timestamp::Seconds(10);
  rtcp.Observe(21, start, true);
  rtcp.Observe(22, start, false);
  auto base = rtcp.Interval(true);
  EXPECT_EQ(base, TimeDelta::Millis(3500));
  EXPECT_FALSE(rtcp.RegularDue(21, start));
  EXPECT_TRUE(rtcp.EarlyAllowed(21, start));
  EXPECT_FALSE(rtcp.EarlyAllowed(21, start));
  EXPECT_FALSE(rtcp.RegularDue(21, start + TimeDelta::Seconds(1)));
  rtcp.Observe(23, start, true);
  EXPECT_GT(rtcp.Interval(true), base);
  EXPECT_GT(rtcp.ParticipantTimeout(), TimeDelta::Seconds(25));
  ParsedCompoundRtcp bye;
  bye.bye_sources.push_back(23);
  const auto before = rtcp.FeedbackWait(21, start);
  rtcp.Receive(bye, 70, start);
  EXPECT_LT(rtcp.FeedbackWait(21, start), before);
  EXPECT_TRUE(rtcp.RegularDue(21, start + TimeDelta::Seconds(20)));
  EXPECT_TRUE(rtcp.EarlyAllowed(21, start + TimeDelta::Seconds(20)));
  rtcp.Configure({0, 0, 0});
  EXPECT_FALSE(rtcp.EarlyAllowed(21, start));
  EXPECT_FALSE(rtcp.RegularDue(21, start + TimeDelta::Seconds(30)));
}

TEST(RtcpWireTest, RegularMinimumAndReducedFeedbackAtLowBandwidth) {
  RtcpSession session;
  session.Configure({256, 256, 120000});
  auto start = Timestamp::Seconds(0);
  session.Observe(1, start, true);
  ParsedCompoundRtcp feedback;
  feedback.nacks.emplace_back().sender_ssrc = 2;
  feedback.plis.emplace_back().sender_ssrc = 3;
  session.Receive(feedback, 70, start);
  EXPECT_EQ(session.Interval(false), TimeDelta::Seconds(7));
  EXPECT_EQ(session.ParticipantTimeout(), TimeDelta::Seconds(35));
  EXPECT_FALSE(session.RegularDue(1, start));
  EXPECT_TRUE(session.RegularDue(1, Timestamp::Seconds(10)));
  EXPECT_FALSE(session.RegularDue(1, Timestamp::Seconds(20)));
  session.Pending(1).packets = {1, 2, 3, 4};
  EXPECT_TRUE(session.RegularDue(1, Timestamp::Seconds(30)));
  session.Configure({128, 128, 0});
  EXPECT_FALSE(session.Pending(1).empty());
  EXPECT_EQ(session.ParticipantTimeout(), TimeDelta::Seconds(70));
}

TEST(RtcpWireTest, SenderReportUsesOneInstantAndWrapsBothClocks) {
  RtcpSenderReport sr;
  sr.SetVideoTiming(500000, 0xfffffff0u, TimeDelta::Millis(100));
  EXPECT_EQ(sr.ntp_seconds, 2208988800u);
  EXPECT_EQ(sr.ntp_fractions, 0x80000000u);
  EXPECT_EQ(sr.rtp_timestamp, 8984u);
  sr.SetVideoTiming(2085978496000000ULL, 1, TimeDelta::Zero());
  EXPECT_EQ(sr.ntp_seconds, 0u);
  EXPECT_EQ(sr.ntp_fractions, 0u);
  EXPECT_EQ(RtpPacket::ToAbsoluteSendTime24(Timestamp::Micros(1700000000500000LL)),
            RtpPacket::ToAbsoluteSendTime24(Timestamp::Micros(500000)));
}

TEST(RtcpWireTest, RejectPartialCompoundAndMisplacedPadding) {
  RtcpReceiverReport rr;
  rr.sender_ssrc = 42;
  RtcpPli pli;
  pli.media_ssrc = 5;
  auto wire = rr.Build();
  const auto fb = pli.Build();
  wire.insert(wire.end(), fb.begin(), fb.end());
  EXPECT_EQ(ParseCompoundRtcp(wire).plis.size(), 1u);
  wire.push_back(0);
  EXPECT_TRUE(ParseCompoundRtcp(wire).plis.empty());
  wire.resize(wire.size() - 2);
  EXPECT_TRUE(ParseCompoundRtcp(wire).receiver_reports.empty());

  auto padded = rr.Build();
  padded[0] |= 0x20;
  padded[3] = 2;
  padded.insert(padded.end(), {0, 0, 0, 4});
  ASSERT_EQ(ParseCompoundRtcp(padded).receiver_reports.size(), 1u);
  padded.insert(padded.end(), fb.begin(), fb.end());
  EXPECT_TRUE(ParseCompoundRtcp(padded).plis.empty());

  RtcpFir fir;
  auto invalid = fir.Build();
  invalid[11] = 1;
  EXPECT_TRUE(ParseCompoundRtcp(invalid).firs.empty());
}

TEST(RtcpWireTest, RembHighExponentAndTwccReservedCode) {
  RtcpRemb remb;
  remb.ssrcs = {123};
  remb.bitrate_bps = uint64_t{1} << 63;
  const auto parsed = ParseCompoundRtcp(remb.Build());
  ASSERT_EQ(parsed.rembs.size(), 1u);
  EXPECT_EQ(parsed.rembs[0].bitrate_bps, remb.bitrate_bps);

  std::vector<uint8_t> body(18);
  body[11] = 1;
  WriteBigEndian16(body.data() + 16, 0x6001);
  EXPECT_FALSE(RtcpTransportFeedback::Parse(body));
  WriteBigEndian16(body.data() + 16, 0x0002);
  EXPECT_FALSE(RtcpTransportFeedback::Parse(body));

  RtcpTransportFeedback twcc;
  const auto base = Timestamp::Millis(64000);
  twcc.SetBase(65535, base);
  ASSERT_TRUE(twcc.AddReceivedPacket(65535, base));
  ASSERT_TRUE(twcc.AddReceivedPacket(1, base - TimeDelta::Seconds(6)));
  EXPECT_FALSE(twcc.AddReceivedPacket(0, base + TimeDelta::Seconds(3)));
  ASSERT_TRUE(twcc.AddReceivedPacket(0, base + TimeDelta::Seconds(1)));
  auto compound = ParseCompoundRtcp(twcc.Build());
  ASSERT_EQ(compound.transport_feedbacks.size(), 1u);
  const auto statuses = compound.transport_feedbacks[0].AllPacketStatuses();
  ASSERT_EQ(statuses.size(), 3u);
  EXPECT_EQ(statuses[1].sequence_number, 0);
  EXPECT_EQ(statuses[2].receive_time - statuses[1].receive_time,
            TimeDelta::Seconds(-7));
}

TEST(RtpWireTest, StopAtReservedElementAndPreserveOriginalBytes) {
  auto map = RtpHeaderExtensionMap::Empty();
  map.transport_sequence_number_id = 2;
  std::vector<uint8_t> wire = {0x90, 96, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1,
                               0xbe, 0xde, 0, 2, 1, 0, 0, 0x21, 0, 4, 0, 0,
                               0x41};
  RtpPacket packet;
  for (uint8_t stop : {0x01, 0xf0}) {
    wire[16] = stop;
    ASSERT_TRUE(packet.Parse(wire, map));
    EXPECT_FALSE(packet.transport_sequence_number());
    EXPECT_EQ(packet.WireBytes(), wire);
  }
  wire[16] = 0;
  ASSERT_TRUE(packet.Parse(wire, map));
  EXPECT_EQ(packet.transport_sequence_number(), 4);
  wire[16] = 0x2f;
  EXPECT_FALSE(packet.Parse(wire, map));
  EXPECT_EQ(packet.transport_sequence_number(), 4);
}

TEST(RtpWireTest, FragmentAndAggregationRulesAreCodecSpecific) {
  const uint8_t empty_avc[] = {0x7c, 0x05};
  const uint8_t empty_hevc[] = {0x62, 1, 0x01};
  const uint8_t single_ap[] = {0x60, 1, 0, 3, 0x02, 1, 0x44};
  EXPECT_TRUE(H264Depacketizer::ParsePayload(empty_avc));
  EXPECT_FALSE(H265Depacketizer::ParsePayload(empty_hevc));
  EXPECT_FALSE(H265Depacketizer::ParsePayload(single_ap));
  H264Packetizer packetizer(12);
  std::vector<uint8_t> frame(44, 0x41);
  const auto packets = packetizer.PacketizeAnnexB(frame, nullptr);
  ASSERT_GT(packets.size(), 1u);
  for (const auto& p : packets) {
    EXPECT_LE(p.bytes.size(), 12u);
  }

  PacketBuffer buffer(VideoCodec::kH265);
  RtpPacket pkt;
  const uint8_t first[] = {0x62, 1, 0x81, 0x33};
  const uint8_t last[] = {0x62, 2, 0x41, 0x55};
  pkt.set_sequence_number(65535);
  pkt.SetPayload(first);
  EXPECT_TRUE(buffer.InsertPacket(pkt, Timestamp::Millis(500)).empty());
  pkt.set_marker(true);
  pkt.set_sequence_number(0);
  pkt.SetPayload(last);
  EXPECT_TRUE(buffer.InsertPacket(pkt, Timestamp::Millis(501)).empty());
}

TEST(RtpWireTest, ReorderedHistorySkipsExpiredRetransmissions) {
  RtpPacketHistory history(128);
  RtpPacket p;
  p.mutable_payload()->push_back(42);
  p.set_sequence_number(2);
  history.PutRtpPacket(p, Timestamp::Millis(100));
  p.set_sequence_number(1);
  history.PutRtpPacket(p, Timestamp::Millis(900));
  EXPECT_FALSE(history.GetPacketAndMarkAsSent(2, Timestamp::Millis(1200)));
  EXPECT_TRUE(history.GetPacketAndMarkAsSent(1, Timestamp::Millis(1200)));
}

TEST(QuicWireTest, MissingParametersNeverGrantCredit) {
  const uint8_t wire[] = {0x0f, 0x00, 0x1b, 0x01, 0x11};
  const auto tp = QuicTransportParameters::Decode(wire, true);
  ASSERT_TRUE(tp);
  EXPECT_TRUE(tp->has_initial_source_cid);
  EXPECT_TRUE(tp->initial_source_cid.empty());
  EXPECT_EQ(tp->max_idle_timeout_ms, 0u);
  EXPECT_EQ(tp->initial_max_data, 0u);
  EXPECT_EQ(tp->initial_max_stream_data_bidi_local, 0u);
  EXPECT_EQ(tp->initial_max_stream_data_bidi_remote, 0u);
  EXPECT_EQ(tp->initial_max_stream_data_uni, 0u);
  EXPECT_EQ(tp->initial_max_streams_bidi, 0u);
  EXPECT_EQ(tp->initial_max_streams_uni, 0u);
  EXPECT_EQ(tp->active_connection_id_limit, 2u);
  EXPECT_EQ(tp->max_udp_payload_size, 65527u);
  EXPECT_EQ(tp->max_ack_delay_ms, 25u);
  EXPECT_EQ(tp->ack_delay_exponent, 3u);
  EXPECT_EQ(tp->MaxDatagramPayload(8), 0u);

  const uint8_t duplicate[] = {0x1b, 0, 0x1b, 0};
  const uint8_t invalid_flag[] = {0x0c, 0x01, 0x00};
  const uint8_t wrong_token[] = {0x02, 0x01, 0x01};
  const uint8_t token[18] = {0x02, 0x10};
  EXPECT_FALSE(QuicTransportParameters::Decode(duplicate));
  EXPECT_FALSE(QuicTransportParameters::Decode(invalid_flag));
  EXPECT_FALSE(QuicTransportParameters::Decode(wrong_token));
  EXPECT_FALSE(QuicTransportParameters::Decode(token, true));
  EXPECT_TRUE(QuicTransportParameters::Decode(token));
}

TEST(QuicWireTest, DatagramFrameAndPacketLimitsAreIndependent) {
  QuicTransportParameters tp;
  EXPECT_EQ(tp.MaxDatagramPayload(8), 1170u);
  EXPECT_EQ(tp.MaxDatagramPayload(20), 1158u);
  tp.max_datagram_frame_size = 65;
  EXPECT_EQ(tp.MaxDatagramPayload(8), 64u);
  tp.max_datagram_frame_size = 2;
  EXPECT_EQ(tp.MaxDatagramPayload(20), 1u);
}

TEST(QuicWireTest, OverlappingRetransmissionsAndFinalSize) {
  QuicStreamReceiveBuffer rx;
  const std::vector<uint8_t> bytes{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
  const ArrayView<const uint8_t> data(bytes);
  ASSERT_TRUE(rx.InsertChunk(2, data.subview(2, 2), false));
  ASSERT_TRUE(rx.InsertChunk(5, data.subview(5, 1), false));
  ASSERT_TRUE(rx.InsertChunk(8, data.subview(8), true));
  ASSERT_TRUE(rx.InsertChunk(3, data.subview(3, 6), false));
  ASSERT_TRUE(rx.InsertChunk(9, data.subview(9, 2), false));
  EXPECT_FALSE(rx.InsertChunk(7, data.subview(6, 4), false));
  uint64_t newly_received = 0;
  uint64_t error = 0;
  EXPECT_FALSE(rx.ValidateAndAccountReceive(12, 1, false, &newly_received, &error));
  EXPECT_EQ(error, 0x06u);
  ASSERT_TRUE(rx.InsertChunk(0, data.subview(0, 3), false));
  std::vector<uint8_t> out;
  bool fin = false;
  ASSERT_TRUE(rx.ExtractContiguous(&out, &fin));
  EXPECT_TRUE(fin);
  EXPECT_EQ(out, bytes);
  EXPECT_FALSE(rx.ExtractContiguous(&out, &fin));
}

TEST(QuicWireTest, AckRangesBoundedByAvailableBytes) {
  std::vector<uint8_t> ack{2, 0x40, 130, 0, 0x40, 65, 0};
  ack.resize(ack.size() + 2 * 65, 0);
  size_t off = 0;
  uint64_t delay = 0;
  std::vector<QuicAckRangeSet::Range> ranges;
  ASSERT_TRUE(QuicAckRangeSet::DecodeAckFrame(ack, &off, &delay, &ranges));
  ASSERT_EQ(ranges.size(), 66u);
  EXPECT_EQ(ranges.back().smallest, 0u);
  ack.back() = 1;
  off = 0;
  EXPECT_FALSE(QuicAckRangeSet::DecodeAckFrame(ack, &off, &delay, &ranges));
  ack.pop_back();
  off = 0;
  EXPECT_FALSE(QuicAckRangeSet::DecodeAckFrame(ack, &off, &delay, &ranges));
}

TEST(QuicWireTest, FeedbackIncludesAllRetainedAckRanges) {
  QuicAckRangeSet acks;
  for (uint64_t pn = 1; pn <= 63; pn += 2) {
    acks.RecordReceived(pn, true);
  }
  std::vector<uint8_t> wire;
  acks.EncodeAckFrame(80, &wire);
  size_t offset = 0;
  uint64_t delay = 0;
  std::vector<QuicAckRangeSet::Range> ranges;
  ASSERT_TRUE(QuicAckRangeSet::DecodeAckFrame(wire, &offset, &delay, &ranges));
  ASSERT_EQ(ranges.size(), 32u);
  EXPECT_EQ(ranges.back().smallest, 1u);
  EXPECT_EQ(ranges.front().largest, 63u);
}

TEST(QuicWireTest, PersistentCongestionNeedsOneUnbrokenPeriod) {
  QuicLossPeriod period;
  auto lost = [&](uint64_t seq, int ms, bool eliciting = true) {
    return period.OnPacketLost(QuicEncryptionLevel::kOneRtt, seq, seq,
                               Timestamp::Millis(ms), eliciting, TimeDelta::Millis(300));
  };
  EXPECT_FALSE(lost(1, 0));
  // 中间的 2 号包已确认，不能用 1 号包作为本轮起点。
  EXPECT_FALSE(lost(3, 350));
  EXPECT_FALSE(lost(4, 650));
  EXPECT_FALSE(lost(5, 660, false));
  EXPECT_TRUE(lost(6, 670));
  EXPECT_FALSE(lost(7, 700));
  EXPECT_FALSE(lost(9, 750, false));
  EXPECT_FALSE(lost(10, 1100));
  EXPECT_TRUE(lost(11, 1401));
  EXPECT_FALSE(lost(13, 1500));
  EXPECT_FALSE(lost(14, 1650));
  period.OnAckRange(QuicEncryptionLevel::kOneRtt, 14, 14);
  EXPECT_FALSE(lost(15, 1900));
  period.OnAckRange(QuicEncryptionLevel::kHandshake, 15, 15);
  EXPECT_TRUE(lost(16, 2201));
}

TEST(QuicWireTest, InitialProbesBackOffWithoutDeclaringLoss) {
  SimulatedClock clock;
  TaskQueueBoost queue("quic-pto");
  AsioQuicClientEngine client(&clock, &queue);
  client.SetSimulatedDropRates(1.0, 1.0);
  ASSERT_EQ(client.Connect("127.0.0.1", 443, "h3"), RTC_OK);
  queue.Invoke([]() {});
  auto advance = [&](int ms, uint64_t count) {
    clock.AdvanceTime(TimeDelta::Millis(ms));
    for (int i = 0; i < 500; ++i) {
      const auto snap = client.GetCongestionSnapshot();
      if (snap.timestamp == clock.CurrentTime()) {
        EXPECT_EQ(snap.packets_sent, count);
        EXPECT_EQ(snap.packets_lost, 0u);
        EXPECT_EQ(snap.bytes_in_flight.bytes(), static_cast<int64_t>(count * 1200));
        EXPECT_EQ(snap.cwnd.bytes(), 12000);
        return;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    FAIL() << "等待模拟时钟对应的拥塞快照超时";
  };
  advance(998, 1);
  advance(1, 2);
  advance(1997, 2);
  advance(1, 3);
  client.Close(0);
}

TEST(MoqQuicTest, InitialAndPersistentWindowsFollowDatagramSize) {
  for (auto algo : {RTC_QUIC_CC_BBR, RTC_QUIC_CC_BBR2, RTC_QUIC_CC_CUBIC,
                    RTC_QUIC_CC_COPA, RTC_QUIC_CC_NEWRENO, RTC_QUIC_CC_SCREAM}) {
    auto cc = CreateBuiltinQuicCongestionController(algo, 1500);
    SCOPED_TRACE(std::string(cc->Name()));
    EXPECT_EQ(cc->GetCongestionWindowBytes(), 14720u);
    cc->OnPersistentCongestion(100000);
    EXPECT_EQ(cc->GetCongestionWindowBytes(), 3000u);
  }
}

TEST(MoqQuicTest, NewRenoDoesNotHalveThresholdTwiceForOneLoss) {
  NewRenoQuicCongestionController cc;
  cc.OnCongestionEvent(50000, 12000, 10800, {}, {}, {{1, 1200, 1000}});
  EXPECT_EQ(cc.GetSlowStartThresholdBytes(), 6000u);
  cc.OnPersistentCongestion(50000);
  EXPECT_EQ(cc.GetCongestionWindowBytes(), 2400u);
  EXPECT_EQ(cc.GetSlowStartThresholdBytes(), 6000u);
  cc.OnCongestionEvent(80000, 2400, 0, {}, {{2, 2400, 51000}}, {});
  EXPECT_EQ(cc.GetCongestionWindowBytes(), 4800u);
}

TEST(MoqQuicTest, CubicUsesRenoEstimateAndSmoothedRtt) {
  CubicQuicCongestionController cc;
  cc.OnCongestionEvent(50000, 12000, 10800, {}, {}, {{1, 1200, 1000}});
  ASSERT_EQ(cc.GetCongestionWindowBytes(), 8400u);
  cc.OnCongestionEvent(80000, 8400, 7200, {}, {{2, 1200, 51000}}, {});
  // 友好区每次确认按 3*(1-0.7)/(1+0.7) / 7 个报文段增窗。
  EXPECT_EQ(cc.GetCongestionWindowBytes(), 8490u);
  const auto advance = [](int64_t srtt_us) {
    CubicQuicCongestionController cubic;
    QuicCcMigrationState state;
    state.cwnd_bytes = state.ssthresh_bytes = 12000;
    cubic.ImportMigrationState(state, 0);
    const QuicRttSample rtt{srtt_us, srtt_us, 1000, 1000};
    for (int i = 1; i <= 8; ++i) {
      const int64_t now = i * 200000;
      cubic.OnCongestionEvent(now, 24000, 0, rtt,
                              {{static_cast<uint64_t>(i), 1200, now - 1000}}, {});
    }
    return cubic.GetCongestionWindowBytes();
  };
  EXPECT_GT(advance(200000), advance(1000));
}

TEST(MoqQuicTest, Bbr2RespondsOnceToTimerLossWithoutAnAck) {
  Bbr2QuicCongestionController cc;
  QuicCcMigrationState state;
  state.bandwidth_estimate_bps = 1600000;
  state.min_rtt_us = 30000;
  state.cwnd_bytes = 12000;
  cc.ImportMigrationState(state, 0);
  std::vector<QuicLostPacket> lost;
  for (uint64_t pn = 1; pn <= 8; ++pn) {
    lost.push_back({pn, 1200, 1000});
  }
  cc.OnCongestionEvent(41000, 12000, 2400, {}, {}, lost);
  EXPECT_EQ(cc.GetBandwidthEstimateBps(), 1280000);
  EXPECT_LE(cc.GetCongestionWindowBytes(), 9600u);
  cc.OnCongestionEvent(42000, 2400, 1200, {}, {}, {{9, 1200, 2000}});
  EXPECT_EQ(cc.GetBandwidthEstimateBps(), 1280000);
}

TEST(MoqQuicTest, HyStartAppliesStageChangesAfterCreditingCurrentAck) {
  CubicQuicCongestionController cc;
  auto ack = [&](uint64_t pn, int64_t delay) {
    const int64_t time = 100000 + pn * 1000;
    const size_t before = cc.GetCongestionWindowBytes();
    cc.OnCongestionEvent(time, before, before - 1200, {delay, delay, 10000, 1000},
                         {{pn, 1200, time - delay}}, {});
    return cc.GetCongestionWindowBytes() - before;
  };
  for (uint64_t pn = 1; pn <= 9; ++pn) {
    cc.OnPacketSent(1000, pn, 1200, true, (pn - 1) * 1200);
  }
  EXPECT_EQ(ack(1, 10000), 1200u);
  for (uint64_t pn = 10; pn <= 19; ++pn) {
    cc.OnPacketSent(102000, pn, 1200, true, 12000);
  }
  for (uint64_t pn = 2; pn <= 9; ++pn) {
    EXPECT_EQ(ack(pn, 15000), 1200u);
  }
  for (uint64_t pn = 10; pn <= 17; ++pn) {
    EXPECT_EQ(ack(pn, 10000), 300u);
  }
  EXPECT_EQ(ack(18, 10000), 1200u);
}

TEST(MoqQuicTest, ScreamLossTakesPrecedenceOverAckGrowth) {
  ScreamQuicCongestionController cc;
  cc.OnCongestionEvent(31000, 12000, 0, {}, {{2, 10800, 1000}}, {{1, 1200, 1000}});
  EXPECT_EQ(cc.GetCongestionWindowBytes(), 9000u);
}

TEST(MoqQuicTest, CopaDoesNotAccelerateInReverse) {
  constexpr size_t kMss = 1200;
  CopaQuicCongestionController cc(kMss);
  int64_t now_us = 0;
  uint64_t packet_number = 0;
  auto ack = [&](int64_t rtt_us) {
    const size_t flight = cc.GetCongestionWindowBytes();
    QuicAckedPacket packet;
    packet.packet_number = ++packet_number;
    packet.sent_time_us = now_us;
    packet.bytes = kMss;
    cc.OnPacketSent(now_us, packet_number, kMss, true, flight - kMss);
    now_us += rtt_us;
    cc.OnCongestionEvent(now_us, flight, flight - kMss,
                         QuicRttSample{rtt_us, rtt_us, 30'000, 0}, {packet}, {});
  };
  ack(30'000);
  for (int i = 0; i < 5; ++i) {
    ack(90'000);
  }
  // 排队消失后首次增窗应从单位步长开始，不能沿用连续减窗的加速倍数。
  const size_t before = cc.GetCongestionWindowBytes();
  ack(30'000);
  EXPECT_GT(cc.GetCongestionWindowBytes(), before);
  EXPECT_LE(cc.GetCongestionWindowBytes(), before + 2 * kMss * kMss / before + 1);
}

TEST(MoqBweTest, LossDrainingInflightDoesNotRestartAtStalePeak) {
  MoqBweAdapter adapter(DataRate::KilobitsPerSec(150),
                        DataRate::KilobitsPerSec(4500));
  QuicCongestionSnapshot snap;
  snap.timestamp = Timestamp::Millis(3000);
  snap.min_rtt = TimeDelta::Millis(31);
  snap.smoothed_rtt = TimeDelta::Millis(111);
  snap.cwnd = DataSize::Bytes(29176);
  snap.bytes_in_flight = DataSize::Bytes(10700);
  snap.delivery_rate = DataRate::KilobitsPerSec(561);
  snap.cc_bandwidth_estimate = DataRate::KilobitsPerSec(3285);
  snap.recent_loss_ratio = 0.51;
  const auto reduced = adapter.ConvertSnapshot(snap).target_rate;
  EXPECT_LE(reduced.kbps(), 650);
  EXPECT_GE(reduced.kbps(), 500);

  snap.smoothed_rtt = TimeDelta::Millis(35);
  snap.recent_loss_ratio = 0;
  snap.timestamp += TimeDelta::Seconds(1);
  EXPECT_GT(adapter.ConvertSnapshot(snap).target_rate.kbps(), 1500);
  adapter.Reset();
  snap.cc_bandwidth_estimate = DataRate::KilobitsPerSec(600);
  EXPECT_EQ(adapter.ConvertSnapshot(snap).target_rate.kbps(), 600);
}

TEST(SignalingTransportTest, PlaintextCannotBypassTlsConfiguration) {
  TaskQueueBoost queue("ws-verify");
  std::promise<int> closed;
  auto response = closed.get_future();
  BoostBeastSignalingClient client(&queue);
  client.set_on_closed([&](int error, const std::string&) {
    closed.set_value(error);
  });
  client.SetTlsOptions(false, "", std::string(64, '0'));
  client.Connect("ws://127.0.0.1:1");
  ASSERT_EQ(response.wait_for(std::chrono::seconds(2)), std::future_status::ready);
  EXPECT_EQ(response.get(), -1);
}

TEST(SignalingTest, PeerReceivesNormalAndUnsupportedDataCloseCodes) {
  namespace asio = boost::asio;
  namespace websocket = boost::beast::websocket;
  using asio::ip::tcp;
  asio::io_context io;
  tcp::acceptor acceptor(io, tcp::endpoint(asio::ip::address_v4::loopback(), 0));
  TaskQueueBoost queue("ws-close");
  for (bool binary : {false, true}) {
    std::promise<void> connected;
    std::promise<int> closed;
    BoostBeastSignalingClient client(&queue);
    client.SetTlsOptions(false);
    client.set_on_connected([&]() { connected.set_value(); });
    client.set_on_closed([&](int code, const std::string&) { closed.set_value(code); });
    client.Connect("ws://127.0.0.1:" + std::to_string(acceptor.local_endpoint().port()) + "/");
    websocket::stream<tcp::socket> server(acceptor.accept());
    server.accept();
    ASSERT_EQ(connected.get_future().wait_for(std::chrono::seconds(2)), std::future_status::ready);
    if (binary) {
      server.binary(true);
      server.write(asio::buffer("x", 1));
      auto code = closed.get_future();
      ASSERT_EQ(code.wait_for(std::chrono::seconds(2)), std::future_status::ready);
      EXPECT_EQ(code.get(), 1003);
    } else {
      client.Close();
    }
    boost::beast::flat_buffer buffer;
    boost::system::error_code ec;
    server.read(buffer, ec);
    EXPECT_EQ(ec, websocket::error::closed);
    EXPECT_EQ(server.reason().code, binary ? 1003 : 1000);
  }
}

TEST(SdpWireTest, TransportFollowsBundleTagInsteadOfMediaOrder) {
  const std::string sdp =
      "v=0\r\na=group:BUNDLE chat v\r\na=setup:actpass\r\n"
      "m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:v\r\na=rtpmap:96 H264/90000\r\n"
      "a=ice-ufrag:video\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\n"
      "a=tls-id:abcdefghijklmnopqrstuvwx\r\na=rtcp-mux\r\n"
      "a=candidate:1 1 udp 2122260223 192.0.2.1 50123 typ host\r\n"
      "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=mid:chat\r\n"
      "a=ice-ufrag:chat\r\na=ice-pwd:0123456789012345678901\r\n"
      "a=tls-id:0123456789012345678901\r\na=sctp-port:5000\r\na=rtcp-mux\r\n"
      "a=candidate:2 1 udp 2122260223 192.0.2.2 50124 typ host\r\n";
  for (bool data : {true, false}) {
    auto parsed = PureVideoSdpDescription::Parse(sdp, VideoCodec::kH264, data);
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->ice_params.ufrag, data ? "chat" : "video");
    EXPECT_EQ(parsed->tls_id, data ? "0123456789012345678901" : "abcdefghijklmnopqrstuvwx");
    ASSERT_EQ(parsed->candidates.size(), 1u);
    EXPECT_EQ(parsed->candidates[0].address.port(), data ? 50124 : 50123);
    EXPECT_EQ(parsed->raw_candidate_lines.size(), 1u);
  }
}

TEST(SdpWireTest, TrickleTargetsActiveDataSectionAfterRejectedAudio) {
  SdkRegressionObserver observer;
  RtcVideoEngineImpl engine({}, &observer);
  const std::string offer =
      "v=0\r\no=- 42 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE chat\r\n"
      "m=audio 0 UDP/TLS/RTP/SAVPF 0\r\na=mid:a\r\n"
      "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=mid:chat\r\n"
      "a=ice-ufrag:samp\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\na=setup:actpass\r\n"
      "a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:"
      "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\n"
      "a=rtcp-mux\r\na=sctp-port:5000\r\n";
  std::string answer;
  ASSERT_EQ(engine.SetRemoteDescription("offer", offer, &answer), RTC_OK);
  EXPECT_NE(answer.find("a=group:BUNDLE chat\r\n"), std::string::npos);
  EXPECT_NE(answer.find("a=rtcp-mux\r\n"), std::string::npos);
  engine.task_queues()->signaling()->Invoke([]() {});
  engine.task_queues()->callback()->Invoke([]() {});
  ASSERT_FALSE(observer.candidates.empty());
  for (const auto& [mid, index] : observer.candidates) {
    EXPECT_EQ(mid, "chat");
    EXPECT_EQ(index, 1);
  }
}

TEST(SdpWireTest, BandwidthScopeUnitsAndTiasPreference) {
  auto limit = [](std::string session, std::string media) {
    const auto parsed = PureVideoSdpDescription::Parse(
        session + "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" + media +
        "a=rtpmap:96 H264/90000\r\n");
    EXPECT_TRUE(parsed && !parsed->video_m_sections.empty());
    return parsed && !parsed->video_m_sections.empty()
               ? parsed->video_m_sections.front().max_send_rate.bps()
               : int64_t{-1};
  };
  EXPECT_EQ(limit("b=AS:10\r\n", "b=AS:500\r\nb=CT:10\r\n"), 459000);
  EXPECT_EQ(limit("", "b=TIAS:800000\r\nb=AS:500\r\n"), 800000);
  EXPECT_EQ(limit("b=CT:250\r\n", "b=TIAS:800000\r\n"), 250000);
  EXPECT_EQ(limit("", "b=AS:12\r\n"), 0);
  EXPECT_FALSE(PureVideoSdpDescription::Parse(
      "m=video 9 UDP/TLS/RTP/SAVPF 96\r\nb=TIAS:-1\r\na=rtpmap:96 H264/90000\r\n"));
}

TEST(SdpWireTest, IndependentMediaAndSessionLimits) {
  AudioConfig cfg;
  cfg.direction = RTC_AUDIO_SEND_RECV;
  auto offer = [&](std::string session, std::string audio) {
    return PureVideoSdpDescription::Parse(
        session + "m=audio 9 UDP/TLS/RTP/SAVPF 0 115\r\n" + audio +
        "a=rtpmap:0 PCMU/8000\r\na=rtpmap:115 rtx/8000\r\na=rtcp-fb:0 nack\r\n"
        "a=rtcp-fb:* trr-int 2000\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
        "b=TIAS:0\r\na=rtpmap:96 H264/90000\r\n", VideoCodec::kH264, true, &cfg);
  };
  const std::string fmtp = "a=fmtp:115 apt=0\r\n";
  EXPECT_FALSE(offer("", "a=fmtp:115 apt=110\r\n"));
  auto a = offer("", "b=AS:32\r\nb=RS:256\r\nb=RR:512\r\n" + fmtp);
  ASSERT_TRUE(a && a->audio_m_section && a->video_m_sections.size() == 1);
  EXPECT_EQ(a->audio_m_section->rtx, 115);
  EXPECT_EQ(a->audio_m_section->max_send_rate.bps(), 14400);
  EXPECT_EQ(a->audio_m_section->rtcp.sender_bps, 256u);
  EXPECT_EQ(a->audio_m_section->rtcp.receiver_bps, 512u);
  EXPECT_EQ(a->audio_m_section->rtcp.trr_int_ms, 2000u);
  EXPECT_TRUE(a->video_m_sections[0].max_send_rate.IsZero());
  auto b = offer("b=CT:12\r\n", "b=AS:32\r\nb=TIAS:80000\r\n" + fmtp);
  ASSERT_TRUE(b && b->audio_m_section);
  EXPECT_EQ(b->audio_m_section->max_send_rate.bps(), 12000);
  auto c = offer("", "b=AS:32\r\nb=TIAS:6000\r\n" + fmtp);
  ASSERT_TRUE(c && c->audio_m_section);
  EXPECT_EQ(c->audio_m_section->max_send_rate.bps(), 6000);
}

TEST(SdpWireTest, SenderRespectsRenegotiatedLimitAcrossControllerSwitches) {
  SdkRegressionObserver observer;
  EngineConfig cfg;
  cfg.min_bitrate_bps = 120000;
  RtcVideoEngineImpl sender(cfg, &observer);
  auto receiver = RtcVideoEngine::Create({}, nullptr);
  std::string offer, answer;
  auto negotiate = [&](uint32_t limit, rtc_p2p_cc_algo_e algo) {
    ASSERT_EQ(receiver->CreateLocalOffer(&offer), RTC_OK);
    const auto video = offer.find("m=video ");
    ASSERT_NE(video, std::string::npos);
    offer.insert(offer.find("\r\n", video) + 2,
                 "b=TIAS:" + std::to_string(limit) + "\r\n");
    ASSERT_EQ(sender.SetRemoteDescription("offer", offer, &answer), RTC_OK);
    ASSERT_EQ(receiver->SetRemoteDescription("answer", answer, nullptr), RTC_OK);
    ASSERT_EQ(sender.SetP2pCongestionControl(algo), RTC_OK);
    sender.task_queues()->worker()->Invoke([]() {});
    sender.task_queues()->callback()->Invoke([&]() {
      ASSERT_FALSE(observer.rates.empty());
      EXPECT_EQ(observer.rates.back(), limit);
    });
  };
  negotiate(60000, RTC_P2P_CC_SCREAM);
  negotiate(50000, RTC_P2P_CC_GOOG_CC);
  negotiate(0, RTC_P2P_CC_SCREAM);
}

TEST(SdpWireTest, MatchesPendingOfferAndKeepsBundleTransportOnOneSection) {
  auto a = RtcVideoEngine::Create({}, nullptr);
  auto b = RtcVideoEngine::Create({}, nullptr);
  std::string offer, answer;
  ASSERT_EQ(a->CreateLocalOffer(&offer), RTC_OK);
  ASSERT_EQ(b->SetRemoteDescription("offer", offer, &answer), RTC_OK);
  const auto offered = PureVideoSdpDescription::Parse(offer);
  const auto accepted = PureVideoSdpDescription::Parse(answer);
  ASSERT_TRUE(offered && accepted);
  ASSERT_EQ(offered->media_lines.size(), 2u);
  EXPECT_TRUE(offered->media_lines[0].rtcp_mux_only);
  EXPECT_TRUE(offered->media_lines[1].zero_port);
  EXPECT_TRUE(offered->media_lines[1].bundle_only);
  EXPECT_FALSE(offered->tls_id.empty());
  EXPECT_FALSE(accepted->tls_id.empty());
  EXPECT_NE(offered->tls_id, accepted->tls_id);
  EXPECT_EQ(answer.find("a=rtcp:"), std::string::npos);
  EXPECT_EQ(answer.find("a=bundle-only"), std::string::npos);
  for (const auto* text : {&offer, &answer}) {
    const auto video = text->find("m=video");
    const auto data = text->find("m=application");
    EXPECT_LT(text->find("a=ice-ufrag:"), video);
    EXPECT_LT(text->find("a=setup:"), video);
    EXPECT_LT(text->find("a=fingerprint:"), video);
    EXPECT_GT(text->find("a=tls-id:"), video);
    EXPECT_LT(text->find("a=tls-id:"), data);
    EXPECT_EQ(text->find("a=candidate:", data), std::string::npos);
    EXPECT_EQ(text->find("a=ice-ufrag:"), text->rfind("a=ice-ufrag:"));
    EXPECT_EQ(text->find("a=tls-id:"), text->rfind("a=tls-id:"));
    EXPECT_EQ(text->find("cname:local_peer"), std::string::npos);
  }
  const auto app = answer.find("m=application ");
  ASSERT_NE(app, std::string::npos);
  auto shortened = answer.substr(0, app);
  shortened.replace(shortened.find("BUNDLE 0 1"), 10, "BUNDLE 0");
  EXPECT_EQ(a->SetRemoteDescription("answer", shortened, nullptr), RTC_ERR_PROTOCOL);
  auto wrong = answer;
  wrong.replace(app, 13, "m=audio");
  EXPECT_EQ(a->SetRemoteDescription("answer", wrong, nullptr), RTC_ERR_PROTOCOL);
  // 非法应答不能消费待匹配的 Offer。端口为零的拒绝段仍需原位保留。
  const auto rejected = shortened +
                        "m=application 0 UDP/DTLS/SCTP webrtc-datachannel\r\n"
                        "c=IN IP4 0.0.0.0\r\na=mid:1\r\n";
  EXPECT_EQ(a->SetRemoteDescription("answer", rejected, nullptr), RTC_OK);
  EXPECT_EQ(a->SetRemoteDescription("answer", answer, nullptr), RTC_ERR_PROTOCOL);
}

TEST(SdpWireTest, AnswerUsesOnlyOfferedFeedbackDirectionsAndTransport) {
  auto engine = RtcVideoEngine::Create({}, nullptr);
  const std::string offer =
      "v=0\r\no=- 5 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=sendonly\r\n"
      "m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\na=mid:v\r\na=ice-ufrag:samp\r\n"
      "a=ice-pwd:abcdefghijklmnopqrstuvwx\r\na=setup:actpass\r\n"
      "a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:"
      "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\n"
      "a=rtpmap:96 H264/90000\r\na=rtcp-fb:* nack\r\na=rtcp-fb:97 nack pli\r\n"
      "a=extmap:3/sendonly http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\r\n";
  std::string answer;
  EXPECT_EQ(engine->SetRemoteDescription("offer", offer, &answer), RTC_ERR_PROTOCOL);
  ASSERT_EQ(engine->SetRemoteDescription("offer", offer + "a=rtcp-mux\r\n", &answer), RTC_OK);
  EXPECT_EQ(answer.find("a=group:BUNDLE"), std::string::npos);
  EXPECT_EQ(answer.find("a=tls-id:"), std::string::npos);
  EXPECT_EQ(answer.find("a=ice-options:"), std::string::npos);
  EXPECT_NE(answer.find("a=recvonly\r\n"), std::string::npos);
  EXPECT_NE(answer.find("a=rtcp-fb:96 nack\r\n"), std::string::npos);
  EXPECT_EQ(answer.find("a=rtcp-fb:"), answer.rfind("a=rtcp-fb:"));
  EXPECT_NE(answer.find("a=extmap:3/recvonly "), std::string::npos);
  auto parsed = PureVideoSdpDescription::Parse(answer);
  ASSERT_TRUE(parsed && !parsed->video_m_sections.empty());
  EXPECT_EQ(parsed->video_m_sections[0].ExtensionsFor(true).absolute_send_time_id, 0);
  EXPECT_EQ(parsed->video_m_sections[0].ExtensionsFor(false).absolute_send_time_id, 3);
  auto version = answer.substr(0, answer.find(" IN IP4"));
  ASSERT_EQ(engine->SetRemoteDescription("offer", offer + "a=rtcp-mux\r\na=sendrecv\r\n", &answer),
            RTC_OK);
  EXPECT_NE(answer.find("a=sendrecv\r\n"), std::string::npos);
  EXPECT_NE(answer.substr(0, answer.find(" IN IP4")), version);

  // 再次发起协商时，对端不能凭空引入先前没有提出的分组。
  std::string reoffer;
  ASSERT_EQ(engine->CreateLocalOffer(&reoffer), RTC_OK);
  EXPECT_EQ(reoffer.find("a=group:BUNDLE"), std::string::npos);
  auto peer = RtcVideoEngine::Create({}, nullptr);
  ASSERT_EQ(peer->SetRemoteDescription("offer", reoffer, &answer), RTC_OK);
  auto unsolicited = answer;
  unsolicited.insert(unsolicited.find("m=video"), "a=group:BUNDLE v\r\n");
  EXPECT_EQ(engine->SetRemoteDescription("answer", unsolicited, nullptr), RTC_ERR_PROTOCOL);
  EXPECT_EQ(engine->SetRemoteDescription("answer", answer, nullptr), RTC_OK);
}

struct SctpTestPair {
  struct Endpoint final : SctpDataChannelObserver {
    std::vector<std::vector<uint8_t>> packets;
    bool SendSctpPacketOverDtls(ArrayView<const uint8_t> bytes) override {
      packets.emplace_back(bytes.begin(), bytes.end());
      return true;
    }
    void OnSctpDataChannelState(int, const std::string&, rtc_data_channel_state_e) override {}
    void OnSctpDataChannelMessage(int, bool, std::vector<uint8_t>) override {}
  } client, server;
  SimulatedClock clock;
  SctpDataChannelManager a{&clock, &client}, b{&clock, &server};
  void Connect(int max_retransmits = -1) {
    DataChannelConfig cfg;
    cfg.max_retransmits = max_retransmits;
    cfg.negotiated = true;
    cfg.id = 0;
    ASSERT_EQ(a.CreateDataChannel(cfg), 0);
    ASSERT_EQ(b.CreateDataChannel(cfg), 0);
    b.ConfigureAndStart(DtlsRole::kServer, 5000, 5000);
    a.ConfigureAndStart(DtlsRole::kClient, 5000, 5000);
    for (int i = 0; i < 2; ++i) {
      b.OnInboundSctpPacket(client.packets.back(), clock.CurrentTime());
      a.OnInboundSctpPacket(server.packets.back(), clock.CurrentTime());
    }
    ASSERT_TRUE(a.IsAssociationEstablished());
    client.packets.clear();
  }
};

TEST(SctpWireTest, AbandonmentAndRetransmitBothReduceWindow) {
  for (int retries : {0, 1}) {
    SCOPED_TRACE(retries);
    SctpTestPair pair;
    ASSERT_NO_FATAL_FAILURE(pair.Connect(retries));
    auto& [client, server, clock, a, b] = pair;
    const std::vector<uint8_t> message(1000);
    // 每轮填满发送窗口再逐包确认，让慢启动窗口增长到约 10 KB。
    for (int round = 0; round < 6; ++round) {
      for (int i = 0; i < 5 + round; ++i)
        ASSERT_EQ(a.SendData(0, message, true), RTC_OK);
      auto sent = std::move(client.packets);
      ASSERT_EQ(sent.size(), size_t(5 + round));
      for (const auto& data : sent) {
        b.OnInboundSctpPacket(data, clock.CurrentTime());
        a.OnInboundSctpPacket(server.packets.back(), clock.CurrentTime());
      }
      ASSERT_TRUE(client.packets.empty());
    }
    for (int i = 0; i < 4; ++i)
      ASSERT_EQ(a.SendData(0, message, true), RTC_OK);
    auto sent = std::move(client.packets);
    ASSERT_EQ(sent.size(), 4u);
    for (int i = 1; i < 4; ++i) {
      clock.AdvanceTime(TimeDelta::Millis(5));
      b.OnInboundSctpPacket(sent[i], clock.CurrentTime());
      a.OnInboundSctpPacket(server.packets.back(), clock.CurrentTime());
    }
    ASSERT_EQ(client.packets.size(), 1u);
    EXPECT_EQ(client.packets.front()[12], retries ? 0 : 192);
    // 第三次缺失报告后，重传的 DATA 占用一个窗口位置，FORWARD-TSN 不占。
    client.packets.clear();
    for (int i = 0; i < 11; ++i)
      ASSERT_EQ(a.SendData(0, message, true), RTC_OK);
    EXPECT_EQ(client.packets.size(), retries ? 5u : 6u);
  }
}

TEST(SctpWireTest, DuplicateGapReportsAndTimeoutUseOneRetransmission) {
  SctpTestPair pair;
  ASSERT_NO_FATAL_FAILURE(pair.Connect());
  auto& [client, server, clock, a, b] = pair;
  ASSERT_EQ(a.SendData(0, std::vector<uint8_t>(4000), true), RTC_OK);
  ASSERT_EQ(client.packets.size(), 4u);
  const auto data = client.packets;
  client.packets.clear();
  // 第二个分片先到，重复投递同一份选择性确认。
  b.OnInboundSctpPacket(data[1], clock.CurrentTime());
  ASSERT_EQ(server.packets.back()[12], 3);
  for (int i = 0; i < 3; ++i) {
    a.OnInboundSctpPacket(server.packets.back(), clock.CurrentTime());
  }
  EXPECT_TRUE(client.packets.empty());
  for (int i = 2; i < 4; ++i) {
    b.OnInboundSctpPacket(data[i], clock.CurrentTime());
    a.OnInboundSctpPacket(server.packets.back(), clock.CurrentTime());
  }
  ASSERT_EQ(client.packets.size(), 1u);
  EXPECT_EQ(client.packets.front(), data[0]);
  b.OnInboundSctpPacket(data[0], clock.CurrentTime());
  clock.AdvanceTime(TimeDelta::Millis(100));
  b.OnPeriodicTick(clock.CurrentTime());
  a.OnInboundSctpPacket(server.packets.back(), clock.CurrentTime());
  client.packets.clear();
  // 在窗口尚有余量时，首批仍受 RFC 9260 第 16 节建议的四包上限约束。
  ASSERT_EQ(a.SendData(0, std::vector<uint8_t>(8000), true), RTC_OK);
  ASSERT_EQ(client.packets.size(), 4u);
  const auto first = client.packets.front();
  client.packets.clear();
  clock.AdvanceTime(TimeDelta::Seconds(1));
  a.OnPeriodicTick(clock.CurrentTime());
  ASSERT_EQ(client.packets.size(), 1u);
  EXPECT_EQ(client.packets.front(), first);
}

TEST(SctpWireTest, ShutdownDrainsDataAndRetriesAckUntilComplete) {
  struct Endpoint final : SctpDataChannelObserver {
    std::vector<uint8_t> packet;
    int closed = 0;
    bool SendSctpPacketOverDtls(ArrayView<const uint8_t> bytes) override {
      packet.assign(bytes.begin(), bytes.end());
      return true;
    }
    void OnSctpDataChannelState(int, const std::string&, rtc_data_channel_state_e state) override {
      if (state == RTC_DATA_CHANNEL_CLOSED) {
        ++closed;
      }
    }
    void OnSctpDataChannelMessage(int, bool, std::vector<uint8_t>) override {}
  } client, server;
  SimulatedClock clock;
  SctpDataChannelManager a(&clock, &client), b(&clock, &server);
  DataChannelConfig cfg;
  cfg.negotiated = true;
  cfg.id = 0;
  ASSERT_EQ(a.CreateDataChannel(cfg), 0);
  ASSERT_EQ(b.CreateDataChannel(cfg), 0);
  b.ConfigureAndStart(DtlsRole::kServer, 5000, 5000);
  a.ConfigureAndStart(DtlsRole::kClient, 5000, 5000);
  for (int i = 0; i < 2; ++i) {
    b.OnInboundSctpPacket(client.packet, clock.CurrentTime());
    a.OnInboundSctpPacket(server.packet, clock.CurrentTime());
  }
  ASSERT_TRUE(a.IsAssociationEstablished());
  a.set_remote_max_message_size(16);
  DataChannelConfig dcep;
  dcep.label = "abcde";
  client.packet.clear();
  EXPECT_EQ(a.CreateDataChannel(dcep), RTC_ERR_INVALID_ARG);
  EXPECT_TRUE(client.packet.empty());
  const uint8_t payload[] = {1};
  ASSERT_EQ(a.SendData(0, payload, true), RTC_OK);
  ASSERT_GE(client.packet.size(), 20u);
  const uint32_t tsn = ReadBigEndian32(client.packet.data() + 16);
  auto deliver = [&](uint8_t type, uint32_t cumulative) {
    auto wire = server.packet;
    wire.resize(type == 14 ? 16 : 20);
    wire[12] = type;
    wire[13] = 0;
    WriteBigEndian16(wire.data() + 14, static_cast<uint16_t>(wire.size() - 12));
    if (type == 7) {
      WriteBigEndian32(wire.data() + 16, cumulative);
    }
    const auto crc = ComputeSctpPacketCrc32c(wire);
    for (int i = 0; i < 4; ++i) {
      wire[8 + i] = static_cast<uint8_t>(crc >> (8 * i));
    }
    a.OnInboundSctpPacket(wire, clock.CurrentTime());
  };
  client.packet.clear();
  deliver(7, tsn + 1);
  EXPECT_TRUE(a.IsAssociationEstablished());
  deliver(7, tsn - 1);
  EXPECT_TRUE(client.packet.empty());
  EXPECT_EQ(a.SendData(0, payload, true), RTC_ERR_NOT_CONNECTED);
  clock.AdvanceTime(TimeDelta::Seconds(1));
  a.OnPeriodicTick(clock.CurrentTime());
  ASSERT_GE(client.packet.size(), 20u);
  EXPECT_EQ(client.packet[12], 0);
  EXPECT_EQ(ReadBigEndian32(client.packet.data() + 16), tsn);
  deliver(7, tsn);
  ASSERT_EQ(client.packet.size(), 16u);
  EXPECT_EQ(client.packet[12], 8);
  EXPECT_EQ(a.SendData(0, payload, true), RTC_ERR_NOT_CONNECTED);
  client.packet.clear();
  clock.AdvanceTime(TimeDelta::Seconds(1));
  a.OnPeriodicTick(clock.CurrentTime());
  ASSERT_EQ(client.packet.size(), 16u);
  EXPECT_EQ(client.packet[12], 8);
  deliver(14, 0);
  EXPECT_EQ(client.closed, 1);
  client.packet.clear();
  clock.AdvanceTime(TimeDelta::Seconds(5));
  a.OnPeriodicTick(clock.CurrentTime());
  EXPECT_TRUE(client.packet.empty());
}

TEST(SdpWireTest, DataChannelDefaultsAndPortValidation) {
  const std::string media = "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n";
  EXPECT_FALSE(PureVideoSdpDescription::Parse(media));
  EXPECT_FALSE(PureVideoSdpDescription::Parse(media + "a=sctp-port:05000\r\n"));
  EXPECT_FALSE(PureVideoSdpDescription::Parse(media + "a=sctp-port:65536\r\n"));
  const std::string normal = media + "a=sctp-port:5000\r\n";
  const auto desc = PureVideoSdpDescription::Parse(normal);
  ASSERT_TRUE(desc && desc->data_m_section);
  EXPECT_EQ(desc->data_m_section->max_message_size, 65536u);
  const auto unlimited = PureVideoSdpDescription::Parse(
      normal + "a=max-message-size:0\r\n");
  ASSERT_TRUE(unlimited && unlimited->data_m_section);
  EXPECT_EQ(unlimited->data_m_section->max_message_size, 0u);
  EXPECT_FALSE(PureVideoSdpDescription::Parse(normal + "a=sctp-port:5001\r\n"));
  EXPECT_FALSE(PureVideoSdpDescription::Parse(normal + "a=max-message-size:-1\r\n"));
  const auto closed = PureVideoSdpDescription::Parse(media + "a=sctp-port:0\r\n");
  ASSERT_TRUE(closed && closed->data_m_section);
  EXPECT_EQ(closed->data_m_section->sctp_port, 0);
}

TEST(SdpWireTest, PayloadsMustBeOfferedAndRtxMustHaveAnExactMapping) {
  const std::string video = "m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\n";
  EXPECT_FALSE(PureVideoSdpDescription::Parse(video + "a=rtpmap:99 H264/90000\r\n"));
  EXPECT_FALSE(PureVideoSdpDescription::Parse(video + "a=rtpmap:96 H264/900001\r\n"));
  const std::string avc = video + "a=rtpmap:96 H264/90000\r\n";
  EXPECT_FALSE(PureVideoSdpDescription::Parse(avc + "a=fmtp:96 packetization-mode=2\r\n"));
  const auto single = PureVideoSdpDescription::Parse(avc + "a=fmtp:97 apt=96\r\n");
  ASSERT_TRUE(single);
  EXPECT_FALSE(single->video_m_sections.front().has_rtx);
  EXPECT_NE(single->Serialize().find("packetization-mode=0;"), std::string::npos);
  const std::string rtx = avc + "a=rtpmap:97 rtx/90000\r\n";
  const auto invalid = PureVideoSdpDescription::Parse(rtx + "a=fmtp:97 x-apt=96\r\n");
  ASSERT_TRUE(invalid);
  EXPECT_FALSE(invalid->video_m_sections.front().has_rtx);
  const auto valid = PureVideoSdpDescription::Parse(
      rtx + "a=fmtp:97 apt=96\r\na=fmtp:96 packetization-mode=1\r\n");
  ASSERT_TRUE(valid);
  EXPECT_TRUE(valid->video_m_sections.front().has_rtx);
  EXPECT_FALSE(valid->video_m_sections.front().h264_single_nalu);
}

TEST(SdpWireTest, SingleNaluModeNeverAggregatesOrFragments) {
  H264Packetizer packetizer(16);
  const uint8_t frame[] = {0, 0, 1, 0x67, 0x42, 0, 0, 1, 0x68, 0x12,
                           0, 0, 1, 0x65, 0x11};
  const auto packets = packetizer.PacketizeAnnexB(frame, nullptr, true);
  ASSERT_EQ(packets.size(), 3u);
  EXPECT_EQ(packets.front().bytes.front(), 0x67);
  EXPECT_TRUE(packets.back().is_last_in_frame);
  std::vector<uint8_t> oversized(20, 0x55);
  oversized[0] = 0x65;
  EXPECT_TRUE(packetizer.PacketizeAnnexB(oversized, nullptr, true).empty());
  EXPECT_FALSE(packetizer.PacketizeAnnexB(oversized).empty());
}

TEST(SdpWireTest, BadFingerprintIsRejectedBeforeNegotiation) {
  EngineConfig cfg;
  auto engine = RtcVideoEngine::Create(cfg, nullptr);
  ASSERT_TRUE(engine);
  const std::string sdp =
      "v=0\r\na=ice-ufrag:ufrag\r\na=ice-pwd:0123456789012345678901\r\n"
      "a=fingerprint:sha-256 01:02:03:04\r\na=setup:actpass\r\n"
      "m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=rtpmap:96 H264/90000\r\n";
  std::string answer;
  EXPECT_EQ(engine->SetRemoteDescription("offer", sdp, &answer), RTC_ERR_PROTOCOL);
  EXPECT_TRUE(answer.empty());
}

class Http3SessionProbe final : public QuicServerSessionHandle {
 public:
  uint64_t session_id() const override { return 1; }
  uint64_t OpenBidirectionalStream() override { return 1; }
  uint64_t OpenUnidirectionalStream(uint8_t, int64_t) override { return 3; }
  int WriteStream(uint64_t, ArrayView<const uint8_t> data, bool) override {
    reply.assign(data.begin(), data.end());
    return static_cast<int>(data.size());
  }
  void ResetStream(uint64_t, uint64_t code) override { reset = code; }
  void Close(uint64_t code) override { closed = code; }
  QuicCongestionSnapshot GetCongestionSnapshot() const override { return {}; }

  uint64_t reset = 0;
  uint64_t closed = 0;
  std::vector<uint8_t> reply;
};

std::vector<uint8_t> HeaderFrame(const std::vector<HttpHeaderField>& fields) {
  std::vector<uint8_t> wire;
  Http3Frame::Append(kH3FrameHeaders, QpackCodec::EncodeFieldSection(fields, false),
                     &wire);
  return wire;
}

TEST(Http3WireTest, RejectsMalformedFieldsWithoutDispatchingToTheApplication) {
  auto session = std::make_shared<Http3SessionProbe>();
  int calls = 0;
  auto conn = std::make_shared<Http3ServerConnection>(
      session, nullptr, std::vector<std::string>{}, [&](const Http3Request&) {
        ++calls;
        return Http3Response{};
      });
  const std::vector<HttpHeaderField> fields = {
      {":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":authority", "test"}};
  uint64_t id = 0;
  for (const auto& invalid : std::vector<HttpHeaderField>{
           {":path", "/second"}, {"host", "other"}, {"connection", "close"},
           {"te", "gzip"}, {"content-length", "1"}, {"content-length", "+0"},
           {"x-test", "a\r\nb"}, {"x-test", " space"}}) {
    auto req = fields;
    req.push_back(invalid);
    session->reset = 0;
    conn->OnQuicStreamData(id, HeaderFrame(req), true);
    EXPECT_EQ(session->reset, kH3MessageError) << invalid.name;
    EXPECT_EQ(session->closed, 0u);
    id += 4;
  }
  auto out_of_order = fields;
  out_of_order.insert(out_of_order.begin(), {"x-test", "value"});
  conn->OnQuicStreamData(id, HeaderFrame(out_of_order), true);
  conn->OnQuicStreamData(id + 4, HeaderFrame({{":method", "GET"}}), true);
  EXPECT_EQ(calls, 0);
  auto wire = HeaderFrame(fields);
  auto trailers = HeaderFrame({{"x-trailer", "ok"}});
  wire.insert(wire.end(), trailers.begin(), trailers.end());
  for (size_t i = 0; i < wire.size(); ++i) {
    conn->OnQuicStreamData(id + 8, MakeArrayView(wire.data() + i, 1),
                           i + 1 == wire.size());
  }
  EXPECT_EQ(calls, 1);
  EXPECT_FALSE(session->reply.empty());
}

TEST(Http3WireTest, RejectsTruncatedFramesNegativeBaseAndInvalidSequence) {
  for (const auto& [wire, error] :
       std::vector<std::pair<std::vector<uint8_t>, uint64_t>>{
           {{0x01, 0x02, 0x00}, kH3FrameError},
           {{0x01, 0x02, 0x00, 0x80}, kQpackDecompressionFailed},
           {{0x00, 0x00}, kH3FrameUnexpected},
           {{0x04, 0x00}, kH3FrameUnexpected}}) {
    auto session = std::make_shared<Http3SessionProbe>();
    Http3ServerConnection conn(session, nullptr, {}, {});
    conn.OnQuicStreamData(0, wire, true);
    EXPECT_EQ(session->closed, error);
  }
  // 字面量首部 X 的大写信息必须保留至 HTTP 层校验。
  std::vector<HttpHeaderField> decoded;
  const std::vector<uint8_t> literal = {0, 0, 0x21, 'X', 1, 'v'};
  ASSERT_TRUE(QpackCodec::DecodeFieldSection(literal, &decoded));
  ASSERT_EQ(decoded.size(), 1u);
  EXPECT_EQ(decoded.front().name, "X");
}

TEST(Http3WireTest, CriticalStreamsAndGoawayOrder) {
  for (uint8_t type : {2, 3}) {
    const std::vector<uint8_t> wire{type};
    for (int op = 0; op < 3; ++op) {
      auto session = std::make_shared<Http3SessionProbe>();
      Http3ServerConnection conn(session, nullptr, {}, {});
      conn.OnQuicStreamData(2, wire, false);
      EXPECT_EQ(session->closed, 0u);
      if (op == 0) {
        conn.OnQuicStreamData(6, wire, false);
      } else if (op == 1) {
        conn.OnQuicStreamData(2, {}, true);
      } else {
        conn.OnQuicStreamReset(2, 0);
      }
      EXPECT_EQ(session->closed, op == 0 ? kH3StreamCreationError : kH3ClosedCriticalStream);
    }
  }
  auto session = std::make_shared<Http3SessionProbe>();
  Http3ServerConnection conn(session, nullptr, {}, {});
  const uint8_t valid[] = {0, 4, 0, 7, 1, 2, 7, 1, 2, 7, 1, 1};
  conn.OnQuicStreamData(2, valid, false);
  EXPECT_EQ(session->closed, 0u);
  const uint8_t increasing[] = {7, 1, 2};
  conn.OnQuicStreamData(2, increasing, false);
  EXPECT_EQ(session->closed, kH3IdError);
}

TEST(Http3WireTest, EarlyConnectWaitsForDatagramNegotiation) {
  for (bool enabled : {false, true}) {
    auto session = std::make_shared<Http3SessionProbe>();
    auto conn = std::make_shared<Http3ServerConnection>(session, nullptr,
                                                        std::vector<std::string>{}, nullptr);
    conn->Start();
    session->reply.clear();
    const auto request = HeaderFrame({{":method", "CONNECT"},
                                      {":scheme", "https"},
                                      {":authority", "relay.test"},
                                      {":path", "/moq"},
                                      {":protocol", "webtransport"}});
    conn->OnQuicStreamData(0, request, false);
    EXPECT_TRUE(session->reply.empty());
    Http3Settings settings;
    settings.h3_datagram = enabled;
    auto ctrl = settings.EncodeFrame();
    ctrl.insert(ctrl.begin(), kH3StreamTypeControl);
    conn->OnQuicStreamData(2, ctrl, false);
    EXPECT_EQ(session->reply.empty(), !enabled);
    EXPECT_EQ(session->reset, enabled ? 0u : kH3MessageError);
  }
}

TEST(Http3WireTest, WebTransportRequiresApprovedBrowserOrigin) {
  auto session = std::make_shared<Http3SessionProbe>();
  auto conn = std::make_shared<Http3ServerConnection>(
      session, nullptr, std::vector<std::string>{}, nullptr, 0, nullptr,
      [](std::string_view origin) { return origin == "https://player.test"; });
  conn->Start();
  auto ctrl = Http3Settings{}.EncodeFrame();
  ctrl.insert(ctrl.begin(), kH3StreamTypeControl);
  conn->OnQuicStreamData(2, ctrl, false);
  for (bool allowed : {false, true}) {
    const auto request = HeaderFrame(
        {{":method", "CONNECT"}, {":scheme", "https"}, {":authority", "relay.test"},
         {":path", "/moq"}, {":protocol", "webtransport"},
         {"origin", allowed ? "https://player.test" : "https://other.test"}});
    conn->OnQuicStreamData(allowed ? 4 : 0, request, false);
    size_t consumed = 0;
    auto response = Http3Frame::Decode(session->reply, &consumed);
    ASSERT_TRUE(response);
    std::vector<HttpHeaderField> fields;
    ASSERT_TRUE(QpackCodec::DecodeFieldSection(response->payload, &fields));
    ASSERT_FALSE(fields.empty());
    EXPECT_EQ(fields[0].value, allowed ? "200" : "403");
  }
}

TEST(Http3WireTest, OnlyCompleteFinalResponsesSucceed) {
  TaskQueueBoost queue("h3-response");
  auto endpoints = InMemoryMoqQuicPair::CreateConnectedPair(&queue);
  auto client = std::make_shared<WebTransportClientEngine>(endpoints.first);
  ASSERT_EQ(client->Connect("test", 443, "h3"), RTC_OK);
  queue.Invoke([]() {});
  int status = 0;
  auto request = [&]() {
    ASSERT_EQ(client->SendHttp3Request({}, [&](const Http3Response& resp) {
                status = resp.status;
              }), RTC_OK);
  };
  request();
  client->OnStreamData(0, HeaderFrame({{":status", "200abc"}}), true);
  request();
  client->OnStreamData(4, HeaderFrame({{":status", "200"}, {"content-length", "2"}}), true);
  request();
  client->OnStreamData(8, HeaderFrame({{"x-a", "no-status"}}), true);
  EXPECT_EQ(status, 0);
  request();
  client->OnStreamData(12, HeaderFrame({{":status", "103"}}), false);
  EXPECT_EQ(status, 0);
  client->OnStreamData(12, HeaderFrame({{":status", "204"}}), true);
  EXPECT_EQ(status, 204);
  request();
  const std::vector<uint8_t> truncated = {1, 4, 0};
  client->OnStreamData(16, truncated, true);
  EXPECT_EQ(status, 204);
}

TEST(MoqWireTest, ClientRejectsServerPathAndAuthorityBeforeSetupCompletes) {
  struct ClientTransport final : IMoqQuicEngine {
    void SetObserver(IMoqQuicEngineObserver* o) override { observer = o; }
    int Connect(const std::string&, uint16_t, const std::string&) override {
      observer->OnQuicConnected();
      return RTC_OK;
    }
    uint64_t OpenBidirectionalStream() override { return 0; }
    uint64_t OpenUnidirectionalStream(uint8_t, int64_t) override { return 2; }
    int WriteStream(uint64_t, ArrayView<const uint8_t> data, bool) override {
      return static_cast<int>(data.size());
    }
    void ResetStream(uint64_t, uint64_t) override {}
    void Close(uint64_t code) override { closed = code; }
    QuicCongestionSnapshot GetCongestionSnapshot() const override { return {}; }
    IMoqQuicEngineObserver* observer = nullptr;
    uint64_t closed = 0;
  };
  EngineConfig config;
  config.transport_mode = RTC_TRANSPORT_MODE_MOQ;
  config.signaling_or_moq_url = "moqt://localhost:443/moq";
  SdkTaskQueues queues;
  for (auto type : {kMoqtSetupOptionPath, kMoqtSetupOptionAuthority}) {
    auto transport = std::make_shared<ClientTransport>();
    MoqRelayBackend client(Clock::GetRealTimeClock(), &queues, config, nullptr, transport);
    client.StartSession("room", "peer");
    queues.worker()->Invoke([]() {});
    MoqControlMessage setup;
    setup.type = MoqControlMessageType::kSetup;
    setup.setup_options.push_back(
        MoqtKeyValuePair::MakeString(type, type == kMoqtSetupOptionPath ? "/moq" : "localhost"));
    client.OnStreamOpened(3, true);
    client.OnStreamData(3, setup.Encode(), false);
    queues.worker()->Invoke([]() {});
    EXPECT_EQ(transport->closed,
              type == kMoqtSetupOptionPath ? kMoqtErrInvalidPath : kMoqtErrInvalidAuthority);
  }
}

TEST(MoqWireTest, FullTrackNameIncludesAllNamespaceFields) {
  MoqControlMessage msg;
  msg.type = MoqControlMessageType::kPublishBlocked;
  msg.track_namespace.fields = {"a", std::string(4094, 'b')};
  msg.track_name = "x";
  auto valid = msg.Encode();
  size_t consumed = 0;
  ASSERT_TRUE(MoqControlMessage::Decode(valid, &consumed));
  EXPECT_EQ(consumed, valid.size());
  msg.track_name = "xy";
  EXPECT_TRUE(msg.Encode().empty());
  size_t off = 0;
  uint64_t type = 0;
  ASSERT_TRUE(MoqtVarInt::Read(valid, &off, &type));
  valid[valid.size() - 2] = 2;
  valid.push_back('y');
  WriteBigEndian16(valid.data() + off, static_cast<uint16_t>(valid.size() - off - 2));
  bool violation = false;
  EXPECT_FALSE(MoqControlMessage::Decode(valid, &consumed, &violation));
  EXPECT_TRUE(violation);
}

TEST(MoqWireTest, TextAndBinaryMessagesHaveDifferentValidation) {
  MoqDataObject obj;
  obj.sender_peer_id = "peer";
  obj.label = "chat";
  obj.payload = {0xff, 0xff};
  size_t used = 0;
  EXPECT_TRUE(MoqDataPackager::UnpackObject(MoqDataPackager::PackObject(obj), &used));
  obj.is_binary = false;
  EXPECT_FALSE(MoqDataPackager::UnpackObject(MoqDataPackager::PackObject(obj), &used));
  obj.is_binary = true;
  obj.is_close = true;
  EXPECT_FALSE(MoqDataPackager::UnpackObject(MoqDataPackager::PackObject(obj), &used));
}

TEST(MoqWireTest, PendingDataBudgetAndNegotiatedIdsAreReusable) {
  for (auto mode : {RTC_TRANSPORT_MODE_MOQ, RTC_TRANSPORT_MODE_MOQ_WEBTRANSPORT}) {
    EngineConfig cfg;
    cfg.transport_mode = mode;
    cfg.enable_datachannel = true;
    auto engine = RtcVideoEngine::Create(cfg, nullptr);
    ASSERT_TRUE(engine);
    DataChannelConfig dc;
    dc.negotiated = true;
    dc.id = 7;
    dc.label = "chat";
    ASSERT_EQ(engine->CreateDataChannel(dc), 7);
    dc.label = "events";
    EXPECT_EQ(engine->CreateDataChannel(dc), RTC_ERR_INVALID_ARG);
    dc.id = 8;
    dc.protocol.assign(1025, 'p');
    EXPECT_EQ(engine->CreateDataChannel(dc), RTC_ERR_INVALID_ARG);
    EXPECT_EQ(engine->SendTextData(7, "\xff"), RTC_ERR_INVALID_ARG);
    const std::vector<uint8_t> payload(32768, 0xff);
    for (size_t i = 0; i < 256; ++i) {
      ASSERT_EQ(engine->SendData(7, payload.data(), payload.size()), RTC_OK);
    }
    EXPECT_EQ(engine->SendTextData(7, "full"), RTC_ERR_NO_MEMORY);
    ASSERT_EQ(engine->CloseDataChannel(7), RTC_OK);
    EXPECT_EQ(engine->SendTextData(7, "closed"), RTC_ERR_INVALID_ARG);
    dc.id = 7;
    dc.protocol.clear();
    ASSERT_EQ(engine->CreateDataChannel(dc), 7);
    EXPECT_EQ(engine->SendTextData(7, "reopened"), RTC_OK);
  }
}

TEST(ScreamControllerTest, LocalBacklogCanDrainWithinTheNetworkWindow) {
  ScreamConfig cfg;
  cfg.start_bitrate = DataRate::KilobitsPerSec(1500);
  ScreamNetworkController cc(cfg);
  const auto t = Timestamp::Millis(1000);
  cc.OnNetworkAvailability(t, true);
  cc.UpdateRtpQueueStatus(DataSize::Bytes(16000), TimeDelta::Millis(180));
  const auto update = cc.OnProcessInterval(t + TimeDelta::Millis(50));
  ASSERT_TRUE(update.target_rate);
  ASSERT_TRUE(update.pacer_config);
  EXPECT_LT(update.target_rate->target_rate, cfg.start_bitrate);
  EXPECT_GT(update.pacer_config->data_rate(), update.target_rate->target_rate * 1.5);
}

TEST(SdpWireTest, RejectingVideoKeepsTheOfferedDataChannel) {
  const std::string sdp =
      "v=0\r\na=group:BUNDLE 0 1\r\n"
      "m=video 9 UDP/TLS/RTP/SAVPF 120\r\na=mid:0\r\n"
      "a=rtpmap:120 VP8/90000\r\na=ice-ufrag:video\r\n"
      "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=mid:1\r\n"
      "a=ice-ufrag:chat\r\na=sctp-port:5000\r\n";
  const auto parsed = PureVideoSdpDescription::Parse(sdp, VideoCodec::kH264);
  ASSERT_TRUE(parsed);
  ASSERT_TRUE(parsed->data_m_section);
  EXPECT_EQ(parsed->ice_params.ufrag, "chat");
  EXPECT_TRUE(parsed->video_m_sections.empty());
  const auto answer = parsed->Serialize();
  EXPECT_NE(answer.find("a=group:BUNDLE 1\r\n"), std::string::npos);
  EXPECT_NE(answer.find("m=video 0 "), std::string::npos);
  EXPECT_NE(answer.find("m=application 9 "), std::string::npos);
}

}
}
