#include <gtest/gtest.h>
#include <opus.h>

#include <atomic>
#include <chrono>
#include <cmath>
#include <mutex>
#include <thread>

#include "modules/audio_coding/audio_pipeline.h"
#include "modules/audio_coding/neteq.h"
#include "modules/rtp_rtcp/byte_io.h"
#include "modules/rtp_rtcp/rtcp_packets.h"
#include "pc/dtls_srtp_transport.h"
#include "rtc_video_engine.hpp"
#ifdef RTC_AUDIO_TEST_RELAY
#include "server/embedded_moq_relay.h"
#endif

namespace rtc {
namespace {
using namespace std::chrono_literals;
rtc_audio_frame_t Signal(int tick, int rate = 48000, int channels = 1) {
  rtc_audio_frame_t frame;
  frame.sample_rate_hz = rate;
  frame.channels = channels;
  for (int i = 0; i < rate / 100; ++i)
    for (int j = 0; j < channels; ++j)
      frame.samples.push_back(static_cast<int16_t>(
          10000 * std::sin(6.283185307179586 * 223 * (tick * .01 + double(i) / rate))));
  return frame;
}
bool Audible(const rtc_audio_frame_t& frame) {
  return frame.samples.size() == size_t(frame.channels * frame.sample_rate_hz / 100) &&
         AudioLevel(frame.samples) < 42;
}

TEST(Audio, CodecRoundTrip) {
  for (auto codec : {RTC_AUDIO_OPUS, RTC_AUDIO_PCMA, RTC_AUDIO_PCMU, RTC_AUDIO_G722, RTC_AUDIO_L16,
                     RTC_AUDIO_MULTIOPUS}) {
    auto f = DefaultAudioFormat(codec, 2);
    AudioCodec c(f);
    auto samples = Signal(0, f.rate, f.channels);
    AudioPacket p;
    p.format = f;
    ASSERT_TRUE(c.Encode(samples.samples, 96000, 0, false, false, &p.data)) << codec;
    ASSERT_EQ(AudioDuration(p), f.rate / 100) << codec;
    std::vector<int16_t> out;
    ASSERT_TRUE(c.Decode(p.data, AudioDuration(p), false, &out)) << codec;
    EXPECT_LT(AudioLevel(out), 35) << codec;
    if (codec == RTC_AUDIO_L16) {
      EXPECT_EQ(samples.samples, out);
    }
    EXPECT_EQ(f.clock(), codec == RTC_AUDIO_G722 ? 8000 : f.rate);
  }
}

AudioPacket LinearPacket(int index, uint32_t base = 0) {
  AudioPacket p;
  p.format = {RTC_AUDIO_L16, 16000, 1};
  p.timestamp = base + index * 160;
  p.sequence = 65530 + index;
  p.arrival = Timestamp::Millis(10 * index);
  AudioCodec c(p.format);
  c.Encode(Signal(index, 16000).samples, 0, 0, false, false, &p.data);
  return p;
}

TEST(Audio, WrapReorderLossMergeAndCapacity) {
  AudioConfig cfg;
  cfg.codec = RTC_AUDIO_L16;
  cfg.max_packets = 5;
  NetEq eq(cfg);
  constexpr uint32_t base = UINT32_MAX - 200;
  for (int i : {0, 2, 1, 4})
    EXPECT_TRUE(eq.InsertPacket(LinearPacket(i, base)));
  EXPECT_FALSE(eq.InsertPacket(LinearPacket(1, base)));
  for (int i = 0; i < 5; ++i) {
    auto frame = eq.GetAudio(Timestamp::Millis(40 + i * 10), RTC_AUDIO_NORMAL);
    EXPECT_EQ(frame.samples.size(), 160u);
    EXPECT_EQ(frame.operation, i == 3   ? RTC_AUDIO_EXPAND
                               : i == 4 ? RTC_AUDIO_MERGE
                                        : RTC_AUDIO_NORMAL);
  }
  EXPECT_GE(eq.Statistics().concealed_samples, 160u);
  EXPECT_LT(eq.Statistics().concealed_samples, 400u);
  EXPECT_EQ(eq.Statistics().duplicates, 1u);
  EXPECT_FALSE(eq.InsertPacket(LinearPacket(3, base)));
  for (int i = 5; i < 11; ++i)
    EXPECT_TRUE(eq.InsertPacket(LinearPacket(i, base)));
  EXPECT_EQ(eq.Statistics().packet_buffer_flushes, 1u);
  eq.FlushBuffers();
  EXPECT_FALSE(eq.GetPlayoutTimestamp());
  EXPECT_TRUE(eq.GetAudio(Timestamp::Millis(300)).muted);
}

TEST(Audio, G722RtpClockStaysContinuousThroughWrap) {
  AudioConfig cfg;
  cfg.codec = RTC_AUDIO_G722;
  NetEq eq(cfg);
  AudioCodec encoder(DefaultAudioFormat(cfg.codec, 1));
  uint32_t previous = 0;
  bool wrapped = false;
  // 让 16 kHz 采样计数先回绕，再使 8 kHz 的外部时钟回绕。
  for (int i = 0; i < 840; ++i) {
    if (i % 2 == 0) {
      auto samples = Signal(i, 16000).samples;
      auto second = Signal(i + 1, 16000).samples;
      samples.insert(samples.end(), second.begin(), second.end());
      AudioPacket packet;
      packet.format = encoder.format();
      packet.timestamp = 0xffff0000u + i * 80;
      packet.sequence = 65500 + i / 2;
      packet.arrival = Timestamp::Millis(i * 10);
      ASSERT_TRUE(encoder.Encode(samples, 64000, 0, false, false, &packet.data));
      ASSERT_TRUE(eq.InsertPacket(std::move(packet)));
    }
    auto f = eq.GetAudio(Timestamp::Millis(i * 10));
    ASSERT_EQ(f.samples.size(), 160u);
    ASSERT_TRUE(eq.GetPlayoutTimestamp());
    const uint32_t current = *eq.GetPlayoutTimestamp();
    if (i) {
      ASSERT_LE(uint32_t(current - previous), 240u) << i;
    }
    const auto stats = eq.Statistics();
    EXPECT_EQ(stats.playout_timestamp, current);
    EXPECT_EQ(stats.neteq_playout_timestamp, eq.GetPlayoutTimestamp(NetEq::PlayoutClock::kNetEq));
    if (stats.neteq_playout_timestamp != current) {
      wrapped = true;
      EXPECT_NEAR(uint32_t(stats.neteq_playout_timestamp - current), 0x80000000u, 1);
    }
    previous = current;
  }
  EXPECT_TRUE(wrapped);
  EXPECT_LT(previous, 2000u);
  EXPECT_EQ(eq.Statistics().decode_errors, 0u);
}

TEST(Audio, BurstLossAcrossSampleRatesAndChannels) {
  for (int rate : {8000, 16000, 32000, 48000}) {
    for (int channels : {1, 2, 6}) {
      AudioConfig cfg;
      cfg.channels = channels;
      cfg.sample_rate_hz = rate;
      NetEq eq(cfg);
      AudioCodec encoder({RTC_AUDIO_L16, rate, channels});
      bool expanded = false, merged = false;
      for (int i = 0; i < 100; ++i) {
        if (i < 20 || i >= 40) {
          AudioPacket p;
          p.format = encoder.format();
          p.arrival = Timestamp::Millis(i * 10);
          p.sequence = i;
          p.timestamp = 0xfffffff0u + i * (rate / 100);
          auto signal = Signal(i, rate, channels);
          ASSERT_TRUE(encoder.Encode(signal.samples, 0, 0, false, false, &p.data));
          ASSERT_TRUE(eq.InsertPacket(std::move(p)));
        }
        auto output = eq.GetAudio(Timestamp::Millis(i * 10), RTC_AUDIO_NORMAL);
        ASSERT_EQ(output.samples.size(), size_t(rate / 100 * channels));
        expanded |= output.operation == RTC_AUDIO_EXPAND;
        merged |= output.operation == RTC_AUDIO_MERGE;
        if (i > 60) {
          ASSERT_TRUE(Audible(output));
        }
      }
      EXPECT_TRUE(expanded && merged);
      EXPECT_EQ(eq.Statistics().interruption_count, 1u);
      eq.SetMaximumBufferPackets(1);
      eq.SetFastAccelerate(true);
      eq.FlushBuffers();
      EXPECT_FALSE(eq.GetPlayoutTimestamp());
    }
  }
}

TEST(Audio, ExtremePcmAndShortPacketsDuringRecovery) {
  uint32_t seed = 20261230;
  for (int rate : {8000, 16000, 32000, 48000}) {
    int tick = rate / 100;
    AudioConfig cfg;
    NetEq eq(cfg);
    AudioCodec encoder({RTC_AUDIO_L16, rate, 2});
    for (int i = 0; i < 320; ++i) {
      if (i % 20 < 14) {
        int count = i % 20 == 0 ? 4 : 1;
        for (int j = 0; j < count; ++j) {
          std::vector<int16_t> pcm(tick / count * 2);
          for (size_t k = 0; k < pcm.size(); ++k) {
            seed = 1664525 * seed + 1013904223;
            int16_t values[] = {INT16_MIN, INT16_MAX, 0, int16_t(seed >> 16),
                                int16_t((k & 2) ? INT16_MIN : INT16_MAX)};
            pcm[k] = values[(i / 20 + k % 2) % 5];
          }
          AudioPacket packet;
          packet.format = encoder.format();
          packet.timestamp = i * tick + j * tick / count;
          packet.arrival = Timestamp::Millis(i * 10);
          ASSERT_TRUE(encoder.Encode(pcm, 0, 0, false, false, &packet.data));
          ASSERT_TRUE(eq.InsertPacket(std::move(packet)));
        }
      }
      auto out = eq.GetAudio(Timestamp::Millis(i * 10), RTC_AUDIO_NORMAL);
      ASSERT_EQ(out.samples.size(), size_t(2 * tick));
    }
    EXPECT_EQ(eq.Statistics().decode_errors, 0u);
  }
}

TEST(Audio, MergeRestoresGainAfterSilence) {
  AudioConfig cfg;
  cfg.codec = RTC_AUDIO_L16;
  NetEq eq(cfg);
  auto silent = LinearPacket(0);
  std::fill(silent.data.begin(), silent.data.end(), 0);
  ASSERT_TRUE(eq.InsertPacket(std::move(silent)));
  for (int i = 0; i < 22; ++i)
    eq.GetAudio(Timestamp::Millis(i * 10), RTC_AUDIO_NORMAL);
  // 长时间静音后送入恒定幅值，检测合并时的音量上升斜率。
  auto speech = LinearPacket(22);
  AudioCodec encoder(speech.format);
  std::vector<int16_t> pcm(320, 10000);
  ASSERT_TRUE(encoder.Encode(pcm, 0, 0, false, false, &speech.data));
  ASSERT_TRUE(eq.InsertPacket(std::move(speech)));
  ASSERT_TRUE(eq.InsertPacket(LinearPacket(24)));
  auto first = eq.GetAudio(Timestamp::Millis(220), RTC_AUDIO_NORMAL);
  ASSERT_EQ(first.operation, RTC_AUDIO_MERGE);
  ASSERT_EQ(first.samples.size(), 160u);
  EXPECT_LT(first.samples[120], 6000);
  EXPECT_GT(first.samples[120], 2000);
  auto next = eq.GetAudio(Timestamp::Millis(230), RTC_AUDIO_NORMAL);
  EXPECT_GT(next.samples.back(), 9700);
}

TEST(Audio, ComfortNoiseDtmfAndRed) {
  NetEq eq(AudioConfig{});
  AudioPacket p;
  p.arrival = Timestamp::Millis(0);
  p.format = {RTC_AUDIO_CN, 8000, 1};
  p.data = {128};
  EXPECT_FALSE(eq.InsertPacket(p));
  p.data = {40, 255};
  EXPECT_FALSE(eq.InsertPacket(p));
  p.data = {40, 127};
  ASSERT_TRUE(eq.InsertPacket(p));
  auto frame = eq.GetAudio(p.arrival);
  EXPECT_EQ(frame.operation, RTC_AUDIO_RFC3389_CNG);
  EXPECT_NEAR(AudioLevel(frame.samples), 40, 3);
  EXPECT_EQ(eq.GetAudio(Timestamp::Millis(10)).operation, RTC_AUDIO_CONTINUE_CNG);
  p.format.codec = RTC_AUDIO_TELEPHONE_EVENT;
  p.timestamp = 160;
  p.data = {9, 138, 1, 144};
  ASSERT_TRUE(eq.InsertPacket(p));
  EXPECT_EQ(eq.GetAudio(Timestamp::Millis(20)).operation, RTC_AUDIO_DTMF);
  p.data = {17, 0, 0, 0};
  EXPECT_FALSE(eq.InsertPacket(p));
  auto prev = LinearPacket(1), next = LinearPacket(2);
  AudioPacket red = next;
  red.format.codec = RTC_AUDIO_RED;
  red.data = PackRed(96, next, &prev);
  std::vector<AudioPacket> blocks;
  ASSERT_TRUE(UnpackRed({{96, next.format}}, red, &blocks));
  ASSERT_EQ(blocks.size(), 2u);
  EXPECT_FALSE(blocks.front().redundant);
  EXPECT_EQ(blocks.front().data, next.data);
  EXPECT_TRUE(blocks.back().redundant);
  EXPECT_EQ(blocks.back().timestamp, prev.timestamp);
  red.data.resize(3);
  EXPECT_FALSE(UnpackRed({{96, next.format}}, red, &blocks));
}

TEST(Audio, AdaptiveDelayTimeScalingAndMute) {
  AudioConfig cfg;
  cfg.enable_muted_state = true;
  NetEq eq(cfg);
  for (int i = 0; i < 80; ++i) {
    auto p = LinearPacket(i);
    p.arrival = Timestamp::Millis(i * 10 + (i >= 32 ? 120 : 0));
    ASSERT_TRUE(eq.InsertPacket(std::move(p)));
  }
  EXPECT_GE(eq.TargetDelayMs(), 120);
  EXPECT_TRUE(eq.SetDelay(40, 60));
  EXPECT_EQ(eq.TargetDelayMs(), 60);
  EXPECT_FALSE(eq.SetDelay(200, 100));
  for (int i = 0; i < 15; ++i)
    eq.GetAudio(Timestamp::Millis(900 + i * 10),
                i < 6 ? RTC_AUDIO_PREEMPTIVE_EXPAND : RTC_AUDIO_FAST_ACCELERATE);
  EXPECT_GT(eq.Statistics().inserted_samples_for_deceleration, 0u);
  EXPECT_GT(eq.Statistics().removed_samples_for_acceleration, 0u);
  for (int i = 0; i < 300; ++i)
    eq.GetAudio(Timestamp::Millis(1050 + i * 10));
  EXPECT_GT(eq.Statistics().silent_concealed_samples, 0u);
}

TEST(Audio, OpusDtxAndResume) {
  NetEq eq(AudioConfig{});
  AudioPacket p;
  p.arrival = Timestamp::Millis(0);
  p.data = {0xf8};
  ASSERT_TRUE(eq.InsertPacket(p));
  for (int i = 0; i < 24; ++i) {
    if (i == 20 || i == 22) {
      p.timestamp = i * 480;
      ++p.sequence;
      p.arrival = Timestamp::Millis(i * 10);
      p.data = {0xf8, 0xff, 0xfe};
      ASSERT_TRUE(eq.InsertPacket(p));
    }
    auto frame = eq.GetAudio(Timestamp::Millis(i * 10));
    EXPECT_EQ(frame.operation, i < 2 || i == 23 ? RTC_AUDIO_NORMAL : RTC_AUDIO_CODEC_CNG) << i;
    EXPECT_EQ(eq.GetPlayoutTimestamp().has_value(), i == 23);
  }
  EXPECT_EQ(eq.Statistics().concealed_samples, 0u);
  EXPECT_EQ(eq.Statistics().decode_errors, 0u);
}

TEST(Audio, OpusInbandFecAndPlc) {
  AudioConfig cfg;
  cfg.enable_codec_plc = true;
  AudioCodec encoder({RTC_AUDIO_OPUS, 48000, 1});
  std::vector<AudioPacket> packets;
  for (int i = 0; i < 60; ++i) {
    AudioPacket p;
    p.timestamp = i * 960;
    p.sequence = i;
    p.arrival = Timestamp::Millis(20 * i);
    auto pcm = Signal(i * 2).samples;
    auto second = Signal(i * 2 + 1).samples;
    pcm.insert(pcm.end(), second.begin(), second.end());
    ASSERT_TRUE(encoder.Encode(pcm, 20000, 30, true, false, &p.data));
    packets.push_back(p);
  }
  auto it = std::find_if(packets.begin() + 2, packets.end(), HasOpusFec);
  ASSERT_NE(it, packets.end());
  NetEq eq(cfg);
  ASSERT_TRUE(eq.InsertPacket(*(it - 2)));
  ASSERT_TRUE(eq.InsertPacket(*it));
  NetEq recovered(cfg);
  ASSERT_TRUE(recovered.InsertPacket(*(it - 2)));
  ASSERT_TRUE(recovered.InsertPacket(*it));
  auto redundant = *(it - 1);
  redundant.redundant = true;
  ASSERT_TRUE(recovered.InsertPacket(redundant));
  for (int i = 0; i < 6; ++i)
    recovered.GetAudio(it->arrival + TimeDelta::Millis(i * 10), RTC_AUDIO_NORMAL);
  EXPECT_EQ(recovered.Statistics().red_recovered, 1u);
  EXPECT_EQ(recovered.Statistics().fec_recovered, 0u);
  for (int i = 0; i < 7; ++i)
    eq.GetAudio(it->arrival + TimeDelta::Millis(i * 10), RTC_AUDIO_NORMAL);
  EXPECT_EQ(eq.Statistics().fec_recovered, 1u);
  EXPECT_EQ(eq.Statistics().last_operation, RTC_AUDIO_CODEC_PLC);
  EXPECT_EQ(eq.Statistics().concealed_samples, 480u);
}

TEST(Audio, MixAndSynchronize) {
  EngineConfig cfg;
  cfg.audio.direction = RTC_AUDIO_RECV_ONLY;
  cfg.audio.channels = 2;
  AudioPipeline audio(cfg, nullptr, nullptr, nullptr, nullptr);
  for (int i = 0; i < 24; ++i) {
    for (auto id : {"first", "second"}) {
      auto p = LinearPacket(i);
      p.capture_us = 1000000 + i * 10000;
      p.arrival = Clock::GetRealTimeClock()->CurrentTime();
      audio.Receive(id, id, std::move(p));
    }
  }
  rtc_audio_frame_t mix;
  std::vector<rtc_audio_frame_t> tracks;
  ASSERT_EQ(audio.SetGain("first", true, {}), RTC_OK);
  std::vector<int64_t> offsets;
  for (int i = 0; i < 15; ++i) {
    ASSERT_EQ(audio.Pull(&mix, &tracks), RTC_OK);
    EXPECT_EQ(mix.samples.size(), 960u);
    ASSERT_EQ(tracks.size(), 2u);
    EXPECT_TRUE(tracks.front().muted);
    EXPECT_EQ(tracks.back().samples, mix.samples);
    auto render = audio.VideoRender("second", tracks.back().capture_ts_us + 30000,
                                    Timestamp::MinusInfinity());
    offsets.push_back(std::abs(render.us() - int64_t(mix.render_ts_us) - 30000));
  }
  EXPECT_LT(*std::max_element(offsets.begin(), offsets.end()), 40000);
  audio.Remove("first");
  audio.Remove("second");
  ASSERT_EQ(audio.Pull(&mix, &tracks), RTC_OK);
  EXPECT_TRUE(tracks.empty());
  EXPECT_TRUE(mix.muted);
  EXPECT_EQ(audio.SetGain("first", {}, -1), RTC_ERR_INVALID_ARG);
  EXPECT_EQ(audio.SetDelay(100, 20), RTC_ERR_INVALID_ARG);
}

TEST(Audio, PayloadsExtensionsAndSenderClock) {
  AudioConfig cfg;
  cfg.direction = RTC_AUDIO_SEND_RECV;
  const std::string sdp =
      "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 103 0 8 9 101\r\n"
      "a=mid:sound\r\na=rtcp-mux\r\na=sendonly\r\na=rtpmap:103 opus/48000/2\r\n"
      "a=fmtp:103 maxaveragebitrate=24000;useinbandfec=1\r\n"
      "a=rtpmap:101 telephone-event/48000\r\na=rtcp-fb:103 transport-cc\r\n"
      "a=extmap:17 urn:ietf:params:rtp-hdrext:encrypt "
      "urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\n"
      "a=extmap:4/sendonly urn:ietf:params:rtp-hdrext:sdes:mid\r\n";
  auto desc = PureVideoSdpDescription::Parse(sdp, VideoCodec::kH264, true, &cfg);
  ASSERT_TRUE(desc && desc->audio_m_section);
  const auto& a = *desc->audio_m_section;
  EXPECT_EQ(a.primary, 103);
  EXPECT_TRUE(a.send.dtmf);
  EXPECT_TRUE(a.send.fec);
  EXPECT_EQ(a.send.max_bitrate, 24000);
  EXPECT_EQ(a.ExtensionsFor(false).mid_id, 0);
  EXPECT_EQ(a.ExtensionsFor(true).mid_id, 4);
  EXPECT_TRUE(a.ext_map.encrypt_audio_level);
  RtpPacket pkt;
  pkt.set_extension_map(a.ext_map);
  pkt.set_audio_level(0x83);
  pkt.SetMid(a.mid);
  pkt.set_payload_type(103);
  pkt.mutable_payload()->push_back(17);
  RtpPacket decoded;
  ASSERT_TRUE(decoded.Parse(pkt.WireBytes(), a.ext_map));
  EXPECT_EQ(decoded.audio_level(), 0x83);
  EXPECT_EQ(decoded.mid(), a.mid);
  RtcpSenderReport sr;
  sr.SetTiming(1000000, UINT32_MAX - 399, TimeDelta::Millis(100), 8000);
  EXPECT_EQ(sr.rtp_timestamp, 400u);
  EXPECT_EQ(sr.MediaTimeUs(400, 8000) - sr.MediaTimeUs(UINT32_MAX - 399, 8000), 100000);
}

TEST(Audio, OpusPreferencesAndAudioLevelDirection) {
  AudioConfig cfg;
  cfg.direction = RTC_AUDIO_SEND_RECV;
  cfg.channels = 2;
  cfg.enable_dtx = true;
  const std::string sdp =
      "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111 110\r\na=mid:sound\r\na=rtcp-mux\r\n"
      "a=rtpmap:111 opus/48000/2\r\na=fmtp:111 stereo=0;useinbandfec=1;CBR=1;usedtx=0;"
      "maxplaybackrate=8000;maxaveragebitrate=24000;unknown=5\r\n"
      "a=rtpmap:110 telephone-event/48000\r\na=fmtp:110 0-3,5,10-12,66\r\n"
      "a=rtcp-fb:* ccm tmmbr\r\na=ptime:10\r\na=maxptime:20\r\n"
      "a=extmap:8 urn:ietf:params:rtp-hdrext:ssrc-audio-level vad=off\r\n";
  auto parsed = PureVideoSdpDescription::Parse(sdp, VideoCodec::kH264, true, &cfg);
  ASSERT_TRUE(parsed && parsed->audio_m_section);
  const auto& a = *parsed->audio_m_section;
  const auto& s = a.send;
  ASSERT_TRUE(s.format.opus());
  EXPECT_EQ(s.format.channels, 1);
  EXPECT_EQ(s.packet_ms, 10);
  EXPECT_FALSE(s.adaptive_ptime);
  EXPECT_TRUE(s.cbr && s.fec && !s.dtx);
  EXPECT_EQ(s.dtmf_mask, 0x1c2fu);
  EXPECT_EQ(s.max_playback_rate, 8000);
  EXPECT_EQ(s.max_bitrate, 24000);
  EXPECT_FALSE(a.ext_map.audio_level_vad);
  EXPECT_NE(a.Attributes().find("ssrc-audio-level vad=off"), std::string::npos);
  EXPECT_NE(a.Attributes().find("a=rtcp-fb:111 ccm tmmbr"), std::string::npos);
  EXPECT_EQ(a.Attributes().find("unknown=5"), std::string::npos);
  AudioCodec encoder(s.format);
  for (int i = 0; i < 20; ++i) {
    auto input = Signal(i);
    std::vector<uint8_t> packet;
    ASSERT_TRUE(encoder.Encode(input.samples, s.max_bitrate, 0, s.fec, s.dtx, &packet,
                               s.max_playback_rate, s.cbr, s.max_bitrate));
    EXPECT_EQ(opus_packet_get_bandwidth(packet.data()), OPUS_BANDWIDTH_NARROWBAND);
    EXPECT_EQ(opus_packet_get_nb_channels(packet.data()), 1);
    EXPECT_EQ(packet.size(), 30u);
  }
}

TEST(Audio, NonOpusComfortNoiseClocks) {
  for (auto codec : {RTC_AUDIO_PCMU, RTC_AUDIO_PCMA, RTC_AUDIO_G722, RTC_AUDIO_L16}) {
    AudioConfig cfg;
    cfg.direction = RTC_AUDIO_SEND_RECV;
    cfg.codec = codec;
    cfg.enable_dtx = true;
    PureVideoSdpDescription offer;
    offer.audio_m_section = AudioMediaTrackDesc::Offer(cfg);
    auto parsed = PureVideoSdpDescription::Parse(offer.Serialize(), VideoCodec::kH264, true, &cfg);
    ASSERT_TRUE(parsed && parsed->audio_m_section);
    const auto& a = *parsed->audio_m_section;
    ASSERT_TRUE(a.send.cn && a.send.dtx);
    EXPECT_EQ(a.formats.at(a.cn).clock(), a.send.format.clock());
    NetEq eq(cfg);
    AudioPacket packet;
    packet.timestamp = 0xfffffff0;
    packet.arrival = Timestamp::Zero();
    packet.format = a.formats.at(a.cn);
    packet.data = {40};
    ASSERT_TRUE(eq.InsertPacket(packet));
    auto frame = eq.GetAudio(Timestamp::Zero());
    EXPECT_EQ(frame.operation, RTC_AUDIO_RFC3389_CNG);
    EXPECT_EQ(frame.sample_rate_hz, a.send.format.rate);
  }
}

TEST(Audio, HigherOrderComfortNoiseAndConsecutiveEvents) {
  AudioPacket p;
  p.arrival = Timestamp::Millis(0);
  p.format = {RTC_AUDIO_CN, 16000, 1};
  p.data.assign(14, 127);
  p.data[0] = 40;
  NetEq noise(AudioConfig{});
  ASSERT_TRUE(noise.InsertPacket(p));
  EXPECT_EQ(noise.GetAudio(p.arrival).operation, RTC_AUDIO_RFC3389_CNG);

  NetEq tones(AudioConfig{});
  p.format.codec = RTC_AUDIO_TELEPHONE_EVENT;
  p.data = {5, 0x8a, 2, 128, 6, 0x8a, 2, 128};
  std::vector<NetEq::CompletedEvent> events;
  ASSERT_TRUE(tones.InsertPacket(p, nullptr, &events));
  ASSERT_EQ(events.size(), 2u);
  EXPECT_EQ(events[0].event, 5);
  EXPECT_EQ(events[0].duration_ms, 40);
  EXPECT_EQ(events[1].event, 6);
  EXPECT_EQ(events[1].timestamp, p.timestamp + 640);
  EXPECT_EQ(events[1].duration_ms, 40);
  EXPECT_FALSE(tones.InsertPacket(p, nullptr, &events));
  EXPECT_EQ(events.size(), 2u);
  for (int i = 0; i < 8; ++i)
    EXPECT_EQ(tones.GetAudio(Timestamp::Millis(10 * i)).operation, RTC_AUDIO_DTMF) << i;
  p.data[1] = 10;
  EXPECT_FALSE(tones.InsertPacket(p));
  p.data.pop_back();
  EXPECT_FALSE(tones.InsertPacket(p));
}

TEST(Audio, LongDtmfSegmentationAndReassembly) {
  for (int hz : {8000, 16000, 32000, 48000}) {
    NetEq eq(AudioConfig{});
    uint32_t initial = 0xffff0000;
    int duration = 0, segments = 0;
    for (int elapsed = 0; elapsed < 8000; elapsed += 50) {
      auto reports = TelephoneEventReports(5, hz, initial, elapsed, 50, elapsed == 7950);
      for (auto& packet : reports) {
        packet.arrival = Timestamp::Millis(elapsed);
        EXPECT_EQ(packet.marker, elapsed == 0);
        EXPECT_EQ(packet.timestamp, initial + UINT16_MAX * segments);
        ASSERT_EQ(packet.data.size(), 4u);
        auto n = ReadBigEndian16(packet.data.data() + 2);
        if (n == UINT16_MAX) {
          EXPECT_EQ(packet.data[1] & 128, 0);
          ++segments;
        }
        ASSERT_TRUE(eq.InsertPacket(packet, &duration));
        if (packet.data[1] & 128) {
          EXPECT_EQ(duration, 8000);
          EXPECT_FALSE(eq.InsertPacket(packet));
        } else
          EXPECT_EQ(duration, 0);
      }
    }
    EXPECT_EQ(segments, 8 * hz / UINT16_MAX);
    EXPECT_EQ(duration, 8000);
  }
}

TEST(Audio, CodecNegotiationAndMalformedPackets) {
  AudioConfig cfg;
  cfg.direction = RTC_AUDIO_SEND_RECV;
  for (auto codec : {RTC_AUDIO_OPUS, RTC_AUDIO_PCMU, RTC_AUDIO_PCMA, RTC_AUDIO_G722, RTC_AUDIO_L16,
                     RTC_AUDIO_MULTIOPUS}) {
    cfg.codec = codec;
    PureVideoSdpDescription offer;
    offer.audio_m_section = AudioMediaTrackDesc::Offer(cfg);
    auto parsed = PureVideoSdpDescription::Parse(offer.Serialize(), VideoCodec::kH264, true, &cfg);
    ASSERT_TRUE(parsed && parsed->audio_m_section);
    EXPECT_EQ(parsed->audio_m_section->send.format.codec, codec);
  }
  auto invalid = PureVideoSdpDescription::Parse(
      "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 109\r\na=rtpmap:109 opus/8000\r\n", VideoCodec::kH264,
      true, &cfg);
  EXPECT_FALSE(invalid && invalid->audio_m_section);
  for (const auto* mapping : {"a=rtpmap:111 rtx/48000\r\na=fmtp:111 apt=111",
                              "a=rtpmap:115 rtx/8000\r\na=fmtp:115 apt=111"}) {
    AudioMediaTrackDesc desc;
    desc.pts = {111, 115};
    desc.ParseAttribute("a=rtpmap:111 opus/48000/2");
    desc.ParseAttribute("a=rtcp-fb:111 nack");
    std::string attributes(mapping);
    size_t split = attributes.find("\r\n");
    desc.ParseAttribute(attributes.substr(0, split));
    desc.ParseAttribute(attributes.substr(split + 2));
    ASSERT_TRUE(desc.Select(cfg));
    EXPECT_EQ(desc.rtx, -1);
  }
  auto p = LinearPacket(0);
  p.data.pop_back();
  NetEq eq(cfg);
  EXPECT_FALSE(eq.InsertPacket(p));
  p.format.codec = RTC_AUDIO_CN;
  p.data = {40, 255};
  EXPECT_FALSE(eq.InsertPacket(p));
  EngineConfig config;
  config.audio.direction = RTC_AUDIO_SEND_ONLY;
  config.audio.channels = 0;
  EXPECT_FALSE(RtcVideoEngine::Create(config, nullptr));
}

class Observer final : public IRtcEventObserver {
 public:
  std::atomic<bool> connected{false};
  std::atomic<int> received{0}, published{0}, dtmf{-1};
  void OnEncoderBitrateAllocation(rtc_stream_layer_e, bool, uint32_t, uint32_t) override {}
  void OnEncoderForceIdr(rtc_stream_layer_e) override {}
  void OnRemoteTrackPublished(const std::string&, const std::string&, rtc_video_codec_e) override {}
  void OnRemoteTrackUnpublished(const std::string&, const std::string&) override {}
  std::mutex video_mutex;
  std::map<int64_t, int64_t> video;
  void OnRemoteEncodedFrame(const std::string&, const std::string&,
                            const rtc_encoded_frame_t& f) override {
    std::lock_guard<std::mutex> lock(video_mutex);
    video[f.capture_ts_us] = f.render_ts_us;
  }
  void OnConnectionState(rtc_connection_state_e s, int) override {
    connected = s == RTC_CONN_STATE_CONNECTED;
  }
  void OnRemoteAudioTrackPublished(const std::string&, const std::string&,
                                   rtc_audio_codec_e) override {
    ++published;
  }
  void OnAudioPlayout(const rtc_audio_frame_t& mix,
                      const std::vector<rtc_audio_frame_t>& tracks) override {
    if (Audible(mix) && tracks.size() == 1 && Audible(tracks[0]))
      ++received;
  }
  void OnDtmf(const std::string&, uint8_t event, int) override { dtmf = event; }
};

template <class Predicate>
bool Wait(Predicate done) {
  for (int i = 0; i < 500 && !done(); ++i)
    std::this_thread::sleep_for(10ms);
  return done();
}

void P2p(bool video, rtc_audio_codec_e codec) {
  EngineConfig cfg;
  cfg.enable_video = cfg.enable_datachannel = video;
  cfg.audio.direction = RTC_AUDIO_SEND_RECV;
  cfg.audio.codec = codec;
  cfg.audio.enable_red = video;
  Observer a, b;
  auto src = RtcVideoEngine::Create(cfg, &a);
  cfg.audio.playout = RTC_AUDIO_CALLBACK;
  cfg.audio.include_track_pcm = true;
  auto dst = RtcVideoEngine::Create(cfg, &b);
  ASSERT_TRUE(src && dst);
  ASSERT_EQ(src->JoinRoom("audio", "alice"), RTC_OK);
  ASSERT_EQ(dst->JoinRoom("audio", "bob"), RTC_OK);
  std::string offer, answer;
  ASSERT_EQ(src->CreateLocalOffer(&offer), RTC_OK);
  EXPECT_EQ(offer.find("m=video") != std::string::npos, video);
  ASSERT_EQ(dst->SetRemoteDescription("offer", offer, &answer), RTC_OK) << offer;
  ASSERT_NE(answer.find("m=audio 9 "), std::string::npos) << answer;
  ASSERT_EQ(src->SetRemoteDescription("answer", answer, nullptr), RTC_OK) << answer;
  ASSERT_TRUE(Wait([&] { return a.connected && b.connected; }));
  rtc_audio_frame_t mix;
  std::vector<rtc_audio_frame_t> tracks;
  EXPECT_EQ(dst->PullAudioFrame(&mix), RTC_ERR_PROTOCOL);
  int played = 0;
  auto next = std::chrono::steady_clock::now();
  for (int i = 0; i < 45; ++i) {
    ASSERT_EQ(src->PushAudioFrame(Signal(i)), RTC_OK);
    ASSERT_EQ(dst->PushAudioFrame(Signal(i)), RTC_OK);
    ASSERT_EQ(src->PullAudioFrame(&mix, &tracks), RTC_OK);
    if (Audible(mix) && tracks.size() == 1 && Audible(tracks[0]))
      ++played;
    std::this_thread::sleep_until(next += 10ms);
  }
  EXPECT_GT(played, 15) << answer;
  EXPECT_GT(b.received, 15);
  EXPECT_EQ(a.published, 1);
  EXPECT_EQ(b.published, 1);
  ASSERT_EQ(src->SendDtmf(5), RTC_OK);
  EXPECT_TRUE(Wait([&] { return b.dtmf == 5; }));
  ASSERT_EQ(src->SetAudioMuted(true, "bob_audio0"), RTC_OK);
  ASSERT_EQ(src->PullAudioFrame(&mix), RTC_OK);
  EXPECT_FALSE(Audible(mix));
  EXPECT_EQ(src->LeaveRoom(), RTC_OK);
  EXPECT_EQ(dst->LeaveRoom(), RTC_OK);
}
TEST(Audio, P2pAudioOnly) {
  P2p(false, RTC_AUDIO_OPUS);
}
TEST(Audio, P2pBundleRed) {
  P2p(true, RTC_AUDIO_OPUS);
}
TEST(Audio, P2pG722) {
  P2p(false, RTC_AUDIO_G722);
}

#ifdef RTC_AUDIO_TEST_RELAY
void MoqPlayback(bool video) {
  EmbeddedMoqRelayServer relay("127.0.0.1");
  ASSERT_TRUE(relay.Start(0));
  EngineConfig cfg;
  cfg.transport_mode = RTC_TRANSPORT_MODE_MOQ;
  cfg.signaling_or_moq_url = "moq://127.0.0.1:" + std::to_string(relay.udp_port());
  cfg.audio.direction = RTC_AUDIO_SEND_ONLY;
  cfg.enable_datachannel = false;
  cfg.enable_video = video;
  Observer a, b;
  auto src = RtcVideoEngine::Create(cfg, &a);
  cfg.transport_mode = RTC_TRANSPORT_MODE_MOQ_WEBTRANSPORT;
  cfg.signaling_or_moq_url = "https://127.0.0.1:" + std::to_string(relay.udp_port()) + "/moq";
  cfg.audio.direction = RTC_AUDIO_RECV_ONLY;
  auto dst = RtcVideoEngine::Create(cfg, &b);
  ASSERT_TRUE(src && dst);
  ASSERT_EQ(src->JoinRoom("audio", "alice"), RTC_OK);
  ASSERT_EQ(dst->JoinRoom("audio", "bob"), RTC_OK);
  ASSERT_TRUE(Wait([&] { return a.connected && b.connected && b.published > 0; }));
  if (!video) {
    ASSERT_EQ(dst->SetAudioSubscription("alice", RTC_AUDIO_SUBSCRIBE), RTC_OK);
  }
  auto play = [&] {
    int count = 0;
    for (int i = 0; i < 30; ++i) {
      EXPECT_EQ(src->PushAudioFrame(Signal(i)), RTC_OK);
      rtc_audio_frame_t mix;
      EXPECT_EQ(dst->PullAudioFrame(&mix), RTC_OK);
      if (Audible(mix))
        ++count;
      std::this_thread::sleep_for(10ms);
    }
    return count;
  };
  if (video) {
    ASSERT_EQ(dst->SubscribeTrack("alice", RTC_STREAM_LAYER_HIGH), RTC_OK);
  }
  EXPECT_GT(play(), 8);
  if (!video) {
    dst->LeaveRoom();
    src->LeaveRoom();
    relay.Stop();
    return;
  }
  // 同一采集时钟上的帧分别经过中继和音视频缓冲，按相邻的播放采样点推算偏差。
  static constexpr uint8_t idr[] = {0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f,
                                    0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80,
                                    0, 0, 0, 1, 0x65, 0x88, 0x5a};
  auto next = std::chrono::steady_clock::now();
  int64_t base = Clock::GetRealTimeClock()->CurrentTime().us();
  std::map<int64_t, int64_t> audio;
  for (int i = 0; i < 130; ++i) {
    auto input = Signal(i);
    input.capture_ts_us = base + i * 10000;
    ASSERT_EQ(src->PushAudioFrame(input), RTC_OK);
    if (i % 4 == 0) {
      rtc_encoded_frame_t frame;
      frame.capture_ts_us = input.capture_ts_us;
      frame.data = idr;
      frame.size = sizeof(idr);
      frame.is_keyframe = true;
      ASSERT_EQ(src->PushVideoFrame(frame), RTC_OK);
    }
    rtc_audio_frame_t mix;
    ASSERT_EQ(dst->PullAudioFrame(&mix), RTC_OK);
    if (Audible(mix))
      audio[mix.capture_ts_us] = mix.render_ts_us;
    std::this_thread::sleep_until(next += 10ms);
  }
  std::vector<int64_t> offsets;
  {
    std::lock_guard<std::mutex> lock(b.video_mutex);
    for (auto [capture, render] : b.video) {
      auto it = audio.lower_bound(capture);
      if (it == audio.end() || it->first - capture > 10000)
        continue;
      offsets.push_back(std::abs((it->second - render) - (it->first - capture)));
    }
  }
  ASSERT_GE(offsets.size(), 20u);
  std::sort(offsets.begin(), offsets.end());
  auto p95 = offsets[(offsets.size() * 95 - 1) / 100];
  ::testing::Test::RecordProperty("av_p95_us", int(p95));
  EXPECT_LE(p95, 40000);
  ASSERT_EQ(dst->SetAudioSubscription("alice", RTC_AUDIO_UNSUBSCRIBE), RTC_OK);
  std::this_thread::sleep_for(50ms);
  EXPECT_EQ(play(), 0);
  ASSERT_EQ(dst->UnsubscribeTrack("alice"), RTC_OK);
  ASSERT_EQ(dst->SetAudioSubscription("alice", RTC_AUDIO_SUBSCRIBE), RTC_OK);
  EXPECT_GT(play(), 8);
  ASSERT_EQ(dst->SetAudioSubscription("alice", RTC_AUDIO_FOLLOW_VIDEO), RTC_OK);
  std::this_thread::sleep_for(50ms);
  EXPECT_EQ(play(), 0);
  dst->LeaveRoom();
  src->LeaveRoom();
  relay.Stop();
}
TEST(Audio, MoqWebTransportIndependentAndFollow) {
  MoqPlayback(true);
}
TEST(Audio, MoqWebTransportAudioOnly) {
  MoqPlayback(false);
}
#endif
}  // 匿名命名空间
}  // 命名空间 rtc
