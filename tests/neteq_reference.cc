// 此程序只在固定版本的上游源码树独立构建，禁止链接进 SDK。
// 输入每行包含播放节拍、序列号、时间戳、负载类型和十六进制负载。
// 负载类型为 -1 时自动决策，-2 到 -11 依次指定上游的十种操作。
#include <iostream>
#include <optional>

#include "api/audio/audio_frame.h"
#include "api/audio_codecs/L16/audio_decoder_L16.h"
#include "api/audio_codecs/audio_decoder_factory_template.h"
#include "api/audio_codecs/g711/audio_decoder_g711.h"
#include "api/audio_codecs/g722/audio_decoder_g722.h"
#include "api/audio_codecs/opus/audio_decoder_multi_channel_opus.h"
#include "api/audio_codecs/opus/audio_decoder_opus.h"
#include "api/environment/environment_factory.h"
#include "api/neteq/default_neteq_factory.h"
#include "modules/audio_coding/neteq/neteq_impl.h"

int main(int argc, char** argv) {
  using namespace webrtc;
  auto env = CreateEnvironment();
  NetEq::Config config;
  config.enable_fast_accelerate = argc == 2 && std::string(argv[1]) == "--fast";
  auto neteq = DefaultNetEqFactory().Create(
      env, config,
      CreateAudioDecoderFactory<AudioDecoderL16, AudioDecoderOpus, AudioDecoderG711,
                                AudioDecoderG722, AudioDecoderMultiChannelOpus>());
  neteq->RegisterPayloadType(0, {"PCMU", 8000, 1});
  neteq->RegisterPayloadType(8, {"PCMA", 8000, 1});
  neteq->RegisterPayloadType(9, {"G722", 8000, 1});
  neteq->RegisterPayloadType(63, {"red", 48000, 2});
  neteq->RegisterPayloadType(111, {"opus", 48000, 2});
  neteq->RegisterPayloadType(112, {"opus", 48000, 2, {{"stereo", "1"}}});
  neteq->RegisterPayloadType(
      113, {"multiopus",
            48000,
            6,
            {{"num_streams", "4"}, {"coupled_streams", "2"}, {"channel_mapping", "0,4,1,2,3,5"}}});
  neteq->RegisterPayloadType(96, {"L16", 16000, 1});
  neteq->RegisterPayloadType(101, {"telephone-event", 16000, 1});
  neteq->RegisterPayloadType(105, {"CN", 16000, 1});
  int tick, pt;
  RTPHeader header{};
  header.ssrc = 1;
  std::string payload;
  while (std::cin >> tick >> header.sequenceNumber >> header.timestamp >> pt >> payload) {
    if (pt >= 0) {
      header.payloadType = pt;
      std::vector<uint8_t> data;
      for (size_t i = 0; i < payload.size(); i += 2)
        data.push_back(std::stoul(payload.substr(i, 2), nullptr, 16));
      if (neteq->InsertPacket(header, data, Timestamp::Millis(tick * 10)) != 0)
        return 2;
      continue;
    }
    AudioFrame frame;
    std::optional<NetEq::Operation> forced;
    if (pt < -11)
      return 2;
    if (pt < -1)
      forced = static_cast<NetEq::Operation>(-2 - pt);
    if (neteq->GetAudio(&frame, nullptr, nullptr, forced) != 0)
      return 3;
    // RTP 时钟回绕到零时仍是有效时间，未提供时间戳用负数标记。
    const auto timestamp = neteq->GetPlayoutTimestamp();
    std::cout << int(static_cast<NetEqImpl*>(neteq.get())->last_operation_for_test()) << ' '
              << neteq->TargetDelayMs() << ' ' << (timestamp ? int64_t(*timestamp) : -1) << ' '
              << neteq->SyncBufferSizeMs();
    for (auto v : frame.data_view())
      std::cout << ' ' << v;
    std::cout << '\n';
  }
}
