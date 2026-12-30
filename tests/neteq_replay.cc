// 与独立上游程序共用逐包输入协议，便于对比同一条网络轨迹。
#include <iomanip>
#include <iostream>

#include "modules/audio_coding/neteq.h"

namespace {
using namespace rtc;

const std::map<uint8_t, AudioFormat> kFormats = {
    {0, {RTC_AUDIO_PCMU, 8000, 1}},    {8, {RTC_AUDIO_PCMA, 8000, 1}},
    {9, {RTC_AUDIO_G722, 16000, 1}},   {63, {RTC_AUDIO_RED, 48000, 2}},
    {96, {RTC_AUDIO_L16, 16000, 1}},   {101, {RTC_AUDIO_TELEPHONE_EVENT, 16000, 1}},
    {105, {RTC_AUDIO_CN, 16000, 1}},   {111, {RTC_AUDIO_OPUS, 48000, 1}},
    {112, {RTC_AUDIO_OPUS, 48000, 2}}, {113, {RTC_AUDIO_MULTIOPUS, 48000, 6}},
};

int Encode(int pt) {
  if (pt < 0 || pt > 127 || !kFormats.count(pt))
    return 2;
  bool red = pt == 63;
  AudioFormat format = kFormats.at(red ? 111 : pt);
  AudioCodec encoder(format);
  std::vector<int16_t> pcm(format.rate / 50 * format.channels);
  std::optional<AudioPacket> previous;
  AudioPacket current;
  current.format = format;
  while (std::cin.read(reinterpret_cast<char*>(pcm.data()), pcm.size() * 2)) {
    if (!encoder.Encode(pcm, 24000 * format.channels, 10, true, false, &current.data))
      return 2;
    auto wire = red ? PackRed(111, current, previous ? &*previous : nullptr) : current.data;
    for (int x : wire)
      std::cout << std::hex << std::setfill('0') << std::setw(2) << x;
    std::cout << '\n';
    if (red)
      previous = current;
    current.timestamp += format.clock() / 50;
  }
  return 0;
}
}  // 匿名命名空间

int main(int argc, char** argv) {
  using namespace rtc;
  if (argc == 3 && std::string(argv[1]) == "--encode")
    return Encode(std::stoi(argv[2]));
  AudioConfig config;
  config.codec = RTC_AUDIO_L16;
  config.enable_fast_accelerate = argc == 2 && std::string(argv[1]) == "--fast";
  NetEq eq(config);
  int tick, pt;
  AudioPacket p;
  std::string payload;
  while (std::cin >> tick >> p.sequence >> p.timestamp >> pt >> payload) {
    p.arrival = Timestamp::Millis(10 * tick);
    if (pt >= 0) {
      if (pt > 127 || !kFormats.count(pt))
        return 2;
      p.format = kFormats.at(pt);
      p.data.clear();
      for (size_t i = 0; i < payload.size(); i += 2)
        p.data.push_back(std::stoul(payload.substr(i, 2), nullptr, 16));
      if (pt == 63) {
        std::vector<AudioPacket> blocks;
        if (!UnpackRed(kFormats, p, &blocks))
          return 2;
        for (auto& block : blocks)
          eq.InsertPacket(std::move(block));
      } else {
        eq.InsertPacket(p);
      }
      continue;
    }
    std::optional<rtc_audio_operation_e> forced;
    if (pt < -11)
      return 2;
    if (pt < -1)
      forced = static_cast<rtc_audio_operation_e>(-2 - pt);
    auto frame = eq.GetAudio(p.arrival, forced);
    const auto timestamp = eq.GetPlayoutTimestamp(NetEq::PlayoutClock::kNetEq);
    std::cout << int(frame.operation) << ' ' << eq.TargetDelayMs() << ' '
              << (timestamp ? int64_t(*timestamp) : -1) << ' ' << eq.SyncBufferSizeMs();
    for (auto x : frame.samples)
      std::cout << ' ' << x;
    std::cout << '\n';
  }
}
