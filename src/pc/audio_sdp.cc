#include <algorithm>
#include <cctype>
#include <charconv>
#include <sstream>

#include "pc/dtls_srtp_transport.h"
#include "rtc_video_engine.hpp"

namespace rtc {
namespace {
constexpr const char* kNames[] = {
    "opus", "PCMU", "PCMA", "G722", "L16", "multiopus", "CN", "telephone-event", "red"};
constexpr const char* kMapping = "num_streams=4;coupled_streams=2;channel_mapping=0,4,1,2,3,5";

int Number(std::string_view s, int fallback = -1) {
  int n = 0;
  auto result = std::from_chars(s.data(), s.data() + s.size(), n);
  return result.ec == std::errc() && result.ptr == s.data() + s.size() ? n : fallback;
}
std::string Param(const std::string& s, std::string key) {
  std::istringstream in(s);
  std::string part;
  while (std::getline(in, part, ';')) {
    part.erase(
        std::remove_if(part.begin(), part.end(), [](unsigned char c) { return std::isspace(c); }),
        part.end());
    std::transform(part.begin(), part.end(), part.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    if (part.rfind(key + "=", 0) == 0)
      return part.substr(key.size() + 1);
  }
  return {};
}
uint16_t TelephoneEvents(const std::string& fmtp) {
  if (fmtp.empty())
    return 0xffff;
  uint16_t mask = 0;
  std::istringstream in(fmtp);
  std::string value;
  while (std::getline(in, value, ',')) {
    auto dash = value.find('-');
    int first = Number(value.substr(0, dash));
    int last = dash == std::string::npos ? first : Number(value.substr(dash + 1));
    if (first < 0 || last > 255 || last < first)
      return 0;
    for (int i = first; i <= std::min(last, 15); ++i)
      mask |= 1u << i;
  }
  return mask;
}
std::string OpusParams(const AudioConfig& cfg) {
  return std::string("minptime=10;useinbandfec=") + (cfg.enable_fec ? "1" : "0") +
         ";maxplaybackrate=" + std::to_string(cfg.sample_rate_hz) +
         ";sprop-maxcapturerate=" + std::to_string(cfg.sample_rate_hz) +
         ";stereo=" + (cfg.channels >= 2 ? "1" : "0") +
         ";sprop-stereo=" + (cfg.channels >= 2 ? "1" : "0") +
         ";usedtx=" + (cfg.enable_dtx ? "1" : "0");
}
}  // 匿名命名空间

AudioMediaTrackDesc AudioMediaTrackDesc::Offer(const AudioConfig& cfg) {
  AudioMediaTrackDesc a;
  a.mid = "audio";
  a.direction_send = cfg.sends();
  a.direction_recv = cfg.receives();
  a.ext_map.playout_delay_id = a.ext_map.dependency_descriptor_id = 0;
  a.ext_map.audio_level_id = 8;
  a.ext_map.encrypt_audio_level = true;
  a.packet_ms = cfg.packet_ms;
  a.feedback = {"nack", "transport-cc", "ccm tmmbr"};
  constexpr int types[] = {111, 0, 8, 9, 112, 113};
  a.primary = types[cfg.codec];
  auto add = [&](int pt, AudioFormat f) {
    a.pts.push_back(pt);
    a.formats[pt] = f;
  };
  for (auto codec :
       {cfg.codec, RTC_AUDIO_OPUS, RTC_AUDIO_PCMU, RTC_AUDIO_PCMA, RTC_AUDIO_G722, RTC_AUDIO_L16}) {
    int pt = types[codec];
    if (!a.formats.count(pt))
      add(pt, DefaultAudioFormat(codec, cfg.channels));
  }
  a.fmtp[111] = OpusParams(cfg);
  if (cfg.codec == RTC_AUDIO_MULTIOPUS)
    a.fmtp[113] = kMapping;
  if (cfg.enable_red) {
    add(63, {RTC_AUDIO_RED, 48000, 2});
    a.fmtp[63] = "111/111";
  }
  add(13, {RTC_AUDIO_CN, 8000, 1});
  add(116, {RTC_AUDIO_CN, 16000, 1});
  add(126, {RTC_AUDIO_TELEPHONE_EVENT, 8000, 1});
  add(110, {RTC_AUDIO_TELEPHONE_EVENT, 48000, 1});
  add(114, {RTC_AUDIO_TELEPHONE_EVENT, 16000, 1});
  for (int pt : {126, 110, 114})
    a.fmtp[pt] = "0-15";
  a.pts.push_back(115);
  a.rtx_clocks[115] = a.formats.at(a.primary).clock();
  a.fmtp[115] = "apt=" + std::to_string(a.primary);
  a.rtx = 115;
  return a;
}

void AudioMediaTrackDesc::ParseAttribute(const std::string& line) {
  if (line == "a=sendrecv" || line == "a=sendonly" || line == "a=recvonly" ||
      line == "a=inactive") {
    direction_send = line == "a=sendrecv" || line == "a=sendonly";
    direction_recv = line == "a=sendrecv" || line == "a=recvonly";
    return;
  }
  if (line == "a=rtcp-rsize")
    rtcp_rsize = true;
  auto colon = line.find(':');
  if (colon == std::string::npos)
    return;
  auto key = line.substr(0, colon);
  std::istringstream in(line.substr(colon + 1));
  if (key == "a=msid") {
    in >> stream_id >> track_id;
    return;
  }
  if (key == "a=ssrc-group") {
    std::string group;
    if (in >> group && group == "FID")
      in >> primary_ssrc >> rtx_ssrc;
    return;
  }
  if (key == "a=ssrc") {
    uint32_t id;
    std::string attr;
    if (in >> id >> attr) {
      if (!primary_ssrc)
        primary_ssrc = id;
      if (id == primary_ssrc && attr.rfind("cname:", 0) == 0)
        cname = attr.substr(6);
    }
    return;
  }
  if (key == "a=ptime") {
    in >> packet_ms;
    return;
  }
  if (key == "a=maxptime") {
    in >> max_packet_ms;
    return;
  }
  std::string pt_str, val;
  if (!(in >> pt_str))
    return;
  std::getline(in >> std::ws, val);
  int pt = Number(pt_str);
  if (key == "a=rtcp-fb" && pt_str == "*") {
    pt_feedback[-1].insert(val);
    return;
  }
  if (pt < 0 || pt > 127 || std::find(pts.begin(), pts.end(), pt) == pts.end())
    return;
  if (key == "a=fmtp")
    fmtp[pt] = val;
  if (key == "a=rtcp-fb")
    pt_feedback[pt].insert(val);
  if (key != "a=rtpmap")
    return;
  std::transform(val.begin(), val.end(), val.begin(),
                 [](unsigned char c) { return std::tolower(c); });
  if (val == "opus/48000/2")
    formats[pt] = {RTC_AUDIO_OPUS, 48000, 2};
  else if (val == "multiopus/48000/6")
    formats[pt] = {RTC_AUDIO_MULTIOPUS, 48000, 6};
  else if (val == "red/48000/2")
    formats[pt] = {RTC_AUDIO_RED, 48000, 2};
  else if (val == "pcmu/8000" || val == "pcmu/8000/1")
    formats[pt] = {RTC_AUDIO_PCMU, 8000, 1};
  else if (val == "pcma/8000" || val == "pcma/8000/1")
    formats[pt] = {RTC_AUDIO_PCMA, 8000, 1};
  else if (val == "g722/8000" || val == "g722/8000/1")
    formats[pt] = {RTC_AUDIO_G722, 16000, 1};
  else if (val.rfind("rtx/", 0) == 0)
    rtx_clocks[pt] = Number(val.substr(4));
  else {
    auto slash = val.find('/');
    if (slash == std::string::npos)
      return;
    std::string name = val.substr(0, slash);
    const auto second = val.find('/', slash + 1);
    int rate = Number(val.substr(slash + 1, second - slash - 1));
    int channels = second == std::string::npos ? 1 : Number(val.substr(second + 1));
    if (rate != 8000 && rate != 16000 && rate != 32000 && rate != 48000)
      return;
    if (name == "telephone-event" && channels == 1)
      formats[pt] = {RTC_AUDIO_TELEPHONE_EVENT, rate, 1};
    if (name == "cn" && channels == 1)
      formats[pt] = {RTC_AUDIO_CN, rate, 1};
    if (name == "l16" && (channels == 1 || channels == 2))
      formats[pt] = {RTC_AUDIO_L16, rate, channels};
  }
}

bool AudioMediaTrackDesc::ValidRtxMapping() const {
  // 只验证关联的 PT 是否在本段中出现，本地不支持的主编码由协商阶段过滤。
  for (const auto& [pt, clock] : rtx_clocks) {
    auto it = fmtp.find(pt);
    if (it == fmtp.end())
      return false;
    int apt = Number(Param(it->second, "apt"));
    if (apt < 0 || apt > 127 || rtx_clocks.count(apt) ||
        std::find(pts.begin(), pts.end(), apt) == pts.end())
      return false;
  }
  return true;
}

bool AudioMediaTrackDesc::Select(const AudioConfig& cfg) {
  bool preferred = false;
  for (auto pt : pts) {
    if (pt == 0)
      formats[pt] = {RTC_AUDIO_PCMU, 8000, 1};
    if (pt == 8)
      formats[pt] = {RTC_AUDIO_PCMA, 8000, 1};
    if (pt == 9)
      formats[pt] = {RTC_AUDIO_G722, 16000, 1};
    if (pt == 13)
      formats[pt] = {RTC_AUDIO_CN, 8000, 1};
    if (pt >= 64 && pt <= 95)
      formats.erase(pt);
    if (!formats.count(pt))
      continue;
    auto codec = formats.at(pt).codec;
    if (codec == RTC_AUDIO_MULTIOPUS &&
        (Param(fmtp[pt], "channel_mapping") != "0,4,1,2,3,5" ||
         Param(fmtp[pt], "num_streams") != "4" || Param(fmtp[pt], "coupled_streams") != "2"))
      continue;
    if (codec > RTC_AUDIO_MULTIOPUS)
      continue;
    if (codec == RTC_AUDIO_L16 && formats[pt].rate * formats[pt].channels > 55000)
      continue;
    if (primary < 0)
      primary = pt;
    if (!preferred && codec == cfg.codec && cfg.codec != RTC_AUDIO_OPUS) {
      primary = pt;
      preferred = true;
    }
  }
  if (primary < 0 || max_packet_ms < 10)
    return false;
  auto f = formats.at(primary);
  const std::string params = fmtp[primary];
  if (f.codec == RTC_AUDIO_OPUS) {
    formats[primary].channels = std::min(2, cfg.channels);
    f.channels = Param(params, "stereo") == "1" ? std::min(2, cfg.channels) : 1;
    fmtp[primary] = OpusParams(cfg);
  }
  for (auto pt : pts) {
    if (!formats.count(pt) && (pt < 64 || pt > 95) && rtx_clocks.count(pt) &&
        rtx_clocks.at(pt) == f.clock() && Number(Param(fmtp[pt], "apt")) == primary &&
        (!rtx_ssrc || rtx_ssrc != primary_ssrc))
      rtx = pt;
    if (!formats.count(pt) || formats[pt].clock() != f.clock())
      continue;
    switch (formats[pt].codec) {
      case RTC_AUDIO_TELEPHONE_EVENT:
        if (auto events = TelephoneEvents(fmtp[pt])) {
          dtmf = pt;
          send.dtmf_mask = events;
          fmtp[pt] = "0-15";
        }
        break;
      case RTC_AUDIO_CN:
        if (!f.opus())
          cn = pt;
        break;
      case RTC_AUDIO_RED:
        if (f.codec == RTC_AUDIO_OPUS && cfg.enable_red &&
            fmtp[pt] == std::to_string(primary) + "/" + std::to_string(primary))
          red = pt;
        break;
      default:
        break;
    }
  }
  for (auto pt : {primary, -1}) {
    for (const auto& fb : pt_feedback[pt]) {
      if (fb == "transport-cc" || fb == "nack" || fb == "ccm tmmbr")
        feedback.insert(fb);
      else if (fb.rfind("trr-int ", 0) == 0)
        rtcp.trr_int_ms = std::max(rtcp.trr_int_ms, uint32_t(std::max(0, Number(fb.substr(8)))));
    }
  }
  if (red >= 0 || !feedback.count("nack"))
    rtx = -1;
  pts.clear();
  std::map<uint8_t, AudioFormat> negotiated;
  for (auto pt : {primary, red, cn, dtmf, rtx})
    if (pt >= 0) {
      pts.push_back(pt);
      if (pt != rtx)
        negotiated[pt] = formats.at(pt);
    }
  formats = std::move(negotiated);
  send.format = f;
  send.fec = f.opus() && cfg.enable_fec && Param(params, "useinbandfec") == "1";
  send.dtx = cfg.enable_dtx && (!f.opus() || Param(params, "usedtx") == "1");
  send.red = red >= 0;
  send.cn = cn >= 0;
  send.dtmf = dtmf >= 0;
  if (f.opus()) {
    int limit = Number(Param(params, "maxaveragebitrate"));
    if (limit >= 6000 && limit <= 510000)
      send.max_bitrate = limit;
    int playback = Number(Param(params, "maxplaybackrate"));
    if (playback >= 8000 && playback <= 48000)
      send.max_playback_rate = playback;
    send.cbr = Param(params, "cbr") == "1";
  } else {
    send.max_bitrate = INT32_MAX;
  }
  int min_ms = Number(Param(params, "minptime"), 10);
  int desired = std::min(packet_ms > 0 ? packet_ms : cfg.packet_ms, max_packet_ms);
  if (f.codec == RTC_AUDIO_L16)
    max_packet_ms = std::min(max_packet_ms, 550000 / f.rate / f.channels);
  send.packet_ms = 0;
  for (int ms : {10, 20, 40, 60})
    if (ms >= min_ms && ms <= max_packet_ms && (!send.packet_ms || ms <= desired))
      send.packet_ms = ms;
  packet_ms = send.packet_ms;
  send.adaptive_ptime = f.opus() && max_packet_ms >= 40 && packet_ms < 40;
  return packet_ms != 0;
}

std::string AudioMediaTrackDesc::Attributes() const {
  std::ostringstream s;
  s << "a="
    << (direction_send ? (direction_recv ? "sendrecv" : "sendonly")
                       : (direction_recv ? "recvonly" : "inactive"))
    << "\r\n";
  if (rtcp_rsize)
    s << "a=rtcp-rsize\r\n";
  auto extension = [&](int id, const char* uri, bool encrypt = false) {
    if (!id)
      return;
    s << "a=extmap:" << id;
    if (ext_directions.count(id))
      s << "/" << ext_directions.at(id);
    s << " ";
    if (encrypt)
      s << "urn:ietf:params:rtp-hdrext:encrypt ";
    s << uri;
    if (id == ext_map.audio_level_id && !ext_map.audio_level_vad)
      s << " vad=off";
    s << "\r\n";
  };
  extension(ext_map.mid_id, "urn:ietf:params:rtp-hdrext:sdes:mid");
  extension(ext_map.absolute_send_time_id,
            "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time");
  extension(ext_map.transport_sequence_number_id,
            "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01");
  extension(ext_map.audio_level_id, "urn:ietf:params:rtp-hdrext:ssrc-audio-level",
            ext_map.encrypt_audio_level);
  for (int pt : pts) {
    auto f = formats.at(pt == rtx ? primary : pt);
    s << "a=rtpmap:" << pt << " " << (pt == rtx ? "rtx" : kNames[f.codec]) << "/" << f.clock();
    if (pt != rtx && (f.channels > 1 || f.codec == RTC_AUDIO_OPUS))
      s << "/" << std::max(2, f.channels);
    s << "\r\n";
    if (fmtp.count(pt) && !fmtp.at(pt).empty())
      s << "a=fmtp:" << pt << " " << fmtp.at(pt) << "\r\n";
    if (pt != rtx && f.codec <= RTC_AUDIO_MULTIOPUS)
      for (const auto& fb : feedback)
        s << "a=rtcp-fb:" << pt << " " << fb << "\r\n";
  }
  s << "a=ptime:" << packet_ms << "\r\na=maxptime:" << max_packet_ms << "\r\n";
  if (direction_send) {
    s << "a=msid:" << stream_id << " " << track_id << "\r\n";
    if (primary_ssrc)
      s << "a=ssrc:" << primary_ssrc << " cname:" << cname << "\r\n";
    if (rtx >= 0 && rtx_ssrc)
      s << "a=ssrc-group:FID " << primary_ssrc << " " << rtx_ssrc << "\r\na=ssrc:" << rtx_ssrc
        << " cname:" << cname << "\r\n";
  }
  return s.str();
}
}  // 命名空间 rtc
