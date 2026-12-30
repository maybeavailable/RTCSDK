#include <algorithm>
#include <cmath>

#include "call/webrtc_p2p_backend.h"
#include "modules/audio_coding/audio_codec.h"

namespace rtc {
void WebRtcP2pBackend::ConfigureAudio(std::optional<AudioMediaTrackDesc> desc) {
  if (!desc && !audio_)
    return;
  const bool preserve =
      audio_ && desc && desc->track_id == audio_->remote.track_id &&
      (!desc->primary_ssrc || desc->primary_ssrc == audio_->remote.primary_ssrc) &&
      desc->formats == audio_->remote.formats &&
      desc->direction_send == audio_->remote.direction_send;
  if (audio_ && !preserve) {
    const auto& old = audio_->remote;
    if (observer_ && old.direction_send && config_.audio.receives())
      observer_->OnBackendAudioTrack(old.stream_id, old.track_id, std::nullopt);
    audio_.reset();
    tmmb_limits_.erase(audio_ssrc_);
    tmmb_limits_.erase(audio_ssrc_ ^ 1);
    UpdateAudioTargetDelay(80);
  }
  if (desc) {
    if (!audio_)
      audio_ = std::make_unique<AudioStream>();
    if (preserve && !desc->primary_ssrc)
      desc->primary_ssrc = audio_->remote.primary_ssrc;
    if (preserve && desc->rtx >= 0 && !desc->rtx_ssrc)
      desc->rtx_ssrc = audio_->remote.rtx_ssrc;
    if (desc->rtx < 0 || desc->rtx_ssrc != audio_->remote.rtx_ssrc)
      audio_->rtx = {};
    audio_->remote = *desc;
    audio_->tx = desc->ExtensionsFor(false);
    if (!preserve && observer_ && desc->direction_send && config_.audio.receives())
      observer_->OnBackendAudioTrack(desc->stream_id, desc->track_id,
                                     desc->formats.at(desc->primary));
  }
  NotifyAudioSendConfig();
}

void WebRtcP2pBackend::NotifyAudioSendConfig() {
  if (!observer_)
    return;
  std::optional<AudioSendConfig> send;
  if (audio_ && audio_->remote.direction_recv && config_.audio.sends()) {
    send = audio_->remote.send;
    auto apply_limit = [&](int64_t net) {
      if (send->red)
        net = std::max<int64_t>(0, net - 40000 / send->packet_ms) / 2;
      send->max_bitrate = std::min<int64_t>(send->max_bitrate, net);
    };
    if (audio_->remote.max_send_rate.IsFinite())
      apply_limit(audio_->remote.max_send_rate.bps());
    auto it = tmmb_limits_.find(audio_ssrc_);
    if (it != tmmb_limits_.end())
      apply_limit(it->second.PayloadRate((1000 + send->packet_ms - 1) / send->packet_ms).bps());
  }
  observer_->OnBackendAudioSendConfig(send);
}

int WebRtcP2pBackend::SendAudioPacket(AudioPacket packet) {
#if RTC_ENABLE_AUDIO
  if (!media_ready_.load() || rtp_suspended_.load())
    return RTC_ERR_NOT_CONNECTED;
  queues_->worker()->PostTask(
      SafeTask(work_safety_.flag(), [this, p = std::move(packet)]() mutable {
        if (!audio_ || !audio_->remote.direction_recv || !paced_sender_)
          return;
        auto& a = *audio_;
        auto& m = a.remote;
        int pt = m.primary;
        if (p.format.codec == RTC_AUDIO_CN)
          pt = m.cn;
        else if (p.format.codec == RTC_AUDIO_TELEPHONE_EVENT)
          pt = m.dtmf;
        else if (!(p.format == m.send.format))
          return;
        if (pt < 0)
          return;
        auto rtp = std::make_unique<RtpPacket>();
        if (pt == m.primary && m.red >= 0) {
          auto bytes = PackRed(pt, p, a.previous ? &*a.previous : nullptr);
          a.previous = p;
          p.data = std::move(bytes);
          pt = m.red;
        } else
          a.previous.reset();
        rtp->set_extension_map(a.tx);
        rtp->set_ssrc(audio_ssrc_);
        rtp->set_timestamp(p.timestamp);
        rtp->set_marker(p.marker);
        rtp->set_payload_type(pt);
        if (a.tx.mid_id)
          rtp->SetMid(m.mid);
        if (a.tx.audio_level_id)
          rtp->set_audio_level(p.level | (a.tx.audio_level_vad && p.voice ? 128 : 0));
        *rtp->mutable_payload() = std::move(p.data);
        std::vector<std::pair<RtpPacketMediaType, std::unique_ptr<RtpPacket>>> batch;
        batch.emplace_back(RtpPacketMediaType::kAudio, std::move(rtp));
        paced_sender_->EnqueuePackets(std::move(batch));
      }));
  return RTC_OK;
#else
  (void)packet;
  return RTC_ERR_CODEC_UNSUPPORTED;
#endif
}

bool WebRtcP2pBackend::ReceiveAudio(const RtpPacket& pkt, Timestamp now) {
  if (!audio_)
    return false;
  auto& a = *audio_;
  auto& m = a.remote;
  if (pkt.mid() && *pkt.mid() != m.mid)
    return false;
  int pt = pkt.payload_type();
  const bool rtx = pt == m.rtx;
  if (!rtx && !m.formats.count(pt))
    return (pkt.mid() && *pkt.mid() == m.mid) || pkt.ssrc() == m.primary_ssrc;
  if (!pkt.mid() && inbound_ && pkt.ssrc() == inbound_->media_ssrc)
    return false;
  if (!config_.audio.receives() || !m.direction_send || pkt.payload().empty())
    return true;
  std::optional<RtpPacket> recovered;
  if (rtx) {
    if (!m.primary_ssrc || pkt.ssrc() == m.primary_ssrc ||
        (m.rtx_ssrc && m.rtx_ssrc != pkt.ssrc()))
      return true;
    recovered = RtxCodec::ParseRtxPacket(pkt, m.primary_ssrc, m.primary);
    if (!recovered)
      return true;
    m.rtx_ssrc = pkt.ssrc();
    a.rtx.Record(pkt, now, m.formats.at(m.primary).clock());
    pt = m.primary;
  } else {
    if (m.primary_ssrc && m.primary_ssrc != pkt.ssrc())
      return true;
    m.primary_ssrc = pkt.ssrc();
    auto previous = a.primary.highest;
    int64_t seq = a.primary.Record(pkt, now, m.formats.at(pt).clock());
    if (previous && seq > *previous && m.rtx >= 0)
      for (int64_t i = std::max(*previous + 1, seq - 16); i < seq; ++i)
        a.missing.emplace(i, now);
  }
  const auto& media_packet = recovered ? *recovered : pkt;
  a.missing.erase(a.primary.unwrapper.PeekUnwrap(media_packet.sequence_number()));
  if (!observer_)
    return true;
  AudioPacket media;
  media.format = m.formats.at(pt);
  media.timestamp = media_packet.timestamp();
  media.sequence = media_packet.sequence_number();
  media.arrival = now;
  media.marker = media_packet.marker();
  media.data = media_packet.payload();
  if (pkt.audio_level() && m.ExtensionsFor(true).audio_level_id) {
    media.level = *pkt.audio_level() & 127;
    media.voice = m.ext_map.audio_level_vad && (*pkt.audio_level() & 128) != 0;
  }
  int hz = media.format.clock();
  if (a.primary.sr)
    media.capture_us = a.primary.sr->MediaTimeUs(media.timestamp, hz);
  if (pt == m.red) {
#if RTC_ENABLE_AUDIO
    std::vector<AudioPacket> blocks;
    if (UnpackRed(m.formats, media, &blocks)) {
      for (auto& block : blocks) {
        if (a.primary.sr)
          block.capture_us = a.primary.sr->MediaTimeUs(block.timestamp, hz);
        observer_->OnBackendAudioPacket(m.stream_id, m.track_id, std::move(block));
      }
    }
#endif
  } else
    observer_->OnBackendAudioPacket(m.stream_id, m.track_id, std::move(media));
  return true;
}

void WebRtcP2pBackend::AudioTick(Timestamp now, TimeDelta rtt) {
  auto& a = *audio_;
  a.history.SetRtt(rtt);
  if (a.missing.empty())
    return;
  RtcpNack nack;
  nack.media_ssrc = a.remote.primary_ssrc;
  nack.sender_ssrc = audio_ssrc_;
  // 发现缺口时已过去至少一个分包间隔，按当前播放目标估计重传剩余时间。
  int deadline = audio_target_ms_.load(std::memory_order_relaxed) - a.remote.packet_ms;
  for (auto it = a.missing.begin(); it != a.missing.end();) {
    auto age = now - it->second;
    if (age < TimeDelta::Millis(5)) {
      ++it;
      continue;
    }
    if ((age + rtt).ms() < deadline)
      nack.packet_ids.push_back(static_cast<uint16_t>(it->first));
    it = a.missing.erase(it);
  }
  if (!nack.packet_ids.empty())
    SendRtcp({}, nack.Build(), audio_ssrc_);
}

void WebRtcP2pBackend::RetransmitAudio(const RtcpNack& nack, Timestamp now) {
  if (!paced_sender_ || audio_->remote.rtx < 0)
    return;
  std::vector<std::pair<RtpPacketMediaType, std::unique_ptr<RtpPacket>>> batch;
  for (auto seq : nack.packet_ids) {
    auto orig = audio_->history.GetPacketAndMarkAsSent(seq, now);
    if (!orig)
      continue;
    auto pkt =
        RtxCodec::BuildRtxPacket(*orig, audio_ssrc_ ^ 1, audio_->remote.rtx, audio_rtx_seq_++);
    pkt.set_extension_map(audio_->tx);
    batch.emplace_back(RtpPacketMediaType::kAudio, std::make_unique<RtpPacket>(std::move(pkt)));
  }
  if (!batch.empty())
    paced_sender_->EnqueuePackets(std::move(batch));
}

void WebRtcP2pBackend::AudioReport(Timestamp now, Timestamp utc) {
  auto& a = *audio_;
  std::vector<RtcpReportBlock> blocks;
  a.primary.AppendReport(a.remote.primary_ssrc, now, blocks);
  a.rtx.AppendReport(a.remote.rtx_ssrc, now, blocks);
  ReportSource(audio_ssrc_, a.sent, a.remote.send.format.clock(), now, utc, &a.breaker,
               std::move(blocks));
}
}  // 命名空间 rtc
