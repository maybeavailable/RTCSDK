#include "call/webrtc_p2p_backend.h"

#include <algorithm>
#include <bitset>
#include <cmath>
#include <deque>
#include <initializer_list>

#include <openssl/rand.h>

#include "modules/congestion_controller/goog_cc/goog_cc_controller.h"
#include "modules/congestion_controller/scream/scream_controller.h"
#include "modules/pacing/pacing_module.h"
#include "modules/rtp_rtcp/flexfec_codec.h"
#include "modules/rtp_rtcp/rtcp_packets.h"
#include "modules/rtp_rtcp/rtp_packet_history.h"
#include "modules/rtp_rtcp/rtp_video_packetizer.h"
#include "modules/video_coding/video_coding_module.h"
#include "pc/sctp_data_channel.h"
#include "rtc_base/json_utils.h"
#include "rtc_base/logging.h"
#include "signaling/wss_signaling_client.h"

namespace rtc {
namespace {

constexpr size_t kMaxDcQueuedBytes = 16 * 1024 * 1024;
constexpr size_t kMaxDc = SctpDataChannelManager::kMaxSctpMessageSize;
using RMT = RtpPacketMediaType;
using SMK = SdpMediaKind;
using IS = IceTransportState;
constexpr auto Ticks90kToUs = [](int64_t dt) { return (dt / 90) * 1000 + ((dt % 90) * 1000) / 90; };
const auto FreshIce = []() -> IceParameters { return {RandomToken(8), RandomToken(24), false}; };
struct NullBackendObs final : ISessionBackendObserver {
  using S = const std::string&;
  void OnBackendConnectionState(rtc_connection_state_e, int) override {}
  void OnBackendLocalIceCandidate(S, int, S) override {}
  void OnBackendRemoteTrackPublished(S, S, VideoCodec) override {}
  void OnBackendRemoteTrackUnpublished(S, S) override {}
  void OnBackendDecodableFrame(S, S, EncodedVideoFrame) override {}
  void OnBackendTargetTransferRate(const TargetTransferRate&) override {}
  void OnBackendForceKeyFrame(SpatialLayer) override {}
  void OnBackendStatsSnapshot(const rtc_network_stats_t&) override {}
  void OnBackendDataChannelState(S, int, S, rtc_data_channel_state_e) override {}
  void OnBackendDataChannelMessage(S, int, bool, std::vector<uint8_t>) override {}
} g_null_backend_obs;
template <typename T>
class AsyncBatchQueue {
 public:
  bool Push(T item) {
    std::lock_guard<std::mutex> lk(mu_);
    return q_.push_back(std::move(item)), !std::exchange(sched_, true);
  }
  std::vector<T> Drain() {
    std::lock_guard<std::mutex> lk(mu_);
    return sched_ = false, std::exchange(q_, {});
  }
  void Clear() { Drain(); }
 private:
  std::mutex mu_;
  std::vector<T> q_;
  bool sched_ = false;
};
std::unique_ptr<INetworkController> MakeP2pCc(const EngineConfig& c, rtc_p2p_cc_algo_e algo) {
  const DataRate mn = DataRate::BitsPerSec(c.min_bitrate_bps);
  const DataRate st = DataRate::BitsPerSec(c.start_bitrate_bps);
  const DataRate mx = DataRate::BitsPerSec(c.max_bitrate_bps);
  return algo == RTC_P2P_CC_SCREAM ? std::unique_ptr<INetworkController>(
                   std::make_unique<ScreamNetworkController>(ScreamConfig{mn, st, mx}))
             : std::unique_ptr<INetworkController>(
                   std::make_unique<GoogCcNetworkController>(GoogCcConfig{mn, st, mx}));
}
int64_t UnwrapBounded(RtpTimestampUnwrapper* uw, const std::optional<int64_t>& prev, uint32_t ts,
    bool* jumped) {
  int64_t v = uw->Unwrap(ts);
  return (*jumped = prev && (v - *prev < -90'000LL || v - *prev > 900'000LL)) ? (uw->Reset(),
      uw->Unwrap(ts)) : v;
}
std::unique_ptr<RtpPacket> MakeRtp(const RtpHeaderExtensionMap& ext, uint8_t pt, uint32_t ssrc,
    uint16_t seq, uint32_t ts, std::string_view mid) {
  auto p = std::make_unique<RtpPacket>();
  p->set_extension_map(ext), p->set_payload_type(pt), p->set_ssrc(ssrc);
  p->set_sequence_number(seq), p->set_timestamp(ts);
  (ext.mid_id != 0 && !mid.empty()) ? (void)p->SetMid(std::string(mid)) : void();
  return p;
}

}  // namespace

struct WebRtcP2pBackend::Impl final : DtlsSrtpObserver, SctpDataChannelObserver,
    PacingPacketSender {
  struct NegotiatedCfg {
    VideoMediaTrackDesc vid;
    DataChannelMediaDesc dc{"1", 5000, 0};
    IceParameters rem_ice;
    std::string rem_fp, rem_peer = "remote_peer", rem_track = "remote_video0";
    bool has_video = true, has_dc = true, can_send_video = true, codec_neg = false, rem_sends =
        false;
    DtlsRole dtls_role = DtlsRole::kClient;
    std::vector<SMK> m_order;
    std::vector<RejectedMediaDesc> rejected_m;
  };
  struct OutSeqState {
    uint16_t next_rtp_seq = 1000, next_dep_fnum = 0;
    uint32_t pkts_sent = 0, octets_sent = 0, last_rtp_ts = 0, last_kf_ts = 0;
    bool has_kf_ts = false;
    std::optional<uint16_t> dep_base;
    std::array<std::optional<uint16_t>, 4> dep_tl{};
  };
  struct WorkRtcpState {
    std::vector<std::pair<uint16_t, Timestamp>> rx_twcc;
    std::optional<uint16_t> next_exp_twcc;
    std::vector<uint8_t> pending_rr;
    std::deque<std::pair<Timestamp, TimeDelta>> twcc_rtts;
    std::map<uint32_t, uint8_t> fir_seq;
    Timestamp last_idr = kNegInf, last_twcc = kNegInf, last_sr_rr = kNegInf, cong_idr = kNegInf;
    uint8_t twcc_fb_seq = 0;
    bool has_rx_twcc = false, wait_cong_idr = false;
  };
  struct InboundState {
    std::string rem_peer = "remote_peer", rem_track = "remote_video0";
    VideoCodec codec = VideoCodec::kH264;
    uint32_t media_ssrc = 0, last_sr_ntp = 0;
    bool announced = false, first_rendered = false;
    PacketBuffer pkt_buf;
    NackModule2 nack_mod;
    RtpFrameReferenceFinder ref_finder;
    FrameBuffer3 frame_buf{256};
    VCMJitterEstimator jitter_est;
    VCMTiming timing;
    std::unique_ptr<FlexfecReceiver> flexfec_rx;
    std::bitset<65536> pad_seqs;
    std::optional<uint16_t> last_contig_seq;
    std::deque<AssembledRtpFrame> pend_frames;
    RtpTimestampUnwrapper rtp_ts_uw, jit_ts_uw;
    RtpSeqUnwrapper wire_seq_uw;
    std::optional<int64_t> base_uw_ts, prev_emit_ts, prev_jit_ts, base_wire_seq, max_wire_seq,
        prev_rx_90k;
    std::optional<uint32_t> prev_wire_ts;
    std::optional<Timestamp> prev_arr;
    std::optional<DataSize> prev_sz;
    Timestamp base_cap = kNegInf, last_sr_rx = kNegInf, last_render = kNegInf, next_wakeup =
        kPosInf, last_pli = kNegInf;
    int64_t last_cap_us = 0, prev_rr_max = -1;
    uint64_t wire_pkts = 0, prev_rr_pkts = 0, playout_tok = 0;
    double jitter = 0.0;
    InboundState(VideoCodec c, Timestamp now, bool zero_delay) : codec(c), pkt_buf(c, 512),
        timing(now, zero_delay) {}
    void RecordWireSeq(uint16_t seq) {
      const int64_t uw = wire_seq_uw.Unwrap(seq);
      if (!base_wire_seq || uw < *base_wire_seq)
        prev_rr_max = (!base_wire_seq || prev_rr_pkts == 0) ? (uw - 1) : prev_rr_max,
            base_wire_seq = uw;
      max_wire_seq = max_wire_seq ? std::max(*max_wire_seq, uw) : uw;
      ++wire_pkts;
    }
    void EnsureFlexfec(uint32_t fec_ssrc, const VideoMediaTrackDesc& v, bool reset_if_exists) {
      if (!v.has_flexfec || media_ssrc == 0)
        return flexfec_rx.reset();
      (!flexfec_rx || reset_if_exists) ? (void)(flexfec_rx =
          std::make_unique<FlexfecReceiver>(fec_ssrc, media_ssrc, v.flexfec_repair_window_us))
          : flexfec_rx->set_repair_window_us(v.flexfec_repair_window_us);
      flexfec_rx->set_extension_map(v.ext_map);
    }
    void InsertFrame(AssembledRtpFrame&& f) {
      for (auto& r : ref_finder.ManageFrame(std::move(f)))
        frame_buf.InsertFrame(std::move(r));
    }
  };
  struct PacedWorkItem {
    std::shared_ptr<const RtpPacket> media;
    uint16_t twcc_seq = 0;
    DataSize sz = DataSize::Zero();
    PacedPacketInfo cluster;
    Timestamp sent_at = kNegInf;
  };
  struct NetDcCfg {
    std::string peer = "remote_peer";
    DtlsRole role = DtlsRole::kClient;
    uint16_t port = 5000;
    bool active = false;
  };
  Clock* const clock;
  SdkTaskQueues* const queues;
  const EngineConfig cfg;
  ISessionBackendObserver* const obs;
  std::string room_id = "p2p", local_peer_id = "local_peer", remote_peer_id = "remote_peer",
      neg_rem_track, local_cname = "rtc", flexfec_mid = "0", pacer_mid = "0";
  bool has_peer = false, session_active = false, tp_init = false, sig_joined = false, offer_sent =
      false, dc_drain_sched = false;
  uint32_t sig_reconnects = 0, sdp_ver = 1;
  uint64_t sig_gen = 0, sdp_id = 4611731400430051336ULL, next_playout_tok = 0;
  size_t dc_q_bytes = 0;
  Timestamp sig_conn_at = kNegInf;
  std::atomic<bool> media_ready{false}, video_muted{false}, pacer_has_rtx{true};
  std::shared_ptr<DtlsCertificate> local_cert;
  std::unique_ptr<IceTransportChannel> ice;
  std::unique_ptr<DtlsSrtpTransport> dtls_srtp;
  std::unique_ptr<BoostBeastSignalingClient> signaling;
  Relaxed<uint16_t> local_sctp_port{5000}, next_twcc_seq{1}, last_media_seq{999},
      next_rtx_seq{20000};
  Relaxed<uint8_t> neg_video_pt{96}, neg_rtx_pt{97};
  Relaxed<uint32_t> media_ssrc{0}, rtx_ssrc{0}, flexfec_ssrc{0};
  Relaxed<int64_t> ice_rtt_us{30'000};
  Relaxed<size_t> eff_dc_max{kMaxDc};
  Relaxed<uint64_t> st_sent{0}, st_rtx{0}, st_fec{0}, st_dec{0}, st_pli{0};
  NegotiatedCfg sig_neg, work_neg;
  std::mutex pacer_mu, dc_mu;
  RtpHeaderExtensionMap pacer_ext = RtpHeaderExtensionMap::BrowserDefault();
  SctpDataChannelManager sctp_dc;
  NetDcCfg net_dc;
  struct DcTxSpan {
    int cid = 0;
    bool bin = true;
    uint32_t off = 0, len = 0;
  };
  std::vector<uint8_t> dc_slot, dc_tx_arena;
  std::vector<DcTxSpan> dc_tx_q;
  AsyncBatchQueue<PacedWorkItem> paced_work_q;
  AsyncBatchQueue<std::shared_ptr<const RtpPacket>> paced_net_q;
  AsyncBatchQueue<std::pair<RtpPacket, Timestamp>> rx_rtp_q;
  rtc_p2p_cc_algo_e cc_algo;
  std::unique_ptr<INetworkController> p2p_cc;
  TransportFeedbackAdapter twcc_adapter;
  FecControllerDefault fec_ctrl;
  std::unique_ptr<TaskQueuePacedSender> pacer;
  OutSeqState out_seq;
  H264Packetizer h264_pkt{1150};
  H265Packetizer h265_pkt{1150};
  RtpPacketHistory history{2048};
  std::unique_ptr<FlexfecSender> flexfec;
  std::unique_ptr<InboundState> in;
  WorkRtcpState rtcp;
  DataRate latest_target = DataRate::Zero(), latest_pacing = DataRate::Zero();
  double latest_ul_loss = 0.0;
  ScopedTaskSafety sig_safety{PendingTaskSafetyFlag::CreateDetached()},
      work_safety{PendingTaskSafetyFlag::CreateDetached()},
      net_safety{PendingTaskSafetyFlag::CreateDetached()};
  template <typename F>
  void PostSig(F f) { queues->signaling()->PostTask(SafeTask(sig_safety.flag(), std::move(f))); }
  template <typename F>
  void PostNet(F f) { queues->network()->PostTask(SafeTask(net_safety.flag(), std::move(f))); }
  template <typename F>
  void PostWork(F f) { queues->worker()->PostTask(SafeTask(work_safety.flag(), std::move(f))); }
  TimeDelta IceRtt() const { return TdUs(ice_rtt_us); }
  void SyncIceRtt() { ice_rtt_us = ice ? ice->last_rtt().us() : int64_t{ice_rtt_us}; }
  void StartSctp() {
    net_dc.active ? sctp_dc.ConfigureAndStart(net_dc.role, local_sctp_port, net_dc.port) : void();
  }
  void SyncCcQueues() {
    pacer->UpdateOutstandingData(twcc_adapter.outstanding_data());
    p2p_cc->UpdateRtpQueueStatus(pacer->QueueSizeData(), pacer->ExpectedQueueTime());
  }
  void SetDcSlot(int cid, uint8_t val) {
    if (cid < 0)
      return;
    std::lock_guard<std::mutex> lk(dc_mu);
    const auto idx = size_t(cid);
    if (dc_slot.size() <= idx && val != 0)
      dc_slot.resize(idx + 1, 0);
    if (idx < dc_slot.size())
      dc_slot[idx] = val;
  }
  NegotiatedCfg DefaultNeg() const {
    NegotiatedCfg c;
    c.has_dc = cfg.enable_datachannel, c.vid.codec = static_cast<VideoCodec>(cfg.publish_codec);
    return c.vid.has_flexfec = cfg.enable_flexfec, c;
  }
  void AssignNewSsrcs() {
    const uint32_t s = (RandNonZero32() & 0x7FFFFC00u) | 1024u;
    media_ssrc = s, rtx_ssrc = s + 1, flexfec_ssrc = cfg.enable_flexfec ? (s + 2) : 0;
  }
  Impl(Clock* clk, SdkTaskQueues* q, const EngineConfig& c, ISessionBackendObserver* o)
      : clock(clk), queues(q), cfg(c), obs(o ? o : &g_null_backend_obs), sig_neg(DefaultNeg()),
      work_neg(DefaultNeg()), sctp_dc(clk, this), cc_algo(c.p2p_cc_algo == RTC_P2P_CC_SCREAM
      ? RTC_P2P_CC_SCREAM : RTC_P2P_CC_GOOG_CC), p2p_cc(MakeP2pCc(c, cc_algo)),
      pacer(std::make_unique<TaskQueuePacedSender>(clk, this, q->pacer())) {
    EnsureLibsrtpInitialized();
    work_neg.vid.ext_map.dependency_descriptor_id = 0;
    local_cert = DtlsCertificate::GenerateEcdsaP256(), AssignNewSsrcs();
    RAND_bytes(reinterpret_cast<uint8_t*>(&sdp_id), sizeof(sdp_id));
    sdp_id = (sdp_id & 0x3FFFFFFFFFFFFFFFULL) | 0x100000000000ULL;
    SyncWorkerFlexfec(sig_neg.vid);
  }
  void SyncPacerExt(const VideoMediaTrackDesc& v) {
    pacer_has_rtx.store(v.has_rtx, kMemRel);
    std::lock_guard<std::mutex> lk(pacer_mu);
    pacer_ext = v.ext_map, pacer_mid = v.mid;
  }
  void ResetSigPeer() {
    has_peer = offer_sent = false, remote_peer_id = "remote_peer", neg_rem_track.clear();
    sig_neg = DefaultNeg(), neg_video_pt = 96, neg_rtx_pt = 97, eff_dc_max = kMaxDc;
    SyncPacerExt(sig_neg.vid);
  }
  void ResetNetDc(bool notify_closed, std::string_view peer_for_cb = "remote_peer") {
    {
      std::lock_guard<std::mutex> lk(dc_mu);
      dc_slot.clear(), dc_tx_q.clear(), dc_tx_arena.clear(), dc_q_bytes = 0, dc_drain_sched = false;
    }
    net_dc.peer = std::string(peer_for_cb), sctp_dc.Shutdown(notify_closed), net_dc = {};
  }
  void SyncWorkerFlexfec(const VideoMediaTrackDesc& v) {
    const uint32_t ms = media_ssrc, fs = flexfec_ssrc;
    if (!v.has_flexfec || fs == 0)
      return flexfec.reset(), flexfec_mid.clear();
    (!flexfec || flexfec->ssrc() != fs || flexfec->payload_type() != v.flexfec_pt
        || flexfec_mid != v.mid)
        ? (void)(flexfec = std::make_unique<FlexfecSender>(v.flexfec_pt, fs, ms, flexfec_mid =
            v.mid, v.flexfec_repair_window_us))
        : flexfec->set_repair_window_us(v.flexfec_repair_window_us);
    flexfec->set_use_flexfec_03(v.flexfec_subtype == "flexfec-03");
  }
  void ResetWorkerSession(bool rotate_ssrcs) {
    in.reset(), history.Clear();
    if (rotate_ssrcs)
      AssignNewSsrcs(), local_cname = "rtc";
    out_seq = {}, last_media_seq = 999, next_rtx_seq = 20000, next_twcc_seq = 1;
    work_neg = DefaultNeg(), work_neg.vid.ext_map.dependency_descriptor_id = 0;
    SyncWorkerFlexfec(work_neg.vid);
    rtcp = {}, twcc_adapter = {}, fec_ctrl = {}, p2p_cc = MakeP2pCc(cfg, cc_algo);
  }
  void AnnounceTrackIfNeeded() {
    (in && !std::exchange(in->announced, true)) ? obs->OnBackendRemoteTrackPublished(in->rem_peer,
        in->rem_track, in->codec) : void();
  }
  void SendRtcp(std::vector<uint8_t> wire) {
    PostNet([this, w = std::move(wire)] { (void)(dtls_srtp && dtls_srtp->SendRtcpPacket(w)); });
  }
  void SendSigJson(std::string_view type, std::initializer_list<std::pair<std::string_view,
      std::string_view>> extra, int mline = -1) {
    if (!signaling)
      return;
    JsonObject obj;
    obj.SetString("type", type), obj.SetString("room_id", room_id), obj.SetString("peer_id",
        local_peer_id);
    for (const auto& [k, v] : extra)
      !k.empty() ? obj.SetString(k, v) : void();
    mline >= 0 ? obj.SetUint32("sdpMLineIndex", uint32_t(mline)) : void();
    signaling->SendText(obj.Serialize());
  }
  void OnLocalCandidate(const IceCandidate& cand) override {
    PostSig([this, attr = cand.ToSdpAttribute()]() {
      obs->OnBackendLocalIceCandidate(sig_neg.vid.mid, 0, attr);
      if (signaling && sig_joined)
        SendSigJson("candidate", {{has_peer && !remote_peer_id.empty() ? "target_peer_id" : "",
            remote_peer_id}, {"sdpMid", sig_neg.vid.mid}, {"candidate", attr}}, 0);
    });
  }
  bool EnsureTransportOnSig() {
    if (tp_init)
      return true;
    if (!local_cert && !(local_cert = DtlsCertificate::GenerateEcdsaP256()))
      return false;
    std::vector<TurnServerSpec> specs;
    for (const auto& s : cfg.ice_servers)
      if (TurnServerSpec sp; IceTransportChannel::ParseIceServerUri(s.uri, s.username, s.password,
          &sp))
        specs.push_back(std::move(sp));
    ice = std::make_unique<IceTransportChannel>(clock, queues->network(), nullptr, true);
    dtls_srtp = std::make_unique<DtlsSrtpTransport>(clock, queues->network(), ice.get(), local_cert,
        this);
    ice->set_observer(dtls_srtp.get()), ice->SetLocalIceParameters(FreshIce());
    ice->ConfigureServers(specs);
    if (!ice->StartGatheringAndBind(0))
      return ice->set_observer(nullptr), dtls_srtp.reset(), ice.reset(), false;
    SyncPacerExt(sig_neg.vid), dtls_srtp->SetRtpHeaderExtensionMap(sig_neg.vid.ext_map);
    PostNet([this] { OnNetTick(); });
    PostWork([this, iw = sig_neg, cn = OrStr(local_peer_id, "rtc")]() mutable {
      iw.vid.ext_map.dependency_descriptor_id = 0, iw.vid.has_flexfec &= cfg.enable_flexfec;
      work_neg = iw, local_cname = cn, SyncWorkerFlexfec(work_neg.vid);
      in = std::make_unique<InboundState>(iw.vid.codec, clock->CurrentTime(),
          cfg.zero_playout_delay);
      pacer->EnsureStarted(), ApplyCcUpdate(p2p_cc->OnProcessInterval(clock->CurrentTime()));
      OnWorkTick();
    });
    return tp_init = true;
  }
  void ConnectSig() {
    if (cfg.signaling_or_moq_url.empty())
      return;
    signaling = std::make_unique<BoostBeastSignalingClient>(queues->signaling());
    signaling->Connect({cfg.signaling_or_moq_url, cfg.tls_ca_cert_path, cfg.tls_pinned_cert_sha256,
        cfg.tls_verify_peer || !cfg.tls_ca_cert_path.empty(), [this] {
          sig_conn_at = clock->CurrentTime();
          const uint64_t gen = ++sig_gen;
          SendSigJson("join", {{"token", cfg.auth_token}}), sig_joined = true;
          queues->signaling()->PostDelayedTask(SafeTask(sig_safety.flag(), [this, gen] {
            if (session_active && sig_joined && sig_gen == gen)
              sig_reconnects = 0;
          }), TdSec(2));
        }, [this](const std::string& json_text) {
    const auto msg = JsonObject::Parse(json_text);
    if (!msg)
      return;
    const std::string type = msg->GetString("type"), target = msg->GetString("target_peer_id");
    if (!target.empty() && target != local_peer_id)
      return;
    auto accept_peer = [&](const std::string& from) {
      if (from == local_peer_id || (has_peer && !from.empty() && from != remote_peer_id))
        return false;
      sig_reconnects = 0;
      return !from.empty() ? (remote_peer_id = from, has_peer = true) : true;
    };
    if (type == "peer_joined") {
      const std::string peer = msg->GetString("peer_id");
      if (!peer.empty() && accept_peer(peer) && !offer_sent && msg->GetUint32("initiator",
          local_peer_id < remote_peer_id ? 1u : 0u) != 0u) {
        ice->SetIceControlling(true), ++sdp_ver, offer_sent = true;
        SendSigJson("offer", {{"target_peer_id", remote_peer_id}, {"sdp", BuildLocalSdp("offer",
            "actpass", true, true).Serialize()}});
      }
    } else if (type == "offer" || type == "answer") {
      if (!accept_peer(msg->GetString("peer_id")))
        return;
      const auto parsed = PureVideoSdpDescription::Parse(msg->GetString("sdp"),
          static_cast<VideoCodec>(cfg.publish_codec));
      const bool is_offer = (type == "offer");
      std::string ans;
      if (parsed && ApplyRemoteSdp(*parsed, is_offer, is_offer ? &ans : nullptr) && is_offer)
        SendSigJson("answer", {{"target_peer_id", remote_peer_id}, {"sdp", ans}});
    } else if (type == "candidate") {
      const std::string from = msg->GetString("peer_id"), cand = msg->GetString("candidate");
      if (from != local_peer_id && (!has_peer || from.empty() || from == remote_peer_id)
          && !cand.empty() && ice)
        ice->AddRemoteCandidateOrHostname(cand);
    } else if (type == "peer_left") {
      const std::string peer = msg->GetString("peer_id");
      if (!has_peer || peer.empty() || peer != remote_peer_id)
        return;
      const std::string unpub = OrStr(neg_rem_track, peer + "_video0");
      const bool was_ready = media_ready.exchange(false, kMemAcqRel);
      ++sdp_ver, ResetSigPeer(), pacer->Clear();
      ice ? ice->RestartIce(FreshIce()) : void();
      if (dtls_srtp)
        dtls_srtp->SetRtpHeaderExtensionMap(sig_neg.vid.ext_map),
            dtls_srtp->SetDtlsRoleAndRemoteFingerprint(DtlsRole::kClient, "");
      PostNet([this, peer] { ResetNetDc(true, peer); });
      PostWork([this] {
        ResetWorkerSession(false), ApplyCcUpdate(p2p_cc->OnProcessInterval(clock->CurrentTime()));
      });
      obs->OnBackendRemoteTrackUnpublished(peer, unpub);
      was_ready ? obs->OnBackendConnectionState(RTC_CONN_STATE_DISCONNECTED, 0) : void();
    }
        }, [this](int code, const std::string&) {
    sig_joined = false, ++sig_gen;
    if (sig_conn_at.IsFinite() && (clock->CurrentTime() - sig_conn_at) >= TdSec(2))
      sig_reconnects = 0;
    sig_conn_at = kNegInf;
    if (!session_active || cfg.signaling_or_moq_url.empty())
      return;
    if (sig_reconnects < 4) {
      const uint32_t att = ++sig_reconnects;
      !media_ready.load(kMemAcq) ? obs->OnBackendConnectionState(RTC_CONN_STATE_RECONNECTING, code)
          : void();
      queues->signaling()->PostDelayedTask(SafeTask(sig_safety.flag(), [this] {
                     if (session_active && !sig_joined)
                       offer_sent = false, ConnectSig();
                   }), TdMs(200LL << (att - 1)));
    } else if (!media_ready.load(kMemAcq))
      obs->OnBackendConnectionState(RTC_CONN_STATE_FAILED, code != 0 ? code : -3);
        }});
  }
  PureVideoSdpDescription BuildLocalSdp(const std::string& type, const std::string& setup,
      bool dir_send, bool dir_recv) const {
    if (!cfg.ice_servers.empty() && cfg.signaling_or_moq_url.empty())
      ice->WaitForServerReflexiveGathering(TdMs(1500));
    PureVideoSdpDescription d{type, local_cert->sha256_fingerprint(), setup, sdp_id, sdp_ver,
        ice->local_parameters(), ice->LocalCandidatesSnapshot(), {}, {}, {}, {}, {}};
    if (type == "offer" || sig_neg.has_video) {
      VideoMediaTrackDesc m = sig_neg.vid;
      m.stream_id = m.cname = local_peer_id, m.track_id = local_peer_id + "_video0";
      m.direction_send = dir_send, m.direction_recv = dir_recv;
      m.video_pt = neg_video_pt, m.rtx_pt = neg_rtx_pt;
      m.has_flexfec = sig_neg.vid.has_flexfec && cfg.enable_flexfec;
      m.primary_ssrc = media_ssrc, m.primary_rtx_ssrc = m.has_rtx ? uint32_t{rtx_ssrc} : 0;
      m.flexfec_ssrc = m.has_flexfec ? uint32_t{flexfec_ssrc} : 0;
      d.video_m_sections.push_back(std::move(m));
    }
    if (cfg.enable_datachannel && (type == "offer" || sig_neg.has_dc)) {
      const std::string dmid = (!d.video_m_sections.empty() && sig_neg.dc.mid == sig_neg.vid.mid)
          ? (sig_neg.vid.mid == "1" ? "data" : "1") : sig_neg.dc.mid;
      d.data_m_section = DataChannelMediaDesc{dmid, local_sctp_port, 262144};
    }
    if (type == "answer" && !sig_neg.m_order.empty())
      d.m_section_order = sig_neg.m_order, d.rejected_m_sections = sig_neg.rejected_m;
    return d;
  }
  bool ApplyRemoteSdp(const PureVideoSdpDescription& rem, bool is_offer, std::string* out_ans) {
    const auto& setup = rem.dtls_setup;
    if ((rem.video_m_sections.empty() && !rem.data_m_section)
        || rem.dtls_fingerprint_sha256.empty() || (setup != "active" && setup != "passive"
        && !(is_offer && setup == "actpass")))
      return false;
    sig_neg.has_video = !rem.video_m_sections.empty();
    sig_neg.has_dc = cfg.enable_datachannel && rem.data_m_section.has_value();
    sig_neg.m_order.clear(), sig_neg.rejected_m.clear();
    auto reject_m = [&](RejectedMediaDesc r) {
      sig_neg.m_order.push_back(SMK::kUnsupported), sig_neg.rejected_m.push_back(std::move(r));
    };
    size_t vi = 0, ri = 0;
    bool kept_vid = false, kept_app = false;
    for (SMK kind : rem.m_section_order) {
      if (kind == SMK::kVideo) {
        const size_t c = vi++;
        const auto* vm = c < rem.video_m_sections.size() ? &rem.video_m_sections[c] : nullptr;
        (vm && !std::exchange(kept_vid, true)) ? sig_neg.m_order.push_back(SMK::kVideo)
            : reject_m({"video", "UDP/TLS/RTP/SAVPF", vm ? Ts(vm->video_pt) : "96", vm ? vm->mid
            : ""});
      } else if (kind == SMK::kApplication)
        (sig_neg.has_dc && !std::exchange(kept_app, true))
            ? sig_neg.m_order.push_back(SMK::kApplication)
            : reject_m({"application", "UDP/DTLS/SCTP", "webrtc-datachannel",
                        rem.data_m_section ? rem.data_m_section->mid : ""});
      else if (ri < rem.rejected_m_sections.size())
        reject_m(rem.rejected_m_sections[ri++]);
      else
        sig_neg.m_order.push_back(SMK::kUnsupported);
    }
    sig_neg.dc = sig_neg.has_dc ? DataChannelMediaDesc{OrStr(rem.data_m_section->mid, "1"),
        rem.data_m_section->sctp_port, rem.data_m_section->max_message_size}
                                : DataChannelMediaDesc{sig_neg.dc.mid, sig_neg.dc.sctp_port, 0};
    sig_neg.rem_peer = remote_peer_id, sig_neg.rem_track = remote_peer_id + "_video0";
    sig_neg.vid.primary_ssrc = sig_neg.vid.primary_rtx_ssrc = sig_neg.vid.flexfec_ssrc = 0;
    sig_neg.rem_sends = sig_neg.can_send_video = false;
    if (sig_neg.has_video) {
      const auto& rm = rem.video_m_sections.front();
      const auto old_v = sig_neg.vid;
      sig_neg.vid = rm, sig_neg.vid.mid = OrStr(rm.mid, "0");
      sig_neg.vid.h264_profile_level_id = OrStr(rm.h264_profile_level_id, "42e01f");
      sig_neg.codec_neg = true, neg_video_pt = rm.video_pt;
      neg_rtx_pt = rm.has_rtx ? rm.rtx_pt : uint8_t{neg_rtx_pt};
      if (!(sig_neg.vid.has_flexfec = rm.has_flexfec && cfg.enable_flexfec))
        std::tie(sig_neg.vid.flexfec_pt, sig_neg.vid.flexfec_subtype,
            sig_neg.vid.flexfec_repair_window_us) = std::tie(old_v.flexfec_pt,
            old_v.flexfec_subtype, old_v.flexfec_repair_window_us);
      SyncPacerExt(sig_neg.vid);
      sig_neg.rem_sends = rm.direction_send, sig_neg.can_send_video = rm.direction_recv;
      sig_neg.rem_peer = OrStr(rm.stream_id, sig_neg.rem_peer);
      neg_rem_track = sig_neg.rem_track = OrStr(rm.track_id, sig_neg.rem_peer + "_video0");
    }
    const std::string norm_fp = NormalizeFingerprintUpper(rem.dtls_fingerprint_sha256);
    const bool same_dtls = dtls_srtp && dtls_srtp->IsDtlsConnected() && !sig_neg.rem_fp.empty()
        && norm_fp == sig_neg.rem_fp;
    DtlsRole role = setup == "active" ? DtlsRole::kServer : DtlsRole::kClient;
    if (is_offer && setup != "active" && setup != "passive" && same_dtls)
      role = sig_neg.dtls_role;
    sig_neg.dtls_role = role, sig_neg.rem_fp = norm_fp;
    !same_dtls ? ice->SetIceControlling(!is_offer) : void();
    if (is_offer && !sig_neg.rem_ice.ufrag.empty() && !rem.ice_params.ufrag.empty()
        && (rem.ice_params.ufrag != sig_neg.rem_ice.ufrag
        || rem.ice_params.pwd != sig_neg.rem_ice.pwd))
      ice->RestartIce(FreshIce());
    sig_neg.rem_ice = rem.ice_params, ice->SetRemoteIceParameters(rem.ice_params);
    for (const auto& raw : rem.raw_candidate_lines)
      ice->AddRemoteCandidateOrHostname(raw);
    if (rem.raw_candidate_lines.empty())
      for (const auto& cand : rem.candidates)
        ice->AddRemoteCandidate(cand);
    dtls_srtp->SetRtpHeaderExtensionMap(sig_neg.vid.ext_map);
    dtls_srtp->SetDtlsRoleAndRemoteFingerprint(role, rem.dtls_fingerprint_sha256);
    const NegotiatedCfg snap = sig_neg;
    eff_dc_max = (snap.has_dc && snap.dc.max_message_size > 0)
        ? std::min<size_t>(snap.dc.max_message_size, kMaxDc) : kMaxDc;
    PostNet([this, snap] {
      net_dc = {snap.rem_peer, snap.dtls_role, snap.dc.sctp_port, snap.has_dc};
      if (snap.has_dc)
        sctp_dc.set_remote_max_message_size(snap.dc.max_message_size), media_ready.load(kMemAcq)
            ? StartSctp() : void();
    });
    PostWork([this, snap, same_dtls] {
      work_neg = snap;
      if (!snap.has_video)
        return in.reset();
      const auto& v = snap.vid;
      SyncWorkerFlexfec(v);
      const bool keep = same_dtls && in && in->codec == v.codec && (v.primary_ssrc == 0
          || in->media_ssrc == 0 || in->media_ssrc == v.primary_ssrc);
      if (!keep)
        in = std::make_unique<InboundState>(v.codec, clock->CurrentTime(), cfg.zero_playout_delay);
      in->rem_peer = snap.rem_peer, in->rem_track = snap.rem_track;
      in->media_ssrc = v.primary_ssrc ? v.primary_ssrc : in->media_ssrc;
      in->EnsureFlexfec(v.flexfec_ssrc, v, !keep);
      snap.rem_sends ? AnnounceTrackIfNeeded() : void();
    });
    if (is_offer && out_ans)
      *out_ans = BuildLocalSdp("answer", role == DtlsRole::kClient ? "active" : "passive",
          snap.can_send_video, snap.rem_sends).Serialize();
    return true;
  }
  void NotifyConn() {
    if (!media_ready.exchange(true, kMemAcqRel)) {
      PostWork(
          [this] { ApplyCcUpdate(p2p_cc->OnNetworkAvailability(clock->CurrentTime(), true)); });
      obs->OnBackendConnectionState(RTC_CONN_STATE_CONNECTED, 0);
      obs->OnBackendForceKeyFrame(SpatialLayer::kHigh);
    }
  }
  void OnDtlsSrtpHandshakeComplete() override { SyncIceRtt(), StartSctp(), NotifyConn(); }
  void OnDtlsSrtpError(std::string_view reason) override {
    RTC_LOG(kError) << "WebRtcP2pBackend DTLS-SRTP error: " << reason;
    media_ready.store(false, kMemRel), obs->OnBackendConnectionState(RTC_CONN_STATE_FAILED, -2);
  }
  void OnIceTransportState(IS state) override {
    SyncIceRtt();
    if (state == IS::kConnected || state == IS::kCompleted)
      (dtls_srtp && dtls_srtp->IsDtlsConnected()) ? NotifyConn() : void();
    else if (state == IS::kFailed)
      media_ready.store(false, kMemRel), obs->OnBackendConnectionState(RTC_CONN_STATE_FAILED, -4);
    else if (state == IS::kDisconnected && media_ready.exchange(false, kMemAcqRel))
      PostWork(
          [this] { ApplyCcUpdate(p2p_cc->OnNetworkAvailability(clock->CurrentTime(), false)); }),
          obs->OnBackendConnectionState(RTC_CONN_STATE_DISCONNECTED, -5);
  }
  void OnDtlsApplicationData(ByteView payload, Timestamp rx_time) override {
    if (cfg.enable_datachannel && !payload.empty())
      StartSctp(), sctp_dc.OnInboundSctpPacket(payload, rx_time);
  }
  bool SendSctpPacketOverDtls(ByteView pkt) override {
    return !pkt.empty() && dtls_srtp && media_ready.load(kMemAcq)
        && dtls_srtp->SendDtlsApplicationData(pkt);
  }
  void OnSctpDataChannelState(int cid, const std::string& label,
      rtc_data_channel_state_e st) override {
    SetDcSlot(cid, st == RTC_DATA_CHANNEL_CLOSED ? 0 : (st == RTC_DATA_CHANNEL_CLOSING ? 2 : 1));
    obs->OnBackendDataChannelState(net_dc.peer, cid, label, st);
  }
  void OnSctpDataChannelMessage(int cid, bool bin, std::vector<uint8_t> payload) override {
    obs->OnBackendDataChannelMessage(net_dc.peer, cid, bin, std::move(payload));
  }
  void DrainDcTx() {
    std::vector<DcTxSpan> batch;
    std::vector<uint8_t> arena;
    {
      std::lock_guard<std::mutex> lk(dc_mu);
      batch.swap(dc_tx_q);
      arena.swap(dc_tx_arena);
      dc_q_bytes = 0, dc_drain_sched = false;
    }
    if (ice) {
      ice->SetTxBatching(true);
    }
    for (const auto& s : batch) {
      sctp_dc.SendData(s.cid, ByteView(arena.data() + s.off, s.len), s.bin, false);
    }
    !batch.empty() ? sctp_dc.FlushPendingData() : void();
    if (ice) {
      ice->SetTxBatching(false);
    }
    {
      std::lock_guard<std::mutex> lk(dc_mu);
      if (dc_tx_arena.capacity() < arena.capacity() && arena.capacity() <= (4 << 20)) {
        arena.clear();
        dc_tx_arena.swap(arena);
      }
      if (dc_tx_q.capacity() < batch.capacity() && batch.capacity() <= 16384) {
        batch.clear();
        dc_tx_q.swap(batch);
      }
    }
  }
  void OnNetTick() {
    SyncIceRtt();
    media_ready.load(kMemAcq) ? sctp_dc.OnPeriodicTick(clock->CurrentTime()) : void();
    queues->network()->PostDelayedTask(SafeTask(net_safety.flag(), [this] { OnNetTick(); }),
        TdMs(25));
  }
  std::optional<CompactDependencyExtension> BuildDepExt(bool kf, uint8_t tid_in, bool disc_in) {
    const uint16_t fnum = out_seq.next_dep_fnum;
    const uint8_t tid = kf ? 0u : uint8_t(tid_in & 0x03u);
    const bool disc = kf ? false : disc_in;
    CompactDependencyExtension d{true, true, kf, disc, 0, tid, fnum, 0, {}};
    if (!kf) {
      std::optional<uint16_t> ref;
      for (int t = int(tid); t >= 0 && !ref; --t)
        ref = out_seq.dep_tl[t];
      ref = ref ? ref : out_seq.dep_base;
      const uint16_t diff = ref ? uint16_t(fnum - *ref) : 0u;
      if (diff == 0 || diff > 255)
        return std::nullopt;
      d.num_fdiffs = 1, d.fdiffs[0] = uint8_t(diff);
    }
    ++out_seq.next_dep_fnum;
    if (kf || !disc)
      tid == 0 ? (void)(out_seq.dep_base = fnum, out_seq.dep_tl = {fnum})
          : (void)(out_seq.dep_tl[tid] = fnum);
    return d;
  }
  void SendEncodedOnWork(EncodedVideoFrame f) {
    const auto& v = work_neg.vid;
    if (!work_neg.has_video || !work_neg.can_send_video || (work_neg.codec_neg
        && f.codec != v.codec))
      return;
    bool kf = f.dep.is_keyframe;
    if (!kf && cc_algo == RTC_P2P_CC_SCREAM) {
      const Timestamp now = clock->CurrentTime();
      const TimeDelta qd = pacer->ExpectedQueueTime();
      if (f.dep.discardable && qd > TdMs(90))
        return;
      if (rtcp.wait_cong_idr) {
        if ((now - rtcp.cong_idr) <= TdMs(120) && qd > TdMs(100))
          return;
        rtcp.wait_cong_idr = false;
      } else if (qd > TdMs(240) && (!rtcp.cong_idr.IsFinite() || (now
          - rtcp.cong_idr) >= TdMs(500)))
        return rtcp.wait_cong_idr = true, rtcp.cong_idr = now,
            obs->OnBackendForceKeyFrame(SpatialLayer::kHigh);
    }
    auto payloads = f.codec == VideoCodec::kH265 ? h265_pkt.PacketizeAnnexB(f.data, &kf)
        : h264_pkt.PacketizeAnnexB(f.data, &kf);
    if (payloads.empty())
      return;
    f.dep.is_keyframe = kf, rtcp.wait_cong_idr &= !kf;
    if (kf) {
      out_seq.last_kf_ts = f.rtp_timestamp, out_seq.has_kf_ts = true;
    }
    std::optional<CompactDependencyExtension> fdep;
    if (v.ext_map.dependency_descriptor_id != 0 && !(fdep = BuildDepExt(kf, f.dep.temporal_id,
        f.dep.discardable)))
      return obs->OnBackendForceKeyFrame(SpatialLayer::kHigh);
    std::vector<std::pair<RMT, std::unique_ptr<RtpPacket>>> batch;
    batch.reserve(payloads.size());
    for (auto& pl : payloads) {
      auto pkt = MakeRtp(v.ext_map, neg_video_pt, media_ssrc, last_media_seq =
          out_seq.next_rtp_seq++, f.rtp_timestamp, v.mid);
      pkt->set_marker(pl.is_last_in_frame);
      (cfg.zero_playout_delay && pl.is_first_in_frame && v.ext_map.playout_delay_id != 0)
          ? pkt->set_playout_delay(PlayoutDelayLimits{0, 0}) : void();
      if (fdep) {
        CompactDependencyExtension pd = *fdep;
        pd.is_first_in_frame = pl.is_first_in_frame, pd.is_last_in_frame = pl.is_last_in_frame;
        pd.num_fdiffs = pl.is_first_in_frame ? pd.num_fdiffs : 0,
            pkt->set_dependency_descriptor(pd);
      }
      *pkt->mutable_payload() = std::move(pl.bytes);
      batch.emplace_back(kf ? RMT::kVideoKeyFrame : RMT::kVideoDelta, std::move(pkt));
    }
    pacer->EnqueuePackets(std::move(batch));
  }
  void SendPacedPacket(std::unique_ptr<RtpPacket> pkt, const PacedPacketInfo& ci) override {
    if (!pkt || !media_ready.load(kMemAcq))
      return;
    const Timestamp now = clock->CurrentTime();
    const uint16_t twcc_seq = next_twcc_seq.fetch_add(1);
    pkt->extension_map().transport_sequence_number_id != 0
        ? pkt->set_transport_sequence_number(twcc_seq) : void();
    pkt->extension_map().absolute_send_time_id != 0 ? pkt->SetAbsoluteSendTime(now) : void();
    const DataSize sz = DataSize::Bytes(pkt->SerializedSize());
    const bool is_media = pkt->ssrc() == media_ssrc && pkt->payload_type() == neg_video_pt
        && pkt->payload_size() > 0;
    st_sent.fetch_add(1);
    (pkt->ssrc() == rtx_ssrc && pkt->padding_size() == 0) ? (void)st_rtx.fetch_add(1)
        : ((flexfec_ssrc != 0 && pkt->ssrc() == flexfec_ssrc) ? (void)st_fec.fetch_add(1)
            : void());
    std::shared_ptr<const RtpPacket> sp(std::move(pkt));
    if (paced_work_q.Push({is_media ? sp : nullptr, twcc_seq, sz, ci, now})) {
      PostWork([this] {
        std::vector<std::pair<RMT, std::unique_ptr<RtpPacket>>> fec_batch;
        for (const auto& it : paced_work_q.Drain()) {
          if (it.media) {
            const auto& p = *it.media;
            ++out_seq.pkts_sent, out_seq.octets_sent += uint32_t(p.payload_size());
            out_seq.last_rtp_ts = p.timestamp(), history.PutRtpPacket(p, it.sent_at);
            if (flexfec) {
              const bool is_kf = out_seq.has_kf_ts && p.timestamp() == out_seq.last_kf_ts;
              flexfec->SetProtectionParameters(
                  is_kf ? fec_ctrl.keyframe_params() : fec_ctrl.delta_params());
              flexfec->AddRtpPacketAndGenerateFec(p);
              for (auto& fp : flexfec->GetFecPackets()) {
                fp.set_extension_map(work_neg.vid.ext_map);
                fec_batch.emplace_back(RMT::kForwardErrorCorrection,
                    std::make_unique<RtpPacket>(std::move(fp)));
              }
            }
          }
          twcc_adapter.AddPacket(it.twcc_seq, it.sz, it.cluster, it.sent_at);
          if (auto sent = twcc_adapter.ProcessSentPacket(it.twcc_seq, it.sent_at))
            ApplyCcUpdate(p2p_cc->OnSentPacket(*sent));
        }
        !fec_batch.empty() ? pacer->EnqueuePackets(std::move(fec_batch)) : void();
        pacer->UpdateOutstandingData(twcc_adapter.outstanding_data());
      });
    }
    if (paced_net_q.Push(std::move(sp))) {
      PostNet([this] {
        if (ice) {
          ice->SetTxBatching(true);
        }
        for (const auto& p : paced_net_q.Drain()) {
          dtls_srtp ? (void)dtls_srtp->SendRtpPacket(*p) : void();
        }
        if (ice) {
          ice->SetTxBatching(false);
        }
      });
    }
  }
  std::vector<std::unique_ptr<RtpPacket>> GeneratePadding(DataSize target) override {
    std::vector<std::unique_ptr<RtpPacket>> pkts;
    if (!pacer_has_rtx.load(kMemRlx))
      return pkts;
    RtpHeaderExtensionMap ext;
    std::string mid;
    {
      std::lock_guard<std::mutex> lk(pacer_mu);
      ext = pacer_ext, mid = pacer_mid;
    }
    const uint32_t ts = MicrosToRtp90kHz(clock->CurrentTime().us());
    for (int64_t rem = target.bytes(); rem > 0;) {
      auto p = MakeRtp(ext, neg_rtx_pt, rtx_ssrc, next_rtx_seq.fetch_add(1), ts, mid);
      p->mutable_payload()->resize(2), Wr16(p->mutable_payload()->data(), last_media_seq);
      p->set_padding_size(size_t(std::clamp<int64_t>(rem - 14, 1, 224)));
      rem -= int64_t(p->SerializedSize()), pkts.push_back(std::move(p));
    }
    return pkts;
  }
  void OnDecryptedRtpPacket(RtpPacket in_pkt, Timestamp in_rt) override {
    SyncIceRtt();
    if (rx_rtp_q.Push({std::move(in_pkt), in_rt})) {
      PostWork([this] {
        const auto& v = work_neg.vid;
        for (const auto& [pkt, rx_time] : rx_rtp_q.Drain()) {
          if (auto tseq = pkt.transport_sequence_number()) {
            rtcp.rx_twcc.size() >= 512 ? SendTwccFeedback(rx_time) : void();
            rtcp.rx_twcc.emplace_back(*tseq, rx_time);
          }
          if (!in || (pkt.mid() && !v.mid.empty() && *pkt.mid() != v.mid))
            continue;
          const uint8_t pt = pkt.payload_type(), rtx_pt = neg_rtx_pt, vid_pt = neg_video_pt;
          if (v.has_flexfec && pt == v.flexfec_pt) {
            if (pkt.payload().empty())
              continue;
            (!in->flexfec_rx && in->media_ssrc != 0) ? in->EnsureFlexfec(pkt.ssrc(), v, false)
                : void();
            if (in->flexfec_rx)
              for (const auto& rec : in->flexfec_rx->OnRtpPacket(pkt))
                rec.payload().empty() ? StepNack(rec.sequence_number(), rec.ssrc(), rx_time, true,
                    true) : HandleMediaPkt(rec, rx_time, true);
          } else if (v.has_rtx && pt == rtx_pt) {
            if (!pkt.payload().empty() && in->media_ssrc != 0)
              if (auto rec = RtxCodec::ParseRtxPacket(pkt, in->media_ssrc, vid_pt);
                  rec && !rec->payload().empty())
                HandleMediaPkt(*rec, rx_time, true);
          } else if (pt == vid_pt) {
            if (pkt.payload().empty()) {
              if (in->media_ssrc != 0 && pkt.ssrc() == in->media_ssrc)
                in->RecordWireSeq(pkt.sequence_number()), StepNack(pkt.sequence_number(),
                    pkt.ssrc(), rx_time, false, true);
              continue;
            }
            if (in->media_ssrc == 0)
              in->media_ssrc = pkt.ssrc(), in->EnsureFlexfec(0, v, false), AnnounceTrackIfNeeded();
            if (pkt.ssrc() != in->media_ssrc)
              continue;
            in->RecordWireSeq(pkt.sequence_number());
            const int64_t rx90k = (rx_time.us() / 1000) * 90 + ((rx_time.us() % 1000) * 90) / 1000;
            if (in->prev_rx_90k && in->prev_wire_ts) {
              const int64_t d = (rx90k - *in->prev_rx_90k) - int32_t(pkt.timestamp()
                  - *in->prev_wire_ts);
              in->jitter += (std::fabs(double(d)) - in->jitter) / 16.0;
            }
            in->prev_rx_90k = rx90k, in->prev_wire_ts = pkt.timestamp();
            (v.has_flexfec && in->flexfec_rx) ? (void)in->flexfec_rx->OnRtpPacket(pkt) : void();
            HandleMediaPkt(pkt, rx_time, false);
          }
        }
      });
    }
  }
  void StepNack(uint16_t seq, uint32_t ssrc, Timestamp rx_time, bool recovered, bool is_pad) {
    if (!in)
      return;
    in->pad_seqs.set(seq, is_pad);
    bool kf_req = false;
    auto nacks = in->nack_mod.OnReceivedPacket(seq, false, recovered, rx_time, &kf_req);
    !nacks.empty() ? SendRtcp(RtcpNack{media_ssrc, ssrc, std::move(nacks)}.Build()) : void();
    kf_req ? SendPli(rx_time) : void();
    if (is_pad)
      DrainPendingFrames(), DrainDecodable();
  }
  void DrainPendingFrames() {
    while (in && !in->pend_frames.empty() && in->last_contig_seq) {
      const uint16_t exp = uint16_t(*in->last_contig_seq + 1);
      uint16_t br = exp;
      for (size_t s = 0; s < 512 && in->pad_seqs.test(br); ++s)
        in->pad_seqs.reset(br++);
      auto it = std::find_if(in->pend_frames.begin(), in->pend_frames.end(), [&](const auto& f) {
        return AheadOf<uint16_t>(*in->last_contig_seq, f.last_seq_num) || f.first_seq_num == br;
      });
      if (it == in->pend_frames.end())
        break;
      if (!AheadOf<uint16_t>(*in->last_contig_seq, it->last_seq_num))
        it->first_seq_num = exp, in->last_contig_seq = it->last_seq_num,
            in->InsertFrame(std::move(*it));
      in->pend_frames.erase(it);
    }
  }
  void DrainDecodable() {
    while (in) {
      const auto next_ts = in->frame_buf.NextDecodableRtpTimestamp();
      if (!next_ts)
        break;
      const Timestamp now = clock->CurrentTime();
      Timestamp rtime = in->first_rendered ? in->timing.RenderTime(*next_ts, now) : now;
      TimeDelta wait = in->first_rendered ? in->timing.MaxWaitingTime(rtime, now)
          : TimeDelta::Zero();
      if (in->first_rendered && wait > std::max(TdMs(500), in->timing.TargetVideoDelay()
          + TdMs(250))) {
        in->timing.Reset(now), in->timing.IncomingTimestamp(*next_ts, now);
        rtime = in->timing.RenderTime(*next_ts, now), wait = TimeDelta::Zero();
      }
      wait = (in->first_rendered && in->frame_buf.Size() <= 16) ? wait : TimeDelta::Zero();
      if (wait > TdUs(500)) {
        const Timestamp wakeup = now + wait;
        if (!in->next_wakeup.IsFinite() || wakeup + TdUs(500) < in->next_wakeup) {
          in->next_wakeup = wakeup;
          const uint64_t tok = (in->playout_tok = ++next_playout_tok);
          queues->worker()->PostDelayedTask(SafeTask(work_safety.flag(), [this, tok] {
            if (in && in->playout_tok == tok)
              in->next_wakeup = kPosInf, in->playout_tok = 0, DrainDecodable();
          }), wait);
        }
        break;
      }
      in->next_wakeup = kPosInf, in->playout_tok = 0;
      const bool had_prior = in->first_rendered;
      const bool ff = in->frame_buf.Size() > 16 && in->frame_buf.HasContinuousKeyframe();
      auto dec = ff ? in->frame_buf.FastForwardToLatestKeyframe()
          : in->frame_buf.ExtractNextDecodableFrame();
      if (!dec)
        break;
      rtime = (ff && had_prior) ? in->timing.RenderTime(dec->rtp_timestamp, now) : rtime;
      in->first_rendered = true;
      const Timestamp eff_r = (!in->timing.IsZeroPlayoutDelay() && in->last_render.IsFinite())
          ? std::max({now, rtime, in->last_render}) : std::max(now, rtime);
      in->last_render = eff_r;
      if (dec->dep.is_keyframe || (had_prior && dec->dependency_ext && dec->dep.temporal_id == 0
          && !dec->dep.discardable))
        in->nack_mod.ClearUpTo(uint16_t(dec->last_seq_num + 1)),
            in->pkt_buf.ClearTo(dec->last_seq_num);
      bool jumped = false;
      const int64_t uw_ts = UnwrapBounded(&in->rtp_ts_uw, in->prev_emit_ts, dec->rtp_timestamp,
          &jumped);
      in->prev_emit_ts = uw_ts;
      if (jumped || !in->base_uw_ts)
        in->base_uw_ts = uw_ts, in->base_cap = jumped ? Timestamp::Micros(in->last_cap_us + 33'333)
            : ((dec->received_time.IsFinite() && dec->received_time.us() > 0)
                ? dec->received_time : Timestamp::Micros(1'000'000));
      in->last_cap_us = std::max<int64_t>({in->last_cap_us, 0, in->base_cap.us()
          + Ticks90kToUs(uw_ts - *in->base_uw_ts)});
      if (!video_muted.load(kMemAcq))
        st_dec.fetch_add(1), obs->OnBackendDecodableFrame(in->rem_peer, in->rem_track,
            {std::move(dec->annexb_bitstream), Timestamp::Micros(in->last_cap_us),
                dec->rtp_timestamp, dec->codec, SpatialLayer::kHigh, dec->dep, eff_r});
    }
  }
  void HandleMediaPkt(const RtpPacket& pkt, Timestamp rx_time, bool recovered) {
    if (!in)
      return;
    StepNack(pkt.sequence_number(), pkt.ssrc(), rx_time, recovered, false);
    const TimeDelta rtt = IceRtt();
    for (auto& rf : in->pkt_buf.InsertPacket(pkt, rx_time)) {
      const DataSize fsize = DataSize::Bytes(rf.annexb_bitstream.size());
      bool jumped = false;
      const int64_t uw_j = UnwrapBounded(&in->jit_ts_uw, in->prev_jit_ts, rf.rtp_timestamp,
          &jumped);
      jumped ? in->prev_jit_ts.reset() : void();
      if (in->prev_jit_ts && uw_j > *in->prev_jit_ts && in->prev_arr && in->prev_sz)
        in->jitter_est.UpdateEstimate((rx_time - *in->prev_arr) - TdUs(Ticks90kToUs(uw_j
            - *in->prev_jit_ts)), fsize - *in->prev_sz, fsize, false);
      if (!in->prev_jit_ts || uw_j > *in->prev_jit_ts)
        in->prev_jit_ts = uw_j, in->prev_arr = rx_time, in->prev_sz = fsize;
      recovered ? in->jitter_est.FrameNacked() : void();
      rf.playout_delay ? in->timing.SetPlayoutDelay(*rf.playout_delay) : void();
      in->timing.SetJitterDelay(in->jitter_est.GetJitterEstimate(1.0, rtt));
      in->timing.IncomingTimestamp(rf.rtp_timestamp, rx_time);
      if (rf.dependency_ext)
        in->InsertFrame(std::move(rf));
      else if (rf.is_keyframe) {
        const uint16_t kf_end = rf.last_seq_num;
        in->pend_frames.erase(std::remove_if(in->pend_frames.begin(), in->pend_frames.end(),
            [kf_end](const auto& f) { return AheadOrAt<uint16_t>(kf_end, f.last_seq_num); }),
            in->pend_frames.end());
        in->last_contig_seq = kf_end, in->InsertFrame(std::move(rf)), DrainPendingFrames();
      } else {
        in->pend_frames.push_back(std::move(rf));
        if (in->pend_frames.size() > 64)
          in->pend_frames.pop_front();
        DrainPendingFrames();
      }
    }
    DrainDecodable();
  }
  void OnDecryptedRtcpPacket(ByteView compound_rtcp, Timestamp rx_time) override {
    SyncIceRtt();
    PostWork(
        [this, buf = std::vector<uint8_t>(compound_rtcp.begin(), compound_rtcp.end()), rx_time] {
      const ParsedCompoundRtcp parsed = ParseCompoundRtcp(buf);
      for (const auto& twcc : parsed.transport_feedbacks) {
        rtcp.has_rx_twcc = true;
        if (auto msg = twcc_adapter.ProcessTransportFeedback(twcc, rx_time)) {
          Timestamp max_send = kNegInf;
          for (const auto& pr : msg->packet_feedbacks)
            if (pr.IsReceived() && pr.sent_packet.send_time.IsFinite())
              max_send = std::max(max_send, pr.sent_packet.send_time);
          if (max_send.IsFinite() && rx_time > max_send) {
            rtcp.twcc_rtts.emplace_back(rx_time, rx_time - max_send);
            if (rtcp.twcc_rtts.size() > 64)
              rtcp.twcc_rtts.pop_front();
          }
          SyncCcQueues(), ApplyCcUpdate(p2p_cc->OnTransportPacketsFeedback(*msg));
        }
      }
      const uint32_t ms = media_ssrc, rs = rtx_ssrc;
      if (in)
        for (const auto& sr : parsed.sender_reports)
          (in->media_ssrc == 0 || sr.sender_ssrc == in->media_ssrc) ? (void)(in->last_sr_ntp =
              sr.CompactNtp(), in->last_sr_rx = rx_time) : void();
      if (!rtcp.has_rx_twcc && work_neg.vid.ext_map.transport_sequence_number_id == 0) {
        const TimeDelta rtt = IceRtt();
        auto apply_rbs = [&](const auto& reports) {
          for (const auto& rep : reports)
            for (const auto& rb : rep.report_blocks)
              (rb.source_ssrc == 0 || rb.source_ssrc == ms) ? (latest_ul_loss =
                  rb.fraction_lost / 256.0, ApplyCcUpdate(p2p_cc->OnReceiverReport(rx_time,
                  rb.fraction_lost, rtt))) : void();
        };
        apply_rbs(parsed.sender_reports), apply_rbs(parsed.receiver_reports);
      }
      for (const auto& remb : parsed.rembs)
        (remb.bitrate_bps > 0 && (remb.ssrcs.empty() || std::find(remb.ssrcs.begin(),
            remb.ssrcs.end(), ms) != remb.ssrcs.end()))
            ? ApplyCcUpdate(p2p_cc->OnRemoteBitrateReport(rx_time,
            DataRate::BitsPerSec(int64_t(std::min<uint64_t>(remb.bitrate_bps, 1'000'000'000)))))
            : void();
      for (const auto& nack : parsed.nacks) {
        if (nack.media_ssrc != ms)
          continue;
        std::vector<std::pair<RMT, std::unique_ptr<RtpPacket>>> rtx_batch;
        for (uint16_t seq : nack.packet_ids) {
          auto orig = history.GetPacketAndMarkAsSent(seq, rx_time);
          std::optional<RtpPacket> rp = !orig ? std::nullopt : (work_neg.vid.has_rtx
              ? RtxCodec::BuildRtxPacket(*orig, rs, neg_rtx_pt, next_rtx_seq.fetch_add(1))
              : (flexfec ? flexfec->BuildRetransmissionPacket(*orig) : std::nullopt));
          if (rp)
            rp->set_extension_map(work_neg.vid.ext_map),
                rtx_batch.emplace_back(RMT::kRetransmission,
                std::make_unique<RtpPacket>(std::move(*rp)));
        }
        !rtx_batch.empty() ? pacer->EnqueuePackets(std::move(rtx_batch)) : void();
      }
      bool force_idr = std::any_of(parsed.plis.begin(), parsed.plis.end(),
          [&](const auto& p) { return p.media_ssrc == 0 || p.media_ssrc == ms; });
      for (const auto& fir : parsed.firs)
        for (const auto& req : fir.requests)
          if ((req.ssrc == 0 || req.ssrc == ms) && (rtcp.fir_seq.count(fir.sender_ssrc) == 0
              || rtcp.fir_seq[fir.sender_ssrc] != req.command_seq_num)) {
            if (rtcp.fir_seq.count(fir.sender_ssrc) == 0 && rtcp.fir_seq.size() >= 32)
              rtcp.fir_seq.erase(rtcp.fir_seq.begin());
            rtcp.fir_seq[fir.sender_ssrc] = req.command_seq_num, force_idr = true;
          }
      if (force_idr && (!rtcp.last_idr.IsFinite() || (rx_time - rtcp.last_idr) >= TdMs(150)))
        rtcp.last_idr = rx_time, obs->OnBackendForceKeyFrame(SpatialLayer::kHigh);
    });
  }
  void ApplyCcUpdate(const NetworkControlUpdate& u) {
    u.congestion_window ? pacer->SetCongestionWindow(*u.congestion_window) : void();
    if (u.pacer_config)
      latest_pacing = u.pacer_config->data_rate(), pacer->SetPacingRates(latest_pacing,
          u.pacer_config->pad_rate());
    !u.probe_cluster_configs.empty() ? pacer->CreateProbeClusters(u.probe_cluster_configs) : void();
    if (u.target_rate)
      latest_target = u.target_rate->target_rate, latest_ul_loss = u.target_rate->loss_rate_ratio,
          fec_ctrl.UpdateNetworkMetrics(latest_target, u.target_rate->rtt, latest_ul_loss),
          obs->OnBackendTargetTransferRate(*u.target_rate);
  }
  std::vector<uint8_t> WithSdes(uint32_t ssrc, std::vector<uint8_t> w) const {
    const auto sw = RtcpSdes{{{ssrc, OrStr(local_cname, "rtc")}}}.Build();
    return w.insert(w.end(), sw.begin(), sw.end()), w;
  }
  void OnWorkTick() {
    const Timestamp now = clock->CurrentTime();
    if (media_ready.load(kMemAcq)) {
      const TimeDelta ice_rtt = IceRtt();
      while (!rtcp.twcc_rtts.empty() && (now - rtcp.twcc_rtts.front().first) > TdMs(1500))
        rtcp.twcc_rtts.pop_front();
      TimeDelta min_t = TimeDelta::PlusInfinity();
      for (const auto& [_, s] : rtcp.twcc_rtts)
        min_t = std::min(min_t, s);
      const TimeDelta eff_rtt = rtcp.twcc_rtts.empty() ? ice_rtt : std::max(ice_rtt, min_t);
      history.SetRtt(eff_rtt), twcc_adapter.CullExpiredInFlight(now), SyncCcQueues();
      ApplyCcUpdate(p2p_cc->OnRoundTripTimeUpdate(now, eff_rtt));
      ApplyCcUpdate(p2p_cc->OnProcessInterval(now));
      const uint32_t ms = media_ssrc;
      if (in) {
        DrainDecodable(), in->nack_mod.UpdateRtt(eff_rtt);
        bool need_kf = false;
        auto nacks = in->nack_mod.ProcessNacks(now, &need_kf);
        (!nacks.empty() && in->media_ssrc != 0) ? SendRtcp(RtcpNack{ms, in->media_ssrc,
            std::move(nacks)}.Build()) : void();
        const TimeDelta stall = std::max(TdMs(250), eff_rtt * 2);
        const bool pend_st = std::any_of(in->pend_frames.begin(), in->pend_frames.end(),
            [&](const auto& f) {
              return f.received_time.IsFinite() && (now - f.received_time) >= stall;
            });
        if (need_kf || pend_st || in->ref_finder.HasStalledFrames(now, stall)
            || in->frame_buf.IsCorruptedOrStalled(now, stall))
          SendPli(now);
      }
      if (rtcp.last_sr_rr.IsMinusInfinity() || (now - rtcp.last_sr_rr) >= TdMs(1000)) {
        rtcp.last_sr_rr = now;
        float dl_loss = 0.0f;
        std::vector<RtcpReportBlock> rbs;
        if (in && in->media_ssrc != 0 && in->max_wire_seq) {
          const int64_t cur_max = *in->max_wire_seq;
          const uint64_t cur_pkts = in->wire_pkts;
          uint8_t frac = 0;
          if (in->prev_rr_max >= -1 && cur_max > in->prev_rr_max) {
            const int64_t exp_i = cur_max - in->prev_rr_max;
            const int64_t lost_i = std::max<int64_t>(0, exp_i - int64_t(cur_pkts
                - in->prev_rr_pkts));
            dl_loss = std::clamp(float(lost_i) / float(exp_i), 0.0f, 1.0f);
            frac = uint8_t(std::clamp<int64_t>((lost_i * 256) / exp_i, 0, 255));
          }
          const int64_t exp_tot = std::max<int64_t>(1, cur_max
              - in->base_wire_seq.value_or(cur_max) + 1);
          const auto cum_lost = int32_t(std::clamp<int64_t>(exp_tot - int64_t(cur_pkts), -0x800000,
              0x7FFFFF));
          const bool has_sr = in->last_sr_ntp != 0 && in->last_sr_rx.IsFinite()
              && now >= in->last_sr_rx;
          const uint32_t dlsr = has_sr ? uint32_t(std::min<uint64_t>(0xFFFFFFFFULL, (uint64_t((now
              - in->last_sr_rx).us()) << 16) / 1'000'000ULL)) : 0;
          rbs.push_back({in->media_ssrc, frac, cum_lost, uint32_t(cur_max & 0xFFFFFFFF),
              uint32_t(std::clamp(std::round(in->jitter), 0.0, 4294967295.0)), has_sr
              ? in->last_sr_ntp : 0, dlsr});
          in->prev_rr_max = cur_max, in->prev_rr_pkts = cur_pkts;
        }
        std::vector<uint8_t> rwire;
        if (out_seq.pkts_sent > 0) {
          const auto us = uint64_t(std::max<int64_t>(0, now.us()));
          rwire = RtcpSenderReport{ms, uint32_t(us / 1'000'000ULL + 2208988800ULL),
              uint32_t(((us % 1'000'000ULL) << 32) / 1'000'000ULL), out_seq.last_rtp_ts,
              out_seq.pkts_sent, out_seq.octets_sent, std::move(rbs)}.Build();
        } else if (!rbs.empty())
          rwire = RtcpReceiverReport{ms, std::move(rbs)}.Build();
        if (!rwire.empty())
          rwire = WithSdes(ms, std::move(rwire)),
              work_neg.vid.ext_map.transport_sequence_number_id != 0
                  ? (void)(rtcp.pending_rr = std::move(rwire)) : SendRtcp(std::move(rwire));
        obs->OnBackendStatsSnapshot({ice_rtt.ms(), uint32_t(latest_target.bps()),
            uint32_t(latest_pacing.bps()), float(latest_ul_loss), dl_loss, st_sent, st_rtx, st_fec,
            st_dec, st_pli});
      }
      SendTwccFeedback(now);
    }
    queues->worker()->PostDelayedTask(SafeTask(work_safety.flag(), [this] { OnWorkTick(); }),
        TdMs(25));
  }
  void SendTwccFeedback(Timestamp now) {
    const bool scream = (cc_algo == RTC_P2P_CC_SCREAM);
    if (rtcp.rx_twcc.empty() || (!rtcp.last_twcc.IsMinusInfinity() && (now
        - rtcp.last_twcc) < TdMs(scream ? 25 : 40) && rtcp.rx_twcc.size() < (scream ? 20u : 32u)))
      return;
    rtcp.last_twcc = now;
    uint16_t min_seq = rtcp.rx_twcc.front().first;
    for (const auto& kv : rtcp.rx_twcc)
      min_seq = (uint16_t(kv.first - min_seq) >= 0x8000u) ? kv.first : min_seq;
    std::sort(rtcp.rx_twcc.begin(), rtcp.rx_twcc.end(), [min_seq](const auto& a, const auto& b) {
      const auto da = uint16_t(a.first - min_seq), db = uint16_t(b.first - min_seq);
      return da != db ? da < db : a.second < b.second;
    });
    const uint32_t ms = media_ssrc;
    RtcpTransportFeedback fb;
    fb.sender_ssrc = ms, fb.media_ssrc = in ? in->media_ssrc : 0;
    fb.feedback_seq = rtcp.twcc_fb_seq++;
    uint16_t base = rtcp.rx_twcc.front().first;
    if (rtcp.next_exp_twcc && uint16_t(base - *rtcp.next_exp_twcc - 1u) < 511u)
      base = *rtcp.next_exp_twcc;
    fb.SetBase(base, rtcp.rx_twcc.front().second);
    size_t consumed = 0;
    while (consumed < rtcp.rx_twcc.size() && fb.AddReceivedPacket(rtcp.rx_twcc[consumed].first,
        rtcp.rx_twcc[consumed].second))
      ++consumed;
    rtcp.next_exp_twcc = uint16_t(fb.base_seq_no() + fb.num_seq_no());
    rtcp.rx_twcc.erase(rtcp.rx_twcc.begin(), rtcp.rx_twcc.begin() + consumed);
    std::vector<uint8_t> wire = std::exchange(rtcp.pending_rr, {});
    if (wire.empty())
      wire = WithSdes(ms, RtcpReceiverReport{ms, {}}.Build());
    const auto fbw = fb.Build();
    wire.insert(wire.end(), fbw.begin(), fbw.end());
    SendRtcp(std::move(wire));
  }
  void SendPli(Timestamp now) {
    if (in && in->media_ssrc != 0 && (!in->last_pli.IsFinite() || (now
        - in->last_pli) >= std::max(TdMs(150), IceRtt())))
      in->last_pli = now, st_pli.fetch_add(1), SendRtcp(RtcpPli{media_ssrc,
          in->media_ssrc}.Build());
  }
};
WebRtcP2pBackend::WebRtcP2pBackend(Clock* clock, SdkTaskQueues* queues, const EngineConfig& config,
    ISessionBackendObserver* observer) : impl_(std::make_unique<Impl>(clock, queues, config,
    observer)) {}
WebRtcP2pBackend::~WebRtcP2pBackend() {
  StopSession(), impl_->pacer.reset();
}
int WebRtcP2pBackend::StartSession(const std::string& room_id, const std::string& local_peer_id) {
  impl_->video_muted.store(false, kMemRel);
  impl_->PostSig([p = impl_.get(), room_id, local_peer_id] {
    p->session_active = true, p->sig_reconnects = 0, p->sig_conn_at = kNegInf, ++p->sig_gen;
    p->offer_sent = p->has_peer = false, p->remote_peer_id = "remote_peer",
        p->neg_rem_track.clear();
    p->room_id = room_id, p->local_peer_id = local_peer_id;
    p->obs->OnBackendConnectionState(RTC_CONN_STATE_CONNECTING, 0);
    p->EnsureTransportOnSig() ? p->ConnectSig() : (p->session_active = false,
        p->obs->OnBackendConnectionState(RTC_CONN_STATE_FAILED, -1));
  });
  return RTC_OK;
}
void WebRtcP2pBackend::StopSession() {
  auto* p = impl_.get();
  p->media_ready.store(false, kMemRel), p->video_muted.store(false, kMemRel);
  p->queues->signaling()->Invoke([p] {
    p->sig_safety.flag()->SetNotAlive(), p->session_active = p->sig_joined = p->tp_init = false;
    p->sig_reconnects = 0, p->sig_conn_at = kNegInf, ++p->sig_gen;
    p->local_sctp_port = 5000, p->sdp_ver = 1, p->ResetSigPeer();
    p->signaling ? (p->signaling->Close(), p->signaling.reset()) : void();
  });
  p->pacer->Clear(), p->ice_rtt_us = 30'000;
  p->queues->network()->Invoke([p] {
    p->net_safety.flag()->SetNotAlive(), p->paced_net_q.Clear(), p->ResetNetDc(false);
    p->ice ? p->ice->set_observer(nullptr) : void(), p->dtls_srtp.reset(), p->ice.reset();
  });
  p->queues->worker()->Invoke([p] {
    p->work_safety.flag()->SetNotAlive(), p->pacer->Clear(), p->paced_work_q.Clear();
    p->rx_rtp_q.Clear(), p->ResetWorkerSession(true), p->latest_ul_loss = 0.0;
    p->latest_target = p->latest_pacing = DataRate::Zero();
    p->st_sent = p->st_rtx = p->st_fec = p->st_dec = p->st_pli = 0;
  });
  for (auto* s : {&p->sig_safety, &p->net_safety, &p->work_safety})
    s->Reset(PendingTaskSafetyFlag::CreateDetached());
}
void WebRtcP2pBackend::SetSimulatedRxDropRate(double d) {
  impl_->queues->network()->Invoke(
      [p = impl_.get(), d] { p->ice ? p->ice->SetSimulatedRxDropRate(d) : void(); });
}
int WebRtcP2pBackend::CreateLocalOffer(std::string* out_sdp) {
  return !out_sdp ? RTC_ERR_INVALID_ARG : impl_->queues->signaling()->Invoke(
      [p = impl_.get(), out_sdp]() -> int {
        if (!p->EnsureTransportOnSig())
          return RTC_ERR_NOT_INITIALIZED;
        (!p->dtls_srtp || !p->dtls_srtp->IsDtlsConnected()) ? p->ice->SetIceControlling(true)
            : void();
        *out_sdp = p->BuildLocalSdp("offer", "actpass", true, true).Serialize();
        return ++p->sdp_ver, p->offer_sent = true, RTC_OK;
      });
}
int WebRtcP2pBackend::SetRemoteDescription(std::string_view sdp_type, std::string_view remote_sdp,
    std::string* out_answer_sdp) {
  if (remote_sdp.empty() || (sdp_type != "offer" && sdp_type != "answer"))
    return RTC_ERR_INVALID_ARG;
  return impl_->queues->signaling()->Invoke(
      [p = impl_.get(), is_offer = (sdp_type == "offer"), remote_sdp, out_answer_sdp]() -> int {
        if (!p->EnsureTransportOnSig())
          return RTC_ERR_NOT_INITIALIZED;
        const auto parsed = PureVideoSdpDescription::Parse(remote_sdp,
            static_cast<VideoCodec>(p->cfg.publish_codec));
        return (parsed && p->ApplyRemoteSdp(*parsed, is_offer, out_answer_sdp)) ? RTC_OK
            : RTC_ERR_PROTOCOL;
      });
}
int WebRtcP2pBackend::AddRemoteIceCandidate(std::string_view c) {
  return !c.empty() ? (impl_->PostSig([p = impl_.get(), s = std::string(c)] {
    p->ice ? p->ice->AddRemoteCandidateOrHostname(s) : void();
  }), RTC_OK) : RTC_OK;
}
int WebRtcP2pBackend::SendEncodedFrame(EncodedVideoFrame f) {
  return !impl_->media_ready.load(kMemAcq) ? RTC_ERR_NOT_CONNECTED : (impl_->PostWork(
      [p = impl_.get(), f = std::move(f)]() mutable { p->SendEncodedOnWork(std::move(f)); }),
      RTC_OK);
}
void WebRtcP2pBackend::ReportDecodeTime(TimeDelta dt) {
  impl_->PostWork([p = impl_.get(), dt] { p->in ? p->in->timing.StopDecodeTimer(dt) : void(); });
}
int WebRtcP2pBackend::SubscribeRemoteTrack(const std::string&, SpatialLayer) {
  return impl_->video_muted.exchange(false, kMemAcqRel) ? (impl_->PostWork(
      [p = impl_.get()] { p->SendPli(p->clock->CurrentTime()); }), RTC_OK) : RTC_OK;
}
int WebRtcP2pBackend::UnsubscribeRemoteTrack(const std::string&) {
  return impl_->video_muted.store(true, kMemRel), RTC_OK;
}
int WebRtcP2pBackend::RequestRemoteKeyFrame(const std::string&) {
  return impl_->PostWork([p = impl_.get()] { p->SendPli(p->clock->CurrentTime()); }), RTC_OK;
}
int WebRtcP2pBackend::CreateDataChannel(const DataChannelConfig& config) {
  return !impl_->cfg.enable_datachannel ? RTC_ERR_PROTOCOL : impl_->queues->network()->Invoke(
      [p = impl_.get(), &config] {
        const int cid = p->sctp_dc.CreateDataChannel(config);
        return p->SetDcSlot(cid, 1), cid;
      });
}
int WebRtcP2pBackend::SendData(int channel_id, ByteView payload, bool is_binary) {
  auto* p = impl_.get();
  if (!p->cfg.enable_datachannel)
    return RTC_ERR_PROTOCOL;
  if (channel_id < 0 || (payload.size() > 0 && !payload.data()) || payload.size() > p->eff_dc_max)
    return RTC_ERR_INVALID_ARG;
  bool wake = false;
  {
    std::lock_guard<std::mutex> lk(p->dc_mu);
    const auto idx = size_t(channel_id);
    if (idx >= p->dc_slot.size() || p->dc_slot[idx] == 0)
      return RTC_ERR_INVALID_ARG;
    if (p->dc_slot[idx] == 2)
      return RTC_ERR_NOT_CONNECTED;
    if (p->dc_q_bytes > kMaxDcQueuedBytes - payload.size())
      return RTC_ERR_NO_MEMORY;
    p->dc_q_bytes += payload.size();
    const auto off = uint32_t(p->dc_tx_arena.size());
    p->dc_tx_arena.insert(p->dc_tx_arena.end(), payload.begin(), payload.end());
    p->dc_tx_q.push_back({channel_id, is_binary, off, uint32_t(payload.size())});
    wake = !std::exchange(p->dc_drain_sched, true);
  }
  wake ? p->PostNet([p] { p->DrainDcTx(); }) : void();
  return RTC_OK;
}
int WebRtcP2pBackend::CloseDataChannel(int cid) {
  auto* p = impl_.get();
  return !p->cfg.enable_datachannel ? RTC_ERR_PROTOCOL : (cid < 0 ? RTC_ERR_INVALID_ARG
      : p->queues->network()->Invoke(
      [p, cid] { return p->DrainDcTx(), p->sctp_dc.CloseDataChannel(cid); }));
}
int WebRtcP2pBackend::SetP2pCongestionControl(rtc_p2p_cc_algo_e algo) {
  if (algo != RTC_P2P_CC_GOOG_CC && algo != RTC_P2P_CC_SCREAM)
    return RTC_ERR_INVALID_ARG;
  impl_->queues->worker()->Invoke([p = impl_.get(), algo] {
    if (algo == p->cc_algo && p->p2p_cc)
      return;
    P2pCcMigrationState st = p->p2p_cc ? p->p2p_cc->ExportMigrationState() : P2pCcMigrationState{};
    st.in_flight = p->twcc_adapter.outstanding_data();
    p->cc_algo = algo, p->rtcp.wait_cong_idr = false, p->p2p_cc = MakeP2pCc(p->cfg, algo);
    p->p2p_cc->UpdateRtpQueueStatus(p->pacer->QueueSizeData(), p->pacer->ExpectedQueueTime());
    p->ApplyCcUpdate(p->p2p_cc->ImportMigrationState(st, p->clock->CurrentTime()));
  });
  return RTC_OK;
}

}  // namespace rtc
