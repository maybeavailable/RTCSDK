#include "server/embedded_moq_relay.h"

#include <algorithm>
#include <atomic>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <utility>
#include <vector>

#include "api/video_types.h"
#include "rtc_base/json_utils.h"
#include "rtc_base/logging.h"
#include "rtc_base/pending_task_safety_flag.h"
#include "rtc_base/task_queue.h"
#include "rtc_base/time_utils.h"

namespace rtc {
// --- ast_helpers_begin ---
namespace {
using U8View = ArrayView<const uint8_t>;
using U8Vec = std::vector<uint8_t>;
template <typename C, typename K> inline void EraseIf(bool c, C& m, const K& k) {
  if (c) {
    m.erase(k);
  }
}
template <typename C, typename V = typename C::value_type>
inline void PushIf(bool c, C& v, V&& x) {
  if (c) {
    v.push_back(std::forward<V>(x));
  }
}
template <typename Q> inline void QuicCloseIf(const Q& q, uint64_t e) {
  if (q) {
    q->Close(e);
  }
}
template <typename Q> inline void QuicResetIf(const Q& q, uint64_t s, uint64_t e) {
  if (q) {
    q->ResetStream(s, e);
  }
}
template <typename Q> inline void QuicStopIf(const Q& q, uint64_t s, uint64_t e) {
  if (q) {
    q->StopSending(s, e);
  }
}
template <typename Q> inline void QuicWriteIf(const Q& q, uint64_t s, U8View d, bool f) {
  if (q) {
    q->WriteStream(s, d, f);
  }
}
constexpr auto kMoRlx = std::memory_order_relaxed, kMoAcq = std::memory_order_acquire,
               kMoRel = std::memory_order_release, kMoAr = std::memory_order_acq_rel;
using MoqCtrlT = MoqControlMessageType;
using MoqUniC = moq_detail::MoqtUniClassify;
constexpr auto kObjNorm = MoqtObjectStatus::kNormal;
constexpr auto kLowL = SpatialLayer::kLow, kHighL = SpatialLayer::kHigh;
constexpr auto kErrNo = kMoqtErrNoError, kErrUnauth = kMoqtErrUnauthorized,
               kErrViol = kMoqtErrProtocolViolation, kErrReqId = kMoqtErrInvalidRequestId;
constexpr auto kUpDataA = kMoqUpstreamDataTrackAlias, kDnDataA = kMoqDownstreamDataTrackAlias;
}  // namespace
// --- ast_helpers_end ---
namespace {

constexpr size_t kMaxReqStreams = 256, kMaxUniStreams = 1024, kMaxCtrlBuf = 256 * 1024;
constexpr size_t kMaxPreSetupUniBytes = 2 * 1024 * 1024;
constexpr int64_t kSlowMaxUnsent = 2 * 1024 * 1024;
constexpr uint64_t kMaxSafeGrp = uint64_t{1} << 45, kMaxSafeSg = uint64_t{1} << 30;
constexpr uint64_t kMaxVarInt = (uint64_t{1} << 62) - 1;
uint64_t RemapDataGid(uint64_t tag, uint64_t gid) {
  return ((tag & 0xFFFFFFULL) << 16) ^ gid;
}

}  // namespace

struct EmbeddedMoqRelayServer::State final : public IQuicServerVisitor {
  struct LayerSubInfo {
    uint64_t bidi_sid = 0, down_alias = 0;
    SpatialLayer layer = kHighL;
    uint8_t forward = 1;
  };
  struct DownstreamGroup {
    MoqtTrackNamespace target_ns;
    SpatialLayer tgt_l = kHighL, act_l = kHighL;
    bool wait_sw = false;
    uint64_t sw_min_g[2]{0, 0};
    std::optional<LayerSubInfo> low_sub, high_sub;
  };
  struct UniFanout {
    enum class Kind : uint8_t { kUnknown, kControl, kSubgroup } kind = Kind::kUnknown;
    bool fin_rx = false;
    MoqSubgroupHeader hdr;
    moq_detail::MoqReadBuffer buf;
    std::vector<std::pair<uint64_t, uint64_t>> targets;
  };
  struct ReqStream {
    enum class Role : uint8_t { kUnparsed, kSubNs, kPubNs, kSubVideo, kSubData };
    Role role = Role::kUnparsed;
    bool fin_rx = false;
    MoqtTrackNamespace ns;
    SpatialLayer video_layer = kHighL;
    moq_detail::MoqReadBuffer rx_buf;
  };
  struct PeerSession {
    uint64_t session_id = 0, pub_tag = 0, srv_ctrl_sid = 0;
    uint64_t next_srv_req_id = 1, next_alias = 100;
    uint64_t up_low_alias = 1, up_high_alias = 2, dd_alias = kDnDataA;
    bool is_wt = false, authed = false, setup_rx = false, is_video_pub = false;
    bool has_data_sub = false, has_low = false, has_high = false;
    std::shared_ptr<QuicServerSessionHandle> quic;
    std::optional<uint64_t> cli_ctrl_sid, up_low_sid, up_high_sid;
    moq_detail::MoqtReqTracker bidi;
    std::string room_id, peer_id;
    MoqtTrackNamespace video_ns;
    std::map<uint64_t, moq_detail::MoqReadBuffer> up_sub_bufs;
    std::map<uint64_t, MoqtTrackNamespace> pub_ns, sub_ns_pfxs;
    uint64_t largest_grp[2]{0, 0};
    Timestamp first_media = Timestamp::MinusInfinity(), last_low = Timestamp::MinusInfinity();
    Timestamp last_high = Timestamp::MinusInfinity(), last_kf_req = Timestamp::MinusInfinity();
    std::map<MoqtTrackNamespace, DownstreamGroup> video_subs;
    std::map<uint64_t, ReqStream> req_streams;
    std::map<uint64_t, UniFanout> uni_streams;
  };
  explicit State(std::string ip) : clock(Clock::GetRealTimeClock()), bind_ip(std::move(ip)),
        net_queue(std::make_unique<TaskQueueBoost>("moq-relay", TaskQueuePriority::kHigh)),
        quic_server(std::make_unique<AsioQuicServer>(clock, net_queue.get(), this, bind_ip,
            std::vector<std::string>{kMoqtDraft17Alpn, kHttp3Alpn})),
        safety(PendingTaskSafetyFlag::CreateDetached()) {}
  static uint64_t AllocReqId(PeerSession* p) {
    const uint64_t id = p->next_srv_req_id;
    p->next_srv_req_id += 2;
    return id;
  }
  std::string ReqToken() const {
    std::lock_guard<std::mutex> lock(auth_mu);
    return req_tok_;
  }
  PeerSession* FindPeer(uint64_t sid) {
    const auto it = sessions.find(sid);
    return it != sessions.end() ? it->second.get() : nullptr;
  }
  template <typename H3Fn, typename PeerFn>
  void Route(uint64_t sid, H3Fn&& on_h3, PeerFn&& on_peer) {
    if (auto it = h3_conns.find(sid); it != h3_conns.end()) {
      on_h3(*it->second);
    } else if (PeerSession* p = FindPeer(sid)) {
      on_peer(p);
    }
  }
  template <typename M, typename K> static void UnindexSet(M& m, const K& k, uint64_t sid) {
    if (auto it = m.find(k); it != m.end()) {
      it->second.erase(sid);
      EraseIf(it->second.empty(), m, it);
    }
  }
  void SetPeerRoom(PeerSession* p, std::string new_room) {
    if (p->room_id != new_room) {
      UnindexSet(room_sids, p->room_id, p->session_id);
      p->room_id = std::move(new_room);
      room_sids[p->room_id].insert(p->session_id);
    }
  }
  void LearnRoom(PeerSession* p, const MoqtTrackNamespace& ns) {
    if (p->room_id.empty() && ns.fields.size() >= 2 && ns.fields[0] == "rtc") {
      SetPeerRoom(p, ns.fields[1]);
    }
  }
  void UnindexVideoSub(uint64_t sid, const MoqtTrackNamespace& ns) { UnindexSet(vns_subs, ns,
      sid); }
  void ResetUpSubs(PeerSession* p) {
    p->is_video_pub = false;
    for (auto* slot : {&p->up_low_sid, &p->up_high_sid}) {
      if (slot->has_value()) {
        QuicResetIf(p->quic, **slot, 0);
        p->up_sub_bufs.erase(**slot);
        slot->reset();
      }
    }
  }
  void ResetTargets(const std::vector<std::pair<uint64_t, uint64_t>>& targets, uint64_t err) {
    for (const auto& [sub_sid, down_sid] : targets) {
      if (PeerSession* sub = FindPeer(sub_sid); sub && sub->quic) {
        sub->quic->ResetStream(down_sid, err);
      }
    }
  }
  static void OpenTarget(UniFanout* fan, uint64_t sub_sid, QuicServerSessionHandle* q,
                               MoqSubgroupHeader dhdr, uint64_t alias, int64_t order) {
    const uint64_t dsid = q->OpenUnidirectionalStream(dhdr.publisher_priority, order);
    dhdr.track_alias = alias;
    q->WriteStream(dsid, dhdr.Encode(), false);
    fan->targets.emplace_back(sub_sid, dsid);
  }
  bool IsNsPublished(const MoqtTrackNamespace& full_ns) const {
    for (const auto& [_, s] : sessions) {
      for (const auto& [__, ns] : s->pub_ns) {
        if (ns == full_ns) {
          return true;
        }
      }
    }
    return false;
  }
  PeerSession* NewestPub(const MoqtTrackNamespace& ns) {
    for (auto it = sessions.rbegin(); it != sessions.rend(); ++it) {
      if (it->second->is_video_pub && it->second->video_ns == ns && it->second->quic) {
        return it->second.get();
      }
    }
    return nullptr;
  }
  void DropPeer(uint64_t sid, uint64_t err) {
    const uint64_t code = err != kErrNo ? err : kErrViol;
    auto q = FindPeer(sid) ? FindPeer(sid)->quic : nullptr;
    OnServerSessionDisconnected(sid, int(code));
    QuicCloseIf(q, code);
  }
  void ArmSwitch(DownstreamGroup* grp, const MoqtTrackNamespace& ns, SpatialLayer layer) {
    grp->tgt_l = layer;
    grp->wait_sw = true;
    const size_t idx = layer == kHighL ? 1 : 0;
    if (PeerSession* pub_p = NewestPub(ns)) {
      grp->sw_min_g[idx] = pub_p->largest_grp[idx] + 1;
    }
  }
  void SupersedePubs(PeerSession* new_pub, const MoqtTrackNamespace& published_ns) {
    std::vector<std::pair<uint64_t, uint64_t>> stale_resets;
    for (auto& [oid, other] : sessions) {
      if (oid == new_pub->session_id) {
        continue;
      }
      for (auto it = other->pub_ns.begin(); it != other->pub_ns.end();) {
        const bool same_vid = new_pub->is_video_pub && it->second.fields.size() >= 4 &&
            it->second.fields[3] == "video" && other->video_ns == new_pub->video_ns;
        it = (it->second == published_ns || same_vid) ? other->pub_ns.erase(it) : std::next(it);
      }
      if (new_pub->is_video_pub && other->is_video_pub && other->video_ns == new_pub->video_ns) {
        ResetUpSubs(other.get());
        other->video_ns = {};
        for (auto& [_, fan] : other->uni_streams) {
          if (fan.kind == UniFanout::Kind::kSubgroup && fan.hdr.track_alias != kUpDataA) {
            stale_resets.insert(stale_resets.end(), fan.targets.begin(), fan.targets.end());
            fan.targets.clear();
          }
        }
      }
    }
    ResetTargets(stale_resets, 0);
    if (new_pub->is_video_pub && vns_subs.count(new_pub->video_ns)) {
      for (uint64_t sub_id : vns_subs[new_pub->video_ns]) {
        if (PeerSession* sub = FindPeer(sub_id); sub && sub->video_subs.count(new_pub->video_ns)) {
          auto& grp = sub->video_subs[new_pub->video_ns];
          grp.sw_min_g[0] = grp.sw_min_g[1] = 0;
        }
      }
    }
  }
  void BcastNs(uint64_t origin_sid, const MoqtTrackNamespace& full_ns, bool is_done) {
    for (auto& [oid, other] : sessions) {
      if (oid != origin_sid && other->quic) {
        for (const auto& [sub_sid, pfx] : other->sub_ns_pfxs) {
          if (full_ns.StartsWith(pfx)) {
            other->quic->WriteStream(
                sub_sid, moq_detail::EncodeMoqtNamespace(full_ns.SuffixAfter(pfx), is_done), false);
          }
        }
      }
    }
  }
  void OpenUpSubs(PeerSession* pub) {
    if (!pub || !pub->quic || pub->up_high_sid.has_value()) {
      return;
    }
    auto open_one = [&](const char* name, uint8_t prio) {
      const uint64_t sid = pub->quic->OpenBidirectionalStream();
      pub->up_sub_bufs[sid] = {};
      pub->quic->WriteStream(sid,
          moq_detail::EncodeMoqtSubscribe(AllocReqId(pub), pub->video_ns, name, prio,
                                          MoqFilterType::kNextGroupStart, uint8_t{1}), false);
      return sid;
    };
    pub->up_low_sid = open_one("video/low", 16);
    pub->up_high_sid = open_one("video/high", 32);
  }
  void FwdNewGrp(const MoqtTrackNamespace& target_ns, SpatialLayer layer) {
    PeerSession* p = NewestPub(target_ns);
    const Timestamp now = clock->CurrentTime();
    if (!p || (p->last_kf_req.IsFinite() && (now - p->last_kf_req) < TimeDelta::Millis(80))) {
      return;
    }
    if (const auto opt_sid = layer == kLowL ? p->up_low_sid : p->up_high_sid) {
      p->last_kf_req = now;
      const uint64_t ngr = std::min(p->largest_grp[layer == kHighL ? 1 : 0], kMaxVarInt - 1) + 1;
      p->quic->WriteStream(*opt_sid, moq_detail::EncodeMoqtReqUpdate(AllocReqId(p), std::nullopt,
          ngr), false);
    }
  }
  void OnUpResp(PeerSession* p, uint64_t sid, U8View data, bool fin) {
    const uint64_t psid = p->session_id;
    const bool ok = moq_detail::DrainMoqtCtrl(&p->up_sub_bufs[sid], data, kMaxCtrlBuf,
        [&](const MoqControlMessage& msg) {
          if (msg.type == MoqCtrlT::kSubscribeOk) {
            (p->up_low_sid == sid ? p->up_low_alias : p->up_high_alias) = msg.track_alias;
          }
          return true;
        }, [&](uint64_t err) { DropPeer(psid, err); });
    EraseIf(ok && fin && FindPeer(psid), p->up_sub_bufs, sid);
  }
  void OnCtrlBytes(PeerSession* peer, moq_detail::MoqReadBuffer* buf) {
    const uint64_t sid_self = peer->session_id;
    moq_detail::DrainMoqtCtrl(buf, {}, 0, [&](const MoqControlMessage& msg) {
          if (msg.type == MoqCtrlT::kSetup && !peer->setup_rx) {
            std::vector<U8Vec> setup_tokens;
            for (const auto& opt : msg.setup_options) {
              if (peer->is_wt &&
                  (opt.type == kMoqtSetupOptionAuthority || opt.type == kMoqtSetupOptionPath)) {
                DropPeer(sid_self, opt.type == kMoqtSetupOptionAuthority
                                            ? kMoqtErrInvalidAuthority : kMoqtErrInvalidPath);
                return false;
              }
              PushIf(opt.type == kMoqtSetupOptionAuthToken, setup_tokens, opt.bytes_value);
            }
            const std::string req_tok = ReqToken();
            if (!req_tok.empty() && !setup_tokens.empty() &&
                !moq_detail::VerifyMoqtAuthTokens(setup_tokens, req_tok)) {
              DropPeer(sid_self, kErrUnauth);
              return false;
            }
            peer->authed = peer->authed || req_tok.empty() || !setup_tokens.empty();
            peer->setup_rx = true;
            std::vector<std::pair<uint64_t, bool>> reqs, unis;
            for (const auto& [rsid, rst] : peer->req_streams) {
              if (!rst.rx_buf.Empty() || rst.fin_rx) {
                reqs.emplace_back(rsid, rst.fin_rx);
              }
            }
            for (const auto& [rsid, rfin] : reqs) {
              if (PeerSession* p = FindPeer(sid_self)) {
                OnReqBytes(p, rsid, {}, rfin);
              }
            }
            if (PeerSession* p2 = FindPeer(sid_self)) {
              for (const auto& [usid, fan] : p2->uni_streams) {
                if (fan.kind == UniFanout::Kind::kUnknown && !fan.buf.Empty()) {
                  unis.emplace_back(usid, fan.fin_rx);
                }
              }
              for (const auto& [usid, ufin] : unis) {
                if (PeerSession* p = FindPeer(sid_self)) {
                  OnUniBytes(p, usid, {}, ufin);
                }
              }
            }
            return FindPeer(sid_self) != nullptr;
          }
          if (msg.type != MoqCtrlT::kGoaway || !peer->setup_rx || !msg.new_session_uri.empty()) {
            DropPeer(sid_self, kErrViol);
            return false;
          }
          return true;
        }, [&](uint64_t err) { DropPeer(sid_self, err); });
  }
  void RmReqSt(PeerSession* peer, uint64_t sid) {
    peer->up_sub_bufs.erase(sid);
    peer->sub_ns_pfxs.erase(sid);
    if (auto pit = peer->pub_ns.find(sid); pit != peer->pub_ns.end()) {
      const MoqtTrackNamespace ns = pit->second;
      peer->pub_ns.erase(pit);
      if (ns.fields.size() >= 4 && ns.fields[3] == "video") {
        ResetUpSubs(peer);
      }
      if (!IsNsPublished(ns)) {
        BcastNs(peer->session_id, ns, true);
      }
    }
    const auto rit = peer->req_streams.find(sid);
    if (rit == peer->req_streams.end()) {
      return;
    }
    if (rit->second.role == ReqStream::Role::kSubVideo) {
      if (auto git = peer->video_subs.find(rit->second.ns); git != peer->video_subs.end()) {
        if (git->second.low_sub && git->second.low_sub->bidi_sid == sid) {
          git->second.low_sub.reset();
        }
        if (git->second.high_sub && git->second.high_sub->bidi_sid == sid) {
          git->second.high_sub.reset();
        }
        if (!git->second.low_sub && !git->second.high_sub) {
          const MoqtTrackNamespace erased_ns = git->first;
          peer->video_subs.erase(git);
          UnindexVideoSub(peer->session_id, erased_ns);
        }
      }
    } else if (rit->second.role == ReqStream::Role::kSubData) {
      peer->has_data_sub = false;
    }
    peer->req_streams.erase(rit);
  }
  void OnReqBytes(PeerSession* peer, uint64_t sid, U8View data, bool fin) {
    if (!peer->req_streams.count(sid) && peer->req_streams.size() >= kMaxReqStreams) {
      QuicResetIf(peer->quic, sid, kErrViol);
      return;
    }
    auto& rst = peer->req_streams[sid];
    rst.fin_rx = rst.fin_rx || fin;
    if (!rst.rx_buf.Append(data, kMaxCtrlBuf)) {
      rst.rx_buf.Clear();
      DropPeer(peer->session_id, kErrViol);
      return;
    }
    if (!peer->setup_rx) {
      return;
    }
    const std::string req_tok = ReqToken();
    const uint64_t psid = peer->session_id;
    moq_detail::DrainMoqtCtrl(&rst.rx_buf, {}, 0, [&](const MoqControlMessage& msg) {
          uint64_t err = kErrViol;
          if (!req_tok.empty() && !peer->authed) {
            if (msg.parameters.authorization_tokens.empty() ||
                !moq_detail::VerifyMoqtAuthTokens(msg.parameters.authorization_tokens, req_tok)) {
              DropPeer(psid, kErrUnauth);
              return false;
            }
            peer->authed = true;
          }
          if (!peer->bidi.Accept(msg, true, rst.role == ReqStream::Role::kUnparsed, &err)) {
            DropPeer(psid, err);
            return false;
          }
          if (msg.type == MoqCtrlT::kSubscribeNamespace) {
            rst.role = ReqStream::Role::kSubNs;
            rst.ns = peer->sub_ns_pfxs[sid] = msg.track_namespace;
            LearnRoom(peer, msg.track_namespace);
            auto resp = moq_detail::EncodeMoqtSimple(MoqCtrlT::kRequestOk);
            std::set<MoqtTrackNamespace> emitted;
            for (const auto& [oid, other] : sessions) {
              if (oid != psid) {
                for (const auto& [_, full_ns] : other->pub_ns) {
                  if (full_ns.StartsWith(msg.track_namespace) && emitted.insert(full_ns).second) {
                    const auto enc = moq_detail::EncodeMoqtNamespace(
                        full_ns.SuffixAfter(msg.track_namespace), false);
                    resp.insert(resp.end(), enc.begin(), enc.end());
                  }
                }
              }
            }
            peer->quic->WriteStream(sid, resp, false);
          } else if (msg.type == MoqCtrlT::kPublishNamespace) {
            rst.role = ReqStream::Role::kPubNs;
            rst.ns = peer->pub_ns[sid] = msg.track_namespace;
            if (msg.track_namespace.fields.size() >= 3 && msg.track_namespace.fields[0] == "rtc") {
              SetPeerRoom(peer, msg.track_namespace.fields[1]);
              peer->peer_id = msg.track_namespace.fields[2];
            }
            if (msg.track_namespace.fields.size() >= 4 &&
                msg.track_namespace.fields[3] == "video") {
              peer->video_ns = MoqtTrackNamespace::MakePeerNamespace(peer->room_id, peer->peer_id);
              peer->is_video_pub = true;
            }
            SupersedePubs(peer, msg.track_namespace);
            peer->quic->WriteStream(
                sid, moq_detail::EncodeMoqtSimple(MoqCtrlT::kRequestOk), false);
            if (peer->is_video_pub) {
              OpenUpSubs(peer);
              if (vns_subs.count(peer->video_ns)) {
                for (uint64_t sub_id : vns_subs[peer->video_ns]) {
                  PeerSession* sp = sub_id != psid ? FindPeer(sub_id) : nullptr;
                  if (sp && sp->video_subs.count(peer->video_ns)) {
                    FwdNewGrp(peer->video_ns, sp->video_subs[peer->video_ns].tgt_l);
                    break;
                  }
                }
              }
            }
            BcastNs(psid, msg.track_namespace, false);
          } else if (msg.type == MoqCtrlT::kSubscribe) {
            rst.ns = msg.track_namespace;
            LearnRoom(peer, msg.track_namespace);
            if (msg.track_name.rfind("data", 0) == 0) {
              rst.role = ReqStream::Role::kSubData;
              peer->has_data_sub = true;
              peer->dd_alias = kDnDataA;
              peer->quic->WriteStream(sid, moq_detail::EncodeMoqtSubscribeOk(peer->dd_alias),
                  false);
            } else {
              rst.role = ReqStream::Role::kSubVideo;
              const auto layer = msg.track_name == "video/low" ? kLowL : kHighL;
              rst.video_layer = layer;
              const uint8_t fwd = msg.parameters.forward.value_or(1);
              const uint64_t alias = ++peer->next_alias;
              auto& grp = peer->video_subs[msg.track_namespace];
              vns_subs[msg.track_namespace].insert(psid);
              grp.target_ns = msg.track_namespace;
              (layer == kLowL ? grp.low_sub : grp.high_sub) =
                  LayerSubInfo{sid, alias, layer, fwd};
              if (fwd == 1) {
                grp.tgt_l = layer;
                if (!grp.low_sub || !grp.high_sub) {
                  grp.act_l = layer;
                } else if (grp.act_l != layer) {
                  ArmSwitch(&grp, msg.track_namespace, layer);
                }
              }
              peer->quic->WriteStream(sid, moq_detail::EncodeMoqtSubscribeOk(alias), false);
              if (fwd == 1 || msg.parameters.new_group_request.has_value()) {
                FwdNewGrp(msg.track_namespace, layer);
              }
            }
          } else if (msg.type == MoqCtrlT::kRequestUpdate) {
            peer->quic->WriteStream(
                sid, moq_detail::EncodeMoqtSimple(MoqCtrlT::kRequestOk), false);
            if (rst.role == ReqStream::Role::kSubVideo && peer->video_subs.count(rst.ns)) {
              auto& grp = peer->video_subs[rst.ns];
              const SpatialLayer ul = rst.video_layer;
              auto& slot = ul == kLowL ? grp.low_sub : grp.high_sub;
              if (slot && msg.parameters.forward.has_value()) {
                slot->forward = *msg.parameters.forward;
                if (slot->forward == 1 && grp.tgt_l != ul) {
                  ArmSwitch(&grp, rst.ns, ul);
                  FwdNewGrp(rst.ns, ul);
                }
              }
              if (msg.parameters.new_group_request && (!slot || slot->forward == 1)) {
                FwdNewGrp(rst.ns, ul);
              }
            }
          }
          return true;
        }, [&](uint64_t err) { DropPeer(psid, err); });
  }
  void OnUniBytes(PeerSession* pub, uint64_t sid, U8View data, bool fin) {
    if (!pub->uni_streams.count(sid) && pub->uni_streams.size() >= kMaxUniStreams) {
      QuicStopIf(pub->quic, sid, kErrViol);
      return;
    }
    auto& fan = pub->uni_streams[sid];
    fan.fin_rx = fan.fin_rx || fin;
    U8View fwd_payload = data;
    if (fan.kind == UniFanout::Kind::kUnknown) {
      if (!fan.buf.Append(data, kMaxCtrlBuf)) {
        fan.buf.Clear();
        DropPeer(pub->session_id, kErrViol);
        return;
      }
      if (!pub->setup_rx && moq_detail::PeekMoqtUniType(fan.buf.View()) == MoqUniC::kSubgroup) {
        if (fan.buf.Size() > kMaxPreSetupUniBytes) {
          QuicStopIf(pub->quic, sid, 0x02);
          pub->uni_streams.erase(sid);
        }
        return;
      }
      size_t hdr_cons = 0;
      bool erase = false;
      const auto cls = moq_detail::StepMoqtUni(&fan.buf, fan.fin_rx, false, &pub->cli_ctrl_sid,
                                               sid, &fan.hdr, &erase);
      if (cls == MoqUniC::kNeedMore) {
        EraseIf(erase, pub->uni_streams, sid);
        return;
      }
      if (cls == MoqUniC::kError) {
        DropPeer(pub->session_id, kErrViol);
        return;
      }
      if (cls == MoqUniC::kControl) {
        fan.kind = UniFanout::Kind::kControl;
        OnCtrlBytes(pub, &fan.buf);
        return;
      }
      if (!pub->authed) {
        DropPeer(pub->session_id, kErrUnauth);
        return;
      }
      bool dummy_v = false;
      auto hdr = MoqSubgroupHeader::Decode(fan.buf.View(), &hdr_cons, &dummy_v);
      fan.kind = UniFanout::Kind::kSubgroup;
      if (hdr->track_alias == kUpDataA) {
        MoqSubgroupHeader dhdr = *hdr;
        dhdr.group_id = RemapDataGid(pub->pub_tag, hdr->group_id);
        const int64_t order = (int64_t{1} << 50) - int64_t(std::min(dhdr.group_id, kMaxSafeGrp));
        if (room_sids.count(pub->room_id)) {
          for (uint64_t oid : room_sids[pub->room_id]) {
            PeerSession* sp = oid != pub->session_id ? FindPeer(oid) : nullptr;
            if (sp && sp->quic && sp->authed && sp->has_data_sub) {
              OpenTarget(&fan, oid, sp->quic.get(), dhdr, sp->dd_alias, order);
            }
          }
        }
        fwd_payload = fan.buf.View().subview(hdr_cons);
      } else if (!pub->is_video_pub || (hdr->track_alias != pub->up_low_alias &&
                  hdr->track_alias != pub->up_high_alias)) {
        fan.buf.Clear();
        QuicStopIf(pub->quic, sid, 0);
        EraseIf(fan.fin_rx, pub->uni_streams, sid);
        return;
      } else {
        const Timestamp now = clock->CurrentTime();
        if (!pub->first_media.IsFinite()) {
          pub->first_media = now;
        }
        const auto slayer = hdr->track_alias == pub->up_low_alias ? kLowL : kHighL;
        const size_t lidx = slayer == kHighL ? 1 : 0;
        pub->largest_grp[lidx] =
            std::max(pub->largest_grp[lidx], std::min(hdr->group_id, kMaxVarInt - 1));
        (slayer == kLowL ? pub->has_low : pub->has_high) = true;
        (slayer == kLowL ? pub->last_low : pub->last_high) = now;
        const bool low_alive = pub->has_low && (now - pub->last_low) < TimeDelta::Millis(350);
        const bool high_alive =
            (!pub->has_high && (now - pub->first_media) < TimeDelta::Millis(200)) ||
            (pub->has_high && (now - pub->last_high) < TimeDelta::Millis(350));
        auto detach = [&](uint64_t sub_sid, QuicServerSessionHandle* q,
                          std::optional<SpatialLayer> keep, uint64_t rcode) {
          for (auto& [isid, ifan] : pub->uni_streams) {
            const auto ilayer = ifan.hdr.track_alias == pub->up_low_alias ? kLowL : kHighL;
            if (isid == sid || ifan.kind != UniFanout::Kind::kSubgroup ||
                ifan.hdr.track_alias == kUpDataA || (keep && ilayer == *keep)) { continue; }
            for (auto tit = ifan.targets.begin(); tit != ifan.targets.end();) {
              if (tit->first == sub_sid) {
                QuicResetIf(q, tit->second, rcode);
                tit = ifan.targets.erase(tit);
              } else {
                ++tit;
              }
            }
          }
        };
        auto commit = [&](DownstreamGroup* sub, uint64_t oid, QuicServerSessionHandle* q,
                          SpatialLayer next_l, bool clr_wait) {
          sub->act_l = next_l;
          sub->wait_sw = clr_wait ? false : sub->wait_sw;
          sub->sw_min_g[next_l == kHighL ? 1 : 0] = hdr->group_id;
          detach(oid, q, next_l, 0);
        };
        if (vns_subs.count(pub->video_ns)) {
          for (uint64_t oid : vns_subs[pub->video_ns]) {
            PeerSession* sp = oid != pub->session_id ? FindPeer(oid) : nullptr;
            if (!sp || !sp->quic || !sp->authed || !sp->video_subs.count(pub->video_ns)) {
              continue;
            }
            auto& sub = sp->video_subs[pub->video_ns];
            if (sp->quic->GetCongestionSnapshot().unsent_stream_bytes.bytes() > kSlowMaxUnsent) {
              detach(oid, sp->quic.get(), std::nullopt, 0x02);
              if (sp->quic->GetCongestionSnapshot().unsent_stream_bytes.bytes() > kSlowMaxUnsent) {
                FwdNewGrp(pub->video_ns, sub.tgt_l);
                continue;
              }
            }
            const bool sw_ready = sub.wait_sw && slayer == sub.tgt_l && ((hdr->subgroup_id == 0 &&
                (hdr->group_id >= sub.sw_min_g[lidx] || hdr->group_id <= 1)) || (hdr->subgroup_id
                > 0 && sub.sw_min_g[lidx] > 0 && hdr->group_id >= sub.sw_min_g[lidx]));
            if (sw_ready) {
              commit(&sub, oid, sp->quic.get(), sub.tgt_l, true);
            } else if (sub.tgt_l == kHighL && !high_alive &&
                       sub.act_l == kHighL && slayer == kLowL && hdr->subgroup_id == 0) {
              commit(&sub, oid, sp->quic.get(), kLowL, false);
            } else if (sub.tgt_l == kHighL && sub.act_l == kLowL && !sub.wait_sw &&
                       slayer == kHighL && hdr->subgroup_id == 0) {
              commit(&sub, oid, sp->quic.get(), kHighL, false);
            }
            const bool lmatch = slayer == sub.act_l || (sub.act_l == kLowL && !low_alive && slayer
                == kHighL) || (sub.act_l == kHighL && !high_alive && slayer == kLowL);
            const auto& pslot = slayer == kLowL ? sub.low_sub : sub.high_sub;
            const auto& slot = pslot ? pslot : (sub.high_sub ? sub.high_sub : sub.low_sub);
            if (!lmatch || (hdr->subgroup_id > 0 && hdr->group_id < sub.sw_min_g[lidx]) ||
                !slot) { continue; }
            const int64_t order = int64_t(std::min(hdr->group_id, kMaxSafeGrp) * 100ULL) + 50 -
                                  int64_t(std::min(hdr->subgroup_id, kMaxSafeSg));
            OpenTarget(&fan, oid, sp->quic.get(), *hdr, slot->down_alias, order);
          }
        }
        fwd_payload = fan.buf.View().subview(hdr_cons);
      }
    } else if (fan.kind == UniFanout::Kind::kControl) {
      if (fan.fin_rx || !fan.buf.Append(data, kMaxCtrlBuf)) {
        fan.buf.Clear();
        DropPeer(pub->session_id, kErrViol);
      } else {
        OnCtrlBytes(pub, &fan.buf);
      }
      return;
    }
    if (!fwd_payload.empty() || fan.fin_rx) {
      const bool is_media = fan.kind == UniFanout::Kind::kSubgroup &&
                            fan.hdr.track_alias != kUpDataA;
      for (auto tit = fan.targets.begin(); tit != fan.targets.end();) {
        PeerSession* sp = FindPeer(tit->first);
        if (!sp || !sp->quic) {
          tit = fan.targets.erase(tit);
        } else if (is_media &&
                   sp->quic->GetCongestionSnapshot().unsent_stream_bytes.bytes() > kSlowMaxUnsent) {
          sp->quic->ResetStream(tit->second, 0x02);
          tit = fan.targets.erase(tit);
          FwdNewGrp(pub->video_ns, fan.hdr.track_alias == 1 ? kLowL : kHighL);
        } else {
          sp->quic->WriteStream(tit->second, fwd_payload, fan.fin_rx);
          ++tit;
        }
      }
    }
    if (fan.kind == UniFanout::Kind::kSubgroup && !fan.buf.Empty()) {
      fan.buf.Clear();
    }
    EraseIf(fan.fin_rx, pub->uni_streams, sid);
  }
  void OnServerSessionConnected(std::shared_ptr<QuicServerSessionHandle> session) override {
    const uint64_t sid = session->session_id();
    if (session->negotiated_alpn() == kHttp3Alpn && !IsWtVirtualSessionId(sid)) {
      auto h3 = std::make_shared<Http3ServerConnection>(
          std::move(session), this, std::vector<std::string>{kMoqtDraft17Alpn},
          [this](const Http3Request& req) -> Http3Response {
            JsonObject obj;
            obj.SetString("protocol", "draft-ietf-moq-transport-17");
            obj.SetString("path", req.path);
            obj.SetUint32("http3", 1);
            obj.SetUint32("webtransport", 1);
            obj.SetUint32("active_moq_sessions", uint32_t(sessions.size()));
            const std::string json = obj.Serialize();
            return {200,
                    {{"content-type", "application/json"}, {"server", "RTCSDK-MoQ-Relay-draft17"}},
                    {json.begin(), json.end()}};
          });
      h3_conns[sid] = h3;
      h3->Start();
      return;
    }
    const std::string req_tok = ReqToken();
    auto ctx = std::make_unique<PeerSession>();
    ctx->session_id = sid;
    ctx->pub_tag = ++next_pub_tag;
    ctx->is_wt = IsWtVirtualSessionId(sid);
    ctx->authed = req_tok.empty();
    ctx->quic = std::move(session);
    ctx->srv_ctrl_sid = ctx->quic->OpenUnidirectionalStream(0, INT64_MAX);
    ctx->quic->WriteStream(ctx->srv_ctrl_sid, moq_detail::EncodeMoqtSetup("RTCSDK-Relay-moqt-17"),
                           false);
    room_sids[""].insert(sid);
    sessions.emplace(sid, std::move(ctx));
    if (!req_tok.empty()) {
      net_queue->PostDelayedTask(SafeTask(safety.flag(), [this, sid]() {
                                            if (PeerSession* p = FindPeer(sid); p && !p->authed) {
                                              DropPeer(sid, kErrUnauth);
                                            }
                                          }), TimeDelta::Millis(3000));
    }
  }
  void OnServerSessionDisconnected(uint64_t session_id, int error_code) override {
    if (auto h3_it = h3_conns.find(session_id); h3_it != h3_conns.end()) {
      auto conn = h3_it->second;
      h3_conns.erase(h3_it);
      conn->OnQuicDisconnected(error_code);
      return;
    }
    const auto it = sessions.find(session_id);
    if (it == sessions.end()) {
      return;
    }
    UnindexSet(room_sids, it->second->room_id, session_id);
    for (const auto& [ns, _] : it->second->video_subs) {
      UnindexVideoSub(session_id, ns);
    }
    std::vector<std::pair<uint64_t, uint64_t>> open_down;
    for (const auto& [_, fan] : it->second->uni_streams) {
      open_down.insert(open_down.end(), fan.targets.begin(), fan.targets.end());
    }
    std::vector<MoqtTrackNamespace> active_ns;
    for (const auto& [_, ns] : it->second->pub_ns) {
      active_ns.push_back(ns);
    }
    sessions.erase(it);
    ResetTargets(open_down, 0);
    for (const auto& ns : active_ns) {
      if (!IsNsPublished(ns)) {
        BcastNs(session_id, ns, true);
      }
    }
  }
  void OnServerStreamOpened(uint64_t sid, uint64_t st_id, bool uni) override {
    Route(sid, [&](Http3ServerConnection& h3) { h3.OnQuicStreamOpened(st_id, uni); },
          [](PeerSession*) {});
  }
  void OnServerStreamData(uint64_t sid, uint64_t st_id, U8View d, bool fin) override {
    Route(sid, [&](Http3ServerConnection& h3) { h3.OnQuicStreamData(st_id, d, fin); },
        [&](PeerSession* peer) {
          if ((st_id & 0x02u) != 0) {
            OnUniBytes(peer, st_id, d, fin);
          } else if (peer->up_sub_bufs.count(st_id)) {
            OnUpResp(peer, st_id, d, fin);
          } else {
            OnReqBytes(peer, st_id, d, fin);
          }
        });
  }
  void OnServerStreamReset(uint64_t sid, uint64_t st_id, uint64_t app_err) override {
    Route(sid, [&](Http3ServerConnection& h3) { h3.OnQuicStreamReset(st_id, app_err); },
        [&](PeerSession* peer) {
          if ((st_id & 0x02u) == 0) {
            RmReqSt(peer, st_id);
          } else if (peer->cli_ctrl_sid == st_id) {
            DropPeer(sid, kErrViol);
          } else if (auto fit = peer->uni_streams.find(st_id); fit != peer->uni_streams.end()) {
            ResetTargets(fit->second.targets, app_err);
            peer->uni_streams.erase(fit);
          }
        });
  }
  void OnServerStreamStopSending(uint64_t sid, uint64_t st_id, uint64_t app_err) override {
    Route(sid, [&](Http3ServerConnection& h3) { h3.OnQuicStreamStopSending(st_id, app_err); },
        [&](PeerSession* peer) {
          if (st_id == peer->srv_ctrl_sid) {
            DropPeer(sid, kErrViol);
          } else if ((st_id & 0x02u) == 0) {
            RmReqSt(peer, st_id);
          } else {
            for (auto& [_, pub] : sessions) {
              for (auto& [__, fan] : pub->uni_streams) {
                auto& tg = fan.targets;
                tg.erase(std::remove_if(tg.begin(), tg.end(),
                             [&](const auto& t) { return t.first == sid && t.second == st_id; }),
                         tg.end());
              }
            }
          }
        });
  }
  void OnServerDatagramReceived(uint64_t sid, U8View data) override {
    Route(sid, [&](Http3ServerConnection& h3) { h3.OnQuicDatagramReceived(data); },
        [&](PeerSession* pub) {
          bool viol = false;
          uint64_t err = kErrViol;
          auto dg = MoqtObjectDatagram::Decode(data, &viol, &err);
          if (viol) {
            DropPeer(sid, err);
          } else if (pub->setup_rx && !pub->authed) {
            DropPeer(sid, kErrUnauth);
          } else if (pub->setup_rx && dg && dg->track_alias == kUpDataA &&
                     room_sids.count(pub->room_id)) {
            const uint64_t rgid = RemapDataGid(pub->pub_tag, dg->group_id);
            for (uint64_t oid : room_sids[pub->room_id]) {
              PeerSession* sp = oid != pub->session_id ? FindPeer(oid) : nullptr;
              if (sp && sp->quic && sp->authed && sp->has_data_sub) {
                MoqtObjectDatagram ddg = *dg;
                ddg.track_alias = sp->dd_alias;
                ddg.group_id = rgid;
                sp->quic->SendDatagram(ddg.Encode());
              }
            }
          }
        });
  }
  Clock* const clock;
  std::string bind_ip, req_tok_;
  mutable std::mutex auth_mu;
  std::unique_ptr<TaskQueueBoost> net_queue;
  std::unique_ptr<AsioQuicServer> quic_server;
  uint64_t next_pub_tag = 0;
  std::map<uint64_t, std::shared_ptr<Http3ServerConnection>> h3_conns;
  std::map<uint64_t, std::unique_ptr<PeerSession>> sessions;
  std::map<std::string, std::set<uint64_t>> room_sids;
  std::map<MoqtTrackNamespace, std::set<uint64_t>> vns_subs;
  std::atomic<bool> stopped{true};
  ScopedTaskSafety safety;
};
EmbeddedMoqRelayServer::EmbeddedMoqRelayServer(std::string bind_ip)
    : s_(std::make_unique<State>(std::move(bind_ip))) {}
EmbeddedMoqRelayServer::~EmbeddedMoqRelayServer() {
  Stop();
}
bool EmbeddedMoqRelayServer::Start(uint16_t udp_port) {
  if (!s_->quic_server->Start(udp_port)) {
    RTC_LOG(kError) << "EmbeddedMoqRelayServer failed to bind UDP " << s_->bind_ip << ":"
                    << udp_port;
    return false;
  }
  s_->stopped.store(false, kMoRel);
  return true;
}
void EmbeddedMoqRelayServer::Stop() {
  bool expected = false;
  if (!s_->stopped.compare_exchange_strong(expected, true, kMoAr)) {
    return;
  }
  if (s_->quic_server) {
    s_->quic_server->Stop();
  }
  s_->net_queue->Invoke([st = s_.get()]() {
    st->safety.flag()->SetNotAlive();
    st->h3_conns.clear();
    st->sessions.clear();
    st->room_sids.clear();
    st->vns_subs.clear();
  });
  s_->net_queue->Shutdown();
}
uint16_t EmbeddedMoqRelayServer::udp_port() const {
  return s_->quic_server ? s_->quic_server->local_port() : 0;
}
std::array<uint8_t, 32> EmbeddedMoqRelayServer::certificate_sha256() const {
  return s_->quic_server ? s_->quic_server->certificate_sha256() : std::array<uint8_t, 32>{};
}
std::string EmbeddedMoqRelayServer::certificate_sha256_hex() const {
  return s_->quic_server ? s_->quic_server->certificate_sha256_hex() : std::string{};
}
void EmbeddedMoqRelayServer::SetRequiredAuthToken(std::string token) {
  std::lock_guard<std::mutex> lock(s_->auth_mu);
  s_->req_tok_ = std::move(token);
}
void EmbeddedMoqRelayServer::SetSimulatedDropRates(double rx_drop_prob, double tx_drop_prob) {
  if (s_->quic_server) {
    s_->quic_server->SetSimulatedDropRates(rx_drop_prob, tx_drop_prob);
  }
}
void EmbeddedMoqRelayServer::SetCustomQuicCongestionController(
    std::shared_ptr<IQuicCongestionControllerFactory> factory) {
  if (s_->quic_server && factory) {
    s_->quic_server->SetCongestionControllerFactory(std::move(factory));
  }
}

}  // namespace rtc
