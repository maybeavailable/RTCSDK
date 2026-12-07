#include "pc/sctp_data_channel.h"

#include <algorithm>
#include <climits>
#include <cstdlib>
#include <deque>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#elif defined(__ARM_FEATURE_CRC32)
#include <arm_acle.h>
#endif

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include "rtc_base/json_utils.h"

namespace rtc {
namespace {

constexpr uint8_t kChunkData = 0x00, kChunkInit = 0x01, kChunkInitAck = 0x02, kChunkSack = 0x03;
constexpr uint8_t kChunkHb = 0x04, kChunkHbAck = 0x05, kChunkAbort = 0x06, kChunkShut = 0x07;
constexpr uint8_t kChunkShutAck = 0x08, kChunkCookieEcho = 0x0A, kChunkCookieAck = 0x0B;
constexpr uint8_t kChunkReconfig = 0x82, kChunkFwdTsn = 0xC0;
constexpr uint8_t kFlagEnd = 0x01, kFlagBegin = 0x02, kFlagUnord = 0x04, kFlagImmSack = 0x08;
constexpr uint8_t kFlagBE = kFlagBegin | kFlagEnd, kDcepAck = 0x02, kDcepOpen = 0x03;
constexpr uint16_t kParamCookie = 0x0007, kParamSupExt = 0x8008, kParamFwdTsn = 0xC000;
constexpr uint16_t kParamOutReset = 0x000D, kParamReconfigResp = 0x0010, kDefStreams = 1024;
constexpr uint32_t kReconfigNoop = 0, kReconfigDone = 1, kReconfigInProg = 6;
constexpr uint32_t kPpidDcep = 50, kPpidStr = 51, kPpidBinPart = 52, kPpidBin = 53;
constexpr uint32_t kPpidStrPart = 54, kPpidStrEmpty = 56, kPpidBinEmpty = 57;
constexpr uint32_t kDefRwnd = 16 * 1024 * 1024, kCookieMagic = 0x5254434Bu;
constexpr size_t kMaxFrag = 1160, kMaxPkt = 1200, kMaxCwnd = 16 * 1024 * 1024;
constexpr size_t kInitCwnd = 64 * 1024, kInitSsthresh = 1024 * 1024, kMaxOutBuf = 16 * 1024 * 1024;
constexpr size_t kMaxMsg = SctpDataChannelManager::kMaxSctpMessageSize;
enum class AssocState { kClosed = 0, kCookieWait = 1, kCookieEchoed = 2, kEstablished = 3 };
using AS = AssocState;
constexpr auto kDcConn = RTC_DATA_CHANNEL_CONNECTING, kDcOpen = RTC_DATA_CHANNEL_OPEN;
constexpr auto kDcClosing = RTC_DATA_CHANNEL_CLOSING, kDcClosed = RTC_DATA_CHANNEL_CLOSED;
struct NullSctpObs final : SctpDataChannelObserver {
  bool SendSctpPacketOverDtls(ByteView) override { return false; }
  void OnSctpDataChannelState(int, const std::string&, rtc_data_channel_state_e) override {}
  void OnSctpDataChannelMessage(int, bool, std::vector<uint8_t>) override {}
} g_null_sctp_obs;
struct SignedCookie {
  struct Data {
    int64_t ts_us = 0;
    uint32_t magic = kCookieMagic, lvtag = 0, ltsn = 0, pvtag = 0, ptsn = 0, prwnd = 0, prsctp = 0;
    uint16_t pos = 0, pmis = 0, lport = 0, rport = 0;
  } d;
  uint8_t mac[32]{};
};
uint32_t SwCrc32c(uint32_t crc, const uint8_t* p, size_t len) {
  static const auto kTbl = []() {
    std::array<uint32_t, 256> t{};
    for (uint32_t i = 0; i < 256; ++i) {
      uint32_t c = i;
      for (int b = 0; b < 8; ++b)
        c = (c & 1u) ? ((c >> 1) ^ 0x82F63B78u) : (c >> 1);
      t[i] = c;
    }
    return t;
  }();
  for (size_t i = 0; i < len; ++i)
    crc = (crc >> 8) ^ kTbl[(crc ^ p[i]) & 0xFFu];
  return crc;
}
#if defined(__x86_64__) || defined(_M_X64) || defined(__ARM_FEATURE_CRC32)
uint64_t Rd64(const uint8_t* p) {
  uint64_t w;
  return std::memcpy(&w, p, 8), w;
}
#endif
#if defined(__x86_64__) || defined(_M_X64)
constexpr uint64_t CrcShift(size_t bytes) {
  uint32_t c = 0x80000000u;
  for (size_t i = 0; i < bytes * 8 - 32; ++i)
    c = (c & 1u) ? ((c >> 1) ^ 0x82F63B78u) : (c >> 1);
  return uint64_t{c} << 1;
}
__attribute__((target("sse4.2,pclmul"))) uint32_t HwCrc32c(uint32_t crc, const uint8_t* p,
    size_t len) {
  constexpr size_t kLBig = 384, kBBig = kLBig * 3, kL = 80, kB = kL * 3;
  static constexpr uint64_t kS2Big = CrcShift(2 * kLBig), kS1Big = CrcShift(kLBig);
  static constexpr uint64_t kS2 = CrcShift(2 * kL), kS1 = CrcShift(kL);
  uint64_t c0 = crc;
  for (; len >= kBBig; p += kBBig, len -= kBBig) {
    uint64_t c1 = 0, c2 = 0;
    for (size_t i = 0; i < kLBig; i += 8) {
      c0 = _mm_crc32_u64(c0, Rd64(p + i));
      c1 = _mm_crc32_u64(c1, Rd64(p + kLBig + i));
      c2 = _mm_crc32_u64(c2, Rd64(p + 2 * kLBig + i));
    }
    const __m128i m0 = _mm_clmulepi64_si128(_mm_cvtsi64_si128(c0), _mm_cvtsi64_si128(kS2Big), 0);
    const __m128i m1 = _mm_clmulepi64_si128(_mm_cvtsi64_si128(c1), _mm_cvtsi64_si128(kS1Big), 0);
    c0 = _mm_crc32_u64(0, uint64_t(_mm_cvtsi128_si64(_mm_xor_si128(m0, m1)))) ^ c2;
  }
  for (; len >= kB; p += kB, len -= kB) {
    uint64_t c1 = 0, c2 = 0;
    for (size_t i = 0; i < kL; i += 8) {
      c0 = _mm_crc32_u64(c0, Rd64(p + i));
      c1 = _mm_crc32_u64(c1, Rd64(p + kL + i));
      c2 = _mm_crc32_u64(c2, Rd64(p + 2 * kL + i));
    }
    const __m128i m0 = _mm_clmulepi64_si128(_mm_cvtsi64_si128(c0), _mm_cvtsi64_si128(kS2), 0);
    const __m128i m1 = _mm_clmulepi64_si128(_mm_cvtsi64_si128(c1), _mm_cvtsi64_si128(kS1), 0);
    c0 = _mm_crc32_u64(0, uint64_t(_mm_cvtsi128_si64(_mm_xor_si128(m0, m1)))) ^ c2;
  }
  for (; len >= 8; p += 8, len -= 8) {
    c0 = _mm_crc32_u64(c0, Rd64(p));
  }
  return len ? SwCrc32c(uint32_t(c0), p, len) : uint32_t(c0);
}
__attribute__((target("sse4.2,pclmul"))) uint32_t HwPktCrc32c(const uint8_t* p, size_t len) {
  const uint32_t c = _mm_crc32_u32(uint32_t(_mm_crc32_u64(0xFFFFFFFFu, Rd64(p))), 0);
  return ~HwCrc32c(c, p + 12, len - 12);
}
bool HasHwCrc() {
  static const bool kOk = __builtin_cpu_supports("sse4.2") && __builtin_cpu_supports("pclmul");
  return kOk;
}
#elif defined(__ARM_FEATURE_CRC32)
uint32_t ArmCrc32c(uint32_t crc, const uint8_t* p, size_t len) {
  for (; len >= 8; p += 8, len -= 8)
    crc = __crc32cd(crc, Rd64(p));
  while (len-- > 0)
    crc = __crc32cb(crc, *p++);
  return crc;
}
#endif
uint32_t CrcUpdate(uint32_t crc, const uint8_t* p, size_t len) {
#if defined(__x86_64__) || defined(_M_X64)
  if (HasHwCrc())
    return HwCrc32c(crc, p, len);
#elif defined(__ARM_FEATURE_CRC32)
  return ArmCrc32c(crc, p, len);
#endif
  return SwCrc32c(crc, p, len);
}
struct ChunkBuilder {
  std::vector<uint8_t> buf;
  explicit ChunkBuilder(uint8_t t, uint8_t f = 0) : buf{t, f, 0, 0} {}
  ChunkBuilder& U16(uint16_t v) {
    uint8_t b[2];
    return Wr16(b, v), buf.insert(buf.end(), b, b + 2), *this;
  }
  ChunkBuilder& U32(uint32_t v) {
    uint8_t b[4];
    return Wr32(b, v), buf.insert(buf.end(), b, b + 4), *this;
  }
  ChunkBuilder& Bytes(const void* p, size_t n) {
    if (n > 0)
      buf.insert(buf.end(), static_cast<const uint8_t*>(p), static_cast<const uint8_t*>(p) + n);
    return *this;
  }
  ChunkBuilder& InitBody(uint32_t vtag, uint32_t rwnd, uint16_t os, uint32_t tsn, const void* ck =
      nullptr, size_t ck_len = 0) {
    U32(vtag).U32(rwnd).U16(os).U16(kDefStreams).U32(tsn);
    if (ck && ck_len > 0)
      U16(kParamCookie).U16(uint16_t(4 + ck_len)).Bytes(ck, ck_len);
    U16(kParamFwdTsn).U16(4).U16(kParamSupExt).U16(6);
    return buf.insert(buf.end(), {kChunkReconfig, kChunkFwdTsn, 0, 0}), *this;
  }
  const std::vector<uint8_t>& Finish(size_t trim = 0) {
    return Wr16(buf.data() + 2, uint16_t(buf.size() - trim)), buf.resize((buf.size()
        + 3u) & ~size_t{3}, 0), buf;
  }
};
void SealPacket(uint16_t sport, uint16_t dport, uint32_t vtag, std::vector<uint8_t>* pkt) {
  Wr16(pkt->data(), sport), Wr16(pkt->data() + 2, dport);
  Wr32(pkt->data() + 4, vtag);
  const uint32_t crc = ComputeSctpPacketCrc32c(*pkt);
  for (int i = 0; i < 4; ++i)
    (*pkt)[8 + i] = uint8_t((crc >> (i * 8)) & 0xFFu);
}
struct InitParsed {
  uint32_t tag = 0, rwnd = 0, tsn = 0;
  uint16_t os = 0, mis = 0;
  bool prsctp = false;
  std::vector<uint8_t> cookie;
};
bool ParseInit(ByteView body, bool want_ck, InitParsed* out) {
  if (body.size() < 16)
    return false;
  *out = {Rd32(body.data()), Rd32(body.data() + 4), Rd32(body.data() + 12), Rd16(body.data() + 8),
      Rd16(body.data() + 10), false, {}};
  if (out->tag == 0 || out->os == 0 || out->mis == 0)
    return false;
  for (size_t off = 16; off + 4 <= body.size();) {
    const uint16_t pt = Rd16(body.data() + off), pl = Rd16(body.data() + off + 2);
    if (pl < 4 || off + pl > body.size())
      break;
    if (pt == kParamCookie && want_ck && pl > 4 && pl <= 1024)
      out->cookie.assign(body.data() + off + 4, body.data() + off + pl);
    else if (pt == kParamFwdTsn)
      out->prsctp = true;
    else if (pt == kParamSupExt)
      out->prsctp |= std::find(body.data() + off + 4, body.data() + off + pl,
          kChunkFwdTsn) != body.data() + off + pl;
    off += (size_t{pl} + 3u) & ~size_t{3};
  }
  return !want_ck || !out->cookie.empty();
}
struct ChannelEntry {
  int cid = 0;
  DataChannelConfig cfg;
  std::optional<uint16_t> sid;
  rtc_data_channel_state_e state = kDcConn;
  bool open_sent = false, open_notified = false, out_reset_q = false, out_reset_done = false,
      in_reset_done = false;
  uint16_t next_ssn = 0;
  size_t pend_bytes = 0;
  std::deque<std::tuple<std::vector<uint8_t>, bool, Timestamp>> pend_msgs{};
};
struct OutChunk {
  uint64_t msg_id = 0;
  uint32_t tsn = 0, ppid = 0, tx_cnt = 0, gap_cnt = 0, off = 0, len = 0;
  uint16_t sid = 0, ssn = 0;
  uint8_t flags = 0;
  std::shared_ptr<std::vector<uint8_t>> slab;
  bool ordered = true, flt = false, acked = false, abandoned = false, need_rtx = false, fast_rtx =
      false;
  int32_t max_rtx = -1, max_ttl_ms = -1;
  Timestamp created_at = kNegInf, sent_at = kNegInf;
};
struct OutResetReq {
  uint32_t seq = 0, last_tsn = 0, rtx_cnt = 0;
  std::vector<uint16_t> sids;
  Timestamp sent_at = kNegInf;
};
struct InFrag {
  int64_t end_tsn = 0;
  uint16_t sid = 0, ssn = 0;
  uint32_t ppid = 0;
  uint8_t flags = 0;
  std::vector<uint8_t> data;
};
struct StreamState {
  int cid = -1;
  int64_t next_ssn = 0;
  size_t rx_bytes = 0;
  std::map<int64_t, std::pair<uint32_t, std::vector<uint8_t>>> ord_ready;
  bool has_part = false, part_bin = true;
  std::vector<uint8_t> part_data;
  std::deque<std::pair<bool, std::vector<uint8_t>>> early_rx;
};
struct AssocTp {
  bool prsctp = true, has_peer_tsn = false, sack_needed = false, has_rtt = false, has_rtx_pend =
      false, in_flush = false, re_flush = false, re_fast = false;
  uint16_t neg_mis = kDefStreams, peer_mis = kDefStreams, even_sid = 0, odd_sid = 1;
  uint32_t peer_vtag = 0, peer_init_tsn = 0, peer_rwnd = kDefRwnd, pkts_since_sack = 0, hs_rtx = 0,
      assoc_rtx = 0, dup_sack_adv = 0;
  int64_t base_tsn = 0, unsent_tsn = 0, cum_ack = 0, fast_exit = -1, srtt_us = 100'000, rttvar_us =
      50'000, rto_us = 200'000;
  size_t rx_bytes = 0, cwnd = kInitCwnd, ssthresh = kInitSsthresh, pba = 0, flt = 0, out_buf = 0,
      pr_cnt = 0;
  std::optional<uint32_t> last_reconfig_seq;
  std::set<int64_t> seen_tsns;
  std::map<int64_t, InFrag> rx_frags;
  std::vector<uint8_t> cookie;
  Timestamp sack_dl = kPosInf, t3_dl = kPosInf, hs_start = kNegInf, hs_tx = kNegInf, ftsn_tx =
      kNegInf;
  std::deque<OutChunk> out_q;
  std::map<uint16_t, std::pair<uint16_t, int64_t>> ab_streams;
  std::deque<uint16_t> reset_q;
  std::optional<OutResetReq> inflight_reset;
  std::optional<std::tuple<uint32_t, int64_t, std::vector<uint16_t>>> pend_in_reset;
  std::map<uint16_t, StreamState> streams;
};

}  // namespace

uint32_t ComputeSctpCrc32c(ByteView data) {
  return ~CrcUpdate(0xFFFFFFFFu, data.data(), data.size());
}
uint32_t ComputeSctpPacketCrc32c(ByteView pkt) {
  static constexpr uint8_t kZ[4]{};
  if (pkt.size() >= 12) {
#if defined(__x86_64__) || defined(_M_X64)
    if (HasHwCrc())
      return HwPktCrc32c(pkt.data(), pkt.size());
#endif
    const uint32_t c = CrcUpdate(CrcUpdate(0xFFFFFFFFu, pkt.data(), 8), kZ, 4);
    return ~CrcUpdate(c, pkt.data() + 12, pkt.size() - 12);
  }
  return pkt.size() <= 8 ? ComputeSctpCrc32c(pkt) : ~CrcUpdate(CrcUpdate(0xFFFFFFFFu, pkt.data(),
      8), kZ, pkt.size() - 8);
}
struct SctpDataChannelManager::Impl {
  Clock* const clock;
  SctpDataChannelObserver* const obs;
  bool started = false;
  DtlsRole role = DtlsRole::kClient;
  AS state = AS::kClosed;
  uint16_t lport = 5000, rport = 5000;
  uint32_t rem_max_msg = 0, lvtag = 0, linit_tsn = 0, next_reconfig = 1;
  uint64_t next_msg_id = 1;
  int next_cid = 0;
  int64_t next_tsn = 0, acked_tsn = -1, adv_ack = -1;
  std::array<uint8_t, 32> ck_key{};
  std::vector<uint8_t> pkt_buf, bundle_buf;
  std::shared_ptr<std::vector<uint8_t>> cur_slab;
  std::vector<std::shared_ptr<std::vector<uint8_t>>> free_slabs;
  AssocTp tp;
  std::map<int, ChannelEntry> chans;
  Impl(Clock* c, SctpDataChannelObserver* o) : clock(c), obs(o ? o : &g_null_sctp_obs) {
    pkt_buf.reserve(kMaxPkt), bundle_buf.reserve(kMaxPkt), InitLocal();
  }
  std::shared_ptr<std::vector<uint8_t>> AcquireSlab(size_t min_cap) {
    for (size_t i = 0; i < free_slabs.size(); ++i) {
      if (free_slabs[i]->capacity() >= min_cap) {
        auto s = std::move(free_slabs[i]);
        free_slabs[i] = std::move(free_slabs.back());
        free_slabs.pop_back();
        s->clear();
        return s;
      }
    }
    if (!free_slabs.empty()) {
      auto s = std::move(free_slabs.back());
      free_slabs.pop_back();
      s->clear();
      s->reserve(min_cap);
      return s;
    }
    auto s = std::make_shared<std::vector<uint8_t>>();
    s->reserve(min_cap);
    return s;
  }
  size_t MaxMsg() const { return rem_max_msg ? std::min<size_t>(rem_max_msg, kMaxMsg) : kMaxMsg; }
  uint32_t Arwnd() const { return tp.rx_bytes < kDefRwnd ? uint32_t(kDefRwnd - tp.rx_bytes) : 0u; }
  void AddStreamRx(StreamState& s, size_t n) { tp.rx_bytes += (s.rx_bytes += n, n); }
  void SubRx(StreamState& s, size_t n) { SubClamp(&tp.rx_bytes, n), SubClamp(&s.rx_bytes, n); }
  void Unflight(OutChunk& c) { SubClamp(&tp.flt, std::exchange(c.flt, false) ? 16 + c.len : 0); }
  void ResetPart(StreamState& s) {
    SubRx(s, std::exchange(s.has_part, false) ? s.part_data.size() + 64 : 0), s.part_data.clear();
  }
  void RefreshT3(Timestamp now, bool restart) {
    if (tp.flt == 0 && !(tp.prsctp && acked_tsn < adv_ack))
      tp.t3_dl = kPosInf;
    else if (restart || !tp.t3_dl.IsFinite())
      tp.t3_dl = now + TdUs(tp.rto_us);
  }
  void SignCookie(const SignedCookie::Data& d, uint8_t mac[32]) const {
    unsigned int mlen = 0;
    HMAC(EVP_sha256(), ck_key.data(), 32, reinterpret_cast<const uint8_t*>(&d), sizeof(d), mac,
        &mlen);
  }
  void InitLocal() {
    RAND_bytes(ck_key.data(), ck_key.size());
    lvtag = RandNonZero32(), linit_tsn = next_reconfig = RandNonZero32();
    next_tsn = tp.base_tsn = tp.unsent_tsn = linit_tsn, acked_tsn = adv_ack = next_tsn - 1;
  }
  void ResetTp() { tp = AssocTp{}, tp.base_tsn = tp.unsent_tsn = next_tsn; }
  void AdoptPeer(const InitParsed& p) {
    tp.peer_vtag = p.tag, tp.peer_rwnd = p.rwnd, tp.prsctp = p.prsctp;
    tp.neg_mis = std::min<uint16_t>(kDefStreams, p.os);
    tp.peer_mis = std::min<uint16_t>(kDefStreams, p.mis);
    tp.cum_ack = int64_t{tp.peer_init_tsn = p.tsn} - 1, tp.has_peer_tsn = true;
  }
  bool IsSidResetPending(uint16_t sid) const {
    return std::find(tp.reset_q.begin(), tp.reset_q.end(), sid) != tp.reset_q.end()
        || (tp.inflight_reset && std::find(tp.inflight_reset->sids.begin(),
        tp.inflight_reset->sids.end(), sid) != tp.inflight_reset->sids.end());
  }
  void ClearStreamRx(uint16_t sid, bool clear_early) {
    const auto it = tp.streams.find(sid);
    if (it == tp.streams.end())
      return;
    auto& s = it->second;
    clear_early ? s.early_rx.clear() : void();
    size_t keep = 0;
    for (const auto& [_, m] : s.early_rx)
      keep += m.size() + 64;
    SubClamp(&tp.rx_bytes, s.rx_bytes - std::min(s.rx_bytes, keep));
    s = {s.cid, 0, keep, {}, false, true, {}, std::move(s.early_rx)};
    if (s.cid < 0 && s.early_rx.empty())
      tp.streams.erase(it);
  }
  void EraseChan(int cid, bool notify) {
    const auto it = chans.find(cid);
    if (it == chans.end())
      return;
    const std::string lbl = it->second.cfg.label;
    if (it->second.sid) {
      const uint16_t sid = *it->second.sid;
      tp.ab_streams.erase(sid);
      if (auto sit = tp.streams.find(sid); sit != tp.streams.end() && sit->second.cid == cid)
        sit->second.cid = -1, ClearStreamRx(sid, true);
    }
    chans.erase(it);
    notify ? obs->OnSctpDataChannelState(cid, lbl, kDcClosed) : void();
  }
  void Shutdown(bool notify) {
    started = false, state = AS::kClosed;
    rem_max_msg = lvtag = linit_tsn = 0, next_reconfig = 1;
    next_tsn = 0, acked_tsn = adv_ack = -1;
    ResetTp();
    auto old = std::exchange(chans, {});
    if (notify)
      for (const auto& [cid, ch] : old)
        ch.state != kDcClosed ? obs->OnSctpDataChannelState(cid, ch.cfg.label, kDcClosed) : void();
  }
  void PopOut() {
    auto& f = tp.out_q.front();
    SubClamp(&tp.out_buf, f.len);
    SubClamp(&tp.pr_cnt, (f.max_rtx >= 0 || f.max_ttl_ms >= 0) ? 1 : 0);
    if (f.slab && f.slab != cur_slab && f.slab.use_count() == 1 && free_slabs.size() < 16 &&
        f.slab->capacity() <= (512 << 10)) {
      f.slab->clear();
      free_slabs.push_back(std::move(f.slab));
    }
    tp.out_q.pop_front(), tp.unsent_tsn = std::max(tp.unsent_tsn, ++tp.base_tsn);
  }
  bool SendToPort(uint16_t dport, uint32_t vtag, ByteView chunks) {
    if (chunks.empty())
      return false;
    pkt_buf.resize(12 + chunks.size());
    std::memcpy(pkt_buf.data() + 12, chunks.data(), chunks.size());
    return SealPacket(lport, dport, vtag, &pkt_buf), obs->SendSctpPacketOverDtls(pkt_buf);
  }
  bool SendPkt(uint32_t vtag, ByteView c) { return SendToPort(rport, vtag, c); }
  std::optional<uint16_t> AllocSid() {
    const uint16_t base = role == DtlsRole::kClient ? 0u : 1u;
    if (tp.peer_mis <= base)
      return std::nullopt;
    uint16_t& cur = role == DtlsRole::kClient ? tp.even_sid : tp.odd_sid;
    if (cur >= tp.peer_mis || (cur & 1u) != base)
      cur = base;
    for (size_t i = 0, n = size_t((tp.peer_mis - 1u - base) / 2u) + 1u; i < n; ++i) {
      const uint16_t c = cur;
      cur = (cur + 2u >= tp.peer_mis) ? base : uint16_t(cur + 2u);
      const auto it = tp.streams.find(c);
      if (c < tp.peer_mis && c != 0xFFFFu && (it == tp.streams.end() || it->second.cid < 0)
          && !IsSidResetPending(c))
        return c;
    }
    return std::nullopt;
  }
  void SendInit(Timestamp now) {
    lvtag == 0 ? InitLocal() : void();
    SendPkt(0, ChunkBuilder(kChunkInit).InitBody(lvtag, Arwnd(), kDefStreams, linit_tsn).Finish());
    tp.hs_tx = now;
  }
  void SendCookieEcho(Timestamp now) {
    SendPkt(tp.peer_vtag, ChunkBuilder(kChunkCookieEcho).Bytes(tp.cookie.data(),
        tp.cookie.size()).Finish());
    tp.hs_tx = now;
  }
  void HandleCookieEcho(uint32_t rx_vtag, uint16_t sport, ByteView body, Timestamp now) {
    if (body.size() != sizeof(SignedCookie))
      return;
    SignedCookie ck;
    std::memcpy(&ck, body.data(), sizeof(ck));
    uint8_t exp[32]{};
    SignCookie(ck.d, exp);
    const auto& d = ck.d;
    if (CRYPTO_memcmp(exp, ck.mac, 32) != 0 || d.magic != kCookieMagic || d.lvtag == 0
        || d.pvtag == 0 || d.pos == 0 || d.pmis == 0 || d.lvtag != rx_vtag || d.lport != lport
        || d.rport != sport || (now.IsFinite() && (now < Timestamp::Micros(d.ts_us) || now
        - Timestamp::Micros(d.ts_us) > TdSec(60))))
      return;
    rport = sport;
    static constexpr uint8_t kAck[4] = {kChunkCookieAck, 0, 0, 4};
    if (state == AS::kEstablished) {
      if (d.lvtag == lvtag && d.pvtag == tp.peer_vtag && d.ptsn == tp.peer_init_tsn)
        return (void)SendPkt(tp.peer_vtag, kAck);
      std::vector<std::pair<int, std::string>> closed;
      for (auto it = chans.begin(); it != chans.end();) {
        if (it->second.open_notified || it->second.state != kDcConn) {
          if (it->second.state != kDcClosed)
            closed.emplace_back(it->first, it->second.cfg.label);
          it = chans.erase(it);
        } else
          it->second.sid.reset(), it->second.open_sent = false, it->second.next_ssn = 0, ++it;
      }
      lvtag = d.lvtag, next_tsn = linit_tsn = next_reconfig = d.ltsn;
      acked_tsn = adv_ack = next_tsn - 1, ResetTp();
      for (auto& [cid, ch] : chans)
        (ch.cfg.negotiated && ch.cfg.id >= 0) ? (void)(tp.streams[*(ch.sid =
            uint16_t(ch.cfg.id))].cid = cid) : void();
      for (const auto& [cid, lbl] : closed)
        obs->OnSctpDataChannelState(cid, lbl, kDcClosed);
    } else if (d.lvtag != lvtag)
      return;
    AdoptPeer({d.pvtag, d.prwnd, d.ptsn, d.pos, d.pmis, d.prsctp != 0, {}});
    tp.cookie.clear(), SendPkt(tp.peer_vtag, kAck), OnEstablished(now);
  }
  void OnEstablished(Timestamp now) {
    state = AS::kEstablished;
    std::vector<int> cids;
    for (const auto& [cid, _] : chans)
      cids.push_back(cid);
    for (int cid : cids)
      if (auto it = chans.find(cid); it != chans.end())
        ActivateChan(&it->second, now);
    FlushTx(now);
  }
  void EnqueueUserView(ChannelEntry& c, ByteView d, bool bin, Timestamp t) {
    static constexpr uint8_t kZeroByte = 0;
    const bool e = d.empty();
    const ByteView eff = e ? ByteView(&kZeroByte, 1) : d;
    EnqueueSctpView(*c.sid, c.cfg.ordered, c.cfg.ordered ? c.next_ssn++ : 0,
                    e ? (bin ? kPpidBinEmpty : kPpidStrEmpty) : (bin ? kPpidBin : kPpidStr), eff,
                    c.cfg.max_retransmits, c.cfg.max_packet_lifetime_ms, t);
  }
  void EnqueueUser(ChannelEntry& c, const std::vector<uint8_t>& d, bool bin, Timestamp t) {
    EnqueueUserView(c, ByteView(d.data(), d.size()), bin, t);
  }
  void ActivateChan(ChannelEntry* ch, Timestamp now) {
    if (!ch || ch->state == kDcClosing || ch->state == kDcClosed || state != AS::kEstablished)
      return;
    if (ch->sid && *ch->sid >= tp.peer_mis)
      return EraseChan(ch->cid, true);
    if (!ch->sid) {
      if (!(ch->sid = AllocSid()))
        return;
      tp.streams[*ch->sid].cid = ch->cid;
    }
    if (!ch->cfg.negotiated && !ch->open_sent) {
      const bool ttl = ch->cfg.max_packet_lifetime_ms >= 0, rtx = !ttl
          && ch->cfg.max_retransmits >= 0;
      const auto ct = uint8_t((ch->cfg.ordered ? 0u : 0x80u) | (ttl ? 2u : (rtx ? 1u : 0u)));
      const uint32_t rel = ttl ? uint32_t(ch->cfg.max_packet_lifetime_ms) : (rtx
          ? uint32_t(ch->cfg.max_retransmits) : 0u);
      const auto &l = ch->cfg.label, &p = ch->cfg.protocol;
      ChunkBuilder dcep(kDcepOpen, ct);
      dcep.buf[2] = 1, dcep.U32(rel).U16(uint16_t(l.size())).U16(uint16_t(p.size()));
      dcep.Bytes(l.data(), l.size()).Bytes(p.data(), p.size());
      EnqueueSctp(*ch->sid, true, ch->next_ssn++, kPpidDcep, std::move(dcep.buf), -1, -1, now);
      ch->open_sent = true;
    }
    const int cid = ch->cid;
    ch->state = kDcOpen;
    if (!std::exchange(ch->open_notified, true))
      obs->OnSctpDataChannelState(cid, ch->cfg.label, kDcOpen);
    const auto it = chans.find(cid);
    if (it == chans.end() || it->second.state != kDcOpen || !it->second.sid)
      return;
    auto& act = it->second;
    const size_t max_sz = MaxMsg();
    while (!act.pend_msgs.empty()) {
      auto [pl, bin, qat] = std::move(act.pend_msgs.front());
      act.pend_msgs.pop_front(), SubClamp(&act.pend_bytes, pl.size());
      if (pl.size() <= max_sz)
        EnqueueUser(act, std::move(pl), bin, qat.IsFinite() ? qat : now);
    }
    FlushTx(now);
  }
  void EnqueueSctpView(uint16_t sid, bool ord, uint16_t ssn, uint32_t ppid, ByteView data,
      int32_t max_rtx, int32_t max_ttl, Timestamp now) {
    if (tp.out_q.empty())
      tp.base_tsn = tp.unsent_tsn = next_tsn;
    std::shared_ptr<std::vector<uint8_t>> slab;
    uint32_t base_off = 0;
    if (data.size() > 65536) {
      slab = AcquireSlab(data.size());
      slab->assign(data.begin(), data.end());
    } else {
      if (!cur_slab || cur_slab->size() + data.size() > 65536) {
        if (cur_slab && cur_slab.use_count() == 1 && free_slabs.size() < 16) {
          cur_slab->clear();
        } else {
          cur_slab = AcquireSlab(65536);
        }
      }
      base_off = uint32_t(cur_slab->size());
      cur_slab->insert(cur_slab->end(), data.begin(), data.end());
      slab = cur_slab;
    }
    const uint64_t mid = next_msg_id++;
    const size_t tot = data.size(), nf = std::max<size_t>(1, (tot + kMaxFrag - 1) / kMaxFrag);
    for (size_t i = 0, off = 0; i < nf; ++i) {
      const size_t len = std::min(kMaxFrag, tot - off);
      const auto fl = uint8_t((ord ? 0u : kFlagUnord) | (i == 0 ? kFlagBegin : 0u) | (i + 1 == nf
          ? kFlagEnd : 0u));
      tp.out_buf += len;
      tp.pr_cnt += (max_rtx >= 0 || max_ttl >= 0) ? 1 : 0;
      tp.out_q.push_back({mid, uint32_t(next_tsn++), ppid, 0, 0, uint32_t(base_off + off),
                          uint32_t(len), sid, uint16_t(ord ? ssn : 0), fl, slab, ord, false, false,
                          false, false, false, max_rtx, max_ttl, now});
      off += len;
    }
  }
  void EnqueueSctp(uint16_t sid, bool ord, uint16_t ssn, uint32_t ppid,
      const std::vector<uint8_t>& data, int32_t max_rtx, int32_t max_ttl, Timestamp now) {
    EnqueueSctpView(sid, ord, ssn, ppid, ByteView(data.data(), data.size()), max_rtx, max_ttl, now);
  }
  void FlushTx(Timestamp now, bool allow_fast = false) {
    if (state != AS::kEstablished || tp.peer_vtag == 0)
      return;
    if (tp.in_flush)
      return (void)(tp.re_flush = true, tp.re_fast |= allow_fast);
    tp.in_flush = true;
    for (bool fast_flag = allow_fast;;) {
      tp.re_flush = false;
      CheckAbandoned(now);
      if (state != AS::kEstablished || tp.peer_vtag == 0)
        break;
      bundle_buf.resize(12);
      const uint32_t vtag = tp.peer_vtag;
      bool fast_open = std::exchange(fast_flag, false);
      auto flush_b = [&]() {
        if (bundle_buf.size() > 12) {
          SealPacket(lport, rport, vtag, &bundle_buf);
          obs->SendSctpPacketOverDtls(bundle_buf);
          bundle_buf.resize(12), fast_open = false;
        }
        return state == AS::kEstablished && tp.peer_vtag == vtag;
      };
      auto emit = [&](OutChunk& ch) {
        const size_t wlen = 16 + ch.len, plen = (wlen + 3u) & ~size_t{3};
        if ((bundle_buf.size() > 12 && bundle_buf.size() + plen > kMaxPkt && !flush_b())
            || (tp.flt > 0 && (tp.flt + wlen > tp.peer_rwnd || (!(fast_open && ch.need_rtx)
            && tp.flt + wlen > tp.cwnd))))
          return false;
        const size_t off = bundle_buf.size();
        bundle_buf.resize(off + plen, 0);
        uint8_t* dst = bundle_buf.data() + off;
        const bool tail_or_win = (ch.tsn + 1u == uint32_t(next_tsn)) ||
                                 (tp.flt + wlen + kMaxPkt > std::min(tp.cwnd, size_t{tp.peer_rwnd}));
        dst[0] = kChunkData;
        dst[1] = uint8_t(ch.flags | (((ch.flags & kFlagEnd) && tail_or_win) ? kFlagImmSack : 0u));
        Wr16(dst + 2, uint16_t(wlen)), Wr32(dst + 4, ch.tsn), Wr16(dst + 8, ch.sid);
        Wr16(dst + 10, ch.ssn), Wr32(dst + 12, ch.ppid);
        ch.len > 0 ? (void)std::memcpy(dst + 16, ch.slab->data() + ch.off, ch.len) : void();
        tp.flt += std::exchange(ch.flt, true) ? 0 : wlen;
        ch.need_rtx = false, ch.sent_at = now, ++ch.tx_cnt, RefreshT3(now, false);
        return true;
      };
      bool blocked = false;
      if (tp.has_rtx_pend) {
        bool still = false;
        for (int64_t t = tp.base_tsn; (t = std::max(t, tp.base_tsn)) < tp.unsent_tsn
            && t < next_tsn; ++t) {
          auto& ch = tp.out_q[size_t(t - tp.base_tsn)];
          (!ch.acked && !ch.abandoned && ch.need_rtx && (blocked || !emit(ch))) ? (void)(still =
              blocked = true) : void();
        }
        tp.has_rtx_pend = still;
      }
      while (!blocked && (tp.unsent_tsn = std::max(tp.unsent_tsn, tp.base_tsn)) < next_tsn) {
        auto& ch = tp.out_q[size_t(tp.unsent_tsn - tp.base_tsn)];
        const int64_t em = tp.unsent_tsn;
        if (!ch.acked && !ch.abandoned && ch.tx_cnt == 0 && !emit(ch))
          break;
        tp.unsent_tsn += (tp.unsent_tsn == em) ? 1 : 0;
      }
      flush_b();
      fast_flag |= std::exchange(tp.re_fast, false);
      if (!tp.re_flush || state != AS::kEstablished || tp.peer_vtag == 0)
        break;
    }
    tp.in_flush = false;
  }
  void SendFwdTsn(Timestamp now) {
    if (!tp.prsctp || tp.peer_vtag == 0 || adv_ack <= acked_tsn)
      return;
    ChunkBuilder cb(kChunkFwdTsn);
    cb.U32(uint32_t(adv_ack));
    size_t n = 0;
    for (const auto& [sid, rec] : tp.ab_streams)
      (rec.second > acked_tsn && n++ < 256) ? (void)cb.U16(sid).U16(rec.first) : void();
    SendPkt(tp.peer_vtag, cb.Finish());
    tp.ftsn_tx = now, tp.dup_sack_adv = 0, RefreshT3(now, false);
  }
  void CheckAbandoned(Timestamp now) {
    if (!tp.prsctp)
      return;
    if (tp.pr_cnt > 0) {
      std::set<uint64_t> ab;
      for (const auto& ch : tp.out_q)
        (!ch.acked && !ch.abandoned && ((ch.max_rtx >= 0 && ch.need_rtx
            && ch.tx_cnt > uint32_t(ch.max_rtx)) || (ch.max_ttl_ms >= 0 && ch.created_at.IsFinite()
            && now.IsFinite() && (now - ch.created_at).ms() >= ch.max_ttl_ms)))
            ? (void)ab.insert(ch.msg_id) : void();
      for (auto& ch : tp.out_q)
        (!ch.abandoned && ab.count(ch.msg_id) > 0) ? (ch.abandoned = true, ch.need_rtx = false,
            Unflight(ch)) : void();
    }
    const int64_t prev = adv_ack;
    while (!tp.out_q.empty()) {
      const auto& f = tp.out_q.front();
      if (tp.base_tsn > adv_ack && !f.acked && !f.abandoned)
        break;
      if (tp.base_tsn > adv_ack) {
        adv_ack = tp.base_tsn;
        if (f.abandoned && f.ordered) {
          const auto it = tp.ab_streams.find(f.sid);
          const uint16_t ssn = (it == tp.ab_streams.end() || int16_t(it->second.first
              - f.ssn) <= 0) ? f.ssn : it->second.first;
          tp.ab_streams[f.sid] = {ssn, -2};
        }
      }
      PopOut();
    }
    if (prev < adv_ack) {
      for (auto& [_, r] : tp.ab_streams)
        r.second = (r.second == -2) ? adv_ack : r.second;
      SendFwdTsn(now);
    }
  }
  void SendOutReset(Timestamp now) {
    if (!tp.inflight_reset || tp.peer_vtag == 0)
      return;
    auto& r = *tp.inflight_reset;
    const auto plen = uint16_t(16 + r.sids.size() * 2);
    ChunkBuilder cb(kChunkReconfig);
    cb.U16(kParamOutReset).U16(plen).U32(r.seq);
    cb.U32(tp.last_reconfig_seq.value_or(tp.peer_init_tsn - 1u)).U32(r.last_tsn);
    for (uint16_t sid : r.sids)
      cb.U16(sid);
    SendPkt(tp.peer_vtag, cb.Finish());
    r.sent_at = now, ++r.rtx_cnt;
  }
  void PumpReset(Timestamp now) {
    if (state != AS::kEstablished || tp.peer_vtag == 0 || tp.inflight_reset || tp.reset_q.empty())
      return;
    OutResetReq r{next_reconfig++, uint32_t(next_tsn - 1), 0, {}};
    while (!tp.reset_q.empty() && r.sids.size() < 128)
      r.sids.push_back(tp.reset_q.front()), tp.reset_q.pop_front();
    tp.inflight_reset = std::move(r);
    SendOutReset(now);
  }
  void EraseIfDone(int cid) {
    const auto i = chans.find(cid);
    if (i != chans.end() && i->second.out_reset_done && i->second.in_reset_done)
      EraseChan(cid, true);
  }
  void StartOutClose(int cid, Timestamp now) {
    auto it = chans.find(cid);
    if (it == chans.end() || !it->second.sid)
      return;
    const uint16_t sid = *it->second.sid;
    const bool notify = (it->second.state != kDcClosing && it->second.state != kDcClosed);
    it->second.state = kDcClosing, it->second.pend_msgs.clear(), it->second.pend_bytes = 0;
    const std::string lbl = it->second.cfg.label;
    notify ? obs->OnSctpDataChannelState(cid, lbl, kDcClosing) : void();
    if (auto cur = chans.find(cid); cur != chans.end()) {
      if (!cur->second.out_reset_q && !cur->second.out_reset_done) {
        cur->second.out_reset_q = true;
        !IsSidResetPending(sid) ? tp.reset_q.push_back(sid) : void();
        PumpReset(now);
      }
      EraseIfDone(cid);
    }
  }
  void FinishOutReset(std::vector<uint16_t> sids, bool rst_ssn, bool force_in, Timestamp now) {
    tp.inflight_reset.reset();
    std::vector<int> ready;
    for (uint16_t sid : sids) {
      tp.ab_streams.erase(sid);
      for (auto& [cid, ch] : chans)
        if (ch.sid && *ch.sid == sid && (force_in || !ch.out_reset_done))
          ch.out_reset_done = true, ch.in_reset_done |= force_in, ch.next_ssn = rst_ssn ? 0
              : ch.next_ssn, ch.in_reset_done ? ready.push_back(cid) : void();
    }
    for (int cid : ready)
      EraseChan(cid, true);
    PumpReset(now);
  }
  void SendReconfigResp(uint32_t seq, uint32_t res) {
    tp.peer_vtag != 0 ? (void)SendPkt(tp.peer_vtag,
        ChunkBuilder(kChunkReconfig).U16(kParamReconfigResp).U16(12).U32(seq).U32(res).Finish())
        : void();
  }
  void ExecInReset(const std::vector<uint16_t>& sids, Timestamp now) {
    for (uint16_t sid : sids) {
      if (sid >= tp.neg_mis)
        continue;
      int cid = -1;
      if (auto sit = tp.streams.find(sid); sit != tp.streams.end())
        cid = std::exchange(sit->second.cid, -1);
      ClearStreamRx(sid, true);
      if (const auto cit = cid >= 0 ? chans.find(cid) : chans.end(); cit != chans.end()) {
        cit->second.in_reset_done = true;
        (!cit->second.out_reset_q && !cit->second.out_reset_done) ? StartOutClose(cid, now)
            : EraseIfDone(cid);
      }
    }
  }
  void CheckPendInReset(Timestamp now) {
    if (!tp.pend_in_reset || !tp.has_peer_tsn || tp.cum_ack < std::get<1>(*tp.pend_in_reset))
      return;
    auto [seq, _, sids] = std::move(*tp.pend_in_reset);
    tp.pend_in_reset.reset(), tp.last_reconfig_seq = seq;
    SendReconfigResp(seq, kReconfigDone), ExecInReset(sids, now);
  }
  void HandleReconfig(ByteView body, Timestamp now) {
    if (state != AS::kEstablished || !tp.has_peer_tsn)
      return;
    for (size_t off = 0; off + 4 <= body.size();) {
      const uint16_t pt = Rd16(body.data() + off), pl = Rd16(body.data() + off + 2);
      if (pl < 4 || off + pl > body.size())
        break;
      if (pt == kParamOutReset && pl >= 16) {
        const uint32_t seq = Rd32(body.data() + off + 4), rtsn = Rd32(body.data() + off + 12);
        std::vector<uint16_t> sids;
        if (pl == 16)
          for (const auto& [sk, _] : tp.streams)
            sk < tp.neg_mis ? sids.push_back(sk) : void();
        for (size_t s = off + 16; s + 2 <= off + pl; s += 2)
          if (const uint16_t sid = Rd16(body.data() + s); sid < tp.neg_mis)
            sids.push_back(sid);
        if (tp.pend_in_reset && seq == std::get<0>(*tp.pend_in_reset))
          tp.cum_ack >= std::get<1>(*tp.pend_in_reset) ? CheckPendInReset(now)
              : SendReconfigResp(seq, kReconfigInProg);
        else if (tp.last_reconfig_seq && seq == *tp.last_reconfig_seq)
          SendReconfigResp(seq, kReconfigDone);
        else if (!tp.last_reconfig_seq || int32_t(seq - *tp.last_reconfig_seq) > 0) {
          if (const auto d = int32_t(rtsn - uint32_t(tp.cum_ack)); d <= 1048576)
            tp.pend_in_reset = {seq, tp.cum_ack + std::max<int32_t>(0, d), std::move(sids)}, d > 0
                ? SendReconfigResp(seq, kReconfigInProg) : CheckPendInReset(now);
        }
      } else if (pt == kParamReconfigResp && pl >= 12 && tp.inflight_reset && Rd32(body.data()
          + off + 4) == tp.inflight_reset->seq) {
        const uint32_t res = Rd32(body.data() + off + 8);
        res == kReconfigInProg ? (void)(tp.inflight_reset->sent_at = now,
            tp.inflight_reset->rtx_cnt = 1) : FinishOutReset(std::move(tp.inflight_reset->sids),
            res == kReconfigNoop || res == kReconfigDone, false, now);
      }
      off += (size_t{pl} + 3u) & ~size_t{3};
    }
  }
  void AdvSeenCumAck() {
    while (!tp.seen_tsns.empty() && *tp.seen_tsns.begin() <= tp.cum_ack + 1)
      tp.cum_ack = std::max(tp.cum_ack, *tp.seen_tsns.begin()),
          tp.seen_tsns.erase(tp.seen_tsns.begin());
  }
  void HandleData(uint8_t flags, ByteView body, Timestamp now) {
    if (state != AS::kEstablished || body.size() <= 12)
      return;
    const uint32_t tsn = Rd32(body.data()), ppid = Rd32(body.data() + 8);
    const uint16_t sid = Rd16(body.data() + 4), ssn = Rd16(body.data() + 6);
    if (sid >= tp.neg_mis)
      return;
    const auto user = body.subview(12, body.size() - 12);
    const int64_t base = tp.has_peer_tsn ? tp.cum_ack : (int64_t{tsn} - 1);
    const auto td = int32_t(tsn - uint32_t(base));
    const int64_t uw = base + td;
    const bool unord = (flags & kFlagUnord) != 0u;
    const auto sit = tp.streams.find(sid);
    const auto sd = int16_t(ssn - uint16_t(sit != tp.streams.end() ? sit->second.next_ssn : 0));
    if ((tp.has_peer_tsn && (td <= 0 || tp.seen_tsns.count(uw) > 0)) || td > 32768 || (!(td == 1
        && tp.rx_bytes == 0 && user.size() <= kDefRwnd) && (tp.rx_bytes + user.size()
        + 64 > kDefRwnd || tp.seen_tsns.size() >= 16384 || tp.rx_frags.size() >= 8192)) || (!unord
        && (sd >= 16384 || (sd > 0 && sit != tp.streams.end()
        && sit->second.ord_ready.size() >= 1024))) || (ppid != kPpidDcep && sit != tp.streams.end()
        && sit->second.cid < 0 && sit->second.early_rx.size() >= 32))
      return tp.has_peer_tsn ? (void)(tp.sack_needed = true, tp.pkts_since_sack = 2) : void();
    if (!tp.has_peer_tsn)
      tp.peer_init_tsn = tsn, tp.cum_ack = base, tp.has_peer_tsn = true;
    tp.sack_needed = true, ++tp.pkts_since_sack;
    if (td == 1 && tp.seen_tsns.empty() && tp.rx_frags.empty() && (flags & kFlagBE) == kFlagBE) {
      tp.cum_ack = uw;
      std::vector<uint8_t> out;
      if (ppid != kPpidStrEmpty && ppid != kPpidBinEmpty)
        out.assign(user.begin(), user.end());
      return DeliverReassembled(sid, ssn, ppid, unord, std::move(out)), CheckPendInReset(now);
    }
    uw == tp.cum_ack + 1 ? (void)(tp.cum_ack = uw) : (void)tp.seen_tsns.insert(uw);
    AdvSeenCumAck();
    auto next = tp.rx_frags.lower_bound(uw);
    if ((next != tp.rx_frags.end() && next->first == uw) || (next != tp.rx_frags.begin()
        && std::prev(next)->second.end_tsn >= uw))
      return CheckPendInReset(now);
    auto try_join = [](InFrag& a, int64_t bs, int64_t be, uint16_t bsid, uint16_t bssn, uint8_t bfl,
        ByteView bd) {
      const bool un = (a.flags & kFlagUnord) != 0u;
      if (a.end_tsn + 1 != bs || (a.flags & kFlagEnd) || (bfl & kFlagBegin) || a.sid != bsid
          || un != ((bfl & kFlagUnord) != 0u) || (!un && a.ssn != bssn) || a.data.size()
          + bd.size() > kDefRwnd)
        return false;
      return a.end_tsn = be, a.flags |= (bfl & kFlagEnd), a.data.insert(a.data.end(), bd.begin(),
          bd.end()), true;
    };
    std::map<int64_t, InFrag>::iterator cur;
    if (next != tp.rx_frags.begin() && try_join(std::prev(next)->second, uw, uw, sid, ssn, flags,
        user))
      cur = std::prev(next), tp.rx_bytes += user.size();
    else {
      cur = tp.rx_frags.emplace(uw, InFrag{uw, sid, ssn, ppid, flags, {}}).first;
      if ((flags & kFlagBE) == kFlagBegin)
        cur->second.data.reserve(std::min<size_t>(64 * 1024, MaxMsg()));
      cur->second.data.assign(user.begin(), user.end()), tp.rx_bytes += user.size() + 64;
    }
    if (next != tp.rx_frags.end() && try_join(cur->second, next->first, next->second.end_tsn,
        next->second.sid, next->second.ssn, next->second.flags, next->second.data))
      SubClamp(&tp.rx_bytes, 64), tp.rx_frags.erase(next);
    if ((cur->second.flags & kFlagBE) == kFlagBE) {
      const auto f = std::move(cur->second);
      SubClamp(&tp.rx_bytes, f.data.size() + 64), tp.rx_frags.erase(cur);
      DeliverReassembled(f.sid, f.ssn, f.ppid, (f.flags & kFlagUnord) != 0u, std::move(f.data));
    }
    CheckPendInReset(now);
  }
  void DeliverReassembled(uint16_t sid, uint16_t ssn, uint32_t ppid, bool unord,
      std::vector<uint8_t> data) {
    if (unord)
      return ppid != kPpidDcep ? DeliverUser(sid, ppid, std::move(data)) : void();
    auto& st = tp.streams[sid];
    const auto sd = int16_t(ssn - uint16_t(st.next_ssn));
    if (sd < 0 || sd >= 16384)
      return;
    if (sd == 0)
      return ++st.next_ssn, DeliverUser(sid, ppid, std::move(data)), DrainOrdered(sid);
    const size_t sz = data.size() + 64;
    if (st.ord_ready.emplace(st.next_ssn + sd, std::make_pair(ppid, std::move(data))).second)
      AddStreamRx(st, sz);
  }
  void DrainOrdered(uint16_t sid) {
    for (auto it = tp.streams.find(sid);
         it != tp.streams.end() && !it->second.ord_ready.empty()
             && it->second.ord_ready.begin()->first <= it->second.next_ssn;
         it = tp.streams.find(sid)) {
      auto& st = it->second;
      auto mit = st.ord_ready.begin();
      const bool deliv = (mit->first == st.next_ssn);
      st.next_ssn += deliv ? 1 : 0, SubRx(st, mit->second.second.size() + 64);
      auto msg = std::move(mit->second);
      st.ord_ready.erase(mit);
      deliv ? DeliverUser(sid, msg.first, std::move(msg.second)) : void();
    }
  }
  void DeliverUser(uint16_t sid, uint32_t ppid, std::vector<uint8_t> data) {
    if (ppid == kPpidDcep) {
    if (data.size() < 12 || data[0] != kDcepOpen)
      return;
    auto& st = tp.streams[sid];
    const uint8_t ct = data[1], rk = uint8_t(ct & 0x7Fu);
    const uint32_t rp = Rd32(data.data() + 4);
    const uint16_t ll = Rd16(data.data() + 8), pl = Rd16(data.data() + 10);
    if (st.cid >= 0 || chans.size() >= 2048 || 12u + ll + pl > data.size() || rk > 0x02u)
      return;
    std::string lbl(reinterpret_cast<const char*>(data.data() + 12), ll);
    std::string pr(reinterpret_cast<const char*>(data.data() + 12 + ll), pl);
    if (!IsValidUtf8(lbl) || !IsValidUtf8(pr))
      return;
    const int cid = next_cid++;
    const auto cl = int32_t(std::min<uint32_t>(rp, INT32_MAX));
    chans.emplace(cid, ChannelEntry{cid, {lbl, pr, (ct & 0x80u) == 0u, rk == 1 ? cl : -1, rk == 2
        ? cl : -1}, sid, kDcOpen, true, true});
    st.cid = cid, obs->OnSctpDataChannelState(cid, lbl, kDcOpen);
    const Timestamp now = clock->CurrentTime();
    const auto cit = chans.find(cid);
    EnqueueSctp(sid, true, cit != chans.end() ? cit->second.next_ssn++ : 0, kPpidDcep, {kDcepAck},
        -1, -1, now);
    FlushTx(now);
    if (auto re = tp.streams.find(sid); re != tp.streams.end() && !re->second.early_rx.empty()) {
      auto q = std::exchange(re->second.early_rx, {});
      for (const auto& [_, m] : q)
        SubRx(re->second, m.size() + 64);
      for (auto& [bin, m] : q)
        obs->OnSctpDataChannelMessage(cid, bin, std::move(m));
    }
      return;
    }
    auto& st = tp.streams[sid];
    if (ppid == kPpidBinPart || ppid == kPpidStrPart) {
      const bool bin = (ppid == kPpidBinPart);
      if (st.has_part && st.part_bin != bin)
        ResetPart(st);
      if (st.part_data.size() + data.size() + 64 > kDefRwnd)
        return ResetPart(st);
      AddStreamRx(st, (std::exchange(st.has_part, true) ? 0 : 64) + data.size());
      st.part_bin = bin, st.part_data.insert(st.part_data.end(), data.begin(), data.end());
      return;
    }
    if (ppid != kPpidStr && ppid != kPpidStrEmpty && ppid != kPpidBin && ppid != kPpidBinEmpty)
      return;
    const bool bin = (ppid == kPpidBin || ppid == kPpidBinEmpty);
    if (ppid == kPpidStrEmpty || ppid == kPpidBinEmpty)
      data.clear();
    if (st.has_part) {
      const bool same = (st.part_bin == bin);
      auto m = std::move(st.part_data);
      ResetPart(st);
      if (same)
        m.insert(m.end(), data.begin(), data.end()), data = std::move(m);
    }
    if (!bin && !IsValidUtf8(std::string_view(reinterpret_cast<const char*>(data.data()),
        data.size())))
      return;
    if (st.cid < 0) {
      if (st.early_rx.size() < 32)
        AddStreamRx(st, data.size() + 64), st.early_rx.emplace_back(bin, std::move(data));
      return;
    }
    obs->OnSctpDataChannelMessage(st.cid, bin, std::move(data));
  }
  void HandleFwdTsn(ByteView body, Timestamp now) {
    if (state != AS::kEstablished || body.size() < 4 || !tp.has_peer_tsn)
      return;
    const auto fd = int32_t(Rd32(body.data()) - uint32_t(tp.cum_ack));
    if (fd > 65536)
      return;
    tp.cum_ack += std::max<int32_t>(0, fd);
    AdvSeenCumAck();
    while (!tp.rx_frags.empty() && (tp.rx_frags.begin()->first <= tp.cum_ack
        || (tp.rx_frags.begin()->first == tp.cum_ack + 1
        && (tp.rx_frags.begin()->second.flags & kFlagBegin) == 0u))) {
      SubClamp(&tp.rx_bytes, tp.rx_frags.begin()->second.data.size() + 64);
      tp.rx_frags.erase(tp.rx_frags.begin());
    }
    for (size_t off = 4; off + 4 <= body.size(); off += 4)
      if (const uint16_t sid = Rd16(body.data() + off); sid < tp.neg_mis) {
        auto& exp = tp.streams[sid].next_ssn;
        const auto sk = int16_t(Rd16(body.data() + off + 2) - uint16_t(exp));
        exp += (sk >= 0 && sk < 16384) ? (int64_t{sk} + 1) : 0, DrainOrdered(sid);
      }
    CheckPendInReset(now), tp.sack_needed = true;
  }
  void SendSack() {
    if (!tp.has_peer_tsn || tp.peer_vtag == 0)
      return;
    std::pair<uint16_t, uint16_t> gaps[32];
    size_t ng = 0;
    if (!tp.seen_tsns.empty()) {
      int64_t rs = *tp.seen_tsns.begin(), re = rs;
      auto push = [&](int64_t s, int64_t e) {
        const int64_t so = s - tp.cum_ack, eo = e - tp.cum_ack;
        if (so > 0 && so <= 65535 && eo >= so && eo <= 65535 && ng < 32)
          gaps[ng++] = {uint16_t(so), uint16_t(eo)};
      };
      for (auto it = std::next(tp.seen_tsns.begin()); it != tp.seen_tsns.end(); ++it)
        *it == re + 1 ? (void)(re = *it) : (push(rs, re), rs = re = *it, void());
      push(rs, re);
    }
    ChunkBuilder cb(kChunkSack);
    cb.U32(uint32_t(tp.cum_ack)).U32(Arwnd()).U16(uint16_t(ng)).U16(0);
    for (size_t i = 0; i < ng; ++i)
      cb.U16(gaps[i].first).U16(gaps[i].second);
    SendPkt(tp.peer_vtag, cb.Finish());
    tp.sack_needed = false, tp.pkts_since_sack = 0, tp.sack_dl = kPosInf;
  }
  void HandleSack(ByteView body, Timestamp now) {
    if (state != AS::kEstablished || body.size() < 12)
      return;
    const uint32_t cum = Rd32(body.data()), rwnd = Rd32(body.data() + 4);
    const uint16_t ng = Rd16(body.data() + 8);
    const auto cd = int32_t(cum - uint32_t(acked_tsn));
    const int64_t cum_uw = acked_tsn + cd, max_sent = next_tsn - 1;
    if (12u + size_t{ng} * 4u > body.size() || cd < 0 || cum_uw > max_sent)
      return;
    std::vector<std::pair<int64_t, int64_t>> gaps;
    for (uint16_t i = 0; i < ng; ++i) {
      const uint16_t so = Rd16(body.data() + 12 + i * 4), eo = Rd16(body.data() + 14 + i * 4);
      if (so > 0 && eo >= so && cum_uw + eo > max_sent)
        return;
      if (so > 0 && eo >= so)
        gaps.emplace_back(cum_uw + so, cum_uw + eo);
    }
    tp.peer_rwnd = rwnd;
    const int64_t prev_ack = acked_tsn, prev_adv = adv_ack;
    const bool adv = (cum_uw > acked_tsn);
    if (adv) {
      acked_tsn = cum_uw, adv_ack = std::max(adv_ack, cum_uw);
      tp.fast_exit = (cum_uw >= tp.fast_exit) ? -1 : tp.fast_exit;
      tp.dup_sack_adv = (acked_tsn >= adv_ack) ? 0 : tp.dup_sack_adv;
      for (auto it = tp.ab_streams.begin(); it != tp.ab_streams.end();)
        it = (it->second.second <= acked_tsn) ? tp.ab_streams.erase(it) : std::next(it);
    }
    size_t acked_b = 0;
    bool sampled = false;
    auto mark = [&](OutChunk& ch) {
      if (std::exchange(ch.acked, true))
        return;
      ch.need_rtx = false, acked_b += 16 + ch.len, Unflight(ch);
      if (!sampled && ch.tx_cnt == 1 && ch.sent_at.IsFinite() && now.IsFinite()) {
        const int64_t rtt = std::max<int64_t>(1000, (now - ch.sent_at).us());
        tp.rttvar_us = tp.has_rtt ? (3 * tp.rttvar_us + std::abs(tp.srtt_us - rtt)) / 4 : rtt / 2;
        tp.srtt_us = tp.has_rtt ? (7 * tp.srtt_us + rtt) / 8 : rtt;
        sampled = tp.has_rtt = true;
        tp.rto_us = std::clamp<int64_t>(tp.srtt_us + 4 * tp.rttvar_us, 60'000, 2'000'000);
      }
    };
    while (!tp.out_q.empty() && tp.base_tsn <= cum_uw)
      mark(tp.out_q.front()), PopOut();
    while (!tp.out_q.empty() && tp.base_tsn <= adv_ack)
      PopOut();
    bool fast = false;
    if (!gaps.empty() && !tp.out_q.empty()) {
      int64_t hi = cum_uw;
      for (const auto& [gs, ge] : gaps) {
        hi = std::max(hi, ge);
        for (int64_t t = std::max(gs, tp.base_tsn); t <= std::min(ge, next_tsn - 1); ++t)
          mark(tp.out_q[size_t(t - tp.base_tsn)]);
      }
      for (int64_t t = tp.base_tsn; t < std::min(hi, next_tsn); ++t) {
        auto& c = tp.out_q[size_t(t - tp.base_tsn)];
        if (!c.acked && !c.abandoned && c.tx_cnt > 0 && !c.fast_rtx && !c.need_rtx
            && ++c.gap_cnt >= 3)
          c.need_rtx = tp.has_rtx_pend = c.fast_rtx = true, c.gap_cnt = 0, Unflight(c),
              fast |= (c.max_rtx < 0 || c.tx_cnt <= uint32_t(c.max_rtx));
      }
    }
    tp.assoc_rtx = (acked_b > 0 || adv) ? 0 : tp.assoc_rtx;
    if (fast && tp.fast_exit < 0) {
      tp.ssthresh = tp.cwnd = std::max<size_t>(tp.cwnd / 2, 4 * kMaxPkt);
      tp.pba = 0, tp.fast_exit = max_sent;
    } else if (!fast && adv && acked_b > 0 && tp.fast_exit < 0) {
      const size_t inc = tp.cwnd <= tp.ssthresh ? std::min<size_t>(acked_b, 2400)
          : ((tp.pba += acked_b) >= tp.cwnd ? (tp.pba -= tp.cwnd, kMaxPkt) : 0);
      tp.cwnd = std::min(tp.cwnd + inc, kMaxCwnd);
    }
    const bool re_ftsn = tp.prsctp && acked_tsn < prev_adv && (!gaps.empty() || cum_uw == prev_ack)
        && (++tp.dup_sack_adv >= 2 || !tp.ftsn_tx.IsFinite() || !now.IsFinite() || (now
        - tp.ftsn_tx) >= TdMs(20));
    const int64_t adv_pre = adv_ack;
    FlushTx(now, fast);
    if (re_ftsn && adv_ack == adv_pre && acked_tsn < adv_ack)
      SendFwdTsn(now);
    RefreshT3(now, acked_b > 0 || adv);
  }
  int Create(const DataChannelConfig& cfg) {
    if (cfg.label.size() > 65535 || cfg.protocol.size() > 65535 || (cfg.max_retransmits >= 0
        && cfg.max_packet_lifetime_ms >= 0) || chans.size() >= 2048)
      return RTC_ERR_INVALID_ARG;
    std::optional<uint16_t> sid;
    if (cfg.negotiated) {
      if (cfg.id < 0 || cfg.id > 65534 || uint16_t(cfg.id) >= tp.peer_mis)
        return RTC_ERR_INVALID_ARG;
      const auto s = uint16_t(cfg.id);
      const auto it = tp.streams.find(s);
      if ((it != tp.streams.end() && it->second.cid >= 0) || IsSidResetPending(s))
        return RTC_ERR_INVALID_ARG;
      sid = s;
    } else if (state == AS::kEstablished && !(sid = AllocSid()))
      return RTC_ERR_NO_MEMORY;
    const int cid = next_cid++;
    DataChannelConfig c = cfg;
    c.label = OrStr(c.label, "data_" + Ts(cid));
    if (sid)
      tp.streams[*sid].cid = cid;
    auto [it, _] = chans.emplace(cid, ChannelEntry{cid, std::move(c), sid});
    if (state == AS::kEstablished)
      ActivateChan(&it->second, clock->CurrentTime());
    return cid;
  }
  int SendView(int cid, ByteView data, bool bin, bool flush) {
    const auto it = chans.find(cid);
    if (data.size() > MaxMsg() || it == chans.end())
      return RTC_ERR_INVALID_ARG;
    auto& ch = it->second;
    if (ch.state == kDcClosing || ch.state == kDcClosed)
      return RTC_ERR_NOT_CONNECTED;
    const Timestamp now = clock->CurrentTime();
    if (state != AS::kEstablished || !ch.sid) {
      if (ch.pend_msgs.size() >= 4096 || ch.pend_bytes > kMaxOutBuf - data.size())
        return RTC_ERR_NO_MEMORY;
      return ch.pend_bytes += data.size(),
             ch.pend_msgs.push_back({{data.begin(), data.end()}, bin, now}), RTC_OK;
    }
    if (tp.out_buf > kMaxOutBuf - data.size())
      return RTC_ERR_NO_MEMORY;
    return EnqueueUserView(ch, data, bin, now), flush ? FlushTx(now) : void(), RTC_OK;
  }
  void OnPacket(ByteView pkt, Timestamp now) {
    if (pkt.size() < 12)
      return;
    const uint32_t rx_crc = uint32_t{pkt[8]} | (uint32_t{pkt[9]} << 8) | (uint32_t{pkt[10]} << 16)
        | (uint32_t{pkt[11]} << 24);
    const uint16_t sport = Rd16(pkt.data()), dport = Rd16(pkt.data() + 2);
    const uint32_t vtag = Rd32(pkt.data() + 4);
    if (sport == 0 || dport != lport || ComputeSctpPacketCrc32c(pkt) != rx_crc)
      return;
    rport = (lvtag != 0 && vtag == lvtag) ? sport : rport;
    const bool had_gaps = !tp.seen_tsns.empty();
    bool imm = false;
    for (size_t off = 12; off + 4 <= pkt.size();) {
      const uint8_t ct = pkt[off], cf = pkt[off + 1];
      const uint16_t cl = Rd16(pkt.data() + off + 2);
      const bool tag_ok = ct == kChunkInit ? (vtag == 0 && off == 12) : (ct == kChunkCookieEcho
          ? (vtag != 0 && (vtag == lvtag || state == AS::kEstablished)) : (ct == kChunkAbort
          ? (vtag == lvtag || ((cf & 1u) != 0u && tp.peer_vtag != 0 && vtag == tp.peer_vtag))
          : (lvtag != 0 && vtag == lvtag)));
      if (cl < 4 || off + cl > pkt.size() || !tag_ok)
        break;
      const auto body = pkt.subview(off + 4, cl - 4);
      if (ct == kChunkInit) {
    InitParsed p;
    if (!ParseInit(body, false, &p))
      return;
    lvtag == 0 ? InitLocal() : void();
    uint32_t rvtag = lvtag, rtsn = linit_tsn;
    if (state == AS::kEstablished && (p.tag != tp.peer_vtag || p.tsn != tp.peer_init_tsn)) {
      while (rvtag == lvtag)
        rvtag = RandNonZero32();
      rtsn = RandNonZero32();
    }
    SignedCookie ck{{now.IsFinite() ? now.us() : 0, kCookieMagic, rvtag, rtsn, p.tag, p.tsn, p.rwnd,
        p.prsctp ? 1u : 0u, p.os, p.mis, lport, sport}};
    SignCookie(ck.d, ck.mac);
    SendToPort(sport, p.tag, ChunkBuilder(kChunkInitAck).InitBody(rvtag, Arwnd(),
        std::min<uint16_t>(kDefStreams, p.mis), rtsn, &ck, sizeof(ck)).Finish(sizeof(ck) & 3u));
        return;
      }
      if (ct == kChunkAbort)
        return Shutdown(true);
      if (ct == kChunkInitAck) {
        if (InitParsed p; state == AS::kCookieWait && ParseInit(body, true, &p))
          AdoptPeer(p), tp.cookie = std::move(p.cookie), state = AS::kCookieEchoed, tp.hs_rtx = 0,
              SendCookieEcho(now);
      } else if (ct == kChunkCookieEcho)
        HandleCookieEcho(vtag, sport, body, now);
      else if (ct == kChunkCookieAck && state == AS::kCookieEchoed)
        tp.cookie.clear(), OnEstablished(now);
      else if (ct == kChunkData)
        imm |= (body.size() > 12 && (cf & kFlagImmSack) != 0u), HandleData(cf, body, now);
      else if (ct == kChunkSack)
        HandleSack(body, now);
      else if (ct == kChunkHb && state == AS::kEstablished && body.size() <= 1100)
        SendPkt(tp.peer_vtag, ChunkBuilder(kChunkHbAck).Bytes(body.data(), body.size()).Finish());
      else if (ct == kChunkFwdTsn)
        HandleFwdTsn(body, now), imm = true;
      else if (ct == kChunkReconfig)
        HandleReconfig(body, now);
      else if (ct == kChunkShut && state == AS::kEstablished && tp.peer_vtag != 0)
        SendPkt(tp.peer_vtag, ChunkBuilder(kChunkShutAck).Finish());
      off += (size_t{cl} + 3u) & ~size_t{3};
    }
    if (tp.sack_needed) {
      const uint32_t sack_thresh = (tp.cwnd >= 65536) ? 8u : 2u;
      if (imm || tp.pkts_since_sack >= sack_thresh || had_gaps || !tp.seen_tsns.empty())
        SendSack();
      else if (!tp.sack_dl.IsFinite())
        tp.sack_dl = now + TdMs(40);
    }
  }
  void OnTick(Timestamp now) {
    if (!started)
      return;
    if (state != AS::kEstablished) {
      if (state == AS::kClosed && tp.hs_start.IsFinite() && (now - tp.hs_start) >= TdMs(1000))
        return state = AS::kCookieWait, SendInit(now);
      const int64_t bo = std::min<int64_t>(1000, 100LL << std::min<uint32_t>(tp.hs_rtx, 4));
      if (tp.hs_tx.IsFinite() && (now - tp.hs_tx) >= TdMs(bo)) {
        if (tp.hs_rtx++ >= 10)
          return Shutdown(true);
        state == AS::kCookieWait ? SendInit(now) : (state == AS::kCookieEchoed
            && !tp.cookie.empty() ? SendCookieEcho(now) : void());
      }
      return;
    }
    if (tp.sack_needed && tp.sack_dl.IsFinite() && now >= tp.sack_dl)
      SendSack();
    CheckAbandoned(now);
    if (tp.inflight_reset) {
      auto& r = *tp.inflight_reset;
      const uint32_t sh = r.rtx_cnt > 0 ? std::min<uint32_t>(r.rtx_cnt - 1, 4) : 0;
      if (!r.sent_at.IsFinite() || (now - r.sent_at) >= TdUs(std::min<int64_t>(2'000'000, tp.rto_us
          << sh)))
        r.rtx_cnt >= 10 ? FinishOutReset(std::move(r.sids), false, true, now) : SendOutReset(now);
    } else if (!tp.reset_q.empty())
      PumpReset(now);
    if (tp.t3_dl.IsFinite() && now >= tp.t3_dl) {
      if (++tp.assoc_rtx > 10)
        return Shutdown(true);
      bool marked = false;
      for (int64_t t = tp.base_tsn; t < tp.unsent_tsn; ++t) {
        auto& c = tp.out_q[size_t(t - tp.base_tsn)];
        (!c.acked && !c.abandoned && c.tx_cnt > 0) ? (c.need_rtx = marked = true, Unflight(c))
            : void();
      }
      tp.has_rtx_pend |= marked;
      if (marked || (tp.prsctp && acked_tsn < adv_ack)) {
        tp.fast_exit = -1, tp.pba = 0;
        if (marked)
          tp.ssthresh = std::max<size_t>(tp.cwnd / 2, 4 * kMaxPkt), tp.cwnd = 2 * kMaxPkt;
        tp.rto_us = std::min<int64_t>(tp.rto_us * 2, 2'000'000), tp.t3_dl = now + TdUs(tp.rto_us);
        const int64_t adv_pre = adv_ack;
        CheckAbandoned(now);
        if (tp.prsctp && adv_ack == adv_pre && acked_tsn < adv_ack)
          SendFwdTsn(now);
        FlushTx(now), RefreshT3(now, false);
      } else
        tp.t3_dl = kPosInf;
    }
  }
};
SctpDataChannelManager::SctpDataChannelManager(Clock* c, SctpDataChannelObserver* o)
    : impl_(std::make_unique<Impl>(c, o)) {}
SctpDataChannelManager::~SctpDataChannelManager() = default;
void SctpDataChannelManager::ConfigureAndStart(DtlsRole role, uint16_t lport, uint16_t rport) {
  impl_->role = role, impl_->lport = lport ? lport : 5000, impl_->rport = rport ? rport : 5000;
  if (std::exchange(impl_->started, true))
    return;
  impl_->lvtag == 0 ? impl_->InitLocal() : void();
  const Timestamp now = (impl_->tp.hs_start = impl_->clock->CurrentTime());
  if (role == DtlsRole::kClient)
    impl_->state = AS::kCookieWait, impl_->SendInit(now);
}
void SctpDataChannelManager::Shutdown(bool notify) {
  impl_->Shutdown(notify);
}
void SctpDataChannelManager::set_remote_max_message_size(uint32_t m) {
  impl_->rem_max_msg = m;
}
uint32_t SctpDataChannelManager::remote_max_message_size() const {
  return impl_->rem_max_msg;
}
bool SctpDataChannelManager::IsAssociationEstablished() const {
  return impl_->state == AS::kEstablished;
}
int SctpDataChannelManager::CreateDataChannel(const DataChannelConfig& c) {
  return impl_->Create(c);
}
int SctpDataChannelManager::SendData(int cid, ByteView data, bool bin, bool fl) {
  return impl_->SendView(cid, data, bin, fl);
}
int SctpDataChannelManager::SendDataVector(int cid, std::vector<uint8_t> data, bool bin, bool fl) {
  return impl_->SendView(cid, ByteView(data.data(), data.size()), bin, fl);
}
void SctpDataChannelManager::FlushPendingData() {
  impl_->FlushTx(impl_->clock->CurrentTime());
}
int SctpDataChannelManager::CloseDataChannel(int cid) {
  const auto it = impl_->chans.find(cid);
  if (it == impl_->chans.end())
    return RTC_ERR_INVALID_ARG;
  if (it->second.state != kDcClosed)
    it->second.pend_msgs.clear(), it->second.pend_bytes = 0, (impl_->state != AS::kEstablished
        || !it->second.sid) ? impl_->EraseChan(cid, true) : impl_->StartOutClose(cid,
        impl_->clock->CurrentTime());
  return RTC_OK;
}
void SctpDataChannelManager::OnInboundSctpPacket(ByteView pkt, Timestamp now) {
  impl_->OnPacket(pkt, now);
}
void SctpDataChannelManager::OnPeriodicTick(Timestamp now) {
  impl_->OnTick(now);
}

}  // namespace rtc
