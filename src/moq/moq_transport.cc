#include "moq/moq_transport.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <deque>
#include <limits>
#include <map>
#include <utility>

#include <openssl/crypto.h>
#include <openssl/sha.h>

#include "modules/rtp_rtcp/byte_io.h"
#include "modules/video_coding/video_coding_module.h"
#include "moq/asio_quic_transport.h"
#include "moq/http3_webtransport.h"
#include "rtc_base/json_utils.h"
#include "rtc_base/logging.h"
#include "rtc_base/pending_task_safety_flag.h"
#include "rtc_base/sequence_checker.h"
#include "rtc_base/task_queue.h"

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
template <typename T, typename V> inline void SetPtr(T* p, V v) {
  if (p) {
    *p = std::move(v);
  }
}
}  // namespace
// --- ast_helpers_end ---
namespace {

constexpr uint64_t kVi64Limits[7] = {
    uint64_t{1} << 7,  uint64_t{1} << 14, uint64_t{1} << 21, uint64_t{1} << 28,
    uint64_t{1} << 35, uint64_t{1} << 42, uint64_t{1} << 56, };
constexpr uint8_t kVi64Lens[8] = {1, 2, 3, 4, 5, 6, 8, 9};
size_t WriteMoqtVarInt(uint64_t val, uint8_t out[9]) {
  static constexpr uint8_t kPfx[8] = {0x00u, 0x80u, 0xC0u, 0xE0u, 0xF0u, 0xF8u, 0xFEu, 0xFFu};
  size_t idx = 0;
  while (idx < 7 && val >= kVi64Limits[idx]) {
    ++idx;
  }
  const size_t len = kVi64Lens[idx];
  out[0] = idx < 6 ? static_cast<uint8_t>(kPfx[idx] | (val >> ((len - 1) * 8))) : kPfx[idx];
  for (size_t i = 1; i < len; ++i) {
    out[i] = static_cast<uint8_t>((val >> ((len - 1 - i) * 8)) & 0xFFu);
  }
  return len;
}
size_t BuildLocMeta(const EncodedVideoFrame& f, uint8_t meta[80]) {
  size_t pos = 0;
  pos += WriteMoqtVarInt(static_cast<uint64_t>(f.capture_time.us()), meta + pos);
  pos += WriteMoqtVarInt(f.rtp_timestamp, meta + pos);
  pos += WriteMoqtVarInt(static_cast<uint64_t>(std::max<int64_t>(0, f.dep.frame_id)), meta + pos);
  meta[pos++] = static_cast<uint8_t>(((f.dep.temporal_id & 0x07u) << 4) | (f.dep.is_keyframe ?
      0x01u : 0u) | (f.dep.discardable ? 0x02u : 0u) | (f.codec == VideoCodec::kH265 ? 0x04u : 0u)
      | (f.layer == kHighL ? 0x08u : 0u));
  const uint8_t nrefs = static_cast<uint8_t>(std::min<size_t>(f.dep.num_references, 4));
  meta[pos++] = nrefs;
  for (uint8_t i = 0; i < nrefs; ++i) {
    pos += WriteMoqtVarInt(static_cast<uint64_t>(std::max<int64_t>(1, f.dep.frame_id -
        f.dep.references[i])), meta + pos);
  }
  return pos;
}
void SetViolation(bool* out_viol, uint64_t* out_err, bool viol, uint64_t err) {
  SetPtr(out_viol, viol);
  SetPtr(out_err, err);
}
bool DecodePropsSlice(U8View slice, std::vector<MoqtKeyValuePair>* out_props, uint64_t* out_err) {
  size_t poff = 0;
  bool bad_cp = false;
  if (!MoqtKeyValuePair::DecodeList(slice, &poff, out_props, &bad_cp) || poff != slice.size()) {
    *out_err = bad_cp ? kErrViol : kMoqtErrKeyValueFormattingError;
    return false;
  }
  return true;
}
int ReadMoqtProps(U8View data, size_t* off, bool allow_empty,
                  std::vector<MoqtKeyValuePair>* out_props, uint64_t* out_err) {
  uint64_t plen = 0;
  bool bad_vi = false;
  if (!MoqtVarInt::Read(data, off, &plen, &bad_vi) || (!allow_empty && plen == 0) || plen > 65535) {
    *out_err = plen > 65535 ? kMoqtErrKeyValueFormattingError : kErrViol;
    return (bad_vi || (!allow_empty && plen == 0) || plen > 65535) ? -1 : 0;
  }
  if (plen > data.size() - *off) {
    return 0;
  }
  if (!DecodePropsSlice(data.subview(*off, size_t(plen)), out_props, out_err)) {
    return -1;
  }
  *off += size_t(plen);
  return 1;
}
bool IsValidObjStatus(uint64_t raw, bool has_props) {
  return (raw == 0x00 || raw == 0x03 || raw == 0x04) && (raw == 0x00 || !has_props);
}
bool IsValidSubgroupType(uint64_t stype) {
  return ((stype >= 0x10u && stype <= 0x1Fu) || (stype >= 0x30u && stype <= 0x3Fu)) &&
         (((stype & 0x06u) >> 1) != 0x03u);
}
bool ReadMoqtSlice(U8View data, size_t* off, size_t max_len, bool* bad_cp, U8View* out) {
  uint64_t len = 0;
  if (!MoqtVarInt::Read(data, off, &len, bad_cp) || len > max_len || len > data.size() - *off) {
    return false;
  }
  *out = data.subview(*off, size_t(len));
  *off += size_t(len);
  return true;
}
struct SubgroupObjectView {
  uint64_t object_id = 0;
  std::vector<MoqtKeyValuePair> properties;
  MoqtObjectStatus status = kObjNorm;
  U8View payload;
};
std::optional<SubgroupObjectView> DecodeSubgroupObjectView(U8View data, std::optional<uint64_t>
    prev_id, bool hdr_has_props, size_t* consumed, bool* out_viol, uint64_t* out_err) {
  SetViolation(out_viol, out_err, false, kErrNo);
  auto fail = [&](uint64_t code) -> std::optional<SubgroupObjectView> {
    SetViolation(out_viol, out_err, true, code);
    return std::nullopt;
  };
  size_t off = 0;
  uint64_t delta = 0, plen = 0, perr = kErrViol;
  bool bad_vi = false;
  if (!MoqtVarInt::Read(data, &off, &delta, &bad_vi)) {
    return bad_vi ? fail(kErrViol) : std::nullopt;
  }
  if (prev_id && delta >= UINT64_MAX - *prev_id) {
    return fail(kErrViol);
  }
  SubgroupObjectView obj{prev_id ? (*prev_id + delta + 1) : delta, {}, kObjNorm, {}};
  if (hdr_has_props) {
    const int prc = ReadMoqtProps(data, &off, true, &obj.properties, &perr);
    if (prc <= 0) {
      return prc < 0 ? fail(perr) : std::nullopt;
    }
  }
  if (!MoqtVarInt::Read(data, &off, &plen, &bad_vi)) {
    return bad_vi ? fail(kErrViol) : std::nullopt;
  }
  if (plen == 0) {
    uint64_t raw_st = 0;
    if (!MoqtVarInt::Read(data, &off, &raw_st, &bad_vi)) {
      return bad_vi ? fail(kErrViol) : std::nullopt;
    }
    if (!IsValidObjStatus(raw_st, !obj.properties.empty())) {
      return fail(kErrViol);
    }
    obj.status = static_cast<MoqtObjectStatus>(raw_st);
  } else if (plen > 16 * 1024 * 1024 || plen > data.size() - off) {
    return plen > 16 * 1024 * 1024 ? fail(kErrViol) : std::nullopt;
  } else {
    obj.payload = data.subview(off, size_t(plen));
    off += size_t(plen);
  }
  *consumed = off;
  return obj;
}
bool ConstantTimeTokenEquals(std::string_view candidate, std::string_view expected) {
  unsigned char d1[SHA256_DIGEST_LENGTH], d2[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const unsigned char*>(candidate.data()), candidate.size(), d1);
  SHA256(reinterpret_cast<const unsigned char*>(expected.data()), expected.size(), d2);
  return ((CRYPTO_memcmp(d1, d2, SHA256_DIGEST_LENGTH) == 0) &
          (candidate.size() == expected.size())) != 0;
}
std::shared_ptr<IMoqQuicEngine> BuildDefaultMoqTransportEngine(Clock* clock, SdkTaskQueues*
    queues, const EngineConfig& cfg, const ParsedMoqUrl& url) {
  auto cc = cfg.custom_quic_cc_factory ? cfg.custom_quic_cc_factory->Create(kQuicMaxDatagramSize)
                                       : nullptr;
  if (!cc) {
    cc = CreateBuiltinQuicCongestionController(cfg.quic_cc_algo, kQuicMaxDatagramSize);
  }
  auto raw = std::make_shared<AsioQuicClientEngine>(clock, queues->network(),
      cc ? std::move(cc) : CreateBuiltinQuicCongestionController(RTC_QUIC_CC_BBR, 1200));
  raw->SetTlsVerifyConfig(cfg.tls_verify_peer, cfg.tls_ca_cert_path, cfg.tls_pinned_cert_sha256);
  if (url.use_webtransport || cfg.transport_mode == RTC_TRANSPORT_MODE_MOQ_WEBTRANSPORT) {
    return std::make_shared<WebTransportClientEngine>(
        std::move(raw), url.authority, url.path, std::vector<std::string>{kMoqtDraft17Alpn});
  }
  return raw;
}

}  // namespace

void QuicVarInt::Append(uint64_t val, U8Vec* dst) {
  uint8_t b[8];
  if (val <= 63) {
    dst->push_back(uint8_t(val));
  } else if (val <= 16383) {
    WriteBigEndian16(b, uint16_t(val) | 0x4000u);
    dst->insert(dst->end(), b, b + 2);
  } else if (val <= 1073741823ULL) {
    WriteBigEndian32(b, uint32_t(val) | 0x80000000u);
    dst->insert(dst->end(), b, b + 4);
  } else {
    WriteBigEndian32(b, uint32_t((val >> 32) & 0x3FFFFFFFULL) | 0xC0000000u);
    WriteBigEndian32(b + 4, uint32_t(val & 0xFFFFFFFFULL));
    dst->insert(dst->end(), b, b + 8);
  }
}
bool QuicVarInt::Read(U8View data, size_t* offset, uint64_t* out_val) {
  if (*offset >= data.size()) {
    return false;
  }
  const uint8_t first = data[*offset];
  const size_t nbytes = size_t{1} << (first >> 6);
  if (nbytes > data.size() - *offset) {
    return false;
  }
  uint64_t v = first & 0x3Fu;
  for (size_t i = 1; i < nbytes; ++i) {
    v = (v << 8) | data[*offset + i];
  }
  *offset += nbytes;
  *out_val = v;
  return true;
}
size_t MoqtVarInt::EncodedSize(uint64_t val) {
  size_t idx = 0;
  while (idx < 7 && val >= kVi64Limits[idx]) {
    ++idx;
  }
  return kVi64Lens[idx];
}
void MoqtVarInt::Append(uint64_t val, U8Vec* dst) {
  uint8_t tmp[9];
  dst->insert(dst->end(), tmp, tmp + WriteMoqtVarInt(val, tmp));
}
bool MoqtVarInt::Read(U8View data, size_t* offset, uint64_t* out_val, bool* out_bad_cp) {
  SetPtr(out_bad_cp, false);
  if (*offset >= data.size()) {
    return false;
  }
  const uint8_t b0 = data[*offset];
  if ((b0 & 0xFEu) == 0xFCu) {
    SetPtr(out_bad_cp, true);
    return false;
  }
  static constexpr uint8_t kMasks[8] = {0x7Fu, 0x3Fu, 0x1Fu, 0x0Fu, 0x07u, 0x03u, 0x00u, 0x00u};
  size_t idx = (b0 == 0xFEu) ? 6 : 7;
  for (size_t i = 0; i < 6; ++i) {
    if (((b0 >> (7 - i)) & 1u) == 0) {
      idx = i;
      break;
    }
  }
  const size_t n = kVi64Lens[idx];
  if (n > data.size() - *offset) {
    return false;
  }
  uint64_t val = b0 & kMasks[idx];
  for (size_t i = 1; i < n; ++i) {
    val = (val << 8) | data[*offset + i];
  }
  *offset += n;
  *out_val = val;
  return true;
}
bool MoqtVarInt::ReadBytes(U8View d, size_t* off, U8Vec* out, size_t max_len, bool* bad_cp) {
  U8View s;
  return ReadMoqtSlice(d, off, max_len, bad_cp, &s) && (out->assign(s.begin(), s.end()), true);
}
bool MoqtVarInt::ReadString(U8View d, size_t* off, std::string* out, size_t max_len) {
  U8View s;
  return ReadMoqtSlice(d, off, max_len, nullptr, &s) &&
         (out->assign(reinterpret_cast<const char*>(s.data()), s.size()), true);
}
bool MoqtKeyValuePair::EncodeList(const std::vector<MoqtKeyValuePair>& items, U8Vec* out) {
  auto sorted = items;
  std::sort(sorted.begin(), sorted.end(), [](const auto& a,
      const auto& b) { return a.type < b.type; });
  uint64_t prev = 0;
  for (const auto& it : sorted) {
    if (it.type < prev || ((it.type & 1u) != 0 && it.bytes_value.size() > 65535)) {
      return false;
    }
    MoqtVarInt::Append(it.type - prev, out);
    prev = it.type;
    if ((it.type & 1u) == 0) {
      MoqtVarInt::Append(it.int_value, out);
    } else {
      MoqtVarInt::AppendBytes(it.bytes_value, out);
    }
  }
  return true;
}
bool MoqtKeyValuePair::DecodeList(U8View data, size_t* offset,
                                  std::vector<MoqtKeyValuePair>* out_items, bool* out_bad_cp) {
  SetPtr(out_bad_cp, false);
  out_items->clear();
  uint64_t prev = 0;
  while (*offset < data.size()) {
    uint64_t delta = 0;
    bool bad_cp = false;
    if (!MoqtVarInt::Read(data, offset, &delta, &bad_cp) || delta > UINT64_MAX - prev) {
      SetPtr(out_bad_cp, bad_cp);
      return false;
    }
    prev += delta;
    MoqtKeyValuePair kv{prev, 0, {}};
    if (!((prev & 1u) == 0 ? MoqtVarInt::Read(data, offset, &kv.int_value, &bad_cp) :
        MoqtVarInt::ReadBytes(data, offset, &kv.bytes_value, 65535, &bad_cp))) {
      SetPtr(out_bad_cp, bad_cp);
      return false;
    }
    out_items->push_back(std::move(kv));
  }
  return true;
}
bool MoqtTrackNamespace::Encode(U8Vec* out) const {
  if (fields.size() > 32) {
    return false;
  }
  size_t total = 0;
  for (const auto& f : fields) {
    if (f.empty() || (total += f.size()) > 4096) {
      return false;
    }
  }
  MoqtVarInt::Append(fields.size(), out);
  for (const auto& f : fields) {
    MoqtVarInt::AppendString(f, out);
  }
  return true;
}
bool MoqtTrackNamespace::Decode(U8View data, size_t* offset, MoqtTrackNamespace* out) {
  out->fields.clear();
  uint64_t count = 0;
  if (!MoqtVarInt::Read(data, offset, &count) || count > 32) {
    return false;
  }
  size_t total = 0;
  out->fields.reserve(size_t(count));
  for (uint64_t i = 0; i < count; ++i) {
    std::string f;
    if (!MoqtVarInt::ReadString(data, offset, &f, 4096) || f.empty() ||
        (total += f.size()) > 4096) { return false; }
    out->fields.push_back(std::move(f));
  }
  return true;
}
std::string MoqtTrackNamespace::ToSlashString() const {
  std::string out;
  for (size_t i = 0; i < fields.size(); ++i) {
    PushIf(i > 0, out, '/');
    out += fields[i];
  }
  return out;
}
U8Vec MoqtSubscriptionFilter::Encode() const {
  U8Vec out;
  MoqtVarInt::Append(static_cast<uint64_t>(type), &out);
  const bool abs = (type == MoqFilterType::kAbsoluteStart || type == MoqFilterType::kAbsoluteRange);
  MoqtVarInt::AppendIf(abs, start_location.group, &out);
  MoqtVarInt::AppendIf(abs, start_location.object, &out);
  MoqtVarInt::AppendIf(type == MoqFilterType::kAbsoluteRange, end_group_delta, &out);
  return out;
}
std::optional<MoqtSubscriptionFilter> MoqtSubscriptionFilter::Decode(U8View data) {
  size_t off = 0;
  uint64_t raw = 0;
  if (!MoqtVarInt::Read(data, &off, &raw) || raw < 0x01 || raw > 0x04) {
    return std::nullopt;
  }
  MoqtSubscriptionFilter f{static_cast<MoqFilterType>(raw), {}, 0};
  const bool abs = (f.type == MoqFilterType::kAbsoluteStart ||
      f.type == MoqFilterType::kAbsoluteRange);
  if ((abs && (!MoqtVarInt::Read(data, &off, &f.start_location.group) ||
               !MoqtVarInt::Read(data, &off, &f.start_location.object))) ||
      (f.type == MoqFilterType::kAbsoluteRange && !MoqtVarInt::Read(data, &off,
          &f.end_group_delta))) { return std::nullopt; }
  return off == data.size() ? std::optional<MoqtSubscriptionFilter>(f) : std::nullopt;
}
bool MoqtMessageParameters::Encode(U8Vec* out) const {
  if (forward && *forward > 1) {
    return false;
  }
  MoqtVarInt::Append(authorization_tokens.size() + size_t(delivery_timeout_ms.has_value()) +
      size_t(forward.has_value()) + size_t(subscriber_priority.has_value()) +
      size_t(subscription_filter.has_value()) + size_t(new_group_request.has_value()), out);
  uint64_t prev = 0;
  auto emit_vi = [&](uint64_t t, const std::optional<uint64_t>& v) {
    if (v) {
      MoqtVarInt::AppendAll({t - prev, *v}, out);
      prev = t;
    }
  };
  auto emit_u8 = [&](uint64_t t, const std::optional<uint8_t>& v) {
    if (v) {
      MoqtVarInt::Append(t - prev, out);
      out->push_back(*v);
      prev = t;
    }
  };
  emit_vi(0x02, delivery_timeout_ms);
  for (const auto& tok : authorization_tokens) {
    MoqtVarInt::Append(0x03 - prev, out);
    MoqtVarInt::AppendBytes(tok, out);
    prev = 0x03;
  }
  emit_u8(0x10, forward);
  emit_u8(0x20, subscriber_priority);
  if (subscription_filter) {
    MoqtVarInt::Append(0x21 - prev, out);
    MoqtVarInt::AppendBytes(subscription_filter->Encode(), out);
    prev = 0x21;
  }
  emit_vi(0x32, new_group_request);
  return true;
}
bool MoqtMessageParameters::Decode(U8View data, size_t* offset, MoqtMessageParameters* out) {
  *out = {};
  uint64_t num = 0, prev = 0;
  if (!MoqtVarInt::Read(data, offset, &num) || num > 64) {
    return false;
  }
  for (uint64_t i = 0, delta = 0, v = 0, v2 = 0; i < num; ++i) {
    if (!MoqtVarInt::Read(data, offset, &delta) || delta > UINT64_MAX - prev ||
        (i > 0 && delta == 0 && prev + delta != 0x03)) { return false; }
    const uint64_t pt = (prev += delta);
    if (pt == 0x02 || pt == 0x04 || pt == 0x08 || pt == 0x32) {
      if (!MoqtVarInt::Read(data, offset, &v)) {
        return false;
      }
      if (pt == 0x02 || pt == 0x32) {
        (pt == 0x02 ? out->delivery_timeout_ms : out->new_group_request) = v;
      }
    } else if (pt == 0x03) {
      U8Vec tok;
      if (!MoqtVarInt::ReadBytes(data, offset, &tok, 65535)) {
        return false;
      }
      out->authorization_tokens.push_back(std::move(tok));
    } else if (pt == 0x09) {
      if (!MoqtVarInt::Read(data, offset, &v) || !MoqtVarInt::Read(data, offset, &v2)) {
        return false;
      }
    } else if (pt == 0x10 || pt == 0x20 || pt == 0x22) {
      if (*offset >= data.size()) {
        return false;
      }
      const uint8_t b = data[(*offset)++];
      if ((pt == 0x10 && b > 1) || (pt == 0x22 && (b < 1 || b > 2))) {
        return false;
      }
      if (pt != 0x22) {
        (pt == 0x10 ? out->forward : out->subscriber_priority) = b;
      }
    } else if (pt == 0x21) {
      U8Vec fb;
      if (!MoqtVarInt::ReadBytes(data, offset, &fb, 64) ||
          !(out->subscription_filter = MoqtSubscriptionFilter::Decode(fb))) { return false; }
    } else {
      return false;
    }
  }
  return true;
}
U8Vec MoqControlMessage::Encode() const {
  using T = MoqControlMessageType;
  U8Vec b;
  b.reserve(64);
  const bool has_req = (type == T::kSubscribe || type == T::kRequestUpdate ||
                        type == T::kPublishNamespace || type == T::kSubscribeNamespace);
  const bool has_ns = (type == T::kSubscribe || type == T::kPublishNamespace || type ==
      T::kSubscribeNamespace || type == T::kNamespace || type == T::kNamespaceDone);
  if (has_req) {
    MoqtVarInt::AppendAll({request_id, required_request_id_delta}, &b);
  }
  if (has_ns) {
    track_namespace.Encode(&b);
  }
  if (type == T::kSetup) {
    MoqtKeyValuePair::EncodeList(setup_options, &b);
  } else if (type == T::kGoaway) {
    MoqtVarInt::AppendString(new_session_uri, &b);
    MoqtVarInt::Append(goaway_timeout_ms, &b);
  } else if (type == T::kSubscribe) {
    MoqtVarInt::AppendString(track_name, &b);
    parameters.Encode(&b);
  } else if (type == T::kSubscribeOk) {
    MoqtVarInt::Append(track_alias, &b);
    parameters.Encode(&b);
    MoqtKeyValuePair::EncodeList(track_properties, &b);
  } else if (type == T::kSubscribeNamespace) {
    MoqtVarInt::Append(subscribe_options, &b);
    parameters.Encode(&b);
  } else if (type == T::kRequestOk || type == T::kRequestUpdate || type == T::kPublishNamespace) {
    parameters.Encode(&b);
  }
  if (b.size() > 65535) {
    return {};
  }
  U8Vec f;
  f.reserve(6 + b.size());
  MoqtVarInt::Append(static_cast<uint64_t>(type), &f);
  f.insert(f.end(), {uint8_t((b.size() >> 8) & 0xFFu), uint8_t(b.size() & 0xFFu)});
  f.insert(f.end(), b.begin(), b.end());
  return f;
}
std::optional<MoqControlMessage> MoqControlMessage::Decode(U8View data, size_t*
    consumed, bool* out_viol, uint64_t* out_err) {
  using T = MoqControlMessageType;
  SetViolation(out_viol, out_err, false, kErrNo);
  auto fail = [&](uint64_t code) -> std::optional<MoqControlMessage> {
    SetViolation(out_viol, out_err, true, code);
    return std::nullopt;
  };
  size_t off = 0, boff = 0;
  uint64_t raw_type = 0, err = kErrViol;
  bool bad_vi = false;
  if (!MoqtVarInt::Read(data, &off, &raw_type, &bad_vi)) {
    return bad_vi ? fail(kErrViol) : std::nullopt;
  }
  if (data.size() - off < 2) {
    return std::nullopt;
  }
  const uint16_t blen = ReadBigEndian16(data.data() + off);
  off += 2;
  if (blen > data.size() - off) {
    return std::nullopt;
  }
  const auto body = data.subview(off, blen);
  MoqControlMessage msg;
  msg.type = static_cast<T>(raw_type);
  auto rd_vi = [&](uint64_t* v) { return MoqtVarInt::Read(body, &boff, v); };
  auto rd_ns = [&](bool ne) {
    return MoqtTrackNamespace::Decode(body, &boff, &msg.track_namespace) &&
           (!ne || !msg.track_namespace.empty());
  };
  auto rd_p = [&]() { return MoqtMessageParameters::Decode(body, &boff, &msg.parameters); };
  auto rd_req = [&]() {
    if (!rd_vi(&msg.request_id) || !rd_vi(&msg.required_request_id_delta)) {
      return false;
    }
    err = msg.required_request_id_delta > msg.request_id / 2 ? kMoqtErrInvalidRequiredRequestId :
        err;
    return msg.required_request_id_delta <= msg.request_id / 2;
  };
  auto rd_kv = [&](std::vector<MoqtKeyValuePair>* dst) {
    bool bad_cp = false;
    const bool ok = MoqtKeyValuePair::DecodeList(body, &boff, dst, &bad_cp);
    err = !ok ? (bad_cp ? kErrViol : kMoqtErrKeyValueFormattingError) : err;
    return ok;
  };
  bool ok = false;
  switch (msg.type) {
    case T::kSetup:
      ok = rd_kv(&msg.setup_options);
      break;
    case T::kGoaway:
      ok = MoqtVarInt::ReadString(body, &boff, &msg.new_session_uri, 8192) &&
           rd_vi(&msg.goaway_timeout_ms);
      break;
    case T::kRequestOk:
      ok = rd_p();
      break;
    case T::kSubscribe:
      ok = rd_req() && rd_ns(true) &&
           MoqtVarInt::ReadString(body, &boff, &msg.track_name, 4096) && rd_p();
      break;
    case T::kSubscribeOk:
      ok = rd_vi(&msg.track_alias) && rd_p() && rd_kv(&msg.track_properties);
      break;
    case T::kRequestUpdate:
      ok = rd_req() && rd_p();
      break;
    case T::kPublishNamespace:
      ok = rd_req() && rd_ns(true) && rd_p();
      break;
    case T::kSubscribeNamespace:
      ok = rd_req() && rd_ns(false) && rd_vi(&msg.subscribe_options) &&
           msg.subscribe_options <= 0x02 && rd_p();
      break;
    case T::kNamespace:
    case T::kNamespaceDone:
      ok = rd_ns(false);
      break;
  }
  if (!ok || boff != body.size()) {
    return fail(err);
  }
  *consumed = off + blen;
  return msg;
}
U8Vec MoqSubgroupHeader::Encode() const {
  const uint64_t type = 0x10u | (has_properties ? 0x01u : 0u) | (end_of_group ? 0x08u : 0u) |
                        (default_priority ? 0x20u : 0u) |
                        (subgroup_id_from_first_object ? 0x02u : (subgroup_id != 0 ? 0x04u : 0u));
  U8Vec out;
  out.reserve(16);
  MoqtVarInt::Append(type, &out);
  MoqtVarInt::Append(track_alias, &out);
  MoqtVarInt::Append(group_id, &out);
  MoqtVarInt::AppendIf(!subgroup_id_from_first_object && subgroup_id != 0, subgroup_id, &out);
  PushIf(!default_priority, out, publisher_priority);
  return out;
}
std::optional<MoqSubgroupHeader> MoqSubgroupHeader::Decode(U8View data, size_t*
    consumed, bool* out_protocol_violation) {
  SetViolation(out_protocol_violation, nullptr, false, 0);
  size_t off = 0;
  uint64_t stype = 0;
  bool bad_vi = false;
  if (!MoqtVarInt::Read(data, &off, &stype, &bad_vi) || !IsValidSubgroupType(stype)) {
    SetViolation(out_protocol_violation, nullptr, bad_vi || off > 0, 0);
    return std::nullopt;
  }
  const uint64_t sid_mode = (stype & 0x06u) >> 1;
  MoqSubgroupHeader hdr{0, 0, 0, 64, (stype & 0x01u) != 0, sid_mode == 0x01u, (stype & 0x08u) != 0,
                        (stype & 0x20u) != 0};
  if (!MoqtVarInt::Read(data, &off, &hdr.track_alias, &bad_vi) ||
      !MoqtVarInt::Read(data, &off, &hdr.group_id, &bad_vi) ||
      (sid_mode == 0x02u && !MoqtVarInt::Read(data, &off, &hdr.subgroup_id, &bad_vi))) {
    SetViolation(out_protocol_violation, nullptr, bad_vi, 0);
    return std::nullopt;
  }
  if (!hdr.default_priority) {
    if (off >= data.size()) {
      return std::nullopt;
    }
    hdr.publisher_priority = data[off++];
  }
  *consumed = off;
  return hdr;
}
U8Vec MoqtSubgroupObject::Encode(std::optional<uint64_t> prev_id, bool hdr_has_props) const {
  const uint64_t delta =
      prev_id ? (object_id > *prev_id ? object_id - *prev_id - 1 : 0) : object_id;
  U8Vec out;
  out.reserve(16 + payload.size());
  MoqtVarInt::Append(delta, &out);
  if (hdr_has_props) {
    U8Vec pb;
    MoqtKeyValuePair::EncodeList(properties, &pb);
    MoqtVarInt::AppendBytes(pb, &out);
  }
  if (!payload.empty()) {
    MoqtVarInt::AppendBytes(payload, &out);
  } else {
    MoqtVarInt::Append(0, &out);
    MoqtVarInt::Append(static_cast<uint64_t>(status), &out);
  }
  return out;
}
std::optional<MoqtSubgroupObject> MoqtSubgroupObject::Decode(U8View data, std::optional<uint64_t>
    prev_id, bool hdr_has_props, size_t* consumed, bool* out_viol, uint64_t* out_err) {
  auto v = DecodeSubgroupObjectView(data, prev_id, hdr_has_props, consumed, out_viol, out_err);
  return v ? std::optional<MoqtSubgroupObject>(MoqtSubgroupObject{
                 v->object_id, std::move(v->properties), v->status,
                 U8Vec(v->payload.begin(), v->payload.end())}) : std::nullopt;
}
U8Vec MoqtObjectDatagram::Encode() const {
  const bool has_props = !properties.empty();
  const bool st_only = payload.empty() && status != kObjNorm;
  const uint64_t dtype = (has_props ? 0x01u : 0u) | ((end_of_group && !st_only) ? 0x02u : 0u) |
      (object_id == 0 ? 0x04u : 0u) | (default_priority ? 0x08u : 0u) | (st_only ? 0x20u : 0u);
  U8Vec out;
  out.reserve(20 + payload.size());
  MoqtVarInt::Append(dtype, &out);
  MoqtVarInt::Append(track_alias, &out);
  MoqtVarInt::Append(group_id, &out);
  MoqtVarInt::AppendIf(object_id != 0, object_id, &out);
  PushIf(!default_priority, out, publisher_priority);
  if (has_props) {
    U8Vec pb;
    MoqtKeyValuePair::EncodeList(properties, &pb);
    MoqtVarInt::AppendBytes(pb, &out);
  }
  if (st_only) {
    MoqtVarInt::Append(static_cast<uint64_t>(status), &out);
  } else {
    out.insert(out.end(), payload.begin(), payload.end());
  }
  return out;
}
std::optional<MoqtObjectDatagram> MoqtObjectDatagram::Decode(U8View data,
                                                             bool* out_viol, uint64_t* out_err) {
  SetViolation(out_viol, out_err, false, kErrNo);
  auto fail = [&](uint64_t code) -> std::optional<MoqtObjectDatagram> {
    SetViolation(out_viol, out_err, true, code);
    return std::nullopt;
  };
  size_t off = 0;
  uint64_t dtype = 0, perr = kErrViol, raw_st = 0;
  bool bad_vi = false;
  if (!MoqtVarInt::Read(data, &off, &dtype, &bad_vi) ||
      !((dtype <= 0x0Fu) || (dtype >= 0x20u && dtype <= 0x2Fu)) || (dtype & 0x22u) == 0x22u) {
    return fail(kErrViol);
  }
  MoqtObjectDatagram dg;
  dg.end_of_group = (dtype & 0x02u) != 0;
  dg.default_priority = (dtype & 0x08u) != 0;
  const bool zero_oid = (dtype & 0x04u) != 0, has_st = (dtype & 0x20u) != 0;
  const bool has_props = (dtype & 0x01u) != 0;
  if (!MoqtVarInt::Read(data, &off, &dg.track_alias, &bad_vi) ||
      !MoqtVarInt::Read(data, &off, &dg.group_id, &bad_vi) ||
      (!zero_oid && !MoqtVarInt::Read(data, &off, &dg.object_id, &bad_vi)) ||
      (!dg.default_priority && off >= data.size())) { return fail(kErrViol); }
  if (!dg.default_priority) {
    dg.publisher_priority = data[off++];
  }
  if (has_props && ReadMoqtProps(data, &off, false, &dg.properties, &perr) != 1) {
    return fail(perr);
  }
  if (has_st) {
    if (!MoqtVarInt::Read(data, &off, &raw_st, &bad_vi) || off != data.size() ||
        !IsValidObjStatus(raw_st, has_props)) { return fail(kErrViol); }
    dg.status = static_cast<MoqtObjectStatus>(raw_st);
  } else {
    dg.payload.assign(data.data() + off, data.data() + data.size());
  }
  return dg;
}
U8Vec MoqDataPackager::PackObject(const MoqDataObject& obj) {
  U8Vec out;
  out.reserve(32 + obj.sender_peer_id.size() + obj.label.size() + obj.protocol.size() +
              obj.payload.size());
  MoqtVarInt::Append(obj.object_id, &out);
  MoqtVarInt::AppendString(obj.sender_peer_id, &out);
  MoqtVarInt::AppendString(obj.label, &out);
  MoqtVarInt::AppendString(obj.protocol, &out);
  MoqtVarInt::Append(obj.timestamp_us, &out);
  out.push_back((obj.is_binary ? 1u : 0u) | (obj.ordered ? 2u : 0u) | (obj.is_close ? 4u : 0u));
  MoqtVarInt::AppendBytes(obj.payload, &out);
  return out;
}
std::optional<MoqDataObject> MoqDataPackager::UnpackObject(U8View data, size_t* consumed) {
  size_t off = 0;
  MoqDataObject obj;
  if (!MoqtVarInt::Read(data, &off, &obj.object_id) || !MoqtVarInt::ReadString(data, &off,
      &obj.sender_peer_id, 1024) || !MoqtVarInt::ReadString(data, &off, &obj.label, 1024) ||
      !MoqtVarInt::ReadString(data, &off, &obj.protocol, 1024) || !MoqtVarInt::Read(data, &off,
      &obj.timestamp_us) || off >= data.size()) { return std::nullopt; }
  const uint8_t flags = data[off++];
  obj.is_binary = (flags & 0x01u) != 0;
  obj.ordered = (flags & 0x02u) != 0;
  obj.is_close = (flags & 0x04u) != 0;
  if (!MoqtVarInt::ReadBytes(data, &off, &obj.payload, 16 * 1024 * 1024)) {
    return std::nullopt;
  }
  *consumed = off;
  return obj;
}
std::optional<EncodedVideoFrame> LocFramePackager::UnpackPayload(U8View payload) {
  size_t off = 0, moff = 0;
  U8View ms;
  uint64_t cap_us = 0, rtp_ts = 0, fid = 0;
  if (!ReadMoqtSlice(payload, &off, 4096, nullptr, &ms) || !MoqtVarInt::Read(ms, &moff, &cap_us)
      || !MoqtVarInt::Read(ms, &moff, &rtp_ts) || !MoqtVarInt::Read(ms, &moff, &fid) || cap_us >=
      uint64_t(INT64_MAX) || fid > uint64_t(INT64_MAX / 2) || ms.size() - moff < 2) {
    return std::nullopt;
  }
  const uint8_t flags = ms[moff++], nrefs = std::min<uint8_t>(ms[moff++], 4);
  EncodedVideoFrame f;
  f.capture_time = Timestamp::Micros(int64_t(cap_us));
  f.rtp_timestamp = uint32_t(rtp_ts);
  f.codec = (flags & 0x04u) != 0 ? VideoCodec::kH265 : VideoCodec::kH264;
  f.layer = (flags & 0x08u) != 0 ? kHighL : kLowL;
  f.dep.frame_id = int64_t(fid);
  f.dep.is_keyframe = (flags & 0x01u) != 0;
  f.dep.discardable = (flags & 0x02u) != 0;
  f.dep.spatial_id = uint8_t(f.layer);
  f.dep.temporal_id = (flags >> 4) & 0x07u;
  f.dep.num_references = nrefs;
  for (uint8_t i = 0; i < nrefs; ++i) {
    uint64_t diff = 0;
    if (!MoqtVarInt::Read(ms, &moff, &diff) || diff == 0 || diff > fid) {
      return std::nullopt;
    }
    f.dep.references[i] = f.dep.frame_id - int64_t(diff);
  }
  f.data.assign(payload.data() + off, payload.data() + payload.size());
  return f;
}
U8Vec LocFramePackager::PackObject(uint64_t object_id, const EncodedVideoFrame&
    frame, std::optional<uint64_t> prev_id) {
  const uint64_t delta =
      prev_id ? (object_id > *prev_id ? object_id - *prev_id - 1 : 0) : object_id;
  uint8_t meta[80];
  const size_t mlen = BuildLocMeta(frame, meta);
  const size_t plen = MoqtVarInt::EncodedSize(mlen) + mlen + frame.data.size();
  U8Vec out;
  out.reserve(MoqtVarInt::EncodedSize(delta) + MoqtVarInt::EncodedSize(plen) + plen);
  MoqtVarInt::Append(delta, &out);
  MoqtVarInt::Append(plen, &out);
  MoqtVarInt::Append(mlen, &out);
  out.insert(out.end(), meta, meta + mlen);
  out.insert(out.end(), frame.data.begin(), frame.data.end());
  return out;
}
std::optional<EncodedVideoFrame> LocFramePackager::UnpackObject(U8View data,
    size_t* consumed, uint64_t* out_object_id, std::optional<uint64_t> prev_id) {
  auto sub_obj = DecodeSubgroupObjectView(data, prev_id, false, consumed, nullptr, nullptr);
  if (!sub_obj || sub_obj->status != kObjNorm) {
    return std::nullopt;
  }
  if (out_object_id) {
    *out_object_id = sub_obj->object_id;
  }
  return UnpackPayload(sub_obj->payload);
}
TargetTransferRate MoqBweAdapter::ConvertSnapshot(const QuicCongestionSnapshot& snap) const {
  std::lock_guard<std::mutex> lock(mu_);
  const TimeDelta rtt = std::max(TimeDelta::Millis(2), snap.smoothed_rtt);
  const DataRate cwnd_rate = snap.cwnd / rtt;
  auto make_rate = [&](DataRate target, double loss) {
    TargetTransferRate msg;
    msg.at_time = msg.network_estimate.update_time = snap.timestamp;
    msg.target_rate = msg.network_estimate.link_capacity = target;
    msg.stable_target_rate = target * 0.92;
    msg.rtt = rtt;
    msg.loss_rate_ratio = loss;
    return msg;
  };
  if (start_bitrate_ > DataRate::Zero() && snap.delivery_rate == DataRate::Zero() &&
      snap.packets_sent < 12 && snap.packets_lost == 0) {
    return make_rate(std::clamp(start_bitrate_, min_bitrate_, max_bitrate_), 0.0);
  }
  DataRate target = snap.cc_bandwidth_estimate > DataRate::Zero()
                        ? std::min(snap.cc_bandwidth_estimate, cwnd_rate) : cwnd_rate;
  const bool no_unsent = snap.unsent_stream_bytes == DataSize::Zero();
  const bool app_lim = no_unsent && snap.bytes_in_flight.bytes() * 2 < snap.cwnd.bytes();
  const bool has_q = !no_unsent || snap.bytes_in_flight.bytes() * 3 >= snap.cwnd.bytes() * 2;
  const bool sat = !app_lim && (snap.bytes_in_flight.bytes() * 2 >= snap.cwnd.bytes() ||
      snap.unsent_stream_bytes > snap.cwnd || (has_q && snap.min_rtt > TimeDelta::Zero() &&
      snap.smoothed_rtt > snap.min_rtt * 1.35 + TimeDelta::Millis(5)));
  if (snap.delivery_rate > DataRate::Zero() && sat) {
    const bool heavy_q = snap.unsent_stream_bytes > snap.cwnd || (has_q && snap.min_rtt >
        TimeDelta::Zero() && snap.smoothed_rtt > snap.min_rtt * 1.60 + TimeDelta::Millis(10));
    if (heavy_q || snap.cc_bandwidth_estimate == DataRate::Zero() || !no_unsent ||
        snap.bytes_in_flight.bytes() * 4 >= snap.cwnd.bytes() * 3) {
      target = std::min(target, snap.delivery_rate * (heavy_q ? 0.90 : 1.03));
    }
    app_limited_probe_rate_ = DataRate::Zero();
    last_probe_step_ = snap.timestamp;
  } else if (!sat && no_unsent && snap.recent_loss_ratio < 0.015 && snap.timestamp.IsFinite() &&
             target < cwnd_rate) {
    if (!last_probe_step_.IsFinite()) {
      last_probe_step_ = snap.timestamp;
      app_limited_probe_rate_ = target;
    } else if ((snap.timestamp - last_probe_step_) >= TimeDelta::Millis(200)) {
      last_probe_step_ = snap.timestamp;
      const DataRate next_p =
          std::max(target, app_limited_probe_rate_) * 1.25 + DataRate::KilobitsPerSec(60);
      app_limited_probe_rate_ = std::min(cwnd_rate, next_p);
    }
    target = std::max(target, std::min(cwnd_rate, app_limited_probe_rate_));
  }
  return make_rate(std::clamp(target, min_bitrate_, max_bitrate_),
                   std::clamp(snap.recent_loss_ratio, 0.0, 1.0));
}
namespace moq_detail {

bool MoqReadBuffer::Append(U8View chunk, size_t max_bytes) {
  if (Size() + chunk.size() > max_bytes) {
    return false;
  }
  if (!chunk.empty()) {
    if (off > 0 && data.size() + chunk.size() > data.capacity()) {
      const size_t rem = data.size() - off;
      if (rem > 0) {
        std::memmove(data.data(), data.data() + off, rem);
      }
      data.resize(rem);
      off = 0;
    }
    data.insert(data.end(), chunk.begin(), chunk.end());
  }
  return true;
}
void MoqReadBuffer::Consume(size_t n) {
  off += n;
  if (off >= data.size()) {
    Clear();
  } else if (off >= 4096 && off * 2 >= data.size()) {
    const size_t rem = data.size() - off;
    std::memmove(data.data(), data.data() + off, rem);
    data.resize(rem);
    off = 0;
  }
}
MoqtUniClassify PeekMoqtUniType(U8View data) {
  size_t off = 0;
  uint64_t stype = 0;
  bool bad_vi = false;
  if (!MoqtVarInt::Read(data, &off, &stype, &bad_vi)) {
    return bad_vi ? MoqUniC::kError : MoqUniC::kNeedMore;
  }
  return stype == static_cast<uint64_t>(MoqCtrlT::kSetup) ? MoqUniC::kControl :
      IsValidSubgroupType(stype) ? MoqUniC::kSubgroup : MoqUniC::kError;
}
MoqtUniClassify StepMoqtUni(MoqReadBuffer* buf, bool fin, bool consume_hdr,
                            std::optional<uint64_t>* ctrl_sid, uint64_t sid,
                            MoqSubgroupHeader* out_hdr, bool* out_erase) {
  *out_erase = false;
  const auto cls = PeekMoqtUniType(buf->View());
  if (cls == MoqUniC::kNeedMore) {
    *out_erase = fin;
    return cls;
  }
  if (cls == MoqUniC::kError ||
      (cls == MoqUniC::kControl && ((*ctrl_sid && **ctrl_sid != sid) || fin))) {
    return MoqUniC::kError;
  }
  if (cls == MoqUniC::kControl) {
    *ctrl_sid = sid;
    return MoqUniC::kControl;
  }
  size_t hcons = 0;
  bool viol = false;
  auto hdr = MoqSubgroupHeader::Decode(buf->View(), &hcons, &viol);
  if (viol) {
    return MoqUniC::kError;
  }
  if (!hdr) {
    *out_erase = fin;
    return MoqUniC::kNeedMore;
  }
  *out_hdr = *hdr;
  if (consume_hdr) {
    buf->Consume(hcons);
  }
  return MoqUniC::kSubgroup;
}
bool MoqtReqTracker::Accept(const MoqControlMessage& msg, bool expect_even, bool first_on_stream,
                            uint64_t* out_err) {
  const bool is_init = msg.type == MoqCtrlT::kSubscribe || msg.type == MoqCtrlT::kPublishNamespace
      || msg.type == MoqCtrlT::kSubscribeNamespace;
  const bool valid_type = first_on_stream ? is_init : (msg.type == MoqCtrlT::kRequestUpdate);
  if (!valid_type || (((msg.request_id & 1u) == 0) != expect_even)) {
    *out_err = !valid_type ? kErrViol : kErrReqId;
    return false;
  }
  if (seen_ids.size() >= 4096) {
    seen_ids.erase(seen_ids.begin());
  }
  if (!seen_ids.insert(msg.request_id).second) {
    *out_err = kErrReqId;
    return false;
  }
  return true;
}
bool VerifyMoqtAuthTokens(const std::vector<U8Vec>& raw_tokens, std::string_view expected) {
  bool any_match = false;
  for (const auto& raw_vec : raw_tokens) {
    const U8View raw(raw_vec);
    size_t off = 0;
    uint64_t at = 0, tt = 0, aid = 0;
    const bool parsed = MoqtVarInt::Read(raw, &off, &at) && ((at == 0x03 && MoqtVarInt::Read(raw,
        &off, &tt)) || (at == 0x01 && MoqtVarInt::Read(raw, &off, &aid) && MoqtVarInt::Read(raw,
        &off, &tt)));
    if (ConstantTimeTokenEquals({reinterpret_cast<const char*>(raw.data()), raw.size()},
                                expected) || (parsed && ConstantTimeTokenEquals(
                       {reinterpret_cast<const char*>(raw.data() + off), raw.size() - off},
                       expected))) { any_match = true; }
  }
  return any_match;
}
U8Vec EncodeMoqtSetup(std::string_view impl, std::string_view path,
                                     std::string_view authority, std::string_view auth_token) {
  MoqControlMessage m;
  m.type = MoqCtrlT::kSetup;
  PushIf(!path.empty(), m.setup_options, MoqtKeyValuePair::MakeString(kMoqtSetupOptionPath, path));
  PushIf(!authority.empty(), m.setup_options,
      MoqtKeyValuePair::MakeString(kMoqtSetupOptionAuthority, authority));
  if (!auth_token.empty()) {
    U8Vec tok = {0x03, 0x00};
    tok.insert(tok.end(), auth_token.begin(), auth_token.end());
    m.setup_options.push_back(MoqtKeyValuePair::MakeBytes(kMoqtSetupOptionAuthToken, tok));
  }
  m.setup_options.push_back(MoqtKeyValuePair::MakeString(kMoqtSetupOptionImplementation, impl));
  return m.Encode();
}
U8Vec EncodeMoqtSubscribe(uint64_t req_id, const MoqtTrackNamespace& ns,
    std::string_view name, uint8_t prio, MoqFilterType filter, std::optional<uint8_t> fwd,
    std::optional<uint64_t> timeout_ms, std::optional<uint64_t> ngr) {
  MoqControlMessage m;
  m.type = MoqCtrlT::kSubscribe;
  m.request_id = req_id;
  m.track_namespace = ns;
  m.track_name.assign(name.data(), name.size());
  m.parameters.delivery_timeout_ms = timeout_ms;
  m.parameters.forward = fwd;
  m.parameters.subscriber_priority = prio;
  m.parameters.subscription_filter = MoqtSubscriptionFilter{filter, {}, 0};
  m.parameters.new_group_request = ngr;
  return m.Encode();
}

}  // namespace moq_detail

namespace {

struct MoqRelayBackendImpl final : ISessionBackend, IMoqQuicEngineObserver {
  struct OutboundSg {
    uint64_t sid = 0;
    std::optional<uint64_t> prev_oid;
  };
  struct ActiveGroup {
    uint64_t gid = 0, next_oid = 0;
    Timestamp started_at = Timestamp::MinusInfinity();
    std::map<uint8_t, OutboundSg> sgs;
  };
  struct UniStream {
    enum class Kind : uint8_t { kUnknown, kControl, kSubgroup } kind = Kind::kUnknown;
    MoqSubgroupHeader hdr;
    std::optional<uint64_t> prev_oid;
    moq_detail::MoqReadBuffer buf;
  };
  enum class OutKind : uint8_t {
    kSubNs, kPubVideoNs, kPubDataNs, kSubData, kSubVideoLow, kSubVideoHigh };
  struct OutReq {
    OutKind kind = OutKind::kSubNs;
    uint64_t sid = 0;
    std::string target_id;
    moq_detail::MoqReadBuffer rx_buf;
  };
  struct InReq {
    bool parsed = false;
    std::string track_name;
    moq_detail::MoqReadBuffer rx_buf;
  };
  struct SubTrack {
    std::string track_id;
    MoqtTrackNamespace remote_ns;
    SpatialLayer pref_layer = kHighL;
    std::optional<uint64_t> low_sid, high_sid, low_alias, high_alias, last_gid_layer[2];
    uint64_t largest_grp = 0, min_valid_gid[2]{0, 0}, timer_tok = 0;
    std::optional<int64_t> last_fid_layer[2], last_ins_fid, prev_uts;
    std::optional<uint32_t> last_kf_rtp_ts;
    std::optional<uint8_t> cur_sid;
    FrameBuffer3 frame_buf{256};
    VCMJitterEstimator jitter_est;
    VCMTiming timing;
    RtpTimestampUnwrapper ts_unwrap;
    std::optional<Timestamp> prev_rx_time;
    std::optional<DataSize> prev_fsize;
    Timestamp last_render = Timestamp::MinusInfinity(), next_wakeup = Timestamp::PlusInfinity();
    Timestamp last_kf_sent = Timestamp::MinusInfinity();
    SubTrack(Timestamp now, bool zero_delay) : timing(now, zero_delay) {}
  };
  struct PendingDcMsg {
    U8Vec payload;
    bool is_bin = true;
  };
  struct DcState {
    int cid = 0;
    DataChannelConfig cfg;
    rtc_data_channel_state_e state = RTC_DATA_CHANNEL_CONNECTING;
    bool loc_made = false, announced = false, open_sent = false;
    std::optional<uint64_t> pub_ns_sid, ord_sid, ord_prev_oid;
    uint64_t next_oid = 0;
    std::deque<PendingDcMsg> pending;
  };
  Clock* const clock;
  SdkTaskQueues* const queues;
  const EngineConfig config;
  ISessionBackendObserver* const observer;
  ParsedMoqUrl parsed_url;
  std::shared_ptr<IMoqQuicEngine> eng;
  MoqBweAdapter bwe_adapter;
  std::string room_id, self_id;
  bool started = false, connected = false, tick_on = false;
  bool setup_rx = false, layer_active[2]{true, true};
  uint32_t last_target_bps = 0;
  uint64_t lctrl_sid = 0, next_req_id = 0, sub_ns_sid = 0, pvid_sid = 0, sub_data_sid = 0;
  uint64_t dd_alias = kDnDataA, cur_gid[2]{0, 0}, next_timer_tok = 0;
  uint64_t frames_decoded = 0, kf_reqs_sent = 0;
  int64_t next_fid[2]{0, 0};
  std::atomic<bool> ready{false};
  std::optional<uint64_t> pctrl_sid;
  std::map<uint64_t, OutReq> out_reqs;
  std::map<uint64_t, InReq> in_reqs;
  std::map<uint64_t, UniStream> uni_streams;
  moq_detail::MoqtReqTracker bidi;
  std::map<uint64_t, uint64_t> alias_to_sid;
  std::deque<EncodedVideoFrame> pre_q;
  std::optional<int64_t> last_base_fid[2], last_tl_fid[2][8];
  std::optional<ActiveGroup> active_grp[2];
  std::map<std::string, std::unique_ptr<SubTrack>> subs;
  std::map<uint64_t, SubTrack*> alias_to_sub;
  int next_dc_id = 0;
  std::map<int, DcState> dcs;
  std::map<std::string, int> label_to_dc;
  std::set<std::pair<std::string, int>> dc_peers;
  std::multimap<Timestamp, uint64_t> ttl_streams;
  mutable std::mutex dc_mu;
  std::set<int> valid_dcs;
  Timestamp stats_ts = Timestamp::MinusInfinity();
  ScopedTaskSafety safety;
  MoqRelayBackendImpl(Clock* clk, SdkTaskQueues* q, const EngineConfig& cfg,
      ISessionBackendObserver* obs, std::shared_ptr<IMoqQuicEngine> e) : clock(clk), queues(q),
      config(cfg), observer(obs),
      parsed_url(MoqRelayBackend::ParseMoqUrl(cfg.signaling_or_moq_url)), eng(e ? std::move(e) :
      BuildDefaultMoqTransportEngine(clk, q, cfg, parsed_url)),
      bwe_adapter(DataRate::BitsPerSec(cfg.min_bitrate_bps),
      DataRate::BitsPerSec(cfg.max_bitrate_bps), DataRate::BitsPerSec(cfg.start_bitrate_bps)),
      safety(PendingTaskSafetyFlag::CreateDetached()) {
    if (eng) {
      eng->SetObserver(this);
    }
  }
  ~MoqRelayBackendImpl() override {
    if (eng) {
      eng->SetObserver(nullptr);
    }
    StopSession();
  }
  template <typename F> void Post(F&& fn) {
    queues->worker()->PostTask(SafeTask(safety.flag(), std::forward<F>(fn)));
  }
  template <typename F> void Sync(F&& fn) {
    if (!queues->worker()->IsStopped()) {
      queues->worker()->Invoke(std::forward<F>(fn));
    }
  }
  template <typename F> void Obs(F&& fn) {
    if (observer) {
      fn(observer);
    }
  }
  uint64_t AllocReqId() {
    const uint64_t id = next_req_id;
    next_req_id += 2;
    return id;
  }
  std::string CanonPeer(std::string_view id) const {
    const std::string pfx = room_id + "/";
    if (id.size() > pfx.size() && id.substr(0, pfx.size()) == pfx) {
      return std::string(id.substr(pfx.size()));
    }
    const size_t sl = id.rfind('/');
    return (sl != std::string_view::npos && sl + 1 < id.size()) ? std::string(id.substr(sl + 1))
                                                                : std::string(id);
  }
  void ClearStreams() {
    connected = setup_rx = false;
    ready.store(false, kMoRel);
    pctrl_sid.reset();
    lctrl_sid = sub_ns_sid = pvid_sid = sub_data_sid = 0;
    out_reqs.clear();
    in_reqs.clear();
    uni_streams.clear();
    bidi.Clear();
    alias_to_sid.clear();
    alias_to_sub.clear();
    ttl_streams.clear();
    active_grp[0].reset();
    active_grp[1].reset();
  }
  void UnbindSub(SubTrack* ctx, bool close_streams) {
    if (close_streams && connected && eng) {
      for (const auto& osid : {ctx->low_sid, ctx->high_sid}) {
        if (osid) {
          eng->StopSending(*osid, 0);
          eng->ResetStream(*osid, 0);
          out_reqs.erase(*osid);
        }
      }
    }
    for (const auto& oa : {ctx->low_alias, ctx->high_alias}) {
      if (oa) {
        alias_to_sub.erase(*oa);
        alias_to_sid.erase(*oa);
      }
    }
  }
  void CloseViol(uint64_t err) { QuicCloseIf(eng, err != kErrNo ? err : kErrViol); }
  uint64_t OpenOutReq(OutKind kind, U8View wire, std::string target_id = {}) {
    const uint64_t sid = eng->OpenBidirectionalStream();
    if (sid != UINT64_MAX) {
      out_reqs[sid] = {kind, sid, std::move(target_id), {}};
      eng->WriteStream(sid, wire, false);
    }
    return sid;
  }
  void SendReqUpdate(uint64_t sid, std::optional<uint8_t> fwd, std::optional<uint64_t> ngr) {
    eng->WriteStream(sid, moq_detail::EncodeMoqtReqUpdate(AllocReqId(), fwd, ngr), false);
  }
  void CleanStream(uint64_t sid) {
    in_reqs.erase(sid);
    for (auto ait = alias_to_sid.begin(); ait != alias_to_sid.end();) {
      ait = ait->second == sid ? alias_to_sid.erase(ait) : std::next(ait);
    }
    out_reqs.erase(sid);
  }
  void FlushPre() {
    if (!connected || !setup_rx || !eng) {
      return;
    }
    if (config.enable_datachannel) {
      for (auto& [cid, dch] : dcs) {
        while (dch.state != RTC_DATA_CHANNEL_CLOSED && !dch.pending.empty()) {
          auto m = std::move(dch.pending.front());
          dch.pending.pop_front();
          SendDc(cid, m.payload, m.is_bin, false);
        }
      }
    }
    while (!pre_q.empty()) {
      auto f = std::move(pre_q.front());
      pre_q.pop_front();
      SendFrame(std::move(f));
    }
  }
  void SendFrame(EncodedVideoFrame f) {
    const size_t lidx = f.layer == kHighL ? 1 : 0;
    if (!connected || !eng || (config.enable_simulcast && !layer_active[lidx])) {
      return;
    }
    if (!setup_rx) {
      if (f.dep.is_keyframe) {
        pre_q.erase(std::remove_if(pre_q.begin(), pre_q.end(),
                                   [&](const auto& x) { return x.layer == f.layer; }),
                    pre_q.end());
      }
      PushIf(pre_q.size() < 64, pre_q, std::move(f));
      return;
    }
    const Timestamp now = clock->CurrentTime();
    if (active_grp[lidx]) {
      const auto qs = eng->GetCongestionSnapshot();
      const DataRate dr = std::max(DataRate::KilobitsPerSec(150), qs.delivery_rate >
          DataRate::Zero() ? qs.delivery_rate : qs.pacing_rate);
      const TimeDelta to = TimeDelta::Millis(config.moq_delivery_timeout_ms);
      const bool exp = (now - active_grp[lidx]->started_at) > to &&
                       (qs.smoothed_rtt + (qs.unsent_stream_bytes / dr)) > to;
      if (f.dep.is_keyframe || exp) {
        for (const auto& [_, sg] : active_grp[lidx]->sgs) {
          if (exp) {
            eng->ResetStream(sg.sid, 0x02);
          } else {
            eng->WriteStream(sg.sid, {}, true);
          }
        }
        active_grp[lidx].reset();
      }
    }
    if (!active_grp[lidx]) {
      if (!f.dep.is_keyframe) {
        Obs([&](auto* o) { o->OnBackendForceKeyFrame(f.layer); });
        return;
      }
      active_grp[lidx] = ActiveGroup{++cur_gid[lidx], 0, now, {}};
    }
    const int64_t fid = ++next_fid[lidx];
    const uint8_t tid = f.dep.is_keyframe ? 0u : uint8_t(f.dep.temporal_id & 0x07u);
    f.dep.temporal_id = tid;
    f.dep.frame_id = fid;
    std::optional<int64_t> ref_id;
    if (f.dep.is_keyframe || tid == 0) {
      f.dep.discardable = false;
      ref_id = f.dep.is_keyframe ? std::nullopt : last_base_fid[lidx];
      last_base_fid[lidx] = last_tl_fid[lidx][0] = fid;
      for (size_t t = 1; t < 8; ++t) {
        last_tl_fid[lidx][t].reset();
      }
    } else {
      ref_id = last_base_fid[lidx];
      for (int t = int(tid); t >= 0; --t) {
        if (last_tl_fid[lidx][t]) {
          ref_id = last_tl_fid[lidx][t];
          break;
        }
      }
      if (!f.dep.discardable) {
        last_tl_fid[lidx][tid] = fid;
      }
    }
    f.dep.num_references = ref_id ? 1 : 0;
    if (ref_id) {
      f.dep.references[0] = *ref_id;
    }
    auto& grp = *active_grp[lidx];
    auto sg_it = grp.sgs.find(tid);
    if (sg_it == grp.sgs.end()) {
      const uint8_t prio = uint8_t((lidx == 0 ? 16 : 32) + tid * 8);
      const uint64_t cgid = std::min<uint64_t>(grp.gid, uint64_t(1) << 54);
      const uint64_t sid =
          eng->OpenUnidirectionalStream(prio, int64_t(cgid * 100) + (lidx == 0 ? 50 : 20) - tid);
      eng->WriteStream(
          sid, MoqSubgroupHeader{lidx + 1, grp.gid, tid, prio, false, false, false, false}.Encode(),
          false);
      sg_it = grp.sgs.emplace(tid, OutboundSg{sid, std::nullopt}).first;
    }
    const uint64_t oid = grp.next_oid++;
    const auto wire = LocFramePackager::PackObject(oid, f, sg_it->second.prev_oid);
    sg_it->second.prev_oid = oid;
    eng->WriteStream(sg_it->second.sid, wire, false);
  }
  void SendSubPair(SubTrack* ctx) {
    if (!ctx || !connected || !eng) {
      return;
    }
    auto open_sub = [&](SpatialLayer layer, OutKind kind) -> std::optional<uint64_t> {
      const bool pref = (ctx->pref_layer == layer);
      const uint64_t sid = OpenOutReq(kind, moq_detail::EncodeMoqtSubscribe(AllocReqId(),
          ctx->remote_ns, layer == kLowL ? "video/low" : "video/high", layer == kLowL ? 16 : 32,
          MoqFilterType::kNextGroupStart, uint8_t(pref ? 1 : 0), config.moq_delivery_timeout_ms,
          pref ? std::optional<uint64_t>(0) : std::nullopt), ctx->track_id);
      return sid == UINT64_MAX ? std::nullopt : std::optional(sid);
    };
    ctx->low_sid = open_sub(kLowL, OutKind::kSubVideoLow);
    ctx->high_sid = open_sub(kHighL, OutKind::kSubVideoHigh);
  }
  void ReqKf(SubTrack* ctx) {
    const auto asid =
        ctx ? (ctx->pref_layer == kLowL ? ctx->low_sid : ctx->high_sid) : std::nullopt;
    if (ctx && connected && eng && asid && out_reqs.count(*asid)) {
      ctx->last_kf_sent = clock->CurrentTime();
      ++kf_reqs_sent;
      const bool has_grp = ctx->last_gid_layer[0].has_value() || ctx->last_gid_layer[1].has_value();
      SendReqUpdate(*asid, std::nullopt, has_grp ? (ctx->largest_grp + 1) : 0);
    }
  }
  int EnsureDc(const std::string& label, const DataChannelConfig* explicit_cfg) {
    const std::string norm = label.empty() ? "data" : label;
    if (auto it = label_to_dc.find(norm); it != label_to_dc.end()) {
      auto& dch = dcs[it->second];
      if (explicit_cfg) {
        dch.cfg = *explicit_cfg;
        dch.cfg.label = norm;
        dch.loc_made = true;
      }
      if (dch.state == RTC_DATA_CHANNEL_CLOSED) {
        dch.state = connected ? RTC_DATA_CHANNEL_OPEN : RTC_DATA_CHANNEL_CONNECTING;
        dch.open_sent = false;
        std::lock_guard<std::mutex> lock(dc_mu);
        valid_dcs.insert(it->second);
      }
      return it->second;
    }
    if (dcs.size() >= 256) {
      return RTC_ERR_NO_MEMORY;
    }
    int cid = (explicit_cfg && explicit_cfg->negotiated && explicit_cfg->id >= 0 &&
        explicit_cfg->id < 65535 && !dcs.count(explicit_cfg->id)) ? explicit_cfg->id : next_dc_id;
    next_dc_id = std::max(next_dc_id, cid + 1);
    DcState dch;
    dch.cid = cid;
    if (explicit_cfg) {
      dch.cfg = *explicit_cfg;
      dch.loc_made = true;
    }
    dch.cfg.label = norm;
    dch.state = connected ? RTC_DATA_CHANNEL_OPEN : RTC_DATA_CHANNEL_CONNECTING;
    dcs.emplace(cid, std::move(dch));
    label_to_dc[norm] = cid;
    std::lock_guard<std::mutex> lock(dc_mu);
    valid_dcs.insert(cid);
    return cid;
  }
  void AnnounceDcNs(DcState* dch) {
    if (dch && !dch->announced && connected && eng) {
      auto ns = MoqtTrackNamespace::MakePeerNamespace(room_id, self_id);
      ns.fields.insert(ns.fields.end(), {"data", dch->cfg.label});
      dch->pub_ns_sid = OpenOutReq(OutKind::kPubDataNs,
          moq_detail::EncodeMoqtNsReq(MoqCtrlT::kPublishNamespace, AllocReqId(), std::move(ns)));
      dch->announced = true;
    }
  }
  void SendDc(int cid, U8View payload, bool is_bin, bool is_close) {
    const auto it = dcs.find(cid);
    if (it == dcs.end() || !connected || !eng) {
      return;
    }
    auto& dch = it->second;
    if (!dch.announced && !is_close) {
      AnnounceDcNs(&dch);
    }
    const Timestamp now = clock->CurrentTime();
    MoqDataObject obj{dch.next_oid++, uint64_t(now.us()), self_id, dch.cfg.label, dch.cfg.protocol,
                      is_bin, dch.cfg.ordered, is_close, {payload.begin(), payload.end()}};
    const auto packed = MoqDataPackager::PackObject(obj);
    const uint64_t dgid = uint64_t(std::max(0, cid)) + 1;
    const size_t max_dg = eng->max_datagram_size();
    if (!dch.cfg.ordered && dch.cfg.max_retransmits == 0 && !is_close && max_dg > 32 &&
        packed.size() + 24 <= max_dg &&
        eng->SendDatagram(MoqtObjectDatagram{kUpDataA, dgid, obj.object_id, 10,
                                             false, false, {}, kObjNorm, packed}
                              .Encode()) == RTC_OK) { return; }
    MoqtSubgroupObject sg_obj{obj.object_id, {}, kObjNorm, packed};
    if (dch.cfg.ordered && dch.cfg.max_packet_lifetime_ms < 0 && dch.cfg.max_retransmits < 0 &&
        !is_close) {
      if (!dch.ord_sid) {
        dch.ord_sid = eng->OpenUnidirectionalStream(8, (int64_t{1} << 50) - std::max(0, cid));
        dch.ord_prev_oid.reset();
        eng->WriteStream(*dch.ord_sid, MoqSubgroupHeader{kUpDataA, dgid, 0, 8, false, false,
                                           false, false}
                             .Encode(), false);
      }
      const auto wire = sg_obj.Encode(dch.ord_prev_oid, false);
      dch.ord_prev_oid = obj.object_id;
      eng->WriteStream(*dch.ord_sid, wire, false);
      return;
    }
    const uint64_t sid = eng->OpenUnidirectionalStream(
        10, (int64_t{1} << 48) + int64_t(std::min<uint64_t>(obj.object_id, uint64_t{1} << 46)));
    const uint64_t sg_id = obj.object_id + uint64_t(obj.object_id < UINT64_MAX);
    auto comb = MoqSubgroupHeader{kUpDataA, dgid, sg_id, 10, false, false, true, false}
                    .Encode();
    const auto ow = sg_obj.Encode(std::nullopt, false);
    comb.insert(comb.end(), ow.begin(), ow.end());
    eng->WriteStream(sid, comb, true);
    if (!is_close && (dch.cfg.max_packet_lifetime_ms >= 0 || dch.cfg.max_retransmits >= 0)) {
      const int64_t rtx = std::clamp<int64_t>(dch.cfg.max_retransmits, 0, 60);
      const int64_t rtt_ms =
          std::clamp<int64_t>(eng->GetCongestionSnapshot().smoothed_rtt.ms(), 1, 60000);
      const int64_t ttl_ms = dch.cfg.max_packet_lifetime_ms >= 0
                                 ? std::clamp<int64_t>(dch.cfg.max_packet_lifetime_ms, 0, 300000)
                                 : std::max<int64_t>(25, rtt_ms * (1 + rtx));
      while (ttl_streams.size() >= 4096) {
        eng->ResetStream(ttl_streams.begin()->second, 0x02);
        ttl_streams.erase(ttl_streams.begin());
      }
      ttl_streams.emplace(now + TimeDelta::Millis(ttl_ms), sid);
    }
  }
  void OnCtrl(moq_detail::MoqReadBuffer* buf) {
    moq_detail::DrainMoqtCtrl(buf, {}, 0, [&](const MoqControlMessage& msg) {
          if (msg.type == MoqCtrlT::kSetup && !setup_rx) {
            setup_rx = true;
            FlushPre();
            return true;
          }
          if (msg.type != MoqCtrlT::kGoaway || !setup_rx) {
            CloseViol(kErrViol);
            return false;
          }
          return true;
        }, [&](uint64_t err) { CloseViol(err); });
  }
  void OnNsSuffix(const MoqtTrackNamespace& suffix, bool is_done) {
    if (suffix.fields.empty() || suffix.fields[0].empty() || suffix.fields[0] == self_id ||
        suffix.fields[0] == "*") { return; }
    const std::string& rpeer = suffix.fields[0];
    if (suffix.fields.size() >= 2 && suffix.fields[1] == "data") {
      if (!config.enable_datachannel) {
        return;
      }
      const std::string lbl = suffix.fields.size() >= 3 ? suffix.fields[2] : "data";
      if (!is_done) {
        const int cid = EnsureDc(lbl, nullptr);
        if (cid >= 0 && dc_peers.emplace(rpeer, cid).second) {
          Obs([&](auto* o) {
            o->OnBackendDataChannelState(rpeer, cid, lbl, RTC_DATA_CHANNEL_OPEN);
          });
        }
      } else if (auto it = label_to_dc.find(lbl);
                 it != label_to_dc.end() && dc_peers.erase({rpeer, it->second}) > 0) {
        Obs([&](auto* o) {
          o->OnBackendDataChannelState(rpeer, it->second, lbl, RTC_DATA_CHANNEL_CLOSED);
        });
      }
      return;
    }
    if (!is_done) {
      if (auto sit = subs.find(rpeer); sit != subs.end()) {
        sit->second->min_valid_gid[0] = sit->second->min_valid_gid[1] = 0;
        sit->second->last_kf_rtp_ts.reset();
      }
      VideoCodec codec = static_cast<VideoCodec>(config.publish_codec);
      if (suffix.fields.size() >= 3) {
        codec = suffix.fields[2].find("h265") != std::string::npos ? VideoCodec::kH265 :
            suffix.fields[2].find("h264") != std::string::npos ? VideoCodec::kH264 : codec;
      }
      Obs([&](auto* o) { o->OnBackendRemoteTrackPublished(rpeer, rpeer, codec); });
    } else {
      Obs([&](auto* o) { o->OnBackendRemoteTrackUnpublished(rpeer, rpeer); });
    }
  }
  void OnOutResp(OutReq* req, U8View data) {
    moq_detail::DrainMoqtCtrl(&req->rx_buf, data, 256 * 1024, [&](const MoqControlMessage& msg) {
          if (msg.type == MoqCtrlT::kSubscribeOk) {
            if (auto eit = alias_to_sid.find(msg.track_alias);
                eit != alias_to_sid.end() && eit->second != req->sid) {
              req->rx_buf.Clear();
              CloseViol(kMoqtErrDuplicateTrackAlias);
              return false;
            }
            alias_to_sid[msg.track_alias] = req->sid;
            if (req->kind == OutKind::kSubData) {
              dd_alias = msg.track_alias;
            } else if ((req->kind == OutKind::kSubVideoLow ||
                        req->kind == OutKind::kSubVideoHigh) && subs.count(req->target_id)) {
              auto* sub = subs[req->target_id].get();
              auto& slot = req->kind == OutKind::kSubVideoLow ? sub->low_alias : sub->high_alias;
              if (slot && *slot != msg.track_alias) {
                alias_to_sub.erase(*slot);
                alias_to_sid.erase(*slot);
              }
              slot = msg.track_alias;
              alias_to_sub[msg.track_alias] = sub;
            }
          } else if ((msg.type == MoqCtrlT::kNamespace ||
                      msg.type == MoqCtrlT::kNamespaceDone) && req->kind == OutKind::kSubNs) {
            OnNsSuffix(msg.track_namespace, msg.type == MoqCtrlT::kNamespaceDone);
          }
          return true;
        }, [&](uint64_t err) { CloseViol(err); });
  }
  void OnInBidi(uint64_t sid, InReq* req, U8View data) {
    moq_detail::DrainMoqtCtrl(&req->rx_buf, data, 256 * 1024, [&](const MoqControlMessage& msg) {
          uint64_t err = kErrViol;
          if (!bidi.Accept(msg, false, !req->parsed, &err)) {
            req->rx_buf.Clear();
            CloseViol(err);
            return false;
          }
          if (!std::exchange(req->parsed, true)) {
            req->track_name = msg.track_name;
          }
          if (msg.type == MoqCtrlT::kSubscribe) {
            const uint64_t alias = msg.track_name == "video/low" ? 1 : msg.track_name ==
                "video/high" ? 2 : kUpDataA;
            eng->WriteStream(sid, moq_detail::EncodeMoqtSubscribeOk(alias), false);
            if (msg.track_name.rfind("video", 0) == 0 && msg.parameters.forward.value_or(1) == 1) {
              Obs([&](auto* o) {
                o->OnBackendForceKeyFrame(msg.track_name == "video/low" ? kLowL : kHighL);
              });
            }
          } else {
            eng->WriteStream(sid, moq_detail::EncodeMoqtSimple(MoqCtrlT::kRequestOk), false);
            if (msg.type == MoqCtrlT::kRequestUpdate && msg.parameters.new_group_request) {
              Obs([&](auto* o) {
                o->OnBackendForceKeyFrame(req->track_name == "video/low" ? kLowL : kHighL);
                if (req->track_name != "video/low" && req->track_name != "video/high" &&
                    config.enable_simulcast) { o->OnBackendForceKeyFrame(kLowL); }
              });
            }
          }
          return true;
        }, [&](uint64_t err) { CloseViol(err); });
  }
  void AcceptVid(SubTrack* sctx, uint64_t gid, EncodedVideoFrame* frame, Timestamp now) {
    const size_t sidx = frame->dep.spatial_id == uint8_t(kHighL) ? 1 : 0;
    const bool fid_reset = frame->dep.is_keyframe &&
        ((sctx->last_fid_layer[sidx] && frame->dep.frame_id <= *sctx->last_fid_layer[sidx]) ||
         (sctx->last_gid_layer[sidx] && gid < *sctx->last_gid_layer[sidx] && gid <= 1));
    if (!frame->dep.is_keyframe) {
      if (!sctx->cur_sid || *sctx->cur_sid != frame->dep.spatial_id ||
          gid < sctx->min_valid_gid[sidx]) { return; }
    } else if (!fid_reset && (gid < sctx->min_valid_gid[sidx] ||
                (sctx->cur_sid && frame->dep.spatial_id != *sctx->cur_sid && sctx->last_kf_rtp_ts &&
                 (AheadOf<uint32_t>(*sctx->last_kf_rtp_ts, frame->rtp_timestamp) ||
                  (frame->rtp_timestamp == *sctx->last_kf_rtp_ts &&
                   *sctx->cur_sid == uint8_t(sctx->pref_layer)))))) { return; }
    sctx->largest_grp = std::max(sctx->largest_grp, gid);
    if (frame->dep.is_keyframe) {
      const bool sp_sw = sctx->cur_sid && *sctx->cur_sid != frame->dep.spatial_id;
      const bool hist_back = sctx->last_ins_fid && frame->dep.frame_id <= *sctx->last_ins_fid;
      if (sp_sw || fid_reset || hist_back) {
        sctx->frame_buf.Clear();
        sctx->next_wakeup = Timestamp::PlusInfinity();
        sctx->timer_tok = 0;
      }
      if (fid_reset || hist_back) {
        sctx->timing.Reset(now);
        sctx->jitter_est.Reset();
        sctx->ts_unwrap.Reset();
        sctx->prev_uts.reset();
        sctx->prev_rx_time.reset();
        sctx->prev_fsize.reset();
        sctx->last_render = Timestamp::MinusInfinity();
      }
      if (sp_sw && sctx->last_gid_layer[1 - sidx]) {
        sctx->min_valid_gid[1 - sidx] = *sctx->last_gid_layer[1 - sidx] + 1;
      }
      if (fid_reset) {
        sctx->min_valid_gid[sidx] = gid;
      }
      sctx->cur_sid = frame->dep.spatial_id;
      sctx->last_kf_rtp_ts = frame->rtp_timestamp;
    }
    sctx->last_gid_layer[sidx] = (!fid_reset && sctx->last_gid_layer[sidx]) ?
        std::max(*sctx->last_gid_layer[sidx], gid) : gid;
    sctx->last_fid_layer[sidx] = sctx->last_ins_fid = frame->dep.frame_id;
    const DataSize fsize = DataSize::Bytes(frame->data.size());
    int64_t uts = sctx->ts_unwrap.Unwrap(frame->rtp_timestamp);
    if (sctx->prev_uts &&
        (uts - *sctx->prev_uts < -90'000LL || uts - *sctx->prev_uts > 900'000LL)) {
      sctx->ts_unwrap.Reset();
      uts = sctx->ts_unwrap.Unwrap(frame->rtp_timestamp);
      sctx->prev_uts.reset();
    }
    if (!sctx->prev_uts || (uts > *sctx->prev_uts && sctx->prev_rx_time && sctx->prev_fsize)) {
      if (sctx->prev_uts) {
        const int64_t dt = uts - *sctx->prev_uts;
        const int64_t rtp_us = (dt / 90) * 1000 + ((dt % 90) * 1000) / 90;
        sctx->jitter_est.UpdateEstimate((now - *sctx->prev_rx_time) - TimeDelta::Micros(rtp_us),
                                        fsize - *sctx->prev_fsize, fsize, false);
      }
      sctx->prev_uts = uts;
      sctx->prev_rx_time = now;
      sctx->prev_fsize = fsize;
    }
    sctx->timing.SetJitterDelay(sctx->jitter_est.GetJitterEstimate(0.0, TimeDelta::Zero()));
    sctx->timing.IncomingTimestamp(frame->rtp_timestamp, now);
    AssembledRtpFrame rf;
    rf.rtp_timestamp = frame->rtp_timestamp;
    rf.received_time = now;
    rf.sender_capture_time = frame->capture_time;
    rf.codec = frame->codec;
    rf.is_keyframe = frame->dep.is_keyframe;
    rf.dep = frame->dep;
    rf.annexb_bitstream = std::move(frame->data);
    sctx->frame_buf.InsertFrame(std::move(rf));
    DrainFrames(sctx);
  }
  void OnInUni(uint64_t sid, U8View data, bool fin) {
    if (!uni_streams.count(sid) && uni_streams.size() >= 512) {
      QuicStopIf(eng, sid, 0);
      return;
    }
    auto& st = uni_streams[sid];
    if (!st.buf.Append(data, st.kind == UniStream::Kind::kControl ? (256 * 1024) : (8 << 20))) {
      st.buf.Clear();
      CloseViol(kErrViol);
      return;
    }
    if (st.kind == UniStream::Kind::kUnknown) {
      bool erase = false;
      const auto cls =
          moq_detail::StepMoqtUni(&st.buf, fin, true, &pctrl_sid, sid, &st.hdr, &erase);
      if (cls == MoqUniC::kNeedMore) {
        EraseIf(erase, uni_streams, sid);
        return;
      }
      if (cls == MoqUniC::kError) {
        uni_streams.erase(sid);
        CloseViol(kErrViol);
        return;
      }
      st.kind = cls == MoqUniC::kControl ? UniStream::Kind::kControl : UniStream::Kind::kSubgroup;
    }
    if (st.kind == UniStream::Kind::kControl) {
      if (fin) {
        CloseViol(kErrViol);
      } else {
        OnCtrl(&st.buf);
      }
      return;
    }
    const bool is_data = st.hdr.track_alias == dd_alias || st.hdr.track_alias == kDnDataA ||
        st.hdr.track_alias == kUpDataA;
    const Timestamp now = clock->CurrentTime();
    while (connected) {
      auto st_it = uni_streams.find(sid);
      if (st_it == uni_streams.end() || st_it->second.buf.Empty()) {
        break;
      }
      auto& cst = st_it->second;
      size_t ocons = 0;
      bool viol = false;
      uint64_t oerr = kErrViol;
      auto sg_obj = DecodeSubgroupObjectView(cst.buf.View(), cst.prev_oid, cst.hdr.has_properties,
                                             &ocons, &viol, &oerr);
      if (viol) {
        CloseViol(oerr);
        return;
      }
      if (!sg_obj) {
        break;
      }
      if (!cst.prev_oid && cst.hdr.subgroup_id_from_first_object) {
        cst.hdr.subgroup_id = sg_obj->object_id;
      }
      cst.prev_oid = sg_obj->object_id;
      const uint64_t talias = cst.hdr.track_alias, gid = cst.hdr.group_id;
      if (sg_obj->status != kObjNorm || sg_obj->payload.empty()) {
        cst.buf.Consume(ocons);
      } else if (is_data) {
        size_t dcons = 0;
        auto dobj = MoqDataPackager::UnpackObject(sg_obj->payload, &dcons);
        cst.buf.Consume(ocons);
        if (dobj) {
          DeliverDc(std::move(*dobj));
        }
      } else {
        auto frame = LocFramePackager::UnpackPayload(sg_obj->payload);
        cst.buf.Consume(ocons);
        SubTrack* sctx = !frame ? nullptr : alias_to_sub.count(talias) ? alias_to_sub[talias] :
            ((talias == 1 || talias == 2) && subs.size() == 1) ? subs.begin()->second.get() :
            nullptr;
        if (sctx) {
          AcceptVid(sctx, gid, &*frame, now);
        }
      }
    }
    EraseIf(fin && connected, uni_streams, sid);
  }
  void DeliverDc(MoqDataObject obj) {
    const int cid = (!config.enable_datachannel || obj.sender_peer_id == self_id) ? -1
                        : EnsureDc(obj.label, nullptr);
    if (cid < 0) {
      return;
    }
    const std::string peer = obj.sender_peer_id.empty() ? "remote_peer" : obj.sender_peer_id;
    if (obj.is_close) {
      if (dc_peers.erase({peer, cid}) > 0) {
        Obs([&](auto* o) {
          o->OnBackendDataChannelState(peer, cid, obj.label, RTC_DATA_CHANNEL_CLOSED);
        });
      }
      return;
    }
    if (dc_peers.emplace(peer, cid).second) {
      Obs([&](auto* o) {
        o->OnBackendDataChannelState(peer, cid, obj.label, RTC_DATA_CHANNEL_OPEN);
      });
    }
    Obs([&](auto* o) {
      o->OnBackendDataChannelMessage(peer, cid, obj.is_binary, std::move(obj.payload));
    });
  }
  void DrainFrames(SubTrack* sub) {
    if (!sub) {
      return;
    }
    const std::string tid = sub->track_id;
    while (connected && subs.count(tid)) {
      SubTrack* cur = subs[tid].get();
      const auto next_ts = cur->frame_buf.NextDecodableRtpTimestamp();
      if (!next_ts) {
        break;
      }
      const Timestamp now = clock->CurrentTime();
      const bool had_render = cur->last_render.IsFinite();
      Timestamp rtime = had_render ? cur->timing.RenderTime(*next_ts, now) : now;
      TimeDelta wait = had_render ? cur->timing.MaxWaitingTime(rtime, now) : TimeDelta::Zero();
      if (had_render && wait > std::max(TimeDelta::Millis(500),
                                        cur->timing.TargetVideoDelay() + TimeDelta::Millis(250))) {
        cur->timing.Reset(now);
        cur->timing.IncomingTimestamp(*next_ts, now);
        rtime = cur->timing.RenderTime(*next_ts, now);
        wait = TimeDelta::Zero();
      }
      if (cur->frame_buf.Size() <= 16 && wait > TimeDelta::Micros(500)) {
        const Timestamp wakeup = now + wait;
        if (!cur->next_wakeup.IsFinite() || wakeup + TimeDelta::Micros(500) < cur->next_wakeup) {
          cur->next_wakeup = wakeup;
          const uint64_t tok = ++next_timer_tok;
          cur->timer_tok = tok;
          queues->worker()->PostDelayedTask(SafeTask(safety.flag(), [this, tid, tok]() {
                         auto it = subs.find(tid);
                         if (connected && it != subs.end() && it->second->timer_tok == tok) {
                           it->second->next_wakeup = Timestamp::PlusInfinity();
                           it->second->timer_tok = 0;
                           DrainFrames(it->second.get());
                         }
                       }), wait);
        }
        break;
      }
      cur->next_wakeup = Timestamp::PlusInfinity();
      cur->timer_tok = 0;
      const bool ff = cur->frame_buf.Size() > 16 && cur->frame_buf.HasContinuousKeyframe();
      auto dec = ff ? cur->frame_buf.FastForwardToLatestKeyframe()
                    : cur->frame_buf.ExtractNextDecodableFrame();
      if (!dec) {
        break;
      }
      if (ff && had_render) {
        rtime = cur->timing.RenderTime(dec->rtp_timestamp, now);
      }
      Timestamp eff = std::max(now, rtime);
      if (!cur->timing.IsZeroPlayoutDelay() && had_render && eff < cur->last_render) {
        eff = cur->last_render;
      }
      cur->last_render = eff;
      ++frames_decoded;
      const Timestamp cap = (dec->sender_capture_time.IsFinite() && dec->sender_capture_time.us()
          > 0) ? dec->sender_capture_time : dec->received_time;
      EncodedVideoFrame out;
      out.data = std::move(dec->annexb_bitstream);
      out.capture_time = cap;
      out.render_time = eff;
      out.rtp_timestamp = dec->rtp_timestamp;
      out.codec = dec->codec;
      out.layer = static_cast<SpatialLayer>(dec->dep.spatial_id);
      out.dep = dec->dep;
      Obs([&](auto* o) { o->OnBackendDecodableFrame(tid, tid, std::move(out)); });
    }
  }
  void OnTick() {
    if (connected && eng) {
      const auto snap = eng->GetCongestionSnapshot();
      const auto rate = bwe_adapter.ConvertSnapshot(snap);
      last_target_bps = uint32_t(rate.target_rate.bps());
      Obs([&](auto* o) { o->OnBackendTargetTransferRate(rate); });
      const Timestamp now = clock->CurrentTime();
      while (!ttl_streams.empty() && ttl_streams.begin()->first <= now) {
        if (snap.unsent_stream_bytes > DataSize::Zero()) {
          eng->ResetStream(ttl_streams.begin()->second, 0x02);
        }
        ttl_streams.erase(ttl_streams.begin());
      }
      std::vector<std::string> sids;
      for (const auto& [tid, _] : subs) {
        sids.push_back(tid);
      }
      for (const auto& tid : sids) {
        if (auto it = subs.find(tid); it != subs.end()) {
          DrainFrames(it->second.get());
        }
        if (auto it2 = subs.find(tid);
            it2 != subs.end() &&
            it2->second->frame_buf.IsCorruptedOrStalled(now, TimeDelta::Millis(250)) &&
            (!it2->second->last_kf_sent.IsFinite() || (now - it2->second->last_kf_sent) >=
                 std::max(TimeDelta::Millis(200), snap.smoothed_rtt))) {
          ReqKf(it2->second.get());
        }
      }
      if (stats_ts.IsFinite() && (now - stats_ts) >= TimeDelta::Millis(500)) {
        rtc_network_stats_t st{};
        st.rtt_ms = snap.smoothed_rtt.ms();
        st.target_bitrate_bps = last_target_bps;
        st.pacing_bitrate_bps = uint32_t(snap.pacing_rate.bps());
        st.uplink_packet_loss = float(rate.loss_rate_ratio);
        st.packets_sent = snap.packets_sent;
        st.packets_retransmitted = snap.packets_retransmitted;
        st.frames_decoded = frames_decoded;
        st.keyframe_requests_sent = kf_reqs_sent;
        stats_ts = now;
        Obs([&](auto* o) { o->OnBackendStatsSnapshot(st); });
      }
    }
    queues->worker()->PostDelayedTask(SafeTask(safety.flag(), [this]() { OnTick(); }),
                                      TimeDelta::Millis(50));
  }
  int StartSession(const std::string& r_id, const std::string& l_id) override {
    if (!eng) {
      return RTC_ERR_NOT_INITIALIZED;
    }
    eng->SetObserver(this);
    Post([this, r_id, l_id]() {
      room_id = r_id;
      self_id = l_id;
      started = true;
      stats_ts = clock->CurrentTime();
      Obs([](auto* o) { o->OnBackendConnectionState(RTC_CONN_STATE_CONNECTING, 0); });
      eng->Connect(parsed_url.host, parsed_url.port,
                   eng->is_webtransport() ? kHttp3Alpn : kMoqtDraft17Alpn);
      if (!std::exchange(tick_on, true)) {
        OnTick();
      }
    });
    return RTC_OK;
  }
  void StopSession() override {
    if (eng) {
      eng->SetObserver(nullptr);
    }
    Sync([this]() {
      safety.flag()->SetNotAlive();
      safety.Reset(PendingTaskSafetyFlag::CreateDetached());
      started = tick_on = false;
      if (eng) {
        if (connected) {
          for (const auto& [_, dch] : dcs) {
            if (dch.pub_ns_sid) {
              eng->ResetStream(*dch.pub_ns_sid, 0);
            }
          }
          if (pvid_sid != 0 || out_reqs.count(pvid_sid)) {
            eng->ResetStream(pvid_sid, 0);
          }
          eng->WriteStream(lctrl_sid, moq_detail::EncodeMoqtSimple(MoqCtrlT::kGoaway), false);
        }
        eng->Close(kErrNo);
      }
      ClearStreams();
      next_req_id = frames_decoded = kf_reqs_sent = last_target_bps = 0;
      dd_alias = kDnDataA;
      stats_ts = Timestamp::MinusInfinity();
      for (size_t l = 0; l < 2; ++l) {
        layer_active[l] = true;
        cur_gid[l] = 0;
        next_fid[l] = 0;
        last_base_fid[l].reset();
        for (auto& tl : last_tl_fid[l]) {
          tl.reset();
        }
      }
      pre_q.clear();
      subs.clear();
      dcs.clear();
      label_to_dc.clear();
      dc_peers.clear();
      std::lock_guard<std::mutex> lock(dc_mu);
      valid_dcs.clear();
    });
  }
  void OnQuicConnected() override {
    Post([this]() {
      if (!started || !eng) {
        return;
      }
      ClearStreams();
      connected = true;
      ready.store(true, kMoRel);
      next_req_id = 0;
      lctrl_sid = eng->OpenUnidirectionalStream(0, INT64_MAX);
      const bool is_wt = eng->is_webtransport();
      eng->WriteStream(lctrl_sid, moq_detail::EncodeMoqtSetup("RTCSDK-moqt-17", is_wt ? "" :
          parsed_url.path, is_wt ? "" : parsed_url.authority, config.auth_token), false);
      sub_ns_sid = OpenOutReq(OutKind::kSubNs,
          moq_detail::EncodeMoqtNsReq(MoqCtrlT::kSubscribeNamespace, AllocReqId(),
                                      MoqtTrackNamespace::MakeRoomPrefix(room_id)));
      auto vns = MoqtTrackNamespace::MakePeerNamespace(room_id, self_id);
      vns.fields.insert(vns.fields.end(),
                        {"video", config.publish_codec == RTC_CODEC_H265 ? "h265" : "h264"});
      pvid_sid = OpenOutReq(OutKind::kPubVideoNs,
          moq_detail::EncodeMoqtNsReq(MoqCtrlT::kPublishNamespace, AllocReqId(), std::move(vns)));
      if (config.enable_datachannel) {
        sub_data_sid = OpenOutReq(OutKind::kSubData, moq_detail::EncodeMoqtSubscribe(AllocReqId(),
            MoqtTrackNamespace::MakePeerNamespace(room_id, "*"), "data", 8,
            MoqFilterType::kLargestObject));
        for (auto& [cid, dch] : dcs) {
          if (dch.state != RTC_DATA_CHANNEL_CLOSED) {
            if (dch.loc_made && !dch.announced) {
              AnnounceDcNs(&dch);
            }
            dch.state = RTC_DATA_CHANNEL_OPEN;
            if (!std::exchange(dch.open_sent, true)) {
              Obs([&](auto* o) {
                o->OnBackendDataChannelState(self_id, cid, dch.cfg.label, RTC_DATA_CHANNEL_OPEN);
              });
            }
          }
        }
      }
      for (auto& [_, sctx] : subs) {
        sctx->low_alias.reset();
        sctx->high_alias.reset();
        sctx->min_valid_gid[0] = sctx->min_valid_gid[1] = 0;
        SendSubPair(sctx.get());
      }
      Obs([](auto* o) { o->OnBackendConnectionState(RTC_CONN_STATE_CONNECTED, 0); });
    });
  }
  void OnQuicDisconnected(int error_code) override {
    Post([this, error_code]() {
      ClearStreams();
      pre_q.clear();
      for (auto& [_, dch] : dcs) {
        dch.announced = false;
        dch.pub_ns_sid.reset();
        dch.ord_sid.reset();
        dch.ord_prev_oid.reset();
      }
      for (auto& [_, sctx] : subs) {
        sctx->low_sid.reset();
        sctx->high_sid.reset();
        sctx->low_alias.reset();
        sctx->high_alias.reset();
      }
      if (std::exchange(started, false)) {
        Obs([&](auto* o) { o->OnBackendConnectionState(RTC_CONN_STATE_FAILED, error_code); });
      }
    });
  }
  void SetLayerActive(SpatialLayer layer, bool active) override {
    Post([this, layer, active]() {
      if (!std::exchange(layer_active[layer == kHighL ? 1 : 0], active) && active) {
        Obs([&](auto* o) { o->OnBackendForceKeyFrame(layer); });
      }
    });
  }
  int SendEncodedFrame(EncodedVideoFrame frame) override {
    if (!ready.load(kMoAcq)) {
      return RTC_ERR_NOT_CONNECTED;
    }
    Post([this, f = std::move(frame)]() mutable { SendFrame(std::move(f)); });
    return RTC_OK;
  }
  void ReportDecodeTime(TimeDelta dt) override {
    Post([this, dt]() {
      for (auto& [_, sub] : subs) {
        sub->timing.StopDecodeTimer(dt);
      }
    });
  }
  int SubscribeRemoteTrack(const std::string& track_id, SpatialLayer pref) override {
    Post([this, track_id, pref]() {
      const std::string cid = CanonPeer(track_id);
      if (auto old = subs.find(cid); old != subs.end()) {
        UnbindSub(old->second.get(), true);
        subs.erase(old);
      }
      auto ctx = std::make_unique<SubTrack>(clock->CurrentTime(), config.zero_playout_delay);
      ctx->track_id = cid;
      ctx->remote_ns = MoqtTrackNamespace::MakePeerNamespace(room_id, cid);
      ctx->pref_layer = pref;
      SubTrack* raw = ctx.get();
      subs[cid] = std::move(ctx);
      SendSubPair(raw);
    });
    return RTC_OK;
  }
  int SwitchSubscribedLayer(const std::string& track_id, SpatialLayer pref) override {
    Post([this, track_id, pref]() {
      const auto it = subs.find(CanonPeer(track_id));
      if (it == subs.end()) {
        return;
      }
      auto* ctx = it->second.get();
      ctx->pref_layer = pref;
      const size_t tidx = pref == kHighL ? 1 : 0;
      if (ctx->cur_sid && *ctx->cur_sid != uint8_t(pref) && ctx->last_gid_layer[tidx]) {
        ctx->min_valid_gid[tidx] = *ctx->last_gid_layer[tidx] + 1;
      }
      if (connected && eng) {
        const uint64_t ngr = ctx->last_gid_layer[tidx] ? (*ctx->last_gid_layer[tidx] + 1) : 0;
        const auto asid = pref == kHighL ? ctx->high_sid : ctx->low_sid;
        const auto psid = pref == kHighL ? ctx->low_sid : ctx->high_sid;
        if (asid && out_reqs.count(*asid)) {
          SendReqUpdate(*asid, 1, ngr);
        }
        if (psid && out_reqs.count(*psid)) {
          SendReqUpdate(*psid, 0, std::nullopt);
        }
      }
    });
    return RTC_OK;
  }
  int UnsubscribeRemoteTrack(const std::string& track_id) override {
    Post([this, track_id]() {
      if (auto it = subs.find(CanonPeer(track_id)); it != subs.end()) {
        UnbindSub(it->second.get(), true);
        subs.erase(it);
      }
    });
    return RTC_OK;
  }
  int RequestRemoteKeyFrame(const std::string& track_id) override {
    Post([this, track_id]() {
      if (auto it = subs.find(CanonPeer(track_id)); it != subs.end()) {
        ReqKf(it->second.get());
      }
    });
    return RTC_OK;
  }
  int CreateDataChannel(const DataChannelConfig& cfg) override {
    if (!config.enable_datachannel || (cfg.negotiated && (cfg.id < 0 || cfg.id >= 65535))) {
      return !config.enable_datachannel ? RTC_ERR_PROTOCOL : RTC_ERR_INVALID_ARG;
    }
    int cid = RTC_ERR_INTERNAL;
    Sync([this, &cfg, &cid]() {
      cid = EnsureDc(cfg.label, &cfg);
      if (cid >= 0 && connected && eng) {
        auto& dch = dcs[cid];
        AnnounceDcNs(&dch);
        dch.state = RTC_DATA_CHANNEL_OPEN;
        if (!std::exchange(dch.open_sent, true)) {
          Obs([&](auto* o) {
            o->OnBackendDataChannelState(self_id, cid, dch.cfg.label, RTC_DATA_CHANNEL_OPEN);
          });
        }
      }
    });
    return cid;
  }
  int SendData(int cid, U8View payload, bool is_bin) override {
    if (!config.enable_datachannel) {
      return RTC_ERR_PROTOCOL;
    }
    if (cid < 0 || (!payload.empty() && !payload.data())) {
      return RTC_ERR_INVALID_ARG;
    }
    {
      std::lock_guard<std::mutex> lock(dc_mu);
      if (!valid_dcs.count(cid)) {
        return RTC_ERR_INVALID_ARG;
      }
    }
    U8Vec copy(payload.begin(), payload.end());
    Post([this, cid, buf = std::move(copy), is_bin]() mutable {
      auto it = dcs.find(cid);
      if (it == dcs.end() || it->second.state == RTC_DATA_CHANNEL_CLOSED) {
        return;
      }
      if (!connected || !setup_rx || !eng) {
        PushIf(it->second.pending.size() < 512, it->second.pending, {std::move(buf), is_bin});
      } else {
        SendDc(cid, buf, is_bin, false);
      }
    });
    return RTC_OK;
  }
  int CloseDataChannel(int cid) override {
    if (!config.enable_datachannel || cid < 0) {
      return !config.enable_datachannel ? RTC_ERR_PROTOCOL : RTC_ERR_INVALID_ARG;
    }
    {
      std::lock_guard<std::mutex> lock(dc_mu);
      if (!valid_dcs.erase(cid)) {
        return RTC_ERR_INVALID_ARG;
      }
    }
    Sync([this, cid]() {
      auto it = dcs.find(cid);
      if (it == dcs.end() || it->second.state == RTC_DATA_CHANNEL_CLOSED) {
        return;
      }
      auto& dch = it->second;
      const std::string lbl = dch.cfg.label;
      if (connected && eng) {
        SendDc(cid, {}, true, true);
        if (dch.ord_sid) {
          eng->WriteStream(*dch.ord_sid, {}, true);
        }
        if (dch.pub_ns_sid) {
          eng->ResetStream(*dch.pub_ns_sid, 0);
          out_reqs.erase(*dch.pub_ns_sid);
        }
      }
      label_to_dc.erase(lbl);
      for (auto nit = dc_peers.begin(); nit != dc_peers.end();) {
        nit = nit->second == cid ? dc_peers.erase(nit) : std::next(nit);
      }
      dcs.erase(it);
      Obs([&](auto* o) {
        o->OnBackendDataChannelState(self_id, cid, lbl, RTC_DATA_CHANNEL_CLOSED);
      });
    });
    return RTC_OK;
  }
  int SetQuicCongestionControl(rtc_quic_cc_algo_e algo) override {
    if (!eng) {
      return RTC_ERR_NOT_INITIALIZED;
    }
    auto cc = CreateBuiltinQuicCongestionController(algo, kQuicMaxDatagramSize);
    return cc ? eng->SetCongestionController(std::move(cc)) : RTC_ERR_INVALID_ARG;
  }
  int SetCustomQuicCongestionController(
      std::shared_ptr<IQuicCongestionControllerFactory> factory) override {
    if (!factory || !eng) {
      return !factory ? RTC_ERR_INVALID_ARG : RTC_ERR_NOT_INITIALIZED;
    }
    auto cc = factory->Create(kQuicMaxDatagramSize);
    return cc ? eng->SetCongestionController(std::move(cc)) : RTC_ERR_INVALID_ARG;
  }
  void OnStreamOpened(uint64_t, bool) override {}
  void OnStreamData(uint64_t sid, U8View data, bool fin) override {
    U8Vec copy(data.begin(), data.end());
    Post([this, sid, buf = std::move(copy), fin]() {
      if ((sid & 0x02u) != 0) {
        OnInUni(sid, buf, fin);
      } else if (auto oit = out_reqs.find(sid); oit != out_reqs.end()) {
        OnOutResp(&oit->second, buf);
        EraseIf(fin, out_reqs, sid);
      } else if (!in_reqs.count(sid) && in_reqs.size() >= 256) {
        QuicResetIf(eng, sid, 0);
      } else {
        OnInBidi(sid, &in_reqs[sid], buf);
      }
    });
  }
  void OnStreamReset(uint64_t sid, uint64_t) override {
    Post([this, sid]() {
      if (pctrl_sid == sid) {
        CloseViol(kErrViol);
      } else {
        uni_streams.erase(sid);
        CleanStream(sid);
      }
    });
  }
  void OnStreamStopSending(uint64_t sid, uint64_t) override {
    Post([this, sid]() {
      if (connected && sid == lctrl_sid) {
        CloseViol(kErrViol);
      } else {
        CleanStream(sid);
      }
    });
  }
  void OnDatagramReceived(U8View data) override {
    U8Vec copy(data.begin(), data.end());
    Post([this, buf = std::move(copy)]() {
      bool viol = false;
      uint64_t err = kErrViol;
      auto dg = MoqtObjectDatagram::Decode(buf, &viol, &err);
      if (viol) {
        CloseViol(err);
      } else if (dg && dg->status == kObjNorm &&
                 (dg->track_alias == dd_alias || dg->track_alias == kDnDataA ||
                  dg->track_alias == kUpDataA)) {
        size_t cons = 0;
        if (auto dobj = MoqDataPackager::UnpackObject(dg->payload, &cons)) {
          DeliverDc(std::move(*dobj));
        }
      }
    });
  }
};

}  // namespace

ParsedMoqUrl MoqRelayBackend::ParseMoqUrl(std::string_view url) {
  ParsedMoqUrl out;
  if (url.empty()) {
    return out;
  }
  size_t pos = 0;
  if (const size_t sep = url.find("://"); sep != std::string_view::npos) {
    std::string sc(url.substr(0, sep));
    for (char& c : sc) {
      c = char(std::tolower(static_cast<unsigned char>(c)));
    }
    out.scheme = sc;
    out.use_webtransport = (sc == "https" || sc == "wt" || sc == "moqt+wt" || sc == "h3");
    out.port = (sc == "moqt" || sc == "https") ? 443 : 4433;
    pos = sep + 3;
  }
  const size_t slash = url.find('/', pos);
  const std::string_view auth =
      slash == std::string_view::npos ? url.substr(pos) : url.substr(pos, slash - pos);
  out.path = slash != std::string_view::npos ? std::string(url.substr(slash)) : "/moq";
  if (!auth.empty()) {
    std::string h;
    uint16_t p = out.port;
    if (ParseAuthorityHostPort(auth, out.port, &h, &p)) {
      out.host = std::move(h);
      out.port = p;
    } else if (const size_t colon = auth.rfind(':');
               colon != std::string_view::npos && auth.front() != '[') {
      out.host = std::string(auth.substr(0, colon));
      if (ParseUint16(auth.substr(colon + 1), &p)) {
        out.port = p;
      }
    } else {
      out.host = std::string(auth);
    }
  }
  out.authority = (!auth.empty() && auth.front() == '[') ? ("[" + out.host + "]:" +
      std::to_string(out.port)) : (out.host + ":" + std::to_string(out.port));
  return out;
}
MoqRelayBackend::MoqRelayBackend(Clock* clock, SdkTaskQueues* queues, const EngineConfig& config,
                                 ISessionBackendObserver* observer,
                                 std::shared_ptr<IMoqQuicEngine> eng)
    : s_(std::make_unique<MoqRelayBackendImpl>(clock, queues, config, observer,
                                               std::move(eng))) {}

}  // namespace rtc
