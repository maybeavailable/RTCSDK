#include "moq/asio_quic_transport.h"

#ifdef __linux__
#include <netinet/in.h>
#include <sys/socket.h>

#include <cerrno>

#endif
#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstring>
#include <deque>
#include <limits>
#include <mutex>
#include <random>
#include <set>
#include <string_view>
#include <utility>

#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/socket_base.hpp>
#include <boost/asio/steady_timer.hpp>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include "api/units.h"
#include "modules/rtp_rtcp/byte_io.h"
#include "moq/moq_transport.h"
#include "rtc_base/json_utils.h"
#include "rtc_base/logging.h"
#include "rtc_base/pending_task_safety_flag.h"
#include "rtc_base/sequence_checker.h"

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
template <typename T, typename V> inline void SetPtr(T* p, V v) {
  if (p) {
    *p = std::move(v);
  }
}
}  // namespace
// --- ast_helpers_end ---
namespace quic_detail {
constexpr auto kLInit = QuicEncryptionLevel::kInitial, kLHs = QuicEncryptionLevel::kHandshake,
               kL1Rtt = QuicEncryptionLevel::kOneRtt;
inline constexpr uint8_t kQuicV1Salt[20] = {0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d,
                                            0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb,
                                            0x7f, 0x0a};
inline constexpr uint64_t kFrmPad = 0x00, kFrmPing = 0x01, kFrmAck = 0x02, kFrmAckEcn = 0x03;
inline constexpr uint64_t kFrmResetStream = 0x04, kFrmStopSending = 0x05, kFrmCrypto = 0x06;
inline constexpr uint64_t kFrmNewToken = 0x07, kFrmStreamBase = 0x08, kFrmStreamFin = 0x01;
inline constexpr uint64_t kFrmStreamLen = 0x02, kFrmStreamOff = 0x04, kFrmMaxData = 0x10;
inline constexpr uint64_t kFrmMaxStreamData = 0x11, kFrmMaxStreamsBidi = 0x12;
inline constexpr uint64_t kFrmMaxStreamsUni = 0x13, kFrmDataBlocked = 0x14;
inline constexpr uint64_t kFrmStreamDataBlocked = 0x15, kFrmStreamsBlockedBidi = 0x16;
inline constexpr uint64_t kFrmStreamsBlockedUni = 0x17, kFrmNewCid = 0x18, kFrmRetireCid = 0x19;
inline constexpr uint64_t kFrmPathChallenge = 0x1a, kFrmPathResponse = 0x1b;
inline constexpr uint64_t kFrmCloseQuic = 0x1c, kFrmCloseApp = 0x1d, kFrmHandshakeDone = 0x1e;
inline constexpr uint64_t kFrmDatagram = 0x30, kFrmDatagramLen = 0x31;
inline constexpr uint8_t kTlsCh = 0x01, kTlsSh = 0x02, kTlsNst = 0x04, kTlsEe = 0x08;
inline constexpr uint8_t kTlsCert = 0x0b, kTlsCv = 0x0f, kTlsFin = 0x14;
inline constexpr uint16_t kTlsAes128Gcm = 0x1301, kGrpX25519 = 0x001d, kSigEcdsaP256 = 0x0403;
inline constexpr uint16_t kExtSni = 0x0000, kExtGroups = 0x000a, kExtSigAlgs = 0x000d;
inline constexpr uint16_t kExtAlpn = 0x0010, kExtVers = 0x002b, kExtPskModes = 0x002d;
inline constexpr uint16_t kExtKeyShare = 0x0033, kExtQuicTp = 0x0039;
struct BinReader {
  U8View buf;
  size_t off = 0;
  bool empty() const { return off >= buf.size(); }
  size_t rem() const { return buf.size() - off; }
  const uint8_t* Take(size_t n) { return n > rem() ? nullptr : (off += n, buf.data() + off - n); }
  bool Skip(size_t n) { return Take(n) != nullptr; }
  bool U8(uint8_t* v) {
    const uint8_t* p = Take(1);
    return p && ((*v = *p), true);
  }
  bool U16(uint16_t* v) {
    const uint8_t* p = Take(2);
    return p && ((*v = ReadBigEndian16(p)), true);
  }
  bool U24(size_t* v) {
    const uint8_t* p = Take(3);
    return p && ((*v = (size_t{p[0]} << 16) | (size_t{p[1]} << 8) | size_t{p[2]}), true);
  }
  bool Bytes(size_t n, U8View* out) {
    const uint8_t* p = Take(n);
    return p && ((*out = {p, n}), true);
  }
  bool VecU8(U8View* out) {
    uint8_t n = 0;
    return U8(&n) && Bytes(n, out);
  }
  bool VecU16(U8View* out) {
    uint16_t n = 0;
    return U16(&n) && Bytes(n, out);
  }
  bool VecU24(U8View* out) {
    size_t n = 0;
    return U24(&n) && Bytes(n, out);
  }
  bool VarInt(uint64_t* v) { return QuicVarInt::Read(buf, &off, v); }
};
struct TlsWriter {
  U8Vec buf;
  TlsWriter& U8(uint8_t v) { return (buf.push_back(v), *this); }
  TlsWriter& U16(uint16_t v) {
    return (buf.insert(buf.end(), {uint8_t(v >> 8), uint8_t(v & 0xFFu)}), *this);
  }
  TlsWriter& U24(size_t v) {
    return (buf.insert(buf.end(), {uint8_t(v >> 16), uint8_t(v >> 8), uint8_t(v)}), *this);
  }
  TlsWriter& Bytes(U8View b) { return (buf.insert(buf.end(), b.begin(), b.end()), *this); }
  TlsWriter& Vec16(U8View b) { return U16(uint16_t(b.size())).Bytes(b); }
  TlsWriter& Vec24(U8View b) { return U24(b.size()).Bytes(b); }
  TlsWriter& StrU8(std::string_view s) {
    return U8(uint8_t(s.size())).Bytes({reinterpret_cast<const uint8_t*>(s.data()), s.size()});
  }
  TlsWriter& Ext(uint16_t t, U8View b) { return U16(t).Vec16(b); }
  static U8Vec WrapHs(uint8_t t, U8View b) { return std::move(TlsWriter{}.U8(t).Vec24(b).buf); }
};
inline void ComputeAeadNonce(const std::array<uint8_t, 12>& iv, uint64_t pn, uint8_t out[12]) {
  std::memcpy(out, iv.data(), 12);
  for (size_t i = 0; i < 8; ++i) {
    out[4 + i] ^= uint8_t((pn >> ((7 - i) * 8)) & 0xFFu);
  }
}
struct PreparedCipherSlot {
  std::array<uint8_t, 16> aead_key{}, hp_key{};
  EVP_CIPHER_CTX *enc_ctx = nullptr, *dec_ctx = nullptr, *hp_ctx = nullptr;
  uint64_t stamp = 0;
  bool valid = false;
  ~PreparedCipherSlot() {
    EVP_CIPHER_CTX_free(enc_ctx);
    EVP_CIPHER_CTX_free(dec_ctx);
    EVP_CIPHER_CTX_free(hp_ctx);
  }
};
inline PreparedCipherSlot* GetPreparedCipher(const QuicTrafficKeys& keys) {
  thread_local PreparedCipherSlot cache[8];
  thread_local uint64_t tick = 0;
  size_t victim = 0;
  for (size_t i = 0; i < 8; ++i) {
    auto& s = cache[i];
    if (s.valid && s.aead_key == keys.aead_key && s.hp_key == keys.hp_key) {
      s.stamp = ++tick;
      return &s;
    }
    victim = (!s.valid || s.stamp < cache[victim].stamp) ? i : victim;
  }
  auto& s = cache[victim];
  auto ens = [](EVP_CIPHER_CTX*& c) { return c ? c : (c = EVP_CIPHER_CTX_new()); };
  s.valid = ens(s.enc_ctx) && ens(s.dec_ctx) && ens(s.hp_ctx) &&
      EVP_EncryptInit_ex(s.enc_ctx, EVP_aes_128_gcm(), nullptr, nullptr, nullptr) == 1 &&
      EVP_CIPHER_CTX_ctrl(s.enc_ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
      EVP_EncryptInit_ex(s.enc_ctx, nullptr, nullptr, keys.aead_key.data(), nullptr) == 1 &&
      EVP_DecryptInit_ex(s.dec_ctx, EVP_aes_128_gcm(), nullptr, nullptr, nullptr) == 1 &&
      EVP_CIPHER_CTX_ctrl(s.dec_ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
      EVP_DecryptInit_ex(s.dec_ctx, nullptr, nullptr, keys.aead_key.data(), nullptr) == 1 &&
      EVP_EncryptInit_ex(s.hp_ctx, EVP_aes_128_ecb(), nullptr, keys.hp_key.data(), nullptr) == 1 &&
      EVP_CIPHER_CTX_set_padding(s.hp_ctx, 0) == 1;
  if (!s.valid) {
    return nullptr;
  }
  s.aead_key = keys.aead_key;
  s.hp_key = keys.hp_key;
  s.stamp = ++tick;
  return &s;
}
inline bool ComputeHpMask(EVP_CIPHER_CTX* hp_ctx, const uint8_t sample[16], uint8_t out_mask[16]) {
  int out_len = 0;
  return EVP_EncryptUpdate(hp_ctx, out_mask, &out_len, sample, 16) == 1 && out_len == 16;
}
inline bool HkdfRun(int mode, U8View key, U8View aux, uint8_t* out, size_t out_len) {
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
  size_t derived = out_len;
  const bool ok = ctx && EVP_PKEY_derive_init(ctx) > 0 && EVP_PKEY_CTX_set_hkdf_mode(ctx, mode) >
      0 && EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) > 0 && EVP_PKEY_CTX_set1_hkdf_key(ctx,
      key.data(), int(key.size())) > 0 && (mode == EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY ?
      EVP_PKEY_CTX_set1_hkdf_salt(ctx, aux.data(), int(aux.size())) > 0 :
      EVP_PKEY_CTX_add1_hkdf_info(ctx, aux.data(), int(aux.size())) > 0) && EVP_PKEY_derive(ctx,
      out, &derived) > 0 && derived == out_len;
  EVP_PKEY_CTX_free(ctx);
  return ok;
}
inline bool HkdfExtract(U8View salt, U8View ikm, std::array<uint8_t, 32>* out_prk) {
  return HkdfRun(EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY, ikm, salt, out_prk->data(), 32);
}
inline bool HkdfExpandLabel(U8View secret, std::string_view label,
                            U8View context, uint8_t* out, size_t out_len) {
  if (label.size() > 249 || context.size() > 255 || out_len > 65535) {
    return false;
  }
  uint8_t info[520] = {uint8_t((out_len >> 8) & 0xFF), uint8_t(out_len & 0xFF),
                       uint8_t(6 + label.size()), 't', 'l', 's', '1', '3', ' '};
  std::memcpy(info + 9, label.data(), label.size());
  size_t n = 9 + label.size();
  info[n++] = uint8_t(context.size());
  if (!context.empty()) {
    std::memcpy(info + n, context.data(), context.size());
    n += context.size();
  }
  return HkdfRun(EVP_PKEY_HKDEF_MODE_EXPAND_ONLY, secret, {info, n}, out, out_len);
}
inline bool DeriveTrafficKeys(const std::array<uint8_t, 32>& secret, QuicTrafficKeys* out) {
  out->secret = secret;
  return (out->valid = HkdfExpandLabel(secret, "quic key", {}, out->aead_key.data(), 16) &&
                       HkdfExpandLabel(secret, "quic iv", {}, out->aead_iv.data(), 12) &&
                       HkdfExpandLabel(secret, "quic hp", {}, out->hp_key.data(), 16));
}
inline std::array<uint8_t, 32> Sha256Bytes(U8View data) {
  std::array<uint8_t, 32> digest{};
  unsigned int len = 0;
  EVP_Digest(data.data(), data.size(), digest.data(), &len, EVP_sha256(), nullptr);
  return digest;
}
inline bool GenX25519(std::array<uint8_t, 32>* priv, std::array<uint8_t, 32>* pub) {
  EVP_PKEY* pk = EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
  size_t n1 = 32, n2 = 32;
  const bool ok = pk && EVP_PKEY_get_raw_private_key(pk, priv->data(), &n1) == 1 &&
                  EVP_PKEY_get_raw_public_key(pk, pub->data(), &n2) == 1;
  EVP_PKEY_free(pk);
  return ok;
}
inline bool DhX25519(const std::array<uint8_t, 32>& priv, const std::array<uint8_t, 32>& pub,
                     std::array<uint8_t, 32>* out) {
  EVP_PKEY* lk = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data(), 32);
  EVP_PKEY* pk = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, pub.data(), 32);
  EVP_PKEY_CTX* dctx = (lk && pk) ? EVP_PKEY_CTX_new(lk, nullptr) : nullptr;
  size_t slen = 32;
  const bool ok = dctx && EVP_PKEY_derive_init(dctx) > 0 && EVP_PKEY_derive_set_peer(dctx, pk) > 0
      && EVP_PKEY_derive(dctx, out->data(), &slen) > 0 && slen == 32;
  EVP_PKEY_CTX_free(dctx);
  EVP_PKEY_free(lk);
  EVP_PKEY_free(pk);
  return ok;
}
inline uint64_t DecodePacketNumber(int64_t largest_pn, uint64_t trunc_pn, size_t pn_nbits) {
  const uint64_t exp = largest_pn < 0 ? 0ULL : uint64_t(largest_pn) + 1ULL;
  const uint64_t win = uint64_t{1} << pn_nbits, hwin = win / 2;
  const uint64_t cand = (exp & ~(win - 1)) | trunc_pn;
  return (cand + hwin <= exp && cand < (uint64_t{1} << 62) - win) ? cand + win
         : (cand > exp + hwin && cand >= win)                     ? cand - win : cand;
}
struct ParsedPacketLayout {
  bool is_long = false;
  QuicEncryptionLevel level = quic_detail::kL1Rtt;
  QuicCid dcid{}, scid{};
  size_t pn_offset = 0, total_len = 0;
};
inline bool ParsePacketLayout(U8View dgram, size_t short_dcid_len, ParsedPacketLayout* out) {
  if (dgram.size() < 5 + kQuicAeadTagLength || (dgram[0] & 0x40u) == 0) {
    return false;
  }
  if (!(out->is_long = (dgram[0] & 0x80u) != 0)) {
    if (short_dcid_len > kQuicMaxCidLength ||
        dgram.size() < 1 + short_dcid_len + 4 + kQuicAeadTagLength) { return false; }
    *out = {false, quic_detail::kL1Rtt,
            QuicCid(short_dcid_len ? dgram.data() + 1 : nullptr, short_dcid_len),
            QuicCid(nullptr, 0), 1 + short_dcid_len, dgram.size()};
    return true;
  }
  const uint8_t ltype = (dgram[0] >> 4) & 0x03u;
  BinReader r{dgram, 5};
  U8View dv, sv;
  uint64_t tok_len = 0, rem_len = 0;
  if (dgram.size() < 7 || ReadBigEndian32(dgram.data() + 1) != kQuicVersion1 ||
      (ltype != 0x00 && ltype != 0x02) || !r.VecU8(&dv) || dv.size() > kQuicMaxCidLength ||
      !r.VecU8(&sv) || sv.size() > kQuicMaxCidLength) { return false; }
  out->level = ltype == 0x00 ? quic_detail::kLInit : quic_detail::kLHs;
  out->dcid.Assign(dv.data(), dv.size());
  out->scid.Assign(sv.data(), sv.size());
  if ((out->level == quic_detail::kLInit && (!r.VarInt(&tok_len) || !r.Skip(tok_len))) ||
      !r.VarInt(&rem_len) || rem_len > r.rem() || rem_len < 1 + kQuicAeadTagLength) {
    return false;
  }
  out->pn_offset = r.off;
  out->total_len = r.off + size_t(rem_len);
  return true;
}
struct QuicTransportParameters {
  uint64_t max_idle_ms = 30'000, max_udp_sz = 65527;
  uint64_t init_max_d = 16 * 1024 * 1024;
  uint64_t max_sdata_bl = 2 * 1024 * 1024;
  uint64_t max_sdata_br = 2 * 1024 * 1024;
  uint64_t max_sdata_u = 4 * 1024 * 1024;
  uint64_t max_bidi = 256, max_uni = 16384;
  uint64_t ack_exp = 3, max_ack_ms = 25, cid_lim = 4;
  uint64_t max_dg_sz = kQuicMaxDatagramSize;
  QuicCid init_scid{}, orig_dcid{};
  bool has_iscid = false, has_odcid = false;
  struct IntSpec {
    uint64_t id;
    uint64_t QuicTransportParameters::*f;
    uint64_t min_v, max_v, skip_eq;
  };
  static constexpr IntSpec kSpecs[] = {
      {0x01, &QuicTransportParameters::max_idle_ms, 0, UINT64_MAX, UINT64_MAX},
      {0x03, &QuicTransportParameters::max_udp_sz, 1200, UINT64_MAX, 65527},
      {0x04, &QuicTransportParameters::init_max_d, 0, UINT64_MAX, UINT64_MAX},
      {0x05, &QuicTransportParameters::max_sdata_bl, 0, UINT64_MAX, UINT64_MAX},
      {0x06, &QuicTransportParameters::max_sdata_br, 0, UINT64_MAX, UINT64_MAX},
      {0x07, &QuicTransportParameters::max_sdata_u, 0, UINT64_MAX, UINT64_MAX},
      {0x08, &QuicTransportParameters::max_bidi, 0, uint64_t{1} << 60, UINT64_MAX},
      {0x09, &QuicTransportParameters::max_uni, 0, uint64_t{1} << 60, UINT64_MAX},
      {0x0a, &QuicTransportParameters::ack_exp, 0, 20, 3},
      {0x0b, &QuicTransportParameters::max_ack_ms, 0, (1ULL << 14) - 1, 25},
      {0x0e, &QuicTransportParameters::cid_lim, 2, UINT64_MAX, UINT64_MAX},
      {0x20, &QuicTransportParameters::max_dg_sz, 0, UINT64_MAX, 0}, };
  U8Vec Encode() const {
    U8Vec out, enc;
    out.reserve(96);
    auto put = [&](uint64_t id, U8View b) {
      QuicVarInt::AppendAll({id, b.size()}, &out);
      out.insert(out.end(), b.begin(), b.end());
    };
    if (has_odcid) {
      put(0x00, orig_dcid);
    }
    for (const auto& sp : kSpecs) {
      const uint64_t val = sp.id == 0x0e ? std::max<uint64_t>(2, this->*(sp.f)) : this->*(sp.f);
      if (val != sp.skip_eq) {
        enc.clear();
        QuicVarInt::Append(val, &enc);
        put(sp.id, enc);
      }
    }
    put(0x0f, init_scid);
    return out;
  }
  static std::optional<QuicTransportParameters> Decode(U8View data) {
    QuicTransportParameters tp;
    tp.max_dg_sz = 0;
    std::set<uint64_t> seen;
    for (BinReader r{data, 0}; !r.empty();) {
      uint64_t id = 0, len = 0;
      U8View s;
      if (!r.VarInt(&id) || !r.VarInt(&len) || !r.Bytes(size_t(len), &s) ||
          !seen.insert(id).second || ((id == 0x00 || id == 0x0f) && s.size() > kQuicMaxCidLength)) {
        return std::nullopt;
      }
      if (id == 0x00 || id == 0x0f) {
        (id == 0x00 ? tp.orig_dcid : tp.init_scid).Assign(s.data(), s.size());
        (id == 0x00 ? tp.has_odcid : tp.has_iscid) = true;
        continue;
      }
      for (const auto& sp : kSpecs) {
        if (sp.id == id) {
          BinReader sr{s, 0};
          uint64_t v = 0;
          if (!sr.VarInt(&v) || !sr.empty() || v < sp.min_v || v > sp.max_v) {
            return std::nullopt;
          }
          tp.*(sp.f) = v;
        }
      }
    }
    return tp;
  }
};
inline bool ShouldSimulateDrop(double prob) {
  thread_local std::mt19937 rng{0x51554943u};
  return prob > 0.0 && std::uniform_real_distribution<double>(0.0, 1.0)(rng) < prob;
}
struct RetiredSeqSet {
  uint64_t base = 0;
  std::set<uint64_t> above;
  bool Contains(uint64_t seq) const { return seq < base || above.count(seq) > 0; }
  bool Insert(uint64_t seq) {
    if (Contains(seq)) {
      return false;
    }
    above.insert(seq);
    while (!above.empty() && (*above.begin() == base || above.size() > 512)) {
      base = *above.begin() + 1;
      above.erase(above.begin());
    }
    return true;
  }
};
class QuicSessionEvents {
 public:
  virtual ~QuicSessionEvents() = default;
  virtual void SendUdp(U8View bytes) = 0;
  virtual void OnHsDone() = 0;
  virtual void OnClosed(int error_code) = 0;
  virtual void OnOpen(uint64_t sid, bool uni) = 0;
  virtual void OnData(uint64_t sid, U8View data, bool fin) = 0;
  virtual void OnReset(uint64_t sid, uint64_t err) = 0;
  virtual void OnStop(uint64_t sid, uint64_t err) = 0;
  virtual void OnDgram(U8View data) = 0;
};
inline std::vector<std::string> SplitAlpnList(std::string_view csv) {
  std::vector<std::string> out;
  for (size_t pos = 0, c = 0; pos < csv.size(); pos = c + 1) {
    c = csv.find(',', pos);
    const auto tok = c == std::string_view::npos ? csv.substr(pos) : csv.substr(pos, c - pos);
    if (!tok.empty()) {
      out.emplace_back(tok);
    }
    if (c == std::string_view::npos) {
      break;
    }
  }
  return out;
}
inline std::unique_ptr<X509, decltype(&X509_free)> ParseDerX509(U8View der,
                                                                bool* out_time_ok = nullptr) {
  const unsigned char* p = der.data();
  X509* c = der.empty() ? nullptr : d2i_X509(nullptr, &p, long(der.size()));
  if (c && p != der.data() + der.size()) {
    X509_free(c);
    c = nullptr;
  }
  if (out_time_ok) {
    *out_time_ok = c && X509_cmp_current_time(X509_get0_notBefore(c)) <= 0 &&
                   X509_cmp_current_time(X509_get0_notAfter(c)) >= 0;
  }
  return {c, &X509_free};
}
struct QuicServerCertContext {
  EVP_PKEY* pkey = nullptr;
  U8Vec der_bytes;
  std::array<uint8_t, 32> sha256{};
  std::string sha256_hex;
  ~QuicServerCertContext() { EVP_PKEY_free(pkey); }
  static std::shared_ptr<QuicServerCertContext> GenerateEphemeralP256() {
    EVP_PKEY* pk = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
    std::unique_ptr<X509, decltype(&X509_free)> x509(pk ? X509_new() : nullptr, &X509_free);
    if (!x509) {
      EVP_PKEY_free(pk);
      return nullptr;
    }
    X509_set_version(x509.get(), 2);
    uint64_t serial = 1;
    RAND_bytes(reinterpret_cast<uint8_t*>(&serial), sizeof(serial));
    ASN1_INTEGER_set_uint64(X509_get_serialNumber(x509.get()),
                            (serial & 0x7FFFFFFFFFFFFFFFULL) | 1ULL);
    X509_gmtime_adj(X509_getm_notBefore(x509.get()), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x509.get()), 10L * 24 * 3600);
    X509_set_pubkey(x509.get(), pk);
    X509_NAME* name = X509_get_subject_name(x509.get());
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
    X509_set_issuer_name(x509.get(), name);
    X509V3_CTX v3;
    X509V3_set_ctx_nodb(&v3);
    X509V3_set_ctx(&v3, x509.get(), x509.get(), nullptr, nullptr, 0);
    for (const auto& [nid, val] :
         {std::pair{NID_basic_constraints, "critical,CA:FALSE"},
          std::pair{NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1,IP:::1"}}) {
      if (X509_EXTENSION* e = X509V3_EXT_conf_nid(nullptr, &v3, nid, val)) {
        X509_add_ext(x509.get(), e, -1);
        X509_EXTENSION_free(e);
      }
    }
    unsigned char* der_ptr = nullptr;
    const int der_len =
        X509_sign(x509.get(), pk, EVP_sha256()) ? i2d_X509(x509.get(), &der_ptr) : 0;
    if (der_len <= 0 || !der_ptr) {
      EVP_PKEY_free(pk);
      return nullptr;
    }
    auto ctx = std::make_shared<QuicServerCertContext>();
    ctx->pkey = pk;
    ctx->der_bytes.assign(der_ptr, der_ptr + der_len);
    OPENSSL_free(der_ptr);
    ctx->sha256 = Sha256Bytes(ctx->der_bytes);
    ctx->sha256_hex = FormatHexBytes(ctx->sha256.data(), 32, false);
    return ctx;
  }
  static std::array<uint8_t, 130> CertVerifyContent(const std::array<uint8_t, 32>& thash) {
    std::array<uint8_t, 130> c{};
    std::memset(c.data(), 0x20, 64);
    std::memcpy(c.data() + 64, "TLS 1.3, server CertificateVerify", 33);
    std::memcpy(c.data() + 98, thash.data(), 32);
    return c;
  }
  bool SignServerCertVerify(const std::array<uint8_t, 32>& thash, U8Vec* out_sig) const {
    const auto content = CertVerifyContent(thash);
    EVP_MD_CTX* md = pkey ? EVP_MD_CTX_new() : nullptr;
    size_t sig_len = 0;
    bool ok = md && EVP_DigestSignInit(md, nullptr, EVP_sha256(), nullptr, pkey) == 1 &&
        EVP_DigestSign(md, nullptr, &sig_len, content.data(), content.size()) == 1 && sig_len > 0;
    if (ok) {
      out_sig->resize(sig_len);
      ok = EVP_DigestSign(md, out_sig->data(), &sig_len, content.data(), content.size()) == 1;
      out_sig->resize(sig_len);
    }
    EVP_MD_CTX_free(md);
    return ok;
  }
  static bool VerifyServerCertVerify(U8View cert_der, uint16_t scheme,
      U8View sig, const std::array<uint8_t, 32>& thash) {
    bool time_ok = false;
    auto cert = ParseDerX509(cert_der, &time_ok);
    EVP_PKEY* pub = (time_ok && !sig.empty() && scheme == kSigEcdsaP256)
                        ? X509_get0_pubkey(cert.get()) : nullptr;
    if (!pub || EVP_PKEY_base_id(pub) != EVP_PKEY_EC || EVP_PKEY_bits(pub) != 256) {
      return false;
    }
    const auto content = CertVerifyContent(thash);
    EVP_MD_CTX* md = EVP_MD_CTX_new();
    const bool ok = md && EVP_DigestVerifyInit(md, nullptr, EVP_sha256(), nullptr, pub) == 1 &&
        EVP_DigestVerify(md, sig.data(), sig.size(), content.data(), content.size()) == 1;
    EVP_MD_CTX_free(md);
    return ok;
  }
};
inline std::array<uint8_t, 32> ComputeFinishedMac(const std::array<uint8_t, 32>& hs_secret,
                                                  U8View transcript) {
  std::array<uint8_t, 32> fin_key{}, mac{};
  const auto th = Sha256Bytes(transcript);
  unsigned int mac_len = 0;
  HkdfExpandLabel(hs_secret, "finished", {}, fin_key.data(), 32);
  HMAC(EVP_sha256(), fin_key.data(), 32, th.data(), 32, mac.data(), &mac_len);
  return mac;
}
struct QuicTlsVerifyConfig {
  bool verify_peer = false;
  std::string ca_cert_path, pinned_cert_sha256;
};
inline bool VerifyServerCertificateChain(const std::vector<U8Vec>& chain_der, const
    QuicTlsVerifyConfig& cfg, const std::string& sni_host, uint64_t* out_alert) {
  *out_alert = 0x012au;
  bool time_ok = false;
  auto leaf = chain_der.empty() ? ParseDerX509({}) : ParseDerX509(chain_der.front(), &time_ok);
  if (!time_ok) {
    *out_alert = leaf ? 0x012du : 0x012au;
    return false;
  }
  if (!cfg.pinned_cert_sha256.empty()) {
    std::string exp = NormalizeFingerprintUpper(cfg.pinned_cert_sha256);
    exp.erase(std::remove(exp.begin(), exp.end(), ':'), exp.end());
    const auto sha = Sha256Bytes(chain_der.front());
    const std::string act = FormatHexBytes(sha.data(), 32, true);
    if (exp.size() != 64 || CRYPTO_memcmp(act.data(), exp.data(), 64) != 0) {
      return false;
    }
  }
  if (!cfg.ca_cert_path.empty() || (cfg.verify_peer && cfg.pinned_cert_sha256.empty())) {
    std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> st(X509_STORE_new(), &X509_STORE_free);
    std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> sc(X509_STORE_CTX_new(),
                                                                       &X509_STORE_CTX_free);
    if (!st || !sc) {
      return false;
    }
    X509_STORE_set_default_paths(st.get());
    if ((!cfg.ca_cert_path.empty() && X509_STORE_load_locations(st.get(),
        cfg.ca_cert_path.c_str(), nullptr) != 1 && X509_STORE_load_locations(st.get(), nullptr,
        cfg.ca_cert_path.c_str()) != 1) || X509_STORE_CTX_init(sc.get(), st.get(), leaf.get(),
        nullptr) != 1 || X509_verify_cert(sc.get()) != 1) {
      *out_alert = 0x0130u;
      return false;
    }
    boost::system::error_code ip_ec;
    boost::asio::ip::make_address(sni_host, ip_ec);
    if (!sni_host.empty() && (!ip_ec ? X509_check_ip_asc(leaf.get(), sni_host.c_str(), 0)
                : X509_check_host(leaf.get(), sni_host.data(), sni_host.size(),
                                  X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, nullptr)) != 1) {
      return false;
    }
  }
  return true;
}

}  // namespace quic_detail

QuicCid QuicCryptoUtils::GenerateRandomCid() {
  QuicCid cid{};
  RAND_bytes(cid.data(), int(cid.size()));
  return cid;
}
bool QuicCryptoUtils::DeriveInitialKeys(U8View client_dst_cid, QuicTrafficKeys*
    out_cli, QuicTrafficKeys* out_srv, std::array<uint8_t, 32>* out_init_sec) {
  std::array<uint8_t, 32> init_sec{}, cli_sec{}, srv_sec{};
  if (!quic_detail::HkdfExtract(quic_detail::kQuicV1Salt, client_dst_cid, &init_sec)) {
    return false;
  }
  SetPtr(out_init_sec, init_sec);
  return quic_detail::HkdfExpandLabel(init_sec, "client in", {}, cli_sec.data(), 32) &&
         quic_detail::HkdfExpandLabel(init_sec, "server in", {}, srv_sec.data(), 32) &&
         quic_detail::DeriveTrafficKeys(cli_sec, out_cli) &&
         quic_detail::DeriveTrafficKeys(srv_sec, out_srv);
}
bool QuicCryptoUtils::ProtectPacketInto(const QuicTrafficKeys& keys, uint64_t full_pn, U8View
    hdr_wo_len, bool is_long_hdr, U8View plaintext, size_t min_dgram_bytes, U8Vec* out_pkt) {
  auto* slot = (keys.valid && !hdr_wo_len.empty() && out_pkt) ? quic_detail::GetPreparedCipher(keys)
                                                              : nullptr;
  if (!slot) {
    return false;
  }
  constexpr size_t kPnLen = 4;
  const size_t base_oh = hdr_wo_len.size() + (is_long_hdr ? 2 : 0) + kPnLen + kQuicAeadTagLength;
  const size_t pt_padded_len = std::max({size_t{4}, plaintext.size(),
                                         min_dgram_bytes > base_oh ? min_dgram_bytes - base_oh :
                                             0});
  U8Vec len_vi;
  QuicVarInt::AppendIf(is_long_hdr, kPnLen + pt_padded_len + kQuicAeadTagLength, &len_vi);
  const size_t pn_offset = hdr_wo_len.size() + len_vi.size(), hdr_len = pn_offset + kPnLen;
  out_pkt->resize(hdr_len + pt_padded_len + kQuicAeadTagLength);
  uint8_t* dst = out_pkt->data();
  std::copy(hdr_wo_len.begin(), hdr_wo_len.end(), dst);
  dst[0] = uint8_t((dst[0] & ~0x03u) | (kPnLen - 1));
  std::copy(len_vi.begin(), len_vi.end(), dst + hdr_wo_len.size());
  WriteBigEndian32(dst + pn_offset, uint32_t(full_pn));
  uint8_t* body_ptr = dst + hdr_len;
  std::copy(plaintext.begin(), plaintext.end(), body_ptr);
  std::fill_n(body_ptr + plaintext.size(), pt_padded_len - plaintext.size(), uint8_t{0});
  uint8_t nonce[12], mask[16];
  quic_detail::ComputeAeadNonce(keys.aead_iv, full_pn, nonce);
  int aad_len = 0, enc_len = 0, fin_len = 0;
  if (EVP_EncryptInit_ex(slot->enc_ctx, nullptr, nullptr, nullptr, nonce) != 1 ||
      EVP_EncryptUpdate(slot->enc_ctx, nullptr, &aad_len, dst, int(hdr_len)) != 1 ||
      EVP_EncryptUpdate(slot->enc_ctx, body_ptr, &enc_len, body_ptr, int(pt_padded_len)) != 1 ||
      EVP_EncryptFinal_ex(slot->enc_ctx, body_ptr + enc_len, &fin_len) != 1 ||
      EVP_CIPHER_CTX_ctrl(slot->enc_ctx, EVP_CTRL_AEAD_GET_TAG, int(kQuicAeadTagLength),
                          body_ptr + pt_padded_len) != 1 || pn_offset + 20 > out_pkt->size() ||
      !quic_detail::ComputeHpMask(slot->hp_ctx, dst + pn_offset + 4, mask)) {
    out_pkt->clear();
    return false;
  }
  dst[0] ^= uint8_t(mask[0] & (is_long_hdr ? 0x0fu : 0x1fu));
  for (size_t i = 0; i < kPnLen; ++i) {
    dst[pn_offset + i] ^= mask[1 + i];
  }
  return true;
}
std::optional<QuicCryptoUtils::UnprotectedPacket> QuicCryptoUtils::UnprotectPacket(U8View
    datagram, const QuicTrafficKeys& keys, int64_t largest_auth_pn, size_t short_dcid_len) {
  quic_detail::ParsedPacketLayout lay;
  if (!keys.valid || !quic_detail::ParsePacketLayout(datagram, short_dcid_len, &lay)) {
    return std::nullopt;
  }
  const auto pkt = datagram.subview(0, lay.total_len);
  auto* slot = lay.pn_offset + 20 <= pkt.size() ? quic_detail::GetPreparedCipher(keys) : nullptr;
  uint8_t mask[16], aad[256], nonce[12], tag_copy[kQuicAeadTagLength];
  if (!slot || !quic_detail::ComputeHpMask(slot->hp_ctx, pkt.data() + lay.pn_offset + 4, mask)) {
    return std::nullopt;
  }
  const uint8_t unmasked_first = pkt[0] ^ uint8_t(mask[0] & (lay.is_long ? 0x0fu : 0x1fu));
  const size_t pn_len = size_t((unmasked_first & 0x03u) + 1u), aad_size = lay.pn_offset + pn_len;
  if (aad_size + kQuicAeadTagLength > pkt.size() || aad_size > sizeof(aad)) {
    return std::nullopt;
  }
  std::memcpy(aad, pkt.data(), aad_size);
  aad[0] = unmasked_first;
  uint64_t trunc_pn = 0;
  for (size_t i = 0; i < pn_len; ++i) {
    aad[lay.pn_offset + i] = pkt[lay.pn_offset + i] ^ mask[1 + i];
    trunc_pn = (trunc_pn << 8) | aad[lay.pn_offset + i];
  }
  const uint64_t full_pn = quic_detail::DecodePacketNumber(largest_auth_pn, trunc_pn, pn_len * 8);
  quic_detail::ComputeAeadNonce(keys.aead_iv, full_pn, nonce);
  const size_t ct_len = pkt.size() - aad_size - kQuicAeadTagLength;
  U8Vec plaintext(ct_len);
  std::memcpy(tag_copy, pkt.data() + aad_size + ct_len, kQuicAeadTagLength);
  int aad_out = 0, dec_len = 0, fin_len = 0;
  if (EVP_DecryptInit_ex(slot->dec_ctx, nullptr, nullptr, nullptr, nonce) != 1 ||
      EVP_DecryptUpdate(slot->dec_ctx, nullptr, &aad_out, aad, int(aad_size)) != 1 ||
      EVP_DecryptUpdate(slot->dec_ctx, plaintext.data(), &dec_len, pkt.data() + aad_size,
      int(ct_len)) != 1 || EVP_CIPHER_CTX_ctrl(slot->dec_ctx, EVP_CTRL_AEAD_SET_TAG,
      int(kQuicAeadTagLength), tag_copy) != 1 || EVP_DecryptFinal_ex(slot->dec_ctx,
      plaintext.data() + dec_len, &fin_len) != 1) { return std::nullopt; }
  plaintext.resize(size_t(dec_len + fin_len));
  return UnprotectedPacket{lay.level, unmasked_first, lay.dcid, lay.scid, full_pn,
                           std::move(plaintext), pkt.size()};
}
void QuicAckRangeSet::RecordReceived(uint64_t pn, bool ack_eliciting) {
  if (pn < min_acceptable_pn_) {
    return;
  }
  ack_needed_ = ack_needed_ || ack_eliciting;
  auto it = std::lower_bound(ranges_.begin(), ranges_.end(), pn,
                             [](const Range& r, uint64_t v) { return r.largest + 1 < v; });
  if (it != ranges_.end() && pn >= it->smallest && pn <= it->largest) {
    return;
  }
  if (it != ranges_.end() && pn + 1 >= it->smallest) {
    it->smallest = std::min(it->smallest, pn);
    it->largest = std::max(it->largest, pn);
    if (auto nxt = std::next(it); nxt != ranges_.end() && it->largest + 1 >= nxt->smallest) {
      it->largest = nxt->largest;
      ranges_.erase(nxt);
    }
  } else {
    ranges_.insert(it, Range{pn, pn});
  }
  if (ranges_.size() > 32) {
    min_acceptable_pn_ = std::max(min_acceptable_pn_, ranges_.front().largest + 1);
    ranges_.erase(ranges_.begin());
  }
}
void QuicAckRangeSet::EncodeAckFrame(uint64_t ack_delay_us, U8Vec* out) const {
  if (ranges_.empty()) {
    return;
  }
  const size_t max_b = std::min<size_t>(ranges_.size(), 16), top = ranges_.size() - 1;
  QuicVarInt::AppendAll({quic_detail::kFrmAck, ranges_[top].largest, ack_delay_us >> 3,
                         uint64_t(max_b - 1), ranges_[top].largest - ranges_[top].smallest}, out);
  for (size_t k = 1, prev_s = ranges_[top].smallest; k < max_b; ++k) {
    const Range& cur = ranges_[top - k];
    QuicVarInt::AppendAll({(prev_s - cur.largest) - 2, cur.largest - cur.smallest}, out);
    prev_s = cur.smallest;
  }
}
bool QuicAckRangeSet::DecodeAckFrame(U8View data, size_t* offset, uint64_t*
    out_delay_us, std::vector<Range>* out_ranges, uint64_t ack_exp) {
  quic_detail::BinReader r{data, *offset};
  uint64_t ftype = 0, largest = 0, raw_delay = 0, count = 0, first_rng = 0, e0 = 0, e1 = 0, ce = 0;
  if (!r.VarInt(&ftype) || (ftype != quic_detail::kFrmAck && ftype != quic_detail::kFrmAckEcn) ||
      !r.VarInt(&largest) || !r.VarInt(&raw_delay) || !r.VarInt(&count) || !r.VarInt(&first_rng) ||
      first_rng > largest || count > 64) { return false; }
  const uint64_t shift = std::min<uint64_t>(ack_exp, 20);
  *out_delay_us = std::min<uint64_t>(raw_delay, UINT64_MAX >> shift) << shift;
  uint64_t smallest = largest - first_rng;
  out_ranges->assign({Range{smallest, largest}});
  for (uint64_t i = 0, gap = 0, rlen = 0; i < count; ++i) {
    if (!r.VarInt(&gap) || !r.VarInt(&rlen) || smallest < gap + 2 || rlen > smallest - gap - 2) {
      return false;
    }
    const uint64_t blk_hi = smallest - gap - 2;
    smallest = blk_hi - rlen;
    out_ranges->push_back(Range{smallest, blk_hi});
  }
  if (ftype == quic_detail::kFrmAckEcn && (!r.VarInt(&e0) || !r.VarInt(&e1) || !r.VarInt(&ce))) {
    return false;
  }
  *offset = r.off;
  return true;
}
bool QuicStreamReceiveBuffer::ValidateAndAccountReceive(uint64_t offset, size_t length, bool fin,
    uint64_t* out_newly_rx, uint64_t* out_quic_err) {
  constexpr uint64_t kMaxOff = (uint64_t{1} << 62) - 1;
  *out_newly_rx = *out_quic_err = 0;
  if (offset > kMaxOff || length > kMaxOff || offset > kMaxOff - length ||
      (fc_cfg_ && offset + length > max_rx_off_)) {
    *out_quic_err = 0x03u;
    return false;
  }
  const uint64_t end_off = offset + length;
  if ((final_offset_ && ((fin && *final_offset_ != end_off) || end_off > *final_offset_)) ||
      (!final_offset_ && fin && end_off < hi_rx_off_)) {
    *out_quic_err = 0x06u;
    return false;
  }
  const uint64_t contig_end = next_deliv_off_ + (contig_buf_.size() - contig_off_);
  if (length > 0 && !stop_req_ && offset > contig_end && !chunks_.count(offset) &&
      chunks_.size() >= kMaxOutOfOrderChunks) { return false; }
  if (end_off > hi_rx_off_) {
    *out_newly_rx = end_off - hi_rx_off_;
    hi_rx_off_ = end_off;
  }
  return true;
}
void QuicStreamReceiveBuffer::InsertChunk(uint64_t offset, U8View data, bool fin) {
  if (reset_ || fin_delivered_) {
    return;
  }
  const uint64_t chunk_end = offset + data.size();
  hi_rx_off_ = std::max(hi_rx_off_, chunk_end);
  if (fin) {
    final_offset_ = chunk_end;
  }
  uint64_t contig_end = next_deliv_off_ + (contig_buf_.size() - contig_off_);
  if (stop_req_ || data.empty() || chunk_end <= contig_end) {
    return;
  }
  if (offset <= contig_end) {
    const auto tail = data.subview(size_t(contig_end - offset));
    contig_buf_.insert(contig_buf_.end(), tail.begin(), tail.end());
    contig_end += tail.size();
    for (auto it = chunks_.begin(); it != chunks_.end() && it->first <= contig_end;
         it = chunks_.erase(it)) {
      if (it->first + it->second.size() > contig_end) {
        contig_buf_.insert(contig_buf_.end(), it->second.begin() + ptrdiff_t(contig_end -
            it->first), it->second.end());
        contig_end = it->first + it->second.size();
      }
    }
    return;
  }
  auto it = chunks_.find(offset);
  if ((it == chunks_.end() && chunks_.size() < kMaxOutOfOrderChunks) ||
      (it != chunks_.end() && it->second.size() < data.size())) {
    chunks_[offset].assign(data.begin(), data.end());
  }
}
bool QuicStreamReceiveBuffer::ExtractContiguous(U8Vec* out_data, bool* out_fin) {
  out_data->clear();
  *out_fin = false;
  if (reset_ || fin_delivered_ || stop_req_) {
    return false;
  }
  if (const size_t buffered = contig_buf_.size() - contig_off_; buffered > 0) {
    if (contig_off_ == 0) {
      out_data->swap(contig_buf_);
    } else {
      out_data->assign(contig_buf_.data() + contig_off_, contig_buf_.data() + contig_buf_.size());
      contig_buf_.clear();
      contig_off_ = 0;
    }
    next_deliv_off_ += buffered;
  }
  if (final_offset_ && next_deliv_off_ >= *final_offset_) {
    *out_fin = fin_delivered_ = true;
  }
  return !out_data->empty() || *out_fin;
}
namespace quic_detail {

constexpr size_t LvlIdx(QuicEncryptionLevel l) {
  return static_cast<size_t>(l);
}
class SessionCore {
 public:
  SessionCore(Clock* clock, bool is_server, QuicCid local_scid, QuicCid initial_dcid,
              std::vector<std::string> supported_alpns, QuicSessionEvents* events,
              std::unique_ptr<IQuicCongestionController> initial_cc = nullptr,
              std::shared_ptr<QuicServerCertContext> server_cert = nullptr,
              std::string client_sni_host = {}, QuicTlsVerifyConfig tls_verify_cfg = {})
      : clock_(clock), is_server_(is_server), local_scid_(local_scid), peer_dcid_(initial_dcid),
          initial_dcid_(initial_dcid), alpns_(std::move(supported_alpns)), events_(events),
          server_cert_(is_server && !server_cert ? QuicServerCertContext::GenerateEphemeralP256()
          : std::move(server_cert)), sni_host_(std::move(client_sni_host)),
          vfy_cfg_(std::move(tls_verify_cfg)), addr_ok_(!is_server),
          last_rx_time_(clock->CurrentTime()), cc_(initial_cc ? std::move(initial_cc) :
          CreateBuiltinQuicCongestionController(RTC_QUIC_CC_BBR, kQuicMaxDatagramSize)) {
    local_tp_.init_max_d = local_max_data_;
    local_tp_.max_sdata_bl = local_tp_.max_sdata_br = local_tp_.max_sdata_u = 16 * 1024 * 1024;
    local_tp_.max_bidi = loc_max_bidi_;
    local_tp_.max_uni = loc_max_uni_;
    local_tp_.init_scid = local_scid_;
    local_tp_.has_iscid = true;
    local_tp_.orig_dcid = initial_dcid_;
    local_tp_.has_odcid = is_server_;
    QuicTrafficKeys cli_init, srv_init;
    QuicCryptoUtils::DeriveInitialKeys(initial_dcid_, &cli_init, &srv_init, nullptr);
    sp_[0].rx_keys = is_server_ ? cli_init : srv_init;
    sp_[0].tx_keys = is_server_ ? srv_init : cli_init;
    GenX25519(&x_priv_, &x_pub_);
    RAND_bytes(local_random_.data(), int(local_random_.size()));
    tx_pkt_.reserve(1536);
    tx_pay_.reserve(1536);
  }
  void StartClientHandshake() {
    if (!is_server_ && !closed_) {
      QueueCryptoData(quic_detail::kLInit, (hs_tr_ = BuildClientHello()));
      FlushPackets(clock_->CurrentTime(), false);
    }
  }
  void CloseConnection(uint64_t app_err) {
    if (!closed_) {
      if (!hs_done_ || !sp_[2].tx_keys.valid) {
        CloseQuic(0x00u);
      } else {
        EmitCloseFrame(quic_detail::kL1Rtt, kFrmCloseApp, app_err, false);
      }
    }
  }
  void CloseQuic(uint64_t quic_err) {
    if (!closed_) {
      EmitCloseFrame(sp_[2].tx_keys.valid ? quic_detail::kL1Rtt : sp_[1].tx_keys.valid ?
          quic_detail::kLHs : quic_detail::kLInit, kFrmCloseQuic, quic_err, true);
    }
  }
  void DropSpace(QuicEncryptionLevel level) {
    auto& s = sp_[LvlIdx(level)];
    s.rx_keys.valid = s.tx_keys.valid = s.acks.ack_needed_ = false;
    for (const auto& [_, info] : s.sent) {
      inflight_b_ -= info.in_flight ? std::min(inflight_b_, info.sent_bytes) : 0;
    }
    s.sent.clear();
    s.crypto_tx.clear();
    s.crypto_rx_buf.clear();
    s.crypto_rx_reasm.Reset();
  }
  void SetTlsVerifyConfig(QuicTlsVerifyConfig cfg) { vfy_cfg_ = std::move(cfg); }
  bool has_authenticated_rx() const { return auth_rx_; }
  bool is_closed() const { return closed_; }
  size_t total_unsent_stream_bytes() const { return unsent_b_; }
  int64_t next_pacing_delay_us() const { return pace_wake_us_; }
  const std::string& negotiated_alpn() const { return neg_alpn_; }
  std::string_view active_cc_name_view() const { return cc_ ? cc_->Name() : "BBRv1"; }
  void set_defer_flush(bool defer) { defer_flush_ = defer; }
  void FlushNow(Timestamp now) {
    if (!closed_) {
      FlushPackets(now, false);
    }
  }
  bool IsLocSid(uint64_t sid) const { return (sid & 1u) == (is_server_ ? 1u : 0u); }
  bool CanTxSid(uint64_t sid) const { return IsLocSid(sid) || (sid & 2u) == 0; }
  bool CanRxSid(uint64_t sid) const { return !IsLocSid(sid) || (sid & 2u) == 0; }
  void RegisterOutboundStream(uint64_t sid, uint8_t prio, int64_t send_order) {
    if (CanTxSid(sid) && !IsOutRetired(sid)) {
      auto& st = GetOut(sid);
      st.priority = prio;
      st.send_order = send_order;
    }
  }
  int WriteStream(uint64_t sid, U8View data, bool fin) {
    if (closed_ || !CanTxSid(sid) || IsOutRetired(sid)) {
      return closed_ ? RTC_ERR_NOT_CONNECTED : RTC_ERR_INVALID_ARG;
    }
    auto& st = GetOut(sid);
    if (st.reset || st.fin_queued || st.fin_sent) {
      return RTC_ERR_INVALID_ARG;
    }
    if (data.size() > (16 << 20) || st.UnsentBytes() > (16 << 20) - data.size()) {
      return RTC_ERR_NO_MEMORY;
    }
    st.tx_buf.insert(st.tx_buf.end(), data.begin(), data.end());
    unsent_b_ += data.size();
    st.fin_queued = st.fin_queued || fin;
    MaybeFlush();
    return int(data.size());
  }
  void QueueReset(uint64_t sid, uint64_t app_err) {
    if (closed_ || !CanTxSid(sid) || IsOutRetired(sid) || GetOut(sid).reset) {
      return;
    }
    auto& st = GetOut(sid);
    if (st.fin_sent && !st.UnsentBytes() && st.rtx_q.empty() && !st.if_cnt) {
      return PruneOut(sid);
    }
    size_t dropped = st.UnsentBytes();
    for (const auto& c : st.rtx_q) {
      dropped += c.data.size();
    }
    unsent_b_ -= std::min(unsent_b_, dropped);
    st.reset = st.reset_in_flight = true;
    st.tx_buf.clear();
    st.unsent_off = 0;
    st.rtx_q.clear();
    PushCtrlWire(Kind::kResetStream, sid, {kFrmResetStream, sid, app_err, st.tx_off});
  }
  void ResetStream(uint64_t sid, uint64_t app_err) {
    QueueReset(sid, app_err);
    MaybeFlush();
  }
  void StopSending(uint64_t sid, uint64_t app_err) {
    if (closed_ || !CanRxSid(sid) || IsInRetired(sid) || in_st_[sid].stop_req_) {
      return;
    }
    auto& rx = in_st_[sid];
    rx.MarkStopSending();
    rx.announced_ = true;
    if (rx.final_offset_) {
      RetireInbound(sid);
    } else {
      PushCtrlWire(Kind::kCtrl, sid, {kFrmStopSending, sid, app_err});
      MaybeFlush();
    }
  }
  int SendDatagram(U8View data) {
    const size_t max_p = MaxDgramPay();
    if (closed_ || max_p == 0 || data.size() > max_p) {
      return closed_ ? RTC_ERR_NOT_CONNECTED : max_p == 0 ? RTC_ERR_PROTOCOL : RTC_ERR_INVALID_ARG;
    }
    if (dgram_q_.size() >= 512) {
      dgram_q_.pop_front();
    }
    dgram_q_.emplace_back(data.begin(), data.end());
    MaybeFlush();
    return RTC_OK;
  }
  size_t MaxDgramPay() const {
    const size_t oh = 1 + peer_dcid_.size() + 4 + kQuicAeadTagLength + 4;
    const size_t cap = std::min(size_t(peer_tp_.max_dg_sz), kQuicMaxDatagramSize);
    return (hs_done_ || got_tp_) ? ((peer_tp_.max_dg_sz == 0 || cap <= oh) ? 0 : cap - oh)
                                 : kQuicMaxDatagramSize - oh;
  }
  bool ProcessOnePacket(U8View pkt, const ParsedPacketLayout& lay, Timestamp now) {
    const bool ok_dcid = (is_server_ && lay.level == quic_detail::kLInit) ? (lay.dcid ==
        local_scid_ || lay.dcid == initial_dcid_) : (lay.dcid == local_scid_);
    auto& sp = sp_[LvlIdx(lay.level)];
    if (!ok_dcid || (lay.is_long && got_scid_ && lay.scid != peer_dcid_) || !sp.rx_keys.valid) {
      return false;
    }
    auto unprot = QuicCryptoUtils::UnprotectPacket(pkt, sp.rx_keys, sp.acks.largest_received(),
                                                   local_scid_.size());
    if (!unprot || (lay.level == quic_detail::kL1Rtt && (unprot->unmasked_first_byte & 0x04u))) {
      return false;
    }
    auth_rx_ = true;
    last_rx_time_ = now;
    if ((unprot->unmasked_first_byte & (lay.is_long ? 0x0cu : 0x18u)) != 0) {
      return (ConnErr(0x0au, -105), true);
    }
    if (is_server_ && lay.level == quic_detail::kLHs) {
      addr_ok_ = true;
      if (sp_[0].rx_keys.valid) {
        DropSpace(quic_detail::kLInit);
      }
    }
    if ((lay.level == quic_detail::kL1Rtt && unprot->packet_number < sp.acks.min_acceptable_pn_) ||
        sp.acks.Contains(unprot->packet_number)) { return true; }
    if (!got_scid_ &&
        ((!is_server_ && lay.is_long) || (is_server_ && lay.level == quic_detail::kLInit))) {
      peer_dcid_ = unprot->scid;
      got_scid_ = true;
    }
    bool ae = false;
    if (ProcessFrames(lay.level, unprot->plaintext, now, &ae) && sp.rx_keys.valid) {
      sp.acks.RecordReceived(unprot->packet_number, ae);
      sp.last_rx_time = now;
    }
    return true;
  }
  bool ProcessUdpDatagram(U8View datagram, Timestamp now, bool flush_after = true) {
    if (closed_) {
      return false;
    }
    pre_hs_rx_bytes_ += (is_server_ && !addr_ok_) ? datagram.size() : 0;
    const bool prev_defer = std::exchange(defer_flush_, true);
    bool auth_any = false;
    for (size_t offset = 0; offset < datagram.size() && !closed_;) {
      const auto rem = datagram.subview(offset);
      ParsedPacketLayout lay;
      if (!ParsePacketLayout(rem, local_scid_.size(), &lay) ||
          (is_server_ && lay.level == quic_detail::kL1Rtt && !hs_done_)) { break; }
      offset += lay.total_len;
      auth_any = ProcessOnePacket(rem.subview(0, lay.total_len), lay, now) || auth_any;
      if (!lay.is_long) {
        break;
      }
    }
    defer_flush_ = prev_defer;
    if (!closed_ && auth_any && flush_after && !defer_flush_) {
      FlushPackets(now, false);
    }
    return auth_any;
  }
  void OnPeriodicTimer(Timestamp now) {
    if (closed_) {
      return;
    }
    uint64_t idle_ms = (got_tp_ && peer_tp_.max_idle_ms > 0) ? std::min(local_tp_.max_idle_ms,
        peer_tp_.max_idle_ms) : local_tp_.max_idle_ms;
    const TimeDelta idle =
        std::max(TimeDelta::Millis(int64_t(std::min<uint64_t>(idle_ms, 600'000))), PtoDur() * 3);
    if (last_rx_time_.IsFinite() && (now - last_rx_time_) > idle) {
      closed_ = true;
      return events_->OnClosed(-110);
    }
    for (auto lvl : {quic_detail::kLInit, quic_detail::kLHs, quic_detail::kL1Rtt}) {
      const size_t prior_if = inflight_b_;
      NotifyCcEvents(prior_if, {}, DetectLost(lvl, now), now);
    }
    if ((inflight_b_ > 0 || !hs_done_) && last_ae_tx_.IsFinite() &&
        (now - last_ae_tx_) >= PtoDur()) {
      ++pto_count_;
      last_ae_tx_ = now;
      for (auto& sp : sp_) {
        for (auto& [_, info] : sp.sent) {
          if (info.ack_eliciting && !info.frames.empty()) {
            RequeueFrames(std::move(info.frames), true);
            info.frames.clear();
            break;
          }
        }
      }
      return FlushPackets(now, true);
    }
    FlushPackets(now, false);
  }
  void HotSwapCc(std::unique_ptr<IQuicCongestionController> next_cc, Timestamp now) {
    if (!next_cc) {
      return;
    }
    if (cc_) {
      QuicCcMigrationState mig = cc_->ExportMigrationState();
      mig.bytes_in_flight = inflight_b_;
      mig.delivered_bytes = deliv_b_;
      mig.smoothed_rtt_us = mig.smoothed_rtt_us > 0 ? mig.smoothed_rtt_us : smoothed_rtt_.us();
      mig.min_rtt_us = (mig.min_rtt_us <= 0 && min_rtt_.IsFinite()) ? min_rtt_.us() :
          mig.min_rtt_us;
      next_cc->ImportMigrationState(mig, now.us());
    }
    cc_ = std::move(next_cc);
  }
  QuicCongestionSnapshot BuildSnapshot(Timestamp now) const {
    const size_t cwnd = cc_ ? cc_->GetCongestionWindowBytes() : 10 * kQuicMaxDatagramSize;
    return {now, smoothed_rtt_,
            min_rtt_.IsFinite() ? min_rtt_ : smoothed_rtt_, DataSize::Bytes(int64_t(cwnd)),
            DataSize::Bytes(int64_t(inflight_b_)), DataSize::Bytes(int64_t(unsent_b_)),
            DataRate::BitsPerSec(cc_ ? cc_->GetPacingRateBps(smoothed_rtt_.us()) : 1'500'000),
            DataRate::BitsPerSec(deliv_bps_),
            DataRate::BitsPerSec(cc_ ? cc_->GetBandwidthEstimateBps() : 1'500'000),
            std::string(active_cc_name_view()), loss_rat_, pkts_sent_, pkts_lost_, pkts_rtx_};
  }
 private:
  enum class Kind : uint8_t { kCrypto, kStream, kResetStream, kCtrl };
  struct StreamChunk {
    uint64_t stream_id = 0, offset = 0;
    U8Vec data;
    bool fin = false;
  };
  struct SentRtx {
    Kind kind = Kind::kStream;
    bool is_retransmit = false;
    QuicEncryptionLevel crypto_level = quic_detail::kLInit;
    uint64_t offset = 0, sid = 0;
    U8Vec data;
    StreamChunk stream_chunk;
  };
  struct SentPacketInfo {
    uint64_t pn = 0, cc_seq = 0, delivered_bytes_at_send = 0;
    Timestamp sent_time = Timestamp::MinusInfinity();
    size_t sent_bytes = 0, prior_in_flight_bytes = 0;
    int64_t delivered_time_us_at_send = 0, first_sent_time_us_at_send = 0;
    bool is_app_limited = false, ack_eliciting = false, in_flight = false;
    std::vector<SentRtx> frames;
  };
  struct SpaceState {
    QuicTrafficKeys rx_keys{}, tx_keys{};
    uint64_t next_tx_pn = 0, crypto_tx_off = 0;
    int64_t largest_acked = -1;
    QuicAckRangeSet acks{};
    Timestamp last_rx_time = Timestamp::MinusInfinity();
    std::deque<SentRtx> crypto_tx;
    QuicStreamReceiveBuffer crypto_rx_reasm{};
    U8Vec crypto_rx_buf;
    std::map<uint64_t, SentPacketInfo> sent;
  };
  struct OutSt {
    uint64_t stream_id = 0, tx_off = 0, max_tx_off = 0;
    uint8_t priority = 64;
    int64_t send_order = 0;
    bool fc_init = false, fin_queued = false, fin_sent = false;
    bool reset = false, reset_in_flight = false;
    size_t unsent_off = 0, if_cnt = 0;
    U8Vec tx_buf;
    std::deque<StreamChunk> rtx_q;
    size_t UnsentBytes() const { return tx_buf.size() - unsent_off; }
  };
  void PushCtrlWire(Kind kind, uint64_t sid, std::initializer_list<uint64_t> vals) {
    U8Vec wire;
    QuicVarInt::AppendAll(vals, &wire);
    ctrl_q_.push_back({kind, false, quic_detail::kL1Rtt, 0, sid, std::move(wire), {}});
  }
  void EmitCloseFrame(QuicEncryptionLevel lvl, uint64_t ftype, uint64_t err, bool has_ft) {
    U8Vec cf;
    QuicVarInt::AppendAll({ftype, err}, &cf);
    QuicVarInt::AppendIf(has_ft, 0, &cf);
    QuicVarInt::Append(0, &cf);
    if (sp_[LvlIdx(lvl)].tx_keys.valid) {
      const Timestamp ts = clock_->CurrentTime();
      EmitPkt(lvl, cf, false, {}, ts);
      EmitPkt(lvl, cf, false, {}, ts);
    }
    closed_ = true;
  }
  void MaybeFlush() {
    if (!defer_flush_) {
      FlushPackets(clock_->CurrentTime(), false);
    }
  }
  void AppendTr(U8View b) { hs_tr_.insert(hs_tr_.end(), b.begin(), b.end()); }
  uint64_t InitRxWin(uint64_t sid) const {
    return (sid & 2u)              ? local_tp_.max_sdata_u
           : IsLocSid(sid) ? local_tp_.max_sdata_bl : local_tp_.max_sdata_br;
  }
  uint64_t InitTxWin(uint64_t sid) const {
    return (sid & 2u)              ? peer_tp_.max_sdata_u
           : IsLocSid(sid) ? peer_tp_.max_sdata_br : peer_tp_.max_sdata_bl;
  }
  OutSt& GetOut(uint64_t sid) {
    auto& st = out_st_[sid];
    st.stream_id = sid;
    if (!std::exchange(st.fc_init, true)) {
      st.max_tx_off = InitTxWin(sid);
    }
    return st;
  }
  bool ConnErr(uint64_t quic_err, int obs_err) {
    CloseQuic(quic_err);
    events_->OnClosed(obs_err);
    return false;
  }
  void ApplyPeerTp(const QuicTransportParameters& tp) {
    peer_tp_ = tp;
    got_tp_ = true;
    peer_max_data_ = tp.init_max_d;
    peer_max_bidi_ = tp.max_bidi;
    peer_max_uni_ = tp.max_uni;
    for (auto& [sid, st] : out_st_) {
      st.max_tx_off = InitTxWin(sid);
      st.fc_init = true;
    }
  }
  bool IsInRetired(uint64_t sid) const {
    return !in_st_.count(sid) && in_retired_[sid & 3u].Contains(sid >> 2);
  }
  bool IsOutRetired(uint64_t sid) const {
    return !out_st_.count(sid) && out_retired_[sid & 3u].Contains(sid >> 2);
  }
  void RetireInbound(uint64_t sid) {
    in_st_.erase(sid);
    if (in_retired_[sid & 3u].Insert(sid >> 2) && !IsLocSid(sid)) {
      const bool uni = (sid & 2u) != 0;
      const uint64_t win = uni ? local_tp_.max_uni : local_tp_.max_bidi;
      uint64_t& cur = uni ? loc_max_uni_ : loc_max_bidi_;
      const uint64_t des = ++(uni ? retired_peer_uni_ : retired_peer_bidi_) + win;
      if (des >= cur + std::max<uint64_t>(1, win / 2)) {
        cur = des;
        PushCtrlWire(Kind::kCtrl, 0, {uni ? kFrmMaxStreamsUni : kFrmMaxStreamsBidi, cur});
      }
    }
  }
  void PruneOut(uint64_t sid) {
    if (const auto it = out_st_.find(sid); it != out_st_.end()) {
      const auto& st = it->second;
      if ((st.fin_sent && !st.UnsentBytes() && st.rtx_q.empty() && !st.if_cnt) ||
          (st.reset && !st.reset_in_flight && !st.if_cnt)) {
        out_st_.erase(it);
        out_retired_[sid & 3u].Insert(sid >> 2);
      }
    }
  }
  bool AcctConnRx(uint64_t newly) {
    if (newly > local_max_data_ || conn_rx_total_ > local_max_data_ - newly) {
      return ConnErr(0x03u, -105);
    }
    conn_rx_total_ += newly;
    if (local_max_data_ - conn_rx_total_ <= local_tp_.init_max_d / 2) {
      local_max_data_ = conn_rx_total_ + local_tp_.init_max_d;
      PushCtrlWire(Kind::kCtrl, 0, {kFrmMaxData, local_max_data_});
    }
    return true;
  }
  bool DerivePairKeys(const std::array<uint8_t, 32>& prk, std::string_view c_lbl,
                      std::string_view s_lbl, U8View transcript, size_t idx) {
    std::array<uint8_t, 32> cs{}, ss{};
    QuicTrafficKeys ck, sk;
    const auto th = Sha256Bytes(transcript);
    if (!HkdfExpandLabel(prk, c_lbl, th, cs.data(), 32) ||
        !HkdfExpandLabel(prk, s_lbl, th, ss.data(), 32) || !DeriveTrafficKeys(cs, &ck) ||
        !DeriveTrafficKeys(ss, &sk)) { return false; }
    sp_[idx].rx_keys = is_server_ ? ck : sk;
    sp_[idx].tx_keys = is_server_ ? sk : ck;
    return true;
  }
  bool DeriveTls13HandshakeKeys(const std::array<uint8_t, 32>& ecdhe, U8View hello_tr) {
    const std::array<uint8_t, 32> zeros{};
    std::array<uint8_t, 32> early{}, der_early{};
    return HkdfExtract(zeros, zeros, &early) &&
           HkdfExpandLabel(early, "derived", Sha256Bytes({}), der_early.data(), 32) &&
           HkdfExtract(der_early, ecdhe, &hs_root_sec_) &&
           DerivePairKeys(hs_root_sec_, "c hs traffic", "s hs traffic", hello_tr, 1);
  }
  bool DeriveApplicationSecrets(U8View srv_tr) {
    const std::array<uint8_t, 32> zeros{};
    std::array<uint8_t, 32> der_hs{}, master{};
    return HkdfExpandLabel(hs_root_sec_, "derived", Sha256Bytes({}), der_hs.data(), 32) &&
           HkdfExtract(der_hs, zeros, &master) &&
           DerivePairKeys(master, "c ap traffic", "s ap traffic", srv_tr, 2);
  }
  static void AppendAlpnExt(TlsWriter* exts, const std::vector<std::string>& alpns) {
    TlsWriter list;
    for (const auto& p : alpns) {
      if (!p.empty() && p.size() <= 255) {
        list.StrU8(p);
      }
    }
    if (!list.buf.empty()) {
      exts->Ext(kExtAlpn, TlsWriter{}.Vec16(list.buf).buf);
    }
  }
  bool MatchAlpn(const std::vector<std::string>& offered, bool saw_alpn) {
    if (alpns_.empty()) {
      neg_alpn_ = offered.empty() ? std::string{} : offered.front();
      return true;
    }
    if (is_server_ || saw_alpn) {
      for (const auto& o : offered) {
        if (std::find(alpns_.begin(), alpns_.end(), o) != alpns_.end()) {
          neg_alpn_ = o;
          return true;
        }
      }
    }
    return false;
  }
  struct ParsedTlsExts {
    bool saw_alpn = false, bad_alpn = false, saw_tp = false, dup_tp = false;
    std::vector<std::string> alpns;
    std::optional<QuicTransportParameters> tp;
    std::optional<std::array<uint8_t, 32>> x25519;
  };
  static bool ParseTlsExts(U8View exts_vec, bool ks_list_fmt, ParsedTlsExts* out) {
    for (BinReader er{exts_vec, 0}; !er.empty();) {
      uint16_t et = 0;
      U8View ed;
      if (!er.U16(&et) || !er.VecU16(&ed)) {
        return false;
      }
      if (et == kExtAlpn) {
        out->bad_alpn = out->bad_alpn || std::exchange(out->saw_alpn, true);
        BinReader ar{ed, 0};
        U8View list;
        if (!ar.VecU16(&list) || !ar.empty() || list.empty()) {
          out->bad_alpn = true;
        } else {
          for (BinReader lr{list, 0}; !lr.empty();) {
            U8View p;
            if (!lr.VecU8(&p) || p.empty()) {
              out->bad_alpn = true;
              break;
            }
            out->alpns.emplace_back(reinterpret_cast<const char*>(p.data()), p.size());
          }
        }
      } else if (et == kExtKeyShare) {
        BinReader kr{ed, 0};
        U8View ks = ed;
        if (!ks_list_fmt || kr.VecU16(&ks)) {
          for (BinReader sr{ks, 0}; !sr.empty();) {
            uint16_t grp = 0;
            U8View kb;
            if (!sr.U16(&grp) || !sr.VecU16(&kb)) {
              break;
            }
            if (grp == kGrpX25519 && kb.size() == 32 && !out->x25519) {
              out->x25519.emplace();
              std::memcpy(out->x25519->data(), kb.data(), 32);
            }
          }
        }
      } else if (et == kExtQuicTp) {
        out->dup_tp = out->dup_tp || out->saw_tp;
        if (!std::exchange(out->saw_tp, true)) {
          out->tp = QuicTransportParameters::Decode(ed);
        }
      }
    }
    return true;
  }
  U8Vec BuildHelloMsg(bool is_sh, U8View sid_echo = {}) const {
    TlsWriter exts, ks, body;
    if (!is_sh) {
      boost::system::error_code ec;
      if (!sni_host_.empty() && sni_host_.size() <= 255 &&
          (boost::asio::ip::make_address(sni_host_, ec), bool(ec))) {
        exts.Ext(kExtSni, TlsWriter{}
                              .U16(uint16_t(3 + sni_host_.size())).U8(0)
                              .Vec16({reinterpret_cast<const uint8_t*>(sni_host_.data()),
                                      sni_host_.size()}).buf);
      }
      exts.Ext(kExtVers, std::array<uint8_t, 3>{0x02, 0x03, 0x04})
          .Ext(kExtGroups, std::array<uint8_t, 4>{0x00, 0x02, 0x00, 0x1d})
          .Ext(kExtSigAlgs, std::array<uint8_t, 4>{0x00, 0x02, 0x04, 0x03})
          .Ext(kExtPskModes, std::array<uint8_t, 2>{0x01, 0x01});
      AppendAlpnExt(&exts, alpns_);
      ks.U16(36);
    } else {
      exts.Ext(kExtVers, std::array<uint8_t, 2>{0x03, 0x04});
    }
    exts.Ext(kExtKeyShare, ks.U16(kGrpX25519).Vec16(x_pub_).buf);
    if (!is_sh) {
      exts.Ext(kExtQuicTp, local_tp_.Encode());
    }
    body.U16(0x0303u).Bytes(local_random_);
    if (!is_sh) {
      body.Bytes(std::array<uint8_t, 7>{0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00});
    } else {
      body.U8(uint8_t(sid_echo.size())).Bytes(sid_echo).U16(kTlsAes128Gcm).U8(0x00);
    }
    return TlsWriter::WrapHs(is_sh ? kTlsSh : kTlsCh, body.Vec16(exts.buf).buf);
  }
  U8Vec BuildClientHello() const { return BuildHelloMsg(false); }
  void QueueCryptoData(QuicEncryptionLevel level, U8View bytes) {
    auto& sp = sp_[LvlIdx(level)];
    sp.crypto_tx.push_back(
        {Kind::kCrypto, false, level, sp.crypto_tx_off, 0, {bytes.begin(), bytes.end()}, {}});
    sp.crypto_tx_off += bytes.size();
  }
  bool HandleServerClientHello(U8View raw_msg, U8View body) {
    BinReader r{body, 0};
    U8View legacy_sid, cs_vec, comp_vec, exts_vec;
    if (!r.Skip(34) || !r.VecU8(&legacy_sid) || legacy_sid.size() > 32 || !r.VecU16(&cs_vec) ||
        (cs_vec.size() & 1u) != 0 || !r.VecU8(&comp_vec) || !r.VecU16(&exts_vec) || !server_cert_) {
      return false;
    }
    bool aes_ok = false;
    for (size_t i = 0; i < cs_vec.size(); i += 2) {
      aes_ok = aes_ok || (ReadBigEndian16(cs_vec.data() + i) == kTlsAes128Gcm);
    }
    ParsedTlsExts ex;
    if (!aes_ok || !ParseTlsExts(exts_vec, true, &ex) || ex.bad_alpn) {
      return false;
    }
    if (ex.dup_tp || !ex.saw_tp || !ex.tp || ex.tp->has_odcid || !ex.tp->has_iscid ||
        ex.tp->init_scid != peer_dcid_) {
      return ConnErr(!ex.saw_tp && !ex.dup_tp ? 0x016du : 0x08u, -106);
    }
    if (!MatchAlpn(ex.alpns, ex.saw_alpn)) {
      return ConnErr(0x0178u, -120);
    }
    std::array<uint8_t, 32> ecdhe{};
    if (!ex.x25519 || !DhX25519(x_priv_, *ex.x25519, &ecdhe)) {
      return false;
    }
    ApplyPeerTp(*ex.tp);
    const auto sh_bytes = BuildHelloMsg(true, legacy_sid);
    hs_tr_.assign(raw_msg.begin(), raw_msg.end());
    AppendTr(sh_bytes);
    if (!DeriveTls13HandshakeKeys(ecdhe, hs_tr_)) {
      return false;
    }
    TlsWriter ee_exts, hs_flight;
    if (ex.saw_alpn && !neg_alpn_.empty() && neg_alpn_.size() <= 255) {
      AppendAlpnExt(&ee_exts, {neg_alpn_});
    }
    ee_exts.Ext(kExtQuicTp, local_tp_.Encode());
    auto append_hs = [&](const U8Vec& m) {
      AppendTr(m);
      hs_flight.Bytes(m);
    };
    append_hs(TlsWriter::WrapHs(kTlsEe, TlsWriter{}.Vec16(ee_exts.buf).buf));
    append_hs(TlsWriter::WrapHs(kTlsCert,
        TlsWriter{}.U8(0).Vec24(TlsWriter{}.Vec24(server_cert_->der_bytes).U16(0).buf).buf));
    U8Vec cv_sig;
    if (!server_cert_->SignServerCertVerify(Sha256Bytes(hs_tr_), &cv_sig)) {
      return false;
    }
    append_hs(TlsWriter::WrapHs(kTlsCv, TlsWriter{}.U16(kSigEcdsaP256).Vec16(cv_sig).buf));
    append_hs(TlsWriter::WrapHs(kTlsFin, ComputeFinishedMac(sp_[1].tx_keys.secret, hs_tr_)));
    if (!DeriveApplicationSecrets(hs_tr_)) {
      return false;
    }
    server_hello_sent_ = true;
    QueueCryptoData(quic_detail::kLInit, sh_bytes);
    QueueCryptoData(quic_detail::kLHs, hs_flight.buf);
    return true;
  }
  bool HandleClientServerHello(U8View raw_msg, U8View body) {
    BinReader r{body, 0};
    U8View sid_v, exts_v;
    uint16_t cs = 0;
    uint8_t comp = 0;
    ParsedTlsExts ex;
    std::array<uint8_t, 32> ecdhe{};
    if (!r.Skip(34) || !r.VecU8(&sid_v) || sid_v.size() > 32 || !r.U16(&cs) || !r.U8(&comp) ||
        cs != kTlsAes128Gcm || comp != 0 || !r.VecU16(&exts_v) ||
        !ParseTlsExts(exts_v, false, &ex) || !ex.x25519 || !DhX25519(x_priv_, *ex.x25519, &ecdhe)) {
      return false;
    }
    AppendTr(raw_msg);
    return DeriveTls13HandshakeKeys(ecdhe, hs_tr_);
  }
  void HandleCryptoBytes(QuicEncryptionLevel level) {
    auto& sp = sp_[LvlIdx(level)];
    U8Vec chunk;
    bool fin = false;
    if (sp.crypto_rx_reasm.ExtractContiguous(&chunk, &fin) && !chunk.empty()) {
      sp.crypto_rx_buf.insert(sp.crypto_rx_buf.end(), chunk.begin(), chunk.end());
    }
    auto& buf = sp.crypto_rx_buf;
    while (buf.size() >= 4 && !closed_) {
      const uint8_t mtype = buf[0];
      const size_t blen = (size_t{buf[1]} << 16) | (size_t{buf[2]} << 8) | size_t{buf[3]};
      if (blen > 65536) {
        closed_ = true;
        events_->OnClosed(-105);
        return;
      }
      if (4 + blen > buf.size()) {
        break;
      }
      const U8Vec raw(buf.begin(), buf.begin() + ptrdiff_t(4 + blen));
      const U8View body(raw.data() + 4, blen);
      buf.erase(buf.begin(), buf.begin() + ptrdiff_t(4 + blen));
      if (level == quic_detail::kLInit) {
        const bool ok = (is_server_ && mtype == kTlsCh && !server_hello_sent_) ?
            HandleServerClientHello(raw, body) : (!is_server_ && mtype == kTlsSh &&
            !sp_[1].rx_keys.valid && HandleClientServerHello(raw, body));
        if (!ok) {
          if (!closed_) {
            ConnErr(mtype == kTlsCh || mtype == kTlsSh ? 0x0128u : 0x010au, -106);
          }
          return;
        }
      } else if (!is_server_ && level == quic_detail::kL1Rtt && hs_done_ && mtype == kTlsNst) {
        continue;
      } else if (is_server_ && level == quic_detail::kLHs && mtype == kTlsFin && !hs_done_) {
        const auto exp = ComputeFinishedMac(sp_[1].rx_keys.secret, hs_tr_);
        if (body.size() != 32 || CRYPTO_memcmp(exp.data(), body.data(), 32) != 0) {
          ConnErr(body.size() != 32 ? 0x0132u : 0x0133u, -103);
          return;
        }
        hs_done_ = addr_ok_ = true;
        PushCtrlWire(Kind::kCtrl, 0, {kFrmHandshakeDone});
        DropSpace(quic_detail::kLHs);
        events_->OnHsDone();
      } else if (!is_server_ && level == quic_detail::kLHs && !hs_done_) {
        if (!HandleClientHandshakeMsg(mtype, raw, body)) {
          return;
        }
      } else {
        ConnErr(0x010au, -106);
        return;
      }
    }
  }
  bool HandleClientHandshakeMsg(uint8_t mtype, U8View raw, U8View body) {
    BinReader r{body, 0};
    if (mtype == kTlsEe) {
      U8View exts_v;
      ParsedTlsExts ex;
      if (hs_got_ee_ || !r.VecU16(&exts_v) || !r.empty() || !ParseTlsExts(exts_v, false, &ex) ||
          ex.bad_alpn || (ex.saw_alpn && ex.alpns.size() != 1)) {
        return ConnErr(hs_got_ee_ ? 0x010au : 0x0132u, -106);
      }
      if (ex.dup_tp || !MatchAlpn(ex.alpns, ex.saw_alpn)) {
        return ConnErr(ex.dup_tp ? 0x08u : 0x0178u, ex.dup_tp ? -106 : -120);
      }
      if (!ex.saw_tp || !ex.tp || !ex.tp->has_odcid || ex.tp->orig_dcid != initial_dcid_ ||
          !ex.tp->has_iscid || ex.tp->init_scid != peer_dcid_) {
        return ConnErr(!ex.saw_tp ? 0x016du : 0x08u, -106);
      }
      ApplyPeerTp(*ex.tp);
      hs_got_ee_ = true;
    } else if (mtype == kTlsCert) {
      uint8_t ctx_len = 1;
      U8View clist;
      std::vector<U8Vec> chain;
      bool ok = hs_got_ee_ && !hs_got_cert_ && r.U8(&ctx_len) && ctx_len == 0 &&
                r.VecU24(&clist) && r.empty();
      for (BinReader cr{clist, 0}; ok && !cr.empty();) {
        U8View cder, cexts;
        if ((ok = chain.size() < 16 && cr.VecU24(&cder) && !cder.empty() && cr.VecU16(&cexts))) {
          chain.emplace_back(cder.begin(), cder.end());
        }
      }
      uint64_t alert = !hs_got_ee_ || hs_got_cert_ ? 0x010au : 0x012au;
      if (!ok || chain.empty() ||
          !VerifyServerCertificateChain(chain, vfy_cfg_, sni_host_, &alert)) {
        return ConnErr(alert, -107);
      }
      leaf_der_ = std::move(chain.front());
      hs_got_cert_ = true;
    } else if (mtype == kTlsCv) {
      uint16_t sch = 0;
      U8View sig;
      if (!hs_got_cert_ || hs_got_cv_ || !r.U16(&sch) || !r.VecU16(&sig) || !r.empty() ||
          !QuicServerCertContext::VerifyServerCertVerify(leaf_der_, sch, sig,
              Sha256Bytes(hs_tr_))) {
        return ConnErr(!hs_got_cert_ || hs_got_cv_ ? 0x010au : (sig.empty() ? 0x0132u :
            0x0133u), -107);
      }
      hs_got_cv_ = true;
    } else if (mtype == kTlsFin) {
      const auto exp = ComputeFinishedMac(sp_[1].rx_keys.secret, hs_tr_);
      if (!hs_got_ee_ || !hs_got_cert_ || !hs_got_cv_ || !got_tp_ || body.size() != 32 ||
          CRYPTO_memcmp(exp.data(), body.data(), 32) != 0) {
        return ConnErr(body.size() == 32 && hs_got_cv_ ? 0x0133u : 0x010au, -102);
      }
      AppendTr(raw);
      if (!DeriveApplicationSecrets(hs_tr_)) {
        return ConnErr(0x0150u, -102);
      }
      QueueCryptoData(quic_detail::kLHs, TlsWriter::WrapHs(kTlsFin,
          ComputeFinishedMac(sp_[1].tx_keys.secret, hs_tr_)));
      hs_done_ = true;
      events_->OnHsDone();
      return !closed_;
    } else {
      return ConnErr(0x010au, -106);
    }
    AppendTr(raw);
    return true;
  }
  bool ProcessFrames(QuicEncryptionLevel level, U8View payload, Timestamp now, bool* out_ae) {
    *out_ae = false;
    for (BinReader r{payload, 0}; !r.empty() && !closed_;) {
      if (payload[r.off] == kFrmPad) {
        ++r.off;
        continue;
      }
      const size_t tstart = r.off;
      uint64_t ftype = 0;
      if (!r.VarInt(&ftype)) {
        return false;
      }
      if (level != quic_detail::kL1Rtt && ftype != kFrmPing && ftype != kFrmAck &&
          ftype != kFrmAckEcn && ftype != kFrmCrypto && ftype != kFrmCloseQuic) {
        return ConnErr(0x0au, -105);
      }
      *out_ae = *out_ae || (ftype != kFrmAck && ftype != kFrmAckEcn && ftype != kFrmCloseQuic &&
                            ftype != kFrmCloseApp);
      if (ftype == kFrmPing) {
        continue;
      }
      if (ftype == kFrmAck || ftype == kFrmAckEcn) {
        r.off = tstart;
        uint64_t delay = 0;
        std::vector<QuicAckRangeSet::Range> ranges;
        if (!QuicAckRangeSet::DecodeAckFrame(payload, &r.off, &delay, &ranges, (level ==
            quic_detail::kL1Rtt && got_tp_) ? peer_tp_.ack_exp : 3) || !OnAckReceived(level,
            delay, ranges, now)) { return false; }
      } else if (ftype == kFrmCrypto) {
        uint64_t coff = 0, clen = 0, newly = 0, cerr = 0;
        U8View cslice;
        if (!r.VarInt(&coff) || !r.VarInt(&clen) || !r.Bytes(size_t(clen), &cslice)) {
          return false;
        }
        auto& crx = sp_[LvlIdx(level)].crypto_rx_reasm;
        if (coff + clen > 262144 ||
            !crx.ValidateAndAccountReceive(coff, cslice.size(), false, &newly, &cerr)) {
          return (coff + clen > 262144 || cerr != 0) ? ConnErr(0x0du, -105) : false;
        }
        crx.InsertChunk(coff, cslice, false);
        HandleCryptoBytes(level);
        if (!closed_ && level == quic_detail::kLInit && sp_[1].rx_keys.valid &&
            !sp_[1].crypto_rx_buf.empty()) { HandleCryptoBytes(quic_detail::kLHs); }
      } else if (ftype >= kFrmStreamBase && ftype <= (kFrmStreamBase | 0x07u)) {
        uint64_t sid = 0, soff = 0, slen = r.rem(), newly = 0, fc_err = 0;
        U8View sdata;
        if (!r.VarInt(&sid) || ((ftype & kFrmStreamOff) && !r.VarInt(&soff)) ||
            ((ftype & kFrmStreamLen) && !r.VarInt(&slen)) || !r.Bytes(size_t(slen), &sdata)) {
          return false;
        }
        if (!CanRxSid(sid)) {
          return ConnErr(0x05u, -105);
        }
        if (IsInRetired(sid)) {
          continue;
        }
        const bool fin = (ftype & kFrmStreamFin) != 0;
        auto& rx0 = in_st_[sid];
        rx0.ConfigureFlowControlWindow(InitRxWin(sid));
        if (!rx0.ValidateAndAccountReceive(soff, sdata.size(), fin, &newly, &fc_err)) {
          return fc_err != 0 ? ConnErr(fc_err, -105) : false;
        }
        if (!AcctConnRx(newly)) {
          return false;
        }
        if (!IsLocSid(sid) && !rx0.stop_req_ && !std::exchange(rx0.announced_, true)) {
          events_->OnOpen(sid, (sid & 2u) != 0);
          if (closed_) {
            return false;
          }
        }
        auto it = in_st_.find(sid);
        if (it == in_st_.end() || it->second.stop_req_) {
          if (it != in_st_.end() && (fin || it->second.final_offset_)) {
            RetireInbound(sid);
          }
          continue;
        }
        bool dfin = false;
        if (it->second.CanDeliverInOrderDirect(soff)) {
          if (it->second.AdvanceInOrderDirect(sdata.size(), fin, &dfin)) {
            events_->OnData(sid, sdata, dfin);
          }
        } else {
          it->second.InsertChunk(soff, sdata, fin);
          U8Vec ordered;
          if (it->second.ExtractContiguous(&ordered, &dfin)) {
            events_->OnData(sid, ordered, dfin);
          }
        }
        if (dfin && !closed_) {
          RetireInbound(sid);
        } else if (auto it2 = in_st_.find(sid);
                   !closed_ && it2 != in_st_.end() && it2->second.window_size_ > 0 &&
                   it2->second.max_rx_off_ - it2->second.next_deliv_off_ <=
                       it2->second.window_size_ / 2) {
          it2->second.max_rx_off_ = it2->second.next_deliv_off_ + it2->second.window_size_;
          PushCtrlWire(Kind::kCtrl, sid, {kFrmMaxStreamData, sid, it2->second.max_rx_off_});
        }
      } else if (ftype == kFrmResetStream) {
        uint64_t sid = 0, app_err = 0, final_sz = 0;
        if (!r.VarInt(&sid) || !r.VarInt(&app_err) || !r.VarInt(&final_sz)) {
          return false;
        }
        if (!CanRxSid(sid)) {
          return ConnErr(0x05u, -105);
        }
        if (!IsInRetired(sid)) {
          auto& rx = in_st_[sid];
          rx.ConfigureFlowControlWindow(InitRxWin(sid));
          if (final_sz > rx.max_rx_off_ || (rx.final_offset_ && *rx.final_offset_ != final_sz) ||
              final_sz < rx.hi_rx_off_) {
            return ConnErr(final_sz > rx.max_rx_off_ ? 0x03u : 0x06u, -105);
          }
          if (!AcctConnRx(final_sz - rx.hi_rx_off_)) {
            return false;
          }
          RetireInbound(sid);
          events_->OnReset(sid, app_err);
        }
      } else if (ftype == kFrmStopSending) {
        uint64_t sid = 0, app_err = 0;
        if (!r.VarInt(&sid) || !r.VarInt(&app_err)) {
          return false;
        }
        if (!CanTxSid(sid)) {
          return ConnErr(0x05u, -105);
        }
        QueueReset(sid, app_err);
        events_->OnStop(sid, app_err);
      } else if (ftype == kFrmDatagram || ftype == kFrmDatagramLen) {
        uint64_t dlen = r.rem();
        U8View dslice;
        if ((ftype == kFrmDatagramLen && !r.VarInt(&dlen)) || !r.Bytes(size_t(dlen), &dslice)) {
          return false;
        }
        events_->OnDgram(dslice);
      } else if (ftype == kFrmCloseQuic || ftype == kFrmCloseApp) {
        uint64_t err_code = 0, off_f = 0;
        std::string reason;
        if (!r.VarInt(&err_code) || (ftype == kFrmCloseQuic && !r.VarInt(&off_f)) ||
            !QuicVarInt::ReadString(payload, &r.off, &reason)) { return false; }
        closed_ = true;
        events_->OnClosed(int(err_code));
        return true;
      } else if (!HandleMiscFrame(ftype, &r)) {
        return false;
      }
    }
    return !closed_;
  }
  bool HandleMiscFrame(uint64_t ftype, BinReader* r) {
    uint64_t a = 0, b = 0;
    if (ftype == kFrmHandshakeDone) {
      return is_server_ ? ConnErr(0x0au, -105) : (DropSpace(quic_detail::kLHs), true);
    }
    if (ftype == kFrmNewToken) {
      return !is_server_ && r->VarInt(&a) && r->Skip(size_t(a));
    }
    if ((ftype >= kFrmMaxData && ftype <= kFrmStreamsBlockedUni && ftype != kFrmMaxStreamData &&
         ftype != kFrmStreamDataBlocked) || ftype == kFrmRetireCid) {
      if (!r->VarInt(&a)) {
        return false;
      }
      uint64_t* dst = ftype == kFrmMaxData ? &peer_max_data_ : ftype == kFrmMaxStreamsBidi ?
          &peer_max_bidi_ : ftype == kFrmMaxStreamsUni ? &peer_max_uni_ : nullptr;
      if (dst) {
        *dst = std::max(*dst, a);
      }
      return true;
    }
    if (ftype == kFrmMaxStreamData || ftype == kFrmStreamDataBlocked) {
      if (!r->VarInt(&a) || !r->VarInt(&b)) {
        return false;
      }
      if (ftype == kFrmMaxStreamData && out_st_.count(a)) {
        GetOut(a).max_tx_off = std::max(out_st_[a].max_tx_off, b);
      }
      return true;
    }
    if (ftype == kFrmNewCid) {
      uint8_t clen = 0;
      return r->VarInt(&a) && r->VarInt(&b) && b <= a && r->U8(&clen) && clen >= 1 &&
             clen <= kQuicMaxCidLength && r->Skip(clen + 16u);
    }
    U8View tv;
    if ((ftype != kFrmPathChallenge && ftype != kFrmPathResponse) || !r->Bytes(8, &tv)) {
      return false;
    }
    if (ftype == kFrmPathChallenge) {
      U8Vec w;
      QuicVarInt::Append(kFrmPathResponse, &w);
      w.insert(w.end(), tv.begin(), tv.end());
      ctrl_q_.push_back({Kind::kCtrl, false, quic_detail::kL1Rtt, 0, 0, std::move(w), {}});
    }
    return true;
  }
  bool OnAckReceived(QuicEncryptionLevel level, uint64_t ack_delay_us,
                     const std::vector<QuicAckRangeSet::Range>& ranges, Timestamp now) {
    if (ranges.empty()) {
      return true;
    }
    auto& sp = sp_[LvlIdx(level)];
    const uint64_t largest = ranges.front().largest;
    if (largest >= sp.next_tx_pn) {
      return ConnErr(0x0au, -105);
    }
    sp.largest_acked = std::max<int64_t>(sp.largest_acked, int64_t(largest));
    if (auto lit = sp.sent.find(largest); lit != sp.sent.end() && lit->second.ack_eliciting) {
      latest_rtt_ = std::max(TimeDelta::Micros(500), now - lit->second.sent_time);
      min_rtt_ = (!min_rtt_.IsFinite() || latest_rtt_ < min_rtt_) ? latest_rtt_ : min_rtt_;
      const uint64_t cap =
          std::min<uint64_t>(ack_delay_us, got_tp_ ? peer_tp_.max_ack_ms * 1000ULL : 25'000ULL);
      const TimeDelta ad = level == quic_detail::kL1Rtt ? TimeDelta::Micros(int64_t(cap))
                                                        : TimeDelta::Zero();
      const TimeDelta adj = latest_rtt_ >= min_rtt_ + ad ? latest_rtt_ - ad : latest_rtt_;
      if (!std::exchange(has_rtt_sample_, true)) {
        first_rtt_ts_ = now;
        smoothed_rtt_ = adj;
        rttvar_ = adj * 0.5;
      } else {
        rttvar_ = TimeDelta::Micros((3 * rttvar_.us() + std::abs((smoothed_rtt_ - adj).us())) / 4);
        smoothed_rtt_ = TimeDelta::Micros((7 * smoothed_rtt_.us() + adj.us()) / 8);
      }
    }
    const size_t prior_if = inflight_b_;
    size_t acked_b = 0;
    uint32_t acked_p = 0;
    std::vector<QuicAckedPacket> acked_vec;
    for (auto rit = ranges.rbegin(); rit != ranges.rend(); ++rit) {
      for (auto it = sp.sent.lower_bound(rit->smallest);
           it != sp.sent.end() && it->first <= rit->largest; it = sp.sent.erase(it)) {
        const auto& s = it->second;
        if (s.in_flight) {
          inflight_b_ -= std::min(inflight_b_, s.sent_bytes);
          acked_b += s.sent_bytes;
          ++acked_p;
          deliv_b_ += s.sent_bytes;
          deliv_us_ = now.us();
          first_tx_us_ = s.sent_time.us();
          acked_vec.push_back({s.cc_seq, s.sent_bytes, s.sent_time.us(), s.prior_in_flight_bytes,
                               s.delivered_bytes_at_send, s.delivered_time_us_at_send,
                               s.first_sent_time_us_at_send, s.is_app_limited});
        }
        for (const auto& frm : s.frames) {
          const uint64_t sid = frm.kind == Kind::kStream ? frm.stream_chunk.stream_id : frm.sid;
          if ((frm.kind == Kind::kStream || frm.kind == Kind::kResetStream) && out_st_.count(sid)) {
            auto& ost = out_st_[sid];
            ost.if_cnt -= (frm.kind == Kind::kStream && ost.if_cnt > 0) ? 1 : 0;
            ost.reset_in_flight = frm.kind != Kind::kResetStream && ost.reset_in_flight;
            PruneOut(sid);
          }
        }
      }
    }
    if (acked_b > 0) {
      pto_count_ = 0;
      UpdDelivLoss(acked_b, acked_p, 0, now);
    }
    NotifyCcEvents(prior_if, acked_vec, DetectLost(level, now), now);
    return true;
  }
  void NotifyCcEvents(size_t prior_if, const std::vector<QuicAckedPacket>& acked,
                      const std::vector<QuicLostPacket>& lost, Timestamp now) {
    if ((acked.empty() && lost.empty()) || !cc_) {
      return;
    }
    cc_->OnCongestionEvent(now.us(), prior_if, inflight_b_, {latest_rtt_.us(), smoothed_rtt_.us(),
                            min_rtt_.IsFinite() ? min_rtt_.us() : smoothed_rtt_.us(), rttvar_.us()},
                           acked, lost);
    if (!has_rtt_sample_ || !first_rtt_ts_.IsFinite() || lost.size() < 2) {
      return;
    }
    int64_t min_s = INT64_MAX, max_s = INT64_MIN;
    size_t elig = 0;
    for (const auto& lp : lost) {
      if (lp.sent_time_us >= first_rtt_ts_.us()) {
        min_s = std::min(min_s, lp.sent_time_us);
        max_s = std::max(max_s, lp.sent_time_us);
        ++elig;
      }
    }
    const TimeDelta mad = TimeDelta::Millis(int64_t(got_tp_ ? peer_tp_.max_ack_ms : 25));
    if (elig >= 2 && max_s - min_s >= ((smoothed_rtt_ + std::max(rttvar_ * 4,
        TimeDelta::Millis(1)) + mad) * 3).us()) { cc_->OnPersistentCongestion(now.us()); }
  }
  void UpdDelivLoss(size_t acked_b, uint32_t acked_p, uint32_t lost_p, Timestamp now) {
    rw_start_ = rw_start_.IsFinite() ? rw_start_ : now;
    rw_acked_b_ += acked_b;
    if (const TimeDelta el = now - rw_start_;
        el >= std::max(smoothed_rtt_, TimeDelta::Millis(20)) && rw_acked_b_ > 0) {
      const int64_t sbps = (int64_t(rw_acked_b_) * 8'000'000) / std::max<int64_t>(1, el.us());
      deliv_bps_ = deliv_bps_ ? (deliv_bps_ * 3 + sbps * 5) / 8 : sbps;
      rw_acked_b_ = 0;
      rw_start_ = now;
    }
    w_acked_p_ += acked_p;
    w_lost_p_ += lost_p;
    const uint32_t tot = w_acked_p_ + w_lost_p_;
    loss_rat_ = (lost_p > 0 && tot >= 8) ? std::max(loss_rat_, double(w_lost_p_) / tot) : loss_rat_;
    if (tot >= 48) {
      loss_rat_ = 0.5 * (loss_rat_ + double(w_lost_p_) / tot);
      w_acked_p_ = w_lost_p_ = 0;
    }
  }
  std::vector<QuicLostPacket> DetectLost(QuicEncryptionLevel level, Timestamp now) {
    std::vector<QuicLostPacket> lost_vec;
    auto& sp = sp_[LvlIdx(level)];
    if (sp.largest_acked < 0) {
      return lost_vec;
    }
    const auto largest = uint64_t(sp.largest_acked);
    const TimeDelta ldelay = std::max(TimeDelta::Millis(2),
        TimeDelta::Micros((std::max(latest_rtt_, smoothed_rtt_).us() * 9) / 8)) + rttvar_;
    const uint64_t ro_th =
        std::clamp<uint64_t>(3 + uint64_t(std::max<int64_t>(0, rttvar_.ms()) / 5), 3, 20);
    uint32_t newly_lost = 0;
    for (auto it = sp.sent.begin(); it != sp.sent.end() && it->first <= largest;) {
      if (largest >= it->first + ro_th || (now - it->second.sent_time) >= ldelay) {
        if (it->second.in_flight) {
          inflight_b_ -= std::min(inflight_b_, it->second.sent_bytes);
          ++pkts_lost_;
          ++newly_lost;
          lost_vec.push_back({it->second.cc_seq, it->second.sent_bytes, it->second.sent_time.us()});
        }
        RequeueFrames(std::move(it->second.frames), true);
        it = sp.sent.erase(it);
      } else {
        ++it;
      }
    }
    if (newly_lost > 0) {
      UpdDelivLoss(0, 0, newly_lost, now);
    }
    return lost_vec;
  }
  TimeDelta PtoDur() const {
    const int64_t mad_ms = hs_done_ ? int64_t(got_tp_ ? peer_tp_.max_ack_ms : 25) : 0;
    const TimeDelta base =
        smoothed_rtt_ + std::max(rttvar_ * 4, TimeDelta::Millis(1)) + TimeDelta::Millis(mad_ms);
    return std::min(std::max(TimeDelta::Millis(2000), base),
                    base * (int64_t{1} << std::min<uint32_t>(pto_count_, 6)));
  }
  void RequeueOne(SentRtx& item, bool mark_rtx) {
    item.is_retransmit = item.is_retransmit || mark_rtx;
    if (item.kind == Kind::kCrypto) {
      sp_[LvlIdx(item.crypto_level)].crypto_tx.push_front(std::move(item));
    } else if (item.kind != Kind::kStream) {
      ctrl_q_.push_front(std::move(item));
    } else if (auto it = out_st_.find(item.stream_chunk.stream_id); it != out_st_.end()) {
      it->second.if_cnt -= it->second.if_cnt > 0 ? 1 : 0;
      if (!it->second.reset) {
        unsent_b_ += item.stream_chunk.data.size();
        it->second.rtx_q.push_front(std::move(item.stream_chunk));
      } else if (mark_rtx) {
        PruneOut(it->first);
      }
    }
  }
  void RequeueFrames(std::vector<SentRtx>&& frames, bool mark_rtx) {
    if (mark_rtx) {
      for (auto& f : frames) {
        RequeueOne(f, true);
      }
    } else {
      for (auto it = frames.rbegin(); it != frames.rend(); ++it) {
        RequeueOne(*it, false);
      }
    }
  }
  size_t BuildHeaderPrefix(QuicEncryptionLevel level, uint8_t out[64]) const {
    size_t n = 0;
    if (level == quic_detail::kL1Rtt) {
      out[n++] = 0x43u;
      std::memcpy(out + n, peer_dcid_.data(), peer_dcid_.size());
      return n + peer_dcid_.size();
    }
    out[n++] = uint8_t(0xC3u | ((level == quic_detail::kLInit ? 0x00u : 0x02u) << 4));
    WriteBigEndian32(out + n, kQuicVersion1);
    n += 4;
    for (const QuicCid* cid : {&peer_dcid_, &local_scid_}) {
      out[n++] = uint8_t(cid->size());
      std::memcpy(out + n, cid->data(), cid->size());
      n += cid->size();
    }
    if (level == quic_detail::kLInit) {
      out[n++] = 0x00u;
    }
    return n;
  }
  size_t AntiAmpBudget() const {
    return (!is_server_ || addr_ok_) ? SIZE_MAX : (pre_hs_rx_bytes_ * 3 > pre_hs_tx_bytes_ ?
        pre_hs_rx_bytes_ * 3 - pre_hs_tx_bytes_ : 0);
  }
  bool EmitPkt(QuicEncryptionLevel level, U8View payload, bool ae, std::vector<SentRtx>&& tracked,
               Timestamp now, size_t custom_min_dg = 0) {
    auto& sp = sp_[LvlIdx(level)];
    uint8_t hdr[64];
    const size_t min_dg = (!is_server_ && level == quic_detail::kLInit)
                              ? std::max(custom_min_dg, kQuicMinClientInitialSize) : custom_min_dg;
    const uint64_t pn = sp.next_tx_pn;
    if (!sp.tx_keys.valid || payload.empty() ||
        !QuicCryptoUtils::ProtectPacketInto(sp.tx_keys, pn, {hdr, BuildHeaderPrefix(level, hdr)},
                                            level != quic_detail::kL1Rtt, payload, min_dg,
                                            &tx_pkt_) ||
        tx_pkt_.empty() || (is_server_ && !addr_ok_ && tx_pkt_.size() > AntiAmpBudget())) {
      RequeueFrames(std::move(tracked), false);
      return false;
    }
    ++sp.next_tx_pn;
    const size_t prior_if = inflight_b_, wire_sz = tx_pkt_.size();
    const size_t cur_cwnd = cc_ ? cc_->GetCongestionWindowBytes() : 10 * kQuicMaxDatagramSize;
    if (prior_if == 0 && ae) {
      first_tx_us_ = deliv_us_ = now.us();
    }
    const uint64_t cc_seq = next_cc_seq_++;
    const bool has_rtx = std::any_of(tracked.begin(), tracked.end(),
                                     [](const auto& f) { return f.is_retransmit; });
    const bool app_lim =
        (prior_if + 3 * kQuicMaxDatagramSize < cur_cwnd) && (prior_if * 2 < cur_cwnd);
    if (ae) {
      inflight_b_ += wire_sz;
      last_ae_tx_ = now;
    }
    if (cc_) {
      cc_->OnPacketSent(now.us(), cc_seq, wire_sz, ae, prior_if);
    }
    ++pkts_sent_;
    pkts_rtx_ += has_rtx ? 1 : 0;
    if (ae) {
      sp.sent.emplace(pn, SentPacketInfo{pn, cc_seq, deliv_b_, now, wire_sz, prior_if,
                                         deliv_us_ > 0 ? deliv_us_ : now.us(),
                                         first_tx_us_ > 0 ? first_tx_us_ : now.us(), app_lim, true,
                                         true, std::move(tracked)});
    }
    pre_hs_tx_bytes_ += (is_server_ && !addr_ok_) ? wire_sz : 0;
    events_->SendUdp(tx_pkt_);
    return true;
  }
  OutSt* PickStream() {
    OutSt* best = nullptr;
    const uint64_t conn_avail =
        peer_max_data_ > conn_tx_data_sent_ ? peer_max_data_ - conn_tx_data_sent_ : 0;
    for (auto& [sid, st] : out_st_) {
      if (st.reset) {
        continue;
      }
      GetOut(sid);
      const bool ok = !IsLocSid(sid) || ((sid >> 2) < ((sid & 2u) ? peer_max_uni_ :
          peer_max_bidi_));
      const bool rtx = !st.rtx_q.empty();
      const bool nw = ok && st.UnsentBytes() > 0 && conn_avail > 0 && st.max_tx_off > st.tx_off;
      const bool fn = ok && st.UnsentBytes() == 0 && st.fin_queued && !st.fin_sent;
      if ((rtx || nw || fn) && (!best || (rtx != !best->rtx_q.empty() ? rtx : st.priority !=
          best->priority ? st.priority < best->priority : st.send_order != best->send_order ?
          st.send_order > best->send_order : sid < best->stream_id))) { best = &st; }
    }
    return best;
  }
  void RefillPace(Timestamp now) {
    const int64_t pace_bps = cc_ ? cc_->GetPacingRateBps(smoothed_rtt_.us()) : 1'500'000;
    const int64_t rate_Bps = std::max<int64_t>(6'000, pace_bps / 8);
    const int64_t cwnd = int64_t(cc_ ? cc_->GetCongestionWindowBytes() : 10 * kQuicMaxDatagramSize);
    const int64_t max_burst = pace_bps >= 20'000'000 ? std::min<int64_t>(cwnd,
        std::max<int64_t>(10 * kQuicMaxDatagramSize, rate_Bps / 250)) :
        std::clamp<int64_t>(rate_Bps / 100, int64_t((pace_bps < 250'000 ? 1 : 2) *
        kQuicMaxDatagramSize), int64_t(10 * kQuicMaxDatagramSize));
    if (!pace_ts_.IsFinite()) {
      pace_ts_ = now;
      pace_tok_ = max_burst;
      return;
    }
    const int64_t delta_us = std::clamp<int64_t>((now - pace_ts_).us(), 0, 500'000);
    pace_ts_ = now;
    if (delta_us > 0) {
      const __int128 tot = __int128(rate_Bps) * __int128(delta_us) + pace_rem_;
      pace_tok_ = std::min(max_burst, pace_tok_ + int64_t(tot / 1'000'000));
      pace_rem_ = int64_t(tot % 1'000'000);
    }
  }
  bool PutStreams(size_t max_pt, std::vector<SentRtx>* tracked) {
    bool any = false;
    while (tx_pay_.size() + 32 < max_pt) {
      OutSt* st = PickStream();
      if (!st) {
        break;
      }
      const size_t max_sl = max_pt - tx_pay_.size() - 24;
      StreamChunk chunk{st->stream_id, 0, {}, false};
      const bool is_rtx = !st->rtx_q.empty();
      if (is_rtx) {
        chunk = std::move(st->rtx_q.front());
        st->rtx_q.pop_front();
        unsent_b_ -= std::min(unsent_b_, chunk.data.size());
        if (chunk.data.size() > max_sl) {
          StreamChunk rem{chunk.stream_id, chunk.offset + max_sl,
                          {chunk.data.begin() + ptrdiff_t(max_sl), chunk.data.end()}, chunk.fin};
          unsent_b_ += rem.data.size();
          chunk.data.resize(max_sl);
          chunk.fin = false;
          st->rtx_q.push_front(std::move(rem));
        }
      } else {
        const uint64_t fc_avail = std::min(
            peer_max_data_ > conn_tx_data_sent_ ? peer_max_data_ - conn_tx_data_sent_ : 0,
            st->max_tx_off > st->tx_off ? st->max_tx_off - st->tx_off : 0);
        const size_t take =
            std::min({st->UnsentBytes(), max_sl, size_t(std::min<uint64_t>(fc_avail, max_sl))});
        chunk.offset = st->tx_off;
        chunk.data.assign(st->tx_buf.data() + st->unsent_off,
                          st->tx_buf.data() + st->unsent_off + take);
        st->unsent_off += take;
        if (st->unsent_off == st->tx_buf.size()) {
          st->tx_buf.clear();
          st->unsent_off = 0;
        } else if (st->unsent_off >= 8192 && st->unsent_off * 2 >= st->tx_buf.size()) {
          st->tx_buf.erase(st->tx_buf.begin(), st->tx_buf.begin() + ptrdiff_t(st->unsent_off));
          st->unsent_off = 0;
        }
        unsent_b_ -= std::min(unsent_b_, take);
        st->tx_off += take;
        conn_tx_data_sent_ += take;
        chunk.fin = st->UnsentBytes() == 0 && st->fin_queued && !st->fin_sent;
        st->fin_sent = st->fin_sent || chunk.fin;
      }
      QuicVarInt::AppendAll(
          {kFrmStreamBase | kFrmStreamLen | (chunk.offset > 0 ? kFrmStreamOff : 0) |
                                 (chunk.fin ? kFrmStreamFin : 0), chunk.stream_id}, &tx_pay_);
      QuicVarInt::AppendIf(chunk.offset > 0, chunk.offset, &tx_pay_);
      QuicVarInt::Append(chunk.data.size(), &tx_pay_);
      tx_pay_.insert(tx_pay_.end(), chunk.data.begin(), chunk.data.end());
      ++st->if_cnt;
      tracked->push_back(
          {Kind::kStream, is_rtx, quic_detail::kL1Rtt, 0, chunk.stream_id, {}, std::move(chunk)});
      any = true;
    }
    return any;
  }
  static bool IsFcCtrl(const SentRtx& cf) {
    return !cf.data.empty() && cf.data[0] >= 0x10 && cf.data[0] <= 0x13;
  }
  bool FlushSpace(QuicEncryptionLevel level, Timestamp now, bool pto_probe) {
    auto& sp = sp_[LvlIdx(level)];
    const bool is_1rtt = (level == quic_detail::kL1Rtt);
    if (!sp.tx_keys.valid || (is_1rtt && !hs_done_)) {
      return false;
    }
    if (is_1rtt) {
      if (got_tp_ && peer_tp_.max_dg_sz == 0) {
        dgram_q_.clear();
      }
      RefillPace(now);
    }
    uint8_t hdr_pfx[64];
    const size_t base_oh = is_1rtt ? (1 + peer_dcid_.size() + 4 + kQuicAeadTagLength)
                                   : (BuildHeaderPrefix(level, hdr_pfx) + 6 + kQuicAeadTagLength);
    const int64_t pace_bps = cc_ ? cc_->GetPacingRateBps(smoothed_rtt_.us()) : 1'500'000;
    const size_t max_emit = (is_1rtt && pace_bps >= 20'000'000) ? 256 : 64;
    bool emitted_ae = false, emitted_any = false, force_ping = pto_probe;
    for (size_t emitted = 0; emitted < max_emit; ++emitted) {
      size_t max_pt = kQuicMaxDatagramSize - base_oh, amp = SIZE_MAX;
      bool can_if = true, consumed_ack = false;
      if (!is_1rtt) {
        if ((!sp.acks.ack_needed_ && sp.crypto_tx.empty() && !force_ping) ||
            (amp = AntiAmpBudget()) < base_oh + 16) { break; }
        max_pt = amp == SIZE_MAX ? 980 : std::min<size_t>(980, amp - base_oh);
      } else {
        const size_t cur_cwnd = cc_ ? cc_->GetCongestionWindowBytes() : 10 * kQuicMaxDatagramSize;
        const bool cwnd_ok =
            pto_probe || inflight_b_ + kQuicMaxDatagramSize <= cur_cwnd || !inflight_b_;
        const bool pace_ok =
            pto_probe || pace_tok_ >= int64_t(kQuicMaxDatagramSize) || !inflight_b_;
        can_if = cwnd_ok && pace_ok;
        bool has_fc = false, has_if_ctrl = false;
        for (const auto& cf : ctrl_q_) {
          (IsFcCtrl(cf) ? has_fc : has_if_ctrl) = true;
        }
        const bool has_pend = has_if_ctrl || !dgram_q_.empty();
        const bool has_st = (can_if || (cwnd_ok && !pace_ok)) && PickStream() != nullptr;
        if (cwnd_ok && !pace_ok && (has_st || has_pend)) {
          const int64_t r_Bps = std::max<int64_t>(6'000, pace_bps / 8);
          const int64_t def = std::max<int64_t>(1, int64_t(kQuicMaxDatagramSize) - pace_tok_);
          pace_wake_us_ = std::clamp<int64_t>((def * 1'000'000 + r_Bps - 1) / r_Bps, 200, 4500);
        }
        if (!sp.acks.ack_needed_ && !has_fc && !(can_if && (has_pend || has_st)) && !pto_probe) {
          break;
        }
      }
      tx_pay_.clear();
      std::vector<SentRtx> tracked;
      bool ae = false;
      if (sp.acks.ack_needed_) {
        const int64_t el = sp.last_rx_time.IsFinite() ? (now - sp.last_rx_time).us() : 0;
        sp.acks.EncodeAckFrame(uint64_t(std::max<int64_t>(0, el)), &tx_pay_);
        if (!is_1rtt && tx_pay_.size() > max_pt) {
          break;
        }
        sp.acks.ack_needed_ = false;
        consumed_ack = true;
      }
      if (!is_1rtt) {
        while (!sp.crypto_tx.empty() && tx_pay_.size() + 12 < max_pt && tx_pay_.size() < 950) {
          const size_t max_c = max_pt - tx_pay_.size() - 10;
          auto item = std::move(sp.crypto_tx.front());
          sp.crypto_tx.pop_front();
          if (item.data.size() > max_c) {
            sp.crypto_tx.push_front({Kind::kCrypto, item.is_retransmit, level, item.offset + max_c,
                                     0, {item.data.begin() + ptrdiff_t(max_c), item.data.end()},
                                     {}});
            item.data.resize(max_c);
          }
          QuicVarInt::AppendAll({kFrmCrypto, item.offset, item.data.size()}, &tx_pay_);
          tx_pay_.insert(tx_pay_.end(), item.data.begin(), item.data.end());
          ae = true;
          tracked.push_back(std::move(item));
        }
      } else {
        for (auto it = ctrl_q_.begin(); it != ctrl_q_.end();) {
          if ((!can_if && !IsFcCtrl(*it)) || tx_pay_.size() + it->data.size() > max_pt) {
            ++it;
            continue;
          }
          tx_pay_.insert(tx_pay_.end(), it->data.begin(), it->data.end());
          tracked.push_back(std::move(*it));
          ae = true;
          it = ctrl_q_.erase(it);
        }
        while (can_if && !dgram_q_.empty()) {
          const auto& dg = dgram_q_.front();
          if (tx_pay_.size() + 4 + dg.size() > max_pt) {
            if (tx_pay_.empty()) {
              dgram_q_.pop_front();
              continue;
            }
            break;
          }
          QuicVarInt::AppendAll({kFrmDatagramLen, dg.size()}, &tx_pay_);
          tx_pay_.insert(tx_pay_.end(), dg.begin(), dg.end());
          dgram_q_.pop_front();
          ae = true;
        }
        ae = (can_if && PutStreams(max_pt, &tracked)) || ae;
      }
      if (std::exchange(force_ping, false) && (!is_1rtt ? !ae : tx_pay_.empty())) {
        QuicVarInt::Append(kFrmPing, &tx_pay_);
        ae = true;
        ++pkts_rtx_;
      }
      if (tx_pay_.empty()) {
        break;
      }
      size_t min_dg = 0, hs_wire = 0;
      if (!is_1rtt && is_server_ && level == quic_detail::kLInit && ae) {
        for (const auto& q : sp_[1].crypto_tx) {
          hs_wire += sp_[1].tx_keys.valid ? q.data.size() + 64 : 0;
        }
        min_dg = amp >= kQuicMinClientInitialSize + hs_wire ? kQuicMinClientInitialSize
                 : amp > hs_wire + base_oh + tx_pay_.size()
                     ? std::min(kQuicMinClientInitialSize, amp - hs_wire) : 0;
      }
      const int64_t approx_wire = int64_t(tx_pay_.size() + 28);
      if (!EmitPkt(level, tx_pay_, ae, std::move(tracked), now, min_dg)) {
        sp.acks.ack_needed_ = sp.acks.ack_needed_ || (!is_1rtt && consumed_ack);
        break;
      }
      emitted_any = true;
      emitted_ae = emitted_ae || ae;
      if (is_1rtt && ae && !pto_probe) {
        pace_tok_ = std::max<int64_t>(-int64_t(kQuicMaxDatagramSize), pace_tok_ - approx_wire);
      }
      if (is_1rtt && pto_probe) {
        break;
      }
    }
    if (emitted_any && !is_server_ && level == quic_detail::kLHs && sp_[0].rx_keys.valid) {
      DropSpace(quic_detail::kLInit);
    }
    return emitted_ae;
  }
  void FlushPackets(Timestamp now, bool pto_probe) {
    bool pre = FlushSpace(quic_detail::kLInit, now, false);
    pre = FlushSpace(quic_detail::kLHs, now, false) || pre;
    if (pto_probe && !hs_done_ && !pre) {
      FlushSpace(sp_[1].tx_keys.valid ? quic_detail::kLHs : quic_detail::kLInit, now, true);
    }
    pace_wake_us_ = 0;
    FlushSpace(quic_detail::kL1Rtt, now, pto_probe);
  }
  Clock* const clock_;
  const bool is_server_;
  const QuicCid local_scid_;
  QuicCid peer_dcid_;
  const QuicCid initial_dcid_;
  bool got_scid_ = false, got_tp_ = false, defer_flush_ = false;
  const std::vector<std::string> alpns_;
  std::string neg_alpn_;
  QuicSessionEvents* const events_;
  std::shared_ptr<QuicServerCertContext> server_cert_;
  std::string sni_host_;
  QuicTlsVerifyConfig vfy_cfg_;
  QuicTransportParameters local_tp_, peer_tp_;
  uint64_t local_max_data_ = 64 * 1024 * 1024, peer_max_data_ = 64 * 1024 * 1024;
  uint64_t conn_rx_total_ = 0, conn_tx_data_sent_ = 0;
  uint64_t loc_max_bidi_ = 4096, loc_max_uni_ = 65536, peer_max_bidi_ = 256, peer_max_uni_ = 16384;
  uint64_t retired_peer_bidi_ = 0, retired_peer_uni_ = 0;
  std::array<uint8_t, 32> hs_root_sec_{}, x_priv_{}, x_pub_{}, local_random_{};
  U8Vec leaf_der_, hs_tr_, tx_pkt_, tx_pay_;
  bool server_hello_sent_ = false, hs_got_ee_ = false, hs_got_cert_ = false, hs_got_cv_ = false;
  bool hs_done_ = false, addr_ok_ = false, auth_rx_ = false, closed_ = false,
      has_rtt_sample_ = false;
  size_t pre_hs_rx_bytes_ = 0, pre_hs_tx_bytes_ = 0, unsent_b_ = 0;
  SpaceState sp_[3]{};
  std::map<uint64_t, OutSt> out_st_;
  std::map<uint64_t, QuicStreamReceiveBuffer> in_st_;
  RetiredSeqSet in_retired_[4]{}, out_retired_[4]{};
  std::deque<SentRtx> ctrl_q_;
  std::deque<U8Vec> dgram_q_;
  Timestamp first_rtt_ts_ = Timestamp::MinusInfinity(), rw_start_ = Timestamp::MinusInfinity();
  Timestamp last_ae_tx_ = Timestamp::MinusInfinity(), last_rx_time_ = Timestamp::MinusInfinity();
  TimeDelta latest_rtt_ = TimeDelta::Millis(30), smoothed_rtt_ = TimeDelta::Millis(30);
  TimeDelta rttvar_ = TimeDelta::Millis(15),
      min_rtt_ = Timestamp::MinusInfinity() - Timestamp::Zero();
  uint32_t pto_count_ = 0, w_acked_p_ = 0, w_lost_p_ = 0;
  std::unique_ptr<IQuicCongestionController> cc_;
  size_t inflight_b_ = 0, rw_acked_b_ = 0;
  uint64_t deliv_b_ = 0, next_cc_seq_ = 1, pkts_sent_ = 0, pkts_lost_ = 0, pkts_rtx_ = 0;
  int64_t deliv_us_ = 0, first_tx_us_ = 0, deliv_bps_ = 0;
  double loss_rat_ = 0.0;
  Timestamp pace_ts_ = Timestamp::MinusInfinity();
  int64_t pace_tok_ = int64_t(10 * kQuicMaxDatagramSize), pace_rem_ = 0, pace_wake_us_ = 0;
};
using UdpEp = boost::asio::ip::udp::endpoint;
using SysEc = boost::system::error_code;
struct QuicAtomicStats {
  std::atomic<size_t> unsent{0};
  mutable std::mutex mu;
  QuicCongestionSnapshot snap{Timestamp::MinusInfinity(), TimeDelta::Millis(30),
                              TimeDelta::Millis(30), DataSize::Bytes(10 * kQuicMaxDatagramSize)};
  std::string alpn;
  void SyncFrom(const SessionCore& core, Timestamp now) {
    auto s = core.BuildSnapshot(now);
    unsent.store(core.total_unsent_stream_bytes(), kMoRel);
    std::lock_guard<std::mutex> lk(mu);
    snap = std::move(s);
  }
  void SetMeta(std::string_view new_cc, std::string_view new_alpn) {
    std::lock_guard<std::mutex> lk(mu);
    if (!new_cc.empty()) {
      snap.active_cc_name.assign(new_cc.data(), new_cc.size());
    }
    alpn.assign(new_alpn.data(), new_alpn.size());
  }
  QuicCongestionSnapshot Load() const {
    std::lock_guard<std::mutex> lk(mu);
    auto s = snap;
    s.unsent_stream_bytes = DataSize::Bytes(int64_t(unsent.load(kMoAcq)));
    return s;
  }
  std::string LoadAlpn() const {
    std::lock_guard<std::mutex> lk(mu);
    return alpn;
  }
};
#ifdef __linux__
inline UdpEp SockaddrToEp(const sockaddr_storage& ss) {
  if (ss.ss_family == AF_INET) {
    const auto* s4 = reinterpret_cast<const sockaddr_in*>(&ss);
    boost::asio::ip::address_v4::bytes_type b;
    std::memcpy(b.data(), &s4->sin_addr, 4);
    return {boost::asio::ip::address_v4(b), ntohs(s4->sin_port)};
  }
  if (ss.ss_family == AF_INET6) {
    const auto* s6 = reinterpret_cast<const sockaddr_in6*>(&ss);
    boost::asio::ip::address_v6::bytes_type b;
    std::memcpy(b.data(), &s6->sin6_addr, 16);
    return {boost::asio::ip::address_v6(b, s6->sin6_scope_id), ntohs(s6->sin6_port)};
  }
  return {};
}
#endif
struct QuicUdpPump {
  static constexpr size_t kTxBatch = 64, kTxSlot = 1536, kRxBatch = 64, kRxSlot = 4096;
  boost::asio::ip::udp::socket socket;
  boost::asio::steady_timer pace_timer;
  U8Vec rx_storage;
  size_t tx_count = 0;
#ifdef __linux__
  std::array<std::array<uint8_t, kTxSlot>, kTxBatch> tx_bufs{};
  std::array<size_t, kTxBatch> tx_lens{};
  std::array<UdpEp, kTxBatch> tx_eps{};
#endif
  bool batch_tx = false, in_rx_batch = false, pace_armed = false;
  int64_t armed_pace_us = INT64_MAX;
  std::atomic<double> rx_drop{0.0}, tx_drop{0.0};
  explicit QuicUdpPump(boost::asio::io_context& io)
      : socket(io), pace_timer(io), rx_storage(kRxBatch * kRxSlot) {}
  bool OpenAndBind(const UdpEp& bind_ep) {
    SysEc ec, cec;
    if (socket.is_open()) {
      socket.close(ec);
    }
    if (!socket.open(bind_ep.protocol(), ec)) {
      socket.set_option(boost::asio::socket_base::receive_buffer_size(4 << 20), ec);
      socket.set_option(boost::asio::socket_base::send_buffer_size(4 << 20), ec);
      socket.non_blocking(true, ec);
      socket.bind(bind_ep, ec);
    }
    if (ec) {
      socket.close(cec);
    }
    return !ec;
  }
  void ResetClose() {
    pace_timer.cancel();
    pace_armed = batch_tx = in_rx_batch = false;
    armed_pace_us = INT64_MAX;
    tx_count = 0;
    SysEc ec;
    socket.close(ec);
  }
  void Send(const UdpEp& ep, U8View bytes) {
    if (!socket.is_open() || ShouldSimulateDrop(tx_drop.load(kMoRlx))) {
      return;
    }
#ifdef __linux__
    if ((batch_tx || in_rx_batch) && bytes.size() <= kTxSlot) {
      std::memcpy(tx_bufs[tx_count].data(), bytes.data(), bytes.size());
      tx_lens[tx_count] = bytes.size();
      tx_eps[tx_count] = ep;
      if (++tx_count == kTxBatch) {
        FlushTx();
      }
      return;
    }
    FlushTx();
#endif
    SysEc ec;
    socket.send_to(boost::asio::buffer(bytes.data(), bytes.size()), ep, 0, ec);
  }
  void FlushTx() {
#ifdef __linux__
    const size_t n = std::exchange(tx_count, 0);
    if (n == 0 || !socket.is_open()) {
      return;
    }
    if (n == 1) {
      SysEc ec;
      socket.send_to(boost::asio::buffer(tx_bufs[0].data(), tx_lens[0]), tx_eps[0], 0, ec);
      return;
    }
    mmsghdr hdrs[kTxBatch]{};
    iovec iovs[kTxBatch]{};
    for (size_t i = 0; i < n; ++i) {
      iovs[i] = {tx_bufs[i].data(), tx_lens[i]};
      hdrs[i].msg_hdr.msg_name = tx_eps[i].data();
      hdrs[i].msg_hdr.msg_namelen = socklen_t(tx_eps[i].size());
      hdrs[i].msg_hdr.msg_iov = &iovs[i];
      hdrs[i].msg_hdr.msg_iovlen = 1;
    }
    (void)::sendmmsg(socket.native_handle(), hdrs, static_cast<unsigned int>(n), MSG_DONTWAIT);
#endif
  }
  template <typename Handler> bool DrainRx(Handler&& on_pkt) {
    const double drop = rx_drop.load(kMoRlx);
#ifdef __linux__
    mmsghdr hdrs[kRxBatch]{};
    iovec iovs[kRxBatch]{};
    sockaddr_storage addrs[kRxBatch]{};
    for (size_t i = 0; i < kRxBatch; ++i) {
      iovs[i] = {rx_storage.data() + i * kRxSlot, kRxSlot};
      hdrs[i].msg_hdr.msg_name = &addrs[i];
      hdrs[i].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
      hdrs[i].msg_hdr.msg_iov = &iovs[i];
      hdrs[i].msg_hdr.msg_iovlen = 1;
    }
    int rc = 0;
    do {
      rc = ::recvmmsg(socket.native_handle(), hdrs, kRxBatch, MSG_DONTWAIT, nullptr);
    } while (rc < 0 && errno == EINTR);
    for (int i = 0; i < rc; ++i) {
      const U8View view(rx_storage.data() + size_t(i) * kRxSlot, hdrs[i].msg_len);
      if (hdrs[i].msg_len > 0 && !ShouldSimulateDrop(drop) && !on_pkt(SockaddrToEp(addrs[i]),
          view)) { return true; }
    }
    return rc <= 0 || size_t(rc) < kRxBatch;
#else
    for (size_t i = 0; i < kRxBatch; ++i) {
      UdpEp ep;
      SysEc ec;
      const size_t n = socket.receive_from(boost::asio::buffer(rx_storage.data(), kRxSlot), ep, 0,
          ec);
      if (ec || n == 0 || (!ShouldSimulateDrop(drop) && !on_pkt(ep, {rx_storage.data(), n}))) {
        return true;
      }
    }
    return false;
#endif
  }
  template <typename SelfPtr> void ArmRead(SelfPtr self, PendingTaskSafetyFlag::Ptr flag) {
    if (socket.is_open() && flag->alive()) {
      socket.async_wait(boost::asio::ip::udp::socket::wait_read, [this, self,
          flag](const SysEc& ec) {
        if (flag->alive() && ec != boost::asio::error::operation_aborted && socket.is_open()) {
          if (!ec) {
            self->DrainSocketBatch();
          } else {
            ArmRead(self, flag);
          }
        }
      });
    }
  }
  template <typename SelfPtr, typename PktFn, typename PostFn>
  void RunDrainCycle(SelfPtr self, PendingTaskSafetyFlag::Ptr flag, boost::asio::io_context& io,
                     PktFn&& on_pkt, PostFn&& post_batch) {
    if (!flag->alive() || !socket.is_open()) {
      return;
    }
    in_rx_batch = true;
    const bool hit_eagain = DrainRx(std::forward<PktFn>(on_pkt));
    post_batch();
    in_rx_batch = false;
    if (!flag->alive() || !socket.is_open()) {
      return;
    }
    FlushTx();
    if (hit_eagain) {
      ArmRead(self, flag);
    } else {
      boost::asio::post(io, [self, flag]() {
        if (flag->alive()) {
          self->DrainSocketBatch();
        }
      });
    }
  }
  template <typename SelfPtr, typename FireFn>
  void ArmPace(int64_t delay_us, SelfPtr self, PendingTaskSafetyFlag::Ptr flag, FireFn on_fire) {
    if (delay_us <= 0 || (pace_armed && delay_us >= armed_pace_us)) {
      return;
    }
    pace_armed = true;
    armed_pace_us = delay_us;
    pace_timer.expires_after(std::chrono::microseconds(delay_us));
    pace_timer.async_wait([this, self, flag, on_fire](const SysEc& ec) {
      if (flag->alive()) {
        pace_armed = false;
        armed_pace_us = INT64_MAX;
        if (!ec && socket.is_open()) {
          on_fire();
        }
      }
    });
  }
};
template <typename Base> class QuicManagedApi : public Base, public QuicSessionEvents {
 public:
  struct PreOp {
    enum Kind : uint8_t { kReg, kWrite, kReset, kStopSending, kDatagram } kind = kWrite;
    uint64_t sid = 0, err = 0;
    uint8_t prio = 0;
    int64_t order = 0;
    bool fin = false;
    U8View view;
    U8Vec data;
    U8View Payload() const { return data.empty() ? view : U8View(data.data(), data.size()); }
  };
  QuicManagedApi(bool srv, Clock* clock, TaskQueueBoost* q, QuicUdpPump* pump) : is_server_(srv),
      clock_(clock), net_q_(q), pump_(pump), next_bidi_(srv ? 1 : 0), next_uni_(srv ? 3 : 2) {
    stats_.snap.timestamp = clock->CurrentTime();
  }
  uint64_t PeerUniTag() const { return is_server_ ? 2u : 3u; }
  uint64_t LocalUniTag() const { return is_server_ ? 3u : 2u; }
  void ResetApiState() {
    api_closed_.store(false, kMoRel);
    posted_bytes_.store(0, kMoRlx);
    next_bidi_.store(is_server_ ? 1 : 0, kMoRel);
    next_uni_.store(is_server_ ? 3 : 2, kMoRel);
    max_dgram_.store(kQuicMaxDatagramSize - 32, kMoRel);
    stats_.SetMeta({}, {});
  }
  void SyncTelemetry(const SessionCore& core, Timestamp now) {
    max_dgram_.store(core.MaxDgramPay(), kMoRel);
    stats_.SyncFrom(core, now);
  }
  void SyncHandshakeMeta() {
    if (core_) {
      stats_.SetMeta(core_->active_cc_name_view(), core_->negotiated_alpn());
      SyncTelemetry(*core_, clock_->CurrentTime());
    }
  }
  void HotSwapCcOnNet(std::unique_ptr<IQuicCongestionController> next_cc, Timestamp now) {
    if (core_ && !core_->is_closed()) {
      core_->HotSwapCc(std::move(next_cc), now);
      stats_.SetMeta(core_->active_cc_name_view(), core_->negotiated_alpn());
      SyncTelemetry(*core_, now);
    }
  }
  void SendUdp(U8View b) override { pump_->Send(peer_ep_, b); }
  static int ApplyOp(SessionCore& core, const PreOp& op) {
    switch (op.kind) {
      case PreOp::kReg:
        return (core.RegisterOutboundStream(op.sid, op.prio, op.order), RTC_OK);
      case PreOp::kWrite:
        return core.WriteStream(op.sid, op.Payload(), op.fin);
      case PreOp::kReset:
        return (core.ResetStream(op.sid, op.err), RTC_OK);
      case PreOp::kStopSending:
        return (core.StopSending(op.sid, op.err), RTC_OK);
      case PreOp::kDatagram:
        return core.SendDatagram(op.Payload());
    }
    return RTC_OK;
  }
  int ExecuteApiOp(PreOp& op, bool is_inline, bool sync_stats) {
    if (!core_) {
      if (!is_server_ && pending_ops_.size() < 4096) {
        if (op.data.empty() && !op.view.empty()) {
          op.data.assign(op.view.begin(), op.view.end());
          op.view = {};
        }
        pending_ops_.push_back(std::move(op));
      }
      return is_server_ ? RTC_ERR_NOT_CONNECTED : int(op.Payload().size());
    }
    if (core_->is_closed()) {
      return RTC_ERR_NOT_CONNECTED;
    }
    if (is_server_ && is_inline && pump_->in_rx_batch) {
      core_->set_defer_flush(true);
      const int rc = ApplyOp(*core_, op);
      core_->set_defer_flush(false);
      if (op.kind != PreOp::kReg) {
        stats_.unsent.store(core_->total_unsent_stream_bytes(), kMoRel);
        OnDirtyInRxBatch();
      }
      return rc;
    }
    pump_->batch_tx = true;
    const int rc = ApplyOp(*core_, op);
    pump_->batch_tx = false;
    if (!is_inline || !pump_->in_rx_batch) {
      pump_->FlushTx();
    }
    if (sync_stats && core_) {
      SyncTelemetry(*core_, clock_->CurrentTime());
      OnPostApiFlush(core_->next_pacing_delay_us());
    }
    return rc;
  }
  int SubmitOp(PreOp op, bool sync_stats, int posted_rc = RTC_OK) {
    if (net_q_->IsCurrent() && (core_ != nullptr || op.kind == PreOp::kReg)) {
      return ExecuteApiOp(op, true, sync_stats);
    }
    if (!op.view.empty()) {
      op.data.assign(op.view.begin(), op.view.end());
      op.view = {};
    }
    const size_t tracked = op.kind == PreOp::kWrite ? op.data.size() : 0;
    if (tracked > 0) {
      posted_bytes_.fetch_add(tracked, kMoRlx);
    }
    auto hold = HoldApiSelf();
    net_q_->PostTask(SafeTask(ApiFlag(), [this, hold, sync_stats, tracked,
        pop = std::move(op)]() mutable {
      if (tracked > 0) {
        posted_bytes_.fetch_sub(tracked, kMoRlx);
      }
      ExecuteApiOp(pop, false, sync_stats);
    }));
    return posted_rc;
  }
  uint64_t OpenBidirectionalStream() override {
    const uint64_t id = next_bidi_.fetch_add(4, kMoRlx);
    SubmitOp({PreOp::kReg, id, 0, 0, INT64_MAX, false, {}, {}}, false);
    return id;
  }
  uint64_t OpenUnidirectionalStream(uint8_t prio, int64_t order) override {
    const uint64_t id = next_uni_.fetch_add(4, kMoRlx);
    SubmitOp({PreOp::kReg, id, 0, prio, order, false, {}, {}}, false);
    return id;
  }
  int WriteStream(uint64_t sid, U8View data, bool fin) override {
    if (net_q_->IsStopped() || (sid & 3u) == PeerUniTag() || api_closed_.load(kMoAcq)) {
      return net_q_->IsStopped() ? RTC_ERR_NOT_INITIALIZED
             : (sid & 3u) == PeerUniTag() ? RTC_ERR_INVALID_ARG : RTC_ERR_NOT_CONNECTED;
    }
    if (!net_q_->IsCurrent() || !core_) {
      constexpr size_t kMaxBuf = 16 << 20;
      const size_t in_q = posted_bytes_.load(kMoRlx) + stats_.unsent.load(kMoRlx);
      if (data.size() > kMaxBuf || in_q > kMaxBuf - data.size()) {
        return RTC_ERR_NO_MEMORY;
      }
    }
    return SubmitOp({PreOp::kWrite, sid, 0, 0, 0, fin, data, {}}, true, int(data.size()));
  }
  void ResetStream(uint64_t sid, uint64_t err) override {
    if ((sid & 3u) != PeerUniTag()) {
      SubmitOp({PreOp::kReset, sid, err, 0, 0, false, {}, {}}, true);
    }
  }
  void StopSending(uint64_t sid, uint64_t err) override {
    if ((sid & 3u) != LocalUniTag()) {
      SubmitOp({PreOp::kStopSending, sid, err, 0, 0, false, {}, {}}, false);
    }
  }
  int SendDatagram(U8View data) override {
    if (api_closed_.load(kMoAcq)) {
      return RTC_ERR_NOT_CONNECTED;
    }
    const size_t max_sz = max_dgram_.load(kMoAcq);
    return (max_sz == 0 || data.size() > max_sz)
               ? (max_sz == 0 ? RTC_ERR_PROTOCOL : RTC_ERR_INVALID_ARG)
               : SubmitOp({PreOp::kDatagram, 0, 0, 0, 0, false, data, {}}, true, RTC_OK);
  }
  size_t max_datagram_size() const override { return max_dgram_.load(kMoAcq); }
  std::string negotiated_alpn() const override { return stats_.LoadAlpn(); }
  QuicCongestionSnapshot GetCongestionSnapshot() const override { return stats_.Load(); }
 protected:
  virtual PendingTaskSafetyFlag::Ptr ApiFlag() = 0;
  virtual std::shared_ptr<void> HoldApiSelf() = 0;
  virtual void OnDirtyInRxBatch() {}
  virtual void OnPostApiFlush(int64_t) {}
  const bool is_server_;
  Clock* const clock_;
  TaskQueueBoost* const net_q_;
  QuicUdpPump* const pump_;
  UdpEp peer_ep_;
  std::shared_ptr<SessionCore> core_;
  std::deque<PreOp> pending_ops_;
  std::atomic<uint64_t> next_bidi_, next_uni_;
  std::atomic<size_t> max_dgram_{kQuicMaxDatagramSize - 32}, posted_bytes_{0};
  std::atomic<bool> api_closed_{false};
  QuicAtomicStats stats_;
};

}  // namespace quic_detail

namespace {

class ClientImpl final : public quic_detail::QuicManagedApi<AsioQuicClientEngine::Impl>,
                         public std::enable_shared_from_this<ClientImpl> {
 public:
  ClientImpl(Clock* clock, TaskQueueBoost* nq, std::unique_ptr<IQuicCongestionController> icc)
      : QuicManagedApi(false, clock, nq, &own_pump_), own_pump_(nq->io_context()),
        pending_cc_(std::move(icc)), safety_(PendingTaskSafetyFlag::CreateDetached()) {
    if (pending_cc_) {
      stats_.SetMeta(pending_cc_->Name(), {});
    }
  }
  template <typename Fn> void Obs(Fn&& fn) {
    if (auto* o = observer_.load(kMoAcq)) {
      fn(o);
    }
  }
  void OnHsDone() override {
    SyncHandshakeMeta();
    Obs([](auto* o) { o->OnQuicConnected(); });
  }
  void OnClosed(int err) override {
    api_closed_.store(true, kMoRel);
    Obs([err](auto* o) { o->OnQuicDisconnected(err); });
  }
  void OnOpen(uint64_t s, bool u) override { Obs([s, u](auto* o) { o->OnStreamOpened(s, u); }); }
  void OnData(uint64_t s, U8View d, bool f) override {
    Obs([s, d, f](auto* o) { o->OnStreamData(s, d, f); });
  }
  void OnReset(uint64_t s,
      uint64_t e) override { Obs([s, e](auto* o) { o->OnStreamReset(s, e); }); }
  void OnStop(uint64_t s, uint64_t e) override {
    Obs([s, e](auto* o) { o->OnStreamStopSending(s, e); });
  }
  void OnDgram(U8View d) override { Obs([d](auto* o) { o->OnDatagramReceived(d); }); }
  void DrainSocketBatch() {
    auto flag = safety_.flag();
    auto cref = core_;
    const Timestamp now = clock_->CurrentTime();
    bool any_rx = false;
    own_pump_.RunDrainCycle(shared_from_this(), flag, net_q_->io_context(), [&](const
        quic_detail::UdpEp&, U8View dgram) {
          return flag->alive() && own_pump_.socket.is_open() && cref &&
                 (any_rx = true, cref->ProcessUdpDatagram(dgram, now, false),
                  flag->alive() && own_pump_.socket.is_open() && !cref->is_closed());
        }, [&]() {
          if (any_rx && flag->alive() && own_pump_.socket.is_open() && cref && !cref->is_closed()) {
            cref->FlushNow(clock_->CurrentTime());
          }
        });
    if (flag->alive() && own_pump_.socket.is_open() && core_) {
      SyncTelemetry(*core_, clock_->CurrentTime());
      ArmPace();
    }
  }
  PendingTaskSafetyFlag::Ptr ApiFlag() override { return safety_.flag(); }
  std::shared_ptr<void> HoldApiSelf() override { return shared_from_this(); }
  void OnPostApiFlush(int64_t) override { ArmPace(); }
  template <typename Fn> void RunCoreTx(quic_detail::SessionCore& c, Fn&& fn) {
    const Timestamp now = clock_->CurrentTime();
    own_pump_.batch_tx = true;
    fn(c, now);
    own_pump_.batch_tx = false;
    own_pump_.FlushTx();
    SyncTelemetry(c, now);
    ArmPace();
  }
  void ArmPace() {
    if (core_ && !core_->is_closed()) {
      auto self = shared_from_this();
      own_pump_.ArmPace(core_->next_pacing_delay_us(), self, safety_.flag(), [self]() {
        if (self->core_ && !self->core_->is_closed()) {
          self->RunCoreTx(*self->core_, [](auto& c, Timestamp now) { c.FlushNow(now); });
        }
      });
    }
  }
  void SchedTick() {
    auto self = shared_from_this();
    net_q_->PostDelayedTask(SafeTask(safety_.flag(), [self]() {
      if (auto c = self->core_; c && !c->is_closed()) {
        self->RunCoreTx(*c, [](auto& s, Timestamp ts) { s.OnPeriodicTimer(ts); });
        if (self->core_ && !self->core_->is_closed()) {
          self->SchedTick();
        }
      }
    }), TimeDelta::Millis(5));
  }
  void SetObserver(IMoqQuicEngineObserver* obs) override {
    observer_.store(obs, kMoRel);
    if (!obs && net_q_ && !net_q_->IsStopped() && !net_q_->IsCurrent()) {
      net_q_->Invoke([]() {});
    }
  }
  int Connect(const std::string& host, uint16_t port, const std::string& alpn) override {
    if (host.empty() || port == 0 || net_q_->IsStopped()) {
      return (host.empty() || port == 0) ? RTC_ERR_INVALID_ARG : RTC_ERR_NOT_INITIALIZED;
    }
    ResetApiState();
    auto s = shared_from_this();
    net_q_->PostTask(SafeTask(safety_.flag(), [s, host, port, alpn]() {
      std::string clean = (host.size() >= 2 && host.front() == '[' && host.back() == ']')
                              ? host.substr(1, host.size() - 2) : host;
      quic_detail::SysEc ec;
      quic_detail::UdpEp chosen{boost::asio::ip::make_address(clean, ec), port};
      if (ec) {
        boost::asio::ip::udp::resolver res(s->net_q_->io_context());
        const auto eps = res.resolve(clean, std::to_string(port), ec);
        if (ec || eps.begin() == eps.end()) {
          s->pending_ops_.clear();
          return s->OnClosed(-101);
        }
        chosen = *eps.begin();
        for (const auto& e : eps) {
          if (e.endpoint().address().is_v4()) {
            chosen = e.endpoint();
            break;
          }
        }
      }
      s->peer_ep_ = chosen;
      if (!s->own_pump_.OpenAndBind({chosen.protocol(), 0})) {
        s->pending_ops_.clear();
        return s->OnClosed(-104);
      }
      quic_detail::QuicTlsVerifyConfig vcfg;
      {
        std::lock_guard<std::mutex> lk(s->cfg_mu_);
        vcfg = s->vfy_cfg_;
      }
      s->core_ = std::make_shared<quic_detail::SessionCore>(
          s->clock_, false, QuicCryptoUtils::GenerateRandomCid(),
          QuicCryptoUtils::GenerateRandomCid(), quic_detail::SplitAlpnList(alpn), s.get(),
          std::move(s->pending_cc_), nullptr, clean, std::move(vcfg));
      s->stats_.SetMeta(s->core_->active_cc_name_view(), {});
      s->core_->set_defer_flush(true);
      for (auto& op : std::exchange(s->pending_ops_, {})) {
        ApplyOp(*s->core_, op);
      }
      s->core_->set_defer_flush(false);
      s->own_pump_.ArmRead(s, s->safety_.flag());
      s->RunCoreTx(*s->core_, [](auto& c, Timestamp) { c.StartClientHandshake(); });
      s->SchedTick();
    }));
    return 0;
  }
  void Close(uint64_t err) override {
    ResetApiState();
    api_closed_.store(true, kMoRel);
    if (!net_q_->IsStopped()) {
      net_q_->Invoke([this, err]() {
        safety_.flag()->SetNotAlive();
        safety_.Reset(PendingTaskSafetyFlag::CreateDetached());
        pending_ops_.clear();
        if (auto c = std::move(core_); c && !c->is_closed()) {
          own_pump_.batch_tx = false;
          c->CloseConnection(err);
        }
        own_pump_.ResetClose();
      });
    }
  }
  int SetCongestionController(std::unique_ptr<IQuicCongestionController> c) override {
    if (!c || net_q_->IsStopped()) {
      return !c ? RTC_ERR_INVALID_ARG : RTC_ERR_NOT_INITIALIZED;
    }
    auto sh = std::make_shared<std::unique_ptr<IQuicCongestionController>>(std::move(c));
    auto s = shared_from_this();
    net_q_->PostTask(SafeTask(safety_.flag(), [s, sh]() {
      if (s->core_ && !s->core_->is_closed()) {
        s->HotSwapCcOnNet(std::move(*sh), s->clock_->CurrentTime());
      } else if ((s->pending_cc_ = std::move(*sh)) != nullptr) {
        s->stats_.SetMeta(s->pending_cc_->Name(), {});
      }
    }));
    return RTC_OK;
  }
  void SetVerify(bool v, std::string ca, std::string pin) override {
    quic_detail::QuicTlsVerifyConfig cfg{v, std::move(ca), std::move(pin)};
    {
      std::lock_guard<std::mutex> lk(cfg_mu_);
      vfy_cfg_ = cfg;
    }
    if (!net_q_->IsStopped()) {
      auto s = shared_from_this();
      net_q_->PostTask(SafeTask(safety_.flag(), [s, cfg]() {
        if (s->core_) {
          s->core_->SetTlsVerifyConfig(cfg);
        }
      }));
    }
  }
  void SetDrops(double tx, double rx) override {
    own_pump_.tx_drop.store(tx, kMoRel);
    own_pump_.rx_drop.store(rx, kMoRel);
  }
 private:
  quic_detail::QuicUdpPump own_pump_;
  std::unique_ptr<IQuicCongestionController> pending_cc_;
  std::atomic<IMoqQuicEngineObserver*> observer_{nullptr};
  mutable std::mutex cfg_mu_;
  quic_detail::QuicTlsVerifyConfig vfy_cfg_;
  ScopedTaskSafety safety_;
};
class ServerImpl final : public AsioQuicServer::Impl,
                         public std::enable_shared_from_this<ServerImpl> {
 public:
  ServerImpl(Clock* clock, TaskQueueBoost* nq, IQuicServerVisitor* vis, std::string ip,
             std::vector<std::string> alpns)
      : clock_(clock), network_queue_(nq), visitor_(vis), bind_ip_(std::move(ip)),
        alpns_(std::move(alpns)),
        server_cert_(quic_detail::QuicServerCertContext::GenerateEphemeralP256()),
        pump_(nq->io_context()), safety_(PendingTaskSafetyFlag::CreateDetached()) {}
  void DrainSocketBatch() {
    auto flag = safety_.flag();
    const Timestamp now = clock_->CurrentTime();
    pump_.RunDrainCycle(shared_from_this(), flag, network_queue_->io_context(), [&](const
        quic_detail::UdpEp& ep, U8View dgram) {
          return flag->alive() && pump_.socket.is_open() &&
                 (RouteDgram(ep, dgram, now), flag->alive() && pump_.socket.is_open());
        }, [&]() {
          if (flag->alive() && pump_.socket.is_open() && !dirty_rx_.empty()) {
            const Timestamp fnow = clock_->CurrentTime();
            for (auto& s : std::exchange(dirty_rx_, {})) {
              s->batch_dirty_ = false;
              s->StepCore(fnow, false);
              if (s->is_closed()) {
                EraseClosed(*s);
              }
            }
          }
        });
  }
  bool Start(uint16_t udp_port, uint16_t* out_port) override {
    bool ok = false;
    auto self = shared_from_this();
    network_queue_->Invoke([this, self, udp_port, out_port, &ok]() {
      quic_detail::SysEc ec;
      const auto addr = boost::asio::ip::make_address(bind_ip_, ec);
      if (!ec && pump_.OpenAndBind({addr, udp_port})) {
        *out_port = pump_.socket.local_endpoint(ec).port();
        if ((ok = !ec)) {
          pump_.ArmRead(self, safety_.flag());
          SchedTick();
        }
      }
    });
    return ok;
  }
  void Stop() override {
    if (!network_queue_->IsStopped()) {
      network_queue_->Invoke([this]() {
        safety_.flag()->SetNotAlive();
        pump_.batch_tx = false;
        for (auto& [_, sess] : by_scid_) {
          sess->CloseFromServer(0);
        }
        by_scid_.clear();
        by_idcid_.clear();
        dirty_rx_.clear();
        pump_.ResetClose();
      });
    }
  }
  std::array<uint8_t, 32> CertSha() const override {
    return server_cert_ ? server_cert_->sha256 : std::array<uint8_t, 32>{};
  }
  std::string CertHex() const override {
    return server_cert_ ? server_cert_->sha256_hex : std::string{};
  }
  void SetDrops(double rx, double tx) override {
    pump_.rx_drop.store(rx, kMoRel);
    pump_.tx_drop.store(tx, kMoRel);
  }
  void SetCcFac(std::shared_ptr<IQuicCongestionControllerFactory> f) override {
    if (f && !network_queue_->IsStopped()) {
      auto s = shared_from_this();
      network_queue_->PostTask(SafeTask(safety_.flag(), [s, f]() {
        s->cc_factory_ = f;
        const Timestamp now = s->clock_->CurrentTime();
        for (auto& [_, sess] : s->by_scid_) {
          sess->HotSwapCcOnNet(f->Create(kQuicMaxDatagramSize), now);
        }
      }));
    }
  }
 private:
  class ServerSession final : public quic_detail::QuicManagedApi<QuicServerSessionHandle>,
                              public std::enable_shared_from_this<ServerSession> {
   public:
    ServerSession(uint64_t id, ServerImpl* parent, QuicCid sscid, QuicCid cidcid,
                  const quic_detail::UdpEp& ep, std::unique_ptr<IQuicCongestionController> icc)
        : QuicManagedApi(true, parent->clock_, parent->network_queue_, &parent->pump_), id_(id),
          parent_(parent), server_scid_(sscid), client_initial_dcid_(cidcid) {
      peer_ep_ = ep;
      core_ = std::make_shared<quic_detail::SessionCore>(parent->clock_, true, sscid, cidcid,
          parent->alpns_, this, std::move(icc), parent->server_cert_);
      stats_.SetMeta(core_->active_cc_name_view(), {});
    }
    uint64_t session_id() const override { return id_; }
    void Close(uint64_t err) override {
      api_closed_.store(true, kMoRel);
      if (net_q_->IsCurrent()) {
        CloseFromServer(err);
        if (!pump_->in_rx_batch) {
          pump_->FlushTx();
        }
      } else {
        auto self = shared_from_this();
        net_q_->PostTask(SafeTask(parent_->safety_.flag(), [self, err]() {
          self->CloseFromServer(err);
          self->pump_->FlushTx();
        }));
      }
    }
    void CloseFromServer(uint64_t err) {
      api_closed_.store(true, kMoRel);
      if (core_ && !core_->is_closed()) {
        core_->CloseConnection(err);
      }
    }
    void ProcessDatagram(const quic_detail::UdpEp& ep, U8View dg, Timestamp now, bool defer_flush) {
      if (core_->ProcessUdpDatagram(dg, now, !defer_flush) && ep != peer_ep_ &&
          ep.address() == peer_ep_.address()) { peer_ep_ = ep; }
      if (!defer_flush) {
        SyncTelemetry(*core_, now);
      } else {
        parent_->MarkDirty(this);
      }
    }
    void StepCore(Timestamp now, bool is_timer) {
      if (!core_->is_closed()) {
        if (is_timer) {
          core_->OnPeriodicTimer(now);
        } else {
          core_->FlushNow(now);
        }
        SyncTelemetry(*core_, now);
        parent_->ArmPace(core_->next_pacing_delay_us());
      }
    }
    bool is_closed() const { return core_->is_closed(); }
    bool has_authenticated_rx() const { return core_->has_authenticated_rx(); }
    const QuicCid& server_scid() const { return server_scid_; }
    const QuicCid& client_initial_dcid() const { return client_initial_dcid_; }
    bool batch_dirty_ = false;
    template <typename F> void Vis(F&& f) {
      if (parent_->visitor_) {
        f(parent_->visitor_);
      }
    }
    void OnHsDone() override {
      SyncHandshakeMeta();
      Vis([this](auto* v) { v->OnServerSessionConnected(shared_from_this()); });
    }
    void OnClosed(int err) override {
      api_closed_.store(true, kMoRel);
      if (!std::exchange(disc_sent_, true)) {
        Vis([this, err](auto* v) { v->OnServerSessionDisconnected(id_, err); });
      }
    }
    void OnOpen(uint64_t s, bool u) override {
      Vis([this, s, u](auto* v) { v->OnServerStreamOpened(id_, s, u); });
    }
    void OnData(uint64_t s, U8View d, bool f) override {
      Vis([this, s, d, f](auto* v) { v->OnServerStreamData(id_, s, d, f); });
    }
    void OnReset(uint64_t s, uint64_t e) override {
      Vis([this, s, e](auto* v) { v->OnServerStreamReset(id_, s, e); });
    }
    void OnStop(uint64_t s, uint64_t e) override {
      Vis([this, s, e](auto* v) { v->OnServerStreamStopSending(id_, s, e); });
    }
    void OnDgram(U8View d) override {
      Vis([this, d](auto* v) { v->OnServerDatagramReceived(id_, d); });
    }
   protected:
    PendingTaskSafetyFlag::Ptr ApiFlag() override { return parent_->safety_.flag(); }
    std::shared_ptr<void> HoldApiSelf() override { return shared_from_this(); }
    void OnDirtyInRxBatch() override { parent_->MarkDirty(this); }
    void OnPostApiFlush(int64_t d) override { parent_->ArmPace(d); }
   private:
    const uint64_t id_;
    ServerImpl* const parent_;
    const QuicCid server_scid_, client_initial_dcid_;
    bool disc_sent_ = false;
  };
  void MarkDirty(ServerSession* s) {
    if (!std::exchange(s->batch_dirty_, true)) {
      dirty_rx_.push_back(s->shared_from_this());
    }
  }
  void EraseClosed(const ServerSession& s) {
    by_idcid_.erase(s.client_initial_dcid());
    by_scid_.erase(s.server_scid());
  }
  void ArmPace(int64_t delay_us) {
    auto self = shared_from_this();
    pump_.ArmPace(delay_us, self, safety_.flag(), [self]() {
      const Timestamp now = self->clock_->CurrentTime();
      self->pump_.batch_tx = true;
      for (const auto& [_, s] : self->by_scid_) {
        s->StepCore(now, false);
      }
      self->pump_.batch_tx = false;
      self->pump_.FlushTx();
    });
  }
  void RouteDgram(const quic_detail::UdpEp& ep, U8View dgram, Timestamp now) {
    quic_detail::ParsedPacketLayout lay;
    if (!quic_detail::ParsePacketLayout(dgram, kQuicCidLength, &lay)) {
      return;
    }
    auto it = by_scid_.find(lay.dcid);
    auto sess = it != by_scid_.end() ? it->second
                : (by_idcid_.count(lay.dcid) ? by_idcid_[lay.dcid] : nullptr);
    if (sess) {
      sess->ProcessDatagram(ep, dgram, now, pump_.in_rx_batch);
      if (sess->is_closed()) {
        EraseClosed(*sess);
      }
      return;
    }
    if (!lay.is_long || lay.level != quic_detail::kLInit ||
        dgram.size() < kQuicMinClientInitialSize || by_scid_.size() >= 1024) { return; }
    const QuicCid sscid = QuicCryptoUtils::GenerateRandomCid();
    auto s = std::make_shared<ServerSession>(++next_session_id_, this, sscid, lay.dcid, ep,
        cc_factory_ ? cc_factory_->Create(kQuicMaxDatagramSize) : nullptr);
    by_scid_.emplace(sscid, s);
    by_idcid_.emplace(lay.dcid, s);
    s->ProcessDatagram(ep, dgram, now, pump_.in_rx_batch);
    if (!s->has_authenticated_rx() || s->is_closed()) {
      EraseClosed(*s);
    }
  }
  void SchedTick() {
    auto self = shared_from_this();
    network_queue_->PostDelayedTask(SafeTask(safety_.flag(), [self]() {
      const Timestamp now = self->clock_->CurrentTime();
      std::vector<std::shared_ptr<ServerSession>> snap;
      snap.reserve(self->by_scid_.size());
      for (const auto& [_, s] : self->by_scid_) {
        snap.push_back(s);
      }
      self->pump_.batch_tx = true;
      for (const auto& s : snap) {
        s->StepCore(now, true);
        if (s->is_closed()) {
          self->EraseClosed(*s);
        }
      }
      self->pump_.batch_tx = false;
      self->pump_.FlushTx();
      self->SchedTick();
    }), TimeDelta::Millis(5));
  }
 public:
  Clock* const clock_;
  TaskQueueBoost* const network_queue_;
  IQuicServerVisitor* const visitor_;
  const std::string bind_ip_;
  const std::vector<std::string> alpns_;
  std::shared_ptr<quic_detail::QuicServerCertContext> server_cert_;
  quic_detail::QuicUdpPump pump_;
  std::vector<std::shared_ptr<ServerSession>> dirty_rx_;
  uint64_t next_session_id_ = 0;
  std::shared_ptr<IQuicCongestionControllerFactory> cc_factory_;
  std::map<QuicCid, std::shared_ptr<ServerSession>> by_scid_, by_idcid_;
  ScopedTaskSafety safety_;
};

}  // namespace

AsioQuicClientEngine::AsioQuicClientEngine(Clock* clock, TaskQueueBoost* nq, CcPtr icc)
    : s_(std::make_shared<ClientImpl>(clock, nq, std::move(icc))) {}
AsioQuicServer::AsioQuicServer(Clock* clock, TaskQueueBoost* nq, IQuicServerVisitor* vis,
                               std::string ip, std::string alpn)
    : s_(std::make_shared<ServerImpl>(clock, nq, vis, std::move(ip),
                                      quic_detail::SplitAlpnList(alpn))) {}
AsioQuicServer::AsioQuicServer(Clock* clock, TaskQueueBoost* nq, IQuicServerVisitor* vis,
                               std::string ip, std::vector<std::string> alpns)
    : s_(std::make_shared<ServerImpl>(clock, nq, vis, std::move(ip), std::move(alpns))) {}

}  // namespace rtc
