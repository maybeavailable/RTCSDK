#include "pc/dtls_srtp_transport.h"

#include <algorithm>
#include <cctype>
#include <limits>
#include <mutex>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rand.h>

#include "rtc_base/json_utils.h"
#include "rtc_base/logging.h"

namespace rtc {
namespace {

using SMK = SdpMediaKind;
using SPT = SrtpPacketType;
using IS = IceTransportState;
struct NullDtlsObs final : DtlsSrtpObserver {
  void OnDtlsSrtpHandshakeComplete() override {}
  void OnDtlsSrtpError(std::string_view) override {}
  void OnDecryptedRtpPacket(RtpPacket, Timestamp) override {}
  void OnDecryptedRtcpPacket(ByteView, Timestamp) override {}
} g_null_dtls_obs;
constexpr auto TrailerLen = [](SPT t) -> size_t {
  return t == SPT::kRtcp ? SRTP_MAX_TRAILER_LEN + 4 : SRTP_MAX_TRAILER_LEN;
};
constexpr auto ValidSrtpSize = [](SPT t, size_t sz, size_t tr) {
  return sz >= (t == SPT::kRtcp ? 8u : 12u) && sz <= size_t(std::numeric_limits<int>::max()) - tr;
};
BIO_METHOD* GetDgramBioMethod() {
  static BIO_METHOD* m = []() {
    BIO_METHOD* bm = BIO_meth_new(BIO_TYPE_DGRAM | BIO_TYPE_SOURCE_SINK, "rtc_dtls_wbio");
    BIO_meth_set_write(bm, [](BIO* bio, const char* in, int inl) -> int {
      if (!in || inl <= 0)
        return 0;
      auto* ice = static_cast<IceTransportChannel*>(BIO_get_data(bio));
      return ice ? (BIO_clear_retry_flags(bio),
          ice->SendPacket(MakeArrayView(reinterpret_cast<const uint8_t*>(in), size_t(inl))) > 0
          ? inl : -1) : -1;
    });
    BIO_meth_set_ctrl(bm, [](BIO*, int cmd, long, void*) -> long {
      return cmd == BIO_CTRL_FLUSH ? 1 : ((cmd == BIO_CTRL_DGRAM_QUERY_MTU
          || cmd == BIO_CTRL_DGRAM_GET_FALLBACK_MTU) ? 1200 : 0);
    });
    BIO_meth_set_create(bm, [](BIO* b) { return BIO_set_init(b, 1), 1; });
    BIO_meth_set_destroy(bm, [](BIO* b) { return b ? (BIO_set_init(b, 0), 1) : 0; });
    return bm;
  }();
  return m;
}
struct ExtMapSpec {
  uint8_t RtpHeaderExtensionMap::*field;
  std::string_view uri, token;
  bool exact;
};
constexpr ExtMapSpec kExtMapSpecs[] = {
    {&RtpHeaderExtensionMap::transport_sequence_number_id,
     "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01",
     "transport-wide-cc-extensions-01", false}, {&RtpHeaderExtensionMap::absolute_send_time_id,
     "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time", "abs-send-time", false},
    {&RtpHeaderExtensionMap::mid_id, "urn:ietf:params:rtp-hdrext:sdes:mid",
     "urn:ietf:params:rtp-hdrext:sdes:mid", true}, {&RtpHeaderExtensionMap::playout_delay_id,
     "http://www.webrtc.org/experiments/rtp-hdrext/playout-delay", "playout-delay", false},
    {&RtpHeaderExtensionMap::dependency_descriptor_id,
     "urn:rtc-sdk:rtp-hdrext:compact-frame-dependency-01", "compact-frame-dependency-01", false}};

}  // namespace

void EnsureLibsrtpInitialized() {
  static std::once_flag once;
  std::call_once(once, []() { srtp_init(); });
}
std::string DtlsCertificate::ComputeX509Sha256Fingerprint(X509* cert) {
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  return (cert && X509_digest(cert, EVP_sha256(), md, &len) == 1) ? FormatHexBytes(md, len, true,
      ':') : std::string{};
}
std::shared_ptr<DtlsCertificate> DtlsCertificate::GenerateEcdsaP256() {
  EVP_PKEY* pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
  X509* x509 = pkey ? X509_new() : nullptr;
  uint8_t serial[8]{};
  BIGNUM* bn = nullptr;
  const bool ok_sn = x509 && RAND_bytes(serial, sizeof(serial)) == 1 && (serial[0] =
      uint8_t((serial[0] & 0x7Fu) | 1u), (bn = BN_bin2bn(serial, sizeof(serial),
      nullptr)) != nullptr) && BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x509)) != nullptr;
  BN_free(bn);
  if (ok_sn) {
    X509_set_version(x509, 2), X509_gmtime_adj(X509_get_notBefore(x509), -3600);
    X509_gmtime_adj(X509_get_notAfter(x509), 365L * 24 * 3600), X509_set_pubkey(x509, pkey);
    X509_NAME* nm = X509_get_subject_name(x509);
    X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC,
        reinterpret_cast<const unsigned char*>("rtc-video-sdk"), -1, -1, 0);
    X509_set_issuer_name(x509, nm);
    if (X509_sign(x509, pkey, EVP_sha256()) != 0)
      return std::shared_ptr<DtlsCertificate>(new DtlsCertificate(pkey, x509,
          ComputeX509Sha256Fingerprint(x509)));
  }
  return X509_free(x509), EVP_PKEY_free(pkey), nullptr;
}
void SrtpSessionPair::Reset() {
  active_.store(false, kMemRel);
  send_ctx_ ? (void)srtp_dealloc(send_ctx_) : void();
  recv_ctx_ ? (void)srtp_dealloc(recv_ctx_) : void();
  send_ctx_ = recv_ctx_ = nullptr;
}
bool SrtpSessionPair::SetupKeys(SrtpCipherProfile profile, ByteView send_ks, ByteView recv_ks) {
  Reset();
  auto init_one = [profile](srtp_t* ctx, srtp_ssrc_type_t st, ByteView ks) {
    srtp_policy_t pol{};
    const bool gcm = (profile == SrtpCipherProfile::kAeadAes128Gcm);
    if (ks.size() != (gcm ? 28u : 30u))
      return false;
    for (auto* cp : {&pol.rtp, &pol.rtcp})
      gcm ? srtp_crypto_policy_set_aes_gcm_128_16_auth(cp)
          : srtp_crypto_policy_set_aes_cm_128_hmac_sha1_80(cp);
    pol.ssrc.type = st, pol.key = const_cast<uint8_t*>(ks.data()), pol.window_size = 1024;
    return srtp_create(ctx, &pol) == srtp_err_status_ok;
  };
  return (init_one(&send_ctx_, ssrc_any_outbound, send_ks) && init_one(&recv_ctx_, ssrc_any_inbound,
      recv_ks)) ? (active_.store(true, kMemRel), true) : (Reset(), false);
}
size_t SrtpSessionPair::Protect(SPT type, ArrayView<uint8_t> storage, size_t plain_sz) {
  const size_t tr = TrailerLen(type);
  if (!IsActive() || !ValidSrtpSize(type, plain_sz, tr) || storage.size() < plain_sz + tr)
    return 0;
  int len = static_cast<int>(plain_sz);
  const auto st = type == SPT::kRtcp ? srtp_protect_rtcp(send_ctx_, storage.data(), &len)
      : srtp_protect(send_ctx_, storage.data(), &len);
  return st == srtp_err_status_ok ? size_t(len) : 0;
}
size_t SrtpSessionPair::Unprotect(SPT type, ArrayView<uint8_t> packet) {
  if (!IsActive() || !ValidSrtpSize(type, packet.size(), 0))
    return 0;
  int len = static_cast<int>(packet.size());
  const auto st = type == SPT::kRtcp ? srtp_unprotect_rtcp(recv_ctx_, packet.data(), &len)
      : srtp_unprotect(recv_ctx_, packet.data(), &len);
  return st == srtp_err_status_ok ? size_t(len) : 0;
}
bool SrtpSessionPair::VecOp(SPT t, bool protect, std::vector<uint8_t>* pkt) {
  const size_t tr = protect ? TrailerLen(t) : 0, sz = pkt ? pkt->size() : 0;
  if (!pkt || !IsActive() || !ValidSrtpSize(t, sz, tr))
    return false;
  if (protect)
    pkt->resize(sz + tr);
  const size_t out = protect ? Protect(t, *pkt, sz) : Unprotect(t, *pkt);
  if (out > 0 || protect)
    pkt->resize(out);
  return out > 0;
}
DtlsSrtpTransport::DtlsSrtpTransport(Clock* clock, TaskQueueBoost* net_q, IceTransportChannel* ice,
    std::shared_ptr<DtlsCertificate> cert, DtlsSrtpObserver* obs) : clock_(clock), net_q_(net_q),
    ice_(ice), cert_(std::move(cert)), obs_(obs ? obs : &g_null_dtls_obs),
    ssl_ctx_(SSL_CTX_new(DTLS_method())) {
  if (ssl_ctx_ && cert_) {
    SSL_CTX_set_min_proto_version(ssl_ctx_, DTLS1_2_VERSION);
    SSL_CTX_set_options(ssl_ctx_, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_cipher_list(ssl_ctx_, "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                            "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
                            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384");
    SSL_CTX_use_certificate(ssl_ctx_, cert_->x509());
    SSL_CTX_use_PrivateKey(ssl_ctx_, cert_->pkey());
    SSL_CTX_set_verify(ssl_ctx_, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
        [](int, X509_STORE_CTX*) { return 1; });
    SSL_CTX_set_tlsext_use_srtp(ssl_ctx_, "SRTP_AEAD_AES_128_GCM:SRTP_AES128_CM_SHA1_80");
  }
}
DtlsSrtpTransport::~DtlsSrtpTransport() {
  net_q_->Invoke([this] {
    safety_.flag()->SetNotAlive(), ResetHandshake(), srtp_.Reset();
    SSL_CTX_free(std::exchange(ssl_ctx_, nullptr));
  });
}
void DtlsSrtpTransport::ResetHandshake() {
  ++timer_gen_, timer_sched_ = started_ = false, started_at_ = kNegInf;
  pend_dtls_.clear(), rx_ssrcs_.clear(), connected_.store(false, kMemRel);
  SSL_free(std::exchange(ssl_, nullptr)), rbio_ = wbio_ = nullptr;
}
void DtlsSrtpTransport::Fail(std::string_view reason) {
  RTC_LOG(kError) << "DTLS error: " << reason;
  ResetHandshake(), srtp_.Reset(), obs_->OnDtlsSrtpError(reason);
}
bool DtlsSrtpTransport::InstallSrtpKeys() {
  const SRTP_PROTECTION_PROFILE* prof = SSL_get_selected_srtp_profile(ssl_);
  if (!prof || (prof->id != SRTP_AEAD_AES_128_GCM && prof->id != SRTP_AES128_CM_SHA1_80))
    return false;
  const bool gcm = (prof->id == SRTP_AEAD_AES_128_GCM);
  const size_t salt = gcm ? 12 : 14, ks = 16 + salt;
  uint8_t mat[60]{}, c_ks[30]{}, s_ks[30]{};
  static constexpr char kLbl[] = "EXTRACTOR-dtls_srtp";
  bool ok = false;
  if (SSL_export_keying_material(ssl_, mat, 2 * ks, kLbl, sizeof(kLbl) - 1, nullptr, 0, 0) == 1) {
    std::memcpy(c_ks, mat, 16), std::memcpy(s_ks, mat + 16, 16);
    std::memcpy(c_ks + 16, mat + 32, salt), std::memcpy(s_ks + 16, mat + 32 + salt, salt);
    rx_ssrcs_.clear();
    const auto cp = gcm ? SrtpCipherProfile::kAeadAes128Gcm : SrtpCipherProfile::kAes128CmSha1_80;
    const ByteView cv(c_ks, ks), sv(s_ks, ks);
    ok = role_ == DtlsRole::kClient ? srtp_.SetupKeys(cp, cv, sv) : srtp_.SetupKeys(cp, sv, cv);
  }
  OPENSSL_cleanse(mat, 60), OPENSSL_cleanse(c_ks, 30), OPENSSL_cleanse(s_ks, 30);
  return ok;
}
void DtlsSrtpTransport::ScheduleTimer() {
  if (!ssl_ || connected_.load(kMemRlx))
    return;
  if (started_at_.IsFinite() && (clock_->CurrentTime() - started_at_) >= TdSec(15))
    return Fail("DTLS handshake timed out");
  if (std::exchange(timer_sched_, true))
    return;
  struct timeval tv {};
  const int64_t us = DTLSv1_get_timeout(ssl_, &tv) == 1 ? int64_t{tv.tv_sec} * 1'000'000
      + tv.tv_usec : 1'000'000;
  net_q_->PostDelayedTask(SafeTask(safety_.flag(), [this, gen = timer_gen_] {
    if (gen != timer_gen_ || !(timer_sched_ = false, ssl_) || connected_.load(kMemRlx))
      return;
    ((started_at_.IsFinite() && (clock_->CurrentTime() - started_at_) >= TdSec(15))
        || (ERR_clear_error(), DTLSv1_handle_timeout(ssl_) < 0))
        ? Fail("DTLS handshake timed out") : ScheduleTimer();
  }), TdUs(std::max<int64_t>(us, 10'000)));
}
void DtlsSrtpTransport::DriveHandshake() {
  if (!ssl_ || connected_.load(kMemRlx))
    return;
  ERR_clear_error();
  const int ret = SSL_do_handshake(ssl_);
  if (ret == 1) {
    X509* peer = SSL_get1_peer_certificate(ssl_);
    const std::string fp = DtlsCertificate::ComputeX509Sha256Fingerprint(peer);
    X509_free(peer);
    if (!peer || NormalizeFingerprintUpper(fp) != NormalizeFingerprintUpper(expected_fp_))
      return Fail("DTLS certificate fingerprint mismatch");
    if (!InstallSrtpKeys())
      return Fail("RFC 5764 SRTP key export failed");
    ++timer_gen_, timer_sched_ = false;
    SSL_set_mtu(ssl_, 1200), DTLS_set_link_mtu(ssl_, 1200), connected_.store(true, kMemRel);
    RTC_LOG(kInfo) << "DTLS-SRTP handshake complete";
    return obs_->OnDtlsSrtpHandshakeComplete();
  }
  const int err = SSL_get_error(ssl_, ret);
  (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) ? ScheduleTimer()
      : Fail("DTLS handshake SSL error");
}
void DtlsSrtpTransport::ProcessDtls(ByteView pkt, Timestamp rx_time) {
  if (!rbio_ || !ssl_ || pkt.empty())
    return;
  (void)BIO_reset(rbio_), BIO_set_mem_eof_return(rbio_, -1);
  BIO_write(rbio_, pkt.data(), static_cast<int>(pkt.size()));
  !connected_.load(kMemRlx) ? DriveHandshake() : void();
  while (connected_.load(kMemRlx) && ssl_) {
    ERR_clear_error();
    const int n = SSL_read(ssl_, app_rx_buf_.data(), static_cast<int>(app_rx_buf_.size()));
    if (n <= 0) {
      const int err = SSL_get_error(ssl_, n);
      if (err == SSL_ERROR_ZERO_RETURN || err == SSL_ERROR_SSL)
        Fail("DTLS post-handshake close/error");
      break;
    }
    obs_->OnDtlsApplicationData(MakeArrayView(app_rx_buf_.data(), size_t(n)), rx_time);
  }
  if (rbio_)
    (void)BIO_reset(rbio_), BIO_set_mem_eof_return(rbio_, -1);
}
void DtlsSrtpTransport::StartIfReady() {
  if (started_ || expected_fp_.empty() || !ssl_ctx_ || !cert_ || !ice_)
    return;
  const auto st = ice_->state();
  if (st != IS::kConnected && st != IS::kCompleted)
    return;
  if (!(ssl_ = SSL_new(ssl_ctx_)) || !(rbio_ = BIO_new(BIO_s_mem())) || !(wbio_ =
      BIO_new(GetDgramBioMethod())))
    return BIO_free(std::exchange(rbio_, nullptr)), SSL_free(std::exchange(ssl_, nullptr));
  SSL_set_options(ssl_, SSL_OP_NO_QUERY_MTU), SSL_set_mtu(ssl_, 1200), DTLS_set_link_mtu(ssl_,
      1200);
  BIO_set_mem_eof_return(rbio_, -1), BIO_set_data(wbio_, ice_), SSL_set_bio(ssl_, rbio_, wbio_);
  role_ == DtlsRole::kClient ? SSL_set_connect_state(ssl_) : SSL_set_accept_state(ssl_);
  started_ = true, started_at_ = clock_->CurrentTime(), DriveHandshake();
  const Timestamp now = clock_->CurrentTime();
  for (const auto& p : std::exchange(pend_dtls_, {}))
    ssl_ ? ProcessDtls(p, now) : void();
}
template <typename WriteFn>
bool DtlsSrtpTransport::SendProtected(SPT type, size_t plain_sz, WriteFn&& write_fn) {
  const size_t tr = TrailerLen(type);
  if (!srtp_.IsActive() || !ValidSrtpSize(type, plain_sz, tr))
    return false;
  if (tx_buf_.size() < plain_sz + tr)
    tx_buf_.resize(plain_sz + tr);
  const size_t prot = srtp_.Protect(type, MakeArrayView(tx_buf_.data(), plain_sz + tr),
      write_fn(tx_buf_.data()));
  return prot > 0 && ice_->SendPacket(MakeArrayView(tx_buf_.data(), prot)) > 0;
}
bool DtlsSrtpTransport::SendRtpPacket(const RtpPacket& p) {
  const size_t n = p.SerializedSize();
  return SendProtected(SPT::kRtp, n, [&](uint8_t* d) { return p.SerializeTo(d, n); });
}
bool DtlsSrtpTransport::SendRtcpPacket(ByteView r) {
  return SendProtected(SPT::kRtcp, r.size(),
      [&](uint8_t* d) { return std::memcpy(d, r.data(), r.size()), r.size(); });
}
void DtlsSrtpTransport::SetDtlsRoleAndRemoteFingerprint(DtlsRole role, std::string fp) {
  net_q_->PostTask(SafeTask(safety_.flag(), [this, role, f = std::move(fp)]() mutable {
    if (started_ && (role_ != role || expected_fp_ != f))
      ResetHandshake(), srtp_.Reset();
    role_ = role, expected_fp_ = std::move(f), StartIfReady();
  }));
}
void DtlsSrtpTransport::OnIceTransportStateChanged(IS state) {
  if (state == IS::kConnected || state == IS::kCompleted)
    StartIfReady();
  obs_->OnIceTransportState(state);
}
void DtlsSrtpTransport::OnIcePacketReceived(ArrayView<uint8_t> packet, Timestamp rx_time) {
  if (packet.empty())
    return;
  if (packet[0] >= 20 && packet[0] <= 63) {
    !started_ ? StartIfReady() : void();
    if (started_)
      return ProcessDtls(packet, rx_time);
    if (pend_dtls_.size() < 8)
      pend_dtls_.emplace_back(packet.begin(), packet.end());
    return;
  }
  if ((packet[0] & 0xC0u) != 0x80u || !srtp_.IsActive())
    return;
  const bool rtcp = IsRtcpPacketWire(packet);
  const auto type = rtcp ? SPT::kRtcp : SPT::kRtp;
  if (!ValidSrtpSize(type, packet.size(), 0))
    return;
  const uint32_t ssrc = Rd32(packet.data() + (rtcp ? 4 : 8));
  if (rx_ssrcs_.find(ssrc) == rx_ssrcs_.end() && rx_ssrcs_.size() >= 32)
    return;
  const size_t plain_sz = srtp_.Unprotect(type, packet);
  if (plain_sz == 0)
    return;
  rx_ssrcs_.insert(ssrc);
  const ByteView plain(packet.data(), plain_sz);
  if (rtcp)
    return obs_->OnDecryptedRtcpPacket(plain, rx_time);
  RtpPacket rtp;
  if (rtp.Parse(plain, ext_map_))
    obs_->OnDecryptedRtpPacket(std::move(rtp), rx_time);
}
bool DtlsSrtpTransport::SendDtlsApplicationData(ByteView p) {
  if (!IsDtlsConnected() || !ssl_ || p.empty())
    return false;
  ERR_clear_error();
  return SSL_write(ssl_, p.data(), static_cast<int>(p.size())) > 0;
}
std::string PureVideoSdpDescription::Serialize() const {
  std::string out = "v=0\r\no=- " + Ts(session_id) + " " + Ts(session_version)
      + " IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n";
  std::vector<SMK> order = m_section_order;
  const size_t nv = std::count(order.begin(), order.end(), SMK::kVideo);
  if (video_m_sections.size() > nv)
    order.insert(order.end(), video_m_sections.size() - nv, SMK::kVideo);
  if (data_m_section && std::find(order.begin(), order.end(), SMK::kApplication) == order.end())
    order.push_back(SMK::kApplication);
  std::string bundle;
  size_t bv = 0, vi = 0, ri = 0, emitted = 0;
  bool bd = false, data_done = false;
  for (SMK k : order) {
    if (k == SMK::kVideo && bv < video_m_sections.size())
      bundle += " " + video_m_sections[bv++].mid;
    else if (k == SMK::kApplication && data_m_section && !std::exchange(bd, true))
      bundle += " " + data_m_section->mid;
  }
  if (!bundle.empty())
    out += "a=group:BUNDLE" + bundle + "\r\n";
  out += "a=extmap-allow-mixed\r\na=msid-semantic: WMS " + (video_m_sections.empty() ? "*"
      : OrStr(video_m_sections.front().stream_id, "*")) + "\r\n";
  if (ice_params.ice_lite)
    out += "a=ice-lite\r\n";
  auto emit_cands = [&] {
    if (!emitted++)
      for (const auto& c : candidates)
        out += "a=" + c.ToSdpAttribute() + "\r\n";
  };
  auto emit_tp = [&](const std::string& mid, const std::string& extra) {
    out += "a=ice-ufrag:" + ice_params.ufrag + "\r\na=ice-pwd:" + ice_params.pwd +
           "\r\na=ice-options:trickle\r\na=fingerprint:sha-256 " + dtls_fingerprint_sha256 +
           "\r\na=setup:" + dtls_setup + "\r\na=mid:" + mid + "\r\n" + extra;
  };
  for (SMK kind : order) {
    if (kind == SMK::kUnsupported) {
      if (ri >= rejected_m_sections.size())
        continue;
      const auto& rm = rejected_m_sections[ri++];
      out += "m=" + OrStr(rm.kind, "audio") + " 0 " + OrStr(rm.proto, "UDP/TLS/RTP/SAVPF") + " "
          + OrStr(rm.fmt, "0") + "\r\nc=IN IP4 0.0.0.0\r\n";
      if (!rm.mid.empty())
        out += "a=mid:" + rm.mid + "\r\n";
    } else if (kind == SMK::kApplication) {
      const bool act = data_m_section && !std::exchange(data_done, true);
      out += std::string("m=application ") + (act ? "9" : "0")
          + " UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n";
      if (act) {
        emit_tp(data_m_section->mid, "a=sctp-port:" + Ts(data_m_section->sctp_port)
            + "\r\na=max-message-size:" + Ts(data_m_section->max_message_size) + "\r\n");
        emit_cands();
      }
    } else if (vi >= video_m_sections.size())
      out += "m=video 0 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\n";
    else {
      const auto& m = video_m_sections[vi++];
      const std::string vpt = Ts(m.video_pt);
      out += "m=video 9 UDP/TLS/RTP/SAVPF " + vpt + (m.has_rtx ? " " + Ts(m.rtx_pt) : "")
          + (m.has_flexfec ? " " + Ts(m.flexfec_pt) : "")
          + "\r\nc=IN IP4 0.0.0.0\r\na=rtcp:9 IN IP4 0.0.0.0\r\n";
      emit_tp(m.mid, "a=rtcp-mux\r\na=rtcp-rsize\r\n");
      for (const auto& sp : kExtMapSpecs)
        if (const uint8_t id = m.ext_map.*(sp.field))
          out += "a=extmap:" + Ts(id) + " " + std::string(sp.uri) + "\r\n";
      out += m.direction_send ? (m.direction_recv ? "a=sendrecv\r\n" : "a=sendonly\r\n")
          : (m.direction_recv ? "a=recvonly\r\n" : "a=inactive\r\n");
      out += m.codec == VideoCodec::kH265
          ? ("a=rtpmap:" + vpt + " H265/90000\r\na=fmtp:" + vpt
              + " level-id=93;profile-id=1;tier-flag=0;tx-mode=SRST\r\n")
          : ("a=rtpmap:" + vpt + " H264/90000\r\na=fmtp:" + vpt
              + " level-asymmetry-allowed=1;packetization-mode=1;profile-level-id="
              + OrStr(m.h264_profile_level_id, "42e01f") + "\r\n");
      for (std::string_view fb : {"goog-remb", "transport-cc", "ccm fir", "nack", "nack pli"})
        out += "a=rtcp-fb:" + vpt + " " + std::string(fb) + "\r\n";
      if (m.has_rtx)
        out += "a=rtpmap:" + Ts(m.rtx_pt) + " rtx/90000\r\na=fmtp:" + Ts(m.rtx_pt) + " apt=" + vpt
            + "\r\n";
      if (m.has_flexfec)
        out += "a=rtpmap:" + Ts(m.flexfec_pt) + " " + OrStr(m.flexfec_subtype, "flexfec")
            + "/90000\r\na=fmtp:" + Ts(m.flexfec_pt) + " repair-window="
            + Ts(m.flexfec_repair_window_us ? m.flexfec_repair_window_us : 10'000'000) + "\r\n";
      const std::string sid = OrStr(m.stream_id, "rtc_stream"), tid = OrStr(m.track_id,
          "rtc_video0"), cn = OrStr(m.cname, "rtc");
      if (m.direction_send && !m.track_id.empty())
        out += "a=msid:" + sid + " " + tid + "\r\n";
      if (m.direction_send && m.primary_ssrc != 0) {
        const std::string ps = Ts(m.primary_ssrc);
        auto emit_ssrc = [&](uint32_t s, bool with_msid) {
          if (s != 0)
            out += "a=ssrc:" + Ts(s) + " cname:" + cn + "\r\n" + (with_msid ? "a=ssrc:" + Ts(s)
                + " msid:" + sid + " " + tid + "\r\n" : "");
        };
        if (m.has_rtx && m.primary_rtx_ssrc != 0)
          out += "a=ssrc-group:FID " + ps + " " + Ts(m.primary_rtx_ssrc) + "\r\n";
        if (m.has_flexfec && m.flexfec_ssrc != 0)
          out += "a=ssrc-group:FEC-FR " + ps + " " + Ts(m.flexfec_ssrc) + "\r\n";
        emit_ssrc(m.primary_ssrc, true), emit_ssrc(m.has_rtx ? m.primary_rtx_ssrc : 0, true);
        emit_ssrc(m.has_flexfec ? m.flexfec_ssrc : 0, false);
      }
      emit_cands();
    }
  }
  return out;
}
std::optional<PureVideoSdpDescription> PureVideoSdpDescription::Parse(std::string_view sdp_text,
    VideoCodec preferred_codec) {
  struct PtInfo {
    bool pm1 = false, cb = false;
    std::string plid;
    uint32_t rw = 0;
  };
  struct Scratch {
    std::string proto = "UDP/TLS/RTP/SAVPF", first_fmt = "96", flexfec_subtype = "flexfec";
    std::vector<uint8_t> h264_pts, h265_pts;
    std::map<uint8_t, PtInfo> pt_info;
    std::map<uint8_t, uint8_t> apt_rtx;
    std::optional<uint8_t> flexfec_pt;
    bool has_fid = false, saw_ext = false;
    RtpHeaderExtensionMap ext = RtpHeaderExtensionMap::Empty();
  };
  PureVideoSdpDescription out;
  std::vector<Scratch> scs;
  RtpHeaderExtensionMap sess_ext = RtpHeaderExtensionMap::Empty();
  bool saw_sess_ext = false, saw_active_vid = false, cur_rej_act = false, in_data = false;
  std::string tp_val[4]{"", "", "", "actpass"}, tp_fb[4];
  bool tp_set[4]{};
  size_t acc_m = 0;
  VideoMediaTrackDesc* cm = nullptr;
  Scratch* cs = nullptr;
  RejectedMediaDesc* crej = nullptr;
  auto parse_ext = [](std::string_view body, RtpHeaderExtensionMap* m) {
    auto id_t = NextWsToken(&body);
    uint16_t id = 0;
    const auto uri = NextWsToken(&body);
    if (!ParseUint16(id_t.substr(0, id_t.find('/')), &id) || id == 0 || id > 255 || uri.empty())
      return false;
    const auto eid = uint8_t(id);
    m->rid_id = (m->rid_id == eid) ? 0 : m->rid_id;
    m->repaired_rid_id = (m->repaired_rid_id == eid) ? 0 : m->repaired_rid_id;
    for (const auto& sp : kExtMapSpecs)
      m->*(sp.field) = (m->*(sp.field) == eid) ? 0 : m->*(sp.field);
    for (const auto& sp : kExtMapSpecs)
      if (sp.exact ? (uri == sp.token) : (uri.find(sp.token) != std::string_view::npos))
        return m->*(sp.field) = eid, true;
    return true;
  };
  auto set_tp = [&](int idx, std::string_view v) {
    if (v.empty())
      return;
    if (crej && cur_rej_act && tp_fb[idx].empty())
      tp_fb[idx] = std::string(v);
    else if (!crej && (!tp_set[idx] || acc_m <= 1))
      tp_val[idx] = std::string(v), tp_set[idx] = true;
  };
  for (size_t pos = 0; pos < sdp_text.size();) {
    const size_t nl = sdp_text.find('\n', pos);
    const size_t end = (nl == std::string_view::npos) ? sdp_text.size() : nl;
    auto line = sdp_text.substr(pos, end - pos);
    pos = (nl == std::string_view::npos) ? sdp_text.size() : nl + 1;
    if (!line.empty() && line.back() == '\r')
      line.remove_suffix(1);
    if (line.empty())
      continue;
    std::string_view rest = line;
    auto pfx = [&](std::string_view p) { return rest = line, ConsumePrefix(&rest, p); };
    if (pfx("m=")) {
      const auto kt = NextWsToken(&rest), pt = NextWsToken(&rest);
      const auto prt = NextWsToken(&rest), fmt = NextWsToken(&rest);
      cm = nullptr, cs = nullptr, crej = nullptr, cur_rej_act = in_data = false;
      if (kt == "video" && (fmt.empty() || pt != "0")) {
        saw_active_vid = true, ++acc_m, out.m_section_order.push_back(SMK::kVideo);
        cm = &out.video_m_sections.emplace_back(), cs = &scs.emplace_back();
        cs->ext = saw_sess_ext ? sess_ext : cs->ext, cs->saw_ext = saw_sess_ext;
        cs->proto = OrStr(prt, cs->proto), cs->first_fmt = OrStr(fmt, cs->first_fmt);
      } else if (kt == "application" && !fmt.empty() && pt != "0"
          && NormalizeFingerprintUpper(prt).find("SCTP") != std::string::npos
          && !out.data_m_section) {
        in_data = true, ++acc_m;
        uint16_t lp = 0;
        out.data_m_section = DataChannelMediaDesc{
            "1", uint16_t((ParseUint16(fmt, &lp) && lp > 0) ? lp : 5000u), 262144};
        out.m_section_order.push_back(SMK::kApplication);
      } else {
        const bool app = (kt == "application");
        out.m_section_order.push_back(SMK::kUnsupported);
        crej = &out.rejected_m_sections.emplace_back(RejectedMediaDesc{
            OrStr(kt, "audio"), OrStr(prt, app ? "UDP/DTLS/SCTP" : "UDP/TLS/RTP/SAVPF"), OrStr(fmt,
                app ? "webrtc-datachannel" : "0"), ""});
        cur_rej_act = (pt != "0");
      }
      continue;
    }
    if (crej && pfx("a=mid:")) {
      crej->mid = std::string(TrimAscii(rest));
      continue;
    }
    if (StartsWithIgnoreCase(line, "a=candidate:")) {
      if (!crej || cur_rej_act) {
        if (std::find(out.raw_candidate_lines.begin(), out.raw_candidate_lines.end(), line)
            == out.raw_candidate_lines.end())
          out.raw_candidate_lines.emplace_back(line);
        if (auto c = IceCandidate::FromSdpAttribute(line);
            c && std::none_of(out.candidates.begin(), out.candidates.end(), [&](const auto& e) {
              return e.address == c->address && e.type == c->type;
            }))
          out.candidates.push_back(*c);
      }
      continue;
    }
    if (pfx("a=ice-ufrag:"))
      set_tp(0, TrimAscii(rest));
    else if (pfx("a=ice-pwd:"))
      set_tp(1, TrimAscii(rest));
    else if (pfx("a=fingerprint:"))
      EqualsIgnoreCase(NextWsToken(&rest), "sha-256") ? set_tp(2, TrimAscii(rest)) : void();
    else if (pfx("a=setup:"))
      set_tp(3, TrimAscii(rest));
    else if (crej)
      continue;
    else if (line == "a=ice-lite")
      out.ice_params.ice_lite = true;
    else if (!cm && !in_data && pfx("a=extmap:"))
      saw_sess_ext |= parse_ext(rest, &sess_ext);
    else if (in_data && out.data_m_section) {
      uint16_t sp = 0;
      uint32_t mms = 0;
      if (pfx("a=mid:"))
        out.data_m_section->mid = std::string(TrimAscii(rest));
      else if ((pfx("a=sctp-port:") && ParseUint16(TrimAscii(rest), &sp) && sp > 0)
          || (pfx("a=sctpmap:") && ParseUint16(NextWsToken(&rest), &sp) && sp > 0))
        out.data_m_section->sctp_port = sp;
      else if (pfx("a=max-message-size:") && ParseUint32(TrimAscii(rest), &mms))
        out.data_m_section->max_message_size = mms;
    } else if (cm && cs) {
      if (pfx("a=mid:"))
        cm->mid = std::string(TrimAscii(rest));
      else if (line == "a=sendrecv" || line == "a=sendonly" || line == "a=recvonly"
          || line == "a=inactive") {
        cm->direction_send = (line == "a=sendrecv" || line == "a=sendonly");
        cm->direction_recv = (line == "a=sendrecv" || line == "a=recvonly");
      } else if (pfx("a=msid:")) {
        const auto s = NextWsToken(&rest), t = NextWsToken(&rest);
        cm->stream_id = OrStr(s, cm->stream_id), cm->track_id = OrStr(t, cm->track_id);
      } else if (pfx("a=extmap:"))
        cs->saw_ext |= parse_ext(rest, &cs->ext);
      else if (pfx("a=rtpmap:")) {
        uint16_t pt = 0;
        if (ParseUint16(NextWsToken(&rest), &pt) && pt <= 127) {
          const auto cstr = TrimAscii(rest);
          const auto bpt = uint8_t(pt);
          if (StartsWithIgnoreCase(cstr, "H264/90000"))
            cs->h264_pts.push_back(bpt);
          else if (StartsWithIgnoreCase(cstr, "H265/90000")
              || StartsWithIgnoreCase(cstr, "HEVC/90000"))
            cs->h265_pts.push_back(bpt);
          else if (StartsWithIgnoreCase(cstr, "FLEXFEC/90000"))
            cs->flexfec_pt = bpt, cs->flexfec_subtype = "flexfec";
          else if (StartsWithIgnoreCase(cstr, "FLEXFEC-03/90000") && !cs->flexfec_pt)
            cs->flexfec_pt = bpt, cs->flexfec_subtype = "flexfec-03";
        }
      } else if (pfx("a=fmtp:")) {
        uint16_t pt = 0, apt = 0;
        uint32_t rw = 0;
        if (ParseUint16(NextWsToken(&rest), &pt) && pt <= 127) {
          std::string lo(TrimAscii(rest));
          for (char& ch : lo)
            ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
          const std::string_view lsv(lo);
          auto get_kv = [&](std::string_view k) -> std::string_view {
            const size_t p = lsv.find(k);
            return p == std::string_view::npos ? std::string_view{}
                       : TrimAscii(lsv.substr(p + k.size(), lsv.find_first_of("; \t", p + k.size())
                        - (p + k.size())));
          };
          const auto bpt = uint8_t(pt);
          if (ParseUint16(get_kv("apt="), &apt) && apt <= 127)
            cs->apt_rtx[uint8_t(apt)] = bpt;
          auto& info = cs->pt_info[bpt];
          if (ParseUint32(get_kv("repair-window="), &rw) && rw > 0)
            info.rw = rw;
          const auto pl = get_kv("profile-level-id=");
          if (pl.size() == 6 && std::all_of(pl.begin(), pl.end(),
              [](unsigned char c) { return std::isxdigit(c); }))
            info.plid = std::string(pl);
          if (lsv.find("packetization-mode=1") != std::string_view::npos) {
            info.pm1 = true;
            for (std::string_view cb : {"42e0", "4200", "4280", "42c0"})
              info.cb |= (lsv.find(cb) != std::string_view::npos);
          }
        }
      } else if (const bool fid = pfx("a=ssrc-group:FID ");
                 fid || pfx("a=ssrc-group:FEC-FR ")) {
        uint32_t s1 = 0, s2 = 0;
        if (ParseUint32(NextWsToken(&rest), &s1) && ParseUint32(NextWsToken(&rest), &s2)) {
          if (fid && (!cs->has_fid || cm->primary_ssrc == s1))
            cm->primary_ssrc = s1, cm->primary_rtx_ssrc = s2, cs->has_fid = true;
          else if (!fid && (!cs->has_fid || cm->primary_ssrc == 0 || cm->primary_ssrc == s1))
            cm->primary_ssrc = s1, cm->flexfec_ssrc = s2;
        }
      } else if (cm->primary_ssrc == 0 && pfx("a=ssrc:"))
        ParseUint32(NextWsToken(&rest), &cm->primary_ssrc);
    }
  }
  out.ice_params = {OrStr(tp_val[0], tp_fb[0]), OrStr(tp_val[1], tp_fb[1]),
      out.ice_params.ice_lite};
  out.dtls_fingerprint_sha256 = OrStr(tp_val[2], tp_fb[2]);
  out.dtls_setup = (!tp_set[3] && !tp_fb[3].empty()) ? tp_fb[3] : tp_val[3];
  std::vector<VideoMediaTrackDesc> vids;
  std::vector<RejectedMediaDesc> rejs;
  size_t vi = 0, ri = 0;
  for (SMK& kind : out.m_section_order) {
    if (kind == SMK::kUnsupported) {
      if (ri < out.rejected_m_sections.size())
        rejs.push_back(std::move(out.rejected_m_sections[ri++]));
    } else if (kind == SMK::kVideo) {
      auto& m = out.video_m_sections[vi];
      auto& sc = scs[vi++];
      if (sc.h264_pts.empty() && sc.h265_pts.empty()) {
        kind = SMK::kUnsupported, rejs.push_back({"video", sc.proto, sc.first_fmt, m.mid});
        continue;
      }
      m.ext_map = sc.saw_ext ? sc.ext : (saw_sess_ext ? sess_ext : RtpHeaderExtensionMap::Empty());
      if ((preferred_codec == VideoCodec::kH265 && !sc.h265_pts.empty()) || sc.h264_pts.empty())
        m.codec = VideoCodec::kH265, m.video_pt = sc.h265_pts.front();
      else {
        m.codec = VideoCodec::kH264;
        int best = -1;
        for (uint8_t p : sc.h264_pts) {
          if (const int r = sc.pt_info[p].cb ? 2 : (sc.pt_info[p].pm1 ? 1 : 0); r > best)
            best = r, m.video_pt = p;
        }
        m.h264_profile_level_id = OrStr(sc.pt_info[m.video_pt].plid, m.h264_profile_level_id);
      }
      if ((m.has_rtx = sc.apt_rtx.count(m.video_pt) > 0))
        m.rtx_pt = sc.apt_rtx.at(m.video_pt);
      if ((m.has_flexfec = sc.flexfec_pt.has_value())) {
        m.flexfec_pt = *sc.flexfec_pt, m.flexfec_subtype = sc.flexfec_subtype;
        if (sc.pt_info[*sc.flexfec_pt].rw > 0)
          m.flexfec_repair_window_us = sc.pt_info[*sc.flexfec_pt].rw;
      }
      vids.push_back(std::move(m));
    }
  }
  out.video_m_sections = std::move(vids), out.rejected_m_sections = std::move(rejs);
  return ((saw_active_vid && out.video_m_sections.empty()) || (out.ice_params.ufrag.empty()
      && out.video_m_sections.empty() && !out.data_m_section)) ? std::nullopt
      : std::make_optional(std::move(out));
}

}  // namespace rtc
