#include "pc/dtls_srtp_transport.h"
#include "rtc_video_engine.hpp"

#include <algorithm>
#include <bitset>
#include <cctype>
#include <cstring>
#include <iomanip>
#include <limits>
#include <mutex>
#include <sstream>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include "modules/rtp_rtcp/byte_io.h"
#include "rtc_base/json_utils.h"
#include "rtc_base/logging.h"

namespace rtc {

void EnsureLibsrtpInitialized() {
  static std::once_flag once;
  std::call_once(once, []() {
    const srtp_err_status_t st = srtp_init();
    RTC_LOG(kInfo) << "libsrtp2 initialized (status=" << static_cast<int>(st)
                   << ")";
  });
}

// ======================= DtlsCertificate DTLS 证书管理 =======================

DtlsCertificate::DtlsCertificate(EVP_PKEY* pkey,
                                 X509* x509,
                                 std::string fingerprint)
    : pkey_(pkey), x509_(x509), fingerprint_(std::move(fingerprint)) {}

DtlsCertificate::~DtlsCertificate() {
  if (x509_ != nullptr) {
    X509_free(x509_);
  }
  if (pkey_ != nullptr) {
    EVP_PKEY_free(pkey_);
  }
}

std::string DtlsCertificate::ComputeX509Sha256Fingerprint(X509* cert) {
  if (cert == nullptr) {
    return "";
  }
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int md_len = 0;
  if (X509_digest(cert, EVP_sha256(), md, &md_len) != 1) {
    return "";
  }
  std::ostringstream oss;
  oss << std::uppercase << std::hex << std::setfill('0');
  for (unsigned int i = 0; i < md_len; ++i) {
    if (i > 0) {
      oss << ':';
    }
    oss << std::setw(2) << static_cast<int>(md[i]);
  }
  return oss.str();
}

std::shared_ptr<DtlsCertificate> DtlsCertificate::GenerateEcdsaP256() {
  EVP_PKEY* pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
  if (pkey == nullptr) {
    RTC_LOG(kError) << "OpenSSL EVP_PKEY_Q_keygen(EC P-256) failed";
    return nullptr;
  }

  X509* x509 = X509_new();
  if (x509 == nullptr) {
    EVP_PKEY_free(pkey);
    return nullptr;
  }
  X509_set_version(x509, 2);

  // RFC 5280 §4.1.2.2：生成随机正 64 位序列号，避免 Firefox 因自签证书相同序列号触发 SEC_ERROR_REUSED_ISSUER_AND_SERIAL。
  uint8_t serial_bytes[8]{};
  if (RAND_bytes(serial_bytes, sizeof(serial_bytes)) != 1) {
    X509_free(x509);
    EVP_PKEY_free(pkey);
    return nullptr;
  }
  serial_bytes[0] &= 0x7Fu;
  serial_bytes[0] |= 0x01u;
  BIGNUM* bn_serial = BN_bin2bn(serial_bytes, sizeof(serial_bytes), nullptr);
  if (bn_serial == nullptr ||
      BN_to_ASN1_INTEGER(bn_serial, X509_get_serialNumber(x509)) == nullptr) {
    BN_free(bn_serial);
    X509_free(x509);
    EVP_PKEY_free(pkey);
    return nullptr;
  }
  BN_free(bn_serial);

  X509_gmtime_adj(X509_get_notBefore(x509), -3600);
  X509_gmtime_adj(X509_get_notAfter(x509), 365L * 24 * 3600);
  X509_set_pubkey(x509, pkey);

  X509_NAME* name = X509_get_subject_name(x509);
  X509_NAME_add_entry_by_txt(
      name, "CN", MBSTRING_ASC,
      reinterpret_cast<const unsigned char*>("rtc-video-sdk"), -1, -1, 0);
  X509_set_issuer_name(x509, name);

  if (X509_sign(x509, pkey, EVP_sha256()) == 0) {
    X509_free(x509);
    EVP_PKEY_free(pkey);
    RTC_LOG(kError) << "OpenSSL X509_sign failed";
    return nullptr;
  }

  std::string fp = ComputeX509Sha256Fingerprint(x509);
  RTC_LOG(kInfo) << "Generated ephemeral ECDSA P-256 DTLS certificate (sha-256="
                 << fp.substr(0, 23) << "...)";
  return std::shared_ptr<DtlsCertificate>(
      new DtlsCertificate(pkey, x509, std::move(fp)));
}

// ======================= SrtpSessionPair SRTP 双工加解密会话 =======================

SrtpSessionPair::SrtpSessionPair() { EnsureLibsrtpInitialized(); }

SrtpSessionPair::~SrtpSessionPair() { Reset(); }

void SrtpSessionPair::Reset() {
  active_.store(false, std::memory_order_release);
  if (send_ctx_ != nullptr) {
    srtp_dealloc(send_ctx_);
    send_ctx_ = nullptr;
  }
  if (recv_ctx_ != nullptr) {
    srtp_dealloc(recv_ctx_);
    recv_ctx_ = nullptr;
  }
}

bool SrtpSessionPair::SetupKeys(SrtpCipherProfile profile,
                                ArrayView<const uint8_t> send_master_key_and_salt,
                                ArrayView<const uint8_t> recv_master_key_and_salt,
                                int encrypted_ext) {
  Reset();

  auto init_one = [profile, &encrypted_ext](srtp_t* out_ctx, srtp_ssrc_type_t ssrc_type,
                                            ArrayView<const uint8_t> key_salt) -> bool {
    srtp_policy_t policy{};
    std::memset(&policy, 0, sizeof(policy));
    if (profile == SrtpCipherProfile::kAeadAes128Gcm) {
      if (key_salt.size() != 28) {
        return false;
      }
      srtp_crypto_policy_set_aes_gcm_128_16_auth(&policy.rtp);
      srtp_crypto_policy_set_aes_gcm_128_16_auth(&policy.rtcp);
    } else {
      if (key_salt.size() != 30) {
        return false;
      }
      srtp_crypto_policy_set_aes_cm_128_hmac_sha1_80(&policy.rtp);
      srtp_crypto_policy_set_aes_cm_128_hmac_sha1_80(&policy.rtcp);
    }
    if (encrypted_ext) {
      policy.enc_xtn_hdr = &encrypted_ext;
      policy.enc_xtn_hdr_count = 1;
    }
    policy.ssrc.type = ssrc_type;
    policy.ssrc.value = 0;
    policy.key = const_cast<uint8_t*>(key_salt.data());
    policy.window_size = 1024;
    policy.allow_repeat_tx = 0;
    policy.next = nullptr;
    return srtp_create(out_ctx, &policy) == srtp_err_status_ok;
  };

  if (!init_one(&send_ctx_, ssrc_any_outbound, send_master_key_and_salt)) {
    Reset();
    return false;
  }
  if (!init_one(&recv_ctx_, ssrc_any_inbound, recv_master_key_and_salt)) {
    Reset();
    return false;
  }
  active_.store(true, std::memory_order_release);
  return true;
}

namespace {

size_t ProtectionTrailerSize(SrtpPacketType type) {
  // SRTCP 额外追加 32 位索引字段。
  return type == SrtpPacketType::kRtcp ? SRTP_MAX_TRAILER_LEN + 4
                                       : SRTP_MAX_TRAILER_LEN;
}

bool ValidSrtpSize(SrtpPacketType type, size_t size, size_t trailer_size) {
  const size_t header_size = type == SrtpPacketType::kRtcp ? 8 : 12;
  constexpr size_t kMaxLength = std::numeric_limits<int>::max();
  return size >= header_size && size <= kMaxLength - trailer_size;
}

// 持有可写报文存储区直至 ICE 发送或解密观察者回调返回。
class SrtpPacketStorage {
 public:
  SrtpPacketStorage(PacketSlabPool& pool, size_t capacity) {
    if (capacity <= kMaxSlabPacketCapacity - kDefaultSlabHeadroomBytes) {
      slab_ = pool.Acquire();
      bytes_ = MakeArrayView(slab_->MutableData(), slab_->Tailroom());
    } else {
      oversized_.resize(capacity);
      bytes_ = oversized_;
    }
  }

  ArrayView<uint8_t> bytes() const { return bytes_; }

 private:
  PacketSlabPool::PacketPtr slab_;
  std::vector<uint8_t> oversized_;
  ArrayView<uint8_t> bytes_;
};

bool ProtectVector(SrtpSessionPair& session, SrtpPacketType type,
                   std::vector<uint8_t>* packet) {
  const size_t trailer = ProtectionTrailerSize(type);
  if (!session.IsActive() || !packet ||
      !ValidSrtpSize(type, packet->size(), trailer)) {
    return false;
  }
  const size_t plaintext_size = packet->size();
  packet->resize(plaintext_size + trailer);
  const size_t size = session.Protect(type, *packet, plaintext_size);
  if (size == 0) {
    return false;
  }
  packet->resize(size);
  return true;
}

bool UnprotectVector(SrtpSessionPair& session, SrtpPacketType type,
                     std::vector<uint8_t>* packet) {
  if (!packet) {
    return false;
  }
  const size_t size = session.Unprotect(type, *packet);
  if (size == 0) {
    return false;
  }
  packet->resize(size);
  return true;
}

}  // namespace

size_t SrtpSessionPair::Protect(SrtpPacketType type, ArrayView<uint8_t> storage,
                                size_t plaintext_size) {
  const size_t trailer = ProtectionTrailerSize(type);
  if (!IsActive() || !ValidSrtpSize(type, plaintext_size, trailer) ||
      storage.size() < plaintext_size + trailer) {
    return 0;
  }
  int len = static_cast<int>(plaintext_size);
  const auto status = type == SrtpPacketType::kRtcp
                          ? srtp_protect_rtcp(send_ctx_, storage.data(), &len)
                          : srtp_protect(send_ctx_, storage.data(), &len);
  return status == srtp_err_status_ok ? static_cast<size_t>(len) : 0;
}

size_t SrtpSessionPair::Unprotect(SrtpPacketType type,
                                  ArrayView<uint8_t> packet) {
  if (!IsActive() || !ValidSrtpSize(type, packet.size(), 0)) {
    return 0;
  }
  int len = static_cast<int>(packet.size());
  const auto status = type == SrtpPacketType::kRtcp
                          ? srtp_unprotect_rtcp(recv_ctx_, packet.data(), &len)
                          : srtp_unprotect(recv_ctx_, packet.data(), &len);
  return status == srtp_err_status_ok ? static_cast<size_t>(len) : 0;
}

bool SrtpSessionPair::ProtectRtp(std::vector<uint8_t>* packet_buf) {
  return ProtectVector(*this, SrtpPacketType::kRtp, packet_buf);
}

bool SrtpSessionPair::ProtectRtcp(std::vector<uint8_t>* packet_buf) {
  return ProtectVector(*this, SrtpPacketType::kRtcp, packet_buf);
}

bool SrtpSessionPair::UnprotectRtp(std::vector<uint8_t>* packet_buf) {
  return UnprotectVector(*this, SrtpPacketType::kRtp, packet_buf);
}

bool SrtpSessionPair::UnprotectRtcp(std::vector<uint8_t>* packet_buf) {
  return UnprotectVector(*this, SrtpPacketType::kRtcp, packet_buf);
}

// ======================= DtlsSrtpTransport DTLS-SRTP 安全传输层 =======================

namespace {
int AlwaysVerifyPeerCertCallback(int /*preverify_ok*/, X509_STORE_CTX* /*ctx*/) {
  return 1;
}

int DgramBioWrite(BIO* bio, const char* in, int inl) {
  if (in == nullptr || inl <= 0) {
    return 0;
  }
  auto* ice = static_cast<IceTransportChannel*>(BIO_get_data(bio));
  if (ice == nullptr) {
    return -1;
  }
  BIO_clear_retry_flags(bio);
  const int sent = ice->SendPacket(MakeArrayView(
      reinterpret_cast<const uint8_t*>(in), static_cast<size_t>(inl)));
  return sent > 0 ? inl : -1;
}

long DgramBioCtrl(BIO* /*bio*/, int cmd, long /*num*/, void* /*ptr*/) {
  switch (cmd) {
    case BIO_CTRL_FLUSH:
      return 1;
    case BIO_CTRL_DGRAM_QUERY_MTU:
    case BIO_CTRL_DGRAM_GET_FALLBACK_MTU:
      return 1200;
    default:
      return 0;
  }
}

int DgramBioCreate(BIO* bio) {
  BIO_set_init(bio, 1);
  BIO_set_data(bio, nullptr);
  return 1;
}

int DgramBioDestroy(BIO* bio) {
  if (bio == nullptr) {
    return 0;
  }
  BIO_set_init(bio, 0);
  BIO_set_data(bio, nullptr);
  return 1;
}

BIO_METHOD* GetDgramWriteBioMethod() {
  static BIO_METHOD* method = []() {
    BIO_METHOD* m = BIO_meth_new(BIO_TYPE_DGRAM | BIO_TYPE_SOURCE_SINK,
                                 "rtc_dtls_dgram_wbio");
    BIO_meth_set_write(m, &DgramBioWrite);
    BIO_meth_set_ctrl(m, &DgramBioCtrl);
    BIO_meth_set_create(m, &DgramBioCreate);
    BIO_meth_set_destroy(m, &DgramBioDestroy);
    return m;
  }();
  return method;
}
}  // namespace

DtlsSrtpTransport::DtlsSrtpTransport(Clock* clock,
                                     TaskQueueBoost* network_queue,
                                     IceTransportChannel* ice_channel,
                                     std::shared_ptr<DtlsCertificate> local_cert,
                                     DtlsSrtpObserver* observer)
    : clock_(clock),
      network_queue_(network_queue),
      net_checker_(network_queue),
      ice_channel_(ice_channel),
      local_cert_(std::move(local_cert)),
      observer_(observer),
      dtls_app_rx_buf_(SSL3_RT_MAX_PLAIN_LENGTH, 0),
      safety_(PendingTaskSafetyFlag::CreateDetached()) {
  ssl_ctx_ = SSL_CTX_new(DTLS_method());
  if (ssl_ctx_ != nullptr && local_cert_) {
    SSL_CTX_set_min_proto_version(ssl_ctx_, DTLS1_2_VERSION);
    // RFC 8827 第 6.5 节：严禁握手后 DTLS 重协商（阻断绕过 SDP 指纹校验的证书替换攻击），并强制前向安全 ECDHE AEAD 套件。
    SSL_CTX_set_options(ssl_ctx_,
                        SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_cipher_list(
        ssl_ctx_,
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384");
    SSL_CTX_use_certificate(ssl_ctx_, local_cert_->x509());
    SSL_CTX_use_PrivateKey(ssl_ctx_, local_cert_->pkey());
    SSL_CTX_set_verify(ssl_ctx_,
                       SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       &AlwaysVerifyPeerCertCallback);
    SSL_CTX_set_tlsext_use_srtp(ssl_ctx_,
                                "SRTP_AEAD_AES_128_GCM:SRTP_AES128_CM_SHA1_80");
  }
}

DtlsSrtpTransport::~DtlsSrtpTransport() {
  network_queue_->Invoke([this]() {
    RTC_DCHECK_RUN_ON(&net_checker_);
    safety_.flag()->SetNotAlive();
    if (ssl_ && handshake_complete_.load(std::memory_order_relaxed)) {
      // 底层使用数据报 BIO，主动发送关闭通知后不阻塞等待对方应答。
      SSL_shutdown(ssl_);
    }
    ResetDtlsHandshakeState();
    srtp_.Reset();
    if (ssl_ctx_ != nullptr) {
      SSL_CTX_free(ssl_ctx_);
      ssl_ctx_ = nullptr;
    }
  });
}

void DtlsSrtpTransport::ResetDtlsHandshakeState() {
  ++timer_generation_;
  timer_scheduled_ = false;
  pending_dtls_packets_.clear();
  inbound_ssrcs_.clear();
  if (ssl_ != nullptr) {
    SSL_free(ssl_);
    ssl_ = nullptr;
  }
  read_bio_ = nullptr;
  write_bio_ = nullptr;
  handshake_started_ = false;
  handshake_complete_.store(false, std::memory_order_release);
  handshake_started_at_ = Timestamp::MinusInfinity();
}

void DtlsSrtpTransport::SetDtlsRoleAndRemoteFingerprint(DtlsRole role,
                                                        std::string expected_sha256_fp,
                                                        bool restart) {
  network_queue_->PostTask(SafeTask(safety_.flag(), [this, role, restart,
                                                     fp = std::move(expected_sha256_fp)]() mutable {
    RTC_DCHECK_RUN_ON(&net_checker_);
    if (handshake_started_ && (restart || role_ != role || expected_remote_fingerprint_ != fp)) {
      ResetDtlsHandshakeState();
      srtp_.Reset();
    }
    role_ = role;
    expected_remote_fingerprint_ = std::move(fp);
    StartHandshakeIfReady();
  }));
}

void DtlsSrtpTransport::SetRtpHeaderExtensionMap(
    const RtpHeaderExtensionMap& ext_map) {
  network_queue_->PostTask(SafeTask(safety_.flag(), [this, ext_map]() {
    RTC_DCHECK_RUN_ON(&net_checker_);
    rtp_ext_map_ = ext_map;
  }));
}

void DtlsSrtpTransport::StartHandshakeIfReady() {
  RTC_DCHECK_RUN_ON(&net_checker_);
  if (handshake_started_ || expected_remote_fingerprint_.empty() ||
      ssl_ctx_ == nullptr || !local_cert_ || ice_channel_ == nullptr) {
    return;
  }
  if (ice_channel_->state() != IceTransportState::kConnected &&
      ice_channel_->state() != IceTransportState::kCompleted) {
    return;
  }

  ssl_ = SSL_new(ssl_ctx_);
  if (ssl_ == nullptr) {
    return;
  }
  SSL_set_options(ssl_, SSL_OP_NO_QUERY_MTU);
  SSL_set_mtu(ssl_, 1200);
  DTLS_set_link_mtu(ssl_, 1200);

  read_bio_ = BIO_new(BIO_s_mem());
  write_bio_ = BIO_new(GetDgramWriteBioMethod());
  if (read_bio_ == nullptr || write_bio_ == nullptr) {
    if (read_bio_ != nullptr) BIO_free(read_bio_);
    if (write_bio_ != nullptr) BIO_free(write_bio_);
    read_bio_ = nullptr;
    write_bio_ = nullptr;
    SSL_free(ssl_);
    ssl_ = nullptr;
    return;
  }
  BIO_set_mem_eof_return(read_bio_, -1);
  BIO_set_data(write_bio_, ice_channel_);

  SSL_set_bio(ssl_, read_bio_, write_bio_);

  if (role_ == DtlsRole::kClient) {
    SSL_set_connect_state(ssl_);
  } else {
    SSL_set_accept_state(ssl_);
  }
  handshake_started_ = true;
  handshake_started_at_ = clock_->CurrentTime();
  RTC_LOG(kInfo) << "Starting DTLS 1.2 handshake (role="
                 << (role_ == DtlsRole::kClient ? "kClient" : "kServer") << ")";
  DriveDtlsHandshake();
  if (!pending_dtls_packets_.empty()) {
    auto queued = std::move(pending_dtls_packets_);
    pending_dtls_packets_.clear();
    const Timestamp now = clock_->CurrentTime();
    for (const auto& pkt : queued) {
      if (ssl_ == nullptr) {
        break;
      }
      ProcessDtlsDatagram(pkt, now);
    }
  }
}

void DtlsSrtpTransport::DriveDtlsHandshake() {
  RTC_DCHECK_RUN_ON(&net_checker_);
  if (ssl_ == nullptr || handshake_complete_.load(std::memory_order_relaxed)) {
    return;
  }

  ERR_clear_error();
  const int ret = SSL_do_handshake(ssl_);
  if (ret == 1) {
    X509* peer_cert = SSL_get1_peer_certificate(ssl_);
    if (peer_cert == nullptr) {
      RTC_LOG(kError) << "DTLS handshake missing peer X509 certificate";
      ResetDtlsHandshakeState();
      if (observer_ != nullptr) {
        observer_->OnDtlsSrtpError("Missing DTLS peer certificate");
      }
      return;
    }
    const std::string actual_fp =
        DtlsCertificate::ComputeX509Sha256Fingerprint(peer_cert);
    X509_free(peer_cert);

    auto normalize_fp = [](std::string s) {
      while (!s.empty() &&
             (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' ||
              s.front() == '\n')) {
        s.erase(s.begin());
      }
      while (!s.empty() &&
             (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' ||
              s.back() == '\n')) {
        s.pop_back();
      }
      std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::toupper(c));
      });
      return s;
    };
    if (normalize_fp(actual_fp) != normalize_fp(expected_remote_fingerprint_)) {
      RTC_LOG(kError) << "DTLS certificate fingerprint mismatch! actual="
                      << actual_fp
                      << " expected=" << expected_remote_fingerprint_;
      ResetDtlsHandshakeState();
      if (observer_ != nullptr) {
        observer_->OnDtlsSrtpError("DTLS certificate fingerprint mismatch");
      }
      return;
    }

    if (!ExportAndInstallSrtpKeys()) {
      RTC_LOG(kError) << "RFC 5764 DTLS-SRTP key export failed";
      ResetDtlsHandshakeState();
      if (observer_ != nullptr) {
        observer_->OnDtlsSrtpError("RFC 5764 SRTP key export failed");
      }
      return;
    }
    ++timer_generation_;
    timer_scheduled_ = false;
    SSL_set_mtu(ssl_, 1200);
    DTLS_set_link_mtu(ssl_, 1200);
    handshake_complete_.store(true, std::memory_order_release);
    RTC_LOG(kInfo) << "DTLS-SRTP handshake verified and SRTP keys installed";
    if (observer_ != nullptr) {
      observer_->OnDtlsSrtpHandshakeComplete();
    }
    return;
  }

  const int ssl_err = SSL_get_error(ssl_, ret);
  if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
    ScheduleDtlsRetransmitTimer();
  } else {
    RTC_LOG(kError) << "DTLS handshake fatal SSL error=" << ssl_err;
    ResetDtlsHandshakeState();
    if (observer_ != nullptr) {
      observer_->OnDtlsSrtpError("DTLS handshake fatal SSL error");
    }
  }
}

void DtlsSrtpTransport::ProcessDtlsDatagram(ArrayView<const uint8_t> packet,
                                            Timestamp receive_time) {
  RTC_DCHECK_RUN_ON(&net_checker_);
  if (read_bio_ == nullptr || ssl_ == nullptr || packet.empty()) {
    return;
  }
  (void)BIO_reset(read_bio_);
  BIO_set_mem_eof_return(read_bio_, -1);
  BIO_write(read_bio_, packet.data(), static_cast<int>(packet.size()));

  if (!handshake_complete_.load(std::memory_order_relaxed)) {
    DriveDtlsHandshake();
  }
  if (handshake_complete_.load(std::memory_order_relaxed) && ssl_ != nullptr) {
    // RFC 8261：按完整 DTLS 最大明文记录长度（16384B）读取应用数据记录，并在单数据报处理完毕后重置 read_bio_ 防止跨包粘连污染。
    while (ssl_ != nullptr) {
      ERR_clear_error();
      const int n = SSL_read(ssl_, dtls_app_rx_buf_.data(),
                             static_cast<int>(dtls_app_rx_buf_.size()));
      if (n <= 0) {
        const int ssl_err = SSL_get_error(ssl_, n);
        if (ssl_err == SSL_ERROR_ZERO_RETURN || ssl_err == SSL_ERROR_SSL) {
          const bool orderly_close = ssl_err == SSL_ERROR_ZERO_RETURN;
          if (orderly_close) {
            // RFC 5246 第 7.2.1 节要求收到关闭通知后回复并停止发送应用数据。
            SSL_shutdown(ssl_);
          }
          expected_remote_fingerprint_.clear();
          ResetDtlsHandshakeState();
          srtp_.Reset();
          if (observer_ != nullptr) {
            if (orderly_close) {
              observer_->OnDtlsSrtpClosed();
            } else {
              observer_->OnDtlsSrtpError("DTLS post-handshake fatal SSL error");
            }
          }
        }
        break;
      }
      if (observer_ != nullptr) {
        observer_->OnDtlsApplicationData(
            MakeArrayView(dtls_app_rx_buf_.data(), static_cast<size_t>(n)),
            receive_time);
      }
    }
  }

  if (read_bio_ != nullptr) {
    (void)BIO_reset(read_bio_);
    BIO_set_mem_eof_return(read_bio_, -1);
  }
}

void DtlsSrtpTransport::ScheduleDtlsRetransmitTimer() {
  RTC_DCHECK_RUN_ON(&net_checker_);
  if (ssl_ == nullptr || handshake_complete_.load(std::memory_order_relaxed)) {
    return;
  }
  constexpr TimeDelta kMaxHandshakeTimeout = TimeDelta::Seconds(15);
  if (handshake_started_at_.IsFinite() &&
      (clock_->CurrentTime() - handshake_started_at_) >= kMaxHandshakeTimeout) {
    RTC_LOG(kError) << "DTLS handshake exceeded 15s overall timeout";
    ResetDtlsHandshakeState();
    if (observer_ != nullptr) {
      observer_->OnDtlsSrtpError("DTLS handshake timed out");
    }
    return;
  }
  if (timer_scheduled_) {
    return;
  }
  timer_scheduled_ = true;
  const uint64_t gen = timer_generation_;
  struct timeval tv {};
  int64_t delay_us = 1'000'000;
  if (DTLSv1_get_timeout(ssl_, &tv) == 1) {
    delay_us = static_cast<int64_t>(tv.tv_sec) * 1'000'000 +
               static_cast<int64_t>(tv.tv_usec);
  }
  network_queue_->PostDelayedTask(
      SafeTask(safety_.flag(),
               [this, gen]() {
                 RTC_DCHECK_RUN_ON(&net_checker_);
                 if (gen != timer_generation_) {
                   return;
                 }
                 timer_scheduled_ = false;
                 if (ssl_ == nullptr ||
                     handshake_complete_.load(std::memory_order_relaxed)) {
                   return;
                 }
                 if (handshake_started_at_.IsFinite() &&
                     (clock_->CurrentTime() - handshake_started_at_) >=
                         TimeDelta::Seconds(15)) {
                   RTC_LOG(kError) << "DTLS handshake overall timeout";
                   ResetDtlsHandshakeState();
                   if (observer_ != nullptr) {
                     observer_->OnDtlsSrtpError("DTLS handshake timed out");
                   }
                   return;
                 }
                 ERR_clear_error();
                 if (DTLSv1_handle_timeout(ssl_) < 0) {
                   RTC_LOG(kError)
                       << "DTLS handshake retransmission limit exceeded";
                   ResetDtlsHandshakeState();
                   if (observer_ != nullptr) {
                     observer_->OnDtlsSrtpError("DTLS handshake timed out");
                   }
                   return;
                 }
                 ScheduleDtlsRetransmitTimer();
               }),
      TimeDelta::Micros(std::max<int64_t>(delay_us, 10'000)));
}

bool DtlsSrtpTransport::ExportAndInstallSrtpKeys() {
  const SRTP_PROTECTION_PROFILE* srtp_prof = SSL_get_selected_srtp_profile(ssl_);
  if (srtp_prof == nullptr) {
    return false;
  }

  SrtpCipherProfile cipher = SrtpCipherProfile::kAes128CmSha1_80;
  size_t key_len = 16;
  size_t salt_len = 14;
  if (srtp_prof->id == SRTP_AEAD_AES_128_GCM) {
    cipher = SrtpCipherProfile::kAeadAes128Gcm;
    key_len = 16;
    salt_len = 12;
  } else if (srtp_prof->id == SRTP_AES128_CM_SHA1_80) {
    cipher = SrtpCipherProfile::kAes128CmSha1_80;
    key_len = 16;
    salt_len = 14;
  } else {
    return false;
  }

  const size_t total_export = 2 * (key_len + salt_len);
  std::vector<uint8_t> material(total_export, 0);
  static constexpr const char kLabel[] = "EXTRACTOR-dtls_srtp";
  if (SSL_export_keying_material(ssl_, material.data(), material.size(), kLabel,
                                 sizeof(kLabel) - 1, nullptr, 0, 0) != 1) {
    OPENSSL_cleanse(material.data(), material.size());
    return false;
  }

  std::vector<uint8_t> client_key_salt(key_len + salt_len);
  std::vector<uint8_t> server_key_salt(key_len + salt_len);
  std::memcpy(client_key_salt.data(), material.data(), key_len);
  std::memcpy(server_key_salt.data(), material.data() + key_len, key_len);
  std::memcpy(client_key_salt.data() + key_len, material.data() + 2 * key_len,
              salt_len);
  std::memcpy(server_key_salt.data() + key_len,
              material.data() + 2 * key_len + salt_len, salt_len);

  inbound_ssrcs_.clear();
  RTC_LOG(kInfo) << "Negotiated DTLS-SRTP profile=" << srtp_prof->name;
  const bool ok =
      (role_ == DtlsRole::kClient)
          ? srtp_.SetupKeys(cipher, client_key_salt, server_key_salt,
                            rtp_ext_map_.encrypt_audio_level ? rtp_ext_map_.audio_level_id : 0)
          : srtp_.SetupKeys(cipher, server_key_salt, client_key_salt,
                            rtp_ext_map_.encrypt_audio_level ? rtp_ext_map_.audio_level_id : 0);
  OPENSSL_cleanse(material.data(), material.size());
  OPENSSL_cleanse(client_key_salt.data(), client_key_salt.size());
  OPENSSL_cleanse(server_key_salt.data(), server_key_salt.size());
  return ok;
}

void DtlsSrtpTransport::OnLocalCandidateGathered(
    const IceCandidate& candidate) {
  std::function<void(const IceCandidate&)> cb;
  {
    std::lock_guard<std::mutex> lk(candidate_cb_mu_);
    cb = on_candidate_gathered_;
  }
  if (cb) {
    cb(candidate);
  }
}

void DtlsSrtpTransport::OnIceTransportStateChanged(IceTransportState state) {
  RTC_DCHECK_RUN_ON(&net_checker_);
  if (state == IceTransportState::kConnected ||
      state == IceTransportState::kCompleted) {
    StartHandshakeIfReady();
  }
  if (observer_ != nullptr) {
    observer_->OnIceTransportState(state);
  }
}

void DtlsSrtpTransport::OnIcePacketReceived(ArrayView<const uint8_t> packet,
                                            Timestamp receive_time) {
  RTC_DCHECK_RUN_ON(&net_checker_);
  if (packet.empty()) {
    return;
  }

  if (packet[0] >= 20 && packet[0] <= 63) {
    if (!handshake_started_) {
      StartHandshakeIfReady();
    }
    if (!handshake_started_) {
      if (pending_dtls_packets_.size() < 8) {
        pending_dtls_packets_.emplace_back(packet.begin(), packet.end());
      }
      return;
    }
    ProcessDtlsDatagram(packet, receive_time);
    return;
  }

  if ((packet[0] & 0xC0) != 0x80 || !srtp_.IsActive()) {
    return;
  }
  const bool rtcp = IsRtcpPacketWire(packet);
  const auto type = rtcp ? SrtpPacketType::kRtcp : SrtpPacketType::kRtp;
  if (!ValidSrtpSize(type, packet.size(), 0)) {
    return;
  }
  const uint32_t ssrc = ReadBigEndian32(packet.data() + (rtcp ? 4 : 8));
  if (inbound_ssrcs_.find(ssrc) == inbound_ssrcs_.end() &&
      inbound_ssrcs_.size() >= kMaxInboundSsrcs) {
    return;
  }

  SrtpPacketStorage storage(*packet_pool_, packet.size());
  auto wire = storage.bytes().subview(0, packet.size());
  std::memcpy(wire.data(), packet.data(), wire.size());
  const size_t size = srtp_.Unprotect(type, wire);
  if (size == 0) {
    return;
  }
  inbound_ssrcs_.insert(ssrc);
  if (observer_ != nullptr) {
    const auto plaintext = wire.subview(0, size);
    if (rtcp) {
      observer_->OnDecryptedRtcpPacket(plaintext, receive_time);
    } else {
      RtpPacket pkt;
      if (pkt.Parse(plaintext, rtp_ext_map_)) {
        observer_->OnDecryptedRtpPacket(pkt, receive_time);
      }
    }
  }
}

bool DtlsSrtpTransport::SendRtpPacket(const RtpPacket& packet) {
  RTC_DCHECK_RUN_ON(&net_checker_);
  constexpr auto type = SrtpPacketType::kRtp;
  const size_t trailer = ProtectionTrailerSize(type);
  const size_t size = packet.SerializedSize();
  if (!srtp_.IsActive() || !ValidSrtpSize(type, size, trailer)) {
    return false;
  }
  SrtpPacketStorage storage(*packet_pool_, size + trailer);
  const auto wire = storage.bytes();
  const size_t written = packet.SerializeTo(wire.data(), size);
  const size_t protected_size = srtp_.Protect(type, wire, written);
  return protected_size > 0 &&
         ice_channel_->SendPacket(wire.subview(0, protected_size)) > 0;
}

bool DtlsSrtpTransport::SendRtcpPacket(ArrayView<const uint8_t> compound_rtcp) {
  RTC_DCHECK_RUN_ON(&net_checker_);
  constexpr auto type = SrtpPacketType::kRtcp;
  const size_t trailer = ProtectionTrailerSize(type);
  if (!srtp_.IsActive() || !ValidSrtpSize(type, compound_rtcp.size(), trailer)) {
    return false;
  }
  SrtpPacketStorage storage(*packet_pool_, compound_rtcp.size() + trailer);
  const auto wire = storage.bytes();
  std::memcpy(wire.data(), compound_rtcp.data(), compound_rtcp.size());
  const size_t protected_size = srtp_.Protect(type, wire, compound_rtcp.size());
  return protected_size > 0 &&
         ice_channel_->SendPacket(wire.subview(0, protected_size)) > 0;
}

bool DtlsSrtpTransport::SendDtlsApplicationData(
    ArrayView<const uint8_t> payload) {
  RTC_DCHECK_RUN_ON(&net_checker_);
  if (!handshake_complete_.load(std::memory_order_acquire) || ssl_ == nullptr ||
      payload.empty()) {
    return false;
  }
  ERR_clear_error();
  return SSL_write(ssl_, payload.data(), static_cast<int>(payload.size())) > 0;
}

// ======================= RtpDemuxer RTP 解复用器 =======================

bool RtpDemuxer::AddSink(const RtpDemuxCriteria& criteria,
                         RtpPacketSinkInterface* sink) {
  if (sink == nullptr) {
    return false;
  }
  if (!criteria.mid.empty()) {
    sink_by_mid_[criteria.mid] = sink;
  }
  if (!criteria.rsid.empty()) {
    sink_by_rsid_[criteria.rsid] = sink;
  }
  for (uint32_t ssrc : criteria.ssrcs) {
    sink_by_ssrc_[ssrc] = sink;
  }
  return true;
}

void RtpDemuxer::RemoveSink(const RtpPacketSinkInterface* sink) {
  for (auto it = sink_by_ssrc_.begin(); it != sink_by_ssrc_.end();) {
    if (it->second == sink) {
      it = sink_by_ssrc_.erase(it);
    } else {
      ++it;
    }
  }
  for (auto it = sink_by_mid_.begin(); it != sink_by_mid_.end();) {
    if (it->second == sink) {
      it = sink_by_mid_.erase(it);
    } else {
      ++it;
    }
  }
  for (auto it = sink_by_rsid_.begin(); it != sink_by_rsid_.end();) {
    if (it->second == sink) {
      it = sink_by_rsid_.erase(it);
    } else {
      ++it;
    }
  }
  if (default_sink_ == sink) {
    default_sink_ = nullptr;
  }
}

RtpPacketSinkInterface* RtpDemuxer::ResolveSink(const RtpPacket& packet) {
  auto bind_ssrc = [this](uint32_t ssrc, RtpPacketSinkInterface* sink) {
    if (sink_by_ssrc_.find(ssrc) != sink_by_ssrc_.end() ||
        sink_by_ssrc_.size() < 64) {
      sink_by_ssrc_[ssrc] = sink;
    }
  };
  if (packet.rid().has_value()) {
    const auto it = sink_by_rsid_.find(*packet.rid());
    if (it != sink_by_rsid_.end()) {
      bind_ssrc(packet.ssrc(), it->second);
      return it->second;
    }
  }
  if (packet.repaired_rid().has_value()) {
    const auto it = sink_by_rsid_.find(*packet.repaired_rid());
    if (it != sink_by_rsid_.end()) {
      bind_ssrc(packet.ssrc(), it->second);
      return it->second;
    }
  }
  // RFC 8843 §9.2：BUNDLE 解复用优先匹配 RTP 头部 MID 扩展并动态更新 SSRC 绑定表。
  if (packet.mid().has_value()) {
    const auto it = sink_by_mid_.find(*packet.mid());
    if (it != sink_by_mid_.end()) {
      bind_ssrc(packet.ssrc(), it->second);
      return it->second;
    }
  }
  const auto ssrc_it = sink_by_ssrc_.find(packet.ssrc());
  if (ssrc_it != sink_by_ssrc_.end()) {
    return ssrc_it->second;
  }
  return default_sink_;
}

bool RtpDemuxer::OnRtpPacket(const RtpPacket& packet, Timestamp receive_time) {
  RtpPacketSinkInterface* sink = ResolveSink(packet);
  if (sink == nullptr) {
    return false;
  }
  sink->OnRtpPacket(packet, receive_time);
  return true;
}

// ======================= PureVideoSdpDescription 音视频 SDP 序列化与解析 =======================

RtpHeaderExtensionMap RtpMediaTrackDesc::ExtensionsFor(bool sending) const {
  if (sending ? !direction_send : !direction_recv) {
    return RtpHeaderExtensionMap::Empty();
  }
  auto map = ext_map;
  auto filter = [&](uint8_t& id) {
    const auto it = ext_directions.find(id);
    if (it != ext_directions.end() &&
        (it->second == "inactive" || it->second == (sending ? "recvonly" : "sendonly"))) {
      id = 0;
    }
  };
  filter(map.absolute_send_time_id);
  filter(map.mid_id);
  filter(map.audio_level_id);
  filter(map.playout_delay_id);
  filter(map.dependency_descriptor_id);
  filter(map.transport_sequence_number_id);
  if (!feedback.count("transport-cc")) {
    map.transport_sequence_number_id = 0;
  }
  return map;
}

std::vector<SdpMediaLine> PureVideoSdpDescription::ReadMediaLines(std::string_view text) {
  std::vector<SdpMediaLine> lines;
  std::istringstream in{std::string(text)};
  std::string line;
  while (std::getline(in, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.rfind("m=", 0) == 0) {
      auto& m = lines.emplace_back();
      std::istringstream media(line.substr(2));
      std::string port;
      media >> m.kind >> port >> m.proto;
      m.zero_port = port == "0";
    } else if (!lines.empty()) {
      auto& m = lines.back();
      if (line.rfind("a=mid:", 0) == 0) {
        m.mid = line.substr(6);
      } else if (line == "a=bundle-only") {
        m.bundle_only = true;
      } else if (line == "a=rtcp-mux") {
        m.rtcp_mux = true;
      } else if (line == "a=rtcp-mux-only") {
        m.rtcp_mux_only = true;
      }
    }
  }
  return lines;
}

std::string PureVideoSdpDescription::Serialize() const {
  std::ostringstream sdp;
  sdp << "v=0\r\n"
      << "o=- " << session_id << " " << session_version
      << " IN IP4 127.0.0.1\r\n"
      << "s=-\r\n"
      << "t=0 0\r\n";

  // 按 RFC 3264 规范保持 m= 媒体段与 BUNDLE 顺序一致。
  std::vector<SdpMediaKind> order = m_section_order;
  if (order.empty()) {
    for (size_t i = 0; i < video_m_sections.size(); ++i) {
      order.push_back(SdpMediaKind::kVideo);
    }
    if (audio_m_section)
      order.push_back(SdpMediaKind::kAudio);
    if (data_m_section.has_value()) {
      order.push_back(SdpMediaKind::kApplication);
    }
  }

  std::vector<std::string> bundled;
  for (const auto& mid : bundle_mids) {
    if ((audio_m_section && audio_m_section->mid == mid) ||
        (data_m_section && data_m_section->mid == mid) ||
        std::any_of(video_m_sections.begin(), video_m_sections.end(),
                    [&](const auto& m) { return m.mid == mid; })) {
      bundled.push_back(mid);
    }
  }
  if (!bundled.empty()) {
    sdp << "a=group:BUNDLE";
    for (const auto& mid : bundled) {
      sdp << " " << mid;
    }
    sdp << "\r\n";
  }
  if (extmap_allow_mixed) {
    sdp << "a=extmap-allow-mixed\r\n";
  }

  if (!ice_options.empty()) {
    sdp << "a=ice-options:";
    for (auto it = ice_options.begin(); it != ice_options.end(); ++it) {
      sdp << (it == ice_options.begin() ? "" : " ") << *it;
    }
    sdp << "\r\n";
  }

  // RFC 9429 第 5.2.1、5.3.1 节允许将共享属性提升到会话级，供各媒体段继承。
  const bool shared_transport = bundled.size() > 1;
  auto write_credentials = [&]() {
    sdp << "a=ice-ufrag:" << ice_params.ufrag << "\r\n"
        << "a=ice-pwd:" << ice_params.pwd << "\r\n"
        << "a=fingerprint:sha-256 " << dtls_fingerprint_sha256 << "\r\n"
        << "a=setup:" << dtls_setup << "\r\n";
  };
  if (shared_transport) {
    write_credentials();
  }

  // 单传输模式下，初次提出的附加段只允许捆绑，后续描述沿用已协商的传输。
  auto is_secondary = [&](const std::string& mid) {
    return !bundled.empty() && mid != bundled.front() &&
           std::find(bundled.begin(), bundled.end(), mid) != bundled.end();
  };
  auto write_transport = [&](const std::string& mid) {
    sdp << "c=IN IP4 0.0.0.0\r\na=mid:" << mid << "\r\n";
    if (is_secondary(mid)) {
      if (initial_bundle && session_type == "offer") {
        sdp << "a=bundle-only\r\n";
      }
      return;
    }
    if (!shared_transport) {
      write_credentials();
    }
    if (!tls_id.empty()) {
      sdp << "a=tls-id:" << tls_id << "\r\n";
    }
    if (!video_m_sections.empty() || audio_m_section || bundle_rtcp_mux) {
      sdp << "a=rtcp-mux\r\n";
      if (rtcp_mux_only) {
        sdp << "a=rtcp-mux-only\r\n";
      }
    }
    for (const auto& c : candidates) {
      sdp << "a=" << c.ToSdpAttribute() << "\r\n";
    }
  };
  auto port = [&](const std::string& mid) {
    return session_type == "offer" && initial_bundle && is_secondary(mid) ? 0 : 9;
  };

  std::string wms_streams = "*";
  if (!video_m_sections.empty() && !video_m_sections.front().stream_id.empty()) {
    wms_streams = " " + video_m_sections.front().stream_id;
  } else {
    wms_streams = " *";
  }
  sdp << "a=msid-semantic: WMS" << wms_streams << "\r\n";

  if (ice_params.ice_lite) {
    sdp << "a=ice-lite\r\n";
  }

  size_t vid_idx = 0;
  size_t rej_idx = 0;
  bool data_emitted = false;
  for (SdpMediaKind kind : order) {
    if (kind == SdpMediaKind::kUnsupported) {
      if (rej_idx >= rejected_m_sections.size()) {
        continue;
      }
      const auto& rm = rejected_m_sections[rej_idx++];
      sdp << "m=" << (rm.kind.empty() ? "audio" : rm.kind) << " 0 "
          << (rm.proto.empty() ? "UDP/TLS/RTP/SAVPF" : rm.proto) << " "
          << (rm.fmt.empty() ? "0" : rm.fmt) << "\r\n"
          << "c=IN IP4 0.0.0.0\r\n";
      if (!rm.mid.empty()) {
        sdp << "a=mid:" << rm.mid << "\r\n";
      }
      continue;
    }
    if (kind == SdpMediaKind::kAudio && audio_m_section) {
      const auto& a = *audio_m_section;
      sdp << "m=audio " << port(a.mid) << " UDP/TLS/RTP/SAVPF";
      for (int pt : a.pts)
        sdp << " " << pt;
      sdp << "\r\n";
      write_transport(a.mid);
      sdp << a.Attributes();
      continue;
    }
    if (kind == SdpMediaKind::kApplication) {
      if (!data_m_section.has_value() || data_emitted) {
        sdp << "m=application 0 UDP/DTLS/SCTP webrtc-datachannel\r\n"
            << "c=IN IP4 0.0.0.0\r\n";
        continue;
      }
      data_emitted = true;
      const auto& dm = *data_m_section;
      sdp << "m=application " << port(dm.mid) << " UDP/DTLS/SCTP webrtc-datachannel\r\n";
      write_transport(dm.mid);
      sdp << "a=sctp-port:" << dm.sctp_port << "\r\n"
          << "a=max-message-size:" << dm.max_message_size << "\r\n";
      continue;
    }

    if (vid_idx >= video_m_sections.size()) {
      // RFC 3264 §6：Answer 中的 m= 行总数必须严格与 Offer 一致，超出单流能力的附加视频轨输出端口 0 拒绝行。
      sdp << "m=video 0 UDP/TLS/RTP/SAVPF 96\r\n"
          << "c=IN IP4 0.0.0.0\r\n";
      continue;
    }
    const auto& m = video_m_sections[vid_idx++];
    sdp << "m=video " << port(m.mid) << " UDP/TLS/RTP/SAVPF " << static_cast<int>(m.video_pt);
    if (m.has_rtx) {
      sdp << " " << static_cast<int>(m.rtx_pt);
    }
    if (m.has_flexfec) {
      sdp << " " << static_cast<int>(m.flexfec_pt);
    }
    sdp << "\r\n";
    write_transport(m.mid);
    if (m.rtcp_rsize) {
      sdp << "a=rtcp-rsize\r\n";
    }

    auto write_ext = [&](uint8_t id, std::string_view uri) {
      if (id == 0) {
        return;
      }
      sdp << "a=extmap:" << static_cast<int>(id);
      const auto direction = m.ext_directions.find(id);
      if (direction != m.ext_directions.end()) {
        sdp << "/" << direction->second;
      }
      sdp << " " << uri << "\r\n";
    };
    write_ext(m.ext_map.transport_sequence_number_id,
              "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01");
    write_ext(m.ext_map.absolute_send_time_id,
              "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time");
    write_ext(m.ext_map.mid_id, "urn:ietf:params:rtp-hdrext:sdes:mid");
    write_ext(m.ext_map.playout_delay_id,
              "http://www.webrtc.org/experiments/rtp-hdrext/playout-delay");
    write_ext(m.ext_map.dependency_descriptor_id,
              "urn:rtc-sdk:rtp-hdrext:compact-frame-dependency-01");

    if (m.direction_send && m.direction_recv) {
      sdp << "a=sendrecv\r\n";
    } else if (m.direction_send) {
      sdp << "a=sendonly\r\n";
    } else if (m.direction_recv) {
      sdp << "a=recvonly\r\n";
    } else {
      sdp << "a=inactive\r\n";
    }

    const int vpt = static_cast<int>(m.video_pt);
    if (m.codec == VideoCodec::kH265) {
      sdp << "a=rtpmap:" << vpt << " H265/90000\r\n"
          << "a=fmtp:" << vpt
          << " level-id=93;profile-id=1;tier-flag=0;tx-mode=SRST\r\n";
    } else {
      // 默认使用 Constrained Baseline Profile 3.1（42e01f），若对端 Offer 协商了特定 profile-level-id 则按 RFC 6184 回显匹配值。
      const std::string& plid =
          m.h264_profile_level_id.empty() ? "42e01f" : m.h264_profile_level_id;
      sdp << "a=rtpmap:" << vpt << " H264/90000\r\n"
          << "a=fmtp:" << vpt
          << " level-asymmetry-allowed=1;packetization-mode="
          << (m.h264_single_nalu ? 0 : 1) << ";profile-level-id=" << plid << "\r\n";
    }
    for (const auto& fb : m.feedback) {
      sdp << "a=rtcp-fb:" << vpt << " " << fb << "\r\n";
    }

    if (m.has_rtx) {
      const int rpt = static_cast<int>(m.rtx_pt);
      sdp << "a=rtpmap:" << rpt << " rtx/90000\r\n"
          << "a=fmtp:" << rpt << " apt=" << vpt << "\r\n";
    }
    if (m.has_flexfec) {
      const int fpt = static_cast<int>(m.flexfec_pt);
      const std::string& fec_name =
          m.flexfec_subtype.empty() ? "flexfec" : m.flexfec_subtype;
      const uint32_t rw_us =
          m.flexfec_repair_window_us > 0 ? m.flexfec_repair_window_us : 10'000'000;
      sdp << "a=rtpmap:" << fpt << " " << fec_name << "/90000\r\n"
          << "a=fmtp:" << fpt << " repair-window=" << rw_us << "\r\n";
    }

    const std::string stream_id = m.stream_id.empty() ? "rtc_stream" : m.stream_id;
    const std::string track_id = m.track_id.empty() ? "rtc_video0" : m.track_id;
    const std::string cname = m.cname.empty() ? "rtc" : m.cname;

    if (m.direction_send && !m.track_id.empty()) {
      sdp << "a=msid:" << stream_id << " " << track_id << "\r\n";
    }
    if (m.direction_send && m.primary_ssrc != 0) {
      if (m.has_rtx && m.primary_rtx_ssrc != 0) {
        sdp << "a=ssrc-group:FID " << m.primary_ssrc << " "
            << m.primary_rtx_ssrc << "\r\n";
      }
      if (m.has_flexfec && m.flexfec_ssrc != 0) {
        sdp << "a=ssrc-group:FEC-FR " << m.primary_ssrc << " "
            << m.flexfec_ssrc << "\r\n";
      }
      sdp << "a=ssrc:" << m.primary_ssrc << " cname:" << cname << "\r\n"
          << "a=ssrc:" << m.primary_ssrc << " msid:" << stream_id << " "
          << track_id << "\r\n";
      if (m.has_rtx && m.primary_rtx_ssrc != 0) {
        sdp << "a=ssrc:" << m.primary_rtx_ssrc << " cname:" << cname << "\r\n"
            << "a=ssrc:" << m.primary_rtx_ssrc << " msid:" << stream_id << " "
            << track_id << "\r\n";
      }
      if (m.has_flexfec && m.flexfec_ssrc != 0) {
        sdp << "a=ssrc:" << m.flexfec_ssrc << " cname:" << cname << "\r\n";
      }
    }
  }
  return sdp.str();
}

std::optional<PureVideoSdpDescription> PureVideoSdpDescription::Parse(std::string_view sdp_text,
                                                                      VideoCodec preferred_codec,
                                                                      bool enable_datachannel,
                                                                      const AudioConfig* audio,
                                                                      bool enable_video) {
  struct MSectionCodecScratch {
    std::string proto = "UDP/TLS/RTP/SAVPF";
    std::string first_fmt = "96";
    std::bitset<128> offered_pts;
    std::bitset<128> rtx_pts;
    std::vector<uint8_t> h264_pts;
    std::map<uint8_t, std::string> packetization_modes;
    std::map<uint8_t, std::string> pt_to_profile_level_id;
    std::vector<uint8_t> h265_pts;
    std::map<uint8_t, uint8_t> apt_to_rtx_pt;
    std::optional<uint8_t> flexfec_pt;
    std::string flexfec_subtype = "flexfec";
    std::map<uint8_t, uint32_t> pt_to_repair_window_us;
    bool has_fid_primary = false;
    bool saw_extmap = false;
    std::optional<uint32_t> tias_bps;
    std::optional<uint32_t> as_kbps;
    std::map<std::string, std::set<std::string>> feedback;
    RtpHeaderExtensionMap parsed_ext_map{0, 0, 0, 0, 0, 0, 0};
  };

  auto trim_ws = [](std::string_view sv) -> std::string {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) {
      sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) {
      sv.remove_suffix(1);
    }
    return std::string(sv);
  };

  PureVideoSdpDescription out;
  out.media_lines = ReadMediaLines(sdp_text);
  out.extmap_allow_mixed = false;
  out.ice_options.clear();
  bool session_send = true;
  bool session_recv = true;
  MSectionCodecScratch audio_scratch;
  auto apply_limits = [&](RtpMediaTrackDesc& media, const MSectionCodecScratch& sc) {
    // RFC 9429 §5.10：媒体级 TIAS 优先，AS 扣除 RTCP 和包头预算。
    media.max_send_rate = out.session_limit;
    if (sc.tias_bps)
      media.max_send_rate = std::min(out.session_limit, DataRate::BitsPerSec(*sc.tias_bps));
    else if (sc.as_kbps)
      media.max_send_rate = std::min(out.session_limit,
                                     DataRate::BitsPerSec(*sc.as_kbps * 950LL - 16000));
  };
  std::map<uint8_t, std::string> session_ext_directions;
  std::vector<MSectionCodecScratch> scratches;
  RtpHeaderExtensionMap session_ext_map{0, 0, 0, 0, 0, 0, 0};
  bool saw_session_extmap = false;
  bool saw_any_active_video_m = false;

  // 先按媒体段分别保存传输参数，确定支持的编解码器和 BUNDLE 代表段后再选取。
  struct TransportAttributes {
    std::string ufrag;
    std::string pwd;
    std::string fingerprint;
    std::string setup;
    std::string tls_id;
    std::vector<std::string> candidates;
  };
  TransportAttributes session;
  std::vector<TransportAttributes> transports(out.media_lines.size());

  std::istringstream iss{std::string(sdp_text)};
  std::string line;
  VideoMediaTrackDesc* cur_m = nullptr;
  MSectionCodecScratch* cur_scratch = nullptr;
  RejectedMediaDesc* cur_rejected = nullptr;
  AudioMediaTrackDesc* cur_audio = nullptr;
  bool in_data_m = false;
  bool require_sctp_port = false;
  bool saw_sctp_port = false;
  bool saw_max_message_size = false;

  auto parse_extmap_line = [](std::string_view ext_body, RtpHeaderExtensionMap* target_map,
                              std::map<uint8_t, std::string>* directions) {
    const size_t sp = ext_body.find(' ');
    if (sp == std::string_view::npos) {
      return false;
    }
    std::string_view id_part = ext_body.substr(0, sp);
    const size_t slash = id_part.find('/');
    std::string_view direction;
    if (slash != std::string_view::npos) {
      direction = id_part.substr(slash + 1);
      if (direction != "sendonly" && direction != "recvonly" && direction != "sendrecv" &&
          direction != "inactive") {
        return false;
      }
      id_part = id_part.substr(0, slash);
    }
    uint16_t ext_id = 0;
    if (!ParseUint16(id_part, &ext_id) || ext_id == 0 || ext_id > 255) {
      return false;
    }
    std::string_view uri = ext_body.substr(sp + 1);
    while (!uri.empty() && uri.front() == ' ') {
      uri.remove_prefix(1);
    }
    constexpr std::string_view prefix="urn:ietf:params:rtp-hdrext:encrypt ";
    const bool encrypted=uri.substr(0,prefix.size())==prefix;
    if(encrypted) uri.remove_prefix(prefix.size());
    const size_t trailing_sp = uri.find(' ');
    const bool vad_off = trailing_sp != std::string_view::npos &&
                         uri.substr(trailing_sp + 1) == "vad=off";
    if (trailing_sp != std::string_view::npos) {
      uri = uri.substr(0, trailing_sp);
    }

    const uint8_t eid = static_cast<uint8_t>(ext_id);
    if (direction.empty()) {
      directions->erase(eid);
    } else {
      (*directions)[eid] = std::string(direction);
    }
    auto clear_conflicting_id = [eid](RtpHeaderExtensionMap* m) {
      if (m->transport_sequence_number_id == eid) {
        m->transport_sequence_number_id = 0;
      }
      if (m->absolute_send_time_id == eid) {
        m->absolute_send_time_id = 0;
      }
      if (m->audio_level_id == eid)
        m->audio_level_id = 0;
      if (m->mid_id == eid) {
        m->mid_id = 0;
      }
      if (m->rid_id == eid) {
        m->rid_id = 0;
      }
      if (m->repaired_rid_id == eid) {
        m->repaired_rid_id = 0;
      }
      if (m->playout_delay_id == eid) {
        m->playout_delay_id = 0;
      }
      if (m->dependency_descriptor_id == eid) {
        m->dependency_descriptor_id = 0;
      }
    };

    if (uri == "urn:ietf:params:rtp-hdrext:ssrc-audio-level") {
      clear_conflicting_id(target_map);
      target_map->audio_level_id = eid;
      target_map->encrypt_audio_level = encrypted;
      target_map->audio_level_vad = !vad_off;
    } else if (encrypted)
      return false;
    else if (uri.find("transport-wide-cc-extensions-01") != std::string_view::npos) {
      clear_conflicting_id(target_map);
      target_map->transport_sequence_number_id = eid;
    } else if (uri.find("abs-send-time") != std::string_view::npos) {
      clear_conflicting_id(target_map);
      target_map->absolute_send_time_id = eid;
    } else if (uri == "urn:ietf:params:rtp-hdrext:sdes:mid") {
      clear_conflicting_id(target_map);
      target_map->mid_id = eid;
    } else if (uri.find("playout-delay") != std::string_view::npos) {
      clear_conflicting_id(target_map);
      target_map->playout_delay_id = eid;
    } else if (uri.find("compact-frame-dependency-01") != std::string_view::npos) {
      clear_conflicting_id(target_map);
      target_map->dependency_descriptor_id = eid;
    }
    return true;
  };

  auto record_candidate_line = [&](const std::string& cand_line) {
    if (std::find(out.raw_candidate_lines.begin(), out.raw_candidate_lines.end(),
                  cand_line) == out.raw_candidate_lines.end()) {
      out.raw_candidate_lines.push_back(cand_line);
    }
    if (auto c = IceCandidate::FromSdpAttribute(cand_line)) {
      const bool dup = std::any_of(
          out.candidates.begin(), out.candidates.end(),
          [&c](const IceCandidate& existing) {
            return existing.address == c->address && existing.type == c->type;
          });
      if (!dup) {
        out.candidates.push_back(*c);
      }
    }
  };

  while (std::getline(iss, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.empty()) {
      continue;
    }

    if (out.m_section_order.empty()) {
      if (line.rfind("a=group:BUNDLE ", 0) == 0) {
        // 只有一个 ICE/DTLS 传输，不能把多个独立分组拼成一个。
        if (!out.bundle_mids.empty()) {
          return std::nullopt;
        }
        std::istringstream group(line.substr(15));
        std::string mid;
        while (group >> mid) {
          out.bundle_mids.push_back(mid);
        }
        continue;
      }
      if (line == "a=sendrecv" || line == "a=sendonly" || line == "a=recvonly" ||
          line == "a=inactive") {
        session_send = line == "a=sendrecv" || line == "a=sendonly";
        session_recv = line == "a=sendrecv" || line == "a=recvonly";
        continue;
      }
    }
    if (line.rfind("a=ice-options:", 0) == 0) {
      std::istringstream options(line.substr(14));
      std::string option;
      while (options >> option) {
        if (option == "trickle" || option == "ice2") {
          out.ice_options.insert(option);
        }
      }
      continue;
    }
    if (line == "a=extmap-allow-mixed") {
      out.extmap_allow_mixed = true;
      continue;
    }
    if (line.rfind("m=", 0) == 0) {
      cur_audio = nullptr;
      const auto& entry = out.media_lines[out.m_section_order.size()];
      if ((entry.bundle_only &&
           (!entry.zero_port || std::find(out.bundle_mids.begin(), out.bundle_mids.end(),
                                          entry.mid) == out.bundle_mids.end())) ||
          (entry.rtcp_mux_only && !entry.rtcp_mux)) {
        return std::nullopt;
      }
    }
    if (line.rfind("m=video ", 0) == 0) {
      in_data_m = false;
      cur_rejected = nullptr;
      std::istringstream vms(line.substr(8));
      std::string port_tok;
      std::string proto_tok;
      std::string fmt_tok;
      uint16_t port = 0;
      if (!(vms >> port_tok >> proto_tok >> fmt_tok) ||
          !ParseUint16(port_tok, &port)) {
        return std::nullopt;
      }
      if (!enable_video || (port == 0 && !out.media_lines[out.m_section_order.size()].bundle_only) ||
          proto_tok != "UDP/TLS/RTP/SAVPF") {
        cur_m = nullptr;
        cur_scratch = nullptr;
        out.m_section_order.push_back(SdpMediaKind::kUnsupported);
        out.rejected_m_sections.push_back(
            RejectedMediaDesc{"video", proto_tok, fmt_tok, ""});
        cur_rejected = &out.rejected_m_sections.back();
        continue;
      }
      saw_any_active_video_m = true;
      out.m_section_order.push_back(SdpMediaKind::kVideo);
      out.video_m_sections.emplace_back();
      scratches.emplace_back();
      cur_m = &out.video_m_sections.back();
      cur_m->rtcp_rsize = false;
      cur_m->ext_directions = session_ext_directions;
      cur_scratch = &scratches.back();
      if (saw_session_extmap) {
        // RFC 8285 第 5 节：媒体段默认继承会话级 a=extmap 映射，并允许媒体级同名或同 ID 属性覆写。
        cur_scratch->parsed_ext_map = session_ext_map;
        cur_scratch->saw_extmap = true;
      }
      if (!proto_tok.empty()) {
        cur_scratch->proto = proto_tok;
      }
      cur_scratch->first_fmt = fmt_tok;
      do {
        uint16_t pt = 0;
        if (!ParseUint16(fmt_tok, &pt) || pt > 127) {
          return std::nullopt;
        }
        // RFC 5761 第 4 节：复用端口时避开可能与 RTCP 混淆的负载类型。
        if (pt < 64 || pt > 95) {
          cur_scratch->offered_pts.set(pt);
        }
      } while (vms >> fmt_tok);
      // 媒体段继承会话方向，段内显式属性优先。
      cur_m->direction_send = session_send;
      cur_m->direction_recv = session_recv;
      continue;
    }
    if (line.rfind("m=application ", 0) == 0) {
      cur_m = nullptr;
      cur_scratch = nullptr;
      cur_rejected = nullptr;
      in_data_m = false;
      // 解析 RFC 8841 `m=application <port> UDP/DTLS/SCTP webrtc-datachannel`
      // 及旧版草案 `m=application <port> DTLS/SCTP <sctp-port>`。
      std::istringstream ms(line.substr(14));
      std::string port_tok;
      std::string proto_tok;
      std::string fmt_tok;
      uint16_t port = 0;
      if ((ms >> port_tok >> proto_tok >> fmt_tok) && ParseUint16(port_tok, &port) &&
          (port > 0 || out.media_lines[out.m_section_order.size()].bundle_only)) {
        std::string proto_upper = proto_tok;
        std::transform(proto_upper.begin(), proto_upper.end(),
                       proto_upper.begin(), [](unsigned char c) {
                         return static_cast<char>(std::toupper(c));
                       });
        uint16_t legacy_port = 0;
        const bool legacy = proto_upper == "DTLS/SCTP" &&
                            ParseUint16(fmt_tok, &legacy_port) && legacy_port > 0;
        const bool modern = proto_upper == "UDP/DTLS/SCTP" &&
                            fmt_tok == "webrtc-datachannel";
        if (enable_datachannel && (legacy || modern) && !out.data_m_section.has_value()) {
          DataChannelMediaDesc ddesc;
          require_sctp_port = modern;
          ddesc.sctp_port = legacy_port;
          ddesc.max_message_size = 65536;  // RFC 8841 第 6 节的接收缺省值。
          out.data_m_section = ddesc;
          out.m_section_order.push_back(SdpMediaKind::kApplication);
          in_data_m = true;
          continue;
        }
      }
      out.m_section_order.push_back(SdpMediaKind::kUnsupported);
      out.rejected_m_sections.push_back(
          RejectedMediaDesc{"application",
                            proto_tok.empty() ? "UDP/DTLS/SCTP" : proto_tok,
                            fmt_tok.empty() ? "webrtc-datachannel" : fmt_tok,
                            ""});
      cur_rejected = &out.rejected_m_sections.back();
      continue;
    }
    if (line.rfind("m=", 0) == 0) {
      // 其余媒体段按原顺序保留，不支持的段用零端口拒绝。
      cur_m = nullptr;
      cur_scratch = nullptr;
      in_data_m = false;
      std::istringstream oms(line.substr(2));
      std::string kind_tok;
      std::string port_tok;
      std::string proto_tok;
      std::string fmt_tok;
      oms >> kind_tok >> port_tok >> proto_tok >> fmt_tok;
      const auto& entry = out.media_lines[out.m_section_order.size()];
      if (kind_tok == "audio" && audio && audio->direction != RTC_AUDIO_DISABLED &&
          !out.audio_m_section && proto_tok == "UDP/TLS/RTP/SAVPF" &&
          (!entry.zero_port || entry.bundle_only)) {
        cur_rejected = nullptr;
        cur_audio = &out.audio_m_section.emplace();
        cur_scratch = &audio_scratch;
        cur_audio->mid = entry.mid;
        cur_audio->direction_send = session_send;
        cur_audio->direction_recv = session_recv;
        cur_audio->rtcp_rsize = false;
        cur_audio->ext_map = session_ext_map;
        cur_audio->ext_directions = session_ext_directions;
        cur_audio->feedback.clear();
        cur_audio->packet_ms = audio->packet_ms;
        do {
          uint16_t pt = 0;
          if (!ParseUint16(fmt_tok, &pt) || pt > 127)
            return std::nullopt;
          cur_audio->pts.push_back(pt);
        } while (oms >> fmt_tok);
        out.m_section_order.push_back(SdpMediaKind::kAudio);
        continue;
      }
      out.m_section_order.push_back(SdpMediaKind::kUnsupported);
      out.rejected_m_sections.push_back(RejectedMediaDesc{
          kind_tok.empty() ? "audio" : kind_tok,
          proto_tok.empty() ? "UDP/TLS/RTP/SAVPF" : proto_tok,
          fmt_tok.empty() ? "0" : fmt_tok, ""});
      cur_rejected = &out.rejected_m_sections.back();
      continue;
    }

    const size_t count = out.m_section_order.size();
    auto& transport = count == 0 ? session : transports[count - 1];
    if (line.rfind("b=", 0) == 0) {
      const auto colon = line.find(':', 2);
      uint32_t value = 0;
      if (colon == std::string::npos || colon == 2 ||
          !ParseUint32(trim_ws(std::string_view(line).substr(colon + 1)), &value)) {
        return std::nullopt;
      }
      const auto type = std::string_view(line).substr(2, colon - 2);
      if (count == 0 && type == "CT") {
        out.session_limit = DataRate::KilobitsPerSec(value);
      } else if (type == "RS" || type == "RR") {
        RtcpBandwidth* rtcp = !count ? &out.session_rtcp : cur_audio ? &cur_audio->rtcp
                                                               : cur_m ? &cur_m->rtcp : nullptr;
        if (rtcp)
          (type == "RS" ? rtcp->sender_bps : rtcp->receiver_bps) = value;
      } else if (cur_scratch && type == "TIAS") {
        cur_scratch->tias_bps = value;
      } else if (cur_scratch && type == "AS") {
        cur_scratch->as_kbps = value;
      }
    } else if (line.rfind("a=tls-id:", 0) == 0 && count != 0) {
      const auto id = trim_ws(std::string_view(line).substr(9));
      if (id.size() < 20 || id.size() > 255 ||
          id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                               "0123456789+/-_") != std::string::npos) {
        return std::nullopt;
      }
      transport.tls_id = id;
    } else if (line == "a=ice-lite" && count == 0) {
      out.ice_params.ice_lite = true;
    } else if (line.rfind("a=ice-ufrag:", 0) == 0) {
      transport.ufrag = trim_ws(std::string_view(line).substr(12));
    } else if (line.rfind("a=ice-pwd:", 0) == 0) {
      transport.pwd = trim_ws(std::string_view(line).substr(10));
    } else if (line.rfind("a=fingerprint:", 0) == 0) {
      const size_t sp = line.find(' ', 14);
      if (sp != std::string::npos) {
        std::string hash_alg = line.substr(14, sp - 14);
        std::transform(hash_alg.begin(), hash_alg.end(), hash_alg.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (hash_alg == "sha-256") {
          transport.fingerprint = trim_ws(std::string_view(line).substr(sp + 1));
        }
      }
    } else if (line.rfind("a=setup:", 0) == 0) {
      transport.setup = trim_ws(std::string_view(line).substr(8));
    } else if (line.rfind("a=candidate:", 0) == 0 && count != 0) {
      transport.candidates.push_back(line);
    } else if (cur_audio) {
      if (line.rfind("a=extmap:", 0) == 0)
        parse_extmap_line(std::string_view(line).substr(9), &cur_audio->ext_map,
                          &cur_audio->ext_directions);
      else
        cur_audio->ParseAttribute(line);
    } else if (cur_rejected) {
      if (line.rfind("a=mid:", 0) == 0) {
        cur_rejected->mid = trim_ws(std::string_view(line).substr(6));
      }
    } else if (line.rfind("a=extmap:", 0) == 0 && cur_m == nullptr && !in_data_m) {
      if (parse_extmap_line(std::string_view(line).substr(9), &session_ext_map,
                            &session_ext_directions)) {
        saw_session_extmap = true;
      }
    } else if (in_data_m && out.data_m_section.has_value()) {
      if (line.rfind("a=mid:", 0) == 0) {
        out.data_m_section->mid = trim_ws(std::string_view(line).substr(6));
      } else if (line.rfind("a=sctp-port:", 0) == 0) {
        const std::string value = trim_ws(std::string_view(line).substr(12));
        uint16_t sp = 0;
        if (saw_sctp_port || (value.size() > 1 && value[0] == '0') ||
            !ParseUint16(value, &sp)) {
          return std::nullopt;
        }
        saw_sctp_port = true;
        out.data_m_section->sctp_port = sp;
      } else if (!require_sctp_port && line.rfind("a=sctpmap:", 0) == 0) {
        const std::string_view rest = std::string_view(line).substr(10);
        const size_t space = rest.find(' ');
        const std::string_view port_part =
            (space == std::string_view::npos) ? rest : rest.substr(0, space);
        uint16_t sp = 5000;
        if (ParseUint16(port_part, &sp) && sp > 0) {
          out.data_m_section->sctp_port = sp;
        }
      } else if (line.rfind("a=max-message-size:", 0) == 0) {
        // RFC 8841 §6：max-message-size=0 为合法值，代表不限制最大消息字节数。
        uint32_t mms = 0;
        if (saw_max_message_size ||
            !ParseUint32(trim_ws(std::string_view(line).substr(19)), &mms)) {
          return std::nullopt;
        }
        saw_max_message_size = true;
        out.data_m_section->max_message_size = mms;
      }
    } else if (cur_m != nullptr && cur_scratch != nullptr) {
      if (line.rfind("a=mid:", 0) == 0) {
        cur_m->mid = trim_ws(std::string_view(line).substr(6));
      } else if (line == "a=sendrecv") {
        cur_m->direction_send = true;
        cur_m->direction_recv = true;
      } else if (line == "a=sendonly") {
        cur_m->direction_send = true;
        cur_m->direction_recv = false;
      } else if (line == "a=recvonly") {
        cur_m->direction_send = false;
        cur_m->direction_recv = true;
      } else if (line == "a=inactive") {
        cur_m->direction_send = false;
        cur_m->direction_recv = false;
      } else if (line == "a=rtcp-rsize") {
        cur_m->rtcp_rsize = true;
      } else if (line.rfind("a=rtcp-fb:", 0) == 0) {
        const size_t sp = line.find(' ', 10);
        if (sp != std::string::npos) {
          const auto parameter = trim_ws(std::string_view(line).substr(sp + 1));
          if (cur_m->feedback.count(parameter) || parameter.rfind("trr-int ", 0) == 0) {
            cur_scratch->feedback[line.substr(10, sp - 10)].insert(parameter);
          }
        }
      } else if (line.rfind("a=msid:", 0) == 0) {
        std::istringstream ms(line.substr(7));
        ms >> cur_m->stream_id >> cur_m->track_id;
      } else if (line.rfind("a=extmap:", 0) == 0) {
        if (parse_extmap_line(std::string_view(line).substr(9), &cur_scratch->parsed_ext_map,
                              &cur_m->ext_directions)) {
          cur_scratch->saw_extmap = true;
        }
      } else if (line.rfind("a=rtpmap:", 0) == 0) {
        const std::string_view rest = std::string_view(line).substr(9);
        const size_t sp = rest.find(' ');
        uint16_t pt = 0;
        if (sp != std::string_view::npos &&
            ParseUint16(rest.substr(0, sp), &pt) && pt <= 127) {
          if (!cur_scratch->offered_pts.test(pt)) {
            continue;
          }
          std::string codec_part = trim_ws(rest.substr(sp + 1));
          std::transform(codec_part.begin(), codec_part.end(),
                         codec_part.begin(), [](unsigned char c) {
                           return static_cast<char>(std::toupper(c));
                         });
          if (codec_part == "H264/90000") {
            cur_scratch->h264_pts.push_back(static_cast<uint8_t>(pt));
          } else if (codec_part == "H265/90000" ||
                     codec_part == "HEVC/90000") {
            cur_scratch->h265_pts.push_back(static_cast<uint8_t>(pt));
          } else if (codec_part == "RTX/90000") {
            cur_scratch->rtx_pts.set(pt);
          } else if (codec_part == "FLEXFEC/90000") {
            cur_scratch->flexfec_pt = static_cast<uint8_t>(pt);
            cur_scratch->flexfec_subtype = "flexfec";
          } else if (codec_part == "FLEXFEC-03/90000") {
            if (!cur_scratch->flexfec_pt.has_value()) {
              cur_scratch->flexfec_pt = static_cast<uint8_t>(pt);
              cur_scratch->flexfec_subtype = "flexfec-03";
            }
          }
        }
      } else if (line.rfind("a=fmtp:", 0) == 0) {
        const std::string_view rest = std::string_view(line).substr(7);
        const size_t sp = rest.find(' ');
        uint16_t pt = 0;
        if (sp != std::string_view::npos &&
            ParseUint16(rest.substr(0, sp), &pt) && pt <= 127) {
          if (!cur_scratch->offered_pts.test(pt)) {
            continue;
          }
          // 独立解析分号分隔的参数，避免将 x-apt 或 mode=10 误认为精确匹配。
          const auto payload_type = static_cast<uint8_t>(pt);
          std::istringstream params{std::string(rest.substr(sp + 1))};
          std::string param;
          while (std::getline(params, param, ';')) {
            const auto eq = param.find('=');
            if (eq == std::string::npos) {
              continue;
            }
            std::transform(param.begin(), param.end(), param.begin(),
                           [](unsigned char c) { return std::tolower(c); });
            const auto name = trim_ws(std::string_view(param).substr(0, eq));
            const auto value = trim_ws(std::string_view(param).substr(eq + 1));
            if (name == "apt") {
              uint16_t assoc = 0;
              if (ParseUint16(value, &assoc) && assoc <= 127 && assoc != pt) {
                cur_scratch->apt_to_rtx_pt[static_cast<uint8_t>(assoc)] =
                    payload_type;
              }
            } else if (name == "repair-window") {
              uint32_t rw = 0;
              if (ParseUint32(value, &rw) && rw > 0) {
                cur_scratch->pt_to_repair_window_us[payload_type] = rw;
              }
            } else if (name == "profile-level-id" && value.size() == 6 &&
                       std::all_of(value.begin(), value.end(), [](unsigned char c) {
                         return std::isxdigit(c);
                       })) {
              cur_scratch->pt_to_profile_level_id[payload_type] = value;
            } else if (name == "packetization-mode") {
              cur_scratch->packetization_modes[payload_type] = value;
            }
          }
        }
      } else if (line.rfind("a=ssrc-group:FID ", 0) == 0) {
        std::istringstream fg(line.substr(17));
        uint32_t s1 = 0;
        uint32_t s2 = 0;
        if (fg >> s1 >> s2) {
          if (!cur_scratch->has_fid_primary || cur_m->primary_ssrc == s1) {
            cur_m->primary_ssrc = s1;
            cur_m->primary_rtx_ssrc = s2;
            cur_scratch->has_fid_primary = true;
          }
        }
      } else if (line.rfind("a=ssrc-group:FEC-FR ", 0) == 0) {
        std::istringstream fg(line.substr(20));
        uint32_t s1 = 0;
        uint32_t s2 = 0;
        if (fg >> s1 >> s2) {
          if (!cur_scratch->has_fid_primary || cur_m->primary_ssrc == 0 ||
              cur_m->primary_ssrc == s1) {
            cur_m->primary_ssrc = s1;
            cur_m->flexfec_ssrc = s2;
          }
        }
      } else if (line.rfind("a=ssrc:", 0) == 0 && cur_m->primary_ssrc == 0) {
        std::istringstream sg(line.substr(7));
        sg >> cur_m->primary_ssrc;
      }
    }
  }

  if (require_sctp_port && !saw_sctp_port) {
    return std::nullopt;
  }

  // 过滤无 H.264/H.265 负载类型的 m=video 段（如纯 VP8/VP9/AV1 视频段），绝不凭空伪造 PT=96 H.264！
  std::vector<VideoMediaTrackDesc> valid_video_sections;
  std::vector<SdpMediaKind> rebuilt_order;
  std::vector<RejectedMediaDesc> rebuilt_rejected;
  size_t orig_vid_idx = 0;
  size_t orig_rej_idx = 0;
  for (SdpMediaKind kind : out.m_section_order) {
    if (kind == SdpMediaKind::kUnsupported) {
      rebuilt_order.push_back(SdpMediaKind::kUnsupported);
      if (orig_rej_idx < out.rejected_m_sections.size()) {
        rebuilt_rejected.push_back(std::move(out.rejected_m_sections[orig_rej_idx++]));
      }
      continue;
    }
    if (kind == SdpMediaKind::kApplication) {
      rebuilt_order.push_back(SdpMediaKind::kApplication);
      continue;
    }
    if (kind == SdpMediaKind::kAudio) {
      auto& a = *out.audio_m_section;
      if (!a.ValidRtxMapping())
        return std::nullopt;
      apply_limits(a, audio_scratch);
      if (a.Select(*audio))
        rebuilt_order.push_back(kind);
      else {
        rebuilt_order.push_back(SdpMediaKind::kUnsupported);
        rebuilt_rejected.push_back(
            {"audio", "UDP/TLS/RTP/SAVPF", std::to_string(a.pts.front()), a.mid});
        out.audio_m_section.reset();
      }
      continue;
    }
    const size_t vi = orig_vid_idx++;
    auto& m = out.video_m_sections[vi];
    const auto& sc = scratches[vi];
    apply_limits(m, sc);
    for (const auto& [apt, rtx] : sc.apt_to_rtx_pt)
      if (sc.rtx_pts.test(rtx) && (!sc.offered_pts.test(apt) || sc.rtx_pts.test(apt)))
        return std::nullopt;
    // RFC 6184 第 8.1 节：未提供打包模式时只允许单 NAL，模式 2 不受支持。
    std::optional<uint8_t> chosen_h264_pt;
    int best_score = -1;
    for (uint8_t pt : sc.h264_pts) {
      const auto mode = sc.packetization_modes.find(pt);
      if (mode != sc.packetization_modes.end() &&
          mode->second != "0" && mode->second != "1") {
        continue;
      }
      const bool single = mode == sc.packetization_modes.end() || mode->second == "0";
      const auto profile = sc.pt_to_profile_level_id.find(pt);
      const bool baseline = profile != sc.pt_to_profile_level_id.end() &&
                            profile->second.compare(0, 2, "42") == 0;
      const int score = single ? 0 : (baseline ? 2 : 1);
      if (score > best_score) {
        best_score = score;
        chosen_h264_pt = pt;
        m.h264_single_nalu = single;
      }
    }
    if (!chosen_h264_pt && sc.h265_pts.empty()) {
      rebuilt_order.push_back(SdpMediaKind::kUnsupported);
      rebuilt_rejected.push_back(
          RejectedMediaDesc{"video", sc.proto, sc.first_fmt, m.mid});
      continue;
    }
    if (sc.saw_extmap) {
      m.ext_map = sc.parsed_ext_map;
    } else if (saw_session_extmap) {
      m.ext_map = session_ext_map;
    } else {
      // RFC 8285 第 6 节：对端未提供任何 a=extmap 时禁止在 Answer 中单方面注入未协商的头部扩展。
      m.ext_map = RtpHeaderExtensionMap::Empty();
    }

    if (preferred_codec == VideoCodec::kH265 && !sc.h265_pts.empty()) {
      m.codec = VideoCodec::kH265;
      m.video_pt = sc.h265_pts.front();
    } else if (chosen_h264_pt) {
      m.codec = VideoCodec::kH264;
      m.video_pt = *chosen_h264_pt;
      const auto plid_it = sc.pt_to_profile_level_id.find(m.video_pt);
      if (plid_it != sc.pt_to_profile_level_id.end()) {
        m.h264_profile_level_id = plid_it->second;
      }
    } else {
      m.codec = VideoCodec::kH265;
      m.video_pt = sc.h265_pts.front();
    }

    m.feedback.clear();
    for (const auto& [target, parameters] : sc.feedback) {
      if (target == "*" || target == std::to_string(m.video_pt)) {
        for (const auto& parameter : parameters) {
          uint32_t interval = 0;
          if (parameter.rfind("trr-int ", 0) == 0) {
            if (ParseUint32(parameter.substr(8), &interval))
              m.rtcp.trr_int_ms = std::max(m.rtcp.trr_int_ms, interval);
          } else {
            m.feedback.insert(parameter);
          }
        }
      }
    }
    const auto rtx_it = sc.apt_to_rtx_pt.find(m.video_pt);
    if (rtx_it != sc.apt_to_rtx_pt.end() && sc.rtx_pts.test(rtx_it->second)) {
      m.has_rtx = true;
      m.rtx_pt = rtx_it->second;
    } else {
      m.has_rtx = false;
    }

    if (sc.flexfec_pt.has_value()) {
      m.has_flexfec = true;
      m.flexfec_pt = *sc.flexfec_pt;
      m.flexfec_subtype = sc.flexfec_subtype;
      const auto rw_it = sc.pt_to_repair_window_us.find(*sc.flexfec_pt);
      if (rw_it != sc.pt_to_repair_window_us.end()) {
        m.flexfec_repair_window_us = rw_it->second;
      }
    } else {
      m.has_flexfec = false;
    }

    rebuilt_order.push_back(SdpMediaKind::kVideo);
    valid_video_sections.push_back(std::move(m));
  }
  out.video_m_sections = std::move(valid_video_sections);
  out.m_section_order = std::move(rebuilt_order);
  out.rejected_m_sections = std::move(rebuilt_rejected);

  if (saw_any_active_video_m && out.video_m_sections.empty() && !out.audio_m_section &&
      !out.data_m_section) {
    return std::nullopt;
  }

  // 单传输模式优先使用首个可用媒体段所在组的代表段。
  const auto& order = out.m_section_order;
  auto position = [&](SdpMediaKind kind) {
    return static_cast<size_t>(std::find(order.begin(), order.end(), kind) - order.begin());
  };
  const size_t video = position(SdpMediaKind::kVideo);
  const size_t data = position(SdpMediaKind::kApplication);
  const auto sound = position(SdpMediaKind::kAudio);
  size_t selected = std::min({video, data, sound});
  if (selected < order.size()) {
    const auto& group = out.bundle_mids;
    const auto bundled = [&](size_t i) {
      return i < order.size() &&
             std::find(group.begin(), group.end(), out.media_lines[i].mid) != group.end();
    };
    if (bundled(selected)) {
      for (auto i : {video, data, sound}) {
        if (bundled(i) && std::find(group.begin(), group.end(), out.media_lines[i].mid) <
                              std::find(group.begin(), group.end(), out.media_lines[selected].mid))
          selected = i;
      }
    }
    // 兼容只在音频代表段中提供共享传输参数的对端，不合并其他独立传输的候选。
    if (bundled(selected) && transports[selected].ufrag.empty() && session.ufrag.empty()) {
      for (size_t i = 0; i < order.size(); ++i) {
        if (out.media_lines[i].mid == group.front() && !out.media_lines[i].zero_port) {
          selected = i;
          break;
        }
      }
    }
  }
  const auto& primary = selected < order.size() ? transports[selected] : session;
  out.ice_params.ufrag = primary.ufrag.empty() ? session.ufrag : primary.ufrag;
  out.ice_params.pwd = primary.pwd.empty() ? session.pwd : primary.pwd;
  out.dtls_fingerprint_sha256 =
      primary.fingerprint.empty() ? session.fingerprint : primary.fingerprint;
  const auto& setup = primary.setup.empty() ? session.setup : primary.setup;
  if (!setup.empty()) {
    out.dtls_setup = setup;
  }
  out.tls_id = primary.tls_id;
  for (const auto& candidate : primary.candidates) {
    record_candidate_line(candidate);
  }
  if (out.ice_params.ufrag.empty() && out.video_m_sections.empty() && !out.audio_m_section &&
      !out.data_m_section.has_value()) {
    return std::nullopt;
  }
  return out;
}

}  // namespace rtc
