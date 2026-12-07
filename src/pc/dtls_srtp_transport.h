#ifndef SRC_PC_DTLS_SRTP_TRANSPORT_H_
#define SRC_PC_DTLS_SRTP_TRANSPORT_H_

#include <cstring>
#include <set>

#include <openssl/ssl.h>
#include <srtp.h>

#include "api/video_types.h"
#include "modules/rtp_rtcp/rtp_packet.h"
#include "p2p/stun_turn_ice.h"

namespace rtc {

void EnsureLibsrtpInitialized();
class DtlsCertificate {
 public:
  static std::shared_ptr<DtlsCertificate> GenerateEcdsaP256();
  static std::string ComputeX509Sha256Fingerprint(X509* cert);
  ~DtlsCertificate() { X509_free(x509_), EVP_PKEY_free(pkey_); }
  DtlsCertificate(const DtlsCertificate&) = delete;
  DtlsCertificate& operator=(const DtlsCertificate&) = delete;
  EVP_PKEY* pkey() const { return pkey_; }
  X509* x509() const { return x509_; }
  const std::string& sha256_fingerprint() const { return fingerprint_; }
 private:
  DtlsCertificate(EVP_PKEY* p, X509* x, std::string fp) : pkey_(p), x509_(x),
      fingerprint_(std::move(fp)) {}
  EVP_PKEY* pkey_ = nullptr;
  X509* x509_ = nullptr;
  std::string fingerprint_;
};
enum class SrtpCipherProfile { kAes128CmSha1_80 = 1, kAeadAes128Gcm = 2 };
enum class SrtpPacketType { kRtp, kRtcp };
enum class DtlsRole { kClient = 0, kServer = 1 };
enum class SdpMediaKind { kVideo = 0, kApplication = 1, kUnsupported = 2 };
class SrtpSessionPair {
 public:
  SrtpSessionPair() { EnsureLibsrtpInitialized(); }
  ~SrtpSessionPair() { Reset(); }
  bool SetupKeys(SrtpCipherProfile profile, ByteView send_ks, ByteView recv_ks);
  void Reset();
  bool IsActive() const { return active_.load(kMemAcq); }
  size_t Protect(SrtpPacketType type, ArrayView<uint8_t> storage, size_t plaintext_size);
  size_t Unprotect(SrtpPacketType type, ArrayView<uint8_t> packet);
  bool ProtectRtp(std::vector<uint8_t>* p) { return VecOp(SrtpPacketType::kRtp, true, p); }
  bool ProtectRtcp(std::vector<uint8_t>* p) { return VecOp(SrtpPacketType::kRtcp, true, p); }
  bool UnprotectRtp(std::vector<uint8_t>* p) { return VecOp(SrtpPacketType::kRtp, false, p); }
  bool UnprotectRtcp(std::vector<uint8_t>* p) { return VecOp(SrtpPacketType::kRtcp, false, p); }
 private:
  bool VecOp(SrtpPacketType type, bool protect, std::vector<uint8_t>* pkt);
  srtp_t send_ctx_ = nullptr, recv_ctx_ = nullptr;
  std::atomic<bool> active_{false};
};
class DtlsSrtpObserver {
 public:
  virtual ~DtlsSrtpObserver() = default;
  virtual void OnLocalCandidate(const IceCandidate&) {}
  virtual void OnDtlsSrtpHandshakeComplete() = 0;
  virtual void OnDtlsSrtpError(std::string_view reason) = 0;
  virtual void OnIceTransportState(IceTransportState) {}
  virtual void OnDecryptedRtpPacket(RtpPacket packet, Timestamp receive_time) = 0;
  virtual void OnDecryptedRtcpPacket(ByteView rtcp, Timestamp receive_time) = 0;
  virtual void OnDtlsApplicationData(ByteView, Timestamp) {}
};
class DtlsSrtpTransport final : public IceTransportObserver {
 public:
  DtlsSrtpTransport(Clock* clock, TaskQueueBoost* net_q, IceTransportChannel* ice,
      std::shared_ptr<DtlsCertificate> cert, DtlsSrtpObserver* obs);
  ~DtlsSrtpTransport() override;
  void SetDtlsRoleAndRemoteFingerprint(DtlsRole role, std::string expected_sha256_fp);
  void SetRtpHeaderExtensionMap(const RtpHeaderExtensionMap& ext_map) {
    net_q_->PostTask(SafeTask(safety_.flag(), [this, ext_map]() { ext_map_ = ext_map; }));
  }
  bool IsDtlsConnected() const { return connected_.load(kMemAcq); }
  bool SendRtpPacket(const RtpPacket& p);
  bool SendRtcpPacket(ByteView r);
  bool SendDtlsApplicationData(ByteView p);
  void OnLocalCandidateGathered(const IceCandidate& c) override { obs_->OnLocalCandidate(c); }
  void OnIceTransportStateChanged(IceTransportState state) override;
  void OnIcePacketReceived(ArrayView<uint8_t> packet, Timestamp receive_time) override;
 private:
  void ResetHandshake();
  void Fail(std::string_view reason);
  bool InstallSrtpKeys();
  void ScheduleTimer();
  void DriveHandshake();
  void ProcessDtls(ByteView pkt, Timestamp rx_time);
  void StartIfReady();
  template <typename WriteFn>
  bool SendProtected(SrtpPacketType type, size_t plain_sz, WriteFn&& write_fn);
  Clock* const clock_;
  TaskQueueBoost* const net_q_;
  IceTransportChannel* const ice_;
  std::shared_ptr<DtlsCertificate> cert_;
  DtlsSrtpObserver* const obs_;
  DtlsRole role_ = DtlsRole::kClient;
  std::string expected_fp_;
  bool started_ = false, timer_sched_ = false;
  std::atomic<bool> connected_{false};
  Timestamp started_at_ = kNegInf;
  uint64_t timer_gen_ = 0;
  SSL_CTX* ssl_ctx_ = nullptr;
  SSL* ssl_ = nullptr;
  BIO *rbio_ = nullptr, *wbio_ = nullptr;
  std::vector<std::vector<uint8_t>> pend_dtls_;
  std::vector<uint8_t> app_rx_buf_{std::vector<uint8_t>(SSL3_RT_MAX_PLAIN_LENGTH, 0)},
      tx_buf_{std::vector<uint8_t>(2048, 0)};
  std::set<uint32_t> rx_ssrcs_;
  SrtpSessionPair srtp_;
  RtpHeaderExtensionMap ext_map_ = RtpHeaderExtensionMap::BrowserDefault();
  ScopedTaskSafety safety_{PendingTaskSafetyFlag::CreateDetached()};
};
struct VideoMediaTrackDesc {
  std::string mid = "0", track_id, stream_id, cname = "rtc";
  VideoCodec codec = VideoCodec::kH264;
  bool direction_send = true, direction_recv = true, has_rtx = true, has_flexfec = true;
  uint8_t video_pt = 96, rtx_pt = 97, flexfec_pt = 118;
  std::string h264_profile_level_id = "42e01f", flexfec_subtype = "flexfec";
  uint32_t flexfec_repair_window_us = 10'000'000, primary_ssrc = 0, primary_rtx_ssrc = 0,
      flexfec_ssrc = 0;
  RtpHeaderExtensionMap ext_map = RtpHeaderExtensionMap::BrowserDefault();
};
struct RejectedMediaDesc {
  std::string kind = "audio", proto = "UDP/TLS/RTP/SAVPF", fmt = "0", mid;
};
struct DataChannelMediaDesc {
  std::string mid = "1";
  uint16_t sctp_port = 5000;
  uint32_t max_message_size = 262144;
};
struct PureVideoSdpDescription {
  std::string session_type = "offer", dtls_fingerprint_sha256, dtls_setup = "actpass";
  uint64_t session_id = 4611731400430051336ULL;
  uint32_t session_version = 2;
  IceParameters ice_params;
  std::vector<IceCandidate> candidates;
  std::vector<std::string> raw_candidate_lines;
  std::vector<VideoMediaTrackDesc> video_m_sections;
  std::optional<DataChannelMediaDesc> data_m_section;
  std::vector<RejectedMediaDesc> rejected_m_sections;
  std::vector<SdpMediaKind> m_section_order;
  std::string Serialize() const;
  static std::optional<PureVideoSdpDescription> Parse(std::string_view sdp_text, VideoCodec pref =
      VideoCodec::kH264);
};

}  // namespace rtc

#endif  // SRC_PC_DTLS_SRTP_TRANSPORT_H_
