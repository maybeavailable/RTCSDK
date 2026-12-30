#ifndef SRC_PC_DTLS_SRTP_TRANSPORT_H_
#define SRC_PC_DTLS_SRTP_TRANSPORT_H_

// 1:1 对标 libwebrtc/p2p/base/dtls_transport.h、pc/srtp_session.h、
// pc/srtp_transport.h、call/rtp_demuxer.h 与 pc/webrtc_sdp.h 实现。

#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <srtp.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "api/array_view.h"
#include "api/audio_types.h"
#include "api/units.h"
#include "api/video_types.h"
#include "modules/rtp_rtcp/rtcp_session.h"
#include "p2p/stun_turn_ice.h"
#include "rtc_base/packet_slab_pool.h"

namespace rtc {

void EnsureLibsrtpInitialized();

class DtlsCertificate {
 public:
  static std::shared_ptr<DtlsCertificate> GenerateEcdsaP256();
  ~DtlsCertificate();

  DtlsCertificate(const DtlsCertificate&) = delete;
  DtlsCertificate& operator=(const DtlsCertificate&) = delete;

  EVP_PKEY* pkey() const { return pkey_; }
  X509* x509() const { return x509_; }
  const std::string& sha256_fingerprint() const { return fingerprint_; }

  static std::string ComputeX509Sha256Fingerprint(X509* cert);

 private:
  DtlsCertificate(EVP_PKEY* pkey, X509* x509, std::string fingerprint);

  EVP_PKEY* pkey_ = nullptr;
  X509* x509_ = nullptr;
  std::string fingerprint_;
};

enum class SrtpCipherProfile {
  kAes128CmSha1_80 = 1,
  kAeadAes128Gcm = 2,
};

enum class SrtpPacketType { kRtp, kRtcp };

class SrtpSessionPair {
 public:
  SrtpSessionPair();
  ~SrtpSessionPair();

  SrtpSessionPair(const SrtpSessionPair&) = delete;
  SrtpSessionPair& operator=(const SrtpSessionPair&) = delete;

  bool SetupKeys(SrtpCipherProfile profile, ArrayView<const uint8_t> send_master_key_and_salt,
                 ArrayView<const uint8_t> recv_master_key_and_salt, int encrypted_ext = 0);
  void Reset();

  bool IsActive() const { return active_.load(std::memory_order_acquire); }

  // 返回加密/认证后的总字节数，失败时返回 0。
  size_t Protect(SrtpPacketType type, ArrayView<uint8_t> storage,
                 size_t plaintext_size);
  size_t Unprotect(SrtpPacketType type, ArrayView<uint8_t> packet);

  bool ProtectRtp(std::vector<uint8_t>* packet_buf);
  bool ProtectRtcp(std::vector<uint8_t>* packet_buf);
  bool UnprotectRtp(std::vector<uint8_t>* packet_buf);
  bool UnprotectRtcp(std::vector<uint8_t>* packet_buf);

 private:
  srtp_t send_ctx_ = nullptr;
  srtp_t recv_ctx_ = nullptr;
  std::atomic<bool> active_{false};
};

enum class DtlsRole {
  kClient = 0,
  kServer = 1,
};

class DtlsSrtpObserver {
 public:
  virtual ~DtlsSrtpObserver() = default;

  virtual void OnDtlsSrtpHandshakeComplete() = 0;
  virtual void OnDtlsSrtpClosed() = 0;
  virtual void OnDtlsSrtpError(std::string_view reason) = 0;
  virtual void OnIceTransportState(IceTransportState /*state*/) {}
  virtual void OnDecryptedRtpPacket(const RtpPacket& packet,
                                    Timestamp receive_time) = 0;
  virtual void OnDecryptedRtcpPacket(ArrayView<const uint8_t> compound_rtcp,
                                     Timestamp receive_time) = 0;
  virtual void OnDtlsApplicationData(ArrayView<const uint8_t> payload,
                                     Timestamp receive_time) {}
};

class DtlsSrtpTransport final : public IceTransportObserver {
 public:
  DtlsSrtpTransport(Clock* clock,
                    TaskQueueBoost* network_queue,
                    IceTransportChannel* ice_channel,
                    std::shared_ptr<DtlsCertificate> local_cert,
                    DtlsSrtpObserver* observer);
  ~DtlsSrtpTransport() override;

  DtlsSrtpTransport(const DtlsSrtpTransport&) = delete;
  DtlsSrtpTransport& operator=(const DtlsSrtpTransport&) = delete;

  void SetDtlsRoleAndRemoteFingerprint(DtlsRole role, std::string expected_sha256_fp,
                                       bool restart = false);
  void SetRtpHeaderExtensionMap(const RtpHeaderExtensionMap& ext_map);
  void StartHandshakeIfReady();

  bool IsDtlsConnected() const {
    return handshake_complete_.load(std::memory_order_acquire);
  }
  bool IsSrtpReady() const { return srtp_.IsActive(); }

  bool SendRtpPacket(const RtpPacket& packet);
  bool SendRtcpPacket(ArrayView<const uint8_t> compound_rtcp);
  bool SendDtlsApplicationData(ArrayView<const uint8_t> payload);

  void OnLocalCandidateGathered(const IceCandidate& candidate) override;
  void OnIceTransportStateChanged(IceTransportState state) override;
  void OnIcePacketReceived(ArrayView<const uint8_t> packet,
                           Timestamp receive_time) override;

  void set_on_candidate_gathered(
      std::function<void(const IceCandidate&)> callback) {
    std::lock_guard<std::mutex> lk(candidate_cb_mu_);
    on_candidate_gathered_ = std::move(callback);
  }

 private:
  static constexpr size_t kMaxInboundSsrcs = 32;

  void ResetDtlsHandshakeState();
  void DriveDtlsHandshake();
  void ProcessDtlsDatagram(ArrayView<const uint8_t> packet,
                           Timestamp receive_time);
  void ScheduleDtlsRetransmitTimer();
  bool ExportAndInstallSrtpKeys();

  Clock* const clock_;
  TaskQueueBoost* const network_queue_;
  SequenceChecker net_checker_;
  IceTransportChannel* const ice_channel_;
  std::shared_ptr<DtlsCertificate> local_cert_;
  DtlsSrtpObserver* const observer_;

  mutable std::mutex candidate_cb_mu_;
  std::function<void(const IceCandidate&)> on_candidate_gathered_;
  DtlsRole role_ = DtlsRole::kClient;
  std::string expected_remote_fingerprint_;
  bool handshake_started_ = false;
  std::atomic<bool> handshake_complete_{false};
  Timestamp handshake_started_at_ = Timestamp::MinusInfinity();
  uint64_t timer_generation_ = 0;
  bool timer_scheduled_ = false;

  SSL_CTX* ssl_ctx_ = nullptr;
  SSL* ssl_ = nullptr;
  BIO* read_bio_ = nullptr;
  BIO* write_bio_ = nullptr;
  std::vector<std::vector<uint8_t>> pending_dtls_packets_;
  std::vector<uint8_t> dtls_app_rx_buf_;
  std::set<uint32_t> inbound_ssrcs_;

  // ICE 发送与上层回调均在 network 队列上同步消费其槽位内存；预分配 256 槽位以消除高帧率大关键帧与 FEC 突发下的堆内存分配。
  const std::shared_ptr<PacketSlabPool> packet_pool_ =
      PacketSlabPool::Create(256);
  SrtpSessionPair srtp_;
  RtpHeaderExtensionMap rtp_ext_map_ = RtpHeaderExtensionMap::BrowserDefault();
  ScopedTaskSafety safety_;
};

class RtpPacketSinkInterface {
 public:
  virtual ~RtpPacketSinkInterface() = default;
  virtual void OnRtpPacket(const RtpPacket& packet, Timestamp receive_time) = 0;
};

struct RtpDemuxCriteria {
  std::string mid;
  std::string rsid;
  std::vector<uint32_t> ssrcs;
};

class RtpDemuxer {
 public:
  RtpDemuxer() = default;

  RtpDemuxer(const RtpDemuxer&) = delete;
  RtpDemuxer& operator=(const RtpDemuxer&) = delete;

  bool AddSink(const RtpDemuxCriteria& criteria, RtpPacketSinkInterface* sink);
  void SetDefaultSink(RtpPacketSinkInterface* sink) { default_sink_ = sink; }
  void RemoveSink(const RtpPacketSinkInterface* sink);
  bool OnRtpPacket(const RtpPacket& packet, Timestamp receive_time);

 private:
  RtpPacketSinkInterface* ResolveSink(const RtpPacket& packet);

  std::map<uint32_t, RtpPacketSinkInterface*> sink_by_ssrc_;
  std::map<std::string, RtpPacketSinkInterface*> sink_by_mid_;
  std::map<std::string, RtpPacketSinkInterface*> sink_by_rsid_;
  RtpPacketSinkInterface* default_sink_ = nullptr;
};

struct RtpMediaTrackDesc {
  std::string mid = "0";
  std::string track_id;
  std::string stream_id;
  std::string cname = "rtc";
  bool direction_send = true;
  bool direction_recv = true;
  DataRate max_send_rate = DataRate::Infinity();
  RtcpBandwidth rtcp;

  uint32_t primary_ssrc = 0;
  RtpHeaderExtensionMap ext_map = RtpHeaderExtensionMap::BrowserDefault();
  std::map<uint8_t, std::string> ext_directions;
  std::set<std::string> feedback{"goog-remb", "transport-cc", "ccm fir", "ccm tmmbr", "nack", "nack pli"};
  bool rtcp_rsize = true;

  RtpHeaderExtensionMap ExtensionsFor(bool sending) const;
};

struct VideoMediaTrackDesc : RtpMediaTrackDesc {
  VideoCodec codec = VideoCodec::kH264;
  uint8_t video_pt = 96;
  uint8_t rtx_pt = 97;
  uint8_t flexfec_pt = 118;
  bool has_rtx = true;
  bool has_flexfec = true;
  std::string h264_profile_level_id = "42e01f";
  bool h264_single_nalu = false;
  // RFC 8627 第 5.1.2 节标准子类型 `flexfec`（对端若提供 `flexfec-03` 则自动回显兼容）。
  std::string flexfec_subtype = "flexfec";
  uint32_t flexfec_repair_window_us = 10'000'000;

  uint32_t primary_rtx_ssrc = 0;
  uint32_t flexfec_ssrc = 0;
};

struct AudioConfig;
struct AudioMediaTrackDesc : RtpMediaTrackDesc {
  std::vector<uint8_t> pts;
  std::map<uint8_t, AudioFormat> formats;
  std::map<uint8_t, std::string> fmtp;
  std::map<int, std::set<std::string>> pt_feedback;
  std::map<uint8_t, int> rtx_clocks;
  int primary = -1, red = -1, cn = -1, dtmf = -1, rtx = -1;
  int packet_ms = 20, max_packet_ms = 120;
  uint32_t rtx_ssrc = 0;
  AudioSendConfig send;
  static AudioMediaTrackDesc Offer(const AudioConfig& config);
  void ParseAttribute(const std::string& line);
  bool ValidRtxMapping() const;
  bool Select(const AudioConfig& config);
  std::string Attributes() const;
};

enum class SdpMediaKind {
  kVideo = 0,
  kApplication = 1,
  kUnsupported = 2,
  kAudio = 3,
};

struct RejectedMediaDesc {
  std::string kind = "audio";
  std::string proto = "UDP/TLS/RTP/SAVPF";
  std::string fmt = "0";
  std::string mid;
};

struct DataChannelMediaDesc {
  std::string mid = "1";
  uint16_t sctp_port = 5000;
  uint32_t max_message_size = 262144;
};

// 保留原始顺序及端口含义，避免把不支持的段和对端主动拒绝的段混为一谈。
struct SdpMediaLine {
  std::string kind;
  std::string proto;
  std::string mid;
  bool zero_port = false;
  bool bundle_only = false;
  bool rtcp_mux = false;
  bool rtcp_mux_only = false;
};

struct PureVideoSdpDescription {
  DataRate session_limit = DataRate::Infinity();
  RtcpBandwidth session_rtcp;
  std::string session_type = "offer";
  uint64_t session_id = 4611731400430051336ULL;
  uint32_t session_version = 2;
  IceParameters ice_params;
  std::string dtls_fingerprint_sha256;
  std::string dtls_setup = "actpass";
  std::string tls_id;
  std::vector<SdpMediaLine> media_lines;
  std::vector<std::string> bundle_mids;
  bool initial_bundle = false;
  bool bundle_rtcp_mux = false;
  bool rtcp_mux_only = false;
  bool extmap_allow_mixed = true;
  std::set<std::string> ice_options{"trickle", "ice2"};
  std::vector<IceCandidate> candidates;
  std::vector<std::string> raw_candidate_lines;
  std::vector<VideoMediaTrackDesc> video_m_sections;
  std::optional<AudioMediaTrackDesc> audio_m_section;
  std::optional<DataChannelMediaDesc> data_m_section;
  std::vector<RejectedMediaDesc> rejected_m_sections;
  std::vector<SdpMediaKind> m_section_order;

  static std::vector<SdpMediaLine> ReadMediaLines(std::string_view text);
  std::string Serialize() const;
  static std::optional<PureVideoSdpDescription> Parse(
      std::string_view sdp_text, VideoCodec preferred_codec = VideoCodec::kH264,
      bool enable_datachannel = true, const AudioConfig* audio = nullptr, bool enable_video = true);
};

}  // namespace rtc

#endif  // SRC_PC_DTLS_SRTP_TRANSPORT_H_
