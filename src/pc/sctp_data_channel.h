#ifndef SRC_PC_SCTP_DATA_CHANNEL_H_
#define SRC_PC_SCTP_DATA_CHANNEL_H_

#include "pc/dtls_srtp_transport.h"
#include "rtc_video_engine.hpp"

namespace rtc {

uint32_t ComputeSctpCrc32c(ByteView data);
uint32_t ComputeSctpPacketCrc32c(ByteView packet);
class SctpDataChannelObserver {
 public:
  virtual ~SctpDataChannelObserver() = default;
  virtual bool SendSctpPacketOverDtls(ByteView packet) = 0;
  virtual void OnSctpDataChannelState(int channel_id, const std::string& label,
      rtc_data_channel_state_e state) = 0;
  virtual void OnSctpDataChannelMessage(int channel_id, bool is_binary,
      std::vector<uint8_t> payload) = 0;
};
class SctpDataChannelManager {
 public:
  static constexpr uint32_t kMaxSctpMessageSize = 4 * 1024 * 1024;
  SctpDataChannelManager(Clock* clock, SctpDataChannelObserver* observer);
  ~SctpDataChannelManager();
  void ConfigureAndStart(DtlsRole dtls_role, uint16_t local_port, uint16_t remote_port);
  void Shutdown(bool notify_closed = false);
  void set_remote_max_message_size(uint32_t max_bytes);
  uint32_t remote_max_message_size() const;
  bool IsAssociationEstablished() const;
  int CreateDataChannel(const DataChannelConfig& config);
  int SendData(int channel_id, ByteView payload, bool is_binary, bool flush = true);
  int SendDataVector(int channel_id, std::vector<uint8_t> payload, bool is_binary, bool flush =
      true);
  void FlushPendingData();
  int CloseDataChannel(int channel_id);
  void OnInboundSctpPacket(ByteView packet, Timestamp now);
  void OnPeriodicTick(Timestamp now);
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace rtc

#endif  // SRC_PC_SCTP_DATA_CHANNEL_H_
