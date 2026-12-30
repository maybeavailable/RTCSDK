#ifndef SRC_MODULES_CONGESTION_CONTROLLER_TMMBR_H_
#define SRC_MODULES_CONGESTION_CONTROLLER_TMMBR_H_

#include <map>

#include "modules/rtp_rtcp/rtcp_packets.h"

namespace rtc {

// 每个本地媒体源独立维护 RFC 5104 的限制集合。所有操作在工作队列上执行。
class Tmmbr {
 public:
  void OnPacket(uint32_t owner, Timestamp now);
  std::optional<RtcpTmmb> Update(uint32_t local, Timestamp now, TimeDelta rtt,
                                 const ParsedCompoundRtcp& rtcp,
                                 TimeDelta timeout = TimeDelta::Seconds(25),
                                 TimeDelta wait = TimeDelta::Seconds(1));
  void NotificationSent(Timestamp now, TimeDelta wait);
  void DeferNotification() { deferred_ = true; }
  bool Expire(Timestamp now);
  bool empty() const { return owners_.empty() && pending_release_.empty(); }
  DataRate PayloadRate(int packets_per_second) const;
  bool Admit(Timestamp now, size_t payload_bytes);

 private:
  struct Limit {
    RtcpTmmb::Item item;
    Timestamp seen;
    double debt = 0;
  };
  void Hold(const Limit& limit, Timestamp until);
  std::map<uint32_t, Limit> owners_;
  std::map<uint16_t, Limit> pending_release_;
  Timestamp last_send_ = Timestamp::MinusInfinity();
  TimeDelta rtt_ = TimeDelta::Zero();
  bool deferred_ = false;
};
}  // 命名空间 rtc
#endif
