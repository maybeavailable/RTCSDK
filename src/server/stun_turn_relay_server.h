#ifndef SRC_SERVER_STUN_TURN_RELAY_SERVER_H_
#define SRC_SERVER_STUN_TURN_RELAY_SERVER_H_

#include <map>

#include "p2p/stun_turn_ice.h"

namespace rtc {

struct StunTurnServerConfig {
  std::string bind_ip = "0.0.0.0", relay_bind_ip = "0.0.0.0", external_ip, realm = "rtc.local";
  std::string rest_api_secret;
  std::map<std::string, std::string> static_users;
  uint16_t port = 3478, min_relay_port = 49152, max_relay_port = 65535;
  uint32_t default_lifetime_sec = 600, max_lifetime_sec = 3600, max_allocations = 2048;
  bool allow_loopback_peers = true, allow_private_lan_peers = false;
};
struct StunTurnStatsSnapshot {
  uint64_t stun_binding_requests = 0, active_allocations = 0, total_allocations = 0;
  uint64_t relayed_packets = 0, relayed_bytes = 0, auth_failures = 0;
};
class StunTurnRelayServer {
 public:
  explicit StunTurnRelayServer(StunTurnServerConfig config = {});
  ~StunTurnRelayServer();
  bool Start();
  void Stop();
  uint16_t port() const;
  StunTurnStatsSnapshot GetStatsSnapshot() const;
  static std::string ComputeRestApiPassword(std::string_view secret, std::string_view username);
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace rtc

#endif  // SRC_SERVER_STUN_TURN_RELAY_SERVER_H_
