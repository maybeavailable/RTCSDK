#ifndef SRC_SERVER_P2P_WS_SIGNALING_SERVER_H_
#define SRC_SERVER_P2P_WS_SIGNALING_SERVER_H_

#include <cstdint>
#include <memory>
#include <string>

namespace rtc {

class P2pWsSignalingServer {
 public:
  explicit P2pWsSignalingServer(std::string bind_ip = "0.0.0.0");
  ~P2pWsSignalingServer();
  void SetRequiredAuthToken(std::string token);
  bool Start(uint16_t tcp_port = 0);
  void Stop();
  uint16_t port() const;
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace rtc

#endif  // SRC_SERVER_P2P_WS_SIGNALING_SERVER_H_
