#ifndef SRC_SERVER_EMBEDDED_MOQ_RELAY_H_
#define SRC_SERVER_EMBEDDED_MOQ_RELAY_H_
#include <array>
#include <cstdint>
#include <memory>
#include <string>

#include "moq/asio_quic_transport.h"
#include "moq/http3_webtransport.h"
#include "moq/moq_transport.h"

namespace rtc {

class EmbeddedMoqRelayServer final {
 public:
  explicit EmbeddedMoqRelayServer(std::string bind_ip = "0.0.0.0");
  ~EmbeddedMoqRelayServer();
  EmbeddedMoqRelayServer(const EmbeddedMoqRelayServer&) = delete;
  EmbeddedMoqRelayServer& operator=(const EmbeddedMoqRelayServer&) = delete;
  bool Start(uint16_t udp_port = 0);
  void Stop();
  uint16_t udp_port() const;
  std::array<uint8_t, 32> certificate_sha256() const;
  std::string certificate_sha256_hex() const;
  void SetRequiredAuthToken(std::string token);
  void SetSimulatedDropRates(double rx_drop_prob, double tx_drop_prob);
  void SetQuicCongestionControl(rtc_quic_cc_algo_e algo) {
    SetCustomQuicCongestionController(CreateBuiltinQuicCcFactory(algo));
  }
  void SetCustomQuicCongestionController(std::shared_ptr<IQuicCongestionControllerFactory> factory);
 private:
  struct State;
  std::unique_ptr<State> s_;
};

}  // namespace rtc

#endif  // SRC_SERVER_EMBEDDED_MOQ_RELAY_H_
