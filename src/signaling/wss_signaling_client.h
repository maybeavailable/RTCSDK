#ifndef SRC_SIGNALING_WSS_SIGNALING_CLIENT_H_
#define SRC_SIGNALING_WSS_SIGNALING_CLIENT_H_

#include <functional>
#include <memory>
#include <string>

#include "rtc_base/pending_task_safety_flag.h"

namespace rtc {

class TaskQueueBoost;
class BoostBeastSignalingClient final {
 public:
  struct Config {
    std::string url, ca_cert_path, pinned_cert_sha256;
    bool verify_peer = true;
    std::function<void()> on_connected;
    std::function<void(const std::string&)> on_message;
    std::function<void(int, const std::string&)> on_closed;
  };
  explicit BoostBeastSignalingClient(TaskQueueBoost* q) : q_(q) {}
  ~BoostBeastSignalingClient() { Close(); }
  void Connect(Config config);
  void SendText(const std::string& payload);
  void Close();
 private:
  struct Session;
  TaskQueueBoost* const q_;
  std::shared_ptr<Session> sess_;
  ScopedTaskSafety safety_{PendingTaskSafetyFlag::CreateDetached()};
};

}  // namespace rtc

#endif  // SRC_SIGNALING_WSS_SIGNALING_CLIENT_H_
