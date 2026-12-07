#ifndef SRC_CALL_WEBRTC_P2P_BACKEND_H_
#define SRC_CALL_WEBRTC_P2P_BACKEND_H_

#include "api/session_backend_interface.h"
#include "rtc_video_engine.hpp"

namespace rtc {

class Clock;
class SdkTaskQueues;
class WebRtcP2pBackend final : public ISessionBackend {
 public:
  WebRtcP2pBackend(Clock* clock, SdkTaskQueues* queues, const EngineConfig& config,
      ISessionBackendObserver* observer);
  ~WebRtcP2pBackend() override;
  int StartSession(const std::string& room_id, const std::string& local_peer_id) override;
  void StopSession() override;
  void SetSimulatedRxDropRate(double drop_probability);
  int CreateLocalOffer(std::string* out_sdp) override;
  int SetRemoteDescription(std::string_view sdp_type, std::string_view remote_sdp,
      std::string* out_answer_sdp = nullptr) override;
  int AddRemoteIceCandidate(std::string_view candidate_sdp) override;
  int SendEncodedFrame(EncodedVideoFrame frame) override;
  void ReportDecodeTime(TimeDelta decode_time) override;
  int SubscribeRemoteTrack(const std::string& track_id, SpatialLayer max_layer) override;
  int SwitchSubscribedLayer(const std::string&, SpatialLayer) override { return RTC_OK; }
  int UnsubscribeRemoteTrack(const std::string& track_id) override;
  int RequestRemoteKeyFrame(const std::string& track_id) override;
  int CreateDataChannel(const DataChannelConfig& config) override;
  int SendData(int channel_id, ArrayView<const uint8_t> payload, bool is_binary) override;
  int CloseDataChannel(int channel_id) override;
  int SetP2pCongestionControl(rtc_p2p_cc_algo_e algo) override;
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace rtc

#endif  // SRC_CALL_WEBRTC_P2P_BACKEND_H_
