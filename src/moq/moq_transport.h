#ifndef SRC_MOQ_MOQ_TRANSPORT_H_
#define SRC_MOQ_MOQ_TRANSPORT_H_
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "api/array_view.h"
#include "api/session_backend_interface.h"
#include "rtc_base/task_queue.h"
#include "rtc_base/time_utils.h"

namespace rtc {

inline constexpr const char* kMoqtDraft17Alpn = "moqt-17";
inline constexpr const char* kHttp3Alpn = "h3";
class QuicVarInt {
 public:
  static void Append(uint64_t val, std::vector<uint8_t>* dst);
  static void AppendIf(bool c, uint64_t v, std::vector<uint8_t>* dst) {
    if (c) {
      Append(v, dst);
    }
  }
  static void AppendAll(std::initializer_list<uint64_t> vs, std::vector<uint8_t>* dst) {
    for (uint64_t v : vs) {
      Append(v, dst);
    }
  }
  static bool Read(ArrayView<const uint8_t> data, size_t* offset, uint64_t* out_val);
  static bool ReadString(ArrayView<const uint8_t> d, size_t* off, std::string* s) {
    uint64_t n = 0;
    return Read(d, off, &n) && n <= d.size() - *off && (s->assign(reinterpret_cast<const
        char*>(d.data() + *off), size_t(n)), (*off += size_t(n)), true);
  }
};
class MoqtVarInt {
 public:
  static size_t EncodedSize(uint64_t val);
  static void Append(uint64_t val, std::vector<uint8_t>* dst);
  static void AppendIf(bool c, uint64_t v, std::vector<uint8_t>* dst) {
    if (c) {
      Append(v, dst);
    }
  }
  static void AppendAll(std::initializer_list<uint64_t> vs, std::vector<uint8_t>* dst) {
    for (uint64_t v : vs) {
      Append(v, dst);
    }
  }
  static bool Read(ArrayView<const uint8_t> data, size_t* offset, uint64_t* out_val,
                   bool* out_invalid_codepoint = nullptr);
  static void AppendBytes(ArrayView<const uint8_t> b, std::vector<uint8_t>* dst) {
    Append(b.size(), dst);
    dst->insert(dst->end(), b.begin(), b.end());
  }
  static bool ReadBytes(ArrayView<const uint8_t> data, size_t* offset, std::vector<uint8_t>*
      out_bytes, size_t max_len = 65535, bool* out_invalid_codepoint = nullptr);
  static void AppendString(std::string_view s, std::vector<uint8_t>* dst) {
    Append(s.size(), dst);
    dst->insert(dst->end(), s.begin(), s.end());
  }
  static bool ReadString(ArrayView<const uint8_t> data, size_t* offset, std::string* out_str,
                         size_t max_len = 65535);
};
struct MoqtLocation {
  uint64_t group = 0, object = 0;
  bool operator==(const MoqtLocation& o) const { return group == o.group && object == o.object; }
  bool operator<(const MoqtLocation& o) const {
    return group != o.group ? group < o.group : object < o.object;
  }
};
struct MoqtKeyValuePair {
  uint64_t type = 0, int_value = 0;
  std::vector<uint8_t> bytes_value;
  static MoqtKeyValuePair MakeVarInt(uint64_t t, uint64_t v) { return {t, v, {}}; }
  static MoqtKeyValuePair MakeBytes(uint64_t t, ArrayView<const uint8_t> b) {
    return {t, 0, {b.begin(), b.end()}};
  }
  static MoqtKeyValuePair MakeString(uint64_t t, std::string_view s) {
    return {t, 0, {s.begin(), s.end()}};
  }
  static bool EncodeList(const std::vector<MoqtKeyValuePair>& items, std::vector<uint8_t>* out);
  static bool DecodeList(ArrayView<const uint8_t> data, size_t* offset,
      std::vector<MoqtKeyValuePair>* out_items, bool* out_invalid_codepoint = nullptr);
};
inline constexpr uint64_t kMoqtSetupOptionPath = 0x01, kMoqtSetupOptionAuthToken = 0x03;
inline constexpr uint64_t kMoqtSetupOptionMaxAuthTokenCacheSize = 0x04;
inline constexpr uint64_t kMoqtSetupOptionAuthority = 0x05, kMoqtSetupOptionImplementation = 0x07;
inline constexpr uint64_t kMoqtPropDynamicGroups = 0x30;
inline constexpr uint64_t kMoqtErrNoError = 0x00, kMoqtErrUnauthorized = 0x02;
inline constexpr uint64_t kMoqtErrProtocolViolation = 0x03, kMoqtErrInvalidRequestId = 0x04;
inline constexpr uint64_t kMoqtErrDuplicateTrackAlias = 0x05;
inline constexpr uint64_t kMoqtErrKeyValueFormattingError = 0x06;
inline constexpr uint64_t kMoqtErrInvalidRequiredRequestId = 0x07;
inline constexpr uint64_t kMoqtErrInvalidPath = 0x08, kMoqtErrInvalidAuthority = 0x19;
struct MoqtTrackNamespace {
  std::vector<std::string> fields;
  bool empty() const { return fields.empty(); }
  bool operator==(const MoqtTrackNamespace& o) const { return fields == o.fields; }
  bool operator!=(const MoqtTrackNamespace& o) const { return fields != o.fields; }
  bool operator<(const MoqtTrackNamespace& o) const { return fields < o.fields; }
  bool Encode(std::vector<uint8_t>* out) const;
  static bool Decode(ArrayView<const uint8_t> data, size_t* offset, MoqtTrackNamespace* out);
  bool StartsWith(const MoqtTrackNamespace& p) const {
    return p.fields.size() <= fields.size() &&
           std::equal(p.fields.begin(), p.fields.end(), fields.begin());
  }
  MoqtTrackNamespace SuffixAfter(const MoqtTrackNamespace& p) const {
    return StartsWith(p)
               ? MoqtTrackNamespace{{fields.begin() + ptrdiff_t(p.fields.size()), fields.end()}}
               : MoqtTrackNamespace{};
  }
  std::string ToSlashString() const;
  static MoqtTrackNamespace MakeRoomPrefix(std::string_view r) {
    return {{"rtc", std::string(r.empty() ? "default" : r)}};
  }
  static MoqtTrackNamespace MakePeerNamespace(std::string_view r, std::string_view p) {
    return {{"rtc", std::string(r.empty() ? "default" : r), std::string(p.empty() ? "peer" : p)}};
  }
};
enum class MoqFilterType : uint64_t {
  kNextGroupStart = 0x01, kLargestObject = 0x02, kAbsoluteStart = 0x03, kAbsoluteRange = 0x04,
  kLatestGroup = 0x01, kLatestObject = 0x02, };
struct MoqtSubscriptionFilter {
  MoqFilterType type = MoqFilterType::kNextGroupStart;
  MoqtLocation start_location{};
  uint64_t end_group_delta = 0;
  std::vector<uint8_t> Encode() const;
  static std::optional<MoqtSubscriptionFilter> Decode(ArrayView<const uint8_t> data);
};
struct MoqtMessageParameters {
  std::optional<uint64_t> delivery_timeout_ms, new_group_request;
  std::vector<std::vector<uint8_t>> authorization_tokens;
  std::optional<uint8_t> forward, subscriber_priority;
  std::optional<MoqtSubscriptionFilter> subscription_filter;
  bool Encode(std::vector<uint8_t>* out) const;
  static bool Decode(ArrayView<const uint8_t> data, size_t* offset, MoqtMessageParameters* out);
};
enum class MoqControlMessageType : uint64_t {
  kRequestUpdate = 0x02, kSubscribe = 0x03, kSubscribeOk = 0x04, kPublishNamespace = 0x06,
  kRequestOk = 0x07, kNamespace = 0x08, kNamespaceDone = 0x0E, kGoaway = 0x10,
  kSubscribeNamespace = 0x11, kSetup = 0x2F00, };
struct MoqControlMessage {
  MoqControlMessageType type = MoqControlMessageType::kSetup;
  uint64_t request_id = 0, required_request_id_delta = 0, track_alias = 0, subscribe_options = 0x01;
  uint64_t goaway_timeout_ms = 0;
  MoqtTrackNamespace track_namespace;
  std::string track_name, new_session_uri;
  std::vector<MoqtKeyValuePair> setup_options, track_properties;
  MoqtMessageParameters parameters;
  std::vector<uint8_t> Encode() const;
  static std::optional<MoqControlMessage> Decode(ArrayView<const uint8_t> data, size_t* consumed,
      bool* out_protocol_violation = nullptr, uint64_t* out_error_code = nullptr);
};
struct MoqSubgroupHeader {
  uint64_t track_alias = 0, group_id = 0, subgroup_id = 0;
  uint8_t publisher_priority = 64;
  bool has_properties = false, subgroup_id_from_first_object = false;
  bool end_of_group = false, default_priority = false;
  std::vector<uint8_t> Encode() const;
  static std::optional<MoqSubgroupHeader> Decode(ArrayView<const uint8_t> data, size_t* consumed,
                                                 bool* out_protocol_violation = nullptr);
};
enum class MoqtObjectStatus : uint64_t { kNormal = 0x00, kEndOfGroup = 0x03, kEndOfTrack = 0x04 };
struct MoqtSubgroupObject {
  uint64_t object_id = 0;
  std::vector<MoqtKeyValuePair> properties;
  MoqtObjectStatus status = MoqtObjectStatus::kNormal;
  std::vector<uint8_t> payload;
  std::vector<uint8_t> Encode(std::optional<uint64_t> prev_object_id,
                              bool header_has_properties = false) const;
  static std::optional<MoqtSubgroupObject> Decode(ArrayView<const uint8_t> data,
      std::optional<uint64_t> prev_object_id, bool header_has_properties, size_t* consumed, bool*
      out_protocol_violation = nullptr, uint64_t* out_error_code = nullptr);
};
struct MoqtObjectDatagram {
  uint64_t track_alias = 0, group_id = 0, object_id = 0;
  uint8_t publisher_priority = 64;
  bool end_of_group = false, default_priority = false;
  std::vector<MoqtKeyValuePair> properties;
  MoqtObjectStatus status = MoqtObjectStatus::kNormal;
  std::vector<uint8_t> payload;
  std::vector<uint8_t> Encode() const;
  static std::optional<MoqtObjectDatagram> Decode(ArrayView<const uint8_t> data, bool*
      out_protocol_violation = nullptr, uint64_t* out_error_code = nullptr);
};
inline constexpr uint64_t kMoqUpstreamDataTrackAlias = 3, kMoqDownstreamDataTrackAlias = 50;
struct MoqDataObject {
  uint64_t object_id = 0, timestamp_us = 0;
  std::string sender_peer_id, label, protocol;
  bool is_binary = true, ordered = true, is_close = false;
  std::vector<uint8_t> payload;
};
class MoqDataPackager {
 public:
  static std::vector<uint8_t> PackObject(const MoqDataObject& obj);
  static std::optional<MoqDataObject> UnpackObject(ArrayView<const uint8_t> data, size_t* consumed);
};
class LocFramePackager {
 public:
  static std::optional<EncodedVideoFrame> UnpackPayload(ArrayView<const uint8_t> payload);
  static std::vector<uint8_t> PackObject(uint64_t object_id, const EncodedVideoFrame& frame,
                                         std::optional<uint64_t> prev_object_id = std::nullopt);
  static std::optional<EncodedVideoFrame> UnpackObject(ArrayView<const uint8_t> data, size_t*
      consumed, uint64_t* out_object_id, std::optional<uint64_t> prev_object_id = std::nullopt);
};
class MoqBweAdapter {
 public:
  MoqBweAdapter(DataRate min_r, DataRate max_r, DataRate start_r = DataRate::Zero())
      : min_bitrate_(min_r), max_bitrate_(max_r), start_bitrate_(start_r) {}
  TargetTransferRate ConvertSnapshot(const QuicCongestionSnapshot& snap) const;
 private:
  DataRate min_bitrate_, max_bitrate_, start_bitrate_;
  mutable std::mutex mu_;
  mutable DataRate app_limited_probe_rate_ = DataRate::Zero();
  mutable Timestamp last_probe_step_ = Timestamp::MinusInfinity();
};
struct ParsedMoqUrl {
  std::string scheme = "moqt", host = "127.0.0.1";
  uint16_t port = 4433;
  std::string authority = "127.0.0.1:4433", path = "/moq";
  bool use_webtransport = false;
};
namespace moq_detail {

struct MoqReadBuffer {
  std::vector<uint8_t> data;
  size_t off = 0;
  ArrayView<const uint8_t> View() const { return {data.data() + off, data.size() - off}; }
  size_t Size() const { return data.size() - off; }
  bool Empty() const { return off >= data.size(); }
  void Clear() {
    data.clear();
    off = 0;
  }
  bool Append(ArrayView<const uint8_t> chunk, size_t max_bytes);
  void Consume(size_t n);
};
enum class MoqtUniClassify : uint8_t { kNeedMore, kControl, kSubgroup, kError };
struct MoqtReqTracker {
  std::set<uint64_t> seen_ids;
  void Clear() { seen_ids.clear(); }
  bool Accept(const MoqControlMessage& msg, bool expect_even, bool first_on_stream,
              uint64_t* out_err);
};
MoqtUniClassify PeekMoqtUniType(ArrayView<const uint8_t> data);
MoqtUniClassify StepMoqtUni(MoqReadBuffer* buf, bool fin, bool consume_hdr,
    std::optional<uint64_t>* ctrl_sid, uint64_t sid, MoqSubgroupHeader* out_hdr, bool* out_erase);
bool VerifyMoqtAuthTokens(const std::vector<std::vector<uint8_t>>& raw_tokens,
                          std::string_view expected);
std::vector<uint8_t> EncodeMoqtSetup(std::string_view impl, std::string_view path = {},
                                     std::string_view authority = {},
                                     std::string_view auth_token = {});
std::vector<uint8_t> EncodeMoqtSubscribe(uint64_t req_id, const MoqtTrackNamespace& ns,
    std::string_view name, uint8_t prio, MoqFilterType filter, std::optional<uint8_t> fwd =
    std::nullopt, std::optional<uint64_t> timeout_ms = std::nullopt, std::optional<uint64_t> ngr =
    std::nullopt);
inline std::optional<MoqControlMessage> DecodeNextMoqtCtrl(MoqReadBuffer* buf, bool* viol,
                                                           uint64_t* err) {
  size_t c = 0;
  auto m = MoqControlMessage::Decode(buf->View(), &c, viol, err);
  if (*viol) {
    buf->Clear();
  } else if (m) {
    buf->Consume(c);
  }
  return *viol ? std::nullopt : m;
}
template <typename MsgFn, typename FailFn> bool DrainMoqtCtrl(MoqReadBuffer* buf, ArrayView<const
    uint8_t> chunk, size_t max_bytes, MsgFn&& on_msg, FailFn&& on_fail) {
  if (!chunk.empty() && !buf->Append(chunk, max_bytes)) {
    buf->Clear();
    on_fail(kMoqtErrProtocolViolation);
    return false;
  }
  while (!buf->Empty()) {
    bool viol = false;
    uint64_t err = kMoqtErrProtocolViolation;
    auto msg = DecodeNextMoqtCtrl(buf, &viol, &err);
    if (viol) {
      on_fail(err);
      return false;
    }
    if (!msg || !on_msg(*msg)) {
      return !viol;
    }
  }
  return true;
}
inline std::vector<uint8_t> EncodeMoqtSimple(MoqControlMessageType type) {
  MoqControlMessage m;
  m.type = type;
  return m.Encode();
}
inline std::vector<uint8_t> EncodeMoqtSubscribeOk(uint64_t alias) {
  MoqControlMessage m;
  m.type = MoqControlMessageType::kSubscribeOk;
  m.track_alias = alias;
  m.track_properties.push_back(MoqtKeyValuePair::MakeVarInt(kMoqtPropDynamicGroups, 1));
  return m.Encode();
}
inline std::vector<uint8_t> EncodeMoqtNamespace(const MoqtTrackNamespace& suffix, bool is_done) {
  MoqControlMessage m;
  m.type = is_done ? MoqControlMessageType::kNamespaceDone : MoqControlMessageType::kNamespace;
  m.track_namespace = suffix;
  return m.Encode();
}
inline std::vector<uint8_t> EncodeMoqtReqUpdate(uint64_t req_id, std::optional<uint8_t> fwd,
                                                std::optional<uint64_t> ngr) {
  MoqControlMessage m;
  m.type = MoqControlMessageType::kRequestUpdate;
  m.request_id = req_id;
  m.parameters.forward = fwd;
  m.parameters.new_group_request = ngr;
  return m.Encode();
}
inline std::vector<uint8_t> EncodeMoqtNsReq(MoqControlMessageType type, uint64_t req_id,
                                            MoqtTrackNamespace ns) {
  MoqControlMessage m;
  m.type = type;
  m.request_id = req_id;
  m.track_namespace = std::move(ns);
  return m.Encode();
}

}  // namespace moq_detail

class MoqRelayBackend final : public ISessionBackend {
 public:
  MoqRelayBackend(Clock* clock, SdkTaskQueues* queues, const EngineConfig& config,
      ISessionBackendObserver* observer, std::shared_ptr<IMoqQuicEngine> quic_engine = nullptr);
  ~MoqRelayBackend() override = default;
  static ParsedMoqUrl ParseMoqUrl(std::string_view url);
  int StartSession(const std::string& r, const std::string& p) override {
    return s_->StartSession(r, p);
  }
  void StopSession() override { s_->StopSession(); }
  int SendEncodedFrame(EncodedVideoFrame f) override { return s_->SendEncodedFrame(std::move(f)); }
  void SetLayerActive(SpatialLayer l, bool a) override { s_->SetLayerActive(l, a); }
  void ReportDecodeTime(TimeDelta t) override { s_->ReportDecodeTime(t); }
  int SubscribeRemoteTrack(const std::string& id, SpatialLayer l) override {
    return s_->SubscribeRemoteTrack(id, l);
  }
  int SwitchSubscribedLayer(const std::string& id, SpatialLayer l) override {
    return s_->SwitchSubscribedLayer(id, l);
  }
  int UnsubscribeRemoteTrack(const std::string& id) override {
    return s_->UnsubscribeRemoteTrack(id);
  }
  int RequestRemoteKeyFrame(const std::string& id) override {
    return s_->RequestRemoteKeyFrame(id);
  }
  int CreateDataChannel(const DataChannelConfig& c) override { return s_->CreateDataChannel(c); }
  int SendData(int id, ArrayView<const uint8_t> p, bool b) override {
    return s_->SendData(id, p, b);
  }
  int CloseDataChannel(int id) override { return s_->CloseDataChannel(id); }
  int SetQuicCongestionControl(rtc_quic_cc_algo_e a) override {
    return s_->SetQuicCongestionControl(a);
  }
  int SetCustomQuicCongestionController(
      std::shared_ptr<IQuicCongestionControllerFactory> f) override {
    return s_->SetCustomQuicCongestionController(std::move(f));
  }
 private:
  std::unique_ptr<ISessionBackend> s_;
};

}  // namespace rtc

#endif  // SRC_MOQ_MOQ_TRANSPORT_H_
