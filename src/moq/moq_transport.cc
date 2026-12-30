#include "moq/moq_transport.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <limits>

#include "modules/rtp_rtcp/byte_io.h"
#include "moq/asio_quic_transport.h"
#include "moq/http3_webtransport.h"
#include "rtc_base/json_utils.h"
#include "rtc_base/logging.h"

namespace rtc {

namespace {
constexpr size_t kMaxUniBufferBytes = 8 * 1024 * 1024;
// 预留三个最长 1024 字节的字符串以及对象、子组和变长整数头部。
constexpr size_t kMaxDataPayloadBytes = kMaxUniBufferBytes - 4096;

bool ValidChannelText(std::string_view value) {
  return value.size() <= 1024 && IsValidUtf8(value);
}

bool ValidTextPayload(ArrayView<const uint8_t> payload) {
  return payload.empty() || IsValidUtf8(std::string_view(
      reinterpret_cast<const char*>(payload.data()), payload.size()));
}
}  // 匿名命名空间

// ======================= QuicVarInt 变长整数编解码（RFC 9000 第 16 节） =======================

void QuicVarInt::Append(uint64_t val, std::vector<uint8_t>* dst) {
  if (val <= 63) {
    dst->push_back(static_cast<uint8_t>(val));
  } else if (val <= 16383) {
    uint8_t b[2];
    WriteBigEndian16(b, static_cast<uint16_t>(val) | 0x4000u);
    dst->insert(dst->end(), b, b + 2);
  } else if (val <= 1073741823ULL) {
    uint8_t b[4];
    WriteBigEndian32(b, static_cast<uint32_t>(val) | 0x80000000u);
    dst->insert(dst->end(), b, b + 4);
  } else {
    uint8_t b[8];
    WriteBigEndian32(
        b, static_cast<uint32_t>((val >> 32) & 0x3FFFFFFFULL) | 0xC0000000u);
    WriteBigEndian32(b + 4, static_cast<uint32_t>(val & 0xFFFFFFFFULL));
    dst->insert(dst->end(), b, b + 8);
  }
}

bool QuicVarInt::Read(ArrayView<const uint8_t> data,
                      size_t* offset,
                      uint64_t* out_val) {
  if (*offset >= data.size()) {
    return false;
  }
  const uint8_t first = data[*offset];
  const uint8_t prefix = first >> 6;
  const size_t nbytes = size_t{1} << prefix;
  if (nbytes > data.size() - *offset) {
    return false;
  }

  uint64_t v = first & 0x3Fu;
  for (size_t i = 1; i < nbytes; ++i) {
    v = (v << 8) | data[*offset + i];
  }
  *offset += nbytes;
  *out_val = v;
  return true;
}

void QuicVarInt::AppendString(std::string_view str, std::vector<uint8_t>* dst) {
  Append(str.size(), dst);
  dst->insert(dst->end(), str.begin(), str.end());
}

bool QuicVarInt::ReadString(ArrayView<const uint8_t> data,
                            size_t* offset,
                            std::string* out_str) {
  uint64_t slen = 0;
  if (!Read(data, offset, &slen) || slen > data.size() - *offset) {
    return false;
  }
  out_str->assign(reinterpret_cast<const char*>(data.data() + *offset),
                  static_cast<size_t>(slen));
  *offset += static_cast<size_t>(slen);
  return true;
}

// ======================= MoqtVarInt 变长整数编解码（draft-17 第 1.4.1 节 vi64） =======================

void MoqtVarInt::Append(uint64_t val, std::vector<uint8_t>* dst) {
  if (val < (uint64_t{1} << 7)) {
    dst->push_back(static_cast<uint8_t>(val));
  } else if (val < (uint64_t{1} << 14)) {
    dst->push_back(static_cast<uint8_t>(0x80u | (val >> 8)));
    dst->push_back(static_cast<uint8_t>(val & 0xFFu));
  } else if (val < (uint64_t{1} << 21)) {
    dst->push_back(static_cast<uint8_t>(0xC0u | (val >> 16)));
    dst->push_back(static_cast<uint8_t>((val >> 8) & 0xFFu));
    dst->push_back(static_cast<uint8_t>(val & 0xFFu));
  } else if (val < (uint64_t{1} << 28)) {
    dst->push_back(static_cast<uint8_t>(0xE0u | (val >> 24)));
    for (int s = 16; s >= 0; s -= 8) {
      dst->push_back(static_cast<uint8_t>((val >> s) & 0xFFu));
    }
  } else if (val < (uint64_t{1} << 35)) {
    dst->push_back(static_cast<uint8_t>(0xF0u | (val >> 32)));
    for (int s = 24; s >= 0; s -= 8) {
      dst->push_back(static_cast<uint8_t>((val >> s) & 0xFFu));
    }
  } else if (val < (uint64_t{1} << 42)) {
    dst->push_back(static_cast<uint8_t>(0xF8u | (val >> 40)));
    for (int s = 32; s >= 0; s -= 8) {
      dst->push_back(static_cast<uint8_t>((val >> s) & 0xFFu));
    }
  } else if (val < (uint64_t{1} << 56)) {
    dst->push_back(0xFEu);
    for (int s = 48; s >= 0; s -= 8) {
      dst->push_back(static_cast<uint8_t>((val >> s) & 0xFFu));
    }
  } else {
    dst->push_back(0xFFu);
    for (int s = 56; s >= 0; s -= 8) {
      dst->push_back(static_cast<uint8_t>((val >> s) & 0xFFu));
    }
  }
}

bool MoqtVarInt::Read(ArrayView<const uint8_t> data,
                      size_t* offset,
                      uint64_t* out_val,
                      bool* out_invalid_codepoint) {
  if (out_invalid_codepoint != nullptr) {
    *out_invalid_codepoint = false;
  }
  if (*offset >= data.size()) {
    return false;
  }
  const uint8_t b0 = data[*offset];
  if ((b0 & 0xFEu) == 0xFCu) {
    // draft-17 第 1.4.1 节：1111110x（0xFC / 0xFD）为非法编码点，须触发 PROTOCOL_VIOLATION。
    if (out_invalid_codepoint != nullptr) {
      *out_invalid_codepoint = true;
    }
    return false;
  }

  size_t total_len = 1;
  uint8_t first_mask = 0x7Fu;
  if ((b0 & 0x80u) == 0) {
    total_len = 1;
    first_mask = 0x7Fu;
  } else if ((b0 & 0xC0u) == 0x80u) {
    total_len = 2;
    first_mask = 0x3Fu;
  } else if ((b0 & 0xE0u) == 0xC0u) {
    total_len = 3;
    first_mask = 0x1Fu;
  } else if ((b0 & 0xF0u) == 0xE0u) {
    total_len = 4;
    first_mask = 0x0Fu;
  } else if ((b0 & 0xF8u) == 0xF0u) {
    total_len = 5;
    first_mask = 0x07u;
  } else if ((b0 & 0xFCu) == 0xF8u) {
    total_len = 6;
    first_mask = 0x03u;
  } else if (b0 == 0xFEu) {
    total_len = 8;
    first_mask = 0x00u;
  } else {
    total_len = 9;
    first_mask = 0x00u;
  }

  if (total_len > data.size() - *offset) {
    return false;
  }
  uint64_t val = b0 & first_mask;
  for (size_t i = 1; i < total_len; ++i) {
    val = (val << 8) | data[*offset + i];
  }
  *offset += total_len;
  *out_val = val;
  return true;
}

void MoqtVarInt::AppendBytes(ArrayView<const uint8_t> bytes,
                             std::vector<uint8_t>* dst) {
  Append(bytes.size(), dst);
  dst->insert(dst->end(), bytes.begin(), bytes.end());
}

bool MoqtVarInt::ReadBytes(ArrayView<const uint8_t> data,
                           size_t* offset,
                           std::vector<uint8_t>* out_bytes,
                           size_t max_len,
                           bool* out_invalid_codepoint) {
  uint64_t len = 0;
  if (!Read(data, offset, &len, out_invalid_codepoint) || len > max_len ||
      len > data.size() - *offset) {
    return false;
  }
  out_bytes->assign(data.data() + *offset,
                    data.data() + *offset + static_cast<size_t>(len));
  *offset += static_cast<size_t>(len);
  return true;
}

void MoqtVarInt::AppendString(std::string_view str, std::vector<uint8_t>* dst) {
  Append(str.size(), dst);
  dst->insert(dst->end(), str.begin(), str.end());
}

bool MoqtVarInt::ReadString(ArrayView<const uint8_t> data,
                            size_t* offset,
                            std::string* out_str,
                            size_t max_len) {
  uint64_t len = 0;
  if (!Read(data, offset, &len) || len > max_len ||
      len > data.size() - *offset) {
    return false;
  }
  out_str->assign(reinterpret_cast<const char*>(data.data() + *offset),
                  static_cast<size_t>(len));
  *offset += static_cast<size_t>(len);
  return true;
}

// ======================= MoqtKeyValuePair 与 MoqtTrackNamespace =======================

MoqtKeyValuePair MoqtKeyValuePair::MakeVarInt(uint64_t even_type,
                                              uint64_t val) {
  MoqtKeyValuePair kv;
  kv.type = even_type;
  kv.int_value = val;
  return kv;
}

MoqtKeyValuePair MoqtKeyValuePair::MakeBytes(uint64_t odd_type,
                                             ArrayView<const uint8_t> bytes) {
  MoqtKeyValuePair kv;
  kv.type = odd_type;
  kv.bytes_value.assign(bytes.begin(), bytes.end());
  return kv;
}

MoqtKeyValuePair MoqtKeyValuePair::MakeString(uint64_t odd_type,
                                              std::string_view str) {
  MoqtKeyValuePair kv;
  kv.type = odd_type;
  kv.bytes_value.assign(str.begin(), str.end());
  return kv;
}

bool MoqtKeyValuePair::EncodeList(const std::vector<MoqtKeyValuePair>& items,
                                  std::vector<uint8_t>* out) {
  std::vector<MoqtKeyValuePair> sorted = items;
  std::sort(sorted.begin(), sorted.end(),
            [](const MoqtKeyValuePair& a, const MoqtKeyValuePair& b) {
              return a.type < b.type;
            });
  uint64_t prev_type = 0;
  for (const auto& item : sorted) {
    if (item.type < prev_type) {
      return false;
    }
    const uint64_t delta = item.type - prev_type;
    prev_type = item.type;
    MoqtVarInt::Append(delta, out);
    if ((item.type & 1u) == 0) {
      MoqtVarInt::Append(item.int_value, out);
    } else {
      if (item.bytes_value.size() > 65535) {
        return false;
      }
      MoqtVarInt::AppendBytes(item.bytes_value, out);
    }
  }
  return true;
}

bool MoqtKeyValuePair::DecodeList(ArrayView<const uint8_t> data,
                                  size_t* offset,
                                  std::vector<MoqtKeyValuePair>* out_items,
                                  bool* out_invalid_codepoint) {
  if (out_invalid_codepoint != nullptr) {
    *out_invalid_codepoint = false;
  }
  out_items->clear();
  uint64_t prev_type = 0;
  while (*offset < data.size()) {
    uint64_t delta = 0;
    bool bad_cp = false;
    if (!MoqtVarInt::Read(data, offset, &delta, &bad_cp) ||
        delta > std::numeric_limits<uint64_t>::max() - prev_type) {
      if (bad_cp && out_invalid_codepoint != nullptr) {
        *out_invalid_codepoint = true;
      }
      return false;
    }
    const uint64_t cur_type = prev_type + delta;
    prev_type = cur_type;
    MoqtKeyValuePair kv;
    kv.type = cur_type;
    if ((cur_type & 1u) == 0) {
      if (!MoqtVarInt::Read(data, offset, &kv.int_value, &bad_cp)) {
        if (bad_cp && out_invalid_codepoint != nullptr) {
          *out_invalid_codepoint = true;
        }
        return false;
      }
    } else {
      if (!MoqtVarInt::ReadBytes(data, offset, &kv.bytes_value, 65535,
                                 &bad_cp)) {
        if (bad_cp && out_invalid_codepoint != nullptr) {
          *out_invalid_codepoint = true;
        }
        return false;
      }
    }
    out_items->push_back(std::move(kv));
  }
  return true;
}

bool MoqtTrackNamespace::ValidWithTrackName(std::string_view name) const {
  if (fields.size() > 32 || name.size() > 4096) {
    return false;
  }
  size_t remaining = 4096 - name.size();
  for (const auto& f : fields) {
    if (f.empty() || f.size() > remaining) {
      return false;
    }
    remaining -= f.size();
  }
  return true;
}

bool MoqtTrackNamespace::Encode(std::vector<uint8_t>* out) const {
  if (!ValidWithTrackName({})) {
    return false;
  }
  MoqtVarInt::Append(fields.size(), out);
  for (const auto& f : fields) {
    MoqtVarInt::AppendString(f, out);
  }
  return true;
}

bool MoqtTrackNamespace::Decode(ArrayView<const uint8_t> data,
                                size_t* offset,
                                MoqtTrackNamespace* out) {
  out->fields.clear();
  uint64_t count = 0;
  if (!MoqtVarInt::Read(data, offset, &count) || count > 32) {
    return false;
  }
  size_t total_bytes = 0;
  out->fields.reserve(static_cast<size_t>(count));
  for (uint64_t i = 0; i < count; ++i) {
    std::string field;
    if (!MoqtVarInt::ReadString(data, offset, &field, 4096) || field.empty()) {
      return false;
    }
    total_bytes += field.size();
    if (total_bytes > 4096) {
      return false;
    }
    out->fields.push_back(std::move(field));
  }
  return true;
}

bool MoqtTrackNamespace::StartsWith(const MoqtTrackNamespace& prefix) const {
  if (prefix.fields.size() > fields.size()) {
    return false;
  }
  for (size_t i = 0; i < prefix.fields.size(); ++i) {
    if (fields[i] != prefix.fields[i]) {
      return false;
    }
  }
  return true;
}

MoqtTrackNamespace MoqtTrackNamespace::SuffixAfter(
    const MoqtTrackNamespace& prefix) const {
  MoqtTrackNamespace suf;
  if (!StartsWith(prefix)) {
    return suf;
  }
  suf.fields.assign(
      fields.begin() + static_cast<ptrdiff_t>(prefix.fields.size()),
      fields.end());
  return suf;
}

MoqtTrackNamespace MoqtTrackNamespace::WithSuffix(
    const MoqtTrackNamespace& suffix) const {
  MoqtTrackNamespace combined = *this;
  combined.fields.insert(combined.fields.end(), suffix.fields.begin(),
                         suffix.fields.end());
  return combined;
}

std::string MoqtTrackNamespace::ToSlashString() const {
  std::string out;
  for (size_t i = 0; i < fields.size(); ++i) {
    if (i > 0) {
      out.push_back('/');
    }
    out += fields[i];
  }
  return out;
}

MoqtTrackNamespace MoqtTrackNamespace::FromSlashString(std::string_view text) {
  MoqtTrackNamespace ns;
  size_t pos = 0;
  while (pos < text.size()) {
    const size_t slash = text.find('/', pos);
    const std::string_view part =
        (slash == std::string_view::npos) ? text.substr(pos)
                                          : text.substr(pos, slash - pos);
    if (!part.empty()) {
      ns.fields.emplace_back(part);
    }
    if (slash == std::string_view::npos) {
      break;
    }
    pos = slash + 1;
  }
  return ns;
}

MoqtTrackNamespace MoqtTrackNamespace::MakeRoomPrefix(std::string_view room_id) {
  MoqtTrackNamespace ns;
  ns.fields.push_back("rtc");
  ns.fields.emplace_back(room_id.empty() ? "default" : room_id);
  return ns;
}

MoqtTrackNamespace MoqtTrackNamespace::MakePeerNamespace(
    std::string_view room_id,
    std::string_view peer_id) {
  MoqtTrackNamespace ns = MakeRoomPrefix(room_id);
  ns.fields.emplace_back(peer_id.empty() ? "peer" : peer_id);
  return ns;
}

// ======================= MoqtSubscriptionFilter 与 MoqtMessageParameters =======================

std::vector<uint8_t> MoqtSubscriptionFilter::Encode() const {
  std::vector<uint8_t> out;
  MoqtVarInt::Append(static_cast<uint64_t>(type), &out);
  if (type == MoqFilterType::kAbsoluteStart ||
      type == MoqFilterType::kAbsoluteRange) {
    MoqtVarInt::Append(start_location.group, &out);
    MoqtVarInt::Append(start_location.object, &out);
  }
  if (type == MoqFilterType::kAbsoluteRange) {
    MoqtVarInt::Append(end_group_delta, &out);
  }
  return out;
}

std::optional<MoqtSubscriptionFilter> MoqtSubscriptionFilter::Decode(
    ArrayView<const uint8_t> data) {
  size_t off = 0;
  uint64_t raw_type = 0;
  if (!MoqtVarInt::Read(data, &off, &raw_type) || raw_type < 0x01 ||
      raw_type > 0x04) {
    return std::nullopt;
  }
  MoqtSubscriptionFilter f;
  f.type = static_cast<MoqFilterType>(raw_type);
  if (f.type == MoqFilterType::kAbsoluteStart ||
      f.type == MoqFilterType::kAbsoluteRange) {
    if (!MoqtVarInt::Read(data, &off, &f.start_location.group) ||
        !MoqtVarInt::Read(data, &off, &f.start_location.object)) {
      return std::nullopt;
    }
  }
  if (f.type == MoqFilterType::kAbsoluteRange &&
      !MoqtVarInt::Read(data, &off, &f.end_group_delta)) {
    return std::nullopt;
  }
  if (off != data.size()) {
    return std::nullopt;
  }
  return f;
}

bool MoqtMessageParameters::Encode(std::vector<uint8_t>* out) const {
  struct RawParam {
    uint64_t type = 0;
    std::vector<uint8_t> encoded_val;
  };
  std::vector<RawParam> params;

  if (delivery_timeout_ms.has_value()) {
    RawParam p{0x02, {}};
    MoqtVarInt::Append(*delivery_timeout_ms, &p.encoded_val);
    params.push_back(std::move(p));
  }
  for (const auto& tok : authorization_tokens) {
    RawParam p{0x03, {}};
    MoqtVarInt::AppendBytes(tok, &p.encoded_val);
    params.push_back(std::move(p));
  }
  if (rendezvous_timeout_ms.has_value()) {
    RawParam p{0x04, {}};
    MoqtVarInt::Append(*rendezvous_timeout_ms, &p.encoded_val);
    params.push_back(std::move(p));
  }
  if (expires_ms.has_value()) {
    RawParam p{0x08, {}};
    MoqtVarInt::Append(*expires_ms, &p.encoded_val);
    params.push_back(std::move(p));
  }
  if (largest_object.has_value()) {
    RawParam p{0x09, {}};
    MoqtVarInt::Append(largest_object->group, &p.encoded_val);
    MoqtVarInt::Append(largest_object->object, &p.encoded_val);
    params.push_back(std::move(p));
  }
  if (forward.has_value()) {
    if (*forward > 1) {
      return false;
    }
    params.push_back(RawParam{0x10, {*forward}});
  }
  if (subscriber_priority.has_value()) {
    params.push_back(RawParam{0x20, {*subscriber_priority}});
  }
  if (subscription_filter.has_value()) {
    RawParam p{0x21, {}};
    const auto fbytes = subscription_filter->Encode();
    MoqtVarInt::AppendBytes(fbytes, &p.encoded_val);
    params.push_back(std::move(p));
  }
  if (group_order.has_value()) {
    if (*group_order < 1 || *group_order > 2) {
      return false;
    }
    params.push_back(RawParam{0x22, {*group_order}});
  }
  if (new_group_request.has_value()) {
    RawParam p{0x32, {}};
    MoqtVarInt::Append(*new_group_request, &p.encoded_val);
    params.push_back(std::move(p));
  }

  MoqtVarInt::Append(params.size(), out);
  uint64_t prev_type = 0;
  for (const auto& p : params) {
    const uint64_t delta = p.type - prev_type;
    prev_type = p.type;
    MoqtVarInt::Append(delta, out);
    out->insert(out->end(), p.encoded_val.begin(), p.encoded_val.end());
  }
  return true;
}

bool MoqtMessageParameters::Decode(ArrayView<const uint8_t> data,
                                   size_t* offset,
                                   MoqtMessageParameters* out) {
  *out = MoqtMessageParameters{};
  uint64_t num_params = 0;
  if (!MoqtVarInt::Read(data, offset, &num_params) || num_params > 64) {
    return false;
  }
  uint64_t prev_type = 0;
  for (uint64_t i = 0; i < num_params; ++i) {
    uint64_t delta = 0;
    if (!MoqtVarInt::Read(data, offset, &delta) ||
        delta > std::numeric_limits<uint64_t>::max() - prev_type) {
      return false;
    }
    const uint64_t ptype = prev_type + delta;
    if (i > 0 && delta == 0 && ptype != 0x03) {
      // 除 AUTHORIZATION_TOKEN (0x03) 外，同一消息内禁止重复出现相同参数类型。
      return false;
    }
    prev_type = ptype;

    switch (ptype) {
      case 0x02: {
        uint64_t v = 0;
        if (!MoqtVarInt::Read(data, offset, &v)) {
          return false;
        }
        out->delivery_timeout_ms = v;
        break;
      }
      case 0x03: {
        std::vector<uint8_t> tok;
        if (!MoqtVarInt::ReadBytes(data, offset, &tok, 65535)) {
          return false;
        }
        out->authorization_tokens.push_back(std::move(tok));
        break;
      }
      case 0x04: {
        uint64_t v = 0;
        if (!MoqtVarInt::Read(data, offset, &v)) {
          return false;
        }
        out->rendezvous_timeout_ms = v;
        break;
      }
      case 0x08: {
        uint64_t v = 0;
        if (!MoqtVarInt::Read(data, offset, &v)) {
          return false;
        }
        out->expires_ms = v;
        break;
      }
      case 0x09: {
        MoqtLocation loc;
        if (!MoqtVarInt::Read(data, offset, &loc.group) ||
            !MoqtVarInt::Read(data, offset, &loc.object)) {
          return false;
        }
        out->largest_object = loc;
        break;
      }
      case 0x10: {
        if (*offset >= data.size()) {
          return false;
        }
        const uint8_t fwd = data[(*offset)++];
        if (fwd > 1) {
          return false;
        }
        out->forward = fwd;
        break;
      }
      case 0x20: {
        if (*offset >= data.size()) {
          return false;
        }
        out->subscriber_priority = data[(*offset)++];
        break;
      }
      case 0x21: {
        std::vector<uint8_t> fbytes;
        if (!MoqtVarInt::ReadBytes(data, offset, &fbytes, 64)) {
          return false;
        }
        auto parsed_f = MoqtSubscriptionFilter::Decode(fbytes);
        if (!parsed_f.has_value()) {
          return false;
        }
        out->subscription_filter = *parsed_f;
        break;
      }
      case 0x22: {
        if (*offset >= data.size()) {
          return false;
        }
        const uint8_t go = data[(*offset)++];
        if (go < 1 || go > 2) {
          return false;
        }
        out->group_order = go;
        break;
      }
      case 0x32: {
        uint64_t v = 0;
        if (!MoqtVarInt::Read(data, offset, &v)) {
          return false;
        }
        out->new_group_request = v;
        break;
      }
      default:
        // draft-17 第 9.3 节：收到未协商的未知 Message Parameter 必须作为协议违规拒绝。
        return false;
    }
  }
  return true;
}

// ======================= MoqControlMessage 控制消息编解码（draft-17 第 9 章） =======================

std::vector<uint8_t> MoqControlMessage::Encode() const {
  if (!track_namespace.ValidWithTrackName(track_name)) {
    return {};
  }
  std::vector<uint8_t> body;
  body.reserve(64);

  switch (type) {
    case MoqControlMessageType::kSetup: {
      if (!MoqtKeyValuePair::EncodeList(setup_options, &body)) {
        return {};
      }
      break;
    }
    case MoqControlMessageType::kGoaway: {
      MoqtVarInt::AppendString(new_session_uri, &body);
      MoqtVarInt::Append(goaway_timeout_ms, &body);
      break;
    }
    case MoqControlMessageType::kRequestOk:
    case MoqControlMessageType::kPublishOk: {
      if (!parameters.Encode(&body)) {
        return {};
      }
      break;
    }
    case MoqControlMessageType::kRequestError: {
      MoqtVarInt::Append(error_or_status_code, &body);
      MoqtVarInt::Append(retry_interval_or_stream_count, &body);
      MoqtVarInt::AppendString(reason_phrase, &body);
      break;
    }
    case MoqControlMessageType::kSubscribe:
    case MoqControlMessageType::kTrackStatus: {
      MoqtVarInt::Append(request_id, &body);
      MoqtVarInt::Append(required_request_id_delta, &body);
      track_namespace.Encode(&body);
      MoqtVarInt::AppendString(track_name, &body);
      if (!parameters.Encode(&body)) {
        return {};
      }
      break;
    }
    case MoqControlMessageType::kSubscribeOk: {
      MoqtVarInt::Append(track_alias, &body);
      if (!parameters.Encode(&body)) {
        return {};
      }
      if (!MoqtKeyValuePair::EncodeList(track_properties, &body)) {
        return {};
      }
      break;
    }
    case MoqControlMessageType::kRequestUpdate: {
      MoqtVarInt::Append(request_id, &body);
      MoqtVarInt::Append(required_request_id_delta, &body);
      if (!parameters.Encode(&body)) {
        return {};
      }
      break;
    }
    case MoqControlMessageType::kPublish: {
      MoqtVarInt::Append(request_id, &body);
      MoqtVarInt::Append(required_request_id_delta, &body);
      track_namespace.Encode(&body);
      MoqtVarInt::AppendString(track_name, &body);
      MoqtVarInt::Append(track_alias, &body);
      if (!parameters.Encode(&body)) {
        return {};
      }
      if (!MoqtKeyValuePair::EncodeList(track_properties, &body)) {
        return {};
      }
      break;
    }
    case MoqControlMessageType::kPublishDone: {
      MoqtVarInt::Append(error_or_status_code, &body);
      MoqtVarInt::Append(retry_interval_or_stream_count, &body);
      MoqtVarInt::AppendString(reason_phrase, &body);
      break;
    }
    case MoqControlMessageType::kPublishNamespace: {
      MoqtVarInt::Append(request_id, &body);
      MoqtVarInt::Append(required_request_id_delta, &body);
      track_namespace.Encode(&body);
      if (!parameters.Encode(&body)) {
        return {};
      }
      break;
    }
    case MoqControlMessageType::kSubscribeNamespace: {
      MoqtVarInt::Append(request_id, &body);
      MoqtVarInt::Append(required_request_id_delta, &body);
      track_namespace.Encode(&body);
      MoqtVarInt::Append(subscribe_options, &body);
      if (!parameters.Encode(&body)) {
        return {};
      }
      break;
    }
    case MoqControlMessageType::kNamespace:
    case MoqControlMessageType::kNamespaceDone: {
      track_namespace.Encode(&body);
      break;
    }
    case MoqControlMessageType::kPublishBlocked: {
      track_namespace.Encode(&body);
      MoqtVarInt::AppendString(track_name, &body);
      break;
    }
    case MoqControlMessageType::kFetch: {
      MoqtVarInt::Append(request_id, &body);
      MoqtVarInt::Append(required_request_id_delta, &body);
      MoqtVarInt::Append(fetch_type, &body);
      if (fetch_type == 0x01) {
        track_namespace.Encode(&body);
        MoqtVarInt::AppendString(track_name, &body);
        MoqtVarInt::Append(fetch_start_location.group, &body);
        MoqtVarInt::Append(fetch_start_location.object, &body);
        MoqtVarInt::Append(fetch_end_location.group, &body);
        MoqtVarInt::Append(fetch_end_location.object, &body);
      } else {
        MoqtVarInt::Append(joining_request_id, &body);
        MoqtVarInt::Append(joining_start, &body);
      }
      if (!parameters.Encode(&body)) {
        return {};
      }
      break;
    }
    case MoqControlMessageType::kFetchOk: {
      body.push_back(end_of_track ? 1 : 0);
      MoqtVarInt::Append(end_location.group, &body);
      MoqtVarInt::Append(end_location.object, &body);
      if (!parameters.Encode(&body)) {
        return {};
      }
      if (!MoqtKeyValuePair::EncodeList(track_properties, &body)) {
        return {};
      }
      break;
    }
    default:
      break;
  }

  if (body.size() > 65535) {
    return {};
  }
  std::vector<uint8_t> frame;
  frame.reserve(6 + body.size());
  MoqtVarInt::Append(static_cast<uint64_t>(type), &frame);
  uint8_t len_be[2];
  WriteBigEndian16(len_be, static_cast<uint16_t>(body.size()));
  frame.push_back(len_be[0]);
  frame.push_back(len_be[1]);
  frame.insert(frame.end(), body.begin(), body.end());
  return frame;
}

std::optional<MoqControlMessage> MoqControlMessage::Decode(
    ArrayView<const uint8_t> data,
    size_t* consumed,
    bool* out_protocol_violation,
    uint64_t* out_error_code) {
  if (out_protocol_violation != nullptr) {
    *out_protocol_violation = false;
  }
  if (out_error_code != nullptr) {
    *out_error_code = kMoqtErrNoError;
  }
  size_t off = 0;
  uint64_t raw_type = 0;
  bool bad_vi = false;
  if (!MoqtVarInt::Read(data, &off, &raw_type, &bad_vi)) {
    if (bad_vi) {
      if (out_protocol_violation != nullptr) {
        *out_protocol_violation = true;
      }
      if (out_error_code != nullptr) {
        *out_error_code = kMoqtErrProtocolViolation;
      }
    }
    return std::nullopt;
  }
  if (data.size() - off < 2) {
    return std::nullopt;
  }
  const uint16_t body_len = ReadBigEndian16(data.data() + off);
  off += 2;
  if (body_len > data.size() - off) {
    return std::nullopt;
  }

  const ArrayView<const uint8_t> body = data.subview(off, body_len);
  size_t boff = 0;
  MoqControlMessage msg;
  msg.type = static_cast<MoqControlMessageType>(raw_type);

  auto fail_with = [&](uint64_t code) -> std::optional<MoqControlMessage> {
    if (out_protocol_violation != nullptr) {
      *out_protocol_violation = true;
    }
    if (out_error_code != nullptr) {
      *out_error_code = code;
    }
    return std::nullopt;
  };
  auto fail_violation = [&]() -> std::optional<MoqControlMessage> {
    return fail_with(kMoqtErrProtocolViolation);
  };

  switch (msg.type) {
    case MoqControlMessageType::kSetup: {
      bool bad_kv_cp = false;
      if (!MoqtKeyValuePair::DecodeList(body, &boff, &msg.setup_options,
                                        &bad_kv_cp)) {
        return fail_with(bad_kv_cp ? kMoqtErrProtocolViolation
                                   : kMoqtErrKeyValueFormattingError);
      }
      break;
    }
    case MoqControlMessageType::kGoaway:
      if (!MoqtVarInt::ReadString(body, &boff, &msg.new_session_uri, 8192) ||
          !MoqtVarInt::Read(body, &boff, &msg.goaway_timeout_ms)) {
        return fail_violation();
      }
      break;
    case MoqControlMessageType::kRequestOk:
    case MoqControlMessageType::kPublishOk:
      if (!MoqtMessageParameters::Decode(body, &boff, &msg.parameters)) {
        return fail_violation();
      }
      break;
    case MoqControlMessageType::kRequestError:
    case MoqControlMessageType::kPublishDone:
      if (!MoqtVarInt::Read(body, &boff, &msg.error_or_status_code) ||
          !MoqtVarInt::Read(body, &boff, &msg.retry_interval_or_stream_count) ||
          !MoqtVarInt::ReadString(body, &boff, &msg.reason_phrase, 1024)) {
        return fail_violation();
      }
      break;
    case MoqControlMessageType::kSubscribe:
    case MoqControlMessageType::kTrackStatus:
      if (!MoqtVarInt::Read(body, &boff, &msg.request_id) ||
          !MoqtVarInt::Read(body, &boff, &msg.required_request_id_delta)) {
        return fail_violation();
      }
      if (msg.required_request_id_delta > msg.request_id / 2) {
        return fail_with(kMoqtErrInvalidRequiredRequestId);
      }
      if (!MoqtTrackNamespace::Decode(body, &boff, &msg.track_namespace) ||
          msg.track_namespace.empty() ||
          !MoqtVarInt::ReadString(body, &boff, &msg.track_name, 4096) ||
          !MoqtMessageParameters::Decode(body, &boff, &msg.parameters)) {
        return fail_violation();
      }
      break;
    case MoqControlMessageType::kSubscribeOk:
      if (!MoqtVarInt::Read(body, &boff, &msg.track_alias) ||
          !MoqtMessageParameters::Decode(body, &boff, &msg.parameters)) {
        return fail_violation();
      }
      {
        bool bad_kv_cp = false;
        if (!MoqtKeyValuePair::DecodeList(body, &boff, &msg.track_properties,
                                          &bad_kv_cp)) {
          return fail_with(bad_kv_cp ? kMoqtErrProtocolViolation
                                     : kMoqtErrKeyValueFormattingError);
        }
      }
      break;
    case MoqControlMessageType::kRequestUpdate:
      if (!MoqtVarInt::Read(body, &boff, &msg.request_id) ||
          !MoqtVarInt::Read(body, &boff, &msg.required_request_id_delta)) {
        return fail_violation();
      }
      if (msg.required_request_id_delta > msg.request_id / 2) {
        return fail_with(kMoqtErrInvalidRequiredRequestId);
      }
      if (!MoqtMessageParameters::Decode(body, &boff, &msg.parameters)) {
        return fail_violation();
      }
      break;
    case MoqControlMessageType::kPublish:
      if (!MoqtVarInt::Read(body, &boff, &msg.request_id) ||
          !MoqtVarInt::Read(body, &boff, &msg.required_request_id_delta)) {
        return fail_violation();
      }
      if (msg.required_request_id_delta > msg.request_id / 2) {
        return fail_with(kMoqtErrInvalidRequiredRequestId);
      }
      if (!MoqtTrackNamespace::Decode(body, &boff, &msg.track_namespace) ||
          msg.track_namespace.empty() ||
          !MoqtVarInt::ReadString(body, &boff, &msg.track_name, 4096) ||
          !MoqtVarInt::Read(body, &boff, &msg.track_alias) ||
          !MoqtMessageParameters::Decode(body, &boff, &msg.parameters)) {
        return fail_violation();
      }
      {
        bool bad_kv_cp = false;
        if (!MoqtKeyValuePair::DecodeList(body, &boff, &msg.track_properties,
                                          &bad_kv_cp)) {
          return fail_with(bad_kv_cp ? kMoqtErrProtocolViolation
                                     : kMoqtErrKeyValueFormattingError);
        }
      }
      break;
    case MoqControlMessageType::kPublishNamespace:
      if (!MoqtVarInt::Read(body, &boff, &msg.request_id) ||
          !MoqtVarInt::Read(body, &boff, &msg.required_request_id_delta)) {
        return fail_violation();
      }
      if (msg.required_request_id_delta > msg.request_id / 2) {
        return fail_with(kMoqtErrInvalidRequiredRequestId);
      }
      if (!MoqtTrackNamespace::Decode(body, &boff, &msg.track_namespace) ||
          msg.track_namespace.empty() ||
          !MoqtMessageParameters::Decode(body, &boff, &msg.parameters)) {
        return fail_violation();
      }
      break;
    case MoqControlMessageType::kSubscribeNamespace:
      if (!MoqtVarInt::Read(body, &boff, &msg.request_id) ||
          !MoqtVarInt::Read(body, &boff, &msg.required_request_id_delta)) {
        return fail_violation();
      }
      if (msg.required_request_id_delta > msg.request_id / 2) {
        return fail_with(kMoqtErrInvalidRequiredRequestId);
      }
      if (!MoqtTrackNamespace::Decode(body, &boff, &msg.track_namespace) ||
          !MoqtVarInt::Read(body, &boff, &msg.subscribe_options) ||
          msg.subscribe_options > 0x02 ||
          !MoqtMessageParameters::Decode(body, &boff, &msg.parameters)) {
        return fail_violation();
      }
      break;
    case MoqControlMessageType::kNamespace:
    case MoqControlMessageType::kNamespaceDone:
      if (!MoqtTrackNamespace::Decode(body, &boff, &msg.track_namespace)) {
        return fail_violation();
      }
      break;
    case MoqControlMessageType::kPublishBlocked:
      if (!MoqtTrackNamespace::Decode(body, &boff, &msg.track_namespace) ||
          msg.track_namespace.empty() ||
          !MoqtVarInt::ReadString(body, &boff, &msg.track_name, 4096)) {
        return fail_violation();
      }
      break;
    case MoqControlMessageType::kFetch:
      if (!MoqtVarInt::Read(body, &boff, &msg.request_id) ||
          !MoqtVarInt::Read(body, &boff, &msg.required_request_id_delta)) {
        return fail_violation();
      }
      if (msg.required_request_id_delta > msg.request_id / 2) {
        return fail_with(kMoqtErrInvalidRequiredRequestId);
      }
      if (!MoqtVarInt::Read(body, &boff, &msg.fetch_type) ||
          msg.fetch_type < 0x01 || msg.fetch_type > 0x03) {
        return fail_violation();
      }
      if (msg.fetch_type == 0x01) {
        if (!MoqtTrackNamespace::Decode(body, &boff, &msg.track_namespace) ||
            msg.track_namespace.empty() ||
            !MoqtVarInt::ReadString(body, &boff, &msg.track_name, 4096) ||
            !MoqtVarInt::Read(body, &boff, &msg.fetch_start_location.group) ||
            !MoqtVarInt::Read(body, &boff, &msg.fetch_start_location.object) ||
            !MoqtVarInt::Read(body, &boff, &msg.fetch_end_location.group) ||
            !MoqtVarInt::Read(body, &boff, &msg.fetch_end_location.object)) {
          return fail_violation();
        }
      } else {
        if (!MoqtVarInt::Read(body, &boff, &msg.joining_request_id) ||
            !MoqtVarInt::Read(body, &boff, &msg.joining_start)) {
          return fail_violation();
        }
      }
      if (!MoqtMessageParameters::Decode(body, &boff, &msg.parameters)) {
        return fail_violation();
      }
      break;
    case MoqControlMessageType::kFetchOk: {
      if (boff >= body.size()) {
        return fail_violation();
      }
      const uint8_t eot = body[boff++];
      if (eot > 1) {
        return fail_violation();
      }
      msg.end_of_track = (eot == 1);
      if (!MoqtVarInt::Read(body, &boff, &msg.end_location.group) ||
          !MoqtVarInt::Read(body, &boff, &msg.end_location.object) ||
          !MoqtMessageParameters::Decode(body, &boff, &msg.parameters)) {
        return fail_violation();
      }
      {
        bool bad_kv_cp = false;
        if (!MoqtKeyValuePair::DecodeList(body, &boff, &msg.track_properties,
                                          &bad_kv_cp)) {
          return fail_with(bad_kv_cp ? kMoqtErrProtocolViolation
                                     : kMoqtErrKeyValueFormattingError);
        }
      }
      break;
    }
    default:
      return fail_violation();
  }

  if (boff != body.size() ||
      !msg.track_namespace.ValidWithTrackName(msg.track_name)) {
    return fail_violation();
  }
  *consumed = off + body_len;
  return msg;
}

// ======================= 子组头部、子组对象与对象数据报编解码 =======================

std::vector<uint8_t> MoqSubgroupHeader::Encode() const {
  uint64_t type = 0x10u;
  if (has_properties) {
    type |= 0x01u;
  }
  if (subgroup_id_from_first_object) {
    type |= 0x02u;
  } else if (subgroup_id != 0) {
    type |= 0x04u;
  }
  if (end_of_group) {
    type |= 0x08u;
  }
  if (default_priority) {
    type |= 0x20u;
  }

  std::vector<uint8_t> out;
  out.reserve(16);
  MoqtVarInt::Append(type, &out);
  MoqtVarInt::Append(track_alias, &out);
  MoqtVarInt::Append(group_id, &out);
  if (!subgroup_id_from_first_object && subgroup_id != 0) {
    MoqtVarInt::Append(subgroup_id, &out);
  }
  if (!default_priority) {
    out.push_back(publisher_priority);
  }
  return out;
}

std::optional<MoqSubgroupHeader> MoqSubgroupHeader::Decode(
    ArrayView<const uint8_t> data,
    size_t* consumed,
    bool* out_protocol_violation) {
  if (out_protocol_violation != nullptr) {
    *out_protocol_violation = false;
  }
  size_t off = 0;
  uint64_t stype = 0;
  bool bad_vi = false;
  if (!MoqtVarInt::Read(data, &off, &stype, &bad_vi)) {
    if (bad_vi && out_protocol_violation != nullptr) {
      *out_protocol_violation = true;
    }
    return std::nullopt;
  }
  // draft-17 第 10.4.2 节：合法形式为 0b00X1XXXX（0x10..0x1F / 0x30..0x3F）且 SUBGROUP_ID_MODE != 0b11。
  const bool valid_range =
      (stype >= 0x10u && stype <= 0x1Fu) || (stype >= 0x30u && stype <= 0x3Fu);
  const uint64_t sid_mode = (stype & 0x06u) >> 1;
  if (!valid_range || sid_mode == 0x03u) {
    if (out_protocol_violation != nullptr) {
      *out_protocol_violation = true;
    }
    return std::nullopt;
  }

  MoqSubgroupHeader hdr;
  hdr.has_properties = (stype & 0x01u) != 0;
  hdr.subgroup_id_from_first_object = (sid_mode == 0x01u);
  hdr.end_of_group = (stype & 0x08u) != 0;
  hdr.default_priority = (stype & 0x20u) != 0;

  if (!MoqtVarInt::Read(data, &off, &hdr.track_alias, &bad_vi) ||
      !MoqtVarInt::Read(data, &off, &hdr.group_id, &bad_vi)) {
    if (bad_vi && out_protocol_violation != nullptr) {
      *out_protocol_violation = true;
    }
    return std::nullopt;
  }
  if (sid_mode == 0x00u) {
    hdr.subgroup_id = 0;
  } else if (sid_mode == 0x02u) {
    if (!MoqtVarInt::Read(data, &off, &hdr.subgroup_id, &bad_vi)) {
      if (bad_vi && out_protocol_violation != nullptr) {
        *out_protocol_violation = true;
      }
      return std::nullopt;
    }
  }
  if (!hdr.default_priority) {
    if (off + 1 > data.size()) {
      return std::nullopt;
    }
    hdr.publisher_priority = data[off++];
  }
  *consumed = off;
  return hdr;
}

std::vector<uint8_t> MoqtSubgroupObject::Encode(
    std::optional<uint64_t> prev_object_id,
    bool header_has_properties) const {
  const uint64_t delta =
      prev_object_id.has_value()
          ? (object_id > *prev_object_id ? (object_id - *prev_object_id - 1) : 0)
          : object_id;
  std::vector<uint8_t> out;
  out.reserve(16 + payload.size());
  MoqtVarInt::Append(delta, &out);
  if (header_has_properties) {
    std::vector<uint8_t> prop_bytes;
    MoqtKeyValuePair::EncodeList(properties, &prop_bytes);
    MoqtVarInt::AppendBytes(prop_bytes, &out);
  }
  if (!payload.empty()) {
    MoqtVarInt::Append(payload.size(), &out);
    out.insert(out.end(), payload.begin(), payload.end());
  } else {
    MoqtVarInt::Append(0, &out);
    MoqtVarInt::Append(static_cast<uint64_t>(status), &out);
  }
  return out;
}

std::optional<MoqtSubgroupObject> MoqtSubgroupObject::Decode(
    ArrayView<const uint8_t> data,
    std::optional<uint64_t> prev_object_id,
    bool header_has_properties,
    size_t* consumed,
    bool* out_protocol_violation,
    uint64_t* out_error_code) {
  if (out_protocol_violation != nullptr) {
    *out_protocol_violation = false;
  }
  if (out_error_code != nullptr) {
    *out_error_code = kMoqtErrNoError;
  }
  auto mark_violation = [&](uint64_t code) -> std::optional<MoqtSubgroupObject> {
    if (out_protocol_violation != nullptr) {
      *out_protocol_violation = true;
    }
    if (out_error_code != nullptr) {
      *out_error_code = code;
    }
    return std::nullopt;
  };

  size_t off = 0;
  uint64_t delta = 0;
  bool bad_vi = false;
  if (!MoqtVarInt::Read(data, &off, &delta, &bad_vi)) {
    if (bad_vi) {
      return mark_violation(kMoqtErrProtocolViolation);
    }
    return std::nullopt;
  }

  if (prev_object_id.has_value() &&
      delta >= std::numeric_limits<uint64_t>::max() - *prev_object_id) {
    return mark_violation(kMoqtErrProtocolViolation);
  }

  MoqtSubgroupObject obj;
  obj.object_id = prev_object_id.has_value() ? (*prev_object_id + delta + 1)
                                             : delta;
  if (header_has_properties) {
    uint64_t prop_len = 0;
    if (!MoqtVarInt::Read(data, &off, &prop_len, &bad_vi)) {
      if (bad_vi) {
        return mark_violation(kMoqtErrProtocolViolation);
      }
      return std::nullopt;
    }
    if (prop_len > 65535) {
      return mark_violation(kMoqtErrKeyValueFormattingError);
    }
    if (prop_len > data.size() - off) {
      return std::nullopt;
    }
    const ArrayView<const uint8_t> prop_slice =
        data.subview(off, static_cast<size_t>(prop_len));
    off += static_cast<size_t>(prop_len);
    size_t poff = 0;
    bool bad_kv_cp = false;
    if (!MoqtKeyValuePair::DecodeList(prop_slice, &poff, &obj.properties,
                                      &bad_kv_cp) ||
        poff != prop_slice.size()) {
      return mark_violation(bad_kv_cp ? kMoqtErrProtocolViolation
                                      : kMoqtErrKeyValueFormattingError);
    }
  }

  uint64_t payload_len = 0;
  if (!MoqtVarInt::Read(data, &off, &payload_len, &bad_vi)) {
    if (bad_vi) {
      return mark_violation(kMoqtErrProtocolViolation);
    }
    return std::nullopt;
  }

  if (payload_len == 0) {
    uint64_t raw_status = 0;
    if (!MoqtVarInt::Read(data, &off, &raw_status, &bad_vi)) {
      if (bad_vi) {
        return mark_violation(kMoqtErrProtocolViolation);
      }
      return std::nullopt;
    }
    if ((raw_status != 0x00 && raw_status != 0x03 && raw_status != 0x04) ||
        (raw_status != 0x00 && !obj.properties.empty())) {
      return mark_violation(kMoqtErrProtocolViolation);
    }
    obj.status = static_cast<MoqtObjectStatus>(raw_status);
  } else {
    if (payload_len > 16 * 1024 * 1024) {
      return mark_violation(kMoqtErrProtocolViolation);
    }
    if (payload_len > data.size() - off) {
      return std::nullopt;
    }
    obj.status = MoqtObjectStatus::kNormal;
    obj.payload.assign(data.data() + off,
                       data.data() + off + static_cast<size_t>(payload_len));
    off += static_cast<size_t>(payload_len);
  }
  *consumed = off;
  return obj;
}

std::vector<uint8_t> MoqtObjectDatagram::Encode() const {
  uint64_t dtype = 0;
  const bool has_props = !properties.empty();
  const bool is_status_only = payload.empty() && status != MoqtObjectStatus::kNormal;
  if (has_props) {
    dtype |= 0x01u;
  }
  if (end_of_group && !is_status_only) {
    dtype |= 0x02u;
  }
  if (object_id == 0) {
    dtype |= 0x04u;
  }
  if (default_priority) {
    dtype |= 0x08u;
  }
  if (is_status_only) {
    dtype |= 0x20u;
  }

  std::vector<uint8_t> out;
  out.reserve(20 + payload.size());
  MoqtVarInt::Append(dtype, &out);
  MoqtVarInt::Append(track_alias, &out);
  MoqtVarInt::Append(group_id, &out);
  if (object_id != 0) {
    MoqtVarInt::Append(object_id, &out);
  }
  if (!default_priority) {
    out.push_back(publisher_priority);
  }
  if (has_props) {
    std::vector<uint8_t> pbytes;
    MoqtKeyValuePair::EncodeList(properties, &pbytes);
    MoqtVarInt::AppendBytes(pbytes, &out);
  }
  if (is_status_only) {
    MoqtVarInt::Append(static_cast<uint64_t>(status), &out);
  } else {
    out.insert(out.end(), payload.begin(), payload.end());
  }
  return out;
}

std::optional<MoqtObjectDatagram> MoqtObjectDatagram::Decode(
    ArrayView<const uint8_t> data,
    bool* out_protocol_violation,
    uint64_t* out_error_code) {
  if (out_protocol_violation != nullptr) {
    *out_protocol_violation = false;
  }
  if (out_error_code != nullptr) {
    *out_error_code = kMoqtErrNoError;
  }
  auto mark_violation = [&](uint64_t code) -> std::optional<MoqtObjectDatagram> {
    if (out_protocol_violation != nullptr) {
      *out_protocol_violation = true;
    }
    if (out_error_code != nullptr) {
      *out_error_code = code;
    }
    return std::nullopt;
  };

  size_t off = 0;
  uint64_t dtype = 0;
  bool bad_vi = false;
  if (!MoqtVarInt::Read(data, &off, &dtype, &bad_vi)) {
    return mark_violation(kMoqtErrProtocolViolation);
  }
  const bool valid_range =
      (dtype <= 0x0Fu) || (dtype >= 0x20u && dtype <= 0x2Fu);
  const bool status_and_eog = ((dtype & 0x22u) == 0x22u);
  if (!valid_range || status_and_eog) {
    return mark_violation(kMoqtErrProtocolViolation);
  }

  MoqtObjectDatagram dg;
  dg.end_of_group = (dtype & 0x02u) != 0;
  const bool zero_obj_id = (dtype & 0x04u) != 0;
  dg.default_priority = (dtype & 0x08u) != 0;
  const bool has_status = (dtype & 0x20u) != 0;
  const bool has_props = (dtype & 0x01u) != 0;

  if (!MoqtVarInt::Read(data, &off, &dg.track_alias, &bad_vi) ||
      !MoqtVarInt::Read(data, &off, &dg.group_id, &bad_vi)) {
    return mark_violation(kMoqtErrProtocolViolation);
  }
  if (zero_obj_id) {
    dg.object_id = 0;
  } else if (!MoqtVarInt::Read(data, &off, &dg.object_id, &bad_vi)) {
    return mark_violation(kMoqtErrProtocolViolation);
  }
  if (!dg.default_priority) {
    if (off >= data.size()) {
      return mark_violation(kMoqtErrProtocolViolation);
    }
    dg.publisher_priority = data[off++];
  }
  if (has_props) {
    uint64_t prop_len = 0;
    if (!MoqtVarInt::Read(data, &off, &prop_len, &bad_vi)) {
      return mark_violation(kMoqtErrProtocolViolation);
    }
    if (prop_len == 0 || prop_len > 65535 || prop_len > data.size() - off) {
      return mark_violation(prop_len > 65535 ? kMoqtErrKeyValueFormattingError
                                             : kMoqtErrProtocolViolation);
    }
    const ArrayView<const uint8_t> pslice =
        data.subview(off, static_cast<size_t>(prop_len));
    off += static_cast<size_t>(prop_len);
    size_t poff = 0;
    bool bad_kv_cp = false;
    if (!MoqtKeyValuePair::DecodeList(pslice, &poff, &dg.properties,
                                      &bad_kv_cp) ||
        poff != pslice.size()) {
      return mark_violation(bad_kv_cp ? kMoqtErrProtocolViolation
                                      : kMoqtErrKeyValueFormattingError);
    }
  }
  if (has_status) {
    uint64_t raw_status = 0;
    if (!MoqtVarInt::Read(data, &off, &raw_status, &bad_vi) ||
        off != data.size()) {
      return mark_violation(kMoqtErrProtocolViolation);
    }
    if ((raw_status != 0x00 && raw_status != 0x03 && raw_status != 0x04) ||
        (raw_status != 0x00 && has_props)) {
      return mark_violation(kMoqtErrProtocolViolation);
    }
    dg.status = static_cast<MoqtObjectStatus>(raw_status);
  } else {
    dg.status = MoqtObjectStatus::kNormal;
    dg.payload.assign(data.data() + off, data.data() + data.size());
  }
  return dg;
}

// ======================= MoqDataPackager 与 LocFramePackager =======================

std::vector<uint8_t> MoqDataPackager::PackObject(const MoqDataObject& obj) {
  std::vector<uint8_t> out;
  out.reserve(32 + obj.sender_peer_id.size() + obj.label.size() +
              obj.protocol.size() + obj.payload.size());
  MoqtVarInt::Append(obj.object_id, &out);
  MoqtVarInt::AppendString(obj.sender_peer_id, &out);
  MoqtVarInt::AppendString(obj.label, &out);
  MoqtVarInt::AppendString(obj.protocol, &out);
  MoqtVarInt::Append(obj.timestamp_us, &out);
  uint8_t flags = 0;
  if (obj.is_binary) {
    flags |= 0x01u;
  }
  if (obj.ordered) {
    flags |= 0x02u;
  }
  if (obj.is_close) {
    flags |= 0x04u;
  }
  out.push_back(flags);
  MoqtVarInt::Append(obj.payload.size(), &out);
  out.insert(out.end(), obj.payload.begin(), obj.payload.end());
  return out;
}

std::optional<MoqDataObject> MoqDataPackager::UnpackObject(
    ArrayView<const uint8_t> data,
    size_t* consumed) {
  size_t off = 0;
  MoqDataObject obj;
  if (!MoqtVarInt::Read(data, &off, &obj.object_id) ||
      !MoqtVarInt::ReadString(data, &off, &obj.sender_peer_id, 1024) ||
      !MoqtVarInt::ReadString(data, &off, &obj.label, 1024) ||
      !MoqtVarInt::ReadString(data, &off, &obj.protocol, 1024) ||
      !MoqtVarInt::Read(data, &off, &obj.timestamp_us) ||
      data.size() - off < 1) {
    return std::nullopt;
  }
  const uint8_t flags = data[off++];
  if ((flags & 0xf8u) != 0 || !IsValidUtf8(obj.sender_peer_id) ||
      !IsValidUtf8(obj.label) || !IsValidUtf8(obj.protocol)) {
    return std::nullopt;
  }
  obj.is_binary = (flags & 0x01u) != 0u;
  obj.ordered = (flags & 0x02u) != 0u;
  obj.is_close = (flags & 0x04u) != 0u;

  uint64_t payload_len = 0;
  if (!MoqtVarInt::Read(data, &off, &payload_len) ||
      payload_len > kMaxDataPayloadBytes || payload_len > data.size() - off ||
      (obj.is_close && payload_len != 0) ||
      (!obj.is_binary && !ValidTextPayload(data.subview(off, payload_len)))) {
    return std::nullopt;
  }
  obj.payload.assign(data.data() + off,
                     data.data() + off + static_cast<size_t>(payload_len));
  off += static_cast<size_t>(payload_len);
  *consumed = off;
  return obj;
}

std::vector<uint8_t> LocFramePackager::PackPayload(
    const EncodedVideoFrame& frame) {
  std::vector<uint8_t> meta;
  meta.reserve(24);
  MoqtVarInt::Append(static_cast<uint64_t>(frame.capture_time.us()), &meta);
  MoqtVarInt::Append(frame.rtp_timestamp, &meta);
  MoqtVarInt::Append(
      static_cast<uint64_t>(frame.dep.frame_id >= 0 ? frame.dep.frame_id : 0),
      &meta);

  uint8_t flags = 0;
  if (frame.dep.is_keyframe) {
    flags |= 0x01u;
  }
  if (frame.dep.discardable) {
    flags |= 0x02u;
  }
  if (frame.codec == VideoCodec::kH265) {
    flags |= 0x04u;
  }
  if (frame.layer == SpatialLayer::kHigh) {
    flags |= 0x08u;
  }
  flags |= static_cast<uint8_t>((frame.dep.temporal_id & 0x07u) << 4);
  meta.push_back(flags);

  const uint8_t nrefs =
      static_cast<uint8_t>(std::min<size_t>(frame.dep.num_references, 4));
  meta.push_back(nrefs);
  for (uint8_t i = 0; i < nrefs; ++i) {
    const int64_t diff =
        std::max<int64_t>(1, frame.dep.frame_id - frame.dep.references[i]);
    MoqtVarInt::Append(static_cast<uint64_t>(diff), &meta);
  }

  std::vector<uint8_t> out;
  out.reserve(8 + meta.size() + frame.data.size());
  MoqtVarInt::Append(meta.size(), &out);
  out.insert(out.end(), meta.begin(), meta.end());
  out.insert(out.end(), frame.data.begin(), frame.data.end());
  return out;
}

std::optional<EncodedVideoFrame> LocFramePackager::UnpackPayload(
    ArrayView<const uint8_t> payload) {
  size_t off = 0;
  uint64_t meta_len = 0;
  if (!MoqtVarInt::Read(payload, &off, &meta_len) || meta_len > 4096 ||
      meta_len > payload.size() - off) {
    return std::nullopt;
  }

  const ArrayView<const uint8_t> meta_slice =
      payload.subview(off, static_cast<size_t>(meta_len));
  size_t moff = 0;
  uint64_t cap_us = 0;
  uint64_t rtp_ts = 0;
  uint64_t frame_id = 0;
  if (!MoqtVarInt::Read(meta_slice, &moff, &cap_us) ||
      !MoqtVarInt::Read(meta_slice, &moff, &rtp_ts) ||
      !MoqtVarInt::Read(meta_slice, &moff, &frame_id) ||
      cap_us >= static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) ||
      frame_id >
          static_cast<uint64_t>(std::numeric_limits<int64_t>::max() / 2) ||
      meta_slice.size() - moff < 2) {
    return std::nullopt;
  }

  const uint8_t flags = meta_slice[moff++];
  const uint8_t nrefs = meta_slice[moff++];
  if (nrefs > 4 || rtp_ts > std::numeric_limits<uint32_t>::max()) {
    return std::nullopt;
  }

  EncodedVideoFrame frame;
  frame.capture_time = Timestamp::Micros(static_cast<int64_t>(cap_us));
  frame.rtp_timestamp = static_cast<uint32_t>(rtp_ts);
  frame.codec = (flags & 0x04u) != 0 ? VideoCodec::kH265 : VideoCodec::kH264;
  frame.layer =
      (flags & 0x08u) != 0 ? SpatialLayer::kHigh : SpatialLayer::kLow;
  frame.dep.frame_id = static_cast<int64_t>(frame_id);
  frame.dep.is_keyframe = (flags & 0x01u) != 0;
  frame.dep.discardable = (flags & 0x02u) != 0;
  frame.dep.spatial_id = static_cast<uint8_t>(frame.layer);
  frame.dep.temporal_id = (flags >> 4) & 0x07u;
  frame.dep.num_references = nrefs;
  for (uint8_t i = 0; i < nrefs; ++i) {
    uint64_t diff = 0;
    if (!MoqtVarInt::Read(meta_slice, &moff, &diff) || diff == 0 ||
        diff > frame_id) {
      return std::nullopt;
    }
    frame.dep.references[i] = frame.dep.frame_id - static_cast<int64_t>(diff);
  }

  const size_t bitstream_off = off + static_cast<size_t>(meta_len);
  if (bitstream_off == payload.size()) {
    return std::nullopt;
  }
  frame.data.assign(payload.data() + bitstream_off,
                    payload.data() + payload.size());
  return frame;
}

std::vector<uint8_t> LocFramePackager::PackObject(
    uint64_t object_id,
    const EncodedVideoFrame& frame,
    std::optional<uint64_t> prev_object_id) {
  MoqtSubgroupObject sub_obj;
  sub_obj.object_id = object_id;
  sub_obj.status = MoqtObjectStatus::kNormal;
  sub_obj.payload = PackPayload(frame);
  return sub_obj.Encode(prev_object_id, /*header_has_properties=*/false);
}

std::optional<EncodedVideoFrame> LocFramePackager::UnpackObject(
    ArrayView<const uint8_t> data,
    size_t* consumed,
    uint64_t* out_object_id,
    std::optional<uint64_t> prev_object_id) {
  auto sub_obj = MoqtSubgroupObject::Decode(
      data, prev_object_id, /*header_has_properties=*/false, consumed);
  if (!sub_obj.has_value() || sub_obj->status != MoqtObjectStatus::kNormal) {
    return std::nullopt;
  }
  if (out_object_id != nullptr) {
    *out_object_id = sub_obj->object_id;
  }
  return UnpackPayload(sub_obj->payload);
}

// ======================= MoqBweAdapter 带宽估计适配器 =======================

MoqBweAdapter::MoqBweAdapter(DataRate min_bitrate,
                             DataRate max_bitrate,
                             DataRate start_bitrate)
    : min_bitrate_(min_bitrate),
      max_bitrate_(std::max(min_bitrate, max_bitrate)),
      start_bitrate_(start_bitrate) {}

void MoqBweAdapter::Reset() {
  std::lock_guard<std::mutex> lock(mu_);
  app_limited_probe_rate_ = DataRate::Zero();
  last_probe_step_ = Timestamp::MinusInfinity();
}

TargetTransferRate MoqBweAdapter::ConvertSnapshot(
    const QuicCongestionSnapshot& snap) const {
  std::lock_guard<std::mutex> lock(mu_);
  const TimeDelta rtt = std::max(TimeDelta::Millis(2), snap.smoothed_rtt);
  const DataRate cwnd_rate = snap.cwnd / rtt;
  // 冷启动首轮 RTT 尚未取得真实送达率采样前，锚定 EngineConfig::start_bitrate_bps 作为初始编码目标。
  if (start_bitrate_ > DataRate::Zero() &&
      snap.delivery_rate == DataRate::Zero() && snap.packets_sent < 12 &&
      snap.packets_lost == 0) {
    const DataRate init_target =
        std::clamp(start_bitrate_, min_bitrate_, max_bitrate_);
    TargetTransferRate init_msg;
    init_msg.at_time = snap.timestamp;
    init_msg.target_rate = init_target;
    init_msg.stable_target_rate = init_target * 0.92;
    init_msg.rtt = rtt;
    init_msg.loss_rate_ratio = 0.0;
    init_msg.network_estimate.update_time = snap.timestamp;
    init_msg.network_estimate.link_capacity = init_target;
    return init_msg;
  }
  // 优先采用当前可插拔 QUIC 拥塞控制模块的带宽估计值（如 BBRv1/BBRv2 的瓶颈带宽滤波器），
  // 并以 1.0 倍 cwnd/RTT 作为上限，避免流缓冲区膨胀。
  DataRate target = (snap.cc_bandwidth_estimate > DataRate::Zero())
                        ? std::min(snap.cc_bandwidth_estimate, cwnd_rate)
                        : cwnd_rate;
  const bool app_limited =
      (snap.unsent_stream_bytes == DataSize::Zero()) &&
      (snap.bytes_in_flight.bytes() * 2 < snap.cwnd.bytes());
  const bool has_real_queue =
      (snap.unsent_stream_bytes > DataSize::Zero()) ||
      (snap.bytes_in_flight >= snap.cwnd);
  const bool pipe_saturated =
      !app_limited &&
      ((snap.bytes_in_flight.bytes() * 2 >= snap.cwnd.bytes()) ||
       (snap.unsent_stream_bytes > snap.cwnd) ||
       (has_real_queue && snap.min_rtt > TimeDelta::Zero() &&
        snap.smoothed_rtt > snap.min_rtt * 1.35 + TimeDelta::Millis(5)));
  // 丢包后在途字节会骤减，旧的带宽峰值仍可能持续多个往返。
  // 同时出现显著丢包和时延膨胀时按实际送达速率限制探测，避免误判为空闲链路。
  const bool congested_after_loss =
      snap.recent_loss_ratio >= 0.10 && snap.min_rtt > TimeDelta::Zero() &&
      rtt > snap.min_rtt * 1.5 + TimeDelta::Millis(10);
  if (congested_after_loss && snap.delivery_rate > DataRate::Zero()) {
    const DataRate headroom = std::max(snap.delivery_rate * 0.10,
                                       DataRate::KilobitsPerSec(60));
    target = std::min(target, snap.delivery_rate + headroom);
    app_limited_probe_rate_ = DataRate::Zero();
    last_probe_step_ = snap.timestamp;
  } else if (snap.delivery_rate > DataRate::Zero() && pipe_saturated) {
    // [QCC-01] 仅当发送流缓冲区积压或飞行字节真正填满拥塞窗口时才判定为实质排队并施加 0.90 回推，
    // 彻底避免应用受限或纯抖动（如 ±60ms 抖动 0% 丢包）场景下因 RTT 波动触发 0.90^k 级联塌陷至 min_bitrate_。
    const bool heavy_queue =
        (snap.unsent_stream_bytes > snap.cwnd) ||
        (has_real_queue && snap.min_rtt > TimeDelta::Zero() &&
         snap.smoothed_rtt > snap.min_rtt * 1.60 + TimeDelta::Millis(10));
    const double gain = heavy_queue ? 0.90 : 1.03;
    if (heavy_queue || snap.cc_bandwidth_estimate == DataRate::Zero() ||
        snap.unsent_stream_bytes > DataSize::Zero() ||
        snap.bytes_in_flight.bytes() * 4 >= snap.cwnd.bytes() * 3) {
      target = std::min(target, snap.delivery_rate * gain);
    }
    app_limited_probe_rate_ = DataRate::Zero();
    last_probe_step_ = snap.timestamp;
  } else if (!pipe_saturated && snap.unsent_stream_bytes == DataSize::Zero() &&
             snap.recent_loss_ratio < 0.015 && snap.timestamp.IsFinite() &&
             target < cwnd_rate) {
    // 当编码器处于应用受限（如 Simulcast 高清层暂停后仅发送低清层）且管道完全空闲无排队时，
    // 渐进向上试探至 cwnd_rate，以便在物理瓶颈恢复后自动重新唤醒高清层探测真实带宽。
    if (!last_probe_step_.IsFinite()) {
      last_probe_step_ = snap.timestamp;
      app_limited_probe_rate_ = target;
    } else if ((snap.timestamp - last_probe_step_) >= TimeDelta::Millis(200)) {
      last_probe_step_ = snap.timestamp;
      const DataRate base = std::max(target, app_limited_probe_rate_);
      app_limited_probe_rate_ =
          std::min(cwnd_rate, base * 1.25 + DataRate::KilobitsPerSec(60));
    }
    target = std::max(target, std::min(cwnd_rate, app_limited_probe_rate_));
  }
  target = std::clamp(target, min_bitrate_, max_bitrate_);

  TargetTransferRate msg;
  msg.at_time = snap.timestamp;
  msg.target_rate = target;
  msg.stable_target_rate = target * 0.92;
  msg.rtt = rtt;
  msg.loss_rate_ratio = std::clamp(snap.recent_loss_ratio, 0.0, 1.0);
  msg.network_estimate.update_time = snap.timestamp;
  msg.network_estimate.link_capacity = target;
  return msg;
}

// ======================= MoqRelayBackend MoQ draft-17 会话后端 =======================

namespace {

std::unique_ptr<IQuicCongestionController> MakeInitialMoqCc(
    const EngineConfig& config) {
  if (config.custom_quic_cc_factory) {
    auto custom = config.custom_quic_cc_factory->Create(kQuicMaxDatagramSize);
    if (custom) {
      return custom;
    }
  }
  auto builtin = CreateBuiltinQuicCongestionController(config.quic_cc_algo,
                                                       kQuicMaxDatagramSize);
  if (builtin) {
    return builtin;
  }
  return CreateBuiltinQuicCongestionController(RTC_QUIC_CC_BBR,
                                               kQuicMaxDatagramSize);
}

std::shared_ptr<IMoqQuicEngine> BuildDefaultMoqTransportEngine(
    Clock* clock,
    SdkTaskQueues* queues,
    const EngineConfig& config,
    const ParsedMoqUrl& parsed_url) {
  auto raw_quic = std::make_shared<AsioQuicClientEngine>(
      clock, queues->network(), MakeInitialMoqCc(config));
  raw_quic->SetTlsVerifyConfig(config.tls_verify_peer, config.tls_ca_cert_path,
                               config.tls_pinned_cert_sha256);
  if (parsed_url.use_webtransport ||
      config.transport_mode == RTC_TRANSPORT_MODE_MOQ_WEBTRANSPORT) {
    return std::make_shared<WebTransportClientEngine>(
        std::move(raw_quic), parsed_url.authority, parsed_url.path,
        std::vector<std::string>{kMoqtDraft17Alpn});
  }
  return raw_quic;
}

std::vector<uint8_t> EncodeAuthTokenValue(std::string_view token) {
  // draft-17 图 5 Token 结构：AliasType = USE_VALUE(0x03), TokenType = 0x00, TokenValue = UTF-8 字节。
  std::vector<uint8_t> out;
  MoqtVarInt::Append(0x03, &out);
  MoqtVarInt::Append(0x00, &out);
  out.insert(out.end(), token.begin(), token.end());
  return out;
}

}  // namespace

ParsedMoqUrl MoqRelayBackend::ParseMoqUrl(std::string_view url) {
  ParsedMoqUrl out;
  if (url.empty()) {
    return out;
  }
  size_t pos = 0;
  const size_t scheme_sep = url.find("://");
  if (scheme_sep != std::string_view::npos) {
    std::string sc(url.substr(0, scheme_sep));
    for (char& c : sc) {
      c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    out.scheme = sc;
    out.use_webtransport =
        (sc == "https" || sc == "wt" || sc == "moqt+wt" || sc == "h3");
    out.port = (sc == "moqt" || sc == "https") ? 443 : 4433;
    pos = scheme_sep + 3;
  }

  const size_t slash = url.find('/', pos);
  const std::string_view auth =
      (slash == std::string_view::npos) ? url.substr(pos)
                                        : url.substr(pos, slash - pos);
  if (slash != std::string_view::npos) {
    out.path = std::string(url.substr(slash));
  } else {
    out.path = "/moq";
  }

  if (!auth.empty() && auth.front() == '[') {
    const size_t close_bracket = auth.find(']');
    if (close_bracket != std::string_view::npos) {
      out.host = std::string(auth.substr(1, close_bracket - 1));
      if (close_bracket + 2 < auth.size() && auth[close_bracket + 1] == ':') {
        uint16_t parsed_port = out.port;
        if (ParseUint16(auth.substr(close_bracket + 2), &parsed_port)) {
          out.port = parsed_port;
        }
      }
      out.authority = "[" + out.host + "]:" + std::to_string(out.port);
      return out;
    }
  }

  const size_t colon = auth.rfind(':');
  if (colon != std::string_view::npos) {
    out.host = std::string(auth.substr(0, colon));
    uint16_t parsed_port = out.port;
    if (ParseUint16(auth.substr(colon + 1), &parsed_port)) {
      out.port = parsed_port;
    }
  } else if (!auth.empty()) {
    out.host = std::string(auth);
  }
  out.authority = out.host + ":" + std::to_string(out.port);
  return out;
}

MoqRelayBackend::MoqRelayBackend(Clock* clock,
                                 SdkTaskQueues* queues,
                                 const EngineConfig& config,
                                 ISessionBackendObserver* observer,
                                 std::shared_ptr<IMoqQuicEngine> quic_engine)
    : clock_(clock),
      queues_(queues),
      config_(config),
      observer_(observer),
      parsed_url_(ParseMoqUrl(config.signaling_or_moq_url)),
      quic_engine_(quic_engine ? std::move(quic_engine)
                               : BuildDefaultMoqTransportEngine(
                                     clock, queues, config, parsed_url_)),
      bwe_adapter_(DataRate::BitsPerSec(config.min_bitrate_bps),
                   DataRate::BitsPerSec(config.max_bitrate_bps),
                   DataRate::BitsPerSec(config.start_bitrate_bps)),
      work_checker_(queues->worker()),
      safety_(PendingTaskSafetyFlag::CreateDetached()) {
  if (quic_engine_) {
    quic_engine_->SetObserver(this);
  }
}

MoqRelayBackend::~MoqRelayBackend() {
  if (quic_engine_) {
    quic_engine_->SetObserver(nullptr);
  }
  StopSession();
}

uint64_t MoqRelayBackend::AllocateClientRequestId() {
  const uint64_t id = next_client_request_id_;
  next_client_request_id_ += 2;
  return id;
}

std::string MoqRelayBackend::ExtractPeerIdFromIdOrSlash(
    std::string_view track_or_peer_id) const {
  const std::string room_pfx = room_id_ + "/";
  if (track_or_peer_id.size() > room_pfx.size() &&
      track_or_peer_id.substr(0, room_pfx.size()) == room_pfx) {
    return std::string(track_or_peer_id.substr(room_pfx.size()));
  }
  const size_t last_slash = track_or_peer_id.rfind('/');
  if (last_slash != std::string_view::npos &&
      last_slash + 1 < track_or_peer_id.size()) {
    return std::string(track_or_peer_id.substr(last_slash + 1));
  }
  return std::string(track_or_peer_id);
}

int MoqRelayBackend::StartSession(const std::string& room_id,
                                  const std::string& local_peer_id) {
  if (!ValidChannelText(local_peer_id) || !ValidChannelText(room_id)) {
    return RTC_ERR_INVALID_ARG;
  }
  if (!quic_engine_) {
    RTC_LOG(kError) << "MoqRelayBackend started without IMoqQuicEngine";
    return RTC_ERR_NOT_INITIALIZED;
  }
  quic_engine_->SetObserver(this);
  queues_->worker()->PostTask(
      SafeTask(safety_.flag(), [this, room_id, local_peer_id]() {
        RTC_DCHECK_RUN_ON(&work_checker_);
        room_id_ = room_id;
        local_peer_id_ = local_peer_id;
        session_started_ = true;
        reconnecting_ = false;
        reconnect_attempt_ = 0;
        ++reconnect_generation_;
        last_stats_time_ = clock_->CurrentTime();
        if (observer_ != nullptr) {
          observer_->OnBackendConnectionState(RTC_CONN_STATE_CONNECTING, 0);
        }
        RTC_LOG(kInfo) << "Connecting MOQT draft-17 session to "
                       << parsed_url_.scheme << "://" << parsed_url_.authority
                       << parsed_url_.path << " (webtransport="
                       << (quic_engine_->is_webtransport() ? "true" : "false")
                       << ", room=" << room_id_ << ", peer=" << local_peer_id_
                       << ")";
        quic_engine_->Connect(
            parsed_url_.host, parsed_url_.port,
            quic_engine_->is_webtransport() ? kHttp3Alpn : kMoqtDraft17Alpn);
        if (!tick_scheduled_) {
          tick_scheduled_ = true;
          OnPeriodicMaintenanceTick();
        }
      }));
  return RTC_OK;
}

void MoqRelayBackend::StopSession() {
  if (quic_engine_) {
    quic_engine_->SetObserver(nullptr);
  }
  if (queues_->worker()->IsStopped()) {
    return;
  }
  queues_->worker()->Invoke([this]() {
    RTC_DCHECK_RUN_ON(&work_checker_);
    safety_.flag()->SetNotAlive();
    safety_.Reset(PendingTaskSafetyFlag::CreateDetached());
    session_started_ = false;
    reconnecting_ = false;
    reconnect_attempt_ = 0;
    ++reconnect_generation_;
    tick_scheduled_ = false;
    if (quic_engine_) {
      if (connected_) {
        // draft-17 第 3.3.1 节与第 9.5 节：重置所有活跃双向请求流并在控制流上发送 GOAWAY 后关闭会话。
        for (const auto& [cid, dch] : data_channels_) {
          (void)cid;
          if (dch.publish_ns_stream_id.has_value()) {
            quic_engine_->ResetStream(*dch.publish_ns_stream_id, 0);
          }
        }
        if (pub_video_ns_stream_id_ != 0 ||
            outbound_requests_.count(pub_video_ns_stream_id_) > 0) {
          quic_engine_->ResetStream(pub_video_ns_stream_id_, 0);
        }
        MoqControlMessage goaway;
        goaway.type = MoqControlMessageType::kGoaway;
        goaway.goaway_timeout_ms = 0;
        quic_engine_->WriteStream(local_control_stream_id_, goaway.Encode(),
                                  /*fin=*/false);
      }
      quic_engine_->Close(kMoqtErrNoError);
    }
    connected_ = false;
    session_ready_.store(false, std::memory_order_release);
    peer_setup_received_ = false;
    peer_control_stream_id_.reset();
    local_control_stream_id_ = 0;
    next_client_request_id_ = 0;
    sub_ns_stream_id_ = 0;
    pub_video_ns_stream_id_ = 0;
    sub_data_stream_id_ = 0;
    downstream_data_alias_ = kMoqDownstreamDataTrackAlias;
    layer_active_[0] = true;
    layer_active_[1] = true;
    current_group_id_[0] = 0;
    current_group_id_[1] = 0;
    next_frame_id_[0] = 0;
    next_frame_id_[1] = 0;
    last_base_frame_id_[0].reset();
    last_base_frame_id_[1].reset();
    for (size_t l = 0; l < 2; ++l) {
      for (size_t t = 0; t < 8; ++t) {
        last_tl_frame_id_[l][t].reset();
      }
    }
    active_group_[0].reset();
    active_group_[1].reset();
    had_local_video_published_ = false;
    frames_decoded_ = 0;
    keyframe_requests_sent_ = 0;
    last_target_bps_ = 0;
    last_stats_time_ = Timestamp::MinusInfinity();
    outbound_requests_.clear();
    inbound_requests_.clear();
    inbound_uni_streams_.clear();
    seen_server_request_ids_.clear();
    active_inbound_req_id_to_stream_.clear();
    active_track_alias_to_stream_.clear();
    inbound_published_aliases_.clear();
    pending_pre_setup_frames_.clear();
    subscriptions_.clear();
    audio_modes_.clear();
    audio_group_ = 0;
    alias_to_track_id_.clear();
    if (observer_) {
      for (const auto& peer : audio_publishers_)
        observer_->OnBackendAudioTrack(peer, peer + "_audio0", std::nullopt);
      if (config_.audio.sends())
        observer_->OnBackendAudioSendConfig(std::nullopt);
    }
    audio_publishers_.clear();
    audio_subscriptions_.clear();
    audio_aliases_.clear();
    data_channels_.clear();
    label_to_dc_id_.clear();
    notified_remote_dc_peers_.clear();
    ttl_data_streams_.clear();
    pending_data_bytes_ = 0;
  });
}

void MoqRelayBackend::OnQuicConnected() {
  queues_->worker()->PostTask(SafeTask(safety_.flag(), [this]() {
    RTC_DCHECK_RUN_ON(&work_checker_);
    if (!session_started_ || !quic_engine_) {
      return;
    }
    const bool was_reconnecting = reconnecting_;
    bwe_adapter_.Reset();
    connected_ = true;
    reconnecting_ = false;
    reconnect_attempt_ = 0;
    ++reconnect_generation_;
    session_ready_.store(true, std::memory_order_release);
    peer_setup_received_ = false;
    peer_control_stream_id_.reset();
    next_client_request_id_ = 0;
    outbound_requests_.clear();
    inbound_requests_.clear();
    inbound_uni_streams_.clear();
    seen_server_request_ids_.clear();
    active_inbound_req_id_to_stream_.clear();
    active_track_alias_to_stream_.clear();
    inbound_published_aliases_.clear();
    alias_to_track_id_.clear();
    if (observer_) {
      for (const auto& peer : audio_publishers_)
        observer_->OnBackendAudioTrack(peer, peer + "_audio0", std::nullopt);
      if (config_.audio.sends())
        observer_->OnBackendAudioSendConfig(std::nullopt);
    }
    audio_publishers_.clear();
    audio_subscriptions_.clear();
    audio_aliases_.clear();
    ttl_data_streams_.clear();
    active_group_[0].reset();
    active_group_[1].reset();

    // 1. 打开持久化单向控制流并发送 draft-17 SETUP (0x2F00) 消息。
    local_control_stream_id_ = quic_engine_->OpenUnidirectionalStream(
        /*publisher_priority=*/0, std::numeric_limits<int64_t>::max());
    MoqControlMessage setup;
    setup.type = MoqControlMessageType::kSetup;
    if (!quic_engine_->is_webtransport()) {
      // draft-17 第 9.4.1.1 / 9.4.1.2 节：仅原生 QUIC 模式携带 AUTHORITY 与 PATH，WebTransport 严禁携带。
      setup.setup_options.push_back(MoqtKeyValuePair::MakeString(
          kMoqtSetupOptionPath, parsed_url_.path));
      setup.setup_options.push_back(MoqtKeyValuePair::MakeString(
          kMoqtSetupOptionAuthority, parsed_url_.authority));
    }
    if (!config_.auth_token.empty()) {
      const auto tok = EncodeAuthTokenValue(config_.auth_token);
      setup.setup_options.push_back(
          MoqtKeyValuePair::MakeBytes(kMoqtSetupOptionAuthToken, tok));
    }
    setup.setup_options.push_back(MoqtKeyValuePair::MakeString(
        kMoqtSetupOptionImplementation, "RTCSDK-moqt-17"));
    quic_engine_->WriteStream(local_control_stream_id_, setup.Encode(),
                              /*fin=*/false);

    // 2. 打开双向请求流发送 SUBSCRIBE_NAMESPACE (0x11) 订阅当前房间内所有发布者命名空间。
    sub_ns_stream_id_ = quic_engine_->OpenBidirectionalStream();
    MoqControlMessage sub_ns;
    sub_ns.type = MoqControlMessageType::kSubscribeNamespace;
    sub_ns.request_id = AllocateClientRequestId();
    sub_ns.track_namespace = MoqtTrackNamespace::MakeRoomPrefix(room_id_);
    sub_ns.subscribe_options = 0x01;  // 请求 NAMESPACE 增量通知
    OutboundBidiRequestState sub_ns_st;
    sub_ns_st.kind = OutboundRequestKind::kSubscribeNamespace;
    sub_ns_st.stream_id = sub_ns_stream_id_;
    sub_ns_st.request_id = sub_ns.request_id;
    outbound_requests_[sub_ns_stream_id_] = std::move(sub_ns_st);
    quic_engine_->WriteStream(sub_ns_stream_id_, sub_ns.Encode(),
                              /*fin=*/false);

    // 3. 打开双向请求流发送 PUBLISH_NAMESPACE (0x06) 声明本端视频轨道命名空间。
    auto publish_media = [&](const char* kind, const char* codec, OutboundRequestKind request) {
      const auto sid = quic_engine_->OpenBidirectionalStream();
      MoqControlMessage pub_ns;
      pub_ns.type = MoqControlMessageType::kPublishNamespace;
      pub_ns.request_id = AllocateClientRequestId();
      pub_ns.track_namespace = MoqtTrackNamespace::MakePeerNamespace(room_id_, local_peer_id_);
      pub_ns.track_namespace.fields.push_back(kind);
      pub_ns.track_namespace.fields.push_back(codec);
      OutboundBidiRequestState pub_ns_st;
      pub_ns_st.kind = request;
      pub_ns_st.stream_id = sid;
      pub_ns_st.request_id = pub_ns.request_id;
      outbound_requests_[sid] = std::move(pub_ns_st);
      quic_engine_->WriteStream(sid, pub_ns.Encode(), false);
      return sid;
    };
    if (config_.enable_video)
      pub_video_ns_stream_id_ =
          publish_media("video", config_.publish_codec == RTC_CODEC_H265 ? "h265" : "h264",
                        OutboundRequestKind::kPublishVideoNamespace);
    if (config_.audio.sends()) {
      publish_media("audio", "opus", OutboundRequestKind::kPublishAudioNamespace);
      AudioSendConfig send;
      send.format.channels = config_.audio.channels;
      send.packet_ms = config_.audio.packet_ms;
      send.fec = config_.audio.enable_fec;
      send.dtx = config_.audio.enable_dtx;
      if (observer_)
        observer_->OnBackendAudioSendConfig(send);
    }

    // 4. 若启用了数据通道，则订阅房间级数据轨道并声明已预创建的本地数据通道命名空间；
    //    待发送数据对象暂存至收到服务端 SETUP 后再由 FlushPendingPreSetupTraffic 发送。
    if (config_.enable_datachannel) {
      sub_data_stream_id_ = quic_engine_->OpenBidirectionalStream();
      MoqControlMessage sub_data;
      sub_data.type = MoqControlMessageType::kSubscribe;
      sub_data.request_id = AllocateClientRequestId();
      sub_data.track_namespace =
          MoqtTrackNamespace::MakePeerNamespace(room_id_, "*");
      sub_data.track_name = "data";
      sub_data.parameters.subscriber_priority = 8;
      sub_data.parameters.subscription_filter =
          MoqtSubscriptionFilter{MoqFilterType::kLargestObject, {}, 0};
      OutboundBidiRequestState sdata_st;
      sdata_st.kind = OutboundRequestKind::kSubscribeData;
      sdata_st.stream_id = sub_data_stream_id_;
      sdata_st.request_id = sub_data.request_id;
      outbound_requests_[sub_data_stream_id_] = std::move(sdata_st);
      quic_engine_->WriteStream(sub_data_stream_id_, sub_data.Encode(),
                                /*fin=*/false);

      for (auto& [cid, dch] : data_channels_) {
        if (dch.state == RTC_DATA_CHANNEL_CLOSED) {
          continue;
        }
        if (dch.local_created && !dch.announced) {
          AnnounceDataChannelNamespaceOnWorker(&dch);
        }
        dch.state = RTC_DATA_CHANNEL_OPEN;
        if (!dch.local_open_notified && observer_ != nullptr) {
          dch.local_open_notified = true;
          observer_->OnBackendDataChannelState(
              local_peer_id_, cid, dch.config.label, RTC_DATA_CHANNEL_OPEN);
        }
      }
    }

    for (auto& [tid, sub_ctx] : subscriptions_) {
      (void)tid;
      sub_ctx->low_track_alias.reset();
      sub_ctx->high_track_alias.reset();
      sub_ctx->min_valid_group_id[0] = 0;
      sub_ctx->min_valid_group_id[1] = 0;
      SendSubscribePairForTrack(sub_ctx.get());
    }

    RTC_LOG(kInfo) << "MOQT draft-17 session "
                   << (was_reconnecting ? "reconnected" : "connected")
                   << " (ALPN=" << quic_engine_->negotiated_alpn()
                   << ", peer=" << local_peer_id_
                   << ")";
    if (observer_ != nullptr) {
      observer_->OnBackendConnectionState(RTC_CONN_STATE_CONNECTED, 0);
      if (was_reconnecting && had_local_video_published_) {
        observer_->OnBackendForceKeyFrame(SpatialLayer::kHigh);
        if (config_.enable_simulcast) {
          observer_->OnBackendForceKeyFrame(SpatialLayer::kLow);
        }
      }
    }
  }));
}

void MoqRelayBackend::OnQuicDisconnected(int error_code) {
  queues_->worker()->PostTask(SafeTask(safety_.flag(), [this, error_code]() {
    RTC_DCHECK_RUN_ON(&work_checker_);
    connected_ = false;
    session_ready_.store(false, std::memory_order_release);
    peer_setup_received_ = false;
    peer_control_stream_id_.reset();
    local_control_stream_id_ = 0;
    sub_ns_stream_id_ = 0;
    pub_video_ns_stream_id_ = 0;
    sub_data_stream_id_ = 0;
    outbound_requests_.clear();
    inbound_requests_.clear();
    inbound_uni_streams_.clear();
    seen_server_request_ids_.clear();
    active_inbound_req_id_to_stream_.clear();
    active_track_alias_to_stream_.clear();
    inbound_published_aliases_.clear();
    alias_to_track_id_.clear();
    if (observer_) {
      for (const auto& peer : audio_publishers_)
        observer_->OnBackendAudioTrack(peer, peer + "_audio0", std::nullopt);
      if (config_.audio.sends())
        observer_->OnBackendAudioSendConfig(std::nullopt);
    }
    audio_publishers_.clear();
    audio_subscriptions_.clear();
    audio_aliases_.clear();
    pending_pre_setup_frames_.clear();
    ttl_data_streams_.clear();
    active_group_[0].reset();
    active_group_[1].reset();
    for (auto& [cid, dch] : data_channels_) {
      (void)cid;
      dch.announced = false;
      dch.publish_ns_stream_id.reset();
      dch.ordered_stream_id.reset();
      dch.ordered_prev_obj_id.reset();
    }
    for (auto& [tid, sub_ctx] : subscriptions_) {
      (void)tid;
      if (sub_ctx) {
        sub_ctx->low_req_stream_id.reset();
        sub_ctx->high_req_stream_id.reset();
        sub_ctx->low_track_alias.reset();
        sub_ctx->high_track_alias.reset();
      }
    }

    if (!session_started_) {
      return;
    }

    const bool fatal_auth_reject =
        (error_code == static_cast<int>(kMoqtErrUnauthorized) ||
         error_code == -107 || error_code == 401 || error_code == 403 ||
         error_code == 406);
    constexpr uint32_t kMaxReconnectAttempts = 5;
    if (fatal_auth_reject || reconnect_attempt_ >= kMaxReconnectAttempts) {
      session_started_ = false;
      reconnecting_ = false;
      RTC_LOG(kError) << "MOQT draft-17 session failed permanently (code="
                      << error_code << ", attempts=" << reconnect_attempt_
                      << ")";
      if (observer_ != nullptr) {
        observer_->OnBackendConnectionState(RTC_CONN_STATE_FAILED, error_code);
      }
      return;
    }

    ++reconnect_attempt_;
    reconnecting_ = true;
    const uint64_t gen = ++reconnect_generation_;
    const int64_t backoff_ms = std::min<int64_t>(
        3000, int64_t{150} << (reconnect_attempt_ - 1));
    RTC_LOG(kWarning) << "MOQT draft-17 session disconnected (code="
                      << error_code << "), scheduling reconnect attempt "
                      << reconnect_attempt_ << "/" << kMaxReconnectAttempts
                      << " in " << backoff_ms << " ms";
    if (observer_ != nullptr) {
      observer_->OnBackendConnectionState(RTC_CONN_STATE_RECONNECTING,
                                          error_code);
    }

    queues_->worker()->PostDelayedTask(
        SafeTask(safety_.flag(), [this, gen]() {
          RTC_DCHECK_RUN_ON(&work_checker_);
          if (!session_started_ || !reconnecting_ ||
              reconnect_generation_ != gen || !quic_engine_) {
            return;
          }
          quic_engine_->Close(0);
          quic_engine_->SetObserver(this);
          const int rc = quic_engine_->Connect(
              parsed_url_.host, parsed_url_.port,
              quic_engine_->is_webtransport() ? kHttp3Alpn : kMoqtDraft17Alpn);
          if (rc != RTC_OK) {
            OnQuicDisconnected(rc);
            return;
          }
          // 若重连握手在对端不可达时超时未响应，自动推进至下一次退避重试。
          queues_->worker()->PostDelayedTask(
              SafeTask(safety_.flag(), [this, gen]() {
                RTC_DCHECK_RUN_ON(&work_checker_);
                if (session_started_ && reconnecting_ && !connected_ &&
                    reconnect_generation_ == gen && quic_engine_) {
                  quic_engine_->Close(0);
                  OnQuicDisconnected(RTC_ERR_NOT_CONNECTED);
                }
              }),
              TimeDelta::Millis(2000));
        }),
        TimeDelta::Millis(backoff_ms));
  }));
}

void MoqRelayBackend::FinishOutboundGroup(
    size_t layer_idx, std::optional<uint64_t> reset_code) {
  RTC_DCHECK_RUN_ON(&work_checker_);
  auto& group = active_group_[layer_idx];
  if (!group) {
    return;
  }
  for (const auto& [tid, stream] : group->subgroup_streams) {
    (void)tid;
    if (reset_code) {
      quic_engine_->ResetStream(stream.stream_id, *reset_code);
      if (*reset_code == kMoqtResetDeliveryTimeout) {
        ++streams_reset_on_timeout_;
      }
    } else {
      quic_engine_->WriteStream(stream.stream_id, {}, true);
    }
  }
  group.reset();
}

void MoqRelayBackend::SetLayerActive(SpatialLayer layer, bool active) {
  queues_->worker()->PostTask(
      SafeTask(safety_.flag(), [this, layer, active]() {
        RTC_DCHECK_RUN_ON(&work_checker_);
        const size_t idx = (layer == SpatialLayer::kHigh) ? 1 : 0;
        const bool was_active = layer_active_[idx];
        layer_active_[idx] = active;
        if (was_active && !active && active_group_[idx] && quic_engine_) {
          // 暂停的层不再产生下一关键帧，主动回收该层所有子组及排队的重传。
          FinishOutboundGroup(idx, kMoqtResetCancelled);
          if (layer == SpatialLayer::kHigh && layer_active_[0] && observer_) {
            observer_->OnBackendForceKeyFrame(SpatialLayer::kLow);
          }
        } else if (!was_active && active && observer_) {
          observer_->OnBackendForceKeyFrame(layer);
        }
      }));
}

void MoqRelayBackend::FlushPendingPreSetupTraffic() {
  RTC_DCHECK_RUN_ON(&work_checker_);
  if (!connected_ || !peer_setup_received_ || !quic_engine_) {
    return;
  }
  if (config_.enable_datachannel) {
    for (auto& [cid, dch] : data_channels_) {
      if (dch.state == RTC_DATA_CHANNEL_CLOSED) {
        continue;
      }
      while (!dch.pending_messages.empty()) {
        PendingMoqDataMsg msg = std::move(dch.pending_messages.front());
        dch.pending_messages.pop_front();
        pending_data_bytes_ -= msg.payload.size();
        TransmitMoqDataMessageOnWorker(cid, msg.payload, msg.is_binary,
                                       /*is_close=*/false);
      }
    }
  }
  while (!pending_pre_setup_frames_.empty()) {
    EncodedVideoFrame f = std::move(pending_pre_setup_frames_.front());
    pending_pre_setup_frames_.pop_front();
    SendEncodedFrameOnWorker(std::move(f));
  }
}

void MoqRelayBackend::SendEncodedFrameOnWorker(EncodedVideoFrame f) {
  RTC_DCHECK_RUN_ON(&work_checker_);
  if (!connected_ || !quic_engine_) {
    return;
  }
  const size_t layer_idx = (f.layer == SpatialLayer::kHigh) ? 1 : 0;
  if (config_.enable_simulcast && !layer_active_[layer_idx]) {
    return;
  }
  had_local_video_published_ = true;

  // 在对端 SETUP 尚未完成前暂存媒体帧，防止首包 SETUP 丢包重传期间媒体单向流早于 SETUP 到达中继触发 PROTOCOL_VIOLATION。
  if (!peer_setup_received_) {
    if (f.dep.is_keyframe) {
      for (auto it = pending_pre_setup_frames_.begin();
           it != pending_pre_setup_frames_.end();) {
        if (it->layer == f.layer) {
          it = pending_pre_setup_frames_.erase(it);
        } else {
          ++it;
        }
      }
    }
    if (pending_pre_setup_frames_.size() < 64) {
      pending_pre_setup_frames_.push_back(std::move(f));
    }
    return;
  }

  const Timestamp now = clock_->CurrentTime();
  if (active_group_[layer_idx].has_value()) {
    const auto& prev_grp = *active_group_[layer_idx];
    const QuicCongestionSnapshot qsnap = quic_engine_->GetCongestionSnapshot();
    const DataRate drain_rate = std::max(
        DataRate::KilobitsPerSec(150),
        qsnap.delivery_rate > DataRate::Zero() ? qsnap.delivery_rate
                                               : qsnap.pacing_rate);
    const TimeDelta est_delivery_delay =
        qsnap.smoothed_rtt + (qsnap.unsent_stream_bytes / drain_rate);
    // draft-17 第 9.3.3 节规定时限为零时不因超时重置流。
    const auto timeout = TimeDelta::Millis(config_.moq_delivery_timeout_ms);
    const bool expired = timeout > TimeDelta::Zero() &&
                         now - prev_grp.started_at > timeout &&
                         est_delivery_delay > timeout;
    if (expired) {
      FinishOutboundGroup(layer_idx, kMoqtResetDeliveryTimeout);
    } else if (f.dep.is_keyframe) {
      FinishOutboundGroup(layer_idx, std::nullopt);
    }
    if (expired && !f.dep.is_keyframe) {
      if (observer_ != nullptr) {
        observer_->OnBackendForceKeyFrame(f.layer);
      }
      return;
    }
  }

  if (!active_group_[layer_idx].has_value()) {
    if (!f.dep.is_keyframe) {
      if (observer_ != nullptr) {
        observer_->OnBackendForceKeyFrame(f.layer);
      }
      return;
    }
    ActiveOutboundGroup grp;
    grp.group_id = ++current_group_id_[layer_idx];
    grp.next_object_id = 0;
    grp.started_at = now;
    active_group_[layer_idx] = std::move(grp);
  }

  // [MOQ-1] 严格按时间层维护参考链：基础层（temporal_id == 0）仅能参考上一个非可丢弃的 T0 帧，
  // 严禁指向高时间层或 discardable 帧，避免接收端丢弃 T1/T2 后基础层解码卡死。
  const int64_t fid = ++next_frame_id_[layer_idx];
  const uint8_t tid =
      f.dep.is_keyframe ? 0u : static_cast<uint8_t>(f.dep.temporal_id & 0x07u);
  f.dep.temporal_id = tid;
  f.dep.frame_id = fid;
  if (f.dep.is_keyframe) {
    f.dep.num_references = 0;
    f.dep.discardable = false;
    last_base_frame_id_[layer_idx] = fid;
    last_tl_frame_id_[layer_idx][0] = fid;
    for (size_t t = 1; t < 8; ++t) {
      last_tl_frame_id_[layer_idx][t].reset();
    }
  } else if (tid == 0) {
    f.dep.discardable = false;
    if (last_base_frame_id_[layer_idx].has_value()) {
      f.dep.num_references = 1;
      f.dep.references[0] = *last_base_frame_id_[layer_idx];
    } else {
      f.dep.num_references = 0;
    }
    last_base_frame_id_[layer_idx] = fid;
    last_tl_frame_id_[layer_idx][0] = fid;
    for (size_t t = 1; t < 8; ++t) {
      last_tl_frame_id_[layer_idx][t].reset();
    }
  } else {
    std::optional<int64_t> ref_id;
    for (int t = static_cast<int>(tid); t >= 0; --t) {
      if (last_tl_frame_id_[layer_idx][t].has_value()) {
        ref_id = last_tl_frame_id_[layer_idx][t];
        break;
      }
    }
    if (!ref_id.has_value()) {
      ref_id = last_base_frame_id_[layer_idx];
    }
    if (ref_id.has_value()) {
      f.dep.num_references = 1;
      f.dep.references[0] = *ref_id;
    } else {
      f.dep.num_references = 0;
    }
    if (!f.dep.discardable) {
      last_tl_frame_id_[layer_idx][tid] = fid;
    }
  }

  auto& grp = *active_group_[layer_idx];
  auto sg_it = grp.subgroup_streams.find(tid);
  std::vector<uint8_t> wire;
  if (sg_it == grp.subgroup_streams.end()) {
    const uint8_t pub_prio =
        static_cast<uint8_t>((layer_idx == 0 ? 16 : 32) + tid * 8);
    const uint64_t clamped_gid = std::min<uint64_t>(
        grp.group_id,
        static_cast<uint64_t>(std::numeric_limits<int64_t>::max() / 200));
    const int64_t send_order =
        static_cast<int64_t>(clamped_gid * 100) + (layer_idx == 0 ? 50 : 20) -
        tid;
    const uint64_t sid =
        quic_engine_->OpenUnidirectionalStream(pub_prio, send_order);

    MoqSubgroupHeader shdr;
    shdr.track_alias = layer_idx + 1;
    shdr.group_id = grp.group_id;
    shdr.subgroup_id = tid;
    shdr.publisher_priority = pub_prio;
    // 将子组头和首个对象一起写入流，避免单独发送易丢失的小包阻塞首帧。
    wire = shdr.Encode();

    sg_it = grp.subgroup_streams
                .emplace(tid, OutboundSubgroupStream{sid, std::nullopt})
                .first;
  }

  const uint64_t obj_id = grp.next_object_id++;
  auto obj_wire =
      LocFramePackager::PackObject(obj_id, f, sg_it->second.prev_object_id);
  if (wire.empty()) {
    wire = std::move(obj_wire);
  } else {
    wire.insert(wire.end(), obj_wire.begin(), obj_wire.end());
  }
  if (quic_engine_->WriteStream(sg_it->second.stream_id, wire, false) < 0) {
    FinishOutboundGroup(layer_idx, kMoqtResetCancelled);
    if (observer_) {
      observer_->OnBackendForceKeyFrame(f.layer);
    }
    return;
  }
  sg_it->second.prev_object_id = obj_id;
}

int MoqRelayBackend::SendEncodedFrame(EncodedVideoFrame frame) {
  if (!session_ready_.load(std::memory_order_acquire)) {
    return RTC_ERR_NOT_CONNECTED;
  }
  queues_->worker()->PostTask(
      SafeTask(safety_.flag(), [this, f = std::move(frame)]() mutable {
        SendEncodedFrameOnWorker(std::move(f));
      }));
  return RTC_OK;
}

void MoqRelayBackend::ReportDecodeTime(TimeDelta decode_time) {
  queues_->worker()->PostTask(SafeTask(safety_.flag(), [this, decode_time]() {
    RTC_DCHECK_RUN_ON(&work_checker_);
    for (auto& [_, sub] : subscriptions_) {
      if (sub) {
        sub->vcm_timing.StopDecodeTimer(decode_time);
      }
    }
  }));
}

void MoqRelayBackend::SendSubscribePairForTrack(SubscribedTrackContext* ctx) {
  if (ctx == nullptr || !connected_ || !quic_engine_) {
    return;
  }
  // 使用 draft-17 标准 SUBSCRIBE + FORWARD(0/1) 双空间层双向请求流订阅，支持零间隙 GOP 对齐层切换。
  auto open_layer_sub = [&](SpatialLayer layer,
                            OutboundRequestKind kind) -> std::optional<uint64_t> {
    const uint64_t sid = quic_engine_->OpenBidirectionalStream();
    if (sid == std::numeric_limits<uint64_t>::max()) {
      return std::nullopt;
    }
    MoqControlMessage sub;
    sub.type = MoqControlMessageType::kSubscribe;
    sub.request_id = AllocateClientRequestId();
    sub.track_namespace = ctx->remote_namespace;
    sub.track_name =
        (layer == SpatialLayer::kLow) ? "video/low" : "video/high";
    sub.parameters.delivery_timeout_ms = config_.moq_delivery_timeout_ms;
    sub.parameters.forward = (ctx->preferred_layer == layer) ? 1 : 0;
    sub.parameters.subscriber_priority =
        (layer == SpatialLayer::kLow) ? 16 : 32;
    sub.parameters.subscription_filter =
        MoqtSubscriptionFilter{MoqFilterType::kNextGroupStart, {}, 0};
    if (ctx->preferred_layer == layer) {
      sub.parameters.new_group_request = 0;
    }

    OutboundBidiRequestState rst;
    rst.kind = kind;
    rst.stream_id = sid;
    rst.request_id = sub.request_id;
    rst.target_track_id = ctx->track_id;
    outbound_requests_[sid] = std::move(rst);
    quic_engine_->WriteStream(sid, sub.Encode(), /*fin=*/false);
    return sid;
  };

  ctx->low_req_stream_id =
      open_layer_sub(SpatialLayer::kLow, OutboundRequestKind::kSubscribeVideoLow);
  ctx->high_req_stream_id = open_layer_sub(
      SpatialLayer::kHigh, OutboundRequestKind::kSubscribeVideoHigh);
}

int MoqRelayBackend::SetAudioSubscription(const std::string& peer, rtc_audio_subscription_e mode) {
  queues_->worker()->PostTask(SafeTask(safety_.flag(), [this, peer, mode] {
    if (mode == RTC_AUDIO_FOLLOW_VIDEO)
      audio_modes_.erase(peer);
    else
      audio_modes_[peer] = mode;
    ReconcileAudio(peer);
  }));
  return RTC_OK;
}

void MoqRelayBackend::RemoveAudioSubscription(uint64_t stream_id) {
  auto req = outbound_requests_.find(stream_id);
  if (req == outbound_requests_.end() || req->second.kind != OutboundRequestKind::kSubscribeAudio)
    return;
  const auto& peer = req->second.target_track_id;
  auto sub = audio_subscriptions_.find(peer);
  if (sub == audio_subscriptions_.end() || sub->second != stream_id)
    return;
  audio_subscriptions_.erase(sub);
  for (auto it = audio_aliases_.begin(); it != audio_aliases_.end();) {
    if (it->second == peer) {
      active_track_alias_to_stream_.erase(it->first);
      it = audio_aliases_.erase(it);
    } else
      ++it;
  }
  if (observer_)
    observer_->OnBackendAudioReset(peer + "_audio0");
}

void MoqRelayBackend::ReconcileAudio(const std::string& peer) {
  if (!connected_ || !quic_engine_ || !config_.audio.receives())
    return;
  auto mode = audio_modes_.find(peer);
  bool want = audio_publishers_.count(peer) &&
              (mode == audio_modes_.end() ? subscriptions_.count(peer) != 0
                                          : mode->second == RTC_AUDIO_SUBSCRIBE);
  auto sub = audio_subscriptions_.find(peer);
  if (want == (sub != audio_subscriptions_.end()))
    return;
  if (!want) {
    auto sid = sub->second;
    quic_engine_->StopSending(sid, 0);
    quic_engine_->ResetStream(sid, 0);
    RemoveAudioSubscription(sid);
    outbound_requests_.erase(sid);
    return;
  }
  const auto sid = quic_engine_->OpenBidirectionalStream();
  MoqControlMessage req;
  req.type = MoqControlMessageType::kSubscribe;
  req.request_id = AllocateClientRequestId();
  req.track_namespace = MoqtTrackNamespace::MakePeerNamespace(room_id_, peer);
  req.track_name = "audio/opus";
  req.parameters.subscriber_priority = 4;
  req.parameters.subscription_filter = MoqtSubscriptionFilter{MoqFilterType::kLargestObject, {}, 0};
  auto& st = outbound_requests_[sid];
  st.kind = OutboundRequestKind::kSubscribeAudio;
  st.stream_id = sid;
  st.request_id = req.request_id;
  st.target_track_id = peer;
  audio_subscriptions_[peer] = sid;
  quic_engine_->WriteStream(sid, req.Encode(), false);
}

int MoqRelayBackend::SendAudioPacket(AudioPacket packet) {
  if (!session_ready_.load())
    return RTC_ERR_NOT_CONNECTED;
  queues_->worker()->PostTask(SafeTask(safety_.flag(), [this, p = std::move(packet)] {
    if (!connected_ || !peer_setup_received_)
      return;
    MoqtObjectDatagram dg;
    dg.track_alias = kMoqUpstreamAudioTrackAlias;
    dg.publisher_priority = 4;
    dg.group_id = audio_group_++;
    dg.end_of_group = true;
    // 每组只有一包，保留采集时刻、媒体时钟和序号，使两种承载共用同一播放队列。
    dg.payload.resize(14);
    WriteBigEndian64(dg.payload.data(), p.capture_us);
    WriteBigEndian32(dg.payload.data() + 8, p.timestamp);
    WriteBigEndian16(dg.payload.data() + 12, static_cast<uint16_t>(dg.group_id));
    dg.payload.insert(dg.payload.end(), p.data.begin(), p.data.end());
    SendMoqAudioObject(quic_engine_.get(), std::move(dg));
  }));
  return RTC_OK;
}

void MoqRelayBackend::DeliverAudio(uint64_t alias, const std::vector<uint8_t>& payload) {
  if (!observer_ || payload.size() <= 14)
    return;
  const auto& peer = audio_aliases_.at(alias);
  AudioPacket p;
  p.format.channels = config_.audio.channels;
  p.capture_us = ReadBigEndian64(payload.data());
  p.timestamp = ReadBigEndian32(payload.data() + 8);
  p.sequence = ReadBigEndian16(payload.data() + 12);
  p.arrival = clock_->CurrentTime();
  p.data.assign(payload.begin() + 14, payload.end());
  observer_->OnBackendAudioPacket(peer, peer + "_audio0", std::move(p));
}

int MoqRelayBackend::SubscribeRemoteTrack(const std::string& track_id,
                                          SpatialLayer preferred_layer) {
  queues_->worker()->PostTask(
      SafeTask(safety_.flag(), [this, track_id, preferred_layer]() {
        RTC_DCHECK_RUN_ON(&work_checker_);
        const std::string canonical_id = ExtractPeerIdFromIdOrSlash(track_id);
        const auto old_it = subscriptions_.find(canonical_id);
        if (old_it != subscriptions_.end()) {
          SubscribedTrackContext* old_ctx = old_it->second.get();
          if (connected_ && quic_engine_) {
            for (const auto& opt_sid :
                 {old_ctx->low_req_stream_id, old_ctx->high_req_stream_id}) {
              if (!opt_sid.has_value()) {
                continue;
              }
              quic_engine_->StopSending(*opt_sid, 0);
              quic_engine_->ResetStream(*opt_sid, 0);
              outbound_requests_.erase(*opt_sid);
            }
          }
          if (old_ctx->low_track_alias.has_value()) {
            alias_to_track_id_.erase(*old_ctx->low_track_alias);
            active_track_alias_to_stream_.erase(*old_ctx->low_track_alias);
          }
          if (old_ctx->high_track_alias.has_value()) {
            alias_to_track_id_.erase(*old_ctx->high_track_alias);
            active_track_alias_to_stream_.erase(*old_ctx->high_track_alias);
          }
          subscriptions_.erase(old_it);
        }
        auto ctx = std::make_unique<SubscribedTrackContext>(
            clock_->CurrentTime(), config_.zero_playout_delay);
        ctx->track_id = canonical_id;
        ctx->remote_namespace =
            MoqtTrackNamespace::MakePeerNamespace(room_id_, canonical_id);
        ctx->preferred_layer = preferred_layer;
        ctx->active_subscribed_layer = preferred_layer;
        SubscribedTrackContext* raw_ctx = ctx.get();
        subscriptions_[canonical_id] = std::move(ctx);
        ReconcileAudio(canonical_id);

        if (connected_ && quic_engine_) {
          SendSubscribePairForTrack(raw_ctx);
        }
        RTC_LOG(kInfo) << "MOQT draft-17 subscribed track=" << canonical_id
                       << " namespace="
                       << raw_ctx->remote_namespace.ToSlashString()
                       << " layer="
                       << (preferred_layer == SpatialLayer::kHigh ? "HIGH"
                                                                  : "LOW");
      }));
  return RTC_OK;
}

int MoqRelayBackend::SwitchSubscribedLayer(const std::string& track_id,
                                           SpatialLayer preferred_layer) {
  queues_->worker()->PostTask(
      SafeTask(safety_.flag(), [this, track_id, preferred_layer]() {
        RTC_DCHECK_RUN_ON(&work_checker_);
        const std::string canonical_id = ExtractPeerIdFromIdOrSlash(track_id);
        const auto it = subscriptions_.find(canonical_id);
        if (it == subscriptions_.end()) {
          return;
        }
        SubscribedTrackContext* ctx = it->second.get();
        ctx->preferred_layer = preferred_layer;
        ctx->active_subscribed_layer = preferred_layer;
        const size_t target_idx =
            (preferred_layer == SpatialLayer::kHigh) ? 1 : 0;
        if (ctx->current_spatial_id.has_value() &&
            *ctx->current_spatial_id !=
                static_cast<uint8_t>(preferred_layer) &&
            ctx->last_group_id_seen_per_layer[target_idx].has_value()) {
          ctx->min_valid_group_id[target_idx] =
              *ctx->last_group_id_seen_per_layer[target_idx] + 1;
        }
        if (!connected_ || !quic_engine_) {
          return;
        }

        const uint64_t next_grp_req =
            ctx->last_group_id_seen_per_layer[target_idx].has_value()
                ? (*ctx->last_group_id_seen_per_layer[target_idx] + 1)
                : 0;

        // 在目标空间层的 SUBSCRIBE 双向流上发送 REQUEST_UPDATE(FORWARD=1, NEW_GROUP_REQUEST)，
        // 并在旧空间层的双向流上发送 REQUEST_UPDATE(FORWARD=0)；仅对仍存活的请求流分配 Request ID。
        const auto active_sid = (preferred_layer == SpatialLayer::kHigh)
                                    ? ctx->high_req_stream_id
                                    : ctx->low_req_stream_id;
        const auto paused_sid = (preferred_layer == SpatialLayer::kHigh)
                                    ? ctx->low_req_stream_id
                                    : ctx->high_req_stream_id;
        if (active_sid.has_value() &&
            outbound_requests_.find(*active_sid) != outbound_requests_.end()) {
          MoqControlMessage activate_upd;
          activate_upd.type = MoqControlMessageType::kRequestUpdate;
          activate_upd.request_id = AllocateClientRequestId();
          activate_upd.parameters.forward = 1;
          activate_upd.parameters.new_group_request = next_grp_req;
          quic_engine_->WriteStream(*active_sid, activate_upd.Encode(),
                                    /*fin=*/false);
        }
        if (paused_sid.has_value() &&
            outbound_requests_.find(*paused_sid) != outbound_requests_.end()) {
          MoqControlMessage pause_upd;
          pause_upd.type = MoqControlMessageType::kRequestUpdate;
          pause_upd.request_id = AllocateClientRequestId();
          pause_upd.parameters.forward = 0;
          quic_engine_->WriteStream(*paused_sid, pause_upd.Encode(),
                                    /*fin=*/false);
        }

        RTC_LOG(kInfo) << "MOQT draft-17 sent REQUEST_UPDATE layer switch on "
                       << canonical_id << " -> "
                       << (preferred_layer == SpatialLayer::kHigh ? "HIGH"
                                                                  : "LOW");
      }));
  return RTC_OK;
}

int MoqRelayBackend::UnsubscribeRemoteTrack(const std::string& track_id) {
  queues_->worker()->PostTask(SafeTask(safety_.flag(), [this, track_id]() {
    RTC_DCHECK_RUN_ON(&work_checker_);
    const std::string canonical_id = ExtractPeerIdFromIdOrSlash(track_id);
    const auto it = subscriptions_.find(canonical_id);
    if (it == subscriptions_.end()) {
      return;
    }
    SubscribedTrackContext* ctx = it->second.get();
    if (connected_ && quic_engine_) {
      // draft-17 第 5.1 节：订阅端通过发送 STOP_SENDING / RESET_STREAM 终止双向请求流以取消订阅。
      for (const auto& opt_sid :
           {ctx->low_req_stream_id, ctx->high_req_stream_id}) {
        if (!opt_sid.has_value()) {
          continue;
        }
        quic_engine_->StopSending(*opt_sid, 0);
        quic_engine_->ResetStream(*opt_sid, 0);
        outbound_requests_.erase(*opt_sid);
      }
    }
    if (ctx->low_track_alias.has_value()) {
      alias_to_track_id_.erase(*ctx->low_track_alias);
      active_track_alias_to_stream_.erase(*ctx->low_track_alias);
    }
    if (ctx->high_track_alias.has_value()) {
      alias_to_track_id_.erase(*ctx->high_track_alias);
      active_track_alias_to_stream_.erase(*ctx->high_track_alias);
    }
    subscriptions_.erase(it);
    ReconcileAudio(canonical_id);
  }));
  return RTC_OK;
}

int MoqRelayBackend::RequestRemoteKeyFrame(const std::string& track_id) {
  queues_->worker()->PostTask(SafeTask(safety_.flag(), [this, track_id]() {
    RTC_DCHECK_RUN_ON(&work_checker_);
    const std::string canonical_id = ExtractPeerIdFromIdOrSlash(track_id);
    const auto it = subscriptions_.find(canonical_id);
    if (it == subscriptions_.end() || !connected_ || !quic_engine_) {
      return;
    }
    SubscribedTrackContext* ctx = it->second.get();
    const auto active_sid = (ctx->preferred_layer == SpatialLayer::kLow)
                                ? ctx->low_req_stream_id
                                : ctx->high_req_stream_id;
    if (!active_sid.has_value() ||
        outbound_requests_.find(*active_sid) == outbound_requests_.end()) {
      return;
    }
    // draft-17 第 9.3.11 节：在订阅双向流上发送携带 NEW_GROUP_REQUEST 参数的 REQUEST_UPDATE 请求新关键帧组。
    ctx->last_kf_req_sent = clock_->CurrentTime();
    MoqControlMessage upd;
    upd.type = MoqControlMessageType::kRequestUpdate;
    upd.request_id = AllocateClientRequestId();
    upd.parameters.new_group_request =
        ctx->has_received_group ? (ctx->largest_group_seen + 1) : 0;
    ++keyframe_requests_sent_;
    quic_engine_->WriteStream(*active_sid, upd.Encode(), /*fin=*/false);
  }));
  return RTC_OK;
}

int MoqRelayBackend::EnsureDataChannelForLabelOnWorker(
    const std::string& label,
    const DataChannelConfig* explicit_cfg) {
  RTC_DCHECK_RUN_ON(&work_checker_);
  if (!ValidChannelText(label)) {
    return RTC_ERR_INVALID_ARG;
  }
  const std::string norm_label = label.empty() ? "data" : label;
  const auto existing_it = label_to_dc_id_.find(norm_label);
  if (existing_it != label_to_dc_id_.end()) {
    const int cid = existing_it->second;
    auto& st = data_channels_[cid];
    if (explicit_cfg != nullptr) {
      if (explicit_cfg->negotiated && explicit_cfg->id != cid) {
        return RTC_ERR_INVALID_ARG;
      }
      st.config = *explicit_cfg;
      st.config.label = norm_label;
      st.local_created = true;
    }
    if (st.state == RTC_DATA_CHANNEL_CLOSED) {
      st.state =
          connected_ ? RTC_DATA_CHANNEL_OPEN : RTC_DATA_CHANNEL_CONNECTING;
      st.local_open_notified = false;
    }
    return cid;
  }

  if (data_channels_.size() >= 256) {
    return RTC_ERR_NO_MEMORY;
  }

  int cid;
  if (explicit_cfg && explicit_cfg->negotiated) {
    cid = explicit_cfg->id;
    if (data_channels_.count(cid) != 0) {
      return RTC_ERR_INVALID_ARG;
    }
  } else {
    while (data_channels_.count(next_dc_id_) != 0) {
      next_dc_id_ = (next_dc_id_ + 1) % 65535;
    }
    cid = next_dc_id_;
    next_dc_id_ = (next_dc_id_ + 1) % 65535;
  }

  MoqDataChannelState st;
  st.channel_id = cid;
  if (explicit_cfg != nullptr) {
    st.config = *explicit_cfg;
    st.local_created = true;
  }
  st.config.label = norm_label;
  st.state = connected_ ? RTC_DATA_CHANNEL_OPEN : RTC_DATA_CHANNEL_CONNECTING;
  data_channels_.emplace(cid, std::move(st));
  label_to_dc_id_[norm_label] = cid;
  return cid;
}

void MoqRelayBackend::AnnounceDataChannelNamespaceOnWorker(
    MoqDataChannelState* dch) {
  if (dch == nullptr || dch->announced || !connected_ || !quic_engine_) {
    return;
  }
  const uint64_t sid = quic_engine_->OpenBidirectionalStream();
  MoqControlMessage pub_ns;
  pub_ns.type = MoqControlMessageType::kPublishNamespace;
  pub_ns.request_id = AllocateClientRequestId();
  pub_ns.track_namespace =
      MoqtTrackNamespace::MakePeerNamespace(room_id_, local_peer_id_);
  pub_ns.track_namespace.fields.push_back("data");
  pub_ns.track_namespace.fields.push_back(dch->config.label);

  OutboundBidiRequestState st;
  st.kind = OutboundRequestKind::kPublishDataNamespace;
  st.stream_id = sid;
  st.request_id = pub_ns.request_id;
  st.data_label = dch->config.label;
  outbound_requests_[sid] = std::move(st);

  quic_engine_->WriteStream(sid, pub_ns.Encode(), /*fin=*/false);
  dch->publish_ns_stream_id = sid;
  dch->announced = true;
}

int MoqRelayBackend::TransmitMoqDataMessageOnWorker(
    int channel_id,
    ArrayView<const uint8_t> payload,
    bool is_binary,
    bool is_close) {
  RTC_DCHECK_RUN_ON(&work_checker_);
  const auto it = data_channels_.find(channel_id);
  if (it == data_channels_.end() || !connected_ || !quic_engine_) {
    return RTC_ERR_NOT_CONNECTED;
  }
  MoqDataChannelState& dch = it->second;
  if (!dch.announced && !is_close) {
    AnnounceDataChannelNamespaceOnWorker(&dch);
  }

  const Timestamp now = clock_->CurrentTime();
  MoqDataObject obj;
  obj.object_id = dch.next_object_id++;
  obj.sender_peer_id = local_peer_id_;
  obj.label = dch.config.label;
  obj.protocol = dch.config.protocol;
  obj.timestamp_us = static_cast<uint64_t>(now.us());
  obj.is_binary = is_binary;
  obj.ordered = dch.config.ordered;
  obj.is_close = is_close;
  obj.payload.assign(payload.begin(), payload.end());
  const auto packed_data = MoqDataPackager::PackObject(obj);

  const bool persistent_ordered =
      dch.config.ordered && dch.config.max_packet_lifetime_ms < 0 &&
      dch.config.max_retransmits < 0;

  // 若通道配置为无序零重传（max_retransmits == 0）且负载尺寸不超过单包数据报上限，
  // 直接使用 draft-17 OBJECT_DATAGRAM 承载于 QUIC/WebTransport 不可靠数据报上以获得零队头阻塞延迟。
  const uint64_t dc_group_id =
      static_cast<uint64_t>(std::max(0, channel_id)) + 1;
  const size_t max_dgram = quic_engine_->max_datagram_size();
  if (!dch.config.ordered && dch.config.max_retransmits == 0 && !is_close &&
      max_dgram > 32 && packed_data.size() + 24 <= max_dgram) {
    MoqtObjectDatagram dg;
    dg.track_alias = kMoqUpstreamDataTrackAlias;
    dg.group_id = dc_group_id;
    dg.object_id = obj.object_id;
    dg.publisher_priority = 10;
    dg.payload = packed_data;
    if (quic_engine_->SendDatagram(dg.Encode()) == RTC_OK) {
      return RTC_OK;
    }
  }

  MoqtSubgroupObject sg_obj;
  sg_obj.object_id = obj.object_id;
  sg_obj.status = MoqtObjectStatus::kNormal;
  sg_obj.payload = packed_data;

  if (persistent_ordered) {
    if (!dch.ordered_stream_id.has_value()) {
      const int64_t send_order =
          (int64_t{1} << 50) - static_cast<int64_t>(std::max(0, channel_id));
      const uint64_t sid = quic_engine_->OpenUnidirectionalStream(
          /*publisher_priority=*/8, send_order);
      dch.ordered_stream_id = sid;
      dch.ordered_prev_obj_id.reset();
      MoqSubgroupHeader shdr;
      shdr.track_alias = kMoqUpstreamDataTrackAlias;
      shdr.group_id = dc_group_id;
      shdr.subgroup_id = 0;
      shdr.publisher_priority = 8;
      const int rc = quic_engine_->WriteStream(sid, shdr.Encode(), false);
      if (rc < 0) {
        dch.ordered_stream_id.reset();
        quic_engine_->ResetStream(sid, 0);
        return rc;
      }
    }
    // 有序通道的关闭消息跟随最后一条数据，避免独立的流先到达对端。
    const auto wire = sg_obj.Encode(dch.ordered_prev_obj_id, false);
    const int rc = quic_engine_->WriteStream(*dch.ordered_stream_id, wire, false);
    if (rc < 0) {
      return rc;
    }
    dch.ordered_prev_obj_id = obj.object_id;
  } else {
    const int64_t clamped_obj_id = static_cast<int64_t>(
        std::min<uint64_t>(obj.object_id, uint64_t{1} << 46));
    const int64_t send_order = (int64_t{1} << 48) + clamped_obj_id;
    const uint64_t sid = quic_engine_->OpenUnidirectionalStream(
        /*publisher_priority=*/10, send_order);
    MoqSubgroupHeader shdr;
    shdr.track_alias = kMoqUpstreamDataTrackAlias;
    shdr.group_id = dc_group_id;
    shdr.subgroup_id =
        obj.object_id < std::numeric_limits<uint64_t>::max() ? obj.object_id + 1
                                                             : obj.object_id;
    shdr.publisher_priority = 10;
    shdr.end_of_group = true;
    std::vector<uint8_t> combined = shdr.Encode();
    const auto obj_wire = sg_obj.Encode(std::nullopt, false);
    combined.insert(combined.end(), obj_wire.begin(), obj_wire.end());
    const int rc = quic_engine_->WriteStream(sid, combined, /*fin=*/true);
    if (rc < 0) {
      quic_engine_->ResetStream(sid, 0);
      return rc;
    }

    if (!is_close && (dch.config.max_packet_lifetime_ms >= 0 ||
                      dch.config.max_retransmits >= 0)) {
      const auto snap = quic_engine_->GetCongestionSnapshot();
      const int64_t clamped_rtx =
          std::clamp<int64_t>(dch.config.max_retransmits, 0, 60);
      const int64_t rtt_ms =
          std::clamp<int64_t>(snap.smoothed_rtt.ms(), 1, 60000);
      const int64_t ttl_ms =
          (dch.config.max_packet_lifetime_ms >= 0)
              ? std::clamp<int64_t>(dch.config.max_packet_lifetime_ms, 0,
                                    300000)
              : std::max<int64_t>(25, rtt_ms * (1 + clamped_rtx));
      while (ttl_data_streams_.size() >= 4096) {
        quic_engine_->ResetStream(ttl_data_streams_.begin()->second, 0x02);
        ttl_data_streams_.erase(ttl_data_streams_.begin());
      }
      ttl_data_streams_.emplace(now + TimeDelta::Millis(ttl_ms), sid);
    }
  }
  return RTC_OK;
}

int MoqRelayBackend::CreateDataChannel(const DataChannelConfig& config) {
  if (!config_.enable_datachannel) {
    return RTC_ERR_PROTOCOL;
  }
  if (!ValidChannelText(config.protocol) ||
      (config.max_retransmits >= 0 && config.max_packet_lifetime_ms >= 0) ||
      (config.negotiated && (config.id < 0 || config.id >= 65535))) {
    return RTC_ERR_INVALID_ARG;
  }
  int cid = RTC_ERR_INTERNAL;
  queues_->worker()->Invoke([this, &config, &cid]() {
    RTC_DCHECK_RUN_ON(&work_checker_);
    cid = EnsureDataChannelForLabelOnWorker(config.label, &config);
    if (cid < 0) {
      return;
    }
    auto& dch = data_channels_[cid];
    if (connected_ && quic_engine_) {
      AnnounceDataChannelNamespaceOnWorker(&dch);
      dch.state = RTC_DATA_CHANNEL_OPEN;
      if (!dch.local_open_notified && observer_ != nullptr) {
        dch.local_open_notified = true;
        observer_->OnBackendDataChannelState(
            local_peer_id_, cid, dch.config.label, RTC_DATA_CHANNEL_OPEN);
      }
    }
  });
  return cid;
}

int MoqRelayBackend::SendData(int channel_id,
                              ArrayView<const uint8_t> payload,
                              bool is_binary) {
  if (!config_.enable_datachannel) {
    return RTC_ERR_PROTOCOL;
  }
  if (channel_id < 0 || payload.size() > kMaxDataPayloadBytes ||
      (!payload.empty() && payload.data() == nullptr) ||
      (!is_binary && !ValidTextPayload(payload))) {
    return RTC_ERR_INVALID_ARG;
  }
  int rc = RTC_ERR_INVALID_ARG;
  queues_->worker()->Invoke([this, channel_id, payload, is_binary, &rc]() {
    RTC_DCHECK_RUN_ON(&work_checker_);
    const auto it = data_channels_.find(channel_id);
    if (it == data_channels_.end() || it->second.state == RTC_DATA_CHANNEL_CLOSED) {
      return;
    }
    if (!connected_ || !peer_setup_received_ || !quic_engine_) {
      auto& pending = it->second.pending_messages;
      if (pending.size() >= 512 || payload.size() > kMaxUniBufferBytes - pending_data_bytes_) {
        rc = RTC_ERR_NO_MEMORY;
        return;
      }
      pending.push_back(PendingMoqDataMsg{
          std::vector<uint8_t>(payload.begin(), payload.end()), is_binary});
      pending_data_bytes_ += payload.size();
      rc = RTC_OK;
      return;
    }
    rc = TransmitMoqDataMessageOnWorker(channel_id, payload, is_binary, false);
  });
  return rc;
}

int MoqRelayBackend::CloseDataChannel(int channel_id) {
  if (!config_.enable_datachannel) {
    return RTC_ERR_PROTOCOL;
  }
  int rc = RTC_ERR_INVALID_ARG;
  queues_->worker()->Invoke([this, channel_id, &rc]() {
    RTC_DCHECK_RUN_ON(&work_checker_);
    const auto it = data_channels_.find(channel_id);
    if (it == data_channels_.end() || it->second.state == RTC_DATA_CHANNEL_CLOSED) {
      return;
    }
    rc = RTC_OK;
    MoqDataChannelState& dch = it->second;
    const std::string label = dch.config.label;
    if (connected_ && quic_engine_) {
      TransmitMoqDataMessageOnWorker(channel_id, ArrayView<const uint8_t>(),
                                     /*is_binary=*/true, /*is_close=*/true);
      if (dch.ordered_stream_id.has_value()) {
        quic_engine_->WriteStream(*dch.ordered_stream_id,
                                  ArrayView<const uint8_t>(), /*fin=*/true);
        dch.ordered_stream_id.reset();
        dch.ordered_prev_obj_id.reset();
      }
      if (dch.publish_ns_stream_id.has_value()) {
        quic_engine_->ResetStream(*dch.publish_ns_stream_id, 0);
        outbound_requests_.erase(*dch.publish_ns_stream_id);
        dch.publish_ns_stream_id.reset();
      }
      dch.announced = false;
    }
    for (const auto& msg : dch.pending_messages) {
      pending_data_bytes_ -= msg.payload.size();
    }
    dch.state = RTC_DATA_CHANNEL_CLOSED;
    label_to_dc_id_.erase(label);
    for (auto np_it = notified_remote_dc_peers_.begin();
         np_it != notified_remote_dc_peers_.end();) {
      if (np_it->second == channel_id) {
        np_it = notified_remote_dc_peers_.erase(np_it);
      } else {
        ++np_it;
      }
    }
    data_channels_.erase(it);
    if (observer_ != nullptr) {
      observer_->OnBackendDataChannelState(local_peer_id_, channel_id, label,
                                           RTC_DATA_CHANNEL_CLOSED);
    }
  });
  return rc;
}

int MoqRelayBackend::SetQuicCongestionControl(rtc_quic_cc_algo_e algo) {
  if (!quic_engine_) {
    return RTC_ERR_NOT_INITIALIZED;
  }
  auto cc = CreateBuiltinQuicCongestionController(algo, kQuicMaxDatagramSize);
  if (!cc) {
    return RTC_ERR_INVALID_ARG;
  }
  return quic_engine_->SetCongestionController(std::move(cc));
}

int MoqRelayBackend::SetCustomQuicCongestionController(
    std::shared_ptr<IQuicCongestionControllerFactory> factory) {
  if (!factory) {
    return RTC_ERR_INVALID_ARG;
  }
  if (!quic_engine_) {
    return RTC_ERR_NOT_INITIALIZED;
  }
  auto cc = factory->Create(kQuicMaxDatagramSize);
  if (!cc) {
    return RTC_ERR_INVALID_ARG;
  }
  return quic_engine_->SetCongestionController(std::move(cc));
}

void MoqRelayBackend::OnStreamOpened(uint64_t stream_id, bool unidirectional) {
  queues_->worker()->PostTask(
      SafeTask(safety_.flag(), [this, stream_id, unidirectional]() {
        RTC_DCHECK_RUN_ON(&work_checker_);
        if (unidirectional) {
          if (inbound_uni_streams_.find(stream_id) ==
                  inbound_uni_streams_.end() &&
              inbound_uni_streams_.size() >= 512) {
            if (quic_engine_) {
              quic_engine_->StopSending(stream_id, 0);
            }
            return;
          }
          inbound_uni_streams_.try_emplace(stream_id);
        } else if (outbound_requests_.find(stream_id) ==
                   outbound_requests_.end()) {
          if (inbound_requests_.find(stream_id) == inbound_requests_.end() &&
              inbound_requests_.size() >= 256) {
            if (quic_engine_) {
              quic_engine_->ResetStream(stream_id, 0);
            }
            return;
          }
          inbound_requests_.try_emplace(stream_id);
        }
      }));
}

void MoqRelayBackend::OnStreamData(uint64_t stream_id,
                                   ArrayView<const uint8_t> data,
                                   bool fin) {
  std::vector<uint8_t> copy(data.begin(), data.end());
  queues_->worker()->PostTask(SafeTask(
      safety_.flag(), [this, stream_id, buf = std::move(copy), fin]() {
        RTC_DCHECK_RUN_ON(&work_checker_);
        const bool is_uni = (stream_id & 0x02u) != 0;
        if (is_uni) {
          HandleInboundUnidirectionalData(stream_id, buf, fin);
          return;
        }
        const auto out_it = outbound_requests_.find(stream_id);
        if (out_it != outbound_requests_.end()) {
          HandleOutboundRequestResponseBytes(&out_it->second, buf, fin);
          if (fin) {
            RemoveAudioSubscription(stream_id);
            outbound_requests_.erase(stream_id);
          }
          return;
        }
        if (inbound_requests_.find(stream_id) == inbound_requests_.end() &&
            inbound_requests_.size() >= 256) {
          if (quic_engine_) {
            quic_engine_->ResetStream(stream_id, 0);
          }
          return;
        }
        auto& in_req = inbound_requests_[stream_id];
        HandleInboundBidiRequestBytes(stream_id, &in_req, buf, fin);
      }));
}

void MoqRelayBackend::OnStreamReset(uint64_t stream_id,
                                    uint64_t /*app_error_code*/) {
  queues_->worker()->PostTask(SafeTask(safety_.flag(), [this, stream_id]() {
    RTC_DCHECK_RUN_ON(&work_checker_);
    if (peer_control_stream_id_.has_value() &&
        *peer_control_stream_id_ == stream_id) {
      if (quic_engine_) {
        quic_engine_->Close(kMoqtErrProtocolViolation);
      }
      return;
    }
    inbound_uni_streams_.erase(stream_id);
    const auto in_it = inbound_requests_.find(stream_id);
    if (in_it != inbound_requests_.end()) {
      if (in_it->second.initial_parsed) {
        active_inbound_req_id_to_stream_.erase(
            in_it->second.initial_request_id);
        if (in_it->second.published_track_alias.has_value()) {
          inbound_published_aliases_.erase(
              *in_it->second.published_track_alias);
        }
        if (in_it->second.initial_type ==
            MoqControlMessageType::kPublishNamespace) {
          const auto room_pfx = MoqtTrackNamespace::MakeRoomPrefix(room_id_);
          if (in_it->second.ns.StartsWith(room_pfx)) {
            HandleNamespaceSuffixNotification(
                in_it->second.ns.SuffixAfter(room_pfx), /*is_done=*/true);
          }
        }
      }
      inbound_requests_.erase(in_it);
    }
    for (auto ait = active_track_alias_to_stream_.begin();
         ait != active_track_alias_to_stream_.end();) {
      if (ait->second == stream_id) {
        ait = active_track_alias_to_stream_.erase(ait);
      } else {
        ++ait;
      }
    }
    RemoveAudioSubscription(stream_id);
    outbound_requests_.erase(stream_id);
  }));
}

void MoqRelayBackend::OnStreamStopSending(uint64_t stream_id,
                                          uint64_t /*app_error_code*/) {
  queues_->worker()->PostTask(SafeTask(safety_.flag(), [this, stream_id]() {
    RTC_DCHECK_RUN_ON(&work_checker_);
    if (connected_ && stream_id == local_control_stream_id_) {
      if (quic_engine_) {
        quic_engine_->Close(kMoqtErrProtocolViolation);
      }
      return;
    }
    const auto in_it = inbound_requests_.find(stream_id);
    if (in_it != inbound_requests_.end()) {
      if (in_it->second.initial_parsed) {
        active_inbound_req_id_to_stream_.erase(
            in_it->second.initial_request_id);
        if (in_it->second.published_track_alias.has_value()) {
          inbound_published_aliases_.erase(
              *in_it->second.published_track_alias);
        }
      }
      inbound_requests_.erase(in_it);
    }
    for (auto ait = active_track_alias_to_stream_.begin();
         ait != active_track_alias_to_stream_.end();) {
      if (ait->second == stream_id) {
        ait = active_track_alias_to_stream_.erase(ait);
      } else {
        ++ait;
      }
    }
    RemoveAudioSubscription(stream_id);
    outbound_requests_.erase(stream_id);
  }));
}

void MoqRelayBackend::OnDatagramReceived(ArrayView<const uint8_t> data) {
  std::vector<uint8_t> copy(data.begin(), data.end());
  queues_->worker()->PostTask(
      SafeTask(safety_.flag(), [this, buf = std::move(copy)]() {
        RTC_DCHECK_RUN_ON(&work_checker_);
        bool violation = false;
        uint64_t decode_err = kMoqtErrProtocolViolation;
        auto dg = MoqtObjectDatagram::Decode(buf, &violation, &decode_err);
        if (violation) {
          if (quic_engine_) {
            quic_engine_->Close(decode_err != kMoqtErrNoError
                                    ? decode_err
                                    : kMoqtErrProtocolViolation);
          }
          return;
        }
        if (!dg.has_value() || dg->status != MoqtObjectStatus::kNormal) {
          return;
        }
        if (audio_aliases_.count(dg->track_alias)) {
          DeliverAudio(dg->track_alias, dg->payload);
          return;
        }
        if (dg->track_alias == downstream_data_alias_ ||
            dg->track_alias == kMoqDownstreamDataTrackAlias ||
            dg->track_alias == kMoqUpstreamDataTrackAlias) {
          size_t consumed = 0;
          auto data_obj = MoqDataPackager::UnpackObject(dg->payload, &consumed);
          if (data_obj && consumed == dg->payload.size()) {
            DeliverUnpackedDataObject(std::move(*data_obj));
          }
        }
      }));
}

void MoqRelayBackend::HandleControlStreamBytes(std::vector<uint8_t>* buf) {
  while (!buf->empty()) {
    size_t consumed = 0;
    bool violation = false;
    uint64_t decode_err = kMoqtErrProtocolViolation;
    auto msg = MoqControlMessage::Decode(*buf, &consumed, &violation, &decode_err);
    if (violation) {
      if (quic_engine_) {
        quic_engine_->Close(decode_err != kMoqtErrNoError
                                ? decode_err
                                : kMoqtErrProtocolViolation);
      }
      buf->clear();
      return;
    }
    if (!msg.has_value()) {
      break;
    }
    buf->erase(buf->begin(), buf->begin() + static_cast<ptrdiff_t>(consumed));

    if (msg->type == MoqControlMessageType::kSetup) {
      if (peer_setup_received_) {
        quic_engine_->Close(kMoqtErrProtocolViolation);
        return;
      }
      // 草案第 9.4.1 节：只有原生 QUIC 客户端可以发送这两个选项。
      for (const auto& option : msg->setup_options) {
        if (option.type == kMoqtSetupOptionAuthority || option.type == kMoqtSetupOptionPath) {
          quic_engine_->Close(option.type == kMoqtSetupOptionAuthority ? kMoqtErrInvalidAuthority
                                                                       : kMoqtErrInvalidPath);
          return;
        }
      }
      peer_setup_received_ = true;
      FlushPendingPreSetupTraffic();
    } else if (msg->type == MoqControlMessageType::kGoaway) {
      if (!peer_setup_received_) {
        quic_engine_->Close(kMoqtErrProtocolViolation);
        return;
      }
      RTC_LOG(kInfo) << "MOQT received GOAWAY (new_uri=" << msg->new_session_uri
                     << ", timeout_ms=" << msg->goaway_timeout_ms << ")";
    } else {
      quic_engine_->Close(kMoqtErrProtocolViolation);
      return;
    }
  }
}

void MoqRelayBackend::HandleNamespaceSuffixNotification(
    const MoqtTrackNamespace& suffix,
    bool is_done) {
  // 后缀包括发布者、媒体类型和编码名称或数据通道标签。
  if (suffix.fields.empty()) {
    return;
  }
  const std::string& remote_peer = suffix.fields[0];
  if (remote_peer.empty() || remote_peer == local_peer_id_ ||
      remote_peer == "*") {
    return;
  }
  const std::string kind =
      (suffix.fields.size() >= 2) ? suffix.fields[1] : "video";
  if (kind == "audio") {
    if (!config_.audio.receives() || suffix.fields.size() != 3 || suffix.fields[2] != "opus")
      return;
    if (is_done)
      audio_publishers_.erase(remote_peer);
    else
      audio_publishers_.insert(remote_peer);
    ReconcileAudio(remote_peer);
    if (observer_) {
      std::optional<AudioFormat> format;
      if (!is_done)
        format = AudioFormat{RTC_AUDIO_OPUS, 48000, config_.audio.channels};
      observer_->OnBackendAudioTrack(remote_peer, remote_peer + "_audio0", format);
    }
    return;
  }
  if (kind == "data") {
    if (!config_.enable_datachannel) {
      return;
    }
    const std::string label =
        (suffix.fields.size() >= 3) ? suffix.fields[2] : "data";
    if (!is_done) {
      const int cid = EnsureDataChannelForLabelOnWorker(label, nullptr);
      if (cid >= 0 && notified_remote_dc_peers_.emplace(remote_peer, cid).second &&
          observer_ != nullptr) {
        observer_->OnBackendDataChannelState(remote_peer, cid, label,
                                             RTC_DATA_CHANNEL_OPEN);
      }
    } else {
      const auto dc_it = label_to_dc_id_.find(label);
      if (dc_it != label_to_dc_id_.end()) {
        const int cid = dc_it->second;
        if (notified_remote_dc_peers_.erase({remote_peer, cid}) > 0 &&
            observer_ != nullptr) {
          observer_->OnBackendDataChannelState(remote_peer, cid, label,
                                               RTC_DATA_CHANNEL_CLOSED);
        }
      }
    }
    return;
  }

  if(kind!="video" || !config_.enable_video) return;
  if (!is_done) {
    const auto sub_it = subscriptions_.find(remote_peer);
    if (sub_it != subscriptions_.end()) {
      sub_it->second->min_valid_group_id[0] = 0;
      sub_it->second->min_valid_group_id[1] = 0;
      sub_it->second->last_keyframe_rtp_ts.reset();
    }
  }

  if (observer_ != nullptr) {
    if (!is_done) {
      VideoCodec codec = static_cast<VideoCodec>(config_.publish_codec);
      if (suffix.fields.size() >= 3) {
        if (suffix.fields[2].find("h265") != std::string::npos) {
          codec = VideoCodec::kH265;
        } else if (suffix.fields[2].find("h264") != std::string::npos) {
          codec = VideoCodec::kH264;
        }
      }
      observer_->OnBackendRemoteTrackPublished(remote_peer, remote_peer, codec);
    } else {
      observer_->OnBackendRemoteTrackUnpublished(remote_peer, remote_peer);
    }
  }
}

void MoqRelayBackend::HandleOutboundRequestResponseBytes(
    OutboundBidiRequestState* req_st,
    ArrayView<const uint8_t> data,
    bool /*fin*/) {
  if (req_st->rx_buf.size() + data.size() > 256 * 1024) {
    if (quic_engine_) {
      quic_engine_->Close(kMoqtErrProtocolViolation);
    }
    req_st->rx_buf.clear();
    return;
  }
  req_st->rx_buf.insert(req_st->rx_buf.end(), data.begin(), data.end());
  while (!req_st->rx_buf.empty()) {
    size_t consumed = 0;
    bool violation = false;
    uint64_t decode_err = kMoqtErrProtocolViolation;
    auto msg = MoqControlMessage::Decode(req_st->rx_buf, &consumed, &violation,
                                         &decode_err);
    if (violation) {
      if (quic_engine_) {
        quic_engine_->Close(decode_err != kMoqtErrNoError
                                ? decode_err
                                : kMoqtErrProtocolViolation);
      }
      req_st->rx_buf.clear();
      return;
    }
    if (!msg.has_value()) {
      break;
    }
    req_st->rx_buf.erase(req_st->rx_buf.begin(),
                         req_st->rx_buf.begin() +
                             static_cast<ptrdiff_t>(consumed));

    switch (msg->type) {
      case MoqControlMessageType::kSubscribeOk: {
        const auto existing_alias_it =
            active_track_alias_to_stream_.find(msg->track_alias);
        if (existing_alias_it != active_track_alias_to_stream_.end() &&
            existing_alias_it->second != req_st->stream_id) {
          if (quic_engine_) {
            quic_engine_->Close(kMoqtErrDuplicateTrackAlias);
          }
          req_st->rx_buf.clear();
          return;
        }
        active_track_alias_to_stream_[msg->track_alias] = req_st->stream_id;
        req_st->ok_received = true;
        if (req_st->kind == OutboundRequestKind::kSubscribeAudio) {
          audio_aliases_[msg->track_alias] = req_st->target_track_id;
        } else if (req_st->kind == OutboundRequestKind::kSubscribeData) {
          downstream_data_alias_ = msg->track_alias;
        } else if (req_st->kind == OutboundRequestKind::kSubscribeVideoLow ||
                   req_st->kind == OutboundRequestKind::kSubscribeVideoHigh) {
          const auto sit = subscriptions_.find(req_st->target_track_id);
          if (sit != subscriptions_.end()) {
            if (req_st->kind == OutboundRequestKind::kSubscribeVideoLow) {
              if (sit->second->low_track_alias.has_value() &&
                  *sit->second->low_track_alias != msg->track_alias) {
                alias_to_track_id_.erase(*sit->second->low_track_alias);
                active_track_alias_to_stream_.erase(
                    *sit->second->low_track_alias);
              }
              sit->second->low_track_alias = msg->track_alias;
            } else {
              if (sit->second->high_track_alias.has_value() &&
                  *sit->second->high_track_alias != msg->track_alias) {
                alias_to_track_id_.erase(*sit->second->high_track_alias);
                active_track_alias_to_stream_.erase(
                    *sit->second->high_track_alias);
              }
              sit->second->high_track_alias = msg->track_alias;
            }
          }
          alias_to_track_id_[msg->track_alias] = req_st->target_track_id;
        }
        break;
      }
      case MoqControlMessageType::kRequestOk:
        req_st->ok_received = true;
        break;
      case MoqControlMessageType::kNamespace:
        if (req_st->kind == OutboundRequestKind::kSubscribeNamespace) {
          HandleNamespaceSuffixNotification(msg->track_namespace,
                                            /*is_done=*/false);
        }
        break;
      case MoqControlMessageType::kNamespaceDone:
        if (req_st->kind == OutboundRequestKind::kSubscribeNamespace) {
          HandleNamespaceSuffixNotification(msg->track_namespace,
                                            /*is_done=*/true);
        }
        break;
      case MoqControlMessageType::kPublishDone:
      case MoqControlMessageType::kRequestError:
        RemoveAudioSubscription(req_st->stream_id);
        break;
      default:
        break;
    }
  }
}

void MoqRelayBackend::HandleInboundBidiRequestBytes(
    uint64_t stream_id,
    InboundBidiRequestState* req_st,
    ArrayView<const uint8_t> data,
    bool fin) {
  if (req_st->rx_buf.size() + data.size() > 256 * 1024) {
    if (quic_engine_) {
      quic_engine_->Close(kMoqtErrProtocolViolation);
    }
    req_st->rx_buf.clear();
    return;
  }
  req_st->rx_buf.insert(req_st->rx_buf.end(), data.begin(), data.end());
  bool any_req_id_registered = false;
  while (!req_st->rx_buf.empty()) {
    size_t consumed = 0;
    bool violation = false;
    uint64_t decode_err = kMoqtErrProtocolViolation;
    auto msg = MoqControlMessage::Decode(req_st->rx_buf, &consumed, &violation,
                                         &decode_err);
    if (violation) {
      if (quic_engine_) {
        quic_engine_->Close(decode_err != kMoqtErrNoError
                                ? decode_err
                                : kMoqtErrProtocolViolation);
      }
      req_st->rx_buf.clear();
      return;
    }
    if (!msg.has_value()) {
      break;
    }

    // draft-17 第 9.1 节：服务端向客户端发起的 Request ID 必须为奇数 (1, 3, 5, ...)。
    const bool carries_request_id =
        (msg->type == MoqControlMessageType::kSubscribe ||
         msg->type == MoqControlMessageType::kPublish ||
         msg->type == MoqControlMessageType::kPublishNamespace ||
         msg->type == MoqControlMessageType::kSubscribeNamespace ||
         msg->type == MoqControlMessageType::kRequestUpdate ||
         msg->type == MoqControlMessageType::kTrackStatus ||
         msg->type == MoqControlMessageType::kFetch);
    if (!carries_request_id) {
      if (quic_engine_) {
        quic_engine_->Close(kMoqtErrProtocolViolation);
      }
      req_st->rx_buf.clear();
      return;
    }
    if ((msg->request_id & 1u) == 0) {
      if (quic_engine_) {
        quic_engine_->Close(kMoqtErrInvalidRequestId);
      }
      req_st->rx_buf.clear();
      return;
    }
    // draft-17 第 9.2 节：若依赖的前置 Request ID 所在流尚未到达，保留缓冲区等待其先完成注册。
    if (msg->required_request_id_delta > 0) {
      const uint64_t dep_id =
          msg->request_id - 2 * msg->required_request_id_delta;
      if (!seen_server_request_ids_.Contains(dep_id)) {
        break;
      }
    }

    req_st->rx_buf.erase(req_st->rx_buf.begin(),
                         req_st->rx_buf.begin() +
                             static_cast<ptrdiff_t>(consumed));

    bool inserted_new_req_id = false;
    InboundBidiRequestState* target_req_st = req_st;
    if (!req_st->initial_parsed) {
      if (msg->type == MoqControlMessageType::kRequestUpdate) {
        // [MOQ-5] 支持在新双向流上通过引用活跃 request_id 发送 REQUEST_UPDATE。
        uint64_t target_req_id = 0;
        if (msg->required_request_id_delta > 0) {
          if (!seen_server_request_ids_.Insert(msg->request_id)) {
            if (quic_engine_) {
              quic_engine_->Close(kMoqtErrInvalidRequestId);
            }
            req_st->rx_buf.clear();
            return;
          }
          inserted_new_req_id = true;
          target_req_id =
              msg->request_id - 2 * msg->required_request_id_delta;
        } else if (active_inbound_req_id_to_stream_.count(msg->request_id) > 0) {
          target_req_id = msg->request_id;
        } else {
          if (quic_engine_) {
            quic_engine_->Close(
                seen_server_request_ids_.Contains(msg->request_id)
                    ? kMoqtErrInvalidRequestId
                    : kMoqtErrProtocolViolation);
          }
          req_st->rx_buf.clear();
          return;
        }

        const auto active_it =
            active_inbound_req_id_to_stream_.find(target_req_id);
        if (active_it == active_inbound_req_id_to_stream_.end()) {
          MoqControlMessage err;
          err.type = MoqControlMessageType::kRequestError;
          err.error_or_status_code = kMoqtReqErrDoesNotExist;
          err.reason_phrase = "request closed";
          quic_engine_->WriteStream(stream_id, err.Encode(), /*fin=*/true);
          inbound_requests_.erase(stream_id);
          return;
        }
        const auto orig_it = inbound_requests_.find(active_it->second);
        if (orig_it == inbound_requests_.end()) {
          MoqControlMessage err;
          err.type = MoqControlMessageType::kRequestError;
          err.error_or_status_code = kMoqtReqErrDoesNotExist;
          err.reason_phrase = "request closed";
          quic_engine_->WriteStream(stream_id, err.Encode(), /*fin=*/true);
          inbound_requests_.erase(stream_id);
          return;
        }
        req_st->initial_parsed = true;
        req_st->initial_request_id = msg->request_id;
        req_st->initial_type = MoqControlMessageType::kRequestUpdate;
        req_st->ns = orig_it->second.ns;
        req_st->track_name = orig_it->second.track_name;
        target_req_st = &orig_it->second;
      } else {
        if (!seen_server_request_ids_.Insert(msg->request_id)) {
          if (quic_engine_) {
            quic_engine_->Close(kMoqtErrInvalidRequestId);
          }
          req_st->rx_buf.clear();
          return;
        }
        inserted_new_req_id = true;
        req_st->initial_parsed = true;
        req_st->initial_request_id = msg->request_id;
        req_st->initial_type = msg->type;
        req_st->ns = msg->track_namespace;
        req_st->track_name = msg->track_name;
        active_inbound_req_id_to_stream_[msg->request_id] = stream_id;
      }
    } else if (msg->type != MoqControlMessageType::kRequestUpdate) {
      if (quic_engine_) {
        quic_engine_->Close(kMoqtErrProtocolViolation);
      }
      req_st->rx_buf.clear();
      return;
    } else {
      if (!seen_server_request_ids_.Insert(msg->request_id)) {
        if (quic_engine_) {
          quic_engine_->Close(kMoqtErrInvalidRequestId);
        }
        req_st->rx_buf.clear();
        return;
      }
      inserted_new_req_id = true;
    }

    if (inserted_new_req_id) {
      any_req_id_registered = true;
    }

    switch (msg->type) {
      case MoqControlMessageType::kSubscribe: {
        // 中继或直连对端向本发布者发起上游 SUBSCRIBE：回复 SUBSCRIBE_OK 并声明支持 DYNAMIC_GROUPS(0x30=1)。
        MoqControlMessage ok;
        ok.type = MoqControlMessageType::kSubscribeOk;
        if (msg->track_name == "video/low") {
          ok.track_alias = 1;
        } else if (msg->track_name == "video/high") {
          ok.track_alias = 2;
        } else if (msg->track_name == "audio/opus") {
          ok.track_alias = kMoqUpstreamAudioTrackAlias;
        } else {
          ok.track_alias = kMoqUpstreamDataTrackAlias;
        }
        ok.track_properties.push_back(
            MoqtKeyValuePair::MakeVarInt(kMoqtPropDynamicGroups, 1));
        quic_engine_->WriteStream(stream_id, ok.Encode(), /*fin=*/false);

        if (msg->track_name.rfind("video", 0) == 0 && observer_ != nullptr &&
            msg->parameters.forward.value_or(1) == 1) {
          const SpatialLayer layer =
              (msg->track_name == "video/low") ? SpatialLayer::kLow
                                               : SpatialLayer::kHigh;
          observer_->OnBackendForceKeyFrame(layer);
        }
        break;
      }
      case MoqControlMessageType::kRequestUpdate: {
        MoqControlMessage rok;
        rok.type = MoqControlMessageType::kRequestOk;
        const bool close_update_stream =
            (req_st->initial_type == MoqControlMessageType::kRequestUpdate &&
             fin);
        quic_engine_->WriteStream(stream_id, rok.Encode(),
                                  /*fin=*/close_update_stream);

        if (msg->parameters.new_group_request.has_value() &&
            observer_ != nullptr) {
          if (target_req_st->track_name == "video/low") {
            observer_->OnBackendForceKeyFrame(SpatialLayer::kLow);
          } else if (target_req_st->track_name == "video/high") {
            observer_->OnBackendForceKeyFrame(SpatialLayer::kHigh);
          } else {
            observer_->OnBackendForceKeyFrame(SpatialLayer::kHigh);
            if (config_.enable_simulcast) {
              observer_->OnBackendForceKeyFrame(SpatialLayer::kLow);
            }
          }
        }
        if (close_update_stream) {
          inbound_requests_.erase(stream_id);
          return;
        }
        break;
      }
      case MoqControlMessageType::kPublish: {
        if (!inbound_published_aliases_.insert(msg->track_alias).second) {
          if (quic_engine_) {
            quic_engine_->Close(kMoqtErrDuplicateTrackAlias);
          }
          req_st->rx_buf.clear();
          return;
        }
        req_st->published_track_alias = msg->track_alias;
        MoqControlMessage pok;
        pok.type = MoqControlMessageType::kPublishOk;
        quic_engine_->WriteStream(stream_id, pok.Encode(), /*fin=*/false);
        break;
      }
      case MoqControlMessageType::kPublishNamespace: {
        MoqControlMessage rok;
        rok.type = MoqControlMessageType::kRequestOk;
        quic_engine_->WriteStream(stream_id, rok.Encode(), /*fin=*/false);
        const auto room_pfx = MoqtTrackNamespace::MakeRoomPrefix(room_id_);
        if (msg->track_namespace.StartsWith(room_pfx)) {
          HandleNamespaceSuffixNotification(
              msg->track_namespace.SuffixAfter(room_pfx), /*is_done=*/false);
        }
        break;
      }
      case MoqControlMessageType::kSubscribeNamespace: {
        MoqControlMessage rok;
        rok.type = MoqControlMessageType::kRequestOk;
        std::vector<uint8_t> resp = rok.Encode();
        const auto self_ns = [&]() {
          auto ns =
              MoqtTrackNamespace::MakePeerNamespace(room_id_, local_peer_id_);
          ns.fields.push_back("video");
          ns.fields.push_back(
              config_.publish_codec == RTC_CODEC_H265 ? "h265" : "h264");
          return ns;
        }();
        if (self_ns.StartsWith(msg->track_namespace)) {
          MoqControlMessage nm;
          nm.type = MoqControlMessageType::kNamespace;
          nm.track_namespace = self_ns.SuffixAfter(msg->track_namespace);
          const auto nm_bytes = nm.Encode();
          resp.insert(resp.end(), nm_bytes.begin(), nm_bytes.end());
        }
        quic_engine_->WriteStream(stream_id, resp, /*fin=*/false);
        break;
      }
      case MoqControlMessageType::kFetch:
      default: {
        active_inbound_req_id_to_stream_.erase(msg->request_id);
        MoqControlMessage err;
        err.type = MoqControlMessageType::kRequestError;
        err.error_or_status_code = kMoqtReqErrNotSupported;
        err.reason_phrase = "not supported";
        quic_engine_->WriteStream(stream_id, err.Encode(), /*fin=*/true);
        inbound_requests_.erase(stream_id);
        break;
      }
    }
    if (inbound_requests_.find(stream_id) == inbound_requests_.end()) {
      break;
    }
  }

  if (any_req_id_registered && !draining_deferred_inbound_requests_) {
    draining_deferred_inbound_requests_ = true;
    std::vector<uint64_t> pending_sids;
    for (const auto& [cand_sid, cand_st] : inbound_requests_) {
      if (cand_sid != stream_id && !cand_st.rx_buf.empty()) {
        pending_sids.push_back(cand_sid);
      }
    }
    for (uint64_t cand_sid : pending_sids) {
      const auto it = inbound_requests_.find(cand_sid);
      if (it != inbound_requests_.end() && !it->second.rx_buf.empty()) {
        HandleInboundBidiRequestBytes(cand_sid, &it->second, {}, /*fin=*/false);
      }
    }
    draining_deferred_inbound_requests_ = false;
  }
}

void MoqRelayBackend::HandleInboundUnidirectionalData(
    uint64_t stream_id,
    ArrayView<const uint8_t> data,
    bool fin) {
  if (inbound_uni_streams_.find(stream_id) == inbound_uni_streams_.end() &&
      inbound_uni_streams_.size() >= 512) {
    if (quic_engine_) {
      quic_engine_->StopSending(stream_id, 0);
    }
    return;
  }
  auto& st = inbound_uni_streams_[stream_id];
  if (st.kind == InboundUniStreamState::Kind::kIgnoredFetch) {
    if (fin) {
      inbound_uni_streams_.erase(stream_id);
    }
    return;
  }
  if (!data.empty()) {
    const size_t max_uni_buf =
        (st.kind == InboundUniStreamState::Kind::kControl)
            ? (256 * 1024)
            : kMaxUniBufferBytes;
    if (st.buffer.size() + data.size() > max_uni_buf) {
      if (quic_engine_) {
        quic_engine_->Close(kMoqtErrProtocolViolation);
      }
      st.buffer.clear();
      return;
    }
    st.buffer.insert(st.buffer.end(), data.begin(), data.end());
  }

  if (st.kind == InboundUniStreamState::Kind::kUnknown) {
    size_t peek_off = 0;
    uint64_t stype = 0;
    bool bad_vi = false;
    if (!MoqtVarInt::Read(st.buffer, &peek_off, &stype, &bad_vi)) {
      if (bad_vi && quic_engine_) {
        quic_engine_->Close(kMoqtErrProtocolViolation);
      }
      if (fin) {
        inbound_uni_streams_.erase(stream_id);
      }
      return;
    }
    if (stype == static_cast<uint64_t>(MoqControlMessageType::kSetup)) {
      if (peer_control_stream_id_.has_value() &&
          *peer_control_stream_id_ != stream_id) {
        if (quic_engine_) {
          quic_engine_->Close(kMoqtErrProtocolViolation);
        }
        inbound_uni_streams_.erase(stream_id);
        return;
      }
      peer_control_stream_id_ = stream_id;
      st.kind = InboundUniStreamState::Kind::kControl;
    } else if (stype == kMoqtStreamTypeFetchHeader) {
      // [MOQ-3] 忽略/终止不支持的 FETCH_HEADER (0x05) 单向流，绝不以 PROTOCOL_VIOLATION 断开整条会话。
      st.kind = InboundUniStreamState::Kind::kIgnoredFetch;
      st.buffer.clear();
      if (quic_engine_) {
        quic_engine_->StopSending(stream_id, kMoqtReqErrNotSupported);
      }
      if (fin) {
        inbound_uni_streams_.erase(stream_id);
      }
      return;
    } else {
      size_t hdr_consumed = 0;
      bool violation = false;
      auto hdr = MoqSubgroupHeader::Decode(st.buffer, &hdr_consumed, &violation);
      if (violation) {
        if (quic_engine_) {
          quic_engine_->Close(kMoqtErrProtocolViolation);
        }
        return;
      }
      if (!hdr.has_value()) {
        if (fin) {
          inbound_uni_streams_.erase(stream_id);
        }
        return;
      }
      st.kind = InboundUniStreamState::Kind::kSubgroupData;
      st.header = *hdr;
      st.buffer.erase(st.buffer.begin(),
                      st.buffer.begin() + static_cast<ptrdiff_t>(hdr_consumed));
    }
  }

  if (st.kind == InboundUniStreamState::Kind::kControl) {
    if (fin) {
      // draft-17 第 3.3 节：控制单向流在会话生命周期内严禁以 FIN 关闭。
      if (quic_engine_) {
        quic_engine_->Close(kMoqtErrProtocolViolation);
      }
      return;
    }
    HandleControlStreamBytes(&st.buffer);
    return;
  }

  const bool is_data_track =
      (st.header.track_alias == downstream_data_alias_ ||
       st.header.track_alias == kMoqDownstreamDataTrackAlias ||
       st.header.track_alias == kMoqUpstreamDataTrackAlias);

  const Timestamp now = clock_->CurrentTime();
  while (true) {
    const auto st_it = inbound_uni_streams_.find(stream_id);
    if (st_it == inbound_uni_streams_.end() || st_it->second.buffer.empty()) {
      break;
    }
    InboundUniStreamState& cur_st = st_it->second;
    size_t obj_consumed = 0;
    bool violation = false;
    uint64_t obj_err = kMoqtErrProtocolViolation;
    auto sg_obj = MoqtSubgroupObject::Decode(
        cur_st.buffer, cur_st.prev_object_id, cur_st.header.has_properties,
        &obj_consumed, &violation, &obj_err);
    if (violation) {
      if (quic_engine_) {
        quic_engine_->Close(obj_err != kMoqtErrNoError
                                ? obj_err
                                : kMoqtErrProtocolViolation);
      }
      return;
    }
    if (!sg_obj.has_value()) {
      break;
    }
    cur_st.buffer.erase(
        cur_st.buffer.begin(),
        cur_st.buffer.begin() + static_cast<ptrdiff_t>(obj_consumed));
    if (!cur_st.prev_object_id.has_value() &&
        cur_st.header.subgroup_id_from_first_object) {
      cur_st.header.subgroup_id = sg_obj->object_id;
    }
    cur_st.prev_object_id = sg_obj->object_id;
    const uint64_t track_alias = cur_st.header.track_alias;
    const uint64_t group_id = cur_st.header.group_id;

    if (sg_obj->status != MoqtObjectStatus::kNormal ||
        sg_obj->payload.empty()) {
      continue;
    }

    if (audio_aliases_.count(track_alias)) {
      DeliverAudio(track_alias, sg_obj->payload);
      continue;
    }
    if (is_data_track) {
      size_t d_consumed = 0;
      auto data_obj = MoqDataPackager::UnpackObject(sg_obj->payload, &d_consumed);
      if (data_obj && d_consumed == sg_obj->payload.size()) {
        DeliverUnpackedDataObject(std::move(*data_obj));
        if (!connected_) {
          return;
        }
      }
      continue;
    }

    auto frame = LocFramePackager::UnpackPayload(sg_obj->payload);
    if (!frame.has_value()) {
      continue;
    }

    SubscribedTrackContext* sub_ctx = nullptr;
    const auto alias_it = alias_to_track_id_.find(track_alias);
    if (alias_it != alias_to_track_id_.end()) {
      const auto sub_it = subscriptions_.find(alias_it->second);
      if (sub_it != subscriptions_.end()) {
        sub_ctx = sub_it->second.get();
      }
    } else if ((track_alias == 1 || track_alias == 2) &&
               subscriptions_.size() == 1) {
      sub_ctx = subscriptions_.begin()->second.get();
    }
    if (sub_ctx == nullptr) {
      continue;
    }

    const size_t sidx =
        (frame->dep.spatial_id == static_cast<uint8_t>(SpatialLayer::kHigh))
            ? 1
            : 0;
    const bool frame_id_reset =
        frame->dep.is_keyframe &&
        ((sub_ctx->last_seen_frame_id_per_layer[sidx].has_value() &&
          frame->dep.frame_id <= *sub_ctx->last_seen_frame_id_per_layer[sidx]) ||
         (sub_ctx->last_group_id_seen_per_layer[sidx].has_value() &&
          group_id < *sub_ctx->last_group_id_seen_per_layer[sidx] &&
          group_id <= 1));

    // [MOQ-2] Simulcast 切层防乱序与发布者重启 frame_id 回退恢复：
    //   1) 已完成新空间层关键帧切换后，严格丢弃来自旧空间层的乱序尾随非关键帧，防止篡改 current_spatial_id 与污染 FrameBuffer3；
    //   2) 丢弃低于当前空间层最小合法 group_id 纪元的旧帧（发布者重启 group_id 回退时除外）；
    //   3) 检测到发布者重启 / frame_id 跳变回退时立即清空 FrameBuffer3，使 DecodedFramesHistory 重新接纳新流。
    if (!frame->dep.is_keyframe) {
      if (!sub_ctx->current_spatial_id.has_value() ||
          *sub_ctx->current_spatial_id != frame->dep.spatial_id) {
        continue;
      }
      if (group_id < sub_ctx->min_valid_group_id[sidx]) {
        continue;
      }
    } else {
      if (!frame_id_reset && group_id < sub_ctx->min_valid_group_id[sidx]) {
        continue;
      }
      if (!frame_id_reset && sub_ctx->current_spatial_id.has_value() &&
          frame->dep.spatial_id != *sub_ctx->current_spatial_id &&
          sub_ctx->last_keyframe_rtp_ts.has_value()) {
        if (AheadOf<uint32_t>(*sub_ctx->last_keyframe_rtp_ts,
                              frame->rtp_timestamp)) {
          continue;
        }
        if (frame->rtp_timestamp == *sub_ctx->last_keyframe_rtp_ts &&
            *sub_ctx->current_spatial_id ==
                static_cast<uint8_t>(sub_ctx->active_subscribed_layer)) {
          continue;
        }
      }
    }

    sub_ctx->has_received_group = true;
    sub_ctx->largest_group_seen =
        std::max(sub_ctx->largest_group_seen, group_id);

    if (frame->dep.is_keyframe) {
      const bool spatial_switched =
          sub_ctx->current_spatial_id.has_value() &&
          *sub_ctx->current_spatial_id != frame->dep.spatial_id;
      const bool history_backward =
          sub_ctx->last_inserted_frame_id.has_value() &&
          frame->dep.frame_id <= *sub_ctx->last_inserted_frame_id;
      if (spatial_switched || frame_id_reset || history_backward) {
        sub_ctx->frame_buffer.Clear();
        sub_ctx->next_playout_wakeup = Timestamp::PlusInfinity();
        sub_ctx->active_playout_timer_token = 0;
      }
      if (frame_id_reset || history_backward) {
        sub_ctx->vcm_timing.Reset(now);
        sub_ctx->jitter_estimator.Reset();
        sub_ctx->jitter_ts_unwrapper.Reset();
        sub_ctx->prev_jitter_unwrapped_ts.reset();
        sub_ctx->prev_recv_time.reset();
        sub_ctx->prev_frame_size.reset();
        sub_ctx->first_frame_rendered = false;
      }
      if (spatial_switched) {
        const size_t prev_sidx = 1 - sidx;
        if (sub_ctx->last_group_id_seen_per_layer[prev_sidx].has_value()) {
          sub_ctx->min_valid_group_id[prev_sidx] =
              *sub_ctx->last_group_id_seen_per_layer[prev_sidx] + 1;
        }
      }
      if (frame_id_reset) {
        sub_ctx->min_valid_group_id[sidx] = group_id;
      }
      sub_ctx->current_spatial_id = frame->dep.spatial_id;
      sub_ctx->last_keyframe_rtp_ts = frame->rtp_timestamp;
    }

    sub_ctx->last_group_id_seen_per_layer[sidx] =
        sub_ctx->last_group_id_seen_per_layer[sidx].has_value()
            ? std::max(*sub_ctx->last_group_id_seen_per_layer[sidx], group_id)
            : group_id;
    if (frame_id_reset) {
      sub_ctx->last_group_id_seen_per_layer[sidx] = group_id;
    }
    sub_ctx->last_seen_frame_id_per_layer[sidx] = frame->dep.frame_id;
    sub_ctx->last_inserted_frame_id = frame->dep.frame_id;

    const DataSize fsize = DataSize::Bytes(frame->data.size());
    int64_t unwrapped_j_ts =
        sub_ctx->jitter_ts_unwrapper.Unwrap(frame->rtp_timestamp);
    if (sub_ctx->prev_jitter_unwrapped_ts.has_value()) {
      const int64_t j_jump =
          unwrapped_j_ts - *sub_ctx->prev_jitter_unwrapped_ts;
      if (j_jump < -90'000LL || j_jump > 900'000LL) {
        sub_ctx->jitter_ts_unwrapper.Reset();
        unwrapped_j_ts =
            sub_ctx->jitter_ts_unwrapper.Unwrap(frame->rtp_timestamp);
        sub_ctx->prev_jitter_unwrapped_ts.reset();
      }
    }
    if (!sub_ctx->prev_jitter_unwrapped_ts.has_value()) {
      sub_ctx->prev_jitter_unwrapped_ts = unwrapped_j_ts;
      sub_ctx->prev_recv_time = now;
      sub_ctx->prev_frame_size = fsize;
    } else if (unwrapped_j_ts > *sub_ctx->prev_jitter_unwrapped_ts &&
               sub_ctx->prev_recv_time.has_value() &&
               sub_ctx->prev_frame_size.has_value()) {
      const int64_t dt_ticks =
          unwrapped_j_ts - *sub_ctx->prev_jitter_unwrapped_ts;
      const int64_t rtp_delta_us =
          (dt_ticks / 90) * 1000 + ((dt_ticks % 90) * 1000) / 90;
      const TimeDelta delay_delta =
          (now - *sub_ctx->prev_recv_time) - TimeDelta::Micros(rtp_delta_us);
      sub_ctx->jitter_estimator.UpdateEstimate(
          delay_delta, fsize - *sub_ctx->prev_frame_size, fsize, false);
      sub_ctx->prev_jitter_unwrapped_ts = unwrapped_j_ts;
      sub_ctx->prev_recv_time = now;
      sub_ctx->prev_frame_size = fsize;
    }
    sub_ctx->vcm_timing.SetJitterDelay(
        sub_ctx->jitter_estimator.GetJitterEstimate(0.0, TimeDelta::Zero()));
    sub_ctx->vcm_timing.IncomingTimestamp(frame->rtp_timestamp, now);

    AssembledRtpFrame rtp_frame;
    rtp_frame.rtp_timestamp = frame->rtp_timestamp;
    rtp_frame.received_time = now;
    rtp_frame.sender_capture_time = frame->capture_time;
    rtp_frame.codec = frame->codec;
    rtp_frame.is_keyframe = frame->dep.is_keyframe;
    rtp_frame.dep = frame->dep;
    rtp_frame.annexb_bitstream = std::move(frame->data);

    sub_ctx->frame_buffer.InsertFrame(std::move(rtp_frame));
    DrainDecodableFrames(sub_ctx);
    if (!connected_) {
      return;
    }
  }

  if (fin) {
    inbound_uni_streams_.erase(stream_id);
  }
}

void MoqRelayBackend::DeliverUnpackedDataObject(MoqDataObject obj) {
  if (!config_.enable_datachannel || obj.sender_peer_id == local_peer_id_) {
    return;
  }
  const int cid = EnsureDataChannelForLabelOnWorker(obj.label, nullptr);
  if (cid < 0) {
    return;
  }
  const std::string peer =
      obj.sender_peer_id.empty() ? "remote_peer" : obj.sender_peer_id;
  if (obj.is_close) {
    if (notified_remote_dc_peers_.erase({peer, cid}) > 0 &&
        observer_ != nullptr) {
      observer_->OnBackendDataChannelState(peer, cid, obj.label,
                                           RTC_DATA_CHANNEL_CLOSED);
    }
    return;
  }
  if (notified_remote_dc_peers_.emplace(peer, cid).second &&
      observer_ != nullptr) {
    observer_->OnBackendDataChannelState(peer, cid, obj.label,
                                         RTC_DATA_CHANNEL_OPEN);
  }
  if (observer_ != nullptr) {
    observer_->OnBackendDataChannelMessage(peer, cid, obj.is_binary,
                                           std::move(obj.payload));
  }
}

void MoqRelayBackend::DrainDecodableFrames(SubscribedTrackContext* sub) {
  if (sub == nullptr) {
    return;
  }
  const std::string track_id = sub->track_id;
  while (connected_) {
    const auto sit = subscriptions_.find(track_id);
    if (sit == subscriptions_.end()) {
      break;
    }
    SubscribedTrackContext* cur = sit->second.get();
    const auto next_rtp_ts = cur->frame_buffer.NextDecodableRtpTimestamp();
    if (!next_rtp_ts.has_value()) {
      break;
    }

    const Timestamp now = clock_->CurrentTime();
    Timestamp render_time = cur->vcm_timing.RenderTime(*next_rtp_ts, now);
    TimeDelta wait_time = TimeDelta::Zero();
    if (!cur->first_frame_rendered) {
      // 首帧零等待立即送解，兼顾低首帧出屏耗时（TTFF）与后续平滑播放。
      render_time = now;
    } else {
      wait_time = cur->vcm_timing.MaxWaitingTime(render_time, now);
      const TimeDelta max_reasonable_wait = std::max(
          TimeDelta::Millis(500),
          cur->vcm_timing.TargetVideoDelay() + TimeDelta::Millis(250));
      if (wait_time > max_reasonable_wait) {
        cur->vcm_timing.Reset(now);
        cur->vcm_timing.IncomingTimestamp(*next_rtp_ts, now);
        render_time = cur->vcm_timing.RenderTime(*next_rtp_ts, now);
        wait_time = TimeDelta::Zero();
      }
      if (cur->frame_buffer.Size() > 16) {
        wait_time = TimeDelta::Zero();
      }
    }

    if (wait_time > TimeDelta::Micros(500)) {
      const Timestamp wakeup = now + wait_time;
      if (!cur->next_playout_wakeup.IsFinite() ||
          wakeup + TimeDelta::Micros(500) < cur->next_playout_wakeup) {
        cur->next_playout_wakeup = wakeup;
        const uint64_t token = ++next_playout_timer_token_;
        cur->active_playout_timer_token = token;
        queues_->worker()->PostDelayedTask(
            SafeTask(safety_.flag(),
                     [this, track_id, token]() {
                       RTC_DCHECK_RUN_ON(&work_checker_);
                       if (!connected_) {
                         return;
                       }
                       const auto it = subscriptions_.find(track_id);
                       if (it == subscriptions_.end() ||
                           it->second->active_playout_timer_token != token) {
                         return;
                       }
                       it->second->next_playout_wakeup =
                           Timestamp::PlusInfinity();
                       it->second->active_playout_timer_token = 0;
                       DrainDecodableFrames(it->second.get());
                     }),
            wait_time);
      }
      break;
    }

    cur->next_playout_wakeup = Timestamp::PlusInfinity();
    cur->active_playout_timer_token = 0;

    const bool fast_forwarded =
        (cur->frame_buffer.Size() > 16 &&
         cur->frame_buffer.HasContinuousKeyframe());
    std::optional<AssembledRtpFrame> dec =
        fast_forwarded ? cur->frame_buffer.FastForwardToLatestKeyframe()
                       : cur->frame_buffer.ExtractNextDecodableFrame();
    if (!dec.has_value()) {
      break;
    }
    if (fast_forwarded && cur->first_frame_rendered) {
      render_time = cur->vcm_timing.RenderTime(dec->rtp_timestamp, now);
    }
    cur->first_frame_rendered = true;

    Timestamp effective_render = std::max(now, render_time);
    if (!cur->vcm_timing.IsZeroPlayoutDelay() &&
        cur->last_emitted_render_time.IsFinite() &&
        effective_render < cur->last_emitted_render_time) {
      effective_render = cur->last_emitted_render_time;
    }
    cur->last_emitted_render_time = effective_render;

    ++frames_decoded_;
    EncodedVideoFrame out;
    out.data = std::move(dec->annexb_bitstream);
    out.capture_time =
        (dec->sender_capture_time.IsFinite() && dec->sender_capture_time.us() > 0)
            ? dec->sender_capture_time
            : dec->received_time;
    out.render_time = effective_render;
    out.rtp_timestamp = dec->rtp_timestamp;
    out.codec = dec->codec;
    out.layer = static_cast<SpatialLayer>(dec->dep.spatial_id);
    out.dep = dec->dep;
    if (observer_ != nullptr) {
      observer_->OnBackendDecodableFrame(track_id, track_id, std::move(out));
    }
  }
}

void MoqRelayBackend::OnPeriodicMaintenanceTick() {
  RTC_DCHECK_RUN_ON(&work_checker_);
  if (connected_ && quic_engine_) {
    const QuicCongestionSnapshot snap = quic_engine_->GetCongestionSnapshot();
    const TargetTransferRate rate = bwe_adapter_.ConvertSnapshot(snap);
    last_target_bps_ = static_cast<uint32_t>(rate.target_rate.bps());
    if (observer_ != nullptr) {
      observer_->OnBackendTargetTransferRate(rate);
    }

    const Timestamp now = clock_->CurrentTime();
    while (!ttl_data_streams_.empty() &&
           ttl_data_streams_.begin()->first <= now) {
      if (snap.unsent_stream_bytes > DataSize::Zero()) {
        quic_engine_->ResetStream(ttl_data_streams_.begin()->second, 0x02);
      }
      ttl_data_streams_.erase(ttl_data_streams_.begin());
    }
    std::vector<std::string> sub_ids;
    sub_ids.reserve(subscriptions_.size());
    for (const auto& [track_id, _] : subscriptions_) {
      sub_ids.push_back(track_id);
    }
    for (const auto& track_id : sub_ids) {
      const auto it = subscriptions_.find(track_id);
      if (it == subscriptions_.end()) {
        continue;
      }
      DrainDecodableFrames(it->second.get());
      const auto it2 = subscriptions_.find(track_id);
      if (it2 != subscriptions_.end() &&
          it2->second->frame_buffer.IsCorruptedOrStalled(
              now, TimeDelta::Millis(250))) {
        const TimeDelta kf_cooldown =
            std::max(TimeDelta::Millis(200), snap.smoothed_rtt);
        if (!it2->second->last_kf_req_sent.IsFinite() ||
            (now - it2->second->last_kf_req_sent) >= kf_cooldown) {
          it2->second->last_kf_req_sent = now;
          RequestRemoteKeyFrame(track_id);
        }
      }
    }

    if (last_stats_time_.IsFinite() &&
        (now - last_stats_time_) >= TimeDelta::Millis(500)) {
      rtc_network_stats_t stats{};
      stats.rtt_ms = snap.smoothed_rtt.ms();
      stats.target_bitrate_bps = last_target_bps_;
      stats.pacing_bitrate_bps =
          static_cast<uint32_t>(snap.pacing_rate.bps());
      stats.uplink_packet_loss = static_cast<float>(rate.loss_rate_ratio);
      stats.packets_sent = snap.packets_sent;
      stats.packets_retransmitted = snap.packets_retransmitted;
      stats.frames_decoded = frames_decoded_;
      stats.keyframe_requests_sent = keyframe_requests_sent_;
      last_stats_time_ = now;
      if (observer_ != nullptr) {
        observer_->OnBackendStatsSnapshot(stats);
      }
    }
  }
  queues_->worker()->PostDelayedTask(
      SafeTask(safety_.flag(), [this]() { OnPeriodicMaintenanceTick(); }),
      TimeDelta::Millis(50));
}

// ======================= InMemoryMoqQuicPair 内存回环 QUIC 测试对 =======================

namespace {
thread_local std::vector<const void*> g_active_loopback_cb_endpoints;

bool IsLoopbackEndpointInCallback(const void* ep) {
  return std::find(g_active_loopback_cb_endpoints.begin(),
                   g_active_loopback_cb_endpoints.end(),
                   ep) != g_active_loopback_cb_endpoints.end();
}

struct ScopedLoopbackCbGuard {
  explicit ScopedLoopbackCbGuard(const void* e) : ep(e) {
    g_active_loopback_cb_endpoints.push_back(ep);
  }
  ~ScopedLoopbackCbGuard() {
    if (!g_active_loopback_cb_endpoints.empty() &&
        g_active_loopback_cb_endpoints.back() == ep) {
      g_active_loopback_cb_endpoints.pop_back();
    }
  }
  const void* ep;
};

class LoopbackQuicEndpoint final
    : public IMoqQuicEngine,
      public std::enable_shared_from_this<LoopbackQuicEndpoint> {
 public:
  LoopbackQuicEndpoint(TaskQueueBoost* net_q,
                       bool is_client,
                       DataRate bw,
                       TimeDelta rtt)
      : net_q_(net_q),
        is_client_(is_client),
        next_bidi_id_(is_client ? 0 : 1),
        next_uni_id_(is_client ? 2 : 3),
        bw_(bw),
        rtt_(rtt) {}

  void BindPeer(std::weak_ptr<LoopbackQuicEndpoint> peer) {
    peer_ = std::move(peer);
  }

  void SetObserver(IMoqQuicEngineObserver* obs) override {
    std::unique_lock<std::mutex> lock(obs_mu_);
    observer_ = obs;
    if (obs == nullptr && !IsLoopbackEndpointInCallback(this)) {
      obs_cv_.wait(lock, [this]() { return active_cb_count_ == 0; });
    }
  }

  void InvokeObserver(
      const std::function<void(IMoqQuicEngineObserver*)>& fn) {
    IMoqQuicEngineObserver* obs = nullptr;
    {
      std::lock_guard<std::mutex> lock(obs_mu_);
      if (observer_ == nullptr) {
        return;
      }
      obs = observer_;
      ++active_cb_count_;
    }
    {
      ScopedLoopbackCbGuard guard(this);
      fn(obs);
    }
    {
      std::lock_guard<std::mutex> lock(obs_mu_);
      if (--active_cb_count_ == 0) {
        obs_cv_.notify_all();
      }
    }
  }

  int Connect(const std::string& /*host*/,
              uint16_t /*port*/,
              const std::string& alpn) override {
    {
      std::lock_guard<std::mutex> lock(alpn_mu_);
      alpn_ = alpn;
    }
    is_open_.store(true, std::memory_order_release);
    next_bidi_id_.store(is_client_ ? 0 : 1);
    next_uni_id_.store(is_client_ ? 2 : 3);
    auto self = shared_from_this();
    net_q_->PostTask([self, alpn]() {
      self->InvokeObserver(
          [](IMoqQuicEngineObserver* obs) { obs->OnQuicConnected(); });
      if (auto p = self->peer_.lock()) {
        {
          std::lock_guard<std::mutex> lock(p->alpn_mu_);
          p->alpn_ = alpn;
        }
        p->is_open_.store(true, std::memory_order_release);
        p->InvokeObserver(
            [](IMoqQuicEngineObserver* p_obs) { p_obs->OnQuicConnected(); });
      }
    });
    return 0;
  }

  void Close(uint64_t code) override {
    if (!is_open_.exchange(false, std::memory_order_acq_rel)) {
      return;
    }
    auto self = shared_from_this();
    net_q_->PostTask([self, code]() {
      self->InvokeObserver([code](IMoqQuicEngineObserver* obs) {
        obs->OnQuicDisconnected(static_cast<int>(code));
      });
    });
  }

  uint64_t OpenBidirectionalStream() override {
    const uint64_t id = next_bidi_id_.fetch_add(4);
    if (auto peer = peer_.lock()) {
      net_q_->PostTask([peer, id]() {
        peer->InvokeObserver([id](IMoqQuicEngineObserver* p_obs) {
          p_obs->OnStreamOpened(id, false);
        });
      });
    }
    return id;
  }

  uint64_t OpenUnidirectionalStream(uint8_t /*prio*/,
                                    int64_t /*send_order*/) override {
    const uint64_t id = next_uni_id_.fetch_add(4);
    if (auto peer = peer_.lock()) {
      net_q_->PostTask([peer, id]() {
        peer->InvokeObserver([id](IMoqQuicEngineObserver* p_obs) {
          p_obs->OnStreamOpened(id, true);
        });
      });
    }
    return id;
  }

  int WriteStream(uint64_t stream_id,
                  ArrayView<const uint8_t> data,
                  bool fin) override {
    auto peer = peer_.lock();
    if (!peer) {
      return -1;
    }
    std::vector<uint8_t> buf(data.begin(), data.end());
    pkts_sent_.fetch_add(1);
    net_q_->PostTask([peer, stream_id, b = std::move(buf), fin]() {
      peer->InvokeObserver([stream_id, &b, fin](IMoqQuicEngineObserver* p_obs) {
        p_obs->OnStreamData(stream_id, b, fin);
      });
    });
    return static_cast<int>(data.size());
  }

  void ResetStream(uint64_t stream_id, uint64_t app_error_code) override {
    if (auto peer = peer_.lock()) {
      net_q_->PostTask([peer, stream_id, app_error_code]() {
        peer->InvokeObserver(
            [stream_id, app_error_code](IMoqQuicEngineObserver* p_obs) {
              p_obs->OnStreamReset(stream_id, app_error_code);
            });
      });
    }
  }

  void StopSending(uint64_t stream_id, uint64_t app_error_code) override {
    if (auto peer = peer_.lock()) {
      net_q_->PostTask([peer, stream_id, app_error_code]() {
        peer->InvokeObserver(
            [stream_id, app_error_code](IMoqQuicEngineObserver* p_obs) {
              p_obs->OnStreamStopSending(stream_id, app_error_code);
            });
      });
    }
  }

  int SendDatagram(ArrayView<const uint8_t> data) override {
    auto peer = peer_.lock();
    if (!peer) {
      return RTC_ERR_NOT_CONNECTED;
    }
    std::vector<uint8_t> buf(data.begin(), data.end());
    pkts_sent_.fetch_add(1);
    net_q_->PostTask([peer, b = std::move(buf)]() {
      peer->InvokeObserver([&b](IMoqQuicEngineObserver* p_obs) {
        p_obs->OnDatagramReceived(b);
      });
    });
    return RTC_OK;
  }

  size_t max_datagram_size() const override { return 1160; }
  std::string negotiated_alpn() const override {
    std::lock_guard<std::mutex> lock(alpn_mu_);
    return alpn_;
  }

  QuicCongestionSnapshot GetCongestionSnapshot() const override {
    QuicCongestionSnapshot s;
    s.timestamp = Clock::GetRealTimeClock()->CurrentTime();
    s.smoothed_rtt = rtt_;
    s.min_rtt = rtt_;
    s.pacing_rate = bw_;
    s.cwnd = bw_ * (rtt_ * 2);
    s.packets_sent = pkts_sent_.load();
    return s;
  }

 private:
  TaskQueueBoost* net_q_;
  const bool is_client_;
  std::mutex obs_mu_;
  std::condition_variable obs_cv_;
  uint32_t active_cb_count_ = 0;
  IMoqQuicEngineObserver* observer_ = nullptr;
  std::atomic<bool> is_open_{false};
  std::weak_ptr<LoopbackQuicEndpoint> peer_;
  std::atomic<uint64_t> next_bidi_id_;
  std::atomic<uint64_t> next_uni_id_;
  DataRate bw_;
  TimeDelta rtt_;
  mutable std::mutex alpn_mu_;
  std::string alpn_ = kMoqtDraft17Alpn;
  std::atomic<uint64_t> pkts_sent_{0};
};
}  // namespace

std::pair<std::shared_ptr<IMoqQuicEngine>, std::shared_ptr<IMoqQuicEngine>>
InMemoryMoqQuicPair::CreateConnectedPair(TaskQueueBoost* network_queue,
                                         DataRate simulated_bandwidth,
                                         TimeDelta simulated_rtt) {
  auto a = std::make_shared<LoopbackQuicEndpoint>(
      network_queue, true, simulated_bandwidth, simulated_rtt);
  auto b = std::make_shared<LoopbackQuicEndpoint>(
      network_queue, false, simulated_bandwidth, simulated_rtt);
  a->BindPeer(b);
  b->BindPeer(a);
  return {a, b};
}

}  // namespace rtc
