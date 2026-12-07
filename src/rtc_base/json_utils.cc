#include "rtc_base/json_utils.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdio>

namespace rtc {

namespace {

constexpr size_t kMaxJsonInputBytes = 256 * 1024;
constexpr size_t kMaxJsonObjectFields = 256;

template <typename UIntT>
bool ParseUintImpl(std::string_view text, UIntT* out) {
  if (text.empty() || out == nullptr) {
    return false;
  }
  UIntT v = 0;
  const auto r = std::from_chars(text.data(), text.data() + text.size(), v);
  if (r.ec != std::errc{} || r.ptr != text.data() + text.size()) {
    return false;
  }
  *out = v;
  return true;
}

bool ConsumeValidUtf8Char(std::string_view text, size_t* pos) {
  const unsigned char b0 = static_cast<unsigned char>(text[*pos]);
  if (b0 <= 0x7Fu) {
    ++(*pos);
    return true;
  }
  size_t extra = 0;
  uint32_t cp = 0;
  uint32_t min_cp = 0;
  if (b0 >= 0xC2u && b0 <= 0xDFu) {
    extra = 1;
    cp = b0 & 0x1Fu;
    min_cp = 0x80u;
  } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
    extra = 2;
    cp = b0 & 0x0Fu;
    min_cp = 0x800u;
  } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
    extra = 3;
    cp = b0 & 0x07u;
    min_cp = 0x10000u;
  } else {
    return false;
  }
  if (*pos + 1 + extra > text.size()) {
    return false;
  }
  for (size_t k = 1; k <= extra; ++k) {
    const unsigned char c = static_cast<unsigned char>(text[*pos + k]);
    if ((c & 0xC0u) != 0x80u) {
      return false;
    }
    cp = (cp << 6) | (c & 0x3Fu);
  }
  if (cp < min_cp || cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) {
    return false;
  }
  *pos += 1 + extra;
  return true;
}

void AppendEscapedJsonString(std::string_view input, std::string* out) {
  out->push_back('"');
  for (const unsigned char ch : input) {
    switch (ch) {
      case '"': out->append("\\\""); break;
      case '\\': out->append("\\\\"); break;
      case '\b': out->append("\\b"); break;
      case '\f': out->append("\\f"); break;
      case '\n': out->append("\\n"); break;
      case '\r': out->append("\\r"); break;
      case '\t': out->append("\\t"); break;
      default:
        if (ch < 0x20) {
          char hex[8];
          std::snprintf(hex, sizeof(hex), "\\u%04x", static_cast<unsigned>(ch));
          out->append(hex);
        } else {
          out->push_back(static_cast<char>(ch));
        }
        break;
    }
  }
  out->push_back('"');
}

void AppendUtf8Codepoint(uint32_t cp, std::string* out) {
  if (cp <= 0x7Fu) {
    out->push_back(static_cast<char>(cp));
  } else if (cp <= 0x7FFu) {
    out->push_back(static_cast<char>(0xC0u | ((cp >> 6) & 0x1Fu)));
    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  } else if (cp <= 0xFFFFu) {
    out->push_back(static_cast<char>(0xE0u | ((cp >> 12) & 0x0Fu)));
    out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  } else if (cp <= 0x10FFFFu) {
    out->push_back(static_cast<char>(0xF0u | ((cp >> 18) & 0x07u)));
    out->push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
    out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  }
}

void SkipWs(std::string_view text, size_t* pos) {
  while (*pos < text.size() && std::isspace(static_cast<unsigned char>(text[*pos]))) {
    ++(*pos);
  }
}

bool ParseHex4(std::string_view text, size_t pos, uint32_t* out_code) {
  if (pos + 4 > text.size()) {
    return false;
  }
  for (size_t i = 0; i < 4; ++i) {
    if (!std::isxdigit(static_cast<unsigned char>(text[pos + i]))) {
      return false;
    }
  }
  const auto r = std::from_chars(text.data() + pos, text.data() + pos + 4, *out_code, 16);
  return r.ec == std::errc{} && r.ptr == text.data() + pos + 4;
}

bool IsValidJsonPrimitive(std::string_view tok) {
  if (tok == "true" || tok == "false" || tok == "null") {
    return true;
  }
  if (tok.empty()) {
    return false;
  }
  size_t i = (tok[0] == '-') ? 1 : 0;
  if (i >= tok.size()) {
    return false;
  }
  if (tok[i] == '0') {
    ++i;
  } else if (std::isdigit(static_cast<unsigned char>(tok[i]))) {
    while (i < tok.size() && std::isdigit(static_cast<unsigned char>(tok[i]))) ++i;
  } else {
    return false;
  }
  if (i < tok.size() && tok[i] == '.') {
    if (++i >= tok.size() || !std::isdigit(static_cast<unsigned char>(tok[i]))) return false;
    while (i < tok.size() && std::isdigit(static_cast<unsigned char>(tok[i]))) ++i;
  }
  if (i < tok.size() && (tok[i] == 'e' || tok[i] == 'E')) {
    ++i;
    if (i < tok.size() && (tok[i] == '+' || tok[i] == '-')) ++i;
    if (i >= tok.size() || !std::isdigit(static_cast<unsigned char>(tok[i]))) return false;
    while (i < tok.size() && std::isdigit(static_cast<unsigned char>(tok[i]))) ++i;
  }
  return i == tok.size();
}

bool ParseJsonStr(std::string_view text, size_t* pos, std::string* out) {
  if (*pos >= text.size() || text[*pos] != '"') {
    return false;
  }
  ++(*pos);
  out->clear();
  while (*pos < text.size()) {
    const unsigned char uc = static_cast<unsigned char>(text[*pos]);
    if (uc == '"') {
      ++(*pos);
      return true;
    }
    if (uc < 0x20u) {
      return false;
    }
    if (uc == '\\') {
      if (++(*pos) >= text.size()) {
        return false;
      }
      const char esc = text[(*pos)++];
      switch (esc) {
        case '"': case '\\': case '/': out->push_back(esc); break;
        case 'b': out->push_back('\b'); break;
        case 'f': out->push_back('\f'); break;
        case 'n': out->push_back('\n'); break;
        case 'r': out->push_back('\r'); break;
        case 't': out->push_back('\t'); break;
        case 'u': {
          uint32_t code = 0;
          if (!ParseHex4(text, *pos, &code)) return false;
          *pos += 4;
          if (code >= 0xD800u && code <= 0xDBFFu) {
            uint32_t low = 0;
            if (*pos + 6 > text.size() || text[*pos] != '\\' || text[*pos + 1] != 'u' ||
                !ParseHex4(text, *pos + 2, &low) || low < 0xDC00u || low > 0xDFFFu) {
              return false;
            }
            *pos += 6;
            code = 0x10000u + (((code - 0xD800u) << 10) | (low - 0xDC00u));
          } else if (code >= 0xDC00u && code <= 0xDFFFu) {
            return false;
          }
          AppendUtf8Codepoint(code, out);
          break;
        }
        default: return false;
      }
    } else {
      const size_t start = *pos;
      if (!ConsumeValidUtf8Char(text, pos)) {
        return false;
      }
      out->append(text.data() + start, *pos - start);
    }
  }
  return false;
}

}  // namespace

bool IsValidUtf8(std::string_view text) {
  size_t pos = 0;
  while (pos < text.size()) {
    if (!ConsumeValidUtf8Char(text, &pos)) {
      return false;
    }
  }
  return true;
}

void JsonObject::SetString(std::string_view key, std::string_view value) {
  fields_[std::string(key)] = FieldValue{std::string(value), true};
}

void JsonObject::SetUint32(std::string_view key, uint32_t value) {
  fields_[std::string(key)] = FieldValue{std::to_string(value), false};
}

std::string JsonObject::GetString(std::string_view key, std::string_view default_value) const {
  const auto it = fields_.find(key);
  return it == fields_.end() ? std::string(default_value) : it->second.raw_value;
}

uint32_t JsonObject::GetUint32(std::string_view key, uint32_t default_value) const {
  const auto it = fields_.find(key);
  if (it == fields_.end()) {
    return default_value;
  }
  uint32_t v = default_value;
  return ParseUint32(it->second.raw_value, &v) ? v : default_value;
}

std::string JsonObject::Serialize() const {
  std::string out;
  out.reserve(128);
  out.push_back('{');
  bool first = true;
  for (const auto& [key, field] : fields_) {
    if (!first) out.push_back(',');
    first = false;
    AppendEscapedJsonString(key, &out);
    out.push_back(':');
    if (field.is_string) {
      AppendEscapedJsonString(field.raw_value, &out);
    } else {
      out.append(field.raw_value);
    }
  }
  out.push_back('}');
  return out;
}

std::optional<JsonObject> JsonObject::Parse(std::string_view json_text) {
  if (json_text.size() > kMaxJsonInputBytes) return std::nullopt;
  size_t pos = 0;
  SkipWs(json_text, &pos);
  if (pos >= json_text.size() || json_text[pos++] != '{') return std::nullopt;

  JsonObject obj;
  SkipWs(json_text, &pos);
  if (pos < json_text.size() && json_text[pos] == '}') {
    ++pos;
    SkipWs(json_text, &pos);
    return pos == json_text.size() ? std::optional<JsonObject>(std::move(obj)) : std::nullopt;
  }

  while (pos < json_text.size()) {
    if (obj.fields_.size() >= kMaxJsonObjectFields) return std::nullopt;
    SkipWs(json_text, &pos);
    std::string key;
    if (!ParseJsonStr(json_text, &pos, &key)) return std::nullopt;
    SkipWs(json_text, &pos);
    if (pos >= json_text.size() || json_text[pos++] != ':') return std::nullopt;
    SkipWs(json_text, &pos);
    if (pos >= json_text.size()) return std::nullopt;

    if (json_text[pos] == '"') {
      std::string val;
      if (!ParseJsonStr(json_text, &pos, &val)) return std::nullopt;
      obj.SetString(key, val);
    } else {
      const size_t start = pos;
      while (pos < json_text.size() && json_text[pos] != ',' && json_text[pos] != '}' &&
             !std::isspace(static_cast<unsigned char>(json_text[pos]))) {
        ++pos;
      }
      const std::string_view tok = json_text.substr(start, pos - start);
      if (!IsValidJsonPrimitive(tok)) return std::nullopt;
      obj.fields_[key] = FieldValue{std::string(tok), false};
    }

    SkipWs(json_text, &pos);
    if (pos < json_text.size() && json_text[pos] == ',') {
      ++pos;
      continue;
    }
    if (pos < json_text.size() && json_text[pos] == '}') {
      ++pos;
      SkipWs(json_text, &pos);
      return pos == json_text.size() ? std::optional<JsonObject>(std::move(obj)) : std::nullopt;
    }
    return std::nullopt;
  }
  return std::nullopt;
}

bool ParseUint16(std::string_view text, uint16_t* out_value) {
  return ParseUintImpl(text, out_value);
}

bool ParseUint32(std::string_view text, uint32_t* out_value) {
  return ParseUintImpl(text, out_value);
}

std::string_view TrimAscii(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return s;
}

bool EqualsIgnoreCase(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (size_t i = 0; i < a.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(a[i])) !=
        std::tolower(static_cast<unsigned char>(b[i]))) {
      return false;
    }
  }
  return true;
}

bool StartsWithIgnoreCase(std::string_view s, std::string_view prefix) {
  return s.size() >= prefix.size() && EqualsIgnoreCase(s.substr(0, prefix.size()), prefix);
}

std::string FormatHexBytes(const uint8_t* data, size_t len, bool upper, char sep) {
  if (!data || len == 0) return {};
  static constexpr char kUp[] = "0123456789ABCDEF";
  static constexpr char kLo[] = "0123456789abcdef";
  const char* digits = upper ? kUp : kLo;
  std::string out;
  out.reserve(sep ? len * 3 - 1 : len * 2);
  for (size_t i = 0; i < len; ++i) {
    if (i > 0 && sep != '\0') out.push_back(sep);
    out.push_back(digits[data[i] >> 4]);
    out.push_back(digits[data[i] & 0x0Fu]);
  }
  return out;
}

std::string NormalizeFingerprintUpper(std::string_view s) {
  s = TrimAscii(s);
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
  return out;
}

bool ParseAuthorityHostPort(std::string_view authority,
                            uint16_t default_port,
                            std::string* out_host,
                            uint16_t* out_port) {
  authority = TrimAscii(authority);
  if (authority.empty() || !out_host || !out_port) return false;
  *out_port = default_port;
  if (authority.front() == '[') {
    const size_t close = authority.find(']');
    if (close == std::string_view::npos || close <= 1) return false;
    *out_host = std::string(authority.substr(1, close - 1));
    if (close + 1 < authority.size()) {
      if (authority[close + 1] != ':') return false;
      uint16_t p = 0;
      if (!ParseUint16(authority.substr(close + 2), &p) || p == 0) return false;
      *out_port = p;
    }
    return true;
  }
  const size_t colon = authority.rfind(':');
  if (colon != std::string_view::npos && authority.find(':') == colon) {
    *out_host = std::string(authority.substr(0, colon));
    uint16_t p = 0;
    if (out_host->empty() || !ParseUint16(authority.substr(colon + 1), &p) || p == 0) {
      return false;
    }
    *out_port = p;
    return true;
  }
  if (authority.find(':') != std::string_view::npos) return false;
  *out_host = std::string(authority);
  return !out_host->empty();
}

}  // namespace rtc
