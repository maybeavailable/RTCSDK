#ifndef SRC_RTC_BASE_JSON_UTILS_H_
#define SRC_RTC_BASE_JSON_UTILS_H_

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>

namespace rtc {

class JsonObject {
 public:
  JsonObject() = default;

  void SetString(std::string_view key, std::string_view value);
  void SetUint32(std::string_view key, uint32_t value);

  std::string GetString(std::string_view key, std::string_view default_value = "") const;
  uint32_t GetUint32(std::string_view key, uint32_t default_value = 0) const;

  std::string Serialize() const;
  static std::optional<JsonObject> Parse(std::string_view json_text);

 private:
  struct FieldValue {
    std::string raw_value;
    bool is_string = true;
  };
  std::map<std::string, FieldValue, std::less<>> fields_;
};

bool ParseUint16(std::string_view text, uint16_t* out_value);
bool ParseUint32(std::string_view text, uint32_t* out_value);
bool IsValidUtf8(std::string_view text);

// Shared zero-exception string/hex/authority utilities used across SDK layers.
std::string_view TrimAscii(std::string_view s);
bool EqualsIgnoreCase(std::string_view a, std::string_view b);
bool StartsWithIgnoreCase(std::string_view s, std::string_view prefix);
std::string FormatHexBytes(const uint8_t* data, size_t len, bool upper = true, char sep = '\0');
std::string NormalizeFingerprintUpper(std::string_view s);
bool ParseAuthorityHostPort(std::string_view authority,
                            uint16_t default_port,
                            std::string* out_host,
                            uint16_t* out_port);

}  // namespace rtc

#endif  // SRC_RTC_BASE_JSON_UTILS_H_
