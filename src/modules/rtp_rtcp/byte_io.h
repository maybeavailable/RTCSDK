#ifndef SRC_MODULES_RTP_RTCP_BYTE_IO_H_
#define SRC_MODULES_RTP_RTCP_BYTE_IO_H_

#include <cstdint>

namespace rtc {
constexpr uint16_t ReadBigEndian16(const uint8_t* d) {
  return static_cast<uint16_t>((static_cast<uint16_t>(d[0]) << 8) | d[1]);
}
constexpr uint32_t ReadBigEndian24(const uint8_t* d) {
  return (static_cast<uint32_t>(d[0]) << 16) | (static_cast<uint32_t>(d[1]) << 8) | d[2];
}
constexpr uint32_t ReadBigEndian32(const uint8_t* d) {
  return (static_cast<uint32_t>(ReadBigEndian16(d)) << 16) | ReadBigEndian16(d + 2);
}
constexpr uint64_t ReadBigEndian64(const uint8_t* d) {
  return (static_cast<uint64_t>(ReadBigEndian32(d)) << 32) | ReadBigEndian32(d + 4);
}
constexpr int16_t ReadBigEndianSigned16(const uint8_t* d) {
  return static_cast<int16_t>(ReadBigEndian16(d));
}
inline void WriteBigEndian16(uint8_t* d, uint16_t v) {
  d[0] = static_cast<uint8_t>(v >> 8);
  d[1] = static_cast<uint8_t>(v & 0xFF);
}
inline void WriteBigEndian24(uint8_t* d, uint32_t v) {
  d[0] = static_cast<uint8_t>((v >> 16) & 0xFF);
  WriteBigEndian16(d + 1, static_cast<uint16_t>(v & 0xFFFFu));
}
inline void WriteBigEndian32(uint8_t* d, uint32_t v) {
  WriteBigEndian16(d, static_cast<uint16_t>(v >> 16));
  WriteBigEndian16(d + 2, static_cast<uint16_t>(v & 0xFFFFu));
}
inline void WriteBigEndian64(uint8_t* d, uint64_t v) {
  WriteBigEndian32(d, static_cast<uint32_t>(v >> 32));
  WriteBigEndian32(d + 4, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
}
}  // namespace rtc

#endif  // SRC_MODULES_RTP_RTCP_BYTE_IO_H_
