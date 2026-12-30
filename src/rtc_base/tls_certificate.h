#ifndef SRC_RTC_BASE_TLS_CERTIFICATE_H_
#define SRC_RTC_BASE_TLS_CERTIFICATE_H_

#include <array>
#include <string_view>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>

namespace rtc {

// RFC 9525 第 6 节只允许使用主题备用名称，通配符只能占据完整的最左标签。
inline constexpr unsigned int kTlsHostFlags =
    X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;

inline bool IsCurrentServerCertificate(X509* cert) {
  // OpenSSL 的时间比较返回零表示输入时间无效。
  return cert && X509_cmp_current_time(X509_get0_notBefore(cert)) < 0 &&
         X509_cmp_current_time(X509_get0_notAfter(cert)) > 0 &&
         X509_check_purpose(cert, X509_PURPOSE_SSL_SERVER, 0) == 1;
}

// 兼容连续十六进制和带冒号的 SHA-256 叶证书指纹。
inline bool MatchesCertificatePin(X509* cert, std::string_view pin) {
  std::array<unsigned char, 32> expected{};
  size_t digits = 0;
  for (char c : pin) {
    if (c == ':' || c == ' ' || c == '\t') {
      continue;
    }
    if (digits >= 2 * expected.size()) {
      return false;
    }
    int value = 0;
    if (c >= '0' && c <= '9') {
      value = c - '0';
    } else if (c >= 'a' && c <= 'f') {
      value = c - 'a' + 10;
    } else if (c >= 'A' && c <= 'F') {
      value = c - 'A' + 10;
    } else {
      return false;
    }
    auto& byte = expected[digits / 2];
    byte = static_cast<unsigned char>((byte << 4) | value);
    ++digits;
  }
  unsigned char actual[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  return cert && digits == 2 * expected.size() &&
         X509_digest(cert, EVP_sha256(), actual, &len) == 1 &&
         len == expected.size() &&
         CRYPTO_memcmp(actual, expected.data(), expected.size()) == 0;
}

}

#endif
