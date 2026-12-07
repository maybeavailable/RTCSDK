#ifndef SRC_RTC_BASE_LOGGING_H_
#define SRC_RTC_BASE_LOGGING_H_

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <ostream>
#include <sstream>
#include <string_view>

#include "rtc_video_engine.hpp"

namespace rtc {

constexpr std::string_view StripDirectoryPath(std::string_view full_path) {
  const size_t slash = full_path.find_last_of("/\\");
  return slash == std::string_view::npos ? full_path : full_path.substr(slash + 1);
}

class LogMessage {
 public:
  LogMessage(std::string_view file, int line, LoggingSeverity severity);
  ~LogMessage();

  LogMessage(const LogMessage&) = delete;
  LogMessage& operator=(const LogMessage&) = delete;

  std::ostream& stream() { return stream_; }

  static bool IsEnabled(LoggingSeverity severity) noexcept {
    return static_cast<int>(severity) >= min_severity_.load(std::memory_order_relaxed);
  }

  static void SetMinLogSeverity(LoggingSeverity severity) noexcept;
  static LoggingSeverity GetMinLogSeverity() noexcept;
  static void SetLogToStderr(bool enable) noexcept;
  static bool GetLogToStderr() noexcept;
  static void AddLogSink(LogSink* sink, LoggingSeverity min_severity = LoggingSeverity::kInfo);
  static void RemoveLogSink(LogSink* sink);

 private:
  static void RecomputeEffectiveMinSeverityLocked();
  static std::atomic<int> min_severity_;
  static std::atomic<bool> log_to_stderr_;

  const std::string_view file_name_;
  const int line_;
  const LoggingSeverity severity_;
  const int64_t timestamp_us_;
  std::ostringstream stream_;
};

class LogMessageVoidify {
 public:
  constexpr LogMessageVoidify() = default;
  void operator&(std::ostream&) const noexcept {}
};

#define RTC_LOG_IS_ON(sev) (::rtc::LogMessage::IsEnabled(::rtc::LoggingSeverity::sev))

#define RTC_LOG(sev)                                                    \
  __builtin_expect(!RTC_LOG_IS_ON(sev), 1)                              \
      ? static_cast<void>(0)                                            \
      : ::rtc::LogMessageVoidify() &                                    \
            ::rtc::LogMessage(::rtc::StripDirectoryPath(__FILE__),      \
                              __LINE__, ::rtc::LoggingSeverity::sev)    \
                .stream()

#define RTC_LOG_F(sev) RTC_LOG(sev) << __func__ << ": "

#ifndef NDEBUG
#define RTC_DLOG(sev) RTC_LOG(sev)
#else
#define RTC_DLOG(sev) true ? static_cast<void>(0) : ::rtc::LogMessageVoidify() & std::cerr
#endif

}  // namespace rtc

#endif  // SRC_RTC_BASE_LOGGING_H_
