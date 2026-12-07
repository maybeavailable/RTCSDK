#include "rtc_base/logging.h"

#if defined(__linux__)
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <ctime>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "rtc_base/task_queue.h"

namespace rtc {

namespace {

struct RegisteredSink {
  RegisteredSink(LogSink* s, LoggingSeverity sev)
      : sink(s), min_severity(static_cast<int>(sev)) {}
  LogSink* const sink;
  std::atomic<int> min_severity;
  std::atomic<bool> active{true};
  std::mutex inflight_mu;
  std::condition_variable inflight_cv;
  uint32_t inflight_count = 0;
};

struct GlobalLogRegistry {
  std::mutex mutex;
  LoggingSeverity configured_min_severity = LoggingSeverity::kInfo;
  std::vector<std::shared_ptr<RegisteredSink>> sinks;
  std::atomic<bool> has_sinks{false};
};

thread_local bool g_in_log_sink_dispatch = false;
thread_local RegisteredSink* g_current_dispatch_sink = nullptr;
std::atomic<int> g_stderr_min_severity{static_cast<int>(LoggingSeverity::kInfo)};

GlobalLogRegistry& GetLogRegistry() {
  static GlobalLogRegistry* reg = new GlobalLogRegistry();
  return *reg;
}

const char* SeverityName(LoggingSeverity sev) {
  static constexpr const char* kNames[] = {"VERBOSE", "INFO", "WARNING", "ERROR", "NONE"};
  const int idx = std::clamp(static_cast<int>(sev), 0, 4);
  return kNames[idx];
}

std::string_view CurrentContextTag(char tid_buf[24]) {
  if (const TaskQueueBase* tq = TaskQueueBase::Current(); tq && !tq->name().empty()) {
    return tq->name();
  }
#if defined(__linux__)
  static thread_local long cached_tid = syscall(SYS_gettid);
  const int n = std::snprintf(tid_buf, 24, "tid:%ld", cached_tid);
  return std::string_view(tid_buf, n > 0 ? static_cast<size_t>(n) : 0);
#else
  (void)tid_buf;
  return "ext-thread";
#endif
}

void FormatWallClockCached(char out[96]) {
  const auto now_us = std::chrono::duration_cast<std::chrono::microseconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();
  const std::time_t sec = static_cast<std::time_t>(now_us / 1'000'000);
  const int ms = static_cast<int>((now_us % 1'000'000) / 1000);
  static thread_local std::time_t cached_sec = -1;
  static thread_local char cached_prefix[80] = {};
  if (sec != cached_sec) {
    struct tm tm_buf {};
    localtime_r(&sec, &tm_buf);
    std::snprintf(cached_prefix, sizeof(cached_prefix), "%04d-%02d-%02d %02d:%02d:%02d",
                  tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
                  tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec);
    cached_sec = sec;
  }
  std::snprintf(out, 96, "%s.%03d", cached_prefix, ms);
}

}  // namespace

LogSink::~LogSink() { LogMessage::RemoveLogSink(this); }

RingBufferLogSink::RingBufferLogSink(size_t capacity)
    : capacity_(std::max<size_t>(capacity, 16)) {}

RingBufferLogSink::~RingBufferLogSink() { LogMessage::RemoveLogSink(this); }

void RingBufferLogSink::OnLogMessage(const LogEntryView&, std::string_view formatted_line) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (lines_.size() >= capacity_) {
    lines_.pop_front();
  }
  lines_.emplace_back(formatted_line);
}

std::vector<std::string> RingBufferLogSink::Snapshot() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return std::vector<std::string>(lines_.begin(), lines_.end());
}

void RingBufferLogSink::Clear() {
  std::lock_guard<std::mutex> lock(mutex_);
  lines_.clear();
}

size_t RingBufferLogSink::Size() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return lines_.size();
}

std::atomic<int> LogMessage::min_severity_{static_cast<int>(LoggingSeverity::kInfo)};
std::atomic<bool> LogMessage::log_to_stderr_{true};

LogMessage::LogMessage(std::string_view file, int line, LoggingSeverity severity)
    : file_name_(file),
      line_(line),
      severity_(severity),
      timestamp_us_(std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now().time_since_epoch())
                        .count()) {}

LogMessage::~LogMessage() {
  const std::string payload = stream_.str();
  char tid_buf[24];
  const std::string_view queue_tag = CurrentContextTag(tid_buf);
  char wall_buf[96];
  FormatWallClockCached(wall_buf);

  std::string formatted;
  formatted.reserve(64 + file_name_.size() + payload.size());
  char hdr[256];
  const int hdr_n = std::snprintf(
      hdr, sizeof(hdr), "[%s] [%s] [%.*s] [%.*s:%d] ", wall_buf, SeverityName(severity_),
      static_cast<int>(queue_tag.size()), queue_tag.data(),
      static_cast<int>(file_name_.size()), file_name_.data(), line_);
  if (hdr_n > 0) {
    formatted.append(hdr, static_cast<size_t>(std::min<int>(hdr_n, sizeof(hdr) - 1)));
  }
  formatted.append(payload);

  if (log_to_stderr_.load(std::memory_order_relaxed) &&
      static_cast<int>(severity_) >= g_stderr_min_severity.load(std::memory_order_relaxed)) {
    std::fprintf(stderr, "%s\n", formatted.c_str());
  }

  GlobalLogRegistry& reg = GetLogRegistry();
  if (g_in_log_sink_dispatch || !reg.has_sinks.load(std::memory_order_acquire)) {
    return;
  }

  std::vector<std::shared_ptr<RegisteredSink>> snapshot;
  {
    std::lock_guard<std::mutex> lock(reg.mutex);
    snapshot = reg.sinks;
  }

  LogEntryView view{severity_, timestamp_us_, queue_tag, file_name_, line_, payload};
  struct Guard {
    Guard() { g_in_log_sink_dispatch = true; }
    ~Guard() {
      g_in_log_sink_dispatch = false;
      g_current_dispatch_sink = nullptr;
    }
  } reentrancy_guard;

  for (const auto& item : snapshot) {
    if (!item || !item->sink || !item->active.load(std::memory_order_acquire) ||
        static_cast<int>(severity_) < item->min_severity.load(std::memory_order_relaxed)) {
      continue;
    }
    {
      std::lock_guard<std::mutex> lk(item->inflight_mu);
      if (!item->active.load(std::memory_order_relaxed)) {
        continue;
      }
      ++item->inflight_count;
    }
    g_current_dispatch_sink = item.get();
    item->sink->OnLogMessage(view, formatted);
    g_current_dispatch_sink = nullptr;
    {
      std::lock_guard<std::mutex> lk(item->inflight_mu);
      if (--item->inflight_count == 0) {
        item->inflight_cv.notify_all();
      }
    }
  }
}

void LogMessage::RecomputeEffectiveMinSeverityLocked() {
  GlobalLogRegistry& reg = GetLogRegistry();
  int effective = static_cast<int>(reg.configured_min_severity);
  for (const auto& item : reg.sinks) {
    if (item) {
      effective = std::min(effective, item->min_severity.load(std::memory_order_relaxed));
    }
  }
  reg.has_sinks.store(!reg.sinks.empty(), std::memory_order_release);
  min_severity_.store(effective, std::memory_order_relaxed);
}

void LogMessage::SetMinLogSeverity(LoggingSeverity severity) noexcept {
  GlobalLogRegistry& reg = GetLogRegistry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  reg.configured_min_severity = severity;
  g_stderr_min_severity.store(static_cast<int>(severity), std::memory_order_relaxed);
  RecomputeEffectiveMinSeverityLocked();
}

LoggingSeverity LogMessage::GetMinLogSeverity() noexcept {
  return static_cast<LoggingSeverity>(min_severity_.load(std::memory_order_relaxed));
}

void LogMessage::SetLogToStderr(bool enable) noexcept {
  log_to_stderr_.store(enable, std::memory_order_relaxed);
}

bool LogMessage::GetLogToStderr() noexcept {
  return log_to_stderr_.load(std::memory_order_relaxed);
}

void LogMessage::AddLogSink(LogSink* sink, LoggingSeverity min_severity) {
  if (!sink) {
    return;
  }
  GlobalLogRegistry& reg = GetLogRegistry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  for (auto& item : reg.sinks) {
    if (item && item->sink == sink) {
      item->min_severity.store(static_cast<int>(min_severity), std::memory_order_relaxed);
      RecomputeEffectiveMinSeverityLocked();
      return;
    }
  }
  reg.sinks.push_back(std::make_shared<RegisteredSink>(sink, min_severity));
  RecomputeEffectiveMinSeverityLocked();
}

void LogMessage::RemoveLogSink(LogSink* sink) {
  if (!sink) {
    return;
  }
  std::shared_ptr<RegisteredSink> removed;
  {
    GlobalLogRegistry& reg = GetLogRegistry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    for (auto it = reg.sinks.begin(); it != reg.sinks.end(); ++it) {
      if (*it && (*it)->sink == sink) {
        removed = *it;
        removed->active.store(false, std::memory_order_release);
        reg.sinks.erase(it);
        break;
      }
    }
    RecomputeEffectiveMinSeverityLocked();
  }
  if (removed && g_current_dispatch_sink != removed.get()) {
    std::unique_lock<std::mutex> lk(removed->inflight_mu);
    removed->inflight_cv.wait(lk, [&]() { return removed->inflight_count == 0; });
  }
}

}  // namespace rtc
