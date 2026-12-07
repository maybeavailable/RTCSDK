#ifndef SRC_RTC_BASE_PENDING_TASK_SAFETY_FLAG_H_
#define SRC_RTC_BASE_PENDING_TASK_SAFETY_FLAG_H_

#include <atomic>
#include <cstdint>
#include <utility>

#include "rtc_base/sequence_checker.h"

namespace rtc {

class PendingTaskSafetyFlag final {
 public:
  class Ptr final {
   public:
    constexpr Ptr() noexcept = default;
    constexpr Ptr(std::nullptr_t) noexcept {}  // NOLINT(runtime/explicit)
    explicit Ptr(PendingTaskSafetyFlag* p) noexcept : ptr_(p) {}
    Ptr(const Ptr& o) noexcept : ptr_(o.ptr_) {
      if (ptr_ != nullptr) {
        PendingTaskSafetyFlag::RetainRef(ptr_);
      }
    }
    Ptr(Ptr&& o) noexcept : ptr_(std::exchange(o.ptr_, nullptr)) {}
    ~Ptr() {
      if (ptr_ != nullptr) {
        PendingTaskSafetyFlag::ReleaseRef(ptr_);
      }
    }
    Ptr& operator=(const Ptr& o) noexcept {
      if (this != &o) {
        Ptr tmp(o);
        swap(tmp);
      }
      return *this;
    }
    Ptr& operator=(Ptr&& o) noexcept {
      if (this != &o) {
        Ptr tmp(std::move(o));
        swap(tmp);
      }
      return *this;
    }
    void swap(Ptr& o) noexcept { std::swap(ptr_, o.ptr_); }
    void reset() noexcept { Ptr().swap(*this); }
    PendingTaskSafetyFlag* get() const noexcept { return ptr_; }
    PendingTaskSafetyFlag* operator->() const noexcept { return ptr_; }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }

   private:
    PendingTaskSafetyFlag* ptr_ = nullptr;
  };

  static Ptr Create() { return Ptr(new PendingTaskSafetyFlag(true, false)); }
  static Ptr CreateDetached() { return Ptr(new PendingTaskSafetyFlag(true, true)); }
  static Ptr CreateDetachedInactive() { return Ptr(new PendingTaskSafetyFlag(false, true)); }

  static void RetainRef(PendingTaskSafetyFlag* p) noexcept;
  static void ReleaseRef(PendingTaskSafetyFlag* p) noexcept;
  static void ReleaseBatch(PendingTaskSafetyFlag* p, uint64_t n) noexcept;

  PendingTaskSafetyFlag(const PendingTaskSafetyFlag&) = delete;
  PendingTaskSafetyFlag& operator=(const PendingTaskSafetyFlag&) = delete;

  void SetNotAlive() {
    RTC_DCHECK_RUN_ON(&checker_);
    alive_.store(false, std::memory_order_release);
  }
  void SetAlive() {
    RTC_DCHECK_RUN_ON(&checker_);
    alive_.store(true, std::memory_order_release);
  }
  bool alive() const noexcept { return alive_.load(std::memory_order_acquire); }

 private:
  PendingTaskSafetyFlag(bool alive, bool detached) : alive_(alive) {
    if (detached) {
      checker_.Detach();
    }
  }

  alignas(64) std::atomic<bool> alive_;
  SequenceChecker checker_;
  alignas(64) mutable std::atomic<uint64_t> refs_{1};
};

class ScopedTaskSafety final {
 public:
  ScopedTaskSafety() : flag_(PendingTaskSafetyFlag::Create()) {}
  explicit ScopedTaskSafety(PendingTaskSafetyFlag::Ptr flag) : flag_(std::move(flag)) {}
  ~ScopedTaskSafety() { Reset(PendingTaskSafetyFlag::Ptr()); }

  ScopedTaskSafety(const ScopedTaskSafety&) = delete;
  ScopedTaskSafety& operator=(const ScopedTaskSafety&) = delete;

  PendingTaskSafetyFlag::Ptr flag() const noexcept {
    while (lock_.test_and_set(std::memory_order_acquire)) {
    }
    PendingTaskSafetyFlag::Ptr copy = flag_;
    lock_.clear(std::memory_order_release);
    return copy;
  }

  void Reset(PendingTaskSafetyFlag::Ptr new_flag = PendingTaskSafetyFlag::Create()) {
    PendingTaskSafetyFlag::Ptr old_flag;
    while (lock_.test_and_set(std::memory_order_acquire)) {
    }
    old_flag = std::exchange(flag_, std::move(new_flag));
    lock_.clear(std::memory_order_release);
    if (old_flag && old_flag->alive()) {
      old_flag->SetNotAlive();
    }
  }

 private:
  mutable std::atomic_flag lock_ = ATOMIC_FLAG_INIT;
  PendingTaskSafetyFlag::Ptr flag_;
};

template <typename Closure>
auto SafeTask(PendingTaskSafetyFlag::Ptr flag, Closure&& closure) {
  return [flag = std::move(flag),
          task = std::forward<Closure>(closure)](auto&&... args) mutable {
    if (flag && flag->alive()) {
      task(std::forward<decltype(args)>(args)...);
    }
  };
}

}  // namespace rtc

#endif  // SRC_RTC_BASE_PENDING_TASK_SAFETY_FLAG_H_
