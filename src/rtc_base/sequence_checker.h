#ifndef SRC_RTC_BASE_SEQUENCE_CHECKER_H_
#define SRC_RTC_BASE_SEQUENCE_CHECKER_H_

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <memory>

#include "rtc_base/logging.h"

namespace rtc {

class TaskQueueBase;

#define RTC_CHECK(cond)                                         \
  do {                                                          \
    if (__builtin_expect(!(cond), 0)) {                         \
      RTC_LOG(kError) << "Fatal check failed: " << #cond;       \
      std::abort();                                             \
    }                                                           \
  } while (0)

#if !defined(NDEBUG) || defined(RTC_DCHECK_IS_ON)
#define RTC_DCHECK(cond) RTC_CHECK(cond)
#else
#define RTC_DCHECK(cond) ((void)sizeof(cond))
#endif

// Lock-free sequence checker using packed pointer/TLS token:
//   0                 -> detached
//   (queue_ptr | 1u)  -> bound to TaskQueueBase*
//   tls_thread_anchor -> bound to OS thread (even address >= 2)
class SequenceChecker {
 public:
  SequenceChecker();
  explicit SequenceChecker(TaskQueueBase* attached_queue);

  SequenceChecker(const SequenceChecker&) = delete;
  SequenceChecker& operator=(const SequenceChecker&) = delete;

  bool IsCurrent() const noexcept;
  void Detach() noexcept;

 private:
  mutable std::atomic<uintptr_t> token_{0};
  mutable std::shared_ptr<const std::atomic<bool>> valid_queue_shutdown_;
};

#if !defined(NDEBUG) || defined(RTC_DCHECK_IS_ON)
#define RTC_DCHECK_RUN_ON(checker_ptr) RTC_CHECK((checker_ptr)->IsCurrent())
#else
#define RTC_DCHECK_RUN_ON(checker_ptr) ((void)(checker_ptr))
#endif

}  // namespace rtc

#endif  // SRC_RTC_BASE_SEQUENCE_CHECKER_H_
