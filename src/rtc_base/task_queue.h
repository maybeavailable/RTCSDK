#ifndef SRC_RTC_BASE_TASK_QUEUE_H_
#define SRC_RTC_BASE_TASK_QUEUE_H_

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <queue>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>

#include "api/units.h"
#include "rtc_base/sequence_checker.h"

namespace rtc {

class QueuedTask {
 public:
  virtual ~QueuedTask() = default;
  virtual void Run() = 0;
};

template <typename Closure>
class ClosureTask final : public QueuedTask {
 public:
  explicit ClosureTask(Closure&& closure) : closure_(std::forward<Closure>(closure)) {}
  void Run() override { closure_(); }

 private:
  std::decay_t<Closure> closure_;
};

template <typename Closure>
std::unique_ptr<QueuedTask> ToQueuedTask(Closure&& closure) {
  return std::make_unique<ClosureTask<Closure>>(std::forward<Closure>(closure));
}

enum class TaskQueuePriority { kNormal = 0, kHigh = 1 };

class TaskQueueBase {
 public:
  TaskQueueBase() = default;
  virtual ~TaskQueueBase() = default;
  TaskQueueBase(const TaskQueueBase&) = delete;
  TaskQueueBase& operator=(const TaskQueueBase&) = delete;

  static TaskQueueBase* Current() noexcept;
  bool IsCurrent() const noexcept { return Current() == this; }
  virtual bool IsStopped() const = 0;
  virtual bool IsShutdownComplete() const { return IsStopped(); }
  virtual std::shared_ptr<const std::atomic<bool>> ShutdownToken() const { return nullptr; }
  virtual std::string_view name() const = 0;

  virtual void PostTaskImpl(std::unique_ptr<QueuedTask> task) = 0;
  virtual void PostDelayedTaskImpl(std::unique_ptr<QueuedTask> task, TimeDelta delay) = 0;
  virtual void PostDelayedHighPrecisionTaskImpl(std::unique_ptr<QueuedTask> task,
                                                TimeDelta delay) {
    PostDelayedTaskImpl(std::move(task), delay);
  }
  virtual void InvokeImpl(QueuedTask* task) = 0;

  template <typename Closure>
  void PostTask(Closure&& closure) {
    PostTaskImpl(ToQueuedTask(std::forward<Closure>(closure)));
  }
  template <typename Closure>
  void PostDelayedTask(Closure&& closure, TimeDelta delay) {
    PostDelayedTaskImpl(ToQueuedTask(std::forward<Closure>(closure)), delay);
  }
  template <typename Closure>
  void PostDelayedHighPrecisionTask(Closure&& closure, TimeDelta delay) {
    PostDelayedHighPrecisionTaskImpl(ToQueuedTask(std::forward<Closure>(closure)), delay);
  }

  template <typename Functor>
  auto Invoke(Functor&& fn) -> decltype(fn()) {
    using ReturnT = decltype(fn());
    if (IsCurrent()) {
      return fn();
    }
    if constexpr (std::is_void_v<ReturnT>) {
      ClosureTask<Functor> task(std::forward<Functor>(fn));
      InvokeImpl(&task);
    } else {
      std::optional<ReturnT> ret;
      auto wrapper = [&fn, &ret]() { ret.emplace(std::forward<Functor>(fn)()); };
      ClosureTask<decltype(wrapper)> task(std::move(wrapper));
      InvokeImpl(&task);
      return std::move(*ret);
    }
  }

 protected:
  class InvokeWaitGuard {
   public:
    InvokeWaitGuard(TaskQueueBase* caller, const TaskQueueBase* target);
    ~InvokeWaitGuard();
    InvokeWaitGuard(const InvokeWaitGuard&) = delete;
    InvokeWaitGuard& operator=(const InvokeWaitGuard&) = delete;

   private:
    TaskQueueBase* const caller_;
  };

  class CurrentTaskQueueSetter {
   public:
    explicit CurrentTaskQueueSetter(TaskQueueBase* task_queue) noexcept;
    ~CurrentTaskQueueSetter();
    CurrentTaskQueueSetter(const CurrentTaskQueueSetter&) = delete;
    CurrentTaskQueueSetter& operator=(const CurrentTaskQueueSetter&) = delete;

   private:
    TaskQueueBase* const previous_;
  };

 private:
  std::atomic<const TaskQueueBase*> blocked_on_{nullptr};
};

// 64-byte cache-line inline SBO node for lock-free MPSC batching dispatch.
struct alignas(64) FastTaskNode {
  static constexpr size_t kInlineBytes = 48;
  FastTaskNode* next = nullptr;
  void (*dispatch)(FastTaskNode*, bool run) = nullptr;
  alignas(8) unsigned char storage[kInlineBytes];

  static FastTaskNode* Allocate() noexcept;
  static void Free(FastTaskNode* node) noexcept;
};

class TaskQueueBoost final : public TaskQueueBase {
 public:
  explicit TaskQueueBoost(std::string queue_name,
                          TaskQueuePriority priority = TaskQueuePriority::kNormal);
  ~TaskQueueBoost() override;

  TaskQueueBoost(const TaskQueueBoost&) = delete;
  TaskQueueBoost& operator=(const TaskQueueBoost&) = delete;

  bool IsStopped() const override { return state_->stopped.load(std::memory_order_acquire); }
  bool IsShutdownComplete() const override {
    return state_->shutdown_complete.load(std::memory_order_acquire);
  }
  std::shared_ptr<const std::atomic<bool>> ShutdownToken() const override {
    return state_->checker_shutdown_flag;
  }
  std::string_view name() const override { return state_->name; }

  // Zero-malloc inline SBO fast path for direct TaskQueueBoost::PostTask calls.
  template <typename Closure>
  void PostTask(Closure&& closure) {
    using Decayed = std::decay_t<Closure>;
    if constexpr (sizeof(Decayed) <= FastTaskNode::kInlineBytes &&
                  alignof(Decayed) <= 8 && std::is_nothrow_move_constructible_v<Decayed>) {
      if (state_->stopped.load(std::memory_order_acquire)) {
        return;
      }
      FastTaskNode* node = FastTaskNode::Allocate();
      new (node->storage) Decayed(std::forward<Closure>(closure));
      node->dispatch = [](FastTaskNode* n, bool run) {
        auto* fn = std::launder(reinterpret_cast<Decayed*>(n->storage));
        if (run) {
          (*fn)();
        }
        fn->~Decayed();
      };
      EnqueueNode(node);
    } else {
      PostTaskImpl(ToQueuedTask(std::forward<Closure>(closure)));
    }
  }

  void PostTaskImpl(std::unique_ptr<QueuedTask> task) override;
  void PostDelayedTaskImpl(std::unique_ptr<QueuedTask> task, TimeDelta delay) override;
  void PostDelayedHighPrecisionTaskImpl(std::unique_ptr<QueuedTask> task,
                                        TimeDelta delay) override {
    PostDelayedTaskImpl(std::move(task), delay);
  }
  void InvokeImpl(QueuedTask* task) override;

  void Shutdown();
  boost::asio::io_context& io_context() { return state_->io_ctx; }

 private:
  using WorkGuard = boost::asio::executor_work_guard<boost::asio::io_context::executor_type>;

  struct DelayedItem {
    std::chrono::steady_clock::time_point deadline;
    uint64_t seq = 0;
    mutable std::unique_ptr<QueuedTask> task;
    bool operator>(const DelayedItem& o) const {
      return deadline != o.deadline ? deadline > o.deadline : seq > o.seq;
    }
  };

  struct CoreState : public std::enable_shared_from_this<CoreState> {
    explicit CoreState(std::string queue_name)
        : name(std::move(queue_name)),
          io_ctx(1),
          work_guard(std::make_unique<WorkGuard>(boost::asio::make_work_guard(io_ctx))),
          timer(io_ctx),
          checker_shutdown_flag(std::make_shared<std::atomic<bool>>(false)) {}

    void DrainTasks();
    void RunDrainLoop();
    void ArmTimerOnIoThread();

    const std::string name;
    boost::asio::io_context io_ctx;
    std::unique_ptr<WorkGuard> work_guard;
    boost::asio::steady_timer timer;
    alignas(64) std::atomic<FastTaskNode*> mpsc_head{nullptr};
    alignas(64) std::atomic<bool> consumer_active{false};
    std::atomic<bool> stopped{false};
    std::atomic<bool> shutdown_complete{false};
    std::shared_ptr<std::atomic<bool>> checker_shutdown_flag;

    std::mutex lifecycle_mu;
    std::condition_variable lifecycle_cv;
    std::thread::id worker_tid{};
    bool worker_detached = false;
    std::mutex post_shutdown_exec_mu;

    std::priority_queue<DelayedItem, std::vector<DelayedItem>, std::greater<DelayedItem>>
        delayed_heap;
    uint64_t next_delayed_seq = 0;
    std::chrono::steady_clock::time_point armed_deadline =
        std::chrono::steady_clock::time_point::max();
  };

  void EnqueueNode(FastTaskNode* node);

  const TaskQueuePriority priority_;
  std::shared_ptr<CoreState> state_;
  std::mutex thread_join_mu_;
  std::thread thread_;
};

class SdkTaskQueues {
 public:
  SdkTaskQueues();
  ~SdkTaskQueues();
  SdkTaskQueues(const SdkTaskQueues&) = delete;
  SdkTaskQueues& operator=(const SdkTaskQueues&) = delete;

  void ShutdownAll();
  TaskQueueBoost* signaling() { return signaling_queue_.get(); }
  TaskQueueBoost* worker() { return worker_queue_.get(); }
  TaskQueueBoost* pacer() { return pacer_queue_.get(); }
  TaskQueueBoost* network() { return network_queue_.get(); }
  TaskQueueBoost* callback() { return callback_queue_.get(); }

 private:
  std::unique_ptr<TaskQueueBoost> signaling_queue_;
  std::unique_ptr<TaskQueueBoost> worker_queue_;
  std::unique_ptr<TaskQueueBoost> pacer_queue_;
  std::unique_ptr<TaskQueueBoost> network_queue_;
  std::unique_ptr<TaskQueueBoost> callback_queue_;
};

}  // namespace rtc

#endif  // SRC_RTC_BASE_TASK_QUEUE_H_
