#include "rtc_base/task_queue.h"

#if defined(__linux__)
#include <pthread.h>
#include <sched.h>
#endif

#include <algorithm>
#include <chrono>
#include <mutex>

#include "rtc_base/logging.h"
#include "rtc_base/pending_task_safety_flag.h"

namespace rtc {

namespace {

thread_local TaskQueueBase* g_current_task_queue = nullptr;

uintptr_t CurrentThreadAnchor() noexcept {
  alignas(8) static thread_local uint64_t tls_anchor = 0;
  return reinterpret_cast<uintptr_t>(&tls_anchor);
}

constexpr uint64_t kRefBatch = 512;
constexpr uint64_t kRefMax = 1024;

struct TlsRefCache {
  struct Slot {
    PendingTaskSafetyFlag* ptr = nullptr;
    uint64_t credits = 0;
  };
  Slot slots[4]{};
  uint32_t hand = 0;
  bool dead = false;
  ~TlsRefCache() {
    dead = true;
    for (auto& s : slots) {
      if (s.ptr != nullptr && s.credits > 0) {
        PendingTaskSafetyFlag::ReleaseBatch(s.ptr, s.credits);
        s = {};
      }
    }
  }
};

thread_local TlsRefCache g_tls_refs;

// Contiguous slab arena + batch-chained Treiber pool for 64B FastTaskNodes.
constexpr size_t kSlabNodes = 512;
constexpr size_t kBatchSize = 1024;
constexpr size_t kTlsMaxNodes = 2048;

struct FastNodeArena {
  std::mutex mu;
  std::vector<std::unique_ptr<FastTaskNode[]>> slabs;
  FastTaskNode* NewSlab() {
    auto slab = std::make_unique<FastTaskNode[]>(kSlabNodes);
    FastTaskNode* base = slab.get();
    for (size_t i = 0; i + 1 < kSlabNodes; ++i) {
      base[i].next = &base[i + 1];
    }
    base[kSlabNodes - 1].next = nullptr;
    std::lock_guard<std::mutex> lk(mu);
    slabs.push_back(std::move(slab));
    return base;
  }
};

FastNodeArena& NodeArena() {
  static FastNodeArena* arena = new FastNodeArena();
  return *arena;
}

std::atomic<FastTaskNode*> g_free_batches{nullptr};

FastTaskNode*& BatchLink(FastTaskNode* head) noexcept {
  return *reinterpret_cast<FastTaskNode**>(head->storage);
}

struct ThreadTaskNodeCache {
  FastTaskNode* head = nullptr;
  size_t count = 0;
  ~ThreadTaskNodeCache() {
    if (head != nullptr) {
      FastTaskNode* old_b = g_free_batches.load(std::memory_order_relaxed);
      do {
        BatchLink(head) = old_b;
      } while (!g_free_batches.compare_exchange_weak(
          old_b, head, std::memory_order_release, std::memory_order_relaxed));
      head = nullptr;
      count = 0;
    }
  }
};

thread_local ThreadTaskNodeCache g_tls_node_cache;

}  // namespace

void PendingTaskSafetyFlag::ReleaseBatch(PendingTaskSafetyFlag* p, uint64_t n) noexcept {
  if (p != nullptr && n > 0 && p->refs_.fetch_sub(n, std::memory_order_acq_rel) == n) {
    delete p;
  }
}

void PendingTaskSafetyFlag::RetainRef(PendingTaskSafetyFlag* p) noexcept {
  if (__builtin_expect(g_tls_refs.dead, 0)) {
    p->refs_.fetch_add(1, std::memory_order_relaxed);
    return;
  }
  for (auto& s : g_tls_refs.slots) {
    if (s.ptr == p) {
      if (__builtin_expect(s.credits > 0, 1)) {
        --s.credits;
      } else {
        p->refs_.fetch_add(kRefBatch, std::memory_order_relaxed);
        s.credits = kRefBatch - 1;
      }
      return;
    }
  }
  auto& v = g_tls_refs.slots[g_tls_refs.hand++ & 3u];
  ReleaseBatch(v.ptr, v.credits);
  p->refs_.fetch_add(kRefBatch, std::memory_order_relaxed);
  v = {p, kRefBatch - 1};
}

void PendingTaskSafetyFlag::ReleaseRef(PendingTaskSafetyFlag* p) noexcept {
  if (__builtin_expect(g_tls_refs.dead, 0)) {
    ReleaseBatch(p, 1);
    return;
  }
  for (auto& s : g_tls_refs.slots) {
    if (s.ptr == p) {
      if (__builtin_expect(++s.credits >= kRefMax, 0)) {
        s.credits -= kRefBatch;
        if (p->refs_.fetch_sub(kRefBatch, std::memory_order_acq_rel) == kRefBatch) {
          s = {};
          delete p;
        }
      }
      return;
    }
  }
  auto& v = g_tls_refs.slots[g_tls_refs.hand++ & 3u];
  ReleaseBatch(v.ptr, v.credits);
  v = {p, 1};
}

FastTaskNode* FastTaskNode::Allocate() noexcept {
  if (__builtin_expect(g_tls_node_cache.head != nullptr, 1)) {
    FastTaskNode* n = g_tls_node_cache.head;
    g_tls_node_cache.head = n->next;
    --g_tls_node_cache.count;
    n->next = nullptr;
    return n;
  }
  FastTaskNode* batch = g_free_batches.load(std::memory_order_acquire);
  while (batch != nullptr && !g_free_batches.compare_exchange_weak(
                                 batch, BatchLink(batch), std::memory_order_acquire,
                                 std::memory_order_relaxed)) {
  }
  if (batch == nullptr) {
    batch = NodeArena().NewSlab();
  }
  size_t n_rest = 0;
  for (FastTaskNode* cur = batch->next; cur != nullptr; cur = cur->next) {
    ++n_rest;
  }
  g_tls_node_cache.head = batch->next;
  g_tls_node_cache.count = n_rest;
  batch->next = nullptr;
  return batch;
}

void FastTaskNode::Free(FastTaskNode* node) noexcept {
  if (node == nullptr) {
    return;
  }
  node->next = g_tls_node_cache.head;
  g_tls_node_cache.head = node;
  if (__builtin_expect(++g_tls_node_cache.count >= kTlsMaxNodes, 0)) {
    FastTaskNode* split = g_tls_node_cache.head;
    for (size_t i = 1; i < kBatchSize && split->next != nullptr; ++i) {
      split = split->next;
    }
    FastTaskNode* keep = split->next;
    split->next = nullptr;
    FastTaskNode* batch_head = g_tls_node_cache.head;
    g_tls_node_cache.head = keep;
    g_tls_node_cache.count -= kBatchSize;
    FastTaskNode* old_b = g_free_batches.load(std::memory_order_relaxed);
    do {
      BatchLink(batch_head) = old_b;
    } while (!g_free_batches.compare_exchange_weak(
        old_b, batch_head, std::memory_order_release, std::memory_order_relaxed));
  }
}

TaskQueueBase* TaskQueueBase::Current() noexcept { return g_current_task_queue; }

TaskQueueBase::CurrentTaskQueueSetter::CurrentTaskQueueSetter(TaskQueueBase* task_queue) noexcept
    : previous_(g_current_task_queue) {
  g_current_task_queue = task_queue;
}

TaskQueueBase::CurrentTaskQueueSetter::~CurrentTaskQueueSetter() {
  g_current_task_queue = previous_;
}

TaskQueueBase::InvokeWaitGuard::InvokeWaitGuard(TaskQueueBase* caller,
                                                const TaskQueueBase* target)
    : caller_(caller) {
  if (caller_ != nullptr && target != nullptr) {
    for (const TaskQueueBase* cur = target; cur != nullptr;
         cur = cur->blocked_on_.load(std::memory_order_acquire)) {
      RTC_DCHECK(cur != caller_);
      if (cur == caller_) {
        break;
      }
    }
    caller_->blocked_on_.store(target, std::memory_order_release);
  }
}

TaskQueueBase::InvokeWaitGuard::~InvokeWaitGuard() {
  if (caller_ != nullptr) {
    caller_->blocked_on_.store(nullptr, std::memory_order_release);
  }
}

SequenceChecker::SequenceChecker() {
  TaskQueueBase* cur_q = TaskQueueBase::Current();
  if (cur_q != nullptr) {
    valid_queue_shutdown_ = cur_q->ShutdownToken();
    token_.store(reinterpret_cast<uintptr_t>(cur_q) | uintptr_t{1}, std::memory_order_relaxed);
  } else {
    token_.store(CurrentThreadAnchor(), std::memory_order_relaxed);
  }
}

SequenceChecker::SequenceChecker(TaskQueueBase* attached_queue) {
  if (attached_queue != nullptr) {
    valid_queue_shutdown_ = attached_queue->ShutdownToken();
    token_.store(reinterpret_cast<uintptr_t>(attached_queue) | uintptr_t{1},
                 std::memory_order_relaxed);
  }
}

bool SequenceChecker::IsCurrent() const noexcept {
  uintptr_t tok = token_.load(std::memory_order_acquire);
  TaskQueueBase* cur_q = TaskQueueBase::Current();
  if (__builtin_expect(tok == 0, 0)) {
    uintptr_t desired = cur_q != nullptr
                            ? (reinterpret_cast<uintptr_t>(cur_q) | uintptr_t{1})
                            : CurrentThreadAnchor();
    if (cur_q != nullptr && !valid_queue_shutdown_) {
      valid_queue_shutdown_ = cur_q->ShutdownToken();
    }
    if (token_.compare_exchange_strong(tok, desired, std::memory_order_acq_rel)) {
      return true;
    }
  }
  if ((tok & uintptr_t{1}) != 0) {
    if ((tok & ~uintptr_t{1}) == reinterpret_cast<uintptr_t>(cur_q)) {
      return true;
    }
    return valid_queue_shutdown_ && valid_queue_shutdown_->load(std::memory_order_acquire);
  }
  return cur_q == nullptr && tok == CurrentThreadAnchor();
}

void SequenceChecker::Detach() noexcept { token_.store(0, std::memory_order_release); }

void TaskQueueBoost::CoreState::DrainTasks() {
  for (;;) {
    FastTaskNode* raw = mpsc_head.exchange(nullptr, std::memory_order_acquire);
    if (raw == nullptr) {
      return;
    }
    FastTaskNode* rev = nullptr;
    while (raw != nullptr) {
      FastTaskNode* nxt = raw->next;
      raw->next = rev;
      rev = raw;
      raw = nxt;
    }
    while (rev != nullptr) {
      FastTaskNode* cur = rev;
      rev = rev->next;
      const bool run = !stopped.load(std::memory_order_acquire);
      cur->dispatch(cur, run);
      FastTaskNode::Free(cur);
    }
  }
}

void TaskQueueBoost::CoreState::RunDrainLoop() {
  for (;;) {
    DrainTasks();
    consumer_active.store(false, std::memory_order_seq_cst);
    if (mpsc_head.load(std::memory_order_acquire) == nullptr ||
        consumer_active.exchange(true, std::memory_order_acq_rel)) {
      return;
    }
  }
}

void TaskQueueBoost::CoreState::ArmTimerOnIoThread() {
  if (stopped.load(std::memory_order_acquire) || delayed_heap.empty()) {
    armed_deadline = std::chrono::steady_clock::time_point::max();
    return;
  }
  const auto next_dl = delayed_heap.top().deadline;
  if (next_dl >= armed_deadline) {
    return;
  }
  armed_deadline = next_dl;
  timer.expires_at(next_dl);
  auto self = shared_from_this();
  timer.async_wait([self](const boost::system::error_code& ec) {
    if (ec || self->stopped.load(std::memory_order_acquire)) {
      return;
    }
    self->armed_deadline = std::chrono::steady_clock::time_point::max();
    const auto now = std::chrono::steady_clock::now();
    while (!self->delayed_heap.empty() && self->delayed_heap.top().deadline <= now) {
      auto t = std::move(self->delayed_heap.top().task);
      self->delayed_heap.pop();
      if (t && !self->stopped.load(std::memory_order_acquire)) {
        t->Run();
      }
    }
    self->ArmTimerOnIoThread();
  });
}

TaskQueueBoost::TaskQueueBoost(std::string queue_name, TaskQueuePriority priority)
    : priority_(priority), state_(std::make_shared<CoreState>(std::move(queue_name))) {
  auto state = state_;
  const TaskQueuePriority prio = priority_;
  thread_ = std::thread([this, state, prio]() {
    {
      std::lock_guard<std::mutex> lk(state->lifecycle_mu);
      state->worker_tid = std::this_thread::get_id();
    }
    {
      CurrentTaskQueueSetter setter(this);
#if defined(__linux__)
      const std::string short_name = state->name.substr(0, 15);
      pthread_setname_np(pthread_self(), short_name.c_str());
      if (prio == TaskQueuePriority::kHigh) {
        struct sched_param param {};
        param.sched_priority = 10;
        pthread_setschedparam(pthread_self(), SCHED_RR, &param);
      }
#endif
      state->io_ctx.run();
      state->DrainTasks();
    }
    std::lock_guard<std::mutex> lk(state->lifecycle_mu);
    state->worker_tid = std::thread::id{};
    state->shutdown_complete.store(true, std::memory_order_release);
    state->checker_shutdown_flag->store(true, std::memory_order_release);
    while (!state->delayed_heap.empty()) {
      state->delayed_heap.pop();
    }
    state->lifecycle_cv.notify_all();
  });
}

TaskQueueBoost::~TaskQueueBoost() { Shutdown(); }

void TaskQueueBoost::EnqueueNode(FastTaskNode* node) {
  FastTaskNode* old_head = state_->mpsc_head.load(std::memory_order_relaxed);
  do {
    node->next = old_head;
  } while (!state_->mpsc_head.compare_exchange_weak(
      old_head, node, std::memory_order_release, std::memory_order_relaxed));
  if (__builtin_expect(old_head == nullptr, 0)) {
    std::atomic_thread_fence(std::memory_order_seq_cst);
    if (!state_->consumer_active.load(std::memory_order_relaxed) &&
        !state_->consumer_active.exchange(true, std::memory_order_acq_rel)) {
      auto state = state_;
      boost::asio::post(state->io_ctx, [state]() { state->RunDrainLoop(); });
    }
  }
}

void TaskQueueBoost::PostTaskImpl(std::unique_ptr<QueuedTask> task) {
  if (!task || state_->stopped.load(std::memory_order_acquire)) {
    return;
  }
  QueuedTask* raw_ptr = task.release();
  FastTaskNode* node = FastTaskNode::Allocate();
  new (node->storage) QueuedTask*(raw_ptr);
  node->dispatch = [](FastTaskNode* n, bool run) {
    QueuedTask* p = *std::launder(reinterpret_cast<QueuedTask**>(n->storage));
    if (run && p != nullptr) {
      p->Run();
    }
    delete p;
  };
  EnqueueNode(node);
}

void TaskQueueBoost::PostDelayedTaskImpl(std::unique_ptr<QueuedTask> task, TimeDelta delay) {
  if (!task) {
    return;
  }
  if (delay <= TimeDelta::Zero()) {
    PostTaskImpl(std::move(task));
    return;
  }
  if (state_->stopped.load(std::memory_order_acquire)) {
    return;
  }
  constexpr int64_t kMaxSafeTimerUs = 365LL * 24 * 3600 * 1'000'000;
  const int64_t safe_us = std::clamp<int64_t>(delay.us(), 1, kMaxSafeTimerUs);
  const auto dl = std::chrono::steady_clock::now() + std::chrono::microseconds(safe_us);
  auto state = state_;
  QueuedTask* raw_ptr = task.release();
  PostTask([state, dl, raw_ptr]() {
    std::unique_ptr<QueuedTask> owned(raw_ptr);
    if (state->stopped.load(std::memory_order_acquire)) {
      return;
    }
    state->delayed_heap.push(DelayedItem{dl, ++state->next_delayed_seq, std::move(owned)});
    state->ArmTimerOnIoThread();
  });
}

void TaskQueueBoost::Shutdown() {
  {
    std::lock_guard<std::mutex> lk(state_->lifecycle_mu);
    if (!state_->stopped.exchange(true, std::memory_order_acq_rel)) {
      boost::system::error_code ec;
      state_->timer.cancel(ec);
      state_->work_guard.reset();
      state_->io_ctx.stop();
    }
  }

  std::lock_guard<std::mutex> join_lk(thread_join_mu_);
  if (thread_.joinable()) {
    if (thread_.get_id() == std::this_thread::get_id()) {
      if (g_current_task_queue == this) {
        g_current_task_queue = nullptr;
      }
      {
        std::lock_guard<std::mutex> lk(state_->lifecycle_mu);
        state_->worker_detached = true;
        state_->checker_shutdown_flag->store(true, std::memory_order_release);
        state_->lifecycle_cv.notify_all();
      }
      state_->DrainTasks();
      thread_.detach();
      return;
    }
    thread_.join();
    state_->DrainTasks();
    std::lock_guard<std::mutex> lk(state_->lifecycle_mu);
    state_->worker_tid = std::thread::id{};
    state_->shutdown_complete.store(true, std::memory_order_release);
    state_->checker_shutdown_flag->store(true, std::memory_order_release);
    state_->lifecycle_cv.notify_all();
  } else {
    std::unique_lock<std::mutex> lk(state_->lifecycle_mu);
    if (state_->worker_tid != std::this_thread::get_id()) {
      state_->lifecycle_cv.wait(lk, [this]() {
        return state_->shutdown_complete.load(std::memory_order_acquire) || state_->worker_detached;
      });
    }
  }
}

void TaskQueueBoost::InvokeImpl(QueuedTask* task) {
  if (task == nullptr) {
    return;
  }
  if (IsCurrent()) {
    task->Run();
    return;
  }
  auto state = state_;
  {
    std::unique_lock<std::mutex> lk(state->lifecycle_mu);
    if (state->worker_tid == std::this_thread::get_id()) {
      task->Run();
      return;
    }
    if (state->stopped.load(std::memory_order_acquire)) {
      state->lifecycle_cv.wait(lk, [&state]() {
        return state->shutdown_complete.load(std::memory_order_acquire) || state->worker_detached;
      });
      lk.unlock();
      std::lock_guard<std::mutex> exec_lk(state->post_shutdown_exec_mu);
      CurrentTaskQueueSetter setter(nullptr);
      task->Run();
      return;
    }
  }

  InvokeWaitGuard wait_guard(Current(), this);
  struct Slot {
    std::mutex mu;
    std::condition_variable cv;
    QueuedTask* task = nullptr;
    bool ran = false;
    bool done = false;
  };
  auto slot = std::make_shared<Slot>();
  slot->task = task;

  FastTaskNode* node = FastTaskNode::Allocate();
  new (node->storage) std::shared_ptr<Slot>(slot);
  node->dispatch = [](FastTaskNode* n, bool run) {
    auto* sp = std::launder(reinterpret_cast<std::shared_ptr<Slot>*>(n->storage));
    if (run && (*sp)->task != nullptr) {
      (*sp)->task->Run();
    }
    {
      std::lock_guard<std::mutex> lk((*sp)->mu);
      (*sp)->ran = run;
      (*sp)->done = true;
    }
    (*sp)->cv.notify_all();
    sp->~shared_ptr();
  };
  EnqueueNode(node);

  bool ran = false;
  {
    std::unique_lock<std::mutex> slk(slot->mu);
    slot->cv.wait(slk, [&slot, &state]() {
      return slot->done || state->shutdown_complete.load(std::memory_order_acquire);
    });
    ran = slot->ran;
    slot->task = nullptr;
  }
  if (!ran) {
    std::lock_guard<std::mutex> exec_lk(state->post_shutdown_exec_mu);
    CurrentTaskQueueSetter setter(nullptr);
    task->Run();
  }
}

SdkTaskQueues::SdkTaskQueues()
    : signaling_queue_(std::make_unique<TaskQueueBoost>("rtc-sig", TaskQueuePriority::kNormal)),
      worker_queue_(std::make_unique<TaskQueueBoost>("rtc-work", TaskQueuePriority::kNormal)),
      pacer_queue_(std::make_unique<TaskQueueBoost>("rtc-pacer", TaskQueuePriority::kHigh)),
      network_queue_(std::make_unique<TaskQueueBoost>("rtc-net", TaskQueuePriority::kHigh)),
      callback_queue_(std::make_unique<TaskQueueBoost>("rtc-cb", TaskQueuePriority::kNormal)) {}

SdkTaskQueues::~SdkTaskQueues() { ShutdownAll(); }

void SdkTaskQueues::ShutdownAll() {
  for (auto* q : {pacer_queue_.get(), worker_queue_.get(), network_queue_.get(),
                  signaling_queue_.get(), callback_queue_.get()}) {
    if (q != nullptr) {
      q->Shutdown();
    }
  }
}

}  // namespace rtc
