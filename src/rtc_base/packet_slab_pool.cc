#include "rtc_base/packet_slab_pool.h"

#include "rtc_base/logging.h"

namespace rtc {

void PacketSlabPool::Deleter::operator()(SlabPacketBuffer* buf) const noexcept {
  if (!buf) return;
  if (!from_arena) {
    delete buf;
  } else if (pool) {
    pool->ReleaseToFreeList(buf);
  }
}

std::shared_ptr<PacketSlabPool> PacketSlabPool::Create(size_t preallocated_slots) {
  return std::shared_ptr<PacketSlabPool>(new PacketSlabPool(preallocated_slots));
}

PacketSlabPool::PacketSlabPool(size_t preallocated_slots)
    : arena_(preallocated_slots), free_count_(preallocated_slots) {
  for (size_t i = 0; i < preallocated_slots; ++i) {
    arena_[i].Reset();
    arena_[i].next_free_idx = (i + 1 < preallocated_slots) ? static_cast<uint32_t>(i + 1) : UINT32_MAX;
  }
  free_head_ = preallocated_slots > 0 ? 0u : UINT32_MAX;
}

PacketSlabPool::PacketPtr PacketSlabPool::Acquire() {
  while (lock_.test_and_set(std::memory_order_acquire)) {
  }
  if (free_head_ != UINT32_MAX) {
    SlabPacketBuffer& slot = arena_[free_head_];
    free_head_ = slot.next_free_idx;
    --free_count_;
    lock_.clear(std::memory_order_release);
    slot.Reset();
    return PacketPtr(&slot, Deleter{shared_from_this(), true});
  }
  const size_t cap = arena_.size();
  lock_.clear(std::memory_order_release);

  RTC_LOG(kWarning) << "PacketSlabPool exhausted (" << cap << " slots), allocating overflow buffer";
  auto* fallback = new SlabPacketBuffer();
  fallback->Reset();
  return PacketPtr(fallback, Deleter{nullptr, false});
}

void PacketSlabPool::ReleaseToFreeList(SlabPacketBuffer* buf) noexcept {
  const uint32_t idx = static_cast<uint32_t>(buf - arena_.data());
  buf->Reset();
  while (lock_.test_and_set(std::memory_order_acquire)) {
  }
  buf->next_free_idx = free_head_;
  free_head_ = idx;
  ++free_count_;
  lock_.clear(std::memory_order_release);
}

size_t PacketSlabPool::FreeSlots() const {
  while (lock_.test_and_set(std::memory_order_acquire)) {
  }
  const size_t c = free_count_;
  lock_.clear(std::memory_order_release);
  return c;
}

}  // namespace rtc
