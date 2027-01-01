/* Apache Arrow 27.0.0 MemoryPool backed by Parru L4-OS quota-bounded 128B-aligned arenas.
 * Zero jemalloc/mimalloc/posix_memalign; fail-closed quota enforcement via parru_l4_arena_*.
 */
#include "arrow/memory_pool.h"
#include "arrow/status.h"

#include <atomic>
#include <cstdint>
#include <string>

#include <parru_l4.h>

namespace arrow {
namespace parru {

namespace {
constexpr uint64_t kDefaultArenaQuotaBytes = 512ULL * 1024ULL * 1024ULL;
alignas(128) uint8_t kZeroSizeArea[128] = {0};
}  // namespace

class ParruL4MemoryPool final : public MemoryPool {
 public:
  explicit ParruL4MemoryPool(uint64_t quota_bytes = kDefaultArenaQuotaBytes)
      : arena_(parru_l4_arena_create(quota_bytes)) {}

  ~ParruL4MemoryPool() override {
    if (arena_ != nullptr) {
      parru_l4_arena_destroy(arena_);
      arena_ = nullptr;
    }
  }

  using MemoryPool::Allocate;
  using MemoryPool::Free;
  using MemoryPool::Reallocate;

  Status Allocate(int64_t size, int64_t alignment, uint8_t** out) override {
    if (size < 0) {
      return Status::Invalid("negative malloc size");
    }
    if (size == 0) {
      *out = kZeroSizeArea;
      return Status::OK();
    }
    if (arena_ == nullptr) {
      return Status::OutOfMemory("Parru L4 arena not initialized");
    }
    const size_t align = alignment > 0 ? static_cast<size_t>(alignment) : 128U;
    void* ptr = parru_l4_arena_alloc_aligned(arena_, static_cast<size_t>(size), align);
    if (ptr == nullptr) {
      return Status::OutOfMemory("Parru L4 arena quota exceeded for ", size, " bytes");
    }
    *out = static_cast<uint8_t*>(ptr);
    total_bytes_allocated_.fetch_add(size, std::memory_order_relaxed);
    num_allocations_.fetch_add(1, std::memory_order_relaxed);
    return Status::OK();
  }

  Status Reallocate(int64_t old_size, int64_t new_size, int64_t alignment,
                    uint8_t** ptr) override {
    if (old_size < 0 || new_size < 0) {
      return Status::Invalid("negative realloc size");
    }
    if (new_size == 0) {
      if (old_size > 0 && *ptr != kZeroSizeArea) {
        Free(*ptr, old_size, alignment);
      }
      *ptr = kZeroSizeArea;
      return Status::OK();
    }
    if (arena_ == nullptr) {
      return Status::OutOfMemory("Parru L4 arena not initialized");
    }
    void* cur = (old_size == 0 || *ptr == kZeroSizeArea) ? nullptr : *ptr;
    const size_t align = alignment > 0 ? static_cast<size_t>(alignment) : 128U;
    void* next = parru_l4_arena_realloc_aligned(
        arena_, cur, static_cast<size_t>(old_size), static_cast<size_t>(new_size), align);
    if (next == nullptr) {
      return Status::OutOfMemory("Parru L4 arena quota exceeded reallocating ", new_size,
                                 " bytes");
    }
    *ptr = static_cast<uint8_t*>(next);
    if (new_size > old_size) {
      total_bytes_allocated_.fetch_add(new_size - old_size, std::memory_order_relaxed);
    }
    num_allocations_.fetch_add(1, std::memory_order_relaxed);
    return Status::OK();
  }

  void Free(uint8_t* buffer, int64_t size, int64_t alignment) override {
    (void)alignment;
    if (buffer == nullptr || buffer == kZeroSizeArea || size <= 0 || arena_ == nullptr) {
      return;
    }
    parru_l4_arena_free(arena_, buffer, static_cast<size_t>(size));
  }

  int64_t bytes_allocated() const override {
    return arena_ ? static_cast<int64_t>(parru_l4_arena_bytes_allocated(arena_)) : 0;
  }

  int64_t max_memory() const override {
    return arena_ ? static_cast<int64_t>(parru_l4_arena_peak_bytes(arena_)) : 0;
  }

  int64_t total_bytes_allocated() const override {
    return total_bytes_allocated_.load(std::memory_order_relaxed);
  }

  int64_t num_allocations() const override {
    return num_allocations_.load(std::memory_order_relaxed);
  }

  std::string backend_name() const override { return "parru_l4"; }

 private:
  ParruL4Arena* arena_;
  std::atomic<int64_t> total_bytes_allocated_{0};
  std::atomic<int64_t> num_allocations_{0};
};

MemoryPool* parru_l4_memory_pool() {
  static ParruL4MemoryPool pool;
  return &pool;
}

}  // namespace parru
}  // namespace arrow
