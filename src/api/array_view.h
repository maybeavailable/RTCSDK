#ifndef SRC_API_ARRAY_VIEW_H_
#define SRC_API_ARRAY_VIEW_H_

#include <array>
#include <cstddef>
#include <type_traits>
#include <vector>

namespace rtc {

template <typename T>
class ArrayView {
 public:
  using value_type = T;
  using const_iterator = const T*;

  constexpr ArrayView() noexcept : data_(nullptr), size_(0) {}
  constexpr ArrayView(T* data, size_t size) noexcept
      : data_(size == 0 ? nullptr : data), size_(size) {}

  template <typename U, size_t N,
            std::enable_if_t<std::is_convertible_v<U (*)[], T (*)[]>, int> = 0>
  constexpr ArrayView(U (&arr)[N]) noexcept : data_(arr), size_(N) {}

  template <typename U, size_t N,
            std::enable_if_t<std::is_convertible_v<U*, T*>, int> = 0>
  constexpr ArrayView(std::array<U, N>& arr) noexcept
      : data_(N == 0 ? nullptr : arr.data()), size_(N) {}

  template <typename U, size_t N,
            std::enable_if_t<std::is_convertible_v<const U*, T*>, int> = 0>
  constexpr ArrayView(const std::array<U, N>& arr) noexcept
      : data_(N == 0 ? nullptr : arr.data()), size_(N) {}

  template <typename U, std::enable_if_t<std::is_same_v<const U, T>, int> = 0>
  constexpr ArrayView(const ArrayView<U>& v) noexcept
      : data_(v.data()), size_(v.size()) {}

  template <typename U, typename Alloc,
            std::enable_if_t<std::is_convertible_v<U*, T*>, int> = 0>
  ArrayView(std::vector<U, Alloc>& v) noexcept
      : data_(v.empty() ? nullptr : v.data()), size_(v.size()) {}

  template <typename U, typename Alloc,
            std::enable_if_t<std::is_convertible_v<const U*, T*>, int> = 0>
  ArrayView(const std::vector<U, Alloc>& v) noexcept
      : data_(v.empty() ? nullptr : v.data()), size_(v.size()) {}

  constexpr T* data() const noexcept { return data_; }
  constexpr size_t size() const noexcept { return size_; }
  constexpr bool empty() const noexcept { return size_ == 0; }
  constexpr T& operator[](size_t idx) const noexcept { return data_[idx]; }
  constexpr T* begin() const noexcept { return data_; }
  constexpr T* end() const noexcept { return data_ + size_; }

  constexpr ArrayView<T> subview(size_t offset, size_t count) const noexcept {
    if (offset >= size_) {
      return {};
    }
    const size_t avail = size_ - offset;
    return ArrayView<T>(data_ + offset, count < avail ? count : avail);
  }

  constexpr ArrayView<T> subview(size_t offset) const noexcept {
    return offset >= size_ ? ArrayView<T>()
                           : ArrayView<T>(data_ + offset, size_ - offset);
  }

 private:
  T* data_;
  size_t size_;
};

template <typename T>
constexpr ArrayView<T> MakeArrayView(T* data, size_t size) noexcept {
  return ArrayView<T>(data, size);
}

}  // namespace rtc

#endif  // SRC_API_ARRAY_VIEW_H_
