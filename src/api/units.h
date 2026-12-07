#ifndef SRC_API_UNITS_H_
#define SRC_API_UNITS_H_

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <type_traits>

namespace rtc {

namespace units_detail {

constexpr int64_t kPlusInf = std::numeric_limits<int64_t>::max();
constexpr int64_t kMinusInf = std::numeric_limits<int64_t>::min();
constexpr int64_t kMaxFinite = kPlusInf - 1;
constexpr int64_t kMinFinite = kMinusInf + 1;

constexpr int64_t SatAddSigned(int64_t a, int64_t b) {
  if (a == kPlusInf || b == kPlusInf) {
    return (a == kMinusInf || b == kMinusInf) ? 0 : kPlusInf;
  }
  if (a == kMinusInf || b == kMinusInf) {
    return kMinusInf;
  }
  int64_t res = 0;
  if (__builtin_add_overflow(a, b, &res) || res >= kPlusInf || res <= kMinusInf) {
    return b > 0 ? kPlusInf : kMinusInf;
  }
  return res;
}

constexpr int64_t SatSubSigned(int64_t a, int64_t b) {
  if (b == kPlusInf) {
    return a == kPlusInf ? 0 : kMinusInf;
  }
  if (b == kMinusInf) {
    return a == kMinusInf ? 0 : kPlusInf;
  }
  return SatAddSigned(a, -b);
}

constexpr int64_t SatMulSigned(int64_t a, int64_t b) {
  if (a == 0 || b == 0) {
    return 0;
  }
  if (a == kPlusInf || a == kMinusInf || b == kPlusInf || b == kMinusInf) {
    return ((a < 0) != (b < 0)) ? kMinusInf : kPlusInf;
  }
  int64_t res = 0;
  if (__builtin_mul_overflow(a, b, &res) || res >= kPlusInf || res <= kMinusInf) {
    return ((a < 0) != (b < 0)) ? kMinusInf : kPlusInf;
  }
  return res;
}

inline int64_t RoundClampDouble(double v, int64_t min_val = kMinFinite) {
  if (std::isnan(v)) {
    return 0;
  }
  constexpr double kMaxD = 9.223372036854774e18;
  if (v >= kMaxD) {
    return kPlusInf;
  }
  if (v <= -kMaxD) {
    return min_val >= 0 ? min_val : kMinusInf;
  }
  const int64_t r = static_cast<int64_t>(std::llround(v));
  return r < min_val ? min_val : (r >= kPlusInf ? kMaxFinite : (r <= kMinusInf ? kMinFinite : r));
}

template <typename Derived>
struct ComparableUnit {
  constexpr bool operator==(Derived o) const { return raw() == o.raw(); }
  constexpr bool operator!=(Derived o) const { return raw() != o.raw(); }
  constexpr bool operator<(Derived o) const { return raw() < o.raw(); }
  constexpr bool operator<=(Derived o) const { return raw() <= o.raw(); }
  constexpr bool operator>(Derived o) const { return raw() > o.raw(); }
  constexpr bool operator>=(Derived o) const { return raw() >= o.raw(); }

 private:
  constexpr int64_t raw() const { return static_cast<const Derived*>(this)->raw_val_; }
};

}  // namespace units_detail

class TimeDelta : public units_detail::ComparableUnit<TimeDelta> {
 public:
  constexpr TimeDelta() : raw_val_(0) {}
  static constexpr TimeDelta Zero() { return TimeDelta(0); }
  static constexpr TimeDelta PlusInfinity() { return TimeDelta(units_detail::kPlusInf); }
  static constexpr TimeDelta MinusInfinity() { return TimeDelta(units_detail::kMinusInf); }
  static constexpr TimeDelta Micros(int64_t us) { return TimeDelta(us); }
  static constexpr TimeDelta Millis(int64_t ms) {
    return TimeDelta(units_detail::SatMulSigned(ms, 1000));
  }
  static constexpr TimeDelta Seconds(int64_t s) {
    return TimeDelta(units_detail::SatMulSigned(s, 1'000'000));
  }

  constexpr int64_t us() const { return raw_val_; }
  constexpr int64_t ms() const { return raw_val_ / 1000; }
  constexpr double seconds_double() const { return static_cast<double>(raw_val_) * 1e-6; }
  constexpr double ms_double() const { return static_cast<double>(raw_val_) * 1e-3; }

  constexpr bool IsZero() const { return raw_val_ == 0; }
  constexpr bool IsFinite() const {
    return raw_val_ != units_detail::kPlusInf && raw_val_ != units_detail::kMinusInf;
  }
  constexpr bool IsInfinite() const { return !IsFinite(); }
  constexpr bool IsPlusInfinity() const { return raw_val_ == units_detail::kPlusInf; }

  constexpr TimeDelta operator+(TimeDelta o) const {
    return TimeDelta(units_detail::SatAddSigned(raw_val_, o.raw_val_));
  }
  constexpr TimeDelta operator-(TimeDelta o) const {
    return TimeDelta(units_detail::SatSubSigned(raw_val_, o.raw_val_));
  }
  constexpr TimeDelta operator-() const {
    if (raw_val_ == units_detail::kMinusInf) {
      return PlusInfinity();
    }
    if (raw_val_ == units_detail::kPlusInf) {
      return MinusInfinity();
    }
    return TimeDelta(-raw_val_);
  }
  constexpr TimeDelta& operator+=(TimeDelta o) {
    raw_val_ = units_detail::SatAddSigned(raw_val_, o.raw_val_);
    return *this;
  }
  constexpr TimeDelta& operator-=(TimeDelta o) {
    raw_val_ = units_detail::SatSubSigned(raw_val_, o.raw_val_);
    return *this;
  }

  template <typename T, std::enable_if_t<std::is_integral_v<T>, int> = 0>
  constexpr TimeDelta operator*(T s) const {
    return TimeDelta(units_detail::SatMulSigned(raw_val_, static_cast<int64_t>(s)));
  }
  template <typename T, std::enable_if_t<std::is_floating_point_v<T>, int> = 0>
  TimeDelta operator*(T s) const {
    if (IsInfinite()) {
      return s == T{0} ? Zero() : (((raw_val_ < 0) != (s < T{0})) ? MinusInfinity() : PlusInfinity());
    }
    return TimeDelta(units_detail::RoundClampDouble(static_cast<double>(raw_val_) * static_cast<double>(s)));
  }
  template <typename T, std::enable_if_t<std::is_integral_v<T>, int> = 0>
  constexpr TimeDelta operator/(T scalar) const {
    const int64_t s = static_cast<int64_t>(scalar);
    if (s == 0) {
      return raw_val_ < 0 ? MinusInfinity() : PlusInfinity();
    }
    if (IsInfinite()) {
      return ((raw_val_ < 0) != (s < 0)) ? MinusInfinity() : PlusInfinity();
    }
    return TimeDelta(raw_val_ / s);
  }

 private:
  friend struct units_detail::ComparableUnit<TimeDelta>;
  explicit constexpr TimeDelta(int64_t us) : raw_val_(us) {}
  int64_t raw_val_;
};

class Timestamp : public units_detail::ComparableUnit<Timestamp> {
 public:
  constexpr Timestamp() : raw_val_(units_detail::kMinusInf) {}
  static constexpr Timestamp Zero() { return Timestamp(0); }
  static constexpr Timestamp MinusInfinity() { return Timestamp(units_detail::kMinusInf); }
  static constexpr Timestamp PlusInfinity() { return Timestamp(units_detail::kPlusInf); }
  static constexpr Timestamp Micros(int64_t us) { return Timestamp(us); }
  static constexpr Timestamp Millis(int64_t ms) {
    return Timestamp(units_detail::SatMulSigned(ms, 1000));
  }
  static constexpr Timestamp Seconds(int64_t s) {
    return Timestamp(units_detail::SatMulSigned(s, 1'000'000));
  }

  constexpr bool IsFinite() const {
    return raw_val_ != units_detail::kMinusInf && raw_val_ != units_detail::kPlusInf;
  }
  constexpr bool IsInfinite() const { return !IsFinite(); }
  constexpr bool IsMinusInfinity() const { return raw_val_ == units_detail::kMinusInf; }
  constexpr bool IsPlusInfinity() const { return raw_val_ == units_detail::kPlusInf; }
  constexpr int64_t us() const { return raw_val_; }
  constexpr int64_t ms() const { return raw_val_ / 1000; }

  constexpr Timestamp operator+(TimeDelta d) const {
    return Timestamp(units_detail::SatAddSigned(raw_val_, d.us()));
  }
  constexpr Timestamp operator-(TimeDelta d) const {
    return Timestamp(units_detail::SatSubSigned(raw_val_, d.us()));
  }
  constexpr TimeDelta operator-(Timestamp o) const {
    return TimeDelta::Micros(units_detail::SatSubSigned(raw_val_, o.raw_val_));
  }
  constexpr Timestamp& operator+=(TimeDelta d) {
    raw_val_ = units_detail::SatAddSigned(raw_val_, d.us());
    return *this;
  }

 private:
  friend struct units_detail::ComparableUnit<Timestamp>;
  explicit constexpr Timestamp(int64_t us) : raw_val_(us) {}
  int64_t raw_val_;
};

class DataSize : public units_detail::ComparableUnit<DataSize> {
 public:
  constexpr DataSize() : raw_val_(0) {}
  static constexpr DataSize Zero() { return DataSize(0); }
  static constexpr DataSize Infinity() { return DataSize(units_detail::kPlusInf); }
  static constexpr DataSize Bytes(int64_t b) { return DataSize(b < 0 ? 0 : b); }

  constexpr int64_t bytes() const { return raw_val_; }
  constexpr int64_t bits() const { return units_detail::SatMulSigned(raw_val_, 8); }
  constexpr bool IsZero() const { return raw_val_ == 0; }
  constexpr bool IsFinite() const { return raw_val_ >= 0 && raw_val_ != units_detail::kPlusInf; }

  constexpr DataSize operator+(DataSize o) const {
    return DataSize(units_detail::SatAddSigned(raw_val_, o.raw_val_));
  }
  constexpr DataSize operator-(DataSize o) const {
    return DataSize(std::max<int64_t>(0, units_detail::SatSubSigned(raw_val_, o.raw_val_)));
  }
  constexpr DataSize& operator+=(DataSize o) {
    raw_val_ = units_detail::SatAddSigned(raw_val_, o.raw_val_);
    return *this;
  }
  constexpr DataSize& operator-=(DataSize o) {
    raw_val_ = std::max<int64_t>(0, units_detail::SatSubSigned(raw_val_, o.raw_val_));
    return *this;
  }

 private:
  friend struct units_detail::ComparableUnit<DataSize>;
  explicit constexpr DataSize(int64_t b) : raw_val_(b) {}
  int64_t raw_val_;
};

class DataRate : public units_detail::ComparableUnit<DataRate> {
 public:
  constexpr DataRate() : raw_val_(0) {}
  static constexpr DataRate Zero() { return DataRate(0); }
  static constexpr DataRate Infinity() { return DataRate(units_detail::kPlusInf); }
  static constexpr DataRate BitsPerSec(int64_t bps) { return DataRate(bps < 0 ? 0 : bps); }
  static constexpr DataRate KilobitsPerSec(int64_t kbps) {
    return DataRate(kbps <= 0 ? 0 : units_detail::SatMulSigned(kbps, 1000));
  }
  static constexpr DataRate BytesPerSec(int64_t Bps) {
    return DataRate(Bps <= 0 ? 0 : units_detail::SatMulSigned(Bps, 8));
  }

  constexpr int64_t bps() const { return raw_val_; }
  constexpr int64_t kbps() const { return raw_val_ / 1000; }
  constexpr int64_t bytes_per_sec() const { return raw_val_ / 8; }
  constexpr bool IsZero() const { return raw_val_ == 0; }
  constexpr bool IsFinite() const { return raw_val_ >= 0 && raw_val_ != units_detail::kPlusInf; }
  constexpr bool IsInfinite() const { return !IsFinite(); }

  DataSize operator*(TimeDelta d) const {
    if (IsInfinite() || !d.IsFinite()) {
      return d.us() <= 0 ? DataSize::Zero() : DataSize::Infinity();
    }
    if (d.us() <= 0 || raw_val_ <= 0) {
      return DataSize::Zero();
    }
    return DataSize::Bytes(
        units_detail::RoundClampDouble(static_cast<double>(raw_val_) * d.seconds_double() / 8.0, 0));
  }
  DataRate operator*(double factor) const {
    if (factor <= 0.0 || std::isnan(factor)) {
      return Zero();
    }
    if (IsInfinite() || std::isinf(factor)) {
      return Infinity();
    }
    return DataRate(units_detail::RoundClampDouble(static_cast<double>(raw_val_) * factor, 0));
  }
  constexpr DataRate operator+(DataRate o) const {
    return DataRate(units_detail::SatAddSigned(raw_val_, o.raw_val_));
  }
  constexpr DataRate operator-(DataRate o) const {
    return DataRate(std::max<int64_t>(0, units_detail::SatSubSigned(raw_val_, o.raw_val_)));
  }
  constexpr DataRate& operator+=(DataRate o) {
    raw_val_ = units_detail::SatAddSigned(raw_val_, o.raw_val_);
    return *this;
  }

 private:
  friend struct units_detail::ComparableUnit<DataRate>;
  explicit constexpr DataRate(int64_t bps) : raw_val_(bps) {}
  int64_t raw_val_;
};

inline DataRate operator/(DataSize size, TimeDelta duration) {
  if (size.bytes() <= 0) {
    return DataRate::Zero();
  }
  if (!size.IsFinite() || duration.us() <= 0) {
    return DataRate::Infinity();
  }
  if (!duration.IsFinite()) {
    return DataRate::Zero();
  }
  return DataRate::BitsPerSec(units_detail::RoundClampDouble(
      (static_cast<double>(size.bytes()) * 8e6) / static_cast<double>(duration.us()), 0));
}

inline TimeDelta operator/(DataSize size, DataRate rate) {
  if (size.bytes() <= 0) {
    return TimeDelta::Zero();
  }
  if (!size.IsFinite() || rate.bps() <= 0) {
    return TimeDelta::PlusInfinity();
  }
  if (!rate.IsFinite()) {
    return TimeDelta::Zero();
  }
  return TimeDelta::Micros(units_detail::RoundClampDouble(
      (static_cast<double>(size.bytes()) * 8e6) / static_cast<double>(rate.bps()), 0));
}

}  // namespace rtc

#endif  // SRC_API_UNITS_H_
