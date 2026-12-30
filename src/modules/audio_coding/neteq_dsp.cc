#include <algorithm>
#include <cmath>
#include <tuple>

#include "modules/audio_coding/neteq.h"

namespace rtc {
namespace {
constexpr int kUnity = 1 << 14;
// 固定版本使用同一组激励样本。表的索引按丢包周期推进，不依赖系统随机数。
constexpr int16_t kExcitation[256] = {
#include "../../../third_party/neteq/excitation.inc"
};

constexpr int16_t kGaussian[256] = {
#include "../../../third_party/neteq/gaussian.inc"
};

// 对归一化的能量作五阶展开，保持与参考定点增益相同的截断位置。
int NoiseRoot(int energy) {
  if (energy <= 0)
    return 0;
  int exponent;
  double x = .5 * (std::frexp(double(energy), &exponent) - 1);
  double y = 1 + x * (1 + x * (-.5 + x * (.5 + x * (-.625 + x * .875))));
  return int(std::ldexp(y, exponent / 2) * (exponent & 1 ? std::sqrt(2.) : 1.));
}

int Bits(unsigned v) {
  return v ? 32 - __builtin_clz(v) : 0;
}
int Scale(int64_t value, int exponent) {
  return static_cast<int>(exponent < 0 ? value >> -exponent : value * (int64_t{1} << exponent));
}
int Round(int64_t x, int bits) {
  return bits ? (x + (int64_t{1} << (bits - 1))) >> bits : x;
}
int16_t Sat(int v) {
  return static_cast<int16_t>(std::clamp(v, -32768, 32767));
}
int Root(int64_t value) {
  return value > 0 ? static_cast<int>(std::sqrt(double(value))) : 0;
}
int Peak(const int16_t* input, int n) {
  int peak = 0;
  for (int i = 0; i < n; ++i)
    peak = std::max(peak, std::abs(int(input[i])));
  return peak;
}
int Dot(const int16_t* x, const int16_t* y, int n, int shift) {
  int64_t sum = 0;
  for (int i = 0; i < n; ++i)
    sum += (x[i] * y[i]) >> shift;
  return std::clamp<int64_t>(sum, INT32_MIN, INT32_MAX);
}
int AutoShift(int x, int y, int n) {
  return Bits((int64_t(x) * y * n) >> 31);
}

// 分层乘法保留两个交叉项的独立舍入，与整次乘积最后才舍入有差异。
int Product(int x, int y) {
  int64_t a = x >> 16, b = y >> 16;
  int u = (x >> 1) & 32767, v = (y >> 1) & 32767;
  return static_cast<int>(2 * (a * b + ((a * v) >> 15) + ((b * u) >> 15)));
}

// 对归一化的预测误差做一次牛顿倒数迭代，返回带符号的 Q31 反射系数。
int Reflection(int residual, int error, int exponent) {
  int guess = (0x1fffffff / (error >> 16)) * 65536;
  int inverse = Product(guess, INT32_MAX - Product(guess, error));
  int64_t magnitude =
      4LL * Product(std::min<int64_t>(INT32_MAX, std::abs(int64_t(residual))), inverse);
  int64_t signed_value = residual > 0 ? -magnitude : magnitude;
  if (exponent > 30 && signed_value)
    return signed_value > 0 ? INT32_MAX : INT32_MIN;
  return std::clamp<int64_t>(signed_value * (int64_t{1} << std::min(30, exponent)), INT32_MIN,
                             INT32_MAX);
}

// 自相关法求全极点模型。每轮将预测误差重新归一化，避免高相关语音段丢失精度。
template <size_t N>
bool Predictor(const int16_t* x, int n, int shift, std::array<int16_t, N>* coeff) {
  std::array<int, N> r{}, a{};
  for (int i = 0; i < int(N); ++i)
    r[i] = Dot(x, x + i, n - i, shift);
  if (r[0] <= 0)
    return false;
  int norm = 31 - Bits(r[0]);
  for (auto& v : r)
    v = Scale(v, norm);
  int exponent = 0, error = r[0];
  for (int i = 1; i < int(N); ++i) {
    int64_t residual = i == 1 ? r[i] : (r[i] & ~1);
    for (int j = 1; j < i; ++j)
      residual += 16LL * Product(a[i - j], r[j]);
    if (error < (1 << 30))
      return false;
    const int k = Reflection(static_cast<int>(residual), error, exponent);
    if (i > 1 && std::abs(k >> 16) > 32750)
      return false;
    auto old = a;
    a[i] = (k >> 4) & ~1;
    for (int j = 1; j < i; ++j)
      a[j] = static_cast<int>(int64_t(old[j]) + Product(k, old[i - j]));
    int64_t hi = k >> 16, lo = (k >> 1) & 32767;
    int64_t square = 2 * (hi * hi + ((lo * hi) >> 14));
    if (square >= INT32_MAX)
      return false;
    error = Product(error, INT32_MAX - std::abs(square));
    if (error <= 0)
      return false;
    int adjust = 31 - Bits(error);
    error = Scale(error, adjust);
    exponent += adjust;
  }
  (*coeff)[0] = 4096;
  for (int i = 1; i < int(N); ++i)
    (*coeff)[i] = static_cast<int16_t>(Round(a[i], 15));
  return true;
}

template <size_t N>
int16_t Residual(const int16_t* x, const std::array<int16_t, N>& coeff) {
  int64_t sum = 0;
  for (int k = 0; k < int(N); ++k)
    sum += int(coeff[k]) * x[-k];
  return Sat(Round(sum, 12));
}

// 在 4 kHz 采样网格上用线性相位滤波器比较不同采样率的周期。
int16_t Decimate(const int16_t* x, int scale) {
  static constexpr int taps[][4] = {
      {1638, 1229, 0, 0}, {1229, 819, 614, 0}, {667, 625, 512, 584}, {440, 427, 390, 1019}};
  const auto& h = taps[scale == 1 ? 0 : scale == 2 ? 1 : scale == 4 ? 2 : 3];
  int y = *x * h[0];
  for (int k = 1; k <= std::min(scale, 3); ++k)
    y += (x[k] + x[-k]) * h[k];
  return Sat(Round(y, 12));
}

template <size_t N>
void Normalize(std::array<int, N>* input, int bits) {
  uint32_t peak = 0;
  for (auto v : *input)
    peak = std::max(peak, uint32_t(std::abs(int64_t(v))));
  int scale = std::max(0, Bits(peak) - bits);
  for (auto& v : *input)
    v >>= scale;
}

struct PitchPeak {
  int offset, value;
};
PitchPeak FindPeak(const int* x, int n, int scale) {
  int p = std::max_element(x, x + n) - x;
  int mid = x[p], step = 2 * scale;
  if (!p)
    return {0, mid};
  int left = x[p - 1], right = x[p + 1];
  if (p == n - 1 && mid <= right)
    return {p * step + scale, mid + (right - mid) / 2};
  // 三点抛物线拟合。峰值坐标量化为原码率的采样点。
  int curvature = 2 * mid - left - right;
  int delta = right - left;
  int fractional = 0;
  if (curvature > 0 && 2 * std::abs(delta) * scale > curvature)
    fractional = std::clamp(int(std::lround(double(delta) * scale / curvature)), -scale, scale);
  double pos = 1. + double(fractional) / step;
  int value = left + (int(std::round(pos * 128)) * (delta + 2 * curvature) -
                      int(std::round(pos * pos * 128)) * curvature) /
                         256;
  return {p * step + fractional, int16_t(value)};
}

std::pair<int, int> Pitch(const int16_t* end, int scale) {
  std::array<int16_t, 124> low{};
  for (int i = 0; i < 124; ++i)
    low[i] = Decimate(end - (124 - i) * 2 * scale - std::min(3, scale), scale);
  int norm = 15 - Bits(Peak(low.data(), 124));
  for (auto& y : low)
    y = Scale(y, norm);
  std::array<int, 54> correlation{};
  int shift = AutoShift(Peak(low.data() + 64, 60), Peak(low.data() + 1, 113), 60);
  for (int i = 0; i < 54; ++i)
    correlation[i] = Dot(low.data() + 64, low.data() + 54 - i, 60, shift);
  Normalize(&correlation, 13);
  struct Candidate {
    int lag, center, error, strength;
  };
  std::array<Candidate, 3> candidates{};
  int high = 0;
  for (auto& c : candidates) {
    auto peak = FindPeak(correlation.data(), 50, scale);
    int bin = std::max_element(correlation.begin(), correlation.begin() + 50) - correlation.begin();
    std::fill(correlation.begin() + std::max(0, bin - 2),
              correlation.begin() + std::min(51, bin + 3), 0);
    c.center = 20 * scale + peak.offset;
    c.strength = peak.value;
    c.error = INT32_MAX;
    for (int d = std::max(20 * scale, c.center - 4 * scale);
         d <= std::min(120 * scale - 1, c.center + 4 * scale); ++d) {
      int error = 0;
      for (int i = 1; i <= 20 * scale; ++i)
        error += std::abs(end[-i] - end[-i - d]);
      if (error < c.error) {
        c.error = error;
        c.lag = d;
      }
    }
    high = std::max(high, c.error);
  }
  auto merit = [&](Candidate c) {
    int denominator = c.error >> std::max(0, Bits(high) - 15);
    return denominator ? (c.strength * 65536) / denominator : (c.strength ? INT32_MAX : 0);
  };
  auto best = std::max_element(candidates.begin(), candidates.end(),
                               [&](auto a, auto b) { return merit(a) < merit(b); });
  return {best->lag, best->center};
}
}  // 匿名命名空间

void NetEq::ComfortNoise::Set(const std::vector<uint8_t>& sid) {
  int db = std::min(93, int(sid[0] & 127));
  int half = int(std::lround(1081109975. * std::pow(10., -.1 * db))) / 2;
  target = half + (half >> 2);
  desired = {};
  // RFC 3389 允许忽略超出本地合成器阶数的反射系数。
  for (size_t i = 1; i < sid.size() && i <= desired.size(); ++i)
    desired[i - 1] = int16_t((int(sid[i]) - 127) * 258);
}

std::vector<int16_t> NetEq::ComfortNoise::Generate(int count, bool start) {
  // 平滑 SID 参数，以反射系数递推 Q12 预测多项式，并校正全极点滤波器的能量。
  energy = (energy >> 1) + (target >> 1);
  std::array<int16_t, 12> lpc{};
  int variance = 8192;
  for (int i = 0; i < 12; ++i) {
    int k = ((reflection[i] * (start ? 19661 : 26214)) >> 15) +
            ((desired[i] * (start ? 13107 : 6553)) >> 15);
    reflection[i] = k;
    auto previous = lpc;
    lpc[i] = Round(k, 3);
    for (int j = 0; j < i; ++j)
      lpc[j] += Round(k * previous[i - j - 1], 15);
    variance = (variance * (32767 - ((k * k) >> 15))) >> 15;
  }
  int gain = (96 * NoiseRoot(variance) * NoiseRoot(energy)) >> 12;
  std::vector<int16_t> out(count);
  for (auto& sample : out) {
    seed = (69069 * seed + 1) & 0x7fffffff;
    int excitation = ((kGaussian[seed >> 23] >> 1) * gain) >> 13;
    int64_t feedback = 0;
    for (int i = 11; i >= 0; --i) {
      feedback -= int64_t(lpc[i]) * state[i];
      if (i)
        state[i] = state[i - 1];
    }
    state[0] = std::clamp<int64_t>(int64_t(excitation) * 4096 + (feedback >> 12), -32768 * 4096,
                                   32767 * 4096);
    sample = Round(state[0], 12);
  }
  return out;
}

// 按时间顺序提取指定声道，启动时以零补齐分析窗。
void NetEq::AnalyzeLoss() {
  const int scale = format_.rate / 8000, ch = format_.channels;
  const int length = 256 * scale;
  pitch_history_.assign(length * ch, 0);
  const int total = history_.size() + sync_.size();
  for (int i = 0; i < std::min(length * ch, total); ++i) {
    int src = total - i - 1;
    pitch_history_[length * ch - 1 - i] =
        src < int(history_.size()) ? history_[src] : sync_[src - history_.size()];
  }
  predictions_.assign(ch, {});
  excitation_step_ = 1;
  lag_index_ = loss_periods_ = 0;
  std::vector<int16_t> samples(length);
  int lag = 0, center = 0;
  for (int j = 0; j < ch; ++j) {
    for (int i = 0; i < length; ++i)
      samples[i] = pitch_history_[i * ch + j];
    const int16_t* end = samples.data() + length;
    if (!j) {
      std::tie(lag, center) = Pitch(end, scale);
      longest_lag_ = std::max(lag, center);
      lags_ = {lag, (lag + center) / 2,
               (lag + center +
                (center > lag   ? 1
                 : center < lag ? -1
                                : 0)) /
                   2};
    }
    auto& model = predictions_[j];
    // 在两个候选基音之间寻找相关性最好的周期，再计算归一化的有声比例。
    const int n = std::clamp(lag + 10, 60 * scale, 120 * scale);
    int max_sample = std::min(32767, Peak(end - n - longest_lag_ - 1, n + longest_lag_));
    int shift = std::max(0, Bits(max_sample * max_sample) + Bits(n) - 31);
    int best = std::min(lag, center), corr = INT32_MIN;
    for (int d = best; d <= longest_lag_; ++d) {
      int dot = Dot(end - n, end - n - d, n, shift);
      if (dot > corr) {
        corr = dot;
        best = d;
      }
    }
    auto energy = [&](int delay, int size) {
      const int16_t* start = end - delay - size;
      return Dot(start, start, size, shift);
    };
    int e1 = energy(0, n), e2 = energy(best, n);
    int p = std::max(0, Bits(e1) - 15), q = std::max(0, Bits(e2) - 15);
    p += (p + q) & 1;
    int denom = Root((e1 >> p) * (e2 >> q));
    int v = denom && corr > 0 ? std::min(kUnity, Scale(corr, 14 - (p + q) / 2) / denom) : 0;
    if (v > 7875) {
      int square = v * v >> 14, cube = square * v >> 14;
      model.target_voice =
          std::clamp((19931 * v - 16422 * square + 5776 * cube - 5179 * kUnity) / 4096, 0, kUnity);
    }

    const int span = longest_lag_ + 5 * scale;
    e1 = energy(0, span);
    e2 = energy(lag, span);
    int ratio = e2 == 0 || e1 / 4 < e2 ? 4096 : 16384;
    if (e1 / 4 < e2 && e2 / 4 < e1) {
      int cut = std::max(0, Bits(e2) - 15);
      int64_t normalized = int64_t(e1) * 8192 >> cut;
      ratio = model.pitch_ratio = Root((normalized / (e2 >> cut)) * 8192);
    }
    model.onset = ratio > 12288;
    if (model.onset) {
      int duration = std::min(32767, (lag * ratio) >> 8);
      int steepness = (ratio - 8192) * 4096 / duration;
      model.decay = Round(steepness, ratio > 14746 ? 1 : 3);
    } else {
      model.decay = (8192 - ratio) * 128 / lag;
      if (model.target_voice <= 13107)
        model.decay = std::max(model.decay, 5243 / scale);
      else if (ratio > 8028)
        model.decay = 0;
    }

    const int analysis = 160 * scale;
    int peak = Peak(end - analysis, analysis);
    if (!Predictor(end - analysis, analysis, AutoShift(peak, peak, analysis), &model.coefficients))
      model.coefficients = {4096};
    for (int k = 0; k < 6; ++k)
      model.state[k] = end[-1 - k];
    // 用最近的 128 个预测残差决定激励能量。开平方之前保持偶数次幂。
    std::array<int16_t, 128> residual{};
    for (int i = 0; i < 128; ++i)
      residual[i] = Residual(end - 128 + i, model.coefficients);
    int high = Peak(residual.data(), 128);
    int prescale = std::max(0, 2 * Bits(high == 32767 ? 32768 : high) - 24);
    int power = Dot(residual.data(), residual.data(), 128, prescale);
    int exponent = (power ? 28 - Bits(power) : -3) | 1;
    model.excitation = Root(Scale(power, exponent));
    model.shift = 13 + (exponent + 7 - prescale) / 2;
  }
}

void NetEq::EstimateNoise() {
  const int ch = format_.channels;
  const int end = (history_.size() + sync_.size()) / ch;
  for (int j = 0; j < ch; ++j) {
    auto& model = noise_[j];
    std::array<int16_t, 256> x{};
    for (int i = std::max(0, 256 - end); i < 256; ++i) {
      size_t k = (end - 256 + i) * ch + j;
      x[i] = k < history_.size() ? history_[k] : sync_[k - history_.size()];
    }
    int peak = Peak(x.data(), 256);
    int shift = AutoShift(peak, peak, 256);
    int power = Dot(x.data(), x.data(), 256, shift);
    int energy = power >> (8 - shift);
    if (energy >= (model.threshold >> 16)) {
      model.maximum = std::max(energy, model.maximum - (model.maximum >> 10));
      model.threshold += model.threshold * 229 >> 16;
      model.threshold =
          std::max<int64_t>(model.threshold, int64_t((model.maximum + 524288) >> 20) << 16);
      continue;
    }
    if (!power)
      return;
    model.threshold = int64_t(std::max(energy, 1)) << 16;
    std::array<int16_t, 9> filter{};
    if (!Predictor(x.data(), 256, shift, &filter))
      return;
    int64_t error = 0;
    for (int i = 192; i < 256; ++i) {
      int value = Residual(x.data() + i, filter);
      error += value * value;
    }
    if (energy && 5 * error >= 16LL * energy) {
      model.energy = energy;
      noise_ready_ = true;
    }
  }
}

// 以周期为单位对齐重叠窗，避免逐样本抽取带来的音调变化。
int NetEq::Stretch(bool accelerate, bool fast, int decoded) {
  const int ch = format_.channels, tick = format_.rate / 100;
  const int frames = static_cast<int>(sync_.size()) / ch;
  const int window = std::max(3 * tick, decoded);
  const int borrowed = std::max(0, window - frames);
  if (history_.size() < size_t(borrowed * ch) || (accelerate && borrowed))
    return 0;
  std::vector<int16_t> input;
  if (borrowed)
    input.assign(history_.end() - borrowed * ch, history_.end());
  input.insert(input.end(), sync_.end() - (window - borrowed) * ch, sync_.end());

  // 定点降采样和相关峰搜索与丢包扩展共用，避免在语音活动阈值附近分歧。
  const int scale = format_.rate / 8000, stride = 2 * scale;
  std::vector<int16_t> mono(window);
  for (int i = 0; i < window; ++i)
    mono[i] = input[i * ch];
  std::array<int16_t, 110> low{};
  for (int i = 0; i < 110; ++i)
    low[i] = Decimate(mono.data() + i * stride + 2 * std::min(3, scale) + 1, scale);
  std::array<int, 51> correlation{};
  int shift = AutoShift(Peak(low.data() + 60, 50), Peak(low.data() + 1, 99), 50);
  for (int i = 0; i < 50; ++i)
    correlation[i] = Dot(low.data() + 60, low.data() + 50 - i, 50, shift);
  Normalize(&correlation, 14);
  int lag = 10 * stride + FindPeak(correlation.data(), 50, scale).offset;
  int center = tick * 3 / 2;
  int peak = std::min(32767, Peak(mono.data(), window));
  shift = std::max(0, Bits(peak * peak) + Bits(lag) - 31);
  auto* y = mono.data() + center;
  auto* x = y - lag;
  int xx = Dot(x, x, lag, shift), yy = Dot(y, y, lag, shift);
  int noise = noise_ready_ ? noise_[0].energy : 75000;
  int cut = std::max(0, Bits(noise) - 15);
  int64_t energy = (int64_t(xx) + yy) >> (4 + cut);
  bool active = (energy << (2 * shift)) > lag * (noise >> cut);
  if (active) {
    int xy = Dot(x, y, lag, shift);
    int p = std::max(0, Bits(xx) - 15), q = std::max(0, Bits(yy) - 15);
    p += (p + q) & 1;
    int denom = Root((xx >> p) * (yy >> q));
    int strength = denom && xy > 0 ? Scale(xy, 14 - (p + q) / 2) / denom : 0;
    if (strength <= (fast ? 8192 : 14746) || borrowed > center)
      return 0;
  }
  if (accelerate && fast)
    lag = lag * (center / lag);
  if (!accelerate) {
    center = std::max(center, borrowed);
    lag = std::min(lag, window - center);
  }
  if (!lag)
    return 0;
  const int start = (frames - window) + center - (accelerate ? lag : 0);
  if (start < 0)
    return 0;
  if (!accelerate)
    sync_.insert(sync_.begin() + start * ch, lag * ch, 0);
  else
    sync_.erase(sync_.begin() + start * ch, sync_.begin() + (start + lag) * ch);
  int step = 16384 / (lag + 1);
  for (int i = 0; i < lag; ++i) {
    int w = step * (i + 1);
    for (int j = 0; j < ch; ++j) {
      int left = input[(center + i - lag) * ch + j], right = input[(center + i) * ch + j];
      if (!accelerate)
        std::swap(left, right);
      sync_[(start + i) * ch + j] =
          static_cast<int16_t>(((16384 - w) * left + w * right + 8192) >> 14);
    }
  }
  if (accelerate)
    stats_.removed_samples_for_acceleration += lag;
  else
    stats_.inserted_samples_for_deceleration += lag;
  return accelerate ? -lag : lag;
}

// 同一丢包段共享基音与激励序列。恢复时固定包络，生成与下一帧交叉淡入的尾部。
std::vector<int16_t> NetEq::Synthesize(int n, bool recovering) {
  const int ch = format_.channels, scale = format_.rate / 8000;
  const int phase = recovering ? 0 : (lag_index_ == 3 ? 1 : lag_index_);
  const int period = lags_[phase];
  const int count = loss_periods_ ? longest_lag_ : lags_[0] * (lags_[0] < 40 ? 2 : 1) + 30;
  std::vector<int16_t> excitation(std::max(n, count));
  for (int i = 0; i < int(excitation.size()); ++i) {
    if (!loss_periods_ && i < 256)
      excitation[i] = kExcitation[i];
    else {
      if (!(i & 255) && (loss_periods_ || i == 256))
        excitation_step_ += 2;
      excitation_index_ += excitation_step_;
      excitation[i] = kExcitation[excitation_index_];
    }
  }
  const int overlap = std::min<int>(5 * scale, sync_.size() / ch);
  const int blend = std::lround(32768. / (5 * scale + 1));
  int mix_step = 8192 / (1 << Bits(longest_lag_));
  std::vector<int16_t> result(n * ch);
  for (int j = 0; j < ch; ++j) {
    auto& m = predictions_[j];
    auto periodic = [&](int i) {
      size_t k = pitch_history_.size() - (period - i % period) * ch + j;
      int v = pitch_history_[k];
      if (phase && m.pitch_ratio) {
        int prev = int16_t(Round(pitch_history_[k - lags_[0] * ch] * m.pitch_ratio, 13));
        v = Round((4 - phase) * v + phase * prev, 2);
      }
      return v;
    };
    if (m.gain > 819 && m.voice > 8192) {
      for (int i = 0; i < overlap; ++i) {
        auto& s = sync_[sync_.size() - (overlap - i) * ch + j];
        int y = (periodic(i - overlap) * m.gain) >> 14;
        s += Round((y - s) * (i + 1LL) * blend, 15);
      }
    }
    if (loss_periods_ >= 3)
      m.decay = std::max(m.decay, (loss_periods_ >= 7 ? 2097 : 1049) / scale);
    const int slope = recovering || (!loss_periods_ && m.onset) ? 0 : m.decay;
    const int ramp = (m.voice - m.target_voice) / mix_step;
    for (int i = 0; i < n; ++i) {
      int64_t sample = int16_t(Round(excitation[i] * m.excitation, m.shift)) * 4096;
      for (int k = 5; k >= 0; --k) {
        sample -= m.state[k] * m.coefficients[k + 1];
        if (k)
          m.state[k] = m.state[k - 1];
      }
      m.state[0] = Sat(Round(sample, 12));
      if (!recovering && i >= ramp)
        m.voice = m.target_voice;
      int speech = Round(periodic(i) * m.voice + (kUnity - m.voice) * m.state[0], 14);
      if (!recovering && i < ramp)
        m.voice -= mix_step;
      int level = std::max(0, kUnity + ((32 - i * slope) >> 6));
      result[i * ch + j] = Round(Round(speech * m.gain, 14) * level, 14);
    }
    if (!recovering && (loss_periods_ || !m.onset)) {
      int next = Round(m.gain * std::max(0, kUnity - 128 - ((n * slope) >> 6)), 14);
      m.gain = loss_periods_ > 3 && next >= m.gain ? 0 : next;
    }
  }
  loss_periods_ = std::min(200, loss_periods_ + 1);
  lag_index_ = (lag_index_ + 1) % 4;
  return result;
}

// 迟到的原包仍覆盖其原来的时间范围。前一毫秒用合成信号衔接。
void NetEq::RecoverLate(std::vector<int16_t>* pcm) {
  int ch = format_.channels, scale = format_.rate / 8000;
  int n = pcm->size() / ch;
  auto tail = Synthesize(lags_[0], true);
  int fade = std::min(8 * scale, n);
  for (int j = 0; j < ch; ++j) {
    int peak = 0, length = std::min(n, 64 * scale);
    for (int i = 0; i < n; ++i)
      peak = std::max(peak, std::abs(int((*pcm)[i * ch + j])));
    int shift = std::max(0, Bits(peak * peak) + Bits(scale) - 26);
    int64_t power = 0;
    for (int i = 0; i < length; ++i) {
      int v = (*pcm)[i * ch + j];
      power += (v * v) >> shift;
    }
    power = length >> shift ? power / (length >> shift) : 0;
    int gain = kUnity;
    if (power > noise_[j].energy) {
      int cut = Bits(power) - 15;
      int ratio = Scale(noise_[j].energy, 14 - cut) / Scale(power, -cut);
      gain = std::max(predictions_[j].gain, Root(int64_t(ratio) * kUnity));
    }
    int step = std::max(64 / scale, (kUnity - gain) / n);
    for (int i = 0; i < n && (gain < kUnity || i < fade); ++i) {
      auto& y = (*pcm)[i * ch + j];
      y = Round(y * gain, 14);
      if (i < fade) {
        int w = (i + 1) * (kUnity / fade);
        y = Round(y * w + tail[i * ch + j] * (kUnity - w), 14);
      }
      gain = std::min(kUnity, gain + step);
    }
  }
}

void NetEq::Merge(std::vector<int16_t>* pcm) {
  const int ch = format_.channels, scale = format_.rate / 8000, stride = 2 * scale;
  int n = pcm->size() / ch;
  const int pending = sync_.size() / ch;
  auto period = Synthesize(lags_[0], true);
  auto continued = [&](int i, int channel) {
    return i < pending ? sync_[i * ch + channel]
                       : period[((i - pending) % lags_[0]) * ch + channel];
  };

  // 用首声道求共用对齐偏移，避免多声道相位分离。
  std::vector<int16_t> pred(202 * scale), input(n);
  for (int i = 0; i < int(pred.size()); ++i)
    pred[i] = continued(i, 0);
  for (int i = 0; i < n; ++i)
    input[i] = (*pcm)[i * ch];
  int radius = std::min(scale, 3);
  std::array<int16_t, 100> past{};
  std::array<int16_t, 40> future{};
  for (int i = 0; i < 100; ++i)
    past[i] = Decimate(pred.data() + i * stride + radius, scale);
  int limit = n <= 80 * scale ? (n - 2 * radius) / stride : 40;
  for (int i = 0; i < limit; ++i)
    future[i] = Decimate(input.data() + i * stride + radius, scale);
  const int count = std::min(60, longest_lag_ / stride + 1);
  int shift = AutoShift(Peak(past.data(), 39 + count), Peak(future.data(), 40), 40);
  std::array<int, 128> correlation{};
  for (int i = 0; i < count; ++i)
    correlation[i] = Dot(past.data() + i, future.data(), 40, shift);
  Normalize(&correlation, 14);
  int minimum = std::max(0, std::max(pending, 85 * scale) - n);
  int start = minimum / stride;
  int best = minimum;
  if (start < count)
    best += FindPeak(correlation.data() + start, count, scale).offset;

  // 按前 8 毫秒能量比恢复增益，随后分别修正各声道的过渡段。
  const int window = std::min(n, 64 * scale);
  const int overlap = std::min(n, 60 * scale);
  for (int j = 0; j < ch; ++j) {
    for (int i = 0; i < window; ++i) {
      pred[i] = continued(i, j);
      input[i] = (*pcm)[i * ch + j];
    }
    auto energy = [&](const int16_t* data) {
      int high = std::min(32767, Peak(data, window));
      int d = Bits(high * high / (INT32_MAX / window));
      return std::make_pair(Dot(data, data, window, d), d);
    };
    auto [x, sx] = energy(pred.data());
    auto [y, sy] = energy(input.data());
    x >>= std::max(0, sy - sx);
    y >>= std::max(0, sx - sy);
    if (y <= x)
      continue;
    int cut = Bits(y) - 14;
    int gain =
        std::max(predictions_[j].gain, Root(int64_t(Scale(x, 14 - cut) / Scale(y, -cut)) * kUnity));
    int step = std::max(4194 / scale, (kUnity - gain) * 64 / n);
    int level = gain * 64 + 32;
    for (int i = 0; i < n && level < kUnity * 64; ++i) {
      if (i == overlap)
        level = (level & ~63) + 32;
      auto& s = (*pcm)[i * ch + j];
      s = Round(s * (level >> 6), 14);
      level += step;
    }
  }
  std::vector<int16_t> joined((best + overlap) * ch);
  for (int i = 0; i < best + overlap; ++i) {
    int weight = std::max(0, i - best + 1) * (kUnity / (overlap + 1));
    for (int j = 0; j < ch; ++j) {
      int real = i < best ? 0 : (*pcm)[(i - best) * ch + j];
      joined[i * ch + j] = Round(continued(i, j) * (kUnity - weight) + real * weight, 14);
    }
  }
  sync_.swap(joined);
  pcm->erase(pcm->begin(), pcm->begin() + overlap * ch);
}
}  // 命名空间 rtc
