#!/usr/bin/env bash
# 固定独立对照程序的源码、依赖和编译选项。任何上游对象均不会进入 SDK 目标。
set -eu
tests=$(cd "$(dirname "$0")" && pwd)
build=$(realpath "${1:-build-audio}")
opus=$(realpath "${2:-$build/_deps/opus-src}")
opus_lib=$(realpath "${3:-$build/_deps/opus-build/libopus.a}")
revision=79ef3b14fd91dba7942a932f453d57431f51a798
mkdir -p "$build/reference-$revision"
cd "$build/reference-$revision"
for dir in api audio rtc_base modules/audio_coding modules/third_party/g711 modules/third_party/g722 modules/include modules/rtp_rtcp system_wrappers experiments common_audio; do
  if [[ ! -e "$dir/.loaded" ]]; then
    mkdir -p "$dir"
    curl --retry 3 -fsSL "https://webrtc.googlesource.com/src/+archive/$revision/$dir.tar.gz" -o source.tar.gz
    tar -xzf source.tar.gz -C "$dir"
    touch "$dir/.loaded"
  fi
done
python3 experiments/field_trials.py header --output experiments/registered_field_trials.h
if [[ ! -e absl ]]; then
  curl --retry 3 -fsSL https://codeload.github.com/abseil/abseil-cpp/tar.gz/refs/tags/20260107.1 -o abseil.tar.gz
  echo "4314e2a7cbac89cac25a2f2322870f343d81579756ceff7f431803c2c9090195  abseil.tar.gz" | sha256sum -c -
  tar -xzf abseil.tar.gz
  ln -s abseil-cpp-20260107.1/absl absl
fi
mkdir -p third_party/opus obj
ln -sfn "$opus" third_party/opus/src
cmake -G Ninja -S abseil-cpp-20260107.1 -B libabsl -DCMAKE_CXX_STANDARD=20 -DCMAKE_BUILD_TYPE=Release
cmake --build libabsl -j3
flags="-I. -DNDEBUG -DWEBRTC_POSIX -DWEBRTC_LINUX -DWEBRTC_ARCH_X86_64 -ffunction-sections -fdata-sections -O1"
export flags
# 只编译清单中的必要文件，避免把平台相关的优化实现和上游单测链接进来。
xargs -a "$tests/neteq_reference_sources.txt" -P3 -n1 bash -c '
  file=$1
  obj="obj/${file//\//_}.o"
  if [[ "$file" -nt "$obj" ]]; then
    case "$file" in
      *.cc) g++ -std=c++20 $flags -c "$file" -o "$obj" ;;
      *.c) gcc $flags -c "$file" -o "$obj" ;;
    esac
  fi
' build
g++ -std=c++20 $flags -c "$tests/neteq_reference.cc" -o obj/reference.o
g++ -Wl,--gc-sections obj/*.o -Wl,--start-group "$opus_lib" \
  $(find libabsl -name '*.a') -Wl,--end-group -pthread -o "$build/neteq_reference"
