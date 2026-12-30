# 音频接入与 NetEq 验证

SDK 2.0 在 WebRTC P2P、原生 MoQ 和基于 WebTransport 的 MoQ 中提供双向 PCM 接口。应用负责设备采集、播放和设备时钟。SDK 负责分包、编解码、网络传输、抖动缓冲、重采样、混音和音视频时间映射。没有集成回声消除、自动增益或降噪。

**验收状态**　发布版及 ASan/UBSan 各通过 21 项音频测试。自研 NetEq 通过[固定版本的全部 76 条对照轨迹](NETEQ_RESULTS.md)，共 43,085 个播放块。各协议的测试依据和边界见[音频协议复核](RFC_COMPLIANCE_REVIEW.md#20-音频增补)。

## 构建与迁移

- 使用新版[引擎接口](../include/rtc_video_engine.hpp)和[公共类型](../include/rtc_video_types.hpp)重新编译应用，动态库 SONAME 变为 `librtc_video_sdk.so.2`。原有会话默认保持音频关闭。新增观察者回调都有空实现。
- `RTC_ENABLE_AUDIO=ON` 为默认构建选项。CMake 校验并构建 libopus 1.6.1 和 G.722 1.2.9 的 C 源码。动态库已包含编解码实现。手动链接静态库时在 `librtc_video_core.a` 后加 `libopus.a` 并保留原有的 SRTP、Boost、OpenSSL、线程依赖。授权文件安装在 `share/licenses/rtc_video_sdk`。
- 可用 `-DRTC_ENABLE_AUDIO=OFF` 去掉编解码依赖及播放管线。此时创建启用音频的引擎会失败。构建 SDK 不需要下载或链接 WebRTC。定点丢包补偿和舒适噪声分别使用固定版本的[周期激励表](../third_party/neteq/excitation.inc)和[高斯激励表](../third_party/neteq/gaussian.inc)，各 256 个样本。[BSD 许可](../third_party/neteq/LICENSE)随 SDK 安装。
- 离线构建可将解压后的源码路径传入 CMake。已有 `third_party/opus` 时会优先使用该目录。

```bash
cmake -S . -B build-audio -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DFETCHCONTENT_SOURCE_DIR_OPUS=/opt/src/opus-1.6.1 \
  -DFETCHCONTENT_SOURCE_DIR_G722=/opt/src/g722-1.2.9
cmake --build build-audio -j3
cmake --install build-audio --component sdk --prefix "$PWD/build-audio/export"
```

## 接入 PCM

在创建引擎时选择方向和播放方式。下例配合现有观察者和入会流程使用。完整代码见 [P2P 拉取](../examples/cpp17_webrtc_p2p_full_demo.cc)和 [MoQ 回调](../examples/cpp17_moq_multipull_full_demo.cc)。

```cpp
#include "rtc_video_engine.hpp"

std::unique_ptr<rtc::RtcVideoEngine> CreateCall(rtc::IRtcEventObserver* observer) {
  rtc::EngineConfig cfg;
  cfg.audio.direction = RTC_AUDIO_SEND_RECV;
  cfg.audio.playout = RTC_AUDIO_PULL;
  cfg.audio.sample_rate_hz = 48000;
  cfg.audio.channels = 1;
  cfg.audio.packet_ms = 20;
  cfg.audio.bitrate_bps = 32000;
  return rtc::RtcVideoEngine::Create(cfg, observer);
}

// 连接建立后由应用的采集线程提交每声道 480 个采样点。
int Capture(rtc::RtcVideoEngine& engine, const int16_t* pcm, uint64_t first_sample_us) {
  rtc_audio_frame_t frame;
  frame.capture_ts_us = first_sample_us;
  frame.samples.assign(pcm, pcm + 480);
  return engine.PushAudioFrame(frame);
}

// 播放线程每 10 毫秒调用一次。仅需混音时可以省略第二个参数。
int Render(rtc::RtcVideoEngine& engine, rtc_audio_frame_t* mix,
           std::vector<rtc_audio_frame_t>* tracks) {
  return engine.PullAudioFrame(mix, tracks);
}
```

| 设置或调用 | 约定 |
| --- | --- |
| `direction` | 默认 `RTC_AUDIO_DISABLED`，可选 `RTC_AUDIO_SEND_ONLY`、`RTC_AUDIO_RECV_ONLY`、`RTC_AUDIO_SEND_RECV`。纯音频会话可关闭 `enable_video` 与 `enable_datachannel`。 |
| `samples` | 交错有符号 16 位 PCM，缓冲由帧持有。输入采样率、声道数须与配置一致。允许 8、16、32、48 kHz。P2P 支持 1、2、6 声道的应用输入输出，MoQ 支持 1、2 声道。实际编码格式由协商决定。 |
| `PushAudioFrame` | 每次 10 至 120 ms，长度为 10 ms 整数倍。SDK 按 10、20、40 或 60 ms 聚合。首采样时间使用与视频同源的单调微秒时钟，传 0 时 SDK 自动续时。每次返回只表示本地处理结果。 |
| `RTC_AUDIO_PULL` | 默认模式。每次拉取推进一拍，同时得到混音和可选逐轨 PCM。暂无可播包时输出静音。不要为读取不同轨道连续推进时钟。 |
| `RTC_AUDIO_CALLBACK` | 第一包到达后由 SDK 建立 10 ms 节拍，初始等待 40 ms，受非零最大延迟限制。设置 `include_track_pcm=true` 时 `OnAudioPlayout(mix, tracks)` 同时给出逐轨数据。回调引用仅在调用期间有效。回调队列拥堵时会跳过过期块。 |
| `SetAudioMuted`、`SetAudioVolume` | 省略轨道 ID 控制本地采集。传入发布通知中的轨道 ID 控制对应接收轨。增益是 0 至 10 的线性倍数，1 表示原始音量。 |
| `SetAudioPlayoutDelay(min_ms, max_ms)` | 运行时配置 0 至 10000 ms 的目标范围，最大值为 0 表示只受缓冲容量约束。默认容量为 200 包。应用设备缓冲和回调阻塞也会增加实际延迟。 |
| `OnAudioStats` | 活跃收发期间约每秒报告一次。空发布者和空轨道 ID 表示本地发送。逐轨统计包含丢弃、恢复、补偿采样、操作、等待时间和目标延迟。`playout_timestamp` 保留连续 RTP 时钟，`neteq_playout_timestamp` 对齐参考版本的内部时钟换算。累计延迟除以对应的非零 `jitter_buffer_emitted_count` 得到采样加权平均毫秒数。 |

采集和拉取同步调用音频队列。设备有硬实时要求时，可在应用侧用短队列隔开设备回调和 SDK 调用。观察者回调沿用串行 callback 线程。应用须保持观察者存活至引擎销毁。输入长度或格式不符返回 `RTC_ERR_INVALID_ARG`，未连接返回 `RTC_ERR_NOT_CONNECTED`，回调模式下主动拉取返回 `RTC_ERR_PROTOCOL`。

## 订阅和时钟

P2P 按 SDP 方向接收。MoQ 通过 `OnRemoteAudioTrackPublished(peer_id, track_id, codec)` 和 `OnRemoteAudioTrackUnpublished` 发现和移除音轨。音视频各有自己的订阅流。订阅视频默认跟随同一发布者的音频，切换视频层时保留音轨。纯音频订阅使用发布者 ID。

```cpp
// 无视频时单独订阅，随后单独退订，最后恢复跟随视频。
engine.SetAudioSubscription("alice", RTC_AUDIO_SUBSCRIBE);
engine.SetAudioSubscription("alice", RTC_AUDIO_UNSUBSCRIBE);
engine.SetAudioSubscription("alice", RTC_AUDIO_FOLLOW_VIDEO);
```

每个接收轨独立维护解码器、包队列和播放时间线。一次拉取或回调对所有轨道各取 10 ms，重采样和声道转换后叠加并限制峰值。单轨混音保留采集时间，多轨时按 `tracks` 查看各自时间。P2P 通过音视频各自的 RTCP SR 建立公共时间映射，收到报告前没有可靠的跨媒体基准。MoQ 直接使用发送端采集时间。接收端据最近一次音频输出修正视频 `render_ts_us`，零播放延迟模式跳过修正。播放设备实际排队时间由应用掌握。

## 协议与互通范围

| 路径 | 本次实现与边界 |
| --- | --- |
| P2P 协商 | [SDP 处理](../src/pc/audio_sdp.cc)支持单音频媒体段、方向、动态 PT、BUNDLE、MID、SSRC、分包时间和反馈协商。[RFC 7874](https://www.rfc-editor.org/rfc/rfc7874.html) 与 [RFC 7587](https://www.rfc-editor.org/rfc/rfc7587.html) 用于核对 Opus 与 G.711 的接入。Opus 使用 48 kHz RTP 时钟和 `opus/48000/2` 映射，单声道仍使用此映射。发送端按接收方声明的 `stereo`、`maxplaybackrate`、`maxaveragebitrate`、`cbr`、`usedtx`、`useinbandfec`、`ptime` 和 `maxptime` 约束编码。 |
| 编解码 | [编解码器](../src/modules/audio_coding/audio_codec.cc)支持 Opus、PCMU、PCMA、G.722、L16 和固定 5.1 映射的 multiopus。G.722 使用 16 kHz PCM 和 8 kHz RTP 时钟。L16 网络字节序，默认 16 kHz 单声道。multiopus 仅支持 4 流、2 耦合流及 `0,4,1,2,3,5` 映射。 |
| 传输与控制 | [音频 RTP 与 RTCP](../src/call/audio_transport.cc)使用独立序号、抖动估计、SR/RR、NACK 与协商的 RTX，复用现有 ICE、DTLS-SRTP、pacer 与 TWCC。参见 [RFC 3550](https://www.rfc-editor.org/rfc/rfc3550.html)、[RFC 4588](https://www.rfc-editor.org/rfc/rfc4588.html)、[RFC 6464](https://www.rfc-editor.org/rfc/rfc6464.html) 与 [RFC 6904](https://www.rfc-editor.org/rfc/rfc6904.html)。音量扩展可协商加密，`vad=off` 时发送端清零 V 位，接收端忽略该位。 |
| 临时码率限制 | [RFC 8834 §5.1.6](https://www.rfc-editor.org/rfc/rfc8834.html#section-5.1.6) 和 [RFC 5104 §4.2](https://www.rfc-editor.org/rfc/rfc5104.html#section-4.2) 的 TMMBR 和 TMMBN 复用复合 RTCP。发送端按本地 SSRC 计算边界集合，扣除每包开销并在发包时计量。收到 BYE 或所有者超时后重新通知，放宽约束前等待两倍 RTT 加一个常规报告周期。 |
| 冗余与静音 | 默认启用 Opus 带内 FEC。按协商使用 DTX、[RFC 2198 RED](https://www.rfc-editor.org/rfc/rfc2198.html) 或 [RFC 3389 CN](https://www.rfc-editor.org/rfc/rfc3389.html)。发送 RED 包含当前帧和可容纳的前一帧，当前配置下与 RTX 互斥。 |
| 电话事件 | P2P 协商 [RFC 4733](https://www.rfc-editor.org/rfc/rfc4733.html) 后可用 `SendDtmf(event, duration_ms, gap_ms)` 发送 0 至 15 号事件。只发送对端声明支持的事件，持续 40 至 8000 ms、间隔至少 30 ms，默认持续 100 ms、间隔 70 ms。长按每段最长 65535 个 RTP 时钟单位，分段末包共发三次。接收端合成双音并通过 `OnDtmf` 通知结束事件。 |
| MoQ 与 WebTransport | [客户端](../src/moq/moq_transport.cc)与[中继](../src/server/embedded_moq_relay.cc)使用相同的 Opus 对象。浏览器经 [WebCodecs Opus](https://www.w3.org/TR/webcodecs-opus-codec-registration/) 解码并由 Web Audio 播放。该路径没有 RTP 侧的 RTX、RED、电话事件或 RTCP。 |

MoQ 采用仓库现有草案版本。音频发布命名空间为 `rtc/{room}/{peer}/audio/opus`，订阅在 `rtc/{room}/{peer}` 下选择 `audio/opus`。每组一个对象，优先级 4。优先走 QUIC DATAGRAM，超出长度或数据报发送失败时回退到单独的子组流。对象负载依次为 8 字节采集微秒、4 字节 48 kHz 时间戳、2 字节序列号和一个 Opus 包，整数均为大端。这是 SDK 自定义媒体封装，其他播放器需要实现相同的解析规则。

本次 P2P 验证限于单音频媒体段。TMMBR 由对端发起，SDK 接收请求并回送 TMMBN。设备端由应用负责，其他 SDP 参数组合、浏览器版本和第三方 MoQ 对象格式不在本次验收样本中。

## 验证方法

在默认开启测试、示例和配套服务的 Linux 构建中执行以下命令。

```bash
ctest --test-dir build-audio --output-on-failure
build-audio/rtc_audio_tests --gtest_output=xml:build-audio/audio.xml
npm install --ignore-scripts --no-save --prefix build-audio/browser playwright-core
NODE_PATH="$PWD/build-audio/browser/node_modules" CHROME_BIN=/path/to/chromium \
  node tests/browser_audio_smoke.cjs build-audio
```

[音频测试](../tests/rtc_audio_tests.cc)覆盖编解码、乱序和回绕、丢包恢复、缓冲控制、舒适噪声、DTMF、混音、输入校验和端到端收发。纯音频 P2P、带视频段和 RED 的 P2P、G.722 以及原生 MoQ 发布到 WebTransport 订阅均有用例。本机发布构建的 21 项均通过，另有三项 TMMBR 回归测试。连续丢包用例覆盖四种采样率（8、16、32、48 kHz）与三种声道数（1、2、6）的 12 种组合，检查恢复、采样点数量和中断统计。

同步测试将共用采集时钟的合成 H.264 帧和 PCM 经回环中继传输，按最近的播放采样点比较时间。本轮发布构建实测 P95 为 16.520 ms，阈值为 40 ms。这个指标只覆盖 SDK 给出的播放时间。

使用 ASan、UBSan 和泄漏检查时，首次运行的 MoQ 同步 P95 达到 590.647 ms，超过原阈值。保持相同的二进制和阈值，连续单独复测 5 次均通过，随后全量复测 17 项通过。本轮增补后 21 项全部通过，P95 为 12.048 ms。首次超限的原因尚未定位。没有观察到内存或未定义行为诊断。

已用单独的 C++17 工程通过 `find_package(rtc_video_sdk 2 REQUIRED)` 和 `rtc::rtc_video_sdk` 验证安装包。上面的示例可以编译、链接，入会、生成 Opus 媒体段、拉取 480 点静音、设置音量和延迟、未连接时拒绝采集以及离会均符合接口约定。

[浏览器测试](../tests/browser_audio_smoke.cjs)实际启动本地网关及 Chromium，检查 P2P 接收统计的音频能量、WebTransport 和 WebSocket 桥接的非静音 PCM。本机三条路径通过，未测硬件扬声器或麦克风。

### 全仓回归

音频的逐轨结果与下列视频性能指标分开记录。所有运行沿用原测试阈值。

- 增加长分包和事件恢复用例前，一轮全量 CTest 中，Copa 在 1600 kbit/s 链路上分配 871 kbit/s，低于 950 kbit/s 门槛。相同二进制和门槛下全量复测 11/11 个目标通过，耗时 181.76 秒。
- 最终构建有一次执行环境中断，常规弱网用例耗时 372 秒，出现卡顿比例和排队丢包率超限。重新运行全量测试时，弱网套件在 96.10 秒内通过。该轮全量 10/11 个目标通过。未启用音频的 MoQ 视频 NewReno 在 600 kbit/s 瓶颈下实测出站 593.4 kbit/s，编码分配 722 kbit/s，超过 680 kbit/s 门槛。同一构建用 `ctest --test-dir build-audio --rerun-failed --output-on-failure` 单独复测，拥塞控制套件通过，耗时 63.40 秒。NewReno 出站 553.5 kbit/s，编码分配 464 kbit/s。此次波动尚未定位。
- 先前还记录过一次 MoQ 视频首帧 613.001 ms 超过 600 ms 门槛，单独复测为 104.6 ms。关闭音频、服务器和示例后，核心和动态库测试 2/2 通过。

## 固定版本对照

用 [WebRTC 提交 79ef3b14](https://webrtc.googlesource.com/src/+/79ef3b14fd91dba7942a932f453d57431f51a798/api/neteq/neteq.h) 和 Abseil 20260107.1 构建独立参考程序。上游对象仅链接进该程序。SDK 和参考程序使用相同版本的 libopus、相同的编码包和到达时间。参考构建脚本面向 Linux x86-64，依赖 GCC 的 C++20 支持、Ninja、curl、Python 3 和网络。SDK 本身仍使用 C++17。

```bash
python3 -m venv build-audio/venv
build-audio/venv/bin/python -m pip install numpy scipy pystoi
PATH="$PWD/build-audio/venv/bin:$PATH" cmake --build build-audio --target verify_neteq -j3

# 直接复用两个已构建的程序
OPENBLAS_NUM_THREADS=1 build-audio/venv/bin/python tests/compare_neteq.py \
  build-audio/neteq_reference build-audio/neteq_replay --extra-seed 12345 \
  --extra-seed 1 --save build-audio/neteq-results
```

`verify_neteq` 自动传入 SDK 使用的 Opus 源码目录和静态库路径。首次运行会独立构建固定提交。默认素材由系统 Flite 的 `libflite.so.1` 和 `libflite_cmu_us_slt.so.1` 本地合成，也可传 `--wave speech.wav` 指定单声道 16 位 PCM WAV。[对照脚本](../tests/compare_neteq.py)保存的每个 NPZ 包含两份逐拍矩阵，前四列依次为操作、目标延迟、播放时间戳、同步缓冲毫秒数，其余列是 PCM。回放程序用 −1 标记缺失的时间戳，零是回绕后有效的 RTP 时间。

完整套件须触发十种有效操作。每 10 ms 要求原始操作编号、播放时间戳和同步缓冲长度一致，目标延迟差不超过 10 ms，普通帧峰值误差不超过 2 LSB，信号处理帧信噪比至少 30 dB，噪声能量差不超过 3 dB，语音 STOI 差值绝对值不超过 0.02。不足 1 秒的短事件不计算 STOI。多声道以绝对差最大的声道判定。信号处理帧完全相同时误差能量为零。普通帧和信号处理帧按参考程序的操作分类，时间线分歧也会计入波形误差。比较失败时脚本返回 1，独立于常规 CTest。

八种载荷的基础轨迹使用 8.36 秒合成语音、20 ms 分包，主种子为 20261230，另外用 12345 和 1 对八种载荷各增加两条抖动轨迹。长轨迹从序列号 65500 和时间戳 0xffff0000 开始，覆盖两种回绕。双声道和六声道输入的各声道有不同的相位和幅度。可用 `--seed` 设置主种子，用 `--codecs Opus RED` 仅复测指定格式，或用 `--codecs Stretch ExpandMerge DTX CN DTMF` 检查短事件和指定操作。

**76/76 条轨迹通过**。原有 46 条与新增 30 条全部通过。共 69 条语音轨迹、5 条短事件轨迹和 2 条指定操作轨迹。完整数据见[逐条对照表](NETEQ_RESULTS.md)。

| 场景 | 覆盖 | 通过数 |
| --- | --- | --- |
| 启动 | 3 个包，6 拍 | 8/8 |
| 正常网络 | 无丢包且无额外延迟 | 8/8 |
| 突发丢包 | 每 64 包连续丢 6 包 | 8/8 |
| 抖动 | 额外延迟 0 至 60 ms，随机丢包 5%，三组种子 | 24/24 |
| 时钟漂移 | 每 65 包累积 10 ms 延迟 | 8/8 |
| RED 单包丢失 | 每 64 包丢一个包 | 1/1 |
| L16 分包 | 10、20、30、40、60、120 ms，正常及每 18 包丢一个包，各 1.6 秒 | 12/12 |
| 电话事件、舒适噪声及 DTX | DTMF、RFC 3389 CN、两者结束后恢复 L16，以及 Opus 静音后恢复传输 | 5/5 |
| 指定操作 | 周期信号的预扩展、加速、快速加速和连续扩展后合并 | 2/2 |

[自研 NetEq](../src/modules/audio_coding/neteq.cc)按包到达延迟和重排分布估计目标缓冲。[定点信号处理](../src/modules/audio_coding/neteq_dsp.cc)通过相关峰、逐声道线性预测、激励和衰减生成补偿波形。合并时按首声道对齐各声道，分开恢复增益。变速和合并后的剩余波形沿用上次写入模式，避免污染背景噪声估计。

- 全部播放块的操作、目标延迟、同步缓冲和 NetEq 播放时间戳相同。实测矩阵中的 PCM 逐点相同，含单字节 RFC 3389 静音描述符、噪声延续及恢复段。
- G.722 的 PCM 采样率为 RTP 时钟的两倍。`neteq_playout_timestamp` 复现上游 32 位内部计数回绕时的转换，`playout_timestamp` 以展开的 8 kHz RTP 时间保持播放连续。传输和同步使用连续时钟，回放脚本读取前者。`G722RtpClockStaysContinuousThroughWrap` 同时检查两个时钟。
- 测试覆盖十种有效操作和 30 种实际相邻操作组合。指定操作用例检查波形和后续状态，其余轨迹由两个程序各自决策。本次数据覆盖范围限于表列轨迹。未逐项核对上游全部统计字段、任意包序列、其他噪声谱参数和全部设备时钟条件。
