# RTC SDK 拥塞控制复核

2026-12-30 · Linux x86-64 · C++17 · 本地工作区

本次沿两条实际发送路径核对规范。WebRTC 侧覆盖 SDP 协商、编码器分配、RTP 发包、RTCP 反馈和 SCTP 数据通道。MoQ 侧覆盖 QUIC 确认、丢包检测、探测超时和内置控制器。原拥塞控制复核保留了性能门槛和接口签名。下述音频扩展随 SDK 2.0 引入，应用需要重新编译。

## 音频分配与弱网播放

- [引擎](../src/sdk/rtc_video_engine_impl.cc)向[音频管线](../src/modules/audio_coding/audio_pipeline.cc)传入可用带宽和丢包率。发送端用编码码率、RED 冗余和按每包 50 字节估计的开销预留预算，剩余带宽用于视频分层。Opus 在协商允许且预算低于 48 kbit/s 时可把分包时长调至 40 ms。该估计不能替代实际链路字节计数。
- [P2P 音频](../src/call/audio_transport.cc)使用独立的 RTP 序列号和 RTCP 统计，和视频共用 pacer 与传输序号。协商 RTX 后根据乱序等待、RTT 和截止时间估计选择 NACK。音频与视频的 RTP 时钟分别换算。
- [MoQ](../src/moq/moq_transport.cc) 为 Opus 指定优先级 4，优先发送数据报，必要时走独立子组流。音视频共享连接层的拥塞控制。优先级字段本身不能保证队列等待上限。
- [RFC 8834 §5.1.6](https://www.rfc-editor.org/rfc/rfc8834.html#section-5.1.6) 和 [RFC 5104 §4.2](https://www.rfc-editor.org/rfc/rfc5104.html#section-4.2) 的 TMMBR 接收路径已接入音视频发送队列。[限速器](../src/modules/congestion_controller/tmmbr.cc)按 SSRC 计算净载荷预算、处理多方边界和延后提速。`TmmbrTest` 的报文、边界、零码率及超时用例均通过。
- [NetEq 同轨迹回放](AUDIO.md#固定版本对照)逐拍记录丢包补偿、合并、加速和预扩展。此处的弱网结果与下文视频吞吐基准分别验收。

## WebRTC 视频发送

[RFC 8834 §7.1](https://www.rfc-editor.org/rfc/rfc8834.html#section-7.1) 要求 “WebRTC endpoints MUST implement the RTP circuit breaker algorithm that is described in [RFC8083].” 正常传输时，GoogCC 或 SCReAM 负责调速。极端拥塞时，两个控制器共用一套停发判断。

| 依据 | 复现或检查结果 | 修复和回归验证 |
| --- | --- | --- |
| [RFC 8834 §7.1](https://www.rfc-editor.org/rfc/rfc8834.html#section-7.1)、[RFC 9429 §5.10](https://www.rfc-editor.org/rfc/rfc9429.html#section-5.10) | 对端声明的带宽限制没有进入编码器分配和发包节奏。 | [SDP 解析](../src/pc/dtls_srtp_transport.cc)对单视频流取会话级 CT 和媒体级上限的较小值。视频段有 TIAS 时直接使用 bit/s，否则按 JSEP 换算 AS。AS 为 500 kbit/s 时得到 459000 bit/s。重新协商 60000、50000、0 bit/s 并切换控制器后，编码器回调逐一匹配。[REMB 草案 §2.1](https://datatracker.ietf.org/doc/html/draft-alvestrand-rmcat-remb-03#section-2.1) 的接收端估计低于本地编码下限时也能降速。 |
| [RFC 3550 §6.4.1](https://www.rfc-editor.org/rfc/rfc3550.html#section-6.4.1)、[RFC 8083 §4](https://www.rfc-editor.org/rfc/rfc8083.html#section-4) | 回退到 SR/RR 时使用 ICE 往返时延，没有利用报告中的 LSR 和 DLSR。 | 将 LSR 匹配到本端发送报告的单调时钟时间，减去接收端等待时长。连续 100、200 ms 两个样本得到 120 ms 平滑 RTT。无匹配、非正样本不更新。 |
| [RFC 8083 §4.1–4.5](https://www.rfc-editor.org/rfc/rfc8083.html#section-4.1)、[§5](https://www.rfc-editor.org/rfc/rfc8083.html#section-5) | 之前缺少持续异常时的 RTP 停发机制。 | 新增[发送端熔断器](../src/modules/congestion_controller/rtp_circuit_breaker.cc)。持续发包期间检查 RTCP 超时、扩展最高序号停滞、实际速率长期超过估算 TCP 吞吐量十倍。早期反馈只刷新控制路径活性。测试覆盖暂停、回绕、RTT 增长和按报告时长加权的丢包率。 |
| [GCC 草案 §6](https://datatracker.ietf.org/doc/html/draft-ietf-rmcat-gcc-02#section-6) | 初始 1000 kbit/s，旧吞吐估计 3000 kbit/s，丢失 5/20 包时码率仍为 1000 kbit/s。反馈沉默还会被当作丢包恢复。 | [GoogCC](../src/modules/congestion_controller/goog_cc/goog_cc_controller.cc)分别保存丢包和时延估计，取较小值并遵守接收端上限。每个统计区间按原始丢包率 p 更新一次丢包估计。低于 2% 增加 5%，2% 至 10% 保持，超过 10% 乘以 1 − p/2。样例降至 875 kbit/s，沉默 3 秒不回升。 |
| [GCC 草案 §5.5](https://datatracker.ietf.org/doc/html/draft-ietf-rmcat-gcc-02#section-5.5)、[§7](https://datatracker.ietf.org/doc/html/draft-ietf-rmcat-gcc-02#section-7) | 时延趋势正常且发送目标已受限时，窗口回推仍与更高的探测估计比较，误判过载。短暂的时延退避还会压低后续丢包估计。 | 窗口回推改用实际发送目标。回归样例中，时延估计 1500、有效上限 1000、确认吞吐约 898 kbit/s，维持 1000 kbit/s。回退到 RR 时清空逐包统计，从当前可用速率接续。 |
| [RFC 8298 §4.1.2.1](https://www.rfc-editor.org/rfc/rfc8298.html#section-4.1.2.1)、[§4.1.3](https://www.rfc-editor.org/rfc/rfc8298.html#section-4.1.3) | 一批反馈中同时收到确认和丢包，减窗后被同一批确认抵消，窗口达到 12170 字节。队列更新会延长 TWCC 有效期。 | [SCReAM](../src/modules/congestion_controller/scream/scream_controller.cc)先处理丢包事件，同一批不再增窗。测试样例窗口不超过 9668 字节，目标码率降至原值的 90%。只用实际 TWCC 到达时间决定何时回退 RR。 |
| [RFC 8836 §2](https://www.rfc-editor.org/rfc/rfc8836.html#section-2) | 满窗时探测可绕过在途限制，队列加速也可能突破协商上限。 | [发包队列](../src/modules/pacing/pacing_module.cc)对探测及填充同样检查窗口，过滤超限探测。8 kbit/s 时连续两个 1000 字节包间隔 1 秒。保留原有普通媒体包 60 ms 无反馈保活。 |

**逐包反馈**　SDK 以至少 20 包、至少 400 ms 合并 TWCC 反馈，首个区间从实际发送第一个包开始。时延检测仍逐批执行。保留低丢包时用主动探测加速带宽发现的策略。统计窗口、主动探测和窗口回推均为 SDK 的实现选择。

**运行行为**　[WebRTC 后端](../src/call/webrtc_p2p_backend.cc)触发熔断时清空发送队列，停止本端视频、RTX、FEC 和填充，编码器收到停用通知。后续提交视频帧返回 `RTC_ERR_NOT_CONNECTED`。反向视频、RTCP 和数据通道可以继续工作。切换控制器不会解除熔断，换对端或结束会话后重新建立连接会清除状态。

**参数选择**　当前一对一视频按每帧可调码率取 G = 1，按本端报告周期估计 Tdr = 1 秒。RTCP 超时按固定 Td = 5 秒的三倍计算。沿用发送端的 2 秒活动窗口区分连续发送和暂停。拥塞判定使用最近四帧的平均包长、最近十秒的最大帧间隔和简化 TCP 吞吐量公式。媒体是否可用取决于应用能容忍的延迟和损失，SDK 未额外设置统一的画质停发阈值。会话级 CT 在此处约束单视频发送路径，数据通道仍由 SCTP 独立控制。

## QUIC 与 MoQ

[RFC 9002 §6.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.2) 明确规定 “A PTO timer expiration event does not indicate packet loss and MUST NOT cause prior unacknowledged packets to be marked as lost.” 因此测试在两次超时前后分别检查发送包数、在途字节、丢包计数和拥塞窗口。

| 依据 | 修复和验证 |
| --- | --- |
| [RFC 9000 §19.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.3)、[RFC 9002 §5](https://www.rfc-editor.org/rfc/rfc9002.html#section-5) | [QUIC 传输层](../src/moq/asio_quic_transport.cc)编码全部保留的确认区间，消除保留 32 段却只报告 16 段的差异。最大确认包号必须是新确认的，且本次至少新确认一个需要确认的包，才采集 RTT。按握手状态处理确认延迟。 |
| [RFC 9002 §6.1–6.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.1)、[§7.5](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.5) | 初始 RTT 改为 333 ms，首次 Initial 探测超时为 999 ms。按包号空间选择最早到期的探测，共享指数退避。模拟全丢包时分别在 999、2997 ms 探测，原包保持在途。丢包检测采用包号差 3、时间门限为最新与平滑 RTT 较大者的 9/8，保留下限 1 ms。 |
| [RFC 9002 §7.2–7.3](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.2)、[§7.6.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.6.2) | 六个内置控制器统一初始窗口和持续拥塞最小窗口。最大数据报为 1500 字节时分别是 14720 和 3000 字节。连续丢包可跨多次检测，要求两端包均需要确认且发送前已有 RTT 样本，迟到的确认也能打断区间。NewReno 在同一事件后保留 6000 字节门限，消除重复减至 3000 字节的问题。 |
| [RFC 9438 §4.2–4.7](https://www.rfc-editor.org/rfc/rfc9438.html#section-4.2)、[RFC 9406 §4.2](https://www.rfc-editor.org/rfc/rfc9406.html#section-4.2) | [CUBIC](../src/moq/quic_congestion_control.cc)用当前曲线值选择增长区域，预测目标使用平滑 RTT，Reno 友好区直接采用估算窗口。样例确认后从 8400 增至 8490 字节，修复前只增至 8423。HyStart++ 在本次确认计入后切换阶段，按新 RTT 样本计数。 |
| [RFC 9000 §14.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1)、[RFC 9002 §7.7](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.7) | 握手、控制和数据包根据线上长度检查发送窗口。含填充的包计入在途，纯 ACK 在窗口或节奏预算耗尽时仍可发送。PTO 探测可超窗但需要记账。独立模拟握手后验证了 1200 字节的路径挑战和响应。 |

BBR 系列区分定时器丢包和新确认。只有丢包时不重复计入上一轮确认，BBRv2 仍处理丢包信号。回归样例在 1600 kbit/s 稳态一次报告 8 个包丢失后，估计值降至 1280 kbit/s。同轮后续丢包不再重复折减。

## SCTP 数据通道

[RFC 9260 §7.2.1](https://www.rfc-editor.org/rfc/rfc9260.html#section-7.2.1) 对重传超时后的发送约束是 “only one packet is allowed to be in flight until successful acknowledgement.” 这条约束同样适用于小于最大数据报长度的短消息。

[数据通道实现](../src/pc/sctp_data_channel.cc)按 [RFC 9260 §6.1](https://www.rfc-editor.org/rfc/rfc9260.html#section-6.1)、[§6.3](https://www.rfc-editor.org/rfc/rfc9260.html#section-6.3) 和 [§7.2](https://www.rfc-editor.org/rfc/rfc9260.html#section-7.2) 计入 DATA 块头和补齐字节。当前最大 SCTP 报文为 1160 字节，扣除公共头后 PMDCS 为 1148 字节。IPv4 和 IPv6 初始窗口分别为 4404、4344 字节。只在充分利用窗口且未处于快速恢复时增加窗口，空闲期间按完整 RTO 减窗，单批最多发送 4 包。

重复三次同一 SACK 曾触发多余重传。现在按新确认的最高 TSN 累计缺失报告，对端撤回选择性确认时恢复在途记账。T3 超时后窗口降至一个 PMDCS，未收到确认前只允许一个数据报在途。回归测试还检查了部分可靠传输时 FORWARD-TSN 的确认能恢复发送。保留 SDK 的实时链路定时参数，初始 RTO 为 200 ms，范围 60–2000 ms，与 [RFC 9260 §16](https://www.rfc-editor.org/rfc/rfc9260.html#section-16) 的通用建议值有差异。

## 规范边界和复核方法

GoogCC 参考 IETF 草案，线上使用 [TWCC 草案 §3](https://datatracker.ietf.org/doc/html/draft-holmer-rmcat-transport-wide-cc-extensions-01#section-3) 的 RTPFB FMT 15。[RFC 8888 §3.1](https://www.rfc-editor.org/rfc/rfc8888.html#section-3.1) 定义另一种 FMT 11 反馈格式。实验性 RFC 8298 描述的 SCReAM 在 SDK 中分别适配 TWCC 和 QUIC ACK，保留了无线链路的轻度丢包策略。BBR、BBRv2 和 Copa 使用 QUIC 的公共传输与恢复机制，算法细节不属于 RFC 9002 所定义的 NewReno。

[回归测试](../tests/rtc_rfc_regression_tests.cc)新增 23 个用例，另扩展了已有的发包节奏测试。全量测试还包括动态库、端到端、真实 UDP 瓶颈、弱网和示例程序。

```bash
cmake -S . -B build-rfc -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="-O2 -g1 -DNDEBUG" \
  -DRTC_BUILD_TESTS=ON -DRTC_BUILD_EXAMPLES=ON -DRTC_BUILD_SERVERS=ON \
  -DRTC_BUILD_SHARED_SDK=ON -DRTC_ENABLE_DCHECK=ON
cmake --build build-rfc --parallel 2
ctest --test-dir build-rfc --output-on-failure --timeout 300
```

### 全量测试结果

本轮在编译结束后单独运行 CTest，10/10 个目标通过，耗时 175.01 秒。GoogleTest 共 139 个用例，包括核心 107、动态库 2、端到端 23、真实 UDP 拥塞控制 5、弱网 2。另有 5 个示例自检通过。

| 使用原断言的场景 | 通过条件 | 全量实测 |
| --- | --- | --- |
| BBRv2，瓶颈从 1600 降至 600 kbit/s | 高带宽阶段分配 ≥ 950，低带宽阶段 ≤ 680 kbit/s | 分配 1254 → 496 kbit/s，瓶颈出站 1272.9 → 593.3 kbit/s |
| WebRTC GoogCC，1800 kbit/s，配置 8% 随机丢包 | 分配 750–1750 kbit/s，恢复解码帧数 > 35 | 1122 kbit/s，75 帧，实际丢包 9.8% |
| MoQ，150 kbit/s，RTT 120 ms，配置 5% 丢包 | 送达率 > 60%，自致尾丢 < 5% | 送达率 75.3%，自致尾丢 0.0% |

### 带宽骤降时的排队延迟

[真实 UDP 测试](../tests/rtc_real_cc_benchmark_test.cc)将瓶颈从 2800 kbit/s 降到 550 kbit/s，持续 1.5 秒，再恢复至 2600 kbit/s。码率为各阶段后段的编码器平均分配，排队延迟由转发器在降速阶段统计。

| 传输方式与算法 | 降速前 / 降速后 / 恢复后分配（kbit/s） | 排队 P50 / P95（ms） |
| --- | ---: | ---: |
| WebRTC GoogCC | 1855 / 880 / 1871 | 360.7 / 584.2 |
| WebRTC SCReAM | 1940 / 436 / 1562 | 47.1 / 264.4 |
| MoQ BBRv1 | 2492 / 515 / 1964 | 482.9 / 536.8 |
| MoQ SCReAM | 1859 / 420 / 1403 | 27.7 / 114.9 |

这次骤降时，GoogCC 的平均分配仍高于 550 kbit/s，队列积压明显。两条路径上的 SCReAM 排队延迟较低，恢复后的分配也较低。对延迟敏感的图传应用可优先实测 SCReAM。本次未更改 SDK 默认算法。

### 补充复现

24 项新增或扩展的专项测试连续复跑 10 轮，240 次全部通过。启用 AddressSanitizer、泄漏检测和 UndefinedBehaviorSanitizer 后，核心、动态库、端到端三组共 132 个用例全部通过，耗时 11.74 秒。

- 在真实 UDP 瓶颈测试中单独复跑 8% 随机丢包场景。修正窗口回推前有 3/5 次低于 750 kbit/s。分离丢包和时延估计后仍有 2/6 次仅为 748 kbit/s。首个统计窗口从首包发送开始计时后，6/6 次通过，分配 1056–1179 kbit/s，解码 74–78 帧。模拟链路从 3000 降至 1000 kbit/s 时，估计值从 2910 降至 948 kbit/s，低带宽阶段实际发包约 990 kbit/s。
- 使用本机 UDP 转发器连接两个 SDK 实例，握手完成后只丢弃反向 RTCP。共拦截 314 个 RTCP 包，发送端在首个带标记的媒体包发出约 15.05 秒后拒绝新视频帧，返回 `RTC_ERR_NOT_CONNECTED`。
- QUIC 模拟时钟下，握手完成后的连续七次探测间隔为 51、102、204、408、815、1630、3260 ms。该场景已采集 RTT，与连接开始时尚无样本的 999 ms 超时分开验证。
- 弱网数据会受丢包位置和调度时机影响。150 kbit/s、120 ms RTT、5% 丢包的 MoQ 场景在中间两轮全量测试中分别为 59.09% 和 50.70%，低于 60% 的帧送达率门槛。首次失败后单独复跑 8 次为 75.3%–91.0%，后续再跑 5 次为 77.5%–90.9%。另一次并发编译时，BBRv2 和 GoogCC 编码分配均值分别为 936 和 608 kbit/s，低于各自的 950 和 750 kbit/s 门槛。BBRv2 单独复跑 5 次达标，高带宽阶段分配为 1209–1438 kbit/s，低带宽阶段为 341–538 kbit/s。上述记录保留用于复查波动，未降低断言门槛。
