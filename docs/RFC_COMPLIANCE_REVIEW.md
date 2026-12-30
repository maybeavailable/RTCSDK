# RTC SDK 协议复核与修复记录

2026-12-29 · Linux x86-64 · `main` 的 `4faf3b8` 加本地工作区修改

## 2.0 音频增补

2026 年 12 月 30 日复核 SDK 2.0 的音频传输。范围为 P2P 单音频媒体段、与视频共用 BUNDLE 的音频、原生 MoQ 和 MoQ 经 WebTransport。设备采集和播放由应用负责，未引入 3A。音频回归用例见[音频测试](../tests/rtc_audio_tests.cc)和[协议回归测试](../tests/rtc_rfc_regression_tests.cc)。下文原有的接口与计数结论保留原复核时点。

| 规范与条款 | 实现 | 本机验收证据 |
| --- | --- | --- |
| [RFC 7874 §3](https://www.rfc-editor.org/rfc/rfc7874.html#section-3)、[RFC 3551 §4](https://www.rfc-editor.org/rfc/rfc3551.html#section-4) | [载荷](../src/modules/audio_coding/audio_codec.cc)支持 Opus、PCMA、PCMU、G.722、网络字节序 L16。区分 G.722 的 8 kHz 时间戳与 16 kHz PCM。 | `CodecRoundTrip`、`G722RtpClockStaysContinuousThroughWrap`、`P2pG722` 和固定上游回放均通过。 |
| [RFC 7587 §4](https://www.rfc-editor.org/rfc/rfc7587.html#section-4)、[§7.1](https://www.rfc-editor.org/rfc/rfc7587.html#section-7.1) | [SDP](../src/pc/audio_sdp.cc)使用 `opus/48000/2`，区分两个方向的接收参数，限制单声道、播放带宽及平均码率。支持 CBR、FEC、DTX 和分包时长，回答时去除未知参数。 | `OpusPreferencesAndAudioLevelDirection` 检查对端要求的单声道、8 kHz、24 kbit/s、10 ms。20 个实际 Opus 包均为窄带单声道，每包 30 字节。另有 `OpusInbandFecAndPlc` 和 `OpusDtxAndResume`。 |
| [RFC 3389 §3](https://www.rfc-editor.org/rfc/rfc3389.html#section-3)、[RFC 2198 §3](https://www.rfc-editor.org/rfc/rfc2198.html#section-3) | 非 Opus 编码可协商与 RTP 时钟匹配的 CN。按 [RFC 3389 §3.2](https://www.rfc-editor.org/rfc/rfc3389.html#section-3.2) 的步长换算反射系数，拒绝保留索引 255。Opus 使用内置静音机制。RED 解析时间偏移和块长度，先提交主块，完整原包优先于冗余。 | `NonOpusComfortNoiseClocks` 验证 PCMU、PCMA、G.722、L16。`ComfortNoiseDtmfAndRed`、`P2pBundleRed` 和八条 RED 回放轨迹通过。L16 补充回放覆盖 10 至 120 ms 分包及丢包恢复。 |
| [RFC 4733 §2.4](https://www.rfc-editor.org/rfc/rfc4733.html#section-2.4)、[§2.5.1](https://www.rfc-editor.org/rfc/rfc4733.html#section-2.5.1) | 发送事件取 0 至 15 与对端声明的交集。长按按 65535 个时钟单位分段，仅首包置 M 位，最终段结束置 E 位。[接收端](../src/modules/audio_coding/neteq.cc)保留相位，合并时长并丢弃重复末包。 | `LongDtmfSegmentationAndReassembly` 在 8、16、32、48 kHz 下验证 8 秒按键、时间戳回绕、分段及去重。纯音频和混合会话均收到按键回调。 |
| [RFC 6464 §3–4](https://www.rfc-editor.org/rfc/rfc6464.html#section-3)、[RFC 6904](https://www.rfc-editor.org/rfc/rfc6904.html)、[RFC 8285](https://www.rfc-editor.org/rfc/rfc8285.html) | [扩展协商](../src/pc/dtls_srtp_transport.cc)支持加密的音频电平、扩展方向和 `vad=off`。关闭时不使用 V 位。 | `PayloadsExtensionsAndSenderClock` 以扩展 ID 17 验证双字节扩展、MID 和电平。`OpusPreferencesAndAudioLevelDirection` 检查关闭 V 位的协商。未单独比对第三方生成的加密电平密文。 |
| [RFC 3550 §6](https://www.rfc-editor.org/rfc/rfc3550.html#section-6)、[RFC 4585 §6.2.1](https://www.rfc-editor.org/rfc/rfc4585.html#section-6.2.1)、[RFC 4588 §4](https://www.rfc-editor.org/rfc/rfc4588.html#section-4)、[RFC 8834 §6.1](https://www.rfc-editor.org/rfc/rfc8834.html#section-6.1) | [音频 RTP 与 RTCP](../src/call/audio_transport.cc)维护 SSRC 及序号，按到达顺序更新抖动，生成 SR、RR、SDES，按 RTT 和播放截止时间选择 NACK。RTX 使用独立 SSRC 和原始序号。 | `PayloadsExtensionsAndSenderClock` 验证报告时钟和时间戳回绕。`CodecNegotiationAndMalformedPackets` 验证 RTX 的 apt 和时钟匹配。`P2pAudioOnly` 与 `P2pBundleRed` 验证收发。 |
| [RFC 8834 §5.1.6](https://www.rfc-editor.org/rfc/rfc8834.html#section-5.1.6)、[RFC 5104 §4.2](https://www.rfc-editor.org/rfc/rfc5104.html#section-4.2) | [报文](../src/modules/rtp_rtcp/rtcp_packets.cc)支持 RTPFB 的 FMT 3、4。[限速器](../src/modules/congestion_controller/tmmbr.cc)计算按 SSRC 的约束边界，回送 TMMBN，处理 BYE 和五个报告间隔的超时。放宽前保留旧约束。 | `TmmbrTest` 三项通过。包括固定字节向量、畸形报文、多个所有者、按包开销、零码率、延后提速和超时。不主动发起 TMMBR，尚未与第三方限速发送者联测。 |

Chromium 实测 P2P、WebTransport 和 WebSocket 桥接的非静音输出。MoQ 两条承载使用项目采用的草案和[自定义 Opus 对象](AUDIO.md#协议与互通范围)，RTP 反馈规则仅用于 P2P。协议表列出实测项，未覆盖所有可选参数排列、异构网关或设备。NetEq 的[逐拍对照](NETEQ_RESULTS.md)独立验收。

## 修复后复核

**下列 20 组已复现的问题均已修复，并按原场景复核。** 本次增加 10 个自动化测试，包含 [9 个核心用例](../tests/rtc_rfc_regression_tests.cc#L543) 和 [1 个 ICE 集成用例](../tests/rtc_e2e_integration_tests.cc#L1738)。SDK 对外头文件接口和性能断言阈值均未改变。

| 原编号 | 实现位置 | 修复后的观测 |
| --- | --- | --- |
| 1–2 | [Offer 和 Answer 校验](../src/call/webrtc_p2p_backend.cc#L641) | 缺段、错类型、未发出 Offer 就接收 Answer 均返回 `RTC_ERR_PROTOCOL`。被拒绝的媒体段仍保留在原位置，端口为 0。会话级 `sendonly` 对应 `recvonly`，媒体段可以覆盖会话方向 |
| 3–4 | [BUNDLE 与传输属性](../src/pc/dtls_srtp_transport.cc#L1024) | 无 BUNDLE 的 Offer 不会在 Answer 中新增分组。初始 Offer 中的数据通道使用端口 0 和 `bundle-only`。双段仅有一组 ICE 凭据，Answer 不含 `a=rtcp:`。仅支持复用的视频协商缺少 `rtcp-mux` 时失败 |
| 5–6 | [扩展方向](../src/pc/dtls_srtp_transport.cc#L971)和[本地 SDP](../src/call/webrtc_p2p_backend.cc#L511) | 仅提供 NACK 时只回答 NACK。扩展方向按收发分别应用。三份 Answer 版本为 2、3、4。独立连接的 CNAME 不同。携带或省略 `tls-id` 的 Offer 均已检查 |
| 7–10 | [候选归属](../src/call/webrtc_p2p_backend.cc#L141)、[收集](../src/p2p/stun_turn_ice.cc#L990)和[中继权限](../src/p2p/stun_turn_ice.cc#L1398) | 本机 4 次回调全部匹配 `chat/1`，无回环主机候选。STUN 和 TURN 首次重传分别约 553 和 538 毫秒。暂扣权限和绑定请求约 600 毫秒，未出现提前发送，放行后中继转发成功 |
| 11–12 | [SCTP 关闭](../src/pc/sctp_data_channel.cc#L2384)和[DCEP 上限](../src/pc/sctp_data_channel.cc#L377) | 收到 SHUTDOWN 后拒绝新消息，完成在途数据确认后发送 ACK，超时重发并在 COMPLETE 后停止。对端上限为 16 字节时拒绝 17 字节的 OPEN，未发包 |
| 13 | [WebSocket 关闭](../src/signaling/wss_signaling_client.cc#L86) | WS 和 WSS 服务端均收到正常关闭码 1000 和不支持二进制帧的关闭码 1003。WSS 客户端开启证书和主机地址校验 |
| 14–16 | [空闲计时](../src/moq/asio_quic_transport.cc#L4710)、[路径响应](../src/moq/asio_quic_transport.cc#L5118)和[PTO](../src/moq/asio_quic_transport.cc#L4460) | 模拟时钟下第 29 秒首次发送，1.1 秒后连接仍有效。再次发送未延长空闲期限。PATH_RESPONSE 所在数据报为 1200 字节。PTO 间隔依次为 51、102、203、405、809、1618、3236 毫秒 |
| 17–19 | [SETTINGS](../src/moq/http3_webtransport.cc#L3751)和[关键流、GOAWAY](../src/moq/http3_webtransport.cc#L715) | CONNECT 先到会等待 SETTINGS，禁用数据报时不建会话，启用后返回 200 并发送一次。重复 QPACK 流报 `0x103`，关键流关闭报 `0x104`，递增 GOAWAY 报 `0x108` |
| 20 | [MoQ 客户端 SETUP](../src/moq/moq_transport.cc#L3339) | 按项目采用的 draft-17，服务端发来 PATH 时以 `0x08` 关闭，发来 AUTHORITY 时以 `0x19` 关闭 |

### 独立实现互通

| 对端 | 实测结果 |
| --- | --- |
| Chromium 159.0.8154.6 | 浏览器发起 Offer 后，采样记录显示已收到并解码 3 帧 16×16 H.264 图像，DataChannel 回显成功。导出的 C++17 动态库发起 Offer 时，成功应用浏览器 Answer 并收到 `ACK:SDK_PING` |
| Firefox 158.0 | 当前环境未提供匹配的 H.264 编码能力，拒绝视频段后 DataChannel 仍正常连接并回显 |
| aiortc 1.15.0 | 多网卡下两端选中同一候选对。两次运行均收到中文回显，各解码 3 帧 H.264 |
| aioquic 1.10.0 | 同一连接两次 GET 均返回 200。WebTransport 对未获许可的 Origin 返回 403，对获许可的 Origin 返回 200 |

互通时发现，部分对端逐段读取 ICE 和 DTLS 参数。按 [RFC 9429 §5.2.1](https://www.rfc-editor.org/rfc/rfc9429.html#section-5.2.1) 和 [§5.3.1](https://www.rfc-editor.org/rfc/rfc9429.html#section-5.3.1)，双段共用传输时将可继承的 [ICE 凭据](https://www.rfc-editor.org/rfc/rfc8839.html#section-5.4)、[指纹](https://www.rfc-editor.org/rfc/rfc8122.html#section-5)和 [setup](https://www.rfc-editor.org/rfc/rfc4145.html#section-4) 各写一次，放在会话级。候选和 `tls-id` 仍在代表段。接收端按实际选中的代表段读取候选，避免跨传输混用。批量加入候选时按 [RFC 8445 §6.1.4.2](https://www.rfc-editor.org/rfc/rfc8445.html#section-6.1.4.2) 调度检查。

Chromium 和 FFmpeg 还检测到两个示例共用的 H.264 SPS 错误声明存在 VUI 参数。已修正 [WebRTC 示例](../examples/browser_webrtc_p2p_gateway_demo.cc#L155)和 [MoQ 示例](../examples/browser_moq_player_demo.cc#L811)的测试帧。浏览器视频实测使用 WebRTC 网关。

### 验证范围

最终全量 CTest **10/10 通过**，耗时 176.39 秒。5 个 GoogleTest 目标合计 116 个用例，其中核心 84 个、动态库 2 个、端到端 23 个、真实拥塞控制 5 个、弱网 2 个。另有 5 个示例自检通过。修复期间首轮全量运行也通过了全部 10 个目标，耗时 174.26 秒。修复前出现过拥塞控制指标波动，详见文末的历史记录。

```bash
cmake --build build-rfc --parallel 2
ctest --test-dir build-rfc --output-on-failure --timeout 300
```

本机 `build-rfc/fix-review/` 下的 `after-final.log` 记录专项复现，`interop-status.log` 记录独立实现互通，`full-final.log` 记录全量运行。同一目录的 `offer.log` 和 `wss.log` 分别记录动态库发起连接与加密信令的检查。补充脚本及日志依赖本机构建目录，由 Git 忽略。QUIC 计时测试使用模拟时钟，TURN 使用本机 UDP 转发器。结论仅覆盖所列场景，尚未逐条验证完整协议族、全部浏览器版本、硬件平台和公网 NAT 环境。

---

## 修复前的审查记录

以下保留问题复现步骤、原始数据和对应的协议条款。文中涉及的实现行为、建议和测试失败均为修复前的观测。优先级按互通影响排序。范围包括 [README](../README.md) 描述的 WebRTC P2P、信令和 MoQ 传输关键路径。

### 修复前重点问题

| 场景 | 本次观测 | 修复后的验收条件 |
| --- | --- | --- |
| 协商媒体段和方向 | 2 段 Offer 对应 1 段 Answer 仍成功。会话级只发送被答成双向 | 更新传输状态前拒绝不匹配的 Answer。方向遵循会话继承与媒体段覆盖规则 |
| 数据通道单独生效 | 有效段是 `chat`，索引 1。6 次候选回调均未指向它 | 回调与信令消息使用候选实际所属的 MID 和索引 |
| TURN 权限请求晚到 | 首个 Send Indication 在权限生效前已发出，中继没有转发 | 首次使用中继检查对端时，先确认目标 IP 已有有效权限 |
| SCTP 关闭 | 发送 SHUTDOWN ACK 后仍可发出新 DATA | 收到 SHUTDOWN 后拒绝新增用户消息，完成在途数据处理和关闭握手 |
| QUIC 低频发送 | 空闲近 29 秒后发出数据，约 1.1 秒后本端超时 | 上次成功接收后的首次需确认发送重新启动空闲计时 |
| WebTransport 建连 | 客户端 SETTINGS 尚未到达，服务端已回 200 并向 QUIC 递交数据报 | 等待已协商的能力，覆盖控制流和请求流两种到达顺序 |

## WebRTC 协商（修复前）

### 1. 接受了缺少媒体段的 Answer

[RFC 3264 §6](https://www.rfc-editor.org/rfc/rfc3264.html#section-6) 原文为 “For each "m=" line in the offer, there MUST be a corresponding "m=" line in the answer.” 拒绝一段应保留对应行，并将端口设为 0。[RFC 9429 §5.8.3](https://www.rfc-editor.org/rfc/rfc9429.html#section-5.8.3) 对 JSEP 接收端进一步要求逐位置校验数量、媒体类型和协议，失败时停止处理并返回错误。

通过 `CreateLocalOffer` 生成视频和数据两个媒体段，让另一个实例生成 Answer，再删除整个 `m=application` 并同步移除 BUNDLE 中对应的 MID。`SetRemoteDescription("answer", ...)` 返回 `RTC_OK`。现有[生成 Answer 的代码](../src/call/webrtc_p2p_backend.cc)会保留拒绝段，但[接收端校验](../src/call/webrtc_p2p_backend.cc)没有对照[待应答的本地 Offer](../src/call/webrtc_p2p_backend.cc)。建议保存其有序媒体段摘要，在修改 ICE 和媒体状态前比对。回归时同时验证缺段、换序和合法端口 0。

### 2. 会话级媒体方向未继承

同一份 H.264 Offer 只改 `a=sendonly` 的位置。放在首个 `m=` 前会得到 `a=sendrecv`，放进视频段则正确得到 `a=recvonly`。[RFC 8866 §6.7](https://www.rfc-editor.org/rfc/rfc8866.html#section-6.7) 规定媒体段没有显式方向时继承会话方向。[RFC 3264 §6.1](https://www.rfc-editor.org/rfc/rfc3264.html#section-6.1) 将只发送 Offer 对应的 Answer 限定为 `recvonly` 或 `inactive`。

[解析器](../src/pc/dtls_srtp_transport.cc)直接将新段初始化为双向，[方向分支](../src/pc/dtls_srtp_transport.cc)只在有当前视频段时生效。这个值还会传入[发送许可判断](../src/call/webrtc_p2p_backend.cc)。应保存会话方向作为新段默认值，允许媒体级属性覆盖。

### 3. BUNDLE 分组和传输属性位置不符合协商阶段

| 输入 | 实际输出 | 对应规则 |
| --- | --- | --- |
| 单视频 Offer 无 BUNDLE | Answer 新增 `a=group:BUNDLE v` | [RFC 9143 §7.3](https://www.rfc-editor.org/rfc/rfc9143.html#section-7.3) 限制 Answer 只能接受 Offer 中已有的组及成员 |
| 默认双段初始 Offer | 两段均无 `bundle-only`，两次使用相同的 `ice-ufrag` 和同一套 ICE 参数 | [RFC 9143 §10](https://www.rfc-editor.org/rfc/rfc9143.html#section-10) 要求初始组内各非 `bundle-only` 段具备独立的 ICE 属性 |
| 双段 BUNDLE Answer | `a=group:BUNDLE 0 1`，两段均有媒体级 ICE 凭据，视频段还有 `a=rtcp:9 IN IP4 0.0.0.0` | [§7.1.3](https://www.rfc-editor.org/rfc/rfc9143.html#section-7.1.3) 和 [§10](https://www.rfc-editor.org/rfc/rfc9143.html#section-10) 将这类 ICE 属性限定在组内代表传输的段。[§9.3.1.2](https://www.rfc-editor.org/rfc/rfc9143.html#section-9.3.1.2) 禁止 Answer 的组内段携带 `a=rtcp` |

[序列化逻辑](../src/pc/dtls_srtp_transport.cc)从所有选中段拼出分组，[数据](../src/pc/dtls_srtp_transport.cc)和[视频](../src/pc/dtls_srtp_transport.cc)分别写出相同传输属性。建议显式记录对端分组、组内代表段和协商阶段。仅支持单一传输时按 `bundle-only` 规则生成额外段，无法独立承载的段按协议拒绝。

### 4. 未协商也启用 RTP/RTCP 复用

删去单视频、无 BUNDLE 的 Offer 中的 `a=rtcp-mux` 后仍返回成功，Answer 自动写入该行。[RTP 和 RTCP 发送](../src/pc/dtls_srtp_transport.cc)使用同一传输，[序列化](../src/pc/dtls_srtp_transport.cc)固定声明复用。[RFC 8834 §4.5](https://www.rfc-editor.org/rfc/rfc8834.html#section-4.5) 明确要求先协商复用。按 [RFC 9429 §5.8.3](https://www.rfc-editor.org/rfc/rfc9429.html#section-5.8.3) 的 `require` 策略，应拒绝缺少该属性的 RTP 描述。

本地初始 Offer 也未带 `rtcp-mux-only`。如果要声明仅支持复用，应依 [RFC 8858 §4.2](https://www.rfc-editor.org/rfc/rfc8858.html#section-4.2) 同时声明 `rtcp-mux` 和 `rtcp-mux-only`。后续协商和 BUNDLE 需分别处理。

### 5. 反馈能力和 RTP 扩展方向被扩大

- **RTCP 反馈**　仅提供 `a=rtcp-fb:96 nack`，Answer 返回 5 项，额外包含 `goog-remb`、`transport-cc`、`ccm fir` 和 `nack pli`。[RFC 4585 §4.2](https://www.rfc-editor.org/rfc/rfc4585.html#section-4.2) 明确规定 “The answerer MUST NOT add feedback parameters to the media description”。[固定输出](../src/pc/dtls_srtp_transport.cc)应改为按负载类型及通配符取交集，[运行时反馈发送](../src/call/webrtc_p2p_backend.cc)也应受协商结果约束。本次直接验证了 SDP 输出。
- **RTP 扩展**　双向视频中的 `a=extmap:3/sendonly …/abs-send-time` 被答成无方向的 `a=extmap:3 …`，继承为双向。[解析](../src/pc/dtls_srtp_transport.cc)丢弃斜杠后内容，[输出](../src/pc/dtls_srtp_transport.cc)只写 ID 和 URI。按 [RFC 8285 §7](https://www.rfc-editor.org/rfc/rfc8285.html#section-7)，接受接收该扩展应回答 `/recvonly`，不使用时应移除或按条件置为 `/inactive`。

### 6. 重协商版本和连接标识

| 检查项 | 本次观测及位置 | 应有行为 |
| --- | --- | --- |
| JSEP Answer 版本 | 对同一会话依次输入版本 2 的 `sendonly` 和版本 3 的 `recvonly`。本地 Answer 方向发生变化，`o=` 的会话 ID 不变，版本都为 1。[构造描述](../src/call/webrtc_p2p_backend.cc)读取版本，[应答路径](../src/call/webrtc_p2p_backend.cc)未递增 | [RFC 9429 §5.3.2](https://www.rfc-editor.org/rfc/rfc9429.html#section-5.3.2) 要求本地 Answer 内容改变时递增本地版本 |
| DTLS 关联标识 | 默认初始 Offer 中 `a=tls-id` 数为 0。对端初始 Offer 已给出有效的 `tls-id`，本地 Answer 仍为 0。[SDP 生成](../src/pc/dtls_srtp_transport.cc)只写指纹与角色 | [RFC 8842 §5.2](https://www.rfc-editor.org/rfc/rfc8842.html#section-5.2) 和 [§5.3](https://www.rfc-editor.org/rfc/rfc8842.html#section-5.3) 要求新关联生成本地唯一值。若对端 Offer 未携带该字段，Answer **不得**自行补入。这里只验证了字段，未验证实际重建行为 |
| RTCP CNAME | 两个独立默认实例均输出 `cname:local_peer`。[SDP](../src/call/webrtc_p2p_backend.cc) 和 [RTCP 初始化](../src/call/webrtc_p2p_backend.cc)取业务 peer ID | [RFC 8834 §4.9](https://www.rfc-editor.org/rfc/rfc8834.html#section-4.9) 要求每个 PeerConnection 生成短期唯一 CNAME，仅允许显式请求的同源复用。连接内 SDP 与 [SDES](../src/call/webrtc_p2p_backend.cc) 应使用同一值 |

## ICE 与 TURN（修复前）

### 7. Trickle ICE 候选指向错误媒体段

构造首段为端口 0 的音频、次段为 `mid:chat` 的数据通道。Answer 保留两段并接受数据通道。6 次 `OnLocalIceCandidate` 回调中，匹配 `chat/1` 的次数为 0，首个回调是 `0/0`。[回调和信令 JSON](../src/call/webrtc_p2p_backend.cc)均取视频 MID 并固定索引为 0，[数据 MID](../src/call/webrtc_p2p_backend.cc)另行保存。

按 [RFC 9429 §3.5.2.1](https://www.rfc-editor.org/rfc/rfc9429.html#section-3.5.2.1)，接收端优先用 MID 定位，缺少 MID 时使用从 0 开始的索引。当前结果可能让浏览器无法归属候选。建议从最终本地描述中取得实际承载 ICE 的段，BUNDLE 情况使用组内代表段。此处验证了 SDK 回调，未在浏览器执行 `addIceCandidate`。

### 8. 收集主机候选时包含回环地址

默认 Offer 的 `a=candidate` 行中查到两条回环候选，统计排除了 `o=` 中的地址。[接口遍历](../src/p2p/stun_turn_ice.cc)检查了 `IFF_UP`，没有排除 `IFF_LOOPBACK`。[无候选时的分支](../src/p2p/stun_turn_ice.cc)还会手动补入回环地址。[RFC 8445 §5.1.1.1](https://www.rfc-editor.org/rfc/rfc8445.html#section-5.1.1.1) 明确禁止把回环接口地址作为候选。应同时处理两个入口。可保留测试中显式使用本地回环服务的能力。

### 9. ICE 收集阶段的重传过早

[RFC 8445 §14.3](https://www.rfc-editor.org/rfc/rfc8445.html#section-14.3) 原文为 “Agents MUST NOT use an RTO value smaller than 500 ms.” 该节允许选用其他计算方法，仍有 500 ms 下限。

将本机 UDP 接收端配置为不响应的 STUN 或 TURN 服务器，比较同一事务 ID 的前两包。两次运行中 STUN Binding 间隔分别为 **292.138 ms、307.776 ms**，TURN Allocate 间隔分别为 **299.680 ms、291.692 ms**。[STUN](../src/p2p/stun_turn_ice.cc) 和 [TURN](../src/p2p/stun_turn_ice.cc) 都从 `250 ms` 开始退避。应将收集阶段的下限与[连通性检查](../src/p2p/stun_turn_ice.cc)统一，并复查收集总超时与服务切换时机。

### 10. TURN 权限请求晚到时首个中继检查包被丢弃

在本机用 SDK 的 ICE 客户端和内置 TURN 服务完成一次分配。UDP 转发器只暂存发往服务端的 CreatePermission 和 ChannelBind，模拟这两个请求晚于数据包到达。客户端通过[中继发送连通性检查](../src/p2p/stun_turn_ice.cc)，首个 Send Indication 已到达转发器并交给 TURN 服务。60 ms 后服务端仍有 1 个有效分配，转发计数为 0。放行两个请求后，后续检查使转发计数增至 1。

[RFC 8445 §7.2.1](https://www.rfc-editor.org/rfc/rfc8445.html#section-7.2.1) 和 [RFC 8656 §11.1](https://www.rfc-editor.org/rfc/rfc8656.html#section-11.1) 要求先为目标 IP 建立权限。[中继服务端](../src/server/stun_turn_relay_server.cc)会依 [RFC 8656 §11.2](https://www.rfc-editor.org/rfc/rfc8656.html#section-11.2) 丢弃没有权限的消息。问题在[客户端发送路径](../src/p2p/stun_turn_ice.cc)，它发起权限创建后就可以立即发 Send Indication。建议复用[成功响应记录的权限](../src/p2p/stun_turn_ice.cc)，首次建立权限时推迟该候选对的检查。已有有效 IP 权限时无需等待 ChannelBind 完成。

## DataChannel 与信令（修复前）

### 11. SCTP 发出 SHUTDOWN ACK 后继续接受新消息

[RFC 9260 §4](https://www.rfc-editor.org/rfc/rfc9260.html#section-4) 状态图注 5 和 7 禁止在 SHUTDOWN-RECEIVED 和 SHUTDOWN-ACK-SENT 状态接受新的发送请求。[§9.2](https://www.rfc-editor.org/rfc/rfc9260.html#section-9.2) 还规定如何处理累计确认、未完成的数据和关闭握手。

两端使用 SDK 的 `SctpDataChannelManager` 完成握手。无在途 DATA 时，向客户端交付有效的 SHUTDOWN。客户端回了类型 8 的 SHUTDOWN ACK，`IsAssociationEstablished()` 仍为真。随后发送 1 字节，`SendData` 返回 0，实际输出类型 0 的 DATA。

[处理分支](../src/pc/sctp_data_channel.cc)仅回 ACK，[关联状态](../src/pc/sctp_data_channel.h)缺少关闭阶段。建议收到 SHUTDOWN 即停止接受新数据，处理累计确认并等已发数据全部确认，再发 ACK，启动 T2 并等待 SHUTDOWN COMPLETE。回归测试需区分整条 SCTP 关联关闭和单个数据流重置。

### 12. DCEP 建连消息绕过对端的消息大小限制

把管理器的远端 `max-message-size` 设置为 16。发送 17 字节普通数据返回 `-1`。另建标签为 `abcde`、协议为空的带内通道时，从实际 SCTP DATA 取到 PPID 50、消息类型 3，用户消息长度为 17 字节，即 12 字节固定头加 5 字节标签。

[RFC 8841 §6.1](https://www.rfc-editor.org/rfc/rfc8841.html#section-6.1) 限制完整 SCTP 用户消息的长度，分片不能改变该限制。[RFC 8832 §5.1](https://www.rfc-editor.org/rfc/rfc8832.html#section-5.1) 和 [§6](https://www.rfc-editor.org/rfc/rfc8832.html#section-6) 定义了 DCEP OPEN 的格式与传递方式。[普通发送](../src/pc/sctp_data_channel.cc)已有检查，[DCEP OPEN](../src/pc/sctp_data_channel.cc)直接入队。建议复用有效上限检查，并让[创建路径](../src/pc/sctp_data_channel.cc)在 OPEN 无法发出时返回失败。

### 13. WebSocket 主动关闭跳过关闭握手

使用本机 Boost.Beast 服务端完成真实 `ws://` 握手，分别执行两种操作。

| 场景 | 线上观测 | RFC 6455 规定 |
| --- | --- | --- |
| 健康连接上主动调用 `Close()` | 服务端读到 EOF，没有 Close 帧 | [§7.3](https://www.rfc-editor.org/rfc/rfc6455.html#section-7.3) 规定正常关闭启动握手。[§7.1.2](https://www.rfc-editor.org/rfc/rfc6455.html#section-7.1.2) 要求 “an endpoint MUST send a Close control frame” |
| 文本信令连接收到二进制帧 | 客户端本地关闭回调为 1003，服务端仍只收到 EOF | [§7.1.7](https://www.rfc-editor.org/rfc/rfc6455.html#section-7.1.7) 建议已建立的连接在可行时先发带适当状态码的 Close，属于 SHOULD |

[主动关闭](../src/signaling/wss_signaling_client.cc)和[二进制帧失败路径](../src/signaling/wss_signaling_client.cc)都进入[直接取消并关闭底层连接的逻辑](../src/signaling/wss_signaling_client.cc)。建议复用 Beast 的异步关闭，在握手完成或超时后清理。底层已经断开时可直接回收，避免阻塞信令队列。WSS 使用相同清理分支，本次只对明文 WS 做了收发实测。

## QUIC（修复前）

以下三项在内存中运行 SDK 的两个 `QuicSessionCore`，使用 `SimulatedClock` 完成握手并转交实际生成的数据报。时间为模拟时钟观测值，未以系统调度时延推算。

### 14. 恢复发送后仍按最后收包时间超时

双方握手成功，待发送队列为空。按 30 秒空闲超时配置，客户端在最近一次收包约 29 秒后首次发送一个 DATAGRAM，返回 0 且确有数据报输出。不交付回包，再推进 1.1 秒，客户端以 `-110` 关闭。

[RFC 9000 §10.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-10.1) 规定成功处理对端包会重启空闲计时。此后首次发送需要确认的包也应重启计时，连续发送不能无限延长超时。[定时器](../src/moq/asio_quic_transport.cc)只比较 `last_rx_time_`，[发送路径](../src/moq/asio_quic_transport.cc)更新的是最近一次需要确认的发送时间。修复时应记录本轮首次有效发送，保留有效超时至少为当前 PTO 三倍的要求。

### 15. PATH_RESPONSE 数据报只有 43 字节

在已建立的路径上，让服务端发出 1200 字节的 PATH_CHALLENGE 数据报。客户端只回一个 **43 字节**的数据报，服务端成功解析到一次 PATH_RESPONSE。[RFC 9000 §8.2.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.2.2) 规定携带响应的 UDP 数据报至少为 1200 字节，超过防放大额度时禁止扩充。本例由已建立连接的客户端响应，未触发该例外。

[响应组包](../src/moq/asio_quic_transport.cc)写入帧后，[正常发包](../src/moq/asio_quic_transport.cc)未指定最小长度。建议复用[现有填充逻辑](../src/moq/asio_quic_transport.cc)，按最终 UDP 数据报长度验收。当前测试证明响应偏小，尚未测量真实路径迁移成功率。

### 16. 连续探测超时的退避过早停止

握手后服务端发送一个 DATAGRAM，随后不向它交付任何 ACK，每 1 ms 推进定时器。观测到相邻探测间隔依次为 `51、102、203、405、809、1618、2000、2000 ms`。

[RFC 9002 §6.2.1](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.2.1) 规定每次 PTO 到期继续增加退避，使周期翻倍。[当前计算](../src/moq/asio_quic_transport.cc)将指数限制为 6，并将周期上限设为 `max(2000 ms, base)`。在此例中后续探测过密。建议按规定持续退避，只在满足确认条件时复位，并与空闲超时联测。

## HTTP/3 和 WebTransport（修复前）

### 17. 双方完成 SETTINGS 协商前可发送 HTTP 数据报

[RFC 9297 §2.1.1](https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1.1) 原文为 “QUIC DATAGRAM frames MUST NOT be sent until the SETTINGS_H3_DATAGRAM setting has been both sent and received with a value of 1.”

在新连接上启动 SDK 的 HTTP/3 服务端，使用模拟 QUIC 传输记录其调用。让 WebTransport 扩展 CONNECT 请求与客户端 SETTINGS 按不同顺序到达。未使用 0-RTT。

| 到达 CONNECT 时的客户端状态 | HTTP 状态 | 业务连接回调 | `SendDatagram` 返回 | 向模拟 QUIC 递交次数 |
| --- | --- | --- | --- | --- |
| 还未收到 SETTINGS | 200 | 已触发 | 0 | 1 |
| SETTINGS 禁用 H3_DATAGRAM | 200 | 已触发 | -7 | 0 |
| SETTINGS 启用 H3_DATAGRAM | 200 | 已触发 | 0 | 1 |

[会话创建](../src/moq/http3_webtransport.cc)使用 `!peer_settings_received_ || peer_settings_.h3_datagram`，让未收到设置的会话通过[数据报发送检查](../src/moq/http3_webtransport.cc)。这里验证到 QUIC 接口边界，未抓取真实 UDP 包。应默认禁用，等双方设置确认后才允许发送。

**草案层面**　项目指定的 [WebTransport over HTTP/3 draft-14 §7.1](https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-14#section-7.1) 还要求在处理或发送 WebTransport 流量前等到对端 SETTINGS。建议在请求先到时暂缓确认会话，再按协商能力决定结果。[现有 Origin 测试](../tests/rtc_rfc_regression_tests.cc)未注入 SETTINGS 就期待 200，修复时需补齐该前置步骤，并单独验证请求先到的情况。

### 18. 未处理 QPACK 关键流的重复与关闭

分别向 HTTP/3 服务端投递类型 `0x02` 和 `0x03` 的单向流。在独立连接中测试首条流带 FIN，以及在流 2 后再次用流 6 创建同类型流。四种情况均未收到预期的连接错误。

[RFC 9204 §4.2](https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2) 允许只使用静态表的端点省略自己不需要的流。接收端仍须识别对端的编码流和解码流，重复创建应报 `H3_STREAM_CREATION_ERROR (0x103)`，关闭已建立的关键流应报 `H3_CLOSED_CRITICAL_STREAM (0x104)`。[单向流分派](../src/moq/http3_webtransport.cc)目前将它们归入[忽略分支](../src/moq/http3_webtransport.cc)。可以复用控制流的唯一性和关闭检查。

### 19. 接受递增的 GOAWAY 标识符

在客户端控制流上依次交付空 SETTINGS 与两帧 GOAWAY，Push ID 从 1 升至 2。输入字节为 `00 04 00 07 01 01 07 01 02`。[服务端控制帧处理](../src/moq/http3_webtransport.cc)没有记录上次收到的 ID，未发出连接错误。[RFC 9114 §5.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2) 要求后续标识符不能增加，收到更大值时必须报 `H3_ID_ERROR (0x108)`。建议同时验证相等和递减时允许继续处理。

## 原生 MoQ 草案（修复前）

### 20. 客户端接受了服务端不得发送的 SETUP 选项

本项只按 [MoQ Transport draft-17 §9.4.1.1](https://datatracker.ietf.org/doc/html/draft-ietf-moq-transport-17#section-9.4.1.1) 和 [§9.4.1.2](https://datatracker.ietf.org/doc/html/draft-ietf-moq-transport-17#section-9.4.1.2) 判断。原生 QUIC 客户端收到服务端 SETUP 中的 `AUTHORITY` 或 `PATH`，应分别以 `INVALID_AUTHORITY (0x19)` 或 `INVALID_PATH (0x08)` 关闭会话。

用模拟传输分别向客户端交付上述两种 SETUP，均未关闭。再递交第二次 SETUP 时均能观察到已有的重复检查返回 `0x03`。[处理分支](../src/moq/moq_transport.cc)在检查重复后直接标记对端已完成 SETUP 并释放待处理流量。应先按角色及使用的传输检查已知选项，保留对未知可扩展选项的兼容处理。

## 修复前测试结果和复核方法

修复前构建成功。全量 CTest 用时 173.91 秒，**10 个目标通过 9 个**。核心、动态库、端到端、弱网及 5 个示例自检均通过。唯一失败的目标为 `RtcRealCongestionControlTests`，其中失败的是 MoQ 真实瓶颈用例。随后只复跑该用例两次。

| 运行 | 结果 | 与[测试阈值](../tests/rtc_real_cc_benchmark_test.cc)对照 |
| --- | --- | --- |
| 全量运行 | 失败 | SCReAM 在 600 kbps 阶段的编码分配为 715 kbps，高于 680。实际瓶颈出站为 569.7 kbps |
| 第一次单独复跑 | 失败 | BBRv2 在 1600 kbps 阶段的编码分配为 937 kbps，低于 950。SCReAM 低带宽阶段为 520 kbps |
| 第二次单独复跑 | 通过 | SCReAM 低带宽阶段为 674 kbps，BBRv2 高带宽阶段为 1359 kbps |

三次结果显示性能断言存在波动。编码分配与真实出站是不同指标，这些数据不足以判定违反 RFC，也无法归因到上述协议偏差。

```bash
cmake --build build-rfc --parallel 2
ctest --test-dir build-rfc --output-on-failure --timeout 300
build-rfc/rtc_real_cc_benchmark_test \
  --gtest_filter='RtcRealCongestionControlTest.MoqSimulcastAndAllFiveQuicCongestionControllersRealBottleneck'
```

本机的 `build-rfc/rfc-review-20261229/` 保存了临时检查程序、`observed-first.log`、`observed.log`、`ctest.log` 和两次性能复跑日志。可在当前工作区运行 `bash build-rfc/rfc-review-20261229/run.sh` 输出各项观测值。脚本复用了仓库的测试对象和本地静态库，QUIC 检查直接引入实现文件以调用内部会话类。这些检查未注册进 CTest，构建目录由 Git 忽略，清理该目录会移除它们。
