# RTCSDK 拥塞控制与 NetEq 专项审查报告

2026-12-30 · Linux x86-64 · `main` · `4faf3b8bf38ba85c8002f765208e96c6513c93cf` 加本地工作区修改

## 结论

**最先需要关注的是发送上限和反馈统计。** 纯音频会话可以超过对端声明的上限，视频限速又可能让共享队列中的音频一起停发。零码率 TMMBR 的所有者在静默 5.19 秒后就被移除，6.81 秒后音频恢复发送。音频 RTX 恢复成功还会让主流报告少算丢包。这些现象分别影响发送预算、限速持续时间和拥塞控制的输入。

**NetEq 的主要差异出现在迟到包和冗余块的到达历史。** [原有 76 条轨迹](NETEQ_RESULTS.md)全部通过，补充矩阵中有 5 条超过项目阈值。两条 RED 轨迹的播放时间戳分别有 761 拍和 490 拍不同。每条失败轨迹只移除一个指定包或冗余块，两端就能重新对齐，详见[逐包对照](#逐包对照)。

本报告补充[拥塞控制复核](CONGESTION_CONTROL_RFC_REVIEW.md)和[协议复核与修复记录](RFC_COMPLIANCE_REVIEW.md)。范围包括 WebRTC P2P 的 SDP、RTP、RTCP、音频播放与 SCTP，以及 MoQ 使用的 QUIC 路径管理。行号对应含未提交音频代码的工作区。只检出上述提交无法重建本次环境。RFC 9429 作为 WebRTC 会话描述处理的 JSEP 对照依据，偏差按相应使用场景判定。本轮仅记录审查结果，保留原实现、公共 API 和测试阈值。

[拥塞控制与反馈](#拥塞控制与反馈) · [音频协议边界](#音频与-neteq-的协议边界) · [固定版 NetEq 对照](#固定版-webrtc-neteq-对照) · [回放命令](#回放复现命令) · [验证记录](#验证记录与判定边界)

| 标记 | 含义 |
| --- | --- |
| P1 | 可能突破限速、误判拥塞或中断媒体发送 |
| P2 | 协议状态、信令或互操作性偏差 |
| 联测 | 通过本机独立接收端或双路径 UDP 转发器观察实际传输 |
| 组件 | 在仓库外调用当前实现，观察统计、序列化结果或控制器状态。未向仓库加入测试程序 |
| 静态 | 依据代码路径判断。结论中单列仍未直接观察的部分 |

优先级表示影响程度。强制要求、建议和兼容性风险分别按条款标注。NetEq 操作选择、目标延迟及波形一致性采用项目自己的验收规则。

## 拥塞控制与反馈

### P1 · 音频上限被忽略，视频上限影响共享队列

[RFC 8834 §7.1](https://www.rfc-editor.org/rfc/rfc8834.html#section-7.1) 要求发送方遵守对端声明的带宽上限。[RFC 9429 §5.10](https://www.rfc-editor.org/rfc/rfc9429.html#section-5.10) 定义会话级 CT 总预算和媒体级限制。同一媒体段优先使用 TIAS，缺省时按 `AS × 950 − 16000` 换算为 bit/s。媒体级 CT 应忽略。

在[示例网关](../examples/browser_webrtc_p2p_gateway_demo.cc#L406)与 aiortc 1.15.0 之间建立单向音频连接。每行重新建立会话，接收端按首、末 RTP 包到达的单调时钟间隔计算码率，只累计首包至倒数第二包的载荷字节。下表为单次样本，未计 RTP、SRTP、UDP 和 IP 开销。

| 联测输入 | 应用上限 | 观测时长 | 实收载荷速率 |
| --- | ---: | ---: | ---: |
| PCMU，音频段 `b=TIAS:12000` | 12,000 bit/s | 7.923 s | **50,246 bit/s** |
| PCMU，音频段 `b=AS:32` | 14,400 bit/s | 4.902 s | **48,050 bit/s** |
| PCMU，会话级 `b=CT:12` | 总计 12,000 bit/s | 2.894 s | **47,321 bit/s** |
| Opus，音频段 `b=TIAS:6000` | 6,000 bit/s | 4.909 s | **11,228 bit/s** |
| Opus，音频段 `b=TIAS:0` | 0 bit/s | 4.943 s | **11,151 bit/s** |

**重复性。** 运行下方脚本复核，三种 PCMU 条件分别收到 47,579、50,527 和 48,674 bit/s。Opus 使用周期性测试音与静音，6,000 bit/s 条件下的另外四次测量为 5,986、11,130、6,985 和 7,219 bit/s。其中一次低于上限。改为零上限，三次分别收到 7,474、11,099 和 11,151 bit/s。判据是有无突破限制，复核时无需匹配表内的具体速率。

<details>
<summary>展开运行五组纯音频限速联测</summary>

在仓库根目录使用已安装 aiortc 1.15.0 的 Python。命令自动启动和停止示例进程，耗时约 25 秒。[示例网关](../examples/browser_webrtc_p2p_gateway_demo.cc#L243-L259)监听所有 IPv4 接口的临时端口，测试客户端只访问本机。输出依次为编码、上限、包数、首末包间隔（秒）和载荷速率（bit/s）。不足两包时只列包数和连接状态。

```bash
python3 -B - <<'PY'
import asyncio, re, subprocess, time, urllib.request
from aiortc import RTCConfiguration, RTCPeerConnection, RTCRtpReceiver, RTCSessionDescription

async def measure(url, codec, limit):
    pc = RTCPeerConnection(RTCConfiguration(iceServers=[]))
    try:
        tr = pc.addTransceiver('audio', direction='recvonly')
        codecs = RTCRtpReceiver.getCapabilities('audio').codecs
        tr.setCodecPreferences([c for c in codecs if c.mimeType.lower() == 'audio/'+codec])
        packets = []
        receive = tr.receiver._handle_rtp_packet
        async def observe(packet, arrival_time_ms):
            packets.append((time.monotonic(), len(packet.payload)))
            await receive(packet, arrival_time_ms)
        tr.receiver._handle_rtp_packet = observe
        await pc.setLocalDescription(await pc.createOffer())
        sdp = pc.localDescription.sdp
        pos = sdp.index('t=') if limit.startswith('CT:') else sdp.index('a=recvonly')
        offer = (sdp[:pos] + 'b=' + limit + '\r\n' + sdp[pos:]).encode()
        req = urllib.request.Request(url, offer, {'Content-Type': 'application/sdp'})
        with urllib.request.urlopen(req, timeout=5) as response:
            answer = response.read().decode()
        await pc.setRemoteDescription(RTCSessionDescription(answer, 'answer'))
        await asyncio.sleep(5)
        if len(packets) < 2:
            print(codec, limit, len(packets), pc.connectionState)
            return
        span = packets[-1][0] - packets[0][0]
        print(codec, limit, len(packets), round(span, 3), round(8*sum(n for _, n in packets[:-1])/span))
    finally:
        await pc.close()

with subprocess.Popen(['build-audio/rtc_example_browser_p2p', '0'], text=True,
                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as server:
    try:
        line = next(x for x in server.stdout if 'listening at' in x)
        url = re.search(r'http://127\.0\.0\.1:\d+/', line).group() + 'api/offer'
        for limit in ['TIAS:12000', 'AS:32', 'CT:12']:
            asyncio.run(measure(url, 'pcmu', limit))
        for limit in ['TIAS:6000', 'TIAS:0']:
            asyncio.run(measure(url, 'opus', limit))
    finally:
        server.terminate()
PY
```

</details>

[音频段解析](../src/pc/dtls_srtp_transport.cc#L1629-L1689)会清空 `cur_scratch`，TIAS 和 AS 只写到视频临时状态。[媒体选择](../src/pc/dtls_srtp_transport.cc#L1921-L1943)在音频分支提前返回到下一轮，CT 也只赋给视频。[后端](../src/call/webrtc_p2p_backend.cc#L892-L928)在纯音频场景保留无限上限。[音频配置](../src/call/audio_transport.cc#L39-L53)会应用 TMMBR，未补上 SDP 预算。[现有带宽测试](../tests/rtc_rfc_regression_tests.cc#L1131-L1174)主要覆盖视频。

**反向对照。** 协商 PCMU 和 H.264，两个媒体段使用同一 BUNDLE。只在视频段加入 `b=TIAS:0`，连接成功后 3 秒内收到音频 0 包，去掉该行后收到 113 包。[共享 pacer 配置](../src/call/webrtc_p2p_backend.cc#L2844-L2856)继承视频上限，[零速率分支](../src/modules/pacing/pacing_module.cc#L608-L611)停止整个队列。该结果说明媒体预算相互影响。RFC 没有规定必须发送的最低音频包数。

复现时两个 BUNDLE 组别均只在 aiortc 应用 Answer 前给第二个媒体段补上 `a=rtcp-mux`，以适配其逐段校验。SDK 收到的 Offer 不做此处理。[RFC 9143 §9.3.1.2](https://www.rfc-editor.org/rfc/rfc9143.html#section-9.3.1.2) 规定 Answer 中该属性的放置位置。纯音频四组不需要此适配。

### P1 · TMMBR 所有者提前超时

[RFC 8834 §5.1.6](https://www.rfc-editor.org/rfc/rfc8834.html#section-5.1.6) 要求发送方遵守针对自身 SSRC 的 TMMBR。[RFC 5104 §4.2.1.2](https://www.rfc-editor.org/rfc/rfc5104.html#section-4.2.1.2) 将所有者离会判断关联到 RTP 参与者超时。[RFC 8108 §7.1.4](https://www.rfc-editor.org/rfc/rfc8108.html#section-7.1.4) 要求使用 `5 × Td`，计算参与者超时时取 `Tmin = 5 s`。没有 BYE 或其他离会信号时，至少需要 25 秒无活动。[RFC 5104 §3.5.4](https://www.rfc-editor.org/rfc/rfc5104.html#section-3.5.4) 另规定，提高限速前应从发出 TMMBN 起至少等待两倍最长已知 RTT 加按 AVPF 计算的再次发送 TMMBR 所需时间。

1. 联测中协商 PCMU 和 `a=rtcp-fb:0 ccm tmmbr`。收到媒体后，用独立 SSRC 7 发送复合 RTCP，包含 RR、CNAME 和 RTPFB FMT 3。FCI 指向实际音频 SSRC，码率与开销都为零。
2. SSRC 7 随后停止所有 RTP/RTCP，不发送 BYE。普通接收端用自己的 SSRC 继续报告。观察 TMMBN 所有者集合和音频包到达时间。
3. SDK 立即回送包含 7 的 TMMBN，**5.19 秒**后回送空集合，**6.81 秒**后恢复音频。此时所有者尚未达到参与者超时。

[Tmmbr::Update](../src/modules/congestion_controller/tmmbr.cc#L54-L82)硬编码 5 秒，放宽前另等两倍 RTT 加 1 秒。[调用方](../src/call/webrtc_p2p_backend.cc#L2888-L2902)取多个 RTT 来源的最大值。固定加 1 秒无法反映不同的 AVPF 等待时间，这部分仅经静态核查。[ZeroRateAndOwnerTimeout](../tests/rtc_rfc_regression_tests.cc#L102-L119)在模拟时刻 6 秒刷新所有者，11 秒期望空集合，13 秒期望允许发送。该测试通过恰好说明当前断言沿用了过短的超时。在相同输入下，参与者超时最早应在模拟时刻 31 秒发生。

### P1 · RTCP 调度与熔断窗口使用固定周期

**调度联测。** [RFC 8834 §4.1](https://www.rfc-editor.org/rfc/rfc8834.html#section-4.1) 要求支持 RTCP 带宽分配、成员规模调整、随机化与定时器重议。[RFC 9429 §5.10](https://www.rfc-editor.org/rfc/rfc9429.html#section-5.10) 指定按 RFC 3556 处理 RS 和 RR。[RFC 3556 §2](https://www.rfc-editor.org/rfc/rfc3556.html#section-2) 的 RS 和 RR 单位为 bit/s。单发送者、单接收者的音频段同时设置 `b=RS:256` 和 `b=RR:256`。观察到 7 个 64 字节 SR+SDES，首尾相隔 6.105 秒，按 6 个间隔计约 503 bit/s，已超过发送者份额 256 bit/s。该样本用于说明现象，长期调度能力还需结合代码判断。

[带宽解析](../src/pc/dtls_srtp_transport.cc#L1674-L1689)没有应用 RS/RR。[定期报告](../src/call/webrtc_p2p_backend.cc#L2982-L2988)按 1000 ms 触发，[TWCC](../src/call/webrtc_p2p_backend.cc#L3103-L3113)另用 25/40 ms 或包数阈值，[NACK 和 PLI](../src/call/webrtc_p2p_backend.cc#L3161-L3213)直接组合发送。在上述路径中未见 [RFC 4585 §3.5](https://www.rfc-editor.org/rfc/rfc4585.html#section-3.5) 的统一调度与早期反馈后重排。

**熔断器组件对照。** [RFC 8083 §4.2](https://www.rfc-editor.org/rfc/rfc8083.html#section-4.2) 和 [§4.3](https://www.rfc-editor.org/rfc/rfc8083.html#section-4.3) 使用接收端确定性报告间隔的估计值 Tdr。启用限制常规报告频率的 `T_rr_interval` 时，计算拥塞窗口长度须使用二者较大值。[实现](../src/modules/congestion_controller/rtp_circuit_breaker.cc#L11-L14)固定使用 1 秒，影响[媒体超时](../src/modules/congestion_controller/rtp_circuit_breaker.cc#L93-L112)和[拥塞判断](../src/modules/congestion_controller/rtp_circuit_breaker.cc#L127-L155)。

用 `OnMediaPacket` 每 20 ms 输入 1000 字节，RTP 时钟 90 kHz，RTT 400 ms。自 0 秒起调用 `OnReport`，最高序号持续递增，`fraction_lost=128`。报告间隔分别为 1、2 秒时，均在第 4 个完整间隔触发拥塞，即第 4、8 秒。取 G=1、Td=5 秒，若有效 Tdr 分别为 1、2 秒，公式给出 4、3 个间隔。单独改变到达间隔不能证明协商的 Tdr，缺少参数传递为静态结论。此项与 [§4.1](https://www.rfc-editor.org/rfc/rfc8083.html#section-4.1) 的反向路径超时及 TMMBR 参与者超时分别判定。

### P1 · RTX 与主流的 RTCP 统计没有分离

[RFC 4588 §6.1](https://www.rfc-editor.org/rfc/rfc4588.html#section-6.1) 和 [§6.2](https://www.rfc-editor.org/rfc/rfc4588.html#section-6.2) 要求在 SSRC 复用场景分别报告主流和重传流。主流丢包统计反映该 SSRC 实际接收情况，解码前恢复成功不能抵消线上丢包。

- **发送联测。** 协商 PCMU PT 0、`a=rtcp-fb:0 nack`、`a=rtpmap:115 rtx/8000`、`a=fmtp:115 apt=0`。按 Answer 的 FID 区分两个 SSRC。每 300 ms 对最近一个主包发送一次 Generic NACK，连续 16 次。约 5.3 秒内收到主流 200 包、RTX 16 包，SR 分别为 5 份和 0 份。[出队统计](../src/call/webrtc_p2p_backend.cc#L2015-L2033)只为主流累计 SR 字段，[音频报告](../src/call/audio_transport.cc#L224-L260)只用主 SSRC。
- **接收组件。** 用 [ReceiveAudio](../src/call/audio_transport.cc#L120-L164) 接收 SSRC 21 的 PCMU 包，序号 100、102，时间戳 0、320，到达时刻 1000、1040 ms。实验组在 1060 ms 用 [BuildRtxPacket](../src/modules/rtp_rtcp/rtp_packet_history.cc#L102-L125) 送入 SSRC 22、PT 115、序号 200、原序号 101、时间戳 160 的 RTX。两组都在 1100 ms 调用 `AudioReport`，在 `SendRtcp` 入口解析已序列化的首次 RR。

| 输入 | RR 报告块 | 主流累计丢包 | 主流 fraction_lost | 主流 jitter，8 kHz 时钟单位 |
| --- | --- | ---: | ---: | ---: |
| 只收 100、102 | 仅 21 | 1 | 85 | 0 |
| 再收 RTX，实际 | 仅 21 | **0** | **0** | **20** |
| 再收 RTX，期望 | 21 和 22 分列 | 1 | 85 | 0 |

[接收分支](../src/call/audio_transport.cc#L120-L126)解包后递归调用同一入口，重新累计主流接收包数和到达抖动。[RR 计算](../src/call/audio_transport.cc#L227-L245)因此把原先的 `floor(256 / 3) = 85` 降为零。本例观察的是报告序列化结果，未经过 SRTP 网络发送。

### P1 · PR-SCTP 放弃消息时跳过快速恢复

[RFC 7496 §3.1](https://www.rfc-editor.org/rfc/rfc7496.html#section-3.1) 要求耗尽重传次数后放弃消息，同时仍执行拥塞响应。[RFC 9260 §7.2.4](https://www.rfc-editor.org/rfc/rfc9260.html#section-7.2.4) 规定，尚未进入快速恢复时，第三次有效缺失报告应触发窗口和慢启动阈值调整。 [§7.2.3](https://www.rfc-editor.org/rfc/rfc9260.html#section-7.2.3) 的建议公式为 `ssthresh = max(cwnd / 2, 4 × PMDCS)`，再令 `cwnd = ssthresh`。

**组件复现。** 复用 [SctpWireTest 的双端模拟时钟和握手](../tests/rtc_rfc_regression_tests.cc#L1265-L1288)，协商 PR-SCTP，测试时将发送窗口设为 12,000 字节，初始 ssthresh 为 131,072 字节。连续发送四条独立的 1000 字节消息。丢弃首条，每隔 5 ms 按序投递其余消息及对应 SACK，使每份 SACK 都新确认一个更高 TSN。仅改变 `max_retransmits`。

| 允许重传次数 | 第三份 SACK 后发送 | cwnd | ssthresh | 进入快速恢复 |
| ---: | --- | ---: | ---: | --- |
| 0 | FORWARD-TSN | **12,000** | **131,072** | 否 |
| 1 | 重传 DATA | 6,000 | 6,000 | 是 |

两组都检测到了丢失，按本例参数都应减至 6,000 字节。[缺失报告处理](../src/pc/sctp_data_channel.cc#L2576-L2594)只在尚有重传次数时设置 `fast_rtx_triggered`。[减窗分支](../src/pc/sctp_data_channel.cc#L2637-L2644)依赖该标志，[放弃消息分支](../src/pc/sctp_data_channel.cc#L1414-L1452)没有补做拥塞响应。重复投递同一份 SACK 不满足本例条件。

### P1 · QUIC 跨 IP 迁移沿用旧窗口和 RTT 状态

[RFC 9000 §9.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-9.4) 要求确认新 IP 后立即重置新路径的拥塞控制器和 RTT 估计器，并隔离旧路径发出的包。仅对端端口改变时允许保留状态。

**联测拓扑。** 在本机启动 [AsioQuicServer 和 AsioQuicClientEngine](../src/moq/asio_quic_transport.h#L345-L466)，ALPN 取 `moqt-17`，服务端使用内置 NewReno。UDP 转发器向客户端保持一个固定端点，向服务端分别绑定 A（`127.0.0.1`）和 B（`127.0.0.2`）。先经 A 完成握手和 96,000 字节单向流传输，待在途字节归零。随后从 B 转发同一连接的客户端数据，不更换服务端会话。

1. 客户端发 600 字节 DATAGRAM，观察 B 出口上的 1200 字节路径挑战和响应。验证后从服务端发 257 字节应用数据，确认实际出口为 B，客户端成功收到。
2. 读取服务端 `GetCongestionSnapshot()`。本次初始 cwnd 为 12,000 字节，预热后为 **64,066**，换 IP 后仍为 **64,066**，最小 RTT 仍为 186 µs。仅更换端口的对照组保持原窗口，符合允许的例外。
3. 独立复测时，先暂存 B 的验证响应，服务端向仍有效的 A 发送 700 字节应用数据，在转发器留住该数据报。先交付验证响应，确认对端已切换到 B，再放行 A 的旧数据。一次无额外探测干扰的样本中，新到的一个 ACK 让服务端在途字节从 732 降为 0，`latest_rtt` 从 15,030 变为 28,745 µs。旧包的确认仍触发了新路径的 RTT 更新。

[路径确认](../src/moq/asio_quic_transport.cc#L6640-L6680)只替换端点并清理待迁移状态。[ACK 处理](../src/moq/asio_quic_transport.cc#L4214-L4245)和 [RTT 更新](../src/moq/asio_quic_transport.cc#L4300-L4363)继续使用同一组已发送包与估计值。窗口的绝对数值受调度影响，复核时比较同一连接迁移前后的状态。

### P2 · QUIC 路径响应出口与 MTU 验证

沿用上述双路径环境，每个场景新建连接。转发器记录方向和 UDP 载荷长度，帧类型结合 SDK 的发送入口判定。

| 规范 | 输入及实测 | 代码定位 |
| --- | --- | --- |
| [RFC 9000 §8.2.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.2.2) 要求从收到挑战的路径发回响应 | 保持 A 为活动路径，用客户端 [SendPathChallengeProbe](../src/moq/asio_quic_transport.cc#L2057-L2069) 经 B 发出只含挑战和填充的 1200 字节数据报。服务端首个 1200 字节响应发往 **A**，预期为 B | [接收队列](../src/moq/asio_quic_transport.cc#L4163-L4173)只保存 8 字节挑战值。[构造响应](../src/moq/asio_quic_transport.cc#L5166-L5178)时没有来源端点，[发送出口](../src/moq/asio_quic_transport.cc#L6632-L6638)默认选当前对端 |
| [RFC 9000 §8.2.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.2.3) 要求短挑战验证地址后追加足够大的探测 | 从 B 发 32 字节应用数据，线上为 63 字节。服务端首次挑战 38 字节，收到 1200 字节响应。继续观察 2.5 秒并验证后续数据走 B，未见服务端追加至少 1200 字节的挑战 | [探测尺寸和确认处理](../src/moq/asio_quic_transport.cc#L6662-L6680)允许首次受防放大预算限制，确认后直接清除迁移状态，未保留后续 MTU 验证任务 |

首个短探测在预算不足时允许发送。收到响应的一方可以接受从任意路径返回的有效响应，响应发送方仍须选择挑战的来源路径。

**地址验证与保留窗口应分别判定。** [RFC 9000 §1.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-1.2) 定义的地址包含 UDP 端口。[§9.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-9.3) 要求接受迁移时启动新路径验证，近期见过的地址可以跳过。[§9.3.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-9.3.3) 还要求对原活动路径发送挑战。下面两项依据代码静态判定。

- 用同一 IP 上本连接从未使用的端口发送包号更高的非探测包。检查[接收回调](../src/moq/asio_quic_transport.cc#L2233-L2238)和[同 IP 分支](../src/moq/asio_quic_transport.cc#L6640-L6649)。实现直接切换端口，未判断该端点近期是否出现，也未向新端口发起挑战。仅换端口可以保留拥塞窗口，地址验证仍受 §9.3 约束。
- 跨 IP 时在 [SendPathChallengeProbe 调用点](../src/moq/asio_quic_transport.cc#L6651-L6669)记录目标端点。[出口选择](../src/moq/asio_quic_transport.cc#L6631-L6638)只把迁移挑战发向 B，未见向原活动路径 A 发送配对挑战的调用。

## 音频与 NetEq 的协议边界

### P2 · 音频 RTP、RTCP 和 SDP

| 条款与预期 | 复现与结果 | 实现位置 |
| --- | --- | --- |
| [RFC 3551 §4.1](https://www.rfc-editor.org/rfc/rfc3551.html#section-4.1) 和 [RFC 7587 §4.1](https://www.rfc-editor.org/rfc/rfc7587.html#section-4.1) 要求未启用静音抑制时音频 M 位为 0 | 联测关闭 DTX，连续发送[周期性测试音和静音 PCM](../examples/demo_audio.h#L11-L27)。PCMU 和 Opus 从静音切回测试音时均出现 M=1。相邻序号差 1，时间戳分别递增 160 和 960，符合连续 20 ms 发包 | [编码](../src/modules/audio_coding/audio_pipeline.cc#L145-L155)按电平跨越阈值置位，[发包](../src/call/audio_transport.cc#L83-L88)直接使用该值 |
| [RFC 3550 §6.4](https://www.rfc-editor.org/rfc/rfc3550.html#section-6.4) 按最近两个报告间隔内是否发过 RTP 选择 SR 或 RR | 复用零码率 TMMBR 联测，音频持续停发，在约 2.83、3.84、4.86 和 5.88 秒仍收到该 SSRC 的 SR。超过两个报告间隔后应切换到 RR | [AudioReport](../src/call/audio_transport.cc#L246-L260)仅检查历史发送时间是否有效 |
| [RFC 3550 §6.4.1](https://www.rfc-editor.org/rfc/rfc3550.html#section-6.4.1) 规定某源在整个报告间隔内发出的包全丢时，不为该源生成接收报告块 | 在上述 RTX 两组组件实验中，首份 RR 后模拟下一秒所有主包丢失。2100 ms 再调用 `AudioReport`，两组仍有 SSRC 21 的块，最高序号 102、区间丢包比例 0。2120 ms 送入 103，3100 ms 的块恢复更新。这里检查报告块的有无，不能把无新样本解释成零丢包 | [音频](../src/call/audio_transport.cc#L227-L245)只检查历史最高序号是否存在。[视频](../src/call/webrtc_p2p_backend.cc#L2996-L3049)也在没有新包时追加报告块，视频结论仅经静态核查 |
| [RFC 9429 §5.10](https://www.rfc-editor.org/rfc/rfc9429.html#section-5.10) 要求 RTX 引用缺失的主 PT 时报错。已提供但本地不支持的主 PT 另行处理 | 联测在 `m=audio` 仅列 0、115，添加 `a=rtcp-fb:0 nack`、`a=rtpmap:115 rtx/8000` 和 `a=fmtp:115 apt=110`。网关返回 HTTP 200 并接受 PCMU，静默移除 RTX。只改为 `apt=0` 后成功协商两个 PT | [匹配 apt](../src/pc/audio_sdp.cc#L239-L244)和[重建 PT 列表](../src/pc/audio_sdp.cc#L267-L281)未报告引用缺失 |
| [RFC 8834 §4.1](https://www.rfc-editor.org/rfc/rfc8834.html#section-4.1) 要求支持 BUNDLE 的端点实现 RTCP SDES MID。[RFC 9143 §15](https://www.rfc-editor.org/rfc/rfc9143.html#section-15) 建议在初期和后续定期发送 | 联测只见 SDES 类型 1。组件输入十六进制 `81 ca 00 03 00 00 00 15 01 01 61 0f 01 30 00 00`，解析再序列化只剩 CNAME `a`，丢失类型 15 的 MID `0`。结论依据收发能力，单次缺少 MID 不足以说明违规 | [RtcpSdes](../src/modules/rtp_rtcp/rtcp_packets.cc#L144-L209)只读写 CNAME，[组合 RTCP](../src/call/webrtc_p2p_backend.cc#L3161-L3175)也只提供 CNAME |

### P2 · 舒适噪声与电话事件

- **CN 接收兼容性。** [RFC 3389 §3](https://www.rfc-editor.org/rfc/rfc3389.html#section-3) 未限定模型阶数，允许解码端忽略高阶系数。PT 105 输入 `28` 加 13 个 `7f`，共 14 字节。[AudioDuration](../src/modules/audio_coding/audio_codec.cc#L129-L134)因长度超过 13 字节返回零，[NetEq](../src/modules/audio_coding/neteq.cc#L217-L220)丢弃整个 SID。后续 10 拍的操作和时间戳都与参考端不同，首拍 SDK 为丢包扩展，参考端为舒适噪声。这里记录合法输入的兼容性缺口，RFC 没有强制实现任意阶合成器。
- **DTMF 末包重复间隔，SHOULD。** [RFC 4733 §2.5.1.4](https://www.rfc-editor.org/rfc/rfc4733.html#section-2.5.1.4) 建议末包共发三次且沿用更新间隔。组件配置 PCMU、20 ms 分包并启用电话事件，调用 `Dtmf(5, 100, 70)`，在后端 `SendAudioPacket` 记录时刻。[发送逻辑](../src/modules/audio_coding/audio_pipeline.cc#L195-L214)按 20 ms 推进时长，重复任务固定在末包后 10、20 ms 调度，建议值为 20、40 ms。本次常规回调间隔约 30 ms，三份结束报告之间约 15 ms，调度值和实测墙钟分别记录。
- **多事件接收兼容性。** [RFC 4733 §2.5.1.5](https://www.rfc-editor.org/rfc/rfc4733.html#section-2.5.1.5) 和 [§2.5.2.4](https://www.rfc-editor.org/rfc/rfc4733.html#section-2.5.2.4) 允许将连续、无重叠、无间隔的事件装入单包。PT 101 输入 `058a0280068a0280`，按 16 kHz 每个事件持续 40 ms。[NetEq](../src/modules/audio_coding/neteq.cc#L210-L216)只接受 4 字节，首拍输出扩展操作 2，参考端输出电话事件操作 9。[RFC 7874 §3](https://www.rfc-editor.org/rfc/rfc7874.html#section-3) 要求 WebRTC 生成的按键至少间隔 30 ms，本例仅验证通用载荷解析。回放器没有传入 M 位，也未验证参考端是否完整播放两个按键。

## 固定版 WebRTC NetEq 对照

[参考构建脚本](../tests/build_neteq_reference.sh#L8)固定 WebRTC 提交 `79ef3b14fd91dba7942a932f453d57431f51a798`。对照使用 [SDK 回放器](../tests/neteq_replay.cc#L50-L84)和[上游回放器](../tests/neteq_reference.cc#L41-L70)，输入同一批编码包、到达时刻及播放请求。每拍为 10 ms，编号从 0 开始。输出前四列分别为操作、目标延迟（ms）、播放时间戳和同步缓冲长度（ms），后面是 PCM 样本。

[项目验收规则](../tests/compare_neteq.py#L103-L143)要求所有拍的操作、播放时间戳和同步缓冲长度相同，目标延迟最大差不超过 10 ms。普通帧峰值误差上限为 2 LSB，信号处理帧信噪比下限为 30 dB，噪声能量差上限为 3 dB。至少 100 拍才计算 STOI，差值绝对值上限为 0.02。**这些条件用于检查与指定版本的一致性，RFC 没有规定 NetEq 的内部操作和逐拍输出。**

### 逐包对照

[抖动轨迹](../tests/compare_neteq.py#L36-L56)每 20 ms 一包，初始序号 65500，初始时间戳 `0xffff0000`。首包之后，每包从 `[0,0,0,1,2,3,6]` 抽取到达偏移拍数，并以 5% 概率丢弃。下列轨迹各 836 拍。目标延迟按首个数值差异拍列出，左侧为参考版，右侧为 SDK。

| 编码 / 种子 | 首次差异拍 | 目标延迟（ms） | 延迟不同拍数 | 操作不同拍数 | 时间戳不同拍数 | 同步缓冲最大差（ms） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Opus / 2026 | 58 | 80 → 40 | 19 | 0 | 0 | 0 |
| RED / 2026 | 58 | 60 → 40 | 52 | 17 | **761** | 20 |
| RED / 99 | 66 | 80 → 60 | 53 | 0 | 0 | 0 |
| RED / 7 | 113 | 80 → 60 | 154 | 0 | 0 | 0 |
| RED / 321 | 346 | 120 → 80 | 28 | 5 | **490** | 31 |

- Opus / 2026、RED / 99 和 RED / 7 只有目标延迟不同，PCM 逐样本相同。
- RED / 2026 第 58 拍两端操作同为 0，播放时间戳相同，同步缓冲为 9 和 29 ms。全程普通帧峰值误差 26,946 LSB，ΔSTOI 为 +0.0158。
- RED / 321 第 346 拍参考端预扩展，SDK 正常播放。状态分别为 `[5,120,97106,31]`、`[0,80,97391,5]`。普通帧峰值误差 28,971 LSB，信号处理帧信噪比 5.4 dB，ΔSTOI 为 +0.0758。ΔSTOI 取 SDK 得分减参考得分。播放时间线已经错开，逐样本误差和正的 ΔSTOI 不能单独证明听感退化。

**单变量复核。** 保留原始轨迹，另建以下对照输入。每次只改一个位置，RED 的主帧、序号、时间戳和到达时刻均保持原值。

| 轨迹 | 对照输入唯一变化 | 复核结果 |
| --- | --- | --- |
| Opus / 2026 | 移去第 18 拍到达的序号 65506，距名义到达时刻晚 60 ms | SDK 输出不变，参考端 19 拍目标延迟改变 |
| RED / 2026、99、7 | 分别在第 5、8、8 拍仅去掉序号 65501 内的前一帧冗余块 | SDK 输出不变，参考端分别有 52、53、154 拍目标延迟改变 |
| RED / 321 | 仅去掉第 346 拍序号 134 的冗余块 | SDK 输出不变，参考端 28 拍目标延迟改变 |

五条对照输入均使两端全部 836 拍的四列状态和 PCM 完全一致。改动输入仅用于定位分歧，原始五条仍判失败。

**代码路径。** [SDK 的 RED 解包](../src/modules/audio_coding/audio_codec.cc#L275-L320)先交主帧，再交历史帧。[插包判断](../src/modules/audio_coding/neteq.cc#L269-L317)在调用 `delay_.Update` 前直接返回已经播放完的语音块和部分重复块。整块被过滤时，其中更早的 Opus 带内 FEC 也无法参与[到达历史与乱序估计](../src/modules/audio_coding/neteq.cc#L11-L76)。

参考端的 [NetEqImpl](https://webrtc.googlesource.com/src/+/79ef3b14fd91dba7942a932f453d57431f51a798/modules/audio_coding/neteq/neteq_impl.cc#358)逐个处理解析出的块，缓冲区插入返回成功后仍调用 `PacketArrived`。[DecisionLogic](https://webrtc.googlesource.com/src/+/79ef3b14fd91dba7942a932f453d57431f51a798/modules/audio_coding/neteq/decision_logic.cc#170)在允许更新统计且为语音时，按 `main_timestamp` 尝试登记到达。[PacketArrivalHistory](https://webrtc.googlesource.com/src/+/79ef3b14fd91dba7942a932f453d57431f51a798/modules/audio_coding/neteq/packet_arrival_history.cc#25)独立判断过期和重复，窗口内首次观测的旧时间戳仍可能计为乱序。两端对“还能否播放”和“是否应计入到达历史”的判断时机不同。实验将分歧缩小到表中指定输入，尚未逐个隔离每一层 FEC 的贡献。

**与拥塞反馈的联系。** [播放决策](../src/modules/audio_coding/neteq.cc#L597-L633)用目标延迟选择预扩展或加速。[音频管线](../src/modules/audio_coding/audio_pipeline.cc#L241-L252)在插包成功后更新后端目标。[音频 NACK](../src/call/audio_transport.cc#L191-L201)要求缺口存在时长加 RTT 小于目标延迟减分包时长。以 20 ms 分包、缺口已存在 10 ms、RTT 30 ms 为例，80 ms 目标允许请求，40 ms 目标会跳过。这是条件推演。[RFC 4588 §6.3](https://www.rfc-editor.org/rfc/rfc4588.html#section-6.3) 将是否仍值得请求重传留给接收端判断。回放没有网络反馈环路，且[当前协商](../src/pc/audio_sdp.cc#L267-L272)在启用 RED 后关闭音频 RTX，不能从 RED 轨迹推断实际漏发 NACK。

### 十二阶舒适噪声

先送 PT 96、序号 1、时间戳 0 的 320 个全零 L16 样本。第 2 拍送 PT 105、序号 2、时间戳 320 的 SID，继续播放 10 拍。单字节 `28` 的能量差为 0。改用 `28` 加 12 个 `7f` 后，操作和时间戳相同，逐拍能量最大差达 **38.024 dB**。

[SDK 的系数反量化](../src/modules/audio_coding/neteq_dsp.cc#L222-L229)使用 Q15 值 `258 × (N − 127)`，符合 [RFC 3389 §3.2](https://www.rfc-editor.org/rfc/rfc3389.html#section-3.2)。[固定版 WebRTC](https://webrtc.googlesource.com/src/+/79ef3b14fd91dba7942a932f453d57431f51a798/modules/audio_coding/codecs/cng/webrtc_cng.cc#97)对恰好十二阶的 SID 使用左移 8 位的特殊处理。此处保留 SDK 的规范符合性判断，单列参考差异。十三阶 SID 整包被拒收是上文的另一项兼容性问题。

### 回放复现命令

在仓库根目录运行。沿用 [AUDIO.md 的固定版本对照环境](AUDIO.md#固定版本对照)，本机使用 libopus 1.6.1、Python 3.10.12、NumPy 1.21.5、SciPy 1.8.0 和 pystoi 0.4.1。语音使用脚本默认的 Flite 合成素材。若依赖安装在文档示例的虚拟环境，先激活该环境。本机 pystoi 位于 `build-audio/python`。

```bash
export PYTHONPATH="$PWD/build-audio/python"
export OPENBLAS_NUM_THREADS=1
python3 -B tests/compare_neteq.py build-audio/neteq_reference build-audio/neteq_replay \
  --extra-seed 12345 --extra-seed 1

python3 -B tests/compare_neteq.py build-audio/neteq_reference build-audio/neteq_replay \
  --seed 42 --extra-seed 99 --extra-seed 2026 --extra-seed 7 \
  --extra-seed 321 --extra-seed 54321 --codecs Opus RED G722 PCMU L16

python3 -B tests/compare_neteq.py build-audio/neteq_reference build-audio/neteq_replay \
  --seed 2026 --extra-seed 99 --extra-seed 7 --extra-seed 321 --codecs Opus RED
```

| 命令 | 通过轨迹 | 播放拍数 | 退出码 |
| --- | ---: | ---: | ---: |
| 原有矩阵，主种子 20261230，覆盖操作 0 至 9 | 76/76 | 43,085 | 0 |
| 扩展矩阵，主种子 42 | 58/63 | 40,406 | 1 |
| 仅保留复现五条失败所需的编码和种子 | 12/17 | 12,552 | 1 |

三组场景有重叠，后两组为同一批失败。命令可独立执行。附加 `--save` 和一个输出目录可获得逐拍矩阵。以下特殊载荷对照独立于上述计数。

<details>
<summary>展开运行单变量复核、CN 和多事件 DTMF 回放</summary>

前五行依次输出 PT、种子、四个状态列各自不同的拍数、SDK 改动输入前后是否相同、改动后两端是否相同。两个布尔值应均为 `True`。后四行输出 PT、字节数、第 2 拍的两端状态、操作和时间戳的差异拍数、后 10 拍最大能量差（dB）。

```bash
PYTHONPATH="$PWD/build-audio/python:$PWD/tests" OPENBLAS_NUM_THREADS=1 python3 -B - <<'PY'
import subprocess
import numpy as np
import compare_neteq as n

ref, sdk = 'build-audio/neteq_reference', 'build-audio/neteq_replay'
def replay(lines):
    wire = '\n'.join(lines) + '\n'
    return n.run(ref, wire), n.run(sdk, wire)

pcm = n.resample_poly(n.speech(None), 48000, 16000).clip(-32768, 32767)
pcm = pcm[:len(pcm)//960*960].astype('<i2').tobytes()
for pt, cases in [(111, [(2026, 65506)]),
                  (63, [(2026, 65501), (99, 65501), (7, 65501), (321, 134)])]:
    frames = subprocess.check_output([sdk, '--encode', str(pt)], input=pcm).decode().splitlines()
    for seed, seq in cases:
        original = list(n.network_sequence(frames, pt, 'jitter', seed))
        edited = []
        for line in original:
            t, s, ts, p, data = line.split()
            if int(p) == pt and int(s) == seq:
                if pt == 111:
                    continue
                # 只去掉此包的一个 RED 历史块，保留主块头和主帧。
                b = bytes.fromhex(data)
                assert b[0] == 0xef and b[4] == 111
                size = int.from_bytes(b[1:4], 'big') & 1023
                line = ' '.join([t, s, ts, p, (b[4:5] + b[5+size:]).hex()])
            edited.append(line)
        a, b = replay(original)
        c, d = replay(edited)
        print(pt, seed, np.count_nonzero(a[:,:4] != b[:,:4], axis=0),
              np.array_equal(b, d), np.array_equal(c, d))

for pt, data in [(105, '28'), (105, '28'+'7f'*12), (105, '28'+'7f'*13),
                 (101, '058a0280068a0280')]:
    lines = ['0 1 0 96 '+'0000'*320, '0 0 0 -1 -', '1 0 0 -1 -', f'2 2 320 {pt} {data}']
    lines.extend(f'{i} 0 0 -1 -' for i in range(2, 12))
    a, b = replay(lines)
    def energy(x):
        return 10*np.log10(1+(x[2:,4:]**2).sum(axis=1))
    print(pt, len(data)//2, a[2,:4], b[2,:4], np.count_nonzero(a[:,[0,2]] != b[:,[0,2]], axis=0),
          np.max(abs(energy(a)-energy(b))).round(3))
PY
```

</details>

## 验证记录与判定边界

### 测试与联测环境

工作区现有 `build-audio` 为 Release 构建，启用 `RTC_ENABLE_AUDIO`、`RTC_ENABLE_DCHECK`、`RTC_BUILD_TESTS`、`RTC_BUILD_SERVERS` 和 `RTC_BUILD_EXAMPLES`。本次检查构建状态时，以下目标均为最新。共选择四个测试程序的 159 个用例，未执行整个 CTest 清单。

```bash
ninja -C build-audio -n rtc_core_unit_tests rtc_audio_tests neteq_replay \
  rtc_e2e_integration_tests rtc_real_cc_benchmark_test rtc_example_browser_p2p
build-audio/rtc_core_unit_tests --gtest_brief=1
build-audio/rtc_audio_tests --gtest_brief=1
build-audio/rtc_e2e_integration_tests --gtest_brief=1
build-audio/rtc_real_cc_benchmark_test --gtest_brief=1
build-audio/rtc_core_unit_tests \
  --gtest_filter=QuicWireTest.InitialProbesBackOffWithoutDeclaringLoss --gtest_repeat=20
build-audio/rtc_core_unit_tests --gtest_brief=1
```

| 测试程序 | 本次结果 | 解释 |
| --- | --- | --- |
| 核心单测 | 首轮 109/110，整套复跑 110/110 | QUIC 初始探测单独复跑 20/20 |
| 音频测试 | 21/21 | 未覆盖上述五条额外抖动轨迹 |
| 端到端集成 | 23/23 | 上文修改 SDP 的联测另计 |
| 真实 UDP 拥塞控制基准 | 5/5 | 通过项目性能断言 |

**待查的测试波动。** [初始探测用例](../tests/rtc_rfc_regression_tests.cc#L861-L888)首轮在模拟时刻 999 和 2997 ms 读到的已发包数分别为 1 和 2，预期为 2 和 3。在途字节分别为 1200 和 2400，预期为 2400 和 3600。丢包数和窗口断言未失败。用例推进模拟时钟并等待快照，[网络队列](../src/moq/asio_quic_transport.cc#L6116-L6139)用延迟任务轮询。尚未确认根因，现有证据不足以判定违反 [RFC 9002 §6.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.2)。

**复用网关做联测。** 从根目录启动 `build-audio/rtc_example_browser_p2p 0`，使用[日志中的本机端口](../examples/browser_webrtc_p2p_gateway_demo.cc#L591-L605)。aiortc 1.15.0 设置 `iceServers=[]`，添加 `recvonly` 收发器，用 `setCodecPreferences` 限定编码。生成本地 Offer 并完成候选收集。将媒体级 `b=` 放在相应 `m=` 段的 `c=` 之后、首个属性之前，会话级 `b=` 放在 `t=` 之前。保留 CRLF，以 `application/sdp` 向 [POST /api/offer](../examples/browser_webrtc_p2p_gateway_demo.cc#L361-L369) 发送调整后的 SDP，应用返回的 Answer。在接收端解密后、解码前记录到达时刻、PT、SSRC、序号、时间戳、M 位、载荷长度和 RTCP 子包。每组新建连接，按上文分别更改输入。

**组件复核方式。** C++ 探针在仓库外临时构建，复用当前头文件与 `librtc_video_core.a`，以 GCC 的 `-fno-access-control` 观察内部状态。RR 样本在链接时拦截 `SendRtcp` 读取。QUIC 的主动路径探测和内部 RTT 取样使用单独编译单元引入传输实现。上文给出输入和观测点，这些探针未加入常规测试程序。

### 拥塞控制基准如何解读

[无线遮挡用例](../tests/rtc_real_cc_benchmark_test.cc#L1484-L1505)将瓶颈容量从 2800 降到 550，再恢复到 2600 kbit/s，遮挡阶段叠加 8 ms 抖动和 2% 随机丢包。下表为同一次运行的编码分配均值和代理排队延迟。编码分配与实际线上字节速率是两个指标。

| 传输与控制器 | 初始（kbit/s） | 遮挡（kbit/s） | 恢复（kbit/s） | 遮挡排队 P95（ms） |
| --- | ---: | ---: | ---: | ---: |
| WebRTC GoogCC | 2109 | 870 | 1102 | 605.5 |
| WebRTC SCReAM | 2258 | 397 | 1205 | 364.5 |
| MoQ BBRv1 | 2517 | 570 | 1981 | 601.9 |
| MoQ SCReAM | 2340 | 441 | 1865 | 309.6 |

这些数据有助于定位排队和恢复问题。单次排队峰值或收敛速度不构成 RFC 违规。GoogCC、TWCC 和 REMB 按各自的草案与协商能力检查。[当前 RTPFB 分支](../src/modules/rtp_rtcp/rtcp_packets.cc#L831-L846)采用 [TWCC 草案 §3](https://datatracker.ietf.org/doc/html/draft-holmer-rmcat-transport-wide-cc-extensions-01#section-3) 的 FMT 15。[RFC 8888 §3.1](https://www.rfc-editor.org/rfc/rfc8888.html#section-3.1) 定义的拥塞反馈使用 FMT 11。两者应分开评价。[RFC 8298](https://www.rfc-editor.org/rfc/rfc8298.html) 是实验性 SCReAM 规范。[RFC 9002 §7](https://www.rfc-editor.org/rfc/rfc9002.html#section-7) 允许其他拥塞算法，跨路径状态隔离等 QUIC 传输规则仍然适用。

### 建议的回归顺序

1. 先用纯音频、音视频共用 BUNDLE、会话级 CT 三组输入核验实际预算，再验证 TMMBR 的静默、主动 BYE 和持续刷新。分别记录每个 SSRC 和会话总量。
2. 按 SSRC 核验 RTX 的 SR、RR 与线上丢包，再用不同 RS/RR 预算核验 RTCP 定时和熔断窗口。PR-SCTP 比较放弃与重传两种分支。QUIC 分别保留换端口、换 IP、旧包迟到确认和短挑战四类对照。
3. 保持原有 NetEq 阈值和轨迹，补充五条原始失败输入。另测 CN 阶数和电话事件包边界。十二阶系数先按 RFC 公式校验，再记录与固定版的波形差异。
