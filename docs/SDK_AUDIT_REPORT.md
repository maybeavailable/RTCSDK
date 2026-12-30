# RTC SDK 的 Linux 双模式复核记录

复核起点为 `4faf3b8`。范围包括 WebRTC P2P、MoQ 原生 QUIC、MoQ 经 HTTP/3 WebTransport，以及它们共用的 SDK、线程队列、媒体和配套服务。采用仓库原有 Linux CMake、CTest 和弱网指标作为验收基线。

## 2.0 音频增补

新增 [PCM 接口与双模音频](AUDIO.md)，扩展了引擎、配置和观察者的 C++ ABI。SDK 不链接 WebRTC。固定提交的对照程序只用于测试。[独立回放结果](NETEQ_RESULTS.md)记录了 76 条通过的轨迹和 30 种实测相邻操作组合。SDK 保留固定版本的 两组各 256 个激励样本及[许可文件](../third_party/neteq/LICENSE)。下列 10 个目标为音频扩展前的基线。

## 证据和边界

- 首轮全量测试有 8/10 个 CTest 目标通过。真实拥塞控制套件中，动态限速恢复、随机丢包、无线遮挡三个场景失败。综合弱网套件中，理想网络的帧率或延迟超过原有阈值。
- 本轮最终全量测试通过 10/10 个目标，用时 173.86 秒。包括 75 个核心用例、2 个动态库用例、22 个端到端用例、5 个真实拥塞控制用例、2 个综合弱网用例，另有 5 个示例测试。新增 36 个核心回归用例和 3 个端到端用例。并发关闭、错误远端指纹、Copa 反向调节三个用例各单独重复 200 次，全部通过。
- Debug 构建启用 ASan、UBSan 和泄漏检查。核心、动态 SDK、端到端三个目标共 99 个用例全部通过，用时 11.52 秒，未报告内存错误、泄漏或未定义行为。此次检查未覆盖弱网套件和示例程序。
- 本轮保留原弱网断言。基准测试包含真实 UDP、操作系统定时器和线程调度，单次测量不代表确定性上限。浏览器示例的自检只覆盖自检程序实际运行的代码。
- 下表记录本次查证和修复的行为。RFC 章节与版本对应实现使用的功能子集。互相通信的本地端点可能共享实现偏差，独立报文向量用于补足部分覆盖。

### 最终全量测试中的弱网样本

取自 [综合弱网套件](../tests/rtc_industry_weaknet_suite_test.cc) 的接收端统计。时延按测试程序的发送和接收时间戳计算，未计入真实摄像头采集、硬件解码或屏幕显示成本。

| 场景 | 传输 | 首帧 ms | 帧率 fps | 帧送达率 | 端到端 P50 / P95 ms |
| --- | --- | ---: | ---: | ---: | ---: |
| 3 Mbps、20 ms RTT、无丢包 | WebRTC | 43.5 | 29.2 | 98.6% | 61.1 / 63.9 |
| 同上 | MoQ | 30.5 | 30.2 | 100% | 61.2 / 68.9 |
| 突发丢包与 15 ms 抖动乱序 | WebRTC | 239.9 | 27.1 | 91.6% | 110.2 / 347.6 |
| 同上 | MoQ | 74.3 | 28.9 | 98.8% | 79.1 / 212.1 |
| 550 kbps、110 ms RTT、20% 丢包 | WebRTC | 105.2 | 21.6 | 73.0% | 119.0 / 332.3 |
| 同上 | MoQ | 240.9 | 18.9 | 64.8% | 259.9 / 969.1 |

极限弱网下 MoQ 的 P95 接近一秒。对远程操控等依赖低延迟的业务，上线前应按目标网络复核尾延迟和丢帧率，单次 CTest 通过不能保证这些指标满足业务需求。

## WebRTC、媒体和共享模块

| 范围 | 修改和可复核行为 | 依据 |
| --- | --- | --- |
| 任务队列、内存和 SDK | 等待工作线程退出时释放生命周期锁，允许停机回调内同步调用。包缓冲区处理重叠拷贝，失败时不暴露截断数据。修正低码率范围、跨场次分配状态和小幅变化累计通知。 | 本地并发和 API 约定，无对应 RFC |
| 信令 | 遵循 JSON 的四种空白符，拒绝有歧义的重复字段。WebSocket 地址拒绝片段，日志不写入查询凭证。 | [RFC 8259 §2、§4](https://www.rfc-editor.org/rfc/rfc8259.html#section-4)、[RFC 6455 §3](https://www.rfc-editor.org/rfc/rfc6455.html#section-3) |
| STUN | 校验数据报长度、固定字段长度、完整性和末尾指纹。未知必选属性在认证后返回 420。服务器反射地址探测按目的地址匹配事务，重传沿用原事务号。 | [RFC 8489 §6、§14](https://www.rfc-editor.org/rfc/rfc8489.html#section-6)、[RFC 5769 §2.1](https://www.rfc-editor.org/rfc/rfc5769.html#section-2.1) |
| TURN | 修正 UDP 通道号、长度、权限按 IP 计数、通道反向映射、分配和刷新期限。服务端中继限 IPv4 UDP。未实现的加密服务器地址不会降级为明文。 | [RFC 8656 §7–12](https://www.rfc-editor.org/rfc/rfc8656.html#section-7) |
| ICE | 区分连通性、正式提名和发送许可。校验来源、路径、事务、凭证、角色和指纹。ICE-Lite 对端由本端提名。按 4 至 6 秒随机间隔探测，30 秒无匹配成功响应或收到认证的 403 时停止向该连接发数据。 | [RFC 8445 §7–8](https://www.rfc-editor.org/rfc/rfc8445.html#section-7)、[RFC 7675 §5](https://www.rfc-editor.org/rfc/rfc7675.html#section-5) |
| RTP、重传和视频组帧 | 保留原始报文字节，修正单字节扩展终止条件和越界长度判断。禁止跨层分片组帧，区分 H.264 和 H.265 的空分片规则，校验聚合包，按发送时间过滤过期重传。 | [RFC 8285 §4](https://www.rfc-editor.org/rfc/rfc8285.html#section-4)、[RFC 4588 §4](https://www.rfc-editor.org/rfc/rfc4588.html#section-4)、[RFC 6184 §5.8](https://www.rfc-editor.org/rfc/rfc6184.html#section-5.8)、[RFC 7798 §4.4](https://www.rfc-editor.org/rfc/rfc7798.html#section-4.4) |
| RTCP | 单向发送也定期发送报告。NTP 取实时时钟，视频时间戳按最近一帧首包的单调时间外推。统一生成含报告和 CNAME 的复合反馈，拒绝截断、填充位置错误和非法 FIR。 | [RFC 3550 §6](https://www.rfc-editor.org/rfc/rfc3550.html#section-6)、[RFC 4585 §6](https://www.rfc-editor.org/rfc/rfc4585.html#section-6)、[RFC 5104 §4.3.1](https://www.rfc-editor.org/rfc/rfc5104.html#section-4.3.1) |
| 反馈与发包 | 反馈报文丢失时不凭空增加媒体丢包。校验乱序插入时两侧增量，拒绝保留状态。队列空闲时不累积发包额度，探测按实际定时器粒度调整。修正降码率通知和接收端限速。 | [传输反馈草案 01](https://datatracker.ietf.org/doc/html/draft-holmer-rmcat-transport-wide-cc-extensions-01)、[REMB 草案 03](https://datatracker.ietf.org/doc/html/draft-alvestrand-rmcat-remb-03)、[GCC 草案 02](https://datatracker.ietf.org/doc/html/draft-ietf-rmcat-gcc-02)、[实验性 RFC 8298](https://www.rfc-editor.org/rfc/rfc8298.html) |
| SDP、DTLS 与视频负载 | 在创建传输前校验 ICE 凭证、角色和 SHA-256 指纹，防止协商失败后后台回调仍引用析构中的引擎。仅选择媒体行声明的负载，RTX 必须同时匹配编码和 apt。H.264 未声明分包模式时按模式 0 处理，超出负载上限的 NAL 会导致本帧无法发送，编码端应配置合适的切片大小。 | [RFC 9429 §5](https://www.rfc-editor.org/rfc/rfc9429.html#section-5)、[RFC 8122 §5](https://www.rfc-editor.org/rfc/rfc8122.html#section-5)、[RFC 6184 §8.1](https://www.rfc-editor.org/rfc/rfc6184.html#section-8.1)、[RFC 4588 §8](https://www.rfc-editor.org/rfc/rfc4588.html#section-8) |
| SCTP 与 DCEP | 校验端口、默认消息大小、流编号奇偶、OPEN 格式和 UTF-8。确认前按序发送，拒绝无通道的用户数据。现代 SDP 未声明最大消息长度时默认 64 KiB，声明为 0 时仍应用本端上限。 | [RFC 8841 §5、§6](https://www.rfc-editor.org/rfc/rfc8841.html#section-5)、[RFC 8831 §6](https://www.rfc-editor.org/rfc/rfc8831.html#section-6)、[RFC 8832 §6](https://www.rfc-editor.org/rfc/rfc8832.html#section-6) |

## QUIC、HTTP/3、MoQ 和配套服务

| 范围 | 修改和可复核行为 | 依据 |
| --- | --- | --- |
| QUIC 流和连接 | 对端未声明发送额度时按零处理。检查传输参数角色、连接 ID、流数量、ACK 范围和延迟。重叠数据只交付一次，冲突内容按协议错误处理。按线上包长扣减发送额度。 | [RFC 9000 §2.2、§18、§19](https://www.rfc-editor.org/rfc/rfc9000.html#section-2.2)、[RFC 9002 §7.7](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.7) |
| 数据报 | 分别计算 QUIC 数据报帧和负载大小，计入 WebTransport 的流 ID 前缀。处理不携带长度的尾帧、过长和截断的 HTTP 数据报。 | [RFC 9221 §4](https://www.rfc-editor.org/rfc/rfc9221.html#section-4)、[RFC 9297 §2](https://www.rfc-editor.org/rfc/rfc9297.html#section-2) |
| QPACK 和 HTTP/3 | 使用静态表，拒绝负基准索引。保留字段原始大小写，校验伪首部、状态、正文长度、尾部字段与帧顺序。区分请求流错误、连接错误和解压失败。缺少最终响应或正文残缺时不触发成功回调。 | [RFC 9204 §4.5](https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5)、[RFC 9114 §4](https://www.rfc-editor.org/rfc/rfc9114.html#section-4)、[RFC 9110 §8.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6) |
| WebTransport | 校验扩展 CONNECT、https、目标路径和浏览器 Origin，重复或未获授权的来源返回 403。浏览器示例复用本地来源校验。 | [RFC 9220 §3](https://www.rfc-editor.org/rfc/rfc9220.html#section-3)、[WebTransport over HTTP/3 草案 14 §3](https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-14#section-3) |
| MoQ 订阅、转发和拥塞 | 暂停高层时取消未发完的组，恢复低层关键帧。中继按实际负载更新活跃状态，过滤已过时的组。投递时限为零时不按时限过期。丢包和排队延迟同时升高时按交付速率约束过时的带宽估计。 | [MoQ Transport 草案 17](https://datatracker.ietf.org/doc/html/draft-ietf-moq-transport-17)，带宽估计和分层策略属于 SDK 实现 |
| MoQ 对象和数据通道 | 命名空间和轨道名合计不超过 4096 字节。校验本项目定义的文本数据、二进制数据、消息长度与通道编号。可靠有序通道在原流发送关闭消息。预连接队列按通道限制 512 条，按引擎限制 8 MiB 数据，额度不足返回 RTC_ERR_NO_MEMORY。 | [MoQ Transport 草案 17 §2.4.1](https://datatracker.ietf.org/doc/html/draft-ietf-moq-transport-17#section-2.4.1)，应用层封装为本地约定 |
| WSS 与 QUIC 证书 | 复用 OpenSSL 证书校验，验证有效期、用途、信任链和 SAN 主机名或 IP。配置指纹与信任链时要求两者均匹配。启用证书校验的信令连接拒绝明文 WS。 | [RFC 5280 §6](https://www.rfc-editor.org/rfc/rfc5280.html#section-6)、[RFC 9525 §6](https://www.rfc-editor.org/rfc/rfc9525.html#section-6)、[RFC 9001 §4](https://www.rfc-editor.org/rfc/rfc9001.html#section-4) |

## 部署时需要确认的行为

- 为兼容仓库自签名开发环境，默认配置仍未启用对端身份验证。部署时启用 `tls_verify_peer` 或设置 `tls_ca_cert_path`。若仅使用固定指纹认证自签名证书，须通过可信渠道配置 `tls_pinned_cert_sha256`。证书更新时同步更新固定指纹。
- 独立中继通过 `--allow-origin https://player.example.com` 指定允许的浏览器来源，包含非默认端口时需完整填写。嵌入式服务可传入来源校验函数。默认拒绝带 Origin 的请求。无 Origin 的原生客户端仍可连接，来源校验不替代业务鉴权。
- MoQ 与 WebTransport 按本项目指定的草案版本进行互通。对端需要支持相同版本以及本项目使用的轨道、媒体与数据封装。实际发布前仍需按目标浏览器、网络、芯片和编码器验证，并完成长时间运行、多用户并发、证书轮换和故障恢复测试。

## Linux 验证方法

本次环境为 Ubuntu 22.04 x86-64，使用 GCC 11、Ninja、OpenSSL 3.0、Boost 1.74 和工作区内的 libsrtp 2.6.0。保留原有测试套件和弱网门槛。额外的[报文和状态回归用例](../tests/rtc_rfc_regression_tests.cc)已加入核心测试目标。

```bash
cmake -S . -B build-rfc -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="-O2 -g1 -DNDEBUG"
cmake --build build-rfc --parallel 2
ctest --test-dir build-rfc --output-on-failure --timeout 300
cmake --install build-rfc --prefix "$PWD/build-rfc/install"
```

以下命令单独检查核心模块、动态 SDK、配套服务与端到端测试的内存访问和未定义行为。构建端到端测试时会自动构建其启动的信令程序。

```bash
flags="-O0 -g1 -fno-omit-frame-pointer -fsanitize=address,undefined"
cmake -S . -B build-rfc/asan -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS_DEBUG="$flags" -DCMAKE_CXX_FLAGS_DEBUG="$flags" \
  -DCMAKE_EXE_LINKER_FLAGS=-no-pie -DRTC_BUILD_EXAMPLES=OFF
cmake --build build-rfc/asan --parallel 1 --target \
  rtc_core_unit_tests rtc_cpp17_shared_sdk_test rtc_e2e_integration_tests
ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
  ctest --test-dir build-rfc/asan --timeout 80 --output-on-failure \
  -R 'RtcCoreUnitTests|RtcCpp17SharedSdkTests|RtcE2EIntegrationTests'
```

## 复测中发现的问题

- UBSan 在首次设置错误的远端指纹后捕获了引擎析构期间的空指针访问。修改后，错误描述在 ICE 启动前即被拒绝。端到端测试还检查对端主动退出时发送和接收 DTLS 关闭通知，正常关闭上报 DISCONNECTED，保留真正的握手失败事件。见 [RFC 5246 §7.2.1](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.2.1)。
- 某轮 WebRTC SCReAM 在遮挡前的分配为 808 kbps，低于 1200 kbps。按 [RFC 8298 §4.1.2.2](https://www.rfc-editor.org/rfc/rfc8298.html#section-4.1.2.2) 缩放负反馈后，网络队列恢复时还需在拥塞窗口内排空本地积压。修改后单独复测 8 次，视距分配为 1586 至 2198 kbps，恢复分配为 1494 至 1982 kbps。
- MoQ 突发丢包场景一次送达率为 73.49%，低于 75%。按 [RFC 9002 §5.3、§6.1.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-5.3) 修正 RTT 偏差和时间门限，同一流优先重传最早的缺口。修改后该场景单独复测 6 次，送达率为 90.36% 至 100%。随机网络测量仍有波动，以上区间只代表本次样本。
- MoQ 在 550 kbps、110 ms RTT、20% 丢包下曾测得首帧耗时 784 ms，超过 600 ms。将子组头和第一个媒体对象合为一次流写入，减少头部单独丢失造成的等待。相同场景单独复测 8 次，首帧为 101 至 424 ms。
- 屏幕共享此前在拉流端收到 20 帧后就主动关闭连接，推流端可能无法完成 30 帧。现在先等待推流端完成，再通知接收端退出并检查接收量。两个进程均需成功，帧数要求保持 30 帧和至少 20 帧。单项连续复测 4 次均通过。
- Copa 从 1600 kbps 降至 600 kbps 时曾分配 733 kbps，超过 680 kbps。连续减窗后，首次反向增窗仍沿用加速步长。参照 [Copa 论文 §2.1](https://www.usenix.org/system/files/conference/nsdi18/nsdi18-arun.pdf)，在本实现中，当前 ACK 的调整方向与上轮方向相反时立即复位步长。新增回归用例在修改前复现超调，修改后单独复测限速场景 10 次，限速段分配为 448 至 567 kbps。此处为算法调整，QUIC 协议没有规定这项码率门槛。

## 独立互通和安装检查

以下是本机回环网络的额外检查。所列浏览器和 Python 库仅用于本次验证，SDK 构建和仓库原有 CTest 无需安装它们。

| 检查对象 | 结果和适用范围 |
| --- | --- |
| 安装后的 C++17 SDK | 单独的 CMake 工程通过 `find_package(rtc_video_sdk)` 链接安装目录的动态库。对 Linux x86-64 压缩包校验 SHA-256 后，解压到新目录并重复上述检查。两次均确认运行时加载对应目录的库。WebRTC、原生 MoQ 和经 WebTransport 的 MoQ 均可创建引擎、创建数据通道和退出。WebRTC 还生成了本地 Offer。 |
| aiortc 1.15.0 | 连接浏览器网关示例，收到中文数据通道回显 `ACK:test-你好`，解码三帧 16×16 H.264 测试视频，时间戳依次为 0、3000、6000。 |
| Firefox 158.0 | 无头浏览器打开示例页面，ICE 连接成功，数据通道收到 `ACK:HELLO_EMBEDDED_SDK`。本机 Firefox 未提供可协商的 H.264，页面提示仅数据通道可用。本次未验证 Firefox 视频播放。 |
| aioquic 1.10.0 | 两次 HTTP/3 请求 `/status` 均返回 200。WebTransport 扩展 CONNECT 对未允许来源返回 403，对允许来源返回 200 并协商 `moqt-17`。该检查使用开发证书且客户端未验证证书链，未覆盖第三方 MoQ 媒体收发。证书信任和固定指纹另由仓库端到端测试覆盖。 |
