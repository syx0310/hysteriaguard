# HysteriaGuard 架构与协议设计

[English](architecture.md) | 简体中文

HysteriaGuard（`hyg`）是一个基于 RFC 9484 CONNECT-IP 与 QUIC DATAGRAM 的三层（L3）VPN 守护进程。它将 WireGuard 风格的 `.conf` 配置、内核路由编排与单二进制 `hyg` 运维体验，同 Hysteria2 风格的拥塞控制（Brutal / BBR）、Salamander UDP 混淆、内置 DDNS 端点追踪以及自适应三层抗丢包机制结合在一起。

## 1. 设计原则与定位

- **纯三层 TUN 数据面**：每条隧道数据报直接承载一个完整的 IPv4 或 IPv6 数据包（包含完整 IP 头）。TCP、UDP、ICMP、ICMPv6、GRE、IPsec ESP 以及路由协议（基于 `fe80::` / `ff02::` 的 BGP、OSPF/OSPFv3）均透明穿透，不在本地终结内层 TCP/UDP 流，也不引入用户态四层代理栈。
- **不是 WireGuard-over-QUIC**：HysteriaGuard 不实现 WireGuard Noise 握手、WireGuard UDP 封包或 WireGuard UAPI，也不与 WireGuard 节点互通。它提供原生一体化的 `hyg` CLI（`up`、`down`、`run`、`show`、`reload`、`reresolve`、`check`、`genkey`、`spkipin`）与受鉴权的本地控制 Socket（`/run/hyg/<iface>.sock`），同时复用 `wireguard-go` 中成熟的跨平台 OS TUN 驱动层（`tun/`、`rwcancel/`）。
- **面向数据报隧道深度优化的 QUIC 引擎（`quic-go-hysteria`）**：通过 [`go.mod`](../go.mod) 中的 `replace` 基于 `github.com/syx0310/quic-go-hysteria`（源自 `apernet/quic-go`）构建，在不改变标准 HTTP/3 线缆兼容性的前提下，提供双预算环形数据报收包队列、批量收包（`ReceiveDatagramBatch`）、前置预留头零拷贝发送（`SendDatagramWithHeadroom`）、非阻塞高优控制通道（`SendPriorityDatagram`）、快速冷启动 DPLPMTUD（`EnableFastPMTUD`）、1200B PTO 探测包长限制以及可选的 WAN 子突发节奏 UDP GSO 批处理（`EnableDatagramGSOBatching`）。
- **对齐 `wg-quick` 的路由与防环管理（`Table = auto | off | <表号|表名>`）**：默认 `Table = auto`，按各 Peer 的 `AllowedIPs` 自动管理内核路由——Linux 下自动跳过已被接口直连路由（如 `/24` 或 RFC 3021 `/31` 点对点地址）覆盖的前缀，对 `0.0.0.0/0` 与 `::/0` 自动启用 `FwMark` + `ip rule`（`suppress_prefixlength 0`）策略路由，并配合 `nft`（或 `iptables` 回退）安装 UDP `CONNMARK` 保存/恢复规则以兼容严格 `rp_filter=1`；设置 `Table = off` 则完全关闭自动路由，适配 `/31`、`PostUp ip addr ... peer ...` 与 BGP/BIRD/FRR 场景。

## 2. 系统分层与数据流

```mermaid
flowchart TD
    subgraph OS["操作系统网络栈"]
        TUN["TUN 设备 (L3 IPv4/IPv6)"]
    end

    subgraph Daemon["daemon/ 与 config/"]
        CLI["hyg CLI (up / down / show / reload / reresolve / check)"]
        CONF["WireGuard .conf 解析与凭证校验"]
        RT["Runtime、控制 Socket (/run/hyg/*.sock)、钩子、Prometheus /metrics"]
    end

    subgraph Device["device/ (RawDevice)"]
        ROUTE["最长前缀出站路由与入站 RPF 校验 (AllowedIPs)"]
        INQ["有界入站队列 (4 MiB)"]
    end

    subgraph Transport["transport/hysteria/ (Manager & ActiveSession)"]
        AQM["L3 分类器 + 优先队列 + CoDel AQM + RFC 3168 ECN CE"]
        PMTU["快速 PMTU 同步、DF=0 IPv4 分片 (ipv4frag/) 与本地 ICMP/ICMPv6 PTB"]
        FEC["自适应 RS-v1 FEC 编解码 (Context ID 2/3/4)"]
        CIP["RFC 9484 CONNECT-IP 会话 (HTTP/3 Extended CONNECT)"]
        CC["拥塞控制：Brutal / BBR (standard / conservative / aggressive)"]
        DIAL["Dormant 休眠拨号器、DDNS 守护协程与伪装监听器"]
    end

    subgraph QUIC["syx0310/quic-go-hysteria + transport/hysteria/obfs/"]
        H3["HTTP/3 + QUIC DATAGRAM (TLS 1.3，零拷贝预留头 + 批量收包)"]
        OBFS["可选 Salamander UDP 混淆 (ReadBatch / GSO / ECN)"]
        UDP["OS UDP Socket (FwMark / BindInterface / 可选 DatagramGSO)"]
    end

    CLI <-->|"Unix Socket + Cookie"| RT
    CONF --> RT
    RT --> Device
    RT --> Transport
    TUN <--> ROUTE
    ROUTE --> AQM
    INQ --> TUN
    AQM --> PMTU
    PMTU --> FEC
    FEC <--> CIP
    CIP <--> H3
    CC -.-> H3
    DIAL -.-> CIP
    H3 <--> OBFS
    OBFS <--> UDP
    CIP --> INQ
    PMTU -.->|"本地注入 ICMP/ICMPv6 PTB"| INQ
```

### 出站路径（TUN -> 外层网络）
1. **TUN 批量读取与前置预留头**：`device.RawDevice` 从 OS TUN 批量读取三层 IP 包（Linux 下支持 `IFF_VNET_HDR` GSO/GRO offload），并在对象池缓冲区前端预留 32 字节头部空间，后续封装 HTTP/3 Context ID、RS-v1 FEC 分片头与 QUIC DATAGRAM 帧头均可原地前插，免除逐包二次拷贝与分配。
2. **路由与策略匹配**：根据目的 IP 做 `AllowedIPs` 最长前缀匹配定位目标 Peer；只要命中 `AllowedIPs`，Link-Local（`fe80::`/`ff02::`）、IPv6 分片与 IPsec ESP 均按纯 L3 语义完整透传（原生支持 DN42 / BGP Unnumbered / OSPFv3）。
3. **休眠唤醒（Dormant Dial Peer）**：若目标拨号 Peer 当前处于 `dormant` 静默态（`PersistentKeepalive = 0` 空闲超时后进入），该出站包会立即触发零退避建连唤醒。
4. **L3 报文分类与 AQM**：[`transport/hysteria/l3aqm.go`](../transport/hysteria/l3aqm.go) 在不破坏端到端语义的前提下以 $O(1)$ 复杂度分类调度：
   - `l3ClassControl`（TCP `SYN` / `SYN-ACK` / `FIN` / `RST`）：走优先队列，且在检测到外层丢包时做自适应冗余复发（符合 RFC 9293 幂等语义，不会触发误判 dupACK）。
   - `l3ClassPriority`（无载荷纯 TCP `ACK`/SACK、ICMP/ICMPv6、$\le 128$ 字节 DNS/NTP UDP）：走优先队列，绕过 Bulk 队列的 CoDel 丢包，保证反向 ACK 时钟稳定。
   - `l3ClassBulk`（其余数据流）：进入有界队列执行基于延迟的 CoDel AQM；若报文携带 `ECT(0)`/`ECT(1)`，先按 RFC 3168 原地标记 `CE`（`0b11`），避免不必要的硬丢包。
5. **PMTU 预热暂存、`DF=0` IPv4 分片与本地 ICMP PTB**：
   - 会话刚握手完成的短暂 DPLPMTUD 探测窗口内，不超过 `TargetInnerMTU` 的大包可进入有界暂存区（最多 `32` 包 / `64 KiB`），避免外层路径 MTU 尚未完成上探时过早打回 PTB 导致 TCP MSS 震荡。
   - 稳态下当报文超过当前有效内层 MTU（且上限 $\ge 1280$）时，允许分片的 `DF=0` IPv4 报文通过 [`transport/hysteria/ipv4frag/`](../transport/hysteria/ipv4frag) 按 RFC 791 透明分片发送；`DF=1` IPv4 与 IPv6 超限报文则立即丢弃并向本地 TUN 注入合成 ICMPv4 Fragmentation Needed（Type 3 Code 4）或 ICMPv6 Packet Too Big（Type 2 Code 0）。`PostUp` 完成后还会原子刷新本地接口地址，确保 `PostUp` 配址场景下本地 PTB 依然生效。
6. **可选自适应 RS-v1 FEC**：外层丢包率低于 `0.2%`（且未处于可选 `FECWarmup` 预热窗口）时，走零开销原生 Context ID `0` 快路径；高于阈值时自动切换至 Reed-Solomon（`GF(2^8)`）编码，使用 Context ID `2`（数据分片）与 `3`（校验分片）。
7. **QUIC DATAGRAM 与 Salamander 混淆**：数据报通过零拷贝预留头接口交由 `quic-go-hysteria`（由 Brutal 或 BBR 控制发包节奏，可选启用 WAN 节奏 `DatagramGSO` 合并发包），可选经 Salamander 按 UDP 包（或 Linux GSO 分段）独立加盐混淆后发出。

### 入站路径（外层网络 -> TUN）
1. **Salamander 解混淆**：在 Linux 上 `obfs` 包装层除 `ReadFrom` 外还完整拦截 `ReadBatch`（`recvmmsg`），确保 `quic-go` 的批量接收快路径绝不会绕过 Salamander，同时完整透传 ECN OOB 控制信息。
2. **批量 QUIC / HTTP/3 数据报接收**：`session.Session` 通过 `ReceiveDatagramBatch` 批量排空突发数据报并校验 HTTP/3 Context ID——Context ID `0` 直通解包，Context ID `2`/`3` 进入 FEC 解码器，解码生成的 Context ID `4` 丢包反馈则走非阻塞高优通道回传。
3. **非对称 MTU 拦截、入站 RPF 与源地址校验**：若对端发来的内层包超过本端 TUN `MTU`，立即丢弃并向隧道对端回传合成 ICMP/ICMPv6 PTB（`rx_oversized_ptb_total`）。随后 `device.RawDevice` 严格校验入站 IP 包源地址是否属于该发送 Peer 的 `AllowedIPs`（双向 `AllowedIPs` 语义）并验证 IP 头完整性。
4. **有界入站队列 -> TUN**：通过校验的报文进入 4 MiB 有界入站队列并批量写回 OS TUN。

## 3. 线缆协议（Wire Protocol）

### 3.1 QUIC 与 TLS 1.3 层
- **ALPN**：标准 HTTP/3（`h3`，通过 `http3.ConfigureTLSConfig` 配置）。
- **0-RTT**：显式禁用（`Allow0RTT: false`），杜绝 CONNECT-IP 握手重放风险。
- **QUIC DATAGRAM**：强制启用（`EnableDatagrams: true`，`MaxDatagramFrameSize: 65535`）；若对端未协商双向 DATAGRAM 支持则拒绝建连。

### 3.2 HTTP/3 Extended CONNECT-IP 握手（RFC 9484）
拨号端发起一条 HTTP/3 Extended `CONNECT` 请求流：

| 字段 / Header | 取值与语义 |
| --- | --- |
| `:method` | `CONNECT` |
| `:protocol` | `connect-ip` |
| `:scheme` | `https` |
| `:path` | `/.well-known/masque/ip/*/*/` |
| `:authority` | Peer 的 `ServerName`（默认取 `Endpoint` 主机名） |
| `Capsule-Protocol` | `?1` |
| `HysteriaGuard-Version` | `1` |
| `HysteriaGuard-Peer-ID` | 32 字节自动推导的 Peer 身份标识（base64url） |
| `HysteriaGuard-Auth` | Token 凭证（仅 Token 模式携带；mTLS 模式省略；qlog 自动脱敏） |
| `HysteriaGuard-CC-RX` | 客户端声明的最大接收带宽（字节/秒，`0` 表示 `auto`） |
| `HysteriaGuard-FEC` | `rs-v1`（协商启用自适应 RS-v1 FEC 扩展） |
| `HysteriaGuard-Max-Packet` | 客户端 TUN 接口 `MTU` 上限字节数（`MaxInnerPacketBytes`，`1280`–`65535`） |
| `HysteriaGuard-Padding` | 可选握手填充 |

服务端鉴权成功后返回 HTTP 状态码 **`233`**（沿用 Hysteria 约定）、`Capsule-Protocol: ?1`、`HysteriaGuard-Version: 1`、`HysteriaGuard-CC-RX`（`auto` 或字节/秒上限）、`HysteriaGuard-Session`（防重放唯一会话标记）、`HysteriaGuard-FEC: rs-v1` 以及 `HysteriaGuard-Max-Packet`（服务端 TUN `MTU` 上限）。

所有非 CONNECT-IP 或鉴权失败的 HTTP/3 请求均交由 `MasqueradeURL` 反向代理响应（未配置时返回 `404 Not Found`），降低主动探测识别特征。

### 3.3 HTTP Datagram Context ID 分配

| Context ID | 用途 | 线缆格式（位于 1 字节 QUIC varint Context ID 之后） |
| --- | --- | --- |
| `0` | 原生 IP 包（RFC 9484 默认快路径） | 完整 IPv4 或 IPv6 数据包 |
| `2` | 自适应 RS-v1 FEC 数据分片 | `groupID(4) \|\| epoch(1) \|\| shardIdx(1) \|\| origLen(2) \|\| ipPacket` |
| `3` | 自适应 RS-v1 FEC 校验分片 | `groupID(4) \|\| epoch(1) \|\| parityIdx(1) \|\| k(1) \|\| r(1) \|\| parityShard` |
| `4` | 自适应 RS-v1 FEC 接收端反馈 | `groupID(4) \|\| epoch(1) \|\| total(1) \|\| missing(1) \|\| recovered(1)` |

未协商 `HysteriaGuard-FEC: rs-v1` 的对端只使用 Context ID `0`，并按 RFC 9484 规范静默忽略未知非零 Context ID。

### 3.4 Salamander UDP 混淆（兼容 Hysteria2）
实现在 [`transport/hysteria/obfs/`](../transport/hysteria/obfs)：
- **线缆格式**：`[salt（8 字节随机盐）] || (plaintext XOR keystream)`，其中 `key = BLAKE2b-256(psk || salt)` 按 32 字节循环异或。
- **最小密钥长度**：4 字节。
- **额外开销**：每个 UDP 包固定增加 8 字节（自动纳入 QUIC DPLPMTUD 与内层 MTU 计算）。
- **Linux 内核加速兼容**：
  - **收包（`ReadBatch`）**：在 Linux 上包装 `quic-go` 的 `batchConn` 接口，对 `recvmmsg` 批量收到的每条消息分别解混淆，同时保留 ECN OOB 元数据。
  - **发包（GSO）**：对携带 `UDP_SEGMENT` 的聚合缓冲区逐段拆分、为每个分段独立生成随机 8 字节盐并加密、将 `UDP_SEGMENT` 段长自动 `+8` 发送（遇到内核报错时自动平滑降级为逐包发送）。
  - **Socket 控制**：透出 `Unwrap()` / `SyscallConn()`，保证 `SO_MARK`（`FwMark`）与 `SO_BINDTODEVICE`（`BindInterface`）完全正常工作。

## 4. 传输与性能机制

### 4.1 拥塞控制、双向带宽协商与可选数据报 GSO
两个发送方向（`client -> server` 与 `server -> client`）在 CONNECT-IP 握手期间独立决定拥塞控制算法：
- **Brutal**：协商出正的目标速率时启用（双方均配置时取 `min(发送方 MaxTx, 接收方 MaxRx)`），采用移植自 Hysteria2 的丢包补偿恒速发包算法，适合高丢包或强限速广域网链路。
- **BBR**（默认回退）：协商速率为 `0`（`auto`）或服务端启用 `IgnoreClientBandwidth = true` 时使用。通过 `BBRProfile` 支持 `standard`（默认）、`conservative`、`aggressive` 三档调优，并包含高丢包下 `PROBE_BW` 状态恢复修复。
- **可选 `[Interface] DatagramGSO`**：默认 `false`。在千兆/万兆高带宽场景开启后，外层 QUIC 数据报按受控的 WAN 子突发节奏合并为 UDP GSO 批次发送，摊薄单包 `sendmsg` 系统调用开销，同时避免大突发冲垮瓶颈队列。

### 4.2 快速 PMTU、双向最大包长协商、`DF=0` IPv4 分片与运行中降级恢复
HysteriaGuard 在保留快速建连体验的同时，严格落实 RFC 9484 §7.2 对 IPv6 最小 1280 字节内层 MTU 的要求，并妥善处理两端非对称 MTU 与长连接运行中路径 MTU 突降：
- **握手即激活与双向 MTU 封顶**：收到 HTTP/3 `233` 响应后会话立即激活，配合 `EnableFastPMTUD` 加速外层路径 MTU 上探，并通过握手头 `HysteriaGuard-Max-Packet` 将有效 `innerMTU` 约束在 `min(外层路径上限, 本端 MTU, 对端 MTU)`。
- **后台 1280 字节独立验证（含临界区 Echo 实测确认）**：若初始 QUIC 数据报上限暂时 `< 1280` 字节，后台验证协程以有界 1 字节唤醒报主动推进 DPLPMTUD，达标后立即退出。当链路处于临界区（`ProbeInnerPacketCeiling < 1280 <= RawInnerPacketCeiling`，例如外层 MTU 1352 普通模式或外层 MTU 1360 Salamander 模式）时，通过内部 RFC 9484 §7.2 ICMPv6 Echo（在 RX 限速与 TUN 前拦截）实测确认 1280 字节双向交付。若超时仍无法交付 1280 字节或 `DisablePMTUD = true` 导致上限不足 1280 字节，主动以 `ErrMinimumMTUUnavailable` 关闭会话，杜绝假在线黑洞。
- **运行中路径 MTU 突降检测与恢复**：持续监测活跃会话的大包黑洞（发送 `>= 1280B` 大包后内层接收停滞或传输丢包率 `>= 50%`）。确认黑洞后立即执行有界 RFC 9484 §7.2 ICMPv6 Echo 二分探测，下调 `innerMTU` 至带 12 字节打包余量的安全上限，发出 `EventPathMTUChanged` 触发本地 ICMP PTB 令活跃 TCP 流自动缩小 MSS 恢复满速（0 断连），并每 30 秒尝试向上恢复探测。
- **`DF=0` IPv4 分片与合成 ICMP PTB**：允许分片的超限 `DF=0` IPv4 包经 `ipv4frag/` 按 RFC 791 透明分片传输；`DF=1` IPv4 与 IPv6 超限包立即回注本地 ICMPv4/ICMPv6 PTB。

### 4.3 自适应三层 Reed-Solomon FEC（`rs-v1`）与首轮预热
- 启动默认处于**零开销直通模式**（`parity = 0`，Context ID `0`）；外层丢包率 `< 0.2%` 时保持零开销。
- 可选 `[Peer] FECWarmup = true`（默认 `false`）支持会话初段有界冗余预热（首个真实丢包统计样本到达前每组发送 `1` 个校验分片，上限 `48` 个数据分片或 `12` 个校验分片），保护高延迟高丢包链路上的 TCP 慢启动首轮窗口。
- 持续丢包时综合外层 QUIC 丢包统计与高优通道回传的 Context ID `4` 接收端反馈，按二项分布动态计算冗余校验片数（默认每组 `k=16`、最大 `24` 数据片，最多 `16` 校验片，突发丢包自动开启最多 2 路交织），目标是将未恢复丢包组概率压到 `<= 0.1%`。
- 接收循环按解码器最早到期时间（暂存上限 `25 ms`）主动唤醒刷新尾包；连续 16 个干净窗口后自动回落零开销直通模式。

### 4.4 空闲休眠模式（Dormant Mode，`PersistentKeepalive = 0`）
- `PersistentKeepalive` 默认为 `0`（关闭心跳）；链路空闲达到 `IdleTimeout`（默认 `90s`）后，QUIC 以 `*quic.IdleTimeoutError` 关闭连接。
- 拨号器识别空闲超时后切入 **`dormant` 静默态**：**0 UDP 发包、0 DNS 轮询、0 重连尝试、0 失败计数**。
- 一旦 TUN 收到匹配该 Peer `AllowedIPs` 的任意出站 IP 包，拨号器零退避唤醒重建会话；重拨等待窗口（`5 s`）内排队的唤醒包从会话就绪时刻（`readyAt`）起算 CoDel 队龄，避免高延迟握手期间首包被误判过期。

### 4.5 内置 DDNS 端点追踪（`DDNSInterval`）
实现在 [`transport/hysteria/ddns.go`](../transport/hysteria/ddns.go)：
- **确定性首选单 IP 追踪**：对配置了域名 `Endpoint` 的拨号 Peer，默认开启后台周期性重解析（`DDNSInterval = 30s`，最小 `5s`，填 `0` 或 `off` 关闭定时轮询；裸 IP 与 accept Peer 禁止设置）。设计上明确不做多 IP CDN 轮询或 Happy Eyeballs 竞速，始终以解析结果首选地址（`resolved[0]`）为准。
- **无损会话切换**：当 `resolved[0]` 与当前活跃会话的 `RemoteAddr` 不一致时，守护协程通过 `dialSeq` 与会话代数 `incarnation` 精确中止旧 QUIC 会话并以零退避重拨新 IP，全过程保留 TUN 网卡、内核路由与待发队列不断流。
- **瞬时 DNS 故障容错**：活跃会话期间若上游 DNS 查询超时或短暂报错，仅累加 `ddns_failures_total` 指标并保留当前健康的隧道连接，绝不因 DNS 抖动误断现有流量。
- **单向无回包提前探活与休眠停轮询**：当内层持续发包满 `8s` 仍无任何入站包时自动发送内部探活 Echo；满 `10s` 无入站包则立即触发带 `5s` 冷却保护的提前 DDNS 检查，确保较长 `DDNSInterval` 下对端换 IP 也能快速切换。进入 `dormant` 休眠态后自动暂停全部 DNS 轮询，并支持通过 `hyg reresolve` 随时手动强制刷新。

## 5. 安全模型

- **自动推导 `PeerID`（免手动配置 ID）**：
  - **Token 模式**：`PeerID = SHA-256("hysteriaguard-v1-token-peer-id\x00" || token)`。服务端内存中仅保留 Token 的 SHA-256 摘要，加载后立即清零明文。
  - **mTLS 模式**：`PeerID = SHA-256(客户端叶子证书 SubjectPublicKeyInfo DER)`。
  - 同一个监听器可同时挂载 mTLS Peer 与 Token Peer（检测到混跑时服务端自动切换为 `tls.VerifyClientCertIfGiven`）。
- **TLS 1.3 证书校验与 `Insecure` 强制 Pin 约束**：
  - 拨号端默认使用系统根证书校验服务端证书链与 `ServerName`（默认取 `Endpoint` 主机名）。
  - `Insecure = true` 仅允许用于自签/裸 IP 场景跳过 X.509 链与主机名校验，且**强制要求同时配置 `SPKIPin`**；无 Pin 的裸 `Insecure = true` 在配置校验阶段即被拒绝。
- **本地控制 Socket 隔离与鉴权（`/run/hyg/<iface>.sock`）**：
  - Unix 控制目录通过 `O_DIRECTORY | O_NOFOLLOW` 打开，强制校验 `0700` 权限与守护进程属主 UID，使用排他文件锁（`<iface>.lock`）防止多实例抢占，并通过 `0600` 随机实例口令（`<iface>.cookie` + 常量时间比对 `X-Hyg-Auth`）鉴权本地 CLI 请求。
  - 控制接口状态快照（`GET /v1/status` / `hyg show`）严格脱敏，绝不序列化明文 Token、Salamander 预共享密钥或 TLS 私钥。
- **抗 DoS 与防重放**：
  - 限制未鉴权并发连接数（`256`）、鉴权令牌桶限速（`128/s`，突发 `256`）、最大并发鉴权数（`64`）与 24 小时会话标记防重放缓存。
  - 全链路严格有界内存上限：配置文件 `1 MiB`、TLS 凭证总量 `16 MiB`、单 Peer 出站队列 `4 MiB`（Bulk 与 Priority 双队列共享预算）、全局出站队列合计 `256 MiB`（最多 64 个 Peer）、入站队列 `4 MiB`。
- **凭证全链路脱敏**：
  - `Config`、`InterfaceConfig`、`PeerConfig`、`SecretRef`、`SalamanderPassword` 均实现了定制的 `String()`、`Format()`、`LogValue()`、`MarshalJSON()` 脱敏。
  - `QLogDirectory` 写出 qlog 前通过 `h3qlog.RedactHeaders` 自动剥离 `HysteriaGuard-Auth` 等敏感请求头。
  - 钩子执行失败时默认脱敏 `stderr`（仅保留白名单内的固定系统错误短语），防止命令输出意外泄露密钥。

## 6. 代码目录结构

| 目录 / 文件 | 职责 |
| --- | --- |
| [`main.go`](../main.go) | 程序入口，转发至 `daemon.Main`（`hyg` 单二进制） |
| [`config/`](../config) | WireGuard `.conf` 解析（`wgconf.go`）、`DDNSInterval`/带宽等标量类型、配置校验、密钥/TLS 解析器与配置指纹 |
| [`daemon/`](../daemon) | `hyg` CLI（`up`、`down`、`run`、`show`、`reload`、`reresolve`、`check`、`genkey`、`spkipin`、`version`）、本地鉴权控制 Socket（`control*.go`）、`Runtime` 编排、生命周期钩子、OS 接口与内核路由/策略路由/CONNMARK 管理（`routes*.go`）、事务热重载与 Prometheus `/metrics` 服务 |
| [`device/`](../device) | L3 `RawDevice`（含 32 字节前置预留头）、最长前缀 `AllowedIPs` 路由器、入站 RPF 校验与有界入站队列 |
| [`transport/`](../transport) | 与底层协议解耦的 `Manager` / `Event` / `PeerID` 抽象接口、对象池队列与测试框架 |
| [`transport/hysteria/`](../transport/hysteria) | QUIC `Manager`、`ActiveSession`、`Dialer`（Dormant 休眠）、内置 DDNS 守护协程（`ddns.go`）、脱敏运行态快照（`status.go`）、`Listener`、L3 Priority/CoDel AQM（`l3aqm.go`）、Prometheus 指标、qlog 脱敏与 Socket 选项（`FwMark`、`BindInterface`） |
| [`transport/hysteria/connectip/`](../transport/hysteria/connectip) | RFC 9484 CONNECT-IP 握手元数据（`HysteriaGuard-Max-Packet`、`HysteriaGuard-FEC`）、Capsule、数据报封包与策略校验 |
| [`transport/hysteria/session/`](../transport/hysteria/session) | HTTP/3 Extended CONNECT 客户端/服务端、伪装回退、零拷贝预留头发送与批量数据报接收 |
| [`transport/hysteria/congestion/`](../transport/hysteria/congestion) | 双向带宽协商（`SelectServer`/`SelectClient`）及 Brutal / BBR 拥塞控制器（`bbr/`、`brutal/`、`common/`） |
| [`transport/hysteria/fec/`](../transport/hysteria/fec) | 自适应 Reed-Solomon `GF(2^8)` FEC 编码器、解码器、预热/丢包控制器与线缆编解码 |
| [`transport/hysteria/ipv4frag/`](../transport/hysteria/ipv4frag) | RFC 791 `DF=0` 内层 IPv4 透明分片组件 |
| [`transport/hysteria/obfs/`](../transport/hysteria/obfs) | Hysteria2 兼容 Salamander 混淆及 Linux `ReadBatch`/GSO/ECN Socket 包装层 |
| [`transport/hysteria/icmp/`](../transport/hysteria/icmp) | 本地 ICMPv4 Fragmentation Needed 与 ICMPv6 Packet Too Big 报文构造 |
| [`transport/hysteria/pmtu/`](../transport/hysteria/pmtu) | Path MTU 边界常量与辅助结构 |
| [`tun/`](../tun)、[`rwcancel/`](../rwcancel) | 保留自 `wireguard-go` 的跨平台 TUN 驱动（Linux、macOS、FreeBSD、OpenBSD、Windows） |

## 延伸阅读

- [项目总览（`README.zh-CN.md`）](../README.zh-CN.md)（[English](../README.md)）
- [配置与运维指南](configuration.zh-CN.md)（[English](configuration.md)）
- [隔离网络基准测试报告（`benchmarks.md`）](benchmarks.md)
- [配置示例（`hysteriaguard.conf.example`）](../hysteriaguard.conf.example)
