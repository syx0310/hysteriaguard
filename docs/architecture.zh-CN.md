# HysteriaGuard 架构与协议设计

[English](architecture.md) | 简体中文

HysteriaGuard 是一个基于 RFC 9484 CONNECT-IP 与 QUIC DATAGRAM 的三层（L3）VPN 守护进程。它将 WireGuard 风格的接口/路由配置体验与 Hysteria2 风格的拥塞控制（Brutal / BBR）、Salamander UDP 混淆以及自适应三层抗丢包机制结合在一起。

## 1. 设计原则与定位

- **纯三层 TUN 数据面**：每条隧道数据报直接承载一个完整的 IPv4 或 IPv6 数据包（包含完整 IP 头）。TCP、UDP、ICMP、ICMPv6、GRE 等所有 IP 协议均透明穿透，不在本地终止内层 TCP/UDP 流，也不做流拆分代理。
- **不是 WireGuard-over-QUIC**：HysteriaGuard 不实现 WireGuard Noise 握手或 WireGuard UDP 封包，不与 WireGuard 节点互通，也不提供 `wg` CLI 或 WireGuard UAPI。仅保留了 `wireguard-go` 中成熟的跨平台 OS TUN 适配层（`tun/`、`rwcancel/`）。
- **零自维护 `quic-go` Fork**：直接依赖 Hysteria2 官方维护的 `github.com/apernet/quic-go`，[go.mod](../go.mod) 中无任何本地 patch 或 `replace` 指令。
- **对齐 `wg-quick` 的路由与防环管理（`Table = auto | off | <表号|表名>`）**：默认 `Table = auto`，按各 Peer 的 `AllowedIPs` 自动管理内核路由——Linux 下自动跳过已被接口直连路由（如 `/24` 或 RFC 3021 `/31` 点对点地址）覆盖的前缀，对 `0.0.0.0/0` 与 `::/0` 自动启用 `FwMark` + `ip rule`（`suppress_prefixlength 0`）策略路由防止递归环路；设置 `Table = off` 则完全关闭自动路由，适配 `/31`、`PostUp ip addr ... peer ...` 与 BGP/BIRD/FRR 场景。

## 2. 系统分层与数据流

```mermaid
flowchart TD
    subgraph OS["操作系统网络栈"]
        TUN["TUN 设备 (L3 IPv4/IPv6)"]
    end

    subgraph Daemon["daemon/ 与 config/"]
        CONF["WireGuard .conf 解析与凭证校验"]
        RT["Runtime、SIGHUP 热重载、生命周期钩子、Prometheus /metrics"]
    end

    subgraph Device["device/ (RawDevice)"]
        ROUTE["最长前缀出站路由与入站 RPF 校验 (AllowedIPs)"]
        INQ["有界入站队列 (4 MiB)"]
    end

    subgraph Transport["transport/hysteria/ (Manager & ActiveSession)"]
        AQM["L3 分类器 + 优先队列 + CoDel AQM + RFC 3168 ECN CE"]
        PMTU["非阻塞 PMTU 同步与本地 ICMP/ICMPv6 PTB 生成"]
        FEC["自适应 RS-v1 FEC 编解码 (Context ID 2/3/4)"]
        CIP["RFC 9484 CONNECT-IP 会话 (HTTP/3 Extended CONNECT)"]
        CC["拥塞控制：Brutal / BBR (standard / conservative / aggressive)"]
        DIAL["支持 Dormant 休眠的 Dialer 与支持伪装的 Listener"]
    end

    subgraph QUIC["github.com/apernet/quic-go + transport/hysteria/obfs/"]
        H3["HTTP/3 + QUIC DATAGRAM (TLS 1.3)"]
        OBFS["可选 Salamander UDP 混淆 (ReadBatch / GSO / ECN)"]
        UDP["OS UDP Socket (FwMark / BindInterface)"]
    end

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
1. **TUN 批量读取**：`device.RawDevice` 从 OS TUN 批量读取三层 IP 包（Linux 下支持 `IFF_VNET_HDR` GSO/GRO offload）。
2. **路由与策略匹配**：根据目的 IP 做 `AllowedIPs` 最长前缀匹配定位目标 Peer；只要命中 `AllowedIPs`，Link-Local（`fe80::`/`ff02::`）、IPv6 分片与 IPsec ESP 均按纯 L3 语义完整透传（原生支持 DN42 / BGP Unnumbered / OSPFv3）。
3. **休眠唤醒（Dormant Dial Peer）**：若目标拨号 Peer 当前处于 `dormant` 静默态（`PersistentKeepalive = 0` 空闲超时后进入），该出站包会立即触发零退避建连唤醒。
4. **L3 报文分类与 AQM**：[transport/hysteria/l3aqm.go](../transport/hysteria/l3aqm.go) 在不破坏端到端语义的前提下以 $O(1)$ 复杂度分类调度：
   - `l3ClassControl`（TCP `SYN` / `SYN-ACK` / `FIN` / `RST`）：走优先队列，且在检测到外层丢包时做自适应冗余复发（符合 RFC 9293 幂等语义，不会触发误判 dupACK）。
   - `l3ClassPriority`（无载荷纯 TCP `ACK`/SACK、ICMP/ICMPv6、$\le 128$ 字节 DNS/NTP UDP）：走优先队列，绕过 Bulk 队列的 CoDel 丢包，保证反向 ACK 时钟稳定。
   - `l3ClassBulk`（其余数据流）：进入有界队列执行基于延迟的 CoDel AQM；若报文携带 `ECT(0)`/`ECT(1)`，先按 RFC 3168 原地标记 `CE`（`0b11`），避免不必要的硬丢包。
5. **PMTU 与本地 ICMP PTB 校验**：当报文超过当前有效内层 MTU（且上限 $\ge 1280$）时，立即丢弃并向本地 TUN 反向注入 ICMPv4 Fragmentation Needed（Type 3 Code 4）或 ICMPv6 Packet Too Big（Type 2 Code 0），驱动内层 TCP/UDP 自动收缩 MSS/MTU，杜绝 MTU 黑洞。`PostUp` 完成后还会自动从 OS 接口原子刷新本地地址（全局单播优先于 `fe80::`），即便省略 `.conf` 中的 `Address` 改用 `PostUp` 配 `peer` 地址，本地 ICMP PTB 依然生效。
6. **可选自适应 RS-v1 FEC**：外层丢包率低于 `0.2%` 时，走零开销原生 Context ID `0` 快路径；高于 `0.2%` 时自动切换至 Reed-Solomon（`GF(2^8)`）编码，使用 Context ID `2`（数据分片）与 `3`（校验分片）。
7. **QUIC DATAGRAM 与 Salamander 混淆**：HTTP/3 数据报交由 `apernet/quic-go`（由 Brutal 或 BBR 控制发包节奏），可选经 Salamander 按 UDP 包（或 Linux GSO 分段）独立加盐混淆后发出。

### 入站路径（外层网络 -> TUN）
1. **Salamander 解混淆**：在 Linux 上 `obfs` 包装层除 `ReadFrom` 外还完整拦截 `ReadBatch`（`recvmmsg`），确保 `quic-go` 的批量接收快路径绝不会绕过 Salamander，同时完整透传 ECN OOB 控制信息。
2. **QUIC / HTTP/3 数据报接收**：`session.Session` 校验 HTTP/3 Context ID，Context ID `0` 直通解包，Context ID `2`/`3`/`4` 进入 FEC 解码器与丢包反馈闭环。
3. **入站 RPF 与源地址校验**：`device.RawDevice` 严格校验入站 IP 包源地址是否属于该发送 Peer 的 `AllowedIPs`（与 WireGuard 一致的双向 `AllowedIPs` 语义）并验证 IP 头完整性。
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
| `HysteriaGuard-Padding` | 可选握手填充 |

服务端鉴权成功后返回 HTTP 状态码 **`233`**（沿用 Hysteria 约定）、`Capsule-Protocol: ?1`、`HysteriaGuard-Version: 1`、`HysteriaGuard-CC-RX`（`auto` 或字节/秒上限）、`HysteriaGuard-Session`（防重放唯一会话标记）以及 `HysteriaGuard-FEC: rs-v1`。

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
实现在 [transport/hysteria/obfs/](../transport/hysteria/obfs)：
- **线缆格式**：`[salt（8 字节随机盐）] || (plaintext XOR keystream)`，其中 `key = BLAKE2b-256(psk || salt)` 按 32 字节循环异或。
- **最小密钥长度**：4 字节。
- **额外开销**：每个 UDP 包固定增加 8 字节（自动纳入 QUIC DPLPMTUD 与内层 MTU 计算）。
- **Linux 内核加速兼容**：
  - **收包（`ReadBatch`）**：在 Linux 上包装 `quic-go` 的 `batchConn` 接口，对 `recvmmsg` 批量收到的每条消息分别解混淆，同时保留 ECN OOB 元数据。
  - **发包（GSO）**：对携带 `UDP_SEGMENT` 的聚合缓冲区逐段拆分、为每个分段独立生成随机 8 字节盐并加密、将 `UDP_SEGMENT` 段长自动 `+8` 发送（遇到内核报错时自动平滑降级为逐包发送）。
  - **Socket 控制**：透出 `Unwrap()` / `SyscallConn()`，保证 `SO_MARK`（`FwMark`）与 `SO_BINDTODEVICE`（`BindInterface`）完全正常工作。

## 4. 传输与性能机制

### 4.1 拥塞控制与双向带宽协商
两个发送方向（`client -> server` 与 `server -> client`）在 CONNECT-IP 握手期间独立决定拥塞控制算法：
- **Brutal**：协商出正的目标速率时启用（双方均配置时取 `min(发送方 MaxTx, 接收方 MaxRx)`），采用移植自 Hysteria2 的丢包补偿恒速发包算法，适合高丢包或限速严重的跨境链路。
- **BBR**（默认回退）：协商速率为 `0`（`auto`）或服务端启用 `IgnoreClientBandwidth = true` 时使用。通过 `BBRProfile` 支持 `standard`（默认）、`conservative`、`aggressive` 三档调优，并包含高丢包下 `PROBE_BW` 状态恢复修复。

### 4.2 非阻塞 PMTU、后台 1280 字节校验、运行中降级恢复与 ICMP PTB
HysteriaGuard 在保留接近 WireGuard 的快速建连体验的同时，严格落实 RFC 9484 §7.2 对 IPv6 最小 1280 字节内层 MTU 的要求，并支持长连接运行中路径 MTU 突降恢复：
- **握手即激活**：默认 `DisablePMTUD = false` 时，收到 HTTP/3 `233` 响应后会话立即进入活跃状态（40ms 链路建连约 `0.26s`），小包无需阻塞等待 10 秒即可先行通行。
- **后台 1280 字节独立验证（含临界区 Echo 实测确认）**：若初始 QUIC 数据报上限暂时 `< 1280` 字节，独立的后台验证协程会以有界 1 字节唤醒报主动推进 QUIC DPLPMTUD（不依赖用户流量，也无需开启 `PersistentKeepalive`）；一旦 `ProbeInnerPacketCeiling` 达到 `>= 1280` 字节立即同步路径 MTU 并退出（零持续后台发包）。当链路处于临界区（`ProbeInnerPacketCeiling < 1280 <= RawInnerPacketCeiling`，例如外层 MTU 1352 普通模式或外层 MTU 1360 Salamander 模式，`MaxDatagramPayloadSize = 1286`）时，验证器通过内部 RFC 9484 §7.2 ICMPv6 Echo（1232 字节载荷，经 Context ID 0 发送并在 RX 限速与 TUN 之前拦截，不泄漏至用户态）确认真实的 1280 字节双向交付，避免因保守的 7 字节打包余量误关可用连接。若超时仍无法完成 1280 字节交付（例如外层 MTU 仅 1320），或开启了 `DisablePMTUD = true` 导致原始上限永久 `< 1280`，HysteriaGuard 主动关闭 CONNECT-IP 请求流并明确记录 `ErrMinimumMTUUnavailable`，杜绝在线假死黑洞。
- **运行中路径 MTU 突降检测与恢复**：由于 `apernet/quic-go` 的 DPLPMTUD 仅向上搜索且 Linux `IP_PMTUDISC_PROBE` 不响应路由缓存 PMTU 下调，HysteriaGuard 会持续监测活跃会话的大包黑洞（发送 `>= 1280B` 大包后内层接收停滞或传输丢包率 `>= 50%`）。确认黑洞后立即启动有界 RFC 9484 §7.2 ICMPv6 Echo 二分探测，先瞬时下调 `innerMTU` 至 `1280` 再收敛到带 12 字节打包余量的安全上限，并发送 `EventPathMTUChanged` 触发本地 ICMP PTB 令活跃 TCP 流自动缩小 MSS 恢复满速（无需断线重连），之后每 30 秒尝试向上恢复探测。若运行中路径 MTU 跌破 1280 字节而小包仍通，则按 RFC 9484 §7.2 主动以 `ErrMinimumMTUUnavailable` 关闭会话。
- **零发包本地上限同步与 ICMP PTB**：稳态下 `syncPathMTU()` 仅通过 `CurrentDatagramSizeError()` 读取本地 QUIC 上限（同时支持上调与下调，并受已验证上限约束）而零额外线缆发包；超限 IP 包立即触发本地 ICMPv4/ICMPv6 PTB，驱动内层 TCP/UDP 准确收敛 MSS/MTU。

### 4.3 自适应三层 Reed-Solomon FEC（`rs-v1`）
- 启动默认处于**零开销直通模式**（`parity = 0`，Context ID `0`）；外层丢包率 `< 0.2%` 时保持零开销。
- 当外层丢包率超过阈值时，综合外层 QUIC 丢包统计与 Context ID `4` 接收端反馈，按二项分布动态计算冗余校验片数（默认每组 `k=16`、最大 `24` 数据片，最多 `16` 校验片，突发丢包自动开启最多 2 路交织），目标是将未恢复丢包组概率压到 `<= 0.1%`，保护内层 TCP 吞吐不雪崩。
- 接收循环通过带截止时间的上下文主动在解码器最早到期时间（暂存上限 `25 ms`）唤醒刷新，即便突发流量结束后彻底静默也能按时释放尾包并回报丢包反馈。
- 链路恢复干净连续 16 个统计窗口后自动回落到零开销直通模式。

### 4.4 空闲休眠模式（Dormant Mode，`PersistentKeepalive = 0`）
- `PersistentKeepalive` 默认为 `0`（关闭心跳）。
- 链路空闲达到 `IdleTimeout`（默认 `90s`）后，QUIC 以 `*quic.IdleTimeoutError` 关闭连接。
- 拨号器识别空闲超时（含 `context.Cause`）后不再在后台空转重连，而是切入 **`dormant` 静默态**：**0 UDP 发包、0 重连尝试、0 失败计数**。
- 一旦 TUN 收到匹配该 Peer `AllowedIPs` 的任意出站 IP 包，拨号器零退避瞬间唤醒重建会话。在休眠重拨期间排队的唤醒包享有有界建连保留窗口（`5 s`），其 CoDel 拥塞队龄从会话就绪时刻（`readyAt`）起算，避免高延迟重连时普通 UDP 首包被误判为过期丢弃。
- 若存在 NAT 映射保活或服务端需主动反向回连客户端的需求，配置非零 `PersistentKeepalive`（如 `25s`）即可关闭休眠并保持长连接。

## 5. 安全模型

- **自动推导 `PeerID`（免手动配置 ID）**：
  - **Token 模式**：`PeerID = SHA-256("hysteriaguard-v1-token-peer-id\x00" || token)`。服务端内存中仅保留 Token 的 SHA-256 摘要，加载后立即清零明文。
  - **mTLS 模式**：`PeerID = SHA-256(客户端叶子证书 SubjectPublicKeyInfo DER)`。
  - 同一个监听器可同时挂载 mTLS Peer 与 Token Peer（检测到混跑时服务端自动切换为 `tls.VerifyClientCertIfGiven`）。
- **TLS 1.3 证书校验与 `Insecure` 强制 Pin 约束**：
  - 拨号端默认使用系统根证书校验服务端证书链与 `ServerName`（默认取 `Endpoint` 主机名）。
  - `Insecure = true` 仅允许用于自签/裸 IP 场景跳过 X.509 链与主机名校验，且**强制要求同时配置 `SPKIPin`**；无 Pin 的裸 `Insecure = true` 在配置校验阶段即被拒绝。
- **抗 DoS 与防重放**：
  - 限制未鉴权并发连接数（`256`）、鉴权令牌桶限速（`128/s`，突发 `256`）、最大并发鉴权数（`64`）与 24 小时会话标记防重放缓存。
  - 全链路严格有界内存上限：配置文件 `1 MiB`、TLS 凭证总量 `16 MiB`、单 Peer 出站队列 `4 MiB`（Bulk 与 Priority 双队列共享该预算上限）、全局出站队列合计 `256 MiB`（最多 64 个 Peer）、入站队列 `4 MiB`。
- **凭证全链路脱敏**：
  - `Config`、`InterfaceConfig`、`PeerConfig`、`SecretRef`、`SalamanderPassword` 均实现了定制的 `String()`、`Format()`、`LogValue()`、`MarshalJSON()` 脱敏。
  - `QLogDirectory` 写出 qlog 前通过 `h3qlog.RedactHeaders` 自动剥离 `HysteriaGuard-Auth` 等敏感请求头。
  - 钩子执行失败时默认脱敏 `stderr`（仅保留白名单内的固定系统错误短语），防止命令输出意外泄露密钥。

## 6. 代码目录结构

| 目录 / 文件 | 职责 |
| --- | --- |
| [main.go](../main.go) | 程序入口，转发至 `daemon.Main` |
| [config/](../config) | WireGuard `.conf` 解析（`wgconf.go`）、配置校验、密钥/TLS 解析器与配置指纹 |
| [daemon/](../daemon) | CLI（`-config`、`-check`、`-version`、`-verbose`、`genkey`）、`Runtime` 编排、`PreUp`/`PostUp`/`PreDown`/`PostDown` 钩子、OS 接口配置、WireGuard 风格内核路由与策略路由管理器（`routes.go`）、`SIGHUP` 事务热重载与回滚、Prometheus `/metrics` 服务 |
| [device/](../device) | L3 `RawDevice`、最长前缀 `AllowedIPs` 路由器、入站 RPF 校验与有界入站队列 |
| [transport/](../transport) | 与底层协议解耦的 `Manager` / `Event` / `PeerID` 抽象接口与测试框架 |
| [transport/hysteria/](../transport/hysteria) | QUIC `Manager`、`ActiveSession`、`Dialer`（含 Dormant 休眠）、`Listener`、L3 Priority/CoDel AQM（`l3aqm.go`）、Prometheus 指标、qlog 脱敏与平台 Socket 选项（`FwMark`、`BindInterface`） |
| [transport/hysteria/connectip/](../transport/hysteria/connectip) | RFC 9484 CONNECT-IP 元数据、Capsule、数据报封包与策略校验 |
| [transport/hysteria/session/](../transport/hysteria/session) | HTTP/3 Extended CONNECT 客户端/服务端、伪装回退与入站数据报校验 |
| [transport/hysteria/congestion/](../transport/hysteria/congestion) | 双向带宽协商（`SelectServer`/`SelectClient`）及 Brutal / BBR 拥塞控制器（`bbr/`、`brutal/`、`common/`） |
| [transport/hysteria/fec/](../transport/hysteria/fec) | 自适应 Reed-Solomon `GF(2^8)` FEC 编码器、解码器、控制器与线缆编解码 |
| [transport/hysteria/obfs/](../transport/hysteria/obfs) | Hysteria2 兼容 Salamander 混淆及 Linux `ReadBatch`/GSO/ECN Socket 包装层 |
| [transport/hysteria/icmp/](../transport/hysteria/icmp) | 本地 ICMPv4 Fragmentation Needed 与 ICMPv6 Packet Too Big 报文构造 |
| [transport/hysteria/pmtu/](../transport/hysteria/pmtu) | Path MTU 边界常量与辅助结构 |
| [tun/](../tun)、[rwcancel/](../rwcancel) | 保留自 `wireguard-go` 的跨平台 TUN 驱动（Linux、macOS、FreeBSD、OpenBSD、Windows） |

## 延伸阅读

- [配置与运维指南](configuration.zh-CN.md)（[English](configuration.md)）
- [配置示例（`hysteriaguard.conf.example`）](../hysteriaguard.conf.example)
