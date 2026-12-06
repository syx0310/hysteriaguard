# HysteriaGuard (`hyg`)

[English](README.md) | 简体中文

HysteriaGuard（二进制命令为 `hyg`）是一个基于 **RFC 9484 CONNECT-IP over QUIC/HTTP/3** 构建的三层（L3）TUN VPN 守护进程。它将 WireGuard 风格的 `.conf` 配置、路由管理（`Table = auto | off | <表号>`）与单二进制 CLI 体验（`hyg up`、`hyg show`、`hyg reload`、`hyg down`），同 Hysteria2 的 Brutal / BBR 拥塞控制、自适应 Reed-Solomon 前向纠错（FEC）、Salamander UDP 混淆、HTTP/3 站点伪装以及内置 DDNS 动态域名追踪结合在一起。

> **纯三层 IP 隧道定位**：每条数据报直接承载完整的 IPv4 或 IPv6 分组。TCP、UDP、ICMP/ICMPv6、GRE、IPsec ESP 以及动态路由协议（BGP、基于 `fe80::` / `ff02::` 的 OSPF/OSPFv3）均原样透明穿透，不在本地终结 TCP 连接、不引入用户态四层代理协议栈，也不拆分流。HysteriaGuard 不使用 WireGuard 握手或线缆格式，不与标准 WireGuard 节点直接互通。

---

## 核心特性

- **单二进制 `hyg` 与纯 `.conf` 配置**：单一可执行文件同时涵盖守护进程生命周期（`up`、`down`、`run`、`reload`、`check`）、基于本地安全套接字 `/run/hyg/<iface>.sock` 的实时状态观测（`hyg` / `hyg show`）、DDNS 即时重解析（`reresolve`）及密钥/证书指纹工具（`genkey`、`spkipin`）。
- **面向高丢包与长肥广域网的传输引擎**：
  - 双方向在握手期独立协商 **Brutal**（带丢包补偿的恒定速率发包）或 **BBR**（支持 `standard`、`conservative`、`aggressive` 三档）。
  - **自适应 RS-v1 FEC**（`GF(2^8)`）：外层丢包 `< 0.2%` 时走零额外开销原生直通快路径；丢包升高时自动启用冗余校验与突发交织恢复内层包。
  - **L3 优先级调度与 CoDel AQM**：TCP `SYN`/`FIN`/`RST`、纯 ACK、ICMP 与小包 DNS/NTP 走独立优先队列；大流量队列启用 CoDel 与 RFC 3168 ECN `CE` 原地标记。
- **抗干扰混淆、主动探测伪装与灵活鉴权**：
  - 兼容 Hysteria2 的 **Salamander** UDP 混淆（完整适配 Linux `recvmmsg` 批量收包、UDP GSO 与 ECN）。
  - 未鉴权或非 CONNECT-IP 的 HTTP/3 请求可通过 `MasqueradeURL` 反向代理至真实网站。
  - 支持 **Token** 预共享密钥、**mTLS** 双向证书（`ClientCA` + `SPKIPin`），或在同一监听端口混跑两种模式；密钥支持明文、`env:VAR`、`file:/绝对路径`，并在日志、CLI 与 qlog 中全链路脱敏。
- **内置 DDNS 与零流量空闲休眠（Dormant）**：
  - 域名 `Endpoint` 默认每 `30s`（`DDNSInterval`）检测对端公网 IP 变更，发现变化立即零退避重连且**不销毁重建 TUN 网卡**；上游 DNS 临时故障时保持现有会话不断流。
  - 默认 `PersistentKeepalive = 0`，空闲超时后自动进入 `dormant` 静默态（**0 UDP 报文、0 DNS 轮询**），下一包出站流量到达瞬间唤醒重连。
- **自动防环路由与动态路径 MTU**：
  - `Table = auto` 自动按 `AllowedIPs` 下发路由，并在 Linux 全隧道（`0.0.0.0/0`、`::/0`）下自动配置 `FwMark` + `ip rule` + `nft`/`iptables` UDP `CONNMARK`（兼容严格 `rp_filter=1`）；`Table = off` 适配 `/31` 点对点与 FRR / BIRD 动态路由。
  - 握手双向协商 `MaxInnerPacketBytes`，配合非阻塞快速 DPLPMTUD、运行中 PMTU 突降恢复、RFC 791 `DF=0` IPv4 分片及本地 ICMP/ICMPv6 Packet Too Big 合成反馈，避免大包黑洞。

---

## 编译与安装

需要 **Go 1.26** 及以上版本：

```sh
make
sudo make install
```

默认编译并安装 `/usr/bin/hyg`（可通过 `PREFIX` 或 `BINDIR` 覆盖）。

---

## 快速上手

### 1. 生成鉴权密钥（及可选证书公钥指纹）

```sh
hyg genkey
# 示例输出：8fK2mP9xQ4nL7vR1tY6wZ3cB5jH0sD8eA2uF4gJ6kM8

# 若使用自签服务端证书，可一键提取叶子证书的 SPKIPin：
hyg spkipin /etc/hyg/server-cert.pem
```

### 2. 编写服务端与客户端配置

**服务端（`/etc/hyg/hyg0.conf`）**：

```ini
[Interface]
Address = 10.70.0.1/24
ListenPort = 4433
TLSCert = /etc/hyg/fullchain.pem
TLSKey = /etc/hyg/privkey.pem
Salamander = file:/etc/hyg/salamander.key
MasqueradeURL = https://example.com

[Peer]
Token = file:/etc/hyg/peer1.token
AllowedIPs = 10.70.0.2/32
MaxTx = 200 Mbps
MaxRx = 200 Mbps
```

**客户端（`/etc/hyg/hyg0.conf`）**：

```ini
[Interface]
Address = 10.70.0.2/32
Salamander = file:/etc/hyg/salamander.key

[Peer]
Endpoint = gw.example.com:4433
Token = file:/etc/hyg/peer1.token
AllowedIPs = 10.70.0.0/24
MaxTx = 100 Mbps
MaxRx = 200 Mbps
```

*（裸 IP 自签 `Insecure + SPKIPin`、mTLS、全隧道及 `Table = off` BGP/DN42 等模板详见 [`hysteriaguard.conf.example`](hysteriaguard.conf.example)。）*

### 3. 预检、启动与状态查看

```sh
# 离线校验配置语法、密钥文件、证书与路由策略
sudo hyg check hyg0

# 后台启动（同步等待 TUN、路由与 PostUp 全部就绪，失败直接回显错误）
sudo hyg up hyg0

# 查看实时状态（无参数直接运行 `hyg` 等同于 `hyg show`）
sudo hyg
```

`hyg` 终端输出示例：

```text
interface: hyg0
  addresses: 10.70.0.2/32
  mtu: 1280 (datagram gso: off)

peer: 8fK2mP9xQ4nL7vR1tY6wZ3cB5jH0sD8eA2uF4gJ6kM8
  role: dial (auth: token, obfs: salamander)
  endpoint: gw.example.com:4433 -> 203.0.113.42:4433 (ddns: 30s, checked 6s ago)
  allowed ips: 10.70.0.0/24
  session: active (uptime: 2h 14m 9s, rtt: 36.4 ms, inner mtu: 1398 B)
  congestion: brutal (tx target: 100.0 Mbps)
  fec: rs-v1 (parity: 1/16, interleave: 1, warmup: off, sent: 142 shards, recovered: 19 pkts)
  latest receive: 1s ago
  transfer: 4.18 GiB received, 912.40 MiB sent
```

---

## `hyg` 命令速查

| 命令 | 说明 |
| --- | --- |
| `hyg` / `hyg show [all \| interfaces \| <iface>] [--json]` | 查看接口、Peer、拥塞控制、FEC、PMTU 与 DDNS 实时状态 |
| `hyg show <iface> <字段>` | 单字段脚本查询：`peers`、`endpoints`、`allowed-ips`、`latest-handshakes`、`latest-receives`、`transfer`、`persistent-keepalive`、`listen-port`、`fwmark`、`pmtu`、`fec`、`ddns`、`dump` |
| `hyg up [-v] <iface \| 配置路径>` | 后台拉起接口守护进程并同步等待初始化完成 |
| `hyg down <iface \| 配置路径>` | 优雅关闭运行中的接口（依次执行 `PreDown`、路由清理、TUN 关闭与 `PostDown`） |
| `hyg run [-v] <iface \| 配置路径>` | 前台运行守护进程（供 `systemd` `hyg@.service` 或容器使用） |
| `hyg reload [all \| <iface \| 配置路径>]` | 在线原子校验并热重载配置（不销毁重建 TUN 网卡，失败自动回滚） |
| `hyg reresolve [--force] [--json] <iface> [--] [peer]` | 立即重解析 DDNS 域名 Endpoint（IP 变化或指定 `--force` 时触发重连） |
| `hyg check <iface \| 配置路径>` | 离线校验配置、密钥引用与证书链（不创建网卡、不执行钩子） |
| `hyg genkey` | 生成 43 字符无填充 Base64URL 随机鉴权密钥 |
| `hyg spkipin [证书文件 \| -]` | 从 PEM/DER 证书文件或标准输入计算 `sha256:<base64>` 格式的 `SPKIPin` |
| `hyg version` | 打印版本号 |

传入裸接口名（如 `hyg0`）时，按顺序查找 `$HYG_CONFIG_DIR`、`/etc/hyg/hyg0.conf` 与 `/etc/hysteriaguard/hyg0.conf`（macOS/BSD 额外查找 `/usr/local/etc/hyg` 与 `/opt/homebrew/etc/hyg`）。

### `systemd` 服务托管

```ini
# /etc/systemd/system/hyg@.service
[Unit]
Description=HysteriaGuard Tunnel (%i)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=/usr/bin/hyg check /etc/hyg/%i.conf
ExecStart=/usr/bin/hyg run /etc/hyg/%i.conf
ExecReload=/usr/bin/hyg reload %i
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

---

## 支持平台

`hyg` 内置跨平台 TUN 驱动，并通过参数数组直接调用系统网络工具（除用户自定义钩子外不经过 Shell）：

- **Linux**：`ip`（启用全隧道自动策略路由时配合 `nft` 或 `iptables`）
- **macOS、FreeBSD、OpenBSD**：`ifconfig` 与 `route`（macOS 下 `Name` 须为 `utun` 或 `utun[0-9]+`，OpenBSD 下须为 `tun` 或 `tun[0-9]+`）
- **Windows**：Wintun + `netsh`

---

## 文档导航

- **配置与运维指南**：[简体中文](docs/configuration.zh-CN.md) | [English](docs/configuration.md)
- **架构与协议设计**：[简体中文](docs/architecture.zh-CN.md) | [English](docs/architecture.md)
- **多基线隔离网络性能测试报告**：[简体中文](docs/benchmarks.md)
- **配置模板示例**：[`hysteriaguard.conf.example`](hysteriaguard.conf.example)

## 开源协议

MIT。移植与改编组件保留其原始开源许可声明。
