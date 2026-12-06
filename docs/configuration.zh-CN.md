# HysteriaGuard 配置与运维指南

[English](configuration.md) | 简体中文

HysteriaGuard 采用纯 WireGuard 风格的 `.conf` INI 配置格式：包含且仅包含一个 `[Interface]` 段与一个或多个 `[Peer]` 段。可直接参考 [`hysteriaguard.conf.example`](../hysteriaguard.conf.example) 起步。

## 1. 命令行用法（`hyg`）

```sh
# 生成 43 字符无填充 base64url 随机 Token，或从证书一键计算 SPKIPin
hyg genkey
hyg spkipin /etc/hyg/server-cert.pem

# 仅校验语法、密钥、TLS 证书与策略（支持传接口名或 .conf 文件路径）
hyg check hyg0
hyg check /etc/hyg/hyg0.conf

# 后台拉起接口（同步等待 TUN、路由与 PostUp 完成并回传报错）或优雅停机
sudo -E hyg up hyg0
sudo hyg down hyg0

# 查看实时运行状态（无参数直接敲 `hyg` 等价于 `hyg show`）
sudo hyg
sudo hyg show interfaces
sudo hyg show hyg0
sudo hyg show hyg0 --json
sudo hyg show hyg0 endpoints
sudo hyg show hyg0 ddns

# 同步热重载配置与手动立即重解析 DDNS 域名
sudo hyg reload hyg0
sudo hyg reresolve hyg0
sudo hyg reresolve hyg0 --peer 8fK2mP9x --force

# 前台运行（供 systemd / 容器托管）、开启调试日志或查看版本
sudo -E hyg run -v hyg0
hyg version
```

- **目标参数解析（`<interface | config-path>`）**：`up`、`run`、`check`、`down`、`reload`、`reresolve` 既接受显式 `.conf` 路径（包含 `/` 或 `\`、以 `.conf` 结尾，或通过 `-c` / `-config` 指定），也接受裸接口名（如 `hyg0`）。传入裸接口名时依次在 `$HYG_CONFIG_DIR`、`/etc/hyg/<iface>.conf`（macOS/BSD 额外查找 `/usr/local/etc/hyg` 与 `/opt/homebrew/etc/hyg`，Windows 查找 `%ProgramData%\hyg`）以及 `/etc/hysteriaguard/<iface>.conf` 中定位配置文件。
- **`hyg show` 单字段查询**：`hyg show <iface> <字段>` 可输出便于脚本解析的制表符分隔字段，支持 `peers`、`endpoints`、`allowed-ips`、`latest-handshakes`、`transfer`、`persistent-keepalive`、`listen-port`、`fwmark`、`pmtu`、`fec`、`ddns` 与 `dump`；对 `hyg show [all | interfaces | <iface>]` 追加 `--json` 可输出结构化 JSON。
- **控制目录覆盖与兼容参数**：多实例隔离环境可通过 `-run-dir /path` 或环境变量 `HYG_RUN_DIR=/path` 指定运行态控制 Socket 目录；旧版标志写法（`hyg -c /etc/hyg/hyg0.conf`、`hyg -check -c ...`、`hyg -version`）保持兼容。

## 2. 文件语法规则

- **段落**：必须有且仅有一个 `[Interface]` 段，以及 `1`–`64` 个 `[Peer]` 段（受总出站队列 256 MiB / 单 Peer 4 MiB 上限约束）。段名与键名均**大小写不敏感**（与 `wg-quick` 一致）。不再支持旧版 TOML 段落（如 `[Transport]`、`[[Peer]]`）或顶层裸键。
- **键值对**：`Key = Value`（键名与值首尾空格/Tab 自动裁剪）。
- **注释**：整行以 `#` 或 `;` 开头视为注释；**不剥离行内注释**（值中的 `#` 和 `;` 会原样保留，以便在 Shell 钩子命令和密钥中安全使用）。
- **可重复键**：
  - `Address` 与 `AllowedIPs` 既可多行重复，也可在单行内用英文逗号 `,` 分隔。
  - `PreUp`、`PostUp`、`PreDown`、`PostDown` 可多行重复；每行代表一条完整 Shell 命令（行内逗号原样保留）。
  - 其余所有键在同一段落内最多出现一次。
- **上限约束**：配置文件最大 `1 MiB`；接口地址最多 `256` 条；单个 Peer 最多 `4,096` 条 `AllowedIPs`（全局合计最多 `16,384` 条）。

## 3. `[Interface]` 配置项参考

### 核心配置项

| 键名 | 类型 | 默认值 | 说明与校验规则 |
| --- | --- | --- | --- |
| `Name` | 字符串 | 配置文件主名（如 `hyg0.conf` -> `hyg0`，空路径默认 `hyg0`）；macOS 默认 `utun`，OpenBSD 默认 `tun` | TUN 接口名称。仅允许 `[A-Za-z0-9_.-]`，不能以 `-` 开头。在线热重载（`hyg reload` / `SIGHUP`）期间不可修改。 |
| `Address` | IP / CIDR 列表 | *(空)* | 分配给 TUN 接口的单播主机地址（支持多行/逗号分隔，如 `10.70.0.2/32, fd00:70::2/128`、RFC 3021 点对点 `/31` 如 `172.16.0.0/31`、或 `fe80::1/64`）。省略掩码时默认 IPv4 为 `/32`、IPv6 为 `/128`；拒绝 IPv4-mapped IPv6。也可留空并通过 `PostUp` 配地址。热重载期间不可修改。 |
| `MTU` | 整数 | `1280` | TUN 接口 MTU（范围 `1280`–`65534`）。需为外层 QUIC/HTTP/3（及 Salamander）开销留余量，公网 1500 MTU 链路建议 `1280`–`1360`。热重载期间不可修改。 |
| `Table` | `auto` \| `off` \| `<表号\|表名>` | `auto` | 控制按各 Peer 的 `AllowedIPs` 自动写入内核路由（对齐 `wg-quick`）。`auto`：写入非 `/0` 路由（Linux 下自动跳过已被接口直连路由如 `/24`、`/31` 覆盖的前缀），对 `0.0.0.0/0` / `::/0` 自动在 Linux 启用 `FwMark` + `ip rule` 防环策略路由，并为 IPv4 全隧道安装 `nft`（缺省回退 `iptables`）UDP `CONNMARK` 保存/恢复规则以兼容严格 `rp_filter=1`。`off`：完全不写入任何 `AllowedIPs` 路由与规则（适用于 `/31`、`PostUp ip addr ... peer ...` 或 BGP/FRR/BIRD）。`<表号\|表名>`（仅 Linux，`1`–`4294967295` 或表名）：将全部 `AllowedIPs` 路由写入指定表，不建 `ip rule` 与自动 `FwMark`。热重载期间不可修改。 |
| `ListenPort` | uint16（`1`–`65535`） | *(未设置)* | 全网卡 UDP 监听端口（等价于 `:<port>`），与 `ListenAddress` 互斥。存在任意服务端 accept `[Peer]`（无 `Endpoint`）时二选一必填；纯客户端禁止设置。 |
| `ListenAddress` | `[host]:port` | *(未设置)* | 显式 UDP 监听地址与端口（如 `0.0.0.0:4433`、`[::]:4433`），与 `ListenPort` 互斥。 |
| `TLSCert` | 文件路径 | *(未设置)* | 服务端 TLS 证书 PEM 文件（叶子证书 + 中间链）。监听时必填；无 accept Peer 时禁止设置。 |
| `TLSKey` | 文件路径 | *(未设置)* | 服务端 TLS 私钥 PEM 文件。监听时必填。 |
| `ClientCA` | 文件路径 | *(未设置)* | 服务端 mTLS 客户端 CA 证书 PEM 文件。只要存在省略 `Token` 的 accept Peer 即必填；全 Token 服务端可省略。 |
| `Salamander` | 密钥 | *(未设置)* | Hysteria2 兼容的 Salamander UDP 混淆预共享密钥（明文、`env:VAR` 或 `file:/绝对路径`，长度 `>= 4` 字节）。同时作用于监听端口，并默认被所有 dial Peer 继承。 |
| `MasqueradeURL` | HTTP(S) URL | *(未设置)* | 服务端对非 CONNECT-IP 或鉴权失败的 HTTP/3 请求执行反向代理的目标站点（不可内嵌用户名密码）。未设置时返回 `404 Not Found`。 |
| `FwMark` | uint32 | `0` | 外层 QUIC UDP Socket 标记（Linux `SO_MARK`），配合 `ip rule` 做策略路由，支持十进制或 `0x` 十六进制（如 `0xca6c`）。 |
| `PreUp` | 命令（可重复） | *(无)* | 创建 TUN 设备**之前**按顺序执行的 Shell 命令。 |
| `PostUp` | 命令（可重复） | *(无)* | 配置并启动 TUN 设备**之后**按顺序执行的 Shell 命令；失败时自动执行 `PreDown`/`PostDown` 回滚。 |
| `PreDown` | 命令（可重复） | *(无)* | 进程退出或 `PostUp` 回滚、关闭设备**之前**按顺序执行的 Shell 命令。 |
| `PostDown` | 命令（可重复） | *(无)* | 关闭设备与传输层**之后**按顺序执行的 Shell 命令。 |

### 可选 / 进阶配置项

| 键名 | 类型 | 默认值 | 说明与校验规则 |
| --- | --- | --- | --- |
| `BindInterface` | 字符串 | *(未设置)* | 将外层 UDP Socket 绑定到指定物理网卡（如 `eth0`，Linux 下使用 `SO_BINDTODEVICE`），防止路由回环。 |
| `MetricsListenAddress` | 数字 `ip:port` | *(未设置)* | 在 `GET /metrics` 暴露有界 Prometheus 文本指标（如 `127.0.0.1:9100`）。主机部分必须是纯数字 IP（不能是域名）。支持 `hyg reload` / `SIGHUP` 热变更。 |
| `IgnoreClientBandwidth` | 布尔 | `false` | 服务端开关：忽略客户端声明的 `MaxTx`/`MaxRx`，向客户端通告 `auto` 并强制双方向均使用 BBR 拥塞控制。 |
| `IdleTimeout` | 时长 | `90s` | QUIC `MaxIdleTimeout`（如 `30s`、`2m`）。当 `PersistentKeepalive = 0` 的 dial Peer 触发该超时后，自动进入零流量的 `dormant` 休眠态。 |
| `DisablePMTUD` | 布尔 | `false` | 禁用 QUIC DPLPMTUD（`quic.Config.DisablePathMTUDiscovery`）。常态请保持 `false`；若开启后初始 QUIC 数据报上限无法承载 RFC 9484 要求的 1280 字节 IPv6 最小包，会话会快速失败并报错 `ErrMinimumMTUUnavailable`。 |
| `DatagramGSO` | 布尔 | `false` | 开启带 WAN 子突发节奏控制的外层 QUIC UDP GSO 多包合并发送（`EnableDatagramGSOBatching`）。适合千兆/万兆高带宽场景降低单包 `sendmsg` 系统调用开销；常态默认 `false`。 |
| `QLogDirectory` | 目录路径 | *(未设置)* | 排障用 QUIC/HTTP/3 qlog 输出目录（敏感请求头 `HysteriaGuard-Auth` 自动脱敏）。生产常态建议留空。 |

## 4. `[Peer]` 配置项参考

Peer 的**角色**与**鉴权模式**全部自动推导，无需手动填写 `Role`、`AuthProfile` 或 `PeerID`：
- **角色**：配置了 `Endpoint` = **拨号端（client / dial）**；未配置 `Endpoint` = **监听接入端（server / accept）**。
- **鉴权**：配置了 `Token` = **Token 鉴权**；未配置 `Token` = **mTLS 双向证书鉴权**。

### 核心配置项

| 键名 | 类型 | 默认值 | 适用角色 | 说明与校验规则 |
| --- | --- | --- | --- | --- |
| `Endpoint` | `host:port` | *(未设置)* | Dial | 远端服务器域名/IP 与 UDP 端口（如 `vpn.example.org:4433`、`[2001:db8::1]:4433`）。服务端 accept Peer 留空。 |
| `Token` | 密钥 | *(未设置)* | Dial / Accept | 共享鉴权密钥（明文、`env:VAR` 或 `file:/绝对路径`，`1`–`256` 字节，推荐用 `hyg genkey` 生成 43 字符密钥）。与 mTLS 凭据互斥（dial 不可同时填 `TLSCert`/`TLSKey`，accept 不可同时填 `SPKIPin`）。 |
| `AllowedIPs` | CIDR 列表 | *(必填)* | Dial / Accept | 网段前缀列表（多行/逗号分隔，如 `10.80.0.0/16, fd00:80::/64`）。**双向语义**：出站选路 + 入站源地址授权校验（涵盖 Link-Local `fe80::`、IPv6 分片与 IPsec ESP），且在 `Table != off` 时驱动内核路由写入。主机位会自动按掩码规整（如 `10.70.0.2/24` -> `10.70.0.0/24`）；跨 Peer 规整后完全重复的前缀会被拒绝。 |
| `MaxTx` | 带宽 | `auto`（`0`） | Dial / Accept | 本端最大发送带宽上限（如 `100 Mbps`、`50MB/s`、`1 Gbps` 或 `auto`）。非零时协商 Brutal，为 `auto`/留空时回退 BBR。 |
| `MaxRx` | 带宽 | `auto`（`0`） | Dial / Accept | 向对端声明的本端最大接收带宽上限。 |
| `PersistentKeepalive` | 时长或秒数 | `0`（关闭） | Dial | 保活心跳间隔（支持纯秒数如 `25` 或 Go 时长如 `25s`）。默认 `0` 开启零后台流量的 `dormant` 空闲休眠与出站包秒级唤醒；若需维持 NAT 映射可设为 `25s`。 |
| `ServerName` | 字符串 | `Endpoint` 主机名 | Dial | TLS SNI 与 HTTP/3 `:authority`。在通过裸 IP 或反代连接但需要校验证书域名时可显式指定。 |
| `CAFile` | 文件路径 | *(系统根证书)* | Dial | 自建/私有 CA PEM 文件路径；省略时默认校验操作系统根证书库。 |
| `SPKIPin` | `sha256:<base64>` | *(未设置)* | Dial / Accept | 对端叶子证书 SubjectPublicKeyInfo 的 SHA-256 摘要（base64，有/无 `=` 填充均可）。Dial 端用于固定服务端公钥（`Insecure = true` 时**强制必填**）；Accept 端（mTLS 模式）用于唯一标识并校验客户端证书。 |
| `Insecure` | 布尔 | `false` | Dial | 跳过 X.509 证书链与主机名校验（用于自签证书/裸 IP）。**必须与 `SPKIPin` 同时配置**，单独设置 `Insecure = true` 会被拒绝。 |
| `TLSCert` | 文件路径 | *(未设置)* | Dial（mTLS） | mTLS 模式下客户端证书 PEM 文件路径（此时省略 `Token`）。 |
| `TLSKey` | 文件路径 | *(未设置)* | Dial（mTLS） | mTLS 模式下客户端私钥 PEM 文件路径。 |
| `Salamander` | 密钥或 `none` | *(继承 `[Interface]`)* | Dial | 针对单个拨号 Peer 覆盖 Salamander PSK（明文、`env:`、`file:`，长度 `>= 4` 字节）；设为 `none` 可显式关闭 `[Interface]` 级默认混淆。 |

### 可选 / 进阶配置项

| 键名 | 类型 | 默认值 | 适用角色 | 说明与校验规则 |
| --- | --- | --- | --- | --- |
| `BBRProfile` | 枚举 | `standard` | Dial / Accept | 启用 BBR 拥塞控制时的激进程度档位：`standard`、`conservative` 或 `aggressive`。 |
| `FECWarmup` | 布尔 | `false` | Dial / Accept | 开启会话初段有界 RS-v1 FEC 冗余预热（首个有效传输层丢包采样到达前，按每组 1 个校验分片发送，上限 48 个数据分片或 12 个校验分片），用于保护高延迟高丢包链路上的 TCP 慢启动首轮突发；常态默认 `false`。 |
| `DDNSInterval` | 时长、秒数或 `off` | `30s`（域名）/ `0`（IP） | Dial（域名 `Endpoint`） | 活跃会话期间的后台 DDNS 域名重解析间隔（非零时最小 `5s`，填 `0` 或 `off` 关闭定时轮询）。解析出的首选目标 IP 变化时零退避重拨且不销毁 TUN 网卡；上游 DNS 瞬时故障时保留活跃连接不断流；进入 `dormant` 休眠态自动暂停轮询；单向发包无回包时提前探活并重查 DNS。裸 IP 与 accept Peer 禁止设置。 |

### 支持的带宽单位
`MaxTx` 与 `MaxRx` 接受 `auto`（等价于 `0` / BBR 回退）或 `<数值>[ ]<单位>`（换算后必须为精确整数字节/秒）：
- 十进制字节/秒：`Bps` / `B/s`、`KBps` / `KB/s`（$10^3$）、`MBps` / `MB/s`（$10^6$）、`GBps` / `GB/s`（$10^9$）。
- 十进制比特/秒：`bps` / `bit/s`、`Kbps` / `kbit/s`、`Mbps` / `Mbit/s`、`Gbps` / `Gbit/s`。

## 5. 密钥写法与 TLS 校验矩阵

### 密钥引用语法（`Token` 与 `Salamander`）
| 写法 | 示例 | 说明 |
| --- | --- | --- |
| 环境变量（推荐） | `Token = env:HG_PEER_TOKEN` | 启动与 `hyg reload` / `SIGHUP` 重载时读取；配合 `sudo` 运行时请加 `-E`。 |
| 密钥文件（推荐） | `Token = file:/etc/hyg/peer.key` | 必须为指向普通文件的绝对路径（自动裁剪末尾 `\r`/`\n`）。 |
| 配置文件明文 | `Token = <43字符Token>` | 兼容 WireGuard 习惯，开箱即用；请对 `.conf` 执行 `chmod 600`。 |

### Dial 端服务端证书校验矩阵
| 场景 | `CAFile` | `SPKIPin` | `Insecure` | 校验行为 |
| --- | --- | --- | --- | --- |
| **1. 公网域名证书（默认）** | 未填 | 未填 | `false` | 使用系统根证书校验完整证书链与 `ServerName`。 |
| **2. 公网证书 + 公钥固定** | 未填 | 已填 | `false` | 系统根证书链 + `ServerName` 校验，**并额外**校验证书 SPKI Pin。 |
| **3. 私有 CA 签发** | 已填 | 未填 | `false` | 使用 `CAFile` 校验证书链与 `ServerName`。 |
| **4. 私有 CA + 公钥固定** | 已填 | 已填 | `false` | 使用 `CAFile` 校验证书链与 `ServerName`，**并额外**校验 SPKI Pin。 |
| **5. 自签证书 / 裸 IP** | 未填 | **必填** | `true` | 跳过 X.509 链与主机名校验，**强制精确校验叶子证书 `SPKIPin`**。 |
| *(非法配置)* | 任意 | **未填** | `true` | **校验拒绝**：`Insecure requires SPKIPin`。 |

直接使用 `hyg` 提取叶子证书的 `SPKIPin`：

```sh
hyg spkipin leaf.pem
```

## 6. 拥塞控制与带宽协商矩阵

| 服务端 `IgnoreClientBandwidth` | 客户端 `MaxTx` | 服务端 `MaxRx` | 客户端 -> 服务端算法 |
| --- | --- | --- | --- |
| `true` | 任意 | 任意 | **BBR**（服务端通告 `auto`） |
| `false` | `0`（`auto`） | 任意 | **BBR** |
| `false` | `> 0` | `0`（`auto`） | **Brutal**（速率 = `client.MaxTx`） |
| `false` | `> 0` | `> 0` | **Brutal**（速率 = `min(client.MaxTx, server.MaxRx)`） |

| 服务端 `IgnoreClientBandwidth` | 客户端 `MaxRx` | 服务端 `MaxTx` | 服务端 -> 客户端算法 |
| --- | --- | --- | --- |
| `true` | 任意 | 任意 | **BBR** |
| `false` | `0`（`auto`） | 任意 | **BBR**（客户端未声明接收能力时服务端不盲猜 Brutal 速率） |
| `false` | `> 0` | `0`（`auto`） | **Brutal**（速率 = `client.MaxRx`） |
| `false` | `> 0` | `> 0` | **Brutal**（速率 = `min(client.MaxRx, server.MaxTx)`） |

## 7. 生命周期钩子、控制 Socket 与在线热重载

- **本地控制 Socket**：每个运行中的接口都会绑定受鉴权保护的本地控制 Socket——Linux 默认 `/run/hyg/<iface>.sock`（macOS/BSD 默认 `/var/run/hyg/<iface>.sock`，Windows 默认 `%ProgramData%\hyg\run\<iface>.sock`；可通过 `HYG_RUN_DIR` 或 `-run-dir` 覆盖）。运行目录强制校验 `0700` 权限、非符号链接与属主 UID，通过内核排他锁（`<iface>.lock`）保证单实例互斥，并使用 `0600` 随机实例口令（`<iface>.cookie`）鉴权 `hyg show`、`hyg reload`、`hyg reresolve` 与 `hyg down` 请求。
- **钩子执行方式**：按配置顺序逐条通过 `/bin/sh -c`（Unix）或 `cmd /C`（Windows）执行，单条命令默认超时 **30 秒**。
- **占位符与环境变量**：命令中所有 `%i` 均替换为实际接口名（如 `hyg0`，或 macOS 下内核分配的 `utun4`），同时自动注入环境变量 `HYG_INTERFACE=<接口名>` 与 `HG_INTERFACE=<接口名>`。
- **启动顺序（`hyg up` / `hyg run`）**：获取 `<iface>.lock` -> `PreUp` -> 创建 TUN -> 添加 Peer -> 绑定 Metrics -> 配置 OS IP/MTU/UP -> 安装受管路由/规则并应用自动 `FwMark`（`Table != off` 时）-> 启动收发循环 -> `PostUp` -> 从 OS 接口刷新本地地址供合成 ICMP PTB 使用 -> 暴露 `<iface>.sock`（并解除 `hyg up` 阻塞）。
  - 任意 `PreUp` 失败会直接中止启动，不会创建 TUN。
  - 任意 `PostUp` 失败（或启动被取消）会自动在独立上下文中执行 `PreDown` -> 清理受管路由/规则 -> 关闭设备与传输层 -> `PostDown` 回滚，最后释放 `<iface>.lock` 并以非零状态码退出。
- **退出顺序（`hyg down` 或 `SIGINT`/`SIGTERM`）**：解绑 `<iface>.sock` -> `PreDown` -> 清理受管路由/规则 -> 关闭设备/传输层/Metrics -> `PostDown` -> 释放 `<iface>.lock`（清理阶段单条钩子报错不会阻断后续清理）。
- **配置校验（`hyg check` / `-check`）**：校验语法、凭证与平台 `Table` 约束；不创建 TUN、不监听端口、不改动路由、**绝不执行任何钩子**。
- **在线热重载（`hyg reload <iface>` 或 Unix `SIGHUP`）**：
  - 重新加载 `.conf` 及外部密钥文件/环境变量，校验完整快照后事务性更新运行态；若任一步骤失败则自动回滚至旧配置（`hyg reload` 会同步返回报错与退出码）。
  - **零中断快路径**：当仅修改 `[Peer]` 的 `PersistentKeepalive` 和/或 `DDNSInterval` 时，直接在活跃会话上原地热更新，不中断收发循环、不断开现有 QUIC 连接。
  - **不会重复执行** `PreUp`、`PostUp`、`PreDown`、`PostDown`。
  - `Name`、`Address`、`MTU`、`Table` 在热重载期间不可变（修改需执行 `hyg down` + `hyg up` 或重启服务）；`MetricsListenAddress`、Peer 列表、Token、`AllowedIPs`（及对应受管路由）、`PersistentKeepalive`、`DDNSInterval`、`MaxTx`/`MaxRx`、`BBRProfile`、`FECWarmup` 与 Salamander 密钥均支持在线热更新。

## 8. 典型部署示例

### 8.1 公网域名证书客户端 + 服务端（Token + Salamander + Linux NAT 转发）

**服务端（`/etc/hyg/hyg0.conf`）**：

```ini
[Interface]
Address = 10.70.0.1/24
MTU = 1360
ListenPort = 4433
TLSCert = /etc/hyg/fullchain.pem
TLSKey = /etc/hyg/privkey.pem
Salamander = file:/etc/hyg/salamander.key
MasqueradeURL = https://example.com
MetricsListenAddress = 127.0.0.1:9100
PostUp = sysctl -w net.ipv4.ip_forward=1
PostUp = iptables -A FORWARD -i %i -s 10.70.0.0/24 -j ACCEPT
PostUp = iptables -A FORWARD -o %i -d 10.70.0.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
PostUp = iptables -t nat -A POSTROUTING -s 10.70.0.0/24 -o eth0 -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -s 10.70.0.0/24 -j ACCEPT
PostDown = iptables -D FORWARD -o %i -d 10.70.0.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -s 10.70.0.0/24 -o eth0 -j MASQUERADE

[Peer]
Token = file:/etc/hyg/client1.token
AllowedIPs = 10.70.0.2/32
MaxTx = 200 Mbps
MaxRx = 200 Mbps
```

**客户端（`/etc/hyg/hyg0.conf`）** *（默认 `Table = auto`，会自动为 `AllowedIPs` 安装并在退出时清理路由，无需手写 `PostUp = ip route add`）*：

```ini
[Interface]
Address = 10.70.0.2/32
MTU = 1360
Salamander = file:/etc/hyg/salamander.key

[Peer]
Endpoint = vpn.example.org:4433
Token = file:/etc/hyg/client1.token
AllowedIPs = 10.70.0.0/24, 10.80.0.0/16
MaxTx = 100 Mbps
MaxRx = 200 Mbps
```

### 8.2 裸 IP 自签服务端（`Insecure = true` + 强制 `SPKIPin` + 全局代理）

在 Linux 默认 `Table = auto` 下，配置 `AllowedIPs = 0.0.0.0/0` 会自动探测未占用的 `FwMark`/路由表（从 `51820` 起）、为外层 QUIC Socket 打标、添加 `not fwmark` 与 `suppress_prefixlength 0` 规则防环，并在退出时自动清理：

```ini
[Interface]
Address = 10.70.0.2/32

[Peer]
Endpoint = 192.0.2.10:4433
Insecure = true
SPKIPin = sha256:REPLACE_WITH_SERVER_LEAF_SPKI_BASE64=
Token = env:HG_PEER_TOKEN
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25s
```

### 8.3 点对点互联（`/31` 或 `PostUp peer`）+ `Table = off`（BGP / DN42 / FRR / BIRD）

**方式 A — RFC 3021 `/31` 点对点子网**（内核自动生成 `172.16.0.0/31 dev hyg0 proto kernel scope link` 直连路由，`Table = off` 保证不把 `0.0.0.0/0` 写入系统路由表）：

```ini
[Interface]
Address = 172.16.0.0/31
Table = off

[Peer]
Endpoint = vpn.example.org:4433
Token = env:HG_PEER_TOKEN
AllowedIPs = 0.0.0.0/0, ::/0
```

**方式 B — 省略 `Address` + `PostUp` 建立点对点 Peer 路由**（`PostUp` 完成后自动刷新本地地址，ICMP PTB 依然生效；同时原生放行 `fe80::` 便于 BGP Unnumbered 建邻）：

```ini
[Interface]
Table = off
PostUp = /sbin/ip addr add dev %i 172.16.19.254/32 peer 172.16.73.254/32
PostUp = /sbin/ip -6 addr add dev %i fe80::1/64

[Peer]
Endpoint = vpn.example.org:4433
Token = env:HG_PEER_TOKEN
AllowedIPs = 0.0.0.0/0, ::/0
```

### 8.4 同端口混跑 mTLS + Token 服务端

```ini
[Interface]
Address = 10.70.0.1/24
ListenPort = 4433
TLSCert = /etc/hyg/server-chain.pem
TLSKey = /etc/hyg/server-key.pem
ClientCA = /etc/hyg/client-ca.pem

# Peer 1：mTLS 鉴权（无 Token，由客户端叶子证书 SPKIPin 唯一标识）
[Peer]
SPKIPin = sha256:REPLACE_WITH_CLIENT1_LEAF_SPKI_BASE64=
AllowedIPs = 10.70.0.2/32

# Peer 2：Token 鉴权（无需客户端证书，与 mTLS Peer 共享同一监听端口）
[Peer]
Token = file:/etc/hyg/client2.token
AllowedIPs = 10.70.0.3/32
```

### 8.5 Linux `systemd` 托管模板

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

启用与平滑重载：

```sh
sudo systemctl enable --now hyg@hyg0
sudo systemctl reload hyg@hyg0
```

## 9. 可观测性与排障

### 命令行实时检视（`hyg show`）
执行 `sudo hyg`（或 `sudo hyg show hyg0`）可直接查看脱敏后的实时会话状态（`active` / `dormant` / `connecting`）、QUIC 平滑 RTT、当前生效内层 MTU、协商出的拥塞控制算法、RS-v1 FEC 冗余比、流量计数与 DDNS 域名解析状态。面向脚本与监控采集时，可查询单个制表符字段（`sudo hyg show hyg0 pmtu`、`fec`、`ddns`、`dump`）或导出 JSON（`sudo hyg show hyg0 --json`）。

### 核心 Prometheus 指标（`GET /metrics`）
在 `[Interface]` 配置 `MetricsListenAddress` 后，守护进程仅在 `GET /metrics` 暴露按推导 `peer_id` 标记的 Prometheus 文本指标：

| 指标名 | 含义 |
| --- | --- |
| `hysteriaguard_peer_session_active` | `1` 表示 CONNECT-IP 会话在线，`0` 表示断开或处于 `dormant` 休眠态 |
| `hysteriaguard_peer_inner_mtu_bytes` | 当前生效的内层 IP MTU（已扣除外层 PMTU 与 FEC 开销） |
| `hysteriaguard_peer_rtt_nanoseconds` / `cwnd_bytes` | 外层 QUIC 平滑 RTT 与拥塞窗口大小 |
| `hysteriaguard_peer_quic_gso_enabled` | `1` 表示当前 UDP Socket 已启用内核 GSO |
| `hysteriaguard_peer_icmp_packet_too_big_total` / `ipv4_tx_fragments_total` | 本地生成的 ICMPv4/ICMPv6 PTB 报文计数与 `DF=0` IPv4 透明分片发包计数 |
| `hysteriaguard_peer_fec_shards_sent_total` / `fec_packets_recovered_total` | 自适应 RS-v1 FEC 发出的分片数与成功恢复的内层包数 |
| `hysteriaguard_peer_ddns_resolutions_total` / `ddns_failures_total` / `ddns_switches_total` | 内置 DDNS 解析总次数、瞬时失败次数与目标 IP 无损切换次数 |
| `hysteriaguard_peer_tx_packets_total` / `rx_packets_total` | 按 Peer 统计的内层三层转发收发包数 |
| `hysteriaguard_peer_packets_lost_total` / `quic_drops_total` | 外层 QUIC 丢包数与本地 QUIC 发送丢弃数 |
| `hysteriaguard_peer_stale_drops_total` / `ecn_marked_total` | CoDel AQM 超时丢包数与 RFC 3168 ECN CE 标记数 |
| `hysteriaguard_peer_reconnects_total` / `session_failures_total` | 重连与会话失败计数（处于 `dormant` 休眠态时保持不变） |
| `hysteriaguard_auth_failures_total` / `auth_limited_total` | 服务端鉴权失败与触发令牌桶限速次数 |

### 常见排障要点
- **加上默认路由后隧道瞬间断连（路由回环）**：确保外层 QUIC `Endpoint` IP 走物理网卡直连路由（不要落入 `hyg0`），或使用默认 `Table = auto` / 配合 `FwMark` + `ip rule` / `BindInterface` 隔离外层流量。
- **PPPoE 或封装链路下大包卡顿**：将 `[Interface]` 中的 `MTU` 降至 `1280`–`1360`，并查看 `sudo hyg show hyg0 pmtu` 或 `hysteriaguard_peer_inner_mtu_bytes`。
- **DDNS 域名换 IP 后想立即切换**：执行 `sudo hyg reresolve hyg0` 立即触发重解析，并通过 `sudo hyg show hyg0 ddns` 确认切换结果。
- **`PostUp` 报权限不足**：确认进程具备 `CAP_NET_ADMIN` / `root` 权限（若启用 `BindInterface` 或 `FwMark` 还需 `CAP_NET_RAW`）。
- **高吞吐 Linux 主机 UDP 缓冲区调优**：若高并发压测时出现内核 UDP 收包丢弃，可检查 `sysctl net.core.rmem_max net.core.wmem_max`（高速 QUIC 场景通常建议调至 `7500000` 字节左右）。

## 延伸阅读

- [项目总览（`README.zh-CN.md`）](../README.zh-CN.md)（[English](../README.md)）
- [架构与协议设计](architecture.zh-CN.md)（[English](architecture.md)）
- [隔离网络基准测试报告（`benchmarks.md`）](benchmarks.md)
- [配置示例（`hysteriaguard.conf.example`）](../hysteriaguard.conf.example)
