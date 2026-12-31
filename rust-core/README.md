# 独立 VLESS Encryption Rust 核心

源码版本 **0.4.0**。XHTTP 和 Mux 跟进 **Xray-core v26.12.31**，保留 v26.11.9 的 ENC 互通测试。编译工具链固定为 **Rust 1.100.0**，依赖通过 `Cargo.lock` 锁定。进程自身完成加密握手、记录层和转发，不启动或嵌入 Go Xray。

新增 [XHTTP packet-up + Cloudflare Tunnel](../docs/XHTTP.md)。浏览器预设由客户端 Xray 实现。TCP Mux 增加空闲保活和阻塞子流隔离，详见[保活和断流日志](#保活和断流日志)。

本项目尚未经过独立安全审计。普通 Encryption 基线和后续实验功能的验证范围分别记录于 [VALIDATION.md](VALIDATION.md)。Debian 13 上的 v0.3.1 systemd 三节点及 NVIDIA target smoke 已完成；临时节点已删除并恢复原 0.2.0 安装。长时间运行、移动网络、其他公网目标和完整 fingerprint parity 尚未验证；off-host 入站测试未做。

v0.3.6 增加服务端出站 TCP 拨号重试，首次重试等待 50 毫秒。Mux 子流拨号失败时会向客户端报告该子流的失败。普通 TCP 出站读取错误增加空闲时长 `idle_ms`。

## 已支持的范围

- 普通 VLESS Encryption 使用 `mlkem768x25519plus` 协议的 ML-KEM-768 + X25519 混合密钥交换。
- ML-KEM-768 认证，支持最多 8 层 ML-KEM 认证中继。
- `native`、`xorpub`、`random` 外观；AES-256-GCM、ChaCha20-Poly1305。
- 1-RTT、带防重放缓存的 0-RTT 会话恢复、nonce 溢出换钥。
- TCP、普通 UDP、Mux TCP 和 XUDP 转发；IPv4、IPv6、域名目标。
- XHTTP packet-up 的 HTTP/1.1 回源，默认路径元数据、POST 请求体和填充，支持服务端对先到的 POST、乱序和重复包进行处理。客户端到边缘使用 TLS、HTTP/2 和可选 ECH。不提供其他 XHTTP 模式、h2c 回源或源站 TLS 终止。
- 入站与出站 TCP keepalive、握手 / 连接 / 空闲超时、TCP 半关闭宽限期。
- 有上限的连接、握手、Mux 子流、会话和防重放缓存；可复用的数据缓冲区。

- 实验性 XTLS Vision + VLESS Encryption：TCP 直连模式，包含 VLESS Addons 帧、Continue / End / Direct 状态处理；支持单 TCP 与官方 Xray v26.11.9 测过的 Mux/XUDP 组合场景。直接 UDP 请求仍拒绝。
- 实验性 REALITY + VLESS Encryption：TLS 1.3、X25519 / X25519MLKEM768 TLS 密钥交换、ClientHello AES-GCM 认证、Ed25519/HMAC-SHA512 证书证明、时间窗口与有界防重放缓存；可选 ML-DSA-65 额外证书证明。支持与 Vision 组合，Encryption 认证固定为 ML-KEM-768。
- REALITY 会为已认证 ClientHello 临时连接配置的目标站，读取目标 ServerHello / CCS / 初始加密记录长度，并以目标协商参数塑形本地握手；之后 VLESS 应用流量仍转发到客户端请求的 destination。只在当前实现支持的完整 ServerHello、套件 / 群组与初始 TLS 1.3 flight 等限制内进行；ML-DSA-65 证书较大，可能超出目标记录长度。
- 多节点管理：独立配置、独立 systemd 模板实例；安装后进入菜单，选择后才创建节点。

暂不支持普通 TLS 节点、其他传输、路由 / GeoIP / GeoSite、XUDP 在不同 Mux 连接之间迁移原 UDP socket、自定义握手 padding、会话期限范围。REALITY 不是完整指纹复刻：当前需要完整 ServerHello 位于单个 TLS record、兼容 CCS、支持的 TLS 1.3 cipher suite（`0x1301..=0x1303`）和 X25519 / X25519MLKEM768 group；不能重现 PSK / resumption 或 post-handshake 行为。目标不可达、返回格式不支持或 profile 不兼容时，已认证连接可能失败。实验互通不能证明完整协议兼容、安全性或抗探测效果。不兼容的配置会明确拒绝。客户端必须支持 VLESS Encryption；普通 VLESS 客户端无法使用。

握手发送最小 padding，不复现 Xray 默认的随机 padding 和延迟分片；三种外观的密钥和记录处理均可互通，但握手的长度与时序分布不同。

## 构建和独立运行

从仓库根目录执行：

```bash
cd rust-core
cargo build --release --locked
./target/release/vless-rust init --config rust.json --host YOUR_SERVER_IP --port 18443
./target/release/vless-rust check --config rust.json
./target/release/vless-rust run --config rust.json
```

`init` 创建新配置并输出客户端链接；已有文件会被拒绝覆盖。Linux 新文件权限为 `0600`。Windows 二进制名为 `vless-rust.exe`。首次先使用独立端口，并在服务器安全组与防火墙放行对应 TCP 端口。

所有创建入口默认使用 ML-KEM-768 认证，也可显式设置并选择外观。

```bash
./target/release/vless-rust init --config rust.json --host YOUR_SERVER_IP --port 18443 --auth mlkem768 --mode random
```

`keygen` 只输出两端的 Encryption 参数 JSON，不修改文件。配置和生成的链接均含连接凭据。

核心仅接受 64 字节的 ML-KEM-768 认证 seed，包括多层中继中的每一层。`--auth x25519` 和包含 32 字节旧认证密钥的运行配置会报错。已有配置可通过 `configure --config FILE --host HOST --auth mlkem768 --rekey` 转换，客户端须导入输出的新链接。未指定 `--rekey` 的配置操作保留 ML-KEM 凭据。

VLESS Encryption 保留 Xray 兼容的 ML-KEM-768 + X25519 混合临时密钥交换，REALITY 使用其协议所需的 X25519 密钥。独立 X25519 Encryption 认证已移除。

### XHTTP packet-up

```bash
./target/release/vless-rust init --config tunnel.json --xhttp --host edge.example.com
./target/release/vless-rust listen --config tunnel.json
./target/release/vless-rust link --config tunnel.json --host 192.0.2.32 \
  --server-name edge.example.com --fingerprint firefox
./target/release/vless-rust run --config tunnel.json
```

`--port` 是本地 HTTP 回源端口，省略时在 10000–60000 中选择一个未监听的端口。默认地址为 `127.0.0.1`。菜单另外检查已停止节点的端口分配。客户端从边缘的 443 访问，导出时可以用 `--edge-port` 指定其他受支持端口。客户端 `--host` 是连接地址，`--server-name` 同时设置 SNI 和 XHTTP Host。没有域名时，`init --xhttp` 生成 `change-me.invalid` 占位链接。使用前请修改地址、SNI 和 Host。

`--fingerprint chrome|firefox|safari` 可用于 XHTTP 和 REALITY 的 `init`、`configure` 及三个导出命令。导出时的覆盖只影响本次输出。XHTTP 默认开启 ECH，使用 `https://1.1.1.1/dns-query` 查询 HTTPS 记录。Xray 26.12.31 的 Safari 预设必须显式指定 `--no-ech`，SNI 可见。XHTTP 不接受 Vision 或 REALITY。部署和故障排查见[完整说明](../docs/XHTTP.md)。

### 实验性 Reality

```bash
./target/release/vless-rust init --config reality-vision.json --host YOUR_SERVER_IP \
  --port 18444 --reality --vision --auth mlkem768
```

`--reality` 的默认 SNI / 目标分别为 `www.nvidia.com` / `www.nvidia.com:443`，两者可以通过 `--server-name DOMAIN` 与 `--target HOST:PORT` 单独覆盖。程序随机生成 REALITY 私钥与 short ID、随机 SpiderX 路径，以及对应的公开 `pbk`。`--mldsa65` 可选择性添加额外 ML-DSA-65 证明（默认关闭，随机生成 seed，链接 `pqv` 公钥由 seed 派生）。`--vision` 可与 `--reality` 组合，设置 `flow=xtls-rprx-vision`，VLESS Encryption 认证使用 ML-KEM-768。`link` 重建相同凭据，`configure` 默认保留已有凭据，`capabilities` 报告可用能力。

普通 REALITY 配置例：

```json
{
  "private_key": "<32-byte X25519 key, base64url without padding>",
  "short_id": "<2..16 hex digits, even length>",
  "spider_x": "/<random-path>",
  "server_name": "www.nvidia.com",
  "target": "www.nvidia.com:443",
  "max_time_diff_secs": 300
}
```

省略此字段是普通 Encryption 节点。时间窗口必须为 `1..3600` 秒；服务器应保持时间同步。认证失败、SNI / short ID 不匹配、过期或重放的 ClientHello 不会进入 VLESS 转发，而是把原始连接转发到配置的目标站。此转发受握手超时和连接 / 握手并发限制，因此不是无限期的通用目标站代理。

REALITY authenticated path currently depends on the configured target: it connects there to capture handshake characteristics; unauthenticated connections still relay their original bytes to that target. The separate ALPN/SNI metadata probe validates the target's certificate chain and hostname using platform trust roots; up to 32 profiles are cached for ten minutes, keyed by the selected target address, SNI and ALPN offer. For a private or test target, `target_ca_certificates` may add up to 16 explicitly trusted DER certificates encoded as unpadded base64url. No application data is sent in the probe. Certificate verification on the independent metadata connection does not prove the target handles the capture and probe ClientHello identically. Unavailable or unsupported TLS targets cause the authenticated handshake to fail. The target resolver rejects any resolved address that would loop back to this listener.

0.3.11 仍逐连接读取目标站的实际握手记录。首次访问会按原有的 100 毫秒间隔等待后续记录，并独立验证目标证书。同一目标地址、SNI 和 ALPN 的并发请求共享一次证书探测。缓存命中且本次套件、密钥交换组、ServerHello 记录长度及后续记录长度序列均匹配时，若套接字没有排队的数据，就省去最后一次等待。记录内容、密钥和随机数不会从缓存重放。目标站在匹配序列之后延迟发送的额外记录可能不被计入，完整 TLS 指纹等价仍未验证。

`limits.allow_private_destinations` 同时应用到 REALITY 未认证 fallback、目标握手采样和元数据探测，默认拒绝内网及特殊用途 target。显式设为 `true` 才允许此类目标；此选择也允许未经认证的连接经 fallback 到达配置的内网 target，不能仅按已认证代理流量评估。元数据探测连接使用采样时选中的同一目标地址；本服务监听地址的循环转发检查不受该开关影响。

本机 Windows OpenSSL TLS echo target 实际协商 `X25519`；Debian 的 `www.nvidia.com` target 实际协商 `X25519MLKEM768`。两类 REALITY + Vision 均通过 Xray v26.11.9 客户端；NVIDIA 用例也观察到 SNI acknowledgement 和匹配的 ServerHello / 初始记录长度。其他目标、完整 TLS 流量形态和完整指纹等价仍未验证。

### 实验性 XTLS Vision

```bash
./target/release/vless-rust init --config vision.json --host YOUR_SERVER_IP --port 18445 --vision
```

链接会设置 `flow=xtls-rprx-vision`。Vision 处理 VLESS Addons 帧并识别 TLS 1.3 应用数据后的 Direct 转换；直接 UDP 请求仍拒绝。Vision 可与 REALITY 组合。Xray v26.11.9 localhost 测试验证了 REALITY + Vision 的 30 个认证 / appearance / AEAD / Mux 组合，以及 ML-DSA-65 子集。random appearance 的 raw TLS Direct 数据仍按 Xray 规则掩蔽 record header。Direct 计数只观察到 downlink 转换，uplink Direct 为 0；Mux 开启时 echo 成功但未发生 Direct 转换。不能据此宣称完整 Vision 等价或全功能支持。

普通认证连接的 TLS fingerprint 变换不适用；REALITY + Vision 组合虽可互通，但这些测试不证明完整 TLS 指纹伪装或 Vision 上下行均实现 Direct。

### REALITY 可选 ML-DSA-65 证明

`--mldsa65` 仅能配合 `--reality`。它在原有 Ed25519 TLS CertificateVerify 和 HMAC 证书证明之外，提供 ML-DSA-65 签名；客户端通过链接的 `pqv` 参数配置 `mldsa65Verify`。这与 TLS cipher suite / 密钥协商中的 PQ 支持是两项不同能力。Xray v26.11.9 在 Windows localhost 用例中用正确公钥确认 `uConn.Verified: true`；提供错误的非空验证公钥时，官方客户端没有建立通过代理的测试流。此结果只覆盖互通，不是恶意输入、证书解析或侧信道审计。

## Linux systemd 一键安装

在 Linux systemd 主机以 root 运行仓库根目录的一键脚本：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/x0fun1/vless-enc-script/main/install.sh)
```

可用 `--port`、`--host` 和 `--mode` 设置本次菜单会话中新节点的默认值，`--auth` 仅接受 `mlkem768`。脚本下载并校验 GitHub Actions 发布的同版本预编译二进制与部署包，安装核心、`venc`、IPv4 设置脚本和模板后进入菜单。服务器不需要 Rust/Cargo，也不编译源码。`--no-menu` 仅安装 / 更新。只有用户依次选择 1 → 1 后，才生成独立 UUID、密钥、配置和客户端链接，不填写端口则随机选择 `10000–60000` 内未占用且未分配的 TCP 端口。

菜单类型 1 是普通 Encryption，类型 2 为 REALITY + Vision，类型 3 为 XHTTP packet-up。三者都使用 ML-KEM-768 + X25519 混合密钥交换和 ML-KEM-768 Encryption 认证。类型 2 可选 ML-DSA-65 证明（默认关闭），SNI 和目标默认 `www.nvidia.com` 和 `www.nvidia.com:443`。类型 1、2 可自动检测公网地址。类型 3 只询问已发布域名，不使用安装时的 `--host` 或公网 IP 自动检测。运行 `sudo venc` 管理节点。

- **1 节点管理**（1 创建、2 查看信息和链接、3 删除、4 导出 Xray 出站 JSON、5 自定义客户端域名和指纹并导出）
- **2 服务与日志**（1 状态、2 日志、3 启动、4 停止、5 重启运行中的节点）
- **3 系统维护**（1 更新迁移、2 IPv4 优先、3 [TCP 测速与调优](../README.md#tcp-测速与调优)、4 卸载全部）

子菜单按 0 返回，主菜单按 0 退出。TCP 调优按回车继续，输入 n 或 N 后回车取消。其他确认提示输入 1 执行，输入 0 或直接回车取消。选项 2 → 5 会先列出正在运行的节点并要求确认。选项 3 → 1（主菜单也可输入 10）确认后会执行最新版安装器。安装器在更新前检查全部配置，旧 X25519 认证须先通过原核心显式 `configure --rekey` 转换并更新客户端链接，再执行升级。

菜单及其他交互提示在 20 秒内没有完成输入时会自动退出，释放管理锁。可用 `VENC_INPUT_TIMEOUT_SECONDS` 调整等待秒数；只接受正整数，其他值回退到 20 秒。

菜单 3 → 2 在 glibc Linux 上更新 `gai.conf`，为 IPv4 设置较高的地址选择优先级。它备份并保留原有 precedence 规则，IPv6 仍可用。运行 `sudo /usr/local/bin/prefer-ipv4 restore` 可撤销该策略。

- 新节点目录：`/usr/local/etc/vless-rust/nodes/node-<32位UUID>/`。
- 配置：目录内 `config.json`，`root:vless-rust`、`0640`；目录为 `0750`。
- 公网地址和通用链接：目录内 `public-host`、`link.txt`，`root`、`0600`。专用链接按需生成，不额外写入磁盘。
- 新节点服务：`vless-rust@node-<32位UUID>.service`，独立系统账户，允许监听低端口。
- 旧版单节点自动显示为 `legacy`，仍使用原 `config.json`、`public-host` 和 `vless-rust.service`；选择菜单 3 → 1 前不改写。菜单 3 → 1 会保留 UUID、端口、Encryption/Reality 凭据及原启停状态，将其迁入节点目录并切换到实例服务。旧版配置缺少公网地址时会提示输入。
- 配置仍存在的已停止节点保留端口分配，防止之后重启时冲突；删除节点才释放分配。
- 创建失败只删除本次新配置，不重启旧节点；无法停止失败的新服务时保留其配置供恢复。
- 安装器和菜单共享文件锁，避免多个会话并发修改节点 / 分配端口。
- 更新保留启用状态与配置，重启之前正在运行的实例，停止的节点不会自动启动。安装或更新失败尝试恢复快照；恢复失败保留报出的 `/tmp/vless-rust-rollback.*`。
- 故障退出 5 秒后重启，60 秒最多 5 次，防止错误配置反复重启。

本地仓库可用 `sudo bash rust-core/install.sh --binary FILE` 仅安装核心及菜单。`--config FILE` 是显式导入旧版单节点的兼容入口；已有单节点配置不同时会拒绝覆盖，不会自动启用或启动导入节点。需要另外保存该节点的 `public-host`，再手动 `systemctl enable --now vless-rust`。

查看与管理：

```bash
systemctl status vless-rust@node-<ID> --no-pager
journalctl --namespace=vless-rust -u vless-rust@node-<ID> -f --no-pager
journalctl --namespace=vless-rust --since "24 hours ago" --no-pager
journalctl --namespace=vless-rust -u vless-rust@node-<ID> --since "24 hours ago" --no-pager
systemctl restart vless-rust@node-<ID>
```

旧版单节点和所有模板实例统一写入 `vless-rust` 日志命名空间。安装器为此命名空间启用持久存储，并配置 journald 的 `MaxRetentionSec=25h` 与 `MaxFileSec=1h`。项目 timer 每小时轮转并清理超过 25 小时的归档日志，重启后会补跑错过的日历任务。清理服务依赖命名空间 journald，并只对该命名空间的日志目录开放写权限。多留一个小时用于 journal 文件边界，日志至少滚动保留一天，通常约 25–26 小时，不会在某个整点清空当天日志。策略只应用于 vless-rust 节点，不改变主机其他服务的日志设置；空间不足或高日志量触发 journald 空间上限时，实际时长仍可能缩短。

不能与其他服务在相同监听地址和端口同时运行。安装不会停止原 Xray。更新正在运行的节点会短暂中断已有连接。远程一键入口依赖与安装器版本一致的 GitHub Release。源码版本尚未发布时，请先在 Linux 上构建，再从仓库根目录运行 `sudo bash rust-core/install.sh --binary rust-core/target/release/vless-rust`。

## 从现有普通节点迁移

在 Linux 使用 Python 3 转换当前脚本生成的普通配置：

```bash
sudo python3 rust-core/tools/import_xray.py --input /usr/local/etc/xray/config.json --output /root/vless-rust.json --listen 0.0.0.0:18443
rust-core/target/release/vless-rust check --config /root/vless-rust.json
sudo bash rust-core/install.sh --config /root/vless-rust.json
printf '%s\n' YOUR_SERVER_IP | sudo tee /usr/local/etc/vless-rust/public-host >/dev/null
sudo chmod 0600 /usr/local/etc/vless-rust/public-host
sudo systemctl enable --now vless-rust
```

转换保留 UUID 和 Encryption 私钥；接受 uniform raw-TCP Vision flow，其它流量组合、REALITY / TLS 入站、额外入站、路由、DNS 和自定义出站配置会被拒绝，不会静默丢弃功能。DNS 使用操作系统解析器和返回顺序，与原 `UseIPv4v6` 策略可能不同。

## 保活和断流日志

默认 `limits`：

| 参数 | 默认值 | 作用 |
| --- | ---: | --- |
| `keepalive_idle_secs` | 60 | TCP 空闲多久后开始保活 |
| `keepalive_interval_secs` | 15 | TCP 保活探测间隔 |
| `keepalive_retries` | 4 | Linux 等支持平台的失败探测次数 |
| `handshake_timeout_secs` | 15 | 等待握手和认证的最长时间 |
| `connect_timeout_secs` | 10 | DNS 和出站拨号各自的超时。TCP 拨号的全部尝试共用一个预算 |
| `idle_timeout_secs` | 900 | 双向均无应用数据的最长时间 |
| `half_close_timeout_secs` | 30 | 一侧 EOF 后，等待另一侧数据的最长连续空闲时间；仍有数据传输时会延长 |
| `max_connections` | 1024 | TCP 入站或 XHTTP 逻辑会话上限。全部出站另外共用同等数量的额度 |
| `max_handshakes` | 32 | 同时执行握手的上限 |
| `max_mux_streams` | 128 | 每条 Mux 连接的子流上限，每条子流还要占用节点的一份出站额度 |
| `mux_keepalive_secs` | 15 | 承载过 TCP 的 Mux 主连接空闲时发送协议 KeepAlive。0 可关闭，最大 86400 |
| `mux_queue_timeout_secs` | 2 | 单个子流的上传队列满后，允许调度器等待的秒数。超时只重置该子流，范围 1–86400 |
| `max_sessions` | 1024 | 保存的 0-RTT 会话上限 |
| `max_resumes_per_session` | 1024 | 单票据恢复预算。默认值允许利用已分配的空位，其他数值严格执行 |
| `strict_resume_limit` | false | 设为 true 时，1,024 次也作为硬上限。默认不写入配置文件 |
| `allow_private_destinations` | false | 是否允许代理及 REALITY fallback / 采样 / 探测连接内网、回环与特殊用途目标 |

TCP keepalive 只覆盖一段 TCP 路径。Mux KeepAlive 可穿过前置代理，纯 XUDP 不发此帧。节点发送的保活不会重置应用空闲计时。每条子流独立计时。需要超过 15 分钟无数据仍保持的应用可增大 `idle_timeout_secs`，代价是空闲连接占用资源更久。主连接一旦断开，应用仍需重连。

XHTTP 客户端使用 `xmux.maxConnections=1` 和 `hKeepAlivePeriod=15`，不再叠加 TCP Mux。回源的长 GET 和并行 POST 分开占用套接字，物理连接上限为 `2 × max_connections + 32`。已到达但尚未匹配 GET 的 POST 也占用会话名额。POST 体限 1,000,000 字节，节点的在途与排队数据共用 64 MiB 额度，乱序窗口为 30。缺包、未绑定上传和请求体读取超时均为 30 秒。GET 结束时释放会话并短暂记录已关闭的 ID，防止迟到的 POST 抢占名额。

### 同一节点的两种分享链接

创建节点后或通过 `sudo venc` 选择 **1 → 2** 时，菜单分别输出通用链接和 v2rayN 专用链接。命令行可以单独读取其中一种，原有 `link` 的输出仍然只有一行。

```bash
vless-rust link --config FILE --host HOST
vless-rust v2rayn-link --config FILE --host HOST
```

专用链接使用 [v2rayN 7.25.6 的 InnerFmt 格式](https://github.com/2dust/v2rayN/blob/7.25.6/v2rayN/ServiceLib/Handler/Fmt/InnerFmt.cs)，将 `xray-outbound` 的结果嵌入 `CustomOutboundObj`，以无填充的 Base64URL 编码。它包含与通用链接相同的客户端凭据，不含服务端私钥。导入步骤见[客户端说明](../README.md#在-v2rayn-中使用-xray-mux)。导入后仍需指定前置节点。

### 不同前置协议与 VLESS + ENC 落地

0.4.0 在 Windows 回环网络重新验证了普通 TCP + ENC 的下列链路。Xray 26.11.9、26.12.22、26.12.31 都测试了通用链接转换的配置和专用链接内嵌的出站。表中“单条”按前置服务器到落地的 TCP 连接计数，前置的 QUIC 会话和落地到各目标的连接另计。XHTTP 单独验证，详见[验证记录](VALIDATION.md)。

| 前置 | 实测客户端路径 | 结果 |
| --- | --- | --- |
| SS、Trojan TLS / WS + TLS、VMess TCP / WS + TLS、VLESS TLS、Hysteria 2 | Xray 原生 `dialerProxy` | 普通转发及单条 128 路 TCP 均通过。Hysteria 2 空闲保活见下文 |
| AnyTLS、Hysteria 1 / 2、TUIC v5 | Xray 通过本机 SOCKS5 接入 sing-box 1.13.12 | 普通转发及单条 128 路 TCP 均通过 |
| AnyTLS、Hysteria 1 / 2、TUIC v5 | Mihomo 1.19.25 原生 `dialer-proxy` | 关闭 VLESS 出站的 `smux` 后通过。AnyTLS 对照测试开启 `smux` 时，落地收到 `sp.mux.sing-box.arpa:444`，首个请求失败 |

每组还检查了 256 KiB TCP、TLS 及 1、100、1400 字节的 UDP 回显。UDP 测试使用临时端口，未覆盖 UDP/443。Hysteria 和 TUIC 前置本身要能通过 UDP 到达中转端口。测试未覆盖 Shadowrocket、实际机场的连接限制或网络切换。

**核对客户端生成的配置。** Xray 26.11.9 使用出站顶层的 `mux`。Xray 26.12.22 [忽略旧字段](https://github.com/XTLS/Xray-core/blob/v26.12.22/infra/conf/xray.go#L369)，在 VLESS 出站的 [`settings.multiplex`](https://github.com/XTLS/Xray-core/blob/v26.12.22/infra/conf/vless.go#L198-L205) 中设置 `maxInnerConns`。专用链接和菜单 1 → 4 的 JSON 使用同一份出站配置。输出使用配置中的首个用户，保留可选的 REALITY、ML-DSA-65 和 Vision 参数，不包含服务端私钥。由 [v2rayN 的自定义出站处理逻辑](https://github.com/2dust/v2rayN/blob/7.25.6/v2rayN/ServiceLib/Services/CoreConfig/V2ray/V2rayConfigTemplateService.cs) 写入链路的 `tag` 和 `dialerProxy`。默认同时写入两种 TCP 复用字段，上限 128，不显式指定独立 XUDP 池或 UDP/443 策略。手动将服务端上限设为低于 128 时，导出仅启用新版复用，以免 26.11.9 将并发数上调至 128。仅提高服务端上限无法启用客户端复用。对照测试中，旧格式 `mux.enabled=true`、`concurrency=8` 在 26.12.22 上产生了 12 条落地连接，改用新格式后相同 12 路请求只用 1 条。

**Hysteria 2 空闲超时**。修复前复现了约 30 秒的 `timeout: no recent network activity`。0.4.0 默认发送 Mux KeepAlive，Xray 26.11.9 和 26.12.31 的两种配置都能在未修改前置、空闲 130 秒后继续用原子流并在同一连接上新建子流。复测可追加 `--protocol hy2 --streams 16 --idle 130`，加 `--universal` 测通用链接。普通无复用 TCP 没有 Mux 帧，此时仍应检查前置自己的 [QUIC 保活](https://github.com/XTLS/Xray-core/blob/v26.12.31/transport/internet/hysteria/dialer.go)。测试选项 `--hy2-keepalive` 只修改本次前置配置。

从 `rust-core` 目录运行，需准备 release 核心、OpenSSL 和对应的客户端二进制。每轮在临时目录生成测试凭据及证书，监听本机回环地址。省略 `--sing-box` 仅测 Xray 原生路径。

```bash
python tools/chain_interop.py --xray /path/to/xray-26.11.9 --sing-box /path/to/sing-box
python tools/chain_interop.py --xray /path/to/xray-26.12.22 --sing-box /path/to/sing-box
python tools/chain_interop.py --xray /path/to/xray-26.12.22 --protocol ss --reality
python tools/chain_interop.py --mihomo /path/to/mihomo --sing-box /path/to/sing-box
```

### 排查链式代理中视频流畅、评论和图片加载慢

已缓冲的视频可以继续使用原有连接。打开评论、个人主页、商品列表、地图瓦片或聊天缩略图时，如果需要访问新域名或建立新连接，用户还要等代理建连、落地解析、出站 TCP、目标 TLS 和应用响应。有依赖关系的请求会逐次累加等待。单次测速不能判断耗时在哪一步。

1. 固定设备、网络和资源，对比 SS → VLESS + ENC、单独 VLESS + ENC、单独 SS。最后一种会改变出口和 CDN 调度。比较首次打开和复用连接，再比较空闲和后台下载时的表现。对公开 HTTPS 静态文件可执行下面的命令，将端口和两处 URL 替换为实际值。每次传输独立计时，单位为秒，第二次 `new=0` 表示没有新建连接。错误页面的耗时只说明到达该响应的时间。

   ```bash
   curl --proxy socks5h://127.0.0.1:10808 -sS --max-time 15 \
     -w 'status=%{http_code} new=%{num_connects} tls=%{time_appconnect} first=%{time_starttransfer} bytes=%{size_download}\n' \
     -o /dev/null https://example.com/ -o /dev/null https://example.com/
   ```

2. 核对实际生效的代理入口、分流及 UDP/443 规则。仅在客户端能接管 UDP 时，对比 UDP/443 经同一代理转发与明确拒绝。静默丢包可能使应用等到 QUIC 超时才尝试 TCP，见 [RFC 9114 §3.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-3.1)。保留 TCP/443。上面的 curl 测试只覆盖 TCP。
3. 如需定位落地耗时，可在维护窗口短时设置节点顶层 `log_connections` 为 `true`，校验配置并重启该节点后复现。重启会影响现有连接，日志会记录来源和访问目标，诊断后恢复原值。通过 `sudo journalctl --namespace=vless-rust -u 'vless-rust@node-<ID>' --since '5 min ago' --no-pager` 查看，按 `connection` 和可选的 `mux_stream` 关联。

| 日志字段 | 计时范围或含义 |
| --- | --- |
| `request_ready_us` | 落地接受连接到请求头校验完成。每条 Mux 主连接只有一次，不含到达落地前的等待 |
| `dns_ms`、`candidates` | TCP 目标解析及策略检查耗时、可用地址数。传入 IP 时无需 DNS。解析失败看错误链 |
| `tcp_dials`、`connect_ms`、`connected` | 出站 TCP 拨号次数、含错峰和重试的总耗时、是否成功。多次拨号也可能是多地址竞争 |
| `first_downlink_ms` | 出站 TCP 建立并配置后到首次读到目标数据，可能包含等待客户端发送数据。HTTPS 通常首先收到 TLS 握手数据，不能据此计算评论 API 的响应时间 |
| `event=mux_rejected` | `max_mux_streams` 表示单条 Mux 已满，`max_connections` 表示出站预算已满，`upload_stalled` 表示某个子流持续阻塞 |

上述 TCP 拨号、首次下行和 Mux 拒绝日志从 0.3.16 起提供。0.3.17 将每条 Mux 的默认子流上限提高到 128。使用配套安装器更新时，旧单节点及各模板节点中缺失的 `limits.max_mux_streams` 和原值 32 会自动写成 128，其他有效值保留。即使原来手动填写了 32 也会迁移。直接替换核心不会改写配置文件，显式写入的 32 仍然有效。回环测试覆盖同一条 SS 连接承载 128 路 TCP 请求，以及第 129 路被拒绝后首路仍可收发。复现命令为 `python tools/regression.py Regression.test_ss_to_vless_new_streams_while_first_is_active`。

设置 128 仅提高单条 Mux 的接纳上限，按实际子流创建套接字和缓冲区。每条活动的 TCP 子流有一个 8,184 字节的下行读取缓冲区，128 路合计约 1 MiB，另计任务、排队数据与内核 TCP 缓冲。启用 Mux 需要客户端支持，服务端不能把已建立的独立 TCP 连接合并。将 `max_connections` 调到 1 会限制整个节点的出站能力。

### 当前源码的连接处理

- 普通 TCP 和 Mux TCP 对通过策略检查的 DNS 地址按原顺序去重。仅有同族多个地址时，首选地址 250 毫秒仍未连上就启动第二个，首选立即失败则提前切换。此前默认最久要等 2 秒。双栈仍在两族间错峰 250 毫秒。每次请求最多同时拨两个地址，只向胜出的连接转发请求。后续候选在各自序列中串行尝试，有后备时每次最多等 2 秒或剩余时间的一半，取较小值。单 IP 可用完整预算。REALITY 目标仍在全部地址通过策略检查后串行切换，保留 8 秒拨号总时限。
- VLESS 响应头写入受应用空闲超时限制。转发的空闲计时从响应头写完开始。握手和数据批次写完后会排出 TLS 缓冲，避免尾部数据等到下一次写入。
- Mux 主连接在完整帧边界收到 TCP FIN 时，服务端排空已接收的上传和剩余回复。有转发进展时延长半关闭宽限期。正常子流 End 允许宽限期内送完已接收的上传，错误 End 立即取消。复用编号时丢弃旧绑定尚未写出的帧。可确定边界的无效目标只影响对应子流，帧已截断时仍需关闭主连接。
- 各子流最多排队 32 帧，上传预算 256 KiB，包括正在写给目标的数据。队列满后等待 `mux_queue_timeout_secs`，超时后释放该子流。慢目标在等待期间仍可能增加其他请求的延迟。可给链式测试追加 `--stall` 复测。
- XUDP 仅接受最近 64 个已发目标的回复。超出后替换最久没有通信的记录。超过 8192 字节的回复会整包丢弃，避免触发 Xray 的 Mux 数据报长度错误。
- 0-RTT 票据按每秒 8 次新连接估算复用时长。默认 1,024 个防重放记录，对客户端宣告 128 秒，服务端保留 130 秒。配置中的 `600s` 仍是上限。实际宣告时长取复用预算除以 8（向下取整，至少 1 秒）与配置时长扣除在途余量后的较小值。在途余量取配置时长的一半向下取整，最多 2 秒。`0s` 仍关闭恢复。换票只影响新连接，持续使用时会增加完整握手次数。

### 0.3.15 的 0-RTT 突发连接

官方 Xray v26.11.9 只在完整握手时保存新票据。恢复握手无法按次数通知客户端换票。默认配置仍宣告 128 秒，服务端仍保留 130 秒。单张有效票据完成 1,024 次恢复后，可继续使用防重放表已经分配的空位，最多累计 1,792 次。超过预算后不再扩容，不删除有效记录，也不延长票据有效期。该计数按恢复握手计算，一条连接里的多个 HTTP 请求不会逐个计数。

旧配置中显式写入的 `1024` 也适用此行为。如果需要原硬上限，可在 `limits` 中设 `"strict_resume_limit": true`。其他自定义上限无需此开关。旧核心不识别新增字段，回退前请删除该字段。

如果单张票据在换票前就耗尽防重放记录，服务端仍会拒绝下一次恢复并记录 `event=0rtt_retry` 和 `session replay cache limit reached`。这一请求可能失败。服务端不会重放请求内容，也不会清空仍有效的防重放记录。排查图片偶发加载失败时，可以对照故障时刻的日志。已有 TCP 流断开还需检查两端重置、半关闭空闲超时及服务重启。收到停止信号后核心最多等待 30 秒，超时会终止余下连接。

普通 TCP 和 Mux TCP 子流遇到连接拒绝、连接重置或网络不可达等拨号错误时，由服务端在总拨号时限内最多重试两轮，退避分别为 50 和 200 毫秒。拨号期间客户端请求仍在等待，出站连接建立后才开始转发数据。普通 TCP 的 `read from destination` 错误包含 `idle_ms`，表示距上一次成功转发数据的时间。尚无数据时，从出站连接建立并发送 VLESS 响应头后开始计算。已传输的 TCP 会话收到重置时，应用需建立新连接才能恢复。

默认阻止内网 / 特殊用途目标 IP 和内网域名，范围参照固定 Xray 版本；如果确实需要访问内网，可显式设置 `limits.allow_private_destinations: true`。阻止时立即记录错误并关闭，不使用 Xray 的随机黑洞等待。此策略限制服务器的出站目标，不限制客户端来源地址：局域网客户端仍可使用服务器内网地址连接本服务，由监听地址、防火墙和客户端认证决定能否访问。对 REALITY 开启该开关还会放行未经认证的 fallback 到配置的内网 target。

每 30 秒输出 `stats active/accepted/errors/resumed/retry`：`retry` 统计服务端拒绝未知 / 过期 0-RTT 票据并通知客户端弃用票据的次数，不计为服务错误；它统计的是服务端发出的回退信号，不保证原请求自动重放。官方 Xray v26.11.9 收到此信号后会清除旧票据，但当前请求可能中断，后续新连接再使用完整握手。连接失败日志带连接持续时间，并按 Xray 的组件路径组织错误链，例如 `connection ends > proxy/freedom: failed to open connection to tcp:example.com:443 > failed to get IP address for domain example.com > ...`，末尾保留 DNS、TCP 或操作系统原始错误。请求解析错误标明 VLESS 字段，Mux 错误标明 `common/mux`，转发读写区分 request / response 阶段。解析、DNS 或建连失败会按错误阶段记录目标，`log_connections: true` 还会将目标写入连接字段，并记录握手使用的 `1rtt` / `0rtt` 和密码算法。0.3.11 新增的 `request_ready_us` 记录从接收 TCP 连接到请求头校验完成的微秒数，包含握手排队及客户端等待，不含出站拨号。REALITY 初始握手诊断也只在 `log_connections: true` 时采集，握手后即释放。错误包含握手超时、无效 VLESS 用户、AEAD 认证失败、目标策略拒绝、DNS / 出站超时、应用空闲超时和半关闭超时等阶段。连接重置及 Broken pipe 会保留操作系统原文，并标明客户端或目标读写方向。日志不输出私钥。

会话缓存满时，新握手广告为 1-RTT，已有未过期会话继续有效。单个会话超过防重放记录上限时，会要求客户端重新握手；若连接建立非常频繁，可提高该上限或将客户端链接中的 `0rtt` 改成 `1rtt`。

## 验证与复测

```bash
cd rust-core
cargo fmt -- --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --release --locked
python3 tools/fetch_reference.py --version all
python3 tools/xhttp_interop.py
python3 tools/xhttp_interop.py --route hy2 --streams 40 --parallel 8 --rotate 12 --reorder
python3 tools/interop.py --reference ../.build/reference/v26.12.31/xray --reality --vision --fingerprint firefox
python3 tools/interop.py --rust target/release/vless-rust
python3 tools/interop.py --rust target/release/vless-rust --reality
python3 tools/interop.py --rust target/release/vless-rust --reality --mldsa65
python3 tools/interop.py --rust target/release/vless-rust --vision
python3 tools/regression.py
python3 ../tests/regression.py
```

参考下载器按 Windows / Linux 的 x86_64 或 ARM64 架构选择客户端，默认保留官方 `v26.11.9`，可指定 `--version v26.12.31` 或 `--version all`，解压前核对发布资产的 SHA-256。XHTTP 回环边缘测试另需 Go 1.25+ 和 OpenSSL 3。`--reorder` 在临时边缘重试首个 POST，再让同一会话后发的大包先到达服务端，校验回显完整性。参考程序只用于测试。日志和 JSON 位于仓库 `.build/`，不得提交真实测试凭据。回环结果不能代表公网线路或 Linux 生产效果。

协议来源和许可见 [NOTICE.md](NOTICE.md)。仓库地图、Windows 开发环境及版本发布步骤见 [CONTRIBUTING.md](../CONTRIBUTING.md)。
