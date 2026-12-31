# VLESS Encryption Rust

独立 Rust 核心，支持 VLESS Encryption、TCP、UDP、Mux、XUDP 和 XHTTP packet-up。服务端不依赖 Go Xray。客户端须支持 `encryption` 参数。当前源码版本为 **0.4.1**，跟进 [Xray-core v26.12.31](https://github.com/XTLS/Xray-core/releases/tag/v26.12.31)。

| 菜单类型 | 节点 | 客户端复用 |
| --- | --- | --- |
| 1 | VLESS + ENC | 通用链接在客户端开启 Mux，导出的 Xray JSON 默认 128 路 |
| 2 | VLESS + ENC + REALITY + Vision，可选 ML-DSA-65 | 同类型 1 |
| 3 | [VLESS + ENC + XHTTP packet-up，经 Cloudflare Tunnel 回源](docs/XHTTP.md) | HTTP/2 XMUX，默认 `maxConnections=1` |

**新增 XHTTP**。运行 `sudo venc` 选择 **1 → 1 → 3**，端口回车随机。将 Cloudflare Tunnel 的已发布域名指向菜单给出的 `http://127.0.0.1:随机端口`。客户端使用域名和 443，域名可先留空，之后用 **1 → 5** 补填。默认 Chrome + ECH，解析器为 `https://doh.pub/dns-query`，也可选 Firefox + ECH。Xray 26.12.31 的 Safari 预设需要关闭 ECH，SNI 可见。详见[配置步骤和故障排查](docs/XHTTP.md)。

**链式代理**。TCP Mux 增加空闲保活、阻塞子流隔离、结束帧与编号复用保护。通用链接和自定义出站共用这些服务端处理。已有节点无需重建。升级会重启运行中的节点，建议避开长时间传输。性能对照见[服务端优化验证](docs/SERVER_PERFORMANCE.md)。

REALITY 和 XTLS Vision 属于实验功能。已测目标的部分初始 TLS 记录可匹配，ML-DSA-65 大证书可能影响长度。互通结果不保证完整指纹等价或抗探测能力。

独立 X25519 Encryption 认证已移除。保留的混合密钥交换遵循 Xray 的 `mlkem768x25519plus` 协议。REALITY 按自身协议使用 X25519 密钥。

## 一条命令安装，菜单中创建节点

在使用 systemd 245 或更高版本的 Linux x86_64 或 ARM64 主机上，以 root 身份运行以下命令。主分支的安装脚本会下载对应的 [GitHub 正式版](https://github.com/x0fun1/vless-enc-script/releases/latest)。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/x0fun1/vless-enc-script/main/install.sh)
```

脚本下载对应架构的预编译核心和同版本部署包，校验 SHA-256，安装核心、服务模板、`venc` 和 IPv4 设置脚本，随后进入菜单。**安装本身不生成节点、UUID、密钥或客户端链接。** 服务器不需要 Rust/Cargo，不进行编译。

从 0.4.0 或 0.3.19 升级时，运行 `sudo venc`，选择 **3 → 1**，核对版本后输入 **1**。升级会短暂重启运行中的节点，停用的节点保持停用。原有节点无需重新创建。安装后用 `vless-rust version` 检查版本，用 **1 → 1 → 3** 新建 XHTTP 节点。

**0.4.0 的 XHTTP 用户**请在升级后用 **1 → 2** 重新导入通用链接。若原先自定义了 CDN 地址，可用 **1 → 5** 重新指定，或只把客户端 ECH 改成 `https://doh.pub/dns-query`。升级不会修改已有客户端配置和创建时保存的 `link.txt`，关闭 ECH 的节点仍保持关闭。

```text
VLESS+ENC 多节点管理 v0.4.1
1. 节点管理
2. 服务与日志
3. 系统维护
0. 退出
```

先输入分类编号，再输入操作编号，每次按回车提交。每次提示默认等待 **90 秒**，可通过 `VENC_INPUT_TIMEOUT_SECONDS` 调整。超时会退出菜单并释放管理锁，运行中的节点不受影响。子菜单按 `0` 返回，主菜单按 `0` 退出。TCP 调优按回车继续，输入 `n` 或 `N` 后回车取消。其余确认提示按 `1` 执行，按 `0` 或回车取消。主菜单仍可用 `10` 直接检查更新。

| 主菜单 | 子菜单 |
| --- | --- |
| 1 节点管理 | 1 创建，2 查看信息和链接，3 删除指定节点，4 导出 Xray 出站，5 自定义客户端域名、指纹和 ECH 解析器并导出 |
| 2 服务与日志 | 1 状态，2 日志，3 启动，4 停止，5 重启全部运行中的节点 |
| 3 系统维护 | 1 更新并迁移旧节点，2 设置 IPv4 优先，3 TCP 测速与调优，4 卸载核心和全部节点 |

旧版 0.3.11 运行 `sudo venc` 后输入 `10`，按旧提示输入 `y` 更新。更新会重启运行中的服务，建议避开视频播放时段。从 0.3.12 更新可选 `3 → 1` 后按 `1`，已启用 TCP 调优的主机会自动维护之前保存的目标。首次安装需从菜单启用调优。自动输入菜单编号的脚本需按上表调整。

### 在 v2rayN 中使用 Xray Mux

创建节点或选择 **1 → 2** 查看时，每个节点仅显示一条 `vless://` 通用链接。在 v2rayN 主窗口按 **Ctrl + V** 导入。要查看全部节点，在节点编号处直接回车。链接和出站 JSON 均含凭据，请勿公开。

- **普通 TCP 和 REALITY** 可按需在客户端开启 Mux。选择 **1 → 4** 可导出 Xray 出站 JSON，保存为私密文件后在 v2rayN 添加自定义出站。JSON 兼容新旧 Xray 的复用字段，详见[链式代理互通检查](rust-core/README.md#不同前置协议与-vless--enc-落地)。
- **XHTTP packet-up** 的流控 `flow` 留空，使用 XMUX，不开启 Vision 或 TCP Mux。请保留 `mode`、`path`、`host`、`extra` 和 TLS 参数。遇到 `Failed to query ECH DNS record` 时，检查客户端到 DoH 服务的连接。可在 **1 → 5** 选择指纹 4 或 5，临时换用可信且可达的 [ECH 解析器](docs/XHTTP.md#3-导入客户端)。

使用链式代理时，把新出站放到原来的落地位置，保留 SS 等前置节点。单独启用这个出站会直接连接落地。更新服务端不会自动替换客户端已保存的出站。

### SS 中转与 VLESS 多路复用

在客户端设置 VLESS + ENC 通过 SS 连接，只给 VLESS 出站开启兼容的 TCP Mux。多条请求可以共用一条经过 SS 的连接，具体建立几条由客户端决定。落地仍为每条 TCP 子流单独连接目标，主连接断开会中断其中的全部子流。

0.3.17 将每条 Mux 连接的默认子流上限从 32 提到 **128**。使用新版部署包更新时，安装器自动迁移旧单节点和多节点配置，包括已停止的节点。原值为 32 或未设置的改为 128，其他明确设置的值保留。只有原来运行的节点会重启，客户端链接不变。详见[链式代理排查](rust-core/README.md#排查链式代理中视频流畅评论和图片加载慢)。

### TCP 测速与调优

在 Debian / Ubuntu 上运行 `sudo venc`，选择 **3 → 3 → 1**。按回车开始测速，预览后再按回车写入整机 TCP 参数。输入 `n` 或 `N` 后回车可取消当前操作。超时或输入中断也会取消。保留旧版 `1` 确认、`0` 取消的输入方式。

- 测速会占用流量。优先使用已安装的 `speedtest` 或 `speedtest-cli`，缺少时用 APT 更新索引并安装发行版的 `speedtest-cli`，随后继续测速。安装后取消调优会保留测速工具。已有 Ookla CLI 需完成其首次授权。脚本只提取上下行速率。调优依赖 Python 3.8+、procps，整形还需 iproute2 和内核 CAKE 支持。
- 预览时选 `2` 并回车确认，可让 CAKE 接管默认网卡的根队列，以实测上传的 85% 限制全部出口，包括 SSH。切换时可能短时丢包，单核机器需留意 CPU 开销。停用时恢复系统默认队列，自定义队列需由原工具恢复。旧版用户遇到其他工具接管自定义队列时，可在调优菜单按 `4` 确认接管。
- 调优菜单按 `2` 手填带宽，`3` 立即复核并查看状态，`4` 重新应用，`5` 停止维护并恢复原设置。重新测速前先恢复，避免重复扣除 15%。
- 收发分别用下载和上传的 85%，固定 RTT 100 ms。1000 Mbps 对应 850 Mbps，带宽时延积（BDP）为 10,625,000 字节。自动缓冲上限按两倍 BDP 向上取整至 4 KiB，新增上限取可见内存的 1/32 和 64 MiB 中的较小值。保留已有更高值、最小值和初始值。512 MiB 可见内存时为每方向最高 16 MiB，CAKE 队列内存预算 4 MiB。这些是按需使用的上限，多连接总内存仍可能更高。
- 写入 `/etc/sysctl.d/99-zz-venc.conf`，调整 `tcp_rmem`、`tcp_wmem`、`rmem_max`、`wmem_max`，开启窗口缩放、接收自动调节及 SACK。保持现有拥塞控制算法。只应用这七项并回读，窗口缩放对新建连接生效。首次应用失败尝试回滚。原值与目标存放在 `/var/lib/venc-tcp/settings.json`。
- `venc-tcp.service` 在系统加载网络和内核配置后应用目标，`venc-tcp.timer` 约每 30 秒复核一次。只修复发生变化的参数、托管文件和已选择的 CAKE 队列，复核结束即退出。其他进程写入参数后到下次复核之间存在短暂间隔。恢复时写回初始内核值和原同名文件。

参考 [Linux TCP 参数](https://docs.kernel.org/networking/ip-sysctl.html)、[sysctl.d 加载顺序](https://man7.org/linux/man-pages/man5/sysctl.d.5.html) 和 [CAKE 队列](https://man7.org/linux/man-pages/man8/tc-cake.8.html)。

### 创建节点

选择创建后再选择节点类型。

- `1` 使用 VLESS + Encryption，回车默认选择此类型。
- `2` 使用 VLESS + Encryption + Reality + XTLS Vision。
- `3` 使用 VLESS + Encryption + XHTTP packet-up，配合同机 Cloudflare Tunnel 和边缘 TLS。

三种节点均使用 ML-KEM-768 + X25519 混合密钥交换，Encryption 认证固定为 ML-KEM-768。

菜单 **3 → 2** 会在使用 glibc 的 Linux 系统中设置 IPv4 优先级，同时保留 IPv6。脚本备份并保留原有 `gai.conf` precedence 规则，也支持通过 `sudo /usr/local/bin/prefer-ipv4 restore` 恢复。

类型 2 可选择添加 ML-DSA-65 额外证书证明（默认关闭，启用时随机生成 seed，链接中的 `pqv` 公钥由 seed 派生）。TLS 的 REALITY 密钥、short ID、SpiderX 路径均由核心随机生成。公开 `pbk` 是随机生成私钥对应的 X25519 公钥。

类型 2 的 SNI 默认 `www.nvidia.com`，目标默认 `www.nvidia.com:443`，两项可单独输入自定义值。目标必须能从服务器访问且符合 REALITY TLS 1.3 探测支持范围。

每次创建都是**独立节点、独立配置和独立 systemd 服务**。旧节点的端口、UUID、密钥、链接和运行状态保持不变。启动失败只撤销新节点。停止的节点仍保留其端口分配；要释放分配，请删除该节点。

安装后随时运行：

```bash
sudo venc
```

安装参数 `--port`、`--mode` 用于本次菜单会话中新节点的默认值。安装参数 `--host` 仅用于类型 1、2。类型 3 单独填写域名，避免把服务器公网地址写入分享链接。所有节点的 `--auth` 仅接受 `mlkem768`。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/x0fun1/vless-enc-script/main/install.sh) \
  --host YOUR_SERVER_IP --port 18443 --auth mlkem768 --mode native
```

外观 `--mode` 支持 `native` / `xorpub` / `random`。仅安装或更新、不进入菜单：加 `--no-menu`。没有交互输入时，安装后展示菜单并退出，不会自动创建节点。

## 多节点文件和服务

每个新节点位于 `/usr/local/etc/vless-rust/nodes/node-<UUID去掉连字符>/`：

- `config.json`：私钥配置，`root:vless-rust`、`0640`。
- `public-host`：该节点的公网地址，`0600`。
- `link.txt` 保存该节点的通用分享链接，权限为 `0600`。临时导出不改写此文件。

菜单 **1 → 2** 可查看指定节点，回车查看全部；链接从当前配置重新生成，不依赖历史终端输出。菜单 **2 → 5** 会重启所有当前运行中的节点核心，确认后才执行，已停止的节点保持停止状态。**3 → 4** 确认后卸载全部节点，并恢复本脚本托管的 TCP 和 IPv4 设置。

菜单标题显示当前运行的脚本版本。选择 **3 → 1** 时，脚本从项目主分支下载安装入口，在确认前显示当前脚本版本、GitHub 可安装版本和对比结果。输入 `1` 后更新核心和管理菜单，并检查是否需要迁移旧版单节点。

已有独立 X25519 认证节点需要先转换为 ML-KEM-768。安装器会在替换核心和重启节点前检查全部配置，发现旧认证时会给出配置路径和转换命令。可用已安装的旧核心执行以下操作，`--rekey` 会生成新的 Encryption 密钥并输出新链接，UUID、端口和 REALITY 设置继续沿用原配置。

```bash
sudo /usr/local/bin/vless-rust configure \
  --config '/usr/local/etc/vless-rust/nodes/node-<ID>/config.json' \
  --host YOUR_SERVER_IP --auth mlkem768 --rekey
sudo systemctl restart 'vless-rust@node-<ID>'
```

将输出的新链接重新导入客户端，再执行升级。旧版单节点的配置路径为 `/usr/local/etc/vless-rust/config.json`，服务名为 `vless-rust`。新核心也支持显式 `configure --rekey` 转换旧配置。

旧版 `/usr/local/etc/vless-rust/config.json` 节点会显示为 `legacy`，在迁移前继续使用原 `vless-rust.service`、原地址和原凭据；不会被创建新节点覆盖。选择 **3 → 1** 更新后，脚本会将旧配置迁入独立节点目录，保留 UUID、端口、Encryption/Reality 凭据及原启停状态，并切换到模板服务。迁移校验或启动失败时会尝试恢复旧服务和配置；若旧节点缺少公网地址，会提示输入以重建分享链接。

新节点使用模板服务：

```bash
systemctl status vless-rust@node-<ID> --no-pager
journalctl -u vless-rust@node-<ID> -f --no-pager
```

服务以独立的 `vless-rust` 系统账户运行。类型 1、2 按需在云安全组和主机防火墙放行 TCP 端口。类型 3 使用本机回源端口，无需对公网开放。更新会重启原来正在运行的节点，保留配置及启用状态。原来停止的节点不会被启动。

## 局域网客户端与目标地址策略

局域网客户端可以使用服务器的内网地址连接本服务，是否可达取决于监听地址、防火墙及客户端认证。`limits.allow_private_destinations` 限制的是服务器向外连接的目标地址，不按客户端来源地址禁止局域网接入。

默认阻止代理请求及 REALITY fallback、目标握手采样和元数据探测连接内网、回环与特殊用途目标。确需访问内网目标时，可在配置中显式设置 `limits.allow_private_destinations: true`；这也允许未经认证的 REALITY fallback 连接配置的内网 target，须按该用途选择目标。指向本服务监听地址的 REALITY 循环转发仍会被拒绝。

## 本地构建与验证

```bash
cd rust-core
cargo fmt -- --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --release --locked
python3 tools/fetch_reference.py
python3 tools/regression.py
python3 ../tests/regression.py
```

在 `rust-core` 目录运行官方客户端互通测试。XHTTP 本地边缘测试另需 Go 1.25+ 和 OpenSSL 3。

```bash
python3 tools/fetch_reference.py --version all
python3 tools/xhttp_interop.py
python3 tools/chain_interop.py --xray ../.build/reference/v26.12.31/xray --universal --protocol hy2 --idle 75
python3 tools/interop.py --rust target/release/vless-rust
python3 tools/interop.py --rust target/release/vless-rust --reality
python3 tools/interop.py --rust target/release/vless-rust --reality --vision
python3 tools/interop.py --rust target/release/vless-rust --reality --vision --mldsa65
python3 tools/regression.py
```

本轮在 Windows 回环网络上验证 Xray-core 26.11.9、26.12.22 和 26.12.31，并在 x86_64、ARM64 的 Debian 13 虚拟机中验证实际收发、systemd 安装和故障回滚。XHTTP 使用临时证书和本地测试边缘，未验证真实 Cloudflare 公网隧道。核心尚未经过独立安全审计。详见[验证记录](rust-core/VALIDATION.md)、[安全范围](SECURITY.md)和[开发维护](CONTRIBUTING.md)。
