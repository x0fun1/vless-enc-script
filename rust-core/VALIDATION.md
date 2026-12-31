# 验证记录

## 2026-12-31 · 0.4.1 发布前验证

- Windows x86_64 上 Rust 常规测试 110 项通过，1 项性能测试默认跳过。格式检查和 Clippy 通过。管理菜单 38 项、TCP 调优 17 项通过。
- CLI 和网络回归复测通过 31 项，Windows 跳过 1 项 Unix 权限检查。首次在并发替换配置时复现了 0.3.15 记录的 Windows 读取权限错误。本次未修改文件替换逻辑。
- Xray 26.12.31 经本地模拟边缘节点测试 Chrome、Firefox 和 Safari 的直连、SS、Hysteria 2 共 9 组 XHTTP 链路，均通过乱序上传和并发传输检查。该测试使用本地 ECH 配置，公网 DoH 的可达性取决于客户端网络。
- 核对了默认 DoH、保存与临时覆盖、关闭 ECH、无效输入拒绝和通用链接与 JSON 的一致性。菜单只显示通用链接，独立的 `v2rayn-link` 命令仍可使用。

## 2026-12-31 · 0.4.0 发布前验证

本轮使用 Rust 1.100.0 和锁定的依赖。Windows x86_64 release 核心的 SHA-256 为 `9401744a95f284cf36adfaebe84e7095d8979dd7f6aee0484b64b045eceb9659`。本节列出的哈希值用于区分本地测试构建。校验 GitHub Actions 构建的正式版时，请使用 [0.4.0 发布页](https://github.com/x0fun1/vless-enc-script/releases/tag/vless-rust-v0.4.0) 中对应的 `.sha256` 文件。

### 发布检查中发现的 Mux 计时问题

首次 [Actions 检查](https://github.com/x0fun1/vless-enc-script/actions/runs/52968188989) 中，x86_64 的保活测试超时，发布步骤跳过。子流空闲计时器先到期时，写出 END 帧会把承载连接的空闲时间再延长一轮。使用 Tokio 可控时钟复现后，改为只有下行数据写入才刷新计时，结束帧仍通知对应子流完成退出。

修复后的 Windows 构建 SHA-256 为 `3e82d66061cdec876ee78d9eaaa528d757db9d99d9fbfe55f1a32110d4dca6cd`。新增的确定性回归修复前失败，修复后 110 项常规测试全部通过。原保活测试保留原有 7 秒超时，单独连续复测 60 次均通过。下文记录的是首次构建的验证范围。

### 链式代理与连接复用

| 环节 | 实测结果 |
| --- | --- |
| 原生 VLESS + ENC | Xray 26.11.9、26.12.22、26.12.31 × 11 种前置 × 通用和专用两种配置 × Mux 开关，共 132 组通过。开启时 16 路并发拨号，保持 128 路 TCP 并逐条往返，前置与落地均只观察到一条承载连接。关闭时为 8 条。另测 256 KiB、TLS 和 UDP |
| 目标阻塞 | 26.11.9、26.12.31 × 两种配置 × 11 种前置，共 44 组开启 Mux 的阻塞测试通过。目标停止读取后，只回收积压子流。检查阻塞期间及之后存活的流、新建流和实际承载连接计数 |
| REALITY + Vision + ML-DSA-65 | 26.12.31 经 SS、Hysteria 2 和 TUIC 前置，三种浏览器指纹、两种配置、Mux 开关共 36 组通过，开启复用时也测了目标阻塞 |
| 空闲复用 | 修复前在默认 Hysteria 2 前置复现约 30 秒断开。修复后 26.11.9 和 26.12.31 的两种配置均能空闲 130 秒，继续使用原流并在同一承载连接上新建流。没有给前置添加 QUIC 保活参数 |
| 其他兼容性 | Mihomo 1.19.25 经 sing-box 的四种前置通过，未开启 smux。v2rayN 7.25.6 本地解析库对五组专用出站逐项比对 JSON，另对五条通用链接解析并重新导出，核对地址、凭据和传输参数。未操作 GUI 或替换用户配置 |

11 种前置包括 Xray 原生 SS、Trojan TCP / WebSocket、VMess TCP / WebSocket、VLESS TLS 和 Hysteria 2，另有 sing-box 1.13.12 桥接的 AnyTLS、Hysteria、Hysteria 2 和 TUIC。通用链接按各版 Xray 支持的方式在测试客户端开启 Mux，专用链接实际解析内嵌的出站对象。原生 TCP 与 REALITY 另跑过两版官方客户端的 174 组互通，包括加密外观、密码算法、Vision、不同浏览器和八层中继。

### XHTTP packet-up

使用 [Xray-core v26.12.31](https://github.com/XTLS/Xray-core/releases/tag/v26.12.31) 的实际客户端、本地临时证书、DNS HTTPS 记录和 Go 测试边缘。先校验通用链接、v2rayN 内嵌出站与 JSON 一致，再把测试用解析器改为回环 h2c，限制客户端只信任临时证书。记录客户端发来的首个 HTTP/2 SETTINGS 帧、User-Agent、Host、TLS SNI、ALPN 及 ECH 接受结果。边缘通过 HTTP/1.1 转发给独立 Rust 进程。

| 浏览器 | SETTINGS 顺序与值 | 边缘确认 |
| --- | --- | --- |
| Chrome | `1=65536 2=0 4=6291456 6=262144` | ECH 已接受 |
| Firefox | `1=65536 2=0 4=131072 5=16384` | ECH 已接受 |
| Safari | `2=0 3=100 4=2097152 9=1` | 显式关闭 ECH，SNI 可见 |

- 三种指纹各测直连和 11 种前置，共 36 组通过。每组 32 路并发拨号，保持 128 路逻辑连接，另测 2,100,000 字节回显、TLS 和 UDP。默认配置只观察到一条客户端到边缘的 HTTP/2 连接。
- 三种指纹分别经 SS、Hysteria 2 前置空闲 135 秒，均能继续使用原连接。将 Hysteria 2 上的 XMUX 请求轮换阈值缩至 12，三种指纹都观察到连接轮换且既有流仍能收发。
- 重试首个 POST，暂扣首个大包直到同一会话后发的大包先被回源端接受。三种指纹分别经过直连和 11 种前置，36 组均通过 128 路复测。另在 Hysteria 2 上叠加连接轮换，三种指纹均能保持既有流。
- 26.11.9 和 26.12.22 的三种指纹分别测试直连与 SS，共 12 组通过。旧版客户端的 HTTP/2 设置和 User-Agent 与最新版不同。26.12.31 的 Safari 预设强制搭配 ECH 时，客户端报缺少 EncryptedClientHello 扩展，导出器因此要求明确关闭 ECH。

以上仅验证所列字段和协议互通。真实 Cloudflare 域名、公共 DoH、访问策略、隧道超时和运营商网络没有参与回环测试。浏览器预设由客户端内核实现。上游物理连接中断后，原有 TCP 流仍需要应用重连。部署步骤见 [Cloudflare Tunnel 配置指南](../docs/XHTTP.md)。

### 构建和回归

- Windows 通过 109 项 Rust 测试，另单独运行默认忽略的缓存基准。通过格式检查、全目标 Clippy 零警告、Bash 语法、Python 编译、Go vet、工作流 YAML 解析和 23 项预期结果的约束检查。
- CLI 回归在 Windows 上通过 30 项，Unix 属组权限测试跳过。安装与菜单回归通过 37 项，TCP 调优通过 16 项。菜单测试包含实际 release 核心和模拟的系统管理命令。
- 两个锁文件的依赖公告扫描范围见 [SECURITY.md](../SECURITY.md)。本轮没有独立安全审计。

### Linux 服务与权限

使用 cargo-zigbuild 交叉构建两个 glibc 2.35 目标，在本地 QEMU 11.2 的无磁盘 Debian 13 虚拟机中运行。系统使用 Linux 6.12.117、systemd 257.13，仅启用回环网络。两个架构上的核心 SHA-256 如下。

| 架构 | SHA-256 |
| --- | --- |
| x86_64 | `5bb343b2935614ce8dd367e13d8c6df40b7599884fcc2f0226c90fcc3379673f` |
| aarch64 | `98befedb4652c0bd2d72b667de71f818d66e11283de0a0bad0155d43d761bbf9` |

- 两个架构分别通过全部 31 项 CLI 回归，包括配置替换的 UID、GID 与权限、并发初始化、原生 SS 链式连接和连续 1,030 次会话恢复。另用对应架构的 Xray 26.12.31 验证三种 XHTTP 浏览器预设的直连、SS 前置和 POST 重试乱序，使用两种导出配置验证 SS 前置的 Mux 开关。
- 分别解包本地测试包，校验 SHA-256，使用 `install.sh --binary` 和真实 systemd 创建、启用、停止及重新安装 XHTTP 节点。验证随机端口仅监听回环、节点进程使用 `vless-rust` 账户、配置为 `root:vless-rust` 和 `0640`。临时导出不改变服务 PID、配置和已保存的链接。停用的节点仍保留端口。
- 首次安装测试复现了停止模板实例后 systemd 将其卸载，导致无条件执行 `reset-failed` 失败、升级误回滚。修正后两种架构均可重装并继续处理 GET 和 POST。再让测试包副本中的新服务启动失败，确认回滚恢复原服务模板、配置、链接和可用的回源服务。
- 由 `c5aa3d88a31a23b415ab9cd7cffe7416565482f4` 构建 0.3.19，在两个架构各创建一个运行中的 TCP 节点、一个运行中的 REALITY + Vision + ML-DSA-65 节点和一个停用的 TCP 节点。注入启动故障时，旧核心、菜单、服务模板与运行状态均恢复。随后正常升级到 0.4.0，三个节点的配置、保存地址和链接逐字节一致，原有监听及停用状态不变。再创建 Firefox + ECH 的 XHTTP 节点，检查本机 HTTP 回源和旧节点可同时运行。升级会重启运行中的服务，测试没有要求保留跨重启的 TCP 会话。

在 `rust-core` 目录构建 release 并按 [复测说明](README.md#验证与复测) 准备参考客户端后，可复测重点场景。以下为 Linux 命令，使用 Windows 时给客户端路径加 `.exe`。全部前置还需提供 `--sing-box` 和对应的程序路径。

```bash
xray=../.build/reference/v26.12.31/xray
python3 tools/chain_interop.py --xray "$xray" --streams 128 --parallel 16
python3 tools/chain_interop.py --xray "$xray" --protocol hy2 --streams 16 --stall --universal
python3 tools/chain_interop.py --xray "$xray" --protocol hy2 --streams 16 --idle 130
python3 tools/xhttp_interop.py --route direct --route ss --route hy2 --streams 128 --parallel 32
python3 tools/xhttp_interop.py --route hy2 --rotate 12 --reorder --streams 40 --parallel 8
```

## 历史版本

2026-12-13 的 v0.3.11 性能对照在更新版本号前完成，按 SHA-256 区分程序。服务端性能、资源用量和互通结果见[本轮验证](../docs/SERVER_PERFORMANCE.md)。

本文保留各轮验证的日期与源码范围。2026-11-25 未发布安全候选的结果见文末；历史发布结果不代表当前工作树已经在相同环境复测。

以下基线日期：2026 年 11 月 22 日。环境：Windows-11-10.0.26300-SP0，Rust 1.100.0，官方 Xray-core v26.11.9（Go 1.27.3，windows/amd64）。

## 功能验证

2026-11-22 当时的 release 二进制已通过：

- 30 组官方客户端互通：两种认证 × 三种外观 × 两种密码算法 × Mux 开关，以及 6 组完全关闭 Mux 的普通 UDP 用例。
- 6 组八层混合认证中继互通：三种外观 × 两种密码算法。
- IPv4、域名、IPv6 TCP / UDP、大块传输及 8 路并发；日志确认实际使用的密码算法和 0-RTT 恢复。
- 11 项 Rust 测试：KDF 块边界、密文篡改、异常记录头、nonce 换钥、分块读取、延迟下行半关闭、防重放、会话缓存满与过期，以及 Mux 会话 ID 重用。
- 6 项程序回归：配置拒绝、禁止覆盖已有配置、迁移保留凭据 / 拒绝扩展、握手超时与连接限额、未知 UUID 拒绝、默认内网目标拒绝。
- Release 构建、Clippy 全目标零警告、安装脚本 Bash 语法 / 帮助、Python 语法检查。

机器可读记录：[validation/interop.json](validation/interop.json)。本地 Windows 二进制约 1.29 MiB，其 SHA-256 为：

```text
DB17BA318C5CEC858576B41A5E668204441305A682127B0E80294740225B7833
```

## 内存与效率测量

相同的官方客户端、X25519 / native / AES、0-RTT、64 条已建立的空闲 TCP 连接，再以 4 条并发连接各下载 256 MiB，总计 1 GiB。每个核心独立运行 3 次，以下取中位数。每次下载校验 SHA-256。

回环目标只为测量显式放行；Xray 设置允许回环的 finalRules，Rust 设置 allow_private_destinations。Go 服务端与客户端设置 GOMAXPROCS=4，Rust 最多 4 个运行线程。性能测量期间没有并行运行互通测试。

| 测量 | Rust 0.1.0 | Xray v26.11.9 |
| --- | ---: | ---: |
| 64 条连接时 RSS | 9.17 MiB | 27.14 MiB |
| Windows 私有提交内存 | 4.61 MiB | 56.72 MiB |
| 传输后的 RSS | 9.80 MiB | 31.37 MiB |
| 回环端到端吞吐 | 719.4 MiB/s | 693.7 MiB/s |
| 服务端处理 1 GiB 的 CPU 时间 | 1.656 s | 1.797 s |

本次中位数：RSS 减少 **66.2%**，吞吐增加 **3.7%**，服务端 CPU 时间减少 **7.8%**。样本较少，吞吐也受客户端、Python 目标与哈希校验影响；小幅效率变化不能外推为 Linux 或公网加速保证。内存下降是当前最明确的收益。

原始各轮数据：[validation/windows-benchmark.json](validation/windows-benchmark.json)。复测命令：

```bash
python3 rust-core/tools/benchmark.py
```

## 基线验证边界

2026-11-22 的 Windows 基线记录不覆盖 Linux/systemd 部署和后续 Vision/REALITY 改动。2026-11-24 的 Debian 验证结果见下文；尚未验证长时间运行、移动网络、NAT 空闲断开或其他公网目标。没有原服务器的断流日志，不能确认原现场故障的具体原因。

## 后续实验功能：Vision + REALITY（Windows localhost）

截至 2026-11-24，后续工作树以官方 Xray-core v26.11.9 验证 Vision + REALITY 组合。上游 VLESS Vision outbound 可在 REALITY transport 上运行；本实现曾错误地在配置校验中拒绝组合，现已移除该限制。测试目标均为 Windows localhost TLS echo / echo 服务，不代表公网或 Debian 生产环境。

- 2026-11-24 当时的 Rust 本地检查：vless-rust **0.3.1**，29 项 Rust tests、strict Clippy、`cargo build --release --locked` 均通过。Windows 的完整互通矩阵针对该轮最终源代码重新运行通过。
- 全量普通 Encryption 互通 `python tools/interop.py`：30 个官方 Xray 客户端变体通过；八层混合认证 relay-only 另 6 个通过。
- `python tools/interop.py --quick --reality` 现验证 metadata probe 的平台证书信任和 SNI：测试 CA 签发的 localhost target 正向成功；替换为不相关但有效的 CA 时，服务端报告 `UnknownIssuer`，且代理流未建立。
- `python tools/interop.py --reality --vision`：30 个官方 Xray 变体全通过，覆盖 X25519 / ML-KEM-768、native / xorpub / random、AES / ChaCha、Mux 开 / 关及无 Mux XUDP 用例。random 外观在 Vision Direct 后继续对 TLS record header 使用 Xray 对应的 CTR mask；完整矩阵通过了 TLS echo 与 TCP/UDP 流量。
- `python tools/interop.py --quick --reality --vision --mldsa65`：4 个变体均通过，包括 VLESS Encryption X25519 / ML-KEM-768，以及 Mux 关闭 / 开启；正确 `pqv` 返回 Xray `uConn.Verified: true`，错误但非空公钥触发 TLS `BadCertificate` 且代理 echo 不成功。Xray `is using ML-DSA-65...: true` 仅表示配置了非空密钥，不代表验证成功。
- 另用 `--quick --reality --vision --mldsa65 --appearance random` 验证 ML-DSA-65 + random 外观的 4 个 auth/Mux 变体。
- Windows TLS echo target 实际协商 `X25519`；Debian 的实际 `www.nvidia.com` target 协商 `X25519MLKEM768`，REALITY + Vision systemd client request 通过。其他公网目标 / TLS group 仍未验证。
- `vision_direct_*` 诊断在 Mux 关闭的 TLS echo 用例观察到 downlink Direct 转换；uplink Direct 计数为 0。Mux 开启用例的功能 echo 成功，但未发生 Direct 转换。不能宣称双向 Direct 完整实现。
- 该轮 CLI/menu 回归：`rust-core/tools/regression.py` 14 项、`tests/regression.py` 16 项通过（Windows）。验证包含三类 menu、随机默认 SpiderX、NVIDIA SNI/target 默认、ML-DSA 默认为关闭 / 可选启用和 credentials reconfigure。


REALITY 指纹捕获仍仅涵盖完整 ServerHello 位于单个 TLS record、兼容 CCS、当前支持的 TLS 1.3 suite/group 和有限初始记录形态；不匹配 PSK/resumption、post-handshake、完整时序或 ML-DSA-65 大证书导致的记录长度变化。短 / 超长 TLS record 和解析所得地址 self-target 检查已有单元测试。

## Debian 13 / systemd 实机验证（2026-11-24）

主机：Debian GNU/Linux 13 (trixie) x86_64，kernel `6.12.95+deb13-cloud-amd64`；Rust/Cargo `1.100.0`。服务器可解析并连接 `www.nvidia.com:443`。

- Debian 上 `cargo fmt -- --check`、29 项 `cargo test --locked`、`cargo clippy --locked --all-targets -- -D warnings`、`cargo build --release --locked` 均通过；另以 Rust 1.89.0 `cargo check --locked --offline` 验证声明的最低 Rust 版本。Debian 本地 release build SHA-256：`0004f93892c0cbcbd7c2aa63b726882c9c1d5d7050b001f18e37a913a99fb6df`。
- `python3 tools/regression.py` 14 项、`python3 tests/regression.py` 16 项通过。
- 官方 Xray v26.11.9：普通 Encryption 30 项、8 层 relay 6 项、REALITY + Vision 全量 30 项通过。REALITY + Vision + ML-DSA-65 的 native / random quick matrix 共 8 项通过，正确公钥验证成功、错误公钥返回 `BadCertificate`。独立 REALITY Chrome / Firefox / Safari 快速用例均通过；不受信任自定义 target CA 用例返回 `UnknownIssuer` 且无代理流量。
- 上一轮 v0.3.0 安装基线中，真实菜单创建过三类 systemd 节点；官方 Xray 经各服务访问真实 `www.nvidia.com` 均完成 HTTPS（HTTP 307），ML-DSA 客户端日志记有 `uConn.Verified: true`。该轮目标日志还观察到 `sni_ack=true`、`server_hello_match=true` 和匹配的初始记录长度。Xray 未发送 TLS `close_notify`，rustls 因而记录 `UnexpectedEof`；成功的 HTTP 不代表 TLS 正常关闭。
- v0.3.1 在 Debian systemd 上由真实菜单创建了普通 Encryption、X25519 REALITY + Vision、ML-KEM-768 REALITY + Vision + ML-DSA-65 三节点；本机官方 Xray 分别访问 NVIDIA 目标取得 HTTP 307。重新安装 v0.3.1 后配置哈希不变、服务保持 active；随后清除临时节点并恢复原 0.2.0 core / manager / unit。
- 已发布 `vless-rust-v0.3.1`；源代码功能修复 commit 为 `139f908ab1536bbf10ca8a10f658133cbfe0049b`，发布来源文档基线为 `b466bf7e51fbf9045826ebbad41972e15bffd14d`，历史 Actions run [45319316407](https://github.com/x0fun1/vless-enc-script/actions/runs/45319316407) 成功。GitHub Release 同时提供 x86_64 / aarch64 核心、`venc`、部署包及各自 SHA-256 sidecar；该次下载后逐一校验通过。该次 SHA-256：x86_64 `9d615b518399b3fa112a9fc40491878d894a19fb4ab209742952f96df28ef40f`；aarch64 `8bab1f1d6d63285cfad949f889b1366cc592721e7711948eb1b6b4d2f723127a`；venc `ff7200ff9421b3482072180493301fffe0e6d23426642b62ed2274336cf641a2`；deployment bundle `a0612f8d58a3d5feb824b92818271b9fd18905b7ce5c4043fb83db29caaf1b89`。部署包归档条目检查通过。旧工作流允许后续 main push 覆盖同版本资产，因此这些哈希是当时的下载记录，不能据此推定以后同名资产的来源；本轮修复见文末。

该轮自动化安全依赖检查：cargo-audit v0.23.0 对应用锁文件（131 个依赖）及 vendored rustls 锁文件（134 个依赖）分别扫描，均无告警 / advisories。RustSec advisory database commit `52384ab5581a4487b62c549eef95cf7ba7e8bad5`（2026-11-23）；扫描未使用 ignore。主构建解析 rustls-webpki 0.103.17；vendor lock 中 rustls-webpki 0.103.17、webpki-roots 1.0.10。RUSTSEC-2024-0437 的 protobuf 不在这两个依赖图中。本轮使用更新数据库的扫描见文末。

开发过程还做了针对 REALITY trust probe / certificate chain / SNI hostname、target DNS self-loop 和 SSRF 边界、ClientHello / TLS length parsing、replay bounds、Vision frame bounds / random header protection、ML-DSA signature key verification 的定向代码审查和负向互通检查；详情仍需由未参与实现的第三方审计方独立复核。

## 2026-11-24 未发布 Vision 补丁历史记录（Windows）

该轮候选代码为 `fc534857ed817982aa5b56db5786e40f1f5e2ecf` 与后续 Vision parser fix `854802705e1be47edb096e5187d81e1d69d766ec`，位于本地分支 `security/vision-fragment-eof`，基于发布来源文档 commit `b466bf7e51fbf9045826ebbad41972e15bffd14d`。该轮补丁**尚未推送、尚未发布，也没有 Debian/CI 验证**；包版本仍显示 0.3.1，不能将其与 0.3.1 发布二进制混为一谈。这两个补丁已包含在 2026-11-25 候选中，但不代表当前完整代码。

- random HeaderMask 路径的 `Reader::read_direct()` 在已开始的 TLS record body 处遇到 EOF 时，现返回截断错误而非把截断记录视为干净 EOF；native/xorpub 的 Direct 直接透传，TLS 完整性由端点校验。
- Vision ServerHello 检测现在可跨 TLS header / record 的读分片累计最多一个受限 ServerHello record，并累计其 supported_versions 扩展；ClientHello 抓取会覆盖分片并为响应 ServerHello 保留有界检测预算。测试覆盖每个二分边界、逐字节 ClientHello/ServerHello 切分及不允许直接切换的 ChaCha TLS suite。
- 新的 record-layer 双端合成测试经带 header masking 的加密记录进入 Direct，确认 uplink 与 downlink 状态切换、分片 TLS record header 的传输、record 边界上的 clean half-close，以及两方向的 header/body 截断报错。它证明实现路径受测，不代表官方客户端实际产生双向 Direct。
- Windows 候选验证：34 项 Rust tests、strict Clippy、locked release build、核心 14 项和部署 16 项回归通过；官方 Xray 26.11.9 的 REALITY+Vision 30 变体、plain Vision 30 变体，以及 ML-DSA-65 native/random 子集互通通过。Chrome/Firefox/Safari REALITY quick 用例通过。
- 官方 Xray 实际系统日志仍只观察到个别连接的 downlink Direct 转换，uplink Direct 计数仍为 0；Mux 示例没有 Direct 转换。合成双向测试不能替代真实双向互通证据，因此仍不宣称 Vision 双向 Direct parity。
- 此补丁还没有在 Debian 13、Rust 1.89、systemd、发布包安装或 off-host 环境复测；应在发布前补齐。独立审计仍未委托或完成，审计范围草稿见仓库根目录 `SECURITY_AUDIT_BRIEF.md`。

## 2026-11-25 安全候选（Windows，未发布）

本轮实现与 CI 修复已冻结于 `security/vision-fragment-eof` 的提交 `87c9381e3409164bb48a0515b78e74694ce896d8`，后续文档提交记录审查范围。包版本仍为 0.3.1；候选尚未发布二进制，不能按版本字符串与已发布二进制区分。下表记录本地审查完成时的状态；推送后的 CI 状态以 GitHub 对应提交的检查结果为准。问题、修复及依赖扫描来源详见 [安全审查记录](../docs/SECURITY_REVIEW_2026-11-25.md)。

修复包括 REALITY 固定 target 的默认私网地址策略、Vision 帧 EOF 与短 Direct 记录交互、配置与导入文件的限读、排他临时文件及 Unix ownership/权限保留，以及发布资产重复覆盖。另修复系统证书库为空时有效自定义 target CA 被过早拒绝的问题：先加载 native roots、严格解析并加入 custom roots，再检查最终根库是否为空，证书链与 SNI 验证继续执行。该项属于条件性的配置兼容性问题，不是认证绕过。

| 检查 | 本轮结果 |
| --- | --- |
| Rust 单元测试 | 45 项通过 |
| Rust 格式、strict Clippy、locked/offline release build | 全部通过 |
| 核心 CLI/网络回归 | 17 项：16 通过，1 项 Unix ownership/permissions 用例在 Windows 跳过 |
| 部署/菜单回归 | 16 项通过 |
| 官方 Xray 普通 Encryption / Vision / REALITY + Vision | 同一最终 release 各 30 变体，共 90 项通过 |
| 官方 Xray 八层 relay-only | 6 项通过 |
| 官方 Xray 独立 REALITY quick | Chrome 1 项通过，含不相关 CA 导致 `UnknownIssuer` 的拒绝检查 |
| 官方 Xray REALITY + Vision + ML-DSA-65 quick | native 4 项、random 4 项通过，每项包含错误 `pqv` 拒绝检查 |
| 脚本与工作流静态检查 | 6 个 Python 文件 AST、1 个 YAML、3 个 Bash 脚本及 10 个工作流 Bash 块通过 |
| Linux CI 与发布流程 | 本地 YAML/Bash/tag 检查通过，未在 GitHub 执行 |

本轮 105 个互通用例均使用同一最终 release 二进制，SHA-256 为：

```text
eea8652a02fb4c61cbc674d8b4efca1d911e7b7f2ec7ca615bf673dfa867c7f2
```

互通默认路径已改为 release，并输出二进制版本、SHA-256 和逐 suite 的结果/metadata，避免不同组合相互覆盖。排查时发现旧 debug 路径留有 0.2.0 二进制，该旧程序的 30 变体结果不计入本轮证据。复测可在 `rust-core` 目录使用以下命令，显式指定候选二进制：

```powershell
python tools/interop.py --rust target/release/vless-rust.exe
python tools/interop.py --rust target/release/vless-rust.exe --vision
python tools/interop.py --rust target/release/vless-rust.exe --reality --vision --fingerprint chrome
python tools/interop.py --rust target/release/vless-rust.exe --relays-only
python tools/interop.py --rust target/release/vless-rust.exe --reality --quick --fingerprint chrome
python tools/interop.py --rust target/release/vless-rust.exe --reality --vision --mldsa65 --quick --fingerprint chrome --appearance native
python tools/interop.py --rust target/release/vless-rust.exe --reality --vision --mldsa65 --quick --fingerprint chrome --appearance random
```

本地机器可读记录位于 `.build/interop/`，文件名分别以 `plain`、`vision-plain`、`vision-reality-chrome`、`relay`、`reality-chrome-quick`、`vision-mldsa65-reality-chrome-quick-native`、`vision-mldsa65-reality-chrome-quick-random` 开头，各有 `-results.json` 和 `-metadata.json`。这些运行产物被 Git 忽略。本轮 REALITY 仅使用 Chrome 指纹和 Windows localhost 目标，不扩展为本轮 Firefox/Safari、其他公网目标或 Linux 互通证据。

2026-11-25 12:53:53 UTC，使用官方 cargo-audit 0.23.0 与 RustSec 固定快照 `b9b8a3c2cb1f2a3c76ab17a551193568c9f8b7a4`（2026-11-25 11:10:30 UTC；1,548 条 advisory）扫描应用锁文件 131 个包、vendor 锁文件 134 个包，两次均为 0 漏洞、0 警告、退出码 0。未忽略 advisory 或排除 OS/CPU；`--no-fetch --no-yanked --json` 禁用了撤回版本检查。官方工具和数据库快照 SHA-256、锁文件哈希及原始 JSON 位置记于 [审查记录](../docs/SECURITY_REVIEW_2026-11-25.md#已知依赖漏洞检查)。这不覆盖项目代码、密码学设计或自定义 rustls 修改。

实际运行 TLS provider 为 Ring/std；AWS-LC 仅源码审查。Windows 无法验证 Unix uid/gid、权限与目录同步路径，Linux CI 已加入相应用例，但尚无 GitHub 执行结果。本轮未在 Debian/systemd、Rust 1.89、发布包安装或 off-host 环境复测。官方客户端真实双向 Direct、完整 REALITY 指纹兼容性、长时间运行及移动网络行为仍未建立；合成双向测试不能代替这些证据。

## 2026-12-04 日志保留安装修正候选（Windows）

v0.3.4 部署时，日志保留 oneshot 服务未能启动，安装器因此回滚。代码审查发现清理命令需要直接删除 journald 归档文件，但 `ProtectSystem=strict` 将文件系统设为只读；升级过程中该命名空间 journald 也可能尚未激活。v0.3.5 候选为保留服务添加 journald 启动依赖，只开放 `vless-rust` 命名空间的持久 / 运行时 journal 目录写权限，并在启用 timer 前先执行一次清理。

- Rust 测试 45 项、严格 Clippy、格式检查、locked release build 均通过。
- 部署 / 菜单回归 21 项通过；4 项核心策略回归中 3 项通过，Unix ownership 用例在 Windows 跳过。
- Bash 语法检查与 `git diff --check` 通过。
- 尚未在 Linux 主机上实机运行 systemd 单元。CI 增加 `systemd-analyze verify`，其结果需等 GitHub 工作流运行后记录。

## 2026-12-05 v0.3.6 出站 TCP 拨号重试（Windows）

- 47 项 Rust 测试通过，覆盖目标在首次拒绝后恢复监听、重试次数上限和错误分类。格式、严格 Clippy 与 locked release 构建通过，构建产物报告版本 `0.3.6`。
- 21 项安装与菜单回归通过。CLI 回归通过 16 项，Unix 文件属组和权限用例在 Windows 跳过。
- 首次重试等待 50 毫秒。公网节点约 600 秒后收到 TCP 重置的触发原因待通过实际节点的 `idle_ms` 日志核对。

## 2026-12-05 v0.3.7 菜单版本显示（Windows）

- 23 项安装与菜单回归通过，覆盖菜单标题、确认更新前的版本比较、下载失败、取消、无输入超时及旧节点迁移。
- 47 项 Rust 测试通过，格式检查、严格 Clippy 和 locked release 构建通过。构建产物报告版本 `0.3.7`。
- 16 项 CLI 回归通过，Unix 文件属组和权限用例在 Windows 跳过。

## 2026-12-05 ML-KEM-768 + X25519 混合加密候选（Windows，未发布）

本轮在 v0.3.7 基线上移除独立 X25519 Encryption 认证，菜单、CLI 和配置仅接受 ML-KEM-768 认证。菜单展示完整的 ML-KEM-768 + X25519 混合密钥交换名称，VLESS Encryption 混合临时密钥交换及 REALITY 的 X25519 协议密钥用于 Xray 互通。

- 47 项 Rust 测试、格式检查、严格 Clippy、locked release 构建通过。
- 23 项部署 / 菜单回归通过。19 项 CLI 回归通过，另 1 项 Unix 文件属组和权限用例在 Windows 跳过。覆盖旧 X25519 配置拒绝、混合认证中继拒绝、显式 ML-KEM 换钥转换和失败时保留配置。
- 隔离目录中使用真实构建的核心执行 `venc`，普通 Encryption 与 REALITY + Vision 创建入口均生成 64 字节 ML-KEM 认证 seed。
- 官方 Xray v26.11.9 客户端的 40 组 localhost 互通通过，包括普通 Encryption 15 组、八层 ML-KEM 认证中继 6 组、REALITY + Vision 15 组，以及可选 ML-DSA-65 的 native / random 各 2 组。ML-DSA 用例验证正确公钥连接及错误公钥拒绝。记录位于已忽略的 `.build/interop/`。
- 本轮 Windows release 二进制 SHA-256 为 `a76692fd591f567df5af459ed33d1998f34d8207b577a2b606c14901035852f4`。该候选验证时尚未执行 Linux/systemd 实机升级，候选当时尚未推送或发布。

## 2026-12-05 v0.3.8 发布前检查（Windows）

- 核心、两层安装器和菜单版本统一为 `0.3.8`，保留 ML-KEM-768 + X25519 混合密钥交换，移除独立 X25519 Encryption 认证。
- 47 项 Rust 测试、格式检查、严格 Clippy 和 locked release 构建通过。
- 23 项部署 / 菜单回归与 19 项 CLI 回归通过，另 1 项 Unix 文件属组和权限测试在 Windows 跳过。
- 最终 `0.3.8` 二进制通过官方 Xray v26.11.9 的 3 组 quick 互通，包括普通 Encryption 1 组及 REALITY + Vision 的 Mux 关闭 / 开启 2 组。功能候选的 40 组完整矩阵记录见上一节。
- Windows release 二进制 SHA-256 为 `887e46135f6bf99fc8603fda8ba6ce7707e377efa597958ba07157332a319305`。本轮未执行 Linux/systemd 实机升级，Linux 两架构构建与 CI 检查由发布工作流执行。

## 2026-12-06 性能与性质验证候选（Windows，未发布）

本轮基于 `9895ed9`，本地候选版本字符串仍为 `0.3.8`。Encryption / REALITY 缓存改为按固定到期顺序回收，精简 BLAKE3 的未使用模式并复用优化材料派生，修正 Mux 工作函数的半关闭空闲窗口及代次溢出处理。新增 26 个生成性质及历史修复映射，Z3 检查纳入 CI。

- Rust 77 项通过，1 项手动性能测试单独执行通过。格式、strict Clippy、locked release 构建通过。
- 部署 / 菜单 28 项通过，CLI 21 项通过，1 项 Unix 权限与属主检查在 Windows 跳过。
- 同一最终候选通过官方 Xray v26.11.9 的 53 组互通，包含普通 Encryption、plain Vision、八层中继、REALITY + Vision 及 random ML-DSA-65 quick。
- 缓存维护微基准中，1,024 条有效记录耗时中位数由 29,249 ns 降为 29 ns，65,536 条由 1,940,578 ns 降为 33 ns。端到端回环吞吐三次中位数为基线 632.39、候选 698.19 MiB/s，样本范围重叠。
- Z3 4.15.4.0 得到 19 个预期 `unsat` 和 4 个预期 `sat`，证明范围限于记录的状态转换模型。
- 候选二进制 SHA-256 为 `f4cff41e5d4f8f119f6b6a92e5a40e9971ca51f8c48be2db7a84832635d642c1`。本轮尚无新 Linux/systemd、aarch64 或远端 CI 结果。

整机 100 倍提速、仓库删减一半、全部历史缺陷的生成性质以及完整协议形式化证明均尚未达成。测量、历史映射、假设及反例见 [不变量验证记录](../docs/INVARIANTS.md)。

## 2026-12-06 v0.3.9 发布前检查（Windows）

- 核心、两层安装器和菜单版本统一为 `0.3.9`，发布范围包含上述性能与性质验证改动。
- 77 项 Rust 测试、格式检查、严格 Clippy 和 locked release 构建通过。28 项部署 / 菜单回归通过，工作流的 12 个 Bash step 语法检查和版本门禁通过。
- 最终 `0.3.9` 二进制通过 21 项 CLI 回归，1 项 Unix 权限与属主检查在 Windows 跳过；通过官方 Xray v26.11.9 的 6 组 quick 互通，包含普通 Encryption、plain Vision、REALITY + Vision 和 random ML-DSA-65。功能候选的 53 组完整互通矩阵见上一节。
- Z3 4.15.4.0 的 19 个模型证明与 4 个反例均符合预期，每组前提检查为可满足。
- Windows release 二进制 SHA-256 为 `d56e51e3fe21822ad1917f9a1fa3ce8b4e9c941e917302ba0e23c8181b817f0d`。Linux 两架构构建、Unix 权限及 systemd 单元静态检查由发布工作流执行，本地尚未运行该版本的 Linux/systemd 实机升级。

## 2026-12-06 v0.3.10 安装版本提示修正（Windows）

v0.3.9 发布后核验发现，本地安装器的成功提示仍写死为 `0.3.7`。安装器现在保存已校验核心返回的完整版本字符串，并在安装完成时显示该值。新增回归对六组版本执行实际提示语句，覆盖后续升版。

- 核心、两层安装器和菜单统一为 `0.3.10`，格式、locked release 构建、29 项部署 / 菜单回归、工作流 Bash 语法和版本门禁通过。
- 最终 `0.3.10` 二进制通过 21 项 CLI 回归，1 项 Unix 权限检查在 Windows 跳过，官方 Xray v26.11.9 的普通 Encryption、plain Vision、REALITY + Vision、random ML-DSA-65 共 6 组 quick 互通通过。
- Windows release 二进制 SHA-256 为 `0aac2f9f91c7e67e3b38822493ce010f221ea3471ba85f43a319bd8b47332461`。完整 Rust 测试、Clippy、Z3、Linux 权限和 systemd 静态校验在新 tag 的双架构工作流中执行，本轮尚未执行 Linux/systemd 实机升级。

## 2026-12-13 v0.3.11 发布前检查（Windows）

- 核心、安装入口、本地安装器和管理菜单统一为 `0.3.11`。Windows x86_64 release 二进制的 SHA-256 为 `90f01fe2122af76a5ea19affcca86ba3c4539478318f8ba49a473a97aebe5019`。
- 格式化、Clippy、locked 构建、83 项 Rust 测试、23 个 Z3 模型预期结果、30 项部署和菜单回归通过。CLI 与网络回归通过 21 项，Windows 跳过 1 项 Unix 权限检查。
- 升版后对该二进制复测 Xray-core v26.11.9 的 12 组互通，覆盖普通 Encryption、Vision、REALITY + Vision、random REALITY + Vision + ML-DSA-65，以及八层中继。升版前同一功能代码的 216 种组合与对照数据见[服务端优化验证](../docs/SERVER_PERFORMANCE.md)。
- 此处仅记录本地回环验证。Linux 两种架构的构建、单元静态校验和选定回归可在对应标签的 GitHub Actions 记录中核对。未在运行中的 Linux 服务器上执行本版升级。

## v0.3.12 发布前检查（Windows）

- Rust 转发与协议实现无变动。release 构建、格式、Clippy 通过，Rust 测试 83 项通过、1 项默认忽略。CLI 回归 21 项通过，跳过 1 项 Unix 权限检查。普通 Encryption 对 Xray-core v26.11.9 的 15 个客户端变体通过，未实测 v2rayN 或 Shadowrocket 真机。
- `python tests/regression.py` 的 31 项安装及菜单测试通过。`python tests/tcp_tuning.py` 的 9 项隔离测试覆盖测速单位、固定 RTT、非对称带宽、取消、覆盖、重启重放和失败恢复。测速输入为模拟 JSON，未在用户 VPS 上测速、调参或验证生产吞吐。
- Linux CI 另运行 `sudo unshare --net -- python3 tests/tcp_netns.py`。只在独立网络命名空间测试 TCP 参数和回环出口，跳过共享的 net.core 项。内核缺少 CAKE 时检查回滚并给出警告。

## v0.3.13 发布前检查（Windows）

- `cargo build --locked --release --offline` 通过。Rust 单元测试 83 项通过，1 项默认忽略。部署和菜单回归 31 项通过。
- TCP 测试使用临时目录与模拟命令，覆盖按需安装、回车确认、取消、维护与恢复、旧版状态和 CAKE 参数修复。Linux 发布流程另行验证实际软件包安装、systemd 单元和隔离网络中的 TCP 参数。

## v0.3.19 发布前检查（Windows）

- Windows release 二进制 SHA-256 为 `1328477078ada6404b060241ce7a719178030a0cf61aa8afbc179563a6577375`。Rust 测试 95 项通过，默认忽略缓存基准。格式、严格 Clippy、23 个模型、33 项部署菜单及 16 项 TCP 调优检查通过。CLI 与网络回归通过 26 项，Windows 跳过 Unix 文件权限检查。
- 在隔离目录用 v0.3.16 创建普通及 REALITY + Vision + ML-DSA-65 节点，模拟系统服务和权限，迁移后从菜单 1 → 2 读取两条链接。通用链接保持原值。用本机 v2rayN 7.25.6 的 ServiceLib 调用 `InnerFmt.Resolve`，验证域名、IPv4、IPv6 共 6 组专用链接。结果均为 Xray 自定义出站，与 `xray-outbound` 导出逐字段一致，并通过 Xray 26.11.9 和 26.12.22 的配置检查。另验证模拟升级和故障回滚。未操作客户端图形界面、Shadowrocket 或生产服务器。
- 本轮链式回归使用专用链接内的 `CustomOutboundObj`，添加前置路由后分别测试两版 Xray。11 种前置路径分别开关 Mux 共 44 组，另测 SS 前置配合 REALITY + Vision + ML-DSA-65 共 4 组。开启 Mux 时 128 路并发 TCP 共用一条到落地的连接。另通过 Mihomo 关闭 SMUX 的 4 组测试及 Xray 26.11.9 的 15 组普通互通、2 组 REALITY + Vision + ML-DSA-65 快速测试。

## v0.3.18 发布前检查（Windows）

- Windows release 二进制 SHA-256 为 `b31f074af7eebc6a6fed0b135fd5fe4ae03e1d179797e9d8f93509b44d8f7117`。Rust 测试 95 项通过，默认忽略缓存基准。格式、严格 Clippy、23 个模型、32 项部署菜单及 16 项 TCP 调优检查通过。CLI 与网络回归通过 26 项，Windows 跳过 Unix 文件权限检查。
- `tools/chain_interop.py` 使用核心实际导出的单个出站，加上链式代理所需的 `dialerProxy`。分别用 Xray 26.11.9 和 26.12.22 对 11 种前置路径检查开启和关闭 Mux 的表现，共 44 组。开启后 128 路并发 TCP 仅建立 1 条到落地的连接，关闭对照为 8 路使用 8 条连接。SS 前置加 REALITY、Vision、ML-DSA-65 另测 4 组。Mihomo 1.19.25 关闭 SMUX 测试 4 组。以上均通过。原有 Xray 26.11.9 互通测试通过 15 组普通模式及 2 组 REALITY + Vision + ML-DSA-65 快速测试。
- 用 v0.3.16 创建普通及 REALITY + Vision + ML-DSA-65 节点，在隔离目录模拟 Linux 服务管理、权限与文件锁，迁移后通过 `venc` 菜单 1 → 4 导出，同一份 JSON 均通过两版 Xray 配置检查。旧分享链接逐字节不变。模拟安装与注入故障回滚通过。未操作实际 v2rayN 图形界面、Shadowrocket、机场线路或生产服务器。

## v0.3.17 发布前检查（Windows）

- Windows release 二进制 SHA-256 为 `100cf441d6d56966082f6fde355ce61f8c43ef2238aaadfd0725e734317a1dbf`。Rust 测试 95 项通过，默认忽略缓存基准。格式、严格 Clippy、23 个模型、31 项部署菜单及 16 项 TCP 调优检查通过。CLI 与网络回归通过 25 项，Windows 跳过 Unix 文件权限检查。
- Xray v26.11.9 回环互通通过普通模式 15 组及 REALITY + Vision + ML-DSA-65 随机外观快速测试 2 组。SS → VLESS + ENC 链式回归验证一条 SS 连接承载 128 路同时存活的 TCP 子流，第 129 路被拒绝后首路仍能收发。未在手机 Shadowrocket 或实际机场线路复测。
- 迁移测试覆盖缺失字段、旧值 32、其他有效值、非法值、重复升级和分享链接一致性。另用 v0.3.16 创建配置，在临时目录中用 Git Bash 模拟 systemd 和系统路径，验证旧单节点、运行中与已停止的模板节点及自定义上限。升级后链接不变，已停止节点未被启动。注入安装失败后，原配置逐字节恢复。尚未在真实 Linux 系统上复测完整升级。

## v0.3.16 发布前检查（Windows）

- Windows release 二进制 SHA-256 为 `b0c9f06468b11bd71a25cfcae11b5c75d13e293687ee0afb188f8310ed69d886`。Rust 测试 95 项通过，默认忽略缓存基准。格式、严格 Clippy、23 个模型、31 项部署菜单及 16 项 TCP 调优检查通过。
- 在暂停的 Tokio 时钟下，模拟首选 IP 没有响应，单族 TCP 在 250 毫秒时尝试第二个地址。另覆盖首选快速成功、立即失败、备用地址未响应时首选仍可成功、双栈优先级。这里测量的是拨号启动时间，真实网络连接耗时取决于线路和目标。
- Xray v26.11.9 回环互通通过普通模式 15 组及 REALITY + Vision + ML-DSA-65 随机外观快速测试 2 组。SS → VLESS + ENC 回环回归在关闭 Mux 时保持 40 路 TCP 连接，开启 Mux 且上限为 32 时确认第 33 路被拒绝且首路仍能收发，显式设为 128 时 40 路均通过。测试还校验拨号与首次下行诊断日志开关。未验证实际应用的评论或头像端到端加载时间。
- CLI 与网络回归复测通过 24 项，Windows 跳过 Unix 文件权限检查。首次运行时，配置替换期间的并发读取再次出现 v0.3.15 已记录的 Windows 间歇性 `PermissionError`，复测通过。

## v0.3.15 发布前检查（Windows）

- Windows release 二进制 SHA-256 为 `880d2df5a3ff3e80df8534d3c0213f2de9b8e3799ae8c7ccec27b98db456f890`。Release 测试含缓存基准 94 项通过，调试测试 93 项通过，默认忽略缓存基准。格式、Clippy、23 个模型、31 项部署菜单及 16 项 TCP 调优检查通过。
- 官方 Xray v26.11.9 在本机回环上完成 15 项普通模式测试及 2 项 REALITY + Vision + ML-DSA-65 随机外观快速测试。关闭 Mux 后，默认票据连续恢复 1,030 次，无回退，已建立的长连接仍能收发。单元测试确认恢复到 1,792 次时防重放表容量未增长，重复记录被拒绝，下一次新恢复仍触发保护。v0.3.14 生成的 15 份配置读取后未改变，链接逐字节一致。
- CLI 与网络回归复测通过 23 项，Windows 跳过 Unix 文件权限检查。首次运行时，配置替换期间的并发读取出现过 `PermissionError`。独立重复 8 轮，v0.3.14 复现 5 次，v0.3.15 复现 2 次。该 Windows 间歇性问题仍存在。Linux 构建流程也纳入了这项并发读取测试。

## v0.3.14 发布前检查（Windows）

升版后重新构建的 Windows release 二进制 SHA-256 为 `f21f6932309a71025a7d833778f7820947271f6aa9778159a65c83a5ddaeb8d1`。Rust 测试 90 项通过，默认忽略缓存基准。格式、Clippy 和 23 个模型检查通过。部署菜单 31 项、TCP 调优 16 项、CLI 与网络回归 22 项通过，Windows 跳过 Unix 权限检查。官方 Xray v26.11.9 普通模式 15 项及 REALITY + Vision + ML-DSA-65 随机外观快速复测 2 项通过。

## 2026-12-19 本地断流排查

基线为 `b2cacbe`。本轮服务端候选仍显示 0.3.13，Windows release 二进制 SHA-256 为 `ef0ea9854ac643bab05efdfe82784d8ce88f3af1a35f3450e825b9667505ab5e`。只在本机回环测试，使用官方 Xray-core v26.11.9。没有接入真实机场、手机网络或 Linux VPS。

- Release 测试含缓存基准共 91 项通过。调试测试 90 项通过，默认忽略缓存基准。格式化、Clippy 和 23 个已有 Z3 模型检查通过。CLI 与网络回归通过 22 项，跳过 Unix 文件权限检查。0.3.8 生成的 15 份配置可直接读取，文件及链接保持原样。
- `tools/interop.py` 运行 86 个用例，包含重复的快速检查。普通、Vision、REALITY、REALITY + Vision、REALITY + Vision + ML-DSA-65 各 15 个，八层中继 6 个，REALITY 快速检查 1 个，Firefox 和 Safari 指纹配合 REALITY + Vision 各 2 个。客户端应用本身未实测。
- 缓冲写入测试在旧逻辑下等待响应头超时。Mux 主连接上传 FIN 测试在旧逻辑下收到意外 EOF。修复后均通过。模拟无响应的第一个地址时，10 秒预算下第 2 秒可切换，单地址仍可在第 9 秒成功。
- 关闭 Mux，分别用 VLESS → SS 和 SS → VLESS 传输 512 块带序号的 64 KiB 数据，接收方两次各停读 450 毫秒，同时完成 100 次消息往返及 100 次 64 KiB 下载。两组内容校验均通过。另用同一 XUDP 出站 socket 轮询 72 个 UDP 目标并重访首个目标，73 次回显均正确。
- 默认配置下，保持一个长连接，每次短请求前等 130 毫秒，1,030 次短请求全部成功。包括长连接在内，完整握手 2 次、恢复 1,029 次。去掉间隔后，第 1,025 次短请求触发单票据防重放上限，当次读取失败，后续恢复正常。两轮长连接均可继续收发。测试证明提前换票能覆盖持续访问，仍无法保证任意突发下无失败。
