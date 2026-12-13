# VLESS Encryption Rust

独立 Rust 实现的 VLESS Encryption 核心，协议参照 Xray-core `v26.11.9`。支持 TCP、UDP、Mux、XUDP；另提供**实验性的 XTLS Vision（直连 TCP）**和 **REALITY + VLESS Encryption**，REALITY 可选 ML-DSA-65 证书证明。不启动或嵌入 Go Xray。客户端必须支持 VLESS Encryption 的 `encryption` 参数。

当前版本为 **0.3.11**。普通 TCP 和 Mux TCP 的首次出站拨号失败后，服务端等待 50 毫秒再重试。所有节点共享独立的 systemd 日志命名空间，安装器设置约 24 小时滚动保留。

0.3.11 降低了 TCP、UDP 和 Mux 的内存开销，缩短了 REALITY 重复连接的等待时间。管理菜单按用途分组，保留原数字快捷键。性能对照、客户端互通范围及限制见[服务端优化验证](docs/SERVER_PERFORMANCE.md)。

> 菜单提供两类节点，均使用 ML-KEM-768 + X25519 混合密钥交换，Encryption 认证固定为 ML-KEM-768。类型 1 为普通 Encryption，类型 2 为 REALITY + Vision，后者可选择额外 ML-DSA-65 证明（默认关闭）。历史版本已在 Windows localhost 对 Xray-core v26.11.9 完成 30 个官方客户端变体互通，并在 Debian 13 上通过 30 组组合互通及三种 systemd 节点访问 `www.nvidia.com`。ML-DSA-65 另覆盖正确 / 错误验证密钥。Vision 日志只观测到 downlink Direct 转换，uplink Direct 与完整 TLS 指纹等价并未证明。REALITY 仅在已测 TLS 目标形态下复刻 ServerHello / 初始记录特征，不是完整指纹等价、抗探测保证或安全审计。ML-DSA-65 大证书可能导致部分目标的记录长度无法匹配。其他公网目标、长时运行和独立安全审计仍待验证。

独立 X25519 Encryption 认证已移除。保留的混合密钥交换遵循 Xray 的 `mlkem768x25519plus` 协议。REALITY 按自身协议使用 X25519 密钥。

## 一条命令安装，菜单中创建节点

在使用 systemd 的 Linux 主机上以 root 执行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/x0fun1/vless-enc-script/main/install.sh)
```

脚本下载对应架构的预编译核心和同版本部署包，校验 SHA-256，安装核心、服务模板、`venc` 和 IPv4 设置脚本，随后进入菜单。**安装本身不生成节点、UUID、密钥或客户端链接，也不会覆盖已有节点。** 服务器不需要 Rust/Cargo，不进行编译。

```text
VLESS+ENC 多节点管理 v0.3.11
N. 节点管理    创建、查看链接、删除
S. 服务与日志  状态、日志、启停、重启
M. 系统维护    更新迁移、IPv4 优先、卸载
0. 退出
快捷键：1 创建，3 查看，原编号 1–11 均可直接使用。
```

菜单接受大小写字母。进入分类后按原编号操作，`0` 返回主菜单。主菜单也可直接输入下表中的数字。

| 分类 | 可用编号 |
| --- | --- |
| N 节点管理 | 1 创建，3 显示节点信息和链接，2 删除指定节点 |
| S 服务与日志 | 9 状态，8 日志，6 启动，4 停止，7 重启全部运行中的节点 |
| M 系统维护 | 10 更新并迁移旧节点，11 设置 IPv4 优先，5 卸载核心和全部节点 |

选择创建后再选择节点类型。

- `1` 使用 VLESS + Encryption，回车默认选择此类型。
- `2` 使用 VLESS + Encryption + Reality + XTLS Vision。

两种节点均使用 ML-KEM-768 + X25519 混合密钥交换，Encryption 认证固定为 ML-KEM-768。

菜单 **11** 会在使用 glibc 的 Linux 系统中设置 IPv4 优先级，同时保留 IPv6。脚本备份并保留原有 `gai.conf` precedence 规则，也支持通过 `sudo /usr/local/bin/prefer-ipv4 restore` 恢复。

类型 2 可选择添加 ML-DSA-65 额外证书证明（默认关闭，启用时随机生成 seed，链接中的 `pqv` 公钥由 seed 派生）。TLS 的 REALITY 密钥、short ID、SpiderX 路径均由核心随机生成。公开 `pbk` 是随机生成私钥对应的 X25519 公钥。

类型 2 的 SNI 默认 `www.nvidia.com`，目标默认 `www.nvidia.com:443`，两项可单独输入自定义值。目标必须能从服务器访问且符合 REALITY TLS 1.3 探测支持范围。

每次创建都是**独立节点、独立配置和独立 systemd 服务**。旧节点的端口、UUID、密钥、链接和运行状态保持不变。启动失败只撤销新节点。停止的节点仍保留其端口分配；要释放分配，请删除该节点。

安装后随时运行：

```bash
sudo venc
```

安装参数 `--port`、`--host`、`--mode` 用于本次菜单会话中新节点的默认值。所有节点固定使用 ML-KEM-768 认证，`--auth` 仅接受 `mlkem768`。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/x0fun1/vless-enc-script/main/install.sh) \
  --host YOUR_SERVER_IP --port 18443 --auth mlkem768 --mode native
```

外观 `--mode` 支持 `native` / `xorpub` / `random`。仅安装或更新、不进入菜单：加 `--no-menu`。没有交互输入时，安装后展示菜单并退出，不会自动创建节点。

## 多节点文件和服务

每个新节点位于 `/usr/local/etc/vless-rust/nodes/node-<UUID去掉连字符>/`：

- `config.json`：私钥配置，`root:vless-rust`、`0640`。
- `public-host`：该节点的公网地址，`0600`。
- `link.txt`：该节点的客户端分享链接，`0600`。

菜单 **3** 可查看指定节点，回车查看全部；链接从当前配置重新生成，不依赖历史终端输出。菜单 **2 / 4 / 6 / 8 / 9** 操作所选节点；**7** 会重启所有当前运行中的节点核心，确认后才执行，已停止的节点保持停止状态。**5** 才卸载全部节点，并恢复由本脚本设置的 IPv4 策略。

菜单标题显示当前运行的脚本版本。选择 **10** 时，脚本从项目主分支下载安装入口，在确认前显示当前脚本版本、GitHub 可安装版本和对比结果。输入 `y` 后更新核心和管理菜单，并检查是否需要迁移旧版单节点。

已有独立 X25519 认证节点需要先转换为 ML-KEM-768。安装器会在替换核心和重启节点前检查全部配置，发现旧认证时会给出配置路径和转换命令。可用已安装的旧核心执行以下操作，`--rekey` 会生成新的 Encryption 密钥并输出新链接，UUID、端口和 REALITY 设置继续沿用原配置。

```bash
sudo /usr/local/bin/vless-rust configure \
  --config '/usr/local/etc/vless-rust/nodes/node-<ID>/config.json' \
  --host YOUR_SERVER_IP --auth mlkem768 --rekey
sudo systemctl restart 'vless-rust@node-<ID>'
```

将输出的新链接重新导入客户端，再执行升级。旧版单节点的配置路径为 `/usr/local/etc/vless-rust/config.json`，服务名为 `vless-rust`。新核心也支持显式 `configure --rekey` 转换旧配置。

旧版 `/usr/local/etc/vless-rust/config.json` 节点会显示为 `legacy`，在迁移前继续使用原 `vless-rust.service`、原地址和原凭据；不会被创建新节点覆盖。选择 **10** 更新后，脚本会将旧配置迁入独立节点目录，保留 UUID、端口、Encryption/Reality 凭据及原启停状态，并切换到模板服务。迁移校验或启动失败时会尝试恢复旧服务和配置；若旧节点缺少公网地址，会提示输入以重建分享链接。

新节点使用模板服务：

```bash
systemctl status vless-rust@node-<ID> --no-pager
journalctl -u vless-rust@node-<ID> -f --no-pager
```

服务以独立的 `vless-rust` 系统账户运行。请在云安全组和主机防火墙放行每个节点所选 TCP 端口。更新核心会保留配置及启用状态，并重启原来正在运行的节点，因此会短暂中断这些节点的现有连接；原来停止的节点不会被启动。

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

官方客户端互通测试：

```bash
python3 tools/fetch_reference.py
python3 tools/interop.py --rust target/release/vless-rust
python3 tools/interop.py --rust target/release/vless-rust --reality
python3 tools/interop.py --rust target/release/vless-rust --reality --vision
python3 tools/interop.py --rust target/release/vless-rust --reality --vision --mldsa65
python3 tools/regression.py
```

互通测试使用固定的 Xray-core v26.11.9。Windows localhost 和 Debian 13 / `www.nvidia.com` 的结果不代表其他公网目标兼容或完整 fingerprint parity。2026-11-24 的 Debian 13 / systemd 实机记录对应 v0.3.1，尚未在 v0.3.11 上复测实机升级。核心尚未经过独立安全审计；实际验证记录见 [rust-core/VALIDATION.md](rust-core/VALIDATION.md)，审计缺口和报告流程见 [SECURITY.md](SECURITY.md)。仓库地图、Windows 前置条件和不可覆盖的版本发布流程见 [CONTRIBUTING.md](CONTRIBUTING.md)。
