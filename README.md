# Venc · Xray 节点管理工具

Venc 用 Go 编写，负责生成配置、管理节点和更新 [XTLS/Xray-core](https://github.com/XTLS/Xray-core/releases)。每个节点由独立的官方 Xray 进程运行。更新核心无需重新编译 Venc。

## Linux 一键安装

在 Linux amd64 或 arm64 服务器上以 root 运行以下命令。需要 systemd 247 及以上、Bash、curl 7.71 及以上、sha256sum 和系统 CA 证书。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/x0fun1/vless-enc-script/main/install.sh)
```

安装入口按架构下载 [Venc v0.5.1 正式版](https://github.com/x0fun1/vless-enc-script/releases/tag/venc-v0.5.1)，核对 SHA-256 后启动管理工具。首次安装会获取官方 Xray-core。安装后在任意目录输入 `venc` 或 `VENC` 打开菜单。

从 v0.5.0 升级可直接重新执行一键安装命令，或通过 **3 → 3** 更新管理工具。已有托管节点无需迁移。

从 0.4.x 升级后，已有节点仍由旧服务运行。请通过 **3 → 4** 逐个迁移，详见[迁移说明](#从-04x-迁移)。

## 从源码安装

在 Linux 上用 Go 1.24 及以上构建，目标机直接使用编译好的程序即可。

```bash
go build -trimpath -o venc .
sudo ./venc install
```

首次安装默认下载官方最新正式版，检查 GitHub 发布资产的 SHA-256，解压核心并验证版本及配置。重复安装默认沿用已安装的核心。已经下载了可信的 Linux Xray 可执行文件时，可直接使用本地文件。

```bash
sudo ./venc install --xray /path/to/xray --no-menu
sudo venc
```

Venc 自己的核心副本位于 `/usr/local/lib/venc/xray`，不会覆盖其他应用使用的 `/usr/local/bin/xray`。

## 创建节点

在 Linux 终端直接输入 **`venc`** 或 **`VENC`** 即可打开同一个菜单，无需切换目录。普通用户使用系统的 sudo 认证，需要具备对应权限。若大写命令已被其他程序占用，安装器会保留原文件并提示使用小写命令。

依次选择 **1 → 1** 创建节点。每行一个选项，输入编号选择。回车采用方括号内的默认值，端口回车随机选择 10000–60000。确认操作按回车，输入 **N** 或 **n** 取消并回到主菜单。编号菜单中 **0** 返回，在主菜单中 **0** 退出。输入有误可在原处重试。默认连续 90 秒无输入就关闭菜单，运行中的服务不受影响。可用 `VENC_INPUT_TIMEOUT_SECONDS` 调整。

连接地址直接回车会使用**创建节点的服务器本机 IPv4**。优先选择网卡上的公网 IPv4，同类地址优先使用出站路由选中的地址。仅有内网 IPv4 时会提示，经过 NAT 的服务器请按需填写公网地址。没有可用 IPv4 时需手动输入域名或 IP。不会自动选用 IPv6，也不会访问第三方查 IP 服务。

| 选择 | 模式 | 客户端连接 |
| --- | --- | --- |
| 1 | VLESS + ENC | 服务器地址和节点端口，TCP |
| 2 | VLESS + ENC + REALITY | TCP，Vision，可选 ML-DSA-65 |
| 3 | VLESS + ENC + XHTTP + CDN + ECH | 已发布域名的 443 端口，回源到本机 HTTP 随机端口 |
| 4 | VLESS + ENC + XHTTP 直连 | 服务器地址和节点端口，HTTP packet-up，无外层 TLS |

所有模式均由 Xray 的 `vlessenc` 生成 ML-KEM-768 认证密钥。直连节点须在防火墙允许相应端口。CDN 模式若仅填写 IP 或采用默认 IPv4，请在连接前通过 **1 → 5** 或客户端设置 CDN 连接地址和发布域名（SNI、Host）。[XHTTP 的两种接入方式](docs/XHTTP.md) 说明域名、路径和回源设置。

**1 → 2** 查看通用链接，**1 → 3** 删除节点，**1 → 4** 显示出站 JSON，**1 → 5** 临时更换客户端参数并显示链接和 JSON。临时导出不会写回服务端。链接和出站配置都包含访问凭据。

**2** 查看状态、最近日志，启动或停止节点，或只重启运行中的节点。启动会同时启用开机启动，停止会取消开机启动。

## 更新及维护

| 操作 | 菜单或命令 |
| --- | --- |
| 更新官方 Xray | **3 → 1**，或 `sudo venc update-core` |
| 从本地更新或回退核心 | `sudo venc update-core --xray /path/to/xray` |
| 选择托管节点出站 IPv4 优先或恢复默认 | **3 → 2** |
| 更新管理工具 | **3 → 3**，需已有 Go 正式版 |
| 逐个迁移旧节点 | **3 → 4** |
| 卸载管理工具、专用核心和全部托管节点 | **3 → 5** |
| 检查所有服务端配置 | `sudo venc check` |

更新核心时先运行候选版本的 `xray run -test`。全部通过后替换文件并重启原本运行的节点，现有连接会短暂中断。重启失败时尝试恢复旧文件和服务。管理工具不修改系统 TCP 参数或 `/etc/gai.conf`。

## 从 0.4.x 迁移

首次安装 Go 版会保留原服务、配置和旧菜单备份。选择 **3 → 4**，根据旧服务名逐个确认。迁移会核对历史 `config.json` 和 `link.txt`，使用原 UUID、密钥、端口、路径和域名，并保留启停状态。Xray 使用自己的超时、资源限制和转发实现。旧版私有的连接策略不会逐项复制。若需要保留旧 TCP 调优之前的系统默认值，请先在旧版管理工具里恢复。

仅支持单用户、具备对应历史链接的已知配置。多用户、自定义目标 CA、允许访问内网的旧配置需要单独复核。迁移失败时会尝试恢复旧服务。不要同时启动监听同一端口的新旧服务。迁移后旧文件仍保留，卸载新工具也不会自动重启旧节点。

每个新节点的目录为 `/etc/venc/nodes/node-<UUID 去掉连字符>/`，其中 `node.json` 是管理元数据，`config.json` 是 Xray 原生配置，`link.txt` 为通用链接。systemd 模板 `venc@.service` 使用动态用户和只读凭据。重新生成配置会覆盖手工修改，改动前请备份整个节点目录。

开发与验证见 [CONTRIBUTING.md](CONTRIBUTING.md)，安全说明见 [SECURITY.md](SECURITY.md)。
