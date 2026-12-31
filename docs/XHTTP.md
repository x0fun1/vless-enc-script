# XHTTP packet-up 通过 Cloudflare Tunnel 回源

在服务器和 `cloudflared` 共用网络命名空间时，选 **1 → 1 → 3**，端口回车随机，域名可以先留空。服务器只在本机提供 HTTP 服务。Cloudflare 侧的域名、隧道、证书和 ECH 由你手动配置。

```text
客户端 Xray 26.12.31
    │  TLS + HTTP/2，外层可用 ECH，内部是 VLESS Encryption
    ▼
Cloudflare 边缘  edge.example.com:443
    │  Cloudflare Tunnel
    ▼
同机 cloudflared
    │  HTTP/1.1，保留 GET、POST、路径、Referer 和请求体
    ▼
vless-rust  127.0.0.1:25432  →  认证、目标策略检查和转发
```

文中 `edge.example.com`、`25432` 和 `192.0.2.32` 都是示例。请换成自己已发布的域名、菜单显示的回源端口和实际连接地址。

## 1. 创建节点

1. 运行 `sudo venc`，依次选节点管理、创建节点、类型 3。回车后会在 10000–60000 中选择可用 TCP 端口。已停止的节点仍保留分配。
2. 已有域名就填完整主机名，例如 `edge.example.com`。留空会得到 `change-me.invalid` 占位链接。域名只影响客户端导出，之后可用 **1 → 5** 重填。
3. 默认选择 Chrome + ECH。选 2 用 Firefox + ECH。选 4 或 5 可分别为 Chrome 或 Firefox 指定其他 DoH 服务。选 3 用 Safari，**关闭 ECH，真实 SNI 可见**。当前 Xray 26.12.31 的 Safari 预设不能与 ECH 一起握手。
4. 记下菜单的回源地址，例如 `http://127.0.0.1:25432`。保管好通用链接，它包含访问凭据。无需把回源端口加入公网安全组。

每个节点有独立 UUID、ENC 密钥和随机路径。原有 TCP、REALITY 节点可继续运行。这里的 `127.0.0.1` 是隧道到服务的地址，保持默认的私网目标限制即可。

## 2. 发布 Cloudflare Tunnel 路由

使用已接入 Cloudflare 且边缘证书覆盖的独立子域名。参考 [Cloudflare 的隧道创建步骤](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/get-started/create-remote-tunnel/) 和 [HTTP 服务类型](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/routing-to-tunnel/protocols/)。

1. 在 Cloudflare 控制台进入 **Networking → Tunnels**，新建或选取隧道。按面板说明在节点所在主机上运行 `cloudflared`，确认隧道已连接。连接令牌留在服务器上。
2. 选 **Routes → Add route → Published application**，指定子域名和域名。独立子域的 Path 留空，让该主机名下的 GET 和 POST 都能到达同一节点。
3. 服务类型选 **HTTP**。若面板已单独选择协议，地址填 `127.0.0.1:25432`。完整 Service URL 是 `http://127.0.0.1:25432`。保留默认 HTTP/1.1 回源。这里不填客户端的 443，也不拼接随机路径。
4. 保留原始请求路径、Referer 和 POST 数据。不要为这条路由缓存响应或重写路径。浏览器交互式 Access 登录页、验证码和重定向会中断协议请求，部署前请检查自己的访问策略。服务端仍逐次执行 ENC 和 VLESS 认证。
5. 在 **SSL/TLS → Edge Certificates** 检查 [ECH 设置](https://developers.cloudflare.com/ssl/edge-certificates/ech/) 和证书状态。域名应由 Cloudflare 代理，并能从客户端所用 DNS 查询到带 `ech` 参数的 HTTPS 记录。可在支持该记录的环境运行 `dig HTTPS edge.example.com +short` 核对。

若 `cloudflared` 在隔离容器中，容器内的回环地址指向容器本身。请让连接器与节点共享可访问该回环端口的网络环境。多个连接器必须把同一会话的 GET 和各次 POST 送到同一个 Rust 进程，节点之间不共享会话表。

## 3. 导入客户端

用 **1 → 2** 查看现有通用链接，或用 **1 → 5** 临时指定已发布域名、连接地址、指纹和 ECH 解析器，获取通用链接和 Xray 出站 JSON。临时导出不会重启服务、改写已保存的链接或更换密钥。将整条 `vless://` 链接复制到 v2rayN 导入，选用支持这些字段的 Xray 内核，并核对导入后的出站。

**流控（flow）留空。** [Xray 的 Vision 流控](https://xtls.github.io/config/outbounds/vless.html) 适用于 TCP + TLS/REALITY。本项目的 XHTTP 由边缘终止 TLS，客户端与边缘之间使用 HTTP/2 和 XMUX，回源继续使用 VLESS Encryption。请关闭该出站的 TCP Mux。

| 客户端字段 | 推荐值 | 作用 |
| --- | --- | --- |
| 地址和端口 | `edge.example.com:443` | 可改成可达的 CDN 地址或 IP，端口须为边缘支持的 HTTPS 端口 |
| TLS SNI 和 XHTTP Host | 两者均为 `edge.example.com` | 证书校验、ECH 查询和 HTTP 路由仍使用已发布域名 |
| 传输和模式 | `xhttp`、`packet-up` | 路径用链接原值，保留前导斜杠。保持默认的路径元数据和 POST 请求体 |
| TLS 和 ALPN | `tls`、`h2` | 保持证书验证。不要启用 REALITY 或 Vision |
| 浏览器指纹 | `chrome`、`firefox` 或 `safari` | TLS 和 HTTP/2 行为由客户端内核实现。要用三个对应的 HTTP/2 预设，请使用 [Xray-core v26.12.31](https://github.com/XTLS/Xray-core/releases/tag/v26.12.31) |
| ECH | 默认 `https://doh.pub/dns-query` | Xray 用此解析器查 SNI 的 HTTPS 记录。客户端可改为自己信任且可达的 DoH 解析器。Safari 链接不带此项 |
| UUID 和 encryption | 从链接原样保留 | 使用与该节点对应的 VLESS 和 ENC 凭据 |

**选择 ECH 解析器。** 指纹 1 和 2 沿用节点设置，新节点默认使用 `https://doh.pub/dns-query`。选 4 或 5 后，按 1 选默认地址、按 2 选 `https://1.1.1.1/dns-query`、按 3 选 `https://dns.alidns.com/dns-query`，或直接输入自己的 HTTPS DoH 地址。解析器可以看到已发布域名的 HTTPS 记录查询，请只选择自己信任且客户端能访问的服务。创建时的选择会保存，临时导出仅影响这次生成的链接和 JSON。

从 0.4.0 升级不会改动已导入客户端的配置或原有的 `link.txt`。可通过 **1 → 2** 重新获取链接。若在客户端自定义了 CDN 地址，可直接编辑客户端的 ECH 配置。填写完整的 DoH 地址，保留节点连接地址、SNI、Host 和路径。链接的 `ech` 和 JSON 中的 `tlsSettings.echConfigList` 指向同一地址。解析器需要支持 HTTPS（类型 65）记录并返回 ECH 配置。

通用链接的 `extra` 解码后与出站 JSON 使用相同参数。

```json
{
  "xmux": {
    "maxConnections": 1,
    "hKeepAlivePeriod": 15,
    "hMaxRequestTimes": "600-900",
    "hMaxReusableSecs": "1800-3000"
  }
}
```

只使用 XHTTP 的 XMUX。请检查客户端全局设置，避免再给这个出站叠加 VLESS TCP Mux。每个可复用的 HTTP/2 连接承载多条请求。到达请求数或可复用时间上限后，新请求转到新连接，旧流可以继续传输。轮换期间可能同时看到多条连接。15 秒读空闲保活用于减少链式前置超时，会改变浏览器预设的默认空闲时序。HTTP/2 PING 只到边缘，不能保证回源链路永远不超时。

## 命令行

以下命令从 `rust-core` 目录运行。已有菜单节点可直接对它的配置执行 `listen`、`link`、`v2rayn-link` 或 `xray-outbound`。

```bash
core=./target/release/vless-rust
"$core" init --config tunnel.json --xhttp --host edge.example.com
"$core" listen --config tunnel.json
"$core" xray-outbound --config tunnel.json --host 192.0.2.32 \
  --server-name edge.example.com --edge-port 443 --fingerprint firefox --ech-dns https://doh.pub/dns-query
"$core" link --config tunnel.json --host edge.example.com --fingerprint safari --no-ech
"$core" run --config tunnel.json
```

`init` 可选 `--port 25432` 和 `--path /example`。路径最长 256 字节，允许 ASCII 字母、数字、连字符、点、下划线、波浪线和分隔斜杠，拒绝空的中间段、`.`、`..`、查询串和片段。配置中的 `xhttp.path` 确定服务端路径，`fingerprint` 和 `xhttp.no_ech` 用于默认导出。单次导出可显式用 `--ech` 或 `--no-ech` 覆盖。

`--ech-dns HTTPS_URL` 启用 ECH 并指定解析器。用于 `init` 或 `configure` 时保存到 `xhttp.ech_dns`，用于客户端导出时不写入配置。请使用无凭据、无查询串、无片段的 HTTPS 地址，最长 512 字节。Xray 将 `+` 解释为域名与解析器的分隔符，因此这里不接受该字符。不要与 `--no-ech` 同时使用。

## 排查

| 现象 | 先检查 |
| --- | --- |
| `Failed to query ECH DNS record`，随后出现 `malformed ECHConfigList` | 先看第一条错误。若连接解析器的 443 端口超时或重置，在客户端换用可信、可达的 DoH 地址后重试。此阶段还未向隧道发送有效 XHTTP 请求 |
| `no valid ECH config found` 或证书错误 | 核对已发布域名、边缘证书、指纹和 HTTPS 记录。确认客户端保留 `ech` 或 `echConfigList`。Safari 需要明确选择无 ECH |
| Cloudflare 502 或隧道离线 | 检查连接器、回源协议和端口。在连接器所在网络执行 `curl -i http://127.0.0.1:25432/`，节点正常时缺少会话信息会返回 404 |
| 访问域名得到 HTML 或 30x | 检查路由、证书、访问策略、缓存与重写规则。普通浏览器访问根路径不能验证代理认证 |
| XHTTP 请求出现 404、403、410 | 检查完整路径、填充信息和请求方法。重复下载同一会话会返回 403，刚结束的会话收到重试会返回 410 |
| 413 或 429 | 默认单个 POST 上限 1,000,000 字节。检查会话数量、请求积压以及客户端是否保留 packet-up 默认分包 |
| 仍有空闲断线 | 检查客户端是否导入 `extra.xmux`、前置的空闲限制、边缘回源超时与节点的应用空闲限制。主连接已断开时，现有 TCP 流需由应用重连 |

本项目只实现上述 packet-up 子集。测试使用本地模拟边缘和临时证书，没有连接你的 Cloudflare 账户。真实边缘的缓存、访问策略、证书、DNS 和网络超时需要结合实际配置核对。
