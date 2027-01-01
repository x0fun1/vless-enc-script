# XHTTP 部署

## 模式 3 · Cloudflare Tunnel 回源

1. 在 `sudo venc` 选择 **1 → 1 → 3**。回车随机选择本机端口，填写发布域名，按回车确认创建。若尚未发布域名，可以回车使用本机 IPv4 创建回源节点。此时链接尚不能直接连接 CDN，使用前请通过 **1 → 5** 或客户端将连接地址指向 CDN，并补齐发布域名（SNI、Host）。
2. 在 Cloudflare Tunnel 手动配置域名，服务类型选 HTTP。若 `cloudflared` 与 Xray 在同一网络命名空间，目标填写菜单实际显示的 `http://127.0.0.1:端口`。不要将客户端的 443 端口直接当作回源端口。
3. 保留完整路径及后缀，允许 GET 和 POST。确保该路径不被缓存、交互式登录或重定向拦截。若连接器在容器中，容器自己的回环地址通常无法访问宿主机服务。
4. 在 **1 → 2** 获取链接，或用 **1 → 5** 指定不同的连接地址。SNI 和 HTTP Host 应保持为发布域名。客户端使用 TLS 和 h2。

Chrome 和 Firefox 默认使用 `https://doh.pub/dns-query` 查询 ECH，支持输入自定义 HTTPS 解析器或 `off`。域名需发布包含 ECH 配置的 HTTPS 记录。Safari 选项关闭 ECH，真实 SNI 可见。更换解析器后要重新导入链接或直接编辑客户端设置。

## 模式 4 · 直连

选择 **1 → 1 → 4**，回车使用本机 IPv4，或手动填写服务器 IP 或域名。连接端口与节点监听端口相同。客户端使用 `security=none` 和 VLESS Encryption。外层 HTTP 的路径、头部等元数据可能可见，此模式不提供 TLS 或 ECH。

## 共用参数和排查

两个模式都使用 `packet-up`，保留随机路径，流控留空。导出使用单连接 XMUX，不再叠加 VLESS Mux。默认保活 15 秒。

用 **2 → 1** 和 **2 → 2** 查看实际服务状态和日志。请求根路径得到 404 并不能证明节点故障。如果 Xray 的实际上传也返回 404，请先核对路由匹配、Host、节点路径和回源端口。收到 502 时检查连接器能否访问实际监听端口及 HTTP 协议设置。参见 [Cloudflare Tunnel 故障排查](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/troubleshoot-tunnels/common-errors/)。
