# 0.3.11 服务端优化验证

2026-12-13 在 Windows x86_64 回环环境比较 `75f90fd` 和本地候选，均使用 Rust 1.100.0 的 release 构建。客户端为校验过压缩包 SHA-256 的 [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)。以下测量在版本号更新前完成，两份程序都显示 0.3.10，使用 SHA-256 区分。优化代码纳入 0.3.11，升版后的验证见[验证记录](../rust-core/VALIDATION.md)。

| 文件 | SHA-256 | 字节 |
| --- | --- | ---: |
| 原版 | `0aac2f9f91c7e67e3b38822493ce010f221ea3471ba85f43a319bd8b47332461` | 3,200,512 |
| 候选 | `6d7b507b13a0a8ef9770e293ff14313bab1ec42709ef563a669400c460f43f4a` | 3,088,896 |

## 改动和兼容边界

- 服务端保留默认最多 4 个 Tokio 工作线程、1,024 条连接、32 个并发握手、每条 Mux 连接 32 个子流。没有修改客户端、链接格式、节点密钥、内核参数、限流、目的地址策略或 DNS 返回顺序。
- 与官方 [VLESS 入口](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/vless/inbound/inbound.go) 一样按协议字段处理用户、命令和 flow。原有功能范围仍要求客户端支持 VLESS Encryption。不会根据客户端软件名称改包。普通 VLESS、已移除的独立 X25519 认证和其他传输没有新增支持。
- 参照官方 [加密记录层](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/vless/encryption/common.go) 保留 8 KiB 发送分块、认证标签、计数器和换钥规则。使用项目已有的 ring 实现 AES-256-GCM 和 ChaCha20-Poly1305。测试用原 RustCrypto 实现逐字节比对密文和标签，认证失败清空相关缓冲。
- 普通 TCP 直接使用套接字的读写接口，小连接按需分配记录缓冲，解密后直接借用明文写往目标。下行从 2 KiB 开始，读满再扩容，单批最多四条记录。没有为合并小包增加等待。额外扩大上行缓冲和合并第二条完整记录的实验未得到稳定收益，已撤回。
- [UDP 长度字段](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/vless/encoding/addons.go) 和数据一次交给加密层。UDP 与 XUDP 按工作线程复用收包空间，取出当前数据后清零。[Mux 帧](https://github.com/XTLS/Xray-core/blob/v26.11.9/common/mux/frame.go) 读取保留同一个进行中的操作，去掉每条 Mux 连接的额外读任务以及容量为两帧的队列。子流退出时不会取消半帧读取。
- REALITY 仍逐连接访问本次解析且通过策略检查的目标。首次在独立连接上验证证书和主机名，同一地址、SNI、ALPN 的并发冷启动可共用这次探测。最多 32 个缓存项，期限 600 秒。命中后，只有本次套件、密钥组、ServerHello 记录长度及后续记录长度序列均匹配，且当前没有额外数据排队，才省去末尾的 100 毫秒等待。缓存不提供握手内容或密钥。若目标在相同前缀之后延迟追加记录，额外记录可能不计入本次采样。REALITY 和 Vision 仍属实验功能。
- REALITY 的写入诊断仅在 `log_connections: true` 时开启，握手结束即释放。新字段 `request_ready_us` 包含从接收 TCP 到校验请求完成的排队、握手和客户端等待时间，不含出站拨号。关闭日志时不会因这项统计增加逐请求日志。

## 测量口径

每轮独立启动服务端和客户端，原版与候选交替先后运行。吞吐按通过 SHA-256 校验的应用数据量除以传输时间计算。CPU 为完成相同传输消耗的服务端进程 CPU 秒数，不包含客户端或测试程序。内存分别报告 Windows 工作集和私有提交量，两者不能相加。

首字节计时从创建本地 SOCKS 连接到收到目标首字节，包含代理协商、握手、出站拨号和回显服务。往返计时为同一条已建立连接上的单字节回显。两者都不能代表公网物理 RTT。[官方客户端](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/vless/encryption/client.go) 完整握手包含随机填充分段等待，需单列强制 1-RTT 结果。REALITY 仅使用临时 CA 和本地 OpenSSL 目标。

## 吞吐和 CPU

每轮保留 64 条已建立的闲置连接。单流每轮 512 MiB，七轮取中位数。四流每路 256 MiB，五轮取中位数。原版和候选的客户端、流数、数据量及哈希校验相同。

| 负载 | 原版 MiB/s | 候选 MiB/s | 吞吐变化 | 原版 CPU 秒 | 候选 CPU 秒 | CPU 时间变化 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 单流下载 | 275.85 | 288.93 | +4.7% | 0.7344 | 0.4688 | -36.2% |
| 单流上传 | 248.53 | 289.32 | +16.4% | 2.0000 | 1.6406 | -18.0% |
| 四流下载 | 683.25 | 755.99 | +10.6% | 1.8438 | 1.1719 | -36.4% |
| 四流上传 | 682.04 | 735.16 | +7.8% | 5.7656 | 5.1719 | -10.3% |

单流下载开始前，64 条闲置 TCP 连接的服务端工作集中位数由 10.22 降至 8.03 MiB，私有提交量由 5.39 降至 2.35 MiB。数据反映这一负载下的进程内存，不能按连接数直接线性外推。吞吐包含本地客户端、回显程序和哈希计算的开销，短测有波动。

## 延迟

单位均为毫秒。首次连接每轮取一份样本。后续新连接分别计算每轮 P50、P95，再取各轮中位数。普通模式七轮、每轮 100 次，强制 1-RTT 五轮、每轮 60 次，REALITY 两种配置各五轮、每轮 40 次。除强制 1-RTT 外均使用默认的会话恢复配置。

| 场景 | 冷启动首字节（原版 → 候选） | 后续首字节 P50 | 后续首字节 P95 | 首次回显 P50 |
| --- | ---: | ---: | ---: | ---: |
| 普通 TCP | 21.907 → 10.791 | 2.193 → 1.996 | 25.246 → 25.233 | 0.174 → 0.178 |
| 强制 1-RTT | 38.741 → 51.607 | 46.886 → 48.986 | 109.672 → 109.016 | 0.186 → 0.204 |
| REALITY + Vision | 170.404 → 131.380 | 121.751 → 5.128 | 137.524 → 27.770 | 0.230 → 0.195 |
| 同上加 ML-DSA-65 | 149.340 → 156.457 | 121.869 → 5.607 | 135.078 → 27.371 | 0.211 → 0.165 |

匹配的 REALITY 记录省掉了末尾的空等时间。首次连接仍需完整采样和独立证书验证，少量冷启动样本受随机填充与进程启动影响。带 ML-DSA-65 的首次连接中位数在本次测量中略有增加。普通 TCP 的首次回显中位数也略有增加。

强制 1-RTT 的后续首字节在第一组测试中增加 2.10 毫秒。追加六轮、每轮 160 次后，两版各新增 960 个样本，P50 由 48.006 变为 46.255 毫秒，P95 由 111.028 变为 111.473 毫秒。两次 P50 变化方向相反，完整握手没有显示稳定改善。

另在一条已建立的普通 TCP 连接上预热 256 次，再连续进行 8,192 次单字节回显，每版九轮，逐次校验。各轮中位数汇总如下，稳定状态下 RTT 基本持平。

| 指标 | 原版 | 候选 |
| --- | ---: | ---: |
| P50（毫秒） | 0.1169 | 0.1167 |
| P95（毫秒） | 0.1951 | 0.1958 |
| P99（毫秒） | 0.2957 | 0.2823 |

## 多连接内存

三轮中位数，单位均为 MiB。UDP 每路先收发 1,400 字节，保留所有通道，取样后再逐路校验不同长度的数据。REALITY + Vision 先建立 32 路，每路回显 128 KiB 后保持连接，再次验证小包传输。

| 负载 | 原版工作集 | 候选工作集 | 原版私有 | 候选私有 |
| --- | ---: | ---: | ---: | ---: |
| 64 路直连 UDP | 14.20 | 9.98 | 9.01 | 3.68 |
| 1 条 Mux 承载 32 路 UDP | 9.62 | 8.49 | 3.88 | 1.81 |
| 8 条连接承载 64 路 XUDP | 12.15 | 8.95 | 6.42 | 2.25 |
| 32 路 REALITY + Vision | 16.17 | 12.71 | 10.19 | 5.79 |
| 同上并启用 ML-DSA-65 | 17.20 | 12.91 | 11.29 | 5.99 |

在单条 Mux 连接上继续请求第 33 路 UDP 时，原版和候选都触及原配置上限，客户端均未收到该路响应。未扩大子流预算。

## 代码规模和验证

按 `rust-core/src/*.rs` 去掉文件末尾的测试模块和尾部空行计数，生产代码从 4,924 行降到 4,795 行，减少 2.6%。包含测试时从 7,084 行增至 7,166 行。二进制上下文的 BLAKE3 模块从 317 行降到 132 行，省去增量哈希器的固定栈。独立对照旧实现，0 到 16,645 字节的所有长度和 9 组更大边界共 16,655 个结果相同。没有删除 vendored rustls 或兼容性检查。

调试和 release 测试各 83 项通过，另 1 项默认忽略的缓存基准单独执行通过。格式化、Clippy 和 23 个 Z3 模型的预期结果检查通过。安装及菜单回归 30 项通过，CLI 和网络回归 21 项通过，Windows 跳过 1 项 Unix 权限检查。45 份原版生成的节点配置读取后未变化，90 条 0-RTT 和 1-RTT 链接与原版逐字节一致。

官方客户端共有 216 个不同组合通过，另一次 quick 复测包含不受信任目标 CA 的拒绝检查。各结果文件的二进制 SHA-256 均与上表候选一致。

| 组合 | 不重复用例 |
| --- | ---: |
| 普通 Encryption 和普通 Encryption + Vision | 15 + 15 |
| 八层 ML-KEM 认证中继 | 6 |
| REALITY，每种客户端握手配置分别测试基础、Vision、ML-DSA-65 和 Vision + ML-DSA-65 | 3 × 4 × 15 |

每组 15 项包含 native、xorpub、random，AES 和 ChaCha，Mux 开关以及 3 项显式关闭 XUDP 的用例。REALITY 采用官方核心的 chrome、firefox、safari 选项。验证覆盖 IPv4、域名、IPv6 子集、TCP、UDP、Mux、XUDP、协议恢复和错误 ML-DSA-65 验证密钥。Vision 互通日志记录到下行 Direct 切换 63 次、上行 0 次。上行 Direct 的完整客户端路径仍缺证据。

本轮未做真实 Linux/systemd 部署、跨公网压测、第三方客户端应用逐个导入或独立安全审计。官方核心的互通范围不等于所有应用和所有 TLS 目标均兼容。

## 复测入口

先构建 release 程序，再按仓库说明校验官方参考客户端。以下命令在仓库根目录运行，`--rust` 和 `--output` 可用于指定不同构建和独立输出目录。在 Windows 上可使用 `rust-core/target/release/vless-rust.exe`。

```bash
python rust-core/tools/fetch_reference.py
python rust-core/tools/benchmark.py --cores rust --streams 1 --mib-per-stream 512 --trials 7 --latency-samples 100
python rust-core/tools/benchmark.py --cores rust --streams 1 --mib-per-stream 512 --trials 7 --upload --output .build/bench-up
python rust-core/tools/benchmark.py --cores rust --streams 4 --mib-per-stream 256 --trials 5 --output .build/bench-four
python rust-core/tools/benchmark.py --cores rust --streams 1 --mib-per-stream 1 --idle-connections 0 --trials 5 --one-rtt --latency-samples 60 --output .build/bench-full
python rust-core/tools/benchmark.py --cores rust --streams 1 --mib-per-stream 32 --idle-connections 8 --trials 5 --reality-vision --latency-samples 40 --output .build/bench-reality
```

强制 1-RTT 追加复测使用 `--trials 6 --latency-samples 160`。四路上传在四路命令后加 `--upload`。带额外证明的 REALITY 在最后一条命令后加 `--mldsa65`。请为不同测试指定独立的输出目录，以免覆盖旧结果。原版与候选对照时，每次运行一轮，奇数轮先跑原版，偶数轮先跑候选。测试中的回环访问许可只写在临时配置中。
