# 性能、性质测试与不变量验证

记录日期为 2026-12-06，基线为 `9895ed9834ca45a55ac6148dcf55156e85a4e508`，基线版本为 `0.3.8`。以下性能、代码量与完整互通矩阵的测量在升版前完成，两个二进制均显示 `0.3.8`，通过 SHA-256 区分候选与发布基线。这些改动纳入 `0.3.10` 发布范围，升版后的检查记录见 `rust-core/VALIDATION.md`。

## 性能

Encryption 会话票据和 REALITY 防重放记录现在共用固定生命周期的缓存。缓存以 HashMap 查询，以 VecDeque 保存到期顺序。插入和定期维护只移除队首已到期记录。每条记录入队、出队各一次，回收的总成本随到期记录数增长。查找具有 HashMap 的平均常数复杂度。

插入遇到容量上限或已有键时返回失败。有效条目及其到期时间保持原值。Encryption 对无法保存的新票据返回零生命周期，使客户端继续采用完整握手。固定生命周期、禁止刷新和锁内获取单调时间共同保证队列按到期顺序排列。

微基准比较旧实现的逐条扫描和新实现的队首检查，使用全为有效记录的缓存，每组七次测量并取中位数。1,024 条记录每次测量执行 1,024 轮，65,536 条记录执行 256 轮。最终一次运行的结果如下。

| 有效记录数 | 旧维护耗时 | 新维护耗时 | 比值 |
| --- | --- | --- | --- |
| 1,024 | 29,249 ns | 29 ns | 1,008.6 倍 |
| 65,536 | 1,940,578 ns | 33 ns | 58,805.4 倍 |

这些数值覆盖缓存维护函数。到期条目集中出现时，新实现仍需逐条删除。Mutex、随机数、ML-KEM、X25519、网络和磁盘均在该微基准的计时范围之外。首次测量的两个比值分别为 948.7 倍和 60,328.5 倍。

端到端测试使用同一台 Windows 主机、官方 Xray v26.11.9 客户端、64 条空闲连接、4 条并行下载，每条下载 128 MiB。每个版本执行三次，逐流校验 SHA-256。

| 版本 | 三次吞吐 MiB/s | 中位数 MiB/s |
| --- | --- | --- |
| 发布基线 | 629.19、632.39、737.71 | 632.39 |
| 本地候选 | 696.22、733.17、698.19 | 698.19 |

样本中位数比值为 1.104。三次短测的取值范围重叠，稳定提升的幅度仍需更长时间测量。整机端到端 100 倍目标尚未实现。测试工具已支持指定二进制和输出目录，并记录实际版本及二进制哈希。

基线二进制 SHA-256 为 `887e46135f6bf99fc8603fda8ba6ce7707e377efa597958ba07157332a319305`。候选二进制 SHA-256 为 `f4cff41e5d4f8f119f6b6a92e5a40e9971ca51f8c48be2db7a84832635d642c1`。

原始测量位于已忽略的 `.build/performance/baseline/results.json`、`.build/performance/candidate/results.json` 和 `.build/performance/cache-maintenance.log`。

## 代码删减

BLAKE3 参考实现从 374 行精简为 317 行，移除了通用哈希、带密钥哈希、可变长度输出和材料派生模式的未使用入口及状态。二进制 context 继续使用参考算法的 `DERIVE_KEY_CONTEXT`，材料派生通过现有 blake3 依赖的 `new_from_context_key` 执行 `DERIVE_KEY_MATERIAL`。固定 `VLESS` context 的 HeaderMask 使用该依赖的公开派生 API。

14 组旧实现生成的二进制 context 向量覆盖非 UTF-8 字节及 block、chunk、tree 边界，生成 Unicode context 的性质与公开 blake3 API 对照。官方客户端互通验证协议派生结果。

第一方 Rust 源文件总行数由 6,123 增至 7,084，其中包含本轮新增测试。取各文件测试模块之前的内容、去掉末尾空白行后计数，数量为 4,925 和 4,924，新缓存中的五行测试专用 `len` 方法也包含在后一数字中。按已跟踪文件及本轮新增文件中的 Rust、Python、Bash、YAML 和 `venc` 统计，物理代码行数由 58,583 增至 59,843。全仓库删减一半的目标尚未实现。仓库的主要代码量来自带 REALITY 补丁的 rustls，现有构建和互通结果不足以支持删除其中一半功能。

## 历史修复与性质测试

新增 26 个 Proptest 性质，默认每个执行 256 个生成用例，网络记录层和 REALITY 组每个执行 32 个。一次默认运行共执行 5,088 个生成用例，并保留原有确定性故障样例。Proptest 会缩减失败输入并保存可复现的回归种子。性质已经纳入现有 `cargo test --locked`，部署状态枚举纳入现有 Python 回归入口。

Mux 生成器显式覆盖相同或不同 ID、相同或不同代次，域名生成器包含私有后缀，AEAD 生成性质分别篡改密文和 AAD 并检查拒绝后的缓冲区清零。

| 历史记录 | 提取的行为性质 | 自动化覆盖与边界 |
| --- | --- | --- |
| `e0c7766` 的记录层、会话基线 | 分段读写不改变字节，nonce 按 96 位大端递增，重放只接受一次，缓存满载保留有效票据 | `crypto`、`record`、`handshake`、`expiring` 的生成性质，单 NFS 的 16 线程并发检查 |
| `e845474` 的 Mux 生命周期修复 | 旧任务完成只删除相同 ID 和代次的流，其他流完成不能取消已消费部分字节的帧读取 | `completion_removes_only_the_matching_stream_generation` 和 `mux_completion_preserves_a_partially_consumed_next_frame` |
| `139f908`、`87c9381` 的目标策略修复 | IPv4 与 mapped IPv6 具有相同策略，私网放行仍阻止监听器自环，域名策略忽略大小写与末尾点 | 生成地址及域名性质，已有真实 socket 拒绝检查。任意混合 DNS 响应的完整解析过程尚缺可注入解析器的生成测试 |
| `87c9381` 的信任根修复 | 空系统根库仍接受有效自定义根，无效自定义证书必须失败 | `explicit_roots_work_without_native_roots_and_reject_corruption`，以及已有证书、SNI 互通检查 |
| `fc53485` 的 Direct 截断修复 | masked Direct 记录任意截断 body 都报错，分片 HeaderMask 保持字节及状态一致 | `direct_masked_records_reject_every_truncated_body`、`header_mask_is_independent_of_write_partition` 和双向确定性样例 |
| `8548027` 的 ClientHello 修复 | 分片 ClientHello 和 ServerHello 仍能识别允许 Direct 的 suite | `hello_detection_survives_generated_fragment_sizes` 和已有全部二分边界、逐字节样例 |
| `87c9381` 的 Vision EOF、短记录修复 | 完整帧可结束，任意非空截断前缀报错，短非 Vision 前缀立即透传 | `frames_preserve_payload_and_reject_every_incomplete_prefix`、`non_vision_prefix_mismatch_is_forwarded_immediately` 和原有短 Direct socket 样例 |
| `87c9381` 的配置限读修复 | 最多读取 1 MiB 加一个探测字节，超限失败 | `configuration_limit_bounds_bytes_consumed`、无限输入样例及 CLI 配置和导入回归 |
| `87c9381` 的配置替换修复 | 并发初始化只有一个成功，替换中的读者总能解析完整配置，已有凭据保留 | CLI 的并发创建、16 次重配置及读者交错检查。Unix uid、gid 和权限检查在 Windows 跳过 |
| `87c9381` 的发布覆盖修复 | 只有与包版本精确相等的 release tag 能通过版本门禁 | 从工作流提取实际 Bash，对六个包版本和四种 ref 执行共 24 组检查。远端权限和 GitHub 服务行为由 CI 验证 |
| `d8eded0`、`7dbc948` 的更新与测试运行器修复 | 更新后通过 Bash 重新执行，命令模拟使用当前 Python | 保留真实菜单更新、迁移和回滚回归，生成退出码、版本和服务状态覆盖调用路径。运行器环境修复尚无独立生成性质 |
| `34dc998` 的 IPv4 设置边界 | 启用重复执行保持幂等，损坏管理标记被拒绝且文件原样保留 | 幂等及恢复回归，六种不完整标记分别执行 enable 和 restore |
| `fae6723` 的管理锁释放 | 空闲超时退出并清理更新临时文件 | 三个实际提示位置的超时回归。测试使用一个超时值，任意调度时序尚无穷尽性质 |
| `6cd7820` 的核心重启行为 | 重启集合等于运行中服务集合，停止的服务保持停止 | 旧节点与三个新节点的全部 16 个运行状态组合 |
| `499befd`、`5e05418` 的日志保留安装 | 所有节点共用持久 namespace，清理服务具有目录写权限与 journald 启动依赖 | 已有 unit 内容检查和 CI `systemd-analyze verify`。真实 systemd 沙箱及时间滚动尚无本轮运行性质 |
| `48afa97` 的出站恢复 | 只重试指定瞬态错误，总尝试不超过三次，等待依次为 50 ms 和 200 ms | `retry_schedule_is_bounded_and_only_retries_transient_errors`、Happy Eyeballs 生成时间性质和真实目标恢复样例 |
| `b00e987` 的更新版本提示 | 版本比较与数值三元组顺序一致，取消与失败不会迁移或修改凭据 | 生成版本、四种安装器失败退出码、取消与超时清理回归 |
| `9895ed9` 的认证方式变更 | 一到八层认证全部使用 64 字节 ML-KEM seed，拒绝独立 X25519 | 生成 seed 长度和中继数性质、显式换钥回归、官方八层中继互通 |
| `2035f2e`、`6902a98` 的旧默认行为 | 早期禁用 plain Vision 和默认 X25519 的行为已经被后续功能变更替代 | 按当前支持的 plain Vision 与 ML-KEM 认证验证，旧行为不再作为当前性质 |

该表明确列出了环境修复、真实 systemd、任意 DNS 响应和任意调度的覆盖缺口。把全部历史缺陷转换为生成性质的目标仍未完成。

## 不变量证明与反例

`verify_invariants.py` 使用固定 Z3 4.15.4.0。脚本先检查每组前提可满足，防止矛盾前提导致空洞证明。每个证明向求解器提交前提和性质的否定，要求返回 `unsat`。每个历史或环境反例要求返回 `sat` 并保存模型，`unknown` 或结果不符会使脚本失败。脚本保存 SMT-LIB 和 JSON 结果，CI 的 x86_64 构建会自动执行。

证明覆盖显式状态转换模型，Rust 的实现对应关系由生成测试校验。模型假设缓存操作由 Mutex 串行化，Instant 单调递增且时间加法可表示，内存分配成功。密码原语、操作系统、网络调度和完整 rustls 状态机仍需要各自的验证。

| 范围 | 证明的性质 |
| --- | --- |
| 到期队列 | 固定生命周期保持插入与到期顺序，队首清理后后缀没有过期条目，删除不影响有效记录 |
| 缓存准入 | 条目数不超过容量，满载拒绝插入，重复键不能覆盖已有值 |
| 重放 | 同一有效缓存条目中，串行处理的同一个 NFS 至多接受一次 |
| nonce | 字节循环对全部 96 位输入等价于模加一，同一密钥代次内不同计数状态产生不同 nonce |
| Mux | 不同代次的完成事件不能删除当前流，成功的 checked increment 不会与之前的代次相等 |
| 半关闭 | 转发时间前进时，空闲截止时间不会缩短 |
| 目标策略 | 私网放行仍保留监听器自环限制，关闭放行时拒绝私网 |
| 配置读取 | 限读模型最多消耗上限加一个字节 |
| ML-KEM 交换 | 一到八层中继的 ciphertext、连接摘要切片均在界内，1232 字节的最小密文交换容纳两个公钥和 tag |
| Vision | 内容与截断后的 padding 加上 UUID、帧头不超过 8192 字节 |

本轮得到 19 个 `unsat` 证明结果和四个可满足的反例。

1. 旧 Mux 计数器在 `u64::MAX` 回绕到零时，可以与仍存在的旧代次相等。代码现使用 `checked_add`，耗尽时明确结束该 Mux 连接。
2. 旧固定半关闭超时为 1000 ms，目标在 650 ms 和 1300 ms 各返回一块数据，第二块会被截断。Mux 工作函数现使用每个流自己的转发活动延长空闲窗口，实际 socket 用例已复现修复前失败及修复后成功。当前 Mux 协议的 End 处理仍会中止工作任务，该复现通过关闭工作函数的上传通道触发排空路径。
3. 可用日志空间为 1 GiB、一天日志为 2 GiB 时，时间保留策略无法保证留下完整一天。一天日志保留具有足量磁盘这一前提。
4. REALITY 的时间戳验证使用系统时间，缓存到期使用单调时间。在首次接受 Hello 的 602 秒后，如果系统时间仅比该 Hello 的时间戳前进了 240 秒，默认 300 秒窗口仍接受时间戳，而 601 秒缓存条目已到期。大幅系统时钟回退后的全局防重放保证尚未建立。

完整协议、所有并发执行及密码学安全的形式化证明仍未建立。ML-KEM、X25519、AEAD 和 BLAKE3 的安全性沿用所依赖原语的假设。运行测试证据限于下述平台与矩阵。

## 复现与验证

在仓库根目录执行 Rust 性质测试及模型检查。

```text
cargo +1.100.0 test --manifest-path rust-core/Cargo.toml --locked
python -m pip install --target .build/verification z3-solver==4.15.4.0
python rust-core/tools/verify_invariants.py
python tests/regression.py
python rust-core/tools/regression.py
```

独立执行微基准，随后执行两个版本的吞吐测试，避免测试之间竞争 CPU。Windows 二进制后缀为 `.exe`。

```text
cargo +1.100.0 test --manifest-path rust-core/Cargo.toml --locked --release cache_maintenance_benchmark -- --ignored --nocapture
python rust-core/tools/benchmark.py --rust .build/performance/vless-rust-baseline.exe --output .build/performance/baseline --cores rust --trials 3 --idle-connections 64 --streams 4 --mib-per-stream 128
python rust-core/tools/benchmark.py --rust rust-core/target/release/vless-rust.exe --output .build/performance/candidate --cores rust --trials 3 --idle-connections 64 --streams 4 --mib-per-stream 128
```

本轮 Windows 结果如下。

| 检查 | 结果 |
| --- | --- |
| Rust 单元与性质测试 | 77 项通过，1 项手动性能测试默认忽略，单独执行通过 |
| 格式、strict Clippy、locked release 构建 | 通过 |
| 部署、菜单及工作流版本门禁 | 28 项通过，包含生成与穷举子用例 |
| CLI、配置并发、网络策略回归 | 21 项通过，1 项 Unix 属主和权限检查跳过 |
| 官方 Xray 客户端 | 普通 Encryption 15、plain Vision 15、八层中继 6、REALITY + Vision 15、random REALITY + Vision + ML-DSA-65 quick 2，共 53 组通过 |
| 模型检查 | Z3 4.15.4.0，19 个证明、4 个反例符合预期 |
| 新 CI step、Linux/systemd、aarch64 | 本轮尚未远端运行 |

官方互通结果和哈希记录位于已忽略的 `.build/interop/`。本轮仅使用 localhost 与 Chrome REALITY 指纹。Linux/systemd 实机升级、长时间运行和公网吞吐仍需单独验证。
