# 开发和测试

部署目标为 Linux amd64 和 arm64，服务管理使用 systemd。管理工具使用 Go 1.24 以上的标准库。协议实现、网络收发和密钥生成由官方 [Xray-core](https://github.com/XTLS/Xray-core) 提供。

## 开发检查

在仓库根目录执行以下命令。将 `XRAY_BIN` 设为经过核验的官方二进制绝对路径。省略此变量只运行不依赖核心的测试。

```bash
gofmt -w *.go
go vet ./...
XRAY_BIN=/path/to/xray go test -race -count=1 -v ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o venc-linux-amd64 .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o venc-linux-arm64 .
```

`node.go` 负责生成和验证配置、通用链接与出站，`store.go` 负责节点文件与 systemd，`legacy.go` 负责旧配置转换。`menu.go` 所有确认操作通过同一个函数处理。`install.go` 管理核心、工具更新和文件回滚。`install.sh` 只为已有的一键命令和旧菜单提供启动入口。

## 升级 Xray

一般只需在服务器运行 `sudo venc update-core`，也可以指定本地文件。若上游更改命令输出、配置格式或归档名称，请检查 `vlessenc`、`x25519`、`mldsa65` 的解析、出站参数和两个架构的下载路径。更新工作流的参考版本和两个 SHA-256 后重新验证。

## 发布前

1. 在临时 Linux 主机中验证从空系统安装，四类节点均能启动。确认浏览器预设、通用链接、服务状态、输入超时、取消和卸载行为。
2. 从旧版本迁移运行中和已停止的节点，逐项比较身份、端口和路径。模拟启动失败后检查旧版文件与服务恢复。
3. 同步 `install.go` 的版本和兼容启动器里的 `CORE_VERSION`。先推送匹配的 `venc-v<版本>` 标签。GitHub Actions 会构建两个架构，标签工作流仅发布管理工具及其校验文件。
4. 从公开下载地址重新核对发布包、安装和升级流程，再将同一提交推送到主分支。不要覆盖已发布的标签。

集成测试只在测试配置里允许回环回显端口。请勿把真实节点配置、链接或临时测试数据提交到仓库。
