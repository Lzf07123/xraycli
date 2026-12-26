# 开发与发布

[首页](../README.md) · [架构设计](Xray-CLI-设计方案.md) · [命令与故障处理](operations.md)

## 从源码运行

Go 模块最低构建版本为 **Go 1.25**（推荐与当前 CI 保持一致使用 **Go 1.27.5**），除用于严格解析集群声明式 YAML 的单一零传递依赖库 `gopkg.in/yaml.v3` 外其余均仅依赖标准库。以下命令从仓库根目录执行。查看帮助和运行模拟测试不需要 root。真实管理命令只在[支持的系统](installation.md#检查服务器)上执行。

```bash
go run . help
go run . up --help
go test ./...
go vet ./...
```

`go run .` 和 `go build .` 会根据目标架构选择嵌入文件。请传入整个包以便 Go 识别所有构建条件。源码目录下的 `./xrayctl` 是完整包启动脚本，需要已经编译好的 `bin/xrayctl-linux-*`。

## 目录与修改入口

| 位置 | 负责的内容 |
| --- | --- |
| [main.go](../main.go) 和 `core_*.go` | 进程入口、架构选择、内嵌或外置核心来源，以及成品检查 |
| [internal/app/cli.go](../internal/app/cli.go) | 子命令、默认值、参数解析、终端提示和命令分发 |
| [internal/app/completion.go](../internal/app/completion.go)、[completion_spec.go](../internal/app/completion_spec.go) 和 [completion_scripts.go](../internal/app/completion_scripts.go) | Shell 自动补齐命令树、动态只读补齐引擎及 Bash/Zsh/Fish 适配器脚本 |
| [internal/app/deploy.go](../internal/app/deploy.go) | 部署、回滚、状态检查和凭据导出 |
| [internal/app/upstream.go](../internal/app/upstream.go) 和 [inventory.go](../internal/app/inventory.go) | 上游导入与单条变更、线路和标签查询、修订历史 |
| [internal/app/plan.go](../internal/app/plan.go) | 部署与回滚的文本和 JSON 预览，按公开字段构造输出 |
| [internal/app/diagnose.go](../internal/app/diagnose.go) 和 [diff.go](../internal/app/diff.go) | 本机诊断、结构化线路结果、已保存修订之间的差异 |
| [internal/app/selection.go](../internal/app/selection.go) 与 [state.go](../internal/app/state.go) | 选参和复用策略、状态校验及原子写入 |
| [sni.go](../internal/app/sni.go)、[rank.go](../internal/probe/rank.go) 和 [verify.go](../internal/app/verify.go) | 从本机授权资产发现候选、并发测量和排序、经本机节点验证握手 |
| [internal/app/hy2.go](../internal/app/hy2.go)、[proxy.go](../internal/app/proxy.go) 和 [links.go](../internal/app/links.go) | Hy2 证书与传输、SOCKS5/HTTP(S) 上游解析与探测、双入口线路身份、命名和客户端配置 |
| [internal/app/node.go](../internal/app/node.go) | 身份、双端配置、链接与修订存储 |
| [internal/app/transaction.go](../internal/app/transaction.go) 与 [maintenance.go](../internal/app/maintenance.go) | 变更记录、恢复、中断拆解（`--resolve-pending`）、两阶段完整清理（`uninstall --purge` / `--force`）、修订清理与结构化 JSON 报告 |
| [internal/app/](../internal/app/) | 同包的 `platform.go`、`install.go`、`systemd.go`、`firewall.go` 和平台相关文件负责主机操作，含 `firewall-offline-cmd` 离线清理、历史端口审计与套接字释放复核 |
| [internal/mesh/](../internal/mesh/) | 集群 Ed25519 CA 与 TLS Bootstrapping、YAML 声明式编译器、本机协调与墓碑、可观测三代版本/Conditions/事件环、控制面服务端/客户端与外部 Sub-Store 无损推送 |
| [internal/app/mesh_cli.go](../internal/app/mesh_cli.go)、[mesh_reconcile.go](../internal/app/mesh_reconcile.go)、[mesh_systemd.go](../internal/app/mesh_systemd.go) 与 [mesh_cluster_ops.go](../internal/app/mesh_cluster_ops.go) | `mesh` 子命令、`upstream policy/sync`、`list/export/doctor --cluster`、本机协调接入与集群 systemd 单元管理 |
| [cluster.example.yaml](../cluster.example.yaml) 与 [substore.secret.example.yaml](../substore.secret.example.yaml) | 带完整注释的集群声明式部署与外部 Sub-Store 私有凭据示例模板 |
| [internal/core/](../internal/core/) | 固定版本清单（`PinnedVersions`）、架构对应的官方文件名、ZIP 与可执行文件摘要校验 |
| [internal/probe/](../internal/probe/) | 域名列表、DNS、TLS、HTTP/2 和本机端口检查 |
| [bin/](../bin/) | 经固定摘要验证的两份官方 ZIP。完整包在这里额外放置外置核心版 CLI |
| [scripts/release.sh](../scripts/release.sh)、[xrayctl.spec](../scripts/xrayctl.spec) 和 [SHA256SUMS](../SHA256SUMS) | 发布输入清单、交叉编译、打包、解压复核 |
| `dist/` | 本机构建与打包输出目录（已被 Git 忽略）；历史与正式发布物统一托管在 GitHub Releases |

测试与实现放在同一个包内。新增子命令时同时维护帮助和[命令速查](operations.md#命令速查)。更改服务单元、配置渲染或修订数据结构时，先检查已有节点的文件比对与恢复兼容性。

升级内置核心时，在 [archive.go](../internal/core/archive.go) 的 `releases` 中新增两种架构的摘要并切换 `Version`，保留 `LegacyVersion` 和需要兼容的历史摘要。同步替换两份 ZIP，更新 [核心依赖与安全公告说明](security-advisories.md) 与 `.github/core-vuln-allowlist.txt`，核对旧单元模板和配置兼容性。测试中的历史版本使用模拟校验器，不会放宽生产版本的摘要检查。

## 测试

```bash
gofmt -l ./*.go internal
go vet ./...
go vet -tags externalcore ./...
go test -count=1 ./...
go test -tags externalcore -count=1 ./...
XRAY_ARCHIVES="$PWD/bin" go test -count=1 -run '^TestPinnedAssets$' ./internal/core
```

`gofmt -l` 无输出表示格式一致。测试中的 systemd 与 firewalld 使用模拟实现，不会在测试机上安装系统服务。Linux 专用的文件锁和套接字归属测试仅在 Linux 上运行。

用仓库中的 amd64 核心分别测量内嵌 ZIP 解压和已安装核心的流式校验。结果中的 `B/op` 表示每次操作累计分配的字节数，进程峰值内存需另行测量。

```bash
XRAY_ARCHIVES="$PWD/bin" go test -run '^$' -bench '^BenchmarkCore$' -benchmem ./internal/core
```

| 可选环境变量 | 启用的检查 |
| --- | --- |
| `XRAY_ARCHIVES` | 指向两个官方 ZIP 所在目录的绝对路径。校验 ZIP 和解压出的可执行文件 |
| `XRAY_TEST_EXE` | 指向可信且能在测试机运行的 Xray 核心。验证双端 JSON，并通过本机两个核心访问临时 HTTPS 站点 |
| `XRAY_BINARIES` | 指向双架构单文件程序所在目录。核对 ELF 架构、静态链接及内嵌 ZIP |

开启竞态检测的 Linux 测试示例使用本机已验证的 Xray 核心。将路径替换为实际绝对路径。

```bash
XRAY_ARCHIVES="$PWD/bin" XRAY_TEST_EXE=/path/to/xray go test -race -count=1 -cover ./...
```

## 构建发布包

只生成一个 Linux 单文件程序时，可直接使用 Go。构建 arm64 版本时，同时替换 `GOARCH` 和输出文件名。

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags="-s -w" -o dist/xrayctl-linux-amd64 .
```

完整构建需要 Bash 4 及以上版本、GNU coreutils、GNU tar、gzip、awk、grep 和 diff。Windows 可使用 Git Bash。修改打包输入后，先用 `bash scripts/release.sh --update-checksums` 重新生成清单并审阅差异。若官方 ZIP 发生意外变化，请先查明原因。发布脚本仍会按 [archive.go](../internal/core/archive.go) 中独立固定的摘要再次验证。

```bash
bash scripts/release.sh
(cd dist && sha256sum -c xrayctl-linux-amd64.sha256 xrayctl-linux-arm64.sha256 xrayctl-rhel-v1.6.tar.gz.sha256)
```

在 Linux 上运行 `bash scripts/release.sh --rpm` 可同时生成两种架构的 RPM。额外需要 `rpmbuild`、`rpm`、`rpmkeys`、`rpm2cpio`、`cpio` 和 `unzip`。RPM 复用已验证的单文件程序，打包后检查摘要、版本和架构，并解包比对程序内容。RPM 的 Release 取自 `GITHUB_RUN_NUMBER`，本地默认值为 `1`。设置 `GPG_KEY_ID` 环境变量时，脚本还会自动调用 `rpmsign` 对 RPM 签名并生成整合清单签名 `xrayctl-<版本>-SHA256SUMS.asc`。

| 输出 | 内容 |
| --- | --- |
| `dist/xrayctl-linux-amd64`、`dist/xrayctl-linux-arm64` | 各自内嵌一种架构的核心 ZIP |
| `dist/xrayctl-rhel-v1.6.tar.gz` | 启动脚本、两种架构的外置核心版 CLI、官方 ZIP、示例、源码、测试和文档 |
| `dist/xrayctl-1.6-1.x86_64.rpm`、`dist/xrayctl-1.6-1.aarch64.rpm` | 本地使用 `--rpm` 构建的安装包，包含对应架构的程序、Xray-core 许可证以及 Bash/Zsh/Fish 自动补齐脚本 |
| `dist/xrayctl-sbom-v1.6.spdx.json` | 覆盖 CLI、直接依赖与双架构内置 Xray-core 的 SPDX-2.3 软件物料清单（SBOM） |
| `dist/xrayctl-v1.6-SHA256SUMS`（及可选 `.asc`） | 整合全部发布物的 SHA-256 校验清单（配置 `GPG_KEY_ID` 时附带 detached GPG 签名） |
| 同名 `.sha256` | 对应下载文件的校验值。完整包内还有覆盖解压文件的 `SHA256SUMS` |

完整包用 `-tags externalcore` 构建 CLI，避免重复存放 ZIP。脚本只复制清单中的文件，保留 `internal/` 和 `docs/` 的相对路径。解压后可在包内重新执行构建。

## GitHub Actions

[工作流](https://github.com/Lzf07123/xrayctl/blob/main/.github/workflows/ci.yml)检查格式、`go mod verify`、静态分析、ShellCheck、仓库密钥卫生、核心摘要、源码及双架构内置核心 `govulncheck`（对照 `.github/core-vuln-allowlist.txt`，并配置每周定时扫描）、Linux 竞态与本机传输、可复现构建比对，随后构建两种架构、SBOM 与 RPM 并测试解压后的启动脚本与源码。发布任务只使用同一次验证任务上传的产物，在配置 `RPM_GPG_PRIVATE_KEY` / `RPM_GPG_KEY_ID` 时自动执行 RPM 与清单 GPG 签名，调用 `actions/attest-build-provenance` 为全部发布物签发 SLSA 构建来源证明，再逐一复核并发布。例如 `v1.6-build.42` 对应 `xrayctl-1.6-42.x86_64.rpm` 和 `xrayctl-1.6-42.aarch64.rpm`。

| 触发方式 | 结果 |
| --- | --- |
| 推送到 `main` 或在 `main` 手动运行 | 验证通过后按 CLI 版本和运行编号发布，例如 `v1.6-build.42` |
| 推送与 CLI 版本一致的标签，如 `v1.6` | 验证通过后按该标签发布。标签与版本不符时打包停止 |
| 每周定时触发（`schedule`） | 持续扫描源码与双架构内置 Xray-core 二进制新增安全公告 |
| 拉取请求、其他分支 | 只验证和上传 Actions 产物 |

只有发布任务申请 `contents: write`、`id-token: write` 与 `attestations: write`。重跑同一次工作流时，已发布文件会逐个比对，有差异则失败。只有提交相同且由 Actions 机器人创建的草稿才会续传。查看[运行记录](https://github.com/Lzf07123/xrayctl/actions)、[已发布版本](https://github.com/Lzf07123/xrayctl/releases)或[安全公告跟踪](security-advisories.md)。
