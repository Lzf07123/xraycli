# xrayctl v0.6 · RHEL 系一键部署

在单台服务器部署一个 **VLESS + REALITY + Vision** 节点。服务端使用 RAW/TCP，默认随机选择 49152–65535 中本机可绑定的端口。客户端导入链接与 JSON 随部署自动生成。

## 从 v0.5 升级

下载对应架构的单文件程序，或在服务器的新目录解压完整的 v0.6 包，校验后先运行 `sudo ./xrayctl status --json=false`。既有部署继续使用相同的 Xray-core、systemd 单元、状态格式和凭据。只更新管理工具无需重新部署或重启服务。源码检出目录不再附带预编译的管理程序，构建方法见文末。

v0.6 在首次写操作后会留下普通文件 `selection.json.lock`。Linux 内核在进程退出时释放锁，文件保留是正常现象。请统一使用 v0.6 管理该节点，旧版会将这个文件视为锁冲突。如果发现的是 v0.5 留下的同名**目录**，新版会停止写入。请核对旧进程、配置和规则后再处理旧目录。v0.6 无法还原旧版本中断前未记录的操作。

## 快速开始

需要 root、systemd 239 或更高版本、运行中的 firewalld、系统 CA 证书和正常的 DNS。启用 SELinux 时须具备 `restorecon`。仅接受 `/etc/os-release` 的 ID 为 `rhel`、`rocky`、`almalinux`、`centos`、`ol` 的 Linux 系统。支持 x86_64 和 aarch64 两种架构。

### 单文件安装

运行 `uname -m` 确认架构。从 [GitHub Releases](https://github.com/Lzf07123/xraycli/releases) 下载对应的可执行文件和同名 `.sha256` 校验文件。

| 服务器架构 | 可执行文件 |
| --- | --- |
| x86_64 | `xrayctl-linux-amd64` |
| aarch64 | `xrayctl-linux-arm64` |

在下载目录校验后安装，以下示例用于 x86_64。aarch64 请把两处 `amd64` 换为 `arm64`。

```bash
sha256sum -c xrayctl-linux-amd64.sha256
sudo install -m 0755 xrayctl-linux-amd64 /usr/local/bin/xrayctl
/usr/local/bin/xrayctl help
```

单文件内置对应架构的官方核心 ZIP，不依赖启动脚本、外部 ZIP 或核心下载。首次部署会将校验过的核心写入 `/usr/local/bin/xrayctl-core-26.11.9` 供 systemd 使用，配置和状态仍写入原目录。域名检查仍需 DNS 和网络。下文的 `./xrayctl` 在此安装方式下换为 `/usr/local/bin/xrayctl`。

### 完整包安装

如需两种架构、源码和示例域名列表，可选用完整包。

```bash
sha256sum -c xrayctl-rhel-v0.6.tar.gz.sha256
tar -xzf xrayctl-rhel-v0.6.tar.gz
cd xrayctl
sha256sum -c SHA256SUMS
```

### 部署节点

以下示例为占位符。将 `203.0.113.10` 换成客户端能访问的公网 IPv4 或域名。创建 `domains.txt`，每行写一个你有权使用的真实 TLS 站点的纯域名。完整包提供 `domains.example.txt` 作为示例。程序只在这个列表内筛选。已有候选文件时直接指定其路径。

```bash
sudo ./xrayctl up --host 203.0.113.10 --sni-file domains.txt --show-uri
```

只有一个固定回落站点时，可以改用以下命令。

```bash
sudo ./xrayctl up --host 203.0.113.10 --target tls.example.com --show-uri
```

首次运行 `sudo ./xrayctl up` 也可交互输入节点地址与列表路径。使用 `--non-interactive` 时，缺少首次参数会报错。首次有多个活动区域时，使用 `sudo firewall-cmd --get-active-zones` 查看网卡归属，再指定 `--zone public` 等实际入站区域。若云安全组只允许特定 TCP 端口，可加 `--port 54433` 或 `--port-range 52000-52999`。指定固定端口时不会另选端口。

**部署成功后**，在支持 VLESS、REALITY 和 Vision 的客户端选择从剪贴板导入，粘贴完整的 `vless://` 链接。链接等同于访问凭据，请避免粘贴到工单、公共终端或日志中。服务端私钥不会出现在客户端导出物中。

## 导出、检查和回滚

```bash
# 重新显示当前链接，或导出为新文件，已有文件不覆盖
sudo ./xrayctl export
sudo ./xrayctl export --format uri --out ./node.txt
sudo ./xrayctl export --format json --out ./client.json

# 查看服务、开机启动、监听和防火墙状态
sudo ./xrayctl status                  # 默认 JSON
sudo ./xrayctl status --json=false     # 中文摘要
sudo systemctl status xrayctl.service
sudo journalctl -u xrayctl.service -n 50 --no-pager

# 预览变更，不落盘、不启动服务、不改防火墙
sudo ./xrayctl plan --port 54433

# 修改配置，或切回上一个成功的参数修订
sudo ./xrayctl up --rotate-port --show-uri
sudo ./xrayctl up --rotate-sni --sni-file domains.txt --show-uri
sudo ./xrayctl rollback --show-uri
```

- `--show-uri` 只用于正式部署的交互终端。省略时也会生成链接，默认只显示文件路径。自动化请使用 `export --out`。客户端 JSON 在客户端电脑的 `127.0.0.1:10808` 提供 SOCKS 入口。
- 再次执行 `up` 默认复用 UUID、密钥、short ID、入口端口、SNI、区域和地址。仅修改对外地址时不会重启健康服务。端口、SNI 或主机地址改变后，请重新导入链接。轮换端口时如果需要限制范围，请再次传入 `--port-range`。
- 使用 v0.4 默认路径做过 `select` 的机器可以直接 `up --host 实际地址`。没有部署时 `select` 仍可独立选参并放行端口。部署完成后请统一使用 `up`，避免服务配置和防火墙不一致。
- 回滚切换当前和上一份成功的修订，不会更换核心版本。旧端口须可用，旧 SNI 须重新通过检查。预览不保留随机结果。

## 中断恢复与日常维护

`recover`、`prune` 和 `uninstall` 默认只预览。检查输出后，在同一命令末尾加 `--apply` 才会执行。预览和执行会分别读取当时的状态。

| 预览命令 | 加上 `--apply` 的效果 |
| --- | --- |
| `sudo ./xrayctl recover` | 检查中断记录。未提交时尝试恢复原有服务和规则，已提交时仅清理记录 |
| `sudo ./xrayctl prune` | 保留当前和上一修订，删除其余经校验的完整修订 |
| `sudo ./xrayctl uninstall` | 停止并禁用服务，删除托管单元、当前服务端配置、选参状态和本工具添加的规则。保留修订和独立核心 |
| `sudo ./xrayctl uninstall --remove-core` | 额外移除摘要匹配的独立核心，也可在卸载后单独重试 |
| `sudo ./xrayctl prune --all` | 仅限没有已部署节点时使用。永久删除所有可验证的修订及其中的凭据 |

- `rollback` 切换已经成功提交的修订。`recover` 处理 v0.6 变更中断。出现 `selection.json.pending` 时，请等待正在执行的操作结束。如果记录仍在，先运行 `sudo ./xrayctl recover`，核对后运行 `sudo ./xrayctl recover --apply`。恢复失败会保留记录，排除故障后可重试。不要手工删除记录或对应修订。
- 单独执行过 `select --state 路径` 时，可将相同的 `--state 路径` 传给 `recover` 或 `uninstall`。自定义路径只能处理该选参文件和相应托管规则。
- **删除修订不可撤销**。卸载后再次部署会生成新凭据。清理只处理内容与生成结果完全一致的修订，遇到额外文件、链接、残缺或手工改动会跳过。请单独保管或处置跳过的文件及已导出的副本。清理历史文件不会撤销当前有效的客户端凭据。
- 删除独立核心在卸载提交后执行。清理核心失败时服务仍已卸载，可在解决问题后重试。卸载不会删除 CLI 发布目录或系统中的其他 Xray 实例。

## 具体改动

| 位置 | 内容 |
| --- | --- |
| `/usr/local/bin/xrayctl-core-26.11.9` | 校验过的独立核心，与系统现有 xray 分开 |
| `/etc/systemd/system/xrayctl.service` | 低权限动态用户、失败重启、开机自启 |
| `/var/lib/xrayctl/selection.json` | 当前端口、SNI、区域、规则归属、当前和上一修订编号 |
| `/var/lib/xrayctl/selection.json.lock` | 内核文件锁使用的普通文件，退出后保留 |
| `/var/lib/xrayctl/selection.json.pending` | 变更期间记录新旧选参、原服务状态和尝试写入的规则，不含私钥 |
| `/var/lib/xrayctl/server.json` | 当前服务端配置，root 专用，通过标准输入传给服务 |
| `/var/lib/xrayctl/revisions/<编号>/` | `node.json`、`server.json`、`client.json`、`uri.txt`，包含敏感信息 |

单文件程序内嵌、完整发布包在 `bin/` 中提供 [Xray-core v26.11.9 官方 ZIP](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)，保留原始 README 和许可证。[对应源码](https://github.com/XTLS/Xray-core/tree/v26.11.9) 可从项目仓库取得。首次安装优先使用 `--archive` 指定的官方 ZIP。省略该参数时，单文件程序使用内嵌 ZIP，完整包的管理程序使用同目录的 ZIP，后者缺失时通过 HTTPS 下载。安装前同时验证 ZIP 和核心文件 SHA-256，只解出此配置需要的 xray 可执行文件。已安装同版本时校验复用，后续运行服务无需留着解压目录。管理节点时仍需保留 CLI。

## 可用性和权限边界

- SNI 列表只接受 1–32 个不同的域名，可用 `#` 写注释。打乱后检查 DNS 和首个 IPv4 地址上的 TLS 1.3、系统信任链、主机名与 HTTP/2。每个候选最长 5 秒，选参预算 30 秒。目标地址为所选域名的 443 端口。[REALITY 文档](https://xtls.github.io/config/transports/reality.html) 说明未通过鉴权的连接可能被转发到目标，请确认授权和流量影响。
- 首次安装或更换端口前会检查本机占用。双端 JSON 都要通过 [核心配置检查](https://xtls.github.io/document/command.html)。启动后按 systemd 主进程持有的监听套接字确认端口，要求稳定 5 秒。随后只在指定 firewalld 区域补齐该 TCP 端口的运行时与永久规则。不会放行整个范围、关闭 SELinux、启用未运行的防火墙或修改云安全组。
- 端口和区域改变时，清理本工具管理的旧规则，保留原有的非托管规则。规则写入失败时尝试恢复本次改动和原服务。新装失败时可能留有已校验的核心和 root 专用修订文件。中断恢复依赖本机状态、完整修订和可用的 systemd 及 firewalld。断电、磁盘损坏或并发人工修改仍可能需要手工核对。
- `status` 的 `external` 为 `unverified`。本机检查通过后，还需确认云安全组、NAT、外部端口和 DNS。请用另一台客户端连接实际节点验证。程序不更改其他 Xray 服务，检测到同名服务或托管配置被手改时会停止。
- 退出码 0 表示成功，非零表示失败。当前版本不会自动升级核心或清理历史修订。请妥善保护包含历史凭据的目录。

## 构建与验证

源码使用 Go 1.22+ 标准库。在源码目录运行 `go test ./...`、`go vet ./...`。设置 `XRAY_TEST_EXE` 为可信核心的绝对路径可运行双端配置校验及本机 HTTPS 传输测试。设置 `XRAY_ARCHIVES` 为两个官方 ZIP 所在目录可验证安装包。测试使用模拟 systemd 和 firewalld，不会在测试机安装系统服务。

默认构建内嵌核心的单文件程序。以下命令只构建 Linux amd64 版本，构建 arm64 时相应修改 `GOARCH` 和文件名。

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags="-s -w" -o dist/xrayctl-linux-amd64 .
```

使用 Bash、GNU tar、gzip、GNU coreutils 和 diff 同时构建两个单文件程序和完整发布包。Windows 可在 Git Bash 中执行。修改需要打包的文件后，先用 `bash scripts/release.sh --update-checksums` 更新源码清单并检查差异。

```bash
go test ./...
go vet ./...
bash scripts/release.sh
(cd dist && sha256sum -c xrayctl-linux-amd64.sha256 xrayctl-linux-arm64.sha256 xrayctl-rhel-v0.6.tar.gz.sha256)
```

构建脚本检查源码清单和两个核心 ZIP，验证单文件程序的 ELF 架构、静态链接及内嵌 ZIP 内容。完整包内使用 `-tags externalcore` 构建的管理程序与外置 ZIP，避免重复打包。`dist/` 中每个交付文件都有对应的 `.sha256` 文件。包内的 `SHA256SUMS` 额外覆盖两个管理程序。

## GitHub 自动发布

推送到 `main`，或在 GitHub Actions 中选择 `main` 手动运行工作流，格式检查、静态检查、Linux 竞态检测、本机双核心传输测试和打包校验全部通过后，工作流会自动创建 [GitHub Release](https://github.com/Lzf07123/xraycli/releases)，上传两个架构的单文件程序、双架构完整包及各自的 SHA-256 校验文件。无需手动打标签。

- 每次新构建使用 CLI 版本和工作流运行编号作为标签，例如 `v0.6-build.42`，指向本次构建的提交。重新运行同一次工作流会复用标签，并核对已发布文件，内容不一致时停止。
- 推送与 CLI 版本一致的标签（例如 `v0.6`）仍会按该标签发布。拉取请求和其他分支的构建只做验证并保留 Actions 构建产物。
- 发布任务使用工作流自带的 `GITHUB_TOKEN`，仅该任务申请 `contents: write`。仓库或组织的规则需要允许创建标签和 Release。

仓库保留既有历史发布包和当前固定版本的核心 ZIP，后续构建产物放在 Git 忽略的 `dist/`。
