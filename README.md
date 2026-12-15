# xrayctl v0.5 · RHEL 系一键部署

在单台服务器部署一个 **VLESS + REALITY + Vision** 节点。服务端使用 RAW/TCP，默认随机选择 49152–65535 中本机可绑定的端口。客户端导入链接与 JSON 随部署自动生成。

## 快速开始

在目标服务器使用完整发布包。需要 root、systemd 239 或更高版本、运行中的 firewalld、系统 CA 证书和正常的 DNS。启用 SELinux 时须具备 `restorecon`。仅接受 `/etc/os-release` 的 ID 为 `rhel`、`rocky`、`almalinux`、`centos`、`ol` 的 Linux 系统。包含 x86_64 和 aarch64 两种架构。

```bash
tar -xzf xrayctl-rhel-v0.5.tar.gz
cd xrayctl
sha256sum -c SHA256SUMS
```

以下示例为占位符。将 `203.0.113.10` 换成客户端能访问的公网 IPv4 或域名。将 `domains.example.txt` 复制为 `domains.txt` 并替换成你有权使用的真实 TLS 站点，每行一个纯域名。程序只在这个列表内筛选。已有候选文件时直接指定其路径。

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
sudo ./xrayctl status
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

## 具体改动

| 位置 | 内容 |
| --- | --- |
| `/usr/local/bin/xrayctl-core-26.11.9` | 校验过的独立核心，与系统现有 xray 分开 |
| `/etc/systemd/system/xrayctl.service` | 低权限动态用户、失败重启、开机自启 |
| `/var/lib/xrayctl/selection.json` | 当前端口、SNI、区域、规则归属、当前和上一修订编号 |
| `/var/lib/xrayctl/server.json` | 当前服务端配置，root 专用，通过标准输入传给服务 |
| `/var/lib/xrayctl/revisions/<编号>/` | `node.json`、`server.json`、`client.json`、`uri.txt`，包含敏感信息 |

完整发布包在 `bin/` 内附 [Xray-core v26.11.9 官方 ZIP](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)，保留原始 README 和许可证。[对应源码](https://github.com/XTLS/Xray-core/tree/v26.11.9) 可从项目仓库取得。首次安装优先使用 `--archive` 指定的官方 ZIP，其次使用同目录的 ZIP，缺失时通过 HTTPS 下载。安装前同时验证 ZIP 和核心文件 SHA-256，只解出此配置需要的 xray 可执行文件。已安装同版本时校验复用，后续运行服务无需留着解压目录。管理节点时仍需使用本包中的 CLI。

## 可用性和权限边界

- SNI 列表只接受 1–32 个不同的域名，可用 `#` 写注释。打乱后检查 DNS 和首个 IPv4 地址上的 TLS 1.3、系统信任链、主机名与 HTTP/2。每个候选最长 5 秒，选参预算 30 秒。目标地址为所选域名的 443 端口。[REALITY 文档](https://xtls.github.io/config/transports/reality.html) 说明未通过鉴权的连接可能被转发到目标，请确认授权和流量影响。
- 首次安装或更换端口前会检查本机占用。双端 JSON 都要通过 [核心配置检查](https://xtls.github.io/document/command.html)。启动后按 systemd 主进程持有的监听套接字确认端口，要求稳定 5 秒。随后只在指定 firewalld 区域补齐该 TCP 端口的运行时与永久规则。不会放行整个范围、关闭 SELinux、启用未运行的防火墙或修改云安全组。
- 端口和区域改变时，清理本工具管理的旧规则，保留原有的非托管规则。规则写入失败时尝试恢复本次改动和原服务。新装失败时可能留有已校验的核心和 root 专用修订文件。强行断电或杀死进程不保证自动恢复，遇到残留的 `selection.json.lock` 目录时，先检查是否有其他部署进程、服务实际配置及防火墙规则。请勿删除仍在使用的锁。
- `status` 的 `external` 为 `unverified`。本机检查通过后，还需确认云安全组、NAT、外部端口和 DNS。请用另一台客户端连接实际节点验证。程序不更改其他 Xray 服务，检测到同名服务或托管配置被手改时会停止。
- 退出码 0 表示成功，非零表示失败。当前版本没有自动升级、自动删除历史修订或卸载功能。请妥善保护包含历史凭据的目录。

## 构建与验证

源码使用 Go 1.22+ 标准库。在源码目录运行 `go test ./...`、`go vet ./...`。设置 `XRAY_TEST_EXE` 为可信核心的绝对路径可运行双端配置校验及本机 HTTPS 传输测试。设置 `XRAY_ARCHIVES` 为两个官方 ZIP 所在目录可验证安装包。测试使用模拟 systemd 和 firewalld，不会在测试机安装系统服务。

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/xrayctl-linux-amd64 .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o bin/xrayctl-linux-arm64 .
```
