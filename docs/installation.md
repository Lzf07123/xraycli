# 安装与升级

[首页](../README.md) · [命令与故障处理](operations.md) · [开发与发布](development.md)

## 检查服务器

```bash
uname -m
cat /etc/os-release
systemctl --version
sudo firewall-cmd --state
sudo firewall-cmd --get-active-zones
```

- 支持 `x86_64` 和 `aarch64`。系统按 `/etc/os-release` 的 `ID` 判断，接受 `rhel`、`rocky`、`almalinux`、`centos`、`ol`。
- 需要 systemd 239 或更高版本和 firewalld。工具不会关闭 SELinux。启用 SELinux 时需要 `restorecon`。
- **先确认永久规则允许 SSH 等管理连接。** 正式执行 `up` 或 `rollback` 时，若 firewalld 已停止，程序会执行 `systemctl start firewalld.service`，再检查状态和活动区域。启动失败或状态不是 `running` 时退出。启动时会加载[永久规则](https://firewalld.org/documentation/configuration/runtime-versus-permanent.html)，部署失败后防火墙仍会保持运行。工具不改变 firewalld 的开机自启设置。
- `plan`、`--dry-run` 和独立选参 `select` 要求 firewalld 已在运行。需要预览时，确认管理连接可用后先执行 `sudo systemctl start firewalld.service`。执行 `uninstall` / `uninstall --purge` 时若 firewalld 未运行，程序**不会**自动启动 firewalld，而是通过 `firewall-offline-cmd` 离线检查并清理受管的永久规则。
- 管理命令需要 root 权限。帮助、`sni list` 和 `sni best` 只需相应的文件读取权限。目标站点检查依赖 DNS、IPv4 网络和系统 CA 证书。单文件程序只省去核心下载，仍会在线检查站点。
- 仅有一个活动防火墙区域时会自动使用。首次部署有多个活动区域时，核对入站网卡绑定，再给 `plan` 和 `up` 加上相同的参数，例如 `--zone public`。

## 单文件程序

按[首页的架构表和安装步骤](../README.md#1-选择安装文件)校验程序并安装到 `/usr/local/bin/xrayctl`。程序可以直接运行，无需 Bash 启动脚本。

首次执行 `up` 时，程序会校验内置 ZIP 和其中的核心文件，将核心写入 `/usr/local/bin/xrayctl-core-26.12.22`。systemd 单独运行该核心。安装 CLI 本身不会启动服务或修改防火墙。内置核心的依赖版本、安全公告复核与 SBOM 说明见[核心依赖与安全公告说明](security-advisories.md)。

## RPM 安装包

从[发布页](https://github.com/Lzf07123/xrayctl/releases)下载与 `uname -m` 对应的 `.rpm` 及同名 `.rpm.sha256` 文件。以下以 `v1.6-build.42` 为例，实际使用时请按附件名替换版本和构建编号。

```bash
package="xrayctl-1.6-42.$(uname -m).rpm"
sha256sum -c "$package.sha256" &&
  sudo dnf install "./$package"
/usr/local/bin/xrayctl version
```

当仓库发布环境配置了 GPG 签名密钥时，发布页同时提供经 GPG 签名的 RPM 以及整合校验清单签名（`xrayctl-<版本>-SHA256SUMS.asc`），可通过 `rpmkeys --checksig` 与 `gpg --verify` 核验；所有 GitHub Releases 产物还同时附带 SPDX-2.3 物料清单（`xrayctl-sbom-<版本>.spdx.json`）与 GitHub SLSA Build Provenance 证明，可使用 `gh attestation verify` 独立校验构建来源（若未配置 RPM GPG 密钥，RPM 仍可通过 `.sha256`、`SHA256SUMS` 与 SLSA 构建证明验证）。RPM 将内嵌核心的 CLI 安装到 `/usr/local/bin/xrayctl`（会替换此前手动安装在同一路径的程序），并自动将 Bash、Zsh 和 Fish 补齐脚本安装到 `/usr/share/bash-completion/completions/xrayctl`、`/usr/share/zsh/site-functions/_xrayctl` 和 `/usr/share/fish/vendor_completions.d/xrayctl.fish`（弱依赖 `bash-completion`）。仅通过 RPM 安装时会自动配置系统级命令补齐；单文件程序和完整包不会自动修改系统或用户的 Shell 补齐文件，如需使用可自行通过 `xrayctl completion bash | zsh | fish` 导出。普通用户使用 `sudo xrayctl` 时，补齐进程仍以当前非 root 身份运行，可使用静态命令/参数/路径补齐；读取 `/var/lib/xrayctl` 的动态补齐（上游名称、标签、修订号与防火墙区域）需在 root Shell（如 `sudo -i`）下生效。安装包不含启动或卸载脚本。安装后用 `plan` 预览、`up` 部署。移除 RPM 会清理程序和补齐文件，保留已有服务、独立核心和节点状态；如需完整清理节点与端口，请在执行 `sudo dnf remove xrayctl` 前先运行 `sudo /usr/local/bin/xrayctl uninstall --purge` 预览并加 `--apply` 执行，详见[清理与卸载](operations.md#清理与卸载)。

## 完整包

从[发布页](https://github.com/Lzf07123/xrayctl/releases)下载同一版本的完整包和 `.sha256` 文件。在空目录中校验并解压。以下示例使用 v1.6，其他版本请替换文件名。

```bash
sha256sum -c xrayctl-rhel-v1.6.tar.gz.sha256 &&
  tar -xzf xrayctl-rhel-v1.6.tar.gz &&
  cd xrayctl &&
  sha256sum -c SHA256SUMS &&
  ./xrayctl version
```

完整包里的 `./xrayctl` 是按架构选择程序的启动脚本。请保留它和 `bin/` 的相对位置。使用完整包时，将本文及[运维文档](operations.md)里的 `/usr/local/bin/xrayctl` 替换为解压目录下的 `./xrayctl`。源码检出目录只包含启动脚本和核心 ZIP，管理程序需要[自行构建](development.md#构建发布包)。

已有相同版本的独立核心时，程序校验后复用。首次安装时若指定 `--archive`，优先使用该文件，校验失败会停止。否则单文件程序读取内嵌 ZIP，完整包使用管理程序同目录的原始 ZIP，后者缺失才会通过 HTTPS 下载。

## 选择回落站点

`--host` 是客户端连接的服务器 IPv4 或域名，不带协议和端口。`--target` 是独立的 TLS 站点，供 REALITY 使用。两者不能填写同一个名称。

**公网 IPv4 自动探测披露**：首次部署或 `mesh init` / `mesh join` 省略 `--host`（或 `--control-host`）时，程序会先检查本机网卡是否存在唯一公网 IPv4 地址；若本机网卡仅有内网地址或存在多个公网地址（常见于 NAT 云主机），程序会通过 HTTPS 并发请求以下外部回显服务（带超时、响应体大小限制、禁用重定向及至少 2 个独立服务一致性仲裁，见 `internal/probe/publicip.go`）：

- `https://api4.ipify.org`
- `https://ipv4.icanhazip.com`
- `https://ifconfig.me/ip`
- `https://checkip.amazonaws.com`

上述外联请求会向对应外部服务暴露当前服务器的出口公网 IP。在受限网络、严格隐私要求或禁止外联第三方服务的环境中，请显式传入 `--host <IPv4或域名>`（以及集群初始化时的 `--control-host`）以完全跳过外部探测。

**请只填写有权使用的站点。** 根据 [REALITY 配置说明](https://xtls.github.io/config/transports/reality.html)，未通过认证的连接可能被转发到目标站点。请确认授权及流量影响。

- 只有一个固定站点时，使用 `--target tls.example.com`，将示例域名替换为真实域名。
- 有多个候选时，使用 `--sni-file domains.txt`。按[示例文件](../domains.example.txt)准备 1–32 个不同的纯域名，每行一个，可用 `#` 写注释。不要填写协议、通配符、路径或端口。
- 两个参数互斥。首次选择会打乱列表，检查 DNS 返回的 IPv4 地址，在首个地址的 443 端口验证 TLS 1.3、证书信任链、主机名和 HTTP/2。每个候选最多 5 秒，候选检查共用 30 秒预算。

## 自动优选 SNI

首次部署可以直接使用已有的授权清单。将示例 IP 换成节点地址，按需先执行前两条命令查看排名和变更。最后一条命令独立完成优选、部署与本机验证。

```bash
xrayctl sni best --sni-file domains.txt
sudo /usr/local/bin/xrayctl plan --auto-sni --host 203.0.113.10 --sni-file domains.txt
sudo /usr/local/bin/xrayctl up --auto-sni --host 203.0.113.10 --sni-file domains.txt
```

也可以把授权清单和公开站点证书放在 `/etc/xrayctl/sni.d/`，省去 `--sni-file`，或用 `--sni-directory` 指定另一个目录。仅放入你有权使用的资产。程序只读取该目录第一层的普通 `.txt` 和 `.crt` 文件，从 PEM 文件首张站点证书提取明确的 DNS 名称，忽略通配符。请勿放入私钥。合并去重后最多 32 个域名。用 `xrayctl sni list` 可离线查看候选。

自动模式最多并行检测 4 个站点，共用 30 秒预算。每个站点按解析顺序轮流使用 IPv4 地址，独立握手 3 次，每次最多 5 秒。只有 TLS 1.3、证书和 HTTP/2 全部通过 3 次的站点才可入选，优先选择平均连接耗时最短的站点。预览和执行会分别测量，结果可能不同。

正式部署会在开通新防火墙规则前，通过本机 Xray 客户端和刚启动的服务再次验证。失败时尝试恢复原状态。已有节点默认重新检查原 SNI，需更换时同时指定 `--auto-sni --rotate-sni` 和候选来源。切换后请重新导入客户端配置。固定站点请单独使用 `--target`。

## 首次部署

在终端执行 `sudo /usr/local/bin/xrayctl up` 可交互输入地址和域名列表路径。自动化部署使用 `--non-interactive`，缺少首次参数时会直接报错。

以下示例使用候选文件和受限的端口范围。请替换示例地址，提前确认云安全组和端口映射。

```bash
sudo /usr/local/bin/xrayctl plan --host 203.0.113.10 --sni-file domains.txt --port-range 52000-52999
sudo /usr/local/bin/xrayctl up --host 203.0.113.10 --sni-file domains.txt --port-range 52000-52999 --non-interactive
sudo /usr/local/bin/xrayctl status
```

默认从 49152–65535 选择可绑定的 TCP 端口。自定义范围须在 1024–65535 内。固定端口使用 `--port 54433`，与 `--port-range` 互斥，占用时直接失败。firewalld 只会放行选中的端口。工具不会修改云安全组或 NAT。

成功后可[导出客户端凭据](operations.md#导出客户端凭据)。如果客户端无法连接，先[检查本机状态和网络](operations.md#检查连接)。

## 升级已有节点

**已有 Mesh 集群升级到 v1.8.1** 时，先升级控制机，在控制机执行 `sudo /usr/local/bin/xrayctl upstream sync --apply`。首次手动同步会生成独立的 TLS 与配置签名密钥，重新签署节点目标，清除旧身份文件中的服务端私钥，并刷新签发器 Socket 和 Mesh 服务。控制面会短暂中断。请将 `mesh/control.keys.json` 连同根信任和 CA 文件一起安全备份，仅允许 root 访问。

确认控制机恢复后，再逐台升级成员机并执行 `sudo systemctl restart xrayctl-mesh.service`。下一次心跳会更新配置签名。用 `xrayctl mesh versions` 和 `xrayctl mesh rollout status` 核对版本和同步状态。新版成员机拒绝旧版仅使用 TLS 证书的配置签名。未启用 Mesh 的单机无需执行这些步骤。

**从使用 Xray-core 26.11.9 的旧版本（v0.5–v1.6 早期构建）更新到内置 Xray-core 26.12.22 的新版**时，先将新版 CLI 安装到原管理程序路径（或在新目录解压完整包），执行 `sudo /usr/local/bin/xrayctl status --json=false` 核对当前 `version`（`26.11.9`）与 `bundled_version`（`26.12.22`）。已有节点在未迁移核心前不会自动重启服务，如需将运行中的 Xray-core 升级至 `26.12.22`，请按下方[迁移核心](#迁移核心)执行 `plan` 与 `up --upgrade-core`。升级时 Hysteria2 默认关闭，启用前请查看[应急入口配置](operations.md#hysteria2-应急入口)。自动化脚本请留意 [status 的 zone_active 和 bundled_version 字段](operations.md#检查连接)。

从 v0.6 起，写操作会留下普通文件 `selection.json.lock`。进程退出时内核自动释放锁，日常操作中文件保留是正常现象；仅在执行 `uninstall --purge --apply` 且状态目录内无其他异常或未知残留时才会一并移除该锁文件与 `/var/lib/xrayctl`。请统一使用新版管理节点，旧版会把该文件视为锁冲突。若同名路径是 v0.5 遗留的**目录**，请先检查是否仍有进程运行，并核对服务配置、选参状态及防火墙规则。新版不会接管旧目录，也无法恢复旧版没有记录的变更。

**从 v0.4 迁移** 时，如果已通过默认路径执行过 `select`，首次 `up` 可以复用选参状态，只需补充 `--host`。部署后统一使用 `up` 变更配置。

## 迁移核心

后续 CLI 若随附新核心，请先运行 `status` 比较 `version` 和 `bundled_version`。当两者不同时，普通 `up` 和 `rollback` 会停止并提示迁移。只有旧版本、可执行文件摘要和服务单元都能验证时，才允许迁移。

```bash
sudo /usr/local/bin/xrayctl plan
sudo /usr/local/bin/xrayctl up --upgrade-core
sudo /usr/local/bin/xrayctl status --json=false
```

迁移只使用当前 CLI 固定的目标版本，仍会完成常规部署检查。新核心将安装到独立路径，验证配置后切换服务并重启。单独迁移保留凭据、当前及上一配置修订和原核心文件；后续执行 `uninstall --remove-core` 或 `uninstall --purge` 时会自动发现并校验清理全部固定版本的独立核心（含升级前保留的旧版本）。失败时会尝试恢复原服务，若提示有未完成的变更，请按[中断恢复](operations.md#恢复中断的变更)操作。`rollback` 只回滚节点配置，不能降级已成功迁移的核心。
