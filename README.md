# xrayctl

[![主分支构建与发布](https://img.shields.io/github/actions/workflow/status/Lzf07123/xrayctl/ci.yml?branch=main&label=CI%2FCD&logo=githubactions&logoColor=white)](https://github.com/Lzf07123/xrayctl/actions/workflows/ci.yml)
[![最新发布版本](https://img.shields.io/github/v/release/Lzf07123/xrayctl?sort=date&logo=github&color=2563eb)](https://github.com/Lzf07123/xrayctl/releases/latest)
[![Go 版本](https://img.shields.io/github/go-mod/go-version/Lzf07123/xrayctl?logo=go&logoColor=white&color=007d9c)](go.mod)
[![内置 Xray-core v26.11.9](https://img.shields.io/badge/Xray--core-v26.11.9-6254bc)](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)
[![Linux amd64 和 arm64](https://img.shields.io/badge/Linux-amd64%20%7C%20arm64-374151?logo=linux&logoColor=white)](docs/installation.md#检查服务器)

在一台 RHEL 系服务器上部署和管理一个 **VLESS + REALITY + Vision** 节点。xrayctl 负责选择端口和 SNI、配置 systemd 与 firewalld，并生成客户端链接和 JSON。重复执行 `up` 默认复用已有凭据。v1.5 可单独启用 [Hysteria2 应急入口或上游](docs/operations.md#hysteria2-应急入口)，默认导出仍只包含日常线路；v1.6 在[服务端中转](docs/operations.md#服务端中转)中新增 SOCKS5 与 HTTP(S) 上游代理支持。

[下载发布版](https://github.com/Lzf07123/xrayctl/releases) · [安装与升级](docs/installation.md) · [命令与故障处理](docs/operations.md) · [开发与发布](docs/development.md) · [架构设计](docs/Xray-CLI-设计方案.md)

## 1. 选择安装文件

在服务器上运行 `uname -m`。单文件程序内置对应架构的 Xray-core v26.11.9，安装时无需另行下载核心。请下载同一版本的程序和校验文件。

| 服务器架构 | 单文件程序 | SHA-256 |
| --- | --- | --- |
| `x86_64` | [xrayctl-linux-amd64](https://github.com/Lzf07123/xrayctl/releases/latest/download/xrayctl-linux-amd64) | [校验文件](https://github.com/Lzf07123/xrayctl/releases/latest/download/xrayctl-linux-amd64.sha256) |
| `aarch64` | [xrayctl-linux-arm64](https://github.com/Lzf07123/xrayctl/releases/latest/download/xrayctl-linux-arm64) | [校验文件](https://github.com/Lzf07123/xrayctl/releases/latest/download/xrayctl-linux-arm64.sha256) |

使用 DNF 管理安装和升级时，可下载 [RPM 安装包](docs/installation.md#rpm-安装包)和对应校验文件。需要源码、两种架构或示例域名列表时，可使用[完整包](docs/installation.md#完整包)。已有节点请先看[升级说明](docs/installation.md#升级已有节点)。

## 2. 校验并安装

支持 RHEL、Rocky Linux、AlmaLinux、CentOS / Stream 和 Oracle Linux。需要 root、systemd 239 及以上版本、firewalld、系统 CA 证书和可用的 DNS。启用 SELinux 时需要 `restorecon`。

**远程部署前请确认 firewalld 的永久规则允许 SSH 等管理连接。** 正式执行 `up` 或 `rollback` 时，若 firewalld 已停止，程序会尝试启动并复查，失败则退出。`plan` 和 `--dry-run` 预览需要 firewalld 已在运行；`uninstall` 不会自动启动已停止的 firewalld，而是通过 `firewall-offline-cmd` 离线清理受管的永久规则。[查看启动行为](docs/installation.md#检查服务器)

在下载目录执行以下命令。ARM 服务器请把第一行改为 `arch=arm64`。

```bash
arch=amd64
sha256sum -c "xrayctl-linux-$arch.sha256" &&
  sudo install -m 0755 "xrayctl-linux-$arch" /usr/local/bin/xrayctl
/usr/local/bin/xrayctl help
```

## 3. 预览并部署

将示例 IPv4 替换为客户端能访问的地址，将示例域名替换为你有权使用、支持 TLS 1.3 和 HTTP/2 的独立站点。多个站点可用 [`--sni-file`](docs/installation.md#选择回落站点) 指定。

```bash
sudo /usr/local/bin/xrayctl plan --host 203.0.113.10 --target tls.example.com
```

`plan` 会列出新旧配置、服务是否重启、客户端是否需要重新导入，以及将要增删的防火墙规则。自动化可用 [`plan --json`](docs/operations.md#预览变更)。预览不保留随机结果，需固定端口时请在两条命令中都加上 `--port`。

```bash
sudo /usr/local/bin/xrayctl up --host 203.0.113.10 --target tls.example.com --show-uri
sudo /usr/local/bin/xrayctl status --json=false
```

**`vless://` 和 `hysteria2://` 链接均等同于访问凭据。** 在可信终端复制完整链接，导入支持上述协议的客户端。状态检查只验证本机，请从另一台设备测试实际连接。

## 常用操作

| 目的 | 命令或说明 |
| --- | --- |
| 自动优选 SNI 并验证握手 | [授权目录、候选排名与部署](docs/installation.md#自动优选-sni) |
| 单独验证当前节点 | `sudo /usr/local/bin/xrayctl verify`，通过本机节点完成目标站点 TLS 握手 |
| 一次检查服务、防火墙、SNI 和各条线路 | [一键诊断](docs/operations.md#一键诊断)，使用 `doctor` 或 `doctor --json` |
| 比较上一修订和当前修订 | [配置差异](docs/operations.md#比较修订)，使用 `diff` 或 `diff --json` |
| 查看本机状态 | `sudo /usr/local/bin/xrayctl status`，默认输出 JSON |
| 查看线路、管理单条上游和入口标签 | [节点管理](docs/operations.md#节点管理)，使用 `list`、`upstream` 和 `tag` |
| 查看可回滚的修订编号 | `sudo /usr/local/bin/xrayctl history` |
| 导出客户端配置 | [导出链接或 JSON](docs/operations.md#导出客户端凭据) |
| 预览回滚 | `sudo /usr/local/bin/xrayctl rollback --dry-run` |
| 更换端口或站点 | [修改配置与回滚](docs/operations.md#修改配置与回滚) |
| 部署意外中断 | [查看恢复记录](docs/operations.md#恢复中断的变更) |
| 完整清理节点、端口、修订与核心 | [先预览将删除的内容](docs/operations.md#清理与卸载)，使用 `uninstall --purge` 或 `prune` |
