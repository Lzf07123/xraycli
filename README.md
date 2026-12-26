# xrayctl

[![主分支构建与发布](https://img.shields.io/github/actions/workflow/status/Lzf07123/xrayctl/ci.yml?branch=main&label=CI%2FCD&logo=githubactions&logoColor=white)](https://github.com/Lzf07123/xrayctl/actions/workflows/ci.yml)
[![最新发布版本](https://img.shields.io/github/v/release/Lzf07123/xrayctl?sort=date&logo=github&color=2563eb)](https://github.com/Lzf07123/xrayctl/releases/latest)
[![Go 版本](https://img.shields.io/github/go-mod/go-version/Lzf07123/xrayctl?logo=go&logoColor=white&color=007d9c)](go.mod)
[![内置 Xray-core v26.12.22](https://img.shields.io/badge/Xray--core-v26.12.22-6254bc)](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22)
[![Linux amd64 和 arm64](https://img.shields.io/badge/Linux-amd64%20%7C%20arm64-374151?logo=linux&logoColor=white)](docs/installation.md#检查服务器)
[![开源协议 MIT](https://img.shields.io/badge/License-MIT-16a34a)](LICENSE)

面向 RHEL 系 Linux 服务器的 **Xray-core 单机部署与多机集群声明式编排 CLI**。单文件静态分发（内置 Xray-core v26.12.22），负责端口与 SNI 优选、systemd 与 firewalld 事务化管理、服务端中转（VLESS / Hysteria2 / SOCKS5 / HTTP(S)）、故障诊断与一键完整清理；并支持 Kubernetes 风格的多机集群自动发现、YAML 订阅驱动协议编排、可观测收敛闭环与外部 Sub-Store 无损推送。

[下载发布版](https://github.com/Lzf07123/xrayctl/releases) · [安装与升级](docs/installation.md) · [命令与故障处理](docs/operations.md) · [集群编排设计](docs/集群自动发现与声明式编排设计方案.md) · [架构与恢复](docs/Xray-CLI-设计方案.md) · [安全公告与 SBOM](docs/security-advisories.md) · [开发与发布](docs/development.md)

---

## 核心特性

| 维度 | 能力概览 |
| --- | --- |
| **单机即开即用** | 一条命令部署 **VLESS + REALITY + Vision** 与可选 **Hysteria2** 应急入口；重复执行 `up` 复用凭据；支持 `plan` / `--dry-run` 预览、修订历史 `history`/`diff`、定点 `rollback`、中断 `recover` 与 `uninstall --purge` 零残留清理 |
| **多协议服务端中转** | 同一入口按用户分发至不同落地，支持 VLESS、Hysteria2、SOCKS5、HTTP/HTTPS 代理，支持 `upstream prune` 自动复核清理故障上游与 `verify`/`doctor` 端到端转发验证 |
| **K8s 风格集群组网** | `mesh init` 初始化控制机（可兼任 `entry` / `relay` / `exit` 或纯控制机 `none`），**Control-over-REALITY 零新增公网端口**；`mesh token create --print-join-command` 输出 `heredoc + --token-stdin` 短期口令，经按需 Root Socket 完成 Ed25519 mTLS Bootstrapping 与自动续签 |
| **YAML 声明式编排** | 各节点仅需初始化基础 VLESS 并通过 `--tag` 声明地区缩写（如 `HK`/`TW`/`JP`/`US`），控制机按 [cluster.example.yaml](cluster.example.yaml) 中各 Sub-Store 订阅反向推导全网协议（如按需自动启停/续期 Hy2）、直出开关与上游表；单机与仅 1 台控制机初期均 100% 保持独立代理可用 |
| **外部 Sub-Store 无损推送** | 按订阅独立切片、双层天然去重（语义路由键 + 连接指纹键）并独立计算 `sub_revision`；通过实测验证的无损 `GET → 仅替换 content → PATCH` 写回，完整保留原有 `process` / `universal-script` 与展示属性，配置凭据严格隔离在 `0600` [substore.secret.example.yaml](substore.secret.example.yaml) |
| **生效可观测闭环** | 追踪 `desired_gen / seen_gen / applied_gen` 三代版本与 6 项脱敏 `Conditions`、Publish-After-Verify 发布门控与有界环形事件流；提供 `mesh apply --wait`、`mesh rollout status`、`mesh node describe`、`mesh events` 与 `doctor --cluster` 全局巡检 |

---

## 1. 选择与安装

支持 **RHEL、Rocky Linux、AlmaLinux、CentOS / Stream、Oracle Linux**（需要 root、systemd ≥ 239、firewalld、系统 CA 证书与可用 DNS；启用 SELinux 时需要 `restorecon`）。在服务器上运行 `uname -m` 选择对应架构：

| 服务器架构 | 单文件程序（内置 Xray-core v26.12.22） | SHA-256 |
| --- | --- | --- |
| `x86_64` | [xrayctl-linux-amd64](https://github.com/Lzf07123/xrayctl/releases/latest/download/xrayctl-linux-amd64) | [校验文件](https://github.com/Lzf07123/xrayctl/releases/latest/download/xrayctl-linux-amd64.sha256) |
| `aarch64` | [xrayctl-linux-arm64](https://github.com/Lzf07123/xrayctl/releases/latest/download/xrayctl-linux-arm64) | [校验文件](https://github.com/Lzf07123/xrayctl/releases/latest/download/xrayctl-linux-arm64.sha256) |

使用 DNF 管理安装与系统级 Shell 补齐时，可下载 [RPM 安装包](docs/installation.md#rpm-安装包)；需要源码、完整示例模板或离线双架构时，可使用[完整包](docs/installation.md#完整包)。已有节点升级请参考[升级说明](docs/installation.md#升级已有节点)。

> **远程部署提示**：请先确认 firewalld 永久规则已放行 SSH 等管理端口。正式执行 `up` / `rollback` 时若 firewalld 停止，工具会按需启动并复查；`plan` / `--dry-run` 仅预览；`uninstall` 不会启动已停止的 firewalld，而是通过 `firewall-offline-cmd` 离线清理托管永久规则。

```bash
arch=amd64 # ARM64 服务器请改为 arm64
sha256sum -c "xrayctl-linux-$arch.sha256" &&
  sudo install -m 0755 "xrayctl-linux-$arch" /usr/local/bin/xrayctl
/usr/local/bin/xrayctl version
```

---

## 2. 单机快速开始

将示例 IPv4/域名替换为客户端实际访问地址，将 `--target` 替换为你有权使用、支持 TLS 1.3 和 HTTP/2 的独立站点（多个候选可用 `--sni-file` 或 `--auto-sni`，详见[安装与优选文档](docs/installation.md#选择回落站点)）：

```bash
# 预览参数、服务动作与防火墙变更（不写入）
sudo /usr/local/bin/xrayctl plan --host 203.0.113.10 --target tls.example.com --tag HK

# 正式部署并在交互终端展示客户端链接
sudo /usr/local/bin/xrayctl up --host 203.0.113.10 --target tls.example.com --tag HK --show-uri

# 查看本机服务、监听与防火墙状态
sudo /usr/local/bin/xrayctl status --json=false
```

> **`vless://` 与 `hysteria2://` 链接均等同于访问凭据，请勿公开分享。** 状态检查只核验本机，请从客户端设备验证公网连通性与云安全组放行策略。

---

## 3. 多机集群与声明式编排（5 步闭环）

所有机器未入群时 100% 独立运行；需要多机自动发现、协议自动派生与 Sub-Store 同步时，在控制机初始化集群即可（控制机可兼任业务入口，且仅 1 台控制机时依然立即可用）：

```bash
# 1. 控制机初始化基础 VLESS + 地区 tag（省略 --host 自动探测外部公网 IPv4），并建立集群控制面（控制机直用公网 IPv4，零新增公网端口）
/usr/local/bin/xrayctl up --auto-sni --tag HK
/usr/local/bin/xrayctl mesh init --role entry

# 2. 导出配置模板，导入 0600 私有 Sub-Store 凭据，预览并应用 cluster.yaml
/usr/local/bin/xrayctl mesh spec init-template --output /etc/xrayctl/cluster.yaml
/usr/local/bin/xrayctl mesh sub set --file /root/substore.secret.yaml
/usr/local/bin/xrayctl mesh apply --file /etc/xrayctl/cluster.yaml --dry-run
/usr/local/bin/xrayctl mesh apply --file /etc/xrayctl/cluster.yaml --wait
/usr/local/bin/xrayctl mesh sub test

# 3. 签发短期复制即用加入口令（默认 root 环境免 sudo；--role auto 按 cluster.yaml roleByRegion 自动赋角色）
/usr/local/bin/xrayctl mesh token create --role auto --ttl 2h --uses 5 --print-join-command

# 4. 每台新节点只需部署基础 VLESS + 地区 tag（自动探测公网 IPv4），粘贴加入口令回车即自动纳管、派生协议与同步订阅
/usr/local/bin/xrayctl up --auto-sni --tag TW
# （粘贴步骤 3 输出的 heredoc 加入命令执行）

# 5. 查看全网收敛状态、单节点 6 项 Conditions、全局巡检与踢出/清理节点
/usr/local/bin/xrayctl mesh rollout status
/usr/local/bin/xrayctl mesh node describe HK01
/usr/local/bin/xrayctl mesh node kick US01 --apply   # 吊销证书并踢出节点（加 --apply 执行，默认预览）
/usr/local/bin/xrayctl mesh node prune --apply       # 一键清理已移除/离线脏节点记录
/usr/local/bin/xrayctl doctor --cluster
```

完整配置注释模板见 [cluster.example.yaml](cluster.example.yaml) 与 [substore.secret.example.yaml](substore.secret.example.yaml)。

---

## 4. 常用操作速查

| 类别 | 常用命令 / 文档入口 |
| --- | --- |
| **优选与验证** | `up --auto-sni`（[自动优选 SNI](docs/installation.md#自动优选-sni)）、`verify`、`doctor`、`doctor --cluster` |
| **单机线路与上游** | `list`、`export`、`upstream list/add/update/remove/clear/prune`、`tag list/add/remove/set`（[节点管理](docs/operations.md#节点管理)） |
| **集群与订阅编排** | `mesh init/join/leave/apply/rollout/nodes/node/events/status/sub/revoke`、`upstream policy/sync/detach`、`list/export --cluster`（[集群运维](docs/operations.md#集群自动发现与声明式编排)） |
| **变更与恢复** | `plan --json`、`history`、`diff`、`rollback --dry-run`、`recover`（[修改与回滚](docs/operations.md#修改配置与回滚)） |
| **清理与补齐** | `uninstall --purge`（[完整清理](docs/operations.md#清理与卸载)）、`prune`、`completion bash \| zsh \| fish` |

---

## 文档导航

- [安装、升级与 SNI 优选](docs/installation.md)
- [命令详解与故障处理](docs/operations.md)
- [集群自动发现、协议编排与声明式上游维护设计方案](docs/集群自动发现与声明式编排设计方案.md)
- [现有架构、事务提交与恢复机制](docs/Xray-CLI-设计方案.md)
- [核心依赖、安全公告与 SBOM 说明](docs/security-advisories.md)
- [源码开发、测试与发布流程](docs/development.md)

---

## 开源协议

- 本项目（`xrayctl` 源码及文档）采用 [**MIT License**](LICENSE) 开源许可协议。
- 发布包内置的 [Xray-core](https://github.com/XTLS/Xray-core) 遵循 **Mozilla Public License 2.0 (MPL-2.0)**，对应许可证随压缩包与 RPM 一并分发。
- 唯一直接 Go 依赖 `gopkg.in/yaml.v3` 遵循 **MIT / Apache-2.0** 许可协议。
