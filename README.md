# xrayctl

[![CI/CD](https://img.shields.io/github/actions/workflow/status/Lzf07123/xrayctl/ci.yml?branch=main&label=CI%2FCD&logo=githubactions&logoColor=white)](https://github.com/Lzf07123/xrayctl/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/Lzf07123/xrayctl?sort=date&logo=github&color=2563eb)](https://github.com/Lzf07123/xrayctl/releases/latest)
[![Go Version](https://img.shields.io/github/go-mod/go-version/Lzf07123/xrayctl?logo=go&logoColor=white&color=007d9c)](go.mod)
[![Xray-core v26.12.22](https://img.shields.io/badge/Xray--core-v26.12.22-6254bc)](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22)
[![Linux amd64 | arm64](https://img.shields.io/badge/Linux-amd64%20%7C%20arm64-374151?logo=linux&logoColor=white)](docs/installation.md#检查服务器)
[![License: MIT](https://img.shields.io/badge/License-MIT-16a34a)](LICENSE)

> [!IMPORTANT]
> **免责声明**：本项目（含源码、文档与发布产物）**仅作技术交流与学习研究之用，不明确、不限定亦不指向任何特定使用用途**。使用者应自行判断使用场景并严格遵守所在国家或地区的法律法规、服务商协议及目标资产的合法授权要求；本项目按「现状（AS IS）」提供，不附带任何明示或默示担保，因使用、修改或分发本项目所引发的一切后果及法律责任均由使用者自行承担。

**面向 RHEL 系 Linux 服务器的工程化 Xray-core 运维与多机声明式编排 CLI。**

单文件静态分发（内置经双重 SHA-256 固定的 Xray-core `v26.12.22`），以基础设施运维工具的标准管理代理节点：提供事务化部署、可审计修订历史与零残留卸载；并原生内置 Kubernetes 风格的多机控制面，支持零新增公网端口组网、YAML 订阅驱动协议编排、可观测收敛闭环与外部 Sub-Store 无损同步。

[下载发布版](https://github.com/Lzf07123/xrayctl/releases) · [安装与升级](docs/installation.md) · [命令与故障处理](docs/operations.md) · [集群编排设计](docs/集群自动发现与声明式编排设计方案.md) · [架构与恢复机制](docs/Xray-CLI-设计方案.md) · [安全与 SBOM](docs/security-advisories.md) · [开发与发布](docs/development.md)

---

## 为什么选择 xrayctl

`xrayctl` **不是**一次性安装脚本，也**不追求**大而全的协议面板，而是为追求长期稳定、可重复、可审计、可平滑扩展的运维场景设计：

- **克制的协议聚焦**：主力线路固定为 **VLESS + REALITY + Vision (RAW/TCP)**，按需启用同一进程托管的 **Hysteria2 (QUIC/UDP)** 应急入口；支持 **VLESS / Hysteria2 / SOCKS5 / HTTP(S)** 多协议服务端中转。收敛协议面，换取全链路端到端验证与可预测的变更行为。
- **单机即基础设施级可靠性**：变更前可 `plan` / `--dry-run` 预览，变更中由文件锁与 `.pending` 事务日志保护，失败自动回退或通过 `recover` 恢复；每次提交生成 SHA-256 修订快照（支持 `history` / `diff` / 定点 `rollback`）；托管的 `firewalld` 规则精确追踪归属，支持 `uninstall --purge` 零残留清理。
- **从单机平滑演进到多机集群**：未入群时 100% 独立运行；多机场景下无需手工搬运链接、同步证书或拼接订阅——控制机可兼任业务节点，节点粘贴短期口令即完成 mTLS 纳管，由一份 `cluster.yaml` 统一派生协议、编排中转拓扑并无损推送至外部 Sub-Store。
- **极简依赖与可验证供应链**：除唯一零传递依赖 `gopkg.in/yaml.v3` 外全部使用 Go 标准库；发布物附带 SHA-256 清单、SPDX 2.3 SBOM、可选 GPG 签名与 GitHub SLSA Build Provenance，CI 定期对源码及内置双架构 Xray-core 执行 `govulncheck`。

---

## 架构总览

单机场景下，`xrayctl` 作为按需执行的控制程序管理 systemd 托管的独立 `Xray-core` 进程；启用集群后，控制面通信复用现有 VLESS + REALITY 端口（**Control-over-REALITY**），通过受限回环重定向与 `blackhole` 兜底实现**零新增公网端口**，且**数据面与控制面解耦**——控制机离线不影响已上线节点的转发流量。

```mermaid
flowchart LR
    subgraph CP["控制机 (兼任 entry / relay / exit 或纯控制机 none)"]
        direction TB
        CPXray["xrayctl.service (Xray-core)<br/>业务入口 + mesh-ctrl 回环隧道"]
        CPAgent["xrayctl-mesh.service (低权限)<br/>TLS 1.3 控制面 · 心跳与 Spec 下发"]
        CPIssuer["xrayctl-mesh-issuer.socket (按需 Root)<br/>Bootstrap 核验 · Ed25519 mTLS 签发"]
        CPSync["xrayctl-sync.service (按需 Root)<br/>本机协调 · 订阅切片去重 · 推送"]

        CPXray <-->|仅转发 127.0.0.1| CPAgent
        CPAgent <-->|Unix Socket 0660| CPIssuer
        CPAgent -->|状态变更| CPSync
        CPSync -->|原子事务| CPXray
    end

    subgraph Worker["成员节点 (仅需基础 VLESS + 地区 tag)"]
        direction TB
        WXray["xrayctl.service (Xray-core)<br/>VLESS + 按需派生 Hy2 + mesh-exit"]
        WAgent["xrayctl-mesh.service (低权限)<br/>心跳续约 · 状态上报 · Spec 拉取"]
        WSync["xrayctl-sync.service (按需 Root)<br/>按 Spec 自动同步协议与上游"]

        WAgent -->|Spec 变更| WSync
        WSync -->|原子事务| WXray
    end

    Spec["cluster.yaml<br/>声明式订阅与路由"] --> CPSync
    WAgent <==>|Control-over-REALITY + mTLS<br/>零新增公网端口| CPXray
    CPSync -->|HTTPS 无损 GET→Merge→PATCH| SubStore["外部 Sub-Store 后端"]
```

---

## 核心能力

| 能力领域 | 说明 |
| --- | --- |
| **单机事务部署** | 一条命令完成 SNI 优选、端口分配、凭据生成、`systemd` 服务托管与 `firewalld` 规则配置；重复执行 `up` 幂等复用凭据；支持 `plan` / `history` / `diff` / `rollback` / `recover` / `uninstall --purge`（防火墙停止时自动改用 `firewall-offline-cmd` 离线清理托管规则） |
| **双协议与多协议中转** | 日常 VLESS + REALITY + Vision 与应急 Hysteria2 共享同一 Xray 进程按认证身份路由；入口机支持添加 VLESS、Hysteria2、SOCKS5、HTTP(S) 上游，支持直出/中转共存、`verify` / `doctor` 端到端转发验证及 `upstream prune` 自动复核清理故障上游 |
| **客户端导出与订阅适配** | 支持导出标准 URI、Stash、Shadowrocket、Xray 客户端 JSON，以及面向 Sub-Store 的 `universal` + `universal-script`、`substore`、`substore-jsonl` 多种格式，同一订阅地址自动适配多端握手提示 |
| **K8s 风格集群组网** | `mesh init` 初始化控制面（支持兼任 `entry` / `relay` / `exit` 或纯控制机 `none`）；`mesh token create --print-join-command` 输出 `heredoc + --token-stdin` 短期口令（含 `ca_cert_hash` 防中间人），经按需 Root Socket 完成 Ed25519 mTLS 签发与自动续签 |
| **YAML 声明式编排** | 各节点只需初始化基础 VLESS 并以 `--tag` 标记地区（如 `HK` / `TW` / `JP` / `US`）；控制机依据 [cluster.example.yaml](cluster.example.yaml) 中的订阅定义反向推导全网协议（自动启停 Hy2 并到期前自动续期证书）、直出开关与上游表；单机与单控制机阶段均 100% 可独立代理 |
| **Sub-Store 无损推送与可观测闭环** | 按订阅独立切片、双层天然去重并计算 `sub_revision`；经无损 `GET → 仅替换 content → PATCH` 写回，保留原有脚本与展示属性；追踪 `desired_gen / seen_gen / applied_gen` 三代版本、6 项脱敏 `Conditions`、Publish-After-Verify 门控与环形事件流，提供 `mesh apply --wait`、`mesh rollout status`、`mesh node describe` 与 `doctor --cluster` |

---

## 环境要求与安装

### 支持平台

- **发行版**：RHEL、Rocky Linux、AlmaLinux、CentOS / CentOS Stream、Oracle Linux（按 `/etc/os-release` 的 `ID` 识别）
- **架构**：`x86_64`（`amd64`）、`aarch64`（`arm64`）
- **基础依赖**：root 权限、systemd ≥ 239、`firewalld`、系统 CA 证书与可用 DNS；开启 SELinux 时需安装 `restorecon`（不会关闭 SELinux）

### 选择分发包

在目标服务器运行 `uname -m` 确认架构，推荐使用**单文件程序**或 **RPM 安装包**（含系统级 Bash / Zsh / Fish 自动补齐）：

| 分发方式 | 说明与下载 |
| --- | --- |
| **单文件程序（`x86_64`）** | [xrayctl-linux-amd64](https://github.com/Lzf07123/xrayctl/releases/latest/download/xrayctl-linux-amd64) · [SHA-256 校验文件](https://github.com/Lzf07123/xrayctl/releases/latest/download/xrayctl-linux-amd64.sha256) |
| **单文件程序（`aarch64`）** | [xrayctl-linux-arm64](https://github.com/Lzf07123/xrayctl/releases/latest/download/xrayctl-linux-arm64) · [SHA-256 校验文件](https://github.com/Lzf07123/xrayctl/releases/latest/download/xrayctl-linux-arm64.sha256) |
| **RPM 安装包** | 从 [Releases](https://github.com/Lzf07123/xrayctl/releases) 下载对应 `.rpm` 与 `.sha256`，使用 `dnf install` 管理安装并自动配置 Shell 补齐，详见[安装文档](docs/installation.md#rpm-安装包) |
| **完整包（`.tar.gz`）** | 包含双架构外置核心版程序、官方核心 ZIP、配置模板与完整源码，详见[完整包说明](docs/installation.md#完整包) |

单文件安装示例：

```bash
arch=amd64 # ARM64 服务器请改为 arm64
sha256sum -c "xrayctl-linux-$arch.sha256" &&
  sudo install -m 0755 "xrayctl-linux-$arch" /usr/local/bin/xrayctl
/usr/local/bin/xrayctl version
```

> **远程部署与防火墙提示**
> - 请先确认 `firewalld` 永久规则已放行 SSH 等管理端口。正式执行 `up` / `rollback` 时若 `firewalld` 未运行，工具会按需启动并复查；`plan` / `--dry-run` 仅预览；`uninstall` 绝不会自动启动已停止的 `firewalld`，而是通过 `firewall-offline-cmd` 离线清理受管的永久规则。
> - 省略 `--host`（或 `--control-host`）时会自动探测本机公网 IPv4（NAT 环境下经多源 HTTPS 共识仲裁）；受限或严格隐私环境请显式传入 `--host`，详见[公网 IPv4 自动探测说明](docs/installation.md#选择回落站点)。
> - 已有旧版本节点的升级与核心迁移步骤见[升级已有节点](docs/installation.md#升级已有节点)。

---

## 快速开始

### 场景一：单机部署（从零上线到中转）

将 `--target` 替换为你有权使用、支持 TLS 1.3 和 HTTP/2 的独立站点（多候选清单可使用 `--sni-file` 或 `--auto-sni`，详见[自动优选 SNI](docs/installation.md#自动优选-sni)）：

```bash
# 1. 预览选参、服务动作与防火墙变更（不写入任何文件或规则）
sudo /usr/local/bin/xrayctl plan --host 203.0.113.10 --target tls.example.com --tag HK

# 2. 正式部署并在可信交互终端输出客户端链接
sudo /usr/local/bin/xrayctl up --host 203.0.113.10 --target tls.example.com --tag HK --show-uri

# 3. 检查本机服务、监听与防火墙状态，或执行一键端到端诊断
sudo /usr/local/bin/xrayctl status --json=false
sudo /usr/local/bin/xrayctl doctor
```

常用单机扩展：

```bash
# 启用 Hysteria2 应急 UDP 入口（默认跟随 TCP 同端口）
sudo /usr/local/bin/xrayctl up --hy2

# 添加多协议中转上游（支持 VLESS / Hysteria2 / SOCKS5 / HTTP(S)，私有 0600 文件）
sudo /usr/local/bin/xrayctl upstream add --name TW --file /root/tw.uri --allow-direct --dry-run
sudo /usr/local/bin/xrayctl upstream add --name TW --file /root/tw.uri --allow-direct

# 导出客户端凭据或面向 Sub-Store 的通用单行格式
sudo /usr/local/bin/xrayctl export --format universal --output ./nodes.jsonl
```

> **安全提示**：`vless://`、`hysteria2://` 及导出的 JSON/JSONL 均等同于访问凭据，请勿公开分享。`status` / `doctor` 仅核验本机与目标直连/回环转发，请从客户端验证公网连通性与云安全组策略。

---

### 场景二：多机集群与 YAML 声明式编排（5 步闭环）

任何节点未入群时均为独立单机；需要多机自动发现、协议自动派生与外部 Sub-Store 同步时，在控制机初始化集群即可（控制机推荐兼任 `entry` 入口，仅 1 台控制机时仍可正常直出代理）：

```bash
# 1. 控制机：部署基础 VLESS + 地区 tag（省略 --host 自动探测公网 IPv4），并初始化集群控制面
/usr/local/bin/xrayctl up --auto-sni --tag HK
/usr/local/bin/xrayctl mesh init --role entry

# 2. 控制机：生成配置模板、导入 0600 私有 Sub-Store 凭据、预览并应用 cluster.yaml
/usr/local/bin/xrayctl mesh spec init-template --output /etc/xrayctl/cluster.yaml
/usr/local/bin/xrayctl mesh sub set --file /root/substore.secret.yaml
/usr/local/bin/xrayctl mesh validate --file /etc/xrayctl/cluster.yaml
/usr/local/bin/xrayctl mesh diff --file /etc/xrayctl/cluster.yaml
/usr/local/bin/xrayctl mesh apply --file /etc/xrayctl/cluster.yaml --dry-run
/usr/local/bin/xrayctl mesh apply --file /etc/xrayctl/cluster.yaml --wait
/usr/local/bin/xrayctl mesh sub test

# 3. 控制机：签发短期、复制即用的加入口令（--role auto 按 cluster.yaml roleByRegion 自动赋角色）
/usr/local/bin/xrayctl mesh token create --role auto --ttl 2h --uses 5 --print-join-command

# 4. 新节点：仅需部署基础 VLESS + 地区 tag，随后粘贴步骤 3 输出的 heredoc 命令回车即自动纳管
/usr/local/bin/xrayctl up --auto-sni --tag TW
# （粘贴步骤 3 输出的加入命令，自动完成 mTLS 签发、编号、Hy2 派生与全网订阅同步）

# 5. 控制机：观测收敛进度、排查单节点 6 项 Conditions、全局巡检与清理退役节点
/usr/local/bin/xrayctl mesh rollout status
/usr/local/bin/xrayctl mesh node describe HK01
/usr/local/bin/xrayctl mesh node kick US01 --apply   # 吊销证书并踢出节点（默认预览）
/usr/local/bin/xrayctl mesh node prune --apply       # 清理已移除/离线僵尸节点记录
/usr/local/bin/xrayctl doctor --cluster
```

新模板仅启用 `direct-nodes`，默认匹配 HK、SG、US。使用 Sub-Store 时请先建好同名本地订阅。仅本地使用可跳过 `mesh sub set` 和 `mesh sub test`。其他三份订阅在匹配节点就绪后按需启用，已有 YAML 不会自动更新。

控制机可通过 `mesh history` 查询配置修订，使用 `mesh rollback --revision N --dry-run` 预览恢复影响。详见[集群配置修订](docs/operations.md#集群配置修订)。

完整配置注释模板请参考 [cluster.example.yaml](cluster.example.yaml) 与 [substore.secret.example.yaml](substore.secret.example.yaml)。

---

## 常用命令速查

所有 CLI 参数均统一采用严格双连字符长选项全称（支持 `xrayctl <子命令> --help` 查询完整参数；`recover`、`prune`、`upstream prune`、`uninstall` 及集群踢出/退群等破坏性命令**默认仅预览**，追加 `--apply` 才执行）：

| 运维场景 | 常用命令 |
| --- | --- |
| **部署与选参** | `plan [--json]`、`up [--auto-sni \| --sni-file \| --target] [--hy2 \| --no-hy2] [--allow-direct \| --no-direct] [--upgrade-core] [--force]`、`sni list \| best \| check`、`select` |
| **查询与导出** | `list [--cluster]`、`export [--cluster --subscription <名称>] [--protocol vless\|hy2] [--format uri\|stash\|shadowrocket\|universal\|universal-script\|substore\|substore-jsonl\|json]`、`tag list \| add \| remove \| set` |
| **上游中转** | `upstream list \| add \| update \| remove \| clear \| detach \| policy \| sync`、`upstream prune [--apply]` |
| **集群与订阅** | `mesh init \| token \| join \| leave \| validate \| diff \| apply \| history \| rollback \| rollout \| nodes \| node \| events \| status \| policy`、`mesh sub set \| test \| status \| sync \| clear`、`mesh rotate-exit`、`mesh revoke` |
| **诊断与排障** | `status [--json=false]`、`verify [--json]`、`doctor [--cluster] [--json]` |
| **[集群观测](docs/operations.md#集群观测)** | `dashboard [--once]`、`mesh versions [--json]`、`mesh alerts [--json]`、`mesh metrics [--listen 127.0.0.1:9108]` |
| **修订与清理** | `history`、`diff [--from <编号>] [--to <编号>]`、`rollback [--revision <编号>] [--dry-run]`、`recover [--apply]`、`prune [--all] [--apply]`、`uninstall [--purge \| --remove-core \| --resolve-pending] [--apply]` |
| **版本与补齐** | `version [--json]`、`completion bash \| zsh \| fish` |

---

## 安全模型与供应链验证

- **最小权限与隔离**：`xrayctl.service` 以 systemd `DynamicUser` 运行，通过 `StandardInput=file` 从 root 域注入 `server.json`；集群面向网络的 `xrayctl-mesh.service` 以低权限运行，绝不接触 Cluster CA 私钥、服务端私钥与 `0600` Sub-Store 凭据，证书签发由按需激活的 Root Socket（`xrayctl-mesh-issuer.socket`）独立完成。
- **零凭据泄露与网络防线**：日志、事件流、`plan` / `diff` / `doctor` / `status` 等所有 `--json` 输出严格脱敏；Control-over-REALITY 仅放行固定回环目标且以 `blackhole` 兜底防 SSRF；自签 Hysteria2 强制 `pinSHA256` 指纹校验且绝不输出 `insecure=1`；节点禁用直出时拒绝在全上游失效后静默回退直连。
- **供应链可复验**：每次 GitHub Releases 均同时发布整合校验清单、SPDX 2.3 SBOM 与 SLSA Build Provenance，可通过以下命令独立验证产物来源：

```bash
# 校验 SHA-256
sha256sum -c xrayctl-linux-amd64.sha256

# 校验 GitHub SLSA 构建来源证明
gh attestation verify xrayctl-linux-amd64 --repo Lzf07123/xrayctl
```

内置核心版本摘要、已知安全公告可达性评估与定期复核机制见 [安全公告与内置核心依赖治理台账](docs/security-advisories.md)。

---

## 文档导航

| 文档 | 适用场景 |
| --- | --- |
| [安装与升级](docs/installation.md) | 服务器环境预检、单文件 / RPM / 完整包安装、自动 SNI 优选、公网 IPv4 探测说明与旧版核心迁移 |
| [命令与故障处理](docs/operations.md) | 全部子命令详解、服务端中转、Hysteria2 应急入口、Sub-Store 多端导出、集群运维、中断恢复与 `--purge` 清理 |
| [集群自动发现与声明式编排设计方案](docs/集群自动发现与声明式编排设计方案.md) | K8s Control-Plane 模型、Control-over-REALITY 隧道、mTLS Bootstrapping、YAML 编译器与可观测闭环设计 |
| [架构与恢复机制](docs/Xray-CLI-设计方案.md) | 代码包职责、单机部署 6 步流程、文件权限布局、事务提交与崩溃恢复状态机 |
| [安全公告与依赖治理](docs/security-advisories.md) | 内置 Xray-core 双架构摘要、第三方漏洞可达性评估、核心升级流程与 SBOM / Attestation 校验 |
| [开发与发布](docs/development.md) | 源码目录入口、本地测试与竞态检测、跨架构构建、RPM 打包与 GitHub Actions 发布流 |

---

## 开源协议

- **xrayctl** 源码及文档遵循 [MIT License](LICENSE)。
- 发布包内置的 [Xray-core](https://github.com/XTLS/Xray-core) 遵循 **Mozilla Public License 2.0 (MPL-2.0)**，对应许可证随发布包与 RPM 一并分发。
- 唯一直接 Go 依赖 `gopkg.in/yaml.v3` 遵循 **MIT / Apache-2.0** 许可协议。
