# xrayctl 架构与恢复机制

[首页](../README.md) · [运维手册](operations.md) · [源码与测试](development.md)

xrayctl v1.6 在每台服务器管理一个节点。默认单用户直连，启用[服务端中转](operations.md#服务端中转)后，同一入口按用户将连接分发到不同落地（支持 VLESS、Hysteria2、SOCKS5 和 HTTP/HTTPS 代理）。管理程序按需运行，systemd 负责长期运行 Xray-core。日常线路使用 VLESS、REALITY 和 Vision，传输为 RAW/TCP。可为入口和上游分别启用 [Hysteria2](operations.md#hysteria2-应急入口)，同一核心进程按认证身份路由。管理程序不接管系统中的其他 Xray 实例。

## 包的职责

```mermaid
flowchart TD
    Main["main.go 与架构相关文件"] -->|选择核心来源| App["internal/app"]
    App -->|域名和端口检查| Probe["internal/probe"]
    App -->|校验与解压| Core["internal/core"]
    Main -->|内嵌或外置 ZIP| Core
    App --> State["状态文件与修订目录"]
    App --> Systemd["systemd"]
    App --> Firewall["firewalld"]
    Systemd --> Xray["独立的 Xray-core 进程"]
```

- 根包选择构建方式，将核心来源传入 [app.Run](../internal/app/cli.go)。这让 `go build .` 继续使用根目录下的 `bin/`，同时保留完整包的外置 ZIP 方式。
- [internal/probe](../internal/probe/) 只负责检查候选项。是否复用旧值、是否排除当前端口或站点由 [selection.go](../internal/app/selection.go) 决定。
- [internal/core](../internal/core/) 保存固定版本列表（`PinnedVersions`）和两种架构的预期摘要，校验压缩包及其中的可执行文件。落盘权限、SELinux 标签和核心进程验证由 [install.go](../internal/app/install.go) 处理。
- [internal/mesh](../internal/mesh/) 实现集群自动发现、Ed25519 Cluster CA 与 TLS Bootstrapping、YAML 声明式编译器（`ClusterSpec`）、节点本机协调器、可观测三代版本/6 项 Conditions/环形事件流，以及外部 Sub-Store 按订阅双层去重与无损 `GET → Merge → PATCH` 推送。详见[集群自动发现与声明式编排设计方案](集群自动发现与声明式编排设计方案.md)。

## 一次部署的顺序

`upstream` 和 `tag` 的写操作在获取状态锁后读取当前修订，只更改指定的上游或入口标签，再走同一部署流程。查询命令仅读取已保留的配置，`history` 按回滚时的节点身份和文件完整性要求筛选修订。

1. **预检。** 校验平台、权限、路径和未完成记录。写操作获取状态锁，读取已有修订，检查服务单元、服务端配置及状态是否一致。发现同名服务或未知改动时停止。
2. **选择参数。** 确认 firewalld 活动区域，检查授权站点、本机端口和已有规则。已运行节点通过 systemd 的主进程与监听套接字归属判断端口能否复用。`plan`、`up --dry-run` 和 `rollback --dry-run` 在此输出变更预览。预览只列出公开的连接参数、服务动作及防火墙规则。
3. **准备修订。** 首次生成 UUIDv4、X25519 密钥对和 8 字节 short ID。客户端使用公钥，服务端保留私钥。渲染服务端 JSON、客户端 JSON 和导入链接，安装或校验核心，用 [Xray 配置检查](https://xtls.github.io/document/command.html) 验证双端配置。按节点参数的 SHA-256 存放修订。
4. **激活服务。** 再次核对原服务，持久化变更记录。服务以动态用户运行，由 systemd 通过 [StandardInput=file](https://man7.org/linux/man-pages/man5/systemd.exec.5.html) 提供 root 专用配置。启动后要求同一主进程稳定监听 5 秒，再确认开机自启。
5. **验证与更新防火墙。** 自动优选、启用中转或 Hy2 时，先用临时 Xray 客户端连接本机节点，将一次 TLS 握手转发至已检查的目标 IPv4 地址。临时入口只监听回环地址，限制为单一目标，凭据经标准输入传入。各线路共享本批次的核心校验和目标解析结果，最多并发验证两条线路。验证失败时先终止剩余检查，再执行事务回退。随后分别处理 [firewalld](https://firewalld.org/documentation/man-pages/firewall-cmd.html) 运行时和永久规则，写入前记录，写入后回读。按区域、TCP 或 UDP、端口和规则层分别记录归属，只清理此前由工具管理的旧规则。
6. **复查并提交。** 确认两层规则仍存在，目标区域仍在活动列表内。部署和回滚还会复查服务单元、配置、运行状态、开机自启和主进程的监听归属。检查失败会尝试回退。通过后才提交选参状态并清理变更记录。

只更改客户端地址时，服务端配置内容不变，健康服务无需重启。预检与激活之间的外部更改可能使部署失败，建议避免并发手工修改。

## 文件与权限

| 路径 | 用途 |
| --- | --- |
| `/usr/local/bin/xrayctl-core-<版本>` | 固定版本的独立核心（当前为 `26.12.22`，兼容保留历史迁移版本 `26.11.9`，核心迁移后可能并存多个固定版本）。已有文件摘要或权限不符时拒绝覆盖 |
| `/etc/systemd/system/xrayctl.service` | 托管单元，动态用户、失败重启、开机自启 |
| `/var/lib/xrayctl/selection.json` | 端口、SNI、区域、两层规则的归属、当前及上一修订编号和可选的核心版本 |
| `/var/lib/xrayctl/selection.json.lock` | Linux 文件锁使用的普通文件。关掉文件描述符即释放锁；日常操作保留，仅 `uninstall --purge --apply` 在目录无其他残留时一并移除 |
| `/var/lib/xrayctl/selection.json.pending` | 变更前后状态、原服务状态和已尝试写入的规则，不存储私钥 |
| `/var/lib/xrayctl/server.json` | 当前服务端配置，供 systemd 读取 |
| `/var/lib/xrayctl/revisions/<编号>/` | 含 `node.json`、`server.json`、`client.json` 和 `uri.txt`。修订目录权限为 `0700`，新建敏感文件权限为 `0600` |
| `/var/lib/xrayctl/revisions/.pruning-<编号>/` | 已校验并进入清理流程的修订，清理中断时可能包含凭据 |
| `/var/lib/xrayctl/mesh/` | 集群状态目录（未入群单机不创建）。全部集群节点持有受 root 保护的 `root_trust.json`（`0600`）、`local_policy.json`、`tombstones.json`、`events.jsonl`（`0660` 诊断日志）与低权限 `agent/`；控制机额外存放 root 私有 `ca.key.json`、`tokens.json`、`revoked.json.bak`、`substore.secret.yaml`、`subscriptions/` 及共享 `cluster.yaml`、`revoked.json` |
| `/etc/systemd/system/xrayctl-mesh.service`、`xrayctl-mesh-issuer.{socket,service}`、`xrayctl-sync.{service,path,timer}` | 集群控制面/心跳守护、按需 Root 证书签发器与事件/定时协调器单元（`uninstall --purge --apply` 会自动停用并彻底清理） |

历史修订中保留访问凭据和服务端私钥。请限制对修订目录及备份的访问，避免将真实配置纳入版本控制。使用 [prune 或 uninstall --purge](operations.md#清理与卸载) 管理或彻底清理历史修订。

## 提交与恢复

[transaction.go](../internal/app/transaction.go) 负责协调文件、服务和防火墙。普通错误会立即尝试回退。异常退出后，再次写入前必须先处理待恢复记录。操作方法见[中断恢复](operations.md#恢复中断的变更)。

| 读取到的状态 | 恢复动作 |
| --- | --- |
| 与原状态相同 | 从原修订恢复服务，逆序检查并撤销尝试过的规则变更 |
| 已切换到新状态，或卸载已删除原状态文件 | 保留已提交的结果，只清理待恢复记录 |
| 与新旧状态都不符 | 停止恢复，保留记录供排查 |

状态、服务和规则均无需变更时，复查健康状态并跳过事务记录。若新旧状态相同但需补齐规则，仍以清除记录为完成标志。服务恢复失败时仍会尝试撤回新放行的端口，待服务恢复后再重新开放旧端口。卸载事务提交前会复核受管规则确已清除、单元已卸载且原主进程已释放 TCP/UDP 监听套接字；若中断卸载期间 firewalld 处于停止状态且仅涉及永久规则，恢复也会自动通过 `firewall-offline-cmd` 离线还原。使用 `uninstall --resolve-pending` 直接拆解中断事务时，会先验证并清理服务、新旧托管端口与新增文件，再将 `.pending` 原子切换为终态卸载记录后依次删除 `selection.json` 与 `.pending`，消除删文件窗口的断电不一致。

首次部署在创建核心和修订前分别记录归属。准备阶段中断时只核对新增文件。激活后失败时先恢复服务与规则，再将记录切换到仅清理文件的阶段。修订按清理顺序的逆序写入，因而中断后可以核对剩余内容。清理不会移除原有修订和核心，文件校验失败时保留恢复记录。

### 核心迁移

已部署节点没有 `core_version` 字段时，固定解释为 26.11.9。后续核心版本写入选参状态，独立于节点修订编号。只有受支持的核心版本才能生成对应的托管单元模板，旧版本还需校验原文件。迁移使用相同的变更记录和提交机制。若切换后中断，恢复会按原版本重写单元、重新加载 systemd 并恢复原运行状态。即使上次恢复已写回文件但未完成加载，重试仍会执行加载。

### 修订与完整清理

`prune --apply` 持有状态锁，校验完整修订后在同一目录内原子改名为 `.pruning-<编号>`，同步父目录后才开始删除。依次移除链接、客户端配置、服务端配置，最后移除 `node.json` 和空目录。重试时只接受按此顺序删除后可能剩下的文件，并从 `node.json` 重建预期内容逐项比对。遇到未知文件、非普通文件或内容差异会跳过。当前和上一修订始终受到保护。

`uninstall --purge --apply` 采用两阶段清理：第一阶段先通过事务机制卸载托管服务、核验原主进程释放 TCP/UDP 监听套接字，并移除受管的 firewalld 规则（`firewalld` 停止时改用 `/usr/bin/firewall-offline-cmd` 离线清理受管永久规则而不启动防火墙；支持 `--force` 精确哈希清理漂移的 `server.json` 与 `--resolve-pending` 直接拆解中断事务）；仅在卸载提交并删除 `selection.json` 后，第二阶段才依次清理所有可验证修订、所有固定版本的独立核心（`core.PinnedVersions`）、已加入集群的托管单元与 `/var/lib/xrayctl/mesh/` 目录（成员节点会先尝试通告控制机 `draining`），以及在确认目录无任何跳过或未知项且仅剩锁文件时的空 `revisions/`、`selection.json.lock` 与 `/var/lib/xrayctl/`。对当前端口的非托管规则和历史修订遗留端口只做审计告警，绝不越权删除。

## 设计参考

- [Xray-core v26.12.22 官方发布物](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22) 与[对应源码](https://github.com/XTLS/Xray-core/tree/v26.12.22)（历史兼容迁移基线 [v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)）。嵌入和分发均保留原 ZIP、README 和许可证，供应链公告复核见[核心依赖与安全公告说明](security-advisories.md)。
- [XTLS/Xray-install](https://github.com/XTLS/Xray-install/blob/main/README_zh-Hans.md) 提供核心安装与更新。xrayctl 使用独立路径与单元名，避免覆盖已有实例。
- [233boy/Xray](https://github.com/233boy/Xray) 和 [v2ray-agent](https://github.com/mack-a/v2ray-agent) 提供多种节点管理入口。xrayctl 保留单一协议组合，以便验证重复执行、失败恢复及自动化输出。
