# Xray-core 一键配置 CLI 设计方案

2026-12-16 · v0.6 · [部署与运维说明](../README.md) · [发布脚本](../scripts/release.sh)

## 1. 已实现的一键部署

```bash
sudo ./xrayctl up --host 203.0.113.10 --sni-file domains.txt --show-uri
```

节点地址为占位符，使用时请提供真实服务器 IPv4 或域名。首版为单机、单用户设计，使用 **VLESS + REALITY + Vision**，传输为 RAW/TCP。仅接受 RHEL、Rocky Linux、AlmaLinux、CentOS（含 Stream）和 Oracle Linux，发布包包含 amd64 和 arm64 核心及管理程序。

| 输入 | 行为 |
| --- | --- |
| `--host` | 用于客户端连接。首次指定或通过终端输入，不调用外部 IP 查询服务 |
| `--sni-file` 或 `--target` | 授权列表随机筛选，或明确指定站点。回落目标使用该域名的 443 端口 |
| `--port-range` 或 `--port` | 默认从 49152–65535 选空闲 TCP 端口，也可限定范围或指定固定值 |
| `--zone` | 仅一个活动区域时自动使用，多个时首次需指定。运行时及永久规则独立管理 |
| `--show-uri` | 在交互终端显示已生成的客户端链接，自动化可用 `export --out` |

## 2. 现有方案与取舍

截至调研日，GitHub 标记的 [Xray-core 最新正式版为 v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)。下表按项目文档和脚本接口比较，未在生产机上逐一安装。

| 方案 | 已提供的能力 | 本方案的取舍 |
| --- | --- | --- |
| [XTLS/Xray-install](https://github.com/XTLS/Xray-install/blob/main/README_zh-Hans.md) | 官方 Linux 核心安装、更新、离线安装和 systemd 服务管理。[安装脚本](https://github.com/XTLS/Xray-install/blob/main/install-release.sh)会为新安装创建空配置 | 沿用官方发布物和非特权服务的做法，单独管理自己的服务与配置，避免覆盖原有实例 |
| [233boy/Xray](https://github.com/233boy/Xray) | 可通过 add、change、info、url、qr 等子命令操作节点 | 保留短命令和链接导出，用独立命令名避免与核心的 xray 命令冲突 |
| [mack-a/v2ray-agent](https://github.com/mack-a/v2ray-agent) | 多核心、多协议、证书和分流管理。Docker Reality 版支持菜单和命令行参数 | 参考双入口设计。首版只做一种部署方式和一个协议组合，缩小升级与恢复的测试范围 |

**选型建议**　已有 Docker 且只想快速部署，可优先评估 v2ray-agent 的 Docker Reality 模式。已有官方安装且只想更新核心，可直接使用官方脚本。值得自建 CLI 的需求是反复执行同一条命令仍保持相同凭据、可预览变更、失败能恢复，以及能把结果交给自动化工具判断。

## 3. 安装与运行

1. **检查环境**　校验系统、权限和状态路径，检查同名服务以及 firewalld 区域。写操作使用 Linux 文件锁串行化，预览不创建锁。已有 v0.4 默认选参记录可直接复用。
2. **选参**　检查候选域名的 IPv4、证书、主机名、TLS 1.3 与 HTTP/2。端口检查使用本机 IPv4 TCP 绑定，已有实例使用 systemd 主进程和监听套接字归属判断。
3. **安装核心**　固定 [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)。显式指定的 ZIP 优先。默认单文件构建仅内嵌目标架构的官方 ZIP。完整包内的管理程序使用外置 ZIP，缺失时可通过 HTTPS 获取。校验压缩包和可执行文件的 SHA-256。核心放在 `/usr/local/bin/xrayctl-core-26.11.9`，不替换系统 xray。
4. **生成双端配置**　首次生成 UUIDv4、X25519 密钥对和 8 字节 short ID。服务端写入 privateKey，客户端使用对应的 password，[链接](https://github.com/XTLS/Xray-core/discussions/716)使用 pbk。两端 flow 均为 `xtls-rprx-vision`。应用前使用 [run -test](https://xtls.github.io/document/command.html) 校验两份 JSON。
5. **启动服务**　生成 `/etc/systemd/system/xrayctl.service`。systemd 通过 [StandardInput=file](https://man7.org/linux/man-pages/man5/systemd.exec.5.html) 将当前服务端配置提供给动态用户，核心用 `-format json -c stdin:` 读取。服务限制能力为 CAP_NET_BIND_SERVICE。按主进程监听套接字验证，要求稳定 5 秒，随后开启开机自启。
6. **更新防火墙和提交状态**　在对应区域补齐并回读 [firewalld](https://firewalld.org/documentation/man-pages/firewall-cmd.html) 运行时与永久 TCP 端口规则，切换时只移除工具管理的旧规则。最后原子更新 `/var/lib/xrayctl/selection.json`。
7. **保留凭据**　当前服务端配置在 `/var/lib/xrayctl/server.json`。修订按节点参数摘要编号，保存在 `/var/lib/xrayctl/revisions/<编号>/`。其中 `uri.txt` 是完整链接，`client.json` 可供 Xray 客户端使用。敏感文件权限为 0600。

## 4. 管理命令

| 命令 | 作用 |
| --- | --- |
| `plan` 或 `up --dry-run` | 预览地址、端口、SNI 和区域。只读检查，随机结果不锁定 |
| `up` | 部署或复用已有配置，补齐服务和防火墙状态 |
| `up --rotate-port` | 选择不同端口并更新客户端配置 |
| `up --rotate-sni --sni-file domains.txt` | 从列表选择不同 SNI |
| `status` | 默认输出 JSON，`--json=false` 输出中文摘要，不显示访问凭据 |
| `export` | 显示当前修订的客户端链接 |
| `export --format json --out ./client.json` | 写入新的客户端配置文件，拒绝覆盖 |
| `rollback` | 在当前核心版本下恢复上一成功修订 |
| `recover` | 预览中断恢复方案，添加 `--apply` 执行 |
| `uninstall` | 预览卸载托管服务与规则，添加 `--apply` 执行，可选 `--remove-core`，保留修订 |
| `prune` | 清理前预览，保留当前和上一修订。无部署时必须显式传入 `--all`。添加 `--apply` 才删除 |
| `select` | 兼容部署前的独立选参和防火墙操作。已部署实例须使用 up |

## 5. 故障边界与验证

- systemd 和防火墙写操作开始前先持久化 `selection.json.pending`。每次变更规则前记录该规则，以便命令超时或进程中断后回读。服务单元和配置必须与预期内容匹配，恢复时从修订重建服务端配置。
- `selection.json` 的原子替换或卸载时删除该文件标志着状态提交。状态未改变的修复以清除恢复记录为完成标志。普通错误会立即尝试回退，非正常退出后由 `recover --apply` 核对状态并恢复或清理记录。断电、存储故障和并发管理员变更仍需核对。
- 锁文件保留在磁盘上，进程退出后内核自动释放锁。升级时不接管旧版目录锁。历史修订清理不递归删除目录，只有已知的四份文件与生成内容完全一致才会删除。
- 状态检查覆盖本机。云安全组、端口映射与外网连接需在实际网络环境验证。部署过程中不更改云安全组或关闭 SELinux。
- 本地测试使用官方 Windows 核心验证双端 JSON，并从导入链接重新生成客户端出站，经本机两个真实核心访问临时 TLS 站点。只在测试中允许到该站点的环回流量。两种 Linux ZIP 均完成双重摘要校验。systemd 和 firewalld 的变更、卸载、中断恢复和失败重试通过模拟测试。v0.6 新增操作尚未在真实 RHEL 主机上验证。
