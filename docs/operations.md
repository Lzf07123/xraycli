# 命令与故障处理

[首页](../README.md) · [安装与升级](installation.md) · [状态与恢复机制](Xray-CLI-设计方案.md)

示例使用安装到 `/usr/local/bin/xrayctl` 的单文件程序。完整包请在解压目录使用 `./xrayctl`。用 `/usr/local/bin/xrayctl 子命令 -h` 查看参数。退出码 0 表示成功，非零表示失败。

## 命令速查

| 命令 | 执行效果 |
| --- | --- |
| `plan` 或 `up --dry-run` | 预览参数，检查站点、端口和防火墙。不会写入或保留随机结果 |
| `up` | 安装或更新节点，复用身份，补齐服务和防火墙状态 |
| `status` | 查询本机服务、监听、活动区域和规则，默认输出 JSON |
| `export` | 导出当前修订的客户端凭据，默认在终端显示链接 |
| `rollback` | 立即切换到上一成功修订 |
| `recover` | 预览如何处理未完成的变更 |
| `prune` | 预览可以删除的历史修订 |
| `uninstall` | 预览卸载范围 |
| `select` | 部署前独立选参并写入运行时和永久防火墙规则，不启动服务 |

**仅 `recover`、`prune` 和 `uninstall` 默认预览，添加 `--apply` 才执行。** `up` 和 `select` 支持 `--dry-run`。预览与执行分别读取当时的状态。

## 检查连接

```bash
sudo /usr/local/bin/xrayctl status --json=false
sudo systemctl status xrayctl.service
sudo journalctl -u xrayctl.service -n 50 --no-pager
sudo firewall-cmd --get-active-zones
```

自动化使用 `sudo /usr/local/bin/xrayctl status`。程序能完成检查时，会输出以下字段。若状态文件、服务单元或配置有冲突，可能直接报错，请同时检查退出码和标准错误。

| 字段或现象 | 如何判断 |
| --- | --- |
| `active`、`enabled` | 服务是否运行、是否开机自启。异常时先查看服务日志 |
| `listening`、`port` | systemd 主进程是否持有该端口的监听套接字 |
| `zone`、`zone_active` | 保存的区域及其是否仍在 firewalld 活动区域列表中。若为 `false`，即使两层规则仍在，命令也会返回非零退出码 |
| `runtime`、`permanent` | 保存的区域内是否分别存在运行时规则和永久规则 |
| `version`、`revision` | Xray-core 版本和当前配置修订编号 |
| `external: unverified` | 未验证外部可达性。检查 DNS、云安全组、NAT 和客户端地址，再从其他设备连接 |
| 目标站点检查失败 | 核对授权域名、IPv4、系统 CA、TLS 1.3 和 HTTP/2。目标不能指向本机 |
| 状态与配置不一致 | 先核对服务单元和当前修订，避免覆盖手工修改。若存在 `.pending`，按下文恢复 |

如果网卡切换了区域，请用 `firewall-cmd --get-active-zones` 确认入站网卡所在区域。多个区域同时活动时，`zone_active` 只能确认指定区域仍在列表中。需要更换区域时，先用 `plan --zone 区域名` 预览，再用 `up --zone 区域名` 应用。

## 导出客户端凭据

```bash
sudo /usr/local/bin/xrayctl export
sudo /usr/local/bin/xrayctl export --format uri --out ./node.txt
sudo /usr/local/bin/xrayctl export --format json --out ./client.json
```

默认导出 `vless://` 链接，复制后在支持 VLESS、REALITY 和 Vision 的客户端中从剪贴板导入。客户端 JSON 为客户端本机提供 `127.0.0.1:10808` 的 SOCKS 入口。

- **链接和 JSON 都是访问凭据。** 避免写入日志、工单或公共终端。导出不包含服务器私钥。
- `--out` 创建权限为 `0600` 的新文件，拒绝覆盖已有文件。自动化请使用该方式。
- `up` 和 `rollback` 即使省略 `--show-uri` 也会生成链接。该选项只在正式执行时用于可信交互终端。

## 修改配置与回滚

以下是分别执行的示例。先预览预期变更，再选取需要的命令。

```bash
sudo /usr/local/bin/xrayctl plan --port 54433
sudo /usr/local/bin/xrayctl up --port 54433
sudo /usr/local/bin/xrayctl up --rotate-port --port-range 52000-52999
sudo /usr/local/bin/xrayctl up --rotate-sni --sni-file domains.txt
sudo /usr/local/bin/xrayctl up --host node.example.com
```

- 重复执行 `up` 默认复用 UUID、密钥、short ID、端口、SNI、区域和地址。仅更新客户端连接地址时，健康服务不会重启。
- 轮换端口时需再次指定范围。范围内没有其他可用端口就会失败。若旧 SNI 已从候选文件移除，需用 `--rotate-sni` 明确更换。
- 端口、SNI 或主机地址改变后，请重新导入链接。更换端口或区域会清理本工具管理的旧规则，保留预先存在的非托管规则。

**撤销成功提交的变更** 可执行 `sudo /usr/local/bin/xrayctl rollback`。该命令在当前和上一份成功修订之间切换，旧端口须可用，旧站点须再次通过检查。核心版本不变。

## 恢复中断的变更

出现 `selection.json.pending` 时，先确认没有部署操作仍在执行。若记录仍存在，预览恢复范围。

```bash
sudo /usr/local/bin/xrayctl recover
```

确认后执行 `sudo /usr/local/bin/xrayctl recover --apply`，再用 `status` 核对结果。已提交的变更仅清理记录。未提交的变更会尝试恢复原服务和规则。若本来没有节点，恢复后 `status` 提示没有部署记录是预期结果。

恢复失败时保留记录，排除故障后可重试。请勿手工删除 `.pending`、锁或相关修订。断电、文件损坏或其他管理员并发更改都可能需要人工核对。[查看文件位置与恢复过程](Xray-CLI-设计方案.md#文件与权限)。

## 清理与卸载

下表列出的命令均为预览。确认后在原命令末尾加 `--apply`。**删除修订不可撤销。**

| 预览命令 | 确认执行后的结果 |
| --- | --- |
| `sudo /usr/local/bin/xrayctl prune` | 保留当前及上一修订，清理其余内容可验证的修订 |
| `sudo /usr/local/bin/xrayctl uninstall` | 停止并禁用服务，移除托管单元、当前服务端配置、选参状态和本工具添加的规则。保留独立核心和历史修订 |
| `sudo /usr/local/bin/xrayctl uninstall --remove-core` | 额外删除摘要匹配的专用核心。卸载提交后才执行，清理失败可单独重试 |
| `sudo /usr/local/bin/xrayctl prune --all` | 仅限没有已部署节点时，清理所有可验证的修订及其中的凭据 |

清理会跳过手工改动、存在链接、文件残缺或含额外文件的目录。请单独处置跳过的文件及外部副本。清理历史文件不会撤销仍然有效的凭据。卸载不会移除 CLI 或其他 Xray 服务。再次部署会生成新凭据。

## 独立选参

仅需要在部署前选参时使用 `select`。默认会放行选中的端口，预览请加 `--dry-run`。已有部署时请使用 `up`。自定义 `--state` 路径必须由 root 管理，路径及父目录不能是符号链接，也不能允许其他用户写入。

独立选参若使用了 `--state`，请在 `recover` 或 `uninstall` 时传入相同的路径。自定义路径仅处理相应选参文件和托管规则，不能用于卸载服务或核心。
