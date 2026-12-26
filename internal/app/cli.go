// Package app coordinates xrayctl commands, persistent state and host services.
package app

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"xrayctl/internal/core"
	"xrayctl/internal/mesh"
	"xrayctl/internal/probe"
)

const cliVersion = "v1.8.1"

// Release builds set both values with -X, including when -buildvcs=false.
var buildNumber = "dev"
var gitCommit = "unknown"

func softwareVersion(coreVersion string) mesh.SoftwareVersion {
	commit := gitCommit
	if commit == "unknown" {
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, setting := range info.Settings {
				if setting.Key == "vcs.revision" {
					commit = setting.Value
				}
			}
		}
	}
	return mesh.SoftwareVersion{Version: cliVersion, CoreVersion: coreVersion, BuildNumber: buildNumber, GitCommit: commit}
}

func writeVersion(out io.Writer, jsonOutput bool) error {
	v := softwareVersion(core.Version)
	if jsonOutput {
		_, err := out.Write(asJSON(v))
		return err
	}
	_, err := fmt.Fprintf(out, "xrayctl %s (Xray-core %s) build %s commit %s\n", v.Version, v.CoreVersion, v.BuildNumber, v.GitCommit)
	return err
}

const help = "xrayctl " + cliVersion + " · RHEL 系 VLESS + REALITY + Vision 与可选 Hysteria2\n" +
	"  up [--host 节点地址] --sni-file domains.txt   按需启动 firewalld，部署节点并生成链接（省略 --host 自动探测公网 IPv4）\n" +
	"  up [--host 节点地址] --auto-sni               从授权资产优选，提交前验证本机 REALITY 连接（省略 --host 自动探测公网 IPv4）\n" +
	"  up --tag 标签                                 追加入口标签，直出时出口沿用该标签，传空字符串清空\n" +
	"  up --allow-direct | --no-direct               中转时启用或停用本机直出线路\n" +
	"  up --hy2 [--hy2-port same|端口] | --no-hy2   启用或关闭应急 UDP 入口，省略保留原设置\n" +
	"  up --force                                    覆盖与修订不一致的托管 server.json，可用 plan --force 预览\n" +
	"  list [--cluster] [--json]                     列出本机或集群订阅的全部可导出线路，不显示凭据\n" +
	"  upstream list | add | update | remove | clear | detach | policy | sync  管理静态与集群托管上游\n" +
	"  upstream prune [--apply]                      预览或一键清理连续两次转发失败的上游\n" +
	"  mesh init | token | join | leave | validate | diff | apply | history | rollback | rollout | nodes | node | sub | events | status  集群组网与声明式编排\n" +
	"  mesh versions | alerts | metrics               版本分布、故障告警与 Prometheus 指标\n" +
	"  dashboard [--once] [--interval 3s]             控制机只读集群看板\n" +
	"  tag list | add | remove | set                 管理入口标签，用 tag --help 查看参数\n" +
	"  history [--json]                              列出本节点保留的完整修订，标出当前和上一修订\n" +
	"  diff [--from 编号] [--to 编号] [--json]       比较本节点修订，默认从上一修订到当前修订\n" +
	"  doctor [--cluster] [--json]                   一次检查修订、服务、监听、防火墙、SNI、线路或全网集群收敛\n" +
	"  sni list | best | check                       列出候选、推荐站点或检查当前 SNI，后两项支持 --json\n" +
	"  verify [--json]                               验证各入口和目标 TLS 握手，汇总各条线路结果\n" +
	"  plan [--json]                                 预览配置、服务与规则变更\n" +
	"  up --upgrade-core                             迁移到内置核心版本\n" +
	"  status [--json=false]                          检查服务、活动区域与防火墙规则\n" +
	"  export [--cluster --subscription 订阅名] [--protocol vless|hy2] [--direct | --upstream 名称]  导出本机或集群订阅线路\n" +
	"  export --format universal-script              输出 Sub-Store 脚本，配合 universal 单行节点按客户端适配\n" +
	"  rollback [--revision 修订号] [--dry-run]       回到指定修订，省略时切换到上一修订\n" +
	"  recover [--apply]                              预览或恢复中断的变更\n" +
	"  uninstall [--purge] [--json] [--apply]         预览或移除托管服务、端口与规则，--purge 完整清理修订、核心与目录\n" +
	"  prune [--all] [--json] [--apply]               预览或清理非当前、非上一历史修订\n" +
	"  select                                         仅选参并放行端口，部署前使用\n" +
	"  completion bash | zsh | fish                   输出自动补齐脚本（RPM 安装已自动配置）\n" +
	"  version [--json]                               显示 CLI、内置核心、构建编号和 Git 提交\n" +
	"每个命令可加 --help 查看参数。首次部署可用 --target 域名替代 --sni-file。"

func (r *request) setTag(tag string) error {
	if !utf8.ValidString(tag) || strings.IndexFunc(tag, unicode.IsControl) >= 0 || strings.ContainsAny(tag, "\u2028\u2029") {
		return errors.New("节点标签须为单行 UTF-8 文本，不能包含控制字符")
	}
	tag = strings.TrimSpace(tag)
	if utf8.RuneCountInString(tag) > 128 {
		return errors.New("节点标签最多 128 个字符")
	}
	r.tags = append(r.tags, tag)
	return nil
}

func revisionFlag(target *string) func(string) error {
	return func(id string) error {
		if *target != "" || !revisionID.MatchString(id) {
			return errors.New("请指定一个完整的 64 位小写十六进制修订号")
		}
		*target = id
		return nil
	}
}

func prompt(r *request, fw firewallCmd) error {
	old, e := load(r.path)
	if e != nil {
		return e
	}
	fwStopped := fw != nil && errors.Is(fw.checkRunning(), errFirewalldStopped)
	if old.Revision != "" && !fwStopped {
		return nil
	}
	in := bufio.NewScanner(os.Stdin)
	ask := func(msg string) string {
		fmt.Fprint(os.Stderr, msg)
		if in.Scan() {
			return strings.TrimSpace(in.Text())
		}
		return ""
	}
	asked := false
	if old.Revision == "" {
		if r.host == "" {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			ip, detErr := probe.DetectPublicIPv4(ctx)
			cancel()
			if detErr == nil && ip != "" {
				r.host = ip
				fmt.Fprintf(os.Stderr, "已自动探测节点外部公网 IPv4: %s\n", ip)
			} else {
				r.host = ask("请输入客户端连接的服务器 IPv4 或域名 > ")
				asked = true
			}
		}
		if old.SNI == "" && r.pool == "" && r.target == "" && !r.autoSNI {
			r.pool = ask("请输入授权域名列表文件路径，每行一个域名 > ")
			asked = true
			if r.pool == "" {
				return errors.New("缺少域名列表")
			}
		}
	}
	if fwStopped {
		if !strings.EqualFold(ask("检测到 firewalld 当前未运行，继续操作将自动启动 firewalld 并使现有防火墙策略生效，请确认已放行当前 SSH 等管理端口。继续吗 [y/N] "), "y") {
			return errors.New("未确认启动 firewalld，已退出")
		}
		return nil
	}
	if asked && !strings.EqualFold(ask("将按需启动 firewalld、安装并启动 Xray、放行所选 TCP 和可选 UDP 端口。请先确认防火墙允许 SSH 等管理连接。继续吗 [y/N] "), "y") {
		return errors.New("未确认安装，已退出")
	}
	return nil
}

type cliOptions struct {
	once           bool
	interval       time.Duration
	req            request
	show           bool
	nonInteractive bool
	jsonOutput     bool
	apply          bool
	all            bool
	removeCore     bool
	purge          bool
	resolvePending bool
	direct         bool
	query          bool
	cluster        bool
	internal       bool
	format         string
	out            string
	route          string
	from           string
	to             string
	protocol       string
	sub            string
	nodeFilter     string
	roleFilter     string
}

func buildCommandFlagSet(action string, opts *cliOptions) (*flag.FlagSet, bool) {
	fs := newLongFlagSet(action)
	r := &opts.req
	r.path = defaultState
	switch action {
	case "plan", "up", "select":
		fs.StringVar(&r.pool, "sni-file", "", "授权域名列表，每行一个，与 --target 互斥")
		fs.StringVar(&r.target, "target", "", "固定 REALITY 目标与 SNI")
		fs.StringVar(&r.ports, "port-range", "", "随机端口范围，默认 49152-65535")
		fs.IntVar(&r.port, "port", 0, "固定 TCP 端口，0 表示自动选择或复用")
		fs.BoolVar(&r.rotatePort, "rotate-port", false, "选择不同的端口")
		fs.BoolVar(&r.rotateSNI, "rotate-sni", false, "从授权候选中选择不同的 SNI")
		fs.StringVar(&r.zone, "zone", "", "firewalld 入站区域，默认选择唯一活动区域")
		if action != "plan" {
			fs.BoolVar(&r.dry, "dry-run", false, "仅预览，保留现有文件、服务与防火墙")
		}
		if action == "select" {
			fs.StringVar(&r.path, "state", defaultState, "由 root 管理的选参文件")
		} else {
			fs.BoolVar(&r.hy2, "hy2", false, "启用 Hysteria2 应急入口，首次默认跟随 TCP 端口")
			fs.BoolVar(&r.noHy2, "no-hy2", false, "关闭本机 Hy2 入口，保留所有上游")
			fs.Func("hy2-port", "启用 Hy2，指定 same 跟随 TCP 或固定 UDP 端口", func(value string) error {
				if value == "" || r.hy2Port != "" {
					return errors.New("请指定一次 same 或 UDP 端口")
				}
				r.hy2Port = value
				return nil
			})
			fs.StringVar(&r.hy2Cert, "hy2-certificate", "", "受信任 CA 签发的 PEM 证书链，默认使用自签证书并固定指纹")
			fs.StringVar(&r.hy2Key, "hy2-key", "", "与证书配套的私有 PEM 密钥文件")
			fs.StringVar(&r.hy2SNI, "hy2-sni", "", "CA 证书对应名称，默认同 --host")
			fs.BoolVar(&r.rotateHy2Cert, "rotate-hy2-certificate", false, "重新生成自签证书，所有 Hy2 入口链接及引用方须更新指纹")
			fs.StringVar(&r.rotateHy2Password, "rotate-hy2-password", "", "仅更换指定上游或 @direct 的 Hy2 入口密码")
			fs.BoolVar(&r.force, "force", false, "允许覆盖与当前修订不一致的托管 server.json，覆盖时会重启服务")
			fs.StringVar(&r.host, "host", "", "客户端使用的服务器 IPv4 或域名，省略时自动探测外部公网 IPv4")
			fs.Func("tag", "追加入口标签，直出时 in 和 out 共用标签。可重复指定，按顺序去重并用连字符连接，每个最多 128 个字符，传空字符串清空标签", r.setTag)
			fs.BoolVar(&r.allowDirect, "allow-direct", false, "中转时同时提供本机直出链接，省略时保留原设置")
			fs.BoolVar(&r.noDirect, "no-direct", false, "停用本机直出，至少保留一个上游")
			fs.BoolVar(&r.autoSNI, "auto-sni", false, "从授权资产优选 SNI，正式部署时验证本机 REALITY 连接")
			fs.StringVar(&r.sniDir, "sni-directory", "", "--auto-sni 的授权资产目录，默认 "+defaultSNIDir)
		}
	case "list", "upstream list", "tag list", "history":
		opts.query = true
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 列出配置，不输出凭据")
		if action == "list" {
			fs.BoolVar(&opts.cluster, "cluster", false, "在控制机上按订阅列出全网集群线路，不输出凭据")
			fs.StringVar(&opts.sub, "subscription", "", "配合 --cluster 仅列出指定订阅")
			fs.StringVar(&opts.nodeFilter, "node", "", "配合 --cluster 仅列出指定集群节点")
			fs.StringVar(&opts.roleFilter, "role", "", "配合 --cluster 按入口角色过滤")
		}
	case "upstream add", "upstream update", "upstream remove", "upstream clear", "upstream detach":
		r.edit = action
		if action != "upstream clear" {
			fs.Func("name", "上游名称，区分大小写，未命名上游使用 default", func(name string) error {
				if r.upstreamName != "" || !routeName.MatchString(name) {
					return errors.New("请指定一个有效的上游名称")
				}
				r.upstreamName = name
				return nil
			})
		}
		if action == "upstream clear" {
			fs.BoolVar(&r.includeManaged, "include-managed", false, "同时清空集群自动托管的上游（默认仅清理静态上游）")
		}
		if action == "upstream add" || action == "upstream update" {
			fs.Func("file", "只含一条上游链接的私有文件", func(path string) error {
				if r.upstreamFile != "" || path == "" {
					return errors.New("请指定一个上游链接文件")
				}
				r.upstreamFile = path
				return nil
			})
		}
		if action == "upstream add" {
			fs.BoolVar(&r.allowDirect, "allow-direct", false, "同时启用本机直出，首次添加上游默认关闭直出，已有上游时默认保留原设置")
		}
	case "upstream sync":
		fs.BoolVar(&opts.apply, "apply", false, "执行本机集群协议与上游协调对账，默认仅预览")
		fs.BoolVar(&opts.internal, "internal", false, "供后台 systemd 单元调用（遵循重启冷却窗口）")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出协调预览或结果")
	case "tag add", "tag remove", "tag set":
		r.edit = action
		fs.Func("tag", "入口标签，可重复指定，set 传单个空字符串清空", r.setTag)
	case "diff":
		fs.Func("from", "起始修订号，默认上一修订", revisionFlag(&opts.from))
		fs.Func("to", "目标修订号，默认当前修订", revisionFlag(&opts.to))
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 显示修订差异，不输出凭据")
	case "verify", "doctor":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 汇总本机检查与各条线路结果，公网入口和出口 IP 未验证")
		if action == "doctor" {
			fs.BoolVar(&opts.cluster, "cluster", false, "在控制机上执行全网收敛、租约与 Sub-Store 一致性全局巡检")
		}
	case "rollback":
		r.rollback = true
		fs.Func("revision", "要恢复的完整修订号，自动化重试时固定使用同一编号", revisionFlag(&r.revision))
		fs.BoolVar(&r.dry, "dry-run", false, "预览回滚，不写入文件、服务或防火墙")
	case "status":
		fs.BoolVar(&opts.jsonOutput, "json", true, "以 JSON 显示服务检查结果，--json=false 显示文本")
	case "upstream prune":
		fs.BoolVar(&opts.apply, "apply", false, "重新检测并清理连续两次转发失败的上游，默认仅预览。实际移除会重启 "+unitName)
	case "prune", "uninstall", "recover":
		fs.BoolVar(&opts.apply, "apply", false, "执行变更，默认仅预览")
		if action == "prune" {
			fs.BoolVar(&opts.all, "all", false, "仅限无已部署节点时，清理全部可验证的修订")
			fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出修订清理预览或结果")
		}
		if action == "uninstall" {
			fs.BoolVar(&opts.removeCore, "remove-core", false, "额外删除全部摘要匹配的独立核心")
			fs.BoolVar(&opts.purge, "purge", false, "完整清理节点、托管端口、全部已校验修订、全部固定版本核心及空状态目录")
			fs.BoolVar(&r.force, "force", false, "允许卸载内容已改动的托管 server.json，仍校验服务单元与修订")
			fs.BoolVar(&opts.resolvePending, "resolve-pending", false, "校验并直接拆解中断的 .pending 变更与关联端口")
			fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出清理预览或结果，不输出凭据")
		}
		if action == "recover" || action == "uninstall" {
			fs.StringVar(&r.path, "state", defaultState, "独立 select 使用的状态文件")
		}
	case "export":
		fs.BoolVar(&opts.cluster, "cluster", false, "在控制机上导出集群订阅有效线路")
		fs.StringVar(&opts.sub, "subscription", "", "配合 --cluster 导出指定 Sub-Store 订阅切片")
		fs.StringVar(&opts.protocol, "protocol", vless, "客户端入口协议 vless 或 hy2，默认不导出 Hy2 上游")
		fs.BoolVar(&opts.direct, "direct", false, "仅导出本机直出线路，与 --upstream 互斥")
		fs.Func("upstream", "按名称导出单条中转线路", func(name string) error {
			if opts.route != "" || !routeName.MatchString(name) {
				return errors.New("请指定一个有效的线路名称")
			}
			opts.route = name
			return nil
		})
		fs.StringVar(&opts.format, "format", "uri", "uri 或 stash（带握手提示的链接）、shadowrocket（原始链接）、substore（共用 JSON 源）、substore-jsonl（每条线路两行）、universal（Sub-Store 每条线路一行）、universal-script（配套脚本，仅需配置一次）、json（Xray 客户端）")
		fs.StringVar(&opts.out, "output", "", "保存至新文件，默认输出至终端")
	case "dashboard":
		fs.BoolVar(&opts.once, "once", false, "只输出一次文本快照")
		fs.DurationVar(&opts.interval, "interval", 3*time.Second, "自动刷新间隔，最短 1s")
	case "version":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出 CLI、内置核心、构建编号和 Git 提交")
	default:
		return nil, false
	}
	if r.edit != "" {
		fs.BoolVar(&r.dry, "dry-run", false, "预览变更，不写入文件、服务或防火墙")
	}
	if action == "plan" || action == "up" || action == "rollback" || r.edit != "" {
		fs.BoolVar(&r.jsonPlan, "json", false, "以 JSON 输出预览，除 plan 外需同时指定 --dry-run")
	}
	if action == "up" || action == "rollback" {
		fs.BoolVar(&opts.show, "show-uri", false, "成功后在交互终端显示敏感的客户端链接")
		fs.StringVar(&r.archive, "archive", "", "安装目标核心时使用的官方 v"+core.Version+" 本地 ZIP")
	}
	if action == "up" {
		fs.BoolVar(&opts.nonInteractive, "non-interactive", false, "缺少首次参数时直接报错")
		fs.BoolVar(&r.upgradeCore, "upgrade-core", false, "允许将已验证的旧核心迁移到内置版本 "+core.Version)
	}
	return fs, true
}

// Run handles a single command using the core source selected at build time.
func Run(args []string, source core.Source) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Println(help)
		return nil
	}
	action := args[0]
	if isSingleDashOption(action) {
		return rejectShortOption(action)
	}
	if action == "--version" {
		return writeVersion(os.Stdout, false)
	}
	if action == "completion" {
		return runCompletion(args[1:], os.Stdout)
	}
	if action == "__complete" {
		return runComplete(args[1:], os.Stdout)
	}
	if action == "sni" {
		return runSNI(args[1:], os.Stdout)
	}
	if action == "mesh" {
		d := deployment{
			service:        systemService(),
			fw:             firewallCLI,
			offlineFw:      offlineFirewallCLI,
			probe:          probe.Check,
			checkUpstream:  probeUpstream,
			measure:        probe.Measure,
			prepareVerify:  prepareVerification,
			detectPublicIP: probe.DetectPublicIPv4,
			install:        func(path string, before func() error) error { return ensureCore(path, source, before) },
			discardCore:    discardCore,
			validate:       func(b bundle) error { return verifyConfigs(corePath, b) },
		}
		return runMeshCommand(args[1:], defaultMeshRuntime(d, defaultState))
	}
	if action == "upstream" || action == "tag" {
		if len(args) == 1 || args[1] == "--help" {
			if action == "upstream" {
				fmt.Println("xrayctl upstream list [--json]\n  upstream add --name 名称 --file 文件 [--allow-direct]\n  upstream update --name 名称 --file 文件\n  upstream remove --name 名称\n  upstream detach --name 名称\n  upstream clear [--include-managed]\n  upstream policy show | set ...\n  upstream sync [--apply] [--json]")
				fmt.Println("  upstream prune [--apply]  清理连续两次转发失败的上游，默认仅预览，保留直出和至少一条上游")
				fmt.Println("链接文件支持 VLESS、Hysteria2、SOCKS5 和 HTTP/HTTPS 代理")
				fmt.Println("首次添加上游默认关闭本机直出，加 --allow-direct 同时保留直出；clear 默认仅移除静态上游并恢复直连")
			} else {
				fmt.Println("xrayctl tag list [--json]\n  tag add --tag 标签\n  tag remove --tag 标签\n  tag set --tag 标签")
				fmt.Println("可重复指定 --tag，使用 tag set --tag \"\" 清空")
			}
			fmt.Println("增删改命令添加 --dry-run 可预览变更，预览支持 --json")
			return nil
		}
		if isSingleDashOption(args[1]) {
			return rejectShortOption(args[1])
		}
		if action == "upstream" && args[1] == "policy" {
			if err := checkPlatform(); err != nil {
				return err
			}
			return runUpstreamPolicyCommand(args[2:], defaultState, os.Stdout)
		}
		action += " " + args[1]
		args = args[1:]
	}
	var opts cliOptions
	fs, ok := buildCommandFlagSet(action, &opts)
	if !ok {
		return errors.New(help)
	}
	if e := parseLongFlags(fs, args[1:]); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return nil
		}
		return e
	}
	r := opts.req
	show, nonInteractive, jsonOutput, apply, all, removeCore, direct, query := opts.show, opts.nonInteractive, opts.jsonOutput, opts.apply, opts.all, opts.removeCore, opts.direct, opts.query
	format, out, route, from, to, protocol := opts.format, opts.out, opts.route, opts.from, opts.to, opts.protocol
	if fs.NArg() != 0 || r.path == "" {
		return errors.New("参数无效，请使用子命令 --help 查看说明")
	}
	if action == "version" {
		return writeVersion(os.Stdout, jsonOutput)
	}
	if err := r.validateHy2(); err != nil {
		return err
	}
	if action == "export" && protocol != vless && protocol != hy2 {
		return errors.New("--protocol 仅支持 vless 或 hy2")
	}
	if err := r.validateEdit(); err != nil {
		return err
	}
	if r.allowDirect && r.noDirect {
		return errors.New("--allow-direct 与 --no-direct 互斥")
	}
	if direct {
		if route != "" {
			return errors.New("--direct 与 --upstream 互斥")
		}
		route = directRoute
	}
	if action == "export" && opts.cluster && (direct || route != "") {
		return errors.New("export --cluster 与 --direct / --upstream 互斥，请使用 --subscription 指定订阅")
	}
	if action == "export" && !opts.cluster && opts.sub != "" {
		return errors.New("--subscription 需配合 --cluster 使用")
	}
	if action == "list" && !opts.cluster && (opts.sub != "" || opts.nodeFilter != "" || opts.roleFilter != "") {
		return errors.New("--subscription、--node、--role 需配合 --cluster 使用")
	}
	if action == "export" && strings.EqualFold(format, "universal-script") {
		if route != "" || protocol == hy2 {
			return errors.New("universal-script 是所有线路共用的脚本，不能指定 --direct、--upstream 或 --protocol hy2")
		}
		return writeExport(out, []byte(universalScript))
	}
	if r.autoSNI && r.target != "" {
		return errors.New("--auto-sni 与 --target 互斥")
	}
	if r.sniDir != "" && (!r.autoSNI || r.pool != "") {
		return errors.New("--sni-directory 需配合 --auto-sni 使用，且与 --sni-file 互斥")
	}
	if action == "plan" || (!apply && (action == "prune" || action == "upstream prune" || action == "upstream sync" || action == "recover" || action == "uninstall")) {
		r.dry = true
	}
	if r.jsonPlan && !r.dry {
		return errors.New("仅预览支持 --json，请使用 plan 或添加 --dry-run")
	}
	if show {
		info, e := os.Stdout.Stat()
		if e != nil || info.Mode()&os.ModeCharDevice == 0 || r.dry {
			return errors.New("--show-uri 仅限正式部署的交互终端，自动化请使用 export --output")
		}
	}
	diagnostic := action == "doctor" || action == "verify"
	if e := checkPlatform(); e != nil {
		if diagnostic && jsonOutput {
			return diagnosticFailure(os.Stdout, "platform", e.Error())
		}
		return e
	}
	path, e := filepath.Abs(r.path)
	if e != nil {
		return e
	}
	if e = preparePath(path, query || r.dry || action == "dashboard" || action == "status" || action == "export" || action == "diff" || action == "uninstall" || action == "prune" || action == "recover" || diagnostic); e != nil {
		if diagnostic && jsonOutput {
			return diagnosticFailure(os.Stdout, "path", "请检查状态文件路径、所有者和权限")
		}
		return e
	}
	if action == "dashboard" {
		return defaultMeshRuntime(deployment{}, path).dashboard(opts.once, opts.interval)
	}
	if action == "diff" {
		return showDiff(path, from, to, jsonOutput, os.Stdout)
	}
	if query {
		if action == "list" && opts.cluster {
			return showClusterList(path, opts.sub, opts.nodeFilter, opts.roleFilter, jsonOutput, os.Stdout)
		}
		return showInventory(path, action, jsonOutput, os.Stdout)
	}
	r.path = path
	if action == "recover" || (action == "uninstall" && opts.resolvePending) {
		if e = preparePath(path+".pending", true); e != nil {
			return e
		}
	} else if action == "status" || action == "export" || action == "up" {
		if err := checkPending(path); err != nil {
			return err
		}
	}
	if action == "up" && !nonInteractive && !r.dry {
		if info, err := os.Stdin.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			if e := prompt(&r, firewallCLI); e != nil {
				return e
			}
		}
	}
	d := deployment{
		service:        systemService(),
		fw:             firewallCLI,
		offlineFw:      offlineFirewallCLI,
		probe:          probe.Check,
		checkUpstream:  probeUpstream,
		measure:        probe.Measure,
		prepareVerify:  prepareVerification,
		detectPublicIP: probe.DetectPublicIPv4,
		install:        func(path string, before func() error) error { return ensureCore(path, source, before) },
		discardCore:    discardCore,
		validate:       func(b bundle) error { return verifyConfigs(corePath, b) },
	}
	if path != defaultState {
		d.service = service{}
	}
	if diagnostic {
		if action == "doctor" && opts.cluster {
			return runClusterDoctor(path, jsonOutput, os.Stdout)
		}
		if action == "doctor" || jsonOutput {
			result, checkErr := d.inspectCurrent(path, action == "doctor")
			return result.write(os.Stdout, jsonOutput, checkErr)
		}
		if e := d.verifyCurrent(path, os.Stdout); e != nil {
			return e
		}
		fmt.Println("全部线路的本机转发和目标 TLS 1.3、HTTP/2 握手通过，公网入口和出口 IP 未验证")
		return nil
	}
	switch action {
	case "status":
		return d.status(path, jsonOutput, os.Stdout)
	case "upstream sync":
		if apply {
			rt := defaultMeshRuntime(d, path)
			if !opts.internal {
				if err := rt.upgradeControlKeys(); err != nil {
					return err
				}
			}
			unlock, err := rt.lockControlMutation()
			if err != nil {
				return err
			}
			defer unlock()
		}
		res, err := d.reconcileMeshNode(path, apply, !opts.internal, nil)
		err = res.syncError(err)
		if jsonOutput {
			_, werr := os.Stdout.Write(asJSON(res))
			return errors.Join(err, werr)
		}
		if err != nil {
			return err
		}
		if !apply {
			fmt.Fprintf(os.Stdout, "协调预览 · 节点 %s (%s) · gen=%d · Hy2=%s · 托管上游 %d 条 %v · 变更=%t\n仅预览，添加 --apply 执行对账。\n",
				res.NodeName, formatHostOrDash(res.Host), res.DesiredGen, res.Hy2Action, len(res.ManagedUpstreams), res.ManagedUpstreams, res.Changed)
			return nil
		}
		fmt.Fprintf(os.Stdout, "协调完成 · 节点 %s (%s) · applied_gen=%d · 状态 %s · 托管上游 %d 条\n",
			res.NodeName, formatHostOrDash(res.Host), res.AppliedGen, res.Phase, len(res.ManagedUpstreams))
		return nil
	case "recover":
		return d.recover(path, apply)
	case "prune":
		return d.pruneWithOptions(pruneOptions{
			path:       path,
			apply:      apply,
			all:        all,
			jsonOutput: jsonOutput,
			out:        os.Stdout,
		})
	case "upstream prune":
		r.edit, r.preview = action, os.Stdout
		_, err := d.up(r)
		return err
	case "uninstall":
		return d.uninstallWithOptions(uninstallOptions{
			path:           path,
			apply:          apply,
			removeCore:     removeCore,
			purge:          opts.purge,
			force:          r.force,
			resolvePending: opts.resolvePending,
			jsonOutput:     jsonOutput,
			out:            os.Stdout,
		})
	case "export":
		if opts.cluster {
			protoFilter := ""
			formatExplicit := ""
			fs.Visit(func(f *flag.Flag) {
				if f.Name == "protocol" {
					protoFilter = protocol
				}
				if f.Name == "format" {
					formatExplicit = format
				}
			})
			return exportCluster(path, opts.sub, formatExplicit, protoFilter, out, os.Stdout)
		}
		return exportProtocol(path, format, out, route, protocol)
	case "select":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		data, e := selectParams(ctx, r.options, d.probe, d.fw)
		if e != nil {
			return e
		}
		if r.dry {
			fmt.Fprintln(os.Stderr, "仅预览，未写入")
		} else {
			fmt.Fprintln(os.Stderr, "已确认 firewalld 运行时和永久 TCP 端口规则。未启动 Xray。")
		}
		_, e = os.Stdout.Write(data)
		return e
	}
	r.preview = os.Stdout
	n, e := d.up(r)
	if e != nil {
		return e
	}
	if r.dry {
		return nil
	}
	if r.autoSNI {
		fmt.Println("SNI 三次握手及本机 REALITY 转发验证通过")
	}
	fmt.Printf("Xray %s · %s 已启动并启用开机启动\n入口 %s:%d/TCP · SNI %s · firewalld %s 运行时及永久规则已确认\n外网未验证，请确认云安全组和 NAT 允许该端口。\n", core.Version, unitName, n.Host, n.Port, n.SNI, n.Zone)
	fmt.Println(n.routeSummary().description())
	for _, up := range n.Upstreams {
		for _, warning := range up.warnings() {
			fmt.Println("提示 · " + warning)
		}
	}
	if warn := n.hy2HostMismatchWarning(); warn != "" {
		fmt.Println("提示 · " + warn)
	}
	if len(n.Upstreams) != 0 || n.Hy2 != nil {
		fmt.Println("已逐条验证本机转发，未核对出口 IP")
		if n.Hy2 != nil {
			fmt.Println("请单独确认云安全组和 NAT 已放行对应 UDP 端口。")
		}
	}
	if len(n.Upstreams) > 0 && n.directMode() == directOff && !slices.ContainsFunc(n.Upstreams, func(up upstream) bool { return up.protocol() != hy2 }) {
		fmt.Println("没有日常线路，请用 export --upstream 名称 单独导出应急链接。")
		return nil
	}
	fmt.Printf("日常链接已保存至 %s，使用 export 查看。请勿公开分享。\n", filepath.Join(filepath.Dir(path), "revisions", n.id(), "uri.txt"))
	if show {
		return export(path, "uri", "", "")
	}
	return nil
}
