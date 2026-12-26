package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"xrayctl/internal/mesh"
	"xrayctl/internal/probe"
)

const meshHelp = `xrayctl mesh · 集群自动发现、协议编排与声明式上游维护
  mesh init [--role entry|exit|relay|none] [--name 编号] [--control-host 公网IPv4] [--dry-run] [--json]
  mesh token create [--role auto|exit|entry|relay] [--name 编号] [--ttl 30m] [--uses 1] [--print-join-command] [--output 文件] [--show-secret] [--json]
  mesh token list [--json]
  mesh token revoke --id 令牌编号 [--json]
  mesh join [--token-stdin | --file 文件] [--role 角色] [--name 编号] [--dry-run] [--json]
  mesh leave [--apply] [--force] [--json]
  mesh validate --file cluster.yaml [--nodes nodes.yaml] [--json]
  mesh diff (--file cluster.yaml | --from N --to N) [--json]
  mesh apply --file cluster.yaml [--dry-run] [--wait] [--timeout 2m] [--json]
  mesh history [--json]
  mesh rollback --revision N [--dry-run | --apply [--wait] [--timeout 2m]] [--json]
  mesh spec show [--effective] [--json]
  mesh spec init-template [--secret] [--output 文件]
  mesh rollout status [--json]
  mesh versions [--json]                       全网 CLI、构建与已部署核心版本分布
  mesh alerts [--json]                         列出当前故障，有告警时返回非零
  mesh metrics [--listen 127.0.0.1:9108]       输出 Prometheus 指标，可选回环 /metrics
  mesh nodes [--json]
  mesh node describe <节点编号> [--json]
  mesh node set-role --node 节点编号 --role 角色 [--json]
  mesh node kick <节点编号> [--apply] [--json]
  mesh node prune [--apply] [--json]
  mesh kick <节点编号> [--apply] [--json]
  mesh events [--node 节点编号] [--level info|warn|error] [--since 1h] [--json]
  mesh status [--json]
  mesh policy local [--freeze-protocols | --unfreeze-protocols] [--json]
  mesh sub set --file substore.secret.yaml [--json]
  mesh sub test [--subscription 订阅名] [--json]
  mesh sub status [--json]
  mesh sub sync [--subscription 订阅名] [--apply] [--force] [--json]
  mesh sub clear [--apply] [--json]
  mesh rotate-exit [--apply] [--json]
  mesh revoke --node 节点编号 [--apply] [--json]`

// meshRuntime holds injectable dependencies for testing mesh CLI commands
// end-to-end without requiring root, systemd, or public network access.
type meshRuntime struct {
	statePath      string
	dep            deployment
	systemd        meshSystemd
	subClient      *mesh.SubStoreClient
	issuerSocket   string
	detectPublicIP func(context.Context) (string, error)
	dialOverride   func(ep mesh.ControlPlaneEndpoint) (mesh.DialFunc, func(), error)
	stdin          io.Reader
	stdout         io.Writer
	skipPlatform   bool
}

func defaultMeshRuntime(d deployment, statePath string) meshRuntime {
	return meshRuntime{
		statePath:      statePath,
		dep:            d,
		systemd:        defaultMeshSystemd(),
		subClient:      &mesh.SubStoreClient{},
		issuerSocket:   mesh.DefaultIssuerSocket,
		detectPublicIP: probe.DetectPublicIPv4,
		stdin:          os.Stdin,
		stdout:         os.Stdout,
	}
}

type meshCLIOptions struct {
	role               string
	name               string
	controlHost        string
	ttl                string
	uses               int
	printJoinCommand   bool
	showSecret         bool
	out                string
	file               string
	nodesFile          string
	from, to, revision uint64
	tokenStdin         bool
	id                 string
	node               string
	sub                string
	level              string
	since              string
	timeout            string
	dryRun             bool
	apply              bool
	force              bool
	wait               bool
	effective          bool
	secret             bool
	jsonOutput         bool
	freezeProto        bool
	unfreezeProto      bool
	socket             string
	idleTimeout        string
	listen             string
}

func buildMeshFlagSet(subAction string, opts *meshCLIOptions) (*flag.FlagSet, bool) {
	fs := newLongFlagSet("mesh " + subAction)
	subscriptionFlag := func(usage string) {
		fs.Func("subscription", usage, func(name string) error {
			if strings.TrimSpace(name) == "" || opts.sub != "" {
				return errors.New("请指定一个非空的订阅名")
			}
			opts.sub = name
			return nil
		})
	}
	revisionFlag := func(name string, dst *uint64) {
		fs.Func(name, "集群配置修订号（正十进制整数）", func(value string) error {
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil || n == 0 {
				return errors.New("修订号须为正十进制整数")
			}
			*dst = n
			return nil
		})
	}
	switch subAction {
	case "init":
		fs.StringVar(&opts.role, "role", mesh.RoleEntry, "控制机兼任的数据面角色: entry|exit|relay|none")
		fs.StringVar(&opts.name, "name", "", "显式指定集群识别编号（如 HK01）")
		fs.StringVar(&opts.controlHost, "control-host", "", "显式指定控制机公网 IPv4（默认自动探测本机外部公网 IPv4）")
		fs.BoolVar(&opts.dryRun, "dry-run", false, "仅预览初始化结果，不写入文件或服务")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "token create":
		fs.StringVar(&opts.role, "role", mesh.RoleAuto, "允许角色边界: auto|entry|exit|relay 或逗号分隔列表")
		fs.StringVar(&opts.name, "name", "", "为单个节点预指定集群识别编号（uses 必须为 1）")
		fs.StringVar(&opts.ttl, "ttl", "30m", "加入口令有效期（如 30m、2h）")
		fs.IntVar(&opts.uses, "uses", 1, "口令最大使用次数")
		fs.BoolVar(&opts.printJoinCommand, "print-join-command", false, "输出可直接复制粘贴的 heredoc 加入口令")
		fs.StringVar(&opts.out, "output", "", "将加入口令保存至 0600 新文件")
		fs.BoolVar(&opts.showSecret, "show-secret", false, "配合 --output 时显式允许标准输出回显明文口令（慎用）")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出口令元数据")
	case "token list":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 列出令牌元数据（绝不回显 secret）")
	case "token revoke":
		fs.StringVar(&opts.id, "id", "", "要作废的令牌 ID")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "join":
		fs.BoolVar(&opts.tokenStdin, "token-stdin", false, "从标准输入读取紧凑加入口令（不在 ps 暴露）")
		fs.StringVar(&opts.file, "file", "", "从 0600 私有文件读取加入口令")
		fs.StringVar(&opts.role, "role", mesh.RoleAuto, "请求加入角色: auto|entry|exit|relay")
		fs.StringVar(&opts.name, "name", "", "显式请求集群识别编号（如 TW01）")
		fs.BoolVar(&opts.dryRun, "dry-run", false, "仅预览加入参数，不连接控制机或写入文件")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "leave":
		fs.BoolVar(&opts.apply, "apply", false, "执行退群与清理，默认仅预览")
		fs.BoolVar(&opts.force, "force", false, "忽略控制机失联并强制清理本机集群状态")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "history":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出修订历史")
	case "validate", "diff":
		fs.StringVar(&opts.file, "file", "", "ClusterSpec YAML 配置文件路径")
		if subAction == "validate" {
			fs.StringVar(&opts.nodesFile, "nodes", "", "离线模拟节点 YAML 文件路径")
		} else {
			revisionFlag("from", &opts.from)
			revisionFlag("to", &opts.to)
		}
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "apply", "rollback":
		if subAction == "apply" {
			fs.StringVar(&opts.file, "file", "", "ClusterSpec YAML 配置文件路径")
		} else {
			revisionFlag("revision", &opts.revision)
			fs.BoolVar(&opts.apply, "apply", false, "按当前成员和吊销状态执行回滚，默认仅预览")
		}
		fs.BoolVar(&opts.dryRun, "dry-run", false, "预览全网协议派生、上游与订阅切片，不应用")
		fs.BoolVar(&opts.wait, "wait", false, "阻塞等待全网节点收敛与外部 Sub-Store 推送完成")
		fs.StringVar(&opts.timeout, "timeout", "2m", "配合 --wait 使用的收敛超时时间")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "spec show":
		fs.BoolVar(&opts.effective, "effective", false, "显示编译后的生效 NodeSpec / 集群拓扑")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出配置")
	case "spec init-template":
		fs.BoolVar(&opts.secret, "secret", false, "输出 substore.secret.example.yaml 凭据模板")
		fs.StringVar(&opts.out, "output", "", "保存至新文件，默认输出至标准输出")
	case "rollout status":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出全网收敛进度与订阅缺口")
	case "versions", "alerts":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出集群观测结果")
	case "metrics":
		fs.StringVar(&opts.listen, "listen", "", "可选回环地址和端口（如 127.0.0.1:9108），默认仅输出一次")
	case "nodes":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出全网节点列表")
	case "node describe":
		fs.StringVar(&opts.node, "node", "", "目标集群节点编号（也可作为位置参数传入）")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出节点 6 项 Conditions 与关联事件")
	case "node set-role":
		fs.StringVar(&opts.node, "node", "", "目标集群节点编号")
		fs.StringVar(&opts.role, "role", "", "新角色: entry|exit|relay|none")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "node kick", "kick":
		fs.StringVar(&opts.node, "node", "", "要踢出的集群节点编号（也可作为位置参数传入）")
		fs.BoolVar(&opts.apply, "apply", false, "执行踢出节点（吊销证书并移除记录），默认仅预览")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "node prune":
		fs.BoolVar(&opts.apply, "apply", false, "执行清理全部已移除/离线节点记录，默认仅预览")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "events":
		fs.StringVar(&opts.node, "node", "", "按节点编号过滤")
		fs.StringVar(&opts.level, "level", "", "按级别过滤: info|warn|error")
		fs.StringVar(&opts.since, "since", "", "仅显示最近时长内的事件（如 1h、30m）")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出事件流")
	case "status":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出本机集群状态")
	case "policy local":
		fs.BoolVar(&opts.freezeProto, "freeze-protocols", false, "冻结本机协议变更（逃生开关）")
		fs.BoolVar(&opts.unfreezeProto, "unfreeze-protocols", false, "解除本机协议冻结")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出本机策略")
	case "sub set":
		fs.StringVar(&opts.file, "file", "", "0600 私有 substore.secret.yaml 凭据文件")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出导入结果（不含凭据）")
	case "sub test":
		subscriptionFlag("仅测试指定订阅名，默认测试全部启用订阅")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出只读契约检测结果")
	case "sub status":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出各订阅推送与指纹状态")
	case "sub sync":
		subscriptionFlag("仅同步指定订阅名")
		fs.BoolVar(&opts.apply, "apply", false, "执行无损推送，默认仅预览")
		fs.BoolVar(&opts.force, "force", false, "忽略 sub_revision 相同跳过优化，强制推送")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "sub clear":
		fs.BoolVar(&opts.apply, "apply", false, "移除本地 Sub-Store 凭据与推送状态，默认仅预览")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "rotate-exit":
		fs.BoolVar(&opts.apply, "apply", false, "执行轮换本机集群专用出口凭据，默认仅预览")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "revoke":
		fs.StringVar(&opts.node, "node", "", "要吊销的节点编号")
		fs.BoolVar(&opts.apply, "apply", false, "执行证书吊销并全网摘除，默认仅预览")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "_agent":
		fs.StringVar(&opts.socket, "issuer-socket", mesh.DefaultIssuerSocket, "按需根签发器 Unix Socket 路径")
	case "_issuer":
		fs.StringVar(&opts.socket, "socket", mesh.DefaultIssuerSocket, "Unix Socket 监听路径")
		fs.StringVar(&opts.idleTimeout, "idle-timeout", "30s", "空闲退出超时时间")
	default:
		return nil, false
	}
	return fs, true
}

func runMeshCommand(args []string, rt meshRuntime) error {
	if rt.stdout == nil {
		rt.stdout = os.Stdout
	}
	if rt.stdin == nil {
		rt.stdin = os.Stdin
	}
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		_, err := fmt.Fprintln(rt.stdout, meshHelp)
		return err
	}
	if isSingleDashOption(args[0]) {
		return rejectShortOption(args[0])
	}

	// Resolve 1-level or 2-level mesh subcommand.
	twoLevelParents := map[string]bool{
		"token": true, "spec": true, "rollout": true, "node": true, "policy": true, "sub": true,
	}
	subAction := args[0]
	flagArgs := args[1:]
	if twoLevelParents[args[0]] {
		if len(args) < 2 || args[1] == "--help" {
			_, err := fmt.Fprintln(rt.stdout, meshHelp)
			return err
		}
		if isSingleDashOption(args[1]) {
			return rejectShortOption(args[1])
		}
		subAction = args[0] + " " + args[1]
		flagArgs = args[2:]
	}

	var opts meshCLIOptions
	fs, ok := buildMeshFlagSet(subAction, &opts)
	if !ok {
		return errors.New(meshHelp)
	}
	// Allow positional NODE_NAME before flags in `mesh node describe|kick NODE_NAME ...`.
	if (subAction == "node describe" || subAction == "node kick" || subAction == "kick") && len(flagArgs) > 0 && !strings.HasPrefix(flagArgs[0], "-") {
		opts.node = flagArgs[0]
		flagArgs = flagArgs[1:]
	}
	if err := parseLongFlags(fs, flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if (subAction == "node describe" || subAction == "node kick" || subAction == "kick") && opts.node == "" && fs.NArg() == 1 {
		opts.node = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return errors.New("参数无效，请使用子命令 --help 查看说明")
	}

	switch subAction {
	case "validate":
		return rt.cmdValidate(opts)
	case "diff":
		if (opts.file == "" && (opts.from == 0 || opts.to == 0)) || (opts.file != "" && (opts.from != 0 || opts.to != 0)) {
			return errors.New("请指定 --file 或同时指定 --from 和 --to，不能混用")
		}
	case "apply", "rollback":
		if subAction == "rollback" {
			if opts.revision == 0 {
				return errors.New("回滚须指定 --revision")
			}
			if opts.dryRun && opts.apply {
				return errors.New("--dry-run 与 --apply 互斥")
			}
			opts.dryRun = !opts.apply
		} else if opts.file == "" {
			return errors.New("请用 --file 指定 ClusterSpec YAML 文件路径")
		}
		if opts.wait && opts.dryRun {
			return errors.New("预览不能使用 --wait")
		}
		var explicitTimeout bool
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "timeout" {
				explicitTimeout = true
			}
		})
		if d, err := time.ParseDuration(opts.timeout); err != nil || d <= 0 || (explicitTimeout && !opts.wait) {
			return errors.New("--timeout 仅可与 --wait 一起使用，须为正时长")
		}
	}

	// `mesh spec init-template` works anywhere without root/RHEL.
	if subAction == "spec init-template" {
		content := mesh.ClusterExampleYAML
		mode := os.FileMode(0644)
		if opts.secret {
			content = mesh.SubStoreSecretExampleYAML
			mode = 0600
		}
		if opts.out == "" {
			_, err := io.WriteString(rt.stdout, content)
			return err
		}
		if err := os.MkdirAll(filepath.Dir(opts.out), 0700); err != nil {
			return fmt.Errorf("创建模板目录失败，%w", err)
		}
		return writeAtomic(opts.out, []byte(content), mode, false)
	}

	if rt.statePath == "" {
		rt.statePath = defaultState
	}
	if !rt.skipPlatform && subAction != "_agent" {
		if err := checkPlatform(); err != nil {
			return err
		}
		if err := preparePath(rt.statePath, true); err != nil {
			return err
		}
	}

	if subAction == "node set-role" || (opts.apply && slices.Contains([]string{"node kick", "kick", "node prune", "revoke", "sub sync", "leave", "rotate-exit", "sub clear"}, subAction)) || subAction == "sub set" {
		unlock, err := rt.lockControlMutation()
		if err != nil {
			return err
		}
		defer unlock()
	}
	switch subAction {
	case "init":
		return rt.cmdInit(opts)
	case "token create":
		return rt.cmdTokenCreate(opts)
	case "token list":
		return rt.cmdTokenList(opts)
	case "token revoke":
		return rt.cmdTokenRevoke(opts)
	case "join":
		return rt.cmdJoin(opts)
	case "leave":
		return rt.cmdLeave(opts)
	case "apply", "rollback", "diff":
		return rt.cmdSpecChange(subAction, opts)
	case "history":
		return rt.cmdHistory(opts)
	case "spec show":
		return rt.cmdSpecShow(opts)
	case "rollout status":
		return rt.cmdRolloutStatus(opts)
	case "versions", "alerts", "metrics":
		return rt.runObserver(subAction, opts)
	case "nodes":
		return rt.cmdNodes(opts)
	case "node describe":
		return rt.cmdNodeDescribe(opts)
	case "node set-role":
		return rt.cmdNodeSetRole(opts)
	case "node kick", "kick":
		return rt.cmdNodeKick(opts)
	case "node prune":
		return rt.cmdNodePrune(opts)
	case "events":
		return rt.cmdEvents(opts)
	case "status":
		return rt.cmdStatus(opts)
	case "policy local":
		return rt.cmdPolicyLocal(opts)
	case "sub set":
		return rt.cmdSubSet(opts)
	case "sub test", "sub sync":
		return rt.runSelectedSubscriptions(subAction, opts)
	case "sub status":
		return rt.cmdSubStatus(opts)
	case "sub clear":
		return rt.cmdSubClear(opts)
	case "rotate-exit":
		return rt.cmdRotateExit(opts)
	case "revoke":
		return rt.cmdRevoke(opts)
	case "_agent":
		return rt.cmdRunAgent(opts)
	case "_issuer":
		return rt.cmdRunIssuer(opts)
	default:
		return errors.New(meshHelp)
	}
}

func (rt meshRuntime) meshDir() string {
	return meshDirForState(rt.statePath)
}

// meshOpOutcome is the structured reliability/security status included in
// mutating control-plane and lifecycle operations (SEC-04 / SEC-08).
type meshOpOutcome struct {
	LocalCommitted      bool     `json:"local_committed"`
	ServiceHealthy      bool     `json:"service_healthy"`
	PermissionsVerified bool     `json:"permissions_verified"`
	ClusterConverged    bool     `json:"cluster_converged"`
	SubscriptionSynced  bool     `json:"subscription_synced"`
	PartialFailure      bool     `json:"partial_failure"`
	Errors              []string `json:"errors,omitempty"`
}

func rolloutSubscriptionsSynced(r mesh.RolloutSummary) bool {
	for _, sub := range r.Subscriptions {
		if sub.Enabled && !sub.Synced {
			return false
		}
	}
	return true
}

// withControlPlaneDaemonPaused stops xrayctl-mesh.service before mutating
// control-plane cluster_state.json from CLI and restarts it right afterward.
// Unlike earlier fire-and-forget cleanup, every ownership, restart, and
// loopback listener verification failure is explicitly propagated to the caller.
func (rt meshRuntime) withControlPlaneDaemonPaused(ctrlPort int, fn func() error) (retErr error) {
	_, _, fnErr, postErr := rt.runWithControlPlaneDaemonPaused(ctrlPort, fn)
	return errors.Join(fnErr, postErr)
}

func (rt meshRuntime) runWithControlPlaneDaemonPaused(ctrlPort int, fn func() error) (serviceHealthy bool, permsVerified bool, fnErr error, postErr error) {
	if rt.systemd.ctl == nil {
		fnErr = fn()
		if pErr := fixMeshOwnership(rt.meshDir()); pErr != nil {
			postErr = errors.Join(postErr, fmt.Errorf("校验集群目录权限失败：%w", pErr))
			return true, false, fnErr, postErr
		}
		return true, true, fnErr, nil
	}
	if err := rt.systemd.stopAgent(); err != nil {
		return false, false, fmt.Errorf("暂停 %s 失败，为避免并发写回状态已中止操作：%w", meshAgentUnit, err), nil
	}
	fnErr = fn()
	permsVerified = true
	if pErr := fixMeshOwnership(rt.meshDir()); pErr != nil {
		permsVerified = false
		postErr = errors.Join(postErr, fmt.Errorf("修复集群目录属主与权限失败：%w", pErr))
	}
	serviceHealthy = true
	if startErr := rt.systemd.startAgent(); startErr != nil {
		serviceHealthy = false
		postErr = errors.Join(postErr, fmt.Errorf("重新启动 %s 失败：%w", meshAgentUnit, startErr))
	} else if ctrlPort > 0 {
		if listenErr := verifyControlPlaneListening(ctrlPort, 5*time.Second); listenErr != nil {
			serviceHealthy = false
			postErr = errors.Join(postErr, fmt.Errorf("控制面监听复核失败：%w", listenErr))
		}
	}
	return serviceHealthy, permsVerified, fnErr, postErr
}

// --- mesh init ---

// resolveControlPlaneHost resolves the direct public IPv4 address for the
// control plane endpoint (explicit override -> existing public IPv4 ->
// auto-detected public IPv4 -> fallback).
func (rt meshRuntime) resolveControlPlaneHost(explicit, fallback string) (string, error) {
	if explicit != "" {
		addr, err := address(explicit)
		if err != nil {
			return "", fmt.Errorf("--control-host 无效，%w", err)
		}
		return addr, nil
	}
	if probe.IsPublicIPv4(fallback) {
		return fallback, nil
	}
	if rt.detectPublicIP != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		ip, err := rt.detectPublicIP(ctx)
		cancel()
		if err == nil && probe.IsPublicIPv4(ip) {
			return ip, nil
		}
	}
	return fallback, nil
}

func (rt meshRuntime) cmdInit(opts meshCLIOptions) error {
	role := strings.ToLower(strings.TrimSpace(opts.role))
	if !mesh.ValidNodeRole(role) {
		return fmt.Errorf("无效角色 %q（支持 entry|exit|relay|none）", role)
	}
	s, err := load(rt.statePath)
	if err != nil {
		return err
	}
	if s.Revision == "" {
		return errors.New("请先使用 xrayctl up --auto-sni --tag <地区> 部署基础 VLESS 节点，再执行 mesh init")
	}
	current, err := readNode(filepath.Dir(rt.statePath), s.Revision)
	if err != nil {
		return err
	}
	meshDir := rt.meshDir()
	if _, err := os.Stat(filepath.Join(meshDir, "agent", "identity.json")); err == nil {
		return errors.New("本机已在集群中，如需重建请先执行 xrayctl mesh leave --apply")
	}

	reg, hintNum, auxTags := mesh.ExtractRegionAndTags(current.tagList())
	nextSeq := map[string]int{}
	usedNames := map[string]bool{}
	nodeName, _, err := mesh.AllocateNodeName(opts.name, reg, hintNum, usedNames, nextSeq)
	if err != nil {
		return err
	}
	controlHost, err := rt.resolveControlPlaneHost(opts.controlHost, current.Host)
	if err != nil {
		return err
	}
	if opts.dryRun {
		view := object{
			"dry_run":      true,
			"action":       "mesh_init",
			"node_name":    nodeName,
			"region":       reg,
			"tags":         auxTags,
			"role":         role,
			"host":         current.Host,
			"control_host": controlHost,
			"port":         current.Port,
			"no_proxy":     role == mesh.RoleNone,
			"single_ready": role != mesh.RoleNone,
		}
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(view))
			return err
		}
		_, err = fmt.Fprintf(rt.stdout, "预览 · 初始化控制机 · 编号 %s · 地区 %s · 角色 %s\n控制机公网入口 %s:%d/TCP · Control-over-REALITY 零新增公网端口\n", nodeName, reg, role, controlHost, current.Port)
		return err
	}

	if err := ensureMeshUserAndDirs(meshDir); err != nil {
		return err
	}
	ca, err := mesh.GenerateClusterCA()
	if err != nil {
		return err
	}
	pub, _, keyPEM, nodeID, err := mesh.GenerateNodeKeyPair()
	if err != nil {
		return err
	}
	clientCert, certExp, err := mesh.IssueNodeCertificate(ca, pub, nodeID, nodeName, role, mesh.CertValidity)
	if err != nil {
		return err
	}
	ctrlPort, err := pickLoopbackPort()
	if err != nil {
		return err
	}
	ctrlUUID, err := randomUUIDv4()
	if err != nil {
		return err
	}
	var exitUUID, exitHy2Auth string
	if mesh.CanProvideExit(role) {
		exitUUID, err = randomUUIDv4()
		if err != nil {
			return err
		}
		if current.Hy2 != nil {
			exitHy2Auth, err = randomHy2Secret()
			if err != nil {
				return err
			}
		}
	}

	meshCfg := &meshNodeConfig{
		ClusterID:   ca.ClusterID,
		NodeID:      nodeID,
		NodeName:    nodeName,
		Role:        role,
		ControlPort: ctrlPort,
		ControlUUID: ctrlUUID,
		ExitUUID:    exitUUID,
		ExitHy2Auth: exitHy2Auth,
		NoProxy:     role == mesh.RoleNone,
	}
	updated, err := rt.dep.up(request{
		options:    options{path: rt.statePath},
		meshConfig: meshCfg,
		meshSync:   true,
	})
	if err != nil {
		return fmt.Errorf("更新控制机 Xray 配置失败，%w", err)
	}
	pubKey, err := updated.publicKey()
	if err != nil {
		return err
	}
	cpEndpoint := mesh.ControlPlaneEndpoint{
		Host:        controlHost,
		Port:        updated.Port,
		SNI:         updated.SNI,
		PublicKey:   pubKey,
		ShortID:     updated.ShortID,
		ControlUUID: ctrlUUID,
		CACertHash:  ca.CACertHash,
		ControlPort: ctrlPort,
	}

	now := time.Now().UTC()
	if err := mesh.WriteFileAtomic(filepath.Join(meshDir, "ca.key.json"), mesh.MarshalPrettyJSON(ca), 0600); err != nil {
		return err
	}
	keys, err := mesh.InitControlKeys(meshDir, ca)
	if err != nil {
		return err
	}
	if err := mesh.SaveTokenStore(filepath.Join(meshDir, "tokens.json"), mesh.TokenStore{}); err != nil {
		return err
	}
	if err := mesh.InitRevokedStore(filepath.Join(meshDir, "revoked.json")); err != nil {
		return err
	}
	agentID := mesh.AgentIdentity{
		ClusterID:      ca.ClusterID,
		NodeID:         nodeID,
		NodeName:       nodeName,
		Role:           role,
		IsControlPlane: true,
		ControlPlanes:  []mesh.ControlPlaneEndpoint{cpEndpoint},
		PrivateKeyPEM:  keyPEM,
		ClientCertPEM:  clientCert,
		CACertPEM:      ca.CertPEM,
		JoinedAt:       now,
	}
	if err := mesh.SaveAgentIdentity(meshDir, agentID); err != nil {
		return err
	}
	if err := mesh.SaveRootTrust(meshDir, mesh.RootTrust{
		ControlKeysReady: true,
		ClusterID:        ca.ClusterID,
		NodeID:           nodeID,
		NodeName:         nodeName,
		IsControlPlane:   true,
		CACertPEM:        ca.CertPEM,
		SavedAt:          now,
	}); err != nil {
		return err
	}

	directPolicy := ""
	if role != mesh.RoleNone {
		directPolicy = "allow"
	}
	defaultSpec := mesh.NodeSpec{
		ClusterID:     ca.ClusterID,
		NodeID:        nodeID,
		NodeName:      nodeName,
		Role:          role,
		DesiredGen:    0,
		ControlPlanes: []mesh.ControlPlaneEndpoint{cpEndpoint},
		Maintenance:   mesh.DefaultMaintenanceConfig(),
		AllowDirect:   role != mesh.RoleNone,
		DirectPolicy:  directPolicy,
		NoProxy:       role == mesh.RoleNone,
		ExposeExit:    mesh.CanProvideExit(role),
	}
	defaultSpec.DesiredHash = defaultSpec.ComputeHash()
	if err := mesh.SignNodeSpec(&defaultSpec, keys.SpecCert, keys.SpecKey); err != nil {
		return fmt.Errorf("签名初始控制机 NodeSpec 失败，%w", err)
	}
	if err := mesh.SaveAgentSpec(meshDir, defaultSpec); err != nil {
		return err
	}

	selfStatus := buildNodeStatus(updated, s.version(), agentID, defaultSpec, 0, defaultSpec.DesiredHash, mesh.PhaseConverged, "converged", "", nil, 0, false, true, "", now)
	if err := mesh.SaveAgentStatus(meshDir, selfStatus); err != nil {
		return err
	}

	usedNames[nodeName] = true
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, &mesh.RootIssuer{MeshDir: meshDir})
	if err != nil {
		return err
	}
	if err := cpSrv.InitState(mesh.ClusterState{
		ClusterID:     ca.ClusterID,
		ControlPlanes: []mesh.ControlPlaneEndpoint{cpEndpoint},
		NextSeq:       nextSeq,
		UsedNames:     usedNames,
		Nodes: map[string]mesh.ClusterNodeRecord{
			nodeID: {
				NodeID:         nodeID,
				NodeName:       nodeName,
				Region:         reg,
				Tags:           auxTags,
				Role:           role,
				IsControlPlane: true,
				LeaseState:     mesh.LeaseReady,
				JoinedAt:       now,
				LastHeartbeat:  now,
				StateGen:       1,
				Status:         selfStatus,
				DesiredSpec:    defaultSpec,
			},
		},
	}); err != nil {
		return err
	}

	evLog := mesh.NewEventLog(filepath.Join(meshDir, "events.jsonl"))
	_ = evLog.Append(mesh.Event{
		Timestamp: now, Level: "info", Type: "ClusterInitialized",
		NodeID: nodeID, NodeName: nodeName,
		Message: fmt.Sprintf("控制机 %s (cluster=%s, role=%s) 初始化完成", nodeName, ca.ClusterID, role),
	})

	// Ensure _xrayctl-mesh can read/write its agent files BEFORE starting xrayctl-mesh.service.
	if err := fixMeshOwnership(meshDir); err != nil {
		return err
	}
	if err := rt.systemd.installUnits(true); err != nil {
		return err
	}
	if rt.systemd.ctl != nil {
		if err := verifyControlPlaneListening(ctrlPort, 5*time.Second); err != nil {
			return err
		}
	}

	outObj := object{
		"cluster_id":      ca.ClusterID,
		"node_id":         nodeID,
		"node_name":       nodeName,
		"host":            updated.Host,
		"region":          reg,
		"role":            role,
		"control_host":    controlHost,
		"control_port":    ctrlPort,
		"ca_cert_hash":    ca.CACertHash,
		"cert_expires_at": certExp.Format(time.RFC3339),
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(outObj))
		return err
	}
	_, err = fmt.Fprintf(rt.stdout, "集群控制面已初始化 · ClusterID %s · 节点 %s (角色 %s)\n控制机公网入口 %s:%d/TCP → 本地回环 127.0.0.1:%d (Control-over-REALITY · 零新增公网端口)\n下一步: 使用 xrayctl mesh apply --file cluster.yaml 编排订阅，或 xrayctl mesh token create --print-join-command 纳管其余节点。\n",
		ca.ClusterID, nodeName, role, controlHost, updated.Port, ctrlPort)
	return err
}

// --- mesh token create / list / revoke ---

func (rt meshRuntime) requireControlPlane() (mesh.AgentIdentity, mesh.ClusterCA, error) {
	meshDir := rt.meshDir()
	// SEC-03: Fail closed on missing/corrupt/untrusted root_trust.json — never
	// fall back to _xrayctl-mesh-writable agent/identity.json for control-plane authorization.
	trust, err := mesh.LoadRootTrust(meshDir)
	if err != nil {
		if errors.Is(err, mesh.ErrRootTrustMissing) {
			return mesh.AgentIdentity{}, mesh.ClusterCA{}, fmt.Errorf("该命令仅可在集群控制机上执行（%w）", err)
		}
		return mesh.AgentIdentity{}, mesh.ClusterCA{}, fmt.Errorf("控制机根信任校验失败，拒绝执行管理命令：%w", err)
	}
	if !trust.IsControlPlane {
		return mesh.AgentIdentity{}, mesh.ClusterCA{}, errors.New("该命令仅可在集群控制机上执行（请先运行 mesh init）")
	}
	id, err := mesh.LoadAgentIdentity(meshDir)
	if err != nil {
		return mesh.AgentIdentity{}, mesh.ClusterCA{}, errors.New("该命令仅可在集群控制机上执行（请先运行 mesh init）")
	}
	id.IsControlPlane = trust.IsControlPlane
	id.ClusterID = trust.ClusterID
	id.NodeID = trust.NodeID
	if trust.NodeName != "" {
		id.NodeName = trust.NodeName
	}
	id.CACertPEM = trust.CACertPEM
	raw, err := mesh.ReadPrivateFileSafe(filepath.Join(meshDir, "ca.key.json"), mesh.MaxMeshStateFileSize)
	if err != nil {
		return mesh.AgentIdentity{}, mesh.ClusterCA{}, fmt.Errorf("无法读取 Cluster CA，%w", err)
	}
	var ca mesh.ClusterCA
	if err := json.Unmarshal(raw, &ca); err != nil {
		return mesh.AgentIdentity{}, mesh.ClusterCA{}, err
	}
	return id, ca, nil
}

func (rt meshRuntime) cmdTokenCreate(opts meshCLIOptions) error {
	id, ca, err := rt.requireControlPlane()
	if err != nil {
		return err
	}
	if len(id.ControlPlanes) == 0 {
		return errors.New("控制机缺少隧道入口信息")
	}
	ttl, err := time.ParseDuration(opts.ttl)
	if err != nil {
		return fmt.Errorf("无效的 --ttl %q，%w", opts.ttl, err)
	}
	var roles []string
	for _, r := range strings.Split(opts.role, ",") {
		r = strings.TrimSpace(r)
		if r != "" {
			roles = append(roles, r)
		}
	}
	tokensPath := filepath.Join(rt.meshDir(), "tokens.json")
	now := time.Now().UTC()
	var plainTok string
	var rec mesh.TokenRecord
	if err := mesh.UpdateTokenStore(tokensPath, func(store *mesh.TokenStore) error {
		var cErr error
		plainTok, rec, cErr = store.CreateToken(roles, opts.name, ttl, opts.uses, now)
		return cErr
	}); err != nil {
		return err
	}

	cp := id.ControlPlanes[0]
	// Ensure control plane endpoint always advertises its direct public IPv4 address.
	if !probe.IsPublicIPv4(cp.Host) {
		if detected, rErr := rt.resolveControlPlaneHost("", cp.Host); rErr == nil && probe.IsPublicIPv4(detected) {
			cp.Host = detected
			id.ControlPlanes[0].Host = detected
			_ = mesh.SaveAgentIdentity(rt.meshDir(), id)
			if cpSrv, sErr := mesh.NewControlPlaneServer(rt.meshDir(), nil); sErr == nil {
				st := cpSrv.StateSnapshot()
				if len(st.ControlPlanes) > 0 {
					st.ControlPlanes[0].Host = detected
					_ = cpSrv.InitState(st)
				}
			}
		}
	}
	// Self-heal mesh directory permissions & ensure control-plane listener and
	// root issuer socket are alive before issuing join tokens.
	if err := fixMeshOwnership(rt.meshDir()); err != nil {
		return fmt.Errorf("校验集群目录权限失败：%w", err)
	}
	if rt.systemd.ctl != nil && cp.ControlPort > 0 {
		_, sockErr := os.Stat(rt.issuerSocket)
		if err := verifyControlPlaneListening(cp.ControlPort, 600*time.Millisecond); err != nil || sockErr != nil {
			if iErr := rt.systemd.installUnits(true); iErr != nil {
				return fmt.Errorf("恢复控制面服务单元失败：%w", iErr)
			}
			if err := verifyControlPlaneListening(cp.ControlPort, 5*time.Second); err != nil {
				return err
			}
		}
	}

	roleHint := mesh.RoleAuto
	if len(rec.AllowedRoles) == 1 {
		roleHint = rec.AllowedRoles[0]
	}
	joinURI, err := mesh.EncodeJoinToken(mesh.JoinPayload{
		Version:     1,
		Endpoint:    net.JoinHostPort(cp.Host, strconv.Itoa(cp.Port)),
		SNI:         cp.SNI,
		PublicKey:   cp.PublicKey,
		ShortID:     cp.ShortID,
		ControlUUID: cp.ControlUUID,
		CACertHash:  ca.CACertHash,
		Token:       plainTok,
		Role:        roleHint,
		NodeName:    rec.NodeName,
	})
	if err != nil {
		return err
	}
	joinCmd := mesh.FormatJoinCommand(joinURI, roleHint, rec.NodeName)
	const secretWarn = "警告：输出包含明文入群口令，切勿记录到 CI、自动化日志或公共终端；自动化场景请使用 --output 写入 0600 私有文件"

	if opts.out != "" {
		if err := writeAtomic(opts.out, []byte(joinURI+"\n"), 0600, false); err != nil {
			return err
		}
	}
	if opts.jsonOutput {
		payload := object{
			"id":            rec.ID,
			"allowed_roles": rec.AllowedRoles,
			"node_name":     rec.NodeName,
			"expires_at":    rec.ExpiresAt.Format(time.RFC3339),
			"max_uses":      rec.MaxUses,
			"out_file":      opts.out,
		}
		// SEC-06: When writing the token to a private 0600 file via --output,
		// NEVER echo the raw secret or token-bearing command to stdout unless
		// --show-secret is explicitly requested.
		if opts.out != "" && !opts.showSecret {
			payload["secret_redacted"] = true
		} else {
			payload["join_token"] = joinURI
			payload["join_command"] = joinCmd
			payload["secret_redacted"] = false
			payload["warning"] = secretWarn
		}
		_, err = rt.stdout.Write(asJSON(payload))
		return err
	}
	if opts.out != "" && !opts.showSecret {
		if opts.printJoinCommand {
			var cmdArgs []string
			cmdArgs = append(cmdArgs, "xrayctl", "mesh", "join", "--file", opts.out)
			if roleHint != "" && roleHint != mesh.RoleAuto {
				cmdArgs = append(cmdArgs, "--role", roleHint)
			}
			if rec.NodeName != "" {
				cmdArgs = append(cmdArgs, "--name", rec.NodeName)
			}
			_, err = fmt.Fprintf(rt.stdout, "# 令牌已保存至 %s (0600) · ID: %s · 角色边界: %s · 有效期至: %s · 次数: %d\n%s\n",
				opts.out, rec.ID, strings.Join(rec.AllowedRoles, ","), rec.ExpiresAt.Format(time.RFC3339), rec.MaxUses, strings.Join(cmdArgs, " "))
			return err
		}
		_, err = fmt.Fprintf(rt.stdout, "加入口令已保存至 %s (0600) · ID %s · 有效期至 %s · 次数 %d\n", opts.out, rec.ID, rec.ExpiresAt.Format(time.RFC3339), rec.MaxUses)
		return err
	}
	if opts.printJoinCommand {
		_, err = fmt.Fprintf(rt.stdout, "# %s\n# 令牌 ID: %s · 角色边界: %s · 有效期至: %s · 次数: %d\n%s",
			secretWarn, rec.ID, strings.Join(rec.AllowedRoles, ","), rec.ExpiresAt.Format(time.RFC3339), rec.MaxUses, joinCmd)
		return err
	}
	_, err = fmt.Fprintf(rt.stdout, "%s\n令牌 ID: %s · 角色: %s · 有效期至: %s · 次数: %d\n%s\n提示: 加 --print-join-command 可输出可直接复制粘贴的加入命令，或用 --output 保存至 0600 文件。\n",
		secretWarn, rec.ID, strings.Join(rec.AllowedRoles, ","), rec.ExpiresAt.Format(time.RFC3339), rec.MaxUses, joinURI)
	return err
}

func (rt meshRuntime) cmdTokenList(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	store, err := mesh.LoadTokenStore(filepath.Join(rt.meshDir(), "tokens.json"))
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	views := make([]mesh.TokenPublicView, 0, len(store.Tokens))
	for _, rec := range store.Tokens {
		views = append(views, rec.PublicView(now))
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(views))
		return err
	}
	if len(views) == 0 {
		_, err = fmt.Fprintln(rt.stdout, "没有加入口令记录")
		return err
	}
	for _, v := range views {
		_, err = fmt.Fprintf(rt.stdout, "%s · 状态 %s · 角色 %s · 已用 %d/%d · 到期 %s\n",
			v.ID, v.Status, strings.Join(v.AllowedRoles, ","), v.UsedCount, v.MaxUses, v.ExpiresAt.Format(time.RFC3339))
		if err != nil {
			return err
		}
	}
	return nil
}

func (rt meshRuntime) cmdTokenRevoke(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	if opts.id == "" {
		return errors.New("请用 --id 指定要作废的令牌 ID")
	}
	tokensPath := filepath.Join(rt.meshDir(), "tokens.json")
	if err := mesh.UpdateTokenStore(tokensPath, func(store *mesh.TokenStore) error {
		return store.RevokeToken(opts.id)
	}); err != nil {
		return err
	}
	if opts.jsonOutput {
		_, err := rt.stdout.Write(asJSON(object{"revoked": true, "id": opts.id}))
		return err
	}
	_, err := fmt.Fprintf(rt.stdout, "已作废令牌 %s\n", opts.id)
	return err
}

// --- mesh join ---

func (rt meshRuntime) cmdJoin(opts meshCLIOptions) error {
	if opts.tokenStdin == (opts.file != "") {
		return errors.New("请通过 --token-stdin 或 --file 二选一提供加入口令")
	}
	var rawToken string
	if opts.tokenStdin {
		data, err := io.ReadAll(io.LimitReader(rt.stdin, 16<<10))
		if err != nil {
			return err
		}
		rawToken = string(data)
	} else {
		var err error
		rawToken, err = readUpstream(opts.file)
		if err != nil {
			return fmt.Errorf("加入口令文件须为仅所有者可读写的普通文件 (0600)，%w", err)
		}
	}
	payload, err := mesh.DecodeJoinToken(rawToken)
	if err != nil {
		return err
	}

	s, err := load(rt.statePath)
	if err != nil {
		return err
	}
	if s.Revision == "" {
		return errors.New("请先使用 xrayctl up --auto-sni --tag <地区> 初始化本机基础 VLESS 节点，再执行 mesh join")
	}
	current, err := readNode(filepath.Dir(rt.statePath), s.Revision)
	if err != nil {
		return err
	}
	meshDir := rt.meshDir()
	if _, err := os.Stat(filepath.Join(meshDir, "agent", "identity.json")); err == nil {
		return errors.New("本机已在集群中，请先执行 xrayctl mesh leave --apply")
	}

	reg, hintNum, auxTags := mesh.ExtractRegionAndTags(current.tagList())
	reqRole := strings.ToLower(strings.TrimSpace(opts.role))
	if reqRole == "" {
		reqRole = payload.Role
	}
	if reqRole == "" {
		reqRole = mesh.RoleAuto
	}
	if opts.dryRun {
		view := object{
			"dry_run":         true,
			"control_plane":   payload.Endpoint,
			"ca_cert_hash":    payload.FullCACertHash(),
			"requested_role":  reqRole,
			"requested_name":  opts.name,
			"detected_region": reg,
			"detected_tags":   auxTags,
		}
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(view))
			return err
		}
		_, err = fmt.Fprintf(rt.stdout, "预览 · 加入集群 · 控制机 %s · 请求角色 %s · 识别地区 %s\n", payload.Endpoint, reqRole, reg)
		return err
	}

	cpHost, cpPortStr, err := net.SplitHostPort(payload.Endpoint)
	if err != nil {
		return err
	}
	cpPort, err := strconv.Atoi(cpPortStr)
	if err != nil || cpPort < 1 || cpPort > 65535 {
		return errors.New("加入口令中的控制机端口无效")
	}
	cpEP := mesh.ControlPlaneEndpoint{
		Host:        cpHost,
		Port:        cpPort,
		SNI:         payload.SNI,
		PublicKey:   payload.PublicKey,
		ShortID:     payload.ShortID,
		ControlUUID: payload.ControlUUID,
		CACertHash:  payload.FullCACertHash(),
	}

	_, priv, keyPEM, nodeID, err := mesh.GenerateNodeKeyPair()
	if err != nil {
		return err
	}
	csrPEM, err := mesh.CreateNodeCSR(priv, nodeID, opts.name, reqRole)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dial, cleanupDial, err := rt.dialControlPlane(ctx, cpEP)
	if err != nil {
		return err
	}
	defer cleanupDial()

	bootClient, err := mesh.NewBootstrapClient(payload.FullCACertHash(), dial)
	if err != nil {
		return err
	}
	defer bootClient.Close()

	pubKey, _ := current.publicKey()
	resp, err := bootClient.Bootstrap(ctx, mesh.BootstrapRequest{
		Token:         payload.Token,
		CSRPEM:        csrPEM,
		RequestedRole: reqRole,
		RequestedName: opts.name,
		Region:        reg,
		HintNum:       hintNum,
		Tags:          auxTags,
		Host:          current.Host,
		Port:          current.Port,
		SNI:           current.SNI,
		PublicKey:     pubKey,
		ShortID:       current.ShortID,
	})
	if err != nil {
		hint := ""
		if strings.Contains(err.Error(), "EOF") || strings.Contains(err.Error(), "connection refused") {
			hint = "（请确认控制机 xrayctl-mesh.service 与 xrayctl.service 均运行正常、公网端口已放行，且控制机地址为直连公网 IPv4）"
		}
		return fmt.Errorf("TLS Bootstrapping 加入集群失败，%w%s", err, hint)
	}

	now := time.Now().UTC()
	// SEC-03: Cryptographically verify control-plane signature & identity binding
	// of the initial NodeSpec before persisting local trust/state.
	if resp.NodeID != nodeID || resp.Spec.ClusterID != resp.ClusterID || resp.Spec.NodeID != resp.NodeID ||
		resp.Spec.NodeName != resp.NodeName || resp.Spec.Role != resp.Role {
		return errors.New("控制机返回的初始 NodeSpec 身份与入群响应不匹配，已拒绝写入")
	}
	if err := mesh.VerifyNodeSpecSignature(resp.Spec, resp.CACertPEM, now); err != nil {
		return fmt.Errorf("控制机返回的初始 NodeSpec 未通过签名验证，已拒绝入群：%w", err)
	}
	if err := ensureMeshUserAndDirs(meshDir); err != nil {
		return err
	}
	agentID := mesh.AgentIdentity{
		ClusterID:     resp.ClusterID,
		NodeID:        resp.NodeID,
		NodeName:      resp.NodeName,
		Role:          resp.Role,
		ControlPlanes: []mesh.ControlPlaneEndpoint{cpEP},
		PrivateKeyPEM: keyPEM,
		ClientCertPEM: resp.ClientCertPEM,
		CACertPEM:     resp.CACertPEM,
		JoinedAt:      now,
	}
	if err := mesh.SaveAgentIdentity(meshDir, agentID); err != nil {
		return err
	}
	if err := mesh.SaveRootTrust(meshDir, mesh.RootTrust{
		ClusterID:      resp.ClusterID,
		NodeID:         resp.NodeID,
		NodeName:       resp.NodeName,
		IsControlPlane: false,
		CACertPEM:      resp.CACertPEM,
		SavedAt:        now,
	}); err != nil {
		return err
	}
	if err := mesh.SaveAgentSpec(meshDir, resp.Spec); err != nil {
		return err
	}
	if err := fixMeshOwnership(meshDir); err != nil {
		return fmt.Errorf("设置集群目录权限失败，%w", err)
	}

	// Reconcile local node immediately (assigns NodeName, ExitUUID, unified naming, and initial spec).
	syncRes, syncErr := rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
	if syncErr != nil {
		return fmt.Errorf("入群后首次本地协调失败，%w", syncErr)
	}

	// Send immediate verified heartbeat back to control plane so control plane receives ExitEndpoints & PublishedRoutes!
	initialHeartbeatOK := false
	var initialHeartbeatErr string
	mClient, err := mesh.NewMTLSClient(resp.ClientCertPEM, keyPEM, resp.CACertPEM, dial)
	if err != nil {
		initialHeartbeatErr = mesh.SanitizeMessage(err.Error())
	} else {
		defer mClient.Close()
		st, loadErr := mesh.LoadAgentStatus(meshDir)
		if loadErr != nil {
			initialHeartbeatErr = mesh.SanitizeMessage(loadErr.Error())
		} else if hbResp, hbErr := mClient.Heartbeat(ctx, mesh.HeartbeatRequest{Status: st}); hbErr != nil {
			initialHeartbeatErr = mesh.SanitizeMessage(hbErr.Error())
		} else if hbResp.Spec.ClusterID != resp.ClusterID || hbResp.Spec.NodeID != nodeID || hbResp.Spec.NodeName != resp.NodeName {
			initialHeartbeatErr = "首次心跳返回的节点目标身份不匹配"
		} else if err := mesh.VerifyNodeSpecSignature(hbResp.Spec, resp.CACertPEM, time.Now().UTC()); err != nil {
			initialHeartbeatErr = mesh.SanitizeMessage(err.Error())
		} else if err := mesh.SaveAgentSpec(meshDir, hbResp.Spec); err != nil {
			initialHeartbeatErr = mesh.SanitizeMessage(err.Error())
		} else {
			initialHeartbeatOK = true
		}
	}

	if err := fixMeshOwnership(meshDir); err != nil {
		return fmt.Errorf("校验集群目录权限失败，%w", err)
	}
	if err := rt.systemd.installUnits(false); err != nil {
		return err
	}

	outObj := object{
		"cluster_id":           resp.ClusterID,
		"node_id":              resp.NodeID,
		"node_name":            resp.NodeName,
		"host":                 current.Host,
		"name_adjusted":        resp.NameAdjusted,
		"role":                 resp.Role,
		"region":               reg,
		"cert_expires_at":      resp.CertExpiresAt.Format(time.RFC3339),
		"sync_phase":           syncRes.Phase,
		"egress_mode":          syncRes.EgressMode,
		"applied_gen":          syncRes.AppliedGen,
		"initial_heartbeat_ok": initialHeartbeatOK,
	}
	if initialHeartbeatErr != "" {
		outObj["initial_heartbeat_warning"] = initialHeartbeatErr
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(outObj))
		return err
	}
	_, err = fmt.Fprintf(rt.stdout, "已加入集群 %s · 节点编号 %s (公网 IP %s · 角色 %s · 地区 %s)\n已安装并启动 %s 与自动协调单元 · 当前收敛状态 %s\n",
		resp.ClusterID, resp.NodeName, current.Host, resp.Role, reg, meshAgentUnit, syncRes.Phase)
	return err
}

func (rt meshRuntime) dialControlPlane(ctx context.Context, ep mesh.ControlPlaneEndpoint) (mesh.DialFunc, func(), error) {
	if rt.dialOverride != nil {
		return rt.dialOverride(ep)
	}
	if ep.ControlPort > 0 {
		addr := fmt.Sprintf("127.0.0.1:%d", ep.ControlPort)
		return func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp4", addr)
		}, func() {}, nil
	}
	tunnel, err := startRealityTunnel(ctx, corePath, ep)
	if err != nil {
		return nil, nil, err
	}
	return tunnel.DialContext, tunnel.Close, nil
}

// --- mesh leave (transactional, SEC-04) ---

type leaveTransaction struct {
	ClusterID          string    `json:"cluster_id"`
	NodeID             string    `json:"node_id"`
	NodeName           string    `json:"node_name"`
	IsControlPlane     bool      `json:"is_control_plane"`
	Forced             bool      `json:"forced,omitempty"`
	StartedAt          time.Time `json:"started_at"`
	UpdatedAt          time.Time `json:"updated_at"`
	Stage              string    `json:"stage"` // backup_created | standalone_restored | units_removed | committed
	BackupDir          string    `json:"backup_dir"`
	PreLeaveRevision   string    `json:"pre_leave_revision,omitempty"`
	StandaloneRevision string    `json:"standalone_revision,omitempty"`
	LastError          string    `json:"last_error,omitempty"`
}

func leaveTxPath(statePath string) string {
	return filepath.Join(filepath.Dir(statePath), "mesh-leave.pending")
}

func loadLeaveTx(statePath string) (leaveTransaction, bool, error) {
	data, err := mesh.ReadPrivateFileSafe(leaveTxPath(statePath), mesh.MaxMeshStateFileSize)
	if os.IsNotExist(err) {
		return leaveTransaction{}, false, nil
	}
	if err != nil {
		return leaveTransaction{}, false, err
	}
	var tx leaveTransaction
	if err := json.Unmarshal(data, &tx); err != nil {
		return leaveTransaction{}, false, fmt.Errorf("退群事务文件损坏，%w", err)
	}
	return tx, true, nil
}

func saveLeaveTx(statePath string, tx leaveTransaction) error {
	tx.UpdatedAt = time.Now().UTC()
	return mesh.WriteFileAtomic(leaveTxPath(statePath), mesh.MarshalPrettyJSON(tx), 0600)
}

// backupMeshStateForLeave copies critical cluster state files from meshDir into
// a root-only 0700 backup directory (0600 files, strictly rejecting symlinks).
func backupMeshStateForLeave(statePath, meshDir string, now time.Time) (string, error) {
	backupDir := filepath.Join(filepath.Dir(statePath), fmt.Sprintf("mesh-leave-backup-%s", now.UTC().Format("20060102T150405Z")))
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		return "", fmt.Errorf("创建退群备份目录失败，%w", err)
	}
	if err := os.Chmod(backupDir, 0700); err != nil {
		return "", err
	}
	relFiles := []string{
		"ca.key.json",
		mesh.ControlKeysFile,
		"revoked.json",
		"revoked.json.bak",
		"tokens.json",
		"root_trust.json",
		"cluster.yaml",
		"substore.secret.yaml",
		"local_policy.json",
		"tombstones.json",
		"sync_meta.json",
		"events.jsonl",
		filepath.Join("agent", "identity.json"),
		filepath.Join("agent", "cluster_state.json"),
		filepath.Join("agent", "spec.json"),
		filepath.Join("agent", "status.json"),
		filepath.Join("subscriptions", "meta.json"),
	}
	revisions, err := revisionNumbers(meshDir)
	if err != nil {
		return "", err
	}
	for _, n := range revisions {
		relFiles = append(relFiles, filepath.Join(specHistoryDir, fmt.Sprintf("%d.json", n)))
	}
	for _, rel := range relFiles {
		src := filepath.Join(meshDir, rel)
		data, err := mesh.ReadFileSafe(src, mesh.MaxMeshStateFileSize)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("备份关键集群文件 %s 失败，%w", rel, err)
		}
		dst := filepath.Join(backupDir, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			return "", err
		}
		if err := mesh.WriteFileAtomic(dst, data, 0600); err != nil {
			return "", fmt.Errorf("写入备份文件 %s 失败，%w", dst, err)
		}
	}
	return backupDir, nil
}

func (rt meshRuntime) cmdLeave(opts meshCLIOptions) error {
	meshDir := rt.meshDir()
	// Prefer root-only root_trust.json for authoritative IsControlPlane/identity;
	// fall back to agent/identity.json only when root_trust.json is missing AND --force is set.
	trust, trustErr := mesh.LoadRootTrust(meshDir)
	id, idErr := mesh.LoadAgentIdentity(meshDir)
	existingTx, hasTx, txErr := loadLeaveTx(rt.statePath)
	if txErr != nil && !opts.force {
		return fmt.Errorf("检测到损坏的退群事务文件：%w", txErr)
	}
	if trustErr != nil && idErr != nil && !hasTx {
		return errors.New("本机当前未加入任何集群")
	}
	if trustErr == nil {
		id.ClusterID = trust.ClusterID
		id.NodeID = trust.NodeID
		if trust.NodeName != "" {
			id.NodeName = trust.NodeName
		}
		id.IsControlPlane = trust.IsControlPlane
		id.CACertPEM = trust.CACertPEM
	} else if hasTx {
		id.ClusterID = existingTx.ClusterID
		id.NodeID = existingTx.NodeID
		id.NodeName = existingTx.NodeName
		id.IsControlPlane = existingTx.IsControlPlane
	} else if !opts.force {
		return fmt.Errorf("退群预检查失败（根信任锚异常，确认风险后可加 --force 重试）：%w", trustErr)
	}

	var localHost string
	if st, stErr := mesh.LoadAgentStatus(meshDir); stErr == nil {
		localHost = st.Host
	}
	var cpImpactedData []string
	var activeMembers int
	if id.IsControlPlane {
		cpImpactedData = []string{
			"集群 CA 私钥 (ca.key.json)",
			"节点吊销列表 (revoked.json)",
			"节点加入口令 (tokens.json)",
			"集群身份与根信任锚 (root_trust.json / agent/identity.json)",
			"集群声明式配置与节点状态 (cluster.yaml / cluster_state.json)",
			"Sub-Store 私有凭据与推送状态 (substore.secret.yaml / subscriptions/)",
		}
		if cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil); err == nil {
			for _, rec := range cpSrv.StateSnapshot().Nodes {
				if !rec.IsControlPlane && (rec.LeaseState == mesh.LeaseReady || rec.LeaseState == mesh.LeaseSuspect) {
					activeMembers++
				}
			}
		}
	}
	if !opts.apply {
		actions := []string{
			"预检查并创建受保护集群状态备份 (0700/0600)",
			"持久化退群事务记录 (mesh-leave.pending)",
			"剥离托管上游与集群凭据，恢复并验证单机独立代理模式",
			"停用、卸载并复核集群托管 systemd 单元",
			"提交退群事务并清理 " + meshDir,
		}
		if !id.IsControlPlane {
			actions = append([]string{"通告控制机 draining 平滑摘除"}, actions...)
		}
		view := object{
			"applied":          false,
			"cluster_id":       id.ClusterID,
			"node_id":          id.NodeID,
			"node_name":        id.NodeName,
			"host":             localHost,
			"is_control_plane": id.IsControlPlane,
			"pending_retry":    hasTx,
			"actions":          actions,
		}
		if id.IsControlPlane {
			view["control_plane_warning"] = "控制机退群将停止全网控制面服务并清理本地控制面状态目录（关键凭据与状态将先自动备份至 0700 目录保留）"
			view["impacted_data"] = cpImpactedData
			view["active_member_nodes"] = activeMembers
		}
		if opts.jsonOutput {
			_, err := rt.stdout.Write(asJSON(view))
			return err
		}
		if id.IsControlPlane {
			_, err := fmt.Fprintf(rt.stdout, "预览 · 控制机退出集群 %s · 节点 %s (%s)\n警告：当前为集群控制机（尚有 %d 个活跃成员节点），退群将影响 CA 私钥、吊销列表、口令、cluster.yaml、Sub-Store 凭据与全网控制面；执行前会自动创建 0700 受控备份。添加 --apply 执行。\n",
				id.ClusterID, id.NodeName, formatHostOrDash(localHost), activeMembers)
			return err
		}
		_, err := fmt.Fprintf(rt.stdout, "预览 · 退出集群 %s · 节点 %s (%s)\n将通告控制机平滑摘除，创建事务与备份，恢复并验证单机独立代理，再卸载集群守护单元并清理集群状态。添加 --apply 执行。\n",
			id.ClusterID, id.NodeName, formatHostOrDash(localHost))
		return err
	}

	now := time.Now().UTC()
	var drainErr error
	if !id.IsControlPlane && len(id.ControlPlanes) > 0 && (!hasTx || existingTx.Stage == "" || existingTx.Stage == "backup_created") {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		dial, cleanup, err := rt.dialControlPlane(ctx, id.ControlPlanes[0])
		if err == nil {
			if ag, agErr := mesh.NewNodeAgent(meshDir, dial); agErr == nil {
				drainErr = ag.SendDraining(ctx)
				ag.Close()
			} else {
				drainErr = agErr
			}
			cleanup()
		} else {
			drainErr = err
		}
		cancel()
		if drainErr != nil && !opts.force {
			return fmt.Errorf("无法向控制机发送 draining 下线通告（加 --force 可在控制机失联时跳过通告），%w", drainErr)
		}
	}

	// Step 1: Initialize or resume leave transaction with controlled 0700/0600 backup.
	var tx leaveTransaction
	if hasTx && existingTx.BackupDir != "" {
		tx = existingTx
		tx.Forced = tx.Forced || opts.force
	} else {
		backupDir, bErr := backupMeshStateForLeave(rt.statePath, meshDir, now)
		if bErr != nil {
			return fmt.Errorf("退群预备备份失败，已中止并保留完整集群状态：%w", bErr)
		}
		curSel, _ := load(rt.statePath)
		tx = leaveTransaction{
			ClusterID:        id.ClusterID,
			NodeID:           id.NodeID,
			NodeName:         id.NodeName,
			IsControlPlane:   id.IsControlPlane,
			Forced:           opts.force,
			StartedAt:        now,
			Stage:            "backup_created",
			BackupDir:        backupDir,
			PreLeaveRevision: curSel.Revision,
		}
		if err := saveLeaveTx(rt.statePath, tx); err != nil {
			return fmt.Errorf("持久化退群事务记录失败，已保留集群状态与备份 (%s)：%w", backupDir, err)
		}
	}

	failLeave := func(stepErr error, standaloneRestored, unitsRemoved, serviceHealthy, permsOK bool) error {
		tx.LastError = mesh.SanitizeMessage(stepErr.Error())
		_ = saveLeaveTx(rt.statePath, tx)
		if opts.jsonOutput {
			_, _ = rt.stdout.Write(asJSON(object{
				"applied":              false,
				"left_cluster":         id.ClusterID,
				"node_name":            id.NodeName,
				"host":                 localHost,
				"forced":               opts.force,
				"stage":                tx.Stage,
				"backup_dir":           tx.BackupDir,
				"standalone_restored":  standaloneRestored,
				"units_removed":        unitsRemoved,
				"local_committed":      false,
				"service_healthy":      serviceHealthy,
				"permissions_verified": permsOK,
				"partial_failure":      true,
				"error":                tx.LastError,
			}))
		}
		return fmt.Errorf("退群未完成（已保留集群状态与备份 %s，排查后可重新执行 mesh leave --apply 重试）：%w", tx.BackupDir, stepErr)
	}

	// Step 2: Restore standalone single-node configuration FIRST (keeping static upstreams,
	// stripping mesh config & managed upstreams), and verify active revision & service health
	// BEFORE removing any cluster state!
	standaloneRestored := tx.Stage == "standalone_restored" || tx.Stage == "units_removed"
	if !standaloneRestored {
		s, err := load(rt.statePath)
		if err != nil {
			return failLeave(fmt.Errorf("读取本机部署状态失败：%w", err), false, false, false, true)
		}
		if s.Revision == "" {
			return failLeave(errors.New("未找到活动部署修订，无法验证单机模式恢复"), false, false, false, true)
		}
		cur, err := readNode(filepath.Dir(rt.statePath), s.Revision)
		if err != nil {
			return failLeave(fmt.Errorf("读取当前修订 %s 失败：%w", s.Revision, err), false, false, false, true)
		}
		var staticUps []upstream
		for _, up := range cur.Upstreams {
			if !up.isManaged() {
				staticUps = append(staticUps, up)
			}
		}
		restored, err := rt.dep.up(request{
			options:          options{path: rt.statePath},
			clearMesh:        true,
			meshSync:         true,
			meshUpstreams:    staticUps,
			meshUpstreamsSet: true,
		})
		if err != nil {
			return failLeave(fmt.Errorf("恢复单机独立代理配置失败：%w", err), false, false, false, true)
		}
		// Post-restore verification: re-read selection + revision and confirm zero mesh residue.
		afterSel, err := load(rt.statePath)
		if err != nil || afterSel.Revision == "" {
			return failLeave(fmt.Errorf("验证恢复后的部署状态失败：%v", err), false, false, false, true)
		}
		verifiedNode, err := readNode(filepath.Dir(rt.statePath), afterSel.Revision)
		if err != nil {
			return failLeave(fmt.Errorf("验证恢复后的修订失败：%w", err), false, false, false, true)
		}
		if verifiedNode.Mesh != nil {
			return failLeave(errors.New("单机配置恢复后仍残留集群配置，已中止删除集群目录"), false, false, false, true)
		}
		for _, up := range verifiedNode.Upstreams {
			if up.isManaged() {
				return failLeave(fmt.Errorf("单机配置恢复后仍残留托管上游 %s，已中止删除集群目录", up.Name), false, false, false, true)
			}
		}
		if rt.dep.service.ctl != nil {
			svcState, fErr := rt.dep.service.checkFiles(filepath.Dir(rt.statePath), afterSel)
			if fErr != nil {
				return failLeave(fmt.Errorf("恢复后校验服务配置失败：%w", fErr), false, false, false, true)
			}
			if rErr := rt.dep.service.checkRunning(svcState, afterSel); rErr != nil {
				return failLeave(fmt.Errorf("恢复后校验业务服务监听失败：%w", rErr), false, false, false, true)
			}
		}
		tx.StandaloneRevision = restored.id()
		tx.Stage = "standalone_restored"
		tx.LastError = ""
		if err := saveLeaveTx(rt.statePath, tx); err != nil {
			return failLeave(fmt.Errorf("更新退群事务阶段失败：%w", err), true, false, true, true)
		}
		standaloneRestored = true
	}

	// Step 3: Stop, disable, remove, and verify removal of all cluster systemd units.
	unitsRemoved := tx.Stage == "units_removed"
	if !unitsRemoved {
		if _, rmErr := rt.systemd.removeUnits(); rmErr != nil {
			return failLeave(fmt.Errorf("卸载集群 systemd 单元失败：%w", rmErr), true, false, true, true)
		}
		tx.Stage = "units_removed"
		tx.LastError = ""
		if err := saveLeaveTx(rt.statePath, tx); err != nil {
			return failLeave(fmt.Errorf("更新退群事务阶段失败：%w", err), true, true, true, true)
		}
		unitsRemoved = true
	}

	// Step 4: Commit leave transaction — remove cluster state directory and restore 0700 permissions.
	if err := os.RemoveAll(meshDir); err != nil {
		return failLeave(fmt.Errorf("清理集群状态目录 %s 失败：%w", meshDir, err), true, true, true, false)
	}
	if err := restoreStandaloneStateDirMode(rt.statePath); err != nil {
		return failLeave(fmt.Errorf("恢复单机状态目录权限 0700 失败：%w", err), true, true, true, false)
	}
	if err := removeFile(leaveTxPath(rt.statePath)); err != nil && !os.IsNotExist(err) {
		return failLeave(fmt.Errorf("清理退群事务记录失败：%w", err), true, true, true, true)
	}

	// Keep the controlled 0700 backup for control-plane leave so CA/CRL/config remain recoverable;
	// clean up temporary backup for successful worker leave.
	retainedBackup := ""
	if id.IsControlPlane {
		retainedBackup = tx.BackupDir
	} else if tx.BackupDir != "" {
		_ = os.RemoveAll(tx.BackupDir)
	}

	if opts.jsonOutput {
		out := object{
			"applied":              true,
			"left_cluster":         id.ClusterID,
			"node_name":            id.NodeName,
			"host":                 localHost,
			"forced":               opts.force,
			"standalone_restored":  true,
			"units_removed":        true,
			"local_committed":      true,
			"service_healthy":      true,
			"permissions_verified": true,
			"partial_failure":      false,
		}
		if retainedBackup != "" {
			out["backup_dir"] = retainedBackup
		}
		if drainErr != nil {
			out["drain_warning"] = mesh.SanitizeMessage(drainErr.Error())
		}
		_, err := rt.stdout.Write(asJSON(out))
		return err
	}
	if retainedBackup != "" {
		_, err := fmt.Fprintf(rt.stdout, "控制机已退出集群 %s · 节点 %s (%s)，本机已恢复单节点独立代理模式。\n关键集群数据已受控备份至 %s (0700)，请妥善归档或确认无须恢复后手动清理。\n",
			id.ClusterID, id.NodeName, formatHostOrDash(localHost), retainedBackup)
		return err
	}
	_, err := fmt.Fprintf(rt.stdout, "已退出集群 %s · 节点 %s (%s)，本机已恢复单节点独立代理模式。\n", id.ClusterID, id.NodeName, formatHostOrDash(localHost))
	return err
}

// --- mesh apply ---

func buildClusterRolloutSummary(meshDir string, compiled mesh.CompiledCluster, recs []mesh.ClusterNodeRecord) (mesh.RolloutSummary, error) {
	metaMap, metaErr := mesh.LoadCurrentSubPushMeta(meshDir, compiled)
	opts := mesh.RolloutSummaryOptions{
		RemoteSubStoreRequired: mesh.IsRemoteSubStoreConfigured(meshDir, compiled.SubStore),
		SubMetaErr:             metaErr,
	}
	return mesh.BuildRolloutSummaryWithOptions(compiled, recs, metaMap, opts), metaErr
}

func (rt meshRuntime) waitForRollout(targetGen uint64, timeout time.Duration) (mesh.RolloutSummary, error) {
	return rt.waitForRevision(targetGen, timeout, 0, "")
}

func (rt meshRuntime) waitForRevision(targetGen uint64, timeout time.Duration, revision uint64, digest string) (mesh.RolloutSummary, error) {
	meshDir := rt.meshDir()
	deadline := time.Now().Add(timeout)
	for {
		cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
		if err != nil {
			return mesh.RolloutSummary{}, err
		}
		st := cpSrv.StateSnapshot()
		revoked, err := mesh.RevokedIDs(meshDir)
		if err != nil {
			return mesh.RolloutSummary{}, err
		}
		summary, metaErr := buildClusterRolloutSummary(meshDir, cpSrv.CompiledSnapshot(), mesh.ManagedRecords(st, revoked))
		if revision != 0 {
			head, err := latestRevision(meshDir, st.ClusterID)
			if err != nil {
				return summary, err
			}
			current, err := currentDeclaration(meshDir)
			if err != nil {
				return summary, err
			}
			if head.Revision != revision || head.Digest != digest || mesh.SpecDigest(current) != digest {
				return summary, fmt.Errorf("superseded：目标修订 %d 已被其他提交取代", revision)
			}
		}
		if metaErr == nil && summary.Converged && summary.DesiredGen >= targetGen {
			return summary, nil
		}
		blocked := slices.ContainsFunc(summary.Subscriptions, func(s mesh.RolloutSubRow) bool {
			return s.Enabled && s.PublishState == mesh.SubStateFailed && s.Desired == 0
		})
		if metaErr != nil || blocked || summary.FailedCnt > 0 || time.Now().After(deadline) {
			var reasons []string
			if metaErr != nil {
				reasons = append(reasons, fmt.Sprintf("订阅同步元数据异常: %s", mesh.SanitizeMessage(metaErr.Error())))
			}
			for _, n := range summary.Nodes {
				if n.Phase != mesh.PhaseConverged {
					reasons = append(reasons, fmt.Sprintf("%s=%s(%s)", n.NodeName, n.Phase, n.Issue))
				}
			}
			for _, sub := range summary.Subscriptions {
				if len(sub.Missing) > 0 {
					reasons = append(reasons, fmt.Sprintf("订阅 %s 缺少 %d 条线路", sub.Name, len(sub.Missing)))
				}
				if sub.LastError != "" {
					reasons = append(reasons, fmt.Sprintf("订阅 %s 推送失败: %s", sub.Name, sub.LastError))
				} else if sub.Enabled && !sub.Synced {
					reasons = append(reasons, fmt.Sprintf("订阅 %s 远端发布尚未完成 (state=%s)", sub.Name, sub.PublishState))
				}
			}
			return summary, fmt.Errorf("集群未完全收敛（请用 xrayctl mesh node describe 或 doctor --cluster 排查）：%s", strings.Join(reasons, "; "))
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func formatHostOrDash(host string) string {
	if strings.TrimSpace(host) == "" {
		return "-"
	}
	return host
}

func nodeHostMap(records []mesh.ClusterNodeRecord) map[string]string {
	m := make(map[string]string, len(records))
	for _, r := range records {
		m[r.NodeID] = r.Status.Host
	}
	return m
}

func (rt meshRuntime) loadRolloutSummary() (mesh.RolloutSummary, error) {
	meshDir := rt.meshDir()
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
	if err != nil {
		return mesh.RolloutSummary{}, err
	}
	st := cpSrv.StateSnapshot()
	revoked, err := mesh.RevokedIDs(meshDir)
	if err != nil {
		return mesh.RolloutSummary{}, err
	}
	return buildClusterRolloutSummary(meshDir, cpSrv.CompiledSnapshot(), mesh.ManagedRecords(st, revoked))
}

func writeCompiledPreview(out io.Writer, c mesh.CompiledCluster, hosts map[string]string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "ClusterSpec 编译预览 · gen=%d · 节点 %d · 订阅 %d\n", c.DesiredGen, len(c.NodeSpecs), len(c.SubOrder))
	ids := make([]string, 0, len(c.NodeSpecs))
	for id := range c.NodeSpecs {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b string) int { return strings.Compare(c.NodeSpecs[a].NodeName, c.NodeSpecs[b].NodeName) })
	for _, id := range ids {
		ns := c.NodeSpecs[id]
		protos := []string{mesh.ProtoVLESS}
		if ns.Hy2.Enabled {
			protos = append(protos, mesh.ProtoHy2)
		}
		if ns.NoProxy {
			protos = []string{"none"}
		}
		ups := make([]string, 0, len(ns.Upstreams))
		for _, u := range ns.Upstreams {
			ups = append(ups, u.Name)
		}
		fmt.Fprintf(&b, "  节点 %-6s %-15s (%s) · 协议 [%s] · 直出 %t · 上游 %d [%s]\n",
			ns.NodeName, formatHostOrDash(hosts[id]), ns.Role, strings.Join(protos, ","), ns.AllowDirect, len(ups), strings.Join(ups, ","))
	}
	for _, name := range c.SubOrder {
		sub := c.Subscriptions[name]
		fmt.Fprintf(&b, "  订阅 %s (%s, enabled=%t) · 期望线路 %d 条\n", name, sub.Spec.Format, sub.Spec.IsEnabled(), len(sub.DesiredRoutes))
	}
	for _, w := range c.Warnings {
		fmt.Fprintf(&b, "提示 · %s\n", w)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

// --- mesh spec show / rollout status / nodes / node describe / set-role / kick / prune / events / status ---

func (rt meshRuntime) cmdSpecShow(opts meshCLIOptions) error {
	meshDir := rt.meshDir()
	if opts.effective {
		if cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil); err == nil && len(cpSrv.CompiledSnapshot().NodeSpecs) > 0 {
			c := cpSrv.CompiledSnapshot()
			if opts.jsonOutput {
				_, err = rt.stdout.Write(asJSON(c.Redacted()))
				return err
			}
			st := cpSrv.StateSnapshot()
			recs := make([]mesh.ClusterNodeRecord, 0, len(st.Nodes))
			for _, r := range st.Nodes {
				recs = append(recs, r)
			}
			return writeCompiledPreview(rt.stdout, c, nodeHostMap(recs))
		}
		ns, err := mesh.LoadAgentSpec(meshDir)
		if err != nil {
			return err
		}
		_, err = rt.stdout.Write(asJSON(ns.Redacted()))
		return err
	}
	raw, err := mesh.ReadFileSafe(filepath.Join(meshDir, "cluster.yaml"), mesh.MaxClusterYAMLSize)
	if err != nil {
		if os.IsNotExist(err) {
			ns, nErr := mesh.LoadAgentSpec(meshDir)
			if nErr != nil || ns.NodeID == "" {
				return errors.New("当前未应用 cluster.yaml")
			}
			_, err = rt.stdout.Write(asJSON(ns.Redacted()))
			return err
		}
		return err
	}
	if opts.jsonOutput {
		spec, err := mesh.ParseClusterSpec(raw)
		if err != nil {
			return err
		}
		_, err = rt.stdout.Write(asJSON(spec))
		return err
	}
	_, err = rt.stdout.Write(raw)
	return err
}

func (rt meshRuntime) cmdRolloutStatus(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	meshDir := rt.meshDir()
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
	if err != nil {
		return err
	}
	st := cpSrv.StateSnapshot()
	revoked, err := mesh.RevokedIDs(meshDir)
	if err != nil {
		return err
	}
	summary, _ := buildClusterRolloutSummary(meshDir, cpSrv.CompiledSnapshot(), mesh.ManagedRecords(st, revoked))
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(summary))
		return err
	}
	return writeRolloutText(rt.stdout, summary)
}

func writeRolloutText(out io.Writer, s mesh.RolloutSummary) error {
	var b strings.Builder
	stateLabel := "未完全收敛"
	if s.Converged {
		stateLabel = "已全网收敛"
	}
	fmt.Fprintf(&b, "集群 %s · gen=%d · %s · 节点 %d/%d Converged (Pending=%d Applying=%d Degraded=%d Failed=%d Offline=%d)\n",
		s.ClusterID, s.DesiredGen, stateLabel, s.ConvergedCnt, s.TotalNodes, s.PendingCnt, s.ApplyingCnt, s.DegradedCnt, s.FailedCnt, s.OfflineCnt)
	for _, n := range s.Nodes {
		extra := ""
		if n.Issue != "" {
			extra = " · " + n.Issue
		}
		fmt.Fprintf(&b, "  %-6s %-15s %-4s %-5s %-8s proto=%-9s gen=%d/%d up=%-5s phase=%s%s\n",
			n.NodeName, formatHostOrDash(n.Host), n.Region, n.Role, n.LeaseState, strings.Join(n.Protocols, ","), n.AppliedGen, n.DesiredGen, n.UpstreamsReady, n.Phase, extra)
	}
	for _, sub := range s.Subscriptions {
		status := string(sub.PublishState)
		switch sub.PublishState {
		case mesh.SubStateDisabled:
			status = "已停用 (Disabled)"
		case mesh.SubStateLocalOnly:
			status = "仅本地快照 (LocalOnly)"
		case mesh.SubStateVerified:
			status = "已确认推送 Sub-Store (Verified)"
		case mesh.SubStatePublishing:
			status = "正在推送 (Publishing)"
		case mesh.SubStatePending:
			status = "等待收敛/推送 (Pending)"
		case mesh.SubStateFailed:
			status = "推送失败 (Failed)"
		default:
			if !sub.Enabled {
				status = "已停用 (Disabled)"
			} else if !sub.Synced {
				status = "未同步 (Pending)"
			}
		}
		fmt.Fprintf(&b, "  订阅 %-16s (%-9s) · 生效 %d/%d · %s\n", sub.Name, sub.Format, sub.Published, sub.Desired, status)
		if len(sub.Missing) > 0 {
			fmt.Fprintf(&b, "    missing: %s\n", strings.Join(sub.Missing, ", "))
		}
		if sub.LastError != "" {
			fmt.Fprintf(&b, "    error: %s\n", sub.LastError)
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func (rt meshRuntime) cmdNodes(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	cpSrv, err := mesh.NewControlPlaneServer(rt.meshDir(), nil)
	if err != nil {
		return err
	}
	st := cpSrv.StateSnapshot()
	recs := make([]mesh.ClusterNodeRecord, 0, len(st.Nodes))
	for _, r := range st.Nodes {
		recs = append(recs, r)
	}
	summary := mesh.BuildRolloutSummary(cpSrv.CompiledSnapshot(), recs, nil)
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(summary.Nodes))
		return err
	}
	if len(summary.Nodes) == 0 {
		_, err = fmt.Fprintln(rt.stdout, "集群中暂无节点")
		return err
	}
	fmt.Fprintf(rt.stdout, "%-6s %-15s %-6s %-6s %-8s %-10s %-10s %-8s %s\n", "NODE", "IP", "REGION", "ROLE", "LEASE", "PROTOCOLS", "GEN(A/D)", "UPSTREAM", "PHASE")
	for _, n := range summary.Nodes {
		fmt.Fprintf(rt.stdout, "%-6s %-15s %-6s %-6s %-8s %-10s %d/%-8d %-8s %s\n",
			n.NodeName, formatHostOrDash(n.Host), n.Region, n.Role, n.LeaseState, strings.Join(n.Protocols, ","), n.AppliedGen, n.DesiredGen, n.UpstreamsReady, n.Phase)
	}
	return nil
}

func (rt meshRuntime) cmdNodeDescribe(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	if opts.node == "" {
		return errors.New("请指定目标节点编号，如 xrayctl mesh node describe HK01")
	}
	meshDir := rt.meshDir()
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
	if err != nil {
		return err
	}
	st := cpSrv.StateSnapshot()
	var rec mesh.ClusterNodeRecord
	found := false
	for _, r := range st.Nodes {
		if strings.EqualFold(r.NodeName, opts.node) || r.NodeID == opts.node {
			rec = r
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("未找到集群节点 %q", opts.node)
	}
	evLog := mesh.NewEventLog(filepath.Join(meshDir, "events.jsonl"))
	events, _ := evLog.Query(mesh.EventFilter{NodeName: rec.NodeName})
	if len(events) > 20 {
		events = events[len(events)-20:]
	}
	phase := mesh.EvaluateNodePhase(rec)
	safeConds := make([]mesh.Condition, 0, len(rec.Status.Conditions))
	for _, c := range rec.Status.Conditions {
		c.Type = mesh.StripControlChars(c.Type)
		c.Status = mesh.StripControlChars(c.Status)
		c.Reason = mesh.StripControlChars(c.Reason)
		c.Message = mesh.SanitizeMessage(c.Message)
		safeConds = append(safeConds, c)
	}
	// Build sanitized projection (never emit exit credentials, secrets, or raw ANSI escapes!).
	view := object{
		"node_id":          rec.NodeID,
		"node_name":        mesh.StripControlChars(rec.NodeName),
		"region":           mesh.StripControlChars(rec.Region),
		"tags":             rec.Tags,
		"role":             mesh.StripControlChars(rec.Role),
		"is_control_plane": rec.IsControlPlane,
		"lease_state":      mesh.StripControlChars(string(rec.LeaseState)),
		"phase":            phase,
		"host":             mesh.StripControlChars(rec.Status.Host),
		"port":             rec.Status.Port,
		"sni":              mesh.StripControlChars(rec.Status.SNI),
		"hy2_enabled":      rec.Status.Hy2Enabled,
		"hy2_port":         rec.Status.Hy2Port,
		"desired_gen":      rec.DesiredSpec.DesiredGen,
		"seen_gen":         rec.Status.SeenGen,
		"applied_gen":      rec.Status.AppliedGen,
		"active_revision":  mesh.StripControlChars(rec.Status.ActiveRevision),
		"published_routes": len(rec.Status.PublishedRoutes),
		"conditions":       safeConds,
		"events":           events,
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(view))
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "节点 %s (%s) · 公网 IP %s:%d · 地区 %s · 角色 %s · 租约 %s · 收敛 %s\n",
		mesh.StripControlChars(rec.NodeName), rec.NodeID, mesh.StripControlChars(formatHostOrDash(rec.Status.Host)), rec.Status.Port,
		mesh.StripControlChars(rec.Region), mesh.StripControlChars(rec.Role), mesh.StripControlChars(string(rec.LeaseState)), phase)
	fmt.Fprintf(&b, "版本 · desired=%d seen=%d applied=%d · 修订 %s · 上报线路 %d 条\n", rec.DesiredSpec.DesiredGen, rec.Status.SeenGen, rec.Status.AppliedGen, mesh.StripControlChars(rec.Status.ActiveRevision), len(rec.Status.PublishedRoutes))
	b.WriteString("健康条件 (Conditions):\n")
	for _, c := range safeConds {
		fmt.Fprintf(&b, "  [%s] %-22s (%s) %s\n", c.Status, c.Type, c.Reason, c.Message)
	}
	if len(events) > 0 {
		b.WriteString("近期事件:\n")
		for _, ev := range events {
			fmt.Fprintf(&b, "  %s [%s] %s · %s\n", ev.Timestamp.Format(time.RFC3339), ev.Level, ev.Type, ev.Message)
		}
	}
	_, err = io.WriteString(rt.stdout, b.String())
	return err
}

func (rt meshRuntime) cmdNodeSetRole(opts meshCLIOptions) error {
	id, _, err := rt.requireControlPlane()
	if err != nil {
		return err
	}
	if opts.node == "" || opts.role == "" {
		return errors.New("请同时指定 --node 与 --role")
	}
	meshDir := rt.meshDir()
	ctrlPort := 0
	if len(id.ControlPlanes) > 0 {
		ctrlPort = id.ControlPlanes[0].ControlPort
	}
	var targetHost, targetName string
	var localCommitted bool
	var syncRes meshSyncResult
	var syncErr error
	svcOK, permsOK, fnErr, postErr := rt.runWithControlPlaneDaemonPaused(ctrlPort, func() error {
		cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
		if err != nil {
			return err
		}
		if err := cpSrv.SetNodeRole(opts.node, opts.role); err != nil {
			return err
		}
		localCommitted = true
		st := cpSrv.StateSnapshot()
		for _, rec := range st.Nodes {
			if strings.EqualFold(rec.NodeName, opts.node) || rec.NodeID == opts.node {
				targetHost = rec.Status.Host
				targetName = rec.NodeName
				break
			}
		}
		// Immediately propagate updated self NodeSpec & reconcile control plane
		// (reclaims exit credentials immediately if control plane itself was downgraded,
		// and updates routing/subscriptions if a remote peer was downgraded).
		if selfRec, ok := st.Nodes[id.NodeID]; ok && selfRec.DesiredSpec.NodeID != "" {
			if err := mesh.SaveAgentSpec(meshDir, selfRec.DesiredSpec); err != nil {
				return fmt.Errorf("角色已更新，但写入控制机 NodeSpec 失败：%w", err)
			}
		}
		if err := fixMeshOwnership(meshDir); err != nil {
			return fmt.Errorf("角色已更新，但校验集群目录权限失败：%w", err)
		}
		syncRes, syncErr = rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
		if syncErr != nil {
			return fmt.Errorf("角色变更已本地提交，但控制机本机协调失败：%w", syncErr)
		}
		return nil
	})
	if targetName == "" {
		targetName = opts.node
	}
	if _, hasPermErr := syncRes.SubStoreErrors["_permissions"]; hasPermErr {
		permsOK = false
	}
	rollout, rolloutErr := rt.loadRolloutSummary()
	subSynced := rolloutErr == nil && rolloutSubscriptionsSynced(rollout) && len(syncRes.SubStoreErrors) == 0
	criticalErr := errors.Join(fnErr, postErr)
	partialFail := criticalErr != nil || !svcOK || !permsOK || rolloutErr != nil || len(syncRes.SubStoreErrors) > 0
	if opts.jsonOutput {
		out := object{
			"updated":              localCommitted,
			"node":                 targetName,
			"host":                 targetHost,
			"role":                 opts.role,
			"local_committed":      localCommitted,
			"service_healthy":      svcOK,
			"permissions_verified": permsOK,
			"cluster_converged":    rolloutErr == nil && rollout.Converged,
			"subscription_synced":  subSynced,
			"partial_failure":      partialFail,
			"rollout":              rollout,
		}
		if len(syncRes.SubStoreErrors) > 0 {
			out["substore_errors"] = syncRes.SubStoreErrors
		}
		if criticalErr != nil {
			out["error"] = mesh.SanitizeMessage(criticalErr.Error())
		}
		if _, wErr := rt.stdout.Write(asJSON(out)); wErr != nil {
			return wErr
		}
		return criticalErr
	}
	if criticalErr != nil {
		return criticalErr
	}
	_, _ = fmt.Fprintf(rt.stdout, "已将节点 %s (%s) 的角色更新为 %s，并重新编译 ClusterSpec\n", targetName, formatHostOrDash(targetHost), opts.role)
	if len(syncRes.SubStoreErrors) > 0 {
		_, _ = fmt.Fprintf(rt.stdout, "告警 · 角色变更已本地提交，但外部 Sub-Store 订阅同步存在部分失败\n")
	}
	return writeRolloutText(rt.stdout, rollout)
}

func (rt meshRuntime) cmdNodeKick(opts meshCLIOptions) error {
	id, _, err := rt.requireControlPlane()
	if err != nil {
		return err
	}
	if opts.node == "" {
		return errors.New("请指定要踢出的节点编号，如 xrayctl mesh node kick US01 --apply")
	}
	meshDir := rt.meshDir()
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
	if err != nil {
		return err
	}
	st := cpSrv.StateSnapshot()
	var target mesh.ClusterNodeRecord
	found := false
	for _, r := range st.Nodes {
		if strings.EqualFold(r.NodeName, opts.node) || r.NodeID == opts.node {
			target = r
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("未找到集群节点 %q", opts.node)
	}
	if target.IsControlPlane {
		return errors.New("不能踢出当前控制机自身，如需退群请执行 mesh leave")
	}
	if !opts.apply {
		view := object{
			"applied":     false,
			"node_id":     target.NodeID,
			"node_name":   target.NodeName,
			"host":        target.Status.Host,
			"region":      target.Region,
			"role":        target.Role,
			"lease_state": target.LeaseState,
			"actions":     []string{"吊销该节点 mTLS 证书 (revoked.json)", "从集群节点列表移除记录", "重新编译 ClusterSpec 并触发全网入口摘除与 Sub-Store 同步"},
		}
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(view))
			return err
		}
		_, err = fmt.Fprintf(rt.stdout, "预览 · 将踢出节点 %s (公网 IP %s · 地区 %s · 角色 %s · 租约 %s)\n将吊销其 mTLS 证书、移除节点记录并刷新全网入口与 Sub-Store，添加 --apply 执行。\n",
			target.NodeName, formatHostOrDash(target.Status.Host), target.Region, target.Role, target.LeaseState)
		return err
	}

	ctrlPort := 0
	if len(id.ControlPlanes) > 0 {
		ctrlPort = id.ControlPlanes[0].ControlPort
	}
	var rec mesh.ClusterNodeRecord
	var localCommitted bool
	var syncRes meshSyncResult
	svcOK, permsOK, fnErr, postErr := rt.runWithControlPlaneDaemonPaused(ctrlPort, func() error {
		freshSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
		if err != nil {
			return err
		}
		kicked, err := freshSrv.KickNode(opts.node, "admin_kicked")
		rec = kicked
		if kicked.NodeID != "" {
			localCommitted = true
		}
		if err != nil {
			return err
		}
		st := freshSrv.StateSnapshot()
		if selfRec, ok := st.Nodes[id.NodeID]; ok && selfRec.DesiredSpec.NodeID != "" {
			if err := mesh.SaveAgentSpec(meshDir, selfRec.DesiredSpec); err != nil {
				return fmt.Errorf("节点已踢出并吊销，但写入控制机 NodeSpec 失败：%w", err)
			}
		}
		if err := fixMeshOwnership(meshDir); err != nil {
			return fmt.Errorf("节点已踢出并吊销，但校验集群目录权限失败：%w", err)
		}
		res, syncErr := rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
		syncRes = res
		if syncErr != nil {
			return fmt.Errorf("节点已踢出并吊销（已本地提交），但控制机本机协调失败：%w", syncErr)
		}
		return nil
	})
	if _, hasPermErr := syncRes.SubStoreErrors["_permissions"]; hasPermErr {
		permsOK = false
	}
	rollout, rolloutErr := rt.loadRolloutSummary()
	subSynced := rolloutErr == nil && rolloutSubscriptionsSynced(rollout) && len(syncRes.SubStoreErrors) == 0
	criticalErr := errors.Join(fnErr, postErr)
	partialFail := criticalErr != nil || !svcOK || !permsOK || rolloutErr != nil || len(syncRes.SubStoreErrors) > 0
	if opts.jsonOutput {
		out := object{
			"applied":              localCommitted,
			"kicked_node_id":       rec.NodeID,
			"kicked_node_name":     rec.NodeName,
			"kicked_host":          rec.Status.Host,
			"local_committed":      localCommitted,
			"service_healthy":      svcOK,
			"permissions_verified": permsOK,
			"cluster_converged":    rolloutErr == nil && rollout.Converged,
			"subscription_synced":  subSynced,
			"partial_failure":      partialFail,
			"rollout":              rollout,
		}
		if len(syncRes.SubStoreErrors) > 0 {
			out["substore_errors"] = syncRes.SubStoreErrors
		}
		if criticalErr != nil {
			out["error"] = mesh.SanitizeMessage(criticalErr.Error())
		}
		if _, wErr := rt.stdout.Write(asJSON(out)); wErr != nil {
			return wErr
		}
		return criticalErr
	}
	if criticalErr != nil {
		return criticalErr
	}
	_, _ = fmt.Fprintf(rt.stdout, "已踢出节点 %s (公网 IP %s · ID %s)，证书已吊销并已触发全网摘除与订阅更新。\n",
		rec.NodeName, formatHostOrDash(rec.Status.Host), rec.NodeID)
	if len(syncRes.SubStoreErrors) > 0 {
		_, _ = fmt.Fprintf(rt.stdout, "告警 · 节点吊销已本地提交，但外部 Sub-Store 订阅更新存在部分失败（请检查 mesh sub status）\n")
	}
	return writeRolloutText(rt.stdout, rollout)
}

func (rt meshRuntime) cmdNodePrune(opts meshCLIOptions) error {
	id, _, err := rt.requireControlPlane()
	if err != nil {
		return err
	}
	meshDir := rt.meshDir()
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
	if err != nil {
		return err
	}
	st := cpSrv.StateSnapshot()
	var candidates []mesh.ClusterNodeRecord
	for _, r := range st.Nodes {
		if !r.IsControlPlane && (r.LeaseState == mesh.LeaseRemoved || r.LeaseState == mesh.LeaseOffline) {
			candidates = append(candidates, r)
		}
	}
	slices.SortFunc(candidates, func(a, b mesh.ClusterNodeRecord) int {
		return strings.Compare(a.NodeName, b.NodeName)
	})
	if len(candidates) == 0 {
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(object{"applied": opts.apply, "pruned": []any{}}))
			return err
		}
		_, err = fmt.Fprintln(rt.stdout, "当前集群没有需要清理的已移除/离线节点记录。")
		return err
	}
	toView := func(recs []mesh.ClusterNodeRecord) []object {
		out := make([]object, 0, len(recs))
		for _, r := range recs {
			out = append(out, object{
				"node_id":     r.NodeID,
				"node_name":   r.NodeName,
				"host":        r.Status.Host,
				"region":      r.Region,
				"role":        r.Role,
				"lease_state": r.LeaseState,
			})
		}
		return out
	}
	if !opts.apply {
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(object{"applied": false, "candidates": toView(candidates)}))
			return err
		}
		var b strings.Builder
		fmt.Fprintf(&b, "预览 · 将清理以下 %d 个已移除/离线节点记录（添加 --apply 执行）：\n", len(candidates))
		for _, r := range candidates {
			fmt.Fprintf(&b, "  %-6s %-15s %-4s %-5s %s\n", r.NodeName, formatHostOrDash(r.Status.Host), r.Region, r.Role, r.LeaseState)
		}
		_, err = io.WriteString(rt.stdout, b.String())
		return err
	}
	ctrlPort := 0
	if len(id.ControlPlanes) > 0 {
		ctrlPort = id.ControlPlanes[0].ControlPort
	}
	var pruned []mesh.ClusterNodeRecord
	var localCommitted bool
	var syncRes meshSyncResult
	svcOK, permsOK, fnErr, postErr := rt.runWithControlPlaneDaemonPaused(ctrlPort, func() error {
		freshSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
		if err != nil {
			return err
		}
		list, err := freshSrv.PruneRemovedNodes()
		if err != nil {
			return err
		}
		pruned = list
		localCommitted = true
		st := freshSrv.StateSnapshot()
		if selfRec, ok := st.Nodes[id.NodeID]; ok && selfRec.DesiredSpec.NodeID != "" {
			if err := mesh.SaveAgentSpec(meshDir, selfRec.DesiredSpec); err != nil {
				return err
			}
		}
		if err := fixMeshOwnership(meshDir); err != nil {
			return fmt.Errorf("离线节点已清理，但校验集群目录权限失败：%w", err)
		}
		res, syncErr := rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
		syncRes = res
		if syncErr != nil {
			return fmt.Errorf("离线节点已清理（已本地提交），但控制机本机协调失败：%w", syncErr)
		}
		return nil
	})
	if _, hasPermErr := syncRes.SubStoreErrors["_permissions"]; hasPermErr {
		permsOK = false
	}
	rollout, rolloutErr := rt.loadRolloutSummary()
	subSynced := rolloutErr == nil && rolloutSubscriptionsSynced(rollout) && len(syncRes.SubStoreErrors) == 0
	criticalErr := errors.Join(fnErr, postErr)
	partialFail := criticalErr != nil || !svcOK || !permsOK || rolloutErr != nil || len(syncRes.SubStoreErrors) > 0
	if opts.jsonOutput {
		out := object{
			"applied":              localCommitted,
			"pruned":               toView(pruned),
			"local_committed":      localCommitted,
			"service_healthy":      svcOK,
			"permissions_verified": permsOK,
			"cluster_converged":    rolloutErr == nil && rollout.Converged,
			"subscription_synced":  subSynced,
			"partial_failure":      partialFail,
			"rollout":              rollout,
		}
		if len(syncRes.SubStoreErrors) > 0 {
			out["substore_errors"] = syncRes.SubStoreErrors
		}
		if criticalErr != nil {
			out["error"] = mesh.SanitizeMessage(criticalErr.Error())
		}
		if _, wErr := rt.stdout.Write(asJSON(out)); wErr != nil {
			return wErr
		}
		return criticalErr
	}
	if criticalErr != nil {
		return criticalErr
	}
	var b strings.Builder
	fmt.Fprintf(&b, "已清理 %d 个已移除/离线节点记录：\n", len(pruned))
	for _, r := range pruned {
		fmt.Fprintf(&b, "  - %s (公网 IP %s · %s · %s)\n", r.NodeName, formatHostOrDash(r.Status.Host), r.Region, r.Role)
	}
	_, _ = io.WriteString(rt.stdout, b.String())
	return writeRolloutText(rt.stdout, rollout)
}

func (rt meshRuntime) cmdEvents(opts meshCLIOptions) error {
	filter := mesh.EventFilter{NodeName: opts.node, Level: opts.level}
	if opts.since != "" {
		d, err := time.ParseDuration(opts.since)
		if err != nil {
			return fmt.Errorf("无效的 --since %q，%w", opts.since, err)
		}
		filter.Since = time.Now().UTC().Add(-d)
	}
	evLog := mesh.NewEventLog(filepath.Join(rt.meshDir(), "events.jsonl"))
	events, err := evLog.Query(filter)
	if err != nil {
		return err
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(events))
		return err
	}
	if len(events) == 0 {
		_, err = fmt.Fprintln(rt.stdout, "没有匹配的集群事件")
		return err
	}
	for _, ev := range events {
		target := ev.NodeName
		if target == "" {
			target = ev.Subscription
		}
		if target == "" {
			target = "-"
		}
		fmt.Fprintf(rt.stdout, "%s [%s] %-22s %-10s %s\n", ev.Timestamp.Format(time.RFC3339), ev.Level, ev.Type, target, ev.Message)
	}
	return nil
}

func (rt meshRuntime) cmdStatus(opts meshCLIOptions) error {
	meshDir := rt.meshDir()
	id, err := mesh.LoadAgentIdentity(meshDir)
	if err != nil {
		return errors.New("本机未加入集群（单节点独立模式）")
	}
	spec, _ := mesh.LoadAgentSpec(meshDir)
	status, _ := mesh.LoadAgentStatus(meshDir)
	policy, _ := mesh.LoadLocalPolicy(filepath.Join(meshDir, "local_policy.json"))
	_, certExp, _ := mesh.NeedsCertRenewal(id.ClientCertPEM, time.Now().UTC())
	units := []meshUnitState{
		rt.systemd.inspectUnit(meshAgentUnit),
		rt.systemd.inspectUnit(meshSyncPath),
		rt.systemd.inspectUnit(meshSyncTimer),
	}
	if id.IsControlPlane {
		units = append(units, rt.systemd.inspectUnit(meshIssuerSocket))
	}
	view := object{
		"cluster_id":       id.ClusterID,
		"node_id":          id.NodeID,
		"node_name":        id.NodeName,
		"host":             status.Host,
		"region":           status.Region,
		"role":             id.Role,
		"is_control_plane": id.IsControlPlane,
		"cert_expires_at":  certExp.UTC().Format(time.RFC3339),
		"desired_gen":      spec.DesiredGen,
		"seen_gen":         status.SeenGen,
		"applied_gen":      status.AppliedGen,
		"sync_phase":       status.SyncPhase,
		"freeze_protocols": policy.FreezeProtocols,
		"units":            units,
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(view))
		return err
	}
	kind := "成员节点"
	if id.IsControlPlane {
		kind = "控制机"
	}
	_, err = fmt.Fprintf(rt.stdout, "集群 %s · %s %s (%s) · 公网 IP %s · 地区 %s · 角色 %s\nmTLS 证书到期 %s · 版本 applied=%d / desired=%d · 状态 %s · 协议冻结 %t\n",
		id.ClusterID, kind, id.NodeName, id.NodeID, formatHostOrDash(status.Host), status.Region, id.Role, certExp.UTC().Format(time.RFC3339), status.AppliedGen, spec.DesiredGen, status.SyncPhase, policy.FreezeProtocols)
	return err
}

func (rt meshRuntime) cmdPolicyLocal(opts meshCLIOptions) error {
	if opts.freezeProto && opts.unfreezeProto {
		return errors.New("--freeze-protocols 与 --unfreeze-protocols 互斥")
	}
	pPath := filepath.Join(rt.meshDir(), "local_policy.json")
	pol, err := mesh.LoadLocalPolicy(pPath)
	if err != nil {
		return err
	}
	if opts.freezeProto {
		pol.FreezeProtocols = true
		if err := mesh.SaveLocalPolicy(pPath, pol); err != nil {
			return err
		}
	} else if opts.unfreezeProto {
		pol.FreezeProtocols = false
		if err := mesh.SaveLocalPolicy(pPath, pol); err != nil {
			return err
		}
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(pol))
		return err
	}
	_, err = fmt.Fprintf(rt.stdout, "本机策略 · 自动同步 %t · 协议冻结 %t\n", pol.AutoEnabled(), pol.FreezeProtocols)
	return err
}

// --- mesh sub set / test / status / sync / clear ---

func (rt meshRuntime) cmdSubSet(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	if opts.file == "" {
		return errors.New("请用 --file 指定 0600 私有 substore.secret.yaml 凭据文件")
	}
	spec, err := currentDeclaration(rt.meshDir())
	if err != nil {
		return err
	}
	dest, custom := mesh.SubStoreCredentialsPath(rt.meshDir(), spec.SubStore)
	if custom {
		return errors.New("当前配置使用自定义 credentialsFile，请直接维护外部凭据文件")
	}
	raw, err := readUpstream(opts.file)
	if err != nil {
		return fmt.Errorf("Sub-Store 凭据文件须为仅所有者可读写的普通文件 (0600)，%w", err)
	}
	var creds mesh.SubStoreCredentials
	if rt.subClient != nil && rt.subClient.HTTPClient != nil {
		creds, err = mesh.ParseSubStoreCredentialsAllowHTTP([]byte(raw))
	} else {
		creds, err = mesh.ParseSubStoreCredentials([]byte(raw))
	}
	if err != nil {
		return err
	}
	if err := mesh.WriteFileAtomic(dest, []byte(raw+"\n"), 0600); err != nil {
		return err
	}
	names := make([]string, 0, len(creds.Backends))
	for k := range creds.Backends {
		names = append(names, k)
	}
	slices.Sort(names)
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{"saved": true, "path": dest, "backends": names}))
		return err
	}
	_, err = fmt.Fprintf(rt.stdout, "已安全导入 Sub-Store 后端凭据至 %s (0600) · 已配置后端: %s\n", dest, strings.Join(names, ", "))
	return err
}

func (rt meshRuntime) loadSubStoreCreds() (mesh.SubStoreCredentials, error) {
	meshDir := rt.meshDir()
	spec, err := currentDeclaration(meshDir)
	if err != nil {
		return mesh.SubStoreCredentials{}, err
	}
	path, _ := mesh.SubStoreCredentialsPath(meshDir, spec.SubStore)
	raw, err := mesh.ReadPrivateFileSafe(path, mesh.MaxClusterYAMLSize)
	if err != nil {
		if os.IsNotExist(err) {
			return mesh.SubStoreCredentials{}, fmt.Errorf("未配置外部 Sub-Store 凭据，请先运行 xrayctl mesh sub set --file substore.secret.yaml")
		}
		return mesh.SubStoreCredentials{}, fmt.Errorf("读取外部 Sub-Store 凭据失败（须为 0600 root 普通文件），%w", err)
	}
	if rt.subClient != nil && (rt.subClient.AllowInsecureForTest || rt.subClient.HTTPClient != nil) {
		return mesh.ParseSubStoreCredentialsAllowHTTP(raw)
	}
	return mesh.ParseSubStoreCredentials(raw)
}

func checkSubSelection(spec mesh.ClusterSpec, name string) error {
	for _, sub := range spec.Subscriptions {
		if name != "" && sub.Name != name {
			continue
		}
		if sub.IsEnabled() {
			return nil
		}
		if name != "" {
			return errors.New("指定订阅已停用，请先在 cluster.yaml 中启用并应用")
		}
	}
	if name == "" {
		return errors.New("当前没有已启用的订阅")
	}
	return errors.New("指定订阅不存在，请检查已应用的 cluster.yaml")
}

func (rt meshRuntime) runSelectedSubscriptions(action string, opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	if err := mesh.CheckSpecPending(rt.meshDir()); err != nil {
		return err
	}
	spec, err := currentDeclaration(rt.meshDir())
	if err == nil {
		if spec.Kind == "" {
			err = errors.New("请先使用 xrayctl mesh apply --file cluster.yaml 声明订阅列表")
		} else {
			err = checkSubSelection(spec, opts.sub)
		}
	}
	if err != nil {
		if opts.jsonOutput {
			result := object{"ok": false, "error": err.Error()}
			if action == "sub test" {
				result["results"] = []object{}
			} else {
				result["applied"] = false
			}
			_, writeErr := rt.stdout.Write(asJSON(result))
			return errors.Join(err, writeErr)
		}
		return err
	}
	if action == "sub sync" {
		return rt.cmdSubSync(opts, spec)
	}
	return rt.cmdSubTest(opts, spec)
}

func (rt meshRuntime) cmdSubTest(opts meshCLIOptions, spec mesh.ClusterSpec) error {
	creds, err := rt.loadSubStoreCreds()
	if err != nil {
		return err
	}
	client := rt.subClient
	if client == nil {
		client = &mesh.SubStoreClient{}
	}
	type subTestRow struct {
		Subscription       string `json:"subscription"`
		Backend            string `json:"backend"`
		TargetKind         string `json:"target_kind"`
		Format             string `json:"format"`
		OK                 bool   `json:"ok"`
		Source             string `json:"source,omitempty"`
		ContentLines       int    `json:"content_lines"`
		ContentBytes       int    `json:"content_bytes"`
		ProcessCount       int    `json:"process_count,omitempty"`
		HasUniversalScript bool   `json:"has_universal_script,omitempty"`
		Hint               string `json:"hint,omitempty"`
		Error              string `json:"error,omitempty"`
	}
	var rows []subTestRow
	var firstErr error
	for _, sub := range spec.Subscriptions {
		if !sub.IsEnabled() || (opts.sub != "" && sub.Name != opts.sub) {
			continue
		}
		row := subTestRow{Subscription: sub.Name, Backend: sub.Backend, TargetKind: sub.TargetKind, Format: sub.Format}
		backend, ok := creds.Backends[sub.Backend]
		if !ok {
			row.Error = fmt.Sprintf("凭据中未定义后端 %q", sub.Backend)
			firstErr = errors.Join(firstErr, errors.New(row.Error))
			rows = append(rows, row)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), backend.Timeout.Duration+5*time.Second)
		insp, err := client.Inspect(ctx, backend, sub.TargetKind, sub.Name)
		cancel()
		if err != nil {
			row.Error = mesh.SanitizeSubStoreError(err, backend).Error()
			firstErr = errors.Join(firstErr, errors.New(row.Error))
		} else {
			row.OK = true
			row.Source = insp.Source
			row.ContentLines = insp.ContentLines
			row.ContentBytes = insp.ContentBytes
			row.ProcessCount = insp.ProcessCount
			row.HasUniversalScript = insp.HasUniversalScript
			if sub.Format == "universal" && !insp.HasUniversalScript {
				row.Hint = "未检测到 universal-script，建议在 Sub-Store 该订阅中一次性挂载 xrayctl export --format universal-script"
			}
		}
		rows = append(rows, row)
	}
	if opts.jsonOutput {
		if _, err := rt.stdout.Write(asJSON(object{"ok": firstErr == nil, "results": rows})); err != nil {
			return err
		}
		return firstErr
	}
	for _, r := range rows {
		if r.OK {
			fmt.Fprintf(rt.stdout, "[通过] 订阅 %s (%s/%s) · source=%s · content=%d行/%dB · process=%d\n",
				r.Subscription, r.TargetKind, r.Format, r.Source, r.ContentLines, r.ContentBytes, r.ProcessCount)
			if r.Hint != "" {
				fmt.Fprintf(rt.stdout, "  提示 · %s\n", r.Hint)
			}
		} else {
			fmt.Fprintf(rt.stdout, "[失败] 订阅 %s · %s\n", r.Subscription, r.Error)
		}
	}
	return firstErr
}

func (rt meshRuntime) cmdSubStatus(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	spec, err := currentDeclaration(rt.meshDir())
	if err != nil {
		return err
	}
	compiled := mesh.CompiledCluster{SubStore: spec.SubStore, Subscriptions: make(map[string]mesh.CompiledSubscription)}
	for _, s := range spec.Subscriptions {
		compiled.Subscriptions[s.Name] = mesh.CompiledSubscription{Spec: s}
	}
	metaMap, err := mesh.LoadCurrentSubPushMeta(rt.meshDir(), compiled)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(metaMap))
	for k := range metaMap {
		names = append(names, k)
	}
	slices.Sort(names)
	rows := make([]mesh.SubPushMeta, 0, len(names))
	for _, k := range names {
		m := metaMap[k]
		if m.LastError != "" {
			m.LastError = mesh.SanitizeMessage(m.LastError)
		}
		rows = append(rows, m)
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(rows))
		return err
	}
	if len(rows) == 0 {
		_, err = fmt.Fprintln(rt.stdout, "暂无订阅聚合记录，请先运行 xrayctl mesh apply --file cluster.yaml")
		return err
	}
	for _, r := range rows {
		targetMatch := r.TargetID != "" && r.LastPushedTargetID == r.TargetID
		synced := r.LastError == "" && r.SubRevision != "" && r.LastPushedRev == r.SubRevision && targetMatch && r.State == mesh.SubStateVerified
		pushedAt := "-"
		if !r.LastPushAt.IsZero() {
			pushedAt = r.LastPushAt.Format(time.RFC3339)
		}
		stateLabel := r.State
		if stateLabel == "" {
			if synced {
				stateLabel = mesh.SubStateVerified
			} else if r.LastError != "" {
				stateLabel = mesh.SubStateFailed
			} else {
				stateLabel = mesh.SubStateLocalOnly
			}
		}
		fmt.Fprintf(rt.stdout, "%-16s (%-9s) · 线路 %d/%d · 状态 %-10s · 已确认 %t · rev=%s · pushed=%s · at=%s\n",
			r.Subscription, r.Format, r.RouteCount, r.DesiredCount, stateLabel, synced, shortHash(r.SubRevision), shortHash(r.LastPushedRev), pushedAt)
		if r.LastError != "" {
			fmt.Fprintf(rt.stdout, "  错误 · %s\n", r.LastError)
		}
	}
	return nil
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func (rt meshRuntime) cmdSubSync(opts meshCLIOptions, spec mesh.ClusterSpec) error {
	meshDir := rt.meshDir()
	if !opts.apply {
		trust, err := controlTrust(meshDir)
		if err != nil {
			return err
		}
		st, revoked, err := readSpecState(meshDir, trust)
		if err != nil {
			return err
		}
		recs := mesh.ManagedRecords(st, revoked)
		compiled, err := mesh.CompileState(spec, st, revoked, st.SpecGen)
		if err != nil {
			return err
		}
		metaMap, err := mesh.LoadCurrentSubPushMeta(meshDir, compiled)
		if err != nil {
			return fmt.Errorf("读取订阅同步元数据失败：%w", err)
		}
		creds, _ := rt.loadSubStoreCreds()
		var previews []object
		for _, name := range compiled.SubOrder {
			if opts.sub != "" && name != opts.sub {
				continue
			}
			csub := compiled.Subscriptions[name]
			if !csub.Spec.IsEnabled() {
				continue
			}
			agg, err := mesh.AggregateSubscription(csub, recs)
			if err != nil {
				return err
			}
			meta := metaMap[name]
			targetID := meta.TargetID
			if backend, ok := creds.Backends[agg.Backend]; ok {
				targetID = mesh.ComputeSubTargetID(agg.Backend, agg.TargetKind, agg.Name, backend)
			}
			targetChanged := targetID != "" && meta.LastPushedTargetID != targetID
			needPush := opts.force || meta.LastPushedRev != agg.SubRevision || targetChanged || meta.State != mesh.SubStateVerified
			previews = append(previews, object{
				"subscription": name, "format": agg.Format, "routes": len(agg.Routes),
				"desired": agg.DesiredCount, "missing": agg.MissingRoutes,
				"sub_revision": agg.SubRevision, "target_id": targetID,
				"target_changed": targetChanged, "publish_state": meta.State, "need_push": needPush,
			})
		}
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(object{"applied": false, "subscriptions": previews}))
			return err
		}
		for _, p := range previews {
			fmt.Fprintf(rt.stdout, "预览 · 订阅 %s (%s) · 生效 %d/%d · 需要推送 %t · rev=%s\n",
				p["subscription"], p["format"], p["routes"], p["desired"], p["need_push"], shortHash(p["sub_revision"].(string)))
		}
		_, err = fmt.Fprintln(rt.stdout, "仅预览，添加 --apply 执行无损推送")
		return err
	}

	pushed, pushErrs := publishControlPlaneSubscriptions(meshDir, "", nil, rt.subClient, opts.force, opts.sub)
	if opts.jsonOutput {
		_, err := rt.stdout.Write(asJSON(object{"applied": true, "pushed": pushed, "errors": pushErrs}))
		if err != nil {
			return err
		}
	} else {
		fmt.Fprintf(rt.stdout, "订阅同步完成 · 已推送 %d 份 [%s]\n", len(pushed), strings.Join(pushed, ", "))
		for k, v := range pushErrs {
			fmt.Fprintf(rt.stdout, "  [失败] %s · %s\n", k, v)
		}
	}
	if len(pushErrs) > 0 {
		return errors.New("部分外部 Sub-Store 订阅推送失败")
	}
	return nil
}

func (rt meshRuntime) cmdSubClear(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	spec, err := currentDeclaration(rt.meshDir())
	if err != nil {
		return err
	}
	credsPath, custom := mesh.SubStoreCredentialsPath(rt.meshDir(), spec.SubStore)
	if custom {
		err := errors.New("当前配置使用自定义 credentialsFile，未删除外部凭据或推送状态。请先移除自定义配置并重新应用")
		if opts.jsonOutput {
			_, werr := rt.stdout.Write(asJSON(object{"applied": false, "external_credentials": true, "error": err.Error()}))
			return errors.Join(err, werr)
		}
		return err
	}
	metaPath := filepath.Join(rt.meshDir(), "subscriptions", "meta.json")
	if !opts.apply {
		if opts.jsonOutput {
			_, err := rt.stdout.Write(asJSON(object{"applied": false, "remove": []string{credsPath, metaPath}}))
			return err
		}
		_, err := fmt.Fprintf(rt.stdout, "预览 · 将清理 %s 与 %s，添加 --apply 执行\n", credsPath, metaPath)
		return err
	}
	fail := func(path string, err error) error {
		err = fmt.Errorf("清理 %s 失败，%w", filepath.Base(path), err)
		if opts.jsonOutput {
			_, werr := rt.stdout.Write(asJSON(object{"applied": false, "error": err.Error()}))
			return errors.Join(err, werr)
		}
		return err
	}
	paths := []string{credsPath, metaPath}
	for _, path := range paths {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fail(path, err)
		}
		if !info.Mode().IsRegular() {
			return fail(path, errors.New("拒绝删除非普通文件"))
		}
	}
	for _, path := range paths {
		if err := removeFile(path); err != nil {
			return fail(path, err)
		}
	}
	if opts.jsonOutput {
		_, err := rt.stdout.Write(asJSON(object{"applied": true}))
		return err
	}
	_, err = fmt.Fprintln(rt.stdout, "已清理本地外部 Sub-Store 凭据与推送状态")
	return err
}

// --- mesh rotate-exit & revoke ---

func (rt meshRuntime) cmdRotateExit(opts meshCLIOptions) error {
	meshDir := rt.meshDir()
	_, id, spec, err := loadVerifiedMeshTrustAndSpec(meshDir, time.Now().UTC())
	if err != nil {
		return err
	}
	if spec.NoProxy || !spec.ExposeExit || (spec.Role != "" && !mesh.CanProvideExit(spec.Role)) {
		return errors.New("当前节点角色未授权集群专用出口 (mesh-exit)，拒绝轮换")
	}
	s, err := load(rt.statePath)
	if err != nil || s.Revision == "" {
		return errors.New("没有已部署的本机节点")
	}
	cur, err := readNode(filepath.Dir(rt.statePath), s.Revision)
	if err != nil {
		return err
	}
	if cur.Mesh == nil || cur.Mesh.ExitUUID == "" {
		return errors.New("当前节点未启用集群专用出口 (mesh-exit)")
	}
	if !opts.apply {
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(object{"applied": false, "node_name": id.NodeName, "rotate_vless_exit": true, "rotate_hy2_exit": cur.Hy2 != nil && spec.ExposeHy2Exit}))
			return err
		}
		_, err = fmt.Fprintf(rt.stdout, "预览 · 轮换节点 %s 的集群专用出口凭据 (mesh-exit)，添加 --apply 执行\n", id.NodeName)
		return err
	}
	nextMesh := *cur.Mesh
	nextMesh.ExitUUID, err = randomUUIDv4()
	if err != nil {
		return err
	}
	if cur.Hy2 != nil && spec.ExposeHy2Exit {
		nextMesh.ExitHy2Auth, err = randomHy2Secret()
		if err != nil {
			return err
		}
	} else {
		nextMesh.ExitHy2Auth = ""
	}
	updated, err := rt.dep.up(request{options: options{path: rt.statePath}, meshConfig: &nextMesh, meshSync: true})
	if err != nil {
		return err
	}
	prevSt, _ := mesh.LoadAgentStatus(meshDir)
	st := buildNodeStatus(updated, s.version(), id, spec, prevSt.AppliedGen, prevSt.AppliedHash, mesh.PhaseConverged, "converged", "", nil, 0, false, true, "", time.Now().UTC())
	if err := mesh.SaveAgentStatus(meshDir, st); err != nil {
		return err
	}
	if err := fixMeshOwnership(meshDir); err != nil {
		return err
	}
	_ = mesh.NewEventLog(filepath.Join(meshDir, "events.jsonl")).Append(mesh.Event{
		Level: "info", Type: "ExitRotated", NodeID: id.NodeID, NodeName: id.NodeName,
		Message: fmt.Sprintf("已轮换节点 %s 的集群专用出口凭据", id.NodeName),
	})
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{"applied": true, "node_name": id.NodeName, "host": updated.Host, "active_revision": updated.id()}))
		return err
	}
	_, err = fmt.Fprintf(rt.stdout, "已轮换节点 %s (公网 IP %s) 的集群专用出口凭据，其余入口节点将在下次心跳同步后自动切换。\n", id.NodeName, formatHostOrDash(updated.Host))
	return err
}

func (rt meshRuntime) cmdRevoke(opts meshCLIOptions) error {
	id, _, err := rt.requireControlPlane()
	if err != nil {
		return err
	}
	if opts.node == "" {
		return errors.New("请用 --node 指定要吊销的节点编号")
	}
	meshDir := rt.meshDir()
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
	if err != nil {
		return err
	}
	if !opts.apply {
		var host string
		for _, r := range cpSrv.StateSnapshot().Nodes {
			if strings.EqualFold(r.NodeName, opts.node) || r.NodeID == opts.node {
				host = r.Status.Host
				break
			}
		}
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(object{"applied": false, "node": opts.node, "host": host}))
			return err
		}
		_, err = fmt.Fprintf(rt.stdout, "预览 · 将吊销节点 %s (公网 IP %s) 证书并从全网入口与 Sub-Store 摘除，添加 --apply 执行\n", opts.node, formatHostOrDash(host))
		return err
	}
	ctrlPort := 0
	if len(id.ControlPlanes) > 0 {
		ctrlPort = id.ControlPlanes[0].ControlPort
	}
	var rec mesh.ClusterNodeRecord
	var localCommitted bool
	var syncRes meshSyncResult
	svcOK, permsOK, fnErr, postErr := rt.runWithControlPlaneDaemonPaused(ctrlPort, func() error {
		freshSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
		if err != nil {
			return err
		}
		revoked, err := freshSrv.RevokeNode(opts.node, "admin_revoked")
		rec = revoked
		if revoked.NodeID != "" {
			localCommitted = true
		}
		if err != nil {
			return err
		}
		st := freshSrv.StateSnapshot()
		if selfRec, ok := st.Nodes[id.NodeID]; ok && selfRec.DesiredSpec.NodeID != "" {
			if err := mesh.SaveAgentSpec(meshDir, selfRec.DesiredSpec); err != nil {
				return fmt.Errorf("吊销已本地提交，但写入控制机 NodeSpec 失败：%w", err)
			}
		}
		if err := fixMeshOwnership(meshDir); err != nil {
			return fmt.Errorf("吊销已本地提交，但校验集群目录权限失败：%w", err)
		}
		// Trigger immediate local sync & Sub-Store update on control plane.
		// Never roll back the committed CRL revocation if downstream propagation fails!
		res, syncErr := rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
		syncRes = res
		if syncErr != nil {
			return fmt.Errorf("证书吊销已本地提交，但控制机本机协调失败：%w", syncErr)
		}
		return nil
	})
	if _, hasPermErr := syncRes.SubStoreErrors["_permissions"]; hasPermErr {
		permsOK = false
	}
	rollout, rolloutErr := rt.loadRolloutSummary()
	subSynced := rolloutErr == nil && rolloutSubscriptionsSynced(rollout) && len(syncRes.SubStoreErrors) == 0
	criticalErr := errors.Join(fnErr, postErr)
	partialFail := criticalErr != nil || !svcOK || !permsOK || rolloutErr != nil || len(syncRes.SubStoreErrors) > 0
	if opts.jsonOutput {
		out := object{
			"applied":              localCommitted,
			"revoked_node_id":      rec.NodeID,
			"revoked_node_name":    rec.NodeName,
			"revoked_host":         rec.Status.Host,
			"local_committed":      localCommitted,
			"service_healthy":      svcOK,
			"permissions_verified": permsOK,
			"cluster_converged":    rolloutErr == nil && rollout.Converged,
			"subscription_synced":  subSynced,
			"partial_failure":      partialFail,
			"rollout":              rollout,
		}
		if len(syncRes.SubStoreErrors) > 0 {
			out["substore_errors"] = syncRes.SubStoreErrors
		}
		if criticalErr != nil {
			out["error"] = mesh.SanitizeMessage(criticalErr.Error())
		}
		if _, wErr := rt.stdout.Write(asJSON(out)); wErr != nil {
			return wErr
		}
		return criticalErr
	}
	if criticalErr != nil {
		return criticalErr
	}
	_, _ = fmt.Fprintf(rt.stdout, "已吊销节点 %s (公网 IP %s · ID %s) 并触发全网摘除。\n", rec.NodeName, formatHostOrDash(rec.Status.Host), rec.NodeID)
	if len(syncRes.SubStoreErrors) > 0 {
		_, _ = fmt.Fprintf(rt.stdout, "告警 · 证书吊销已本地提交，但外部 Sub-Store 订阅同步存在部分失败（请检查 mesh sub status）\n")
	}
	return writeRolloutText(rt.stdout, rollout)
}

// --- Hidden daemon entrypoints: mesh _agent & mesh _issuer ---

func (rt meshRuntime) cmdRunIssuer(opts meshCLIOptions) error {
	idle, err := time.ParseDuration(opts.idleTimeout)
	if err != nil {
		idle = 30 * time.Second
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Support systemd socket activation (LISTEN_FDS=1 -> fd 3).
	var ln net.Listener
	if os.Getenv("LISTEN_FDS") == "1" {
		f := os.NewFile(3, "systemd-issuer-sock")
		if f != nil {
			if fln, err := net.FileListener(f); err == nil {
				ln = fln
			}
			_ = f.Close()
		}
	}
	issuer := &mesh.RootIssuer{MeshDir: rt.meshDir()}
	return mesh.ServeIssuerUnixSocket(ctx, opts.socket, ln, issuer, idle)
}

func (rt meshRuntime) cmdRunAgent(opts meshCLIOptions) error {
	meshDir := rt.meshDir()
	id, err := mesh.LoadAgentIdentity(meshDir)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if id.IsControlPlane {
		if len(id.ControlPlanes) == 0 || id.ControlPlanes[0].ControlPort <= 0 {
			return errors.New("控制机身份缺少 control_port")
		}
		issuerClient := mesh.NewUnixSocketIssuerClient(opts.socket)
		cpSrv, err := mesh.NewAgentControlPlane(meshDir, issuerClient, id.CACertPEM)
		if err != nil {
			return err
		}
		cpSrv.OnStateChanged = func(st mesh.ClusterState, compiled mesh.CompiledCluster) {
			if selfSpec, ok := compiled.NodeSpecs[id.NodeID]; ok {
				_ = mesh.SaveAgentSpec(meshDir, selfSpec)
			}
			_ = mesh.TouchSyncTrigger(meshDir, fmt.Sprintf("cp-gen=%d", st.SpecGen))
		}
		ln, err := mesh.ListenAndServeControlPlane(ctx, id.ControlPlanes[0].ControlPort, "", "", id.CACertPEM, cpSrv)
		if err != nil {
			return err
		}
		defer ln.Close()

		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				cpSrv.TickLeases(time.Now().UTC())
			}
		}
	}

	// Member node agent loop: maintain Control-over-REALITY tunnel and send periodic heartbeats.
	if len(id.ControlPlanes) == 0 {
		return errors.New("缺少控制机连接端点")
	}
	var dial mesh.DialFunc
	var cleanup func()
	var tunnelDone <-chan struct{}
	if rt.dialOverride != nil || id.ControlPlanes[0].ControlPort > 0 {
		dial, cleanup, err = rt.dialControlPlane(ctx, id.ControlPlanes[0])
		if err != nil {
			return err
		}
	} else {
		tunnel, tErr := startRealityTunnel(ctx, corePath, id.ControlPlanes[0])
		if tErr != nil {
			return tErr
		}
		dial = tunnel.DialContext
		cleanup = tunnel.Close
		tunnelDone = tunnel.done
	}
	defer cleanup()

	agent, err := mesh.NewNodeAgent(meshDir, dial)
	if err != nil {
		return err
	}
	defer agent.Close()

	interval := mesh.DefaultMaintenanceConfig().HeartbeatInterval.Duration
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	refreshInterval := func() {
		spec, err := mesh.LoadAgentSpec(meshDir)
		next := spec.Maintenance.HeartbeatInterval.Duration
		if err == nil && next >= 10*time.Second && next <= 5*time.Minute && next != interval {
			interval = next
			ticker.Reset(interval)
		}
	}
	refreshInterval()
	evLog := mesh.NewEventLog(filepath.Join(meshDir, "events.jsonl"))
	consecutiveFailures := 0
	lastErrKind := ""
	runAgentStep := func() {
		changed, renewed, stepErr := agent.Step(ctx)
		if changed {
			refreshInterval()
		}
		if stepErr != nil {
			consecutiveFailures++
			errKind := "HeartbeatFailed"
			if strings.Contains(stepErr.Error(), "证书续签") {
				errKind = "CertRenewFailed"
			}
			safeMsg := mesh.SanitizeMessage(stepErr.Error())
			_, _ = fmt.Fprintf(os.Stderr, "[xrayctl-mesh] %s (failures=%d): %s\n", errKind, consecutiveFailures, safeMsg)
			if consecutiveFailures == 1 || consecutiveFailures%5 == 0 || errKind != lastErrKind {
				_ = evLog.Append(mesh.Event{
					Level: "error", Type: errKind, NodeID: id.NodeID, NodeName: id.NodeName,
					Reason:  fmt.Sprintf("consecutive_failures=%d", consecutiveFailures),
					Message: safeMsg,
				})
				lastErrKind = errKind
			}
			return
		}
		if consecutiveFailures > 0 {
			_ = evLog.Append(mesh.Event{
				Level: "info", Type: "HeartbeatRecovered", NodeID: id.NodeID, NodeName: id.NodeName,
				Message: fmt.Sprintf("节点 %s 心跳与控制面通信已恢复（此前连续失败 %d 次）", id.NodeName, consecutiveFailures),
			})
			consecutiveFailures = 0
			lastErrKind = ""
		}
		if renewed {
			_ = evLog.Append(mesh.Event{
				Level: "info", Type: "CertAutoRenewed", NodeID: id.NodeID, NodeName: id.NodeName,
				Message: fmt.Sprintf("节点 %s mTLS 客户端证书已自动续签并生效", id.NodeName),
			})
		}
	}

	// Run immediate initial heartbeat.
	runAgentStep()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tunnelDone:
			return errors.New("Control-over-REALITY 本地隧道异常退出，等待 systemd 重启")
		case <-ticker.C:
			runAgentStep()
		}
	}
}
