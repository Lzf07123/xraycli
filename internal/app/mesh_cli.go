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
  mesh token create [--role auto|exit|entry|relay] [--name 编号] [--ttl 30m] [--uses 1] [--print-join-command] [--output 文件] [--json]
  mesh token list [--json]
  mesh token revoke --id 令牌编号 [--json]
  mesh join [--token-stdin | --file 文件] [--role 角色] [--name 编号] [--dry-run] [--json]
  mesh leave [--apply] [--force] [--json]
  mesh apply --file cluster.yaml [--dry-run] [--wait] [--timeout 2m] [--json]
  mesh spec show [--effective] [--json]
  mesh spec init-template [--secret] [--output 文件]
  mesh rollout status [--json]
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
	role             string
	name             string
	controlHost      string
	ttl              string
	uses             int
	printJoinCommand bool
	out              string
	file             string
	tokenStdin       bool
	id               string
	node             string
	sub              string
	level            string
	since            string
	timeout          string
	dryRun           bool
	apply            bool
	force            bool
	wait             bool
	effective        bool
	secret           bool
	jsonOutput       bool
	freezeProto      bool
	unfreezeProto    bool
	socket           string
	idleTimeout      string
}

func buildMeshFlagSet(subAction string, opts *meshCLIOptions) (*flag.FlagSet, bool) {
	fs := newLongFlagSet("mesh " + subAction)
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
	case "apply":
		fs.StringVar(&opts.file, "file", "", "ClusterSpec YAML 配置文件路径")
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
		fs.StringVar(&opts.sub, "subscription", "", "仅测试指定订阅名，默认测试全部启用订阅")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出只读契约检测结果")
	case "sub status":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出各订阅推送与指纹状态")
	case "sub sync":
		fs.StringVar(&opts.sub, "subscription", "", "仅同步指定订阅名")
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
	case "apply":
		return rt.cmdApply(opts)
	case "spec show":
		return rt.cmdSpecShow(opts)
	case "rollout status":
		return rt.cmdRolloutStatus(opts)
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
	case "sub test":
		return rt.cmdSubTest(opts)
	case "sub status":
		return rt.cmdSubStatus(opts)
	case "sub sync":
		return rt.cmdSubSync(opts)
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

// withControlPlaneDaemonPaused stops xrayctl-mesh.service before mutating
// control-plane cluster_state.json from CLI and restarts it right afterward.
// This guarantees two critical properties on real hosts (zero impact on
// xrayctl.service data-plane traffic):
//  1. An older running daemon (e.g. after RPM upgrade without %post scripts)
//     can never overwrite disk changes or resurrect pruned/kicked nodes.
//  2. The freshly started daemon immediately runs the latest xrayctl binary
//     with the exact post-mutation state on disk.
func (rt meshRuntime) withControlPlaneDaemonPaused(ctrlPort int, fn func() error) error {
	if rt.systemd.ctl == nil {
		return fn()
	}
	if err := rt.systemd.stopAgent(); err != nil {
		return fmt.Errorf("暂停 %s 失败，为避免并发写回状态已中止操作：%w", meshAgentUnit, err)
	}
	var fnErr error
	defer func() {
		_ = fixMeshOwnership(rt.meshDir())
		_ = rt.systemd.startAgent()
		if ctrlPort > 0 && fnErr == nil {
			_ = verifyControlPlaneListening(ctrlPort, 5*time.Second)
		}
	}()
	fnErr = fn()
	return fnErr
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
	srvCert, srvKey, err := mesh.IssueServerCertificate(ca)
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
	if err := mesh.SaveTokenStore(filepath.Join(meshDir, "tokens.json"), mesh.TokenStore{}); err != nil {
		return err
	}
	if err := mesh.SaveRevokedStore(filepath.Join(meshDir, "revoked.json"), mesh.RevokedStore{}); err != nil {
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
		ServerCertPEM:  srvCert,
		ServerKeyPEM:   srvKey,
		JoinedAt:       now,
	}
	if err := mesh.SaveAgentIdentity(meshDir, agentID); err != nil {
		return err
	}
	if err := mesh.SaveRootTrust(meshDir, mesh.RootTrust{
		ClusterID:      ca.ClusterID,
		NodeID:         nodeID,
		NodeName:       nodeName,
		IsControlPlane: true,
		CACertPEM:      ca.CertPEM,
		SavedAt:        now,
	}); err != nil {
		return err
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
		NoProxy:       role == mesh.RoleNone,
		ExposeExit:    mesh.CanProvideExit(role),
	}
	defaultSpec.DesiredHash = defaultSpec.ComputeHash()
	_ = mesh.SaveAgentSpec(meshDir, defaultSpec)

	selfStatus := buildNodeStatus(updated, agentID, defaultSpec, 0, defaultSpec.DesiredHash, mesh.PhaseConverged, "converged", "", nil, 0, false, true, "", now)
	_ = mesh.SaveAgentStatus(meshDir, selfStatus)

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
	id, err := mesh.LoadAgentIdentity(meshDir)
	if err != nil {
		return mesh.AgentIdentity{}, mesh.ClusterCA{}, errors.New("该命令仅可在集群控制机上执行（请先运行 mesh init）")
	}
	if trust, tErr := mesh.LoadRootTrust(meshDir); tErr == nil {
		id.IsControlPlane = trust.IsControlPlane
		id.ClusterID = trust.ClusterID
		id.NodeID = trust.NodeID
	}
	if !id.IsControlPlane {
		return mesh.AgentIdentity{}, mesh.ClusterCA{}, errors.New("该命令仅可在集群控制机上执行（请先运行 mesh init）")
	}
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
	_ = fixMeshOwnership(rt.meshDir())
	if rt.systemd.ctl != nil && cp.ControlPort > 0 {
		_, sockErr := os.Stat(rt.issuerSocket)
		if err := verifyControlPlaneListening(cp.ControlPort, 600*time.Millisecond); err != nil || sockErr != nil {
			_ = rt.systemd.installUnits(true)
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

	if opts.out != "" {
		if err := writeAtomic(opts.out, []byte(joinURI+"\n"), 0600, false); err != nil {
			return err
		}
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{
			"id":            rec.ID,
			"allowed_roles": rec.AllowedRoles,
			"node_name":     rec.NodeName,
			"expires_at":    rec.ExpiresAt.Format(time.RFC3339),
			"max_uses":      rec.MaxUses,
			"join_token":    joinURI,
			"join_command":  joinCmd,
			"out_file":      opts.out,
		}))
		return err
	}
	if opts.printJoinCommand {
		_, err = fmt.Fprintf(rt.stdout, "# 令牌 ID: %s · 角色边界: %s · 有效期至: %s · 次数: %d\n%s",
			rec.ID, strings.Join(rec.AllowedRoles, ","), rec.ExpiresAt.Format(time.RFC3339), rec.MaxUses, joinCmd)
		return err
	}
	if opts.out != "" {
		_, err = fmt.Fprintf(rt.stdout, "加入口令已保存至 %s (0600) · ID %s · 有效期至 %s · 次数 %d\n", opts.out, rec.ID, rec.ExpiresAt.Format(time.RFC3339), rec.MaxUses)
		return err
	}
	_, err = fmt.Fprintf(rt.stdout, "令牌 ID: %s · 角色: %s · 有效期至: %s · 次数: %d\n%s\n提示: 加 --print-join-command 可输出可直接复制粘贴的加入命令。\n",
		rec.ID, strings.Join(rec.AllowedRoles, ","), rec.ExpiresAt.Format(time.RFC3339), rec.MaxUses, joinURI)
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

	if err := ensureMeshUserAndDirs(meshDir); err != nil {
		return err
	}
	now := time.Now().UTC()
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
	_ = fixMeshOwnership(meshDir)

	// Reconcile local node immediately (assigns NodeName, ExitUUID, unified naming, and initial spec).
	syncRes, syncErr := rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
	if syncErr != nil {
		return fmt.Errorf("入群后首次本地协调失败，%w", syncErr)
	}

	// Send immediate verified heartbeat back to control plane so control plane receives ExitEndpoints & PublishedRoutes!
	mClient, err := mesh.NewMTLSClient(resp.ClientCertPEM, keyPEM, resp.CACertPEM, dial)
	if err == nil {
		defer mClient.Close()
		if st, loadErr := mesh.LoadAgentStatus(meshDir); loadErr == nil {
			if hbResp, hbErr := mClient.Heartbeat(ctx, mesh.HeartbeatRequest{Status: st}); hbErr == nil {
				_ = mesh.SaveAgentSpec(meshDir, hbResp.Spec)
			}
		}
	}

	_ = fixMeshOwnership(meshDir)
	if err := rt.systemd.installUnits(false); err != nil {
		return err
	}

	outObj := object{
		"cluster_id":      resp.ClusterID,
		"node_id":         resp.NodeID,
		"node_name":       resp.NodeName,
		"host":            current.Host,
		"name_adjusted":   resp.NameAdjusted,
		"role":            resp.Role,
		"region":          reg,
		"cert_expires_at": resp.CertExpiresAt.Format(time.RFC3339),
		"sync_phase":      syncRes.Phase,
		"applied_gen":     syncRes.AppliedGen,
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

// --- mesh leave ---

func (rt meshRuntime) cmdLeave(opts meshCLIOptions) error {
	meshDir := rt.meshDir()
	id, err := mesh.LoadAgentIdentity(meshDir)
	if err != nil {
		return errors.New("本机当前未加入任何集群")
	}
	var localHost string
	if st, stErr := mesh.LoadAgentStatus(meshDir); stErr == nil {
		localHost = st.Host
	}
	if !opts.apply {
		view := object{
			"applied":          false,
			"cluster_id":       id.ClusterID,
			"node_id":          id.NodeID,
			"node_name":        id.NodeName,
			"host":             localHost,
			"is_control_plane": id.IsControlPlane,
			"actions":          []string{"通告控制机 draining", "移除集群托管 systemd 单元", "剥离托管上游并恢复单机独立代理模式", "清理 " + meshDir},
		}
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(view))
			return err
		}
		_, err = fmt.Fprintf(rt.stdout, "预览 · 退出集群 %s · 节点 %s (%s)\n将通告控制机平滑摘除，停止并移除集群守护单元，保留本机单节点独立代理可用。添加 --apply 执行。\n", id.ClusterID, id.NodeName, localHost)
		return err
	}

	var drainErr error
	if !id.IsControlPlane && len(id.ControlPlanes) > 0 {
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
			return fmt.Errorf("无法向控制机发送 draining 下线通告（加 --force 可强制本地退群），%w", drainErr)
		}
	}

	_, _ = rt.systemd.removeUnits()

	// Restore standalone single-node mode (keep static upstreams, strip mesh config & managed upstreams).
	if s, err := load(rt.statePath); err == nil && s.Revision != "" {
		if cur, err := readNode(filepath.Dir(rt.statePath), s.Revision); err == nil {
			var staticUps []upstream
			for _, up := range cur.Upstreams {
				if !up.isManaged() {
					staticUps = append(staticUps, up)
				}
			}
			_, _ = rt.dep.up(request{
				options:          options{path: rt.statePath},
				clearMesh:        true,
				meshSync:         true,
				meshUpstreams:    staticUps,
				meshUpstreamsSet: true,
			})
		}
	}
	if err := os.RemoveAll(meshDir); err != nil {
		return err
	}
	restoreStandaloneStateDirMode(rt.statePath)

	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{"applied": true, "left_cluster": id.ClusterID, "node_name": id.NodeName, "host": localHost, "forced": opts.force}))
		return err
	}
	_, err = fmt.Fprintf(rt.stdout, "已退出集群 %s · 节点 %s (%s)，本机已恢复单节点独立代理模式。\n", id.ClusterID, id.NodeName, localHost)
	return err
}

// --- mesh apply ---

func (rt meshRuntime) cmdApply(opts meshCLIOptions) error {
	id, _, err := rt.requireControlPlane()
	if err != nil {
		return err
	}
	if opts.file == "" {
		return errors.New("请用 --file 指定 ClusterSpec YAML 文件路径")
	}
	specData, err := mesh.ReadFileSafe(opts.file, mesh.MaxClusterYAMLSize)
	if err != nil {
		return err
	}
	spec, err := mesh.ParseClusterSpec(specData)
	if err != nil {
		return err
	}
	meshDir := rt.meshDir()
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
	if err != nil {
		return err
	}
	st := cpSrv.StateSnapshot()
	records := make([]mesh.ClusterNodeRecord, 0, len(st.Nodes))
	for _, rec := range st.Nodes {
		records = append(records, rec)
	}

	if opts.dryRun {
		compiled, err := mesh.Compile(spec, st.ClusterID, records, st.ControlPlanes, st.SpecGen+1)
		if err != nil {
			return err
		}
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(compiled.Redacted()))
			return err
		}
		return writeCompiledPreview(rt.stdout, compiled, nodeHostMap(records))
	}

	ctrlPort := 0
	if len(id.ControlPlanes) > 0 {
		ctrlPort = id.ControlPlanes[0].ControlPort
	}
	var compiled mesh.CompiledCluster
	var syncRes meshSyncResult
	err = rt.withControlPlaneDaemonPaused(ctrlPort, func() error {
		// Re-read cluster state after stopping daemon so no last-millisecond heartbeat is lost.
		freshSrv, rErr := mesh.NewControlPlaneServer(meshDir, nil)
		if rErr != nil {
			return rErr
		}
		if err := mesh.WriteFileAtomic(filepath.Join(meshDir, "cluster.yaml"), specData, 0640); err != nil {
			return err
		}
		c, err := freshSrv.ApplySpec(spec)
		if err != nil {
			return err
		}
		compiled = c
		// Push updated NodeSpec to control plane's own local agent directory and reconcile immediately!
		// Avoid touching sync.trigger right before running reconcileMeshNode in-process so background
		// xrayctl-sync.service does not race on selection.json.lock.
		if selfSpec, ok := compiled.NodeSpecs[id.NodeID]; ok {
			_ = mesh.SaveAgentSpec(meshDir, selfSpec)
		}
		_ = fixMeshOwnership(meshDir)
		res, syncErr := rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
		if syncErr != nil {
			return fmt.Errorf("ClusterSpec gen=%d 已写入，但控制机本机协调失败：%w", compiled.DesiredGen, syncErr)
		}
		syncRes = res
		return nil
	})
	if err != nil {
		return err
	}

	// If --wait is requested, poll cluster_state.json until all nodes converge & Sub-Store synced (or timeout).
	var rollout mesh.RolloutSummary
	if opts.wait {
		waitDur, err := time.ParseDuration(opts.timeout)
		if err != nil || waitDur <= 0 {
			waitDur = 2 * time.Minute
		}
		rollout, err = rt.waitForRollout(compiled.DesiredGen, waitDur)
		if opts.jsonOutput {
			_, _ = rt.stdout.Write(asJSON(object{
				"applied":     true,
				"desired_gen": compiled.DesiredGen,
				"local_sync":  syncRes,
				"rollout":     rollout,
			}))
		} else {
			_ = writeRolloutText(rt.stdout, rollout)
		}
		return err
	}

	stAfter := cpSrv.StateSnapshot()
	if reloaded, rErr := mesh.NewControlPlaneServer(meshDir, nil); rErr == nil {
		stAfter = reloaded.StateSnapshot()
	}
	recsAfter := make([]mesh.ClusterNodeRecord, 0, len(stAfter.Nodes))
	for _, r := range stAfter.Nodes {
		recsAfter = append(recsAfter, r)
	}
	metaMap, _ := mesh.LoadSubPushMetaMap(meshDir)
	rollout = mesh.BuildRolloutSummary(compiled, recsAfter, metaMap)

	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{
			"applied":     true,
			"desired_gen": compiled.DesiredGen,
			"local_sync":  syncRes,
			"rollout":     rollout,
		}))
		return err
	}
	_, _ = fmt.Fprintf(rt.stdout, "已应用 ClusterSpec (gen=%d) · 本机 %s (%s) 状态 %s\n", compiled.DesiredGen, syncRes.NodeName, formatHostOrDash(syncRes.Host), syncRes.Phase)
	return writeRolloutText(rt.stdout, rollout)
}

func (rt meshRuntime) waitForRollout(targetGen uint64, timeout time.Duration) (mesh.RolloutSummary, error) {
	meshDir := rt.meshDir()
	deadline := time.Now().Add(timeout)
	for {
		cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
		if err != nil {
			return mesh.RolloutSummary{}, err
		}
		st := cpSrv.StateSnapshot()
		recs := make([]mesh.ClusterNodeRecord, 0, len(st.Nodes))
		for _, r := range st.Nodes {
			recs = append(recs, r)
		}
		metaMap, _ := mesh.LoadSubPushMetaMap(meshDir)
		summary := mesh.BuildRolloutSummary(cpSrv.CompiledSnapshot(), recs, metaMap)
		if summary.Converged && summary.DesiredGen >= targetGen {
			return summary, nil
		}
		if summary.FailedCnt > 0 || time.Now().After(deadline) {
			var reasons []string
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
	recs := make([]mesh.ClusterNodeRecord, 0, len(st.Nodes))
	for _, r := range st.Nodes {
		recs = append(recs, r)
	}
	metaMap, _ := mesh.LoadSubPushMetaMap(meshDir)
	return mesh.BuildRolloutSummary(cpSrv.CompiledSnapshot(), recs, metaMap), nil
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
	recs := make([]mesh.ClusterNodeRecord, 0, len(st.Nodes))
	for _, r := range st.Nodes {
		recs = append(recs, r)
	}
	metaMap, _ := mesh.LoadSubPushMetaMap(meshDir)
	summary := mesh.BuildRolloutSummary(cpSrv.CompiledSnapshot(), recs, metaMap)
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
		status := "仅本地快照（未配置 Sub-Store 凭据）"
		if !sub.Enabled {
			status = "已停用"
		} else if !sub.Synced {
			status = "存在缺口或失败"
		} else if sub.LastPushedRev != "" && sub.LastPushedRev == sub.SubRevision {
			status = "已推送 Sub-Store"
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
	ctrlPort := 0
	if len(id.ControlPlanes) > 0 {
		ctrlPort = id.ControlPlanes[0].ControlPort
	}
	var targetHost, targetName string
	err = rt.withControlPlaneDaemonPaused(ctrlPort, func() error {
		cpSrv, err := mesh.NewControlPlaneServer(rt.meshDir(), nil)
		if err != nil {
			return err
		}
		if err := cpSrv.SetNodeRole(opts.node, opts.role); err != nil {
			return err
		}
		_ = fixMeshOwnership(rt.meshDir())
		st := cpSrv.StateSnapshot()
		for _, rec := range st.Nodes {
			if strings.EqualFold(rec.NodeName, opts.node) || rec.NodeID == opts.node {
				targetHost = rec.Status.Host
				targetName = rec.NodeName
				break
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if targetName == "" {
		targetName = opts.node
	}
	rollout, _ := rt.loadRolloutSummary()
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{"updated": true, "node": targetName, "host": targetHost, "role": opts.role, "rollout": rollout}))
		return err
	}
	_, _ = fmt.Fprintf(rt.stdout, "已将节点 %s (%s) 的角色更新为 %s，并重新编译 ClusterSpec\n", targetName, formatHostOrDash(targetHost), opts.role)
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
	err = rt.withControlPlaneDaemonPaused(ctrlPort, func() error {
		freshSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
		if err != nil {
			return err
		}
		kicked, err := freshSrv.KickNode(opts.node, "admin_kicked")
		if err != nil {
			return err
		}
		rec = kicked
		_ = fixMeshOwnership(meshDir)
		_, _ = rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
		return nil
	})
	if err != nil {
		return err
	}
	rollout, _ := rt.loadRolloutSummary()
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{
			"applied":          true,
			"kicked_node_id":   rec.NodeID,
			"kicked_node_name": rec.NodeName,
			"kicked_host":      rec.Status.Host,
			"rollout":          rollout,
		}))
		return err
	}
	_, _ = fmt.Fprintf(rt.stdout, "已踢出节点 %s (公网 IP %s · ID %s)，证书已吊销并已触发全网摘除与订阅更新。\n",
		rec.NodeName, formatHostOrDash(rec.Status.Host), rec.NodeID)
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
	err = rt.withControlPlaneDaemonPaused(ctrlPort, func() error {
		freshSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
		if err != nil {
			return err
		}
		list, err := freshSrv.PruneRemovedNodes()
		if err != nil {
			return err
		}
		pruned = list
		_ = fixMeshOwnership(meshDir)
		_, _ = rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
		return nil
	})
	if err != nil {
		return err
	}
	rollout, _ := rt.loadRolloutSummary()
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{"applied": true, "pruned": toView(pruned), "rollout": rollout}))
		return err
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
	dest := filepath.Join(rt.meshDir(), "substore.secret.yaml")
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
	path := filepath.Join(meshDir, "substore.secret.yaml")
	if spec, err := mesh.LoadClusterSpecFile(filepath.Join(meshDir, "cluster.yaml")); err == nil {
		if spec.SubStore.CredentialsFile != "" && spec.SubStore.CredentialsFile != mesh.DefaultCredsFile {
			path = spec.SubStore.CredentialsFile
		}
	}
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

func (rt meshRuntime) cmdSubTest(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	creds, err := rt.loadSubStoreCreds()
	if err != nil {
		return err
	}
	spec, err := mesh.LoadClusterSpecFile(filepath.Join(rt.meshDir(), "cluster.yaml"))
	if err != nil {
		return errors.New("请先使用 xrayctl mesh apply --file cluster.yaml 声明订阅列表")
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
	metaMap, err := mesh.LoadSubPushMetaMap(rt.meshDir())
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
		synced := r.LastError == "" && r.SubRevision != "" && r.LastPushedRev == r.SubRevision
		pushedAt := "-"
		if !r.LastPushAt.IsZero() {
			pushedAt = r.LastPushAt.Format(time.RFC3339)
		}
		fmt.Fprintf(rt.stdout, "%-16s (%-9s) · 线路 %d/%d · 已推送 %t · rev=%s · pushed=%s · at=%s\n",
			r.Subscription, r.Format, r.RouteCount, r.DesiredCount, synced, shortHash(r.SubRevision), shortHash(r.LastPushedRev), pushedAt)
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

func (rt meshRuntime) cmdSubSync(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	meshDir := rt.meshDir()
	if !opts.apply {
		cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
		if err != nil {
			return err
		}
		st := cpSrv.StateSnapshot()
		recs := make([]mesh.ClusterNodeRecord, 0, len(st.Nodes))
		for _, r := range st.Nodes {
			recs = append(recs, r)
		}
		compiled := cpSrv.CompiledSnapshot()
		metaMap, _ := mesh.LoadSubPushMetaMap(meshDir)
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
			needPush := opts.force || metaMap[name].LastPushedRev != agg.SubRevision
			previews = append(previews, object{
				"subscription": name, "format": agg.Format, "routes": len(agg.Routes),
				"desired": agg.DesiredCount, "missing": agg.MissingRoutes,
				"sub_revision": agg.SubRevision, "need_push": needPush,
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
	credsPath := filepath.Join(rt.meshDir(), "substore.secret.yaml")
	metaPath := filepath.Join(rt.meshDir(), "subscriptions", "meta.json")
	if !opts.apply {
		if opts.jsonOutput {
			_, err := rt.stdout.Write(asJSON(object{"applied": false, "remove": []string{credsPath, metaPath}}))
			return err
		}
		_, err := fmt.Fprintf(rt.stdout, "预览 · 将清理 %s 与 %s，添加 --apply 执行\n", credsPath, metaPath)
		return err
	}
	_ = removeFile(credsPath)
	_ = removeFile(metaPath)
	if opts.jsonOutput {
		_, err := rt.stdout.Write(asJSON(object{"applied": true}))
		return err
	}
	_, err := fmt.Fprintln(rt.stdout, "已清理本地外部 Sub-Store 凭据与推送状态")
	return err
}

// --- mesh rotate-exit & revoke ---

func (rt meshRuntime) cmdRotateExit(opts meshCLIOptions) error {
	meshDir := rt.meshDir()
	id, err := mesh.LoadAgentIdentity(meshDir)
	if err != nil {
		return errors.New("本机未加入集群")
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
			_, err = rt.stdout.Write(asJSON(object{"applied": false, "node_name": id.NodeName, "rotate_vless_exit": true, "rotate_hy2_exit": cur.Hy2 != nil}))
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
	if cur.Hy2 != nil {
		nextMesh.ExitHy2Auth, err = randomHy2Secret()
		if err != nil {
			return err
		}
	}
	updated, err := rt.dep.up(request{options: options{path: rt.statePath}, meshConfig: &nextMesh, meshSync: true})
	if err != nil {
		return err
	}
	spec, _ := mesh.LoadAgentSpec(meshDir)
	prevSt, _ := mesh.LoadAgentStatus(meshDir)
	st := buildNodeStatus(updated, id, spec, prevSt.AppliedGen, prevSt.AppliedHash, mesh.PhaseConverged, "converged", "", nil, 0, false, true, "", time.Now().UTC())
	_ = mesh.SaveAgentStatus(meshDir, st)
	_ = fixMeshOwnership(meshDir)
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
	err = rt.withControlPlaneDaemonPaused(ctrlPort, func() error {
		freshSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
		if err != nil {
			return err
		}
		revoked, err := freshSrv.RevokeNode(opts.node, "admin_revoked")
		if err != nil {
			return err
		}
		rec = revoked
		_ = fixMeshOwnership(meshDir)
		// Trigger immediate local sync & Sub-Store update on control plane.
		_, _ = rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
		return nil
	})
	if err != nil {
		return err
	}
	rollout, _ := rt.loadRolloutSummary()
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{"applied": true, "revoked_node_id": rec.NodeID, "revoked_node_name": rec.NodeName, "revoked_host": rec.Status.Host, "rollout": rollout}))
		return err
	}
	_, _ = fmt.Fprintf(rt.stdout, "已吊销节点 %s (公网 IP %s · ID %s) 并触发全网摘除。\n", rec.NodeName, formatHostOrDash(rec.Status.Host), rec.NodeID)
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
		cpSrv, err := mesh.NewControlPlaneServer(meshDir, issuerClient)
		if err != nil {
			return err
		}
		cpSrv.OnStateChanged = func(st mesh.ClusterState, compiled mesh.CompiledCluster) {
			if selfSpec, ok := compiled.NodeSpecs[id.NodeID]; ok {
				_ = mesh.SaveAgentSpec(meshDir, selfSpec)
			}
			_ = mesh.TouchSyncTrigger(meshDir, fmt.Sprintf("cp-gen=%d", st.SpecGen))
		}
		ln, err := mesh.ListenAndServeControlPlane(ctx, id.ControlPlanes[0].ControlPort, id.ServerCertPEM, id.ServerKeyPEM, id.CACertPEM, cpSrv)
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

	interval := 30 * time.Second
	if spec, err := mesh.LoadAgentSpec(meshDir); err == nil && spec.Maintenance.HeartbeatInterval.Duration >= 10*time.Second {
		interval = spec.Maintenance.HeartbeatInterval.Duration
	}
	// Run immediate initial heartbeat.
	_, _, _ = agent.Step(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tunnelDone:
			return errors.New("Control-over-REALITY 本地隧道异常退出，等待 systemd 重启")
		case <-ticker.C:
			_, _, _ = agent.Step(ctx)
		}
	}
}
