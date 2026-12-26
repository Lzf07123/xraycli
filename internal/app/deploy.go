package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"xrayctl/internal/core"
	"xrayctl/internal/mesh"
	"xrayctl/internal/probe"
)

type deployment struct {
	service        service
	fw             firewallCmd
	offlineFw      firewallCmd
	probe          probe.CheckFunc
	checkUpstream  func(context.Context, upstream) error
	install        func(string, func() error) error
	discardCore    func(string) error
	validate       func(bundle) error
	measure        func(context.Context, string) probe.Result
	prepareVerify  func(context.Context, string, string) (routeVerifier, error)
	detectPublicIP func(context.Context) (string, error)
	sshPort        int
}

type request struct {
	options
	host, archive                                       string
	tags                                                []string
	edit                                                string
	upstreamName                                        string
	upstreamFile                                        string
	allowDirect                                         bool
	noDirect                                            bool
	rollback                                            bool
	revision                                            string
	upgradeCore                                         bool
	force                                               bool
	preview                                             io.Writer
	jsonPlan                                            bool
	hy2, noHy2, rotateHy2Cert                           bool
	hy2Port, hy2Cert, hy2Key, hy2SNI, rotateHy2Password string
	includeManaged                                      bool
	restoredLinks                                       map[string]linkIdentity
	meshConfig                                          *meshNodeConfig
	clearMesh                                           bool
	meshSync                                            bool
	meshUpstreams                                       []upstream
	meshUpstreamsSet                                    bool
	verifyOnlyRoutes                                    []string
}

func (r request) validateEdit() error {
	switch r.edit {
	case "upstream add", "upstream update", "upstream remove", "upstream detach":
		if r.upstreamName == "" {
			return errors.New("请用 --name 指定上游名称")
		}
		if (r.edit == "upstream add" || r.edit == "upstream update") && r.upstreamFile == "" {
			return errors.New("请用 --file 指定上游链接文件")
		}
	case "tag add", "tag remove", "tag set":
		if len(r.tags) == 0 || (slices.Contains(r.tags, "") && (r.edit != "tag set" || len(r.tags) != 1)) {
			return errors.New("请用 --tag 指定非空标签，清空请用 tag set --tag \"\"")
		}
	}
	return nil
}

// Starting the host firewall is a deployment prerequisite. Never stop it on rollback.
func (d deployment) deploymentZone(want string) (string, error) {
	zone, err := d.fw.zone(want)
	if !errors.Is(err, errFirewalldStopped) {
		return zone, err
	}
	sshPort := d.sshPort
	if sshPort == 0 {
		sshPort = parseSSHConnectionPort(os.Getenv("SSH_CONNECTION"))
	}
	if sshPort > 0 && d.offlineFw != nil {
		allowed, defZone, checkErr := offlineAllowsTCPPort(d.offlineFw, sshPort)
		if checkErr != nil {
			return "", fmt.Errorf("firewalld 未运行且无法检查当前 SSH 端口 %d/TCP 的离线放行策略，拒绝自动启动以防失联（%w）", sshPort, checkErr)
		}
		if !allowed {
			if defZone == "" {
				defZone = "public"
			}
			return "", fmt.Errorf("firewalld 未运行且离线默认区域 %s 未放行当前 SSH 端口 %d/TCP，拒绝自动启动以防失联；请先执行: sudo firewall-offline-cmd --zone=%s --add-port=%d/tcp", defZone, sshPort, defZone, sshPort)
		}
	}
	fmt.Fprintln(os.Stderr, "firewalld 未运行，正在启动，现有防火墙策略将生效")
	if _, err = d.service.ctl("start", "firewalld.service"); err != nil {
		return "", fmt.Errorf("启动 firewalld 失败，%w", err)
	}
	return d.fw.zone(want)
}

func (d deployment) prepareTargetNode(dir string, old selection, prior serviceState, current node, r *request) (node, []string, error) {
	var empty node
	n := current
	var err error
	if r.rollback {
		if r.revision == "" {
			r.revision = old.Previous
		}
		if old.Revision == "" || r.revision == "" {
			return empty, nil, errors.New("没有可回滚的历史修订")
		}
		n, err = current.relatedRevision(dir, r.revision)
		if err != nil {
			return empty, nil, err
		}
		if err := enforceCurrentMeshAuthOnRollback(dir, current, &n); err != nil {
			return empty, nil, err
		}
		// If current mesh role/revocation enforcement sanitized stale exit credentials
		// or revoked upstreams from the historical revision, track the sanitized target ID
		// while still asserting that choose() does not alter Port/SNI/Zone.
		r.revision = n.id()
		r.target, r.port, r.zone, r.host = n.SNI, n.Port, n.Zone, n.Host
	}
	if r.host != "" {
		n.Host = r.host
	}
	if n.Host == "" && d.detectPublicIP != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		ip, detErr := d.detectPublicIP(ctx)
		cancel()
		if detErr != nil || ip == "" {
			return empty, nil, fmt.Errorf("自动探测节点外部公网 IPv4 失败（%v），请使用 --host 手动指定", detErr)
		}
		n.Host = ip
		fmt.Fprintf(os.Stderr, "已自动探测节点外部公网 IPv4: %s\n", ip)
	}
	if err = n.editTags(r.edit, r.tags); err != nil {
		return empty, nil, err
	}
	n.Host, err = address(n.Host)
	if err != nil {
		return empty, nil, err
	}
	prune := r.edit == "upstream prune"
	var removed []string
	if prune {
		if err = d.service.checkRunning(prior, old); err != nil {
			return empty, nil, err
		}
		if err = verifyRevision(dir, old.Revision, false); err != nil {
			return empty, nil, err
		}
		removed, err = d.failedUpstreams(old.version(), current)
		if err != nil {
			return empty, nil, err
		}
		if len(removed) == 0 {
			return current, nil, nil
		}
	}
	if r.clearMesh {
		n.Mesh = nil
	} else if r.meshConfig != nil {
		cp := *r.meshConfig
		n.Mesh = &cp
	}
	clearUpstreams := r.edit == "upstream clear"
	if prune || clearUpstreams || r.upstreamName != "" || r.meshUpstreamsSet {
		if prune {
			n.Upstreams = slices.DeleteFunc(slices.Clone(current.Upstreams), func(up upstream) bool {
				return slices.Contains(removed, up.Name)
			})
		} else if r.meshUpstreamsSet {
			n.Upstreams, err = sortedUpstreams(slices.Clone(r.meshUpstreams))
		} else if clearUpstreams {
			if r.includeManaged {
				n.Upstreams = nil
			} else {
				// Preserve cluster-managed upstreams by default; only remove static upstreams.
				var kept []upstream
				for _, up := range current.Upstreams {
					if up.isManaged() {
						kept = append(kept, up)
					}
				}
				n.Upstreams = kept
			}
		} else {
			n.Upstreams, err = current.editUpstream(r.edit, r.upstreamName, r.upstreamFile)
		}
		if err != nil {
			return empty, nil, err
		}
		n.RetiredDefault = len(n.Upstreams) != 0 && !n.hasUpstream(defaultRoute) &&
			(current.RetiredDefault || current.hasUpstream(defaultRoute))
	}
	if r.noDirect && len(n.Upstreams) == 0 && (n.Mesh == nil || (!n.Mesh.NoProxy && !n.Mesh.DenyDirect)) {
		return empty, nil, errors.New("--no-direct 需要至少一个上游，不能关闭唯一出口")
	}
	n.AllowDirect = len(n.Upstreams) > 0 && !r.noDirect && (n.AllowDirect || r.allowDirect)
	if n.Mesh != nil && (n.Mesh.NoProxy || n.Mesh.DenyDirect) {
		n.AllowDirect = false
	}
	if r.noDirect && n.directMode() != directOff {
		return empty, nil, errors.New("安全策略禁止直出，但目标配置仍处于直出模式，已拒绝提交")
	}
	if !r.rollback && !prune {
		n.useCurrentLinkFormat()
	}
	return n, removed, nil
}

func (d deployment) resolveEndpoint(old selection, prior serviceState, owned int, n *node, r *request) (selection, *sniReport, error) {
	check := func(ctx context.Context, name string) error {
		if name == n.Host {
			return errors.New("目标站点与节点地址相同，请选择独立的回落站点")
		}
		return d.probe(ctx, name)
	}
	var report *sniReport
	resolveZone := d.fw.zone
	// Background mesh repair must not activate a stopped host firewall.
	if !r.dry && !r.meshSync && r.edit != "upstream prune" {
		resolveZone = d.deploymentZone
	}
	r.needUDP = !r.rollback && r.port == 0 && (old.Port == 0 || r.rotatePort) && n.hy2UsesSamePort(*r)
	s, err := choose(r.options, old, owned, func(names []string, exclude string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if !r.autoSNI {
			return probe.PickSNI(ctx, names, exclude, check)
		}
		best, err := d.recommend(ctx, names, n.Host, exclude)
		if err != nil {
			if old.SNI != "" && !r.rotateSNI {
				return "", fmt.Errorf("保留原 SNI，如需更换请用 --rotate-sni，%w", err)
			}
			return "", err
		}
		report = summarize(best)
		return best.Name, nil
	}, resolveZone)
	if err != nil {
		return selection{}, nil, err
	}
	n.Port, n.SNI, n.Zone = s.Port, s.SNI, s.Zone
	if !r.rollback {
		if err = n.configureHy2(*r); err != nil {
			return selection{}, nil, err
		}
		if err = n.prepareLinks(*r); err != nil {
			return selection{}, nil, err
		}
	}
	s.UDPPort = n.udpPort()
	if n.Hy2 != nil {
		if n.Hy2.Cert != "" || !r.dry {
			if _, err := n.Hy2.checkCertificate(); err != nil {
				return selection{}, nil, err
			}
		}
		if s.UDPPort != old.UDPPort || !prior.active || !d.service.ownsUDP(prior.pid, s.UDPPort) {
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: s.UDPPort})
			if err != nil {
				return selection{}, nil, fmt.Errorf("%d/UDP 不可绑定，请用 --hy2-port 选择其他固定端口，%w", s.UDPPort, err)
			}
			if err := conn.Close(); err != nil {
				return selection{}, nil, err
			}
		}
	}
	if err = n.checkRoutes(); err != nil {
		return selection{}, nil, err
	}
	if r.rollback && n.id() != r.revision {
		return selection{}, nil, errors.New("实际选参与目标修订不一致")
	}
	return s, report, nil
}

func (d deployment) preflightUpstreams(n node) error {
	if len(n.Upstreams) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(withProbeTarget(context.Background(), n.SNI), 15*time.Second)
	defer cancel()
	_, err := runChecks(ctx, len(n.Upstreams), 4, true, func(ctx context.Context, i int) error {
		// The QUIC check runs after installing and validating the core.
		if n.Upstreams[i].protocol() == hy2 {
			return nil
		}
		return d.checkUpstream(ctx, n.Upstreams[i])
	})
	if err != nil {
		return fmt.Errorf("上游预检失败，%w", err)
	}
	return nil
}

func (d deployment) up(r request) (node, error) {
	var empty node
	if err := r.validateHy2(); err != nil {
		return empty, err
	}
	dir := filepath.Dir(r.path)
	prune := r.edit == "upstream prune"
	// Even a cleanup preview probes the live service and needs a stable revision.
	unlock, e := begin(r.path, r.dry && !prune)
	if e != nil {
		return empty, e
	}
	defer unlock()
	old, e := load(r.path)
	if e != nil {
		return empty, e
	}
	if r.edit != "" && old.Revision == "" {
		return empty, errors.New("没有已部署的节点，请先用 up 部署")
	}
	prior, e := d.service.checkDeployment(dir, old, r.force)
	if e != nil {
		return empty, e
	}
	upgrade := old.Revision != "" && old.version() != core.Version
	if upgrade && (r.rollback || (!r.dry && !r.upgradeCore)) {
		return empty, fmt.Errorf("当前核心 %s，内置核心 %s，请先用 plan 预览，再用 up --upgrade-core 迁移", old.version(), core.Version)
	}
	var current node
	if old.Revision != "" {
		current, e = readNode(dir, old.Revision)
		if e != nil {
			return empty, e
		}
	}
	n, removed, e := d.prepareTargetNode(dir, old, prior, current, &r)
	if e != nil {
		return empty, e
	}
	if prune && len(removed) == 0 {
		return current, r.reportPrune(nil, len(current.Upstreams))
	}
	owned, runningPID := 0, 0
	if prior.active && d.service.owns(prior.pid, old.Port) {
		owned, runningPID = old.Port, prior.pid
	}
	s, report, e := d.resolveEndpoint(old, prior, owned, &n, &r)
	if e != nil {
		return empty, e
	}
	s, changes, e := d.fw.plan(old, s)
	if e != nil {
		return empty, e
	}
	if prune && len(changes) != 0 {
		return empty, errors.New("防火墙规则缺失，未清理上游，请运行 doctor 检查")
	}
	if r.dry {
		if prune {
			return n, r.reportPrune(removed, len(n.Upstreams))
		}
		if r.preview != nil {
			e = writePlan(r.preview, r.jsonPlan, prior, old, current, n, changes, report)
		}
		return n, e
	}
	if n.UUID == "" {
		id, e := newIdentity()
		if e != nil {
			return empty, e
		}
		n.UUID, n.Private, n.ShortID = id.UUID, id.Private, id.ShortID
	}
	if e = n.checkIdentities(); e != nil {
		return empty, e
	}
	b, e := n.render()
	if e != nil {
		return empty, e
	}
	if !r.meshSync {
		if e = d.preflightUpstreams(n); e != nil {
			return empty, e
		}
	}
	s.Revision, s.Previous = n.id(), old.Previous
	// Preserve the original selection format for the legacy core.
	if core.Version != core.LegacyVersion {
		s.CoreVersion = core.Version
	}
	if s.Revision != old.Revision {
		s.Previous = old.Revision
	}
	verify := func() error {
		if n.Mesh != nil && n.Mesh.NoProxy {
			return nil
		}
		if r.autoSNI || len(n.Upstreams) > 0 || n.Hy2 != nil || r.rollback && current.Hy2 != nil {
			if len(r.verifyOnlyRoutes) > 0 {
				if _, err := d.verifyFiltered(core.Version, n, true, true, n.Hy2 != nil, r.verifyOnlyRoutes); err != nil {
					return fmt.Errorf("本机线路验证失败，%w", err)
				}
				return nil
			}
			if _, err := d.verifyRoutes(core.Version, n, true); err != nil {
				return fmt.Errorf("本机线路验证失败，%w", err)
			}
		}
		return nil
	}
	var update func() error
	repairListener := r.meshSync && prior.active && !d.service.listening(prior.pid, old)
	if old != s || prior.overwriteHash != "" || len(changes) != 0 || !prior.active || !prior.enabled || repairListener {
		update = func() error {
			if current.Hy2 != nil && n.Hy2 != nil && current.Hy2.Pin != n.Hy2.Pin {
				fmt.Fprintln(os.Stderr, pinChangeWarning)
				for _, p := range current.paths() {
					if p.protocol == hy2 {
						fmt.Fprintln(os.Stderr, current.linkName(hy2, p.name))
					}
				}
			}
			if err := d.service.activate(dir, prior, s, b, upgrade, repairListener, runningPID); err != nil {
				return err
			}
			return verify()
		}
	}
	prepare := func(t *transaction) error {
		if err := d.prepareFiles(r, n, b, t); err != nil {
			return err
		}
		if err := d.fw.checkRunning(); err != nil {
			return err
		}
		if update == nil {
			if err := d.service.healthy(s, runningPID); err != nil {
				return err
			}
			return verify()
		}
		return nil
	}
	if e = d.apply(r.path, old, s, prior, changes, prepare, update); e != nil {
		return empty, e
	}
	if !r.meshSync && n.Mesh != nil {
		if err := notifyMeshAfterLocalEdit(r.path, n); err != nil {
			return n, fmt.Errorf("本地配置已生效，但集群状态同步存在异常：%w", err)
		}
	}
	if prune {
		return n, r.reportPrune(removed, len(n.Upstreams))
	}
	return n, nil
}

// notifyMeshAfterLocalEdit refreshes agent/status.json and sync.trigger after
// manual node mutations (e.g. tag set, up --rotate-port, up --host, upstream add)
// so the cluster observes updated region, tags, ports, and static upstreams promptly.
func notifyMeshAfterLocalEdit(statePath string, updated node) error {
	meshDir := meshDirForState(statePath)
	id, err := mesh.LoadAgentIdentity(meshDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("读取节点身份文件失败：%w", err)
	}
	spec, _ := mesh.LoadAgentSpec(meshDir)
	prevSt, _ := mesh.LoadAgentStatus(meshDir)
	phase := prevSt.SyncPhase
	if phase == "" {
		phase = mesh.PhaseConverged
	}
	st := buildNodeStatus(updated, core.Version, id, spec, prevSt.AppliedGen, prevSt.AppliedHash, phase, "converged", "", nil, 0, false, true, "", time.Now().UTC())
	var errs []error
	if err := mesh.SaveAgentStatus(meshDir, st); err != nil {
		errs = append(errs, fmt.Errorf("写入节点状态失败：%w", err))
	}
	if err := mesh.TouchSyncTrigger(meshDir, "local-node-updated"); err != nil {
		errs = append(errs, fmt.Errorf("写入同步触发标记失败：%w", err))
	}
	if err := fixMeshOwnership(meshDir); err != nil {
		errs = append(errs, fmt.Errorf("修复集群目录权限失败：%w", err))
	}
	if id.IsControlPlane {
		_, subErrs := publishControlPlaneSubscriptions(meshDir, id.NodeID, &st, nil, false, "")
		if len(subErrs) > 0 {
			keys := make([]string, 0, len(subErrs))
			for k := range subErrs {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			parts := make([]string, 0, len(keys))
			for _, k := range keys {
				parts = append(parts, fmt.Sprintf("%s: %s", k, subErrs[k]))
			}
			errs = append(errs, fmt.Errorf("订阅发布或控制面状态同步存在部分失败 (%s)", strings.Join(parts, "; ")))
		}
	}
	return errors.Join(errs...)
}

// Journal only files absent before a first deployment. Existing cores and
// revisions must survive rollback, including those left by an uninstall.
func (d deployment) prepareFiles(r request, n node, b bundle, t *transaction) error {
	dir := filepath.Dir(r.path)
	beforeInstall := func() error {
		if t.Old.Revision != "" {
			return nil
		}
		t.Preparing, t.NewCore = true, true
		return save(r.path+".pending", asJSON(t))
	}
	if err := d.install(r.archive, beforeInstall); err != nil {
		return err
	}
	if err := d.validate(b); err != nil {
		return err
	}
	if n.Hy2 != nil {
		for _, p := range n.paths() {
			if p.protocol != hy2 {
				continue
			}
			both := b
			both.client = n.clientEntry(p).clientConfig("")
			if err := d.validate(both); err != nil {
				return err
			}
			break // All Hy2 clients share the same transport, differing only by password.
		}
	}
	if !r.meshSync {
		if err := d.preflightRemotes(n); err != nil {
			return err
		}
	}
	if t.Old.Revision == "" {
		if _, err := revisionDir(dir, t.Next.Revision, false); os.IsNotExist(err) {
			t.Preparing, t.NewRevision = true, true
			if err := save(r.path+".pending", asJSON(t)); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
	}
	return storeNode(dir, n, b)
}

func (d deployment) status(path string, jsonOutput bool, out io.Writer) error {
	s, e := load(path)
	if e != nil {
		return e
	}
	if s.Revision == "" {
		return errors.New("没有已部署的节点")
	}
	state, e := d.service.checkFiles(filepath.Dir(path), s)
	if e != nil {
		return e
	}
	n, e := readNode(filepath.Dir(path), s.Revision)
	if e != nil {
		return e
	}
	routes := n.routeSummary()
	zones, e := d.fw.activeZones()
	if e != nil {
		return e
	}
	zoneActive := slices.Contains(zones, s.Zone)
	fw, e := d.fw.inspectPort(s.Zone, s.Port, false, zoneActive)
	if e != nil {
		return e
	}
	listening := state.active && d.service.owns(state.pid, s.Port)
	var udp firewallState
	var udpErr error
	var udpListening bool
	if s.UDPPort != 0 {
		udpListening = state.active && d.service.ownsUDP(state.pid, s.UDPPort)
		udp, udpErr = d.fw.inspectPort(s.Zone, s.UDPPort, true, zoneActive)
		if udpErr == nil {
			udpErr = udp.check(s.Zone)
		}
		if udpErr != nil {
			udpErr = fmt.Errorf("%d/UDP，%w", s.UDPPort, udpErr)
		}
		if !udpListening {
			udpErr = errors.Join(udpErr, fmt.Errorf("主进程未监听 %d/UDP", s.UDPPort))
		}
	}
	if jsonOutput {
		status := object{"version": s.version(), "bundled_version": core.Version, "revision": s.Revision, "previous_revision": s.Previous, "service": unitName,
			"active": state.active, "enabled": state.enabled, "listening": listening, "port": s.Port, "zone": s.Zone,
			"zone_active": fw.zoneActive, "runtime": fw.runtime, "permanent": fw.permanent, "external": "unverified",
			"upstreams": routes.Upstreams, "direct": routes.Direct}
		status["hy2_mode"] = routes.Hy2Mode
		if routes.Links != nil {
			status["links"] = routes.Links
		}
		if s.UDPPort != 0 {
			hy2Status := object{"port": s.UDPPort, "listening": udpListening, "runtime": udp.runtime, "permanent": udp.permanent,
				"trust": routes.Trust, "pin_sha256": routes.Pin, "expires": routes.Expires, "sni": routes.Hy2SNI}
			if n.Hy2 != nil {
				if expiry, certErr := n.Hy2.checkCertificate(); certErr == nil {
					if warn := hy2CertExpiryWarning(expiry); warn != "" {
						hy2Status["warning"] = warn
					}
				}
			}
			status["hy2"] = hy2Status
		}
		if routes.DirectDisplayName != "" {
			status["direct_display_name"] = routes.DirectDisplayName
		}
		if id, mErr := mesh.LoadAgentIdentity(meshDirForState(path)); mErr == nil {
			mSpec, _ := mesh.LoadAgentSpec(meshDirForState(path))
			mSt, _ := mesh.LoadAgentStatus(meshDirForState(path))
			status["mesh"] = object{
				"cluster_id":       id.ClusterID,
				"node_id":          id.NodeID,
				"node_name":        id.NodeName,
				"role":             id.Role,
				"is_control_plane": id.IsControlPlane,
				"applied_gen":      mSt.AppliedGen,
				"desired_gen":      mSpec.DesiredGen,
				"sync_phase":       mSt.SyncPhase,
			}
		}
		_, e = out.Write(asJSON(status))
	} else {
		yes := func(v bool) string {
			if v {
				return "是"
			}
			return "否"
		}
		_, e = fmt.Fprintf(out, "%s · Xray %s · 修订 %s\n运行 %s · 开机启动 %s · %d/TCP 监听 %s\nfirewalld %s · 区域活动 %s · 运行时 %s · 永久 %s · 外网未验证\n",
			unitName, s.version(), s.Revision, yes(state.active), yes(state.enabled), s.Port, yes(listening),
			s.Zone, yes(fw.zoneActive), yes(fw.runtime), yes(fw.permanent))
		if e == nil && s.UDPPort != 0 {
			_, e = fmt.Fprintf(out, "%d/UDP 监听 %s · 运行时 %s · 永久 %s\n", s.UDPPort, yes(udpListening), yes(udp.runtime), yes(udp.permanent))
			if e == nil && n.Hy2 != nil {
				if expiry, certErr := n.Hy2.checkCertificate(); certErr == nil {
					if warn := hy2CertExpiryWarning(expiry); warn != "" {
						_, e = fmt.Fprintf(out, "提示 · %s\n", warn)
					}
				}
			}
		}
		if e == nil && s.version() != core.Version {
			_, e = fmt.Fprintf(out, "内置核心 %s 可用，先用 plan 预览，再用 up --upgrade-core 迁移\n", core.Version)
		}
		if e == nil {
			_, e = fmt.Fprintln(out, routes.description())
		}
		if e == nil {
			if id, mErr := mesh.LoadAgentIdentity(meshDirForState(path)); mErr == nil {
				mSpec, _ := mesh.LoadAgentSpec(meshDirForState(path))
				mSt, _ := mesh.LoadAgentStatus(meshDirForState(path))
				_, e = fmt.Fprintf(out, "集群 · %s · 节点 %s (%s) · applied=%d/desired=%d · %s\n",
					id.ClusterID, id.NodeName, id.Role, mSt.AppliedGen, mSpec.DesiredGen, mSt.SyncPhase)
			}
		}
	}
	if e != nil {
		return e
	}
	return errors.Join(state.healthError(s.Port, listening), fw.check(s.Zone), udpErr)
}

func export(path, format, out, name string) error {
	return exportProtocol(path, format, out, name, vless)
}

func exportProtocol(path, format, out, name, protocol string) error {
	s, e := load(path)
	if e != nil {
		return e
	}
	n, e := readNode(filepath.Dir(path), s.Revision)
	if e != nil {
		return e
	}
	format = strings.ToLower(format)
	switch format {
	case "uri", "stash", "shadowrocket", "substore", "substore-jsonl", "universal", "json":
	default:
		return errors.New("仅支持 uri、stash、shadowrocket、substore、substore-jsonl、universal、universal-script 或 json")
	}
	if protocol == hy2 {
		if n.Hy2 == nil {
			return errors.New("当前修订未启用 Hy2 入口")
		}
		if _, err := n.Hy2.checkCertificate(); err != nil {
			return err
		}
		if n.Hy2.Pin != "" && format != "uri" && format != "json" {
			return errors.New("无法确认该格式支持证书固定，请用 --format json、支持 pinSHA256 的 URI 客户端或受信任 CA 证书")
		}
	}
	if name == directRoute && n.directMode() == directOff {
		return errors.New("当前修订未启用本机直出")
	}
	if name != "" && name != directRoute && !n.hasUpstream(name) {
		return errors.New("当前修订没有该上游，请用 status 查看名称")
	}
	n.useCurrentLinkFormat()
	n.MLKEMHint = format != "shadowrocket"
	var paths []route
	for _, p := range n.paths() {
		if p.protocol != protocol || name != "" && name != p.name {
			continue
		}
		if name == "" && protocol == vless && p.emergency() {
			continue
		}
		paths = append(paths, p)
	}
	if len(paths) == 0 {
		return errors.New("没有可导出的日常线路，请用 --upstream 指定应急落地或 --protocol hy2 选择应急入口")
	}
	if format == "json" && len(paths) != 1 {
		return errors.New("多条线路时，请用 --upstream 名称 或 --direct 选择要导出 JSON 的线路")
	}
	var data []byte
	if format == "substore" || format == "substore-jsonl" || format == "universal" {
		data, e = n.subStoreSource(format, paths)
		if e != nil {
			return e
		}
	} else {
		public, err := n.publicKey()
		if err != nil {
			return err
		}
		if format == "json" {
			data = n.clientEntry(paths[0]).clientConfig(public)
		} else {
			if protocol == hy2 && n.Hy2.Pin != "" {
				fmt.Fprintln(os.Stderr, "自签证书链接仅限强制校验 pinSHA256 的客户端。请核对指纹，不支持固定时请使用 Xray JSON 或 CA 证书。")
			}
			for _, p := range paths {
				data = append(data, n.clientEntry(p).link(public)...)
			}
		}
	}
	return writeExport(out, data)
}

func writeExport(out string, data []byte) error {
	if out == "" {
		_, e := os.Stdout.Write(data)
		return e
	}
	return writeAtomic(out, data, 0600, false)
}
