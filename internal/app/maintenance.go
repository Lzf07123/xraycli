package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"xrayctl/internal/core"
	"xrayctl/internal/mesh"
)

type uninstallOptions struct {
	path           string
	apply          bool
	removeCore     bool
	purge          bool
	force          bool
	resolvePending bool
	jsonOutput     bool
	out            io.Writer
	// Test overrides; zero values use production paths and pinned release metadata.
	coreDir     string
	coreArchive func(version, arch string) (core.Asset, bool)
	coreList    func() []string
}

type pruneOptions struct {
	path       string
	apply      bool
	all        bool
	jsonOutput bool
	out        io.Writer
}

type cleanupServiceReport struct {
	Unit              string `json:"unit,omitempty"`
	Status            string `json:"status"`
	WasActive         bool   `json:"was_active"`
	WasEnabled        bool   `json:"was_enabled"`
	ForceServerConfig bool   `json:"force_server_config,omitempty"`
	PortsReleased     *bool  `json:"ports_released,omitempty"`
}

type cleanupFileItem struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Action string `json:"action"`
}

type cleanupRevisionsReport struct {
	Planned      int      `json:"planned"`
	Removed      int      `json:"removed"`
	Resumed      int      `json:"resumed"`
	Skipped      int      `json:"skipped"`
	SkippedItems []string `json:"skipped_items,omitempty"`
}

type cleanupCoreItem struct {
	Path    string `json:"path"`
	Version string `json:"version,omitempty"`
	Action  string `json:"action"`
	Reason  string `json:"reason,omitempty"`
}

type cleanupDirItem struct {
	Path   string `json:"path"`
	Action string `json:"action"`
	Reason string `json:"reason,omitempty"`
}

type cleanupReport struct {
	OK              bool                    `json:"ok"`
	Applied         bool                    `json:"applied"`
	Mode            string                  `json:"mode"`
	StatePath       string                  `json:"state_path"`
	PendingResolved bool                    `json:"pending_resolved,omitempty"`
	FirewallMode    string                  `json:"firewall_mode,omitempty"`
	Service         *cleanupServiceReport   `json:"service,omitempty"`
	Firewall        []cleanupRuleItem       `json:"firewall"`
	ResidualPorts   []residualPortItem      `json:"residual_ports,omitempty"`
	Files           []cleanupFileItem       `json:"files"`
	Revisions       *cleanupRevisionsReport `json:"revisions,omitempty"`
	Cores           []cleanupCoreItem       `json:"cores,omitempty"`
	Directories     []cleanupDirItem        `json:"directories,omitempty"`
	Warnings        []string                `json:"warnings,omitempty"`
	External        string                  `json:"external"`
	NextSteps       []string                `json:"next_steps,omitempty"`
}

type pruneReport struct {
	OK           bool     `json:"ok"`
	Applied      bool     `json:"applied"`
	All          bool     `json:"all"`
	Planned      int      `json:"planned"`
	Removed      int      `json:"removed"`
	Resumed      int      `json:"resumed"`
	Skipped      int      `json:"skipped"`
	Revisions    []string `json:"revisions"`
	SkippedItems []string `json:"skipped_items,omitempty"`
}

type plannedCore struct {
	path    string
	version string
	hash    string
	index   int
}

type plannedRevision struct {
	id     string
	staged bool
}

func (d deployment) uninstall(path string, apply, removeCore bool) error {
	return d.uninstallWithOptions(uninstallOptions{
		path:       path,
		apply:      apply,
		removeCore: removeCore,
		out:        os.Stdout,
	})
}

func (d deployment) uninstallWithOptions(opts uninstallOptions) error {
	if opts.out == nil {
		opts.out = os.Stdout
	}
	removeCore := opts.removeCore || opts.purge
	mode := "uninstall"
	if opts.purge {
		mode = "purge"
	} else if opts.removeCore {
		mode = "remove_core"
	}
	if d.service.unit == "" && (opts.purge || opts.removeCore || opts.force) {
		return errors.New("自定义状态路径仅支持撤销独立选参")
	}

	dir := filepath.Dir(opts.path)
	dirInfo, dirErr := os.Lstat(dir)
	dirExists := false
	if dirErr == nil {
		if !dirInfo.IsDir() {
			return fmt.Errorf("状态目录不是普通目录 %s", dir)
		}
		dirExists = true
	} else if !os.IsNotExist(dirErr) {
		return dirErr
	}

	unlock := func() {}
	if opts.apply && dirExists {
		var err error
		unlock, err = acquire(opts.path)
		if err != nil {
			return err
		}
	}
	defer func() { unlock() }()

	report := cleanupReport{
		OK:        true,
		Applied:   opts.apply,
		Mode:      mode,
		StatePath: opts.path,
		Firewall:  []cleanupRuleItem{},
		Files:     []cleanupFileItem{},
		External:  "unverified",
	}

	var hasPending, pendingCommitted bool
	var pendingTx transaction
	if dirExists {
		_, err := os.Lstat(opts.path + ".pending")
		if err == nil {
			hasPending = true
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if hasPending {
		if !opts.resolvePending {
			return fmt.Errorf("发现未完成的变更 %s.pending，请先运行 recover 检查，或使用 uninstall --resolve-pending 预览直接拆解", opts.path)
		}
		var err error
		pendingTx, err = readTransaction(opts.path)
		if err != nil {
			return err
		}
		if pendingTx.serviceChange() && d.service.unit == "" {
			return errors.New("自定义状态路径仅支持独立选参清理")
		}
		pendingCommitted, err = pendingTx.committed(opts.path)
		if err != nil {
			return err
		}
		report.PendingResolved = true
	}

	var old selection
	var prior serviceState
	var extraOwned []rule
	var err error
	switch {
	case !hasPending:
		if dirExists {
			old, err = load(opts.path)
			if err != nil {
				return err
			}
		}
		if old.Revision != "" && d.service.unit == "" {
			return errors.New("自定义状态路径仅支持撤销独立选参")
		}
		if d.service.unit != "" {
			prior, err = d.service.checkDeployment(dir, old, opts.force)
			if err != nil {
				return err
			}
		}
	case pendingCommitted:
		old = pendingTx.Next
		if old.Revision != "" && d.service.unit == "" {
			return errors.New("自定义状态路径仅支持撤销独立选参")
		}
		if d.service.unit != "" {
			prior, err = d.service.checkDeployment(dir, old, opts.force)
			if err != nil {
				return err
			}
		}
	default:
		old = pendingTx.Old
		for _, c := range pendingTx.Attempted {
			if c.On {
				extraOwned = append(extraOwned, c.Rule)
			}
		}
		if d.service.unit != "" {
			if pendingTx.serviceChange() {
				prior, err = d.service.checkTeardown(dir, pendingTx, opts.force)
			} else {
				prior, err = d.service.checkDeployment(dir, old, opts.force)
			}
			if err != nil {
				return err
			}
		}
	}

	hasServiceWork := d.service.unit != "" && (old.Revision != "" || (hasPending && !pendingCommitted && pendingTx.serviceChange()))
	if hasServiceWork {
		report.Service = &cleanupServiceReport{
			Unit:              unitName,
			Status:            "remove",
			WasActive:         prior.active,
			WasEnabled:        prior.enabled,
			ForceServerConfig: prior.overwriteHash != "",
		}
		if _, err := os.Lstat(d.service.unit); err == nil || old.Revision != "" {
			report.Files = append(report.Files, cleanupFileItem{Path: d.service.unit, Kind: "unit", Action: "remove"})
		}
		serverPath := filepath.Join(dir, "server.json")
		if _, err := os.Lstat(serverPath); err == nil || old.Revision != "" {
			report.Files = append(report.Files, cleanupFileItem{Path: serverPath, Kind: "server_config", Action: "remove"})
		}
	} else if d.service.unit != "" {
		report.Service = &cleanupServiceReport{Unit: unitName, Status: "absent"}
	}
	if old.Schema != "" {
		report.Files = append(report.Files, cleanupFileItem{Path: opts.path, Kind: "state", Action: "remove"})
	}
	if hasPending {
		report.Files = append(report.Files, cleanupFileItem{Path: opts.path + ".pending", Kind: "pending", Action: "remove"})
	}

	needFirewall := old.Schema != "" || len(extraOwned) > 0
	var cf cleanupFirewall
	var fwErr error
	if d.fw != nil {
		cf, fwErr = newCleanupFirewall(d.fw, d.offlineFw)
	} else {
		fwErr = errors.New("未配置防火墙命令")
	}
	var changes []change
	var covered map[rule]bool
	if needFirewall {
		if fwErr != nil {
			return fwErr
		}
		report.FirewallMode = cf.mode()
		var ruleItems []cleanupRuleItem
		ruleItems, changes, covered, err = cf.planCleanup(old, extraOwned)
		if err != nil {
			return err
		}
		report.Firewall = ruleItems
		for _, item := range ruleItems {
			switch item.Action {
			case "keep_unmanaged":
				report.Warnings = append(report.Warnings, fmt.Sprintf("防火墙非托管规则已保留 · %s %d/%s (%s)，该端口仍对外开放", item.Zone, item.Port, strings.ToUpper(item.Protocol), item.Layer))
			case "skipped_offline":
				if item.Managed {
					report.Warnings = append(report.Warnings, fmt.Sprintf("firewalld 未运行，跳过运行时规则 %s %d/%s（运行时规则不存在）", item.Zone, item.Port, strings.ToUpper(item.Protocol)))
				}
			case "zone_removed":
				report.Warnings = append(report.Warnings, fmt.Sprintf("firewalld 区域 %s 已不存在，跳过规则 %d/%s (%s)", item.Zone, item.Port, strings.ToUpper(item.Protocol), item.Layer))
			}
		}
	} else if fwErr == nil {
		report.FirewallMode = cf.mode()
	} else {
		report.FirewallMode = "skipped"
	}

	if d.service.unit != "" && dirExists {
		if fwErr == nil {
			residuals, auditWarnings := cf.auditHistoricalPorts(dir, covered)
			report.ResidualPorts = residuals
			report.Warnings = append(report.Warnings, auditWarnings...)
			for _, rp := range residuals {
				cmdHint := fmt.Sprintf("firewall-cmd --zone=%s --remove-port=%d/%s", rp.Zone, rp.Port, rp.Protocol)
				if rp.Layer == "permanent" {
					cmdHint += " --permanent"
				}
				report.Warnings = append(report.Warnings, fmt.Sprintf("历史修订曾用端口仍在 firewalld 中开放 · %s %d/%s (%s)，未自动删除，核实后可用 %s 关闭",
					rp.Zone, rp.Port, strings.ToUpper(rp.Protocol), rp.Layer, cmdHint))
			}
		} else if opts.purge {
			if entries, err := os.ReadDir(filepath.Join(dir, "revisions")); err == nil && len(entries) > 0 {
				report.Warnings = append(report.Warnings, fmt.Sprintf("firewalld 不可用，跳过历史修订端口审计（%v）", fwErr))
			}
		}
	}

	var plannedRevs []plannedRevision
	var revReport *cleanupRevisionsReport
	if opts.purge {
		revReport = &cleanupRevisionsReport{}
		if dirExists {
			pendingNewRev := ""
			if hasPending && !pendingCommitted && pendingTx.NewRevision {
				pendingNewRev = pendingTx.Next.Revision
			}
			plannedRevs, err = scanRevisionsForPurge(dir, pendingNewRev, revReport)
			if err != nil {
				return err
			}
			if pendingNewRev != "" {
				if _, statErr := os.Lstat(filepath.Join(dir, "revisions", pendingNewRev)); statErr == nil {
					revReport.Planned++
				}
			}
		}
		report.Revisions = revReport
	}

	var plannedCores []plannedCore
	if removeCore {
		pendingCoreVer := ""
		if hasPending && !pendingCommitted && pendingTx.NewCore {
			pendingCoreVer = pendingTx.Next.version()
		}
		plannedCores, err = discoverManagedCores(opts, old, pendingCoreVer, &report)
		if err != nil {
			return err
		}
	}

	var unknownDirEntries []string
	var revsDirExists bool
	meshDir := meshDirForState(opts.path)
	_, meshStatErr := os.Lstat(meshDir)
	meshExists := meshStatErr == nil
	if opts.purge && d.service.unit != "" && dirExists {
		unknownDirEntries, revsDirExists, err = planStateDirCleanup(opts.path, dir, d.service.unit, revReport, &report)
		if err != nil {
			return err
		}
		if meshExists {
			report.Directories = append(report.Directories, cleanupDirItem{Path: meshDir, Action: "remove_recursive"})
		}
	}

	hasWork := old.Schema != "" || hasPending || hasServiceWork || len(changes) > 0 || len(plannedCores) > 0 ||
		(opts.purge && (len(plannedRevs) > 0 || revsDirExists || dirExists || meshExists))
	if !hasWork {
		if opts.jsonOutput {
			_, err := opts.out.Write(asJSON(report))
			return err
		}
		if _, err := fmt.Fprintln(opts.out, "没有可卸载的托管实例"); err != nil {
			return err
		}
		for _, w := range report.Warnings {
			if _, err := fmt.Fprintf(opts.out, "警告 · %s\n", w); err != nil {
				return err
			}
		}
		return nil
	}

	report.NextSteps = buildCleanupNextSteps(opts.purge, d.service.unit != "", len(report.ResidualPorts) > 0)

	if !opts.apply {
		return writeCleanupReport(opts.out, opts.jsonOutput, report)
	}

	// Best-effort draining notification BEFORE Phase 1/removeCore removes xrayctl-core,
	// while the REALITY tunnel binary is still installed and verified.
	if opts.purge && d.service.unit != "" && meshExists && filepath.Dir(d.service.unit) == "/etc/systemd/system" {
		if id, idErr := mesh.LoadAgentIdentity(meshDir); idErr == nil && !id.IsControlPlane && len(id.ControlPlanes) > 0 {
			rt := defaultMeshRuntime(d, opts.path)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if dial, cleanup, dErr := rt.dialControlPlane(ctx, id.ControlPlanes[0]); dErr == nil {
				if ag, agErr := mesh.NewNodeAgent(meshDir, dial); agErr == nil {
					_ = ag.SendDraining(ctx)
					ag.Close()
				}
				cleanup()
			}
			cancel()
		}
	}

	// Phase 1: Transactional teardown of active service, managed ports, and state.
	execDep := d
	if needFirewall {
		execDep.fw = cf.asFirewallCmd()
	}
	if hasPending && !pendingCommitted {
		if err := execDep.teardownPending(opts.path, pendingTx, false, prior, changes); err != nil {
			return err
		}
	} else {
		if hasPending && pendingCommitted {
			if err := removeFile(opts.path + ".pending"); err != nil {
				return err
			}
		}
		if old.Schema != "" {
			var update func() error
			if old.Revision != "" {
				update = func() error { return execDep.service.remove(dir, prior) }
			}
			if err := execDep.apply(opts.path, old, selection{}, prior, changes, nil, update); err != nil {
				return err
			}
		}
	}

	if report.Service != nil && report.Service.Status == "remove" {
		report.Service.Status = "removed"
		released := true
		report.Service.PortsReleased = &released
	}
	for i := range report.Files {
		if report.Files[i].Action == "remove" {
			report.Files[i].Action = "removed"
		}
	}
	for i := range report.Firewall {
		if report.Firewall[i].Action == "remove" {
			report.Firewall[i].Action = "removed"
		}
	}

	// Phase 2: Post-commit idempotent cleanup (revisions, pinned cores, empty dirs & lock).
	var phase2Err error
	if opts.purge && dirExists {
		revReport.Resumed = 0
		if hasPending && !pendingCommitted && pendingTx.NewRevision {
			if _, statErr := os.Lstat(filepath.Join(dir, "revisions", pendingTx.Next.Revision)); os.IsNotExist(statErr) && revReport.Planned > len(plannedRevs) {
				revReport.Removed++
			}
		}
		for _, rev := range plannedRevs {
			if err := pruneRevision(dir, rev.id, rev.staged); err != nil {
				phase2Err = errors.Join(phase2Err, fmt.Errorf("卸载已提交，修订 %s 未清理，可重跑 uninstall --purge --apply 续清，%w", rev.id, err))
				break
			}
			revReport.Removed++
			if rev.staged {
				revReport.Resumed++
			}
		}
	}

	if removeCore {
		for _, c := range plannedCores {
			ok, err := verifiedCore(c.path, c.hash)
			if err != nil {
				report.Cores[c.index].Action = "skipped"
				report.Cores[c.index].Reason = err.Error()
				phase2Err = errors.Join(phase2Err, fmt.Errorf("卸载已提交，独立核心未清理 %w", err))
				continue
			}
			if ok {
				if err := removeFile(c.path); err != nil {
					phase2Err = errors.Join(phase2Err, fmt.Errorf("卸载已提交，独立核心未清理 %w", err))
					continue
				}
			}
			report.Cores[c.index].Action = "removed"
		}
	}

	if opts.purge && d.service.unit != "" && dirExists && phase2Err == nil {
		// Clean up cluster state & mesh systemd units if joined.
		if meshExists {
			ms := meshSystemd{unitDir: filepath.Dir(d.service.unit), ctl: d.service.ctl, label: d.service.label}
			if _, rmErr := ms.removeUnits(); rmErr != nil {
				report.Warnings = append(report.Warnings, fmt.Sprintf("部分集群托管单元移除告警（%v）", rmErr))
			}
			if err := os.RemoveAll(meshDir); err != nil {
				phase2Err = errors.Join(phase2Err, fmt.Errorf("无法清理集群目录 %s，%w", meshDir, err))
			} else {
				for i := range report.Directories {
					if report.Directories[i].Path == meshDir {
						report.Directories[i].Action = "removed"
					}
				}
			}
		}
		if phase2Err == nil {
			cleanupStateDirectories(opts.path, dir, &unlock, revReport, unknownDirEntries, &report)
			if meshExists {
				// If state dir was retained (e.g. unknown files/skipped revisions),
				// restore 0700 root:root so _xrayctl-mesh traversal bit is not left behind.
				if _, statErr := os.Lstat(dir); statErr == nil {
					if modeErr := restoreStandaloneStateDirMode(opts.path); modeErr != nil {
						report.Warnings = append(report.Warnings, fmt.Sprintf("恢复状态目录权限 0700 失败（%v）", modeErr))
					}
				}
			}
		}
	}

	if phase2Err != nil {
		report.OK = false
		if opts.jsonOutput {
			_, _ = opts.out.Write(asJSON(report))
		}
		return phase2Err
	}
	return writeCleanupReport(opts.out, opts.jsonOutput, report)
}

func scanRevisionsForPurge(dir, excludeID string, revReport *cleanupRevisionsReport) ([]plannedRevision, error) {
	root := filepath.Join(dir, "revisions")
	info, err := os.Lstat(root)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("修订根路径不是普通目录")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var planned []plannedRevision
	for _, entry := range entries {
		id, staged := strings.CutPrefix(entry.Name(), prunePrefix)
		if excludeID != "" && id == excludeID && !staged {
			continue
		}
		if !entry.IsDir() || !revisionID.MatchString(id) {
			revReport.Skipped++
			revReport.SkippedItems = append(revReport.SkippedItems, fmt.Sprintf("%s（未知条目）", entry.Name()))
			continue
		}
		if err := verifyRevision(dir, id, staged); err != nil {
			revReport.Skipped++
			revReport.SkippedItems = append(revReport.SkippedItems, fmt.Sprintf("%s（%v）", entry.Name(), err))
			continue
		}
		planned = append(planned, plannedRevision{id: id, staged: staged})
		revReport.Planned++
		if staged {
			revReport.Resumed++
		}
	}
	return planned, nil
}

func discoverManagedCores(opts uninstallOptions, old selection, pendingCoreVer string, report *cleanupReport) ([]plannedCore, error) {
	coreRoot := opts.coreDir
	checkRootPath := false
	if coreRoot == "" {
		coreRoot = filepath.Dir(corePath)
		checkRootPath = true
	}
	versionsFn := opts.coreList
	if versionsFn == nil {
		versionsFn = core.PinnedVersions
	}
	assetFn := opts.coreArchive
	if assetFn == nil {
		assetFn = core.ForVersion
	}

	versions := slices.Clone(versionsFn())
	if old.Revision != "" && !slices.Contains(versions, old.version()) {
		versions = append(versions, old.version())
	}
	if pendingCoreVer != "" && !slices.Contains(versions, pendingCoreVer) {
		versions = append(versions, pendingCoreVer)
	}
	slices.Sort(versions)

	knownNames := make(map[string]bool, len(versions))
	var planned []plannedCore
	for _, ver := range versions {
		name := "xrayctl-core-" + ver
		knownNames[name] = true
		asset, ok := assetFn(ver, runtime.GOARCH)
		if !ok {
			if old.Revision != "" && ver == old.version() || (old.Revision == "" && ver == core.Version) {
				return nil, errors.New("未找到对应版本和架构的核心摘要，拒绝删除")
			}
			continue
		}
		p := filepath.Join(coreRoot, name)
		if checkRootPath {
			if err := preparePath(p, true); err != nil {
				return nil, err
			}
		}
		exists, err := verifiedCore(p, asset.ExeHash)
		if err != nil {
			if (old.Revision != "" && ver == old.version()) || ver == core.Version {
				return nil, err
			}
			report.Cores = append(report.Cores, cleanupCoreItem{Path: p, Version: ver, Action: "skipped", Reason: err.Error()})
			report.Warnings = append(report.Warnings, fmt.Sprintf("跳过校验失败的独立核心 %s（%v）", p, err))
			continue
		}
		if !exists {
			continue
		}
		idx := len(report.Cores)
		report.Cores = append(report.Cores, cleanupCoreItem{Path: p, Version: ver, Action: "remove"})
		planned = append(planned, plannedCore{path: p, version: ver, hash: asset.ExeHash, index: idx})
	}

	// Report any unknown xrayctl-core-* files in the same directory without deleting them.
	if entries, err := os.ReadDir(coreRoot); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasPrefix(name, "xrayctl-core-") || knownNames[name] {
				continue
			}
			p := filepath.Join(coreRoot, name)
			report.Cores = append(report.Cores, cleanupCoreItem{Path: p, Action: "skipped", Reason: "未知核心版本，未在内置摘要清单中"})
			report.Warnings = append(report.Warnings, fmt.Sprintf("保留未知核心文件 %s（未在内置摘要清单中）", p))
		}
	}
	return planned, nil
}

func planStateDirCleanup(statePath, dir, managedUnit string, revReport *cleanupRevisionsReport, report *cleanupReport) ([]string, bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, false, err
	}
	base := filepath.Base(statePath)
	allowed := map[string]bool{
		base:              true,
		base + ".pending": true,
		base + ".lock":    true,
		"server.json":     true,
		"revisions":       true,
		"mesh":            true,
	}
	if managedUnit != "" && filepath.Dir(managedUnit) == dir {
		allowed[filepath.Base(managedUnit)] = true
		for _, u := range allMeshUnits {
			allowed[u] = true
		}
	}
	// If running on a joined node, best-effort note that purge will also tear down cluster state.
	if _, err := mesh.LoadAgentIdentity(meshDirForState(statePath)); err == nil && !report.Applied {
		report.Warnings = append(report.Warnings, "检测到本机已加入集群，--purge --apply 将同时移除集群守护单元与 "+meshDirForState(statePath)+" 目录")
	}
	var unknown []string
	revsExists := false
	lockExists := false
	for _, entry := range entries {
		name := entry.Name()
		if name == "revisions" {
			revsExists = true
		}
		if name == base+".lock" {
			lockExists = true
		}
		if !allowed[name] {
			unknown = append(unknown, name)
		}
	}
	slices.Sort(unknown)
	hasSkippedRevs := revReport != nil && revReport.Skipped > 0
	if revsExists {
		revsPath := filepath.Join(dir, "revisions")
		if hasSkippedRevs {
			report.Directories = append(report.Directories, cleanupDirItem{Path: revsPath, Action: "retained", Reason: "包含跳过的异常或未知修订项"})
		} else {
			report.Directories = append(report.Directories, cleanupDirItem{Path: revsPath, Action: "remove_if_empty"})
		}
	}
	lockPath := statePath + ".lock"
	if !hasSkippedRevs && len(unknown) == 0 {
		if lockExists || !report.Applied {
			report.Directories = append(report.Directories, cleanupDirItem{Path: lockPath, Action: "remove_if_empty"})
		}
		report.Directories = append(report.Directories, cleanupDirItem{Path: dir, Action: "remove_if_empty"})
	} else {
		reason := "目录中存在未清理的异常修订或未知文件"
		if len(unknown) > 0 {
			reason = "目录中存在未知文件：" + strings.Join(unknown, "、")
			report.Warnings = append(report.Warnings, fmt.Sprintf("保留状态目录 %s（%s）", dir, reason))
		} else {
			report.Warnings = append(report.Warnings, fmt.Sprintf("保留状态目录 %s（revisions/ 中存在跳过的异常修订）", dir))
		}
		if lockExists {
			report.Directories = append(report.Directories, cleanupDirItem{Path: lockPath, Action: "retained", Reason: reason})
		}
		report.Directories = append(report.Directories, cleanupDirItem{Path: dir, Action: "retained", Reason: reason})
	}
	return unknown, revsExists, nil
}

func cleanupStateDirectories(statePath, dir string, unlock *func(), revReport *cleanupRevisionsReport, unknown []string, report *cleanupReport) {
	revsPath := filepath.Join(dir, "revisions")
	lockName := filepath.Base(statePath) + ".lock"
	lockPath := filepath.Join(dir, lockName)

	setDirAction := func(path, action, reason string) {
		for i := range report.Directories {
			if report.Directories[i].Path == path {
				report.Directories[i].Action = action
				report.Directories[i].Reason = reason
				return
			}
		}
		report.Directories = append(report.Directories, cleanupDirItem{Path: path, Action: action, Reason: reason})
	}

	if _, err := os.Lstat(revsPath); err == nil {
		if err := os.Remove(revsPath); err == nil {
			_ = syncDir(dir)
			setDirAction(revsPath, "removed", "")
		} else if !os.IsNotExist(err) {
			setDirAction(revsPath, "retained", "目录非空")
		}
	}

	if (revReport != nil && revReport.Skipped > 0) || len(unknown) > 0 {
		return
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var remaining []string
	for _, entry := range entries {
		remaining = append(remaining, entry.Name())
	}
	if len(remaining) > 1 || (len(remaining) == 1 && remaining[0] != lockName) {
		reason := "目录中存在其他文件：" + strings.Join(remaining, "、")
		setDirAction(lockPath, "retained", reason)
		setDirAction(dir, "retained", reason)
		report.Warnings = append(report.Warnings, fmt.Sprintf("保留状态目录 %s（%s）", dir, reason))
		return
	}

	if len(remaining) == 1 && remaining[0] == lockName {
		if info, err := os.Lstat(lockPath); err == nil {
			if info.Mode().IsRegular() {
				// On Linux flock locks the open inode; unlink only after all
				// state mutations are finished, while still holding the fd.
				if err := removeFile(lockPath); err != nil {
					setDirAction(lockPath, "retained", err.Error())
					setDirAction(dir, "retained", "状态锁未移除")
					return
				}
				setDirAction(lockPath, "removed", "")
			} else if info.IsDir() {
				// Non-Linux test lock implementation uses a lock directory removed by unlock.
				(*unlock)()
				*unlock = func() {}
				setDirAction(lockPath, "removed", "")
			} else {
				setDirAction(lockPath, "retained", "状态锁不是预期类型")
				setDirAction(dir, "retained", "状态锁未移除")
				return
			}
		}
	}

	if err := os.Remove(dir); err == nil {
		_ = syncDir(filepath.Dir(dir))
		setDirAction(dir, "removed", "")
	} else if !os.IsNotExist(err) {
		setDirAction(dir, "retained", "目录非空或被并发操作使用")
		report.Warnings = append(report.Warnings, fmt.Sprintf("保留状态目录 %s（%v）", dir, err))
	}
}

func buildCleanupNextSteps(purge, managedService, hasResidualPorts bool) []string {
	steps := []string{"请同步检查云安全组与 NAT 端口映射"}
	if hasResidualPorts {
		steps = append(steps, "请按上方提示核对历史修订遗留端口，确认无其他服务占用后再人工关闭")
	}
	if managedService {
		if !purge {
			steps = append(steps, "历史修订与凭据仍保留在修订目录，如需彻底清理请运行 xrayctl uninstall --purge --apply 或 xrayctl prune --all --apply")
		}
		steps = append(steps, "用户资产 /etc/xrayctl/sni.d（如存在）未被删除")
		steps = append(steps, "如需移除 CLI 本身，请执行 sudo dnf remove xrayctl 或删除 /usr/local/bin/xrayctl")
	}
	return steps
}

func writeCleanupReport(out io.Writer, jsonOutput bool, report cleanupReport) error {
	if jsonOutput {
		_, err := out.Write(asJSON(report))
		return err
	}
	var b strings.Builder
	modeLabel := map[string]string{
		"uninstall":   "卸载托管节点与规则",
		"remove_core": "卸载托管节点、规则与独立核心",
		"purge":       "完整清理（--purge）",
	}[report.Mode]
	if report.Applied {
		fmt.Fprintf(&b, "清理完成 · %s\n", modeLabel)
	} else {
		fmt.Fprintf(&b, "清理预览 · %s · 未执行任何变更\n", modeLabel)
	}
	if report.PendingResolved {
		if report.Applied {
			b.WriteString("事务 · 已拆解中断的恢复记录与关联端口\n")
		} else {
			b.WriteString("事务 · 将拆解中断的恢复记录与关联端口\n")
		}
	}
	if report.Service != nil && report.Service.Status != "absent" {
		verb := "停止并移除"
		if report.Applied {
			verb = "已停止并移除"
		}
		extra := ""
		if report.Service.ForceServerConfig {
			extra = "（--force 强制移除已改动的 server.json）"
		}
		fmt.Fprintf(&b, "服务 · %s %s 和服务端配置%s\n", verb, report.Service.Unit, extra)
	}
	if len(report.Firewall) > 0 {
		fwMode := "在线"
		if report.FirewallMode == "offline" {
			fwMode = "离线（firewall-offline-cmd，未启动 firewalld）"
		}
		fmt.Fprintf(&b, "端口 · firewalld %s\n", fwMode)
		actionLabels := map[string]string{
			"remove":          "删除",
			"removed":         "已删除",
			"already_absent":  "已缺失",
			"keep_unmanaged":  "保留非托管",
			"absent":          "未开放",
			"skipped_offline": "离线跳过",
			"zone_removed":    "区域已删",
		}
		for _, r := range report.Firewall {
			owner := "非托管"
			if r.Managed {
				owner = "托管"
			}
			fmt.Fprintf(&b, "  [%s] %s %d/%s (%s, %s)\n", actionLabels[r.Action], r.Zone, r.Port, strings.ToUpper(r.Protocol), r.Layer, owner)
		}
	}
	if len(report.ResidualPorts) > 0 {
		b.WriteString("端口审计 · 发现历史修订曾用端口仍开放（未自动删除）\n")
		for _, rp := range report.ResidualPorts {
			fmt.Fprintf(&b, "  [核查] %s %d/%s (%s)\n", rp.Zone, rp.Port, strings.ToUpper(rp.Protocol), rp.Layer)
		}
	}
	if report.Revisions != nil {
		if report.Applied {
			fmt.Fprintf(&b, "修订 · 已永久删除 %d 个修订（续清中断 %d 个），跳过异常或未知项 %d 个\n",
				report.Revisions.Removed, report.Revisions.Resumed, report.Revisions.Skipped)
		} else {
			fmt.Fprintf(&b, "修订 · 将永久删除 %d 个已校验修订（含中断待续清 %d 个），跳过异常或未知项 %d 个\n",
				report.Revisions.Planned, report.Revisions.Resumed, report.Revisions.Skipped)
		}
		for _, item := range report.Revisions.SkippedItems {
			fmt.Fprintf(&b, "  [跳过] %s\n", item)
		}
	}
	for _, c := range report.Cores {
		switch c.Action {
		case "remove":
			fmt.Fprintf(&b, "核心 · 将删除独立核心 %s\n", c.Path)
		case "removed":
			fmt.Fprintf(&b, "核心 · 已删除独立核心 %s\n", c.Path)
		case "skipped":
			fmt.Fprintf(&b, "核心 · 跳过 %s（%s）\n", c.Path, c.Reason)
		}
	}
	for _, d := range report.Directories {
		switch d.Action {
		case "remove_if_empty":
			fmt.Fprintf(&b, "目录 · 清理后将移除 %s\n", d.Path)
		case "remove_recursive":
			fmt.Fprintf(&b, "目录 · 将递归移除集群目录 %s\n", d.Path)
		case "removed":
			fmt.Fprintf(&b, "目录 · 已移除 %s\n", d.Path)
		case "retained":
			fmt.Fprintf(&b, "目录 · 保留 %s（%s）\n", d.Path, d.Reason)
		}
	}
	for _, w := range report.Warnings {
		fmt.Fprintf(&b, "警告 · %s\n", w)
	}
	if !report.Applied {
		if report.Mode == "purge" {
			b.WriteString("仅预览，添加 --apply 执行完整清理（修订与凭据删除不可撤销）\n")
		} else {
			b.WriteString("仅预览，添加 --apply 执行卸载\n")
		}
	} else if report.Mode != "purge" && report.Service != nil {
		b.WriteString("卸载完成，历史凭据仍保留在修订目录\n")
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func verifiedCore(path, hash string) (bool, error) {
	_, err := core.VerifyExecutable(path, hash)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("拒绝删除 %s，%w", path, err)
	}
	return true, nil
}

func (d deployment) prune(path string, apply, all bool) error {
	return d.pruneWithOptions(pruneOptions{
		path:  path,
		apply: apply,
		all:   all,
		out:   os.Stdout,
	})
}

func (d deployment) pruneWithOptions(opts pruneOptions) error {
	if opts.out == nil {
		opts.out = os.Stdout
	}
	dir := filepath.Dir(opts.path)
	dirInfo, dirErr := os.Lstat(dir)
	dirExists := dirErr == nil && dirInfo.IsDir()
	if dirErr != nil && !os.IsNotExist(dirErr) {
		return dirErr
	}
	if dirErr == nil && !dirInfo.IsDir() {
		return fmt.Errorf("状态目录不是普通目录 %s", dir)
	}

	if dirExists {
		unlock, err := begin(opts.path, !opts.apply)
		if err != nil {
			return err
		}
		defer unlock()
	}

	var s selection
	var err error
	if dirExists {
		s, err = load(opts.path)
		if err != nil {
			return err
		}
	}
	if opts.all && s.Revision != "" {
		return errors.New("已有部署，不能用 --all 清理全部修订")
	}
	if s.Revision == "" && !opts.all {
		return errors.New("没有已部署节点，如需清理所有历史凭据请显式指定 --all")
	}
	if d.service.unit != "" {
		if _, err = d.service.checkFiles(dir, s); err != nil {
			return err
		}
	}

	report := pruneReport{
		OK:        true,
		Applied:   opts.apply,
		All:       opts.all,
		Revisions: []string{},
	}
	root := filepath.Join(dir, "revisions")
	info, err := os.Lstat(root)
	if os.IsNotExist(err) {
		if opts.jsonOutput {
			_, err := opts.out.Write(asJSON(report))
			return err
		}
		_, err := fmt.Fprintln(opts.out, "没有历史修订")
		return err
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("修订根路径不是普通目录")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		id, staged := strings.CutPrefix(entry.Name(), prunePrefix)
		if id == s.Revision || id == s.Previous {
			continue
		}
		if !entry.IsDir() || !revisionID.MatchString(id) {
			report.Skipped++
			report.SkippedItems = append(report.SkippedItems, entry.Name())
			continue
		}
		if err := verifyRevision(dir, id, staged); err != nil {
			if !opts.jsonOutput {
				fmt.Fprintf(os.Stderr, "跳过修订 %s · %v\n", id, err)
			}
			report.Skipped++
			report.SkippedItems = append(report.SkippedItems, fmt.Sprintf("%s（%v）", id, err))
			continue
		}
		if !opts.jsonOutput {
			if staged {
				fmt.Fprintln(opts.out, "继续清理中断的修订", id)
			} else {
				fmt.Fprintln(opts.out, "清理修订", id)
			}
		}
		report.Planned++
		report.Revisions = append(report.Revisions, id)
		if staged {
			report.Resumed++
		}
		if opts.apply {
			if err := pruneRevision(dir, id, staged); err != nil {
				return err
			}
			report.Removed++
		}
	}
	if opts.jsonOutput {
		_, err := opts.out.Write(asJSON(report))
		return err
	}
	if _, err := fmt.Fprintf(opts.out, "可清理修订 %d · 跳过异常或未知项 %d\n", report.Planned, report.Skipped); err != nil {
		return err
	}
	if !opts.apply {
		_, err := fmt.Fprintln(opts.out, "仅预览，添加 --apply 永久删除上述修订")
		return err
	}
	return nil
}

const prunePrefix = ".pruning-"

// The rename records intent before deleting anything. Keep node.json until
// last so a retry can regenerate and verify every file still present.
var pruneOrder = []string{"uri.txt", "client.json", "server.json", "node.json"}

func pruneRevision(dir, id string, staged bool) error {
	root := filepath.Join(dir, "revisions")
	dest := filepath.Join(root, prunePrefix+id)
	if !staged {
		if _, err := os.Lstat(dest); !os.IsNotExist(err) {
			return fmt.Errorf("清理暂存路径冲突，未覆盖 %s", dest)
		}
		if err := os.Rename(filepath.Join(root, id), dest); err != nil {
			return err
		}
		if err := syncDir(root); err != nil {
			return err
		}
	}
	if err := verifyRevision(dir, id, true); err != nil {
		return err
	}
	return removeRevisionFiles(dest)
}

func discardRevision(dir, id string) error {
	rev, err := revisionDir(dir, id, false)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := verifyRevisionFiles(rev, id, true); err != nil {
		return err
	}
	return removeRevisionFiles(rev)
}

func removeRevisionFiles(dest string) error {
	for _, name := range pruneOrder {
		if err := removeFile(filepath.Join(dest, name)); err != nil {
			return err
		}
	}
	return removeFile(dest)
}

func verifyRevision(dir, id string, staged bool) error {
	if !revisionID.MatchString(id) {
		return errors.New("修订编号无效")
	}
	name := id
	if staged {
		name = prunePrefix + id
	}
	rev, err := revisionDir(dir, name, false)
	if err != nil {
		return err
	}
	return verifyRevisionFiles(rev, id, staged)
}

func verifyRevisionFiles(rev, id string, partial bool) error {
	entries, err := os.ReadDir(rev)
	if err != nil {
		return err
	}
	remaining := len(entries)
	if remaining > len(pruneOrder) || (!partial && remaining != len(pruneOrder)) {
		return errors.New("文件数量与预期不符")
	}
	if remaining == 0 {
		return nil // Interrupted after removing node.json.
	}
	n, err := readNodeFile(rev, id)
	if err != nil {
		return err
	}
	b, err := n.render()
	if err != nil {
		return err
	}
	files := n.files(b)
	// Only a prefix of pruneOrder may already have been removed.
	for _, name := range pruneOrder[len(pruneOrder)-remaining:] {
		got, err := privateManagedFile(filepath.Join(rev, name))
		if err != nil {
			return err
		}
		if got != string(files[name]) {
			return fmt.Errorf("%s 已被修改", name)
		}
	}
	return nil
}
