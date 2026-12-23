package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"xrayctl/internal/core"
	"xrayctl/internal/probe"
)

type deployment struct {
	service       service
	fw            firewallCmd
	probe         probe.CheckFunc
	checkUpstream func(context.Context, upstream) error
	install       func(string, func() error) error
	discardCore   func(string) error
	validate      func(bundle) error
	measure       func(context.Context, string) probe.Result
	prepareVerify func(context.Context, string, string) (routeVerifier, error)
}

type request struct {
	options
	host, archive string
	tags          []string
	edit          string
	upstreamName  string
	upstreamFile  string
	upstreamFiles []string
	clearUpstream bool
	allowDirect   bool
	noDirect      bool
	rollback      bool
	revision      string
	upgradeCore   bool
	force         bool
	preview       io.Writer
	jsonPlan      bool
}

func (r request) validateEdit() error {
	switch r.edit {
	case "upstream add", "upstream update", "upstream remove":
		if r.upstreamName == "" {
			return errors.New("请用 --name 指定上游名称")
		}
		if r.edit != "upstream remove" && r.upstreamFile == "" {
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
	fmt.Fprintln(os.Stderr, "firewalld 未运行，正在启动，现有防火墙策略将生效")
	if _, err = d.service.ctl("start", "firewalld.service"); err != nil {
		return "", fmt.Errorf("启动 firewalld 失败，%w", err)
	}
	return d.fw.zone(want)
}

func (d deployment) up(r request) (node, error) {
	var empty node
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
	n := current
	if r.rollback {
		if r.revision == "" {
			r.revision = old.Previous
		}
		if old.Revision == "" || r.revision == "" {
			return empty, errors.New("没有可回滚的历史修订")
		}
		n, e = current.relatedRevision(dir, r.revision)
		if e != nil {
			return empty, e
		}
		r.target, r.port, r.zone, r.host = n.SNI, n.Port, n.Zone, n.Host
	}
	if r.host != "" {
		n.Host = r.host
	}
	if e = n.editTags(r.edit, r.tags); e != nil {
		return empty, e
	}
	n.Host, e = address(n.Host)
	if e != nil {
		return empty, e
	}
	var removed []string
	if prune {
		if e = d.service.checkRunning(prior, old.Port); e != nil {
			return empty, e
		}
		if e = verifyRevision(dir, old.Revision, false); e != nil {
			return empty, e
		}
		removed, e = d.failedUpstreams(old.version(), current)
		if e != nil {
			return empty, e
		}
		if len(removed) == 0 {
			return current, r.reportPrune(nil, len(current.Upstreams))
		}
	}
	if prune || r.clearUpstream || len(r.upstreamFiles) != 0 || r.upstreamName != "" {
		if prune {
			n.Upstreams = slices.DeleteFunc(slices.Clone(current.Upstreams), func(up upstream) bool {
				return slices.Contains(removed, up.Name)
			})
		} else if r.upstreamName != "" {
			n.Upstreams, e = current.editUpstream(r.edit, r.upstreamName, r.upstreamFile)
		} else {
			n.Upstreams, e = loadUpstreams(r.upstreamFiles)
		}
		if e != nil {
			return empty, e
		}
		n.RetiredDefault = len(n.Upstreams) != 0 && !n.hasUpstream(defaultRoute) &&
			(current.RetiredDefault || current.hasUpstream(defaultRoute))
	}
	if r.noDirect && len(n.Upstreams) == 0 {
		return empty, errors.New("--no-direct 需要至少一个上游，不能关闭唯一出口")
	}
	n.AllowDirect = len(n.Upstreams) > 0 && !r.noDirect && (n.AllowDirect || r.allowDirect)
	if !r.rollback && !prune {
		n.useCurrentLinkFormat()
	}
	owned, runningPID := 0, 0
	if prior.active && d.service.owns(prior.pid, old.Port) {
		owned, runningPID = old.Port, prior.pid
	}
	check := func(ctx context.Context, name string) error {
		if name == n.Host {
			return errors.New("目标站点与节点地址相同，请选择独立的回落站点")
		}
		return d.probe(ctx, name)
	}
	var report *sniReport
	resolveZone := d.fw.zone
	if !r.dry && !prune {
		resolveZone = d.deploymentZone
	}
	s, e := choose(r.options, old, owned, func(names []string, exclude string) (string, error) {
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
	if e != nil {
		return empty, e
	}
	n.Port, n.SNI, n.Zone = s.Port, s.SNI, s.Zone
	if e = n.checkRoutes(); e != nil {
		return empty, e
	}
	if r.rollback && n.id() != r.revision {
		return empty, errors.New("实际选参与目标修订不一致")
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
	b, e := n.render()
	if e != nil {
		return empty, e
	}
	if len(n.Upstreams) != 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_, err := runChecks(ctx, len(n.Upstreams), 4, true, func(ctx context.Context, i int) error {
			return d.checkUpstream(ctx, n.Upstreams[i])
		})
		cancel()
		if err != nil {
			return empty, fmt.Errorf("上游预检失败，%w", err)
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
		if r.autoSNI || len(n.Upstreams) > 0 {
			if _, err := d.verifyRoutes(core.Version, n, true); err != nil {
				return fmt.Errorf("本机 REALITY 验证失败，%w", err)
			}
		}
		return nil
	}
	var update func() error
	if old != s || prior.overwriteHash != "" || len(changes) != 0 || !prior.active || !prior.enabled {
		update = func() error {
			if err := d.service.activate(dir, prior, s, b, upgrade, runningPID); err != nil {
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
			if err := d.service.healthy(s.Port, runningPID); err != nil {
				return err
			}
			return verify()
		}
		return nil
	}
	if e = d.apply(r.path, old, s, prior, changes, prepare, update); e != nil {
		return empty, e
	}
	if prune {
		return n, r.reportPrune(removed, len(n.Upstreams))
	}
	return n, nil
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
	fw, e := d.fw.inspect(s.Zone, s.Port)
	if e != nil {
		return e
	}
	listening := state.active && d.service.owns(state.pid, s.Port)
	if jsonOutput {
		status := object{"version": s.version(), "bundled_version": core.Version, "revision": s.Revision, "previous_revision": s.Previous, "service": unitName,
			"active": state.active, "enabled": state.enabled, "listening": listening, "port": s.Port, "zone": s.Zone,
			"zone_active": fw.zoneActive, "runtime": fw.runtime, "permanent": fw.permanent, "external": "unverified",
			"upstreams": routes.Upstreams, "direct": routes.Direct}
		if routes.DirectDisplayName != "" {
			status["direct_display_name"] = routes.DirectDisplayName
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
		if e == nil && s.version() != core.Version {
			_, e = fmt.Fprintf(out, "内置核心 %s 可用，先用 plan 预览，再用 up --upgrade-core 迁移\n", core.Version)
		}
		if e == nil {
			_, e = fmt.Fprintln(out, routes.description())
		}
	}
	if e != nil {
		return e
	}
	return errors.Join(state.healthError(s.Port, listening), fw.check(s.Zone))
}

func export(path, format, out, route string) error {
	s, e := load(path)
	if e != nil {
		return e
	}
	n, e := readNode(filepath.Dir(path), s.Revision)
	if e != nil {
		return e
	}
	// Select the link format before entry freezes the route's display name.
	// The stored revision, including its original uri.txt, stays intact.
	format = strings.ToLower(format)
	switch format {
	case "uri", "stash", "shadowrocket", "substore", "substore-jsonl", "universal":
		n.useCurrentLinkFormat()
		n.MLKEMHint = format != "shadowrocket"
	case "json":
	default:
		return errors.New("仅支持 uri、stash、shadowrocket、substore、substore-jsonl、universal、universal-script 或 json")
	}
	if route != "" {
		if route == directRoute {
			if n.directMode() == directOff {
				return errors.New("当前修订未启用本机直出")
			}
		} else if !n.hasUpstream(route) {
			return errors.New("当前修订没有该上游，请用 status 查看名称")
		}
		n = n.entry(route)
	} else if format == "json" && (len(n.Upstreams) > 1 || n.AllowDirect) {
		return errors.New("多条线路时，请用 --upstream 名称 或 --direct 选择要导出 JSON 的线路")
	}
	var data []byte
	if format == "substore" || format == "substore-jsonl" || format == "universal" {
		data, e = n.subStoreSource(format)
		if e != nil {
			return e
		}
	} else {
		b, err := n.render()
		if err != nil {
			return err
		}
		data = b.uri
		if format == "json" {
			data = b.client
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
