package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"xrayctl/internal/core"
	"xrayctl/internal/probe"
)

type deployment struct {
	service  service
	fw       firewallCmd
	probe    probe.CheckFunc
	install  func(string) error
	validate func(bundle) error
	measure  func(context.Context, string) probe.Result
	verify   func(string, node) error
}

type request struct {
	options
	host, archive string
	rollback      bool
	upgradeCore   bool
	preview       io.Writer
	jsonPlan      bool
}

func (d deployment) up(r request) (node, error) {
	var empty node
	dir := filepath.Dir(r.path)
	unlock, e := begin(r.path, r.dry)
	if e != nil {
		return empty, e
	}
	defer unlock()
	old, e := load(r.path)
	if e != nil {
		return empty, e
	}
	prior, e := d.service.checkFiles(dir, old)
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
		if old.Previous == "" {
			return empty, errors.New("没有可回滚的历史修订")
		}
		n, e = readNode(dir, old.Previous)
		if e != nil {
			return empty, e
		}
		r.target, r.port, r.zone, r.host = n.SNI, n.Port, n.Zone, n.Host
	}
	if r.host != "" {
		n.Host = r.host
	}
	n.Host, e = address(n.Host)
	if e != nil {
		return empty, e
	}
	owned := 0
	if prior.active && d.service.owns(prior.pid, old.Port) {
		owned = old.Port
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	check := func(ctx context.Context, name string) error {
		if name == n.Host {
			return errors.New("目标站点与节点地址相同，请选择独立的回落站点")
		}
		return d.probe(ctx, name)
	}
	var report *sniReport
	s, e := choose(r.options, old, owned, func(names []string, exclude string) (string, error) {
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
	}, d.fw)
	if e != nil {
		return empty, e
	}
	n.Port, n.SNI, n.Zone = s.Port, s.SNI, s.Zone
	s, changes, e := d.fw.plan(old, s)
	if e != nil {
		return empty, e
	}
	if r.dry {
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
	if e = d.install(r.archive); e != nil {
		return empty, e
	}
	if e = d.validate(b); e != nil {
		return empty, e
	}
	if e = storeNode(dir, n, b); e != nil {
		return empty, e
	}
	s.Revision, s.Previous = n.id(), old.Previous
	// Preserve the original selection format for the legacy core.
	if core.Version != core.LegacyVersion {
		s.CoreVersion = core.Version
	}
	if s.Revision != old.Revision {
		s.Previous = old.Revision
	}
	if e = d.apply(r.path, old, s, prior, changes, func() error {
		if err := d.service.activate(dir, prior, s, b, upgrade); err != nil {
			return err
		}
		if r.autoSNI {
			if err := d.verify(core.Version, n); err != nil {
				return fmt.Errorf("本机 REALITY 验证失败，%w", err)
			}
		}
		return nil
	}); e != nil {
		return empty, e
	}
	return n, nil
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
	fw, e := d.fw.inspect(s.Zone, s.Port)
	if e != nil {
		return e
	}
	listening := state.active && d.service.owns(state.pid, s.Port)
	if jsonOutput {
		_, e = out.Write(asJSON(object{"version": s.version(), "bundled_version": core.Version, "revision": s.Revision, "service": unitName,
			"active": state.active, "enabled": state.enabled, "listening": listening, "port": s.Port, "zone": s.Zone,
			"zone_active": fw.zoneActive, "runtime": fw.runtime, "permanent": fw.permanent, "external": "unverified"}))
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
	}
	if e != nil {
		return e
	}
	return errors.Join(state.healthError(s.Port, listening), fw.check(s.Zone))
}

func export(path, format, out string) error {
	s, e := load(path)
	if e != nil {
		return e
	}
	n, e := readNode(filepath.Dir(path), s.Revision)
	if e != nil {
		return e
	}
	b, e := n.render()
	if e != nil {
		return e
	}
	data := b.uri
	switch format {
	case "uri":
	case "json":
		data = b.client
	default:
		return errors.New("仅支持 uri 或 json")
	}
	if out == "" {
		_, e = os.Stdout.Write(data)
		return e
	}
	f, e := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(data)
	e = errors.Join(e, f.Close())
	if e != nil {
		os.Remove(out)
	}
	return e
}
