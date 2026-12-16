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
}

type request struct {
	options
	host, archive string
	rollback      bool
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
	var n node
	if r.rollback {
		if old.Previous == "" {
			return empty, errors.New("没有可回滚的历史修订")
		}
		n, e = readNode(dir, old.Previous)
		if e != nil {
			return empty, e
		}
		r.target, r.port, r.zone, r.host = n.SNI, n.Port, n.Zone, n.Host
	} else if old.Revision != "" {
		n, e = readNode(dir, old.Revision)
		if e != nil {
			return empty, e
		}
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
	s, e := choose(ctx, r.options, old, owned, check, d.fw)
	if e != nil {
		return empty, e
	}
	n.Port, n.SNI, n.Zone = s.Port, s.SNI, s.Zone
	s, changes, e := d.fw.plan(old, s)
	if e != nil || r.dry {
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
	if s.Revision != old.Revision {
		s.Previous = old.Revision
	}
	if e = d.apply(r.path, old, s, prior, changes, func() error {
		return d.service.activate(dir, prior, s, b)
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
	runtimeRule, e := d.fw.present(rule{s.Zone, s.Port, false})
	if e != nil {
		return e
	}
	permanentRule, e := d.fw.present(rule{s.Zone, s.Port, true})
	if e != nil {
		return e
	}
	listening := state.active && d.service.owns(state.pid, s.Port)
	if jsonOutput {
		_, e = out.Write(asJSON(object{"version": core.Version, "revision": s.Revision, "service": unitName,
			"active": state.active, "enabled": state.enabled, "listening": listening, "port": s.Port, "zone": s.Zone,
			"runtime": runtimeRule, "permanent": permanentRule, "external": "unverified"}))
	} else {
		yes := func(v bool) string {
			if v {
				return "是"
			}
			return "否"
		}
		_, e = fmt.Fprintf(out, "%s · Xray %s · 修订 %s\n运行 %s · 开机启动 %s · %d/TCP 监听 %s\nfirewalld %s · 运行时 %s · 永久 %s · 外网未验证\n",
			unitName, core.Version, s.Revision, yes(state.active), yes(state.enabled), s.Port, yes(listening), s.Zone, yes(runtimeRule), yes(permanentRule))
	}
	if e != nil {
		return e
	}
	if !listening || !state.enabled || !runtimeRule || !permanentRule {
		return errors.New("检查未通过")
	}
	return nil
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
