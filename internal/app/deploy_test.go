package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"xrayctl/internal/probe"
)

type testManager struct {
	unit                    string
	previousUnit            string
	active, enabled, loaded bool
	fail                    string
	starts, port, udpPort   int
}

func (m *testManager) ctl(args ...string) (string, error) {
	if m.fail == args[0] {
		m.fail = ""
		return "", errors.New("mock: " + args[0])
	}
	switch args[0] {
	case "show":
		if !m.loaded {
			return "LoadState=not-found\n", nil
		}
		active := "inactive"
		if m.active {
			active = "active"
		}
		enabled := "disabled"
		if m.enabled {
			enabled = "enabled"
		}
		return fmt.Sprintf("LoadState=loaded\nActiveState=%s\nUnitFileState=%s\nMainPID=38\nFragmentPath=%s\n", active, enabled, m.unit), nil
	case "daemon-reload":
		data, e := os.ReadFile(m.unit)
		m.loaded = e == nil && (string(data) == unitText || m.previousUnit != "" && string(data) == m.previousUnit)
	case "restart":
		data, e := os.ReadFile(filepath.Join(filepath.Dir(m.unit), "server.json"))
		if e != nil {
			return "", e
		}
		var cfg struct {
			Inbounds []struct {
				Port     int
				Protocol string
			}
		}
		if json.Unmarshal(data, &cfg) != nil || len(cfg.Inbounds) < 1 || len(cfg.Inbounds) > 2 || cfg.Inbounds[0].Protocol != "vless" || !m.loaded {
			return "", errors.New("invalid unit or config")
		}
		m.port = cfg.Inbounds[0].Port
		m.udpPort = 0
		if len(cfg.Inbounds) == 2 {
			if cfg.Inbounds[1].Protocol != "hysteria" {
				return "", errors.New("unexpected UDP inbound")
			}
			m.udpPort = cfg.Inbounds[1].Port
		}
		m.starts++
		m.active = true
	case "stop":
		m.active = false
	case "disable":
		m.enabled = false
	case "enable":
		m.enabled = true
	default:
		return "", errors.New(args[0])
	}
	return "", nil
}
func setup(t *testing.T) (deployment, request, *testManager, *fake) {
	dir := t.TempDir()
	m := &testManager{unit: filepath.Join(dir, unitName)}
	fw := newFake()
	svc := service{unit: m.unit, ctl: m.ctl, ownsUDP: func(pid, port int) bool { return m.active && pid == 38 && m.udpPort == port }, owns: func(pid, port int) bool { return m.active && pid == 38 && m.port == port }, label: func(string) error { return nil }}
	d := deployment{
		service: svc, fw: fw.cmd,
		probe:   func(context.Context, string) error { return nil },
		install: func(string, func() error) error { return nil },
		validate: func(b bundle) error {
			if exe := os.Getenv("XRAY_TEST_EXE"); exe != "" {
				return verifyConfigs(exe, b)
			}
			return nil
		},
	}
	r := request{options: options{path: filepath.Join(dir, "selection.json"), target: "site.example.com"}, host: "203.0.113.5"}
	return d, r, m, fw
}

func mockVerification(check routeVerifier) func(context.Context, string, string) (routeVerifier, error) {
	return func(context.Context, string, string) (routeVerifier, error) { return check, nil }
}

func TestRouteChecksCancelBeforeRollback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	started := make(chan struct{})
	stopped := make(chan struct{})
	failure := errors.New("unreachable")
	_, err := runChecks(ctx, 4, 2, true, func(ctx context.Context, i int) error {
		switch i {
		case 0:
			close(started)
			<-ctx.Done()
			close(stopped)
			return ctx.Err()
		case 1:
			select {
			case <-started:
				return failure
			case <-ctx.Done():
				return ctx.Err()
			}
		default:
			t.Error("started queued route after failure")
			return nil
		}
	})
	if !errors.Is(err, failure) {
		t.Fatal("lost the first verification failure", err)
	}
	select {
	case <-stopped:
	default:
		t.Fatal("returned before the other verification client exited")
	}
}

func TestHealthyRechecksListener(t *testing.T) {
	d, _, m, _ := setup(t)
	m.active, m.loaded = true, true
	d.service.stable = 10 * time.Millisecond
	for _, tc := range []struct {
		pid, miss, minChecks int
	}{
		{38, 0, 1}, // already running and still listening
		{0, 0, 2},  // newly started
		{37, 0, 2}, // replaced since preflight
		{38, 1, 3}, // listener disappeared and returned
	} {
		checks := 0
		d.service.owns = func(pid, port int) bool {
			checks++
			return pid == 38 && port == 443 && checks != tc.miss
		}
		if err := d.service.healthy(selection{Port: 443}, tc.pid); err != nil || checks < tc.minChecks || (tc.minChecks == 1 && checks != 1) {
			t.Fatalf("prior PID %d, missed observation %d, checks %d: %v", tc.pid, tc.miss, checks, err)
		}
	}
}

func TestDeploymentLifecycle(t *testing.T) {
	d, r, m, f := setup(t)
	r.dry = true
	if preview, e := d.up(r); e != nil {
		t.Fatal(e)
	} else if preview.UUID != "" || preview.routeDisplayName(directRoute) != "xrayctl-in-default-out-default-待生成" {
		t.Fatal("first preview must defer the suffix until an identity exists")
	}
	files, _ := os.ReadDir(filepath.Dir(r.path))
	if len(files) > 0 || f.writes > 0 || m.starts != 0 {
		t.Fatal("dry-run wrote data")
	}
	r.dry = false
	first, e := d.up(r)
	if e != nil {
		t.Fatal(e)
	}
	if !m.enabled || !m.active || f.writes != 2 {
		t.Fatal("missing enable or rules")
	}
	r.host, r.target = "", ""
	if n, e := d.up(r); e != nil || !reflect.DeepEqual(first, n) || m.starts != 1 || f.writes != 2 {
		t.Fatal("repeat changed state", e)
	}
	if _, e := selectParams(context.Background(), r.options, d.probe, d.fw); e == nil {
		t.Fatal("select bypassed deployment")
	}
	out := filepath.Join(filepath.Dir(r.path), "user.uri")
	// Roll back to a pre-hint revision and export a usable link without changing it.
	legacy := first
	legacy.InOutLabels = false
	legacy.DirectUsesTag = false
	legacy.NameSuffix = false
	legacy.MLKEMHint = false
	old, err := legacy.render()
	if err != nil {
		t.Fatal(err)
	}
	if err = storeNode(filepath.Dir(r.path), legacy, old); err != nil {
		t.Fatal(err)
	}
	if got := deployForTest(t, d, request{options: r.options, rollback: true, revision: legacy.id()}); got.id() != legacy.id() {
		t.Fatal("rollback changed the historical link format")
	}
	if e = export(r.path, "uri", out, ""); e != nil {
		t.Fatal(e)
	}
	link, _ := os.ReadFile(out)
	original, err := url.Parse(strings.TrimSpace(string(old.uri)))
	if err != nil || original.Fragment != "xrayctl-"+first.Host {
		t.Fatal("legacy direct label changed")
	}
	original.Fragment = "xrayctl-in-default-out-default-" + first.routeSuffix(directRoute)
	const hint = "&support-x25519mlkem768=true"
	if !bytes.HasPrefix(link, []byte("vless://")) || bytes.Contains(link, []byte(first.Private)) ||
		bytes.Count(link, []byte(hint)) != 1 || string(bytes.Replace(link, []byte(hint), nil, 1)) != original.String()+"\n" {
		t.Fatal("export")
	}
	if err := verifyRevision(filepath.Dir(r.path), legacy.id(), false); err != nil {
		t.Fatal("export changed the stored revision", err)
	}
	p := previewForTest(t, d, r, legacy)
	if !p.ClientChanged || p.Service != "keep" || p.Before.Revision != legacy.id() || p.After.Revision != first.id() ||
		!strings.Contains(p.text(), "REALITY 握手参数") {
		t.Fatal("incorrect handshake hint migration preview")
	}
	if got := deployForTest(t, d, r); !reflect.DeepEqual(got, first) || m.starts != 1 || f.writes != 2 {
		t.Fatal("adding the client hint changed the deployment")
	}
	if e = export(r.path, "json", out, ""); e == nil {
		t.Fatal("overwrote existing export")
	}
	if data, err := os.ReadFile(out); err != nil || !bytes.Equal(data, link) {
		t.Fatal("failed export changed the original file", err)
	}
	if info, err := os.Stat(out); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("wrong export permissions", err)
	}
	if tmp, err := filepath.Glob(filepath.Join(filepath.Dir(out), ".selection-*")); err != nil || len(tmp) != 0 {
		t.Fatal("temporary export was not removed", err)
	}
	r.rotatePort = true
	next, e := d.up(r)
	if e != nil || next.Port == first.Port || next.Private != first.Private || next.UUID != first.UUID || len(f.rules) != 2 {
		t.Fatal("rotation", e)
	}
	r.rotatePort = false
	r.rollback = true
	n, e := d.up(r)
	if e != nil || !reflect.DeepEqual(n, first) || m.port != first.Port || len(f.rules) != 2 {
		t.Fatal("rollback", e)
	}
	r.rollback = false
	r.host = "new.example.com"
	n, e = d.up(r)
	if e != nil || n.Host != r.host || m.starts != 3 {
		t.Fatal("host-only change restarted service", e)
	}
	if e = d.status(r.path, true, &bytes.Buffer{}); e != nil {
		t.Fatal(e)
	}
}

func writeTestLink(t *testing.T, dir, name string, n node) string {
	t.Helper()
	b, err := n.render()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, name)
	if err := os.WriteFile(file, b.uri, 0600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestRelayLifecycle(t *testing.T) {
	d, r, m, fw := setup(t)
	first := deployForTest(t, d, r)
	dir := filepath.Dir(r.path)
	us, jp := testNode(t), testNode(t)
	jp.Host = "jp.example.com"
	a, b := writeTestLink(t, dir, "a.uri", us), writeTestLink(t, dir, "b.uri", jp)
	var mu sync.Mutex
	var verified []string
	var checked int
	d.checkUpstream = func(context.Context, upstream) error {
		mu.Lock()
		defer mu.Unlock()
		checked++
		return nil
	}
	d.prepareVerify = mockVerification(func(_ context.Context, n node) error {
		if !m.active || n.Port != m.port || len(n.Upstreams) != 0 {
			return errors.New("verification must use a client of the active entry")
		}
		mu.Lock()
		defer mu.Unlock()
		verified = append(verified, n.UUID)
		return nil
	})
	addReq := func(name, file string) request {
		return request{options: options{path: r.path}, edit: "upstream add", upstreamName: name, upstreamFile: file}
	}
	r = addReq(defaultRoute, a)
	p := previewForTest(t, d, r, us)
	// The default relay takes over the original UUID and the same default label.
	defaultName := "xrayctl-in-default-out-default-" + first.routeSuffix(directRoute)
	if !p.Changed || p.ClientChanged || p.Before.Direct != directOriginal || p.After.Direct != directOff ||
		p.Service != "restart" || len(p.After.Upstreams) != 1 || checked != 0 || len(verified) != 0 ||
		p.Before.DirectDisplayName != defaultName || p.After.Upstreams[0].DisplayName != defaultName {
		t.Fatal("wrong single exit preview")
	}
	reachable := d.checkUpstream
	d.checkUpstream = func(context.Context, upstream) error { return errors.New("unreachable") }
	if _, err := d.up(r); err == nil || m.starts != 1 || fw.writes != 2 {
		t.Fatal("unreachable exit changed the active deployment")
	}
	d.checkUpstream = reachable
	single := deployForTest(t, d, r)
	if len(verified) != 1 || verified[0] != first.UUID || checked != 1 || single.id() != p.After.Revision {
		t.Fatal("default exit did not reuse the original entry")
	}
	deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream clear"})
	deployForTest(t, d, addReq("美国", a))
	r = addReq("日本", b)
	p = previewForTest(t, d, r, jp)
	if !p.ClientChanged || len(p.After.Upstreams) != 2 || len(p.Firewall) != 0 {
		t.Fatal("expected changed links and no new port")
	}
	verified = nil
	multi := deployForTest(t, d, r)
	if len(verified) != 2 || verified[0] == verified[1] || verified[0] == first.UUID || verified[1] == first.UUID {
		t.Fatal("missing independent relay users")
	}
	verified = nil
	var report bytes.Buffer
	if err := d.verifyCurrent(r.path, &report); err != nil || len(verified) != 2 ||
		report.String() != "上游 日本 验证通过\n上游 美国 验证通过\n" {
		t.Fatal("standalone relay verification", err)
	}
	all := filepath.Join(dir, "all.uri")
	if err := export(r.path, "uri", all, ""); err != nil {
		t.Fatal(err)
	}
	links, err := readSmall(all)
	if err != nil || strings.Count(links, "vless://") != 2 {
		t.Fatal("expected one link per exit")
	}
	var status bytes.Buffer
	if err := d.status(r.path, true, &status); err != nil || !strings.Contains(status.String(), jp.Host) {
		t.Fatal("missing public exit information", err)
	}
	for i, route := range multi.Upstreams {
		for _, secret := range []string{route.UUID, route.Public, route.ShortID} {
			if strings.Contains(status.String(), secret) || strings.Contains(links, secret) {
				t.Fatal("upstream credential disclosed")
			}
		}
		client := multi.entry(route.Name)
		for _, format := range []string{"uri", "json"} {
			path := filepath.Join(dir, route.Name+"."+format)
			if err := export(r.path, format, path, route.Name); err != nil {
				t.Fatal(err)
			}
			data, err := readSmall(path)
			if err != nil || !strings.Contains(data, client.UUID) || strings.Contains(data, route.UUID) ||
				(format == "uri" && !strings.Contains(links, data)) || (format == "json" && !json.Valid([]byte(data))) {
				t.Fatal("incorrect client export")
			}
			if format == "uri" {
				want := "xrayctl-in-default-out-" + route.Name + "-" + multi.routeSuffix(route.Name)
				u, err := url.Parse(strings.TrimSpace(data))
				if err != nil || u.Query().Get(mlkemParam) != "true" || u.Fragment != want || p.After.Upstreams[i].DisplayName != want || !strings.Contains(status.String(), want) {
					t.Fatal("relay name differs between preview, status and export")
				}
			}
		}
	}
	invalid := filepath.Join(dir, "invalid")
	if export(r.path, "json", invalid, "") == nil || export(r.path, "uri", invalid, "missing") == nil {
		t.Fatal("ambiguous or missing exit accepted")
	}
	starts := m.starts
	if repeat := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream update", upstreamName: "日本", upstreamFile: b}); !reflect.DeepEqual(repeat, multi) || m.starts != starts || fw.writes != 2 {
		t.Fatal("unchanged upstream update changed deployment")
	}
	jp.Port++
	writeTestLink(t, dir, "b.uri", jp)
	r = request{options: options{path: r.path}, edit: "upstream update", upstreamName: "日本", upstreamFile: b}
	p = previewForTest(t, d, r, jp)
	if !p.Changed || p.ClientChanged || p.Service != "restart" {
		t.Fatal("replacing a named exit should keep its entry link")
	}
	healthy := d.prepareVerify
	d.prepareVerify = mockVerification(func(_ context.Context, n node) error {
		if n.UUID == multi.entry("日本").UUID {
			return errors.New("handshake failed")
		}
		return nil
	})
	report.Reset()
	if err := d.verifyCurrent(r.path, &report); err == nil || !strings.Contains(err.Error(), "2 条线路中有 1 条") ||
		report.String() != "上游 日本 验证失败，handshake failed\n上游 美国 验证通过\n" {
		t.Fatal("standalone verification did not report all routes in order", err)
	}
	if _, err := d.up(r); err == nil || !strings.Contains(err.Error(), "日本") {
		t.Fatal("failed exit was not identified")
	}
	d.prepareVerify = healthy
	if s, err := load(r.path); err != nil || s.Revision != multi.id() || checkPending(r.path) != nil || d.verifyCurrent(r.path, io.Discard) != nil {
		t.Fatal("failed switch did not restore previous relay", err)
	}
	for _, file := range []string{a, b} {
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
	if got := deployForTest(t, d, request{options: options{path: r.path}}); !reflect.DeepEqual(got, multi) {
		t.Fatal("running up lost upstream configuration")
	}
	clearReq := request{options: options{path: r.path}, edit: "upstream clear"}
	p = previewForTest(t, d, clearReq, multi)
	if !p.Changed || !p.ClientChanged || len(p.After.Upstreams) != 0 || p.After.Direct != directOriginal || !strings.Contains(p.text(), "恢复直连") {
		t.Fatal("wrong upstream clear preview")
	}
	if got := deployForTest(t, d, clearReq); !reflect.DeepEqual(got, first) {
		t.Fatal("clearing routes did not restore the direct revision")
	}
	starts = m.starts
	if got := deployForTest(t, d, clearReq); !reflect.DeepEqual(got, first) || m.starts != starts {
		t.Fatal("repeat upstream clear restarted healthy service")
	}
	r = request{options: options{path: r.path}, rollback: true, revision: multi.id()}
	if got := deployForTest(t, d, r); !reflect.DeepEqual(got, multi) || fw.writes != 2 {
		t.Fatal("rollback did not restore all exits")
	}
}

func TestUpstreamEdits(t *testing.T) {
	d, r, m, fw := setup(t)
	dir := filepath.Dir(r.path)
	base := deployForTest(t, d, r)
	d.checkUpstream = func(context.Context, upstream) error { return nil }
	d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	a, b := testNode(t), testNode(t)
	b.Host = "b.example.com"
	fileA := writeTestLink(t, dir, "a.uri", a)
	fileB := writeTestLink(t, dir, "b.uri", b)
	r = request{options: options{path: r.path}, edit: "upstream add", upstreamName: "B", upstreamFile: fileB, allowDirect: true}
	single := deployForTest(t, d, r)
	if _, err := d.up(r); err == nil {
		t.Fatal("add replaced an existing name")
	}
	r.allowDirect, r.upstreamName = false, "A"
	if _, err := d.up(r); err == nil {
		t.Fatal("add accepted a duplicate destination")
	}
	r.upstreamFile = fileA
	multi := deployForTest(t, d, r)
	if len(multi.Upstreams) != 2 || multi.Upstreams[0].Name != "A" || multi.Upstreams[1] != single.Upstreams[0] ||
		multi.directMode() != directOriginal || multi.entry(directRoute).UUID != base.UUID {
		t.Fatal("adding a route changed other routes")
	}
	r.edit, r.upstreamFile = "upstream update", fileB
	if _, err := d.up(r); err == nil {
		t.Fatal("update accepted a duplicate destination")
	}
	a.Port++
	r.upstreamFile = writeTestLink(t, dir, "new.uri", a)
	p := previewForTest(t, d, r, a)
	if p.Before.Upstreams[0].Port != a.Port-1 || p.After.Upstreams[0].Port != a.Port || p.ClientChanged || p.Service != "restart" {
		t.Fatal("single update changed the original plan or the entry link")
	}
	healthy := d.prepareVerify
	d.prepareVerify = mockVerification(func(context.Context, node) error { return errors.New("failed") })
	if _, err := d.up(r); err == nil {
		t.Fatal("failed route check committed an update")
	}
	if s, err := load(r.path); err != nil || s.Revision != multi.id() || checkPending(r.path) != nil {
		t.Fatal("failed edit did not restore the prior revision", err)
	}
	d.prepareVerify = healthy
	next := deployForTest(t, d, r)
	if next.id() != p.After.Revision || next.entry("A").UUID != multi.entry("A").UUID || next.Upstreams[1] != multi.Upstreams[1] {
		t.Fatal("update changed an entry identity or unrelated route")
	}
	r.edit, r.upstreamFile = "upstream remove", ""
	if got := deployForTest(t, d, r); got.id() != single.id() {
		t.Fatal("removing A did not preserve B and direct")
	}
	starts := m.starts
	for _, action := range []string{"upstream remove", "upstream update"} {
		r.edit = action
		if action == "upstream update" {
			r.upstreamFile = fileA
		}
		if _, err := d.up(r); err == nil || m.starts != starts {
			t.Fatal("missing route changed deployment", action)
		}
	}
	r.edit, r.upstreamName, r.upstreamFile = "upstream remove", "B", ""
	if got := deployForTest(t, d, r); got.id() != base.id() || fw.writes != 2 {
		t.Fatal("last removal lost the already enabled original direct route")
	}
	r.edit, r.upstreamName, r.upstreamFile = "upstream add", defaultRoute, fileA
	deployForTest(t, d, r)
	r.upstreamName, r.upstreamFile, r.allowDirect = "B", fileB, true
	mixed := deployForTest(t, d, r)
	r.edit, r.upstreamName, r.upstreamFile, r.allowDirect = "upstream remove", defaultRoute, "", false
	retired := deployForTest(t, d, r)
	if retired.directMode() != directSeparate || retired.entry(directRoute).UUID != mixed.entry(directRoute).UUID {
		t.Fatal("removing default restored its access")
	}
	r.upstreamName = "B"
	if _, err := d.up(r); err == nil || !strings.Contains(err.Error(), "upstream clear") {
		t.Fatal("removing last route silently reactivated retired credentials")
	}
	if got := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream clear"}); got.id() != base.id() {
		t.Fatal("upstream clear did not restore original standalone node")
	}
}

func TestPruneUpstreams(t *testing.T) {
	d, r, m, fw := setup(t)
	d.checkUpstream = func(context.Context, upstream) error { return nil }
	d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	deployForTest(t, d, r)
	var current node
	for _, name := range []string{"A", "B", "C", defaultRoute} {
		file := writeTestLink(t, filepath.Dir(r.path), name+".uri", testNode(t))
		current = deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: name, upstreamFile: file, allowDirect: true})
	}
	starts := m.starts
	var out bytes.Buffer
	r = request{options: options{path: r.path, dry: true}, edit: "upstream prune", preview: &out}
	batch := 0
	d.prepareVerify = func(context.Context, string, string) (routeVerifier, error) {
		batch++
		return func(_ context.Context, entry node) error {
			switch entry.UUID {
			case current.entry("B").UUID, current.entry(defaultRoute).UUID:
				return errors.Join(errForwarding, errors.New("vless://"+current.UUID))
			case current.entry("A").UUID:
				if batch == 1 {
					return errForwarding
				}
			}
			return nil
		}, nil
	}
	preview := deployForTest(t, d, r)
	if s, err := load(r.path); err != nil || s.Revision != current.id() || m.starts != starts || batch != 2 ||
		!strings.Contains(out.String(), "B、default") || !strings.Contains(out.String(), "--apply") {
		t.Fatal("cleanup preview changed the deployment or missed failed routes", err)
	}
	r.dry, batch = false, 0
	next := deployForTest(t, d, r)
	if batch != 3 || m.starts != starts+1 || fw.writes != 2 || next.id() != preview.id() || len(next.Upstreams) != 2 ||
		next.Upstreams[0] != current.Upstreams[0] || next.Upstreams[1] != current.Upstreams[2] ||
		next.directMode() != directSeparate || next.entry(directRoute).UUID != current.entry(directRoute).UUID {
		t.Fatal("cleanup did not preserve recovered and healthy routes or the separate direct identity")
	}
	if strings.Contains(out.String(), current.UUID) || !strings.Contains(out.String(), "已清理 2 条") {
		t.Fatal("unsafe or incomplete cleanup report")
	}
	if got := deployForTest(t, d, r); got.id() != next.id() || m.starts != starts+1 || batch != 4 {
		t.Fatal("cleaning healthy routes caused a restart")
	}
	if s, err := load(r.path); err != nil || s.Revision != next.id() || s.Previous != current.id() {
		t.Fatal("cleanup lost the prior revision", err)
	}
}

func TestPruneRejectsUnsafeChanges(t *testing.T) {
	d, r, m, fw := setup(t)
	d.checkUpstream = func(context.Context, upstream) error { return nil }
	d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	dir := filepath.Dir(r.path)
	deployForTest(t, d, r)
	deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: "A", upstreamFile: writeTestLink(t, dir, "a.uri", testNode(t)), allowDirect: true})
	current := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: "B", upstreamFile: writeTestLink(t, dir, "b.uri", testNode(t)), allowDirect: true})
	r = request{options: options{path: r.path}, edit: "upstream prune", preview: io.Discard}
	for _, failure := range []string{"all relays", "direct", "client", "preparation", "after restart"} {
		batch, starts := 0, m.starts
		d.prepareVerify = func(context.Context, string, string) (routeVerifier, error) {
			batch++
			if failure == "preparation" && batch == 2 {
				return nil, errors.New(current.Private)
			}
			return func(_ context.Context, entry node) error {
				if entry.UUID == current.entry("A").UUID {
					return errForwarding
				}
				if failure == "client" && batch == 2 {
					return context.DeadlineExceeded
				}
				if failure == "all relays" && entry.UUID == current.entry("B").UUID ||
					failure == "direct" && entry.UUID == current.entry(directRoute).UUID ||
					failure == "after restart" && batch == 3 {
					return errForwarding
				}
				return nil
			}, nil
		}
		if _, err := d.up(r); err == nil || strings.Contains(err.Error(), current.Private) {
			t.Fatal("unsafe cleanup was accepted or exposed credentials", failure)
		}
		if failure == "after restart" {
			starts += 2 // activation and restoration
		}
		s, err := load(r.path)
		if err != nil || s.Revision != current.id() || m.starts != starts || fw.writes != 2 || checkPending(r.path) != nil {
			t.Fatal("failed cleanup changed the active deployment", failure, err)
		}
	}
}

func TestDirectAlongsideRelay(t *testing.T) {
	for _, tt := range []struct{ name, upstreamName, mode string }{
		{"named", "direct", directOriginal},
		{"default", defaultRoute, directSeparate},
		{"reserved display name", "直出", directOriginal},
		{"matching direct label", "香港-01", directOriginal},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, r, m, fw := setup(t)
			r.tags = []string{"香港", "01"}
			base := deployForTest(t, d, r)
			initial, err := base.render()
			if err != nil {
				t.Fatal(err)
			}
			r.noDirect = true
			if _, err := d.up(r); err == nil {
				t.Fatal("disabled the only exit")
			}
			exit := testNode(t)
			cfg, err := exit.render()
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Dir(r.path)
			file := filepath.Join(dir, "exit.uri")
			if err := os.WriteFile(file, cfg.uri, 0600); err != nil {
				t.Fatal(err)
			}
			d.checkUpstream = func(context.Context, upstream) error { return nil }
			var mu sync.Mutex
			checked := make(map[string]int)
			d.prepareVerify = mockVerification(func(_ context.Context, n node) error {
				mu.Lock()
				defer mu.Unlock()
				checked[n.UUID]++
				return nil
			})
			r = request{options: options{path: r.path}, edit: "upstream add", upstreamName: tt.upstreamName, upstreamFile: file}
			relay := deployForTest(t, d, r)
			previous, err := relay.render()
			stored := asJSON(relay)
			if err != nil || bytes.Contains(stored, []byte(`"AllowDirect"`)) || bytes.Contains(stored, []byte(`"RetiredDefault"`)) || bytes.Contains(stored, []byte(`"RouteLabels"`)) {
				t.Fatal("legacy relay revision changed", err)
			}
			r = request{options: options{path: r.path}, allowDirect: true}
			p := previewForTest(t, d, r, exit)
			if p.Before.Direct != "off" || p.After.Direct != tt.mode || !p.ClientChanged || p.Service != "restart" || len(p.Firewall) != 0 {
				t.Fatal("incorrect direct plan")
			}
			clear(checked)
			mixed := deployForTest(t, d, r)
			direct := mixed.entry(directRoute)
			up := mixed.entry(mixed.Upstreams[0].Name)
			if mixed.id() != p.After.Revision || up.UUID == direct.UUID || !reflect.DeepEqual(checked, map[string]int{up.UUID: 1, direct.UUID: 1}) {
				t.Fatal("expected two independently verified entries")
			}
			previousRelayName := "xrayctl-in-香港-01-out-" + mixed.Upstreams[0].Name
			if tt.upstreamName == "直出" {
				previousRelayName = "xrayctl-in-香港-01-out-中转·直出"
			}
			relayName := previousRelayName
			if tt.upstreamName == "香港-01" {
				relayName = "xrayctl-in-香港-01-out-中转·香港-01"
			}
			relayName += "-" + relay.routeSuffix(mixed.Upstreams[0].Name)
			directName := "xrayctl-in-香港-01-out-香港-01-" + mixed.routeSuffix(directRoute)
			if p.After.Upstreams[0].DisplayName != relayName || p.After.DirectDisplayName != directName || direct.displayName() != directName {
				t.Fatal("wrong mixed route labels")
			}
			renamedURI := func(link []byte, name string) []byte {
				t.Helper()
				u, err := url.Parse(strings.TrimSpace(string(link)))
				if err != nil {
					t.Fatal("invalid original link")
				}
				u.Fragment = name
				return []byte(u.String() + "\n")
			}
			directConfig, err := direct.render()
			if err != nil || bytes.Equal(directConfig.uri, renamedURI(initial.uri, directName)) != (tt.mode == directOriginal) {
				t.Fatal("wrong direct identity", err)
			}
			b, err := mixed.render()
			if err != nil || bytes.Count(b.uri, []byte("support-x25519mlkem768=true")) != 2 ||
				!bytes.Equal(b.uri, bytes.Join([][]byte{renamedURI(previous.uri, relayName), directConfig.uri}, nil)) || !bytes.Equal(b.client, previous.client) {
				t.Fatal("existing relay connection changed", err)
			}
			var status bytes.Buffer
			if err := d.status(r.path, true, &status); err != nil || !strings.Contains(status.String(), `"direct": "`+tt.mode+`"`) || strings.Contains(status.String(), direct.UUID) ||
				!strings.Contains(status.String(), `"direct_display_name": "`+directName+`"`) || !strings.Contains(status.String(), relayName) {
				t.Fatal("incorrect direct status", err)
			}
			for format, want := range map[string][]byte{
				"uri":          directConfig.uri,
				"json":         directConfig.client,
				"shadowrocket": bytes.Replace(directConfig.uri, []byte("&support-x25519mlkem768=true"), nil, 1),
			} {
				path := filepath.Join(dir, "local."+format)
				if err := export(r.path, format, path, directRoute); err != nil {
					t.Fatal(err)
				}
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
					t.Fatal("direct export", err)
				}
			}
			if export(r.path, "json", filepath.Join(dir, "ambiguous"), "") == nil {
				t.Fatal("ambiguous client JSON accepted")
			}
			r.allowDirect = false
			if got := deployForTest(t, d, r); got.id() != mixed.id() || m.starts != 3 || fw.writes != 2 {
				t.Fatal("omitting flags changed the deployment")
			}
			// Previous naming schemes must still reproduce their original links.
			legacy := mixed
			legacy.DirectUsesTag = false
			legacy.NameSuffix = false
			oldBase := "xrayctl-" + base.Host + "-香港-01"
			for _, format := range []struct{ routeLabels, inOutLabels bool }{{false, false}, {true, false}, {false, true}} {
				legacy.RouteLabels, legacy.InOutLabels = format.routeLabels, format.inOutLabels
				oldRelay, oldDirect := oldBase, oldBase
				if legacy.InOutLabels {
					oldRelay, oldDirect = previousRelayName, "xrayctl-in-香港-01-out-直出"
				} else if legacy.RouteLabels {
					oldRelay += " [中转·" + mixed.Upstreams[0].Name + "]"
					oldDirect += " [直出]"
				} else if tt.mode == directOriginal {
					oldRelay += "-" + mixed.Upstreams[0].Name
				} else {
					oldDirect += " [直出]"
				}
				old, err := legacy.render()
				want := bytes.Join([][]byte{renamedURI(previous.uri, oldRelay), renamedURI(directConfig.uri, oldDirect)}, nil)
				if err != nil || !bytes.Equal(old.uri, want) || !bytes.Equal(old.server, b.server) || !bytes.Equal(old.client, b.client) {
					t.Fatal("incompatible legacy route revision", err)
				}
				if err := storeNode(dir, legacy, old); err != nil {
					t.Fatal(err)
				}
				if got := deployForTest(t, d, request{options: r.options, rollback: true, revision: legacy.id()}); got.id() != legacy.id() {
					t.Fatal("rollback rewrote the legacy names")
				}
			}
			// Re-export a previous revision without changing its names on disk.
			for format, want := range map[string][]byte{
				"Stash":        b.uri,
				"ShadowRocket": bytes.ReplaceAll(b.uri, []byte("&support-x25519mlkem768=true"), nil),
			} {
				path := filepath.Join(dir, format)
				if err := export(r.path, format, path, ""); err != nil {
					t.Fatal(err)
				}
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
					t.Fatal("incorrect client-specific link", format, err)
				}
			}
			source := filepath.Join(dir, "substore")
			if err := export(r.path, "substore", source, ""); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(source)
			var sub struct {
				Proxies []struct {
					Name, UUID, Server, SNI, Flow string
					Port                          int
					Reality                       object `json:"reality-opts"`
					Supported                     object
				}
			}
			if err != nil || json.Unmarshal(data, &sub) != nil || len(sub.Proxies) != 4 ||
				bytes.Contains(data, []byte(base.Private)) || bytes.Contains(data, []byte(exit.UUID)) {
				t.Fatal("invalid Sub-Store source or leaked credential")
			}
			// JSONL keeps every field and the final newline so exports can be concatenated.
			var sourceJSON struct{ Proxies []json.RawMessage }
			if err := json.Unmarshal(data, &sourceJSON); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				file, route string
				proxies     []json.RawMessage
			}{
				{"all.jsonl", "", sourceJSON.Proxies},
				{"relay.jsonl", mixed.Upstreams[0].Name, sourceJSON.Proxies[:2]},
				{"direct.jsonl", directRoute, sourceJSON.Proxies[2:]},
			} {
				path := filepath.Join(dir, tc.file)
				if err := export(r.path, "substore-jsonl", path, tc.route); err != nil {
					t.Fatal(err)
				}
				var want bytes.Buffer
				for _, proxy := range tc.proxies {
					if err := json.Compact(&want, proxy); err != nil {
						t.Fatal(err)
					}
					want.WriteByte('\n')
				}
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want.Bytes()) {
					t.Fatal("Sub-Store JSONL differs from original proxies", tc.file, err)
				}

				// Universal keeps one complete entry per pair, without target exclusions.
				path = filepath.Join(dir, "universal-"+tc.file)
				if err := export(r.path, "Universal", path, tc.route); err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(path)
				lines := bytes.Split(data, []byte("\n"))
				if err != nil || len(lines) != len(tc.proxies)/2+1 || len(lines[len(lines)-1]) != 0 {
					t.Fatal("expected one newline-terminated object per route", tc.file, err)
				}
				for i, line := range lines[:len(lines)-1] {
					var got, expected object
					if json.Unmarshal(line, &got) != nil || json.Unmarshal(tc.proxies[2*i], &expected) != nil {
						t.Fatal("invalid universal source", tc.file)
					}
					delete(expected, "supported")
					expected["_xrayctl"] = true
					if !reflect.DeepEqual(got, expected) {
						t.Fatal("universal changed the route, credentials or handshake options", tc.file, i)
					}
				}
			}
			public, err := base.publicKey()
			if err != nil {
				t.Fatal(err)
			}
			for _, target := range []string{"Stash", "stash", "ShadowRocket", "Shadowrocket", "shadowrocket"} {
				var names, ids []string
				for _, proxy := range sub.Proxies {
					if proxy.Supported[target] == false {
						continue
					}
					stash := strings.EqualFold(target, "stash")
					hint, present := proxy.Reality[mlkemParam]
					if present != stash || stash && hint != true || proxy.Reality["short-id"] != base.ShortID || proxy.Reality["public-key"] != public ||
						proxy.Server != base.Host || proxy.Port != base.Port || proxy.SNI != base.SNI || proxy.Flow != flow {
						t.Fatal("wrong REALITY parameters for", target)
					}
					names, ids = append(names, proxy.Name), append(ids, proxy.UUID)
				}
				if !reflect.DeepEqual(names, []string{relayName, directName}) || !reflect.DeepEqual(ids, []string{up.UUID, direct.UUID}) {
					t.Fatal("target did not select exactly one entry per route", target)
				}
			}
			if err := verifyRevision(dir, legacy.id(), false); err != nil {
				t.Fatal("export modified historical revision", err)
			}
			p = previewForTest(t, d, r, exit)
			if !p.Changed || !p.ClientChanged || p.Service != "keep" || p.After.Revision != mixed.id() || !strings.Contains(p.text(), "链接显示名变更") {
				t.Fatal("incorrect route label migration preview")
			}
			if got := deployForTest(t, d, r); got.id() != mixed.id() || m.starts != 3 || fw.writes != 2 {
				t.Fatal("route label migration changed the service or firewall")
			}
			r.noDirect = true
			if got := deployForTest(t, d, r); got.id() != relay.id() || export(r.path, "uri", filepath.Join(dir, "off"), directRoute) == nil {
				t.Fatal("failed to disable only direct access")
			}
			verify := d.prepareVerify
			d.prepareVerify = mockVerification(func(_ context.Context, n node) error {
				if n.UUID == direct.UUID {
					return errors.New("direct unavailable")
				}
				return nil
			})
			r = request{options: options{path: r.path}, rollback: true, revision: mixed.id()}
			if _, err := d.up(r); err == nil || !strings.Contains(err.Error(), "本机直出") {
				t.Fatal("direct verification failure ignored")
			}
			if s, err := load(r.path); err != nil || s.Revision != relay.id() || checkPending(r.path) != nil {
				t.Fatal("failed direct verification changed revision", err)
			}
			d.prepareVerify = verify
			if got := deployForTest(t, d, r); got.id() != mixed.id() || fw.writes != 2 {
				t.Fatal("rollback changed direct identity or firewall")
			}
			if tt.mode == directSeparate {
				otherFile := writeTestLink(t, dir, "other.uri", testNode(t))
				deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: "named", upstreamFile: otherFile})
				deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream remove", upstreamName: defaultRoute})
				renamed := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream update", upstreamName: "named", upstreamFile: file})
				if !renamed.AllowDirect || renamed.entry(directRoute).UUID != direct.UUID {
					t.Fatal("removing default repurposed its UUID for direct access")
				}
				deployForTest(t, d, request{options: options{path: r.path}, noDirect: true})
				if got := deployForTest(t, d, request{options: options{path: r.path}, allowDirect: true}); got.id() != renamed.id() {
					t.Fatal("toggling direct access revived the removed default link")
				}
			}
			r = request{options: options{path: r.path}, edit: "upstream clear"}
			if got := deployForTest(t, d, r); got.id() != base.id() {
				t.Fatal("clear did not restore original standalone node")
			}
			r = request{options: options{path: r.path}, edit: "upstream add", upstreamName: tt.upstreamName, upstreamFile: file, allowDirect: true}
			if got := deployForTest(t, d, r); got.id() != mixed.id() {
				t.Fatal("setting both exits in one command changed identities")
			}
		})
	}
}

func TestNodeTagLifecycle(t *testing.T) {
	d, r, m, f := setup(t)
	first := deployForTest(t, d, r)
	const tag = "香港 01 #A + 50% / 🚀"
	const base = "xrayctl-in-"
	r = request{options: options{path: r.path}}
	if err := r.setTag("  " + tag + "  "); err != nil {
		t.Fatal(err)
	}
	p := previewForTest(t, d, r, first)
	if p.Before.Tag != base+"default" || p.After.Tag != base+tag || !p.ClientChanged || p.Service != "keep" || len(p.Firewall) != 0 {
		t.Fatal("incorrect tag preview")
	}
	tagged := deployForTest(t, d, r)
	want := first
	want.Tags = tag
	if !reflect.DeepEqual(tagged, want) || tagged.id() == first.id() {
		t.Fatal("rename changed connection settings or failed to save a revision")
	}
	r.tags = nil
	if repeat := deployForTest(t, d, r); !reflect.DeepEqual(repeat, tagged) {
		t.Fatal("repeat lost tag")
	}
	for _, value := range []string{"专线", "  " + tag, "专线", "01"} {
		if err := r.setTag(value); err != nil {
			t.Fatal(err)
		}
	}
	tags := tag + "-专线-01"
	fullName := base + tags
	directName := fullName + "-out-" + tags + "-" + first.routeSuffix(directRoute)
	p = previewForTest(t, d, r, tagged)
	if p.Before.Tag != base+tag || p.After.Tag != fullName || p.After.DirectDisplayName != directName || p.Service != "keep" || !p.ClientChanged {
		t.Fatal("preview did not retain existing tags in order")
	}
	appended := deployForTest(t, d, r)
	if appended.displayName() != fullName || appended.id() != p.After.Revision {
		t.Fatal("appended name differs from preview")
	}
	if p := previewForTest(t, d, r, appended); p.Changed || p.ClientChanged {
		t.Fatal("duplicate tags changed the plan")
	}
	if repeat := deployForTest(t, d, r); !reflect.DeepEqual(repeat, appended) {
		t.Fatal("retry duplicated tags")
	}
	file := filepath.Join(filepath.Dir(r.path), "tagged.uri")
	if err := export(r.path, "uri", file, ""); err != nil {
		t.Fatal(err)
	}
	link, err := readSmall(file)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || u.Fragment != directName || u.Query().Get("sni") != first.SNI {
		t.Fatal("exported name did not round-trip")
	}
	r.tags = nil
	if err := r.setTag(""); err != nil {
		t.Fatal(err)
	}
	if cleared := deployForTest(t, d, r); !reflect.DeepEqual(cleared, first) {
		t.Fatal("empty tag did not restore the default revision")
	}
	r = request{options: options{path: r.path}, rollback: true}
	if restored := deployForTest(t, d, r); !reflect.DeepEqual(restored, appended) || m.starts != 1 || f.writes != 2 {
		t.Fatal("tag change affected service or firewall, or rollback lost tag")
	}
}

func TestTagEdits(t *testing.T) {
	d, r, m, fw := setup(t)
	edit := request{options: options{path: r.path}, edit: "tag add", tags: []string{"香港", "专线", "香港"}}
	if _, err := d.up(edit); err == nil || m.starts != 0 || fw.writes != 0 {
		t.Fatal("edit attempted to install a missing node")
	}
	base := deployForTest(t, d, r)
	added := deployForTest(t, d, edit)
	if added.Tags != "香港\n专线" {
		t.Fatal("tags lost order or included duplicates")
	}
	edit.edit, edit.tags = "tag remove", []string{"专线", "不存在"}
	if _, err := d.up(edit); err == nil {
		t.Fatal("removed a partial set of tags")
	}
	edit.tags = []string{"专线"}
	if got := deployForTest(t, d, edit); got.Tags != "香港" {
		t.Fatal("removed the wrong tag")
	}
	edit.edit, edit.tags = "tag set", []string{"新 标签", "01", "01"}
	if p := previewForTest(t, d, edit, base); !p.ClientChanged || p.Service != "keep" || p.After.Tag != "xrayctl-in-新 标签-01" {
		t.Fatal("incorrect replacement preview")
	}
	set := deployForTest(t, d, edit)
	edit.tags = []string{""}
	if got := deployForTest(t, d, edit); got.id() != base.id() || m.starts != 1 || fw.writes != 2 {
		t.Fatal("clearing tags changed connection settings or restarted the service")
	}
	if got := deployForTest(t, d, request{options: edit.options, rollback: true}); got.id() != set.id() {
		t.Fatal("rollback lost replaced tags")
	}
}

func TestUniversalScriptExport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "operator.js")
	args := []string{"export", "--format", "universal-script", "--output", path}
	if err := Run(args, nil); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != universalScript {
		t.Fatal("expected only the shared Sub-Store operator", err)
	}
	if err := Run(args, nil); !errors.Is(err, os.ErrExist) {
		t.Fatal("script export did not protect the existing file", err)
	}
}

func TestInvalidEditFlags(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"up", "--force", "--json"}, "--dry-run"},
		{[]string{"plan", "--force", "--allow-direct", "--no-direct"}, "互斥"},
		{[]string{"tag", "remove"}, "--tag"},
		{[]string{"tag", "add", "--tag", ""}, "--tag"},
		{[]string{"tag", "set", "--tag", "", "--tag", "01"}, "--tag"},
		{[]string{"tag", "set", "--tag", "01", "--json"}, "--dry-run"},
		{[]string{"upstream", "add", "--name", "A"}, "--file"},
		{[]string{"upstream", "update", "--file", "missing"}, "--name"},
		{[]string{"upstream", "update", "--name", "A", "--file", "a", "--file", "b"}, "一个上游链接文件"},
		{[]string{"upstream", "remove", "--name", "A", "--name", "B"}, "有效的上游名称"},
		{[]string{"upstream", "remove", "--name", "@direct"}, "有效的上游名称"},
		{[]string{"upstream", "clear", "--json"}, "--dry-run"},
		{[]string{"upstream", "clear", "--name", "A"}, "flag provided but not defined"},
		{[]string{"up", "--upstream-file", "a.uri"}, "flag provided but not defined"},
		{[]string{"up", "--clear-upstream"}, "flag provided but not defined"},
		{[]string{"plan", "--upstream-file", "a.uri"}, "flag provided but not defined"},
		{[]string{"plan", "--clear-upstream"}, "flag provided but not defined"},
		{[]string{"export", "--format", "universal-script", "--direct"}, "不能指定"},
		{[]string{"export", "--format", "universal-script", "--upstream", "A"}, "不能指定"},
	} {
		if err := Run(tc.args, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatal("invalid arguments did not fail during parsing", tc.args, err)
		}
	}
}

func TestRollbackToRevisionIsRetryable(t *testing.T) {
	d, r, m, f := setup(t)
	first := deployForTest(t, d, r)
	r.host = "second.example.com"
	deployForTest(t, d, r)
	r.target = "another.example.com"
	last := deployForTest(t, d, r)
	r = request{options: options{path: r.path}, rollback: true, revision: first.id()}
	p := previewForTest(t, d, r, last)
	if !p.Changed || p.Before.Revision != last.id() || p.After.Revision != first.id() {
		t.Fatal("preview did not target the requested revision")
	}
	if got := deployForTest(t, d, r); !reflect.DeepEqual(got, first) {
		t.Fatal("did not restore requested revision")
	}
	var out bytes.Buffer
	if err := d.status(r.path, true, &out); err != nil {
		t.Fatal(err)
	}
	var status map[string]any
	if json.Unmarshal(out.Bytes(), &status) != nil || status["previous_revision"] != last.id() || status["revision"] != first.id() {
		t.Fatal("missing rollback identifiers")
	}
	if p := previewForTest(t, d, r, first); p.Changed || p.Service != "keep" {
		t.Fatal("repeat should have no changes")
	}
	starts, writes := m.starts, f.writes
	d.fw = func(args ...string) (string, int, error) {
		if err := checkPending(r.path); err != nil {
			t.Fatal("unchanged retry created a journal")
		}
		return f.cmd(args...)
	}
	if got := deployForTest(t, d, r); !reflect.DeepEqual(got, first) || m.starts != starts || f.writes != writes {
		t.Fatal("retry changed deployment")
	}
	if s, err := load(r.path); err != nil || s.Previous != last.id() {
		t.Fatal("retry changed rollback history", err)
	}
	d.fw = f.cmd
	clear(f.rules)
	if got := deployForTest(t, d, r); !reflect.DeepEqual(got, first) || len(f.rules) != 2 || m.starts != starts {
		t.Fatal("retry failed to repair missing rules")
	}
}

func TestRollbackRejectsInvalidTarget(t *testing.T) {
	for _, id := range []string{"", "../other", "abc"} {
		if err := Run([]string{"rollback", "--revision", id}, nil); err == nil || !strings.Contains(err.Error(), "64") {
			t.Fatal("invalid revision was allowed to fall back to previous", err)
		}
	}
	d, r, m, f := setup(t)
	first := deployForTest(t, d, r)
	foreign := testNode(t)
	b, err := foreign.render()
	if err != nil {
		t.Fatal(err)
	}
	if err := storeNode(filepath.Dir(r.path), foreign, b); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{foreign.id(), strings.Repeat("a", 64)} {
		r = request{options: options{path: r.path}, rollback: true, revision: id}
		if _, err := d.up(r); err == nil {
			t.Fatal("accepted foreign or missing revision")
		}
	}
	if s, err := load(r.path); err != nil || s.Revision != first.id() || m.starts != 1 || f.writes != 2 {
		t.Fatal("invalid target changed deployment", err)
	}
	current := deployForTest(t, d, request{options: options{path: r.path}, tags: []string{"new"}})
	missing := filepath.Join(filepath.Dir(r.path), "revisions", first.id(), "uri.txt")
	if err := os.Remove(missing); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", first.id()} {
		for _, dry := range []bool{true, false} {
			r = request{options: options{path: r.path, dry: dry}, rollback: true, revision: id}
			if _, err := d.up(r); err == nil || !strings.Contains(err.Error(), "无法验证目标修订") {
				t.Fatal("accepted incomplete rollback target", err)
			}
		}
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("rollback recreated a missing file", err)
	}
	if s, err := load(r.path); err != nil || s.Revision != current.id() || m.starts != 1 || f.writes != 2 || checkPending(r.path) != nil {
		t.Fatal("incomplete rollback target changed deployment", err)
	}
}

func TestInvalidNodeTags(t *testing.T) {
	for _, tag := range []string{"one\ntwo", "a\x1b[31m", "\xff", strings.Repeat("名", 129)} {
		var r request
		if err := r.setTag(tag); err == nil || r.tags != nil {
			t.Fatal("invalid node tag accepted")
		}
	}
	n := testNode(t)
	for i := 0; i < 64; i++ {
		n.appendTags([]string{fmt.Sprintf("%02d%s", i, strings.Repeat("名", 126))})
	}
	if _, err := n.render(); err == nil {
		t.Fatal("encoded link exceeds the revision file size limit")
	}
}

func TestDeploymentStartsFirewalld(t *testing.T) {
	d, r, m, f := setup(t)
	starts := 0
	d.service.ctl = func(args ...string) (string, error) {
		if strings.Join(args, " ") == "start firewalld.service" {
			starts++
			f.inactive = false
			return "", nil
		}
		return m.ctl(args...)
	}
	f.inactive, r.dry = true, true
	if _, err := d.up(r); !errors.Is(err, errFirewalldStopped) || starts != 0 || f.writes != 0 {
		t.Fatal("preview started firewalld or ignored stopped state", err)
	}
	r.dry = false
	first := deployForTest(t, d, r)
	if starts != 1 || first.Zone != "public" || f.writes != 2 {
		t.Fatal("firewalld startup or port rules missing")
	}
	r.rotatePort = true
	deployForTest(t, d, r)
	if starts != 1 {
		t.Fatal("started an already running firewall")
	}
	f.inactive = true
	r = request{options: options{path: r.path}, rollback: true}
	if n := deployForTest(t, d, r); !reflect.DeepEqual(n, first) || starts != 2 || len(f.rules) != 2 {
		t.Fatal("rollback did not restore the original port with firewalld running")
	}
}

func TestDeploymentRequiresRunningFirewalld(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rc     int
		starts int
	}{
		{"start failed", 252, 1},
		{"still stopped", 252, 1},
		{"startup error", 251, 0},
		{"not authorized", 253, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, r, m, f := setup(t)
			starts := 0
			d.fw = func(args ...string) (string, int, error) {
				if strings.Join(args, " ") != "--state" {
					t.Fatal("queried zones or rules before confirming startup")
				}
				return "not running", tc.rc, nil
			}
			d.service.ctl = func(args ...string) (string, error) {
				if strings.Join(args, " ") != "start firewalld.service" {
					return m.ctl(args...)
				}
				starts++
				if tc.name == "start failed" {
					return "", errors.New("mock start failure")
				}
				return "", nil
			}
			d.install = func(string, func() error) error {
				t.Fatal("installed core before confirming startup")
				return nil
			}
			_, err := d.up(r)
			if err == nil || starts != tc.starts || m.starts != 0 || f.writes != 0 || checkPending(r.path) != nil {
				t.Fatal("unsafe deployment after firewall failure", err)
			}
			if tc.name == "start failed" && !strings.Contains(err.Error(), "mock start failure") {
				t.Fatal("lost startup error", err)
			}
		})
	}
}

func TestDeployFailures(t *testing.T) {
	for _, where := range []string{"install", "test", "restart", "enable", "firewall", "firewalld stopped"} {
		t.Run(where, func(t *testing.T) {
			d, r, m, f := setup(t)
			switch where {
			case "install":
				d.install = func(string, func() error) error { return errors.New("download failed") }
			case "test":
				d.validate = func(bundle) error { return errors.New("bad config") }
			case "firewalld stopped":
				d.validate = func(bundle) error {
					f.inactive = true
					return nil
				}
			case "firewall":
				d.fw = func(args ...string) (string, int, error) {
					if strings.Contains(strings.Join(args, " "), "--add-port=") && len(args) == 3 {
						return "", 32, nil
					}
					return f.cmd(args...)
				}
			default:
				m.fail = where
			}
			if _, e := d.up(r); e == nil {
				t.Fatal("accepted failure")
			}
			if where == "firewalld stopped" && (m.starts != 0 || f.writes != 0) {
				t.Fatal("activated service after firewalld stopped")
			}
			if m.active || m.loaded || m.enabled || len(f.rules) != 0 {
				t.Fatal("first deploy rollback")
			}
			entries, err := os.ReadDir(filepath.Join(filepath.Dir(r.path), "revisions"))
			if (err != nil && !os.IsNotExist(err)) || len(entries) > 0 || checkPending(r.path) != nil {
				t.Fatal("first deploy left revisions or a journal", err)
			}
			for _, p := range []string{r.path, m.unit, filepath.Join(filepath.Dir(r.path), "server.json")} {
				if _, e := os.Stat(p); !errors.Is(e, os.ErrNotExist) {
					t.Fatal(p, e)
				}
			}
		})
	}
}
func TestForceServerConfig(t *testing.T) {
	d, r, m, fw := setup(t)
	n := deployForTest(t, d, r)
	path := filepath.Join(filepath.Dir(r.path), "server.json")
	want, err := managedFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := save(path, []byte("interrupted")); err != nil {
		t.Fatal(err)
	}
	r = request{options: options{path: r.path}}
	if _, err := d.up(r); err == nil || !strings.Contains(err.Error(), "未覆盖") {
		t.Fatal("ordinary deployment accepted a modified server", err)
	}
	r.force = true
	p := previewForTest(t, d, r, n)
	if !p.OverwriteServer || !p.Changed || p.Service != "restart" || p.ClientChanged || p.After.Revision != n.id() ||
		!strings.Contains(p.text(), "覆盖") || len(p.Firewall) != 0 {
		t.Fatal("incorrect force preview")
	}
	if got, err := managedFile(path); err != nil || got != "interrupted" || m.starts != 1 || checkPending(r.path) != nil {
		t.Fatal("preview modified the deployment", err)
	}
	if got := deployForTest(t, d, r); !reflect.DeepEqual(got, n) {
		t.Fatal("force changed the saved identity or settings")
	}
	if got, err := managedFile(path); err != nil || got != want || m.starts != 2 || fw.writes != 2 {
		t.Fatal("force failed to repair the same revision", err)
	}
	if p := previewForTest(t, d, r, n); p.OverwriteServer || p.Changed || p.Service != "keep" {
		t.Fatal("clean retry planned another overwrite")
	}
	deployForTest(t, d, r)
	if m.starts != 2 || fw.writes != 2 {
		t.Fatal("clean retry changed service or firewall")
	}
}

func TestForceRejectsUnsafeChanges(t *testing.T) {
	for _, conflict := range []string{"unmanaged", "unit", "symlink", "revision", "concurrent"} {
		t.Run(conflict, func(t *testing.T) {
			d, r, m, fw := setup(t)
			dir := filepath.Dir(r.path)
			path := filepath.Join(dir, "server.json")
			r.force = true
			if conflict == "unmanaged" {
				if err := save(path, []byte("foreign")); err != nil {
					t.Fatal(err)
				}
				if _, err := d.up(r); err == nil || m.starts != 0 || fw.writes != 0 {
					t.Fatal("force took over an unmanaged server")
				}
				return
			}
			n := deployForTest(t, d, r)
			if err := save(path, []byte("changed")); err != nil {
				t.Fatal(err)
			}
			want := "changed"
			switch conflict {
			case "unit":
				if err := saveMode(m.unit, []byte("foreign"), 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(path, path+".other"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path+".other", path); err != nil {
					t.Fatal(err)
				}
			case "revision":
				if err := save(filepath.Join(dir, "revisions", n.id(), "server.json"), []byte("changed")); err != nil {
					t.Fatal(err)
				}
			case "concurrent":
				want = "changed again"
				d.validate = func(bundle) error { return save(path, []byte(want)) }
			}
			if _, err := d.up(r); err == nil || m.starts != 1 || fw.writes != 2 || checkPending(r.path) != nil {
				t.Fatal("unsafe overwrite or unexpected transaction", err)
			}
			if got, err := readSmall(path); err != nil || got != want {
				t.Fatal("lost original server file", err)
			}
		})
	}
}

func TestRestoreExisting(t *testing.T) {
	d, r, m, f := setup(t)
	first, e := d.up(r)
	if e != nil {
		t.Fatal(e)
	}
	old, _ := os.ReadFile(r.path)
	r.rotatePort = true
	for _, where := range []string{"firewall", "restart"} {
		if where == "firewall" {
			f.fail = fmt.Sprintf("--zone=public --remove-port=%d/tcp --permanent", first.Port)
		} else {
			m.fail = where
			f.fail = ""
		}
		if _, e = d.up(r); e == nil {
			t.Fatal("failure ignored")
		}
		now, _ := os.ReadFile(r.path)
		if !bytes.Equal(old, now) || m.port != first.Port || !m.active || !m.enabled || len(f.rules) != 2 {
			t.Fatal("restore failed", e)
		}
	}
	if e = os.WriteFile(m.unit, []byte("unmanaged"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = d.up(r); e == nil {
		t.Fatal("overwrote foreign service")
	}
}
func TestDeploySelected(t *testing.T) {
	d, r, _, f := setup(t)
	if _, e := selectParams(context.Background(), r.options, d.probe, d.fw); e != nil {
		t.Fatal(e)
	}
	s, _ := load(r.path)
	r.target = ""
	n, e := d.up(r)
	if e != nil || s.Port != n.Port || s.SNI != n.SNI || f.writes != 2 {
		t.Fatal("migration", e)
	}
}

func TestAutoSNIDeployment(t *testing.T) {
	d, r, m, fw := setup(t)
	r.target, r.host, r.autoSNI, r.sniDir = "", "node.test", true, t.TempDir()
	pool := filepath.Join(r.sniDir, "sites.txt")
	if err := os.WriteFile(pool, []byte("node.test\nslow.test\nfast.test\nflaky.test\nFAST.test"), 0600); err != nil {
		t.Fatal(err)
	}
	d.measure = func(_ context.Context, name string) probe.Result {
		result := probe.Result{Name: name, Passed: probe.Samples, Expiry: time.Now().Add(time.Hour)}
		switch name {
		case "flaky.test":
			result.Passed--
			result.Err = errors.New("timeout")
		case "fast.test":
			result.Latency = 10 * time.Millisecond
		case "slow.test":
			result.Latency = 20 * time.Millisecond
		default:
			t.Error("probed an excluded host", name)
		}
		return result
	}
	verified := 0
	fail := true
	d.prepareVerify = mockVerification(func(_ context.Context, n node) error {
		verified++
		if !m.active || m.port != n.Port {
			return errors.New("verified before activation")
		}
		if fail {
			return errors.New("handshake failed")
		}
		return nil
	})
	p := previewForTest(t, d, r, node{})
	if p.After.SNI != "fast.test" || p.AutoSNI == nil || p.AutoSNI.MeanMS != 10 || verified != 0 || m.starts != 0 || fw.writes != 0 {
		t.Fatal("auto selection preview", p)
	}
	if _, err := d.up(r); err == nil || verified != 1 || fw.writes != 0 || m.active || m.loaded || checkPending(r.path) != nil {
		t.Fatal("failed first verification was not rolled back", err)
	}
	fail = false
	first := deployForTest(t, d, r)
	if first.SNI != "fast.test" || verified != 2 {
		t.Fatal("wrong candidate or missing live verification")
	}
	if err := d.verifyCurrent(r.path, io.Discard); err != nil || verified != 3 {
		t.Fatal("standalone verify", err)
	}
	writes := fw.writes
	r.sniDir, r.pool = "", pool
	fail, r.rotatePort, r.rotateSNI = true, true, true
	if _, err := d.up(r); err == nil || verified != 4 || fw.writes != writes || checkPending(r.path) != nil {
		t.Fatal("failed rotation changed firewall or left a pending transaction", err)
	}
	if s, err := load(r.path); err != nil || s.Revision != first.id() || m.port != first.Port || !m.active || !m.enabled {
		t.Fatal("old deployment not restored", err)
	}
	fail = false
	second := deployForTest(t, d, r)
	if second.SNI != "slow.test" || second.UUID != first.UUID {
		t.Fatal("rotation did not exclude current SNI or changed identity")
	}
	r.rotateSNI, r.rotatePort = false, false
	if repeat := deployForTest(t, d, r); !reflect.DeepEqual(repeat, second) {
		t.Fatal("repeat silently rotated SNI")
	}
	d.measure = func(_ context.Context, name string) probe.Result {
		return probe.Result{Name: name, Err: errors.New("TLS unavailable")}
	}
	if _, err := d.up(r); err == nil || !strings.Contains(err.Error(), "--rotate-sni") || verified != 6 {
		t.Fatal("unhealthy current SNI should require explicit rotation", err)
	}
}

func TestHy2Deployment(t *testing.T) {
	d, r, m, fw := setup(t)
	dir := filepath.Dir(r.path)
	d.checkUpstream = func(_ context.Context, up upstream) error {
		if up.protocol() != vless {
			return errors.New("UDP was checked with TCP")
		}
		return nil
	}
	d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	r.tags = []string{"HK"}
	r.port = tcpPort(t)
	legacy := deployForTest(t, d, r)
	r = request{options: options{path: r.path}, hy2: true}
	fw.rules[fmt.Sprintf("--zone=public %d/udp permanent", legacy.Port)] = true
	p := previewForTest(t, d, r, legacy)
	if p.After.Hy2Mode != "same" || p.After.Hy2Port != legacy.Port || p.After.Revision != "" || len(p.Firewall) != 1 || p.Firewall[0].Protocol != "udp" || !strings.Contains(p.text(), "待生成") {
		t.Fatal("incorrect initial preview")
	}
	same := deployForTest(t, d, r)
	if same.Hy2.Fixed || same.Hy2.Port != same.Port || same.Hy2.Pin == "" || m.udpPort != same.Port {
		t.Fatal("missing same-port listener")
	}
	r.hy2 = false
	if got := deployForTest(t, d, r); got.id() != same.id() || m.starts != 2 {
		t.Fatal("unexpected rotation or restart")
	}
	r.hy2Port = strconv.Itoa(same.Port)
	fixed := deployForTest(t, d, r)
	if !fixed.Hy2.Fixed || m.starts != 2 {
		t.Fatal("numeric port must stay fixed even when equal")
	}
	r.hy2Port = ""
	r.port = tcpPort(t)
	p = previewForTest(t, d, r, fixed)
	if len(p.LinkChanges) != 1 || !strings.Contains(p.LinkChanges[0], "HKVdirect") {
		t.Fatal("fixed port link changes")
	}
	moved := deployForTest(t, d, r)
	if moved.udpPort() != same.Port || moved.Hy2.Pin != same.Hy2.Pin || !reflect.DeepEqual(moved.Links, same.Links) {
		t.Fatal("fixed port or identity changed")
	}
	occupied, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	r.hy2Port = strconv.Itoa(occupied.LocalAddr().(*net.UDPAddr).Port)
	starts, writes := m.starts, fw.writes
	if _, err := d.up(r); err == nil || !strings.Contains(err.Error(), "--hy2-port") || m.starts != starts || fw.writes != writes {
		t.Fatal("occupied UDP changed deployment")
	}
	r.hy2Port = "same"
	deployForTest(t, d, r)
	exit := testNode(t)
	landing := testNode(t)
	if err := landing.configureHy2(request{hy2: true}); err != nil {
		t.Fatal(err)
	}
	if err := landing.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}
	uri := landing.clientEntry(route{hy2, directRoute, "direct"}).link("")
	hFile := filepath.Join(dir, "h.uri")
	if err := save(hFile, []byte(uri)); err != nil {
		t.Fatal(err)
	}
	deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: "TW-V", upstreamFile: writeTestLink(t, dir, "v.uri", exit), allowDirect: true})
	mixed := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: "TW-H", upstreamFile: hFile, allowDirect: true})
	if len(mixed.Links) != 6 || mixed.udpPort() != mixed.Port || !fw.rules[fmt.Sprintf("--zone=public %d/udp permanent", same.Port)] || fw.rules[fmt.Sprintf("--zone=public %d/udp", same.Port)] {
		t.Fatal("route count or UDP ownership")
	}
	// A failure isolated to one of the two entries must never remove the exit.
	oneBroken := d
	oneBroken.prepareVerify = mockVerification(func(_ context.Context, c node) error {
		if c.remote != nil && c.remote.Auth == mixed.Links["hy2/TW-V"].Auth {
			return errForwarding
		}
		return nil
	})
	if removed, err := oneBroken.failedUpstreams("test", mixed); err == nil || len(removed) != 0 {
		t.Fatal("entry-specific failure removed a healthy upstream")
	}
	out := filepath.Join(dir, "daily")
	if err := export(r.path, "uri", out, ""); err != nil {
		t.Fatal(err)
	}
	daily, err := readSmall(out)
	if err != nil || strings.Count(daily, "vless://") != 2 || strings.Contains(daily, "toTWH") || strings.Contains(daily, "hysteria2://") {
		t.Fatal("emergency in default export")
	}
	for i, path := range mixed.paths() {
		out := filepath.Join(dir, fmt.Sprintf("link%d", i))
		if err := exportProtocol(r.path, "uri", out, path.name, path.protocol); err != nil {
			t.Fatal(err)
		}
		data, err := readSmall(out)
		if err != nil || strings.Contains(data, landing.Hy2.Key) || strings.Contains(data, mixed.Upstreams[0].Auth) || strings.Contains(data, exit.UUID) {
			t.Fatal("credential disclosure")
		}
		up, err := parseUpstream(strings.TrimSpace(data))
		if err != nil || up.protocol() != path.protocol || up.Host != mixed.Host {
			t.Fatal("entry link did not round trip")
		}
		parsed, _ := url.Parse(strings.TrimSpace(data))
		want := []string{"HKVtoTWH-", "HKVtoTWV-", "HKVdirect-", "HKHtoTWH-", "HKHtoTWV-", "HKHdirect-"}[i]
		suffix := strings.TrimPrefix(parsed.Fragment, want)
		if len(suffix) != 4 || !strings.ContainsAny(suffix, suffixLetters) || !strings.ContainsAny(suffix, suffixDigits) {
			t.Fatal("invalid name")
		}
	}
	for _, format := range []string{"stash", "shadowrocket", "substore", "substore-jsonl", "universal"} {
		file := out + "." + format
		if err := export(r.path, format, file, ""); err != nil {
			t.Fatal(err)
		}
		data, err := readSmall(file)
		if err != nil || strings.Contains(data, "toTWH") || strings.Contains(data, "hysteria2") || !strings.Contains(data, "HKVtoTWV") {
			t.Fatal("unexpected subscription set", format)
		}
		if err := exportProtocol(r.path, format, file+".pinned", "TW-H", hy2); err == nil {
			t.Fatal("unverified pin support", format)
		}
	}
	if err := exportProtocol(r.path, "json", out+".json", "TW-H", hy2); err != nil {
		t.Fatal(err)
	}
	client, err := readSmall(out + ".json")
	if err != nil || !strings.Contains(client, mixed.Hy2.Pin) || strings.Contains(client, mixed.Upstreams[0].Auth) || strings.Contains(client, landing.Hy2.Pin) || strings.Contains(client, "PRIVATE KEY") {
		t.Fatal("exported upstream or lost trust")
	}
	r = request{options: options{path: r.path}, rotateHy2Password: "TW-H"}
	p = previewForTest(t, d, r, mixed)
	if len(p.LinkChanges) != 1 || !strings.Contains(p.LinkChanges[0], "HKHtoTWH") {
		t.Fatal("password rotation scope")
	}
	rotated := deployForTest(t, d, r)
	for k, l := range mixed.Links {
		if l.Suffix != rotated.Links[k].Suffix || (l.Auth != rotated.Links[k].Auth) != (k == "hy2/TW-H") {
			t.Fatal("unexpected credential change")
		}
	}
	r.rotateHy2Password = ""
	r.rotateHy2Cert = true
	p = previewForTest(t, d, r, rotated)
	if !p.PinChanged || len(p.LinkChanges) != 3 {
		t.Fatal("certificate rotation scope")
	}
	reissued := deployForTest(t, d, r)
	if reissued.Hy2.Pin == rotated.Hy2.Pin || !reflect.DeepEqual(reissued.Links, rotated.Links) {
		t.Fatal("certificate renewal changed credentials")
	}
	deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream remove", upstreamName: "TW-V"})
	r = request{options: options{path: r.path}, noHy2: true, noDirect: true}
	only := deployForTest(t, d, r)
	if only.Hy2 != nil || len(only.Upstreams) != 1 || only.Upstreams[0].protocol() != hy2 || m.udpPort != 0 {
		t.Fatal("disabled remote Hy2")
	}
	if err := export(r.path, "uri", out+".empty", ""); err == nil || !strings.Contains(err.Error(), "日常") {
		t.Fatal("implicitly expanded export")
	}
	if err := export(r.path, "uri", out+".explicit", "TW-H"); err != nil {
		t.Fatal(err)
	}
	r = request{options: options{path: r.path}, rollback: true, revision: mixed.id()}
	if got := deployForTest(t, d, r); got.id() != mixed.id() {
		t.Fatal("lost Hy2 revision")
	}
	r.revision = legacy.id()
	if got := deployForTest(t, d, r); got.id() != legacy.id() || m.udpPort != 0 {
		t.Fatal("legacy rollback")
	}
}

func TestHy2TrustAndRecovery(t *testing.T) {
	d, r, m, fw := setup(t)
	d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	r.hy2 = true
	r.port = tcpPort(t)
	before := deployForTest(t, d, r)
	auth := before.Links["hy2/@direct"].Auth
	for _, param := range []string{"insecure=1", "pinSHA256=bad", "sni=bad", "sni=test.example.com&sni=other.example.com", "insecure=1&pinSHA256=", "obfs=unknown"} {
		_, err := parseUpstream("hy2://" + auth + "@example.com:443/?" + param)
		if err == nil || strings.Contains(err.Error(), auth) {
			t.Fatal("unsafe URI accepted or disclosed")
		}
	}
	if up, err := parseUpstream("hy2://" + auth + "@example.com:443/"); err != nil || up.SNI != "example.com" || up.Pin != "" {
		t.Fatal("CA upstream")
	}
	next := tcpPort(t)
	fw.fail = fmt.Sprintf("--zone=public --add-port=%d/udp --permanent", next)
	r.port = next
	if _, err := d.up(r); err == nil {
		t.Fatal("did not roll back")
	}
	s, err := load(r.path)
	if err != nil || s.Revision != before.id() || m.port != before.Port || m.udpPort != before.Port || len(fw.rules) != 4 || checkPending(r.path) != nil {
		t.Fatal("partial firewall rollback")
	}
	var status bytes.Buffer
	if err := d.status(r.path, true, &status); err != nil || !strings.Contains(status.String(), "pin_sha256") || strings.Contains(status.String(), auth) {
		t.Fatal("unsafe or incomplete status")
	}
	d.prepareVerify = mockVerification(func(context.Context, node) error { return errForwarding })
	r.port = before.Port
	r.rotateHy2Cert = true
	if _, err := d.up(r); !errors.Is(err, errRestoredRoutes) || checkPending(r.path) != nil {
		t.Fatal("failed exit locked out recovery", err)
	}
	d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	d.service.ownsUDP = func(int, int) bool { return false }
	report, err := d.inspectCurrent(r.path, false)
	if err == nil || len(report.Routes) != 2 || report.Routes[0].Status != "pass" || report.Routes[1].Reason != "entry_unavailable" {
		t.Fatal("single entry failure masked the working path")
	}
}

func TestHy2AutoPortSkipsOccupiedUDPAndPruneConsistency(t *testing.T) {
	// 1. Auto port selection with --hy2 (same mode) skips UDP-occupied ports.
	d, r, _, _ := setup(t)
	d.checkUpstream = func(context.Context, upstream) error { return nil }
	d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	busy := u.LocalAddr().(*net.UDPAddr).Port
	lo, hi := busy, busy+1
	if busy == 65535 {
		lo, hi = busy-1, busy
	}
	r.port = 0
	r.ports = fmt.Sprintf("%d-%d", lo, hi)
	r.hy2 = true
	got := deployForTest(t, d, r)
	if got.Port == busy || got.udpPort() != got.Port {
		t.Fatalf("expected auto port selection to avoid UDP-occupied port %d, got tcp=%d udp=%d", busy, got.Port, got.udpPort())
	}

	// 2. With n.Links != nil (Hy2-enabled or formerly enabled), broken VLESS upstream
	//    is pruned consistently even when d.checkUpstream is nil, while broken Hy2 is kept.
	dir := filepath.Dir(r.path)
	deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: "V-OK", upstreamFile: writeTestLink(t, dir, "vok.uri", testNode(t))})
	deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: "V-BAD", upstreamFile: writeTestLink(t, dir, "vbad.uri", testNode(t))})
	hLanding := testNode(t)
	hLanding.Hy2 = &hy2Listener{Port: tcpPort(t), Fixed: true, SNI: hLanding.Host}
	if err := hLanding.Hy2.issue(); err != nil {
		t.Fatal(err)
	}
	hUp := upstream{Host: hLanding.Host, Port: hLanding.Hy2.Port, SNI: hLanding.Hy2.SNI, Pin: hLanding.Hy2.Pin, Auth: "hy2-upstream-secret-token-123456"}
	hFile := filepath.Join(dir, "hbad.uri")
	if err := save(hFile, []byte(hUp.hy2Link("hy"))); err != nil {
		t.Fatal(err)
	}
	current := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: "H-BAD", upstreamFile: hFile})

	// Fail V-BAD on both VLESS and Hy2 entries; V-OK and H-BAD pass -> V-BAD must be pruned even with nil checkUpstream.
	dNilProbe := d
	dNilProbe.checkUpstream = nil
	dNilProbe.prepareVerify = mockVerification(func(_ context.Context, c node) error {
		if c.UUID == current.entry("V-BAD").UUID || (c.remote != nil && c.remote.Auth == current.Links["hy2/V-BAD"].Auth) {
			return errForwarding
		}
		return nil
	})
	removed, err := dNilProbe.failedUpstreams("test", current)
	if err != nil || !slices.Equal(removed, []string{"V-BAD"}) {
		t.Fatalf("expected V-BAD pruned with n.Links != nil, got removed=%v err=%v", removed, err)
	}

	// Fail H-BAD on both entries -> Hy2 upstream must still be conservatively preserved.
	dNilProbe.prepareVerify = mockVerification(func(_ context.Context, c node) error {
		if c.UUID == current.entry("H-BAD").UUID || (c.remote != nil && c.remote.Auth == current.Links["hy2/H-BAD"].Auth) {
			return errForwarding
		}
		return nil
	})
	if removed, err := dNilProbe.failedUpstreams("test", current); err == nil || len(removed) != 0 {
		t.Fatalf("expected Hy2 upstream H-BAD preserved, got removed=%v err=%v", removed, err)
	}
}

func TestHardeningAndCertWarnings(t *testing.T) {
	// 1. Hy2 expiry warning window (< 30d warns; > 30d or expired does not).
	if w := hy2CertExpiryWarning(time.Now().Add(45 * 24 * time.Hour)); w != "" {
		t.Fatalf("unexpected warning for 45d cert: %q", w)
	}
	if w := hy2CertExpiryWarning(time.Now().Add(10 * 24 * time.Hour)); !strings.Contains(w, "天内到期") {
		t.Fatalf("expected expiry warning for 10d cert, got %q", w)
	}
	if w := hy2CertExpiryWarning(time.Now().Add(-time.Hour)); w != "" {
		t.Fatalf("expired cert should fail checkCertificate rather than warn: %q", w)
	}

	// 2. Changing --host on a self-signed Hy2 node surfaces a plan warning.
	d, r, _, _ := setup(t)
	d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	r.hy2 = true
	before := deployForTest(t, d, r)
	r.host = "203.0.113.99"
	p := previewForTest(t, d, r, before)
	if !slices.ContainsFunc(p.Warnings, func(w string) bool { return strings.Contains(w, "--rotate-hy2-certificate") }) {
		t.Fatalf("expected self-signed Hy2 host mismatch warning, got %v", p.Warnings)
	}

	// 3. Symlink --hy2-certificate / --hy2-key emits explicit Certbot symlink guidance.
	dir := filepath.Dir(r.path)
	realFile := filepath.Join(dir, "real.pem")
	if err := os.WriteFile(realFile, []byte("cert"), 0600); err != nil {
		t.Fatal(err)
	}
	symFile := filepath.Join(dir, "live.pem")
	if err := os.Symlink(realFile, symFile); err != nil {
		t.Fatal(err)
	}
	nCopy := before
	if err := nCopy.configureHy2(request{hy2: true, hy2Cert: symFile, hy2Key: realFile}); err == nil || !strings.Contains(err.Error(), "符号链接") {
		t.Fatalf("expected symlink hint for hy2-cert, got %v", err)
	}

	// 4. checkRoutes rejects proxy upstream targeting local interface IP on entry port.
	nLoop := testNode(t)
	nLoop.Host = "node.example.com"
	nLoop.Upstreams = []upstream{{Name: "self", Host: "127.0.0.1", Port: nLoop.Port, Protocol: socks}}
	if err := nLoop.checkRoutes(); err == nil {
		t.Fatal("accepted loopback proxy self-loop")
	}

	// 5. summarizeConfigTestError preserves diagnostic line while skipping credential lines.
	sample := []byte("Xray 26.11.9\n\"privateKey\": \"secret\"\nFailed to start: main: failed to load config files: invalid port\n")
	if got := summarizeConfigTestError(sample); !strings.Contains(got, "invalid port") {
		t.Fatalf("unexpected config error summary: %q", got)
	}
	secretOnly := []byte("-----BEGIN PRIVATE KEY-----\n\"password\": \"topsecret\"\n")
	if got := summarizeConfigTestError(secretOnly); got != "" {
		t.Fatalf("config error summary did not suppress secret lines: %q", got)
	}
}
