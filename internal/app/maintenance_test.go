package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"xrayctl/internal/core"
	"xrayctl/internal/probe"
)

func deployForTest(t *testing.T, d deployment, r request) node {
	t.Helper()
	n, err := d.up(r)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestInventoryAndRevisionHistory(t *testing.T) {
	d, r, m, fw := setup(t)
	dir := filepath.Dir(r.path)
	base := deployForTest(t, d, r)
	var out bytes.Buffer
	for _, action := range []string{"tag list", "upstream list"} {
		out.Reset()
		if err := showInventory(r.path, action, true, &out); err != nil || out.String() != "[]\n" {
			t.Fatal("empty inventory is not an array", action, err)
		}
	}
	d.checkUpstream = func(context.Context, upstream) error { return nil }
	d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	exit := testNode(t)
	r.tags = []string{"香港", "01"}
	deployForTest(t, d, r)
	previous := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: "台湾", upstreamFile: writeTestLink(t, dir, "tw.uri", exit), allowDirect: true})
	r.tags = []string{"专线"}
	current := deployForTest(t, d, r)
	foreign := testNode(t)
	b, err := foreign.render()
	if err != nil {
		t.Fatal(err)
	}
	if err := storeNode(dir, foreign, b); err != nil {
		t.Fatal(err)
	}
	m.active, fw.zones = false, ""
	for _, action := range []string{"list", "upstream list", "tag list", "history"} {
		for _, jsonOutput := range []bool{false, true} {
			out.Reset()
			if err := showInventory(r.path, action, jsonOutput, &out); err != nil || json.Valid(out.Bytes()) != jsonOutput {
				t.Fatal("inventory depended on the running service or had wrong format", action, err)
			}
			for _, secret := range []string{base.UUID, base.Private, base.ShortID, current.entry("台湾").UUID, exit.UUID, exit.ShortID, current.Upstreams[0].Public, "vless://", foreign.id()} {
				if strings.Contains(out.String(), secret) {
					t.Fatal("inventory disclosed credentials or another node", action)
				}
			}
			if action == "tag list" {
				if !jsonOutput && out.String() != "香港\n01\n专线\n" {
					t.Fatal("wrong tag order")
				}
			} else if !strings.Contains(out.String(), current.routeDisplayName("台湾")) ||
				strings.Contains(out.String(), current.routeDisplayName(directRoute)) != (action != "upstream list") {
				t.Fatal("wrong route selection or display name", action)
			}
		}
	}
	var rows []revisionInfo
	if err := json.Unmarshal(out.Bytes(), &rows); err != nil || len(rows) != 4 {
		t.Fatal("incomplete revision history", err)
	}
	roles := map[string]string{current.id(): "current", previous.id(): "previous", base.id(): "retained"}
	for i, row := range rows {
		if want, ok := roles[row.Revision]; ok {
			if want != row.Role {
				t.Fatal("incorrect revision role")
			}
			delete(roles, row.Revision)
		} else if row.Role != "retained" {
			t.Fatal("unexpected revision role")
		}
		if row.ModifiedAt.IsZero() || i > 0 && row.ModifiedAt.After(rows[i-1].ModifiedAt) {
			t.Fatal("incorrect revision order")
		}
	}
	if len(roles) != 0 {
		t.Fatal("missing expected revisions", roles)
	}
	if err := save(filepath.Join(dir, "revisions", previous.id(), "uri.txt"), []byte("edited")); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := showInventory(r.path, "history", true, &out); err == nil || !json.Valid(out.Bytes()) ||
		strings.Contains(out.String(), previous.id()) || !strings.Contains(out.String(), current.id()) {
		t.Fatal("corrupt revision advertised or healthy history discarded")
	}
	if err := save(r.path+".pending", []byte("pending")); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := showInventory(r.path, "list", true, &out); err == nil || !strings.Contains(err.Error(), "recover") || out.Len() != 0 {
		t.Fatal("query ignored an unfinished transaction")
	}
}

func TestDoctorReportsIndependentChecks(t *testing.T) {
	d, r, m, fw := setup(t)
	n := deployForTest(t, d, r)
	measured, verified := 0, 0
	d.measure = func(_ context.Context, name string) probe.Result {
		measured++
		return probe.Result{Name: name, Passed: probe.Samples, Latency: time.Millisecond, Expiry: time.Now().Add(time.Hour)}
	}
	d.prepareVerify = mockVerification(func(context.Context, node) error { verified++; return nil })
	check := func(ok bool, want map[string]string) {
		t.Helper()
		report, checkErr := d.inspectCurrent(r.path, true)
		var out bytes.Buffer
		if err := report.write(&out, true, checkErr); (err == nil) != ok || (checkErr == nil) != ok {
			t.Fatal("incorrect diagnostic exit status", err)
		}
		var got diagnosis
		if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.OK != ok || got.External != "unverified" || got.Routes == nil {
			t.Fatal("invalid diagnostic JSON", err)
		}
		for _, item := range got.Checks {
			if want[item.ID] == item.Status {
				delete(want, item.ID)
			}
		}
		if len(want) != 0 {
			t.Fatal("missing checks", want)
		}
		if ok && (got.SNI == nil || got.SNI.Passed != probe.Samples || got.SNI.MeanMS != 1 ||
			len(got.Routes) != 1 || got.Routes[0].Kind != "direct" || got.Routes[0].Status != "pass") {
			t.Fatal("missing SNI or direct route result")
		}
		out.Reset()
		if err := report.write(&out, false, checkErr); (err == nil) != ok || !strings.Contains(out.String(), "公网入口和出口 IP 未验证") {
			t.Fatal("incorrect text report", err)
		}
	}
	check(true, map[string]string{"revision": "pass", "files": "pass", "routes": "pass", "listening": "pass", "sni": "pass"})
	fw.zones = ""
	clear(fw.rules)
	m.active, m.enabled = false, false
	check(false, map[string]string{"active": "fail", "enabled": "fail", "listening": "fail", "zone_active": "fail",
		"runtime": "fail", "permanent": "fail", "sni": "pass", "routes": "skipped"})
	m.active, m.enabled, fw.inactive = true, true, true
	check(false, map[string]string{"firewall": "fail", "routes": "pass"})
	if err := save(filepath.Join(filepath.Dir(r.path), "revisions", n.id(), "client.json"), []byte("changed")); err != nil {
		t.Fatal(err)
	}
	check(false, map[string]string{"revision": "fail", "sni": "skipped", "routes": "skipped"})
	if err := save(r.path+".pending", []byte("pending")); err != nil {
		t.Fatal(err)
	}
	check(false, map[string]string{"state": "fail"})
	if measured != 3 || verified != 2 || m.starts != 1 || fw.writes != 2 || !fw.inactive {
		t.Fatal("doctor modified host state or attempted an unsafe probe")
	}
}

func TestStructuredVerification(t *testing.T) {
	d, r, _, _ := setup(t)
	exit := testNode(t)
	d.checkUpstream = func(context.Context, upstream) error { return nil }
	d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	deployForTest(t, d, r)
	n := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: "日本", upstreamFile: writeTestLink(t, filepath.Dir(r.path), "exit.uri", exit), allowDirect: true})
	d.prepareVerify = mockVerification(func(_ context.Context, entry node) error {
		if entry.UUID == n.entry("日本").UUID {
			return errors.Join(context.DeadlineExceeded, errors.New("vless://"+exit.UUID))
		}
		return nil
	})
	for _, setupFailure := range []bool{false, true} {
		if setupFailure {
			d.prepareVerify = func(context.Context, string, string) (routeVerifier, error) { return nil, errors.New(n.Private) }
		}
		report, err := d.inspectCurrent(r.path, false)
		var out bytes.Buffer
		writeErr := report.write(&out, true, err)
		if err == nil || writeErr == nil || !json.Valid(out.Bytes()) || len(report.Routes) != 2 || report.SNI != nil {
			t.Fatal("incomplete verification failure")
		}
		for _, secret := range []string{"vless://", exit.UUID, n.UUID, n.Private, n.ShortID, n.Upstreams[0].Public} {
			if strings.Contains(out.String()+writeErr.Error(), secret) {
				t.Fatal("structured verification exposed a credential")
			}
		}
		first, last := report.Routes[0], report.Routes[1]
		if first.Name != "日本" || last.Kind != "direct" {
			t.Fatal("changed route order")
		}
		if setupFailure {
			if first.Status != "skipped" || last.Status != "skipped" || first.Reason != "preparation_failed" {
				t.Fatal("preparation failure was reported as an attempted check")
			}
		} else if first.Status != "fail" || first.Reason != "timeout" || last.Status != "pass" {
			t.Fatal("lost partial results")
		}
	}
}

func TestStatusAndActivePortExclusion(t *testing.T) {
	d, r, m, f := setup(t)
	n := deployForTest(t, d, r)
	r.rotatePort = true
	r.ports = fmt.Sprintf("%d-%d", n.Port, n.Port)
	for _, dry := range []bool{true, false} {
		r.dry = dry
		if _, err := d.up(r); err == nil || !strings.Contains(err.Error(), "备选端口") {
			t.Fatal("expected empty range", err)
		}
	}
	if m.starts != 1 || f.writes != 2 {
		t.Fatal("failed rotation modified deployment")
	}
	for _, asJSON := range []bool{true, false} {
		var out bytes.Buffer
		if err := d.status(r.path, asJSON, &out); err != nil {
			t.Fatal(err)
		}
		if json.Valid(out.Bytes()) != asJSON || (!asJSON && !strings.Contains(out.String(), "外网未验证")) {
			t.Fatal("wrong format")
		}
		for _, secret := range []string{n.UUID, n.Private, n.ShortID} {
			if strings.Contains(out.String(), secret) {
				t.Fatal("leaked credentials")
			}
		}
	}
	m.active = false
	var out bytes.Buffer
	if err := d.status(r.path, false, &out); err == nil || !strings.Contains(out.String(), "运行 否") {
		t.Fatal("unhealthy text status")
	}
}

func TestStatusReportsZoneActivity(t *testing.T) {
	d, r, _, f := setup(t)
	deployForTest(t, d, r)
	for _, tc := range []struct {
		zones  string
		active bool
	}{
		{"work\n  interfaces: eth1\npublic (default)\n  interfaces: eth0", true},
		{"work\n  interfaces: eth0", false},
		{"", false},
	} {
		f.zones = tc.zones
		var out bytes.Buffer
		err := d.status(r.path, true, &out)
		var fields map[string]any
		if e := json.Unmarshal(out.Bytes(), &fields); e != nil {
			t.Fatal("missing JSON status", e)
		}
		if (err == nil) != tc.active || fields["zone"] != "public" || fields["zone_active"] != tc.active ||
			fields["runtime"] != true || fields["permanent"] != true {
			t.Fatalf("zones %q, status %s, err %v", tc.zones, out.String(), err)
		}
		out.Reset()
		err = d.status(r.path, false, &out)
		if (err == nil) != tc.active || (!tc.active && !strings.Contains(out.String(), "区域活动 否")) {
			t.Fatal(out.String(), err)
		}
	}
	if f.writes != 2 {
		t.Fatal("status changed rules")
	}
}

func TestStatusReportsConcurrentFailures(t *testing.T) {
	d, r, m, f := setup(t)
	deployForTest(t, d, r)
	m.active, m.enabled = false, false
	f.zones = ""
	clear(f.rules)
	var out bytes.Buffer
	err := d.status(r.path, true, &out)
	if err == nil || !json.Valid(out.Bytes()) {
		t.Fatal("expected unhealthy status and JSON output", err)
	}
	for _, msg := range []string{"未运行", "开机启动", "未活动", "运行时规则", "永久规则"} {
		if !strings.Contains(err.Error(), msg) {
			t.Fatal("missing diagnostic", msg, err)
		}
	}
}

func TestUninstallOwnershipAndRollback(t *testing.T) {
	d, r, m, f := setup(t)
	r.port = tcpPort(t)
	existing := fmt.Sprintf("--zone=public %d/tcp permanent", r.port)
	f.rules[existing] = true
	n := deployForTest(t, d, r)
	before := maps.Clone(f.rules)
	if err := d.uninstall(r.path, false, false); err != nil {
		t.Fatal(err)
	}
	if !m.active || !m.enabled || m.starts != 1 || f.writes != 1 {
		t.Fatal("preview wrote changes")
	}
	for _, failure := range []string{"stop", "disable", "daemon-reload", "firewall"} {
		m.fail = failure
		if failure == "firewall" {
			f.fail = fmt.Sprintf("--zone=public --remove-port=%d/tcp", r.port)
		}
		if err := d.uninstall(r.path, true, false); err == nil {
			t.Fatal("expected failure", failure)
		}
		if err := d.status(r.path, true, &bytes.Buffer{}); err != nil || !maps.Equal(f.rules, before) {
			t.Fatal(failure, err)
		}
		if _, err := os.Stat(r.path + ".pending"); !os.IsNotExist(err) {
			t.Fatal("incomplete rollback", failure)
		}
	}
	f.fail = ""
	if err := d.uninstall(r.path, true, false); err != nil {
		t.Fatal(err)
	}
	if m.active || m.enabled || m.loaded || len(f.rules) != 1 || !f.rules[existing] {
		t.Fatal("unmanaged rule or service", f.rules)
	}
	dir := filepath.Dir(r.path)
	for _, path := range []string{r.path, m.unit, filepath.Join(dir, "server.json")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("left managed file", path)
		}
	}
	if err := verifyRevision(dir, n.id(), false); err != nil {
		t.Fatal(err)
	}
	if err := d.uninstall(r.path, true, false); err != nil {
		t.Fatal("idempotent uninstall", err)
	}
}

func TestExternalChangeDuringValidation(t *testing.T) {
	d, r, m, f := setup(t)
	deployForTest(t, d, r)
	r.rotatePort = true
	d.validate = func(bundle) error { return save(m.unit, []byte("external")) }
	if _, err := d.up(r); err == nil {
		t.Fatal("ignored changed unit")
	}
	if got, _ := readSmall(m.unit); got != "external" || m.starts != 1 || f.writes != 2 {
		t.Fatal("overwrote service")
	}
	if err := checkPending(r.path); err != nil {
		t.Fatal("unexpected journal", err)
	}
}

func TestUninstallRejectsModifiedFiles(t *testing.T) {
	d, r, m, f := setup(t)
	deployForTest(t, d, r)
	if err := save(m.unit, []byte("foreign")); err != nil {
		t.Fatal(err)
	}
	if err := d.uninstall(r.path, true, false); err == nil || !m.active || f.writes != 2 {
		t.Fatal("removed modified service")
	}
	if ok, err := verifiedCore(m.unit, "wrong"); err == nil || ok {
		t.Fatal("accepted altered core")
	}
	if ok, err := verifiedCore(m.unit, core.Digest([]byte("foreign"))); err != nil || !ok {
		t.Fatal(err)
	}
}

func TestPruneProtectsRevisions(t *testing.T) {
	d, r, _, _ := setup(t)
	dir := filepath.Dir(r.path)
	root := filepath.Join(dir, "revisions")
	var ids []string
	for i := 0; i < 5; i++ {
		r.host = fmt.Sprintf("host%d.example.com", i)
		ids = append(ids, deployForTest(t, d, r).id())
	}
	if err := save(filepath.Join(root, ids[0], "note"), []byte("keep")); err != nil {
		t.Fatal(err)
	}
	if err := save(filepath.Join(root, ids[1], "client.json"), []byte("edited")); err != nil {
		t.Fatal(err)
	}
	if err := d.prune(r.path, true, true); err == nil {
		t.Fatal("accepted --all when active")
	}
	if err := d.prune(r.path, false, false); err != nil {
		t.Fatal(err)
	}
	if err := verifyRevision(dir, ids[2], false); err != nil {
		t.Fatal("preview deleted revision", err)
	}
	if err := d.prune(r.path, true, false); err != nil {
		t.Fatal(err)
	}
	for i, id := range ids {
		_, err := os.Stat(filepath.Join(root, id))
		if (i == 2) != os.IsNotExist(err) {
			t.Fatal("wrong pruning", i, err)
		}
	}
	if got := deployForTest(t, d, request{options: options{path: r.path}, rollback: true}); got.id() != ids[3] {
		t.Fatal("lost rollback")
	}
	if err := d.uninstall(r.path, true, false); err != nil {
		t.Fatal(err)
	}
	if err := d.prune(r.path, true, false); err == nil {
		t.Fatal("orphaned credentials require --all")
	}
	if err := d.prune(r.path, true, true); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 2 {
		t.Fatal("expected only modified entries to survive", err)
	}
}

func TestIndependentUninstall(t *testing.T) {
	d, r, _, f := setup(t)
	if _, err := selectParams(context.Background(), r.options, d.probe, d.fw); err != nil {
		t.Fatal(err)
	}
	d.service = service{}
	if err := d.uninstall(r.path, true, false); err != nil || len(f.rules) != 0 {
		t.Fatal(err)
	}
}

func TestPruneResumesEveryDeletionBoundary(t *testing.T) {
	d, r, _, _ := setup(t)
	dir := filepath.Dir(r.path)
	root := filepath.Join(dir, "revisions")
	var staged []string
	for i := 0; i <= len(pruneOrder); i++ {
		n := testNode(t)
		b, err := n.render()
		if err != nil {
			t.Fatal(err)
		}
		if err := storeNode(dir, n, b); err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(root, prunePrefix+n.id())
		if err := os.Rename(filepath.Join(root, n.id()), dest); err != nil {
			t.Fatal(err)
		}
		for _, file := range pruneOrder[:i] {
			if err := removeFile(filepath.Join(dest, file)); err != nil {
				t.Fatal(err)
			}
		}
		staged = append(staged, dest)
	}
	if err := d.prune(r.path, false, true); err != nil {
		t.Fatal(err)
	}
	for i, dest := range staged {
		if files, err := os.ReadDir(dest); err != nil || len(files) != len(pruneOrder)-i {
			t.Fatal("preview changed interrupted revision", i, err)
		}
	}
	for i := 0; i < 2; i++ {
		if err := d.prune(r.path, true, true); err != nil {
			t.Fatal(err)
		}
		if files, err := os.ReadDir(root); err != nil || len(files) != 0 {
			t.Fatal("incomplete cleanup", files, err)
		}
	}
}

func TestPruneRequiresValidStagingAndOrder(t *testing.T) {
	d, r, _, _ := setup(t)
	dir := filepath.Dir(r.path)
	for _, tc := range []string{"unstaged", "unexpected-file", "wrong-order", "edited"} {
		t.Run(tc, func(t *testing.T) {
			n := testNode(t)
			b, err := n.render()
			if err != nil {
				t.Fatal(err)
			}
			if err = storeNode(dir, n, b); err != nil {
				t.Fatal(err)
			}
			rev := filepath.Join(dir, "revisions", n.id())
			if tc != "unstaged" {
				dest := filepath.Join(dir, "revisions", prunePrefix+n.id())
				if err = os.Rename(rev, dest); err != nil {
					t.Fatal(err)
				}
				rev = dest
			}
			first := "uri.txt"
			if tc == "wrong-order" {
				first = "client.json"
			}
			if err = removeFile(filepath.Join(rev, first)); err != nil {
				t.Fatal(err)
			}
			if tc == "edited" || tc == "unexpected-file" {
				name := "client.json"
				if tc == "unexpected-file" {
					name = "notes.txt"
				}
				if err := save(filepath.Join(rev, name), []byte("keep")); err != nil {
					t.Fatal(err)
				}
			}
			if err = d.prune(r.path, true, true); err != nil {
				t.Fatal(err)
			}
			if _, err = os.Stat(filepath.Join(rev, "node.json")); err != nil {
				t.Fatal("removed unverified revision", err)
			}
		})
	}
}

func TestUninstallPurgeCompleteNodeAndPorts(t *testing.T) {
	parent := t.TempDir()
	stateDir := filepath.Join(parent, "xrayctl")
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	unitDir := t.TempDir()
	coreDir := t.TempDir()

	m := &testManager{unit: filepath.Join(unitDir, unitName)}
	// Mirror server.json lookup in testManager.ctl by placing unit inside stateDir when testing restart.
	m.unit = filepath.Join(stateDir, unitName)
	f := newFake()
	svc := service{
		unit:    m.unit,
		ctl:     m.ctl,
		owns:    func(pid, port int) bool { return m.active && pid == 38 && m.port == port },
		ownsUDP: func(pid, port int) bool { return m.active && pid == 38 && m.udpPort == port },
		label:   func(string) error { return nil },
	}
	d := deployment{
		service:       svc,
		fw:            f.cmd,
		offlineFw:     f.offlineCmd,
		probe:         func(context.Context, string) error { return nil },
		prepareVerify: mockVerification(func(context.Context, node) error { return nil }),
		install:       func(string, func() error) error { return nil },
		validate:      func(bundle) error { return nil },
	}
	statePath := filepath.Join(stateDir, "selection.json")

	// Deploy first revision on port1, then rotate to port2 + Hy2 UDP while keeping an unmanaged permanent rule on port2.
	port1 := tcpPort(t)
	r := request{options: options{path: statePath, target: "site.example.com", port: port1}, host: "203.0.113.5"}
	first := deployForTest(t, d, r)

	port2 := tcpPort(t)
	if port2 == port1 {
		port2 = port1 + 1
	}
	unmanagedCurrentPerm := fmt.Sprintf("--zone=public %d/tcp permanent", port2)
	f.rules[unmanagedCurrentPerm] = true
	r.port = port2
	r.hy2 = true
	r.hy2Port = "same"
	current := deployForTest(t, d, r)

	// Re-open the historical port1 permanent rule externally to test read-only residual port auditing.
	historicalRule := fmt.Sprintf("--zone=public %d/tcp permanent", port1)
	f.rules[historicalRule] = true

	// Plant an interrupted staged revision (.pruning-<id>) to verify resumption.
	stagedNode := testNode(t)
	stagedBundle, err := stagedNode.render()
	if err != nil {
		t.Fatal(err)
	}
	if err := storeNode(stateDir, stagedNode, stagedBundle); err != nil {
		t.Fatal(err)
	}
	stagedDest := filepath.Join(stateDir, "revisions", prunePrefix+stagedNode.id())
	if err := os.Rename(filepath.Join(stateDir, "revisions", stagedNode.id()), stagedDest); err != nil {
		t.Fatal(err)
	}
	if err := removeFile(filepath.Join(stagedDest, "uri.txt")); err != nil {
		t.Fatal(err)
	}

	// Plant two pinned cores (current + legacy) and one unknown core binary.
	coreCurrData := []byte("xray-core-" + core.Version)
	coreOldData := []byte("xray-core-26.10.0")
	coreUnknownPath := filepath.Join(coreDir, "xrayctl-core-custom")
	coreCurrPath := filepath.Join(coreDir, "xrayctl-core-"+core.Version)
	coreOldPath := filepath.Join(coreDir, "xrayctl-core-26.10.0")
	for p, data := range map[string][]byte{
		coreCurrPath:    coreCurrData,
		coreOldPath:     coreOldData,
		coreUnknownPath: []byte("custom-binary"),
	} {
		if err := os.WriteFile(p, data, 0755); err != nil {
			t.Fatal(err)
		}
	}
	coreList := func() []string { return []string{"26.10.0", core.Version} }
	coreArchive := func(ver, _ string) (core.Asset, bool) {
		switch ver {
		case core.Version:
			return core.Asset{ExeHash: core.Digest(coreCurrData)}, true
		case "26.10.0":
			return core.Asset{ExeHash: core.Digest(coreOldData)}, true
		default:
			return core.Asset{}, false
		}
	}

	secrets := []string{current.UUID, current.Private, current.ShortID, current.Hy2.Key, "vless://", "hysteria2://", first.UUID}
	beforeRules := maps.Clone(f.rules)
	writesBefore := f.writes

	// Preview --purge --json: must inspect everything without mutating host state or leaking secrets.
	var out bytes.Buffer
	opts := uninstallOptions{
		path:        statePath,
		apply:       false,
		purge:       true,
		jsonOutput:  true,
		out:         &out,
		coreDir:     coreDir,
		coreArchive: coreArchive,
		coreList:    coreList,
	}
	if err := d.uninstallWithOptions(opts); err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if secret != "" && strings.Contains(out.String(), secret) {
			t.Fatal("purge preview leaked secret")
		}
	}
	if !m.active || !maps.Equal(f.rules, beforeRules) || f.writes != writesBefore {
		t.Fatal("purge preview mutated host state")
	}
	var preview cleanupReport
	if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
		t.Fatal("invalid preview JSON", err)
	}
	if !preview.OK || preview.Applied || preview.Mode != "purge" || preview.FirewallMode != "online" {
		t.Fatalf("unexpected preview header: %+v", preview)
	}
	if preview.Revisions == nil || preview.Revisions.Planned != 3 || preview.Revisions.Resumed != 1 || preview.Revisions.Skipped != 0 {
		t.Fatalf("unexpected revision preview: %+v", preview.Revisions)
	}
	if len(preview.ResidualPorts) != 1 || preview.ResidualPorts[0].Port != port1 || preview.ResidualPorts[0].Action != "audit_only" {
		t.Fatalf("expected historical port audit for %d, got %+v", port1, preview.ResidualPorts)
	}
	foundUnmanaged := false
	for _, item := range preview.Firewall {
		if item.Port == port2 && item.Protocol == "tcp" && item.Layer == "permanent" && item.Action == "keep_unmanaged" && !item.Managed {
			foundUnmanaged = true
		}
	}
	if !foundUnmanaged {
		t.Fatalf("missing keep_unmanaged classification in %+v", preview.Firewall)
	}

	// Execute --purge --apply --json.
	out.Reset()
	opts.apply = true
	if err := d.uninstallWithOptions(opts); err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if secret != "" && strings.Contains(out.String(), secret) {
			t.Fatal("purge apply leaked secret")
		}
	}
	var applied cleanupReport
	if err := json.Unmarshal(out.Bytes(), &applied); err != nil {
		t.Fatal("invalid apply JSON", err)
	}
	if !applied.OK || !applied.Applied || applied.Service == nil || applied.Service.Status != "removed" || applied.Service.PortsReleased == nil || !*applied.Service.PortsReleased {
		t.Fatalf("unexpected apply service report: %+v", applied.Service)
	}
	if applied.Revisions == nil || applied.Revisions.Removed != 3 || applied.Revisions.Resumed != 1 {
		t.Fatalf("unexpected revision apply report: %+v", applied.Revisions)
	}
	if m.active || m.enabled || m.loaded {
		t.Fatal("service not removed")
	}
	// Only unmanaged current permanent rule and historical rule must survive.
	wantRules := map[string]bool{unmanagedCurrentPerm: true, historicalRule: true}
	if !maps.Equal(f.rules, wantRules) {
		t.Fatalf("unexpected remaining firewall rules: got %v want %v", f.rules, wantRules)
	}
	for _, gone := range []string{coreCurrPath, coreOldPath, stateDir} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed, err=%v", gone, err)
		}
	}
	if _, err := os.Stat(coreUnknownPath); err != nil {
		t.Fatal("deleted unknown core binary", err)
	}

	// Re-running --purge --apply after complete cleanup must be idempotent and must not recreate stateDir.
	out.Reset()
	if err := d.uninstallWithOptions(opts); err != nil {
		t.Fatal("idempotent purge failed", err)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatal("idempotent purge recreated state directory")
	}
}

func TestUninstallPurgeRetainsUnknownAndTamperedEntries(t *testing.T) {
	parent := t.TempDir()
	stateDir := filepath.Join(parent, "xrayctl")
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	d, r, _, _ := setup(t)
	r.path = filepath.Join(stateDir, "selection.json")
	d.service.unit = filepath.Join(stateDir, unitName)
	// Point testManager unit to stateDir by rebuilding setup against stateDir.
	m := &testManager{unit: filepath.Join(stateDir, unitName)}
	f := newFake()
	d.service.ctl = m.ctl
	d.service.owns = func(pid, port int) bool { return m.active && pid == 38 && m.port == port }
	d.service.ownsUDP = func(pid, port int) bool { return m.active && pid == 38 && m.udpPort == port }
	d.fw = f.cmd

	first := deployForTest(t, d, r)
	r.host = "host2.example.com"
	deployForTest(t, d, r)

	// Tamper with first revision and add an unknown file inside stateDir.
	if err := save(filepath.Join(stateDir, "revisions", first.id(), "uri.txt"), []byte("edited")); err != nil {
		t.Fatal(err)
	}
	unknownFile := filepath.Join(stateDir, "backup.txt")
	if err := save(unknownFile, []byte("keep")); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	err := d.uninstallWithOptions(uninstallOptions{
		path:       r.path,
		apply:      true,
		purge:      true,
		jsonOutput: true,
		out:        &out,
		coreDir:    t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	var got cleanupReport
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Revisions == nil || got.Revisions.Removed != 1 || got.Revisions.Skipped != 1 {
		t.Fatalf("unexpected revisions report: %+v", got.Revisions)
	}
	if _, err := os.Stat(unknownFile); err != nil {
		t.Fatal("deleted unknown user file")
	}
	if _, err := os.Stat(filepath.Join(stateDir, "revisions", first.id(), "uri.txt")); err != nil {
		t.Fatal("deleted tampered revision")
	}
	retainedDir := false
	for _, dirItem := range got.Directories {
		if dirItem.Path == stateDir && dirItem.Action == "retained" {
			retainedDir = true
		}
	}
	if !retainedDir {
		t.Fatalf("expected stateDir retained in report: %+v", got.Directories)
	}
}

func TestUninstallOfflineFirewallAndInvalidZone(t *testing.T) {
	t.Run("offline-firewalld", func(t *testing.T) {
		d, r, m, f := setup(t)
		d.offlineFw = f.offlineCmd
		d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
		r.hy2 = true
		n := deployForTest(t, d, r)
		// Simulate firewalld stopped after deployment; runtime rules disappear while permanent XML remains.
		f.inactive = true
		delete(f.rules, fmt.Sprintf("--zone=public %d/tcp", n.Port))
		delete(f.rules, fmt.Sprintf("--zone=public %d/udp", n.udpPort()))

		var out bytes.Buffer
		opts := uninstallOptions{path: r.path, apply: false, jsonOutput: true, out: &out}
		if err := d.uninstallWithOptions(opts); err != nil {
			t.Fatal(err)
		}
		var preview cleanupReport
		if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
			t.Fatal(err)
		}
		if preview.FirewallMode != "offline" {
			t.Fatalf("expected offline firewall mode, got %q", preview.FirewallMode)
		}
		out.Reset()
		opts.apply = true
		if err := d.uninstallWithOptions(opts); err != nil {
			t.Fatal(err)
		}
		if m.active || m.loaded || len(f.rules) != 0 {
			t.Fatalf("offline cleanup left service or permanent rules: active=%v rules=%v", m.active, f.rules)
		}
	})

	t.Run("invalid-zone", func(t *testing.T) {
		d, r, m, f := setup(t)
		f.zones = "vpn\n  interfaces: eth0"
		r.zone = "vpn"
		deployForTest(t, d, r)
		f.removedZones = map[string]bool{"vpn": true}

		var out bytes.Buffer
		if err := d.uninstallWithOptions(uninstallOptions{path: r.path, apply: true, jsonOutput: true, out: &out}); err != nil {
			t.Fatal(err)
		}
		var got cleanupReport
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if m.active || m.loaded {
			t.Fatal("service still loaded after invalid-zone uninstall")
		}
		if len(got.Firewall) == 0 || got.Firewall[0].Action != "zone_removed" {
			t.Fatalf("expected zone_removed firewall items, got %+v", got.Firewall)
		}
	})
}

func TestUninstallForceDriftedServerConfig(t *testing.T) {
	d, r, m, f := setup(t)
	deployForTest(t, d, r)
	dir := filepath.Dir(r.path)
	serverPath := filepath.Join(dir, "server.json")
	if err := save(serverPath, []byte("manual-drift")); err != nil {
		t.Fatal(err)
	}
	// Without --force, uninstall must reject drifted server.json.
	if err := d.uninstallWithOptions(uninstallOptions{path: r.path, apply: true, out: &bytes.Buffer{}}); err == nil {
		t.Fatal("accepted drifted server.json without --force")
	}
	// Force preview reports ForceServerConfig without mutating anything.
	var out bytes.Buffer
	if err := d.uninstallWithOptions(uninstallOptions{path: r.path, apply: false, force: true, jsonOutput: true, out: &out}); err != nil {
		t.Fatal(err)
	}
	var preview cleanupReport
	if err := json.Unmarshal(out.Bytes(), &preview); err != nil || preview.Service == nil || !preview.Service.ForceServerConfig {
		t.Fatalf("expected force_server_config in preview: %s (%v)", out.String(), err)
	}
	// Force apply failure mid-way must roll back cleanly to the verified revision config.
	f.fail = fmt.Sprintf("--zone=public --remove-port=%d/tcp", m.port)
	if err := d.uninstallWithOptions(uninstallOptions{path: r.path, apply: true, force: true, out: &bytes.Buffer{}}); err == nil {
		t.Fatal("expected uninstall rollback on firewall failure")
	}
	f.fail = ""
	if err := checkPending(r.path); err != nil {
		t.Fatal("left pending journal after force rollback", err)
	}
	if err := d.status(r.path, true, &bytes.Buffer{}); err != nil {
		t.Fatal("service not restored after force uninstall rollback", err)
	}
	// Drift server.json again and complete force uninstall.
	if err := save(serverPath, []byte("manual-drift-2")); err != nil {
		t.Fatal(err)
	}
	if err := d.uninstallWithOptions(uninstallOptions{path: r.path, apply: true, force: true, out: &bytes.Buffer{}}); err != nil {
		t.Fatal(err)
	}
	if m.active || m.loaded || len(f.rules) != 0 {
		t.Fatal("force uninstall left service or rules")
	}
	// Even with --force, a tampered systemd unit must still be rejected.
	deployForTest(t, d, r)
	if err := saveMode(m.unit, []byte("foreign-unit"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := d.uninstallWithOptions(uninstallOptions{path: r.path, apply: true, force: true, out: &bytes.Buffer{}}); err == nil {
		t.Fatal("force uninstall removed foreign systemd unit")
	}
}

func TestUninstallResolvePendingBrokenOldService(t *testing.T) {
	d, r, m, f := setup(t)
	first := deployForTest(t, d, r)
	r.rotatePort = true
	interruptWrite(t, d, func(c deployment) error {
		_, err := c.up(r)
		return err
	})
	txn, err := readTransaction(r.path)
	if err != nil || len(txn.Attempted) != 1 {
		t.Fatal("expected pending rotation transaction", err)
	}
	// Simulate broken old service so recover --apply would fail on restart.
	m.fail = "restart"
	if err := d.uninstallWithOptions(uninstallOptions{path: r.path, apply: true, out: &bytes.Buffer{}}); err == nil || !strings.Contains(err.Error(), "resolve-pending") {
		t.Fatal("expected pending error guiding to resolve-pending", err)
	}
	// Preview --resolve-pending lists both old and newly opened ports without mutations.
	var out bytes.Buffer
	beforeRules := maps.Clone(f.rules)
	if err := d.uninstallWithOptions(uninstallOptions{path: r.path, apply: false, resolvePending: true, jsonOutput: true, out: &out}); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(f.rules, beforeRules) {
		t.Fatal("resolve-pending preview modified rules")
	}
	var preview cleanupReport
	if err := json.Unmarshal(out.Bytes(), &preview); err != nil || !preview.PendingResolved {
		t.Fatalf("unexpected resolve-pending preview: %s (%v)", out.String(), err)
	}
	var plannedPorts []int
	for _, item := range preview.Firewall {
		if item.Action == "remove" {
			plannedPorts = append(plannedPorts, item.Port)
		}
	}
	if !slices.Contains(plannedPorts, first.Port) || !slices.Contains(plannedPorts, txn.Next.Port) {
		t.Fatalf("expected both old (%d) and new (%d) ports in teardown plan, got %v", first.Port, txn.Next.Port, plannedPorts)
	}
	// Apply --resolve-pending --purge cleanly tears down without calling restart.
	out.Reset()
	if err := d.uninstallWithOptions(uninstallOptions{path: r.path, apply: true, resolvePending: true, purge: true, jsonOutput: true, out: &out, coreDir: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	if m.active || m.loaded || len(f.rules) != 0 {
		t.Fatalf("resolve-pending left service or rules: active=%v rules=%v", m.active, f.rules)
	}
	if _, err := os.Stat(r.path + ".pending"); !os.IsNotExist(err) {
		t.Fatal("pending journal left behind")
	}
	if _, err := os.Stat(r.path); !os.IsNotExist(err) {
		t.Fatal("selection.json left behind")
	}
}

func TestPruneJSONOutput(t *testing.T) {
	d, r, _, _ := setup(t)
	for i := range 3 {
		r.host = fmt.Sprintf("host%d.example.com", i)
		deployForTest(t, d, r)
	}
	var out bytes.Buffer
	if err := d.pruneWithOptions(pruneOptions{path: r.path, apply: false, jsonOutput: true, out: &out}); err != nil {
		t.Fatal(err)
	}
	var preview pruneReport
	if err := json.Unmarshal(out.Bytes(), &preview); err != nil || !preview.OK || preview.Applied || preview.Planned != 1 || preview.Removed != 0 {
		t.Fatalf("unexpected prune preview JSON: %s (%v)", out.String(), err)
	}
	out.Reset()
	if err := d.pruneWithOptions(pruneOptions{path: r.path, apply: true, jsonOutput: true, out: &out}); err != nil {
		t.Fatal(err)
	}
	var applied pruneReport
	if err := json.Unmarshal(out.Bytes(), &applied); err != nil || !applied.OK || !applied.Applied || applied.Planned != 1 || applied.Removed != 1 {
		t.Fatalf("unexpected prune apply JSON: %s (%v)", out.String(), err)
	}
}
