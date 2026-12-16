package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xrayctl/internal/core"
)

func deployForTest(t *testing.T, d deployment, r request) node {
	t.Helper()
	n, err := d.up(r)
	if err != nil {
		t.Fatal(err)
	}
	return n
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
	if err := verifyRevision(dir, n.id()); err != nil {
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
	if err := verifyRevision(dir, ids[2]); err != nil {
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
