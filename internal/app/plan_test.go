package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xrayctl/internal/core"
)

func previewForTest(t *testing.T, d deployment, r request, private node) deploymentPlan {
	t.Helper()
	var out bytes.Buffer
	r.preview, r.dry = &out, true
	var plan deploymentPlan
	for _, jsonPlan := range []bool{true, false} {
		r.jsonPlan = jsonPlan
		out.Reset()
		if _, err := d.up(r); err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{private.UUID, private.Private, private.ShortID, "vless://"} {
			if secret != "" && strings.Contains(out.String(), secret) {
				t.Fatal("credential in preview")
			}
		}
		if jsonPlan {
			if err := json.Unmarshal(out.Bytes(), &plan); err != nil || plan.Firewall == nil {
				t.Fatal("invalid JSON preview", err)
			}
		} else if !strings.Contains(out.String(), "未写入") || !strings.Contains(out.String(), plan.After.Host) {
			t.Fatal("missing preview text", out.String())
		}
	}
	return plan
}

func TestPlanReflectsActivationAndRuleOwnership(t *testing.T) {
	d, r, m, f := setup(t)
	r.port = tcpPort(t)
	// An existing permanent rule belongs to someone else.
	existing := fmt.Sprintf("--zone=public %d/tcp permanent", r.port)
	f.rules[existing] = true
	p := previewForTest(t, d, r, node{})
	if p.Before != nil || p.Service != "start" || !p.Enable || !p.ClientChanged || p.UpgradeCore ||
		p.After.Version != core.Version || len(p.Firewall) != 1 || p.Firewall[0] != (planRule{"add", "runtime", "public", r.port}) {
		t.Fatal("first install", p)
	}
	if files, err := os.ReadDir(filepath.Dir(r.path)); err != nil || len(files) != 0 || m.starts != 0 || f.writes != 0 {
		t.Fatal("preview changed host", err)
	}
	first := deployForTest(t, d, r)
	if p = previewForTest(t, d, r, first); p.Service != "keep" || p.ClientChanged || p.Enable || len(p.Firewall) != 0 {
		t.Fatal("repeat", p)
	}
	r.host = "changed.example.com"
	if p = previewForTest(t, d, r, first); p.Service != "keep" || !p.ClientChanged || p.Before.Host != first.Host || p.After.Host != r.host {
		t.Fatal("address-only change", p)
	}
	f.zones += "\nwork\n  interfaces: eth1"
	r.host, r.zone = "", "work"
	p = previewForTest(t, d, r, first)
	if p.Service != "keep" || p.ClientChanged || len(p.Firewall) != 3 || p.Firewall[2] != (planRule{"remove", "runtime", "public", first.Port}) {
		t.Fatal("zone change", p)
	}
	r.target = "another.example.com"
	p = previewForTest(t, d, r, first)
	if p.Service != "restart" || !p.ClientChanged || m.starts != 1 || f.writes != 1 {
		t.Fatal("SNI change", p)
	}
	second := deployForTest(t, d, r)
	if second.SNI != p.After.SNI || m.starts != 2 || f.writes != 1+len(p.Firewall) || !f.rules[existing] {
		t.Fatal("applied changes differ from preview")
	}
	r = request{options: options{path: r.path}, rollback: true}
	p = previewForTest(t, d, r, first)
	if p.Before.SNI != second.SNI || p.After.SNI != first.SNI || p.Service != "restart" || m.starts != 2 {
		t.Fatal("rollback preview", p)
	}
}

func TestPreviewFlagsRejectWrites(t *testing.T) {
	for _, args := range [][]string{{"up", "--json"}, {"rollback", "--json"}, {"rollback", "--dry-run", "--show-uri"}} {
		err := Run(args, nil)
		if err == nil || !strings.Contains(err.Error(), args[len(args)-1]) {
			t.Fatal(args, err)
		}
	}
}
