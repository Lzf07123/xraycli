package app

import (
	"bytes"
	"context"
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
		p.After.Version != core.Version || len(p.Firewall) != 1 || p.Firewall[0] != (planRule{"tcp", "add", "runtime", "public", r.port}) {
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
	if p.Service != "keep" || p.ClientChanged || len(p.Firewall) != 3 || p.Firewall[2] != (planRule{"tcp", "remove", "runtime", "public", first.Port}) {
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

func TestRevisionDiff(t *testing.T) {
	d, r, m, fw := setup(t)
	dir := filepath.Dir(r.path)
	base := deployForTest(t, d, r)
	var out bytes.Buffer
	if err := showDiff(r.path, "", "", true, &out); err == nil || out.Len() != 0 {
		t.Fatal("missing previous revision compared as an empty configuration")
	}
	r.tags = []string{"香港", "01"}
	tagged := deployForTest(t, d, r)
	d.checkUpstream = func(context.Context, upstream) error { return nil }
	d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	a, b := testNode(t), testNode(t)
	first := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: "tw", upstreamFile: writeTestLink(t, dir, "a.uri", a)})
	next := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream update", upstreamName: "tw", upstreamFile: writeTestLink(t, dir, "b.uri", b)})
	read := func(from, to string) revisionDiff {
		t.Helper()
		out.Reset()
		if err := showDiff(r.path, from, to, true, &out); err != nil {
			t.Fatal(err)
		}
		var diff revisionDiff
		if err := json.Unmarshal(out.Bytes(), &diff); err != nil || diff.Changes == nil {
			t.Fatal("invalid diff JSON", err)
		}
		return diff
	}
	diff := read("", "")
	if diff.From != first.id() || diff.To != next.id() || !diff.Changed || !diff.ServerChanged || diff.ClientChanged ||
		len(diff.Changes) != 1 || !diff.Changes[0].CredentialsChanged || diff.Changes[0].Name != "tw" {
		t.Fatal("missed credential-only change")
	}
	if err := showDiff(r.path, first.id(), next.id(), false, &out); err != nil || !strings.Contains(out.String(), "上游凭据已变更") {
		t.Fatal("missing change in text", err)
	}
	for _, secret := range []string{next.Private, next.UUID, next.ShortID, a.UUID, b.UUID, a.ShortID, b.ShortID, next.Upstreams[0].Public, "vless://"} {
		if strings.Contains(out.String(), secret) {
			t.Fatal("credential in revision diff")
		}
	}
	diff = read(base.id(), tagged.id())
	if diff.ServerChanged || !diff.ClientChanged || len(diff.Changes) != 1 || diff.Changes[0].Field != "tags" {
		t.Fatal("incorrect tag-only change")
	}
	diff = read(next.id(), tagged.id())
	if len(diff.Changes) != 2 || diff.Changes[0].Field != "direct" || diff.Changes[1].After != nil ||
		diff.Changes[1].Name != "tw" || !diff.ClientChanged || !diff.ServerChanged {
		t.Fatal("missing removed route or direct change")
	}
	diff = read(tagged.id(), first.id())
	if len(diff.Changes) != 2 || diff.Changes[1].Before != nil || diff.Changes[1].After == nil {
		t.Fatal("missing added route")
	}
	if same := read(next.id(), ""); same.Changed || same.ClientChanged || same.ServerChanged || len(same.Changes) != 0 {
		t.Fatal("same revision reported as different")
	}
	foreign := testNode(t)
	bundle, err := foreign.render()
	if err != nil {
		t.Fatal(err)
	}
	if err := storeNode(dir, foreign, bundle); err != nil {
		t.Fatal(err)
	}
	if err := save(filepath.Join(dir, "revisions", tagged.id(), "uri.txt"), []byte("corrupt")); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{tagged.id(), foreign.id(), "../invalid", strings.Repeat("a", 64)} {
		out.Reset()
		if err := showDiff(r.path, base.id(), id, true, &out); err == nil || out.Len() != 0 {
			t.Fatal("invalid revision compared")
		}
	}
	if s, err := load(r.path); err != nil || s.Revision != next.id() || s.Previous != first.id() || m.starts != 3 || fw.writes != 2 {
		t.Fatal("diff changed deployment state", err)
	}
}
