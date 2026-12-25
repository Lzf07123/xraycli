package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xrayctl/internal/probe"
)

type fake struct {
	rules        map[string]bool
	zones        string
	removedZones map[string]bool
	writes       int
	fail         string
	inactive     bool
}

func newFake() *fake {
	return &fake{rules: map[string]bool{}, zones: "public (default)\n  interfaces: eth0"}
}
func (f *fake) cmd(args ...string) (string, int, error) {
	s := strings.Join(args, " ")
	if s == "--state" {
		if f.inactive {
			return "not running", 252, nil
		}
		return "running", 0, nil
	}
	if s == "--get-active-zones" {
		return f.zones, 0, nil
	}
	if s == "--get-zones" || s == "--get-zones --permanent" {
		var names []string
		for _, z := range []string{"public", "work", "internal", "external", "vpn"} {
			if !f.removedZones[z] {
				names = append(names, z)
			}
		}
		return strings.Join(names, " "), 0, nil
	}
	if s == f.fail {
		return "error", 1, nil
	}
	if len(args) < 2 || len(args) > 3 || !strings.HasPrefix(args[0], "--zone=") || (!strings.HasSuffix(args[1], "/tcp") && !strings.HasSuffix(args[1], "/udp")) || (len(args) == 3 && args[2] != "--permanent") {
		return "", -1, fmt.Errorf("unexpected args %s", s)
	}
	zone := strings.TrimPrefix(args[0], "--zone=")
	if f.removedZones[zone] {
		return "Error: INVALID_ZONE: " + zone, 112, nil
	}
	op, target, _ := strings.Cut(args[1], "-port=")
	id := args[0] + " " + target
	if len(args) == 3 {
		id += " permanent"
	}
	switch op {
	case "--query":
		if f.rules[id] {
			return "yes", 0, nil
		}
		return "no", 1, nil
	case "--add":
		f.writes++
		f.rules[id] = true
	case "--remove":
		f.writes++
		delete(f.rules, id)
	default:
		return "", -1, errors.New(s)
	}
	return "success", 0, nil
}

func (f *fake) offlineCmd(args ...string) (string, int, error) {
	if !f.inactive {
		return "ERROR: FirewallD is active, please use firewall-cmd.", 1, nil
	}
	s := strings.Join(args, " ")
	if s == "--get-zones" {
		var names []string
		for _, z := range []string{"public", "work", "internal", "external", "vpn"} {
			if !f.removedZones[z] {
				names = append(names, z)
			}
		}
		return strings.Join(names, " "), 0, nil
	}
	if s == f.fail {
		return "error", 1, nil
	}
	if len(args) != 2 || !strings.HasPrefix(args[0], "--zone=") || (!strings.HasSuffix(args[1], "/tcp") && !strings.HasSuffix(args[1], "/udp")) {
		return "", -1, fmt.Errorf("unexpected offline args %s", s)
	}
	zone := strings.TrimPrefix(args[0], "--zone=")
	if f.removedZones[zone] {
		return "Error: INVALID_ZONE: " + zone, 112, nil
	}
	op, target, _ := strings.Cut(args[1], "-port=")
	id := args[0] + " " + target + " permanent"
	switch op {
	case "--query":
		if f.rules[id] {
			return "yes", 0, nil
		}
		return "no", 1, nil
	case "--add":
		f.writes++
		f.rules[id] = true
	case "--remove":
		f.writes++
		delete(f.rules, id)
	default:
		return "", -1, errors.New(s)
	}
	return "success", 0, nil
}

func TestSupportedRelease(t *testing.T) {
	for _, id := range []string{"rhel", "rocky", "almalinux", "ol", "centos"} {
		if !supportedRelease("NAME=Test\nID=\"" + id + "\"\n") {
			t.Fatal(id)
		}
	}
	for _, id := range []string{"fedora", "ubuntu", "debian", "amzn", "rhel-fake", ""} {
		if supportedRelease("ID_LIKE=rhel\nID=" + id) {
			t.Fatal(id)
		}
	}
}
func TestZone(t *testing.T) {
	f := newFake()
	fw := firewallCmd(f.cmd)
	if z, e := fw.zone(""); e != nil || z != "public" {
		t.Fatal(z, e)
	}
	f.zones += "\ninternal\n  sources: 10.0.0.0/8"
	for _, want := range []string{"", "external", "--reload"} {
		if _, e := fw.zone(want); e == nil {
			t.Fatal(want)
		}
	}
	if z, e := fw.zone("internal"); e != nil || z != "internal" {
		t.Fatal(z, e)
	}
	f.zones = ""
	if _, e := fw.zone(""); e == nil {
		t.Fatal("inactive zone")
	}
	f.inactive = true
	if _, e := fw.zone(""); e == nil {
		t.Fatal("firewalld stopped")
	}
	if f.writes != 0 {
		t.Fatal(f.writes)
	}
}

func TestOwnershipAndRotation(t *testing.T) {
	const first = "--zone=public 52123/tcp"
	for mask := 0; mask < 4; mask++ {
		f := newFake()
		if mask&1 != 0 {
			f.rules[first] = true
		}
		if mask&2 != 0 {
			f.rules[first+" permanent"] = true
		}
		original := maps.Clone(f.rules)
		fw := firewallCmd(f.cmd)
		var old selection
		path := filepath.Join(t.TempDir(), "state")
		reconcile := func(dst selection) error {
			dst.Schema, dst.SNI, dst.Target = schema, "site.example.com", "site.example.com:443"
			next, changes, err := fw.plan(old, dst)
			if err != nil {
				return err
			}
			if err = (deployment{fw: fw}).apply(path, old, next, serviceState{}, changes, nil, nil); err != nil {
				return err
			}
			old, err = load(path)
			return err
		}
		dst := selection{Zone: "public", Port: 52123}
		if e := reconcile(dst); e != nil {
			t.Fatal(e)
		}
		n := f.writes
		if !f.rules[first] || !f.rules[first+" permanent"] || old.OwnRuntime != (mask&1 == 0) || old.OwnPermanent != (mask&2 == 0) {
			t.Fatal(mask, old, f.rules)
		}
		if e := reconcile(dst); e != nil || n != f.writes {
			t.Fatal("repeat", e)
		}
		f.zones = "external\n  interfaces: eth0"
		if e := reconcile(selection{Port: 52222, Zone: "external"}); e != nil {
			t.Fatal(e)
		}
		original["--zone=external 52222/tcp"] = true
		original["--zone=external 52222/tcp permanent"] = true
		if !maps.Equal(f.rules, original) {
			t.Fatal(mask, f.rules)
		}
	}
}

func TestFailureRollback(t *testing.T) {
	for _, fail := range []string{"--zone=public --query-port=53333/tcp", "--zone=public --add-port=53333/tcp --permanent", "--zone=public --remove-port=52123/tcp --permanent", "verify"} {
		f := newFake()
		f.fail = fail
		f.rules["--zone=public 52123/tcp"] = true
		f.rules["--zone=public 52123/tcp permanent"] = true
		before := maps.Clone(f.rules)
		old := selection{Port: 52123, Zone: "public", OwnPermanent: true, OwnRuntime: true}
		old.Schema, old.SNI, old.Target = schema, "site.example.com", "site.example.com:443"
		path := filepath.Join(t.TempDir(), "state")
		if err := save(path, asJSON(old)); err != nil {
			t.Fatal(err)
		}
		dst := old
		dst.Port = 53333
		fw := firewallCmd(f.cmd)
		next, changes, err := fw.plan(old, dst)
		if err == nil {
			d := deployment{fw: fw}
			if fail == "verify" {
				// Simulate a failure just before the state rename.
				d.fw = func(args ...string) (string, int, error) {
					if f.writes == 4 && f.fail == "verify" && strings.Contains(strings.Join(args, " "), "--query-port=53333/tcp") {
						f.fail = ""
						return "", -1, errors.New("commit verification failed")
					}
					return f.cmd(args...)
				}
			}
			err = d.apply(path, old, next, serviceState{}, changes, nil, nil)
		}
		if err == nil || !maps.Equal(before, f.rules) {
			t.Fatal(fail, err, f.rules)
		}
	}
}

func TestDryRunAndFailedFirstApply(t *testing.T) {
	f := newFake()
	o := options{path: filepath.Join(t.TempDir(), "state"), dry: true, target: "authorized.test"}
	ok := func(context.Context, string) error { return nil }
	if _, err := selectParams(context.Background(), o, ok, f.cmd); err != nil {
		t.Fatal(err)
	}
	if f.writes != 0 {
		t.Fatal(f.writes)
	}
	if _, err := os.Stat(o.path); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	o.dry = false
	f.inactive = true
	if _, err := selectParams(context.Background(), o, ok, f.cmd); err == nil {
		t.Fatal("inactive")
	}
	if _, err := os.Stat(o.path); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestBatchedFirewallZoneQueries(t *testing.T) {
	d, r, _, f := setup(t)
	d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	d.measure = func(_ context.Context, name string) probe.Result {
		return probe.Result{Name: name, Passed: probe.Samples, Latency: time.Millisecond, Expiry: time.Now().Add(24 * time.Hour)}
	}
	r.hy2 = true
	deployForTest(t, d, r)

	zoneQueries := 0
	orig := d.fw
	d.fw = func(args ...string) (string, int, error) {
		if len(args) == 1 && args[0] == "--get-active-zones" {
			zoneQueries++
		}
		return orig(args...)
	}

	var buf strings.Builder
	if err := d.status(r.path, true, &buf); err != nil {
		t.Fatal(err)
	}
	if zoneQueries != 1 {
		t.Fatalf("status queried active zones %d times for TCP+UDP, want 1", zoneQueries)
	}
	zoneQueries = 0
	if _, err := d.inspectCurrent(r.path, true); err != nil {
		t.Fatal(err)
	}
	if zoneQueries != 1 {
		t.Fatalf("doctor queried active zones %d times for TCP+UDP, want 1", zoneQueries)
	}
	zoneQueries = 0
	s, err := load(r.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.verifyBeforeCommit(filepath.Dir(r.path), s); err != nil {
		t.Fatal(err)
	}
	if zoneQueries != 1 {
		t.Fatalf("verifyBeforeCommit queried active zones %d times for TCP+UDP, want 1", zoneQueries)
	}
	_ = f
}
