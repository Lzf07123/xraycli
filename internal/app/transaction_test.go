package app

import (
	"bytes"
	"context"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Interrupt immediately after a successful external write. No error is returned
// to apply, so the next invocation must rely on the on-disk journal alone.
func interruptWrite(t *testing.T, d deployment, run func(deployment) error) {
	t.Helper()
	original := d.fw
	d.fw = func(args ...string) (string, int, error) {
		out, rc, err := original(args...)
		if err == nil && rc == 0 && len(args) >= 2 && (strings.HasPrefix(args[1], "--remove-port=") || strings.HasPrefix(args[1], "--add-port=")) {
			panic("interrupted")
		}
		return out, rc, err
	}
	defer func() {
		if v := recover(); v != "interrupted" {
			t.Fatalf("expected interruption, got %v", v)
		}
	}()
	if err := run(d); err != nil {
		t.Fatal(err)
	}
	t.Fatal("no external write")
}

func TestRecoverInterruptedWrites(t *testing.T) {
	for _, op := range []string{"install", "update", "uninstall", "select"} {
		t.Run(op, func(t *testing.T) {
			d, r, m, f := setup(t)
			if op == "update" || op == "uninstall" {
				deployForTest(t, d, r)
			}
			before := maps.Clone(f.rules)
			old, err := load(r.path)
			if err != nil {
				t.Fatal(err)
			}
			interruptWrite(t, d, func(c deployment) error {
				switch op {
				case "select":
					_, err := selectParams(context.Background(), r.options, c.probe, c.fw)
					return err
				case "uninstall":
					return c.uninstall(r.path, true, false)
				case "update":
					r.rotatePort = true
				}
				_, err := c.up(r)
				return err
			})
			txn, err := readTransaction(r.path)
			if err != nil || len(txn.Attempted) != 1 {
				t.Fatal("missing write-ahead record", err)
			}
			if _, err := d.up(r); err == nil {
				t.Fatal("overwrote pending transaction")
			}
			if err := d.prune(r.path, true, true); err == nil {
				t.Fatal("pruned during pending transaction")
			}
			partial := maps.Clone(f.rules)
			starts := m.starts
			if err = d.recover(r.path, false); err != nil || !maps.Equal(partial, f.rules) || starts != m.starts {
				t.Fatal("preview changed state", err)
			}
			if err = d.recover(r.path, true); err != nil {
				t.Fatal(err)
			}
			if err = d.recover(r.path, true); err != nil {
				t.Fatal("retry", err)
			}
			restored, err := load(r.path)
			if err != nil || old != restored || !maps.Equal(before, f.rules) {
				t.Fatal("rollback mismatch", err)
			}
			if old.Revision != "" {
				if err := d.status(r.path, true, &bytes.Buffer{}); err != nil {
					t.Fatal(err)
				}
			} else if m.active || m.enabled || m.loaded {
				t.Fatal("left a service")
			}
		})
	}
}

func TestCommitRechecksDeployment(t *testing.T) {
	for _, tc := range []struct {
		name   string
		update bool
		change func(*testManager, *fake)
	}{
		{"install/stopped", false, func(m *testManager, _ *fake) { m.active = false }},
		{"update/stopped", true, func(m *testManager, _ *fake) { m.active = false }},
		{"update/disabled", true, func(m *testManager, _ *fake) { m.enabled = false }},
		{"update/lost-listener", true, func(m *testManager, _ *fake) { m.port = 0 }},
		{"install/inactive-zone", false, func(_ *testManager, f *fake) { f.zones = "work" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, r, m, f := setup(t)
			if tc.update {
				deployForTest(t, d, r)
				r.rotatePort = true
			}
			old, err := load(r.path)
			if err != nil {
				t.Fatal(err)
			}
			rules := maps.Clone(f.rules)
			// Change host state after activation, while the new rules are being added.
			changed := false
			d.fw = func(args ...string) (string, int, error) {
				out, rc, err := f.cmd(args...)
				if !changed && err == nil && rc == 0 && len(args) > 1 && strings.HasPrefix(args[1], "--add-port=") {
					changed = true
					tc.change(m, f)
				}
				return out, rc, err
			}
			if _, err := d.up(r); !changed || err == nil {
				t.Fatal("deployment must fail after host state changes", err)
			}
			got, err := load(r.path)
			if err != nil || got != old || !maps.Equal(rules, f.rules) || checkPending(r.path) != nil {
				t.Fatal("incomplete rollback", err)
			}
			if tc.update {
				if err := d.status(r.path, true, &bytes.Buffer{}); err != nil {
					t.Fatal("old deployment is unhealthy", err)
				}
			} else if m.active || m.enabled || m.loaded {
				t.Fatal("left a service after failed install")
			}
		})
	}
}

func TestSelectRechecksZoneBeforeCommit(t *testing.T) {
	d, r, _, f := setup(t)
	d.fw = func(args ...string) (string, int, error) {
		out, rc, err := f.cmd(args...)
		if f.writes > 0 {
			f.zones = ""
		}
		return out, rc, err
	}
	if _, err := selectParams(context.Background(), r.options, d.probe, d.fw); err == nil {
		t.Fatal("committed selection without an active zone")
	}
	if _, err := os.Stat(r.path); !os.IsNotExist(err) || f.writes == 0 || len(f.rules) != 0 || checkPending(r.path) != nil {
		t.Fatal("selection not rolled back", err)
	}
}

func TestRecoveryRefusesModifiedConfigAndRetries(t *testing.T) {
	d, r, m, f := setup(t)
	n := deployForTest(t, d, r)
	r.rotatePort = true
	interruptWrite(t, d, func(c deployment) error { _, err := c.up(r); return err })
	path := filepath.Join(filepath.Dir(r.path), "server.json")
	next, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = save(path, []byte("other")); err != nil {
		t.Fatal(err)
	}
	if err = d.recover(r.path, true); err == nil {
		t.Fatal("overwrote manual changes")
	}
	if got, _ := readSmall(path); got != "other" {
		t.Fatal("lost foreign config")
	}
	if err = save(path, next); err != nil {
		t.Fatal(err)
	}
	m.fail = "restart"
	if err = d.recover(r.path, true); err == nil {
		t.Fatal("failed restore not reported")
	}
	if err = d.recover(r.path, true); err != nil || m.port != n.Port || len(f.rules) != 2 {
		t.Fatal("retry failed", err)
	}
}

func TestRecoveryAfterCommit(t *testing.T) {
	d, r, m, f := setup(t)
	deployForTest(t, d, r)
	s, err := load(r.path)
	if err != nil {
		t.Fatal(err)
	}
	journal := r.path + ".pending"
	tx := transaction{Next: s, Attempted: []change{{rule{s.Zone, s.Port, false}, true}}}
	if err = save(journal, asJSON(tx)); err != nil {
		t.Fatal(err)
	}
	if err = d.recover(r.path, true); err != nil || !m.active || m.starts != 1 || f.writes != 2 {
		t.Fatal("committed deployment undone", err)
	}
	if _, err = os.Stat(journal); !os.IsNotExist(err) {
		t.Fatal("journal not cleared")
	}
	tx.Attempted[0].Rule.Zone = "foreign"
	if err = save(journal, asJSON(tx)); err != nil {
		t.Fatal(err)
	}
	if err = d.recover(r.path, true); err == nil {
		t.Fatal("accepted unexpected rule")
	}
	if err = save(journal, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err = d.recover(r.path, true); err == nil {
		t.Fatal("accepted invalid journal")
	}
}

func TestLockExclusion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	unlock, err := begin(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := begin(path, false); err == nil {
		second()
		t.Fatal("concurrent writer")
	}
	unlock()
	again, err := begin(path, false)
	if err != nil {
		t.Fatal(err)
	}
	again()
}
