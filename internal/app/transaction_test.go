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
			if op == "install" {
				if _, err := revisionDir(filepath.Dir(r.path), txn.Next.Revision, false); !os.IsNotExist(err) {
					t.Fatal("interrupted first install left credentials", err)
				}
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

func TestFirstInstallCleanupAndRetry(t *testing.T) {
	d, r, m, f := setup(t)
	dir := filepath.Dir(r.path)
	history := testNode(t)
	b, err := history.render()
	if err != nil {
		t.Fatal(err)
	}
	if err := storeNode(dir, history, b); err != nil {
		t.Fatal(err)
	}
	removed := 0
	d.install = func(_ string, before func() error) error { return before() }
	d.discardCore = func(string) error {
		removed++
		if removed == 1 {
			return os.ErrPermission
		}
		return nil
	}
	m.fail = "restart"
	if _, err := d.up(r); err == nil || removed != 1 {
		t.Fatal("cleanup failed without reporting an error")
	}
	txn, err := readTransaction(r.path)
	if err != nil || !txn.Preparing || !txn.NewCore || !txn.NewRevision {
		t.Fatal("missing cleanup record", err)
	}
	if _, err = revisionDir(dir, txn.Next.Revision, false); !os.IsNotExist(err) {
		t.Fatal("failed deployment kept credentials")
	}
	if err := d.recover(r.path, true); err != nil || removed != 2 || checkPending(r.path) != nil {
		t.Fatal("retry depended on a deleted revision", err)
	}
	if err := verifyRevision(dir, history.id(), false); err != nil {
		t.Fatal("removed pre-existing revision", err)
	}
	deployForTest(t, d, r)
	if !m.active || len(f.rules) != 2 || removed != 2 {
		t.Fatal("retry after cleanup failed")
	}
}

func TestInterruptedPreparationProtectsEditedFiles(t *testing.T) {
	d, r, m, _ := setup(t)
	dir := filepath.Dir(r.path)
	n := testNode(t)
	s := selection{Schema: schema, SNI: n.SNI, Target: n.SNI + ":443", Port: n.Port, Zone: n.Zone, Revision: n.id()}
	tx := transaction{Next: s, Preparing: true, NewRevision: true}
	if err := save(r.path+".pending", asJSON(tx)); err != nil {
		t.Fatal(err)
	}
	rev, err := revisionDir(dir, n.id(), true)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(rev, "node.json")
	if err := save(path, []byte("manual edit")); err != nil {
		t.Fatal(err)
	}
	if err := d.recover(r.path, true); err == nil || checkPending(r.path) == nil {
		t.Fatal("discarded modified revision")
	}
	if data, err := readSmall(path); err != nil || data != "manual edit" {
		t.Fatal("edited file changed")
	}
	if err := save(path, asJSON(n)); err != nil {
		t.Fatal(err)
	}
	if err := d.recover(r.path, true); err != nil || m.starts != 0 || checkPending(r.path) != nil {
		t.Fatal("failed to clean verified partial revision", err)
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

func TestRecoverInterruptedForce(t *testing.T) {
	d, r, m, fw := setup(t)
	n := deployForTest(t, d, r)
	dir := filepath.Dir(r.path)
	path := filepath.Join(dir, "server.json")
	old, err := load(r.path)
	if err != nil {
		t.Fatal(err)
	}
	const original = "incomplete automation write"
	if err := save(path, []byte(original)); err != nil {
		t.Fatal(err)
	}
	prior, err := d.service.checkDeployment(dir, old, true)
	if err != nil {
		t.Fatal(err)
	}
	// Stop after the journal is durable, before the server file is replaced.
	func() {
		defer func() {
			if recover() != "interrupted" {
				t.Fatal("expected interruption")
			}
		}()
		_ = d.apply(r.path, old, old, prior, nil, nil, func() error { panic("interrupted") })
	}()
	journal, err := managedFile(r.path + ".pending")
	if err != nil || strings.Contains(journal, original) || strings.Contains(journal, n.Private) {
		t.Fatal("missing journal or leaked server configuration", err)
	}
	r.force = true
	if _, err := d.up(r); err == nil || !strings.Contains(err.Error(), "recover") {
		t.Fatal("force bypassed a pending transaction", err)
	}
	if err := save(path, []byte("unrelated")); err != nil {
		t.Fatal(err)
	}
	if err := d.recover(r.path, true); err == nil || checkPending(r.path) == nil || m.starts != 1 {
		t.Fatal("recovery accepted a third configuration")
	}
	if err := save(path, []byte(original)); err != nil {
		t.Fatal(err)
	}
	if err := d.recover(r.path, true); err != nil || checkPending(r.path) != nil || m.starts != 2 || fw.writes != 2 {
		t.Fatal("force recovery failed", err)
	}
	if _, err := d.service.checkFiles(dir, old); err != nil {
		t.Fatal("recovery did not restore the committed revision", err)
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
	tx := transaction{Next: s, Attempted: []change{{rule{Zone: s.Zone, Port: s.Port}, true}}}
	if err = save(journal, asJSON(tx)); err != nil {
		t.Fatal(err)
	}
	if err = d.recover(r.path, true); err != nil || !m.active || m.starts != 1 || f.writes != 2 {
		t.Fatal("committed deployment undone", err)
	}
	if _, err = os.Stat(journal); !os.IsNotExist(err) {
		t.Fatal("journal not cleared")
	}
	tx.Attempted[0].Rule.UDP = true
	if err = save(journal, asJSON(tx)); err != nil {
		t.Fatal(err)
	}
	if err = d.recover(r.path, true); err == nil {
		t.Fatal("TCP ownership was used to change UDP")
	}
	tx.Attempted[0].Rule.UDP = false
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
