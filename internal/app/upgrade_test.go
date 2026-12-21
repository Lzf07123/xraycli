package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"xrayctl/internal/core"
)

// Exercise a version transition without adding a fictitious production pin.
const fixtureVersion = "1.2.3"

func previousDeployment(t *testing.T) (deployment, request, *testManager, *fake, selection) {
	t.Helper()
	d, r, m, f := setup(t)
	deployForTest(t, d, r)
	old, err := load(r.path)
	if err != nil {
		t.Fatal(err)
	}
	old.CoreVersion = fixtureVersion
	if err = save(r.path, asJSON(old)); err != nil {
		t.Fatal(err)
	}
	m.previousUnit = strings.Replace(unitText, corePath, corePrefix+fixtureVersion, 1)
	if err = saveMode(m.unit, []byte(m.previousUnit), 0644); err != nil {
		t.Fatal(err)
	}
	d.service.verifyPrevious = func(version string) error {
		if version != fixtureVersion {
			return errors.New("unexpected core")
		}
		return nil
	}
	return d, request{options: options{path: r.path}}, m, f, old
}

func TestCoreUpgradeIsExplicitAndPreservesRevision(t *testing.T) {
	d, r, m, f, old := previousDeployment(t)
	var out bytes.Buffer
	if err := d.status(r.path, true, &out); err != nil {
		t.Fatal(err)
	}
	var status map[string]any
	if err := json.Unmarshal(out.Bytes(), &status); err != nil || status["version"] != fixtureVersion || status["bundled_version"] != core.Version {
		t.Fatal("status conflated installed and bundled core", err)
	}
	if _, err := d.up(r); err == nil || !strings.Contains(err.Error(), "--upgrade-core") {
		t.Fatal("implicit upgrade", err)
	}
	previous, err := readNode(filepath.Dir(r.path), old.Revision)
	if err != nil {
		t.Fatal(err)
	}
	p := previewForTest(t, d, r, previous)
	if !p.UpgradeCore || p.Before.Version != fixtureVersion || p.After.Version != core.Version ||
		p.Service != "restart" || p.ClientChanged || len(p.Firewall) != 0 || m.starts != 1 {
		t.Fatal("unexpected upgrade preview", p)
	}
	r.upgradeCore = true
	if got := deployForTest(t, d, r); !reflect.DeepEqual(got, previous) {
		t.Fatal("core upgrade changed identity or connection settings")
	}
	current, err := load(r.path)
	if err != nil || current.version() != core.Version || current.Previous != old.Previous || current.Revision != old.Revision {
		t.Fatal("upgrade changed revision history", err)
	}
	if unit, err := managedFile(m.unit); err != nil || unit != unitText {
		t.Fatal("wrong service unit", err)
	}
	deployForTest(t, d, r)
	if m.starts != 2 || f.writes != 2 {
		t.Fatal("unnecessary restart or firewall writes")
	}
}

func TestCoreUpgradeRequiresVerifiedSourceAndExactUnit(t *testing.T) {
	d, r, m, _, _ := previousDeployment(t)
	r.upgradeCore = true
	check := d.service.verifyPrevious
	d.service.verifyPrevious = verifyPreviousCore
	if _, err := d.up(r); err == nil {
		t.Fatal("accepted an unpinned version")
	}
	d.service.verifyPrevious = check
	if err := saveMode(m.unit, []byte(m.previousUnit+"# manual edit\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := d.up(r); err == nil || m.starts != 1 || checkPending(r.path) != nil {
		t.Fatal("replaced an edited unit")
	}
}

func TestCoreUpgradeRestoresOldUnit(t *testing.T) {
	for _, failure := range []string{"daemon-reload", "restart", "interrupted"} {
		t.Run(failure, func(t *testing.T) {
			d, r, m, f, old := previousDeployment(t)
			r.upgradeCore = true
			if failure == "interrupted" {
				// A core-only change has no firewall writes. Interrupt the first
				// query after restarting, before committing selection.json.
				func() {
					defer func() {
						if recover() != "interrupted" {
							t.Fatal("expected interruption")
						}
					}()
					c := d
					c.fw = func(args ...string) (string, int, error) {
						if m.starts > 1 {
							panic("interrupted")
						}
						return f.cmd(args...)
					}
					_, _ = c.up(r)
				}()
				if checkPending(r.path) == nil {
					t.Fatal("missing upgrade journal")
				}
				m.fail = "daemon-reload"
				if err := d.recover(r.path, true); err == nil || checkPending(r.path) == nil {
					t.Fatal("recovery failure discarded journal")
				}
				if err := d.recover(r.path, true); err != nil {
					t.Fatal(err)
				}
			} else {
				m.fail = failure
				if _, err := d.up(r); err == nil {
					t.Fatal("failure ignored")
				}
			}
			if got, err := load(r.path); err != nil || got != old || checkPending(r.path) != nil {
				t.Fatal("state or journal not restored", err)
			}
			if unit, err := os.ReadFile(m.unit); err != nil || string(unit) != m.previousUnit || !m.active || !m.enabled || m.port != old.Port || f.writes != 2 {
				t.Fatal("failed to restore original service", err)
			}
		})
	}
}
