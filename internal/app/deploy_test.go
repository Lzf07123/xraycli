package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type testManager struct {
	unit                    string
	previousUnit            string
	active, enabled, loaded bool
	fail                    string
	starts, port            int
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
		var cfg struct{ Inbounds []struct{ Port int } }
		if json.Unmarshal(data, &cfg) != nil || len(cfg.Inbounds) != 1 || !m.loaded {
			return "", errors.New("invalid unit or config")
		}
		m.port = cfg.Inbounds[0].Port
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
	svc := service{unit: m.unit, ctl: m.ctl, owns: func(pid, port int) bool { return m.active && pid == 38 && m.port == port }, label: func(string) error { return nil }}
	d := deployment{svc, fw.cmd, func(context.Context, string) error { return nil }, func(string) error { return nil }, func(b bundle) error {
		if exe := os.Getenv("XRAY_TEST_EXE"); exe != "" {
			return verifyConfigs(exe, b)
		}
		return nil
	}}
	r := request{options: options{path: filepath.Join(dir, "selection.json"), target: "site.example.com"}, host: "203.0.113.5"}
	return d, r, m, fw
}

func TestDeploymentLifecycle(t *testing.T) {
	d, r, m, f := setup(t)
	r.dry = true
	if _, e := d.up(r); e != nil {
		t.Fatal(e)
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
	if n, e := d.up(r); e != nil || first != n || m.starts != 1 || f.writes != 2 {
		t.Fatal("repeat changed state", e)
	}
	if _, e := selectParams(context.Background(), r.options, d.probe, d.fw); e == nil {
		t.Fatal("select bypassed deployment")
	}
	out := filepath.Join(filepath.Dir(r.path), "user.uri")
	if e = export(r.path, "uri", out); e != nil {
		t.Fatal(e)
	}
	link, _ := os.ReadFile(out)
	if !bytes.HasPrefix(link, []byte("vless://")) || bytes.Contains(link, []byte(first.Private)) {
		t.Fatal("export")
	}
	if e = export(r.path, "json", out); e == nil {
		t.Fatal("overwrote existing export")
	}
	r.rotatePort = true
	next, e := d.up(r)
	if e != nil || next.Port == first.Port || next.Private != first.Private || next.UUID != first.UUID || len(f.rules) != 2 {
		t.Fatal("rotation", e)
	}
	r.rotatePort = false
	r.rollback = true
	n, e := d.up(r)
	if e != nil || n != first || m.port != first.Port || len(f.rules) != 2 {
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

func TestDeployFailures(t *testing.T) {
	for _, where := range []string{"install", "test", "restart", "enable", "firewall"} {
		t.Run(where, func(t *testing.T) {
			d, r, m, f := setup(t)
			switch where {
			case "install":
				d.install = func(string) error { return errors.New("download failed") }
			case "test":
				d.validate = func(bundle) error { return errors.New("bad config") }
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
			if m.active || m.loaded || m.enabled || len(f.rules) != 0 {
				t.Fatal("first deploy rollback")
			}
			for _, p := range []string{r.path, m.unit, filepath.Join(filepath.Dir(r.path), "server.json")} {
				if _, e := os.Stat(p); !errors.Is(e, os.ErrNotExist) {
					t.Fatal(p, e)
				}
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
