package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const unitName = "xrayctl.service"
const unitPath = "/etc/systemd/system/" + unitName
const unitText = "[Unit]\nDescription=Xray-core managed by xrayctl\nAfter=network-online.target firewalld.service\nWants=network-online.target\n\n" +
	"[Service]\nType=simple\nDynamicUser=yes\nStandardInput=file:/var/lib/xrayctl/server.json\nExecStart=" + corePath + " run -format json -c stdin:\n" +
	"StandardOutput=journal\nStandardError=journal\nUMask=0077\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\nProtectHome=yes\n" +
	"CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n" +
	"Restart=on-failure\nRestartSec=3\nRestartPreventExitStatus=23\nLimitNOFILE=65536\nTimeoutStopSec=15\n\n[Install]\nWantedBy=multi-user.target\n"

type serviceState struct {
	active, enabled, loaded bool
	pid                     int
}

type service struct {
	unit   string
	ctl    func(...string) (string, error)
	owns   func(int, int) bool
	label  func(string) error
	stable time.Duration
}

func systemService() service {
	return service{unitPath, func(args ...string) (string, error) {
		return command(45*time.Second, "/usr/bin/systemctl", args...)
	}, ownsSocket, restoreLabel, 5 * time.Second}
}

func (m service) inspect() (serviceState, error) {
	var s serviceState
	data, e := m.ctl("show", "--property=LoadState,ActiveState,UnitFileState,FragmentPath,DropInPaths,MainPID", unitName)
	if e != nil {
		return s, e
	}
	props := map[string]string{}
	for _, line := range strings.Split(data, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			props[k] = v
		}
	}
	for _, override := range strings.Fields(props["DropInPaths"]) {
		// RHEL derivatives can ship distribution-wide service defaults.
		if filepath.Dir(override) != "/usr/lib/systemd/system/service.d" {
			return s, errors.New("发现额外 systemd 覆盖配置，停止接管")
		}
	}
	if props["LoadState"] == "not-found" {
		return s, nil
	}
	if props["LoadState"] != "loaded" || props["FragmentPath"] != m.unit {
		return s, errors.New("发现冲突或无法加载的 xrayctl.service")
	}
	s.loaded = true
	s.active = props["ActiveState"] == "active"
	s.enabled = props["UnitFileState"] == "enabled"
	s.pid, _ = strconv.Atoi(props["MainPID"])
	return s, nil
}

func (m service) run(action string) error {
	if action == "daemon-reload" {
		_, e := m.ctl(action)
		return e
	}
	_, e := m.ctl(action, unitName)
	return e
}

// A successful TCP connect could be another daemon. Match the listening
// socket inode to the exact systemd MainPID without touching the network.
func ownsSocket(pid, port int) bool {
	if pid <= 1 {
		return false
	}
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	targets := map[string]bool{}
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) > 9 && f[3] == "0A" && strings.HasSuffix(f[1], fmt.Sprintf(":%04X", port)) {
				targets["socket:["+f[9]+"]"] = true
			}
		}
	}
	for _, entry := range entries {
		link, err := os.Readlink(filepath.Join(dir, entry.Name()))
		if err == nil && targets[link] {
			return true
		}
	}
	return false
}

func (m service) healthy(port int) error {
	var pid int
	var since time.Time
	deadline := time.Now().Add(m.stable + 5*time.Second)
	for {
		s, err := m.inspect()
		if err != nil {
			return err
		}
		if s.active && m.owns(s.pid, port) {
			if s.pid != pid {
				pid = s.pid
				since = time.Now()
			}
			if time.Since(since) >= m.stable {
				return nil
			}
		} else {
			pid = 0
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("主进程未稳定监听 %d/TCP，请查看 journalctl -u %s", port, unitName)
		}
		time.Sleep(400 * time.Millisecond)
	}
}

func (m service) checkFiles(dir string, old selection) (serviceState, error) {
	s, e := m.inspect()
	if e != nil {
		return s, e
	}
	server := filepath.Join(dir, "server.json")
	if old.Revision == "" {
		if s.loaded || s.active {
			return s, errors.New("已有同名 systemd 服务，拒绝接管")
		}
		for _, path := range []string{m.unit, server} {
			if _, e := os.Lstat(path); !os.IsNotExist(e) {
				return s, fmt.Errorf("拒绝覆盖已有文件 %s", path)
			}
		}
		return s, nil
	}
	text, e := readSmall(m.unit)
	if e != nil || text != unitText || !s.loaded {
		return s, errors.New("托管服务文件缺失或已被修改，未覆盖")
	}
	n, e := readNode(dir, old.Revision)
	if e != nil {
		return s, e
	}
	if old.Port != n.Port || old.SNI != n.SNI || old.Zone != n.Zone {
		return s, errors.New("修订与选参状态不一致")
	}
	b, e := n.render()
	if e != nil {
		return s, e
	}
	actual, e := readSmall(server)
	if e != nil || actual != string(b.server) {
		return s, errors.New("服务端配置已被改动，未覆盖")
	}
	return s, nil
}

// The caller holds the same state lock as select. Firewall changes are
// verified and committed last. A failed commit also undoes the service.
func (m service) activate(path string, prior serviceState, old, next selection, b bundle, fw firewallCmd) (err error) {
	server := filepath.Join(filepath.Dir(path), "server.json")
	var original string
	if prior.loaded {
		original, err = readSmall(server)
		if err != nil {
			return err
		}
	}
	changed := string(b.server) != original
	installed, wrote, started, enabled := false, false, false, false
	defer func() {
		if err == nil {
			return
		}
		var undo error
		if started && !prior.active {
			undo = errors.Join(undo, m.run("stop"))
		}
		if enabled {
			undo = errors.Join(undo, m.run("disable"))
		}
		if wrote {
			if prior.loaded {
				undo = errors.Join(undo, save(server, []byte(original)))
			} else {
				undo = errors.Join(undo, os.Remove(server))
			}
		}
		if installed {
			undo = errors.Join(undo, os.Remove(m.unit), m.run("daemon-reload"))
		}
		if started && prior.active {
			if restored, e := readSmall(server); e == nil && restored == original {
				e = m.run("restart")
				if e == nil {
					e = m.healthy(old.Port)
				}
				undo = errors.Join(undo, e)
			} else {
				undo = errors.Join(undo, errors.New("旧配置还原失败，已停止本次启动的服务"), m.run("stop"))
			}
		}
		if undo != nil {
			err = errors.Join(err, fmt.Errorf("服务回滚未完成 %w", undo))
		}
	}()
	if changed {
		if err = save(server, b.server); err != nil {
			return err
		}
		wrote = true
	}
	if !prior.loaded {
		if err = saveMode(m.unit, []byte(unitText), 0644); err != nil {
			return err
		}
		installed = true
		if err = m.label(m.unit); err != nil {
			return err
		}
		if err = m.run("daemon-reload"); err != nil {
			return err
		}
		state, e := m.inspect()
		if e != nil {
			return e
		}
		if !state.loaded {
			return errors.New("systemd 加载失败")
		}
	}
	if changed || !prior.active {
		started = true
		if err = m.run("restart"); err != nil {
			return err
		}
	}
	if err = m.healthy(next.Port); err != nil {
		return err
	}
	if !prior.enabled {
		enabled = true
		if err = m.run("enable"); err != nil {
			return err
		}
	}
	after, e := m.inspect()
	if e != nil {
		return e
	}
	if !after.enabled || !after.active || !m.owns(after.pid, next.Port) {
		return errors.New("开机启动或监听检查失败")
	}
	return fw.reconcile(old, next, false, func(final selection) error {
		if old == final {
			return nil
		}
		return save(path, asJSON(final))
	})
}
