package app

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"xrayctl/internal/core"
)

const unitName = "xrayctl.service"
const unitPath = "/etc/systemd/system/" + unitName
const unitText = "[Unit]\nDescription=Xray-core managed by xrayctl\nAfter=network-online.target firewalld.service\nWants=network-online.target\n\n" +
	"[Service]\nType=simple\nDynamicUser=yes\nStandardInput=file:/var/lib/xrayctl/server.json\nExecStart=" + corePath + " run -format json -c stdin:\n" +
	"StandardOutput=journal\nStandardError=journal\nUMask=0077\nNoNewPrivileges=yes\nPrivateTmp=yes\nPrivateDevices=yes\nProtectSystem=strict\nProtectHome=yes\n" +
	"ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\nRestrictNamespaces=yes\nLockPersonality=yes\n" +
	"RestrictAddressFamilies=AF_INET AF_INET6\nSystemCallArchitectures=native\n" +
	"CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n" +
	"Restart=on-failure\nRestartSec=3\nRestartPreventExitStatus=23\nLimitNOFILE=65536\nTimeoutStopSec=15\n\n[Install]\nWantedBy=multi-user.target\n"

type serviceState struct {
	active, enabled, loaded, failed bool
	pid                             int
	overwriteHash                   string // Only the exact server.json seen during --force preflight.
}

type service struct {
	unit           string
	ctl            func(...string) (string, error)
	owns           func(int, int) bool
	ownsUDP        func(int, int) bool
	label          func(string) error
	stable         time.Duration
	verifyPrevious func(string) error
}

func systemService() service {
	return service{unit: unitPath, ctl: func(args ...string) (string, error) {
		return command(45*time.Second, "/usr/bin/systemctl", args...)
	}, owns: ownsSocket, ownsUDP: ownsUDPSocket, label: restoreLabel, stable: 5 * time.Second, verifyPrevious: verifyPreviousCore}
}

func (m service) expectedUnit(s selection) (string, error) {
	if s.Revision == "" {
		return "", nil
	}
	version := s.version()
	if version == core.Version {
		return unitText, nil
	}
	if m.verifyPrevious == nil {
		return "", errors.New("无法验证原核心")
	}
	if err := m.verifyPrevious(version); err != nil {
		return "", err
	}
	return strings.Replace(unitText, corePath, corePrefix+version, 1), nil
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
		s.failed = props["ActiveState"] == "failed"
		return s, nil
	}
	if props["LoadState"] != "loaded" || props["FragmentPath"] != m.unit {
		return s, errors.New("发现冲突或无法加载的 xrayctl.service")
	}
	s.loaded = true
	s.active = props["ActiveState"] == "active"
	s.failed = props["ActiveState"] == "failed"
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
	return ownsTransport(pid, port, "tcp", "0A")
}

func ownsUDPSocket(pid, port int) bool {
	return ownsTransport(pid, port, "udp", "07")
}

func scanProcNetInodes(r io.Reader, portSuffix, state string, targets map[string]struct{}) {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.Contains(line, portSuffix) {
			continue
		}
		f := strings.Fields(line)
		if len(f) > 9 && f[3] == state && strings.HasSuffix(f[1], portSuffix) {
			targets["socket:["+f[9]+"]"] = struct{}{}
		}
	}
}

func ownsTransport(pid, port int, protocol, state string) bool {
	if pid <= 1 || port < 1 || port > 65535 {
		return false
	}
	portSuffix := fmt.Sprintf(":%04X", port)
	targets := make(map[string]struct{}, 2)
	for _, file := range []string{"/proc/net/" + protocol, "/proc/net/" + protocol + "6"} {
		f, err := os.Open(file)
		if err != nil {
			continue
		}
		scanProcNetInodes(f, portSuffix, state, targets)
		f.Close()
	}
	if len(targets) == 0 {
		return false
	}
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		link, err := os.Readlink(filepath.Join(dir, entry.Name()))
		if err == nil {
			if _, ok := targets[link]; ok {
				return true
			}
		}
	}
	return false
}

// Only an uninterrupted listener already checked before deployment can skip
// the startup window. A new PID or a missed observation requires the full wait.
func (m service) listening(pid int, want selection) bool {
	return m.owns(pid, want.Port) && (want.UDPPort == 0 || m.ownsUDP(pid, want.UDPPort))
}

func (m service) healthy(want selection, runningPID int) error {
	var pid int
	var since time.Time
	deadline := time.Now().Add(m.stable + 5*time.Second)
	for {
		s, err := m.inspect()
		if err != nil {
			return err
		}
		if s.active && m.listening(s.pid, want) {
			if runningPID > 1 && s.pid == runningPID {
				return nil
			}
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
		runningPID = 0
		if time.Now().After(deadline) {
			ports := fmt.Sprintf("%d/TCP", want.Port)
			if want.UDPPort != 0 {
				ports += fmt.Sprintf(" 和 %d/UDP", want.UDPPort)
			}
			return fmt.Errorf("主进程未稳定监听 %s，请查看 journalctl -u %s", ports, unitName)
		}
		time.Sleep(400 * time.Millisecond)
	}
}

func (m service) checkFiles(dir string, old selection) (serviceState, error) {
	return m.checkDeployment(dir, old, false)
}

func (m service) checkDeployment(dir string, old selection, force bool) (serviceState, error) {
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
	want, e := m.expectedUnit(old)
	if e != nil {
		return s, e
	}
	text, e := managedFile(m.unit)
	if e != nil || text != want || !s.loaded {
		return s, errors.New("托管服务文件缺失或已被修改，未覆盖")
	}
	expected, e := revisionConfig(dir, old)
	if e != nil {
		return s, e
	}
	actual, e := privateManagedFile(server)
	if e != nil {
		return s, fmt.Errorf("无法读取服务端配置，未覆盖，%w", e)
	}
	if actual != expected {
		if !force {
			return s, errors.New("服务端配置已被改动，未覆盖，可用 plan --force 预览覆盖")
		}
		if err := verifyRevision(dir, old.Revision, false); err != nil {
			return s, fmt.Errorf("当前修订校验失败，未覆盖服务端配置，%w", err)
		}
		s.overwriteHash = core.Digest([]byte(actual))
	}
	return s, nil
}

func (m service) activate(dir string, prior serviceState, next selection, b bundle, upgrade, repairListener bool, runningPID int) (err error) {
	server := filepath.Join(dir, "server.json")
	var original string
	if prior.loaded {
		original, err = privateManagedFile(server)
		if err != nil {
			return err
		}
	}
	if prior.overwriteHash != "" {
		if core.Digest([]byte(original)) != prior.overwriteHash {
			return errors.New("预检后服务端配置再次变动，未覆盖")
		}
		fmt.Fprintln(os.Stderr, "--force 将覆盖已改动的 server.json 并重启 "+unitName)
	}
	changed := prior.overwriteHash != "" || string(b.server) != original
	if changed {
		if err = save(server, b.server); err != nil {
			return err
		}
	}
	if !prior.loaded || upgrade {
		if err = saveMode(m.unit, []byte(unitText), 0644); err != nil {
			return err
		}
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
	if changed || !prior.active || upgrade || repairListener {
		if err = m.run("restart"); err != nil {
			return err
		}
		runningPID = 0
	}
	if err = m.healthy(next, runningPID); err != nil {
		return err
	}
	if !prior.enabled {
		if err = m.run("enable"); err != nil {
			return err
		}
	}
	after, e := m.inspect()
	if e != nil {
		return e
	}
	return m.checkRunning(after, next)
}

func (m service) checkRunning(s serviceState, want selection) error {
	err := s.healthError(want.Port, s.active && m.owns(s.pid, want.Port))
	if want.UDPPort != 0 && s.active && !m.ownsUDP(s.pid, want.UDPPort) {
		err = errors.Join(err, fmt.Errorf("%s 主进程未监听 %d/UDP", unitName, want.UDPPort))
	}
	return err
}

func (s serviceState) healthError(port int, listening bool) error {
	var err error
	if !s.active {
		err = fmt.Errorf("%s 未运行，请查看 journalctl -u %s", unitName, unitName)
	} else if !listening {
		err = fmt.Errorf("%s 主进程未监听 %d/TCP", unitName, port)
	}
	if !s.enabled {
		err = errors.Join(err, fmt.Errorf("%s 未启用开机启动", unitName))
	}
	return err
}

// Only files checked by checkFiles, checkTeardown or restore may be removed here.
func (m service) remove(dir string, state serviceState) error {
	server := filepath.Join(dir, "server.json")
	if state.overwriteHash != "" {
		actual, err := privateManagedFile(server)
		if err != nil {
			return fmt.Errorf("无法重新校验服务端配置，未删除，%w", err)
		}
		if core.Digest([]byte(actual)) != state.overwriteHash {
			return errors.New("预检后服务端配置再次变动，未删除")
		}
	}
	if state.loaded {
		if err := m.run("stop"); err != nil {
			return err
		}
		if state.enabled {
			if err := m.run("disable"); err != nil {
				return err
			}
		}
	}
	if err := removeFile(m.unit); err != nil {
		return err
	}
	if err := m.run("daemon-reload"); err != nil {
		return err
	}
	if state.failed {
		_ = m.run("reset-failed")
	}
	s, err := m.inspect()
	if err != nil {
		return err
	}
	if s.loaded || s.active || s.pid > 0 {
		return errors.New("服务未完全卸载")
	}
	return removeFile(server)
}

func (m service) portsReleased(prior serviceState, s selection) bool {
	if prior.pid <= 1 {
		return true
	}
	if s.Port != 0 && m.owns != nil && m.owns(prior.pid, s.Port) {
		return false
	}
	if s.UDPPort != 0 && m.ownsUDP != nil && m.ownsUDP(prior.pid, s.UDPPort) {
		return false
	}
	return true
}

func (m service) checkTeardown(dir string, t transaction, force bool) (serviceState, error) {
	oldUnit, err := m.expectedUnit(t.Old)
	if err != nil {
		return serviceState{}, err
	}
	nextUnit, err := m.expectedUnit(t.Next)
	if err != nil {
		return serviceState{}, err
	}
	priorCfg, err := revisionConfig(dir, t.Old)
	if err != nil {
		return serviceState{}, err
	}
	var nextCfg string
	if t.Next.Revision != "" {
		nextCfg, err = revisionConfig(dir, t.Next)
		if err != nil && !(t.NewRevision && os.IsNotExist(err)) {
			return serviceState{}, err
		}
	}
	state, err := m.inspect()
	if err != nil {
		return serviceState{}, err
	}
	unit, err := managedFile(m.unit)
	missingUnit := os.IsNotExist(err)
	if !missingUnit && (err != nil || unit == "" || (unit != oldUnit && unit != nextUnit)) {
		return serviceState{}, errors.New("服务文件与恢复记录不符，拒绝清理")
	}
	if missingUnit && (state.loaded || state.active) {
		return serviceState{}, errors.New("托管服务状态与单元文件不一致，拒绝清理")
	}
	server := filepath.Join(dir, "server.json")
	current, err := privateManagedFile(server)
	if !os.IsNotExist(err) {
		if err != nil {
			return serviceState{}, fmt.Errorf("无法读取服务端配置，拒绝清理，%w", err)
		}
		known := current != "" && (current == priorCfg || current == nextCfg)
		if t.OverwriteHash != "" && core.Digest([]byte(current)) == t.OverwriteHash {
			known = true
		}
		if !known {
			if !force {
				return serviceState{}, errors.New("服务端配置与恢复记录不符，拒绝清理，可用 --force 预览强制清理")
			}
			state.overwriteHash = core.Digest([]byte(current))
		}
	}
	return state, nil
}

func revisionConfig(dir string, s selection) (string, error) {
	if s.Revision == "" {
		return "", nil
	}
	n, err := readNode(dir, s.Revision)
	if err != nil {
		return "", err
	}
	if s.Port != n.Port || s.UDPPort != n.udpPort() || s.SNI != n.SNI || s.Zone != n.Zone {
		return "", errors.New("修订与选参状态不一致")
	}
	b, err := n.render()
	return string(b.server), err
}

// Recovery can run more than once. Never overwrite a third configuration.
func (m service) restore(dir string, t transaction) error {
	oldUnit, err := m.expectedUnit(t.Old)
	if err != nil {
		return err
	}
	nextUnit, err := m.expectedUnit(t.Next)
	if err != nil {
		return err
	}
	prior, err := revisionConfig(dir, t.Old)
	if err != nil {
		return err
	}
	next, err := revisionConfig(dir, t.Next)
	if err != nil {
		return err
	}
	state, err := m.inspect()
	if err != nil {
		return err
	}
	unit, err := managedFile(m.unit)
	missing := os.IsNotExist(err)
	if !missing && (err != nil || unit == "" || (unit != oldUnit && unit != nextUnit)) {
		return errors.New("服务文件与恢复记录不符")
	}
	server := filepath.Join(dir, "server.json")
	current, err := privateManagedFile(server)
	// A forced deployment can stop after journaling but before the atomic rename.
	known := current != "" && (current == prior || current == next)
	if t.OverwriteHash != "" && core.Digest([]byte(current)) == t.OverwriteHash {
		known = true
	}
	if !os.IsNotExist(err) && (err != nil || !known) {
		return errors.New("服务端配置与恢复记录不符")
	}
	if t.Old.Revision == "" {
		return m.remove(dir, state)
	}
	if current != prior {
		if err = save(server, []byte(prior)); err != nil {
			return err
		}
	}
	if missing || unit != oldUnit {
		if err = saveMode(m.unit, []byte(oldUnit), 0644); err != nil {
			return err
		}
	}
	// A retry may see a restored file before systemd has reloaded that file.
	upgrade := nextUnit != "" && oldUnit != nextUnit
	if missing || !state.loaded || upgrade {
		if err = m.label(m.unit); err != nil {
			return err
		}
		if err = m.run("daemon-reload"); err != nil {
			return err
		}
		state, err = m.inspect()
		if err != nil {
			return err
		}
	}
	if state.enabled != t.Enabled {
		action := "disable"
		if t.Enabled {
			action = "enable"
		}
		if err = m.run(action); err != nil {
			return err
		}
	}
	if !t.Active {
		if err = m.run("stop"); err != nil {
			return err
		}
	} else {
		if prior != next || t.OverwriteHash != "" || upgrade || !state.active || !m.listening(state.pid, t.Old) {
			if err = m.run("restart"); err != nil {
				return err
			}
		}
		if err = m.healthy(t.Old, 0); err != nil {
			return err
		}
	}
	restored, err := m.checkFiles(dir, t.Old)
	if err != nil {
		return err
	}
	if restored.active != t.Active || restored.enabled != t.Enabled {
		return errors.New("未能恢复原服务状态")
	}
	return nil
}
