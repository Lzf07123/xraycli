package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"xrayctl/internal/core"
	"xrayctl/internal/mesh"
)

const (
	meshUserName      = "_xrayctl-mesh"
	meshAgentUnit     = "xrayctl-mesh.service"
	meshIssuerSocket  = "xrayctl-mesh-issuer.socket"
	meshIssuerService = "xrayctl-mesh-issuer.service"
	meshSyncService   = "xrayctl-sync.service"
	meshSyncPath      = "xrayctl-sync.path"
	meshSyncTimer     = "xrayctl-sync.timer"
	xrayctlBinPath    = "/usr/local/bin/xrayctl"
)

const meshAgentUnitText = `[Unit]
Description=xrayctl mesh control-plane and heartbeat agent
After=network-online.target xrayctl.service
Wants=network-online.target

[Service]
Type=simple
User=` + meshUserName + `
Group=` + meshUserName + `
ExecStart=` + xrayctlBinPath + ` mesh _agent
StandardOutput=journal
StandardError=journal
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
LockPersonality=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/lib/xrayctl/mesh/agent /var/lib/xrayctl/mesh/events.jsonl
Restart=on-failure
RestartSec=5
TimeoutStopSec=15

[Install]
WantedBy=multi-user.target
`

const meshIssuerSocketText = `[Unit]
Description=xrayctl mesh on-demand root certificate issuer socket

[Socket]
ExecStartPre=/usr/bin/install -d -o root -g ` + meshUserName + ` -m 0750 /run/xrayctl-mesh
ListenStream=/run/xrayctl-mesh/issuer.sock
SocketMode=0660
SocketUser=root
SocketGroup=` + meshUserName + `
DirectoryMode=0750

[Install]
WantedBy=sockets.target
`

const meshIssuerServiceText = `[Unit]
Description=xrayctl mesh on-demand root certificate issuer
Requires=xrayctl-mesh-issuer.socket

[Service]
Type=simple
ExecStart=` + xrayctlBinPath + ` mesh _issuer --idle-timeout 30s
StandardOutput=journal
StandardError=journal
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
LockPersonality=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX
ReadWritePaths=/var/lib/xrayctl/mesh /run/xrayctl-mesh
TimeoutStopSec=10
`

const meshSyncServiceText = `[Unit]
Description=xrayctl mesh local reconciler and Sub-Store publisher
After=network-online.target xrayctl.service

[Service]
Type=oneshot
ExecStart=` + xrayctlBinPath + ` upstream sync --apply --internal
StandardOutput=journal
StandardError=journal
UMask=0077
PrivateTmp=yes
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
TimeoutStartSec=300
`

const meshSyncPathText = `[Unit]
Description=Watch xrayctl mesh spec sync trigger

[Path]
PathChanged=/var/lib/xrayctl/mesh/agent/sync.trigger
Unit=xrayctl-sync.service

[Install]
WantedBy=multi-user.target
`

const meshSyncTimerText = `[Unit]
Description=Periodic fallback reconciliation for xrayctl mesh

[Timer]
OnBootSec=1m
OnUnitActiveSec=2m
Unit=xrayctl-sync.service

[Install]
WantedBy=timers.target
`

var allMeshUnits = []string{
	meshAgentUnit,
	meshIssuerSocket,
	meshIssuerService,
	meshSyncService,
	meshSyncPath,
	meshSyncTimer,
}

type meshUnitState struct {
	Name    string `json:"name"`
	Loaded  bool   `json:"loaded"`
	Active  bool   `json:"active"`
	Enabled bool   `json:"enabled"`
}

type meshSystemd struct {
	unitDir string
	ctl     func(...string) (string, error)
	label   func(string) error
}

func defaultMeshSystemd() meshSystemd {
	return meshSystemd{
		unitDir: "/etc/systemd/system",
		ctl: func(args ...string) (string, error) {
			return command(30*time.Second, "/usr/bin/systemctl", args...)
		},
		label: restoreLabel,
	}
}

func (m meshSystemd) unitPath(name string) string {
	dir := m.unitDir
	if dir == "" {
		dir = "/etc/systemd/system"
	}
	return filepath.Join(dir, name)
}

func (m meshSystemd) inspectUnit(name string) meshUnitState {
	st := meshUnitState{Name: name}
	if m.ctl == nil {
		return st
	}
	out, err := m.ctl("show", "--property=LoadState,ActiveState,UnitFileState", name)
	if err != nil {
		return st
	}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "LoadState":
			st.Loaded = v == "loaded"
		case "ActiveState":
			st.Active = v == "active" || v == "listening"
		case "UnitFileState":
			st.Enabled = v == "enabled" || v == "static"
		}
	}
	return st
}

func (m meshSystemd) installUnits(isControlPlane bool) error {
	if m.ctl == nil {
		return nil
	}
	files := map[string]string{
		meshAgentUnit:   meshAgentUnitText,
		meshSyncService: meshSyncServiceText,
		meshSyncPath:    meshSyncPathText,
		meshSyncTimer:   meshSyncTimerText,
	}
	enableUnits := []string{meshAgentUnit, meshSyncPath, meshSyncTimer}
	if isControlPlane {
		files[meshIssuerSocket] = meshIssuerSocketText
		files[meshIssuerService] = meshIssuerServiceText
		enableUnits = append([]string{meshIssuerSocket}, enableUnits...)
	}
	for name, content := range files {
		p := m.unitPath(name)
		if err := saveMode(p, []byte(content), 0644); err != nil {
			return err
		}
		if m.label != nil {
			_ = m.label(p)
		}
	}
	if m.label != nil {
		if _, err := os.Stat(xrayctlBinPath); err == nil {
			_ = m.label(xrayctlBinPath)
		}
	}
	if _, err := m.ctl("daemon-reload"); err != nil {
		return err
	}
	if isControlPlane {
		// enable --now alone leaves an already active socket on the old
		// directory permissions and may retain an old issuer process.
		if _, err := m.ctl("stop", meshIssuerService); err != nil {
			return err
		}
		if _, err := m.ctl("restart", meshIssuerSocket); err != nil {
			return err
		}
	}
	for _, u := range enableUnits {
		if _, err := m.ctl("enable", "--now", u); err != nil {
			return fmt.Errorf("启用 %s 失败，%w", u, err)
		}
	}
	if isControlPlane {
		if _, err := os.Stat(mesh.DefaultIssuerSocket); err != nil {
			return fmt.Errorf("控制面签发器 Socket 不可用，%w", err)
		}
	}
	if _, err := m.ctl("restart", meshAgentUnit); err != nil {
		return fmt.Errorf("重启 %s 失败，%w", meshAgentUnit, err)
	}
	return nil
}

func (m meshSystemd) stopAgent() error {
	if m.ctl == nil {
		return nil
	}
	_, err := m.ctl("stop", meshAgentUnit)
	return err
}

func (m meshSystemd) startAgent() error {
	if m.ctl == nil {
		return nil
	}
	_, err := m.ctl("start", meshAgentUnit)
	return err
}

func (m meshSystemd) removeUnits() ([]string, error) {
	var removed []string
	var errs error
	reloaded := false
	for _, name := range allMeshUnits {
		p := m.unitPath(name)
		info, statErr := os.Lstat(p)
		st := m.inspectUnit(name)
		if os.IsNotExist(statErr) && !st.Loaded && !st.Active {
			continue
		}
		if statErr == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
			errs = errors.Join(errs, fmt.Errorf("拒绝删除非普通单元文件 %s", p))
			continue
		}
		if m.ctl != nil && (st.Loaded || st.Active || st.Enabled) {
			if _, err := m.ctl("stop", name); err != nil {
				after := m.inspectUnit(name)
				if after.Active {
					errs = errors.Join(errs, fmt.Errorf("停止集群单元 %s 失败，%w", name, err))
				}
			}
			if _, err := m.ctl("disable", name); err != nil {
				after := m.inspectUnit(name)
				if after.Enabled {
					errs = errors.Join(errs, fmt.Errorf("禁用集群单元 %s 失败，%w", name, err))
				}
			}
		}
		if statErr == nil {
			if err := removeFile(p); err != nil {
				errs = errors.Join(errs, err)
			} else {
				removed = append(removed, p)
				reloaded = true
			}
		}
	}
	if reloaded && m.ctl != nil {
		if _, err := m.ctl("daemon-reload"); err != nil {
			errs = errors.Join(errs, fmt.Errorf("执行 systemctl daemon-reload 失败，%w", err))
		}
		_, _ = m.ctl("reset-failed")
	}
	// Post-removal verification: ensure no managed unit files or active mesh units remain.
	for _, name := range allMeshUnits {
		p := m.unitPath(name)
		if _, statErr := os.Lstat(p); statErr == nil {
			errs = errors.Join(errs, fmt.Errorf("集群单元文件 %s 卸载后仍残留", p))
		}
		if m.ctl != nil {
			if after := m.inspectUnit(name); after.Active {
				errs = errors.Join(errs, fmt.Errorf("集群单元 %s 卸载后仍在运行", name))
			}
		}
	}
	return removed, errs
}

func ensureMeshUserAndDirs(meshDir string) error {
	agentDir := filepath.Join(meshDir, "agent")
	if err := os.MkdirAll(agentDir, 0750); err != nil {
		return err
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil
	}
	if _, err := user.Lookup(meshUserName); err != nil {
		// Create unprivileged system user _xrayctl-mesh.
		if _, cmdErr := command(15*time.Second, "/usr/sbin/useradd", "--system", "--no-create-home", "--shell", "/sbin/nologin", "--user-group", meshUserName); cmdErr != nil {
			if _, lookupErr := user.Lookup(meshUserName); lookupErr != nil {
				return fmt.Errorf("创建低权限系统用户 %s 失败，%w", meshUserName, cmdErr)
			}
		}
	}
	return fixMeshOwnership(meshDir)
}

// fixMeshOwnership enforces least-privilege ownership and permissions across
// /var/lib/xrayctl and /var/lib/xrayctl/mesh so the unprivileged _xrayctl-mesh
// daemon can traverse into mesh/agent and read shared metadata while keeping
// root-only secrets (selection.json, server.json, revisions/, ca.key.json,
// tokens.json, substore.secret.yaml) strictly inaccessible to it.
func fixMeshOwnership(meshDir string) error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil
	}
	u, err := user.Lookup(meshUserName)
	if err != nil {
		return fmt.Errorf("查找低权限系统用户 %s 失败，无法验证权限边界：%w", meshUserName, err)
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil || uid <= 0 || gid <= 0 {
		return fmt.Errorf("低权限系统用户 %s 的 UID/GID 无效 (%s:%s)", meshUserName, u.Uid, u.Gid)
	}

	var errs error
	// Allow _xrayctl-mesh traverse-only (--x) on /var/lib/xrayctl (0710).
	// All chown/chmod operations use openat(O_NOFOLLOW) + fchown/fchmod to
	// prevent symlink or hardlink privilege escalation by _xrayctl-mesh.
	stateDir := filepath.Dir(meshDir)
	errs = errors.Join(errs, safeChownChmodDir(stateDir, 0, gid, 0710))
	errs = errors.Join(errs, safeChownChmodDir(meshDir, 0, gid, 0750))

	// Shared group-readable metadata.
	for _, name := range []string{"cluster.yaml", "revoked.json"} {
		errs = errors.Join(errs, safeChownChmodRegular(filepath.Join(meshDir, name), 0, gid, 0640))
	}

	// Ring event log writable by both root and _xrayctl-mesh (in-place under ProtectSystem=strict).
	evPath := filepath.Join(meshDir, "events.jsonl")
	errs = errors.Join(errs, safeCreateRegularIfMissing(evPath, 0660))
	errs = errors.Join(errs, safeChownChmodRegular(evPath, 0, gid, 0660))

	// Strictly root-only secret files & directories.
	for _, name := range []string{
		"ca.key.json", mesh.ControlKeysFile, "tokens.json", "tokens.json.lock", "revoked.json.lock", "revoked.json.bak",
		"substore.secret.yaml", "local_policy.json", "tombstones.json", "sync_meta.json", "root_trust.json",
		"leave_tx.json",
	} {
		errs = errors.Join(errs, safeChownChmodRegular(filepath.Join(meshDir, name), 0, 0, 0600))
	}
	subDir := filepath.Join(meshDir, "subscriptions")
	errs = errors.Join(errs, safeChownChmodDir(subDir, 0, 0, 0700))

	// Agent-owned directory and STRICT ALLOWLIST of expected files inside it
	// (never iterate arbitrary filenames in an unprivileged-writable directory as root).
	agentDir := filepath.Join(meshDir, "agent")
	if err := os.MkdirAll(agentDir, 0700); err != nil {
		errs = errors.Join(errs, err)
	} else {
		errs = errors.Join(errs, safeChownChmodDir(agentDir, uid, gid, 0700))
		for _, name := range []string{
			"identity.json", "spec.json", "status.json",
			"cluster_state.json", "cluster_state.json.lock", "sync.trigger",
		} {
			errs = errors.Join(errs, safeChownChmodRegular(filepath.Join(agentDir, name), uid, gid, 0600))
		}
	}
	return errs
}

// restoreStandaloneStateDirMode resets /var/lib/xrayctl back to 0700 root:root
// after leaving a cluster.
func restoreStandaloneStateDirMode(statePath string) error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil
	}
	return safeChownChmodDir(filepath.Dir(statePath), 0, 0, 0700)
}

func verifyControlPlaneListening(port int, timeout time.Duration) error {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp4", addr, 200*time.Millisecond); err == nil {
			_ = c.Close()
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("控制面守护进程未在 %s 监听，请检查 systemctl status %s 与 journalctl -u %s -n 30", addr, meshAgentUnit, meshAgentUnit)
}

// pickLoopbackPort reserves a free 127.0.0.1 TCP port for the control plane.
func pickLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

// pickFreeUDPPort selects an unbound UDP port within rangeSpec (e.g. "49152-65535").
func pickFreeUDPPort(rangeSpec string, exclude int) (int, error) {
	lo, hi, err := mesh.ParsePortRange(rangeSpec)
	if err != nil {
		return 0, err
	}
	span := hi - lo + 1
	for range min(span, 256) {
		draw, err := rand.Int(rand.Reader, big.NewInt(int64(span)))
		if err != nil {
			return 0, err
		}
		p := lo + int(draw.Int64())
		if p == exclude {
			continue
		}
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: p})
		if err != nil {
			continue
		}
		_ = conn.Close()
		return p, nil
	}
	return 0, fmt.Errorf("在范围 %s 内未找到可绑定的空闲 UDP 端口", rangeSpec)
}

func randomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return formatUUID(b[:]), nil
}

func randomHy2Secret() (string, error) {
	id, err := newIdentity()
	if err != nil {
		return "", err
	}
	return id.Private, nil
}

// realityTunnel runs a local Xray-core tunnel client forwarding loopback TCP
// connections to mesh-ctrl.xrayctl.internal:443 over the control plane's
// VLESS+REALITY endpoint.
type realityTunnel struct {
	addr   string
	cancel context.CancelFunc
	done   chan struct{}
}

func startRealityTunnel(ctx context.Context, exe string, ep mesh.ControlPlaneEndpoint) (*realityTunnel, error) {
	if exe == "" {
		exe = corePath
	}
	if asset, ok := core.ForArch(runtime.GOARCH); ok {
		info, err := core.VerifyExecutable(exe, asset.ExeHash)
		if err != nil {
			return nil, fmt.Errorf("拒绝启动未通过摘要校验的核心 %s，%w", exe, err)
		}
		if info.Mode().Perm()&0111 == 0 {
			return nil, fmt.Errorf("核心文件缺少可执行权限 %s", exe)
		}
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	localPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	cfg := object{
		"log": object{"loglevel": "warning", "access": "none"},
		"inbounds": []object{{
			"listen": "127.0.0.1", "port": localPort, "protocol": "tunnel",
			"settings": object{
				"allowedNetwork": "tcp",
				"rewriteAddress": mesh.ControlDomain,
				"rewritePort":    mesh.ControlVirtualPort,
			},
		}},
		"outbounds": []object{{
			"protocol": "vless",
			"settings": object{
				"address": ep.Host, "port": ep.Port, "id": ep.ControlUUID,
				"flow": flow, "encryption": "none",
			},
			"streamSettings": stream(object{
				"serverName": ep.SNI, "password": ep.PublicKey,
				"shortId": ep.ShortID, "fingerprint": "chrome",
			}),
		}},
	}
	attr, attrErr := unprivilegedClientProcess(exe, true)
	if attrErr != nil {
		return nil, fmt.Errorf("启动 Control-over-REALITY 本地隧道失败，%w", attrErr)
	}
	tctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(tctx, exe, "run", "-format", "json", "-c", "stdin:")
	if runtime.GOOS == "linux" {
		cmd.Dir = "/"
	} else {
		cmd.Dir = filepath.Dir(exe)
	}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/nonexistent"}
	cmd.SysProcAttr = attr
	cmd.Stdin = bytes.NewReader(asJSON(cfg))
	stderrBuf := &limitedBuffer{max: 4 << 10}
	cmd.Stderr = stderrBuf
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("启动 Control-over-REALITY 本地隧道失败，%w", err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	if attr != nil && attr.Credential != nil {
		if privErr := verifyChildDroppedPrivileges(cmd.Process.Pid, attr.Credential.Uid, attr.Credential.Gid); privErr != nil {
			cancel()
			<-done
			return nil, fmt.Errorf("Control-over-REALITY 本地隧道权限校验失败，%w", privErr)
		}
	}

	addr := fmt.Sprintf("127.0.0.1:%d", localPort)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			cancel()
			if detail := summarizeConfigTestError(stderrBuf.buf.Bytes()); detail != "" {
				return nil, fmt.Errorf("Control-over-REALITY 本地隧道提前退出（%s）", detail)
			}
			return nil, errors.New("Control-over-REALITY 本地隧道提前退出")
		default:
		}
		if runtime.GOOS == "linux" {
			if ownsSocket(cmd.Process.Pid, localPort) {
				return &realityTunnel{addr: addr, cancel: cancel, done: done}, nil
			}
		} else if c, err := net.DialTimeout("tcp4", addr, 100*time.Millisecond); err == nil {
			_ = c.Close()
			return &realityTunnel{addr: addr, cancel: cancel, done: done}, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	return nil, errors.New("等待 Control-over-REALITY 本地隧道就绪超时")
}

func (t *realityTunnel) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	select {
	case <-t.done:
		return nil, errors.New("Control-over-REALITY 本地隧道已退出")
	default:
	}
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp4", t.addr)
}

func (t *realityTunnel) Close() {
	if t == nil {
		return
	}
	t.cancel()
	<-t.done
}
