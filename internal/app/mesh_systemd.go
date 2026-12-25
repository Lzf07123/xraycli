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
ProtectSystem=strict
ProtectHome=yes
ReadOnlyPaths=/var/lib/xrayctl/mesh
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
ListenStream=/run/xrayctl-mesh/issuer.sock
SocketMode=0660
SocketUser=root
SocketGroup=` + meshUserName + `
DirectoryMode=0755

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
ProtectSystem=strict
ProtectHome=yes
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
	if _, err := m.ctl("daemon-reload"); err != nil {
		return err
	}
	for _, u := range enableUnits {
		if _, err := m.ctl("enable", "--now", u); err != nil {
			return fmt.Errorf("启用 %s 失败，%w", u, err)
		}
	}
	return nil
}

func (m meshSystemd) restartAgent() error {
	if m.ctl == nil {
		return nil
	}
	_, err := m.ctl("restart", meshAgentUnit)
	return err
}

func (m meshSystemd) removeUnits() ([]string, error) {
	var removed []string
	var errs error
	reloaded := false
	for _, name := range allMeshUnits {
		p := m.unitPath(name)
		_, statErr := os.Lstat(p)
		st := m.inspectUnit(name)
		if os.IsNotExist(statErr) && !st.Loaded && !st.Active {
			continue
		}
		if m.ctl != nil && st.Loaded {
			_, _ = m.ctl("stop", name)
			_, _ = m.ctl("disable", name)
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
		_, _ = m.ctl("daemon-reload")
		_, _ = m.ctl("reset-failed")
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
	u, err := user.Lookup(meshUserName)
	if err != nil {
		// Create unprivileged system user _xrayctl-mesh.
		if _, cmdErr := command(15*time.Second, "/usr/sbin/useradd", "--system", "--no-create-home", "--shell", "/sbin/nologin", "--user-group", meshUserName); cmdErr != nil {
			// Ignore if created concurrently; re-lookup.
			u, err = user.Lookup(meshUserName)
			if err != nil {
				return fmt.Errorf("创建低权限系统用户 %s 失败，%w", meshUserName, cmdErr)
			}
		} else {
			u, err = user.Lookup(meshUserName)
			if err != nil {
				return err
			}
		}
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	_ = os.Chown(meshDir, 0, gid)
	_ = os.Chmod(meshDir, 0750)
	_ = os.Chown(agentDir, uid, gid)
	_ = os.Chmod(agentDir, 0700)
	// Ensure events.jsonl exists with group write for both root and agent.
	evPath := filepath.Join(meshDir, "events.jsonl")
	if _, statErr := os.Lstat(evPath); os.IsNotExist(statErr) {
		_ = os.WriteFile(evPath, nil, 0660)
	}
	_ = os.Chown(evPath, 0, gid)
	_ = os.Chmod(evPath, 0660)
	return nil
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
	tctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(tctx, exe, "run", "-format", "json", "-c", "stdin:")
	cmd.Dir = filepath.Dir(exe)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.SysProcAttr = clientProcess
	cmd.Stdin = bytes.NewReader(asJSON(cfg))
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("启动 Control-over-REALITY 本地隧道失败，%w", err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()

	addr := fmt.Sprintf("127.0.0.1:%d", localPort)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			cancel()
			return nil, errors.New("Control-over-REALITY 本地隧道提前退出")
		default:
		}
		if c, err := net.DialTimeout("tcp4", addr, 100*time.Millisecond); err == nil {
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
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp4", t.addr)
}

func (t *realityTunnel) Close() {
	if t == nil {
		return
	}
	t.cancel()
	<-t.done
}
