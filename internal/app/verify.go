package app

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"time"

	"xrayctl/internal/probe"
)

func verifyReality(version string, n node) error {
	if err := verifyPreviousCore(version); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ips, err := probe.Resolve(ctx, n.SNI)
	if err != nil {
		return err
	}
	return verifyTransport(ctx, corePrefix+version, n, netip.AddrPortFrom(ips[0], 443), nil)
}

// Route one TLS handshake through the active REALITY inbound. The temporary
// client only forwards to the validated address and never exposes a SOCKS proxy.
func verifyTransport(ctx context.Context, exe string, n node, dst netip.AddrPort, roots *x509.CertPool) error {
	n.Host = "127.0.0.1"
	b, err := n.render()
	if err != nil {
		return err
	}
	var client object
	if err := json.Unmarshal(b.client, &client); err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	addr := listener.Addr().(*net.TCPAddr)
	if err := listener.Close(); err != nil {
		return err
	}
	client["inbounds"] = []object{{
		"listen": "127.0.0.1", "port": addr.Port, "protocol": "tunnel",
		"settings": object{"allowedNetwork": "tcp", "rewriteAddress": dst.Addr().String(), "rewritePort": dst.Port()},
	}}
	ctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(ctx, exe, "run", "-format", "json", "-c", "stdin:")
	cmd.Dir = filepath.Dir(exe)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.SysProcAttr = clientProcess
	cmd.Stdin = bytes.NewReader(asJSON(client))
	if err := cmd.Start(); err != nil {
		cancel()
		return err
	}
	done := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
			return errors.Join(errors.New("本机 Xray 验证客户端提前退出"), waitErr)
		case <-tick.C:
			// A different process may have taken the ephemeral port.
			if !ownsSocket(cmd.Process.Pid, addr.Port) {
				continue
			}
			if _, err := probe.Handshake(ctx, addr.String(), n.SNI, roots); err != nil {
				return fmt.Errorf("经本机 REALITY 节点访问目标站点失败，%w", err)
			}
			return nil
		}
	}
}

func (d deployment) verifyRoutes(version string, n node) error {
	if len(n.Upstreams) == 0 {
		return d.verify(version, n)
	}
	for _, up := range n.Upstreams {
		if err := d.verify(version, n.entry(up.Name)); err != nil {
			return fmt.Errorf("上游 %s 验证失败，%w", up.Name, err)
		}
	}
	if n.AllowDirect {
		if err := d.verify(version, n.entry(directRoute)); err != nil {
			return fmt.Errorf("本机直出验证失败，%w", err)
		}
	}
	return nil
}

func (d deployment) verifyCurrent(path string) error {
	unlock, err := begin(path, false)
	if err != nil {
		return err
	}
	defer unlock()
	s, err := load(path)
	if err != nil {
		return err
	}
	if s.Revision == "" {
		return errors.New("没有已部署的节点")
	}
	dir := filepath.Dir(path)
	state, err := d.service.checkFiles(dir, s)
	if err != nil {
		return err
	}
	if err = d.service.checkRunning(state, s.Port); err != nil {
		return err
	}
	n, err := readNode(dir, s.Revision)
	if err != nil {
		return err
	}
	return d.verifyRoutes(s.version(), n)
}
