package app

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"xrayctl/internal/probe"
)

// Each worker owns one result slot at a time. Wait for all started clients
// to exit before deployment can restore the previous service.
func runChecks(ctx context.Context, count, limit int, failFast bool, check func(context.Context, int) error) ([]error, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	results := make([]error, count)
	jobs := make(chan int, count)
	for i := range count {
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	for range min(limit, count) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if err := ctx.Err(); err != nil {
					results[i] = err
					continue
				}
				results[i] = check(ctx, i)
				if failFast && results[i] != nil {
					cancel(results[i])
				}
			}
		}()
	}
	wg.Wait()
	if failFast {
		return nil, context.Cause(ctx)
	}
	return results, nil
}

type routeVerifier func(context.Context, node) error

// The core version and target are common to a single batch, never cached
// between commands or revisions.
func prepareVerification(ctx context.Context, version, sni string) (routeVerifier, error) {
	if err := verifyPreviousCore(version); err != nil {
		return nil, err
	}
	lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := probe.Resolve(lookup, sni)
	if err != nil {
		return nil, err
	}
	dst := netip.AddrPortFrom(ips[0], 443)
	return func(ctx context.Context, n node) error {
		return verifyTransport(ctx, corePrefix+version, n, dst, nil)
	}, nil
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

// Deployment stops on the first failure. Standalone verify prints every
// result in route order, independent of the order in which clients finish.
func (d deployment) verifyRoutes(version string, n node, report io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	verify, err := d.prepareVerify(ctx, version, n.SNI)
	if err != nil {
		return fmt.Errorf("无法开始线路验证，%w", err)
	}
	type route struct{ name, label string }
	routes := make([]route, 0, len(n.Upstreams)+1)
	for _, up := range n.Upstreams {
		routes = append(routes, route{up.Name, "上游 " + up.Name})
	}
	if len(n.Upstreams) == 0 || n.AllowDirect {
		routes = append(routes, route{directRoute, "本机直出"})
	}
	results, err := runChecks(ctx, len(routes), 2, report == nil, func(ctx context.Context, i int) error {
		attempt, stop := context.WithTimeout(ctx, 15*time.Second)
		defer stop()
		if err := verify(attempt, n.entry(routes[i].name)); err != nil {
			return fmt.Errorf("%s 验证失败，%w", routes[i].label, err)
		}
		return nil
	})
	if err != nil || report == nil {
		return err
	}
	failed := 0
	for i, result := range results {
		message := routes[i].label + " 验证通过"
		if result != nil {
			failed++
			if result == context.DeadlineExceeded {
				message = routes[i].label + " 未执行，总验证时间已用尽"
			} else {
				message = result.Error()
			}
		}
		if _, err := fmt.Fprintln(report, message); err != nil {
			return err
		}
	}
	if failed != 0 {
		return fmt.Errorf("%d 条线路中有 %d 条未通过验证", len(routes), failed)
	}
	return nil
}

func (d deployment) verifyCurrent(path string, report io.Writer) error {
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
	return d.verifyRoutes(s.version(), n, report)
}
