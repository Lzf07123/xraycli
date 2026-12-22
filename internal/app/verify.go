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

// Cleanup distinguishes forwarding failures from local client setup errors.
var errForwarding = errors.New("经本机 REALITY 节点访问目标站点失败")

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
				var op *net.OpError
				if errors.As(err, &op) && op.Op == "dial" {
					// The dial destination is the temporary loopback client.
					return fmt.Errorf("无法连接本机 Xray 验证客户端，%w", err)
				}
				return fmt.Errorf("%w，%w", errForwarding, err)
			}
			return nil
		}
	}
}

type routeResult struct {
	Kind   string `json:"kind"`
	Name   string `json:"name,omitempty"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	// Keep raw errors out of machine-readable reports.
	err error
}

func (r routeResult) label() string {
	if r.Kind == "direct" {
		return "本机直出"
	}
	return "上游 " + r.Name
}

// Deployment stops on the first failure. Diagnostics collect every result
// in route order, independent of the order in which clients finish.
func (d deployment) verifyRoutes(version string, n node, failFast bool) ([]routeResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	routes := make([]routeResult, 0, len(n.Upstreams)+1)
	for _, up := range n.Upstreams {
		routes = append(routes, routeResult{Kind: "upstream", Name: up.Name, Status: "skipped"})
	}
	if len(n.Upstreams) == 0 || n.AllowDirect {
		routes = append(routes, routeResult{Kind: "direct", Status: "skipped"})
	}
	verify, err := d.prepareVerify(ctx, version, n.SNI)
	if err != nil {
		for i := range routes {
			routes[i].Reason = "preparation_failed"
		}
		return routes, fmt.Errorf("无法开始线路验证，%w", err)
	}
	results, err := runChecks(ctx, len(routes), 2, failFast, func(ctx context.Context, i int) error {
		attempt, stop := context.WithTimeout(ctx, 15*time.Second)
		defer stop()
		name := routes[i].Name
		if routes[i].Kind == "direct" {
			name = directRoute
		}
		if err := verify(attempt, n.entry(name)); err != nil {
			if !failFast && ctx.Err() != nil {
				// A batch deadline can also interrupt an attempt already in flight.
				return ctx.Err()
			}
			return fmt.Errorf("%s 验证失败，%w", routes[i].label(), err)
		}
		return nil
	})
	if failFast {
		return nil, err
	}
	failed := 0
	for i, result := range results {
		routes[i].err = result
		switch result {
		case nil:
			routes[i].Status = "pass"
		case context.DeadlineExceeded:
			routes[i].Reason = "batch_timeout"
			failed++
		default:
			routes[i].Status = "fail"
			routes[i].Reason = "verification_failed"
			if errors.Is(result, context.DeadlineExceeded) {
				routes[i].Reason = "timeout"
			}
			failed++
		}
	}
	if failed != 0 {
		return routes, fmt.Errorf("%d 条线路中有 %d 条未通过验证", len(routes), failed)
	}
	return routes, nil
}

func (d deployment) verifyCurrent(path string, report io.Writer) error {
	result, err := d.inspectCurrent(path, false)
	for _, route := range result.Routes {
		message := route.label() + " 验证通过"
		if route.err == context.DeadlineExceeded {
			message = route.label() + " 未完成，总验证时间已用尽"
		} else if route.err != nil {
			message = route.err.Error()
		} else if route.Status == "skipped" {
			continue
		}
		if _, e := fmt.Fprintln(report, message); e != nil {
			return e
		}
	}
	return err
}
