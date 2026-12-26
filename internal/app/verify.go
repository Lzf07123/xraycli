package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"xrayctl/internal/core"
	"xrayctl/internal/mesh"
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
var errForwarding = errors.New("经代理线路访问目标站点失败")
var errTargetCertificate = errors.New("目标站点证书未通过验证")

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

// preflightCandidateUpstream checks a single candidate upstream in isolation
// during mesh reconciliation so one bad peer never blocks healthy peers.
func (d deployment) preflightCandidateUpstream(ctx context.Context, sni string, up upstream) (reason string, err error) {
	// SEC-10: Uniformly enforce strict public IPv4 validation across ALL protocols
	// (both VLESS and Hy2) for cluster-managed upstreams before connecting.
	if up.isManaged() {
		if _, rErr := resolveValidatedMeshHost(ctx, up.Host); rErr != nil {
			return "restricted_upstream_address", fmt.Errorf("集群上游 %s 目标地址未通过公网策略校验，%w", up.Name, rErr)
		}
		if up.ResolvedIP != "" {
			if rip, pErr := netip.ParseAddr(up.ResolvedIP); pErr != nil || !mesh.IsPublicMeshIPv4(rip) {
				return "restricted_upstream_address", fmt.Errorf("集群上游 %s 固定连接地址 %q 非公网 IPv4", up.Name, up.ResolvedIP)
			}
		}
	}
	if up.protocol() == hy2 {
		if d.prepareVerify == nil {
			return "", nil
		}
		verify, err := d.prepareVerify(ctx, core.Version, sni)
		if err != nil {
			return "preflight_failed_udp_sg", fmt.Errorf("Hy2 上游 %s 预检准备失败，%w", up.Name, err)
		}
		attempt, stop := context.WithTimeout(ctx, 15*time.Second)
		defer stop()
		if err := verify(attempt, node{SNI: sni, remote: &up}); err != nil {
			return "preflight_failed_udp_sg", fmt.Errorf("Hy2 上游 %s QUIC 预检失败（请检查落地云安全组 UDP 放行与证书指纹）", up.Name)
		}
		return "", nil
	}
	if d.checkUpstream != nil {
		if err := d.checkUpstream(withProbeTarget(ctx, sni), up); err != nil {
			if up.isProxy() {
				return "preflight_failed_proxy", fmt.Errorf("代理上游 %s 预检失败", up.Name)
			}
			return "preflight_failed_tcp", fmt.Errorf("上游 %s TCP 预检失败（请检查公网端口放行）", up.Name)
		}
	}
	if up.isProxy() && d.prepareVerify != nil {
		verify, err := d.prepareVerify(ctx, core.Version, sni)
		if err != nil {
			return "preflight_failed_proxy", err
		}
		attempt, stop := context.WithTimeout(ctx, 15*time.Second)
		defer stop()
		if err := verify(attempt, node{SNI: sni, remote: &up}); err != nil {
			return "preflight_failed_proxy", fmt.Errorf("代理上游 %s 转发预检失败", up.Name)
		}
	}
	return "", nil
}

// Exercise remote QUIC or proxy transport, authentication and trust before the
// running entry is touched. A raw TCP/UDP dial alone cannot verify forwarding.
func (d deployment) preflightRemotes(n node) error {
	var remotes []upstream
	for _, up := range n.Upstreams {
		if up.protocol() == hy2 || up.isProxy() {
			remotes = append(remotes, up)
		}
	}
	if len(remotes) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	verify, err := d.prepareVerify(ctx, core.Version, n.SNI)
	if err != nil {
		return fmt.Errorf("无法准备远程上游预检，%w", err)
	}
	_, err = runChecks(ctx, len(remotes), 2, true, func(ctx context.Context, i int) error {
		attempt, stop := context.WithTimeout(ctx, 15*time.Second)
		defer stop()
		if err := verify(attempt, node{SNI: n.SNI, remote: &remotes[i]}); err != nil {
			if remotes[i].protocol() == hy2 {
				return fmt.Errorf("Hy2 上游 %s QUIC 转发预检失败，请检查 UDP、认证、证书和测试目标", remotes[i].Name)
			}
			return fmt.Errorf("代理上游 %s 转发预检失败，请检查地址、认证、证书和测试目标", remotes[i].Name)
		}
		return nil
	})
	return err
}

// The temporary client only forwards to the validated address. Named
// upstreams are dialed directly for preflight, local entries via loopback.
func verifyTransport(ctx context.Context, exe string, n node, dst netip.AddrPort, roots *x509.CertPool) error {
	n.Host = "127.0.0.1"
	var public string
	if n.remote == nil {
		var err error
		public, err = n.publicKey()
		if err != nil {
			return err
		}
	} else if n.remote.Name == "" {
		local := *n.remote
		local.Host = n.Host
		n.remote = &local
	}
	var client object
	if err := json.Unmarshal(n.clientConfig(public), &client); err != nil {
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
	attr, attrErr := unprivilegedClientProcess(exe, true)
	if attrErr != nil {
		return attrErr
	}
	ctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(ctx, exe, "run", "-format", "json", "-c", "stdin:")
	if runtime.GOOS == "linux" {
		cmd.Dir = "/"
	} else {
		cmd.Dir = filepath.Dir(exe)
	}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/nonexistent"}
	cmd.SysProcAttr = attr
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
	if attr != nil && attr.Credential != nil {
		if privErr := verifyChildDroppedPrivileges(cmd.Process.Pid, attr.Credential.Uid, attr.Credential.Gid); privErr != nil {
			return privErr
		}
	}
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
				// This is the inner TLS session to the test target. QUIC
				// certificate checks are performed by the Xray process.
				var certErr *tls.CertificateVerificationError
				if errors.As(err, &certErr) {
					return errTargetCertificate
				}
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
	Protocol       string `json:"protocol"`
	Exit           string `json:"exit_protocol"`
	Authentication string `json:"entry_auth"`
	Trust          string `json:"certificate_trust"`
	Upstream       string `json:"upstream_connection"`
	Target         string `json:"target_access"`
	Kind           string `json:"kind"`
	Name           string `json:"name,omitempty"`
	Status         string `json:"status"`
	Reason         string `json:"reason,omitempty"`
	// Keep raw errors out of machine-readable reports.
	err error
}

func (r routeResult) stages() string {
	return fmt.Sprintf("入口认证 %s · 证书信任 %s · 上游连接 %s · 目标访问 %s", r.Authentication, r.Trust, r.Upstream, r.Target)
}

func (r routeResult) showStages() bool {
	return r.Protocol != vless || r.Exit != vless && r.Exit != "direct"
}

func (r routeResult) label() string {
	label := "上游 " + r.Name
	if r.Kind == "direct" {
		label = "本机直出"
	}
	if r.showStages() {
		label += " (" + r.Protocol + " → " + r.Exit + ")"
	}
	return label
}

// Deployment stops on the first failure. Diagnostics collect every result
// in route order, independent of the order in which clients finish.
func (d deployment) verifyRoutes(version string, n node, failFast bool) ([]routeResult, error) {
	return d.verifyAvailable(version, n, failFast, true, true)
}

func (d deployment) verifyAvailable(version string, n node, failFast, tcp, udp bool) ([]routeResult, error) {
	return d.verifyFiltered(version, n, failFast, tcp, udp, nil)
}

func (d deployment) verifyFiltered(version string, n node, failFast, tcp, udp bool, onlyRoutes []string) ([]routeResult, error) {
	upstreams := make(map[string]upstream, len(n.Upstreams))
	for _, up := range n.Upstreams {
		upstreams[up.Name] = up
	}
	allPaths := n.paths()
	paths := allPaths
	if len(onlyRoutes) > 0 {
		want := make(map[string]bool, len(onlyRoutes))
		for _, name := range onlyRoutes {
			want[name] = true
		}
		var filtered []route
		var controlAdded bool
		for _, p := range allPaths {
			if want[p.name] {
				filtered = append(filtered, p)
			} else if !controlAdded {
				// Include at least one unchanged route as a healthy control.
				filtered = append(filtered, p)
				controlAdded = true
			}
		}
		if len(filtered) > 0 {
			paths = filtered
		}
	}
	if len(paths) == 0 {
		return nil, nil
	}
	// Dynamic batch timeout scales with route count; concurrency up to 4 when checking larger sets.
	batchTimeout := time.Minute
	if scaled := time.Duration(len(paths)) * 15 * time.Second; scaled > batchTimeout {
		batchTimeout = min(scaled, 5*time.Minute)
	}
	concurrency := 2
	if len(paths) > 4 || len(onlyRoutes) > 0 {
		concurrency = 4
	}
	ctx, cancel := context.WithTimeout(context.Background(), batchTimeout)
	defer cancel()
	routes := make([]routeResult, len(paths))
	for i, p := range paths {
		up, isUp := upstreams[p.name]
		r := routeResult{Protocol: p.protocol, Exit: p.exit, Kind: "upstream", Name: p.name, Status: "skipped",
			Authentication: "unconfirmed", Trust: "unconfirmed", Upstream: "unconfirmed", Target: "unconfirmed"}
		if p.name == directRoute {
			r.Kind, r.Name, r.Upstream = "direct", "", "n/a"
		}
		if !p.emergency() && !(isUp && up.TLS) {
			r.Trust = "n/a"
		}
		if p.protocol == vless && !tcp || p.protocol == hy2 && !udp {
			r.Reason = "entry_unavailable"
		}
		routes[i] = r
	}
	verify, err := d.prepareVerify(ctx, version, n.SNI)
	if err != nil {
		for i := range routes {
			routes[i].Reason = "preparation_failed"
		}
		return routes, fmt.Errorf("无法开始线路验证，%w", err)
	}
	results, err := runChecks(ctx, len(routes), concurrency, failFast, func(ctx context.Context, i int) error {
		attempt, stop := context.WithTimeout(ctx, 15*time.Second)
		defer stop()
		if routes[i].Reason == "entry_unavailable" {
			return errors.New("未确认入口监听")
		}
		if err := verify(attempt, n.clientEntry(paths[i])); err != nil {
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
	var toProbe []upstream
	seenProbe := make(map[string]bool)
	for i, result := range results {
		routes[i].err = result
		if routes[i].Reason == "entry_unavailable" {
			failed++
			continue
		}
		up, isUp := upstreams[paths[i].name]
		switch result {
		case nil:
			routes[i].Status = "pass"
			routes[i].Authentication, routes[i].Target = "pass", "pass"
			if paths[i].emergency() || isUp && up.TLS {
				routes[i].Trust = "pass"
			}
			if routes[i].Kind == "upstream" {
				routes[i].Upstream = "pass"
			}
		case context.DeadlineExceeded:
			routes[i].Reason = "batch_timeout"
			failed++
		default:
			routes[i].Status = "fail"
			routes[i].Reason = "verification_failed"
			if errors.Is(result, errTargetCertificate) {
				routes[i].Target = "fail"
				routes[i].Reason = "target_certificate"
			} else if errors.Is(result, context.DeadlineExceeded) {
				routes[i].Reason = "timeout"
			}
			if !errors.Is(result, errTargetCertificate) && isUp && up.isProxy() && d.checkUpstream != nil && !seenProbe[up.Name] {
				seenProbe[up.Name] = true
				toProbe = append(toProbe, up)
			}
			failed++
		}
	}
	if len(toProbe) > 0 {
		probeBatchCtx, stopBatch := context.WithTimeout(withProbeTarget(context.Background(), n.SNI), 15*time.Second)
		probeResults, _ := runChecks(probeBatchCtx, len(toProbe), 4, false, func(ctx context.Context, idx int) error {
			attempt, stop := context.WithTimeout(ctx, 5*time.Second)
			defer stop()
			return d.checkUpstream(attempt, toProbe[idx])
		})
		stopBatch()
		probeErrs := make(map[string]error, len(toProbe))
		for idx, up := range toProbe {
			probeErrs[up.Name] = probeResults[idx]
		}
		for i := range routes {
			if routes[i].Status != "fail" || errors.Is(routes[i].err, errTargetCertificate) {
				continue
			}
			up, isUp := upstreams[paths[i].name]
			if !isUp || !up.isProxy() {
				continue
			}
			switch pErr := probeErrs[up.Name]; {
			case pErr == nil:
				routes[i].Upstream = "pass"
				if up.TLS && routes[i].Protocol != hy2 {
					routes[i].Trust = "pass"
				}
			case errors.Is(pErr, errProxyAuth):
				routes[i].Upstream = "auth_failed"
				if up.TLS && routes[i].Protocol != hy2 {
					routes[i].Trust = "pass"
				}
			case errors.Is(pErr, errProxyRefused):
				routes[i].Upstream = "refused"
				if up.TLS && routes[i].Protocol != hy2 {
					routes[i].Trust = "pass"
				}
			case errors.Is(pErr, errProxyTLS):
				routes[i].Trust = "fail"
				routes[i].Upstream = "unreachable"
			default:
				routes[i].Upstream = "unreachable"
			}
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
		if route.showStages() {
			message = fmt.Sprintf("%s · %s · %s", route.label(), route.Status, route.stages())
		} else if route.err == context.DeadlineExceeded {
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
