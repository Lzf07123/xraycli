package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func metricBool(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Labels are limited to validated identifiers, version fields and closed enums.
// Never export host addresses, free-form errors, credentials or route labels.
func (v clusterView) writeMetrics(out io.Writer) error {
	var b strings.Builder
	gauge := func(name string) { fmt.Fprintf(&b, "# TYPE xrayctl_mesh_%s gauge\n", name) }
	gauge("desired_generation")
	fmt.Fprintf(&b, "xrayctl_mesh_desired_generation %d\n", v.DesiredGen)
	gauge("converged")
	fmt.Fprintf(&b, "xrayctl_mesh_converged %d\n", metricBool(v.Converged))
	gauge("nodes")
	fmt.Fprintf(&b, "xrayctl_mesh_nodes %d\n", v.TotalNodes)
	gauge("node_info")
	for _, n := range v.Nodes {
		s := n.Software
		fmt.Fprintf(&b, "xrayctl_mesh_node_info{node=%q,role=%q,version=%q,core_version=%q,build_number=%q,git_commit=%q} 1\n",
			n.NodeName, n.Role, knownVersion(s.Version), knownVersion(s.CoreVersion), knownVersion(s.BuildNumber), knownVersion(s.GitCommit))
	}
	gauge("node_phase")
	for _, n := range v.Nodes {
		fmt.Fprintf(&b, "xrayctl_mesh_node_phase{node=%q,phase=%q} 1\n", n.NodeName, n.Phase)
	}
	gauge("node_generation")
	for _, n := range v.Nodes {
		fmt.Fprintf(&b, "xrayctl_mesh_node_generation{node=%q,stage=\"desired\"} %d\n", n.NodeName, n.DesiredGen)
		fmt.Fprintf(&b, "xrayctl_mesh_node_generation{node=%q,stage=\"seen\"} %d\n", n.NodeName, n.SeenGen)
		fmt.Fprintf(&b, "xrayctl_mesh_node_generation{node=%q,stage=\"applied\"} %d\n", n.NodeName, n.AppliedGen)
	}
	gauge("node_last_heartbeat_timestamp_seconds")
	for _, n := range v.Nodes {
		if !n.LastHeartbeat.IsZero() {
			fmt.Fprintf(&b, "xrayctl_mesh_node_last_heartbeat_timestamp_seconds{node=%q} %d\n", n.NodeName, n.LastHeartbeat.Unix())
		}
	}
	gauge("node_certificate_expiry_timestamp_seconds")
	for _, n := range v.Nodes {
		if !n.CertExpiresAt.IsZero() {
			fmt.Fprintf(&b, "xrayctl_mesh_node_certificate_expiry_timestamp_seconds{node=%q} %d\n", n.NodeName, n.CertExpiresAt.Unix())
		}
	}
	gauge("subscription_synced")
	for _, s := range v.Subscriptions {
		if s.Enabled {
			fmt.Fprintf(&b, "xrayctl_mesh_subscription_synced{subscription=%q,state=%q} %d\n", s.Name, s.PublishState, metricBool(s.Synced))
		}
	}
	gauge("subscription_routes")
	for _, s := range v.Subscriptions {
		if !s.Enabled {
			continue
		}
		fmt.Fprintf(&b, "xrayctl_mesh_subscription_routes{subscription=%q,stage=\"desired\"} %d\n", s.Name, s.Desired)
		fmt.Fprintf(&b, "xrayctl_mesh_subscription_routes{subscription=%q,stage=\"published\"} %d\n", s.Name, s.Published)
	}
	gauge("alerts")
	fmt.Fprintf(&b, "xrayctl_mesh_alerts %d\n", len(v.alerts))
	gauge("alert")
	for _, a := range v.alerts {
		fmt.Fprintf(&b, "xrayctl_mesh_alert{severity=%q,code=%q,target=%q} 1\n", a.Severity, a.Code, a.Target)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func (rt meshRuntime) metricsHandler() http.Handler {
	// A slow scrape must not queue more readers behind the cluster state lock.
	busy := make(chan struct{}, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		select {
		case busy <- struct{}{}:
			defer func() { <-busy }()
		default:
			http.Error(w, "scrape in progress", http.StatusServiceUnavailable)
			return
		}
		v, err := rt.observeCluster()
		if err != nil {
			http.Error(w, "cluster snapshot unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if err := v.writeMetrics(w); err != nil {
			panic(http.ErrAbortHandler)
		}
	})
	return mux
}

func metricsAddress(listen string) (netip.AddrPort, error) {
	addr, err := netip.ParseAddrPort(listen)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || addr.Port() < 1024 {
		return netip.AddrPort{}, errors.New("--listen 只允许回环 IP 和 1024–65535 端口，如 127.0.0.1:9108")
	}
	return addr, nil
}

func (rt meshRuntime) serveMetrics(listen string) error {
	addr, err := metricsAddress(listen)
	if err != nil {
		return err
	}
	if _, err := rt.observeCluster(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr.String())
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: rt.metricsHandler(), ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		timeout, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(timeout)
	case err := <-done:
		return err
	}
}
