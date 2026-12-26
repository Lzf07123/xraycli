package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

var defaultPublicIPv4Endpoints = []string{
	"https://api4.ipify.org",
	"https://ipv4.icanhazip.com",
	"https://ifconfig.me/ip",
	"https://checkip.amazonaws.com",
}

// IsPublicIPv4 reports whether s parses as a valid global unicast public IPv4
// address (excluding loopback, RFC1918 private, CGNAT 100.64.0.0/10, link-local,
// unspecified, and multicast ranges).
func IsPublicIPv4(s string) bool {
	ip, err := netip.ParseAddr(strings.TrimSpace(s))
	return err == nil && publicIPv4(ip)
}

// LocalPublicIPv4 inspects local network interfaces and returns the public IPv4
// address if exactly one public IPv4 is directly bound on the host.
func LocalPublicIPv4() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	var found []netip.Addr
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		v4 := ipNet.IP.To4()
		if v4 == nil {
			continue
		}
		ip, ok := netip.AddrFromSlice(v4)
		if !ok || !publicIPv4(ip) {
			continue
		}
		dup := false
		for _, prev := range found {
			if prev == ip {
				dup = true
				break
			}
		}
		if !dup {
			found = append(found, ip)
		}
	}
	if len(found) == 1 {
		return found[0].String()
	}
	return ""
}

// DetectPublicIPv4 detects the host's external public IPv4 address.
// It prefers a directly bound unique public IPv4 on local interfaces, and
// otherwise queries IPv4-only HTTPS echo endpoints concurrently (supporting
// cloud NAT / EIP servers whose NIC only holds a private RFC1918 address).
func DetectPublicIPv4(ctx context.Context) (string, error) {
	if local := LocalPublicIPv4(); local != "" {
		return local, nil
	}
	return detectPublicIPv4FromEndpoints(ctx, defaultPublicIPv4Endpoints, nil)
}

func detectPublicIPv4FromEndpoints(ctx context.Context, endpoints []string, client *http.Client) (string, error) {
	if len(endpoints) == 0 {
		return "", errors.New("未配置公网 IPv4 探测端点")
	}
	probeCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	var ownedTransport *http.Transport
	if client == nil {
		dialer := &net.Dialer{Timeout: 4 * time.Second}
		ownedTransport = &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp4", addr)
			},
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   4 * time.Second,
			ResponseHeaderTimeout: 4 * time.Second,
			MaxIdleConns:          8,
		}
		defer ownedTransport.CloseIdleConnections()
		client = &http.Client{
			Timeout:   5 * time.Second,
			Transport: ownedTransport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else {
		cp := *client
		cp.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		client = &cp
	}

	type result struct {
		ip  string
		err error
	}
	ch := make(chan result, len(endpoints))
	for _, endpoint := range endpoints {
		go func(urlStr string) {
			req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, urlStr, nil)
			if err != nil {
				ch <- result{err: err}
				return
			}
			req.Header.Set("User-Agent", "xrayctl")
			resp, err := client.Do(req)
			if err != nil {
				ch <- result{err: err}
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				ch <- result{err: fmt.Errorf("HTTP %d", resp.StatusCode)}
				return
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
			if err != nil {
				ch <- result{err: err}
				return
			}
			cand := strings.TrimSpace(string(body))
			if !IsPublicIPv4(cand) {
				ch <- result{err: fmt.Errorf("非有效公网 IPv4: %q", cand)}
				return
			}
			ch <- result{ip: cand}
		}(endpoint)
	}

	// Require quorum consensus (>= 2 independent agreeing endpoints when multiple
	// endpoints are configured) so a single compromised/MITM'd echo service cannot
	// poison --host or cluster advertised addresses.
	need := 2
	if len(endpoints) < 2 {
		need = 1
	}
	counts := make(map[string]int, len(endpoints))
	var lastErr error
	for range len(endpoints) {
		select {
		case res := <-ch:
			if res.err == nil && res.ip != "" {
				counts[res.ip]++
				if counts[res.ip] >= need {
					cancel()
					return res.ip, nil
				}
			} else if res.err != nil {
				lastErr = res.err
			}
		case <-probeCtx.Done():
			return "", fmt.Errorf("自动探测公网 IPv4 超时，请使用 --host 手动指定，%w", probeCtx.Err())
		}
	}
	if len(counts) > 0 {
		return "", errors.New("公网 IPv4 探测结果不一致或有效响应不足，请使用 --host 手动指定")
	}
	return "", fmt.Errorf("自动探测公网 IPv4 失败，请使用 --host 手动指定（%v）", lastErr)
}
