// Package probe checks candidate domain names and local TCP port availability.
package probe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func shuffle[T any](xs []T) error {
	for i := len(xs); i > 1; i-- {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(i)))
		if err != nil {
			return err
		}
		j := int(n.Int64())
		xs[i-1], xs[j] = xs[j], xs[i-1]
	}
	return nil
}

func PortRange(s string) (int, int, error) {
	a, b, _ := strings.Cut(s, "-")
	lo, e1 := strconv.Atoi(a)
	hi, e2 := strconv.Atoi(b)
	if e1 != nil || e2 != nil || lo < 1024 || hi > 65535 || lo > hi {
		return 0, 0, errors.New("端口范围应为 1024–65535 内的 起始端口-结束端口")
	}
	return lo, hi, nil
}

// PickPort briefly binds local TCP ports without connecting to a remote host.
func PickPort(lo, hi, exclude int) (int, error) {
	return PickPortWithUDP(lo, hi, exclude, false)
}

// PickPortWithUDP briefly binds local TCP (and optionally UDP) ports without
// connecting to a remote host.
func PickPortWithUDP(lo, hi, exclude int, needUDP bool) (int, error) {
	// Draw without replacement. Only remember slots swapped with the tail
	// as we go, so the first try costs the same for any range.
	swaps := make(map[int]int)
	portAt := func(slot int) int {
		if p, ok := swaps[slot]; ok {
			return p
		}
		return lo + slot
	}
	var last error
	for size := hi - lo + 1; size > 0; size-- {
		slot := 0
		if size > 1 {
			draw, err := rand.Int(rand.Reader, big.NewInt(int64(size)))
			if err != nil {
				return 0, err
			}
			slot = int(draw.Int64())
		}
		p := portAt(slot)
		if slot != size-1 {
			swaps[slot] = portAt(size - 1)
		}
		if p == exclude {
			continue
		}
		ln, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", p))
		if err != nil {
			last = err
			continue
		}
		if err = ln.Close(); err != nil {
			return 0, err
		}
		// On dual-stack hosts, skip ports already occupied on IPv6 (ignore EAFNOSUPPORT on IPv4-only hosts).
		if ln6, err6 := net.Listen("tcp6", fmt.Sprintf("[::]:%d", p)); err6 == nil {
			_ = ln6.Close()
		} else if errors.Is(err6, syscall.EADDRINUSE) {
			last = err6
			continue
		}
		if needUDP {
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: p})
			if err != nil {
				last = err
				continue
			}
			if err = conn.Close(); err != nil {
				return 0, err
			}
			if conn6, err6 := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified, Port: p}); err6 == nil {
				_ = conn6.Close()
			} else if errors.Is(err6, syscall.EADDRINUSE) {
				last = err6
				continue
			}
		}
		return p, nil
	}
	if last != nil {
		if needUDP {
			return 0, fmt.Errorf("无可同时绑定 TCP 和 UDP 的端口，最近一次错误为 %w", last)
		}
		return 0, fmt.Errorf("无可绑定的 TCP 端口，最近一次错误为 %w", last)
	}
	return 0, errors.New("范围内没有不同的备选端口")
}

var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var tld = regexp.MustCompile("^[a-z][a-z0-9-]+$")

// Domains parses, normalizes and deduplicates a user-supplied candidate list.
func Domains(s string) ([]string, error) {
	var names []string
	seen := map[string]bool{}
	for i, line := range strings.Split(s, "\n") {
		part, _, _ := strings.Cut(line, "#")
		name := strings.ToLower(strings.TrimSpace(part))
		if name == "" {
			continue
		}
		labels := strings.Split(name, ".")
		valid := len(name) <= 253 && len(labels) >= 2 && tld.MatchString(labels[len(labels)-1])
		for _, v := range labels {
			valid = valid && label.MatchString(v)
		}
		if !valid {
			return nil, fmt.Errorf("第 %d 行应为纯域名，请去除协议、端口及路径", i+1)
		}
		if !seen[name] {
			names = append(names, name)
			seen[name] = true
		}
	}
	if len(names) == 0 || len(names) > 32 {
		return nil, errors.New("请提供 1–32 个不同的授权域名")
	}
	return names, nil
}

// Handshake dials the checked address but authenticates the original DNS name.
func Handshake(ctx context.Context, addr, name string, roots *x509.CertPool) (time.Time, error) {
	d := tls.Dialer{Config: &tls.Config{ServerName: name, MinVersion: tls.VersionTLS13,
		RootCAs: roots, NextProtos: []string{"h2"}}}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return time.Time{}, err
	}
	defer c.Close()
	state := c.(*tls.Conn).ConnectionState()
	if state.NegotiatedProtocol != "h2" {
		return time.Time{}, errors.New("未协商 HTTP/2")
	}
	return state.PeerCertificates[0].NotAfter, nil
}

var shared = netip.MustParsePrefix("100.64.0.0/10")

func publicIPv4(ip netip.Addr) bool {
	return ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !shared.Contains(ip) && ip.As4()[0] != 0 && ip.As4()[0] < 224
}

// Resolve rejects the entire answer if any address fails the destination checks.
func Resolve(ctx context.Context, name string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", name)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("没有 IPv4 地址")
	}
	local, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if !publicIPv4(ip) {
			return nil, errors.New("目标解析含非公网 IPv4 地址")
		}
		for _, a := range local {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(net.IP(ip.AsSlice())) {
				return nil, errors.New("目标指向本机")
			}
		}
	}
	return ips, nil
}

// Check retains the single-attempt policy for manual selections.
func Check(ctx context.Context, name string) error {
	ips, err := Resolve(ctx, name)
	if err != nil {
		return err
	}
	_, err = Handshake(ctx, net.JoinHostPort(ips[0].String(), "443"), name, nil)
	return err
}

type CheckFunc func(context.Context, string) error

// PickSNI tries candidates in random order until one passes or the budget expires.
func PickSNI(ctx context.Context, names []string, exclude string, check CheckFunc) (string, error) {
	if err := shuffle(names); err != nil {
		return "", err
	}
	var failures []error
	for _, name := range names {
		if name == exclude {
			continue
		}
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("候选域名检查中止 %w", err)
		}
		attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := check(attempt, name)
		cancel()
		if err == nil {
			return name, nil
		}
		failures = append(failures, fmt.Errorf("%s 检查失败 %w", name, err))
	}
	if len(failures) == 0 {
		return "", errors.New("缺少不同于当前 SNI 的候选域名")
	}
	return "", fmt.Errorf("没有通过检查的 SNI\n%w", errors.Join(failures...))
}
