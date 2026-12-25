package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"xrayctl/internal/probe"
)

const (
	socks     = "socks"
	httpProxy = "http"
)

var (
	errProxyUnreachable = errors.New("上游代理无法连接")
	errProxyAuth        = errors.New("上游代理认证失败")
	errProxyRefused     = errors.New("上游代理拒绝 CONNECT")
	errProxyTLS         = errors.New("HTTPS 代理证书未通过验证")
)

var carrierGradeNAT = netip.MustParsePrefix("100.64.0.0/10")

func displayProtocol(proto string, useTLS bool) string {
	if proto == httpProxy && useTLS {
		return "https"
	}
	return proto
}

func (up upstream) displayProtocol() string {
	return displayProtocol(up.protocol(), up.TLS)
}

func (up upstream) isProxy() bool {
	p := up.protocol()
	return p == socks || p == httpProxy
}

func (up upstream) authMode() string {
	if !up.isProxy() {
		return ""
	}
	if up.User != "" {
		return "password"
	}
	return "none"
}

func (up upstream) udpCapability() string {
	switch up.protocol() {
	case socks:
		return "unverified"
	case httpProxy:
		return "unsupported"
	default:
		return ""
	}
}

func isLocalProxyHost(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || carrierGradeNAT.Contains(ip)
}

func (up upstream) warnings() []string {
	if !up.isProxy() || isLocalProxyHost(up.Host) {
		return nil
	}
	var out []string
	if !up.TLS {
		out = append(out, fmt.Sprintf("上游 %s 使用明文代理，认证信息与目标域名在入口到上游段不加密", up.Name))
	}
	if up.User == "" {
		out = append(out, fmt.Sprintf("上游 %s 未配置认证，请确认上游按来源 IP 授权", up.Name))
	}
	return out
}

func parsePinSHA256(raw string) (string, error) {
	pin := strings.ToLower(raw)
	if pin == "" {
		return "", nil
	}
	if strings.Contains(pin, ":") {
		parts := strings.Split(pin, ":")
		for _, part := range parts {
			if len(part) != 2 {
				return "", errors.New("证书指纹格式无效")
			}
		}
		pin = strings.Join(parts, "")
	}
	if _, err := hex.DecodeString(pin); err != nil || len(pin) != 64 {
		return "", errors.New("需要完整的 SHA-256 证书指纹")
	}
	return pin, nil
}

// Proxy upstreams allow loopback and private IPv4 (e.g. local WARP), while
// blocking unspecified, link-local (cloud metadata), multicast and single-label hosts.
func proxyAddress(s string) (string, error) {
	if ip, e := netip.ParseAddr(s); e == nil && ip.Is4() && ip.As4()[0] != 0 && ip.As4()[0] < 224 && (ip.IsGlobalUnicast() || ip.IsLoopback()) {
		return ip.String(), nil
	}
	names, e := probe.Domains(s)
	if e == nil && len(names) == 1 && names[0] == strings.ToLower(s) {
		return names[0], nil
	}
	return "", errors.New("代理上游地址无效，请使用 IPv4 或域名")
}

func decodeBase64UserPass(raw string) (string, string, bool) {
	if raw == "" || strings.ContainsAny(raw, "\r\n \t") {
		return "", "", false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding.Strict(),
		base64.RawStdEncoding.Strict(),
		base64.URLEncoding.Strict(),
		base64.RawURLEncoding.Strict(),
	} {
		decoded, err := enc.DecodeString(raw)
		if err != nil || !utf8.Valid(decoded) {
			continue
		}
		s := string(decoded)
		if strings.IndexFunc(s, unicode.IsControl) >= 0 {
			continue
		}
		user, pass, ok := strings.Cut(s, ":")
		if ok && user != "" && pass != "" {
			return user, pass, true
		}
	}
	return "", "", false
}

func parseProxy(u *url.URL) (upstream, error) {
	var empty upstream
	var proto string
	var useTLS bool
	switch u.Scheme {
	case "socks", "socks5", "socks5h":
		proto = socks
	case "http":
		proto = httpProxy
	case "https":
		proto, useTLS = httpProxy, true
	default:
		return empty, errors.New("不支持的代理协议")
	}
	if u.Opaque != "" || (u.Path != "" && u.Path != "/") {
		return empty, errors.New("代理上游链接路径无效")
	}
	host, err := proxyAddress(u.Hostname())
	port, portErr := strconv.Atoi(u.Port())
	if err != nil || portErr != nil || port < 1 || port > 65535 || strconv.Itoa(port) != u.Port() {
		return empty, errors.New("代理上游地址或端口无效")
	}
	var user, pass string
	if u.User != nil {
		var hasPass bool
		user = u.User.Username()
		pass, hasPass = u.User.Password()
		if !hasPass && proto == socks {
			if decUser, decPass, ok := decodeBase64UserPass(user); ok {
				user, pass, hasPass = decUser, decPass, true
			}
		}
		if !hasPass || user == "" || pass == "" {
			return empty, errors.New("代理上游须同时提供非空的用户名和密码，或省略认证")
		}
		if len(user) > 255 || len(pass) > 255 || !utf8.ValidString(user) || !utf8.ValidString(pass) ||
			strings.IndexFunc(user, unicode.IsControl) >= 0 || strings.IndexFunc(pass, unicode.IsControl) >= 0 {
			return empty, errors.New("代理上游用户名或密码无效")
		}
		if proto == httpProxy && strings.Contains(user, ":") {
			return empty, errors.New("HTTP 代理用户名不能包含冒号")
		}
	}
	var sni, pin string
	if !useTLS {
		if u.RawQuery != "" || u.ForceQuery {
			return empty, errors.New("SOCKS5 和 HTTP 代理链接不支持查询参数")
		}
	} else {
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return empty, errors.New("HTTPS 代理参数无效")
		}
		for k, vals := range q {
			if k == "insecure" {
				return empty, errors.New("禁止跳过 HTTPS 代理证书验证，自签证书请提供 pinSHA256")
			}
			if len(vals) != 1 || vals[0] == "" || (k != "sni" && k != "pinSHA256") {
				return empty, errors.New("HTTPS 代理链接包含不支持、重复或空参数")
			}
		}
		sni = host
		if q.Has("sni") {
			sni, err = proxyAddress(q.Get("sni"))
			if err != nil {
				return empty, errors.New("HTTPS 代理 SNI 无效")
			}
		}
		if q.Has("pinSHA256") {
			pin, err = parsePinSHA256(q.Get("pinSHA256"))
			if err != nil {
				return empty, fmt.Errorf("HTTPS 代理%w", err)
			}
		}
	}
	return upstream{Host: host, Port: port, Protocol: proto, User: user, Pass: pass, TLS: useTLS, SNI: sni, Pin: pin}, nil
}

func (up upstream) proxyOutbound() object {
	settings := object{"address": up.Host, "port": up.Port}
	if up.User != "" {
		settings["user"], settings["pass"] = up.User, up.Pass
	}
	out := object{"protocol": up.protocol(), "settings": settings}
	if up.TLS {
		tlsConfig := object{"serverName": up.SNI, "minVersion": "1.2"}
		if up.Pin != "" {
			tlsConfig["pinnedPeerCertSha256"] = up.Pin
		}
		out["streamSettings"] = object{"network": "raw", "security": "tls", "tlsSettings": tlsConfig}
	}
	return out
}

type probeTargetKey struct{}

func withProbeTarget(ctx context.Context, target string) context.Context {
	if target == "" {
		return ctx
	}
	return context.WithValue(ctx, probeTargetKey{}, target)
}

func probeTarget(ctx context.Context) string {
	if target, ok := ctx.Value(probeTargetKey{}).(string); ok && target != "" {
		return target
	}
	return "example.com"
}

func verifyPinnedCert(rawCerts [][]byte, sni, pin string) error {
	if len(rawCerts) == 0 {
		return errors.New("服务器未提供证书")
	}
	if fmt.Sprintf("%x", sha256.Sum256(rawCerts[0])) != pin {
		return errors.New("证书指纹不匹配")
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	_, err = leaf.Verify(x509.VerifyOptions{DNSName: sni, Roots: roots})
	return err
}

func probeProxy(ctx context.Context, up upstream) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addr := net.JoinHostPort(up.Host, strconv.Itoa(up.Port))
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("上游 %s %w", up.Name, errProxyUnreachable)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if up.protocol() == socks {
		return probeSocks5(ctx, conn, up)
	}
	if up.TLS {
		tlsConfig := &tls.Config{ServerName: up.SNI, MinVersion: tls.VersionTLS12}
		if up.Pin != "" {
			tlsConfig.InsecureSkipVerify = true
			tlsConfig.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				return verifyPinnedCert(rawCerts, up.SNI, up.Pin)
			}
		}
		tlsConn := tls.Client(conn, tlsConfig)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("上游 %s %w", up.Name, errProxyTLS)
		}
		conn = tlsConn
	}
	return probeHTTPConnect(ctx, conn, up)
}

func probeSocks5(ctx context.Context, conn net.Conn, up upstream) error {
	method := byte(0x00)
	if up.User != "" {
		method = 0x02
	}
	if _, err := conn.Write([]byte{0x05, 0x01, method}); err != nil {
		return fmt.Errorf("上游 %s %w", up.Name, errProxyUnreachable)
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return fmt.Errorf("上游 %s %w", up.Name, errProxyUnreachable)
	}
	if reply[0] != 0x05 {
		return fmt.Errorf("上游 %s %w", up.Name, errProxyRefused)
	}
	if reply[1] != method {
		return fmt.Errorf("上游 %s %w", up.Name, errProxyAuth)
	}
	if method == 0x02 {
		buf := make([]byte, 0, 3+len(up.User)+len(up.Pass))
		buf = append(buf, 0x01, byte(len(up.User)))
		buf = append(buf, up.User...)
		buf = append(buf, byte(len(up.Pass)))
		buf = append(buf, up.Pass...)
		if _, err := conn.Write(buf); err != nil {
			return fmt.Errorf("上游 %s %w", up.Name, errProxyUnreachable)
		}
		var authReply [2]byte
		if _, err := io.ReadFull(conn, authReply[:]); err != nil {
			return fmt.Errorf("上游 %s %w", up.Name, errProxyUnreachable)
		}
		if authReply[0] != 0x01 || authReply[1] != 0x00 {
			return fmt.Errorf("上游 %s %w", up.Name, errProxyAuth)
		}
	}
	authority := probeTarget(ctx)
	host, portStr, err := net.SplitHostPort(authority)
	if err != nil {
		host, portStr = authority, "443"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		port = 443
	}
	var req []byte
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
		a := ip.As4()
		req = []byte{0x05, 0x01, 0x00, 0x01, a[0], a[1], a[2], a[3]}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return fmt.Errorf("上游 %s %w", up.Name, errProxyRefused)
		}
		req = make([]byte, 0, 7+len(host))
		req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("上游 %s %w", up.Name, errProxyUnreachable)
	}
	var resp [4]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("上游 %s %w", up.Name, errProxyUnreachable)
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("上游 %s %w", up.Name, errProxyRefused)
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("上游 %s %w (SOCKS5 0x%02x)", up.Name, errProxyRefused, resp[1])
	}
	return nil
}

func probeHTTPConnect(ctx context.Context, conn net.Conn, up upstream) error {
	authority := probeTarget(ctx)
	if _, _, err := net.SplitHostPort(authority); err != nil {
		authority = net.JoinHostPort(authority, "443")
	}
	var req bytes.Buffer
	fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", authority, authority)
	if up.User != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(up.User + ":" + up.Pass))
		fmt.Fprintf(&req, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	req.WriteString("\r\n")
	if _, err := conn.Write(req.Bytes()); err != nil {
		return fmt.Errorf("上游 %s %w", up.Name, errProxyUnreachable)
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, 16*1024)), &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fmt.Errorf("上游 %s %w", up.Name, errProxyUnreachable)
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if resp.StatusCode == http.StatusProxyAuthRequired {
		return fmt.Errorf("上游 %s %w", up.Name, errProxyAuth)
	}
	return fmt.Errorf("上游 %s %w (HTTP %d)", up.Name, errProxyRefused, resp.StatusCode)
}
