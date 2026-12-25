package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestProxyParse(t *testing.T) {
	maxUser := strings.Repeat("u", 255)
	maxPass := strings.Repeat("p", 255)
	b64Cred := base64.StdEncoding.EncodeToString([]byte("vuser:v:pass"))
	b64Raw := base64.RawURLEncoding.EncodeToString([]byte("u2:p2"))
	pinHex := strings.Repeat("ab", 32)
	var colonParts []string
	for i := 0; i < 64; i += 2 {
		colonParts = append(colonParts, strings.ToUpper(pinHex[i:i+2]))
	}
	pinColon := strings.Join(colonParts, ":")

	valid := []struct {
		name string
		link string
		want upstream
	}{
		{
			"socks5 auth",
			"socks5://alice:s3cr3t@203.0.113.20:1080#remark",
			upstream{Host: "203.0.113.20", Port: 1080, Protocol: socks, User: "alice", Pass: "s3cr3t"},
		},
		{
			"socks alias trailing slash",
			"socks://alice:s3cr3t@proxy.example.com:1080/",
			upstream{Host: "proxy.example.com", Port: 1080, Protocol: socks, User: "alice", Pass: "s3cr3t"},
		},
		{
			"socks5h percent encoded",
			"socks5h://u%201:p%40%3A2@Proxy.Example.COM:1080",
			upstream{Host: "proxy.example.com", Port: 1080, Protocol: socks, User: "u 1", Pass: "p@:2"},
		},
		{
			"v2rayN base64 padded",
			"socks://" + b64Cred + "@1.2.3.4:1080#v2rayN",
			upstream{Host: "1.2.3.4", Port: 1080, Protocol: socks, User: "vuser", Pass: "v:pass"},
		},
		{
			"v2rayN base64 raw",
			"socks://" + b64Raw + "@1.2.3.4:1080",
			upstream{Host: "1.2.3.4", Port: 1080, Protocol: socks, User: "u2", Pass: "p2"},
		},
		{
			"socks5 loopback no auth",
			"socks5://127.0.0.1:40000",
			upstream{Host: "127.0.0.1", Port: 40000, Protocol: socks},
		},
		{
			"socks5 255 byte boundary",
			"socks5://" + maxUser + ":" + maxPass + "@10.0.0.2:1080",
			upstream{Host: "10.0.0.2", Port: 1080, Protocol: socks, User: maxUser, Pass: maxPass},
		},
		{
			"http auth",
			"http://user:p%3Aass@192.168.1.5:8080",
			upstream{Host: "192.168.1.5", Port: 8080, Protocol: httpProxy, User: "user", Pass: "p:ass"},
		},
		{
			"http no auth",
			"http://100.64.0.5:8080/",
			upstream{Host: "100.64.0.5", Port: 8080, Protocol: httpProxy},
		},
		{
			"https default sni",
			"https://user:pass@proxy.example.com:443",
			upstream{Host: "proxy.example.com", Port: 443, Protocol: httpProxy, User: "user", Pass: "pass", TLS: true, SNI: "proxy.example.com"},
		},
		{
			"https custom sni and colon pin",
			"https://user:pass@127.0.0.1:8443/?sni=Proxy.Example.com&pinSHA256=" + pinColon,
			upstream{Host: "127.0.0.1", Port: 8443, Protocol: httpProxy, User: "user", Pass: "pass", TLS: true, SNI: "proxy.example.com", Pin: pinHex},
		},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseUpstream(tc.link)
			if err != nil || got != tc.want {
				t.Fatalf("got (%+v, %v), want %+v", got, err, tc.want)
			}
		})
	}

	const secret = "SuperSecretPass99"
	invalid := []string{
		"socks4://1.2.3.4:1080",
		"socks5://1.2.3.4:1080\nsocks5://1.2.3.5:1080",
		"socks5://alice:" + secret + "@1.2.3.4:1080/sub",
		"http://alice:" + secret + "@1.2.3.4:8080/proxy",
		"socks5://alice:" + secret + "@1.2.3.4:1080?foo=bar",
		"socks5://alice:" + secret + "@1.2.3.4:1080?",
		"http://alice:" + secret + "@1.2.3.4:8080?sni=example.com",
		"https://alice:" + secret + "@proxy.example.com:443?insecure=1",
		"https://alice:" + secret + "@proxy.example.com:443?insecure=true&pinSHA256=" + pinHex,
		"https://alice:" + secret + "@proxy.example.com:443?unknown=1",
		"https://alice:" + secret + "@proxy.example.com:443?sni=a.example.com&sni=b.example.com",
		"https://alice:" + secret + "@proxy.example.com:443?pinSHA256=",
		"https://alice:" + secret + "@proxy.example.com:443?pinSHA256=deadbeef",
		"https://alice:" + secret + "@proxy.example.com:443?sni=localhost",
		"socks5://onlyuser@1.2.3.4:1080",
		"socks5://user:@1.2.3.4:1080",
		"socks5://:" + secret + "@1.2.3.4:1080",
		"socks5://@1.2.3.4:1080",
		"http://onlyuser@1.2.3.4:8080",
		"http://u%3A1:" + secret + "@1.2.3.4:8080",
		"socks5://" + strings.Repeat("u", 256) + ":" + secret + "@1.2.3.4:1080",
		"socks5://alice:" + strings.Repeat("p", 256) + "@1.2.3.4:1080",
		"socks5://alice:bad%00" + secret + "@1.2.3.4:1080",
		"socks5://alice:bad%0a" + secret + "@1.2.3.4:1080",
		"socks5://1.2.3.4",
		"socks5://1.2.3.4:0",
		"socks5://1.2.3.4:65536",
		"socks5://1.2.3.4:01080",
		"socks5://0.0.0.0:1080",
		"socks5://0.1.2.3:1080",
		"socks5://169.254.169.254:80",
		"http://169.254.169.254:80",
		"socks5://224.0.0.1:1080",
		"socks5://255.255.255.255:1080",
		"socks5://localhost:1080",
		"socks5://[::1]:1080",
		"socks5://[2001:db8::1]:1080",
	}
	for _, link := range invalid {
		if _, err := parseUpstream(link); err == nil {
			t.Fatalf("accepted invalid proxy link %q", link)
		} else if strings.Contains(err.Error(), secret) {
			t.Fatalf("error disclosed secret for %q: %v", link, err)
		}
	}
}

func TestProxySelfLoopAndDedup(t *testing.T) {
	n := testNode(t)
	if err := n.configureHy2(request{hy2Port: "54443"}); err != nil {
		t.Fatal(err)
	}
	for _, self := range []upstream{
		{Name: "loop1", Host: "127.0.0.1", Port: n.Port, Protocol: socks},
		{Name: "loop2", Host: "127.0.0.9", Port: n.Port, Protocol: httpProxy},
		{Name: "loop3", Host: n.Host, Port: n.Port, Protocol: socks},
		{Name: "loop4", Host: "127.0.0.1", Port: n.Hy2.Port, Protocol: httpProxy},
		{Name: "loop5", Host: n.Host, Port: n.Hy2.Port, Protocol: socks},
	} {
		check := n
		check.Upstreams = []upstream{self}
		if err := check.checkRoutes(); err == nil {
			t.Fatalf("accepted self-loop proxy %+v", self)
		}
	}
	okNode := n
	okNode.Upstreams = []upstream{{Name: "warp", Host: "127.0.0.1", Port: 40000, Protocol: socks}}
	if err := okNode.checkRoutes(); err != nil {
		t.Fatal("rejected valid loopback proxy", err)
	}

	// Same gateway host:port with different usernames (e.g. geo-routed sessions) must be allowed.
	routes, err := sortedUpstreams([]upstream{
		{Name: "JP", Host: "203.0.113.9", Port: 1080, Protocol: socks, User: "acct-jp", Pass: "p1"},
		{Name: "US", Host: "203.0.113.9", Port: 1080, Protocol: socks, User: "acct-us", Pass: "p1"},
		{Name: "HTTP", Host: "203.0.113.9", Port: 1080, Protocol: httpProxy, User: "acct-us", Pass: "p1"},
		{Name: "HTTPS", Host: "203.0.113.9", Port: 1080, Protocol: httpProxy, TLS: true, SNI: "203.0.113.9", User: "acct-us", Pass: "p1"},
	})
	if err != nil || len(routes) != 4 {
		t.Fatal("rejected distinct proxy routes on same host:port", err)
	}
	if _, err := sortedUpstreams([]upstream{
		{Name: "A", Host: "203.0.113.9", Port: 1080, Protocol: socks, User: "same", Pass: "p1"},
		{Name: "B", Host: "203.0.113.9", Port: 1080, Protocol: socks, User: "same", Pass: "p2"},
	}); err == nil {
		t.Fatal("accepted duplicate proxy host:port:user")
	}
}

func TestProxyRevisionCompatibility(t *testing.T) {
	// A v1.5 revision with VLESS and Hy2 upstreams must omit all new proxy fields
	// and preserve its exact revision ID byte for byte.
	n := testNode(t)
	n.UUID = "00000000-0000-4000-8000-000000000010"
	n.ShortID = "0102030405060708"
	n.Upstreams = []upstream{
		{Name: "hy", Host: "198.51.100.2", Port: 443, SNI: "hy.example.com", Auth: "hy-secret"},
		{Name: "vl", Host: "198.51.100.1", Port: 443, UUID: "00000000-0000-4000-8000-000000000020", SNI: "vl.example.com", Public: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ShortID: "1122334455667788"},
	}
	raw := asJSON(n)
	for _, field := range []string{`"Protocol"`, `"User"`, `"Pass"`, `"TLS"`} {
		if bytes.Contains(raw, []byte(field)) {
			t.Fatalf("legacy revision serialized new field %s", field)
		}
	}
	if n.Upstreams[0].protocol() != hy2 || n.Upstreams[1].protocol() != vless {
		t.Fatal("legacy protocol inference broke")
	}

	// Downgrade safety: a v1.5 reader dropping unknown fields from a v1.6 SOCKS
	// revision must compute a different SHA-256 and reject the revision rather
	// than misrendering the SOCKS upstream as VLESS.
	v16 := n
	v16.Upstreams = []upstream{{Name: "warp", Host: "127.0.0.1", Port: 40000, Protocol: socks, User: "u", Pass: "p"}}
	type legacyUpstream struct {
		Name, Host                 string
		Port                       int
		UUID, SNI, Public, ShortID string
		Auth                       string `json:",omitempty"`
		Pin                        string `json:",omitempty"`
	}
	type legacyNode struct {
		Host, UUID, Private, ShortID string
		Port                         int
		SNI, Zone                    string
		Tag                          string                  `json:",omitempty"`
		Tags                         string                  `json:",omitempty"`
		Upstreams                    []legacyUpstream        `json:",omitempty"`
		AllowDirect                  bool                    `json:",omitempty"`
		RetiredDefault               bool                    `json:",omitempty"`
		RouteLabels                  bool                    `json:",omitempty"`
		MLKEMHint                    bool                    `json:",omitempty"`
		InOutLabels                  bool                    `json:",omitempty"`
		DirectUsesTag                bool                    `json:",omitempty"`
		NameSuffix                   bool                    `json:",omitempty"`
		Hy2                          *hy2Listener            `json:",omitempty"`
		Links                        map[string]linkIdentity `json:",omitempty"`
	}
	var oldReader legacyNode
	if err := json.Unmarshal(asJSON(v16), &oldReader); err != nil {
		t.Fatal(err)
	}
	oldID := fmt.Sprintf("%x", sha256.Sum256(asJSON(oldReader)))
	if oldID == v16.id() {
		t.Fatal("v1.5 reader accepted v1.6 proxy revision as valid")
	}
}

func TestProxyRenderAndXrayValidation(t *testing.T) {
	pin := strings.Repeat("cd", 32)
	n := testNode(t)
	n.Upstreams = []upstream{
		{Name: "h-auth", Host: "203.0.113.11", Port: 8080, Protocol: httpProxy, User: "httpUser1", Pass: "httpPass1"},
		{Name: "h-noauth", Host: "127.0.0.1", Port: 8081, Protocol: httpProxy},
		{Name: "hs-ca", Host: "proxy.example.com", Port: 443, Protocol: httpProxy, TLS: true, SNI: "proxy.example.com", User: "httpsUser2", Pass: "httpsPass2"},
		{Name: "hs-pin", Host: "127.0.0.1", Port: 8443, Protocol: httpProxy, TLS: true, SNI: "proxy.example.com", Pin: pin},
		{Name: "s-auth", Host: "203.0.113.12", Port: 1080, Protocol: socks, User: "socksUser3", Pass: "socksPass3"},
		{Name: "s-noauth", Host: "127.0.0.1", Port: 40000, Protocol: socks},
	}
	b, err := n.render()
	if err != nil {
		t.Fatal(err)
	}
	// Credentials must never leak into client config or URI.
	for _, secret := range []string{"httpUser1", "httpPass1", "httpsUser2", "httpsPass2", "socksUser3", "socksPass3"} {
		if bytes.Contains(b.client, []byte(secret)) || bytes.Contains(b.uri, []byte(secret)) {
			t.Fatalf("proxy credential %q leaked into client bundle", secret)
		}
	}
	if bytes.Count(b.uri, []byte("vless://")) != 6 {
		t.Fatalf("expected 6 daily VLESS links, got %s", b.uri)
	}
	var srv struct {
		Outbounds []struct {
			Tag            string
			Protocol       string
			Settings       map[string]any
			StreamSettings map[string]any `json:"streamSettings"`
		}
	}
	if err := json.Unmarshal(b.server, &srv); err != nil {
		t.Fatal(err)
	}
	if len(srv.Outbounds) != 7 || srv.Outbounds[0].Protocol != "blackhole" {
		t.Fatal("unexpected outbounds structure")
	}
	// s-noauth is exit-6 (index 6)
	if _, hasUser := srv.Outbounds[6].Settings["user"]; hasUser {
		t.Fatal("no-auth socks outbound included user key")
	}
	// hs-pin is exit-4 (index 4)
	tlsSettings := srv.Outbounds[4].StreamSettings["tlsSettings"].(map[string]any)
	if tlsSettings["serverName"] != "proxy.example.com" || tlsSettings["pinnedPeerCertSha256"] != pin {
		t.Fatal("missing TLS settings or pin on https outbound")
	}
	if exe := os.Getenv("XRAY_TEST_EXE"); exe != "" {
		if err := verifyConfigs(exe, b); err != nil {
			t.Fatal("Xray rejected rendered proxy outbounds", err)
		}
	}
}

func startMockSocks5(t *testing.T, wantUser, wantPass string, allowForward bool, rejectGreeting bool, connectReply ...byte) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	replyCode := byte(0x00)
	if len(connectReply) > 0 {
		replyCode = connectReply[0]
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if rejectGreeting {
					_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
					return
				}
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				needAuth := wantUser != ""
				wantMethod := byte(0x00)
				if needAuth {
					wantMethod = 0x02
				}
				if !bytes.Contains(methods, []byte{wantMethod}) {
					_, _ = conn.Write([]byte{0x05, 0xFF})
					return
				}
				_, _ = conn.Write([]byte{0x05, wantMethod})
				if needAuth {
					var ver [2]byte
					if _, err := io.ReadFull(conn, ver[:]); err != nil || ver[0] != 0x01 {
						return
					}
					u := make([]byte, ver[1])
					if _, err := io.ReadFull(conn, u); err != nil {
						return
					}
					var plen [1]byte
					if _, err := io.ReadFull(conn, plen[:]); err != nil {
						return
					}
					p := make([]byte, plen[0])
					if _, err := io.ReadFull(conn, p); err != nil {
						return
					}
					if string(u) != wantUser || string(p) != wantPass {
						_, _ = conn.Write([]byte{0x01, 0x01})
						return
					}
					_, _ = conn.Write([]byte{0x01, 0x00})
				}
				// Read SOCKS5 CONNECT request.
				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
					return
				}
				var host string
				switch req[3] {
				case 0x01:
					var ip [4]byte
					if _, err := io.ReadFull(conn, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				case 0x03:
					var l [1]byte
					if _, err := io.ReadFull(conn, l[:]); err != nil {
						return
					}
					dom := make([]byte, l[0])
					if _, err := io.ReadFull(conn, dom); err != nil {
						return
					}
					host = string(dom)
				default:
					_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				var portBuf [2]byte
				if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
					return
				}
				if replyCode != 0x00 {
					_, _ = conn.Write([]byte{0x05, replyCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				if !allowForward {
					_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
					return
				}
				targetAddr := net.JoinHostPort(host, fmt.Sprintf("%d", binary.BigEndian.Uint16(portBuf[:])))
				up, err := net.DialTimeout("tcp4", targetAddr, 3*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				_ = conn.SetDeadline(time.Time{})
				go func() { _, _ = io.Copy(up, conn); _ = up.Close() }()
				_, _ = io.Copy(conn, up)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func startMockHTTPProxy(t *testing.T, wantUser, wantPass string, statusCode int, allowForward bool, tlsCfg *tls.Config) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if statusCode == -1 {
					return // abrupt EOF
				}
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				if wantUser != "" {
					want := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))
					if req.Header.Get("Proxy-Authorization") != want {
						_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n")
						return
					}
				}
				if statusCode != http.StatusOK {
					_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\n\r\n", statusCode, http.StatusText(statusCode))
					return
				}
				if !allowForward {
					_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
					return
				}
				up, err := net.DialTimeout("tcp4", req.Host, 3*time.Second)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				_ = conn.SetDeadline(time.Time{})
				go func() { _, _ = io.Copy(up, br); _ = up.Close() }()
				_, _ = io.Copy(conn, up)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func selfSignedTLS(t *testing.T, dnsName string, ip string) (*tls.Config, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if dnsName != "" {
		tmpl.DNSNames = []string{dnsName}
	}
	if ip != "" {
		tmpl.IPAddresses = []net.IP{net.ParseIP(ip)}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pin := fmt.Sprintf("%x", sha256.Sum256(der))
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, pin
}

func TestProbeProxy(t *testing.T) {
	ctx := withProbeTarget(context.Background(), "tls.example.com")

	// SOCKS5 no auth & password auth
	noAuthPort, stopNoAuth := startMockSocks5(t, "", "", false, false)
	defer stopNoAuth()
	authPort, stopAuth := startMockSocks5(t, "u1", "secretP1", false, false)
	defer stopAuth()
	badProtoPort, stopBadProto := startMockSocks5(t, "", "", false, true)
	defer stopBadProto()
	refusedPort, stopRefused := startMockSocks5(t, "", "", false, false, 0x02)
	defer stopRefused()
	closedPort := tcpPort(t)

	if err := probeProxy(ctx, upstream{Name: "s0", Host: "127.0.0.1", Port: noAuthPort, Protocol: socks}); err != nil {
		t.Fatal("socks5 no-auth failed", err)
	}
	if err := probeProxy(ctx, upstream{Name: "s1", Host: "127.0.0.1", Port: authPort, Protocol: socks, User: "u1", Pass: "secretP1"}); err != nil {
		t.Fatal("socks5 auth failed", err)
	}
	for _, tc := range []struct {
		name string
		up   upstream
		want error
	}{
		{"socks wrong pass", upstream{Name: "s", Host: "127.0.0.1", Port: authPort, Protocol: socks, User: "u1", Pass: "wrongSecret"}, errProxyAuth},
		{"socks missing auth", upstream{Name: "s", Host: "127.0.0.1", Port: authPort, Protocol: socks}, errProxyAuth},
		{"socks unexpected auth", upstream{Name: "s", Host: "127.0.0.1", Port: noAuthPort, Protocol: socks, User: "u1", Pass: "secretP1"}, errProxyAuth},
		{"socks bad protocol", upstream{Name: "s", Host: "127.0.0.1", Port: badProtoPort, Protocol: socks}, errProxyRefused},
		{"socks connect refused", upstream{Name: "s", Host: "127.0.0.1", Port: refusedPort, Protocol: socks}, errProxyRefused},
		{"socks unreachable", upstream{Name: "s", Host: "127.0.0.1", Port: closedPort, Protocol: socks}, errProxyUnreachable},
	} {
		err := probeProxy(ctx, tc.up)
		if !errors.Is(err, tc.want) || strings.Contains(err.Error(), tc.up.Pass) && tc.up.Pass != "" {
			t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}

	// HTTP CONNECT
	httpOK, stopHTTPOK := startMockHTTPProxy(t, "hu", "secretH1", http.StatusOK, false, nil)
	defer stopHTTPOK()
	httpNoAuth, stopHTTPNoAuth := startMockHTTPProxy(t, "", "", http.StatusOK, false, nil)
	defer stopHTTPNoAuth()
	http403, stopHTTP403 := startMockHTTPProxy(t, "hu", "secretH1", http.StatusForbidden, false, nil)
	defer stopHTTP403()
	httpEOF, stopHTTPEOF := startMockHTTPProxy(t, "", "", -1, false, nil)
	defer stopHTTPEOF()

	if err := probeProxy(ctx, upstream{Name: "h0", Host: "127.0.0.1", Port: httpNoAuth, Protocol: httpProxy}); err != nil {
		t.Fatal("http no-auth failed", err)
	}
	if err := probeProxy(ctx, upstream{Name: "h1", Host: "127.0.0.1", Port: httpOK, Protocol: httpProxy, User: "hu", Pass: "secretH1"}); err != nil {
		t.Fatal("http auth failed", err)
	}
	for _, tc := range []struct {
		name string
		up   upstream
		want error
	}{
		{"http 407", upstream{Name: "h", Host: "127.0.0.1", Port: httpOK, Protocol: httpProxy, User: "hu", Pass: "badSecret"}, errProxyAuth},
		{"http 403", upstream{Name: "h", Host: "127.0.0.1", Port: http403, Protocol: httpProxy, User: "hu", Pass: "secretH1"}, errProxyRefused},
		{"http eof", upstream{Name: "h", Host: "127.0.0.1", Port: httpEOF, Protocol: httpProxy}, errProxyUnreachable},
		{"http unreachable", upstream{Name: "h", Host: "127.0.0.1", Port: closedPort, Protocol: httpProxy}, errProxyUnreachable},
	} {
		err := probeProxy(ctx, tc.up)
		if !errors.Is(err, tc.want) || strings.Contains(err.Error(), tc.up.Pass) && tc.up.Pass != "" {
			t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}

	// HTTPS CONNECT with self-signed cert + pinSHA256
	tlsCfg, pin := selfSignedTLS(t, "proxy.example.com", "127.0.0.1")
	httpsPort, stopHTTPS := startMockHTTPProxy(t, "su", "secretTLS", http.StatusOK, false, tlsCfg)
	defer stopHTTPS()
	if err := probeProxy(ctx, upstream{Name: "hs", Host: "127.0.0.1", Port: httpsPort, Protocol: httpProxy, TLS: true, SNI: "proxy.example.com", Pin: pin, User: "su", Pass: "secretTLS"}); err != nil {
		t.Fatal("https pinned probe failed", err)
	}
	for _, tc := range []struct {
		name string
		up   upstream
		want error
	}{
		{"https wrong pin", upstream{Name: "hs", Host: "127.0.0.1", Port: httpsPort, Protocol: httpProxy, TLS: true, SNI: "proxy.example.com", Pin: strings.Repeat("0", 64), User: "su", Pass: "secretTLS"}, errProxyTLS},
		{"https wrong sni", upstream{Name: "hs", Host: "127.0.0.1", Port: httpsPort, Protocol: httpProxy, TLS: true, SNI: "other.example.com", Pin: pin, User: "su", Pass: "secretTLS"}, errProxyTLS},
		{"https untrusted ca", upstream{Name: "hs", Host: "127.0.0.1", Port: httpsPort, Protocol: httpProxy, TLS: true, SNI: "proxy.example.com", User: "su", Pass: "secretTLS"}, errProxyTLS},
		{"https 407 after tls", upstream{Name: "hs", Host: "127.0.0.1", Port: httpsPort, Protocol: httpProxy, TLS: true, SNI: "proxy.example.com", Pin: pin, User: "su", Pass: "wrongTLS"}, errProxyAuth},
	} {
		err := probeProxy(ctx, tc.up)
		if !errors.Is(err, tc.want) || strings.Contains(err.Error(), tc.up.Pass) {
			t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestProxyDeploymentLifecycle(t *testing.T) {
	d, r, m, _ := setup(t)
	dir := filepath.Dir(r.path)
	r.tags = []string{"HK"}
	base := deployForTest(t, d, r)

	writeFile := func(name, content string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const sPass, hPass, hsPass = "socksSecret123", "httpSecret456", "httpsSecret789"
	pubSocks := writeFile("pub-socks.uri", "socks5://203.0.113.50:1080")
	localWarp := writeFile("warp.uri", "socks5://warpuser:"+sPass+"@127.0.0.1:40000")
	pubHTTP := writeFile("pub-http.uri", "http://huser:"+hPass+"@203.0.113.51:8080")
	pubHTTPS := writeFile("pub-https.uri", "https://hsuser:"+hsPass+"@proxy.example.com:443")

	var phaseAChecks, phaseBChecks atomic.Int64
	d.checkUpstream = func(ctx context.Context, up upstream) error {
		if probeTarget(ctx) != base.SNI {
			t.Errorf("missing probe target in context: got %q, want %q", probeTarget(ctx), base.SNI)
		}
		phaseAChecks.Add(1)
		return nil
	}
	d.prepareVerify = mockVerification(func(_ context.Context, n node) error {
		if n.remote != nil && n.remote.Name != "" {
			phaseBChecks.Add(1)
		}
		return nil
	})

	// Add first proxy upstream (public plaintext + no auth) via upstream add; verify preview metadata & warnings.
	addReq := func(name, file string) request {
		return request{options: options{path: r.path}, edit: "upstream add", upstreamName: name, upstreamFile: file}
	}
	p := previewForTest(t, d, addReq("US-S", pubSocks), base)
	if len(p.After.Upstreams) != 1 || phaseAChecks.Load() != 0 || phaseBChecks.Load() != 0 {
		t.Fatal("preview ran probes or wrong upstream count")
	}

	// Phase A failure must not activate service.
	okCheck := d.checkUpstream
	d.checkUpstream = func(context.Context, upstream) error { return errProxyAuth }
	if _, err := d.up(addReq("US-S", pubSocks)); err == nil || m.starts != 1 {
		t.Fatal("Phase A auth failure did not abort deployment")
	}
	d.checkUpstream = okCheck

	// Phase B failure must not activate service.
	okVerify := d.prepareVerify
	d.prepareVerify = mockVerification(func(_ context.Context, n node) error {
		if n.remote != nil && n.remote.Name == "WARP" {
			return errForwarding
		}
		return nil
	})
	if _, err := d.up(addReq("WARP", localWarp)); err == nil || m.starts != 1 || !strings.Contains(err.Error(), "WARP") {
		t.Fatal("Phase B preflight failure did not abort deployment", err)
	}
	d.prepareVerify = okVerify

	// Add the first three upstreams, then preview adding the fourth to inspect all 4 endpoints & warnings together.
	deployForTest(t, d, addReq("US-S", pubSocks))
	deployForTest(t, d, addReq("WARP", localWarp))
	deployForTest(t, d, addReq("JP-H", pubHTTP))
	phaseAChecks.Store(0)
	phaseBChecks.Store(0)
	p = previewForTest(t, d, addReq("SG-HS", pubHTTPS), base)
	if len(p.After.Upstreams) != 4 || phaseAChecks.Load() != 0 || phaseBChecks.Load() != 0 {
		t.Fatal("preview ran probes or wrong upstream count")
	}
	byName := map[string]routeEndpoint{}
	for _, ep := range p.After.Upstreams {
		byName[ep.Name] = ep
	}
	if byName["US-S"].Protocol != socks || byName["US-S"].Auth != "none" || byName["US-S"].UDP != "unverified" ||
		byName["WARP"].Auth != "password" || byName["JP-H"].Protocol != httpProxy || byName["JP-H"].TLS || byName["JP-H"].UDP != "unsupported" ||
		!byName["SG-HS"].TLS || byName["SG-HS"].Auth != "password" {
		t.Fatalf("wrong routeEndpoint metadata: %+v", byName)
	}
	// Expect warnings for US-S (plaintext + no auth) and JP-H (plaintext), NOT for WARP (loopback) or SG-HS (TLS + auth).
	warnText := strings.Join(p.Warnings, "\n")
	if len(p.Warnings) != 3 || !strings.Contains(warnText, "US-S") || !strings.Contains(warnText, "未配置认证") ||
		!strings.Contains(warnText, "JP-H") || strings.Contains(warnText, "WARP") || strings.Contains(warnText, "SG-HS") {
		t.Fatalf("unexpected warnings: %v", p.Warnings)
	}

	// Successful deployment runs both Phase A and Phase B for all 4 proxy upstreams.
	deployed := deployForTest(t, d, addReq("SG-HS", pubHTTPS))
	if phaseAChecks.Load() != 4 || phaseBChecks.Load() != 4 {
		t.Fatalf("expected 4 Phase A and 4 Phase B checks, got %d and %d", phaseAChecks.Load(), phaseBChecks.Load())
	}

	// Default export must include all 4 SOCKS/HTTP(S) routes as daily routes even with direct off.
	exported := filepath.Join(dir, "daily.uri")
	if err := export(r.path, "uri", exported, ""); err != nil {
		t.Fatal("default export rejected proxy-only daily routes", err)
	}
	daily, err := readSmall(exported)
	if err != nil || strings.Count(daily, "vless://") != 4 {
		t.Fatal("expected 4 daily links in export", err)
	}

	// Inventory, status, diff must never disclose proxy passwords or usernames.
	secrets := []string{sPass, hPass, hsPass, "warpuser", "huser", "hsuser"}
	for _, action := range []string{"list", "upstream list"} {
		for _, asJSON := range []bool{false, true} {
			var out bytes.Buffer
			if err := showInventory(r.path, action, asJSON, &out); err != nil {
				t.Fatal(action, err)
			}
			for _, s := range secrets {
				if strings.Contains(out.String(), s) {
					t.Fatalf("%s (json=%v) leaked %q", action, asJSON, s)
				}
			}
		}
	}

	// Password-only change on WARP must show credentials_changed without leaking secrets.
	localWarp2 := writeFile("warp2.uri", "socks5://warpuser:rotatedSecret999@127.0.0.1:40000")
	rUpdate := request{options: options{path: r.path}, edit: "upstream update", upstreamName: "WARP", upstreamFile: localWarp2}
	updated := deployForTest(t, d, rUpdate)
	var diffOut bytes.Buffer
	if err := showDiff(r.path, deployed.id(), updated.id(), true, &diffOut); err != nil {
		t.Fatal(err)
	}
	var diff revisionDiff
	if err := json.Unmarshal(diffOut.Bytes(), &diff); err != nil || len(diff.Changes) != 1 ||
		!diff.Changes[0].CredentialsChanged || diff.Changes[0].Name != "WARP" {
		t.Fatalf("password-only proxy diff failed: %+v", diff)
	}
	diffOut.Reset()
	if err := showDiff(r.path, deployed.id(), updated.id(), false, &diffOut); err != nil ||
		!strings.Contains(diffOut.String(), "上游凭据已变更") || strings.Contains(diffOut.String(), "rotatedSecret999") || strings.Contains(diffOut.String(), sPass) {
		t.Fatalf("text diff failed or leaked credentials: %s %v", diffOut.String(), err)
	}

	// Enabling Hy2 on the same node must assign S and P protocol codes to SOCKS and HTTP exits.
	rHy2 := request{options: options{path: r.path}, hy2: true}
	mixed := deployForTest(t, d, rHy2)
	if !strings.HasPrefix(mixed.linkName(vless, "US-S"), "HKVtoUSS-") ||
		!strings.HasPrefix(mixed.linkName(vless, "JP-H"), "HKVtoJPP-") ||
		!strings.HasPrefix(mixed.linkName(hy2, "US-S"), "HKHtoUSS-") ||
		!strings.HasPrefix(mixed.linkName(hy2, "SG-HS"), "HKHtoSGP-") {
		t.Fatalf("unexpected Hy2-mode proxy link names: %s, %s, %s, %s",
			mixed.linkName(vless, "US-S"), mixed.linkName(vless, "JP-H"),
			mixed.linkName(hy2, "US-S"), mixed.linkName(hy2, "SG-HS"))
	}

	// An interrupted proxy deployment journal (.pending) must never contain proxy credentials.
	interruptWrite(t, d, func(c deployment) error {
		rRotate := request{options: options{path: r.path, rotatePort: true}}
		_, err := c.up(rRotate)
		return err
	})
	journal, err := managedFile(r.path + ".pending")
	if err != nil {
		t.Fatal("missing journal", err)
	}
	for _, s := range append(secrets, "rotatedSecret999") {
		if strings.Contains(journal, s) {
			t.Fatalf(".pending journal leaked proxy secret %q", s)
		}
	}
	if err := d.recover(r.path, true); err != nil {
		t.Fatal("recovery after proxy interruption failed", err)
	}
}

func TestProxyDiagnosticsAndPruneClassification(t *testing.T) {
	d, r, _, _ := setup(t)
	dir := filepath.Dir(r.path)
	writeFile := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	fOK := writeFile("ok.uri", "socks5://127.0.0.1:40001")
	fAuth := writeFile("auth.uri", "socks5://u:authPass@127.0.0.1:40002")
	fRef := writeFile("ref.uri", "http://u:refPass@127.0.0.1:40003")
	fTLS := writeFile("tls.uri", "https://u:tlsPass@127.0.0.1:40004")
	fDown := writeFile("down.uri", "socks5://127.0.0.1:40005")

	d.checkUpstream = func(context.Context, upstream) error { return nil }
	d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	deployForTest(t, d, r)
	var current node
	for _, spec := range []struct{ name, file string }{
		{"A-OK", fOK}, {"B-AUTH", fAuth}, {"C-REF", fRef}, {"D-TLS", fTLS}, {"E-DOWN", fDown},
	} {
		current = deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: spec.name, upstreamFile: spec.file})
	}

	// Simulate forwarding failures for B, C, D, E with distinct probeProxy classifications.
	d.prepareVerify = mockVerification(func(_ context.Context, entry node) error {
		if entry.UUID == current.entry("A-OK").UUID {
			return nil
		}
		return errForwarding
	})
	d.checkUpstream = func(_ context.Context, up upstream) error {
		switch up.Name {
		case "B-AUTH":
			return errProxyAuth
		case "C-REF":
			return errProxyRefused
		case "D-TLS":
			return errProxyTLS
		case "E-DOWN":
			return errProxyUnreachable
		default:
			return nil
		}
	}

	report, err := d.inspectCurrent(r.path, false)
	if err == nil || len(report.Routes) != 5 {
		t.Fatalf("expected partial failure across 5 routes: %+v, err=%v", report.Routes, err)
	}
	got := map[string]routeResult{}
	for _, rt := range report.Routes {
		got[rt.Name] = rt
	}
	if got["A-OK"].Status != "pass" || got["A-OK"].Upstream != "pass" || got["A-OK"].Trust != "n/a" ||
		got["B-AUTH"].Upstream != "auth_failed" ||
		got["C-REF"].Upstream != "refused" ||
		got["D-TLS"].Trust != "fail" || got["D-TLS"].Upstream != "unreachable" ||
		got["E-DOWN"].Upstream != "unreachable" {
		t.Fatalf("wrong doctor stage classifications: %+v", got)
	}
	var docJSON bytes.Buffer
	_ = report.write(&docJSON, true, err)
	for _, secret := range []string{"authPass", "refPass", "tlsPass"} {
		if strings.Contains(docJSON.String(), secret) {
			t.Fatalf("doctor JSON leaked %q", secret)
		}
	}

	// Prune classification table:
	// 1. C-REF (errProxyRefused) must abort prune and preserve all routes with allowlist hint.
	if removed, err := d.failedUpstreams("test", current); err == nil || len(removed) != 0 || !strings.Contains(err.Error(), "白名单") {
		t.Fatalf("refused proxy was not preserved with hint: removed=%v err=%v", removed, err)
	}

	// 2. When C-REF passes forwarding, B-AUTH, D-TLS, E-DOWN (auth/tls/unreachable) must be pruned.
	d.prepareVerify = mockVerification(func(_ context.Context, entry node) error {
		switch entry.UUID {
		case current.entry("A-OK").UUID, current.entry("C-REF").UUID:
			return nil
		}
		return errForwarding
	})
	removed, err := d.failedUpstreams("test", current)
	if err != nil || strings.Join(removed, ",") != "B-AUTH,D-TLS,E-DOWN" {
		t.Fatalf("expected B-AUTH,D-TLS,E-DOWN pruned, got removed=%v err=%v", removed, err)
	}

	// 3. When probeProxy returns nil for a forwarding-failed proxy, abort conservatively.
	d.checkUpstream = func(context.Context, upstream) error { return nil }
	if removed, err := d.failedUpstreams("test", current); err == nil || len(removed) != 0 || !strings.Contains(err.Error(), "无法区分") {
		t.Fatalf("nil probe error did not abort prune conservatively: removed=%v err=%v", removed, err)
	}

	// 4. Parallel diagnosis probes: 4 failed proxy upstreams taking 120ms each should complete in parallel.
	d.prepareVerify = mockVerification(func(_ context.Context, entry node) error {
		if entry.UUID == current.entry("A-OK").UUID {
			return nil
		}
		return errForwarding
	})
	d.checkUpstream = func(ctx context.Context, _ upstream) error {
		select {
		case <-time.After(120 * time.Millisecond):
			return errProxyUnreachable
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	start := time.Now()
	if _, err := d.inspectCurrent(r.path, false); err == nil {
		t.Fatal("expected partial failure")
	}
	if elapsed := time.Since(start); elapsed >= 400*time.Millisecond {
		t.Fatalf("expected parallel proxy diagnostics (<400ms), took %v", elapsed)
	}
}

func runRealXrayProxySubtest(t *testing.T, exe string, base node, targets []netip.AddrPort, roots *x509.CertPool) {
	t.Helper()
	socksPort, stopSocks := startMockSocks5(t, "suser", "spass", true, false)
	defer stopSocks()
	httpPort, stopHTTP := startMockHTTPProxy(t, "huser", "hpass", http.StatusOK, true, nil)
	defer stopHTTP()
	tlsCfg, pin := selfSignedTLS(t, "proxy.example.com", "127.0.0.1")
	httpsPort, stopHTTPS := startMockHTTPProxy(t, "hsuser", "hspass", http.StatusOK, true, tlsCfg)
	defer stopHTTPS()

	upSocks, err := parseUpstream(fmt.Sprintf("socks5://suser:spass@127.0.0.1:%d", socksPort))
	if err != nil {
		t.Fatal(err)
	}
	upSocks.Name = "SOCKS"
	upHTTP, err := parseUpstream(fmt.Sprintf("http://huser:hpass@127.0.0.1:%d", httpPort))
	if err != nil {
		t.Fatal(err)
	}
	upHTTP.Name = "HTTP"
	upHTTPS, err := parseUpstream(fmt.Sprintf("https://hsuser:hspass@127.0.0.1:%d/?sni=proxy.example.com&pinSHA256=%s", httpsPort, pin))
	if err != nil {
		t.Fatal(err)
	}
	upHTTPS.Name = "HTTPS"

	// Phase B direct preflight through real Xray core for SOCKS5, HTTP, and pinned HTTPS.
	for _, up := range []upstream{upSocks, upHTTP, upHTTPS} {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		err := verifyTransport(ctx, exe, node{SNI: base.SNI, remote: &up}, targets[0], roots)
		cancel()
		if err != nil {
			t.Fatalf("real Xray preflight failed for %s: %v", up.Name, err)
		}
	}
	// Wrong credentials and wrong TLS pin must fail in real Xray preflight.
	badSocks := upSocks
	badSocks.Pass = "wrong"
	badHTTP := upHTTP
	badHTTP.Pass = "wrong"
	badHTTPS := upHTTPS
	badHTTPS.Pin = strings.Repeat("0", 64)
	for _, bad := range []upstream{badSocks, badHTTP, badHTTPS} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := verifyTransport(ctx, exe, node{SNI: base.SNI, remote: &bad}, targets[0], roots)
		cancel()
		if err == nil {
			t.Fatalf("real Xray preflight unexpectedly succeeded for bad %s", bad.Name)
		}
	}

	// Full relay: VLESS entry -> SOCKS5 / HTTP / HTTPS outbounds -> local HTTPS/H2 target.
	relay := testNode(t)
	relay.Host, relay.SNI, relay.Port = base.Host, base.SNI, tcpPort(t)
	relay.Upstreams = []upstream{upHTTP, upHTTPS, upSocks}
	b, err := relay.render()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyConfigs(exe, b); err != nil {
		t.Fatal(err)
	}
	runLocalNode(t, exe, b, relay.Port, targets[1])
	for _, up := range relay.Upstreams {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		err := verifyTransport(ctx, exe, relay.entry(up.Name), targets[0], roots)
		cancel()
		if err != nil {
			t.Fatalf("real Xray relay via %s failed: %v", up.Name, err)
		}
	}
}
