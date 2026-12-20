package app

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testNode(t *testing.T) node {
	t.Helper()
	n, e := newIdentity()
	if e != nil {
		t.Fatal(e)
	}
	n.Host = "203.0.113.10"
	n.SNI = "test.example.com"
	n.Zone = "public"
	n.Port = 51983
	return n
}
func TestLinkAndRevision(t *testing.T) {
	n := testNode(t)
	b, e := n.render()
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(b.client, []byte(n.Private)) || bytes.Contains(b.uri, []byte(n.Private)) {
		t.Fatal("private key leaked")
	}
	u, e := url.Parse(strings.TrimSpace(string(b.uri)))
	if e != nil {
		t.Fatal("invalid URI")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(n.Private)
	key, _ := ecdh.X25519().NewPrivateKey(raw)
	public := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	if u.Scheme != "vless" || u.User.Username() != n.UUID || u.Hostname() != n.Host || u.Port() != "51983" {
		t.Fatal("authority")
	}
	if u.Fragment != "xrayctl-"+n.Host || bytes.Contains(asJSON(n), []byte(`"Tag"`)) {
		t.Fatal("default link name or existing revision format changed")
	}
	for k, v := range map[string]string{"pbk": public, "sni": n.SNI, "sid": n.ShortID, "fp": "chrome", "type": "tcp", "flow": flow, "security": "reality", "encryption": "none"} {
		if u.Query().Get(k) != v {
			t.Fatal(k)
		}
	}
	dir := t.TempDir()
	if e = storeNode(dir, n, b); e != nil {
		t.Fatal(e)
	}
	got, e := readNode(dir, n.id())
	if e != nil || got != n {
		t.Fatal("revision")
	}
	if _, e = readNode(dir, "../evil"); e == nil {
		t.Fatal("untrusted path")
	}
}
func tcpPort(t *testing.T) int {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
func runTestCore(t *testing.T, exe string, v object, port int) {
	t.Helper()
	cmd := exec.Command(exe, "run", "-format", "json", "-c", "stdin:")
	cmd.Stdin = bytes.NewReader(asJSON(v))
	cmd.Dir = filepath.Dir(exe)
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for i := 0; i < 50; i++ {
		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("core did not start")
}
func TestRealXray(t *testing.T) {
	exe := os.Getenv("XRAY_TEST_EXE")
	if exe == "" {
		t.Skip("set XRAY_TEST_EXE for real Xray tests")
	}
	n := testNode(t)
	n.Host = "127.0.0.1"
	n.Port = tcpPort(t)
	n.SNI = "example.com"
	b, err := n.render()
	if err != nil {
		t.Fatal(err)
	}
	if e := verifyConfigs(exe, b); e != nil {
		t.Fatal(e)
	}
	// For the transport test only, use a local TLS endpoint and permit
	// loopback egress to exactly the local server. No public network involved.
	endpoint := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "xrayctl-ok") }))
	endpoint.EnableHTTP2 = true
	endpoint.Config.ErrorLog = log.New(io.Discard, "", 0)
	endpoint.StartTLS()
	defer endpoint.Close()
	var server, client object
	json.Unmarshal(b.server, &server)
	json.Unmarshal(b.client, &client)
	inbound := server["inbounds"].([]any)[0].(object)
	inbound["listen"] = "127.0.0.1"
	inbound["streamSettings"].(object)["realitySettings"].(object)["target"] = endpoint.Listener.Addr().String()
	server["outbounds"].([]any)[0].(object)["settings"] = object{"finalRules": []object{{"action": "allow", "ip": []string{"127.0.0.1/32"}, "port": endpoint.Listener.Addr().(*net.TCPAddr).Port}}}
	runTestCore(t, exe, server, n.Port)
	// Rebuild the entire outbound using only the share link, independent of
	// the generated client configuration that was checked above.
	link, e := url.Parse(strings.TrimSpace(string(b.uri)))
	if e != nil {
		t.Fatal("invalid share URI")
	}
	q := link.Query()
	remotePort, e := strconv.Atoi(link.Port())
	if e != nil {
		t.Fatal("invalid port")
	}
	client["outbounds"] = []object{{
		"protocol": link.Scheme,
		"settings": object{"address": link.Hostname(), "port": remotePort, "id": link.User.Username(), "encryption": q.Get("encryption"), "flow": q.Get("flow")},
		"streamSettings": object{"security": q.Get("security"), "network": q.Get("type"), "realitySettings": object{
			"serverName": q.Get("sni"), "fingerprint": q.Get("fp"), "password": q.Get("pbk"), "shortId": q.Get("sid"),
		}},
	}}
	socks := tcpPort(t)
	client["inbounds"].([]any)[0].(object)["port"] = socks
	runTestCore(t, exe, client, socks)
	proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", socks))
	c := endpoint.Client()
	c.Transport.(*http.Transport).Proxy = http.ProxyURL(proxy)
	c.Timeout = 10 * time.Second
	res, e := c.Get(endpoint.URL + "/probe")
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	if string(data) != "xrayctl-ok" {
		t.Fatal("wrong response")
	}
	if runtime.GOOS == "linux" {
		roots := x509.NewCertPool()
		roots.AddCert(endpoint.Certificate())
		dst := endpoint.Listener.Addr().(*net.TCPAddr).AddrPort()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := verifyTransport(ctx, exe, n, dst, roots); err != nil {
			t.Fatal("local REALITY verification", err)
		}
		n.ShortID = "00"
		if err := verifyTransport(ctx, exe, n, dst, roots); err == nil {
			t.Fatal("REALITY fallback incorrectly counted as success")
		}
	}
}
