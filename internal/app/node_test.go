package app

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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
	n.useCurrentLinkFormat()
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
	const base = "xrayctl-in-default-out-default"
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	const digits = "0123456789"
	suffix := strings.TrimPrefix(u.Fragment, base+"-")
	if len(suffix) != 4 || strings.Trim(suffix, letters+digits) != "" || !strings.ContainsAny(suffix, letters) ||
		!strings.ContainsAny(suffix, digits) || bytes.Contains(asJSON(n), []byte(`"Tag"`)) || bytes.Contains(asJSON(n), []byte(`"Tags"`)) {
		t.Fatal("default link name or existing revision format changed")
	}
	// Fixed identities keep this check independent of random collisions.
	a, other := n, n
	a.UUID = "00000000-0000-4000-8000-000000000001"
	other.UUID = "00000000-0000-4000-8000-000000000002"
	if a.routeDisplayName(directRoute) == other.routeDisplayName(directRoute) || a.routeSuffix("台湾") == a.routeSuffix("日本") {
		t.Fatal("suffix must distinguish both node identities and routes")
	}
	for k, v := range map[string]string{"pbk": public, "sni": n.SNI, "sid": n.ShortID, "fp": "chrome", "type": "tcp", "flow": flow, "security": "reality", "encryption": "none", "support-x25519mlkem768": "true"} {
		if u.Query().Get(k) != v {
			t.Fatal(k)
		}
	}
	dir := t.TempDir()
	if e = storeNode(dir, n, b); e != nil {
		t.Fatal(e)
	}
	got, e := readNode(dir, n.id())
	if e != nil || !reflect.DeepEqual(got, n) || got.routeDisplayName(directRoute) != u.Fragment {
		t.Fatal("revision")
	}
	if _, e = readNode(dir, "../evil"); e == nil {
		t.Fatal("untrusted path")
	}
	legacy := n
	legacy.NameSuffix = false
	if legacy.routeDisplayName(directRoute) != base || bytes.Contains(asJSON(legacy), []byte(`"NameSuffix"`)) {
		t.Fatal("unsuffixed revision changed")
	}
	diff, err := compareRevisions(legacy, n)
	if err != nil || diff.ServerChanged || !diff.ClientChanged || len(diff.Changes) != 1 || diff.Changes[0].Field != "display_names" {
		t.Fatal("suffix migration should only change client display names", err)
	}
	legacy.Tag = "香港"
	legacy.InOutLabels = false
	legacy.DirectUsesTag = false
	legacy.MLKEMHint = false
	previous, err := legacy.render()
	if err != nil || legacy.displayName() != "香港" || bytes.Contains(asJSON(legacy), []byte(`"Tags"`)) ||
		bytes.Contains(asJSON(legacy), []byte(`"InOutLabels"`)) || bytes.Contains(asJSON(legacy), []byte(`"MLKEMHint"`)) || bytes.Contains(previous.uri, []byte(mlkemParam)) {
		t.Fatal("legacy link or revision format changed", err)
	}
	if err = storeNode(dir, legacy, previous); err != nil {
		t.Fatal(err)
	}
	updated := legacy
	updated.appendTags([]string{"01", "香港", "01"})
	if updated.displayName() != "xrayctl-"+n.Host+"-香港-01" || updated.id() == legacy.id() {
		t.Fatal("legacy tag was overwritten or duplicated")
	}
	next, err := updated.render()
	if err != nil || !bytes.Equal(next.server, previous.server) || !bytes.Equal(next.client, previous.client) {
		t.Fatal("adding tags changed connection settings", err)
	}
	if err = verifyRevision(dir, legacy.id(), false); err != nil {
		t.Fatal("legacy revision can no longer be verified", err)
	}
}

func TestUpstreamInput(t *testing.T) {
	n := testNode(t)
	b, err := n.render()
	if err != nil {
		t.Fatal(err)
	}
	link := strings.TrimSpace(string(b.uri))
	up, err := parseUpstream(link)
	if err != nil || up.Host != n.Host || up.UUID != n.UUID || up.SNI != n.SNI || up.ShortID != n.ShortID {
		t.Fatal("cannot import xrayctl link", err)
	}
	const hint = "support-x25519mlkem768=true"
	legacy := strings.Replace(link, hint+"&", "", 1)
	if old, err := parseUpstream(legacy); legacy == link || err != nil || old != up {
		t.Fatal("old and new links must import as the same upstream", err)
	}
	for _, invalid := range []string{
		link + "\n" + link, link + "%zz", strings.Replace(link, "type=tcp", "type=ws", 1),
		strings.Replace(link, hint, hint+"&"+hint, 1),
		strings.Replace(link, hint, mlkemParam+"=false", 1),
		strings.Replace(link, hint, mlkemParam+"=", 1),
		strings.Replace(link, hint, "unknown=true", 1),
		strings.Replace(link, "sid=", "sid=00&sid=", 1), strings.Replace(link, "pbk=", "pbk=%0a", 1),
		strings.Replace(link, n.UUID, "invalid", 1), strings.Replace(link, n.Host, "127.0.0.1", 1),
	} {
		if _, err := parseUpstream(invalid); err == nil || strings.Contains(err.Error(), n.UUID) {
			t.Fatal("bad link accepted or disclosed in error")
		}
	}
	file := filepath.Join(t.TempDir(), "exit.uri")
	if err := os.WriteFile(file, b.uri, 0600); err != nil {
		t.Fatal(err)
	}
	one, err := loadUpstream("one", file)
	if err != nil {
		t.Fatal(err)
	}
	two, err := loadUpstream("two", file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sortedUpstreams([]upstream{one, two}); err == nil {
		t.Fatal("duplicate upstream accepted")
	}
	if err := os.Symlink(file, file+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := loadUpstream(defaultRoute, file+".link"); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadUpstream(defaultRoute, file); err == nil {
		t.Fatal("unprotected file accepted")
	}
	up.Name = defaultRoute
	n.Upstreams = []upstream{up}
	if _, err := n.render(); err == nil {
		t.Fatal("self route accepted")
	}
	for _, args := range [][]string{
		{"up", "--upstream-file", file},
		{"up", "--clear-upstream"},
		{"plan", "--upstream-file", file},
		{"plan", "--clear-upstream"},
	} {
		if err := Run(args, nil); err == nil {
			t.Fatal("removed upstream flag was still accepted on up/plan", args)
		}
	}
	for _, args := range [][]string{
		{"up", "--allow-direct", "--no-direct"},
		{"plan", "--allow-direct", "--no-direct"},
		{"export", "--direct", "--upstream", "direct"},
	} {
		if err := Run(args, nil); err == nil || !strings.Contains(err.Error(), "互斥") {
			t.Fatal("conflicting direct options accepted", args)
		}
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

// Keep real Xray fixtures on loopback. Each freedom exit can reach only
// the TLS endpoint assigned to it. Relay routes are tested as rendered.
func runLocalNode(t *testing.T, exe string, b bundle, port int, dst netip.AddrPort) {
	t.Helper()
	var server object
	if err := json.Unmarshal(b.server, &server); err != nil {
		t.Fatal(err)
	}
	for _, v := range server["inbounds"].([]any) {
		v.(object)["listen"] = "127.0.0.1"
	}
	in := server["inbounds"].([]any)[0].(object)
	in["streamSettings"].(object)["realitySettings"].(object)["target"] = dst.String()
	for _, item := range server["outbounds"].([]any) {
		out := item.(object)
		if out["protocol"] == "freedom" {
			out["settings"] = object{"finalRules": []object{{"action": "allow", "ip": []string{"127.0.0.1/32"}, "port": dst.Port()}}}
		}
	}
	runTestCore(t, exe, server, port)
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
	dst := endpoint.Listener.Addr().(*net.TCPAddr).AddrPort()
	runLocalNode(t, exe, b, n.Port, dst)
	var client object
	if err := json.Unmarshal(b.client, &client); err != nil {
		t.Fatal(err)
	}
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
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := verifyTransport(ctx, exe, n, dst, roots); err != nil {
			t.Fatal("local REALITY verification", err)
		}
		bad := n
		bad.ShortID = "00"
		if err := verifyTransport(ctx, exe, bad, dst, roots); err == nil {
			t.Fatal("REALITY fallback incorrectly counted as success")
		}
		t.Run("relay", func(t *testing.T) {
			other := httptest.NewUnstartedServer(endpoint.Config.Handler)
			other.EnableHTTP2 = true
			other.Config.ErrorLog = log.New(io.Discard, "", 0)
			other.StartTLS()
			defer other.Close()
			roots.AddCert(other.Certificate())
			targets := []netip.AddrPort{dst, other.Listener.Addr().(*net.TCPAddr).AddrPort()}
			second := testNode(t)
			second.SNI, second.Port = n.SNI, tcpPort(t)
			relay := testNode(t)
			relay.Host, relay.SNI = n.Host, n.SNI
			for i, exit := range []node{n, second} {
				// Import with a valid external host, then restrict the fixture to loopback.
				exit.Host = "exit.example.com"
				config, err := exit.render()
				if err != nil {
					t.Fatal(err)
				}
				if i == 1 {
					runLocalNode(t, exe, config, exit.Port, targets[i])
				}
				up, err := parseUpstream(strings.TrimSpace(string(config.uri)))
				if err != nil {
					t.Fatal(err)
				}
				up.Host, up.Name = n.Host, fmt.Sprintf("exit%d", i)
				relay.Upstreams = append(relay.Upstreams, up)
			}
			relay.Port = tcpPort(t)
			config, err := relay.render()
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyConfigs(exe, config); err != nil {
				t.Fatal(err)
			}
			runLocalNode(t, exe, config, relay.Port, dst)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_, err = runChecks(ctx, len(relay.Upstreams), 2, true, func(ctx context.Context, i int) error {
				return verifyTransport(ctx, exe, relay.entry(relay.Upstreams[i].Name), targets[i], roots)
			})
			cancel()
			if err != nil {
				t.Fatal("concurrent relay checks", err)
			}
			for i, up := range relay.Upstreams {
				entry := relay.entry(up.Name)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				err := verifyTransport(ctx, exe, entry, targets[1-i], roots)
				cancel()
				if err == nil {
					t.Fatalf("route %d reached the other exit's target", i)
				}
			}
			t.Run("Hysteria2", func(t *testing.T) {
				direct := httptest.NewUnstartedServer(endpoint.Config.Handler)
				direct.EnableHTTP2 = true
				direct.Config.ErrorLog = log.New(io.Discard, "", 0)
				direct.StartTLS()
				defer direct.Close()
				roots.AddCert(direct.Certificate())
				local := direct.Listener.Addr().(*net.TCPAddr).AddrPort()
				landing := testNode(t)
				landing.Host, landing.SNI, landing.Port = "exit.example.com", n.SNI, tcpPort(t)
				if err := landing.configureHy2(request{hy2: true}); err != nil {
					t.Fatal(err)
				}
				if err := landing.prepareLinks(request{}); err != nil {
					t.Fatal(err)
				}
				b, err := landing.render()
				if err != nil {
					t.Fatal(err)
				}
				runLocalNode(t, exe, b, landing.Port, targets[1])
				uri := landing.clientEntry(route{hy2, directRoute, "direct"}).link("")
				up, err := parseUpstream(strings.TrimSpace(uri))
				if err != nil {
					t.Fatal(err)
				}
				up.Host, up.Name = n.Host, "TW-H"
				mixed := relay
				mixed.Upstreams = []upstream{relay.Upstreams[0], up}
				mixed.Upstreams[0].Name = "TW-V"
				mixed.Tags, mixed.AllowDirect = "HK", true
				for _, mode := range []string{"same", strconv.Itoa(tcpPort(t))} {
					t.Run(mode, func(t *testing.T) {
						mixed.Port = tcpPort(t)
						if err := mixed.configureHy2(request{hy2Port: mode}); err != nil {
							t.Fatal(err)
						}
						if err := mixed.prepareLinks(request{}); err != nil {
							t.Fatal(err)
						}
						b, err := mixed.render()
						if err != nil {
							t.Fatal(err)
						}
						if err := verifyConfigs(exe, b); err != nil {
							t.Fatal(err)
						}
						runLocalNode(t, exe, b, mixed.Port, local)
						test := func(client node, target netip.AddrPort) error {
							ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
							defer cancel()
							return verifyTransport(ctx, exe, client, target, roots)
						}
						if err := test(node{SNI: n.SNI, remote: &up}, targets[1]); err != nil {
							t.Fatal("Hy2 preflight", err)
						}
						for _, p := range mixed.paths() {
							want := map[string]netip.AddrPort{"TW-V": targets[0], "TW-H": targets[1], directRoute: local}[p.name]
							client := mixed.clientEntry(p)
							if err := test(client, want); err != nil {
								t.Fatal("route", p, err)
							}
							if p.name != directRoute && test(client, local) == nil {
								t.Fatal("unauthorized direct exit", p)
							}
						}
						bad := mixed.clientEntry(route{hy2, directRoute, "direct"})
						bad.remote.Pin = strings.Repeat("0", 64)
						if test(bad, local) == nil {
							t.Fatal("wrong certificate pin accepted")
						}
						bad = mixed.clientEntry(route{hy2, directRoute, "direct"})
						bad.remote.Auth += "invalid"
						if test(bad, local) == nil {
							t.Fatal("unknown Hy2 password accepted")
						}

						// An unavailable VLESS exit must not grant a direct
						// path through either entry or affect the Hy2 exit.
						failed := mixed
						failed.Upstreams = append([]upstream(nil), mixed.Upstreams...)
						failed.Port = tcpPort(t)
						failed.Upstreams[0].Port = tcpPort(t)
						failedMode := mode
						if mode != "same" {
							failedMode = strconv.Itoa(tcpPort(t))
						}
						if err := failed.configureHy2(request{hy2Port: failedMode}); err != nil {
							t.Fatal(err)
						}
						cfg, err := failed.render()
						if err != nil {
							t.Fatal(err)
						}
						runLocalNode(t, exe, cfg, failed.Port, local)
						for _, p := range failed.paths() {
							want := local
							if p.exit == hy2 {
								want = targets[1]
							}
							err := test(failed.clientEntry(p), want)
							if p.exit == vless && err == nil || p.exit != vless && err != nil {
								t.Fatal("exit isolation", p, err)
							}
						}
					})
				}
			})
			t.Run("direct", func(t *testing.T) {
				// Only the second exit can reach other. The direct route can
				// reach dst, even while the first upstream is unavailable.
				mixed := relay
				mixed.Port = tcpPort(t)
				mixed.AllowDirect = true
				mixed.Upstreams = append([]upstream(nil), relay.Upstreams...)
				mixed.Upstreams[0].Name = defaultRoute
				mixed.Upstreams[0].Port = tcpPort(t)
				b, err := mixed.render()
				if err != nil {
					t.Fatal(err)
				}
				if err := verifyConfigs(exe, b); err != nil {
					t.Fatal(err)
				}
				runLocalNode(t, exe, b, mixed.Port, dst)
				for _, tc := range []struct {
					route     string
					target    netip.AddrPort
					reachable bool
				}{
					{directRoute, dst, true},
					{directRoute, targets[1], false},
					{mixed.Upstreams[1].Name, targets[1], true},
					{mixed.Upstreams[1].Name, dst, false},
					{defaultRoute, dst, false},
				} {
					ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
					err := verifyTransport(ctx, exe, mixed.entry(tc.route), tc.target, roots)
					cancel()
					if (err == nil) != tc.reachable {
						t.Fatalf("unexpected reachability for %s to %s: %v", tc.route, tc.target, err)
					}
					if tc.route == defaultRoute && !errors.Is(err, errForwarding) {
						t.Fatal("unavailable relay was not recognized as a forwarding failure", err)
					}
				}
			})
			t.Run("proxy", func(t *testing.T) {
				runRealXrayProxySubtest(t, exe, n, targets, roots)
			})
		})
	}
}
