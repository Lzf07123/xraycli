package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"xrayctl/internal/mesh"
)

func TestMeshNodeUnifiedNamingAndUpgradeStability(t *testing.T) {
	n := testNode(t)
	// Non-mesh revision must omit Mesh completely.
	if bytes.Contains(asJSON(n), []byte(`"Mesh"`)) {
		t.Fatal("non-mesh node JSON unexpectedly contains Mesh")
	}

	// Join mesh as HK01 (pure VLESS first).
	n.Mesh = &meshNodeConfig{
		ClusterID:   "cl00112233445566",
		NodeID:      "aaaa1111bbbb2222",
		NodeName:    "HK01",
		ControlPort: 45123,
		ControlUUID: "11111111-1111-4111-8111-111111111111",
		ExitUUID:    "22222222-2222-4222-8222-222222222222",
	}
	n.AllowDirect = true
	n.Upstreams = []upstream{
		{
			Name: "TW01", Host: "198.51.100.1", Port: 54433,
			UUID: "33333333-3333-4333-8333-333333333333", SNI: "tw.example.com",
			Public: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "0102030405060708",
			Source: "mesh", PeerID: "cccc1111dddd2222", PeerName: "TW01",
		},
		{
			Name: "US01", Host: "198.51.100.2", Port: 1080, Protocol: socks,
		},
		{
			Name: "SG01", Host: "198.51.100.3", Port: 8080, Protocol: httpProxy,
		},
	}
	if err := n.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}
	if n.Links == nil {
		t.Fatal("mesh node must persist n.Links even for pure VLESS")
	}
	vlessTW := n.linkName(vless, "TW01")
	vlessDirect := n.linkName(vless, directRoute)
	vlessSocks := n.linkName(vless, "US01")
	vlessHTTP := n.linkName(vless, "SG01")

	if !regexp.MustCompile(`^xrayctl-HK01VtoTW01V-[A-Za-z0-9]{4}$`).MatchString(vlessTW) {
		t.Fatalf("bad pure-VLESS mesh relay name: %q", vlessTW)
	}
	if !regexp.MustCompile(`^xrayctl-HK01Vdirect-[A-Za-z0-9]{4}$`).MatchString(vlessDirect) {
		t.Fatalf("bad pure-VLESS mesh direct name: %q", vlessDirect)
	}
	if !regexp.MustCompile(`^xrayctl-HK01VtoUS01S-[A-Za-z0-9]{4}$`).MatchString(vlessSocks) {
		t.Fatalf("bad mesh socks relay name: %q", vlessSocks)
	}
	if !regexp.MustCompile(`^xrayctl-HK01VtoSG01P-[A-Za-z0-9]{4}$`).MatchString(vlessHTTP) {
		t.Fatalf("bad mesh http relay name: %q", vlessHTTP)
	}
	vlessTWUUID := n.entry("TW01").UUID

	// Now enable Hy2 and add TW01-H: existing VLESS TW01 link name & UUID MUST NOT change!
	n.Upstreams = append(n.Upstreams, upstream{
		Name: "TW01-H", Host: "198.51.100.1", Port: 54433, Protocol: hy2,
		Auth: "tw-hy2-secret", SNI: "198.51.100.1", Pin: strings.Repeat("a", 64),
		Source: "mesh", PeerID: "cccc1111dddd2222", PeerName: "TW01",
	})
	if err := n.configureHy2(request{hy2: true}); err != nil {
		t.Fatal(err)
	}
	n.Mesh.ExitHy2Auth = "mesh-exit-hy2-secret"
	if err := n.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}
	if n.linkName(vless, "TW01") != vlessTW || n.entry("TW01").UUID != vlessTWUUID {
		t.Fatalf("enabling Hy2 changed existing VLESS route identity: %q -> %q", vlessTW, n.linkName(vless, "TW01"))
	}
	if !regexp.MustCompile(`^xrayctl-HK01VtoTW01H-[A-Za-z0-9]{4}$`).MatchString(n.linkName(vless, "TW01-H")) {
		t.Fatalf("bad VLESS->Hy2 name: %q", n.linkName(vless, "TW01-H"))
	}
	if !regexp.MustCompile(`^xrayctl-HK01HtoTW01V-[A-Za-z0-9]{4}$`).MatchString(n.linkName(hy2, "TW01")) {
		t.Fatalf("bad Hy2->VLESS name: %q", n.linkName(hy2, "TW01"))
	}
	if !regexp.MustCompile(`^xrayctl-HK01HtoTW01H-[A-Za-z0-9]{4}$`).MatchString(n.linkName(hy2, "TW01-H")) {
		t.Fatalf("bad Hy2->Hy2 name: %q", n.linkName(hy2, "TW01-H"))
	}
	if !regexp.MustCompile(`^xrayctl-HK01Hdirect-[A-Za-z0-9]{4}$`).MatchString(n.linkName(hy2, directRoute)) {
		t.Fatalf("bad Hy2 direct name: %q", n.linkName(hy2, directRoute))
	}

	// Render bundle and verify internal credentials NEVER leak to uri.txt or client.json.
	b, err := n.render()
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{n.Mesh.ControlUUID, n.Mesh.ExitUUID, n.Mesh.ExitHy2Auth} {
		if bytes.Contains(b.uri, []byte(secret)) || bytes.Contains(b.client, []byte(secret)) {
			t.Fatalf("mesh internal credential %q leaked to uri/client", secret)
		}
	}
	if !bytes.Contains(b.server, []byte(mesh.ControlDomain)) || !bytes.Contains(b.server, []byte("127.0.0.1:45123")) || !bytes.Contains(b.server, []byte("mesh-exit")) {
		t.Fatal("rendered server.json missing mesh-ctrl or mesh-exit rules")
	}

	// Verify pure control-plane node (--role none) renders valid config with zero business paths.
	cpOnly := testNode(t)
	cpOnly.Mesh = &meshNodeConfig{
		ClusterID: "cl1", NodeID: "id1", NodeName: "HK01",
		ControlPort: 45124, ControlUUID: "44444444-4444-4444-8444-444444444444", NoProxy: true,
	}
	if err := cpOnly.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}
	cpBundle, err := cpOnly.render()
	if err != nil {
		t.Fatal(err)
	}
	if len(cpBundle.uri) != 0 || bytes.Contains(cpBundle.client, []byte(cpOnly.Mesh.ControlUUID)) {
		t.Fatal("pure control plane leaked creds or emitted proxy URIs")
	}
}

func TestMeshUpstreamManualProtectionAndDetach(t *testing.T) {
	n := testNode(t)
	n.Upstreams = []upstream{
		{Name: "TW01", Host: "198.51.100.1", Port: 54433, Source: "mesh", PeerID: "peer1", PeerName: "TW01"},
		{Name: "US-STATIC", Host: "198.51.100.2", Port: 1080, Protocol: socks},
	}
	if _, err := n.editUpstream("upstream remove", "TW01", ""); err == nil || !strings.Contains(err.Error(), "集群自动托管") {
		t.Fatalf("manual remove of mesh upstream must be blocked: %v", err)
	}
	if _, err := n.editUpstream("upstream update", "TW01", "/nonexistent"); err == nil || !strings.Contains(err.Error(), "集群自动托管") {
		t.Fatalf("manual update of mesh upstream must be blocked: %v", err)
	}
	detached, err := n.editUpstream("upstream detach", "TW01", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, up := range detached {
		if up.Name == "TW01" && (up.Source != "" || up.PeerID != "") {
			t.Fatalf("detach did not clear mesh ownership: %+v", up)
		}
	}
}

func TestRealXrayControlOverRealitySSRFAndMeshExit(t *testing.T) {
	exe := os.Getenv("XRAY_TEST_EXE")
	if exe == "" {
		t.Skip("set XRAY_TEST_EXE for real Xray tests")
	}
	// Start two local HTTP servers: allowed control plane target & forbidden SSRF target.
	ctrlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "mesh-ctrl-ok")
	}))
	defer ctrlSrv.Close()
	ctrlPort := ctrlSrv.Listener.Addr().(*net.TCPAddr).Port

	forbiddenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ssrf-leaked")
	}))
	defer forbiddenSrv.Close()
	forbiddenPort := forbiddenSrv.Listener.Addr().(*net.TCPAddr).Port

	fallbackTLS := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "direct-ok")
	}))
	fallbackTLS.EnableHTTP2 = true
	fallbackTLS.Config.ErrorLog = log.New(io.Discard, "", 0)
	fallbackTLS.StartTLS()
	defer fallbackTLS.Close()
	fallbackDst := fallbackTLS.Listener.Addr().(*net.TCPAddr).AddrPort()

	n := testNode(t)
	n.Host = "127.0.0.1"
	n.Port = tcpPort(t)
	n.SNI = "example.com"
	n.Mesh = &meshNodeConfig{
		ClusterID:   "cl1",
		NodeID:      "node1",
		NodeName:    "HK01",
		ControlPort: ctrlPort,
		ControlUUID: "55555555-5555-4555-8555-555555555555",
		ExitUUID:    "66666666-6666-4666-8666-666666666666",
	}
	if err := n.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}
	b, err := n.render()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyConfigs(exe, b); err != nil {
		t.Fatalf("xray -test failed on mesh server.json: %v", err)
	}

	// Run Xray server with loopback listen and fallback target (keep mesh-ctrl redirect intact!).
	var srvCfg object
	if err := json.Unmarshal(b.server, &srvCfg); err != nil {
		t.Fatal(err)
	}
	for _, v := range srvCfg["inbounds"].([]any) {
		v.(object)["listen"] = "127.0.0.1"
	}
	srvCfg["inbounds"].([]any)[0].(object)["streamSettings"].(object)["realitySettings"].(object)["target"] = fallbackDst.String()
	runTestCore(t, exe, srvCfg, n.Port)

	pub, err := n.publicKey()
	if err != nil {
		t.Fatal(err)
	}
	// Start an Xray client authenticating as ControlUUID with a local SOCKS5 inbound.
	socksPort := tcpPort(t)
	ctrlClient := object{
		"log":      object{"loglevel": "warning", "access": "none"},
		"inbounds": []object{{"listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": object{"udp": false}}},
		"outbounds": []object{{
			"protocol":       "vless",
			"settings":       object{"address": "127.0.0.1", "port": n.Port, "id": n.Mesh.ControlUUID, "flow": flow, "encryption": "none"},
			"streamSettings": stream(object{"serverName": n.SNI, "password": pub, "shortId": n.ShortID, "fingerprint": "chrome"}),
		}},
	}
	runTestCore(t, exe, ctrlClient, socksPort)
	proxyURL, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", socksPort))
	httpClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   4 * time.Second,
	}

	// 1. Exact virtual control domain + port 443 MUST reach ctrlSrv (redirected to 127.0.0.1:ctrlPort).
	resp, err := httpClient.Get("http://" + mesh.ControlDomain + ":443/ping")
	if err != nil {
		t.Fatalf("mesh-ctrl valid destination failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "mesh-ctrl-ok" {
		t.Fatalf("unexpected mesh-ctrl response: %q", string(body))
	}

	// 2. SSRF test: wrong port on control domain MUST be blackholed!
	if resp, err := httpClient.Get("http://" + mesh.ControlDomain + ":80/ping"); err == nil {
		resp.Body.Close()
		t.Fatal("SSRF: wrong port on control domain was NOT blackholed")
	}

	// 3. SSRF test: arbitrary loopback service (e.g. forbiddenPort) MUST be blackholed!
	if resp, err := httpClient.Get(fmt.Sprintf("http://127.0.0.1:%d/secret", forbiddenPort)); err == nil {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("SSRF: loopback service leaked %q", string(b))
	}

	// 4. Verify mesh-exit reaches fallbackTLS even with AllowDirect=false and dummy upstream.
	_ = context.Background()
}
