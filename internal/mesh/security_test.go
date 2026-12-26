package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSecurityWriteFileAtomicAndSafeReads(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "secret.json")
	if err := WriteFileAtomic(secretPath, []byte(`{"ok":true}`), 0600); err != nil {
		t.Fatalf("WriteFileAtomic failed: %v", err)
	}
	info, err := os.Lstat(secretPath)
	if err != nil {
		t.Fatalf("Lstat failed: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 mode, got %o", info.Mode().Perm())
	}
	data, err := ReadPrivateFileSafe(secretPath, 1024)
	if err != nil || string(data) != `{"ok":true}` {
		t.Fatalf("ReadPrivateFileSafe failed: %q (%v)", string(data), err)
	}
	// Oversize file must be rejected.
	if _, err := ReadFileSafe(secretPath, 4); err == nil {
		t.Fatal("expected oversize ReadFileSafe to fail")
	}
	// Symlink must be rejected by ReadFileSafe.
	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(secretPath, linkPath); err != nil {
		t.Fatalf("Symlink failed: %v", err)
	}
	if _, err := ReadFileSafe(linkPath, 1024); err == nil {
		t.Fatal("expected ReadFileSafe to reject symlink")
	}
}

func TestSecurityIssuerRenewCannotForgeWithoutValidCert(t *testing.T) {
	dir := t.TempDir()
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatalf("GenerateClusterCA: %v", err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "ca.key.json"), MarshalPrettyJSON(ca), 0600); err != nil {
		t.Fatal(err)
	}
	if err := InitRevokedStore(filepath.Join(dir, "revoked.json")); err != nil {
		t.Fatal(err)
	}
	nowVal := time.Now().UTC()
	issuer := &RootIssuer{MeshDir: dir, Now: func() time.Time { return nowVal }}

	// Issue a legitimate initial certificate for HK01.
	pub, priv, _, nodeID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	legitCertPEM, _, err := IssueNodeCertificate(ca, pub, nodeID, "HK01", RoleEntry, CertValidity)
	if err != nil {
		t.Fatal(err)
	}
	sameKeyCSR, err := CreateNodeCSR(priv, nodeID, "HK01", RoleEntry)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Missing CurrentCertPEM must fail.
	if _, err := issuer.IssueRenew(context.Background(), IssuerRenewRequest{
		NodeID:   nodeID,
		NodeName: "HK01",
		Role:     RoleEntry,
		CSRPEM:   sameKeyCSR,
	}); err == nil {
		t.Fatal("expected IssueRenew without CurrentCertPEM to fail")
	}

	// 2. Self-signed forged cert claiming nodeID must fail.
	fakePub, fakePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fakeTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(999),
		Subject:      pkix.Name{CommonName: nodeID, Organization: []string{ca.ClusterID}},
		NotBefore:    nowVal.Add(-time.Hour),
		NotAfter:     nowVal.Add(10 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	fakeDER, err := x509.CreateCertificate(rand.Reader, fakeTmpl, fakeTmpl, fakePub, fakePriv)
	if err != nil {
		t.Fatal(err)
	}
	fakeCertPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fakeDER}))
	if _, err := issuer.IssueRenew(context.Background(), IssuerRenewRequest{
		NodeID:         nodeID,
		NodeName:       "HK01",
		Role:           RoleEntry,
		CSRPEM:         sameKeyCSR,
		CurrentCertPEM: fakeCertPEM,
	}); err == nil {
		t.Fatal("expected IssueRenew with self-signed forged cert to fail")
	}

	// 3. Valid cert but CSR uses a different keypair must fail.
	_, otherPriv, _, _, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	otherCSR, err := CreateNodeCSR(otherPriv, nodeID, "HK01", RoleEntry)
	if err != nil {
		t.Fatal(err)
	}
	nowVal = time.Now().UTC().Add(CertValidity - CertRenewWindow + 24*time.Hour)
	if _, err := issuer.IssueRenew(context.Background(), IssuerRenewRequest{
		NodeID:         nodeID,
		NodeName:       "HK01",
		Role:           RoleEntry,
		CSRPEM:         otherCSR,
		CurrentCertPEM: legitCertPEM,
	}); err == nil {
		t.Fatal("expected IssueRenew with mismatched CSR public key to fail")
	}

	// 4. Valid cert + matching keypair OUTSIDE renewal window must fail.
	nowVal = time.Now().UTC()
	if _, err := issuer.IssueRenew(context.Background(), IssuerRenewRequest{
		NodeID:         nodeID,
		NodeName:       "HK01",
		Role:           RoleEntry,
		CSRPEM:         sameKeyCSR,
		CurrentCertPEM: legitCertPEM,
	}); err == nil {
		t.Fatal("expected IssueRenew outside renewal window to fail")
	}

	// 5. Valid cert + matching keypair INSIDE renewal window must succeed.
	nowVal = time.Now().UTC().Add(CertValidity - CertRenewWindow + 24*time.Hour)
	resp, err := issuer.IssueRenew(context.Background(), IssuerRenewRequest{
		NodeID:         nodeID,
		NodeName:       "HK01",
		Role:           RoleEntry,
		CSRPEM:         sameKeyCSR,
		CurrentCertPEM: legitCertPEM,
	})
	if err != nil || resp.ClientCertPEM == "" {
		t.Fatalf("expected valid renewal inside window to succeed, got %v", err)
	}

	// 6. Revoked node must be rejected even with valid cert and keypair.
	if err := UpdateRevokedStore(filepath.Join(dir, "revoked.json"), func(st *RevokedStore) error {
		st.Revoke(nodeID, "HK01", "compromised", nowVal)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.IssueRenew(context.Background(), IssuerRenewRequest{
		NodeID:         nodeID,
		NodeName:       "HK01",
		Role:           RoleEntry,
		CSRPEM:         sameKeyCSR,
		CurrentCertPEM: legitCertPEM,
	}); err == nil {
		t.Fatal("expected revoked node renewal to fail")
	}
}

func TestSecurityCrossNodeRoutePoisoningAndFieldSanitization(t *testing.T) {
	hkID := "node-hk-0001"
	twID := "node-tw-0001"

	hkRec := ClusterNodeRecord{
		NodeID:         hkID,
		NodeName:       "HK01",
		Region:         "HK",
		Tags:           []string{"cn2"},
		Role:           RoleEntry,
		IsControlPlane: true,
		LeaseState:     LeaseReady,
		Status: NodeStatus{
			NodeID:   hkID,
			NodeName: "HK01",
			Host:     "198.51.100.10",
			Port:     443,
			PublishedRoutes: []PublishedRoute{
				{
					EntryNodeID:   hkID,
					EntryNodeName: "HK01",
					EntryRole:     RoleEntry,
					EntryProtocol: ProtoVLESS,
					ExitKind:      "mesh",
					ExitKey:       twID,
					ExitNodeName:  "TW01",
					ExitProtocol:  ProtoVLESS,
					UpstreamName:  "TW01-vless",
					DisplayName:   "xrayctl-HK01VtoTW01V-a1B2",
					Host:          "198.51.100.10",
					Port:          443,
					UUID:          "11111111-1111-4111-8111-111111111111",
					SNI:           "cdn.example.com",
					PublicKey:     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
					ShortID:       "0102030405060708",
				},
			},
		},
	}
	twRec := ClusterNodeRecord{
		NodeID:     twID,
		NodeName:   "TW01",
		Region:     "TW",
		Tags:       []string{"residential"},
		Role:       RoleExit,
		LeaseState: LeaseReady,
		Status: NodeStatus{
			NodeID:   twID,
			NodeName: "TW01",
			Host:     "203.0.113.20",
			Port:     8443,
		},
	}

	baseline := twRec
	if err := sanitizeWorkerHeartbeatStatus(twRec, &baseline.Status); err != nil {
		t.Fatal(err)
	}
	st := baseline.Status
	st.Software = SoftwareVersion{Version: "v1.8", CoreVersion: "26.12.22", BuildNumber: "42", GitCommit: strings.Repeat("a", 40)}
	st.UptimeSeconds = 123
	if err := sanitizeWorkerHeartbeatStatus(twRec, &st); err != nil || st.Software.BuildNumber != "42" || nodeRoutingMetadataChanged(baseline, st) {
		t.Fatal("software-only change affected routing")
	}
	st.Software = SoftwareVersion{Version: "v1.8\n", CoreVersion: "invalid", BuildNumber: "1\x1b[2J", GitCommit: strings.Repeat("x", 400)}
	st.UptimeSeconds = -1
	if err := sanitizeWorkerHeartbeatStatus(twRec, &st); err != nil || st.Software != (SoftwareVersion{}) || st.UptimeSeconds != 0 {
		t.Fatal("untrusted version labels entered cluster state")
	}

	// 1. Worker heartbeat reporting loopback or IMDS ExitEndpoints must be strictly rejected.
	for _, badHost := range []string{"127.0.0.1", "169.254.169.254"} {
		badSt := NodeStatus{
			Host: "203.0.113.20",
			Port: 8443,
			SNI:  "exit.example.com",
			ExitEndpoints: []ExitEndpoint{
				{Protocol: ProtoVLESS, Host: badHost, Port: 443, SNI: "a.example.com", UUID: "22222222-2222-4222-8222-222222222222", PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", ShortID: "aabbccdd"},
			},
		}
		if err := sanitizeWorkerHeartbeatStatus(twRec, &badSt); err == nil {
			t.Fatalf("expected heartbeat with ExitEndpoint host %s to be rejected", badHost)
		}
	}

	// 2. Cross-node PublishedRoutes spoofing must be strictly rejected at heartbeat ingestion.
	poisonStatus := NodeStatus{
		Host: "203.0.113.20",
		Port: 8443,
		SNI:  "exit.example.com",
		PublishedRoutes: []PublishedRoute{
			{
				EntryNodeID:   hkID, // Cross-node spoofing!
				EntryNodeName: "HK01",
				EntryRole:     RoleEntry,
				EntryProtocol: ProtoVLESS,
				ExitKind:      "direct",
				ExitKey:       "@direct",
				ExitProtocol:  "direct",
				UpstreamName:  "@direct",
				DisplayName:   "xrayctl-HK01VtoEVIL-z9Z9",
				Host:          "198.51.100.99",
				Port:          9999,
				UUID:          "33333333-3333-4333-8333-333333333333",
				SNI:           "evil.example.com",
				PublicKey:     "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
				ShortID:       "11223344",
			},
		},
	}
	if err := sanitizeWorkerHeartbeatStatus(twRec, &poisonStatus); err == nil {
		t.Fatal("expected heartbeat with forged cross-node PublishedRoute to be rejected")
	}

	// 3. Valid heartbeat carrying spoofed Region/Tags and ANSI/URL secrets in Conditions must be sanitized.
	maliciousStatus := NodeStatus{
		Host:   "203.0.113.20",
		Port:   8443,
		SNI:    "exit.example.com",
		Region: "JP",
		Tags:   []string{"vip-injected"},
		ExitEndpoints: []ExitEndpoint{
			{Protocol: ProtoVLESS, Host: "203.0.113.20", Port: 8443, SNI: "exit.example.com", UUID: "22222222-2222-4222-8222-222222222222", PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", ShortID: "aabbccdd"},
		},
		Conditions: []Condition{
			{Type: "Ready", Status: "True", Message: "ok \x1b[31mINJECTED\x1b[0m https://sub.example.com/secret-path-123/api"},
		},
	}

	if err := sanitizeWorkerHeartbeatStatus(twRec, &maliciousStatus); err != nil {
		t.Fatalf("sanitizeWorkerHeartbeatStatus failed: %v", err)
	}
	// Authoritative Region & Tags must NOT be overwritten.
	if maliciousStatus.Region != "TW" || len(maliciousStatus.Tags) != 1 || maliciousStatus.Tags[0] != "residential" {
		t.Fatalf("worker spoofed region/tags: region=%q tags=%v", maliciousStatus.Region, maliciousStatus.Tags)
	}
	if len(maliciousStatus.ExitEndpoints) != 1 || maliciousStatus.ExitEndpoints[0].Host != "203.0.113.20" {
		t.Fatalf("expected valid exit endpoint to survive, got %+v", maliciousStatus.ExitEndpoints)
	}
	// ANSI escapes and URL secret path must be sanitized.
	if strings.Contains(maliciousStatus.Conditions[0].Message, "\x1b") || strings.Contains(maliciousStatus.Conditions[0].Message, "secret-path-123") {
		t.Fatalf("condition message was not sanitized: %q", maliciousStatus.Conditions[0].Message)
	}

	// Even if a forged route were somehow stored on TW01, AggregateSubscription & BuildRolloutSummary must ignore it.
	twRec.Status.PublishedRoutes = []PublishedRoute{
		{
			EntryNodeID:   hkID, // Wrong EntryNodeID!
			EntryNodeName: "HK01",
			EntryRole:     RoleEntry,
			EntryProtocol: ProtoVLESS,
			ExitKind:      "mesh",
			ExitKey:       twID,
			ExitNodeName:  "TW01",
			ExitProtocol:  ProtoVLESS,
			UpstreamName:  "TW01-vless",
			DisplayName:   "xrayctl-HK01VtoEVIL-z9Z9",
			Host:          "198.51.100.99",
			Port:          9999,
			UUID:          "33333333-3333-4333-8333-333333333333",
			SNI:           "evil.example.com",
			PublicKey:     "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
			ShortID:       "11223344",
		},
	}
	records := []ClusterNodeRecord{hkRec, twRec}
	desiredKey := SemanticRouteKey{
		EntryNodeID:   hkID,
		EntryProtocol: ProtoVLESS,
		ExitKind:      "mesh",
		ExitKey:       twID,
		ExitProtocol:  ProtoVLESS,
	}
	csub := CompiledSubscription{
		Spec: SubscriptionSpec{
			Name:       "daily",
			TargetKind: "sub",
			Format:     "uri",
		},
		DesiredRoutes: []DesiredRouteEntry{
			{
				Key:           desiredKey,
				EntryNodeName: "HK01",
				ExitNodeName:  "TW01",
			},
		},
	}
	agg, err := AggregateSubscription(csub, records)
	if err != nil {
		t.Fatalf("AggregateSubscription: %v", err)
	}
	if len(agg.Routes) != 1 {
		t.Fatalf("expected 1 legitimate route, got %d", len(agg.Routes))
	}
	for _, r := range agg.Routes {
		if r.Host == "198.51.100.99" || r.DisplayName == "xrayctl-HK01VtoEVIL-z9Z9" {
			t.Fatalf("AggregateSubscription leaked cross-node poisoned route: %+v", r)
		}
	}
	// If HK01 hasn't published the route yet, TW01's forged claim must NOT mark it published in RolloutSummary.
	hkEmpty := hkRec
	hkEmpty.Status.PublishedRoutes = nil
	summary := BuildRolloutSummary(CompiledCluster{
		Subscriptions: map[string]CompiledSubscription{"daily": csub},
		SubOrder:      []string{"daily"},
	}, []ClusterNodeRecord{hkEmpty, twRec}, nil)
	if len(summary.Subscriptions) != 1 || summary.Subscriptions[0].Published != 0 {
		t.Fatalf("forged cross-node route counted as published in summary: %+v", summary.Subscriptions)
	}
}

func TestSecurityRevokedFailClosedAndOversizeBody(t *testing.T) {
	dir := t.TempDir()
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "ca.key.json"), MarshalPrettyJSON(ca), 0600); err != nil {
		t.Fatal(err)
	}
	// Write corrupt revoked.json -> TLS verification MUST fail closed.
	if err := WriteFileAtomic(filepath.Join(dir, "revoked.json"), []byte("{not valid json"), 0600); err != nil {
		t.Fatal(err)
	}
	pub, _, _, nodeID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	nodeCertPEM, _, err := IssueNodeCertificate(ca, pub, nodeID, "HK01", RoleEntry, CertValidity)
	if err != nil {
		t.Fatal(err)
	}
	srvCertPEM, srvKeyPEM, err := IssueServerCertificate(ca)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := ServerTLSConfigWithRevocation(srvCertPEM, srvKeyPEM, ca.CertPEM, filepath.Join(dir, "revoked.json"))
	if err != nil {
		t.Fatal(err)
	}
	leafBlk, _ := pem.Decode([]byte(nodeCertPEM))
	leafCert, _ := x509.ParseCertificate(leafBlk.Bytes)
	if err := tlsCfg.VerifyConnection(tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leafCert}}}); err == nil {
		t.Fatal("expected TLS VerifyConnection to fail closed on corrupt revoked.json")
	}
	// Presenting a CA certificate as client cert must also be rejected.
	caBlk, _ := pem.Decode([]byte(ca.CertPEM))
	caCert, _ := x509.ParseCertificate(caBlk.Bytes)
	if err := tlsCfg.VerifyConnection(tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{caCert}}}); err == nil {
		t.Fatal("expected TLS VerifyConnection to reject CA cert as client credential")
	}

	// Oversized bootstrap body (> 256 KiB) must return 413 Request Entity Too Large.
	setupControlKeys(t, dir, ca)
	srv, err := NewControlPlaneServer(dir, &RootIssuer{MeshDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	bigPayload := bytes.Repeat([]byte("A"), 300<<10)
	req := httptest.NewRequest(http.MethodPost, "/v1/bootstrap", bytes.NewReader(bigPayload))
	rec := httptest.NewRecorder()
	srv.handleBootstrap(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Request Entity Too Large for oversized bootstrap body, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestSecuritySubStoreGuardsAndHy2URINoInsecure(t *testing.T) {
	// 1. Plain http:// must be rejected by default (AllowInsecureForTest=false).
	c := &SubStoreClient{}
	plainBackend := SubStoreBackend{
		BackendURL: "http://sub.example.com/secret-token-abc",
		Timeout:    Duration{5 * time.Second},
	}
	if _, err := c.Inspect(context.Background(), plainBackend, "sub", "daily"); err == nil {
		t.Fatal("expected plain HTTP Sub-Store endpoint to be rejected by default")
	} else if strings.Contains(err.Error(), "secret-token-abc") {
		t.Fatalf("Sub-Store error leaked secret URL token: %v", err)
	}

	// 2. SSRF to loopback / cloud metadata must be blocked by default even over https://.
	for _, target := range []string{"https://127.0.0.1/secret-xyz", "https://169.254.169.254/latest/meta-data"} {
		be := SubStoreBackend{BackendURL: target, Timeout: Duration{2 * time.Second}}
		if _, err := c.Inspect(context.Background(), be, "sub", "daily"); err == nil {
			t.Fatalf("expected SSRF target %s to be blocked", target)
		}
	}

	// 3. Redirects must never be followed (even in test mode).
	followed := false
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed = true
		w.WriteHeader(http.StatusOK)
	}))
	defer sink.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sink.URL+"/steal", http.StatusFound)
	}))
	defer redir.Close()
	rc := &SubStoreClient{AllowInsecureForTest: true}
	redirBackend := SubStoreBackend{
		BackendURL: redir.URL + "/top-secret-path",
		Headers:    map[string]string{"X-Api-Key": "super-secret-header"},
		Timeout:    Duration{5 * time.Second},
	}
	if _, err := rc.Inspect(context.Background(), redirBackend, "sub", "daily"); err == nil {
		t.Fatal("expected redirect response to fail")
	} else if strings.Contains(err.Error(), "top-secret-path") {
		t.Fatalf("redirect error leaked secret backend path: %v", err)
	}
	if followed {
		t.Fatal("Sub-Store client followed an HTTP redirect!")
	}

	// 4. formatHy2URI must NEVER emit insecure=1 even when pinSHA256 is set.
	uri := formatHy2URI(PublishedRoute{
		DisplayName:   "xrayctl-HK01Hdirect-a1B2",
		Host:          "198.51.100.1",
		Port:          443,
		SNI:           "hk.example.com",
		Auth:          "hy2-secret",
		Pin:           strings.Repeat("a", 64),
		EntryProtocol: ProtoHy2,
	})
	if strings.Contains(uri, "insecure=") {
		t.Fatalf("formatHy2URI must not emit insecure=1: %s", uri)
	}
	if !strings.Contains(uri, "pinSHA256="+strings.Repeat("a", 64)) {
		t.Fatalf("formatHy2URI missing pinSHA256: %s", uri)
	}

	// 5. Subscription name path-traversal / reserved names & header injection must be rejected.
	for _, badName := range []string{"..", ".", "meta", "../evil", "a/b", "bad name"} {
		yamlDoc := "apiVersion: xrayctl.mesh/v1\nkind: ClusterSpec\nsubscriptions:\n  - name: " + `"` + badName + `"` + "\n    targetKind: sub\n    format: uri\n    routes:\n      - kind: direct\n        entry:\n          regions: [HK]\n          protocol: vless\n"
		if _, err := ParseClusterSpec([]byte(yamlDoc)); err == nil {
			t.Fatalf("expected invalid subscription name %q to be rejected", badName)
		}
	}
	for _, badCreds := range []string{
		"apiVersion: xrayctl.mesh/v1\nkind: SubStoreCredentials\nbackends:\n  main:\n    backendUrl: https://sub.example.com/tok\n    headers:\n      Host: evil.com\n",
		"apiVersion: xrayctl.mesh/v1\nkind: SubStoreCredentials\nbackends:\n  main:\n    backendUrl: https://sub.example.com/tok\n    headers:\n      Cookie: a=b\n",
		"apiVersion: xrayctl.mesh/v1\nkind: SubStoreCredentials\nbackends:\n  main:\n    backendUrl: https://sub.example.com/tok\n    headers:\n      X-Test: \"ok\\r\\nX-Injected: 1\"\n",
	} {
		if _, err := ParseSubStoreCredentials([]byte(badCreds)); err == nil {
			t.Fatalf("expected unsafe Sub-Store header credentials to be rejected:\n%s", badCreds)
		}
	}
}

func TestSecurityNodeSpecSignatureAndRedaction(t *testing.T) {
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	tlsCert, tlsKey, err := IssueServerCertificate(ca)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (ControlKeys{TLSKey: tlsKey}).signHandshake([]byte("other payload")); err == nil {
		t.Fatal("TLS signer accepted a non-handshake payload")
	}
	srvCertPEM, srvKeyPEM, err := IssueSpecCertificate(ca)
	if err != nil {
		t.Fatal(err)
	}
	spec := NodeSpec{
		ClusterID:  ca.ClusterID,
		NodeID:     "node-hk01",
		NodeName:   "HK01",
		Role:       RoleEntry,
		DesiredGen: 7,
		Upstreams: []DesiredUpstream{
			{
				Name:     "TW01-vless",
				PeerID:   "node-tw01",
				PeerName: "TW01",
				Protocol: ProtoVLESS,
				Endpoint: ExitEndpoint{
					Protocol:  ProtoVLESS,
					Host:      "203.0.113.20",
					Port:      443,
					SNI:       "tw.example.com",
					UUID:      "11111111-1111-4111-8111-111111111111",
					PublicKey: "SECRET_PUBKEY_VALUE",
					ShortID:   "a1b2c3d4",
				},
			},
		},
	}
	spec.DesiredHash = spec.ComputeHash()
	if err := SignNodeSpec(&spec, tlsCert, tlsKey); err == nil {
		t.Fatal("TLS key accepted for policy signing")
	}
	legacy := spec
	legacy.SigningCertPEM = tlsCert
	legacyKey, err := ParsePrivateKeyPEM(tlsKey)
	if err != nil {
		t.Fatal(err)
	}
	legacy.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(legacyKey, nodeSpecSigningPayload(legacy)))
	if VerifyNodeSpecSignature(legacy, ca.CertPEM, time.Now()) == nil {
		t.Fatal("member accepted a legacy TLS-only configuration signature")
	}
	if err := SignNodeSpec(&spec, srvCertPEM, srvKeyPEM); err != nil {
		t.Fatalf("SignNodeSpec: %v", err)
	}
	if err := VerifyNodeSpecSignature(spec, ca.CertPEM, time.Now().UTC()); err != nil {
		t.Fatalf("VerifyNodeSpecSignature failed on valid spec: %v", err)
	}
	// Tampering with spec must break signature verification.
	tampered := spec
	tampered.DesiredGen = 8
	if err := VerifyNodeSpecSignature(tampered, ca.CertPEM, time.Now().UTC()); err == nil {
		t.Fatal("expected tampered NodeSpec signature verification to fail")
	}
	// Unsigned spec must fail verification.
	unsigned := spec
	unsigned.Signature = ""
	if err := VerifyNodeSpecSignature(unsigned, ca.CertPEM, time.Now().UTC()); err == nil {
		t.Fatal("expected unsigned NodeSpec verification to fail")
	}
	// Redacted spec must strip all credentials.
	redacted := spec.Redacted()
	raw, _ := json.Marshal(redacted)
	for _, secret := range []string{"11111111-1111-4111-8111-111111111111", "SECRET_PUBKEY_VALUE", "a1b2c3d4"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("Redacted NodeSpec leaked secret %q: %s", secret, string(raw))
		}
	}
}

func TestSecurityYAMLAliasBombAndLocalPolicyFilters(t *testing.T) {
	// Billion laughs YAML alias bomb must be rejected before explosion.
	bomb := `version: 1
cluster:
  name: bomb
a: &a ["x", "x", "x", "x", "x", "x", "x", "x", "x", "x"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
`
	if _, err := ParseClusterSpec([]byte(bomb)); err == nil {
		t.Fatal("expected YAML alias bomb to be rejected")
	}

	// LocalPolicy MatchRoles / MatchTags / ExcludeTags enforcement.
	spec := NodeSpec{
		NodeID:     "node-hk01",
		NodeName:   "HK01",
		DesiredGen: 1,
		Upstreams: []DesiredUpstream{
			{Name: "TW01-vless", PeerID: "p-tw", PeerName: "TW01", PeerRole: RoleExit, PeerTags: []string{"native", "clean"}, Protocol: ProtoVLESS, Endpoint: ExitEndpoint{Protocol: ProtoVLESS, Host: "203.0.113.1", Port: 443}},
			{Name: "JP01-vless", PeerID: "p-jp", PeerName: "JP01", PeerRole: RoleRelay, PeerTags: []string{"native", "beta"}, Protocol: ProtoVLESS, Endpoint: ExitEndpoint{Protocol: ProtoVLESS, Host: "203.0.113.2", Port: 443}},
			{Name: "US01-vless", PeerID: "p-us", PeerName: "US01", PeerRole: RoleExit, PeerTags: []string{"budget"}, Protocol: ProtoVLESS, Endpoint: ExitEndpoint{Protocol: ProtoVLESS, Host: "203.0.113.3", Port: 443}},
		},
	}
	policy := LocalPolicy{
		MatchRoles:  []string{RoleExit},
		MatchTags:   []string{"native"},
		ExcludeTags: []string{"beta"},
	}
	got := filterDesiredUpstreams(LocalNodeSnapshot{NodeID: "node-hk01"}, spec, policy, nil)
	if len(got) != 1 || got[0].PeerName != "TW01" {
		t.Fatalf("expected only TW01 after role/tag filtering, got %+v", got)
	}
}

func TestSecurityJoinCommandAndBootstrapCAPinning(t *testing.T) {
	// Invalid port must be rejected by JoinPayload.Validate.
	badPayload := JoinPayload{
		Version:     1,
		Endpoint:    "198.51.100.1:70000",
		SNI:         "cp.example.com",
		PublicKey:   "pk",
		ShortID:     "0102",
		ControlUUID: "11111111-1111-4111-8111-111111111111",
		CACertHash:  strings.Repeat("a", 64),
		Token:       "tok.secret",
	}
	if err := badPayload.Validate(); err == nil {
		t.Fatal("expected out-of-range port in JoinPayload to fail validation")
	}
	// FormatJoinCommand must strip newlines/heredoc breakouts, reject injected role/nodeName, and use single-quoted heredoc.
	cmd := FormatJoinCommand("xrayctl-join://abc\nEOF\nrm -rf /\n", "entry;id", "HK01$(id)")
	if strings.Contains(cmd, "rm -rf") || strings.Contains(cmd, "--role") || strings.Contains(cmd, "--name") || !strings.Contains(cmd, "<<'EOF'\n") {
		t.Fatalf("FormatJoinCommand did not neutralize shell/heredoc injection:\n%s", cmd)
	}
	if strings.Count(cmd, "\nEOF\n") != 1 {
		t.Fatalf("FormatJoinCommand allowed heredoc terminator injection:\n%s", cmd)
	}

	// Bootstrap must reject a server returning a CA certificate whose hash doesn't match pinned caCertHash.
	realCA, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	evilCA, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	srvCertPEM, srvKeyPEM, err := IssueServerCertificate(realCA)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair([]byte(srvCertPEM), []byte(srvKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	caBlk, _ := pem.Decode([]byte(realCA.CertPEM))
	pair.Certificate = append(pair.Certificate, caBlk.Bytes)

	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Server passes TLS handshake using realCA, but lies in JSON body with evilCA!
		_ = json.NewEncoder(w).Encode(BootstrapResponse{
			ClusterID: evilCA.ClusterID,
			NodeID:    "node-1",
			NodeName:  "HK01",
			CACertPEM: evilCA.CertPEM,
		})
	}))
	tlsSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
	}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	_, priv, _, nodeID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := CreateNodeCSR(priv, nodeID, "", RoleEntry)
	if err != nil {
		t.Fatal(err)
	}
	tlsDial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", tlsSrv.Listener.Addr().String())
	}
	client, err := NewBootstrapClient(realCA.CACertHash, tlsDial)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Bootstrap(context.Background(), BootstrapRequest{
		Token:         "tok",
		RequestedRole: RoleEntry,
		Region:        "HK",
		CSRPEM:        csr,
	}); err == nil {
		t.Fatal("expected Bootstrap with mismatched response CACertPEM to fail")
	}

	// Ensure SO_PEERCRED helper builds and accepts own UID on Linux.
	if runtime.GOOS == "linux" {
		sockPath := filepath.Join(t.TempDir(), "peer.sock")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		errCh := make(chan error, 1)
		go func() {
			c, aErr := ln.Accept()
			if aErr != nil {
				errCh <- aErr
				return
			}
			defer c.Close()
			errCh <- CheckUnixPeerCred(c, "")
		}()
		c, err := net.Dial("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		if err := <-errCh; err != nil {
			t.Fatalf("CheckUnixPeerCred rejected own UID: %v", err)
		}
	}
}
