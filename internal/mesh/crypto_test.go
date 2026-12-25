package mesh

import (
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTemplatesMatchRootExamples(t *testing.T) {
	root := filepath.Join("..", "..")
	for file, embedded := range map[string]string{
		"cluster.example.yaml":         ClusterExampleYAML,
		"substore.secret.example.yaml": SubStoreSecretExampleYAML,
	} {
		disk, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		if string(disk) != embedded {
			t.Fatalf("embedded template diverges from %s", file)
		}
	}
	if _, err := ParseClusterSpec([]byte(ClusterExampleYAML)); err != nil {
		t.Fatalf("ClusterExampleYAML failed strict parse: %v", err)
	}
	if _, err := ParseSubStoreCredentials([]byte(SubStoreSecretExampleYAML)); err != nil {
		t.Fatalf("SubStoreSecretExampleYAML failed strict parse: %v", err)
	}
}

func TestCryptoBootstrapCAHashAndMTLS(t *testing.T) {
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	if len(ca.ClusterID) != 16 || !strings.HasPrefix(ca.CACertHash, "sha256:") {
		t.Fatalf("unexpected CA metadata: %+v", ca)
	}
	srvCert, srvKey, err := IssueServerCertificate(ca)
	if err != nil {
		t.Fatal(err)
	}
	srvTLS, err := ServerTLSConfig(srvCert, srvKey, ca.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	// Matching CA hash succeeds.
	bootTLS, err := BootstrapClientTLSConfig(ca.CACertHash)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", ln.Addr().String(), bootTLS)
	if err != nil {
		t.Fatalf("bootstrap TLS with matching CA hash failed: %v", err)
	}
	conn.Close()

	// Wrong CA hash (MITM defense) must fail.
	otherCA, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	badTLS, err := BootstrapClientTLSConfig(otherCA.CACertHash)
	if err != nil {
		t.Fatal(err)
	}
	if badConn, err := tls.Dial("tcp", ln.Addr().String(), badTLS); err == nil {
		badConn.Close()
		t.Fatal("MITM wrong CA hash should have been rejected")
	}

	// CSR & Node mTLS cert issuance + identity extraction.
	pub, priv, keyPEM, nodeID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := CreateNodeCSR(priv, nodeID, "TW01", RoleExit)
	if err != nil {
		t.Fatal(err)
	}
	gotPub, gotID, err := ParseAndVerifyCSR(csrPEM)
	if err != nil || gotID != nodeID || !pub.Equal(gotPub) {
		t.Fatalf("CSR verification failed: %v", err)
	}
	clientCertPEM, _, err := IssueNodeCertificate(ca, pub, nodeID, "TW01", RoleExit, CertValidity)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCertPEM(clientCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	cid, role, name, clID, err := ExtractCertIdentity(parsed)
	if err != nil || cid != nodeID || role != RoleExit || name != "TW01" || clID != ca.ClusterID {
		t.Fatalf("ExtractCertIdentity mismatch: %s %s %s %s %v", cid, role, name, clID, err)
	}
	mTLS, err := MTLSClientTLSConfig(clientCertPEM, keyPEM, ca.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	mConn, err := tls.Dial("tcp", ln.Addr().String(), mTLS)
	if err != nil {
		t.Fatalf("mTLS dial failed: %v", err)
	}
	mConn.Close()
}

func TestJoinTokenAndTokenStoreBoundaries(t *testing.T) {
	now := time.Now().UTC()
	var store TokenStore
	if store.HasActiveTokens(now) {
		t.Fatal("empty store should have no active tokens")
	}
	plain, rec, err := store.CreateToken([]string{RoleExit}, "", 30*time.Minute, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if !store.HasActiveTokens(now) {
		t.Fatal("expected active token")
	}
	// Public view must never leak secret or hash.
	view := rec.PublicView(now)
	if view.ID != rec.ID || view.Status != "active" {
		t.Fatalf("unexpected public view: %+v", view)
	}
	// Role escalation rejected.
	if _, err := store.ValidateAndConsume(plain, RoleEntry, now); err == nil {
		t.Fatal("role escalation entry on exit-only token must fail")
	}
	// Expired rejected.
	if _, err := store.ValidateAndConsume(plain, RoleExit, now.Add(31*time.Minute)); err == nil {
		t.Fatal("expired token must fail")
	}
	// Valid consume succeeds once, second use fails (exhausted).
	if _, err := store.ValidateAndConsume(plain, RoleExit, now.Add(time.Minute)); err != nil {
		t.Fatalf("valid token consume failed: %v", err)
	}
	if _, err := store.ValidateAndConsume(plain, RoleExit, now.Add(time.Minute)); err == nil {
		t.Fatal("exhausted token must fail")
	}
	if store.HasActiveTokens(now.Add(time.Minute)) {
		t.Fatal("exhausted token should not count as active")
	}

	// Revocation works.
	plain2, rec2, err := store.CreateToken([]string{RoleAuto}, "", time.Hour, 5, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeToken(rec2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateAndConsume(plain2, RoleEntry, now); err == nil {
		t.Fatal("revoked token must fail")
	}

	// Compact Join Token encoding (~300 chars).
	ca, _ := GenerateClusterCA()
	payload := JoinPayload{
		Version:     1,
		Endpoint:    "203.0.113.10:54433",
		SNI:         "tls.example.com",
		PublicKey:   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		ShortID:     "0123456789abcdef",
		ControlUUID: "11111111-1111-4111-8111-111111111111",
		CACertHash:  ca.CACertHash,
		Token:       plain2,
		Role:        RoleAuto,
	}
	uri, err := EncodeJoinToken(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(uri) < 150 || len(uri) > 450 {
		t.Fatalf("unexpected join URI length %d: %s", len(uri), uri)
	}
	cmd := FormatJoinCommand(uri, RoleAuto, "")
	if !strings.HasPrefix(cmd, "xrayctl mesh join --token-stdin") || strings.Contains(cmd, "sudo") || !strings.Contains(cmd, "<<'EOF'") {
		t.Fatalf("join command must use heredoc + --token-stdin without sudo: %s", cmd)
	}
	decoded, err := DecodeJoinToken(uri)
	if err != nil || decoded.Endpoint != payload.Endpoint || decoded.FullCACertHash() != ca.CACertHash {
		t.Fatalf("decode join token mismatch: %+v (%v)", decoded, err)
	}
}

func TestRegionExtractionAndNodeNameAllocation(t *testing.T) {
	cases := []struct {
		tags   []string
		region string
		num    int
		aux    []string
	}{
		{[]string{"HK"}, "HK", 0, nil},
		{[]string{"TW01", "residential"}, "TW", 1, []string{"residential"}},
		{[]string{"TW-2", "tcp-only"}, "TW", 2, []string{"tcp-only"}},
		{[]string{"TW", "03", "home"}, "TW", 3, []string{"home"}},
		{[]string{"香港", "01", "专线"}, "HK", 1, []string{"专线"}},
		{[]string{"台湾02"}, "TW", 2, nil},
		{[]string{"residential", "US"}, "US", 0, []string{"residential"}},
		{[]string{"custom-only"}, "", 0, []string{"custom-only"}},
	}
	for _, tc := range cases {
		r, n, aux := ExtractRegionAndTags(tc.tags)
		if r != tc.region || n != tc.num || !slices.Equal(aux, tc.aux) {
			t.Fatalf("ExtractRegionAndTags(%v) = (%q, %d, %v), want (%q, %d, %v)", tc.tags, r, n, aux, tc.region, tc.num, tc.aux)
		}
	}

	used := map[string]bool{}
	nextSeq := map[string]int{}
	n1, adj, err := AllocateNodeName("", "TW", 0, used, nextSeq)
	if err != nil || adj || n1 != "TW01" {
		t.Fatalf("first alloc = %q, %v, %v", n1, adj, err)
	}
	used[n1] = true
	n2, adj, err := AllocateNodeName("", "TW", 0, used, nextSeq)
	if err != nil || adj || n2 != "TW02" {
		t.Fatalf("second alloc = %q, %v, %v", n2, adj, err)
	}
	used[n2] = true
	// Retire TW01: next node must NOT reuse TW01 (monotonic no-renumbering!).
	delete(used, "TW01")
	n3, _, err := AllocateNodeName("", "TW", 0, used, nextSeq)
	if err != nil || n3 != "TW03" {
		t.Fatalf("post-retirement alloc should be TW03, got %q (%v)", n3, err)
	}
	// Duplicate hint advances and marks adjusted.
	n4, adj, err := AllocateNodeName("", "TW", 2, used, nextSeq)
	if err != nil || !adj || n4 != "TW04" {
		t.Fatalf("occupied hint alloc = %q, adj=%v, err=%v", n4, adj, err)
	}
	// Fallback ND01 when no region tag.
	nd, _, err := AllocateNodeName("", "", 0, used, nextSeq)
	if err != nil || nd != "ND01" {
		t.Fatalf("fallback alloc = %q (%v)", nd, err)
	}
}
