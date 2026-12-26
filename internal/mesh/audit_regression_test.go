package mesh

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestAuditSEC01DirectEgressPolicyAndRevokedUpstreamGuard verifies SEC-01
// compiler and planner invariants:
// - single-node entry with 0 upstreams keeps standalone direct proxy
// - relay-only entry (AllowDirect=false) sets DenyDirect=true when 0 valid upstreams remain
// - revoked sole upstream is never resurrected by LastUpstreamGuard
// - explicit AllowDirect=true permits direct egress when all upstreams disappear
func TestAuditSEC01DirectEgressPolicyAndRevokedUpstreamGuard(t *testing.T) {
	// 1. Compiler: relay-only entry with zero available exits must NOT fall back to AllowDirect=true,
	// and CompileWithRevoked must embed sorted RevokedPeerIDs and include DirectPolicy in hash.
	relayYAML := `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: relay-only
    targetKind: sub
    format: uri
    routes:
      - kind: relay
        entry:
          regions: [HK]
          protocol: vless
        exit:
          regions: [TW]
          protocol: vless
`
	spec, err := ParseClusterSpec([]byte(relayYAML))
	if err != nil {
		t.Fatal(err)
	}
	hkNode := ClusterNodeRecord{
		NodeID:     "node-hk01",
		NodeName:   "HK01",
		Region:     "HK",
		Role:       RoleEntry,
		LeaseState: LeaseReady,
		Status:     NodeStatus{NodeID: "node-hk01", NodeName: "HK01", Host: "203.0.113.10", Port: 443},
	}
	twNode := ClusterNodeRecord{
		NodeID:     "node-tw01",
		NodeName:   "TW01",
		Region:     "TW",
		Role:       RoleExit,
		LeaseState: LeaseReady,
		Status: NodeStatus{
			NodeID: "node-tw01", NodeName: "TW01", Host: "203.0.113.20", Port: 443,
			ExitEndpoints: []ExitEndpoint{{Protocol: ProtoVLESS, Host: "203.0.113.20", Port: 443, SNI: "tw.example.com", UUID: "11111111-1111-4111-8111-111111111111", PublicKey: "pk", ShortID: "0102"}},
		},
	}
	// When TW01 is absent (or revoked), HK01 matched a relay-only route -> AllowDirect must be false!
	compiledNoExit, err := CompileWithRevoked(spec, "cl-1", []ClusterNodeRecord{hkNode}, nil, 2, []string{"node-tw01", "node-aa01"})
	if err != nil {
		t.Fatal(err)
	}
	hkSpec := compiledNoExit.NodeSpecs["node-hk01"]
	if hkSpec.AllowDirect {
		t.Fatal("relay-only entry with zero exits must NOT allow direct egress")
	}
	if hkSpec.DirectPolicy != "deny" {
		t.Fatalf("expected DirectPolicy=deny, got %q", hkSpec.DirectPolicy)
	}
	if !slices.Equal(hkSpec.RevokedPeerIDs, []string{"node-aa01", "node-tw01"}) {
		t.Fatalf("expected sorted RevokedPeerIDs, got %v", hkSpec.RevokedPeerIDs)
	}

	// Single-node control plane with NO relay binding still gets standalone direct fallback.
	directYAML := `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: direct-sub
    targetKind: sub
    format: uri
    routes:
      - kind: direct
        entry:
          regions: [HK]
          protocol: vless
`
	directSpec, err := ParseClusterSpec([]byte(directYAML))
	if err != nil {
		t.Fatal(err)
	}
	compiledDirect, err := Compile(directSpec, "cl-1", []ClusterNodeRecord{hkNode}, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !compiledDirect.NodeSpecs["node-hk01"].AllowDirect {
		t.Fatal("single-node entry without relay-only constraint should keep standalone direct egress")
	}

	// 2. Planner: sole upstream revoked -> must NEVER resurrect via LastUpstreamGuard and must set DenyDirect=true.
	now := time.Now().UTC()
	snap := LocalNodeSnapshot{
		NodeID:        "node-hk01",
		NodeName:      "HK01",
		Role:          RoleEntry,
		AllowDirect:   false,
		LastRestartAt: now, // inside cooldown, security tightening must bypass cooldown!
		Upstreams: []LocalUpstreamSnapshot{
			{
				Name:     "TW01-vless",
				Source:   "mesh",
				PeerID:   "node-tw01",
				PeerName: "TW01",
				Protocol: ProtoVLESS,
				Host:     twNode.Status.ExitEndpoints[0].Host,
				Port:     twNode.Status.ExitEndpoints[0].Port,
				SNI:      twNode.Status.ExitEndpoints[0].SNI,
				UUID:     twNode.Status.ExitEndpoints[0].UUID,
				Public:   twNode.Status.ExitEndpoints[0].PublicKey,
				ShortID:  twNode.Status.ExitEndpoints[0].ShortID,
			},
		},
	}
	revokedNodeSpec := NodeSpec{
		ClusterID:      "cl-1",
		NodeID:         "node-hk01",
		NodeName:       "HK01",
		Role:           RoleEntry,
		DesiredGen:     3,
		AllowDirect:    false,
		DirectPolicy:   "deny",
		RevokedPeerIDs: []string{"node-tw01"},
		Upstreams: []DesiredUpstream{
			// Even if stale spec still mentions node-tw01, planner must strip revoked peer.
			{Name: "TW01-vless", PeerID: "node-tw01", PeerName: "TW01", Protocol: ProtoVLESS, Endpoint: twNode.Status.ExitEndpoints[0]},
		},
		Maintenance: MaintenanceConfig{RestartCooldown: Duration{Duration: 10 * time.Minute}},
	}
	var tombs TombstoneStore
	plan := PlanLocalReconcile(snap, revokedNodeSpec, LocalPolicy{}, &tombs, now)
	if len(plan.ManagedUpstreams) != 0 {
		t.Fatalf("revoked sole upstream was resurrected: %+v", plan.ManagedUpstreams)
	}
	if plan.TargetAllowDirect {
		t.Fatal("expected TargetAllowDirect=false when sole upstream is revoked")
	}
	if !plan.DenyDirect {
		t.Fatal("expected DenyDirect=true when no non-revoked upstreams remain and AllowDirect=false")
	}
	if plan.DeferRestart {
		t.Fatal("security tightening (revoked upstream / DenyDirect) must bypass restartCooldown")
	}

	// 3. Planner: explicit AllowDirect=true with 0 upstreams -> DenyDirect=false, TargetAllowDirect=true.
	allowSpec := NodeSpec{
		ClusterID:   "cl-1",
		NodeID:      "node-hk01",
		NodeName:    "HK01",
		Role:        RoleEntry,
		DesiredGen:  4,
		AllowDirect: true,
	}
	allowPlan := PlanLocalReconcile(snap, allowSpec, LocalPolicy{}, &tombs, now)
	if !allowPlan.TargetAllowDirect || allowPlan.DenyDirect {
		t.Fatalf("expected explicit AllowDirect=true to allow direct, got TargetAllowDirect=%v DenyDirect=%v",
			allowPlan.TargetAllowDirect, allowPlan.DenyDirect)
	}
}

// TestAuditSEC02RoleTransitionMatrixAndControlPlaneSetRole verifies SEC-02
// role transition matrix in both PlanLocalReconcile and ControlPlaneServer.SetNodeRole.
func TestAuditSEC02RoleTransitionMatrixAndControlPlaneSetRole(t *testing.T) {
	now := time.Now().UTC()
	managedEp := ExitEndpoint{Protocol: ProtoVLESS, Host: "203.0.113.20", Port: 443, SNI: "tw.example.com", UUID: "11111111-1111-4111-8111-111111111111", PublicKey: "pk", ShortID: "0102"}
	managedUp := LocalUpstreamSnapshot{
		Name:     "TW01-vless",
		Source:   "mesh",
		PeerID:   "node-tw01",
		PeerName: "TW01",
		Protocol: ProtoVLESS,
		Host:     managedEp.Host,
		Port:     managedEp.Port,
		SNI:      managedEp.SNI,
		UUID:     managedEp.UUID,
		Public:   managedEp.PublicKey,
		ShortID:  managedEp.ShortID,
	}
	cases := []struct {
		name            string
		fromRole        string
		toRole          string
		hasExitUUID     bool
		hasExitHy2      bool
		wantExposeExit  bool
		wantExitRevoked bool
		wantUpstreams   int
		wantNoProxy     bool
		wantBypassCool  bool
	}{
		{"relay_to_entry", RoleRelay, RoleEntry, true, true, false, true, 1, false, true},
		{"exit_to_entry", RoleExit, RoleEntry, true, false, false, true, 1, false, true},
		{"relay_to_exit", RoleRelay, RoleExit, true, false, true, false, 0, false, true},
		{"entry_to_relay", RoleEntry, RoleRelay, false, false, true, false, 1, false, false},
		{"exit_to_none", RoleExit, RoleNone, true, true, false, true, 0, true, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := LocalNodeSnapshot{
				NodeID:         "node-1",
				NodeName:       "HK01",
				Role:           tc.fromRole,
				HasExitUUID:    tc.hasExitUUID,
				HasExitHy2Auth: tc.hasExitHy2,
				Hy2Enabled:     tc.hasExitHy2,
				LastRestartAt:  now,
				Upstreams:      []LocalUpstreamSnapshot{managedUp},
			}
			spec := NodeSpec{
				ClusterID:   "cl-1",
				NodeID:      "node-1",
				NodeName:    "HK01",
				Role:        tc.toRole,
				DesiredGen:  5,
				ExposeExit:  CanProvideExit(tc.toRole),
				AllowDirect: tc.toRole == RoleExit,
				Upstreams: []DesiredUpstream{
					{Name: "TW01-vless", PeerID: "node-tw01", PeerName: "TW01", Protocol: ProtoVLESS, Endpoint: managedEp},
				},
				Maintenance: MaintenanceConfig{RestartCooldown: Duration{Duration: 10 * time.Minute}},
			}
			var tombs TombstoneStore
			plan := PlanLocalReconcile(snap, spec, LocalPolicy{}, &tombs, now)
			if plan.ExposeExit != tc.wantExposeExit {
				t.Fatalf("ExposeExit=%v, want %v", plan.ExposeExit, tc.wantExposeExit)
			}
			if plan.ExitRevoked != tc.wantExitRevoked {
				t.Fatalf("ExitRevoked=%v, want %v", plan.ExitRevoked, tc.wantExitRevoked)
			}
			if len(plan.ManagedUpstreams) != tc.wantUpstreams {
				t.Fatalf("ManagedUpstreams=%d, want %d", len(plan.ManagedUpstreams), tc.wantUpstreams)
			}
			if plan.NoProxy != tc.wantNoProxy {
				t.Fatalf("NoProxy=%v, want %v", plan.NoProxy, tc.wantNoProxy)
			}
			if tc.wantExitRevoked && !plan.HasChanges {
				t.Fatal("exit revocation must force HasChanges=true")
			}
			if tc.wantBypassCool && plan.DeferRestart {
				t.Fatal("security downgrade must bypass restartCooldown")
			}
		})
	}

	// Verify ControlPlaneServer.SetNodeRole clears ExitEndpoints & signs updated DesiredSpec even without cluster.yaml.
	dir := t.TempDir()
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "ca.key.json"), MarshalPrettyJSON(ca), 0600); err != nil {
		t.Fatal(err)
	}
	if err := InitRevokedStore(filepath.Join(dir, "revoked.json")); err != nil {
		t.Fatal(err)
	}
	setupControlKeys(t, dir, ca)
	if err := SaveAgentIdentity(dir, AgentIdentity{
		ClusterID:      ca.ClusterID,
		NodeID:         "node-cp",
		NodeName:       "HK01",
		Role:           RoleRelay,
		IsControlPlane: true,
		CACertPEM:      ca.CertPEM,
	}); err != nil {
		t.Fatal(err)
	}
	cp, err := NewControlPlaneServer(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.InitState(ClusterState{
		ClusterID: ca.ClusterID,
		Nodes: map[string]ClusterNodeRecord{
			"node-cp": {
				NodeID:         "node-cp",
				NodeName:       "HK01",
				Region:         "HK",
				Role:           RoleRelay,
				IsControlPlane: true,
				LeaseState:     LeaseReady,
				Status: NodeStatus{
					NodeID: "node-cp", NodeName: "HK01", Host: "203.0.113.10", Port: 443,
					ExitEndpoints: []ExitEndpoint{{Protocol: ProtoVLESS, Host: "203.0.113.10", Port: 443, UUID: "11111111-1111-4111-8111-111111111111"}},
				},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := cp.SetNodeRole("HK01", RoleEntry); err != nil {
		t.Fatalf("SetNodeRole(HK01, entry): %v", err)
	}
	st := cp.StateSnapshot()
	rec := st.Nodes["node-cp"]
	if rec.Role != RoleEntry {
		t.Fatalf("role=%q, want entry", rec.Role)
	}
	if len(rec.Status.ExitEndpoints) != 0 {
		t.Fatalf("expected ExitEndpoints cleared on downgrade to entry, got %+v", rec.Status.ExitEndpoints)
	}
	if rec.DesiredSpec.ExposeExit || rec.DesiredSpec.ExposeHy2Exit {
		t.Fatalf("expected DesiredSpec ExposeExit/ExposeHy2Exit false, got %+v", rec.DesiredSpec)
	}
	if err := VerifyNodeSpecSignature(rec.DesiredSpec, ca.CertPEM, time.Now().UTC()); err != nil {
		t.Fatalf("DesiredSpec after SetNodeRole (without cluster.yaml) must be validly signed: %v", err)
	}
	keys, err := LoadControlKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	issuer := RootIssuer{MeshDir: dir}
	if _, err := issuer.signTargets(targetRequest{State: st}, keys); err != nil {
		t.Fatal(err)
	}
	rec.Role = RoleRelay
	st.Nodes[rec.NodeID] = rec
	if _, err := issuer.signTargets(targetRequest{State: st}, keys); err == nil {
		t.Fatal("issuer accepted a role without a signed authorization")
	}
}

// TestAuditSEC03TrustValidationAndStrictSpecSignature verifies SEC-03
// RootTrust validation, LoadAgentSpecStrict, and strict VerifyNodeSpecSignature.
func TestAuditSEC03TrustValidationAndStrictSpecSignature(t *testing.T) {
	ca1, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	ca2, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	srvCert1, srvKey1, err := IssueSpecCertificate(ca1)
	if err != nil {
		t.Fatal(err)
	}

	// ValidateRootTrust rejects incomplete/invalid records.
	for _, bad := range []RootTrust{
		{},
		{ClusterID: ca1.ClusterID, CACertPEM: ca1.CertPEM},                // missing NodeID
		{NodeID: "n1", CACertPEM: ca1.CertPEM},                            // missing ClusterID
		{ClusterID: ca1.ClusterID, NodeID: "n1", CACertPEM: "not-a-cert"}, // corrupt CA
	} {
		if err := ValidateRootTrust(bad); err == nil {
			t.Fatalf("expected ValidateRootTrust(%+v) to fail", bad)
		}
	}

	// LoadAgentSpecStrict fails closed with ErrSpecNotInitialized when absent.
	dir := t.TempDir()
	if _, err := LoadAgentSpecStrict(dir); !errors.Is(err, ErrSpecNotInitialized) {
		t.Fatalf("expected ErrSpecNotInitialized, got %v", err)
	}

	// VerifyNodeSpecSignature rejects DesiredGen=0 unsigned, mismatched ClusterID, and wrong DesiredHash.
	spec := NodeSpec{
		ClusterID:  ca1.ClusterID,
		NodeID:     "node-hk01",
		NodeName:   "HK01",
		Role:       RoleEntry,
		DesiredGen: 0,
	}
	spec.DesiredHash = spec.ComputeHash()
	if err := VerifyNodeSpecSignature(spec, ca1.CertPEM, time.Now().UTC()); err == nil {
		t.Fatal("unsigned DesiredGen=0 spec must fail signature verification")
	}
	if err := SignNodeSpec(&spec, srvCert1, srvKey1); err != nil {
		t.Fatal(err)
	}
	if err := VerifyNodeSpecSignature(spec, ca1.CertPEM, time.Now().UTC()); err != nil {
		t.Fatalf("validly signed DesiredGen=0 spec should pass: %v", err)
	}
	// Wrong cluster CA must fail.
	if err := VerifyNodeSpecSignature(spec, ca2.CertPEM, time.Now().UTC()); err == nil {
		t.Fatal("spec signed by ca1 must fail verification against ca2")
	}
	// Tampering ClusterID after signing must fail.
	badCluster := spec
	badCluster.ClusterID = ca2.ClusterID
	if err := VerifyNodeSpecSignature(badCluster, ca1.CertPEM, time.Now().UTC()); err == nil {
		t.Fatal("spec with mismatched ClusterID must fail verification")
	}
}

// TestAuditSEC05MissingCRLFailClosedAndBackupRestore verifies SEC-05:
// missing revoked.json fails closed across store, TLS config, and control-plane endpoints,
// and SaveRevokedStore maintains a 0600 backup that restores cleanly.
func TestAuditSEC05MissingCRLFailClosedAndBackupRestore(t *testing.T) {
	dir := t.TempDir()
	revPath := filepath.Join(dir, "revoked.json")

	// Missing CRL must return ErrRevokedListMissing (not empty store!).
	if _, err := LoadRevokedStore(revPath); !errors.Is(err, ErrRevokedListMissing) {
		t.Fatalf("LoadRevokedStore on missing file = %v, want ErrRevokedListMissing", err)
	}
	if err := UpdateRevokedStore(revPath, func(s *RevokedStore) error {
		s.Revoke("node-x", "X01", "test", time.Now().UTC())
		return nil
	}); !errors.Is(err, ErrRevokedListMissing) {
		t.Fatalf("UpdateRevokedStore on missing file = %v, want ErrRevokedListMissing", err)
	}

	// Explicit InitRevokedStore initializes both revoked.json and 0600 revoked.json.bak.
	if err := InitRevokedStore(revPath); err != nil {
		t.Fatalf("InitRevokedStore: %v", err)
	}
	if err := UpdateRevokedStore(revPath, func(s *RevokedStore) error {
		s.Revoke("node-bad", "BAD01", "compromised", time.Now().UTC())
		return nil
	}); err != nil {
		t.Fatalf("UpdateRevokedStore after init: %v", err)
	}
	bakInfo, err := os.Stat(RevokedBackupPath(revPath))
	if err != nil {
		t.Fatalf("expected backup file %s: %v", RevokedBackupPath(revPath), err)
	}
	if bakInfo.Mode().Perm() != 0600 {
		t.Fatalf("revoked.json.bak perm = %o, want 0600", bakInfo.Mode().Perm())
	}

	// Set up control plane server + TLS revocation check, then delete revoked.json!
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "ca.key.json"), MarshalPrettyJSON(ca), 0600); err != nil {
		t.Fatal(err)
	}
	srvCert, srvKey, err := IssueServerCertificate(ca)
	if err != nil {
		t.Fatal(err)
	}
	nodePub, nodePriv, nodeKeyPEM, nodeID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := CreateNodeCSR(nodePriv, nodeID, "TW01", RoleExit)
	if err != nil {
		t.Fatal(err)
	}
	nodeCert, _, err := IssueNodeCertificate(ca, nodePub, nodeID, "TW01", RoleExit, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// Delete revoked.json -> TLS revocation callback AND RootIssuer.IssueRenew must fail closed!
	if err := os.Remove(revPath); err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := ServerTLSConfigWithRevocation(srvCert, srvKey, ca.CertPEM, revPath)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, aErr := ln.Accept()
		if aErr == nil {
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()
	clientTLS, err := MTLSClientTLSConfig(nodeCert, nodeKeyPEM, ca.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	conn, dialErr := tls.Dial("tcp", ln.Addr().String(), clientTLS)
	if dialErr == nil {
		// In TLS 1.3, server alert on client cert arrives on first Read.
		buf := make([]byte, 1)
		_, readErr := conn.Read(buf)
		_ = conn.Close()
		if readErr == nil {
			t.Fatal("expected mTLS connection to fail when revoked.json is missing")
		}
	}

	// RootIssuer.IssueRenew on missing CRL must also fail closed!
	issuer := &RootIssuer{MeshDir: dir}
	if _, err := issuer.IssueRenew(context.Background(), IssuerRenewRequest{
		NodeID: nodeID, NodeName: "TW01", Role: RoleExit, CSRPEM: csr,
	}); err == nil {
		t.Fatal("expected RootIssuer.IssueRenew to fail closed when revoked.json is missing")
	}

	// Restore from backup and verify revoked node entry is intact!
	if _, err := RestoreRevokedStoreFromBackup(revPath); err != nil {
		t.Fatalf("RestoreRevokedStoreFromBackup: %v", err)
	}
	restored, err := LoadRevokedStore(revPath)
	if err != nil {
		t.Fatalf("LoadRevokedStore after restore: %v", err)
	}
	if !restored.IsRevoked("node-bad") {
		t.Fatal("restored CRL lost previously revoked node-bad entry")
	}
}

// TestAuditSEC05MissingCRLStopsSpecGenerationAndPreservesLastValid verifies SEC-05:
// when revoked.json is missing or corrupted, control-plane compilation refuses to
// generate or sign new NodeSpecs, preserves the last valid signed DesiredSpec and
// RevokedPeerIDs, emits a RevocationListError alert, and resumes cleanly after restore.
func TestAuditSEC05MissingCRLStopsSpecGenerationAndPreservesLastValid(t *testing.T) {
	dir := t.TempDir()
	revPath := filepath.Join(dir, "revoked.json")
	if err := InitRevokedStore(revPath); err != nil {
		t.Fatalf("InitRevokedStore: %v", err)
	}
	if err := UpdateRevokedStore(revPath, func(s *RevokedStore) error {
		s.Revoke("node-revoked-1", "BAD01", "compromised", time.Now().UTC())
		return nil
	}); err != nil {
		t.Fatalf("UpdateRevokedStore: %v", err)
	}

	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	setupControlKeys(t, dir, ca)
	cp, err := NewControlPlaneServer(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.InitState(ClusterState{
		ClusterID: ca.ClusterID,
		Nodes: map[string]ClusterNodeRecord{
			"cp-1": {
				NodeID:         "cp-1",
				NodeName:       "HK01",
				Region:         "HK",
				Role:           RoleRelay,
				IsControlPlane: true,
				LeaseState:     LeaseReady,
				Status:         NodeStatus{NodeID: "cp-1", NodeName: "HK01", Region: "HK", Role: RoleRelay, Host: "203.0.113.10", Port: 443},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	spec1 := ClusterSpec{
		APIVersion: APIVersion,
		Kind:       KindClusterSpec,
		Subscriptions: []SubscriptionSpec{{
			Name: "sub-a", TargetKind: "sub", Format: "uri",
			Routes: []RouteRule{{Kind: "direct", Entry: SelectorSpec{Regions: []string{"HK"}, Protocol: ProtoVLESS}}},
		}},
	}
	compiled1, err := cp.ApplySpec(spec1)
	if err != nil {
		t.Fatalf("ApplySpec normal: %v", err)
	}
	ns1 := compiled1.NodeSpecs["cp-1"]
	if ns1.Signature == "" || len(ns1.RevokedPeerIDs) != 1 || ns1.RevokedPeerIDs[0] != "node-revoked-1" {
		t.Fatalf("expected signed spec with 1 revoked peer, got sig=%q revoked=%v", ns1.Signature, ns1.RevokedPeerIDs)
	}
	origSpecGen := cp.StateSnapshot().SpecGen

	// Delete revoked.json -> ApplySpec & SetNodeRole MUST fail closed and preserve last valid config!
	if err := os.Remove(revPath); err != nil {
		t.Fatal(err)
	}
	spec2 := ClusterSpec{
		APIVersion: APIVersion,
		Kind:       KindClusterSpec,
		Subscriptions: []SubscriptionSpec{{
			Name: "sub-b", TargetKind: "sub", Format: "uri",
			Routes: []RouteRule{{Kind: "direct", Entry: SelectorSpec{Regions: []string{"HK"}, Protocol: ProtoVLESS}}},
		}},
	}
	if _, err := cp.ApplySpec(spec2); err == nil {
		t.Fatal("SEC-05 REGRESSION: ApplySpec generated and signed config while revoked.json was missing")
	}
	stAfterMissing := cp.StateSnapshot()
	if stAfterMissing.SpecGen != origSpecGen {
		t.Fatalf("SpecGen advanced on failed compile: got %d want %d", stAfterMissing.SpecGen, origSpecGen)
	}
	kept := stAfterMissing.Nodes["cp-1"].DesiredSpec
	if kept.Signature != ns1.Signature || len(kept.RevokedPeerIDs) != 1 || kept.RevokedPeerIDs[0] != "node-revoked-1" {
		t.Fatalf("last valid DesiredSpec was mutated on missing CRL: got %+v want %+v", kept, ns1)
	}
	if err := cp.SetNodeRole("HK01", RoleEntry); err == nil {
		t.Fatal("SEC-05 REGRESSION: SetNodeRole succeeded while revoked.json was missing")
	}
	if cp.StateSnapshot().Nodes["cp-1"].Role != RoleRelay {
		t.Fatalf("SetNodeRole mutated role on failed compile: got %s", cp.StateSnapshot().Nodes["cp-1"].Role)
	}

	// Verify alert event was emitted.
	evs, err := cp.Events.Query(EventFilter{})
	if err != nil {
		t.Fatalf("Events.Query: %v", err)
	}
	foundAlert := false
	for _, ev := range evs {
		if ev.Type == "RevocationListError" {
			foundAlert = true
			break
		}
	}
	if !foundAlert {
		t.Fatalf("expected RevocationListError alert in events.jsonl, got %+v", evs)
	}

	// Corrupt revoked.json -> still must fail closed and preserve last valid config.
	if err := os.WriteFile(revPath, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := cp.ApplySpec(spec2); err == nil {
		t.Fatal("SEC-05 REGRESSION: ApplySpec succeeded with corrupted revoked.json")
	}

	// Restore revoked.json from backup -> compilation resumes with the revoked peer preserved!
	if _, err := RestoreRevokedStoreFromBackup(revPath); err != nil {
		t.Fatalf("RestoreRevokedStoreFromBackup: %v", err)
	}
	compiled3, err := cp.ApplySpec(spec2)
	if err != nil {
		t.Fatalf("ApplySpec after CRL restore: %v", err)
	}
	ns3 := compiled3.NodeSpecs["cp-1"]
	if ns3.Signature == "" || len(ns3.RevokedPeerIDs) != 1 || ns3.RevokedPeerIDs[0] != "node-revoked-1" {
		t.Fatalf("expected signed spec with 1 revoked peer after restore, got sig=%q revoked=%v", ns3.Signature, ns3.RevokedPeerIDs)
	}
}

// TestAuditSEC07MissingOrCorruptMetaNeverConvergesRemoteSubs verifies SEC-07:
// when remote Sub-Store publishing is required by effective config, missing meta
// marks enabled subscriptions Pending (never LocalOnly) and corrupted meta marks
// them Failed, forbidding cluster-wide convergence in both cases.
func TestAuditSEC07MissingOrCorruptMetaNeverConvergesRemoteSubs(t *testing.T) {
	subNames := []string{"sub-1", "sub-2", "sub-3"}
	subs := make(map[string]CompiledSubscription, len(subNames))
	for _, name := range subNames {
		subs[name] = CompiledSubscription{
			Spec: SubscriptionSpec{Name: name, Backend: "main", TargetKind: "sub", Format: "uri"},
			DesiredRoutes: []DesiredRouteEntry{{
				Key:           SemanticRouteKey{EntryNodeID: "n1", EntryProtocol: ProtoVLESS, ExitKind: "direct", ExitKey: "@direct", ExitProtocol: "direct"},
				EntryNodeName: "HK01",
				Subscription:  name,
				Label:         "HK01 direct",
			}},
		}
	}
	compiled := CompiledCluster{
		DesiredGen:    3,
		SubOrder:      subNames,
		Subscriptions: subs,
	}
	nodes := []ClusterNodeRecord{{
		NodeID:     "n1",
		NodeName:   "HK01",
		LeaseState: LeaseReady,
		Status: NodeStatus{
			NodeID:          "n1",
			NodeName:        "HK01",
			AppliedGen:      3,
			SyncPhase:       PhaseConverged,
			PublishedRoutes: []PublishedRoute{{EntryNodeID: "n1", EntryNodeName: "HK01", EntryProtocol: ProtoVLESS, ExitKind: "direct", ExitKey: "@direct", ExitProtocol: "direct", UpstreamName: "@direct"}},
		},
	}}

	// Missing metadata while remote publishing is required -> all 3 Pending, Converged=false!
	missingSummary := BuildRolloutSummaryWithOptions(compiled, nodes, map[string]SubPushMeta{}, RolloutSummaryOptions{
		RemoteSubStoreRequired: true,
	})
	if missingSummary.Converged {
		t.Fatal("SEC-07 REGRESSION: missing meta converged when remote Sub-Store is configured")
	}
	for _, row := range missingSummary.Subscriptions {
		if row.PublishState != SubStatePending || row.Synced || !row.RemoteEnabled {
			t.Fatalf("expected Pending/Synced=false/RemoteEnabled=true on missing meta, got %+v", row)
		}
	}

	// Corrupted metadata -> all 3 Failed with LastError, Converged=false!
	corruptSummary := BuildRolloutSummaryWithOptions(compiled, nodes, nil, RolloutSummaryOptions{
		RemoteSubStoreRequired: true,
		SubMetaErr:             errors.New("invalid character 'x' looking for beginning of value"),
	})
	if corruptSummary.Converged {
		t.Fatal("SEC-07 REGRESSION: corrupted meta converged")
	}
	for _, row := range corruptSummary.Subscriptions {
		if row.PublishState != SubStateFailed || row.Synced || row.LastError == "" {
			t.Fatalf("expected Failed/Synced=false/LastError!=empty on corrupt meta, got %+v", row)
		}
	}
}

// TestAuditSEC07SubStoreConvergenceAndTargetIdentityBinding verifies SEC-07:
// - BuildRolloutSummary returns Converged=false when SubRevision != LastPushedRev
// - ComputeSubTargetID binds push state to backend URL & targetKind (secret-free)
// - SubStoreClient.Push re-pushes when backend destination changes despite identical content
func TestAuditSEC07SubStoreConvergenceAndTargetIdentityBinding(t *testing.T) {
	compiled := CompiledCluster{
		DesiredGen: 5,
		SubOrder:   []string{"daily-main"},
		Subscriptions: map[string]CompiledSubscription{
			"daily-main": {
				Spec: SubscriptionSpec{
					Name:       "daily-main",
					Backend:    "main",
					TargetKind: "sub",
					Format:     "universal",
				},
				DesiredRoutes: []DesiredRouteEntry{
					{
						Key:           SemanticRouteKey{EntryNodeID: "n1", EntryProtocol: ProtoVLESS, ExitKind: "direct", ExitKey: "@direct", ExitProtocol: "direct"},
						EntryNodeName: "HK01",
						Subscription:  "daily-main",
						Label:         "HK01 direct",
					},
				},
			},
		},
	}
	nodes := []ClusterNodeRecord{
		{
			NodeID:     "n1",
			NodeName:   "HK01",
			LeaseState: LeaseReady,
			Status: NodeStatus{
				NodeID:          "n1",
				NodeName:        "HK01",
				AppliedGen:      5,
				SyncPhase:       PhaseConverged,
				PublishedRoutes: []PublishedRoute{{EntryNodeID: "n1", EntryNodeName: "HK01", EntryProtocol: ProtoVLESS, ExitKind: "direct", ExitKey: "@direct", ExitProtocol: "direct", UpstreamName: "@direct"}},
			},
		},
	}
	route := &nodes[0].Status.PublishedRoutes[0]
	route.Host, route.Port = "203.0.113.10", 443
	current, err := AggregateSubscription(compiled.Subscriptions["daily-main"], nodes)
	if err != nil || len(current.Routes) != 1 {
		t.Fatalf("expected a publishable route: %v", err)
	}
	// Audit simulation: SubRevision differs from LastPushedRev -> Converged MUST be false!
	staleMeta := map[string]SubPushMeta{
		"daily-main": {
			Subscription:       "daily-main",
			RemoteEnabled:      true,
			State:              SubStatePending,
			TargetID:           "tgt-a",
			SubRevision:        current.SubRevision,
			LastPushedRev:      "rev-old-001",
			LastPushedTargetID: "tgt-a",
		},
	}
	summary := BuildRolloutSummary(compiled, nodes, staleMeta)
	if summary.Converged {
		t.Fatal("expected rollout Converged=false when SubRevision != LastPushedRev")
	}
	if summary.Subscriptions[0].Synced {
		t.Fatal("expected subscription Synced=false when revisions differ")
	}

	// TargetID mismatch with same SubRevision -> Converged MUST be false!
	targetMismatchMeta := map[string]SubPushMeta{
		"daily-main": {
			Subscription:       "daily-main",
			RemoteEnabled:      true,
			State:              SubStateVerified,
			TargetID:           "tgt-b",
			SubRevision:        current.SubRevision,
			LastPushedRev:      current.SubRevision,
			LastPushedTargetID: "tgt-a",
		},
	}
	summaryTarget := BuildRolloutSummary(compiled, nodes, targetMismatchMeta)
	if summaryTarget.Converged || summaryTarget.Subscriptions[0].Synced {
		t.Fatal("expected Converged=false and Synced=false when TargetID differs from LastPushedTargetID")
	}

	// Once both revision and target match with State=Verified -> Converged=true!
	verifiedMeta := map[string]SubPushMeta{
		"daily-main": {
			Subscription:       "daily-main",
			RemoteEnabled:      true,
			State:              SubStateVerified,
			TargetID:           "tgt-b",
			SubRevision:        current.SubRevision,
			LastPushedRev:      current.SubRevision,
			LastPushedTargetID: "tgt-b",
		},
	}
	summaryOK := BuildRolloutSummary(compiled, nodes, verifiedMeta)
	if !summaryOK.Converged || !summaryOK.Subscriptions[0].Synced {
		t.Fatalf("expected Converged=true and Synced=true once Verified, got %+v", summaryOK)
	}
	route.Port++
	changed := BuildRolloutSummary(compiled, nodes, verifiedMeta)
	if changed.Converged || changed.Subscriptions[0].PublishState != SubStatePending || changed.Subscriptions[0].SubRevision == current.SubRevision {
		t.Fatal("verified metadata from the previous endpoint must not confirm new content")
	}

	// SubStoreClient.Push must re-push when backend URL changes even with identical content!
	var patchesA, patchesB atomic.Int32
	makeSubServer := func(counter *atomic.Int32) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status": "success",
					"data":   map[string]any{"name": "daily-main", "source": "local", "content": ""},
				})
				return
			}
			if r.Method == http.MethodPatch {
				counter.Add(1)
				var next map[string]any
				_ = json.NewDecoder(r.Body).Decode(&next)
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": next})
			}
		}))
	}
	srvA := makeSubServer(&patchesA)
	defer srvA.Close()
	srvB := makeSubServer(&patchesB)
	defer srvB.Close()

	client := &SubStoreClient{HTTPClient: &http.Client{Timeout: 5 * time.Second}, AllowInsecureForTest: true}
	agg := AggregatedSubscription{
		Name: "daily-main", Backend: "main", TargetKind: "sub", Format: "uri",
		SubRevision: "rev-identical", Content: []byte("vless://example\n"), Routes: []PublishedRoute{{EntryNodeID: "n1", EntryNodeName: "HK01", EntryProtocol: ProtoVLESS, ExitKind: "direct", ExitKey: "@direct", ExitProtocol: "direct", UpstreamName: "@direct"}},
	}
	backendA := SubStoreBackend{BackendURL: srvA.URL + "/secret-a"}
	backendB := SubStoreBackend{BackendURL: srvB.URL + "/secret-b"}
	if strings.Contains(ComputeSubTargetID("main", "sub", "daily-main", backendA), "secret-a") {
		t.Fatal("ComputeSubTargetID must not expose backend URL secret")
	}
	var meta SubPushMeta
	// First push to A -> patches A.
	pushed, err := client.Push(context.Background(), backendA, agg, &meta, false)
	if err != nil || !pushed || meta.State != SubStateVerified {
		t.Fatalf("first Push to A failed: pushed=%v state=%s err=%v", pushed, meta.State, err)
	}
	// Repeat push to A with same content -> skipped.
	pushed, err = client.Push(context.Background(), backendA, agg, &meta, false)
	if err != nil || pushed {
		t.Fatalf("repeat Push to A should skip: pushed=%v err=%v", pushed, err)
	}
	// Switch destination to B with IDENTICAL SubRevision -> MUST push to B!
	pushed, err = client.Push(context.Background(), backendB, agg, &meta, false)
	if err != nil || !pushed || patchesB.Load() != 1 {
		t.Fatalf("Push to new target B with identical content must NOT reuse A's push state: pushed=%v patchesB=%d err=%v",
			pushed, patchesB.Load(), err)
	}
	if patchesA.Load() != 1 || meta.LastPushedTargetID != ComputeSubTargetID("main", "sub", "daily-main", backendB) {
		t.Fatalf("unexpected push counts or target binding: patchesA=%d meta=%+v", patchesA.Load(), meta)
	}
}

// TestAuditSEC10ConsistentPublicIPClassification verifies SEC-10 unified public
// IPv4/IPv6 rules across mesh and Sub-Store target validators.
func TestAuditSEC10ConsistentPublicIPClassification(t *testing.T) {
	cases := []struct {
		addr   string
		wantOK bool
	}{
		{"203.0.113.10", true},
		{"1.1.1.1", true},
		{"2606:4700:4700::1111", true},
		{"127.0.0.1", false},
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"192.168.1.1", false},
		{"169.254.169.254", false},
		{"100.64.0.1", false},
		{"198.18.0.1", false},
		{"192.0.0.1", false},
		{"0.0.0.0", false},
		{"224.0.0.1", false},
		{"::1", false},
		{"fc00::1", false},
		{"fe80::1", false},
		{"2001:db8::1", false},
		{"::ffff:10.0.0.1", false},
		{"::ffff:169.254.169.254", false},
		{"64:ff9b::10.0.0.1", false},
		{"64:ff9b::169.254.169.254", false},
	}
	for _, tc := range cases {
		ip := netip.MustParseAddr(tc.addr)
		if got := IsPublicMeshIP(ip); got != tc.wantOK {
			t.Errorf("IsPublicMeshIP(%s) = %v, want %v", tc.addr, got, tc.wantOK)
		}
		if got := isAllowedSubStoreIP(ip); got != tc.wantOK {
			t.Errorf("isAllowedSubStoreIP(%s) = %v, want %v", tc.addr, got, tc.wantOK)
		}
	}
}
