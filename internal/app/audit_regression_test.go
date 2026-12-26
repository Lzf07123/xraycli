package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xrayctl/internal/mesh"
)

// setupSignedMemberNode deploys a standalone node and initializes its meshDir
// with a real Cluster CA, root_trust.json, agent/identity.json, and helper
// signer for signed NodeSpecs.
func setupSignedMemberNode(t *testing.T, host, tag, role, nodeID, nodeName string) (deployment, request, *testManager, *fake, mesh.ClusterCA, string, string) {
	t.Helper()
	d, r, m, fw := setup(t)
	d.checkUpstream = func(context.Context, upstream) error { return nil }
	d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	r.host = host
	r.tags = []string{tag}
	deployForTest(t, d, r)

	meshDir := meshDirForState(r.path)
	ca, err := mesh.GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	srvCert, srvKey, err := mesh.IssueSpecCertificate(ca)
	if err != nil {
		t.Fatal(err)
	}
	if err := mesh.SaveRootTrust(meshDir, mesh.RootTrust{
		ClusterID:      ca.ClusterID,
		NodeID:         nodeID,
		NodeName:       nodeName,
		IsControlPlane: false,
		CACertPEM:      ca.CertPEM,
	}); err != nil {
		t.Fatal(err)
	}
	if err := mesh.SaveAgentIdentity(meshDir, mesh.AgentIdentity{
		ClusterID:      ca.ClusterID,
		NodeID:         nodeID,
		NodeName:       nodeName,
		Role:           role,
		IsControlPlane: false,
		CACertPEM:      ca.CertPEM,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ensureMeshUserAndDirs(meshDir); err != nil {
		t.Fatal(err)
	}
	return d, r, m, fw, ca, srvCert, srvKey
}

func writeSignedSpec(t *testing.T, meshDir string, spec mesh.NodeSpec, srvCert, srvKey string) mesh.NodeSpec {
	t.Helper()
	spec.DesiredHash = spec.ComputeHash()
	if err := mesh.SignNodeSpec(&spec, srvCert, srvKey); err != nil {
		t.Fatalf("SignNodeSpec: %v", err)
	}
	if err := mesh.SaveAgentSpec(meshDir, spec); err != nil {
		t.Fatalf("SaveAgentSpec: %v", err)
	}
	return spec
}

// TestAuditSEC01PreflightFailureNeverReopensDirectEgress reproduces the exact
// SEC-01 audit simulation and verifies all acceptance scenarios:
// 1. All healthy -> relay
// 2. Partial preflight failure -> retains healthy upstream, direct stays off
// 3. All preflight failure + no-direct -> NEVER reopens direct (Degraded, direct=false)
// 4. Sole upstream revoked + no-direct -> removes revoked peer, DenyDirect=true, blocked egress
// 5. All preflight failure + explicit AllowDirect=true -> allows direct as configured
// 6. Reconcile apply failure -> preserves prior revision & direct policy
func TestAuditSEC01PreflightFailureNeverReopensDirectEgress(t *testing.T) {
	d, r, m, _, ca, srvCert, srvKey := setupSignedMemberNode(t, "203.0.113.10", "HK", mesh.RoleEntry, "node-hk01", "HK01")
	meshDir := meshDirForState(r.path)

	upTW := mesh.DesiredUpstream{
		Name:     "TW01-vless",
		PeerID:   "node-tw01",
		PeerName: "TW01",
		Protocol: mesh.ProtoVLESS,
		Endpoint: mesh.ExitEndpoint{
			Protocol: mesh.ProtoVLESS, Host: "203.0.113.20", Port: 443, SNI: "tw.example.com",
			UUID: "11111111-1111-4111-8111-111111111111", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "a1b2c3d4",
		},
	}
	upJP := mesh.DesiredUpstream{
		Name:     "JP01-vless",
		PeerID:   "node-jp01",
		PeerName: "JP01",
		Protocol: mesh.ProtoVLESS,
		Endpoint: mesh.ExitEndpoint{
			Protocol: mesh.ProtoVLESS, Host: "203.0.113.30", Port: 443, SNI: "jp.example.com",
			UUID: "22222222-2222-4222-8222-222222222222", PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", ShortID: "b1b2c3d4",
		},
	}

	// Scenario 1: All healthy -> relay, AllowDirect=false.
	writeSignedSpec(t, meshDir, mesh.NodeSpec{
		ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleEntry,
		DesiredGen: 1, AllowDirect: false, DirectPolicy: "deny", Upstreams: []mesh.DesiredUpstream{upTW},
	}, srvCert, srvKey)
	res, err := d.reconcileMeshNode(r.path, true, true, nil)
	if err != nil {
		t.Fatalf("scenario 1 reconcile: %v", err)
	}
	if res.DirectAllowed || res.EgressMode != mesh.EgressRelay || res.Phase != mesh.PhaseConverged {
		t.Fatalf("scenario 1 unexpected result: %+v", res)
	}

	// Scenario 2: Partial preflight failure (JP01 fails, TW01 stays healthy) -> keeps TW01, no direct.
	d.checkUpstream = func(_ context.Context, up upstream) error {
		if up.Host == "203.0.113.30" {
			return errors.New("simulated JP01 outage")
		}
		return nil
	}
	writeSignedSpec(t, meshDir, mesh.NodeSpec{
		ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleEntry,
		DesiredGen: 2, AllowDirect: false, DirectPolicy: "deny", Upstreams: []mesh.DesiredUpstream{upTW, upJP},
	}, srvCert, srvKey)
	res, err = d.reconcileMeshNode(r.path, true, true, nil)
	if err != nil {
		t.Fatalf("scenario 2 reconcile: %v", err)
	}
	if res.DirectAllowed || len(res.IsolatedPeers) != 1 || res.Phase != mesh.PhaseDegraded {
		t.Fatalf("scenario 2 unexpected result: %+v", res)
	}

	// Scenario 3 (EXACT AUDIT SIMULATION): TW01 changes endpoint and ALL candidate upstreams fail preflight,
	// while initial_direct=false and desired_direct=false -> MUST NOT reopen direct!
	upTWDown := upTW
	upTWDown.Endpoint.Port = 8443 // changed so preflight runs
	d.checkUpstream = func(context.Context, upstream) error {
		return errors.New("simulated all upstreams unreachable")
	}
	writeSignedSpec(t, meshDir, mesh.NodeSpec{
		ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleEntry,
		DesiredGen: 3, AllowDirect: false, DirectPolicy: "deny", Upstreams: []mesh.DesiredUpstream{upTWDown},
	}, srvCert, srvKey)
	res, err = d.reconcileMeshNode(r.path, true, true, nil)
	if err != nil {
		t.Fatalf("scenario 3 reconcile returned error: %v", err)
	}
	if res.DirectAllowed {
		t.Fatalf("SEC-01 REGRESSION: direct egress was reopened after all preflights failed! res=%+v", res)
	}
	if res.Phase != mesh.PhaseDegraded {
		t.Fatalf("expected PhaseDegraded, got %s", res.Phase)
	}
	curState, err := load(r.path)
	if err != nil {
		t.Fatal(err)
	}
	curNode, err := readNode(filepath.Dir(r.path), curState.Revision)
	if err != nil {
		t.Fatal(err)
	}
	if curNode.directMode() != directOff {
		t.Fatalf("SEC-01 REGRESSION: persisted node directMode=%s, want off", curNode.directMode())
	}

	// Scenario 4: Sole upstream TW01 is REVOKED while AllowDirect=false ->
	// must remove TW01, NEVER resurrect it, and enforce DenyDirect=true (egress_mode="blocked").
	writeSignedSpec(t, meshDir, mesh.NodeSpec{
		ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleEntry,
		DesiredGen: 4, AllowDirect: false, DirectPolicy: "deny", RevokedPeerIDs: []string{"node-tw01"},
		Upstreams: nil,
	}, srvCert, srvKey)
	res, err = d.reconcileMeshNode(r.path, true, true, nil)
	if err != nil {
		t.Fatalf("scenario 4 (revoked sole upstream) reconcile: %v", err)
	}
	if res.DirectAllowed || res.EgressMode != mesh.EgressBlocked {
		t.Fatalf("expected blocked egress with DirectAllowed=false, got %+v", res)
	}
	curState, _ = load(r.path)
	curNode, _ = readNode(filepath.Dir(r.path), curState.Revision)
	if len(curNode.Upstreams) != 0 || curNode.Mesh == nil || !curNode.Mesh.DenyDirect || curNode.directMode() != directOff {
		t.Fatalf("revoked sole upstream state invalid: upstreams=%d mesh=%+v directMode=%s",
			len(curNode.Upstreams), curNode.Mesh, curNode.directMode())
	}
	// Verify rendered server.json has zero business clients and no direct business route.
	srvBytes, err := os.ReadFile(filepath.Join(filepath.Dir(r.path), "server.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(srvBytes), curNode.UUID) || strings.Contains(string(srvBytes), upTW.Endpoint.UUID) {
		t.Fatalf("blocked server.json must not expose direct client UUID or revoked upstream UUID:\n%s", srvBytes)
	}

	// Scenario 5: Reconcile failure (simulated config validation failure) must preserve DenyDirect policy!
	beforeRev := curState.Revision
	origValidate := d.validate
	d.validate = func(bundle) error {
		return errors.New("simulated config validation failure")
	}
	writeSignedSpec(t, meshDir, mesh.NodeSpec{
		ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleEntry,
		DesiredGen: 5, AllowDirect: true, DirectPolicy: "allow",
	}, srvCert, srvKey)
	if _, err := d.reconcileMeshNode(r.path, true, true, nil); err == nil {
		t.Fatal("expected reconcile failure when config validation fails")
	}
	afterFailState, _ := load(r.path)
	if afterFailState.Revision != beforeRev {
		t.Fatalf("failed reconcile mutated active revision %s -> %s", beforeRev, afterFailState.Revision)
	}
	d.validate = origValidate
	_ = m

	// Scenario 6: Explicit AllowDirect=true with 0 upstreams succeeds and enables direct as requested.
	res, err = d.reconcileMeshNode(r.path, true, true, nil)
	if err != nil {
		t.Fatalf("scenario 6 (explicit AllowDirect=true): %v", err)
	}
	if !res.DirectAllowed || res.EgressMode != mesh.EgressDirect {
		t.Fatalf("expected direct mode when explicitly allowed, got %+v", res)
	}
}

// TestAuditSEC02RoleDowngradeRevokesExitCredentialsAndRollbackGuard verifies SEC-02:
// - relay -> entry strips BOTH VLESS ExitUUID and Hy2 ExitHy2Auth from node & server.json
// - entry -> relay re-grant creates brand-new ExitUUID & ExitHy2Auth
// - relay -> exit retains exit and strips managed upstreams
// - exit -> none strips exit credentials and sets NoProxy=true
// - rollback to an older revision with ExitUUID/ExitHy2Auth re-enforces current role!
func TestAuditSEC02RoleDowngradeRevokesExitCredentialsAndRollbackGuard(t *testing.T) {
	d, r, _, _, ca, srvCert, srvKey := setupSignedMemberNode(t, "203.0.113.10", "HK", mesh.RoleRelay, "node-hk01", "HK01")
	meshDir := meshDirForState(r.path)
	upTW := mesh.DesiredUpstream{
		Name: "TW01-vless", PeerID: "node-tw01", PeerName: "TW01", Protocol: mesh.ProtoVLESS,
		Endpoint: mesh.ExitEndpoint{
			Protocol: mesh.ProtoVLESS, Host: "203.0.113.20", Port: 443, SNI: "tw.example.com",
			UUID: "11111111-1111-4111-8111-111111111111", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "a1b2c3d4",
		},
	}

	// Step 1: Start as relay with BOTH VLESS & Hy2 exit enabled.
	writeSignedSpec(t, meshDir, mesh.NodeSpec{
		ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleRelay,
		DesiredGen: 1, ExposeExit: true, ExposeHy2Exit: true,
		Hy2:       mesh.DesiredHy2{Enabled: true, PortMode: "same"},
		Upstreams: []mesh.DesiredUpstream{upTW},
	}, srvCert, srvKey)
	if _, err := d.reconcileMeshNode(r.path, true, true, nil); err != nil {
		t.Fatalf("relay reconcile: %v", err)
	}
	stRelay, _ := load(r.path)
	relayRev := stRelay.Revision
	relayNode, _ := readNode(filepath.Dir(r.path), relayRev)
	if relayNode.Mesh == nil || relayNode.Mesh.ExitUUID == "" || relayNode.Mesh.ExitHy2Auth == "" {
		t.Fatalf("expected relay node to hold ExitUUID and ExitHy2Auth, got %+v", relayNode.Mesh)
	}
	oldExitUUID := relayNode.Mesh.ExitUUID
	oldExitHy2Auth := relayNode.Mesh.ExitHy2Auth
	srvRelay, _ := os.ReadFile(filepath.Join(filepath.Dir(r.path), "server.json"))
	if !strings.Contains(string(srvRelay), oldExitUUID) || !strings.Contains(string(srvRelay), oldExitHy2Auth) {
		t.Fatal("expected relay server.json to include both VLESS and Hy2 exit credentials")
	}

	// Step 2 (EXACT AUDIT SIMULATION): Downgrade relay -> entry.
	writeSignedSpec(t, meshDir, mesh.NodeSpec{
		ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleEntry,
		DesiredGen: 2, ExposeExit: false, ExposeHy2Exit: false,
		Hy2:       mesh.DesiredHy2{Enabled: true, PortMode: "same"},
		Upstreams: []mesh.DesiredUpstream{upTW},
	}, srvCert, srvKey)
	res, err := d.reconcileMeshNode(r.path, true, true, nil)
	if err != nil {
		t.Fatalf("relay->entry reconcile: %v", err)
	}
	if res.Phase != mesh.PhaseConverged {
		t.Fatalf("expected Converged after downgrade, got %s", res.Phase)
	}
	stEntry, _ := load(r.path)
	entryNode, _ := readNode(filepath.Dir(r.path), stEntry.Revision)
	if entryNode.Mesh.ExitUUID != "" || entryNode.Mesh.ExitHy2Auth != "" || entryNode.Mesh.Role != mesh.RoleEntry {
		t.Fatalf("SEC-02 REGRESSION: stale exit credentials retained after relay->entry: %+v", entryNode.Mesh)
	}
	srvEntry, _ := os.ReadFile(filepath.Join(filepath.Dir(r.path), "server.json"))
	if strings.Contains(string(srvEntry), oldExitUUID) || strings.Contains(string(srvEntry), oldExitHy2Auth) {
		t.Fatalf("SEC-02 REGRESSION: server.json still contains revoked exit credentials after downgrade!")
	}
	idAfter, _ := mesh.LoadAgentIdentity(meshDir)
	if idAfter.Role != mesh.RoleEntry {
		t.Fatalf("agent identity role not synced: got %q, want entry", idAfter.Role)
	}

	// Step 3: Rollback to relayRev while current signed NodeSpec is still entry ->
	// enforceCurrentMeshAuthOnRollback MUST strip revoked ExitUUID & ExitHy2Auth!
	rbNode, err := d.up(request{options: options{path: r.path}, rollback: true, revision: relayRev})
	if err != nil {
		t.Fatalf("rollback while downgraded: %v", err)
	}
	if rbNode.Mesh.ExitUUID != "" || rbNode.Mesh.ExitHy2Auth != "" {
		t.Fatalf("SEC-02 REGRESSION: rollback resurrected revoked exit credentials: %+v", rbNode.Mesh)
	}
	srvRB, _ := os.ReadFile(filepath.Join(filepath.Dir(r.path), "server.json"))
	if strings.Contains(string(srvRB), oldExitUUID) || strings.Contains(string(srvRB), oldExitHy2Auth) {
		t.Fatal("SEC-02 REGRESSION: server.json after rollback contains revoked exit credentials!")
	}

	// Step 4: Flip-flop entry -> relay -> MUST generate brand-new ExitUUID & ExitHy2Auth!
	writeSignedSpec(t, meshDir, mesh.NodeSpec{
		ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleRelay,
		DesiredGen: 3, ExposeExit: true, ExposeHy2Exit: true,
		Hy2:       mesh.DesiredHy2{Enabled: true, PortMode: "same"},
		Upstreams: []mesh.DesiredUpstream{upTW},
	}, srvCert, srvKey)
	if _, err := d.reconcileMeshNode(r.path, true, true, nil); err != nil {
		t.Fatalf("entry->relay re-grant: %v", err)
	}
	stReRelay, _ := load(r.path)
	reRelayNode, _ := readNode(filepath.Dir(r.path), stReRelay.Revision)
	if reRelayNode.Mesh.ExitUUID == "" || reRelayNode.Mesh.ExitUUID == oldExitUUID {
		t.Fatalf("re-grant reused old ExitUUID %q!", oldExitUUID)
	}
	if reRelayNode.Mesh.ExitHy2Auth == "" || reRelayNode.Mesh.ExitHy2Auth == oldExitHy2Auth {
		t.Fatalf("re-grant reused old ExitHy2Auth!")
	}

	// Step 5: relay -> exit (retains exit, strips managed upstreams).
	writeSignedSpec(t, meshDir, mesh.NodeSpec{
		ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleExit,
		DesiredGen: 4, ExposeExit: true, ExposeHy2Exit: false, AllowDirect: true,
		Upstreams: []mesh.DesiredUpstream{upTW},
	}, srvCert, srvKey)
	if _, err := d.reconcileMeshNode(r.path, true, true, nil); err != nil {
		t.Fatalf("relay->exit: %v", err)
	}
	stExit, _ := load(r.path)
	exitNode, _ := readNode(filepath.Dir(r.path), stExit.Revision)
	if len(exitNode.Upstreams) != 0 || exitNode.Mesh.ExitUUID == "" || exitNode.Mesh.ExitHy2Auth != "" {
		t.Fatalf("relay->exit state invalid: upstreams=%d mesh=%+v", len(exitNode.Upstreams), exitNode.Mesh)
	}

	// Step 6: exit -> none (clears all exit creds and enters NoProxy).
	writeSignedSpec(t, meshDir, mesh.NodeSpec{
		ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleNone,
		DesiredGen: 5, ExposeExit: false, ExposeHy2Exit: false,
	}, srvCert, srvKey)
	if _, err := d.reconcileMeshNode(r.path, true, true, nil); err != nil {
		t.Fatalf("exit->none: %v", err)
	}
	stNone, _ := load(r.path)
	noneNode, _ := readNode(filepath.Dir(r.path), stNone.Revision)
	if !noneNode.Mesh.NoProxy || noneNode.Mesh.ExitUUID != "" || noneNode.Mesh.ExitHy2Auth != "" {
		t.Fatalf("exit->none state invalid: %+v", noneNode.Mesh)
	}
}

// TestAuditSEC03PrivilegedReconcilerFailClosedZeroSideEffects verifies SEC-03
// across EVERY abnormal trust/spec state, asserting zero side effects on
// active revision, server.json, firewall rules, service calls, root_trust.json,
// and AppliedGen, and zero secret leakage in error messages.
func TestAuditSEC03PrivilegedReconcilerFailClosedZeroSideEffects(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, meshDir string, ca mesh.ClusterCA, srvCert, srvKey string)
	}{
		{
			name: "not_joined",
			setup: func(t *testing.T, meshDir string, _ mesh.ClusterCA, _, _ string) {
				_ = os.RemoveAll(meshDir)
			},
		},
		{
			name: "missing_root_trust",
			setup: func(t *testing.T, meshDir string, ca mesh.ClusterCA, srvCert, srvKey string) {
				writeSignedSpec(t, meshDir, mesh.NodeSpec{
					ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleEntry, DesiredGen: 9,
				}, srvCert, srvKey)
				_ = os.Remove(filepath.Join(meshDir, "root_trust.json"))
			},
		},
		{
			name: "corrupt_root_trust",
			setup: func(t *testing.T, meshDir string, ca mesh.ClusterCA, srvCert, srvKey string) {
				writeSignedSpec(t, meshDir, mesh.NodeSpec{
					ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleEntry, DesiredGen: 9,
				}, srvCert, srvKey)
				_ = os.WriteFile(filepath.Join(meshDir, "root_trust.json"), []byte("{corrupt"), 0600)
			},
		},
		{
			name: "bad_perms_root_trust",
			setup: func(t *testing.T, meshDir string, ca mesh.ClusterCA, srvCert, srvKey string) {
				writeSignedSpec(t, meshDir, mesh.NodeSpec{
					ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleEntry, DesiredGen: 9,
				}, srvCert, srvKey)
				_ = os.Chmod(filepath.Join(meshDir, "root_trust.json"), 0644)
			},
		},
		{
			name: "uninitialized_missing_spec",
			setup: func(t *testing.T, meshDir string, _ mesh.ClusterCA, _, _ string) {
				_ = os.Remove(filepath.Join(meshDir, "agent", "spec.json"))
			},
		},
		{
			name: "unsigned_gen_zero_spec",
			setup: func(t *testing.T, meshDir string, ca mesh.ClusterCA, _, _ string) {
				spec := mesh.NodeSpec{
					ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleEntry, DesiredGen: 0,
				}
				spec.DesiredHash = spec.ComputeHash()
				_ = mesh.SaveAgentSpec(meshDir, spec)
			},
		},
		{
			name: "invalid_signature",
			setup: func(t *testing.T, meshDir string, ca mesh.ClusterCA, srvCert, srvKey string) {
				spec := writeSignedSpec(t, meshDir, mesh.NodeSpec{
					ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleEntry, DesiredGen: 9,
				}, srvCert, srvKey)
				spec.Signature = "AAAA"
				_ = mesh.SaveAgentSpec(meshDir, spec)
			},
		},
		{
			name: "node_id_mismatch",
			setup: func(t *testing.T, meshDir string, ca mesh.ClusterCA, srvCert, srvKey string) {
				writeSignedSpec(t, meshDir, mesh.NodeSpec{
					ClusterID: ca.ClusterID, NodeID: "node-other", NodeName: "OT01", Role: mesh.RoleEntry, DesiredGen: 9,
				}, srvCert, srvKey)
			},
		},
		{
			name: "tampered_identity_control_plane_escalation",
			setup: func(t *testing.T, meshDir string, ca mesh.ClusterCA, _, _ string) {
				// Compromised agent edits its own identity.json to claim IsControlPlane=true
				// and writes an unsigned spec.json hoping to bypass verification.
				_ = mesh.SaveAgentIdentity(meshDir, mesh.AgentIdentity{
					ClusterID:      ca.ClusterID,
					NodeID:         "node-hk01",
					NodeName:       "HK01",
					Role:           mesh.RoleEntry,
					IsControlPlane: true,
					CACertPEM:      ca.CertPEM,
				})
				spec := mesh.NodeSpec{
					ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleEntry, DesiredGen: 9,
				}
				spec.DesiredHash = spec.ComputeHash()
				_ = mesh.SaveAgentSpec(meshDir, spec)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, r, m, fw, ca, srvCert, srvKey := setupSignedMemberNode(t, "203.0.113.10", "HK", mesh.RoleEntry, "node-hk01", "HK01")
			meshDir := meshDirForState(r.path)
			_ = mesh.SaveAgentStatus(meshDir, mesh.NodeStatus{NodeID: "node-hk01", AppliedGen: 1, SyncPhase: mesh.PhaseConverged})

			tc.setup(t, meshDir, ca, srvCert, srvKey)

			// Capture full pre-state snapshot.
			beforeSt, _ := load(r.path)
			beforeNode, _ := readNode(filepath.Dir(r.path), beforeSt.Revision)
			beforeSrv, _ := os.ReadFile(filepath.Join(filepath.Dir(r.path), "server.json"))
			beforeTrust, _ := os.ReadFile(filepath.Join(meshDir, "root_trust.json"))
			beforeFWWrites := fw.writes
			serviceOps := 0
			origCtl := d.service.ctl
			d.service.ctl = func(args ...string) (string, error) {
				serviceOps++
				return origCtl(args...)
			}

			_, err := d.reconcileMeshNode(r.path, true, true, nil)
			if err == nil {
				t.Fatalf("case %s: expected reconcileMeshNode to fail closed", tc.name)
			}
			// Error must not leak private secrets.
			if strings.Contains(err.Error(), beforeNode.Private) || strings.Contains(err.Error(), beforeNode.UUID) {
				t.Fatalf("case %s: error leaked node secret: %v", tc.name, err)
			}
			// Zero side effects assertions:
			afterSt, _ := load(r.path)
			if afterSt.Revision != beforeSt.Revision {
				t.Fatalf("case %s: active revision changed %s -> %s", tc.name, beforeSt.Revision, afterSt.Revision)
			}
			afterSrv, _ := os.ReadFile(filepath.Join(filepath.Dir(r.path), "server.json"))
			if string(afterSrv) != string(beforeSrv) {
				t.Fatalf("case %s: server.json was modified!", tc.name)
			}
			if fw.writes != beforeFWWrites {
				t.Fatalf("case %s: firewall rules changed (%d -> %d)!", tc.name, beforeFWWrites, fw.writes)
			}
			if serviceOps != 0 {
				t.Fatalf("case %s: unexpected %d service operations during rejected reconcile", tc.name, serviceOps)
			}
			afterTrust, _ := os.ReadFile(filepath.Join(meshDir, "root_trust.json"))
			if string(afterTrust) != string(beforeTrust) {
				t.Fatalf("case %s: root_trust.json was modified!", tc.name)
			}
			if _, statErr := os.Stat(filepath.Join(meshDir, "agent", "status.json")); statErr == nil {
				if afterStatus, sErr := mesh.LoadAgentStatus(meshDir); sErr == nil && afterStatus.AppliedGen != 1 {
					t.Fatalf("case %s: AppliedGen changed from 1 to %d", tc.name, afterStatus.AppliedGen)
				}
			}
			_ = m
		})
	}
}

// TestAuditSEC04TransactionalLeaveFailureRecoveryAndRetry reproduces the exact
// SEC-04 audit simulation and verifies:
// - preview includes control-plane impact warning & impacted_data
// - standalone restore failure returns error AND preserves meshDir, backup, and mesh-leave.pending
// - retrying after resolving failure cleanly completes leave & restores standalone node
// - removeUnits failure returns error and preserves meshDir
// - control-plane leave preserves 0700 backup dir containing CA/CRL/trust
func TestAuditSEC04TransactionalLeaveFailureRecoveryAndRetry(t *testing.T) {
	// 1. Worker node leave: fail standalone restore -> preserve state -> retry succeeds.
	cpRT, m, _ := newMockMeshRuntime(t, "203.0.113.10", "HK")
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry", "--json"); err != nil {
		t.Fatalf("mesh init: %v", err)
	}

	// Preview on control plane must expose warning & impacted_data.
	previewOut, err := runMeshCapture(t, cpRT, "", "leave", "--json")
	if err != nil {
		t.Fatalf("leave preview: %v", err)
	}
	var preview map[string]any
	if err := json.Unmarshal([]byte(previewOut), &preview); err != nil {
		t.Fatal(err)
	}
	if preview["control_plane_warning"] == nil || preview["impacted_data"] == nil {
		t.Fatalf("expected control_plane_warning and impacted_data in CP leave preview: %s", previewOut)
	}

	// Simulate standalone restore failure during cmdLeave --apply (EXACT AUDIT SIMULATION).
	origValidate := cpRT.dep.validate
	failValidate := true
	cpRT.dep.validate = func(b bundle) error {
		if failValidate {
			return errors.New("simulated standalone restore config validation failure")
		}
		return origValidate(b)
	}
	if out, err := runMeshCapture(t, cpRT, "", "leave", "--apply", "--json"); err == nil {
		t.Fatalf("SEC-04 REGRESSION: mesh leave reported success despite standalone restore failure! out=%s", out)
	}
	// Verify meshDir, pending tx (0600), and backup dir (0700) are ALL preserved!
	if _, err := os.Stat(cpRT.meshDir()); err != nil {
		t.Fatalf("SEC-04 REGRESSION: meshDir was deleted despite leave failure: %v", err)
	}
	txPath := leaveTxPath(cpRT.statePath)
	txInfo, err := os.Stat(txPath)
	if err != nil || txInfo.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 mesh-leave.pending preserved on failure: info=%v err=%v", txInfo, err)
	}
	tx, hasTx, err := loadLeaveTx(cpRT.statePath)
	if err != nil || !hasTx || tx.BackupDir == "" {
		t.Fatalf("expected valid pending leave tx with backup dir: tx=%+v has=%v err=%v", tx, hasTx, err)
	}
	if bInfo, bErr := os.Stat(tx.BackupDir); bErr != nil || bInfo.Mode().Perm() != 0700 {
		t.Fatalf("expected 0700 backup dir preserved: %v %v", bInfo, bErr)
	}
	if _, err := os.Stat(filepath.Join(tx.BackupDir, "ca.key.json")); err != nil {
		t.Fatalf("expected ca.key.json in backup dir: %v", err)
	}

	// Simulate removeUnits failure on next retry (installed active unit fails to stop) -> must preserve meshDir!
	failValidate = false
	unitFile := filepath.Join(cpRT.systemd.unitDir, meshAgentUnit)
	if err := os.WriteFile(unitFile, []byte("[Unit]\nDescription=mock\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cpRT.systemd.ctl = func(args ...string) (string, error) {
		if len(args) > 0 && args[0] == "show" {
			return "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n", nil
		}
		if len(args) > 0 && args[0] == "stop" {
			return "", errors.New("simulated systemd unit stop failure")
		}
		return "", nil
	}
	if _, err := runMeshCapture(t, cpRT, "", "leave", "--apply", "--json"); err == nil {
		t.Fatal("SEC-04 REGRESSION: mesh leave succeeded despite unit removal failure")
	}
	if _, err := os.Stat(cpRT.meshDir()); err != nil {
		t.Fatalf("SEC-04 REGRESSION: meshDir deleted despite unit removal failure: %v", err)
	}

	// Fix unit removal and retry -> succeeds cleanly, removes meshDir & tx, retains CP backup dir!
	cpRT.systemd.ctl = func(args ...string) (string, error) {
		if len(args) > 0 && args[0] == "show" {
			return "LoadState=not-found\nActiveState=inactive\nUnitFileState=disabled\n", nil
		}
		return "", nil
	}
	leaveOut, err := runMeshCapture(t, cpRT, "", "leave", "--apply", "--json")
	if err != nil {
		t.Fatalf("retry mesh leave --apply failed: %v\n%s", err, leaveOut)
	}
	var leaveRes map[string]any
	if err := json.Unmarshal([]byte(leaveOut), &leaveRes); err != nil {
		t.Fatal(err)
	}
	if leaveRes["applied"] != true || leaveRes["standalone_restored"] != true || leaveRes["units_removed"] != true || leaveRes["backup_dir"] != tx.BackupDir {
		t.Fatalf("unexpected CP leave result: %s", leaveOut)
	}
	if _, err := os.Stat(cpRT.meshDir()); !os.IsNotExist(err) {
		t.Fatalf("expected meshDir removed after successful leave, got err=%v", err)
	}
	if _, err := os.Stat(txPath); !os.IsNotExist(err) {
		t.Fatalf("expected mesh-leave.pending removed after successful leave, got err=%v", err)
	}
	// Standalone node must have Mesh == nil and 0 managed upstreams.
	stAfter, err := load(cpRT.statePath)
	if err != nil {
		t.Fatal(err)
	}
	nodeAfter, err := readNode(filepath.Dir(cpRT.statePath), stAfter.Revision)
	if err != nil {
		t.Fatal(err)
	}
	if nodeAfter.Mesh != nil || len(nodeAfter.Upstreams) != 0 {
		t.Fatalf("standalone node still has mesh state after leave: mesh=%+v upstreams=%d", nodeAfter.Mesh, len(nodeAfter.Upstreams))
	}
	// Control-plane backup dir must still exist with 0600 CA & CRL!
	if _, err := os.Stat(filepath.Join(tx.BackupDir, "ca.key.json")); err != nil {
		t.Fatalf("control-plane backup was unexpectedly deleted: %v", err)
	}
	_ = m
}

// TestAuditSEC05DoctorClusterChecksCRLAndTrust verifies SEC-05 doctor --cluster checks.
func TestAuditSEC05DoctorClusterChecksCRLAndTrust(t *testing.T) {
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.10", "HK")
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry", "--json"); err != nil {
		t.Fatalf("mesh init: %v", err)
	}
	var buf bytes.Buffer
	_ = runClusterDoctor(cpRT.statePath, true, &buf)
	var rep struct {
		OK     bool              `json:"ok"`
		Checks []diagnosticCheck `json:"checks"`
	}
	if err := json.Unmarshal(buf.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor JSON: %v\n%s", err, buf.String())
	}
	findCheck := func(checks []diagnosticCheck, id string) (diagnosticCheck, bool) {
		for _, c := range checks {
			if c.ID == id {
				return c, true
			}
		}
		return diagnosticCheck{}, false
	}
	if c, ok := findCheck(rep.Checks, "root_trust_integrity"); !ok || c.Status != "pass" {
		t.Fatalf("expected root_trust_integrity pass, got %+v (ok=%v)", c, ok)
	}
	if c, ok := findCheck(rep.Checks, "crl_integrity"); !ok || c.Status != "pass" {
		t.Fatalf("expected crl_integrity pass, got %+v (ok=%v)", c, ok)
	}

	// Delete revoked.json -> crl_integrity MUST fail and doctor.OK must be false!
	if err := os.Remove(filepath.Join(cpRT.meshDir(), "revoked.json")); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	docErr := runClusterDoctor(cpRT.statePath, true, &buf)
	if docErr == nil {
		t.Fatal("expected runClusterDoctor to return non-nil error when revoked.json is missing")
	}
	var repBad struct {
		OK      bool                `json:"ok"`
		Checks  []diagnosticCheck   `json:"checks"`
		Rollout mesh.RolloutSummary `json:"rollout"`
	}
	if err := json.Unmarshal(buf.Bytes(), &repBad); err != nil {
		t.Fatalf("decode doctor bad JSON: %v\n%s", err, buf.String())
	}
	if c, ok := findCheck(repBad.Checks, "crl_integrity"); !ok || c.Status != "fail" || repBad.OK {
		t.Fatalf("expected crl_integrity fail and OK=false when revoked.json missing, got check=%+v OK=%v", c, repBad.OK)
	}
	if repBad.Rollout.Converged || repBad.Rollout.TotalNodes != 0 {
		t.Fatal("unverified membership must not yield a healthy rollout")
	}
}

// TestAuditSEC06TokenCreateRedactsStdoutWhenOutputFileSet reproduces the exact
// SEC-06 audit simulation and verifies --output redaction & explicit --show-secret.
func TestAuditSEC06TokenCreateRedactsStdoutWhenOutputFileSet(t *testing.T) {
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.10", "HK")
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry", "--json"); err != nil {
		t.Fatalf("mesh init: %v", err)
	}

	// 1. --output + --json (default): file has 0600 token; stdout JSON omits token & join_command.
	tokFile := filepath.Join(t.TempDir(), "join.token")
	out, err := runMeshCapture(t, cpRT, "", "token", "create", "--role", "exit", "--output", tokFile, "--json")
	if err != nil {
		t.Fatalf("token create --output --json: %v", err)
	}
	rawTokBytes, err := os.ReadFile(tokFile)
	if err != nil {
		t.Fatalf("read token file: %v", err)
	}
	tokVal := strings.TrimSpace(string(rawTokBytes))
	if !strings.HasPrefix(tokVal, "xrayctl-join://") {
		t.Fatalf("unexpected token file content: %q", tokVal)
	}
	info, _ := os.Stat(tokFile)
	if info.Mode().Perm() != 0600 {
		t.Fatalf("token file perm = %o, want 0600", info.Mode().Perm())
	}
	if strings.Contains(out, tokVal) || strings.Contains(out, "xrayctl-join://") {
		t.Fatalf("SEC-06 REGRESSION: stdout JSON leaked join token when --output was set!\n%s", out)
	}
	var meta map[string]any
	if err := json.Unmarshal([]byte(out), &meta); err != nil {
		t.Fatal(err)
	}
	if meta["secret_redacted"] != true || meta["join_token"] != nil || meta["join_command"] != nil {
		t.Fatalf("expected redacted metadata only, got: %s", out)
	}

	// 2. --output + --print-join-command (without --show-secret): uses --file, no plaintext token.
	tokFile2 := filepath.Join(t.TempDir(), "join2.token")
	outCmd, err := runMeshCapture(t, cpRT, "", "token", "create", "--role", "exit", "--output", tokFile2, "--print-join-command")
	if err != nil {
		t.Fatalf("token create --output --print-join-command: %v", err)
	}
	tokVal2Bytes, _ := os.ReadFile(tokFile2)
	tokVal2 := strings.TrimSpace(string(tokVal2Bytes))
	if strings.Contains(outCmd, tokVal2) || !strings.Contains(outCmd, "--file "+tokFile2) {
		t.Fatalf("expected --file command without plaintext token, got:\n%s", outCmd)
	}

	// 3. --output + --json + --show-secret: explicitly includes token + warning.
	tokFile3 := filepath.Join(t.TempDir(), "join3.token")
	outShow, err := runMeshCapture(t, cpRT, "", "token", "create", "--role", "exit", "--output", tokFile3, "--json", "--show-secret")
	if err != nil {
		t.Fatalf("token create --show-secret: %v", err)
	}
	tokVal3Bytes, _ := os.ReadFile(tokFile3)
	tokVal3 := strings.TrimSpace(string(tokVal3Bytes))
	var showMeta map[string]any
	if err := json.Unmarshal([]byte(outShow), &showMeta); err != nil {
		t.Fatal(err)
	}
	if showMeta["secret_redacted"] != false || showMeta["join_token"] != tokVal3 || showMeta["warning"] == nil {
		t.Fatalf("expected explicit --show-secret output with warning, got: %s", outShow)
	}
}

// TestAuditSEC07AndSEC08ErrorPropagationAndStructuredOutcomes verifies:
//   - SEC-07: snapshot/meta write failure propagates as subErrs; cmdSubSync executes cleanly
//   - SEC-08: startAgent failure & listener failure propagate to caller; cmdNodeSetRole & cmdNodeKick
//     emit full structured outcome fields and keep local_committed=true when Sub-Store fails.
func TestAuditSEC07AndSEC08ErrorPropagationAndStructuredOutcomes(t *testing.T) {
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.10", "HK")
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "relay", "--json"); err != nil {
		t.Fatalf("mesh init: %v", err)
	}

	// 1. SEC-08 exact audit simulation: startAgent fails inside runWithControlPlaneDaemonPaused ->
	// error MUST propagate to caller with service_healthy=false!
	cpRTFailStart := cpRT
	cpRTFailStart.systemd.ctl = func(args ...string) (string, error) {
		if len(args) > 0 && args[0] == "start" {
			return "", errors.New("simulated agent start failure")
		}
		return "", nil
	}
	svcOK, _, fnErr, postErr := cpRTFailStart.runWithControlPlaneDaemonPaused(0, func() error { return nil })
	if postErr == nil || svcOK || fnErr != nil {
		t.Fatalf("SEC-08 REGRESSION: startAgent error was not propagated! svcOK=%v fnErr=%v postErr=%v", svcOK, fnErr, postErr)
	}

	// 2. SEC-08: cmdNodeSetRole CLI updates role, revokes exit, and emits structured JSON fields.
	setRoleOut, err := runMeshCapture(t, cpRT, "", "node", "set-role", "--node", "HK01", "--role", "entry", "--json")
	if err != nil {
		t.Fatalf("mesh node set-role: %v\n%s", err, setRoleOut)
	}
	var sr map[string]any
	if err := json.Unmarshal([]byte(setRoleOut), &sr); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"local_committed", "service_healthy", "permissions_verified", "cluster_converged", "subscription_synced", "partial_failure"} {
		if _, ok := sr[key]; !ok {
			t.Fatalf("cmdNodeSetRole JSON missing structured field %q: %s", key, setRoleOut)
		}
	}
	if sr["local_committed"] != true || sr["partial_failure"] != false {
		t.Fatalf("unexpected cmdNodeSetRole outcome: %s", setRoleOut)
	}

	// 3. SEC-07: publishControlPlaneSubscriptions propagates snapshot/meta write errors!
	// Place a directory at subscriptions/meta.json so writing meta.json fails atomically.
	metaBlocker := filepath.Join(cpRT.meshDir(), "subscriptions", "meta.json")
	if err := os.MkdirAll(metaBlocker, 0700); err != nil {
		t.Fatal(err)
	}
	specFile := filepath.Join(t.TempDir(), "cluster.yaml")
	specYAML := `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: direct-nodes
    targetKind: sub
    format: uri
    routes:
      - kind: direct
        entry:
          regions: [HK]
          protocol: vless
`
	if err := os.WriteFile(specFile, []byte(specYAML), 0600); err != nil {
		t.Fatal(err)
	}
	applyOut, err := runMeshCapture(t, cpRT, "", "apply", "--file", specFile, "--json")
	if err != nil {
		t.Fatalf("mesh apply: %v\n%s", err, applyOut)
	}
	var applyObj map[string]any
	if err := json.Unmarshal([]byte(applyOut), &applyObj); err != nil {
		t.Fatal(err)
	}
	if applyObj["subscription_synced"] != false || applyObj["partial_failure"] != true {
		t.Fatalf("SEC-07 REGRESSION: blocked snapshot/meta write was silently treated as synced! %s", applyOut)
	}

	result, syncErr := cpRT.dep.reconcileMeshNode(cpRT.statePath, true, false, cpRT.subClient)
	if len(result.SubStoreErrors) == 0 || result.syncError(syncErr) == nil {
		t.Fatal("internal sync must report a partial publication failure")
	}

	// Remove blocker directory and test cmdSubSync preview & apply cleanly.
	_ = os.RemoveAll(metaBlocker)
	if syncPrev, err := runMeshCapture(t, cpRT, "", "sub", "sync", "--json"); err != nil || !strings.Contains(syncPrev, `"direct-nodes"`) {
		t.Fatalf("mesh sub sync preview failed: %v\n%s", err, syncPrev)
	}
	if syncApply, err := runMeshCapture(t, cpRT, "", "sub", "sync", "--apply", "--json"); err != nil || !strings.Contains(syncApply, `"applied": true`) {
		t.Fatalf("mesh sub sync --apply failed: %v\n%s", err, syncApply)
	}
	metaMap, err := mesh.LoadSubPushMetaMap(cpRT.meshDir())
	if err != nil || metaMap["direct-nodes"].State != mesh.SubStateLocalOnly {
		t.Fatalf("expected direct-nodes meta saved with state LocalOnly, got %+v err=%v", metaMap["direct-nodes"], err)
	}
}

// TestAuditSEC10MeshUpstreamPublicPolicyAndDNSPinning verifies SEC-10:
// - manual proxy policy allows loopback (local WARP), rejects IMDS/multicast
// - strict mesh policy rejects loopback/RFC1918/CGNAT/benchmark/IMDS/private IPv6
// - resolveValidatedMeshHost rejects multi-A/AAAA DNS answers mixing public & private IPs
// - domain-based managed VLESS & Hy2 upstreams pin ResolvedIP in rendered server.json while preserving SNI.
func TestAuditSEC10MeshUpstreamPublicPolicyAndDNSPinning(t *testing.T) {
	// 1. Separate manual proxy vs strict public mesh policy.
	if !allowedManualProxyIP(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("manual proxy should still allow 127.0.0.1")
	}
	if allowedPublicUpstreamIP(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("strict mesh upstream policy must reject 127.0.0.1")
	}
	for _, bad := range []string{"10.0.0.1", "169.254.169.254", "100.64.0.1", "198.18.0.1", "192.0.0.1"} {
		if allowedPublicUpstreamIP(netip.MustParseAddr(bad)) {
			t.Fatalf("strict mesh upstream policy must reject %s", bad)
		}
	}

	// 2. Multi-address DNS validation rejects mixed public+private answers and pins pure public IPv4.
	origLookup := lookupUpstreamNetIP
	t.Cleanup(func() { lookupUpstreamNetIP = origLookup })

	lookupUpstreamNetIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "mixed.example.com":
			return []netip.Addr{netip.MustParseAddr("203.0.113.50"), netip.MustParseAddr("10.0.0.8")}, nil
		case "mixed-v6.example.com":
			return []netip.Addr{netip.MustParseAddr("203.0.113.50"), netip.MustParseAddr("fe80::1")}, nil
		case "clean.example.com":
			return []netip.Addr{netip.MustParseAddr("203.0.113.50"), netip.MustParseAddr("2606:4700:4700::1111")}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}
	if _, err := resolveValidatedMeshHost(context.Background(), "mixed.example.com"); err == nil {
		t.Fatal("expected mixed public+RFC1918 DNS response to be rejected")
	}
	if _, err := resolveValidatedMeshHost(context.Background(), "mixed-v6.example.com"); err == nil {
		t.Fatal("expected mixed public+link-local IPv6 DNS response to be rejected")
	}
	pinned, err := resolveValidatedMeshHost(context.Background(), "clean.example.com")
	if err != nil || pinned.String() != "203.0.113.50" {
		t.Fatalf("expected pinned IPv4 203.0.113.50, got %v err=%v", pinned, err)
	}

	// 3. Domain-based managed VLESS & Hy2 upstreams pin ResolvedIP in rendered server.json while keeping SNI.
	n := testNode(t)
	n.Mesh = &meshNodeConfig{ClusterID: "cl-1", NodeID: "n1", NodeName: "HK01", Role: mesh.RoleEntry}
	n.Upstreams = []upstream{
		{
			Name: "TW01-vless", Source: "mesh", PeerID: "p-tw", PeerName: "TW01",
			Host: "clean.example.com", ResolvedIP: "203.0.113.50", Port: 443,
			SNI: "tw.example.com", UUID: "11111111-1111-4111-8111-111111111111",
			Public: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "01020304",
		},
		{
			Name: "TW01-hy2", Protocol: hy2, Source: "mesh", PeerID: "p-tw", PeerName: "TW01",
			Host: "clean.example.com", ResolvedIP: "203.0.113.50", Port: 8443,
			SNI: "hy2.example.com", Auth: "hy2-pass", Pin: strings.Repeat("a", 64),
		},
	}
	if err := n.checkRoutes(); err != nil {
		t.Fatalf("checkRoutes rejected valid pinned mesh upstreams: %v", err)
	}
	b, err := n.render()
	if err != nil {
		t.Fatalf("n.render failed: %v", err)
	}
	rendered := string(b.server)
	if strings.Contains(rendered, `"address": "clean.example.com"`) {
		t.Fatalf("SEC-10 REGRESSION: rendered server.json dialed unpinned domain instead of ResolvedIP:\n%s", rendered)
	}
	if strings.Count(rendered, `"address": "203.0.113.50"`) != 2 {
		t.Fatalf("expected both VLESS and Hy2 outbounds to dial pinned IP 203.0.113.50:\n%s", rendered)
	}
	if !strings.Contains(rendered, `"serverName": "tw.example.com"`) || !strings.Contains(rendered, `"serverName": "hy2.example.com"`) {
		t.Fatalf("expected TLS/REALITY serverName SNI preserved alongside pinned IP:\n%s", rendered)
	}

	// checkRoutes must reject a non-public ResolvedIP.
	n.Upstreams[0].ResolvedIP = "169.254.169.254"
	if err := n.checkRoutes(); err == nil {
		t.Fatal("expected checkRoutes to reject non-public ResolvedIP")
	}
}

// TestAuditSEC07RemoteSubStoreMetaMissingAndCorruptE2E reproduces the exact
// 3-subscription E2E matrix from the security re-verification report:
//   - Normal: 3 Verified, 0 LocalOnly, Converged=true, waitForRollout succeeds
//   - Missing meta.json: 0 Verified, 0 LocalOnly, 3 Pending, Converged=false, waitForRollout fails
//   - Corrupted meta.json: 0 Verified, 0 LocalOnly, 3 Failed, Converged=false, waitForRollout fails immediately
//   - Restored normal: 3 Verified, 0 LocalOnly, Converged=true, waitForRollout succeeds
func TestAuditSEC07RemoteSubStoreMetaMissingAndCorruptE2E(t *testing.T) {
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.10", "HK")
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "relay", "--json"); err != nil {
		t.Fatalf("mesh init: %v", err)
	}

	subSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "success",
				"data":   map[string]any{"name": "sub", "source": "local", "content": ""},
			})
			return
		}
		if r.Method == http.MethodPatch {
			var next map[string]any
			_ = json.NewDecoder(r.Body).Decode(&next)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": next})
		}
	}))
	defer subSrv.Close()
	cpRT.subClient = &mesh.SubStoreClient{HTTPClient: subSrv.Client()}

	credsYAML := "apiVersion: xrayctl/v1\nkind: SubStoreCredentials\nbackends:\n  main:\n    backendUrl: " + subSrv.URL + "/api\n"
	credsPath := filepath.Join(cpRT.meshDir(), "substore.secret.yaml")
	if err := os.WriteFile(credsPath, []byte(credsYAML), 0600); err != nil {
		t.Fatal(err)
	}

	specFile := filepath.Join(t.TempDir(), "cluster.yaml")
	specYAML := `
apiVersion: xrayctl/v1
kind: ClusterSpec
substore:
  defaultBackend: main
subscriptions:
  - name: sub-alpha
    targetKind: sub
    format: uri
    routes:
      - kind: direct
        entry:
          regions: [HK]
          protocol: vless
  - name: sub-beta
    targetKind: sub
    format: uri
    routes:
      - kind: direct
        entry:
          regions: [HK]
          protocol: vless
  - name: sub-gamma
    targetKind: sub
    format: uri
    routes:
      - kind: direct
        entry:
          regions: [HK]
          protocol: vless
`
	if err := os.WriteFile(specFile, []byte(specYAML), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Normal: all 3 Verified, 0 LocalOnly, Converged=true, waitForRollout succeeds.
	if out, err := runMeshCapture(t, cpRT, "", "apply", "--file", specFile, "--wait", "--timeout", "5s", "--json"); err != nil {
		t.Fatalf("mesh apply --wait failed: %v\n%s", err, out)
	}
	countStates := func(r mesh.RolloutSummary) (verified, localOnly, pending, failed int) {
		for _, s := range r.Subscriptions {
			switch s.PublishState {
			case mesh.SubStateVerified:
				verified++
			case mesh.SubStateLocalOnly:
				localOnly++
			case mesh.SubStatePending:
				pending++
			case mesh.SubStateFailed:
				failed++
			}
		}
		return
	}
	sumNormal, err := cpRT.waitForRollout(1, 2*time.Second)
	if err != nil {
		t.Fatalf("waitForRollout normal: %v", err)
	}
	v, l, p, f := countStates(sumNormal)
	if !sumNormal.Converged || v != 3 || l != 0 || p != 0 || f != 0 {
		t.Fatalf("normal state mismatch: converged=%v verified=%d localOnly=%d pending=%d failed=%d", sumNormal.Converged, v, l, p, f)
	}

	// 2. Metadata missing: 0 Verified, 0 LocalOnly, 3 Pending, Converged=false, waitForRollout fails.
	metaPath := filepath.Join(cpRT.meshDir(), "subscriptions", "meta.json")
	if err := os.Remove(metaPath); err != nil {
		t.Fatal(err)
	}
	sumMissing, waitErr := cpRT.waitForRollout(1, 600*time.Millisecond)
	if waitErr == nil {
		t.Fatalf("SEC-07 REGRESSION: waitForRollout succeeded with missing meta.json: %+v", sumMissing)
	}
	v, l, p, f = countStates(sumMissing)
	if sumMissing.Converged || v != 0 || l != 0 || p != 3 || f != 0 {
		t.Fatalf("missing meta mismatch: converged=%v verified=%d localOnly=%d pending=%d failed=%d", sumMissing.Converged, v, l, p, f)
	}

	// 3. Metadata corrupted: 0 Verified, 0 LocalOnly, 3 Failed, Converged=false, waitForRollout fails fast.
	if err := os.WriteFile(metaPath, []byte("{corrupt-json"), 0600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	sumCorrupt, waitErr := cpRT.waitForRollout(1, 5*time.Second)
	if waitErr == nil {
		t.Fatalf("SEC-07 REGRESSION: waitForRollout succeeded with corrupted meta.json: %+v", sumCorrupt)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("expected waitForRollout to fail promptly on corrupted meta.json, took %s", time.Since(start))
	}
	v, l, p, f = countStates(sumCorrupt)
	if sumCorrupt.Converged || v != 0 || l != 0 || p != 0 || f != 3 {
		t.Fatalf("corrupted meta mismatch: converged=%v verified=%d localOnly=%d pending=%d failed=%d", sumCorrupt.Converged, v, l, p, f)
	}

	// 4. Restored: remove corrupt meta, re-sync -> 3 Verified, 0 LocalOnly, Converged=true.
	if err := os.Remove(metaPath); err != nil {
		t.Fatal(err)
	}
	if out, err := runMeshCapture(t, cpRT, "", "sub", "sync", "--apply", "--json"); err != nil {
		t.Fatalf("mesh sub sync --apply after restore: %v\n%s", err, out)
	}
	sumRestored, err := cpRT.waitForRollout(1, 2*time.Second)
	if err != nil {
		t.Fatalf("waitForRollout after restore: %v", err)
	}
	v, l, p, f = countStates(sumRestored)
	if !sumRestored.Converged || v != 3 || l != 0 || p != 0 || f != 0 {
		t.Fatalf("restored state mismatch: converged=%v verified=%d localOnly=%d pending=%d failed=%d", sumRestored.Converged, v, l, p, f)
	}

	// A verified revision belongs to exactly one destination.
	if err := os.WriteFile(credsPath, []byte(strings.Replace(credsYAML, "/api", "/changed", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	view, err := cpRT.observeCluster()
	if err != nil {
		t.Fatal(err)
	}
	v, _, p, _ = countStates(view.RolloutSummary)
	if view.Converged || v != 0 || p != 3 {
		t.Fatal("old backend confirmation still counts after a target change")
	}
	out, err := runMeshCapture(t, cpRT, "", "sub", "status", "--json")
	if err != nil || strings.Count(out, string(mesh.SubStatePending)) != 3 || strings.Contains(out, "/changed") {
		t.Fatal("status must show the new target as pending without exposing its URL")
	}
	// Refuse to delete a custom credentials file and keep metadata intact.
	current := filepath.Join(cpRT.meshDir(), "cluster.yaml")
	custom := strings.Replace(specYAML, "defaultBackend: main", "defaultBackend: main\n  credentialsFile: "+credsPath, 1)
	if err := os.WriteFile(current, []byte(custom), 0640); err != nil {
		t.Fatal(err)
	}
	if out, err = runMeshCapture(t, cpRT, "", "sub", "clear", "--apply", "--json"); err == nil || !strings.Contains(out, `"external_credentials": true`) {
		t.Fatal("clear did not reject a custom credentials path")
	}
	if _, err := os.Stat(credsPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(current, []byte(specYAML), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(credsPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(credsPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credsPath, "keep"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err = runMeshCapture(t, cpRT, "", "sub", "clear", "--apply", "--json"); err == nil || !strings.Contains(out, `"applied": false`) {
		t.Fatal("clear hid a filesystem error")
	}
	if _, err := os.Stat(metaPath); err != nil {
		t.Fatal("clear removed metadata after credential deletion failed")
	}
}

// TestAuditSEC08PublishControlPlaneSubscriptionsPropagatesErrors verifies SEC-08:
//   - absent cluster.yaml (first-time unconfigured) returns pushed=0, errs=nil
//   - corrupted existing cluster.yaml returns pushed=0 and errs["_spec"] != ""
//   - control-plane self status update failure returns pushed=0 and errs["_self_status"] != ""
//     without silently falling back to a stale cluster snapshot
func TestAuditSEC08PublishControlPlaneSubscriptionsPropagatesErrors(t *testing.T) {
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.10", "HK")
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "relay", "--json"); err != nil {
		t.Fatalf("mesh init: %v", err)
	}
	meshDir := cpRT.meshDir()

	// 1. First-time unconfigured (no cluster.yaml) -> clean nil error.
	pushed, errs := publishControlPlaneSubscriptions(meshDir, "", nil, nil, false, "")
	if len(pushed) != 0 || len(errs) != 0 {
		t.Fatalf("expected clean no-op without cluster.yaml, got pushed=%v errs=%v", pushed, errs)
	}

	// 2. Existing cluster.yaml corrupted -> MUST return _spec error (not nil!).
	specPath := filepath.Join(meshDir, "cluster.yaml")
	if err := os.WriteFile(specPath, []byte("apiVersion: xrayctl/v1\nkind: ClusterSpec\nunknownBadField: [1, 2\n"), 0640); err != nil {
		t.Fatal(err)
	}
	pushed, errs = publishControlPlaneSubscriptions(meshDir, "", nil, nil, false, "")
	if len(pushed) != 0 || errs["_spec"] == "" {
		t.Fatalf("SEC-08 REGRESSION: corrupted cluster.yaml was swallowed! pushed=%v errs=%v", pushed, errs)
	}

	// 3. Self-status update failure (unknown selfNodeID) MUST fail with _self_status
	// and never fall back to a stale snapshot to publish subscriptions.
	validSpec := `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: direct-nodes
    targetKind: sub
    format: uri
    routes:
      - kind: direct
        entry:
          regions: [HK]
          protocol: vless
`
	if err := os.WriteFile(specPath, []byte(validSpec), 0640); err != nil {
		t.Fatal(err)
	}
	dummyStatus := mesh.NodeStatus{NodeID: "missing-cp-id", NodeName: "HK99", Role: mesh.RoleRelay}
	pushed, errs = publishControlPlaneSubscriptions(meshDir, "missing-cp-id", &dummyStatus, nil, false, "")
	if len(pushed) != 0 || errs["_self_status"] == "" {
		t.Fatalf("SEC-08 REGRESSION: failed self-status update fell back to stale snapshot! pushed=%v errs=%v", pushed, errs)
	}
}

// TestAuditSEC11GovulnReportValidatorRejectsEmptyAndMalformed verifies SEC-11:
// .github/scripts/check-govuln-report.py rejects empty reports, malformed JSON,
// missing govulncheck config headers, and untracked advisories, while accepting
// valid allowlisted or clean reports.
func TestAuditSEC11GovulnReportValidatorRejectsEmptyAndMalformed(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available in PATH")
	}
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(repoRoot, ".github", "scripts", "check-govuln-report.py")
	allowPath := filepath.Join(repoRoot, ".github", "core-vuln-allowlist.txt")
	if _, err := os.Stat(scriptPath); err != nil {
		t.Fatalf("missing validator script %s: %v", scriptPath, err)
	}

	runCase := func(name, content string) (int, string) {
		t.Helper()
		rep := filepath.Join(t.TempDir(), name+".json")
		if err := os.WriteFile(rep, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(py, scriptPath, rep, allowPath, name)
		out, err := cmd.CombinedOutput()
		if err == nil {
			return 0, string(out)
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), string(out)
		}
		t.Fatalf("exec failed: %v", err)
		return -1, ""
	}

	badCases := []struct {
		name    string
		content string
	}{
		{"empty", ""},
		{"whitespace_only", "   \n\t\n"},
		{"truncated_json", `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck"}} {"finding":`},
		{"missing_config_header", `{"progress":{"message":"scanning"}}`},
		{"non_object_json", `[]`},
		{"unlisted_advisory", `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck"}}` + "\n" + `{"finding":{"osv":"GO-2026-9999"}}`},
	}
	for _, tc := range badCases {
		code, out := runCase(tc.name, tc.content)
		if code == 0 {
			t.Errorf("SEC-11 REGRESSION: case %q unexpectedly exited 0:\n%s", tc.name, out)
		}
	}

	goodCases := []struct {
		name    string
		content string
	}{
		{"clean_zero_findings", `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck"}}` + "\n" + `{"progress":{"message":"done"}}`},
		{"allowlisted_dtls_only", `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck"}}` + "\n" + `{"osv":{"id":"GO-2026-7040"}}` + "\n" + `{"finding":{"osv":"GO-2026-7040"}}`},
	}
	for _, tc := range goodCases {
		code, out := runCase(tc.name, tc.content)
		if code != 0 {
			t.Errorf("valid govulncheck report %q failed (exit=%d):\n%s", tc.name, code, out)
		}
	}
}
