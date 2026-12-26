package mesh

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func setupControlKeys(t *testing.T, dir string, ca ClusterCA) {
	t.Helper()
	if err := SaveRootTrust(dir, RootTrust{ClusterID: ca.ClusterID, NodeID: "node-cp", NodeName: "HK01", IsControlPlane: true, CACertPEM: ca.CertPEM, ControlKeysReady: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := InitControlKeys(dir, ca); err != nil {
		t.Fatal(err)
	}
}

func TestControlPlaneEndToEndWithUnixIssuerAndLease(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	meshDir := t.TempDir()
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(meshDir, "ca.key.json"), MarshalPrettyJSON(ca), 0600); err != nil {
		t.Fatal(err)
	}
	if err := InitRevokedStore(filepath.Join(meshDir, "revoked.json")); err != nil {
		t.Fatal(err)
	}
	srvCert, srvKey, err := IssueServerCertificate(ca)
	if err != nil {
		t.Fatal(err)
	}

	nowMu := sync.Mutex{}
	nowVal := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return nowVal
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		nowVal = nowVal.Add(d)
		nowMu.Unlock()
	}

	// Start real on-demand RootIssuer over Unix socket.
	sockPath := filepath.Join(meshDir, "issuer.sock")
	rootIssuer := &RootIssuer{MeshDir: meshDir, Now: nowFn}
	go func() {
		_ = ServeIssuerUnixSocket(ctx, sockPath, nil, rootIssuer, 0)
	}()
	// Wait briefly for socket creation.
	for range 50 {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	issuerClient := NewUnixSocketIssuerClient(sockPath)

	setupControlKeys(t, meshDir, ca)
	cpSrv, err := NewControlPlaneServer(meshDir, issuerClient)
	if err != nil {
		t.Fatal(err)
	}
	cpSrv.Now = nowFn

	// Register control plane itself as HK01 (entry).
	cpPub, _, cpKeyPEM, cpNodeID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cpClientCert, cpExp, err := IssueNodeCertificate(ca, cpPub, cpNodeID, "HK01", RoleEntry, CertValidity)
	if err != nil {
		t.Fatal(err)
	}
	cpEndpoint := ControlPlaneEndpoint{
		Host: "203.0.113.10", Port: 54433, SNI: "hk.example.com",
		PublicKey: "CP_PUBKEY", ShortID: "0102030405060708", ControlUUID: "11111111-1111-4111-8111-111111111111",
		CACertHash: ca.CACertHash,
	}
	if err := cpSrv.InitState(ClusterState{
		ClusterID:     ca.ClusterID,
		ControlPlanes: []ControlPlaneEndpoint{cpEndpoint},
		NextSeq:       map[string]int{"HK": 2},
		UsedNames:     map[string]bool{"HK01": true},
		Nodes: map[string]ClusterNodeRecord{
			cpNodeID: {
				NodeID: cpNodeID, NodeName: "HK01", Region: "HK", Role: RoleEntry,
				IsControlPlane: true, LeaseState: LeaseReady, JoinedAt: nowFn(), LastHeartbeat: nowFn(), StateGen: 1,
				Status: NodeStatus{NodeID: cpNodeID, NodeName: "HK01", Region: "HK", Role: RoleEntry, Host: "203.0.113.10", Port: 54433, SNI: "hk.example.com", CertExpiresAt: cpExp},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	spec, err := ParseClusterSpec([]byte(ClusterExampleYAML))
	if err != nil {
		t.Fatal(err)
	}
	// Exercise all relay rules explicitly, including those disabled on first deployment.
	for i := range spec.Subscriptions {
		spec.Subscriptions[i].Enabled = boolPtr(true)
	}
	if _, err := cpSrv.ApplySpec(spec); err != nil {
		t.Fatal(err)
	}

	// Start TLS 1.3 loopback ControlPlaneServer.
	ln, err := ListenAndServeControlPlane(ctx, 0, srvCert, srvKey, ca.CertPEM, cpSrv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialCP := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", ln.Addr().String())
	}

	// 1. Without any active bootstrap tokens, /v1/bootstrap MUST be closed (403).
	bootClient, err := NewBootstrapClient(ca.CACertHash, dialCP)
	if err != nil {
		t.Fatal(err)
	}
	defer bootClient.Close()
	_, privTW, _, idTW, _ := GenerateNodeKeyPair()
	csrTW, _ := CreateNodeCSR(privTW, idTW, "", RoleAuto)
	if _, err := bootClient.Bootstrap(ctx, BootstrapRequest{Token: "abc123.secretsecretsecret", CSRPEM: csrTW, Region: "TW"}); err == nil || !strings.Contains(err.Error(), "关闭") {
		t.Fatalf("bootstrap should be closed when no active tokens exist, got: %v", err)
	}

	// 2. Create token for 3 nodes with --role auto (resolves via roleByRegion: TW->exit, JP->exit, US->exit).
	tokensPath := filepath.Join(meshDir, "tokens.json")
	var tstore TokenStore
	plainTok, _, err := tstore.CreateToken([]string{RoleAuto}, "", 2*time.Hour, 3, nowFn())
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveTokenStore(tokensPath, tstore); err != nil {
		t.Fatal(err)
	}

	// Join 3 worker nodes: TW01, JP01, US01.
	type worker struct {
		dir    string
		id     string
		name   string
		client *ControlClient
		agent  *NodeAgent
	}
	joinWorker := func(region, host string, tags []string) worker {
		t.Helper()
		_, priv, keyPEM, nodeID, err := GenerateNodeKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		csr, err := CreateNodeCSR(priv, nodeID, "", RoleAuto)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := bootClient.Bootstrap(ctx, BootstrapRequest{
			Token: plainTok, CSRPEM: csr, RequestedRole: RoleAuto,
			Region: region, Tags: tags, Host: host, Port: 54433, SNI: strings.ToLower(region) + ".example.com",
		})
		if err != nil {
			t.Fatalf("bootstrap %s failed: %v", region, err)
		}
		if resp.Role != RoleExit {
			t.Fatalf("expected auto role exit for %s, got %s", region, resp.Role)
		}
		wDir := t.TempDir()
		if err := SaveAgentIdentity(wDir, AgentIdentity{
			ClusterID:     resp.ClusterID,
			NodeID:        resp.NodeID,
			NodeName:      resp.NodeName,
			Role:          resp.Role,
			ControlPlanes: []ControlPlaneEndpoint{cpEndpoint},
			PrivateKeyPEM: keyPEM,
			ClientCertPEM: resp.ClientCertPEM,
			CACertPEM:     resp.CACertPEM,
			JoinedAt:      nowFn(),
		}); err != nil {
			t.Fatal(err)
		}
		ag, err := NewNodeAgent(wDir, dialCP)
		if err != nil {
			t.Fatal(err)
		}
		ag.Now = nowFn
		t.Cleanup(ag.Close)
		mc, err := NewMTLSClient(resp.ClientCertPEM, keyPEM, resp.CACertPEM, dialCP)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(mc.Close)
		return worker{dir: wDir, id: resp.NodeID, name: resp.NodeName, client: mc, agent: ag}
	}

	tw := joinWorker("TW", "203.0.113.21", nil)
	jp := joinWorker("JP", "203.0.113.22", nil)
	us := joinWorker("US", "203.0.113.23", []string{"residential"})
	if tw.name != "TW01" || jp.name != "JP01" || us.name != "US01" {
		t.Fatalf("unexpected allocated names: %s %s %s", tw.name, jp.name, us.name)
	}

	// Token exhausted after 3 uses -> 4th node rejected!
	_, privExtra, _, idExtra, _ := GenerateNodeKeyPair()
	csrExtra, _ := CreateNodeCSR(privExtra, idExtra, "", RoleAuto)
	if _, err := bootClient.Bootstrap(ctx, BootstrapRequest{Token: plainTok, CSRPEM: csrExtra, Region: "SG"}); err == nil {
		t.Fatal("4th join with uses=3 token should have failed")
	}

	// Unauthenticated heartbeat rejected (401).
	if _, err := bootClient.Heartbeat(ctx, HeartbeatRequest{Status: NodeStatus{NodeID: tw.id}}); err == nil {
		t.Fatal("unauthenticated heartbeat must fail")
	}

	// Spoofed NodeID heartbeat rejected (403).
	if _, err := tw.client.Heartbeat(ctx, HeartbeatRequest{Status: NodeStatus{NodeID: jp.id}}); err == nil {
		t.Fatal("spoofed NodeID heartbeat must fail")
	}

	// 3. Workers report verified exit endpoints & HK01 reports applied routes; verify Publish-After-Verify!
	for _, tc := range []struct {
		w    worker
		host string
		uuid string
	}{
		{tw, "203.0.113.21", "aaaaaaaa-1111-4111-8111-111111111111"},
		{jp, "203.0.113.22", "bbbbbbbb-2222-4222-8222-222222222222"},
		{us, "203.0.113.23", "cccccccc-3333-4333-8333-333333333333"},
	} {
		_ = SaveAgentStatus(tc.w.dir, NodeStatus{
			NodeID: tc.w.id, NodeName: tc.w.name, Role: RoleExit, Host: tc.host, Port: 54433, SNI: "exit.example.com",
			ExitEndpoints: []ExitEndpoint{{Protocol: ProtoVLESS, Host: tc.host, Port: 54433, SNI: "exit.example.com", UUID: tc.uuid, PublicKey: "EXITPUB", ShortID: "0102030405060708"}},
			SyncPhase:     PhaseConverged,
		})
		specChanged, _, err := tc.w.agent.Step(ctx)
		if err != nil {
			t.Fatalf("heartbeat %s failed: %v", tc.w.name, err)
		}
		if !specChanged {
			t.Fatalf("expected initial spec change for %s", tc.w.name)
		}
	}

	// Simulate HK01 sync FAILED (AppliedGen stays 0, PublishedRoutes empty) -> daily-main must have 0 published routes & missing=3!
	cpClient, err := NewMTLSClient(cpClientCert, cpKeyPEM, ca.CertPEM, dialCP)
	if err != nil {
		t.Fatal(err)
	}
	defer cpClient.Close()
	if _, err := cpClient.Heartbeat(ctx, HeartbeatRequest{Status: NodeStatus{
		NodeID: cpNodeID, NodeName: "HK01", Region: "HK", Role: RoleEntry, Host: "203.0.113.10", Port: 54433, SNI: "hk.example.com",
		AppliedGen: 0, SyncPhase: PhaseFailed, SyncError: "verify_failed",
	}}); err != nil {
		t.Fatal(err)
	}
	compiled := cpSrv.CompiledSnapshot()
	st := cpSrv.StateSnapshot()
	recs := make([]ClusterNodeRecord, 0, len(st.Nodes))
	for _, r := range st.Nodes {
		recs = append(recs, r)
	}
	aggDaily, err := AggregateSubscription(compiled.Subscriptions["daily-main"], recs)
	if err != nil {
		t.Fatal(err)
	}
	if len(aggDaily.Routes) != 0 || len(aggDaily.MissingRoutes) != 3 {
		t.Fatalf("Publish-After-Verify violated: got %d published, %d missing", len(aggDaily.Routes), len(aggDaily.MissingRoutes))
	}
	rollout := BuildRolloutSummary(compiled, recs, nil)
	if rollout.Converged || rollout.FailedCnt != 1 {
		t.Fatalf("expected rollout not converged with 1 failed node, got %+v", rollout)
	}

	// 4. Node Lease state machine: advance 2m while JP01/US01 keep heartbeating -> only TW01 enters Suspect (still in compiled upstreams!).
	advance(2 * time.Minute)
	_, _, _ = jp.agent.Step(ctx)
	_, _, _ = us.agent.Step(ctx)
	cpSrv.TickLeases(nowFn())
	if st := cpSrv.StateSnapshot(); st.Nodes[tw.id].LeaseState != LeaseSuspect {
		t.Fatalf("expected TW01 Suspect after 2m, got %s", st.Nodes[tw.id].LeaseState)
	}
	if len(cpSrv.CompiledSnapshot().NodeSpecs[cpNodeID].Upstreams) != 3 {
		t.Fatal("Suspect node must NOT be removed from entry upstreams")
	}

	// Advance past 15m offlineGrace while JP01/US01 keep heartbeating -> only TW01 removed from upstreams!
	advance(14 * time.Minute)
	_, _, _ = jp.agent.Step(ctx)
	_, _, _ = us.agent.Step(ctx)
	cpSrv.TickLeases(nowFn())
	if st := cpSrv.StateSnapshot(); st.Nodes[tw.id].LeaseState != LeaseOffline {
		t.Fatalf("expected TW01 Offline after 16m, got %s", st.Nodes[tw.id].LeaseState)
	} else if roll := BuildRolloutSummary(cpSrv.CompiledSnapshot(), ManagedRecords(st, nil), nil); roll.OfflineCnt != 1 || roll.Converged {
		t.Fatal("a timed-out worker must still block convergence")
	}
	if len(cpSrv.CompiledSnapshot().NodeSpecs[cpNodeID].Upstreams) != 2 {
		t.Fatalf("expected 2 upstreams after TW01 offline, got %d", len(cpSrv.CompiledSnapshot().NodeSpecs[cpNodeID].Upstreams))
	}

	// TW01 recovers via heartbeat -> immediately back to Ready!
	if _, _, err := tw.agent.Step(ctx); err != nil {
		t.Fatalf("TW01 recovery heartbeat failed: %v", err)
	}
	if st := cpSrv.StateSnapshot(); st.Nodes[tw.id].LeaseState != LeaseReady {
		t.Fatalf("expected TW01 Ready after recovery, got %s", st.Nodes[tw.id].LeaseState)
	}

	// 5. Auto mTLS certificate renewal when within 30 days of expiry (advance 340 days).
	advance(340 * 24 * time.Hour)
	_, renewed, err := jp.agent.Step(ctx)
	if err != nil || !renewed {
		t.Fatalf("expected JP01 cert auto-renewal at 340d, renewed=%v err=%v", renewed, err)
	}

	// 6. Graceful draining (US01 leaves) immediately removes US01.
	if err := us.agent.SendDraining(ctx); err != nil {
		t.Fatalf("US01 draining failed: %v", err)
	}
	if st := cpSrv.StateSnapshot(); st.Nodes[us.id].LeaseState != LeaseRemoved {
		t.Fatalf("expected US01 Removed immediately on draining, got %s", st.Nodes[us.id].LeaseState)
	} else if len(ManagedRecords(st, nil)) != len(st.Nodes)-1 {
		t.Fatal("drained member must not block rollout")
	}

	// 7. Revoke JP01 -> CRL rejects subsequent heartbeats (either at TLS handshake or HTTP 403)!
	if _, err := cpSrv.RevokeNode("JP01", "compromised"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := jp.agent.Step(ctx); err == nil || (!strings.Contains(err.Error(), "吊销") && !strings.Contains(err.Error(), "bad certificate")) {
		t.Fatalf("revoked node JP01 heartbeat must fail with revocation/TLS error, got: %v", err)
	}
	// Also revoke TW01 (existing keep-alive connection) -> authenticateMTLS rejects with HTTP 403!
	if _, err := cpSrv.RevokeNode("TW01", "compromised-keepalive"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tw.agent.Step(ctx); err == nil || (!strings.Contains(err.Error(), "吊销") && !strings.Contains(err.Error(), "bad certificate")) {
		t.Fatalf("revoked node TW01 heartbeat must fail with revocation/TLS error, got: %v", err)
	}
}

func TestSubStoreLosslessPushDedupAndGuards(t *testing.T) {
	ctx := context.Background()

	// Overlapping routes in one subscription must naturally deduplicate to 1 route!
	overlapYAML := `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: daily-main
    format: universal
    routes:
      - kind: relay
        entry:
          regions: [HK]
          protocol: vless
        exit:
          regions: [TW]
          protocol: vless
      - kind: relay
        entry:
          nodes: [HK01]
          protocol: vless
        exit:
          nodes: [TW01]
          protocol: vless
  - name: direct-sub
    format: uri
    routes:
      - kind: direct
        entry:
          regions: [HK]
          protocol: vless
`
	spec, err := ParseClusterSpec([]byte(overlapYAML))
	if err != nil {
		t.Fatal(err)
	}
	hkID, twID := "aaaa1111bbbb2222", "cccc1111dddd2222"
	records := []ClusterNodeRecord{
		{
			NodeID: hkID, NodeName: "HK01", Region: "HK", Role: RoleEntry, LeaseState: LeaseReady,
			Status: NodeStatus{
				NodeID: hkID, NodeName: "HK01", Region: "HK", Role: RoleEntry,
				PublishedRoutes: []PublishedRoute{
					{
						EntryNodeID: hkID, EntryNodeName: "HK01", EntryRole: RoleEntry, EntryProtocol: ProtoVLESS,
						ExitKind: "mesh", ExitKey: twID, ExitNodeName: "TW01", ExitProtocol: ProtoVLESS,
						UpstreamName: "TW01", DisplayName: "xrayctl-HK01VtoTW01V-m3Q8",
						Host: "203.0.113.10", Port: 54433, SNI: "hk.example.com", UUID: "11111111-1111-4111-8111-111111111111", PublicKey: "PUB1", ShortID: "0102030405060708",
					},
					{
						EntryNodeID: hkID, EntryNodeName: "HK01", EntryRole: RoleEntry, EntryProtocol: ProtoVLESS,
						ExitKind: "direct", ExitKey: DirectRoute, ExitProtocol: "direct",
						UpstreamName: DirectRoute, DisplayName: "xrayctl-HK01Vdirect-A7k2",
						Host: "203.0.113.10", Port: 54433, SNI: "hk.example.com", UUID: "22222222-2222-4222-8222-222222222222", PublicKey: "PUB1", ShortID: "0102030405060708",
					},
				},
			},
		},
		{
			NodeID: twID, NodeName: "TW01", Region: "TW", Role: RoleExit, LeaseState: LeaseReady,
			Status: NodeStatus{
				NodeID: twID, NodeName: "TW01", Region: "TW", Role: RoleExit,
				ExitEndpoints: []ExitEndpoint{{Protocol: ProtoVLESS, Host: "203.0.113.20", Port: 54433, SNI: "tw.example.com", UUID: "33333333-3333-4333-8333-333333333333", PublicKey: "PUB2", ShortID: "0102030405060708"}},
			},
		},
	}
	compiled, err := Compile(spec, "cl1", records, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	aggDaily, err := AggregateSubscription(compiled.Subscriptions["daily-main"], records)
	if err != nil {
		t.Fatal(err)
	}
	if len(aggDaily.Routes) != 1 {
		t.Fatalf("overlapping rules must deduplicate to 1 route, got %d", len(aggDaily.Routes))
	}

	// Mock external Sub-Store server verifying lossless GET -> replace content -> PATCH.
	var mu sync.Mutex
	var patchCount atomic.Int32
	stored := map[string]map[string]any{
		"daily-main": {
			"name":             "daily-main",
			"source":           "local",
			"displayName":      "主力订阅",
			"display-name":     "主力订阅",
			"tag":              []string{"prod"},
			"subscriptionTags": []string{"vip"},
			"icon":             "https://icon.example.com/hk.png",
			"content":          "old-content",
			"process": []map[string]any{
				{"type": "Quick Setting Operator", "args": map[string]any{"script": "if (proxy._xrayctl) {}"}},
			},
		},
		"remote-sub": {
			"name":    "remote-sub",
			"source":  "remote",
			"url":     "https://other.example.com/sub",
			"content": "",
		},
	}
	mockSubStore := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Custom-Auth") != "secret-hdr" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/spa/") {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, "<!doctype html><html><body>Sub-Store SPA</body></html>")
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/secret-api/api/sub/")
		mu.Lock()
		defer mu.Unlock()
		obj, ok := stored[name]
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"status": "failed", "message": "not found"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": obj})
		case http.MethodPatch:
			patchCount.Add(1)
			var next map[string]any
			if err := json.NewDecoder(r.Body).Decode(&next); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			stored[name] = next
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": next})
		}
	}))
	defer mockSubStore.Close()

	client := &SubStoreClient{AllowInsecureForTest: true}
	backend := SubStoreBackend{
		BackendURL: mockSubStore.URL + "/secret-api",
		Timeout:    Duration{5 * time.Second},
		Headers:    map[string]string{"X-Custom-Auth": "secret-hdr"},
	}

	// Inspect detects universal-script without modifying anything.
	insp, err := client.Inspect(ctx, backend, "sub", "daily-main")
	if err != nil || !insp.HasUniversalScript || insp.ProcessCount != 1 {
		t.Fatalf("inspect failed: %+v (%v)", insp, err)
	}

	// First push patches content while preserving process, displayName, tag, icon!
	var meta SubPushMeta
	pushed, err := client.Push(ctx, backend, aggDaily, &meta, false)
	if err != nil || !pushed || patchCount.Load() != 1 {
		t.Fatalf("first push failed: pushed=%v patches=%d err=%v", pushed, patchCount.Load(), err)
	}
	mu.Lock()
	gotObj := stored["daily-main"]
	mu.Unlock()
	if gotObj["displayName"] != "主力订阅" || gotObj["icon"] != "https://icon.example.com/hk.png" {
		t.Fatalf("metadata lost on PATCH: %+v", gotObj)
	}
	procs, _ := gotObj["process"].([]any)
	if len(procs) != 1 {
		t.Fatalf("process pipeline lost on PATCH: %+v", gotObj["process"])
	}
	if !strings.Contains(gotObj["content"].(string), "xrayctl-HK01VtoTW01V-m3Q8") {
		t.Fatalf("content not updated: %v", gotObj["content"])
	}

	// Second push with unchanged sub_revision skips API call (patchCount remains 1).
	pushed, err = client.Push(ctx, backend, aggDaily, &meta, false)
	if err != nil || pushed || patchCount.Load() != 1 {
		t.Fatalf("unchanged revision should skip PATCH: pushed=%v patches=%d err=%v", pushed, patchCount.Load(), err)
	}

	// EmptyGuard blocks clearing remote when 0 routes exist.
	emptyAgg := aggDaily
	emptyAgg.Routes = nil
	emptyAgg.Content = nil
	emptyAgg.SubRevision = "empty-rev"
	if pushed, err := client.Push(ctx, backend, emptyAgg, &meta, false); err == nil || pushed || !meta.EmptyGuarded {
		t.Fatalf("emptyGuard failed to block 0-route push: pushed=%v meta=%+v err=%v", pushed, meta, err)
	}

	// Remote source subscription refused.
	if _, err := client.Inspect(ctx, backend, "sub", "remote-sub"); err == nil || !strings.Contains(err.Error(), "local") {
		t.Fatalf("remote subscription must be rejected: %v", err)
	}

	// SPA HTML 200 response rejected with actionable path error.
	spaBackend := backend
	spaBackend.BackendURL = mockSubStore.URL + "/spa"
	if _, err := client.Inspect(ctx, spaBackend, "sub", "daily-main"); err == nil || !strings.Contains(err.Error(), "SUB_STORE_FRONTEND_BACKEND_PATH") {
		t.Fatalf("SPA HTML response must fail with actionable hint: %v", err)
	}

	// Verify DisplayName disambiguation across two distinct nodes with identical DisplayName.
	colliding := []PublishedRoute{
		{EntryNodeID: "bbbb0001", DisplayName: "xrayctl-HK01Vdirect-A7k2"},
		{EntryNodeID: "aaaa0001", DisplayName: "xrayctl-HK01Vdirect-A7k2"},
	}
	DisambiguateDisplayNames(colliding)
	if colliding[1].DisplayName != "xrayctl-HK01Vdirect-A7k2" || colliding[0].DisplayName != "xrayctl-HK01Vdirect-A7k2-bbbb" {
		t.Fatalf("disambiguation mismatch: %+v", colliding)
	}
}

func TestEventLogAppendInReadOnlyParentDirAndSystemdSocketNoUnlink(t *testing.T) {
	// 1. EventLog.Append must succeed when parent dir is read-only (simulating systemd ProtectSystem=strict
	// with ReadWritePaths=/var/lib/xrayctl/mesh/events.jsonl).
	roDir := filepath.Join(t.TempDir(), "ro-mesh")
	if err := os.MkdirAll(roDir, 0755); err != nil {
		t.Fatal(err)
	}
	evPath := filepath.Join(roDir, "events.jsonl")
	if err := os.WriteFile(evPath, nil, 0666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roDir, 0555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0755) })

	evLog := NewEventLog(evPath)
	beforeInfo, err := os.Stat(evPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := evLog.Append(Event{Level: "info", Type: "SpecApplied", NodeName: "HK01", Message: "in-place ok"}); err != nil {
		t.Fatalf("EventLog.Append failed under read-only parent dir: %v", err)
	}
	afterInfo, err := os.Stat(evPath)
	if err != nil || !os.SameFile(beforeInfo, afterInfo) {
		t.Fatalf("EventLog.Append must preserve existing inode for systemd bind-mounts")
	}
	evs, err := evLog.Query(EventFilter{})
	if err != nil || len(evs) != 1 || evs[0].Message != "in-place ok" {
		t.Fatalf("unexpected events after in-place append: %+v (%v)", evs, err)
	}

	// 2. ServeIssuerUnixSocket with externally passed (systemd) UnixListener must NOT unlink socket on idle exit!
	sockPath := filepath.Join(t.TempDir(), "issuer.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := ServeIssuerUnixSocket(ctx, sockPath, ln, &RootIssuer{MeshDir: t.TempDir()}, 50*time.Millisecond); err != nil {
		t.Fatalf("ServeIssuerUnixSocket failed: %v", err)
	}
	if _, err := os.Lstat(sockPath); err != nil {
		t.Fatalf("systemd-managed issuer socket was unlinked on idle exit: %v", err)
	}
}

func TestBootstrapSyncsFreshClusterYAMLRoleByRegionWithoutRestart(t *testing.T) {
	dir := t.TempDir()
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	srvCert, srvKey, err := IssueServerCertificate(ca)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "ca.key.json"), MarshalPrettyJSON(ca), 0600); err != nil {
		t.Fatal(err)
	}
	if err := InitRevokedStore(filepath.Join(dir, "revoked.json")); err != nil {
		t.Fatal(err)
	}
	var tokStore TokenStore
	plainTok, _, err := tokStore.CreateToken([]string{RoleAuto}, "", time.Hour, 2, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveTokenStore(filepath.Join(dir, "tokens.json"), tokStore); err != nil {
		t.Fatal(err)
	}

	setupControlKeys(t, dir, ca)
	// Start control plane BEFORE cluster.yaml exists (just like mesh init -> mesh apply -> mesh join).
	cpSrv, err := NewControlPlaneServer(dir, &RootIssuer{MeshDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if err := cpSrv.InitState(ClusterState{ClusterID: ca.ClusterID}); err != nil {
		t.Fatal(err)
	}

	// Write cluster.yaml externally AFTER server started (like CLI `mesh apply`).
	specYAML := `version: 1
nodes:
  roleByRegion:
    TW: exit
subscriptions:
  - name: s1
    format: uri
    routes:
      - kind: direct
        entry:
          regions: [TW]
          protocol: vless
`
	if err := WriteFileAtomic(filepath.Join(dir, "cluster.yaml"), []byte(specYAML), 0640); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := ListenAndServeControlPlane(ctx, 0, srvCert, srvKey, ca.CertPEM, cpSrv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", ln.Addr().String())
	}
	bc, err := NewBootstrapClient(ca.CACertHash, dial)
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Close()

	_, priv, _, nodeID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := CreateNodeCSR(priv, nodeID, "", RoleAuto)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := bc.Bootstrap(ctx, BootstrapRequest{
		Token: plainTok, CSRPEM: csr, RequestedRole: RoleAuto, Region: "TW",
		Host: "203.0.113.55", Port: 54433, SNI: "tw.example.com",
	})
	if err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}
	if resp.Role != RoleExit {
		t.Fatalf("expected roleByRegion TW->exit to be hot-reloaded before bootstrap, got %q", resp.Role)
	}
}

func TestSubStoreRecognitionTextPlainJSONWholeFileAndFallback(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	subs := map[string]map[string]any{
		"plain-ct-sub": {
			"name":    "plain-ct-sub",
			"source":  "local",
			"content": "old",
			"icon":    "https://example.com/icon.png",
		},
	}
	files := map[string]map[string]any{
		"direct-nodes": {
			"name":    "direct-nodes",
			"source":  "local",
			"content": "vless://old",
			"process": []map[string]any{{"type": "Quick Setting Operator"}},
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		// Real Sub-Store GET /api/file/:name returns rendered text/plain; charset=utf-8!
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/sec/api/file/"):
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			io.WriteString(w, "vless://rendered-plain-text\n")
		// Real Sub-Store GET /api/wholeFile/:name returns JSON metadata!
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/sec/api/wholeFile/"):
			name := strings.TrimPrefix(r.URL.Path, "/sec/api/wholeFile/")
			obj, ok := files[name]
			if !ok {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusNotFound)
				json.NewEncoder(w).Encode(map[string]any{"status": "failed", "error": map[string]any{"code": "FILE_NOT_FOUND", "message": "File does not exist"}})
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": obj})
		case r.Method == http.MethodGet && r.URL.Path == "/sec/api/wholeFiles":
			list := make([]map[string]any, 0, len(files))
			for _, f := range files {
				list = append(list, f)
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": list})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/sec/api/file/"):
			name := strings.TrimPrefix(r.URL.Path, "/sec/api/file/")
			var next map[string]any
			if err := json.NewDecoder(r.Body).Decode(&next); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			files[name] = next
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": next})
		// Simulate Sub-Store/proxy returning valid JSON with Content-Type: text/plain; charset=utf-8 (and BOM) + missing-sub HTTP 500.
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/sec/api/sub/"):
			name := strings.TrimPrefix(r.URL.Path, "/sec/api/sub/")
			obj, ok := subs[name]
			if !ok {
				// Official Sub-Store subscriptions.js crashes with 500 when sub is missing.
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusInternalServerError)
				io.WriteString(w, "TypeError: Cannot convert undefined or null to object")
				return
			}
			w.Header().Add("Content-Type", "text/plain; charset=utf-8")
			raw, _ := json.Marshal(map[string]any{"status": "success", "data": obj})
			w.Write(append([]byte{0xef, 0xbb, 0xbf}, raw...))
		case r.Method == http.MethodGet && r.URL.Path == "/sec/api/subs":
			list := make([]map[string]any, 0, len(subs))
			for _, s := range subs {
				list = append(list, s)
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": list})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/sec/api/sub/"):
			name := strings.TrimPrefix(r.URL.Path, "/sec/api/sub/")
			var next map[string]any
			if err := json.NewDecoder(r.Body).Decode(&next); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			subs[name] = next
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": next})
		default:
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			io.WriteString(w, "vless://not-json-at-all")
		}
	}))
	defer srv.Close()

	client := &SubStoreClient{AllowInsecureForTest: true}
	// Also test backendUrl normalization when user appends /api or /api/subs.
	backend := SubStoreBackend{
		BackendURL: srv.URL + "/sec/api/subs",
		Timeout:    Duration{5 * time.Second},
	}

	// 1. Valid JSON served with Content-Type: text/plain; charset=utf-8 + UTF-8 BOM must succeed for BOTH Inspect and Push!
	inspSub, err := client.Inspect(ctx, backend, "sub", "plain-ct-sub")
	if err != nil || inspSub.Source != "local" {
		t.Fatalf("text/plain JSON envelope should be recognized: %+v (%v)", inspSub, err)
	}
	var subMeta SubPushMeta
	pushed, err := client.Push(ctx, backend, AggregatedSubscription{
		Name: "plain-ct-sub", TargetKind: "sub", Format: "uri",
		Routes: []PublishedRoute{{DisplayName: "r1"}}, Content: []byte("vless://new\n"), SubRevision: "rev-1",
	}, &subMeta, false)
	if err != nil || !pushed {
		t.Fatalf("PATCH with text/plain JSON response failed: pushed=%v err=%v", pushed, err)
	}

	// 2. targetKind="file" must GET /api/wholeFile/:name (avoiding GET /api/file/:name text/plain download) and PATCH /api/file/:name!
	inspFile, err := client.Inspect(ctx, SubStoreBackend{BackendURL: srv.URL + "/sec/api/wholeFile/direct-nodes", Timeout: Duration{5 * time.Second}}, "file", "direct-nodes")
	if err != nil || inspFile.Source != "local" || inspFile.ProcessCount != 1 {
		t.Fatalf("file inspect via /api/wholeFile failed: %+v (%v)", inspFile, err)
	}
	var fileMeta SubPushMeta
	pushed, err = client.Push(ctx, SubStoreBackend{BackendURL: srv.URL + "/sec", Timeout: Duration{5 * time.Second}}, AggregatedSubscription{
		Name: "direct-nodes", TargetKind: "file", Format: "uri",
		Routes: []PublishedRoute{{DisplayName: "r1"}}, Content: []byte("vless://updated-file\n"), SubRevision: "rev-f1",
	}, &fileMeta, false)
	if err != nil || !pushed {
		t.Fatalf("file PATCH failed: pushed=%v err=%v", pushed, err)
	}
	mu.Lock()
	gotFileContent := files["direct-nodes"]["content"]
	mu.Unlock()
	if gotFileContent != "vless://updated-file\n" {
		t.Fatalf("file content not updated via PATCH /api/file/:name: %v", gotFileContent)
	}

	// 3. When targetKind="sub" misses and direct-nodes exists as a Sub-Store file, report actionable targetKind: file hint!
	if _, err := client.Inspect(ctx, SubStoreBackend{BackendURL: srv.URL + "/sec", Timeout: Duration{5 * time.Second}}, "sub", "direct-nodes"); err == nil || !strings.Contains(err.Error(), "targetKind: file") {
		t.Fatalf("expected targetKind: file hint when resource exists as file, got: %v", err)
	}

	// 4. Genuine non-JSON plain text on HTTP 200 must still be rejected cleanly!
	if _, err := client.Inspect(ctx, SubStoreBackend{BackendURL: srv.URL + "/wrong-prefix", Timeout: Duration{5 * time.Second}}, "sub", "x"); err == nil || !strings.Contains(err.Error(), "非 JSON 响应") {
		t.Fatalf("genuine plain-text 200 response must still fail, got: %v", err)
	}

	// 5. Strict guards: empty source, mihomoConfig non-local sourceType, PATCH redirect downgrade, and unpersisted PATCH content must ALL fail!
	guardSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/sec/api/sub/no-source":
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"name": "no-source", "content": ""}})
		case r.Method == http.MethodGet && r.URL.Path == "/sec/api/wholeFile/mihomo-col":
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"name": "mihomo-col", "type": "mihomoConfig", "sourceType": "collection"}})
		case r.Method == http.MethodGet && r.URL.Path == "/sec/api/sub/stale-patch":
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"name": "stale-patch", "source": "local", "content": ""}})
		case r.Method == http.MethodPatch && r.URL.Path == "/sec/api/sub/stale-patch":
			// Simulate proxy/server returning 200 success WITHOUT actually saving content!
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"name": "stale-patch", "source": "local", "content": ""}})
		case r.Method == http.MethodGet && r.URL.Path == "/sec/api/sub/redirect-patch":
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"name": "redirect-patch", "source": "local", "content": ""}})
		case r.Method == http.MethodPatch && r.URL.Path == "/sec/api/sub/redirect-patch":
			http.Redirect(w, r, "/sec/api/sub/redirect-patch", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]any{"status": "failed"})
		}
	}))
	defer guardSrv.Close()
	gb := SubStoreBackend{BackendURL: guardSrv.URL + "/sec", Timeout: Duration{5 * time.Second}}

	if _, err := client.Inspect(ctx, gb, "sub", "no-source"); err == nil || !strings.Contains(err.Error(), `source=""`) {
		t.Fatalf("empty source subscription must be rejected: %v", err)
	}
	if _, err := client.Inspect(ctx, gb, "file", "mihomo-col"); err == nil || !strings.Contains(err.Error(), "mihomoConfig") {
		t.Fatalf("mihomoConfig non-local file must be rejected: %v", err)
	}
	var staleMeta SubPushMeta
	if pushed, err := client.Push(ctx, gb, AggregatedSubscription{
		Name: "stale-patch", TargetKind: "sub", Format: "uri",
		Routes: []PublishedRoute{{DisplayName: "r1"}}, Content: []byte("vless://written\n"), SubRevision: "rev-s1",
	}, &staleMeta, false); err == nil || pushed || staleMeta.LastPushedRev != "" || !strings.Contains(err.Error(), "content 未生效") {
		t.Fatalf("unpersisted PATCH must fail and never advance LastPushedRev: pushed=%v meta=%+v err=%v", pushed, staleMeta, err)
	}
	var redirMeta SubPushMeta
	if pushed, err := client.Push(ctx, gb, AggregatedSubscription{
		Name: "redirect-patch", TargetKind: "sub", Format: "uri",
		Routes: []PublishedRoute{{DisplayName: "r1"}}, Content: []byte("vless://written\n"), SubRevision: "rev-r1",
	}, &redirMeta, false); err == nil || pushed || !strings.Contains(err.Error(), "重定向") {
		t.Fatalf("redirected PATCH->GET must fail: pushed=%v err=%v", pushed, err)
	}
}

func TestKickPruneAutoGCAndDiskDeletionSync(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	if err := InitRevokedStore(filepath.Join(dir, "revoked.json")); err != nil {
		t.Fatal(err)
	}
	setupControlKeys(t, dir, ca)
	cpSrv, err := NewControlPlaneServer(dir, &RootIssuer{MeshDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	cpSrv.Now = func() time.Time { return now }

	if err := cpSrv.InitState(ClusterState{
		ClusterID: ca.ClusterID,
		UsedNames: map[string]bool{"HK01": true, "US01": true, "US02": true, "JP01": true},
		Nodes: map[string]ClusterNodeRecord{
			"cp-id": {
				NodeID: "cp-id", NodeName: "HK01", Region: "HK", Role: RoleEntry,
				IsControlPlane: true, LeaseState: LeaseReady, LastHeartbeat: now,
				Status: NodeStatus{NodeID: "cp-id", NodeName: "HK01", Host: "198.51.100.10", Role: RoleEntry, SyncPhase: PhaseConverged},
			},
			"us1-id": {
				NodeID: "us1-id", NodeName: "US01", Region: "US", Role: RoleExit,
				LeaseState: LeaseReady, LastHeartbeat: now,
				Status: NodeStatus{NodeID: "us1-id", NodeName: "US01", Host: "203.0.113.11", Role: RoleExit, SyncPhase: PhaseConverged},
			},
			"us2-id": {
				NodeID: "us2-id", NodeName: "US02", Region: "US", Role: RoleExit,
				LeaseState: LeaseRemoved, LastHeartbeat: now.Add(-2 * time.Hour), OfflineSince: now.Add(-1 * time.Hour),
				Status: NodeStatus{NodeID: "us2-id", NodeName: "US02", Host: "203.0.113.12", Role: RoleExit, SyncPhase: PhaseOffline},
			},
			"jp1-id": {
				NodeID: "jp1-id", NodeName: "JP01", Region: "JP", Role: RoleExit,
				LeaseState: LeaseRemoved, LastHeartbeat: now.Add(-180 * time.Hour), OfflineSince: now.Add(-170 * time.Hour),
				Status: NodeStatus{NodeID: "jp1-id", NodeName: "JP01", Host: "203.0.113.13", Role: RoleExit, SyncPhase: PhaseOffline},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate a long-running daemon server loaded in memory before CLI kicks US01.
	daemonSrv, err := NewControlPlaneServer(dir, &RootIssuer{MeshDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	daemonSrv.Now = func() time.Time { return now }

	// A sync command opened its snapshot just before the daemon wrote a heartbeat.
	fresh := daemonSrv.StateSnapshot()
	worker := fresh.Nodes["us1-id"]
	worker.Status.Port = 54433
	fresh.Nodes[worker.NodeID] = worker
	if err := daemonSrv.InitState(fresh); err != nil {
		t.Fatal(err)
	}
	merged, _, err := cpSrv.UpdateControlPlaneSelfStatus("cp-id", fresh.Nodes["cp-id"].Status)
	if err != nil || merged.Nodes[worker.NodeID].Status.Port != worker.Status.Port {
		t.Fatalf("sync overwrote a newer worker heartbeat: %v", err)
	}

	// Cannot kick control plane itself.
	if _, err := cpSrv.KickNode("HK01", "admin_kicked"); err == nil {
		t.Fatal("must refuse kicking control plane itself")
	}

	// Kick US01 via CLI instance: revokes cert + deletes record + preserves UsedNames.
	kicked, err := cpSrv.KickNode("US01", "admin_kicked")
	if err != nil || kicked.NodeName != "US01" || kicked.Status.Host != "203.0.113.11" {
		t.Fatalf("KickNode failed: %+v (%v)", kicked, err)
	}
	if _, exists := cpSrv.StateSnapshot().Nodes["us1-id"]; exists {
		t.Fatal("kicked node US01 must be removed from cluster_state.json")
	}
	revoked, err := LoadRevokedStore(filepath.Join(dir, "revoked.json"))
	if err != nil || !revoked.IsRevoked("us1-id") {
		t.Fatalf("kicked node must be recorded in revoked.json: %v", err)
	}
	if !cpSrv.StateSnapshot().UsedNames["US01"] {
		t.Fatal("kicked NodeName US01 must remain reserved in UsedNames")
	}

	// Running daemon picks up same-second atomic deletion via inode (!os.SameFile)
	// in TickLeases -> syncDiskChangesLocked AND auto-GCs expired JP01 (>168h)!
	daemonSrv.TickLeases(now)
	stAfter := daemonSrv.StateSnapshot()
	if _, exists := stAfter.Nodes["us1-id"]; exists {
		t.Fatal("running daemon did not sync deleted kicked node US01 from disk")
	}
	if _, exists := stAfter.Nodes["jp1-id"]; exists {
		t.Fatal("expired Removed node JP01 (>24h) should have been auto-GC'd")
	}
	if _, exists := stAfter.Nodes["us2-id"]; !exists {
		t.Fatal("recent Removed node US02 (1h) should still exist before manual prune")
	}

	// PruneRemovedNodes removes remaining Removed node US02 cleanly.
	pruned, err := daemonSrv.PruneRemovedNodes()
	if err != nil || len(pruned) != 1 || pruned[0].NodeName != "US02" || pruned[0].Status.Host != "203.0.113.12" {
		t.Fatalf("PruneRemovedNodes mismatch: %+v (%v)", pruned, err)
	}
	if len(daemonSrv.StateSnapshot().Nodes) != 1 {
		t.Fatalf("only control plane HK01 should remain, got %d nodes", len(daemonSrv.StateSnapshot().Nodes))
	}
	summary := BuildRolloutSummary(CompiledCluster{ClusterID: ca.ClusterID}, []ClusterNodeRecord{daemonSrv.StateSnapshot().Nodes["cp-id"]}, nil)
	if len(summary.Nodes) != 1 || summary.Nodes[0].Host != "198.51.100.10" {
		t.Fatalf("RolloutNodeRow must include node public IP Host: %+v", summary.Nodes)
	}
}
