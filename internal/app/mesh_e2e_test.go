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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"xrayctl/internal/mesh"
)

func newMockMeshRuntime(t *testing.T, host, tag string) (meshRuntime, *testManager, *fake) {
	t.Helper()
	d, r, m, fw := setup(t)
	d.checkUpstream = func(context.Context, upstream) error { return nil }
	d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	r.host = host
	r.tags = []string{tag}
	deployForTest(t, d, r)

	rt := meshRuntime{
		statePath:    r.path,
		dep:          d,
		systemd:      meshSystemd{unitDir: filepath.Dir(m.unit), ctl: nil},
		subClient:    &mesh.SubStoreClient{HTTPClient: &http.Client{Timeout: 5 * time.Second}, AllowInsecureForTest: true},
		skipPlatform: true,
	}
	return rt, m, fw
}

func runMeshCapture(t *testing.T, rt meshRuntime, stdin string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	rt.stdout = &out
	rt.stdin = strings.NewReader(stdin)
	err := runMeshCommand(args, rt)
	return out.String(), err
}

func TestMeshEndToEndMultiNodeOrchestrationAndSubStore(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Mock external Sub-Store server tracking lossless PATCH calls per subscription.
	var subMu sync.Mutex
	patchCounts := map[string]int{}
	subDB := map[string]map[string]any{
		"direct-nodes": {
			"name": "direct-nodes", "source": "local", "displayName": "直连订阅", "content": "",
			"process": []map[string]any{{"type": "Quick Setting Operator", "args": map[string]any{"script": "/* _xrayctl */"}}},
		},
		"daily-main": {
			"name": "daily-main", "source": "local", "displayName": "主力订阅", "content": "",
			"process": []map[string]any{{"type": "Quick Setting Operator", "args": map[string]any{"script": "/* _xrayctl */"}}},
		},
		"emergency-hy2": {
			"name": "emergency-hy2", "source": "local", "displayName": "应急 Hy2", "content": "",
		},
	}
	mockSubStore := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/sub-secret/api/sub/")
		subMu.Lock()
		defer subMu.Unlock()
		obj, ok := subDB[name]
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"status": "failed"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": obj})
			return
		}
		if r.Method == http.MethodPatch {
			patchCounts[name]++
			var next map[string]any
			_ = json.NewDecoder(r.Body).Decode(&next)
			subDB[name] = next
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": next})
		}
	}))
	defer mockSubStore.Close()

	// 2. Initialize control plane node (HK01, --role entry).
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.10", "HK")

	cpRT.subClient = &mesh.SubStoreClient{HTTPClient: mockSubStore.Client()}

	// Dry-run init does not create mesh/.
	if out, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry", "--dry-run", "--json"); err != nil || !strings.Contains(out, `"HK01"`) {
		t.Fatalf("mesh init --dry-run failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(cpRT.meshDir()); !os.IsNotExist(err) {
		t.Fatal("mesh init --dry-run created mesh dir")
	}

	// Real init.
	if out, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry", "--json"); err != nil || !strings.Contains(out, `"HK01"`) {
		t.Fatalf("mesh init failed: %v\n%s", err, out)
	}

	// Verify single-node control plane works immediately (proxy + direct-nodes subscription push!).
	credsFile := filepath.Join(t.TempDir(), "substore.secret.yaml")
	credsYAML := fmt.Sprintf(`apiVersion: xrayctl/v1
kind: SubStoreCredentials
backends:
  default:
    backendUrl: %s/sub-secret
    timeout: 5s
`, mockSubStore.URL)
	if err := os.WriteFile(credsFile, []byte(credsYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := runMeshCapture(t, cpRT, "", "sub", "set", "--file", credsFile, "--json"); err != nil || !strings.Contains(out, `"saved": true`) {
		t.Fatalf("mesh sub set failed: %v\n%s", err, out)
	}

	// The shipped template must work with only one remote object on day one.
	templateFile := filepath.Join(t.TempDir(), "first.yaml")
	if err := os.WriteFile(templateFile, []byte(mesh.ClusterExampleYAML), 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		out, err := runMeshCapture(t, cpRT, "", "apply", "--file", templateFile, "--wait", "--timeout", "3s", "--json")
		var got specApplyResult
		if err != nil || json.Unmarshal([]byte(out), &got) != nil || got.Gen != 1 || got.Revision != 1 || !got.SubscriptionSynced || len(got.Rollout.Subscriptions) != 4 {
			t.Fatalf("first deployment/reapply %d: %v, gen=%d, rev=%d", i, err, got.Gen, got.Revision)
		}
		for _, row := range got.Rollout.Subscriptions[1:] {
			if row.PublishState != mesh.SubStateDisabled {
				t.Fatalf("unexpected active subscription %s", row.Name)
			}
		}
		if i == 1 && got.Action != "unchanged" {
			t.Fatalf("unexpected repeat action %s", got.Action)
		}
	}
	subMu.Lock()
	count, targets := patchCounts["direct-nodes"], len(patchCounts)
	subMu.Unlock()
	if count != 1 || targets != 1 {
		t.Fatalf("template published %d times to %d targets", count, targets)
	}
	allEnabled := strings.ReplaceAll(mesh.ClusterExampleYAML, "enabled: false", "enabled: true")
	if err := os.WriteFile(templateFile, []byte(allEnabled), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := runMeshCapture(t, cpRT, "", "diff", "--file", templateFile, "--json"); err != nil || strings.Count(out, `"code": "empty_guard"`) != 3 {
		t.Fatalf("missing empty guard warnings: %v", err)
	}
	if out, err := runMeshCapture(t, cpRT, "", "apply", "--file", templateFile, "--wait", "--timeout", "3s", "--json"); err == nil || !strings.Contains(out, `"partial_failure": true`) {
		t.Fatal("three empty subscriptions should prevent convergence")
	}

	clusterYAMLFile := filepath.Join(t.TempDir(), "cluster.yaml")
	clusterYAML := `apiVersion: xrayctl/v1
kind: ClusterSpec
nodes:
  roleByRegion:
    HK: entry
    TW: exit
    JP: exit
  maintenance:
    heartbeatInterval: 10s
    restartCooldown: 0s
substore:
  defaultBackend: default
  defaultFormat: universal
  emptyGuard: true
subscriptions:
  - name: direct-nodes
    format: universal
    routes:
      - kind: direct
        entry:
          regions: [HK]
          protocol: vless
  - name: daily-main
    format: universal
    routes:
      - kind: relay
        entry:
          regions: [HK]
          roles: [entry]
          protocol: vless
        exit:
          regions: [TW, JP]
          roles: [exit]
          protocol: vless
  - name: emergency-hy2
    format: uri
    routes:
      - kind: relay
        entry:
          regions: [HK]
          protocols: [vless, hy2]
        exit:
          regions: [JP]
          protocols: [vless, hy2]
        excludeCombos:
          - entry: vless
            exit: vless
`
	if err := os.WriteFile(clusterYAMLFile, []byte(clusterYAML), 0644); err != nil {
		t.Fatal(err)
	}

	// Single-node apply (only HK01 present): direct-nodes converges and pushes to Sub-Store!
	if out, err := runMeshCapture(t, cpRT, "", "apply", "--file", clusterYAMLFile, "--dry-run"); err != nil || !strings.Contains(out, "HK01") {
		t.Fatalf("mesh apply --dry-run failed: %v\n%s", err, out)
	}
	if out, err := runMeshCapture(t, cpRT, "", "apply", "--file", clusterYAMLFile); err != nil {
		t.Fatalf("single-node mesh apply failed: %v\n%s", err, out)
	}
	subMu.Lock()
	directContent := fmt.Sprint(subDB["direct-nodes"]["content"])
	subMu.Unlock()
	if !strings.Contains(directContent, "xrayctl-HK01Vdirect-") {
		t.Fatalf("single-node control plane failed to publish direct-nodes to Sub-Store: %q", directContent)
	}

	// Read-only sub test passes and preserves process pipeline.
	if out, err := runMeshCapture(t, cpRT, "", "sub", "test", "--json"); err != nil || !strings.Contains(out, `"ok": true`) {
		t.Fatalf("mesh sub test failed: %v\n%s", err, out)
	}
	if out, err := runMeshCapture(t, cpRT, "", "alerts", "--json"); err == nil || strings.Count(out, `"code": "empty_guard"`) != 2 {
		t.Fatalf("expected two blocked empty subscriptions, err=%v", err)
	}

	// 3. Start control-plane TLS server backed by RootIssuer so workers TW01 & JP01 can bootstrap & join!
	cpID, err := mesh.LoadAgentIdentity(cpRT.meshDir())
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an existing cluster whose agent identity includes the legacy TLS key.
	dir := cpRT.meshDir()
	trust, err := mesh.LoadRootTrust(dir)
	if err != nil {
		t.Fatal(err)
	}
	trust.ControlKeysReady = false
	if err := mesh.SaveRootTrust(dir, trust); err != nil {
		t.Fatal(err)
	}
	legacy := struct {
		mesh.AgentIdentity
		ServerKey string `json:"server_key_pem"`
	}{cpID, "legacy-only"}
	identityPath := filepath.Join(dir, "agent", "identity.json")
	if err := os.WriteFile(identityPath, asJSON(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, mesh.ControlKeysFile)
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	before, err := mesh.LoadAgentSpec(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := cpRT.upgradeControlKeys(); err != nil {
		t.Fatal(err)
	}
	after, err := mesh.LoadAgentSpec(dir)
	if err != nil || before.DesiredHash != after.DesiredHash || before.DesiredGen != after.DesiredGen ||
		before.Signature == after.Signature || mesh.VerifyNodeSpecSignature(after, cpID.CACertPEM, time.Now()) != nil {
		t.Fatal("migration failed to re-sign the current target")
	}
	if raw, err := os.ReadFile(identityPath); err != nil || bytes.Contains(raw, []byte("server_key")) || bytes.Contains(raw, []byte("spec_key")) {
		t.Fatal("agent identity still contains a privileged key")
	}
	if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("control keys must be private")
	}
	if !strings.Contains(meshIssuerSocketText, "-o root -g "+meshUserName+" -m 0750 /run/xrayctl-mesh") {
		t.Fatal("issuer socket parent must be accessible to the mesh group")
	}
	sock := filepath.Join(t.TempDir(), "issuer.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		_ = mesh.ServeIssuerUnixSocket(ctx, sock, listener, &mesh.RootIssuer{MeshDir: dir}, 0)
	}()
	cpSrv, err := mesh.NewAgentControlPlane(dir, mesh.NewUnixSocketIssuerClient(sock), cpID.CACertPEM)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := mesh.ListenAndServeControlPlane(ctx, 0, "", "", cpID.CACertPEM, cpSrv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialCP := func(mesh.ControlPlaneEndpoint) (mesh.DialFunc, func(), error) {
		return func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", ln.Addr().String())
		}, func() {}, nil
	}

	// Create join token via CLI (--role auto, --uses 3, --print-join-command).
	tokJSON, err := runMeshCapture(t, cpRT, "", "token", "create", "--role", "auto", "--ttl", "1h", "--uses", "3", "--json")
	if err != nil {
		t.Fatalf("token create failed: %v", err)
	}
	var tokResp struct {
		ID          string `json:"id"`
		JoinToken   string `json:"join_token"`
		JoinCommand string `json:"join_command"`
	}
	if err := json.Unmarshal([]byte(tokJSON), &tokResp); err != nil || tokResp.JoinToken == "" || !strings.Contains(tokResp.JoinCommand, "--token-stdin") {
		t.Fatalf("bad token create output: %s", tokJSON)
	}
	// token list must never echo secret.
	listOut, err := runMeshCapture(t, cpRT, "", "token", "list", "--json")
	if err != nil || strings.Contains(listOut, tokResp.JoinToken) {
		t.Fatalf("token list failed or leaked secret: %v %s", err, listOut)
	}

	// 4. Join TW01 (--tag TW) and JP01 (--tag JP) via stdin!
	twRT, _, _ := newMockMeshRuntime(t, "203.0.113.21", "TW")
	twRT.dialOverride = dialCP
	if out, err := runMeshCapture(t, twRT, tokResp.JoinToken+"\n", "join", "--token-stdin", "--role", "auto", "--json"); err != nil || !strings.Contains(out, `"TW01"`) {
		t.Fatalf("TW01 join failed: %v\n%s", err, out)
	}

	jpRT, _, _ := newMockMeshRuntime(t, "203.0.113.22", "JP")
	jpRT.dialOverride = dialCP
	if out, err := runMeshCapture(t, jpRT, tokResp.JoinToken+"\n", "join", "--token-stdin", "--role", "auto", "--json"); err != nil || !strings.Contains(out, `"JP01"`) {
		t.Fatalf("JP01 join failed: %v\n%s", err, out)
	}

	// Sync loop helper: run worker heartbeat + local reconcile + control-plane local reconcile until steady.
	syncWorker := func(rt meshRuntime) {
		t.Helper()
		dial, cleanup, err := dialCP(mesh.ControlPlaneEndpoint{})
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()
		ag, err := mesh.NewNodeAgent(rt.meshDir(), dial)
		if err != nil {
			t.Fatal(err)
		}
		defer ag.Close()
		_, _, err = ag.Step(ctx)
		if err != nil {
			t.Fatalf("worker heartbeat failed: %v", err)
		}
		if _, err := rt.dep.reconcileMeshNode(rt.statePath, true, true, nil); err != nil {
			t.Fatalf("worker reconcile failed: %v", err)
		}
		// Upload newly reconciled status (ExitEndpoints + PublishedRoutes + AppliedGen) back to CP!
		if _, _, err := ag.Step(ctx); err != nil {
			t.Fatalf("worker post-reconcile heartbeat failed: %v", err)
		}
	}

	// Round 1: JP01 derives Hy2 exit & uploads ExitEndpoints; TW01 stays pure VLESS; then CP applies & waits!
	syncWorker(twRT)
	syncWorker(jpRT)

	// A cached target with the same generation and hash must adopt a new signature.
	cached, err := mesh.LoadAgentSpec(jpRT.meshDir())
	if err != nil {
		t.Fatal(err)
	}
	cached.Signature = "old-signature"
	if err := mesh.SaveAgentSpec(jpRT.meshDir(), cached); err != nil {
		t.Fatal(err)
	}
	syncWorker(jpRT)
	refreshed, err := mesh.LoadAgentSpec(jpRT.meshDir())
	if err != nil || refreshed.DesiredHash != cached.DesiredHash || refreshed.DesiredGen != cached.DesiredGen ||
		mesh.VerifyNodeSpecSignature(refreshed, cpID.CACertPEM, time.Now()) != nil {
		t.Fatal("heartbeat failed to refresh a signature-only change")
	}

	// Re-apply with --wait while workers converge on their existing targets.
	var bgDone atomic.Bool
	go func() {
		defer bgDone.Store(true)
		for range 8 {
			time.Sleep(150 * time.Millisecond)
			// Sync workers so their AppliedGen matches the new SpecGen.
			for _, w := range []meshRuntime{twRT, jpRT} {
				dial, cleanup, err := dialCP(mesh.ControlPlaneEndpoint{})
				if err != nil {
					continue
				}
				if ag, err := mesh.NewNodeAgent(w.meshDir(), dial); err == nil {
					_, _, _ = ag.Step(ctx)
					_, _ = w.dep.reconcileMeshNode(w.statePath, true, true, nil)
					_, _, _ = ag.Step(ctx)
					ag.Close()
				}
				cleanup()
			}
			// Sync CP itself with updated worker ExitEndpoints & push Sub-Store.
			if reloaded, err := mesh.NewControlPlaneServer(cpRT.meshDir(), nil); err == nil {
				if selfSpec, ok := reloaded.CompiledSnapshot().NodeSpecs[cpID.NodeID]; ok {
					_ = mesh.SaveAgentSpec(cpRT.meshDir(), selfSpec)
				}
			}
			_, _ = cpRT.dep.reconcileMeshNode(cpRT.statePath, true, true, cpRT.subClient)
		}
	}()

	applyWaitOut, err := runMeshCapture(t, cpRT, "", "apply", "--file", clusterYAMLFile, "--wait", "--timeout", "10s", "--json")
	if err != nil {
		t.Fatalf("mesh apply --wait failed: %v\n%s", err, applyWaitOut)
	}
	for !bgDone.Load() {
		time.Sleep(50 * time.Millisecond)
	}
	if out, err := runMeshCapture(t, cpRT, "", "versions", "--json"); err != nil || !strings.Contains(out, `"count": 3`) || !strings.Contains(out, cliVersion) || strings.Contains(out, "203.0.113.") {
		t.Fatalf("worker software reports missing or leaked an address: %v", err)
	}
	if out, err := runMeshCapture(t, cpRT, "", "alerts", "--json"); err != nil || !strings.Contains(out, `"count": 0`) {
		t.Fatalf("resolved alerts remained active: %v", err)
	}

	// Verify HK01 derived Hy2, mounted TW01, JP01, JP01-H; JP01 derived Hy2; TW01 stayed pure VLESS!
	cpSel, _ := load(cpRT.statePath)
	hkNode, _ := readNode(filepath.Dir(cpRT.statePath), cpSel.Revision)
	if hkNode.Hy2 == nil {
		t.Fatal("HK01 should have auto-derived Hy2")
	}
	var hkUps []string
	for _, u := range hkNode.Upstreams {
		hkUps = append(hkUps, u.Name)
	}
	if !slices.Equal(hkUps, []string{"JP01", "JP01-H", "TW01"}) {
		t.Fatalf("HK01 upstreams got %v, want [JP01 JP01-H TW01]", hkUps)
	}
	twSel, _ := load(twRT.statePath)
	twNode, _ := readNode(filepath.Dir(twRT.statePath), twSel.Revision)
	if twNode.Hy2 != nil {
		t.Fatal("TW01 should NOT have derived Hy2")
	}
	jpSel, _ := load(jpRT.statePath)
	jpNode, _ := readNode(filepath.Dir(jpRT.statePath), jpSel.Revision)
	if jpNode.Hy2 == nil {
		t.Fatal("JP01 should have auto-derived Hy2")
	}

	// Verify all 3 subscriptions in Mock Sub-Store have exact expected routes & preserved process!
	subMu.Lock()
	dailyC := fmt.Sprint(subDB["daily-main"]["content"])
	emgC := fmt.Sprint(subDB["emergency-hy2"]["content"])
	dailyProcs, _ := subDB["daily-main"]["process"].([]any)
	emgPatchesBefore := patchCounts["emergency-hy2"]
	subMu.Unlock()
	if !strings.Contains(dailyC, "xrayctl-HK01VtoTW01V-") || !strings.Contains(dailyC, "xrayctl-HK01VtoJP01V-") || len(dailyProcs) != 1 {
		t.Fatalf("daily-main content/process mismatch: %q procs=%d", dailyC, len(dailyProcs))
	}
	if !strings.Contains(emgC, "xrayctl-HK01VtoJP01H-") || !strings.Contains(emgC, "xrayctl-HK01HtoJP01V-") || !strings.Contains(emgC, "xrayctl-HK01HtoJP01H-") || !strings.Contains(emgC, "pinSHA256=") {
		t.Fatalf("emergency-hy2 content mismatch: %q", emgC)
	}

	// 5. Exit node TW01 rotates port -> HK01 updates TW01 in-place preserving client UUID & 4-char suffix!
	origTWLinkName := hkNode.linkName(vless, "TW01")
	origTWUUID := hkNode.entry("TW01").UUID
	oldTWPort := twNode.Port
	deployForTest(t, twRT.dep, request{options: options{path: twRT.statePath, rotatePort: true}})
	twSel2, _ := load(twRT.statePath)
	twNode2, _ := readNode(filepath.Dir(twRT.statePath), twSel2.Revision)
	if twNode2.Port == oldTWPort {
		t.Fatal("TW01 port did not rotate")
	}
	// TW01 reconciles & heartbeats new port -> CP recompiles -> HK01 reconciles!
	syncWorker(twRT)
	if reloaded, err := mesh.NewControlPlaneServer(cpRT.meshDir(), nil); err == nil {
		if selfSpec, ok := reloaded.CompiledSnapshot().NodeSpecs[cpID.NodeID]; ok {
			_ = mesh.SaveAgentSpec(cpRT.meshDir(), selfSpec)
		}
	}
	if _, err := cpRT.dep.reconcileMeshNode(cpRT.statePath, true, true, cpRT.subClient); err != nil {
		t.Fatalf("HK01 post-rotation reconcile failed: %v", err)
	}
	cpSel2, _ := load(cpRT.statePath)
	hkNode2, _ := readNode(filepath.Dir(cpRT.statePath), cpSel2.Revision)
	for _, u := range hkNode2.Upstreams {
		if u.Name == "TW01" && u.Port != twNode2.Port {
			t.Fatalf("HK01 did not pick up rotated TW01 port %d (still %d)", twNode2.Port, u.Port)
		}
	}
	if hkNode2.linkName(vless, "TW01") != origTWLinkName || hkNode2.entry("TW01").UUID != origTWUUID {
		t.Fatalf("TW01 port rotation must preserve HK01 client UUID & suffix: %s/%s -> %s/%s", origTWLinkName, origTWUUID, hkNode2.linkName(vless, "TW01"), hkNode2.entry("TW01").UUID)
	}
	// emergency-hy2 hash is unaffected by TW01 -> ZERO extra PATCH calls!
	subMu.Lock()
	emgPatchesAfter := patchCounts["emergency-hy2"]
	subMu.Unlock()
	if emgPatchesAfter != emgPatchesBefore {
		t.Fatalf("emergency-hy2 was needlessly PATCHed on unrelated TW01 rotation (%d -> %d)", emgPatchesBefore, emgPatchesAfter)
	}

	// 6. Verify observability & cluster query/export commands!
	var docBuf bytes.Buffer
	if err := runClusterDoctor(cpRT.statePath, true, &docBuf); err != nil || !strings.Contains(docBuf.String(), `"ok": true`) {
		t.Fatalf("doctor --cluster failed on healthy cluster: %v\n%s", err, docBuf.String())
	}
	if out, err := runMeshCapture(t, cpRT, "", "rollout", "status", "--json"); err != nil || !strings.Contains(out, `"converged": true`) {
		t.Fatalf("rollout status failed: %v\n%s", err, out)
	}
	if out, err := runMeshCapture(t, cpRT, "", "nodes"); err != nil || !strings.Contains(out, "HK01") || !strings.Contains(out, "TW01") || !strings.Contains(out, "JP01") {
		t.Fatalf("mesh nodes failed: %v\n%s", err, out)
	}
	if out, err := runMeshCapture(t, cpRT, "", "node", "describe", "HK01", "--json"); err != nil || !strings.Contains(out, `"LeaseHealthy"`) || !strings.Contains(out, `"SpecConverged"`) {
		t.Fatalf("mesh node describe failed: %v\n%s", err, out)
	}
	if out, err := runMeshCapture(t, cpRT, "", "events", "--json"); err != nil || !strings.Contains(out, "SpecApplied") {
		t.Fatalf("mesh events failed: %v\n%s", err, out)
	}
	if out, err := runMeshCapture(t, cpRT, "", "status", "--json"); err != nil || !strings.Contains(out, `"HK01"`) {
		t.Fatalf("mesh status failed: %v\n%s", err, out)
	}

	var listBuf bytes.Buffer
	if err := showClusterList(cpRT.statePath, "daily-main", "", "", false, &listBuf); err != nil || !strings.Contains(listBuf.String(), "xrayctl-HK01VtoTW01V-") {
		t.Fatalf("list --cluster failed: %v\n%s", err, listBuf.String())
	}
	var expBuf bytes.Buffer
	if err := exportCluster(cpRT.statePath, "emergency-hy2", "uri", "", "", &expBuf); err != nil || !strings.Contains(expBuf.String(), "hysteria2://") {
		t.Fatalf("export --cluster failed: %v\n%s", err, expBuf.String())
	}

	// Verify local upstream policy set/show & freeze-protocols escape hatch.
	var polBuf bytes.Buffer
	if err := runUpstreamPolicyCommand([]string{"set", "--exclude-peer", "TW01", "--json"}, cpRT.statePath, &polBuf); err != nil || !strings.Contains(polBuf.String(), `"TW01"`) {
		t.Fatalf("upstream policy set failed: %v\n%s", err, polBuf.String())
	}
	if out, err := runMeshCapture(t, cpRT, "", "policy", "local", "--freeze-protocols", "--json"); err != nil || !strings.Contains(out, `"freeze_protocols": true`) {
		t.Fatalf("mesh policy local failed: %v\n%s", err, out)
	}

	// Verify doctor --cluster detects failed/unconverged node with NON-ZERO exit code!
	twSt, _ := mesh.LoadAgentStatus(twRT.meshDir())
	twSt.SyncPhase = mesh.PhaseFailed
	twSt.SyncError = "verify_failed"
	twSt.AppliedGen = 0
	_ = mesh.SaveAgentStatus(twRT.meshDir(), twSt)
	dial, cleanup, _ := dialCP(mesh.ControlPlaneEndpoint{})
	if ag, err := mesh.NewNodeAgent(twRT.meshDir(), dial); err == nil {
		_, _, _ = ag.Step(ctx)
		ag.Close()
	}
	cleanup()
	docBuf.Reset()
	if err := runClusterDoctor(cpRT.statePath, true, &docBuf); err == nil || !strings.Contains(docBuf.String(), `"ok": false`) {
		t.Fatalf("doctor --cluster must return non-zero on failed node: err=%v out=%s", err, docBuf.String())
	}
	if out, err := runMeshCapture(t, cpRT, "", "alerts", "--json"); err == nil || !strings.Contains(out, `"code": "node_failed"`) || !strings.Contains(out, `"target": "TW01"`) {
		t.Fatal("failed worker did not trigger an actionable alert")
	}

	// Verify mesh rotate-exit & revoke & spec init-template!
	if out, err := runMeshCapture(t, twRT, "", "rotate-exit", "--apply", "--json"); err != nil || !strings.Contains(out, `"applied": true`) {
		t.Fatalf("mesh rotate-exit failed: %v\n%s", err, out)
	}
	if out, err := runMeshCapture(t, cpRT, "", "revoke", "--node", "JP01", "--apply", "--json"); err != nil || !strings.Contains(out, `"revoked_node_name": "JP01"`) {
		t.Fatalf("mesh revoke failed: %v\n%s", err, out)
	}
	if out, err := runMeshCapture(t, cpRT, "", "versions"); err != nil || strings.Contains(out, "JP01") || !strings.Contains(out, "TW01") {
		t.Fatal("version distribution did not reflect revocation")
	}
	if out, err := runMeshCapture(t, cpRT, "", "spec", "init-template"); err != nil || !strings.Contains(out, "kind: ClusterSpec") {
		t.Fatalf("mesh spec init-template failed: %v", err)
	}

	// A historical declaration cannot re-admit a revoked peer.
	if _, err := runMeshCapture(t, cpRT, "", "rollback", "--revision", "1", "--apply"); err != nil {
		t.Fatal(err)
	}
	if _, err := runMeshCapture(t, cpRT, "", "rollback", "--revision", "3", "--apply"); err != nil {
		t.Fatal(err)
	}
	current, err := mesh.LoadAgentSpecStrict(cpRT.meshDir())
	if err != nil || len(current.RevokedPeerIDs) == 0 || slices.ContainsFunc(current.Upstreams, func(u mesh.DesiredUpstream) bool { return u.PeerName == "JP01" }) {
		t.Fatalf("rollback did not preserve revocation: %v", err)
	}

	// 7. Verify uninstall --purge --apply leaves ZERO residue on a joined mesh node!
	// Write mock mesh unit files into testManager's unit directory first.
	unitDir := filepath.Dir(twRT.dep.service.unit)
	for _, u := range allMeshUnits {
		if err := os.WriteFile(filepath.Join(unitDir, u), []byte("[Unit]\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	var purgeBuf bytes.Buffer
	if err := twRT.dep.uninstallWithOptions(uninstallOptions{
		path:       twRT.statePath,
		apply:      true,
		purge:      true,
		jsonOutput: true,
		out:        &purgeBuf,
		coreDir:    t.TempDir(),
	}); err != nil {
		t.Fatalf("uninstall --purge --apply on mesh node failed: %v\n%s", err, purgeBuf.String())
	}
	if _, err := os.Stat(filepath.Dir(twRT.statePath)); !os.IsNotExist(err) {
		entries, _ := os.ReadDir(filepath.Dir(twRT.statePath))
		t.Fatalf("uninstall --purge left residual state dir entries: %v", entries)
	}
	for _, u := range allMeshUnits {
		if _, err := os.Stat(filepath.Join(unitDir, u)); !os.IsNotExist(err) {
			t.Fatalf("uninstall --purge left residual mesh unit %s", u)
		}
	}
}

func TestMeshSubscriptionSelectionAndObservation(t *testing.T) {
	rt, _, _ := newMockMeshRuntime(t, "203.0.113.10", "HK")
	file := filepath.Join(t.TempDir(), "cluster.yaml")
	for _, args := range [][]string{
		{"init", "--role", "entry"}, {"spec", "init-template", "--output", file},
		{"apply", "--file", file, "--wait", "--timeout", "3s"},
	} {
		if _, err := runMeshCapture(t, rt, "", args...); err != nil {
			t.Fatal(err)
		}
	}
	metaPath := filepath.Join(rt.meshDir(), "subscriptions", "meta.json")
	before, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"sub", "test"}, {"sub", "sync"}, {"sub", "sync", "--apply", "--force"}} {
		for name, reason := range map[string]string{"missing": "不存在", "daily-main": "已停用", "": "非空"} {
			out, err := runMeshCapture(t, rt, "", append(slices.Clone(args), "--subscription", name, "--json")...)
			if err == nil || !strings.Contains(err.Error(), reason) || strings.Contains(out, `"applied": true`) || strings.Contains(out, `"ok": true`) {
				t.Fatalf("bad subscription %q was not rejected by %v: %v", name, args, err)
			}
			if name != "" && (!json.Valid([]byte(out)) || !strings.Contains(out, `"ok": false`)) {
				t.Fatal("selection failure missing JSON status")
			}
		}
	}
	after, err := os.ReadFile(metaPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("invalid selection changed metadata")
	}
	if out, err := runMeshCapture(t, rt, "", "sub", "sync", "--subscription", "direct-nodes", "--json"); err != nil || !strings.Contains(out, "direct-nodes") || strings.Contains(out, "daily-main") {
		t.Fatal("explicit enabled subscription was not selected")
	}
	if out, err := runMeshCapture(t, rt, "", "metrics"); err != nil || !strings.Contains(out, `xrayctl_mesh_node_phase{node="HK01",phase="Converged"} 1`) || strings.Contains(out, "daily-main") || strings.Contains(out, "203.0.113.") || strings.Contains(out, "vless://") {
		t.Fatalf("incorrect metrics for one local subscription: %v", err)
	}
	for _, listen := range []string{"0.0.0.0:9108", "[::]:9108", "localhost:9108", "127.0.0.1:22"} {
		if _, err := metricsAddress(listen); err == nil {
			t.Fatal("unexpected listen address accepted")
		}
	}
	if _, err := metricsAddress("127.0.0.1:9108"); err != nil {
		t.Fatal(err)
	}
	handler := rt.metricsHandler()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "version=0.0.4") || !strings.Contains(rec.Body.String(), "xrayctl_mesh_alerts 0\n") {
		t.Fatal("invalid metrics scrape")
	}
	var buf bytes.Buffer
	rt.stdout = &buf
	if err := rt.dashboard(false, time.Second); err != nil || strings.Contains(buf.String(), "\x1b") || !strings.Contains(buf.String(), "Subscriptions 1/1 synced") {
		t.Fatalf("non-terminal dashboard: %v", err)
	}
	v, err := rt.observeCluster()
	if err != nil {
		t.Fatal(err)
	}
	var d dashboardState
	d.key('\n', 1)
	if !strings.Contains(d.render(v, nil, 85, 24), "LeaseHealthy") {
		t.Fatal("node details missing")
	}
	d.key('e', 1)
	if !strings.Contains(d.render(v, []mesh.Event{{Type: "SpecApplied"}}, 85, 24), "SpecApplied") || !d.key('q', 1) {
		t.Fatal("event page or quit failed")
	}
	v.Nodes[0].Software = mesh.SoftwareVersion{}
	v.Nodes[0].Phase = mesh.PhaseOffline
	buf.Reset()
	if err = v.writeVersions(&buf, true); err != nil || !strings.Contains(buf.String(), `"version": "unknown"`) || !strings.Contains(buf.String(), `"offline"`) {
		t.Fatal("old offline worker was misclassified")
	}
	if err = os.WriteFile(metaPath, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := runMeshCapture(t, rt, "", "alerts", "--json"); err == nil || !strings.Contains(out, "metadata_invalid") {
		t.Fatal("metadata corruption did not trigger an alert")
	}
	if err = os.WriteFile(filepath.Join(rt.meshDir(), "spec.pending"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != 503 || strings.Contains(rec.Body.String(), rt.meshDir()) {
		t.Fatal("partial commit exposed a snapshot or local path")
	}
}

func TestMeshSpecHistoryAndRecovery(t *testing.T) {
	rt, svc, fw := newMockMeshRuntime(t, "203.0.113.10", "HK")
	run := func(args ...string) string {
		t.Helper()
		out, err := runMeshCapture(t, rt, "", args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out
	}
	dir := rt.meshDir()
	file := filepath.Join(t.TempDir(), "fresh", "cluster.yaml")
	save := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run("spec", "init-template", "--output", file)
	if _, err := runMeshCapture(t, rt, "", "spec", "init-template", "--secret", "--output", file); err == nil {
		t.Fatal("template initialization overwrote an existing file")
	}
	nodes := filepath.Join(t.TempDir(), "nodes.yaml")
	save(nodes, "nodes: [{name: HK01, role: entry}]")
	offline := rt
	offline.skipPlatform = false
	if out, err := runMeshCapture(t, offline, "", "validate", "--file", file, "--nodes", nodes, "--json"); err != nil || !strings.Contains(out, `"desired": 1`) {
		t.Fatalf("offline simulation: %v", err)
	}
	save(nodes, "nodes: [{name: TW01, role: exit}]")
	for _, out := range []string{run("validate", "--file", file, "--nodes", nodes), run("validate", "--file", file, "--nodes", nodes, "--json")} {
		if !strings.Contains(out, "订阅 direct-nodes 未匹配线路") || strings.Count(out, "未匹配线路") != 1 {
			t.Fatal("missing or spurious no-match warning")
		}
	}
	compact := "apiVersion: xrayctl/v1\nkind: ClusterSpec\nsubscriptions:\n- name: sample\n  routes:\n  - kind: direct\n    entry: {protocol: vless, tags: [" + strings.Repeat("x", mesh.MaxClusterYAMLSize-256) + "]}\n"
	if _, err := mesh.ParseClusterSpec([]byte(compact)); err != nil {
		t.Fatalf("compact source must fit the input limits: %v", err)
	}
	large := filepath.Join(t.TempDir(), "large.yaml")
	save(large, compact)
	if _, err := runMeshCapture(t, rt, "", "validate", "--file", large); err == nil || !strings.Contains(err.Error(), "回滚校验") {
		t.Fatal("accepted a declaration that cannot be rolled back")
	}
	save(nodes, "nodes: [{name: HK01, role: entry}, {name: HK01, role: exit}]")
	for _, args := range [][]string{
		{"validate", "--file", file, "--nodes", nodes}, {"diff", "--from", "1"},
		{"diff", "--from", "1", "--to", "2", "--file", file}, {"rollback", "--revision", "0"},
		{"rollback", "--revision", "1", "--dry-run", "--apply"}, {"rollback", "--revision", "1", "--wait"},
		{"apply", "--file", file, "--timeout", "2m"}, {"apply", "--file", file, "--dry-run", "--wait"},
	} {
		if _, err := runMeshCapture(t, rt, "", args...); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	run("init", "--role", "entry")
	if out := run("diff", "--file", file, "--json"); !strings.Contains(out, `"to_revision": 1`) || strings.Contains(out, "credentialsFile") || strings.Contains(out, "control_uuid") {
		t.Fatal("unsafe or incorrect preview")
	}
	run("apply", "--file", file, "--dry-run")
	for _, name := range []string{"cluster.yaml", specHistoryDir, "spec.pending", "spec.lock"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("preview created %s", name)
		}
	}
	// Import a v1.6 declaration without minting a second revision.
	save(filepath.Join(dir, "cluster.yaml"), mesh.ClusterExampleYAML)
	if !strings.Contains(run("history", "--json"), `"untracked": true`) {
		t.Fatal("expected untracked declaration")
	}
	if out := run("diff", "--file", file, "--json"); !strings.Contains(out, `"spec_changed": false`) || !strings.Contains(out, "target_drift") || !strings.Contains(out, `"changed_nodes": 1`) {
		t.Fatal("identical YAML hid a different persisted node target")
	}
	var first specApplyResult
	if err := json.Unmarshal([]byte(run("apply", "--file", file, "--wait", "--timeout", "3s", "--json")), &first); err != nil || !first.ClusterConverged {
		t.Fatalf("initial apply did not converge: %v", err)
	}
	checkRepair := func(restarts int) {
		t.Helper()
		starts := svc.starts
		var got specApplyResult
		err := json.Unmarshal([]byte(run("apply", "--file", file, "--wait", "--timeout", "3s", "--json")), &got)
		if err != nil || !got.ClusterConverged || !got.ServiceHealthy || got.Action != "reconcile" || got.Gen != first.Gen || got.Revision != first.Revision || svc.starts != starts+restarts {
			t.Fatalf("unexpected repair: err=%v action=%s gen=%d rev=%d restarts=%d", err, got.Action, got.Gen, got.Revision, svc.starts-starts)
		}
	}
	clear(fw.rules)
	checkRepair(0)
	if len(fw.rules) != 2 {
		t.Fatal("missing runtime or permanent firewall rule")
	}
	svc.active, svc.enabled = false, false
	checkRepair(1)
	svc.port = 0
	checkRepair(1)
	zones := fw.zones
	fw.zones = ""
	out, applyErr := runMeshCapture(t, rt, "", "apply", "--file", file, "--wait", "--timeout", "3s", "--json")
	var failed specApplyResult
	if applyErr == nil || json.Unmarshal([]byte(out), &failed) != nil || failed.ServiceHealthy || failed.ClusterConverged || failed.LocalSync.Phase != mesh.PhaseFailed {
		t.Fatal("unrecoverable runtime drift reported as healthy")
	}
	if status, err := mesh.LoadAgentStatus(dir); err != nil || len(status.PublishedRoutes) != 0 || status.SyncPhase != mesh.PhaseFailed {
		t.Fatal("unhealthy routes were still advertised")
	}
	fw.zones = zones
	save(file, "# comment\n"+strings.Replace(mesh.ClusterExampleYAML, "protocol: vless", "protocol: VLESS", 1))
	if out := run("diff", "--file", file, "--json"); !strings.Contains(out, `"spec_changed": false`) {
		t.Fatal("semantic no-op reported as a change")
	}
	run("apply", "--file", file)
	next := strings.Replace(mesh.ClusterExampleYAML, "HK: entry", "HK: relay", 1)
	save(file, next)
	if out := run("diff", "--file", file, "--json"); !strings.Contains(out, "nodes.roleByRegion") || !strings.Contains(out, `"estimated_reloads": 0`) {
		t.Fatal("missing declaration-only change")
	}
	run("apply", "--file", file)
	if out := run("diff", "--from", "1", "--to", "2", "--json"); !strings.Contains(out, "nodes.roleByRegion") {
		t.Fatal("incorrect historical diff")
	}
	run("rollback", "--revision", "1")
	run("rollback", "--revision", "1", "--dry-run", "--json")
	if out := run("history", "--json"); !strings.Contains(out, `"current_revision": 2`) {
		t.Fatal("preview changed history")
	}
	run("rollback", "--revision", "1", "--apply", "--wait", "--timeout", "3s")
	trust, err := controlTrust(dir)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := listSpecHistory(dir, trust.ClusterID)
	if err != nil || len(rows) != 3 || rows[0].RollbackFrom != 1 || rows[2].Action != "import" {
		t.Fatalf("history: %+v %v", rows, err)
	}
	// Crash before replacing the YAML, then after replacing it.
	target, err := mesh.ParseClusterSpec([]byte(next))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := previewSpec(dir, trust, target)
	if err != nil {
		t.Fatal(err)
	}
	if err = plan.next.seal("apply", 0, plan.base.Digest); err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(dir, "spec.pending")
	for _, committed := range []bool{false, true} {
		save(pending, string(asJSON(plan.next)))
		if committed {
			save(filepath.Join(dir, "cluster.yaml"), next)
		}
		if _, err := mesh.NewControlPlaneServer(dir, nil); err == nil {
			t.Fatal("accepted partial commit")
		}
		unlock, err := rt.lockControlMutation()
		if err != nil {
			t.Fatal(err)
		}
		unlock()
		head, err := latestRevision(dir, trust.ClusterID)
		if err != nil || (head.Revision == 4) != committed {
			t.Fatalf("incomplete recovery: %v", err)
		}
	}
	if _, err = rt.waitForRevision(1, time.Second, 3, plan.base.Digest); err == nil || !strings.Contains(err.Error(), "superseded") {
		t.Fatal("superseded revision reported success")
	}
	save(filepath.Join(dir, specHistoryDir, "1.json"), "{}")
	if _, err := runMeshCapture(t, rt, "", "rollback", "--revision", "1", "--apply"); err == nil {
		t.Fatal("corrupt history accepted")
	}
}

func TestMeshCompletion3LevelAndDynamic(t *testing.T) {
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.10", "HK")
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cpRT.meshDir(), "cluster.yaml"), []byte(mesh.ClusterExampleYAML), 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := runMeshCapture(t, cpRT, "", "token", "create", "--role", "auto"); err != nil {
		t.Fatal(err)
	}

	env := completionEnv{statePath: cpRT.statePath, checkRoot: false}

	// 2-level mesh subcommands.
	items, _ := completeWithEnv([]string{"--", "mesh", ""}, env)
	vals := itemValues(items)
	for _, want := range []string{"init", "token", "join", "leave", "apply", "validate", "history", "diff", "rollback", "spec", "rollout", "nodes", "node", "events", "status", "policy", "sub", "rotate-exit", "revoke"} {
		if !slices.Contains(vals, want) {
			t.Fatalf("mesh completion missing %s: got %v", want, vals)
		}
	}
	// Hidden _agent / _issuer must NOT appear in completions.
	if slices.Contains(vals, "_agent") || slices.Contains(vals, "_issuer") {
		t.Fatalf("hidden mesh internal commands leaked into completions: %v", vals)
	}

	// 3-level subcommands: mesh token <create|list|revoke>, upstream policy <show|set>.
	items, _ = completeWithEnv([]string{"--", "mesh", "token", ""}, env)
	if got := itemValues(items); !slices.Equal(got, []string{"create", "list", "revoke"}) {
		t.Fatalf("mesh token subcommands got %v", got)
	}
	items, _ = completeWithEnv([]string{"--", "upstream", "policy", ""}, env)
	if got := itemValues(items); !slices.Equal(got, []string{"show", "set"}) {
		t.Fatalf("upstream policy subcommands got %v", got)
	}

	// Dynamic completions: mesh-node, mesh-sub, mesh-token.
	items, _ = completeWithEnv([]string{"--", "mesh", "node", "describe", "--node", ""}, env)
	if got := itemValues(items); !slices.Equal(got, []string{"HK01"}) {
		t.Fatalf("dynamic mesh-node completion got %v", got)
	}
	items, _ = completeWithEnv([]string{"--", "export", "--cluster", "--subscription", ""}, env)
	if got := itemValues(items); !slices.Contains(got, "daily-main") || !slices.Contains(got, "emergency-hy2") {
		t.Fatalf("dynamic mesh-sub completion got %v", got)
	}
	items, _ = completeWithEnv([]string{"--", "mesh", "token", "revoke", "--id", ""}, env)
	if len(items) != 1 || len(items[0].Value) < 4 {
		t.Fatalf("dynamic mesh-token completion got %v", items)
	}
}

func TestMeshEdgeCasesPreflightIsolationUDPFallbackClearAndRollback(t *testing.T) {
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.10", "HK")
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry"); err != nil {
		t.Fatal(err)
	}
	id, err := mesh.LoadAgentIdentity(cpRT.meshDir())
	if err != nil {
		t.Fatal(err)
	}

	// 1. UDP port conflict fallback: occupy the VLESS port's UDP socket locally, then ask Spec to enable Hy2 with portMode=same!
	s0, _ := load(cpRT.statePath)
	curNode, _ := readNode(filepath.Dir(cpRT.statePath), s0.Revision)
	blocker, err := net.ListenUDP("udp4", &net.UDPAddr{Port: curNode.Port})
	if err != nil {
		t.Fatalf("could not bind blocker UDP port %d: %v", curNode.Port, err)
	}
	defer blocker.Close()

	// Also inject 1 bad Hy2 peer + 1 healthy VLESS peer to verify isolated preflight (bad peer does NOT block good peer!).
	cpRT.dep.prepareVerify = mockVerification(func(_ context.Context, n node) error {
		if n.remote != nil && n.remote.Name == "JP01-H" {
			return fmt.Errorf("simulated cloud SG UDP blocked")
		}
		return nil
	})
	spec := mesh.NodeSpec{
		ClusterID:  id.ClusterID,
		NodeID:     id.NodeID,
		NodeName:   id.NodeName,
		Role:       mesh.RoleEntry,
		DesiredGen: 2,
		Hy2: mesh.DesiredHy2{
			Enabled:       true,
			PortMode:      "same",
			FallbackRange: "49152-65535",
			CertMode:      "self-signed",
			AutoRenewDays: 30,
		},
		AllowDirect: true,
		Upstreams: []mesh.DesiredUpstream{
			{
				Name: "TW01", PeerID: "peer-tw01", PeerName: "TW01", Protocol: mesh.ProtoVLESS,
				Endpoint: mesh.ExitEndpoint{Protocol: mesh.ProtoVLESS, Host: "203.0.113.21", Port: 54433, SNI: "tw.example.com", UUID: "11111111-1111-4111-8111-111111111111", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "0102030405060708"},
			},
			{
				Name: "JP01-H", PeerID: "peer-jp01", PeerName: "JP01", Protocol: mesh.ProtoHy2,
				Endpoint: mesh.ExitEndpoint{Protocol: mesh.ProtoHy2, Host: "203.0.113.22", Port: 54433, SNI: "203.0.113.22", Auth: "jp-hy2-secret", Pin: strings.Repeat("c", 64)},
			},
		},
		Maintenance: mesh.DefaultMaintenanceConfig(),
	}
	spec.DesiredHash = spec.ComputeHash()
	keys, err := mesh.LoadControlKeys(cpRT.meshDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := mesh.SignNodeSpec(&spec, keys.SpecCert, keys.SpecKey); err != nil {
		t.Fatal(err)
	}
	_ = mesh.SaveAgentSpec(cpRT.meshDir(), spec)

	syncRes, err := cpRT.dep.reconcileMeshNode(cpRT.statePath, true, true, cpRT.subClient)
	if err != nil {
		t.Fatalf("reconcile with isolated bad peer + UDP fallback should succeed: %v", err)
	}
	if syncRes.Hy2FallbackPort == 0 || syncRes.Hy2FallbackPort == curNode.Port {
		t.Fatalf("expected Hy2 UDP port fallback != %d, got %d", curNode.Port, syncRes.Hy2FallbackPort)
	}
	if !slices.Contains(syncRes.IsolatedPeers, "JP01-H") || syncRes.Phase != mesh.PhaseDegraded {
		t.Fatalf("expected JP01-H isolated & Degraded phase, got %+v", syncRes)
	}
	// Verify TW01 (healthy) WAS mounted while JP01-H was isolated, and upstream list --json includes source/peer_id/peer_status!
	var upListBuf bytes.Buffer
	if err := showInventory(cpRT.statePath, "upstream list", true, &upListBuf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(upListBuf.String(), `"source": "mesh"`) || !strings.Contains(upListBuf.String(), `"peer_id": "peer-tw01"`) || !strings.Contains(upListBuf.String(), `"peer_status"`) {
		t.Fatalf("upstream list JSON missing mesh fields: %s", upListBuf.String())
	}

	// 2. Add a static upstream alongside mesh upstream TW01; default `upstream clear` removes ONLY static, keeping mesh TW01!
	staticFile := filepath.Join(t.TempDir(), "socks.uri")
	if err := os.WriteFile(staticFile, []byte("socks5://198.51.100.5:1080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	deployForTest(t, cpRT.dep, request{options: options{path: cpRT.statePath}, edit: "upstream add", upstreamName: "WARP", upstreamFile: staticFile})
	afterClear := deployForTest(t, cpRT.dep, request{options: options{path: cpRT.statePath}, edit: "upstream clear"})
	if len(afterClear.Upstreams) != 1 || afterClear.Upstreams[0].Name != "TW01" || !afterClear.Upstreams[0].isManaged() {
		t.Fatalf("default upstream clear should preserve mesh upstream TW01, got %+v", afterClear.Upstreams)
	}
	// Verify local tag change auto-refreshes agent/status.json!
	deployForTest(t, cpRT.dep, request{options: options{path: cpRT.statePath}, edit: "tag add", tags: []string{"residential"}})
	refreshedSt, _ := mesh.LoadAgentStatus(cpRT.meshDir())
	if !slices.Contains(refreshedSt.Tags, "residential") {
		t.Fatalf("tag add did not auto-refresh agent/status.json: %+v", refreshedSt.Tags)
	}

	// 3. Sync rollback preserves old AppliedGen and records SyncPhase=Failed!
	cpRT.dep.prepareVerify = mockVerification(func(context.Context, node) error {
		return fmt.Errorf("injected verification failure")
	})
	badSpec := spec
	badSpec.DesiredGen = 9
	badSpec.AllowDirect = false
	badSpec.DesiredHash = badSpec.ComputeHash()
	if err := mesh.SignNodeSpec(&badSpec, keys.SpecCert, keys.SpecKey); err != nil {
		t.Fatal(err)
	}
	_ = mesh.SaveAgentSpec(cpRT.meshDir(), badSpec)
	failRes, err := cpRT.dep.reconcileMeshNode(cpRT.statePath, true, true, cpRT.subClient)
	if err == nil || failRes.Phase != mesh.PhaseFailed {
		t.Fatalf("expected reconcile rollback & Failed phase, got res=%+v err=%v", failRes, err)
	}
	failedSt, _ := mesh.LoadAgentStatus(cpRT.meshDir())
	if failedSt.AppliedGen != 2 || failedSt.SyncPhase != mesh.PhaseFailed {
		t.Fatalf("failed reconcile must NOT advance AppliedGen (got %d, phase=%s)", failedSt.AppliedGen, failedSt.SyncPhase)
	}

	// 4. upstream clear --include-managed clears everything!
	cpRT.dep.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	allCleared := deployForTest(t, cpRT.dep, request{options: options{path: cpRT.statePath}, edit: "upstream clear", includeManaged: true})
	if len(allCleared.Upstreams) != 0 {
		t.Fatalf("upstream clear --include-managed should remove all upstreams, got %+v", allCleared.Upstreams)
	}
}

func TestRealXrayControlOverRealityFullBootstrapAndHeartbeat(t *testing.T) {
	exe := os.Getenv("XRAY_TEST_EXE")
	if exe == "" {
		t.Skip("set XRAY_TEST_EXE for real Xray Control-over-REALITY E2E test")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start real TLS fallback target for REALITY.
	fb := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	fb.EnableHTTP2 = true
	fb.Config.ErrorLog = log.New(io.Discard, "", 0)
	fb.StartTLS()
	defer fb.Close()

	// Generate CA + ControlPlaneServer on a real loopback port.
	cpMeshDir := t.TempDir()
	ca, err := mesh.GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	_ = mesh.WriteFileAtomic(filepath.Join(cpMeshDir, "ca.key.json"), mesh.MarshalPrettyJSON(ca), 0600)
	if err := mesh.InitRevokedStore(filepath.Join(cpMeshDir, "revoked.json")); err != nil {
		t.Fatal(err)
	}
	srvCert, srvKey, err := mesh.IssueServerCertificate(ca)
	if err != nil {
		t.Fatal(err)
	}
	var tstore mesh.TokenStore
	plainTok, _, err := tstore.CreateToken([]string{mesh.RoleExit}, "", time.Hour, 1, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	_ = mesh.SaveTokenStore(filepath.Join(cpMeshDir, "tokens.json"), tstore)

	if err := mesh.SaveRootTrust(cpMeshDir, mesh.RootTrust{ClusterID: ca.ClusterID, NodeID: "node-cp", NodeName: "HK01", IsControlPlane: true, CACertPEM: ca.CertPEM, ControlKeysReady: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := mesh.InitControlKeys(cpMeshDir, ca); err != nil {
		t.Fatal(err)
	}
	cpSrv, err := mesh.NewControlPlaneServer(cpMeshDir, &mesh.RootIssuer{MeshDir: cpMeshDir})
	if err != nil {
		t.Fatal(err)
	}
	_ = cpSrv.InitState(mesh.ClusterState{ClusterID: ca.ClusterID, NextSeq: map[string]int{}, UsedNames: map[string]bool{}, Nodes: map[string]mesh.ClusterNodeRecord{}})

	ctrlPort := tcpPort(t)
	ln, err := mesh.ListenAndServeControlPlane(ctx, ctrlPort, srvCert, srvKey, ca.CertPEM, cpSrv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Start real Xray-core v26.11.9 server exposing Control-over-REALITY -> 127.0.0.1:ctrlPort.
	cpNode := testNode(t)
	cpNode.Host = "127.0.0.1"
	cpNode.Port = tcpPort(t)
	cpNode.SNI = "example.com"
	cpNode.Mesh = &meshNodeConfig{
		ClusterID:   ca.ClusterID,
		NodeID:      "cp00112233445566",
		NodeName:    "HK01",
		ControlPort: ctrlPort,
		ControlUUID: "77777777-7777-4777-8777-777777777777",
	}
	if err := cpNode.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}
	b, err := cpNode.render()
	if err != nil {
		t.Fatal(err)
	}
	var srvCfg object
	if err := json.Unmarshal(b.server, &srvCfg); err != nil {
		t.Fatal(err)
	}
	for _, v := range srvCfg["inbounds"].([]any) {
		v.(object)["listen"] = "127.0.0.1"
	}
	srvCfg["inbounds"].([]any)[0].(object)["streamSettings"].(object)["realitySettings"].(object)["target"] = fb.Listener.Addr().String()
	runTestCore(t, exe, srvCfg, cpNode.Port)

	// Member node connects EXCLUSIVELY via startRealityTunnel (real Xray-core client over REALITY)!
	pubKey, _ := cpNode.publicKey()
	ep := mesh.ControlPlaneEndpoint{
		Host:        "127.0.0.1",
		Port:        cpNode.Port,
		SNI:         cpNode.SNI,
		PublicKey:   pubKey,
		ShortID:     cpNode.ShortID,
		ControlUUID: cpNode.Mesh.ControlUUID,
		CACertHash:  ca.CACertHash,
	}
	tunnel, err := startRealityTunnel(ctx, exe, ep)
	if err != nil {
		t.Fatalf("startRealityTunnel failed: %v", err)
	}
	defer tunnel.Close()

	// 1. TLS Bootstrapping over real Control-over-REALITY!
	bootClient, err := mesh.NewBootstrapClient(ca.CACertHash, tunnel.DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer bootClient.Close()
	_, priv, keyPEM, nodeID, _ := mesh.GenerateNodeKeyPair()
	csr, _ := mesh.CreateNodeCSR(priv, nodeID, "", mesh.RoleExit)
	bootResp, err := bootClient.Bootstrap(ctx, mesh.BootstrapRequest{
		Token: plainTok, CSRPEM: csr, RequestedRole: mesh.RoleExit, Region: "TW",
		Host: "203.0.113.55", Port: 54433, SNI: "tw.example.com",
	})
	if err != nil || bootResp.NodeName != "TW01" {
		t.Fatalf("real Control-over-REALITY bootstrap failed: %+v (%v)", bootResp, err)
	}

	// 2. Authenticated mTLS heartbeat over the exact same real Control-over-REALITY tunnel!
	mClient, err := mesh.NewMTLSClient(bootResp.ClientCertPEM, keyPEM, bootResp.CACertPEM, tunnel.DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer mClient.Close()
	hbResp, err := mClient.Heartbeat(ctx, mesh.HeartbeatRequest{
		Status: mesh.NodeStatus{NodeID: bootResp.NodeID, NodeName: bootResp.NodeName, Role: bootResp.Role, SyncPhase: mesh.PhaseConverged},
	})
	if err != nil || hbResp.Spec.NodeName != "TW01" {
		t.Fatalf("real Control-over-REALITY mTLS heartbeat failed: %+v (%v)", hbResp, err)
	}
}

func TestAutoDetectPublicIPv4AndControlPlaneDirectPublicIP(t *testing.T) {
	// 1. Node deployment without --host auto-detects external public IPv4.
	d, r, _, _ := setup(t)
	d.detectPublicIP = func(context.Context) (string, error) { return "198.51.100.77", nil }
	r.host = ""
	r.tags = []string{"TW"}
	n := deployForTest(t, d, r)
	if n.Host != "198.51.100.77" {
		t.Fatalf("expected auto-detected public IPv4 198.51.100.77, got %q", n.Host)
	}

	// 2. Control plane deployed with a domain name still advertises its direct public IPv4 in mesh init & join token!
	cpRT, _, _ := newMockMeshRuntime(t, "hk.example.com", "HK")
	cpRT.detectPublicIP = func(context.Context) (string, error) { return "203.0.113.99", nil }

	initOut, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry", "--json")
	if err != nil || !strings.Contains(initOut, `"control_host": "203.0.113.99"`) {
		t.Fatalf("mesh init did not use control plane public IPv4: err=%v out=%s", err, initOut)
	}

	tokJSON, err := runMeshCapture(t, cpRT, "", "token", "create", "--role", "auto", "--json")
	if err != nil {
		t.Fatalf("token create failed: %v", err)
	}
	var tokResp struct {
		JoinToken   string `json:"join_token"`
		JoinCommand string `json:"join_command"`
	}
	if err := json.Unmarshal([]byte(tokJSON), &tokResp); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(tokResp.JoinCommand, "sudo") || !strings.HasPrefix(tokResp.JoinCommand, "xrayctl mesh join --token-stdin") {
		t.Fatalf("join command must not include sudo: %q", tokResp.JoinCommand)
	}
	payload, err := mesh.DecodeJoinToken(tokResp.JoinToken)
	if err != nil {
		t.Fatal(err)
	}
	host, _, err := net.SplitHostPort(payload.Endpoint)
	if err != nil || host != "203.0.113.99" {
		t.Fatalf("join token control plane endpoint must use public IPv4 203.0.113.99, got %q", payload.Endpoint)
	}

	// 3. Existing control plane that previously stored a domain name upgrades to public IPv4 on token create.
	id, err := mesh.LoadAgentIdentity(cpRT.meshDir())
	if err != nil {
		t.Fatal(err)
	}
	id.ControlPlanes[0].Host = "legacy.example.com"
	if err := mesh.SaveAgentIdentity(cpRT.meshDir(), id); err != nil {
		t.Fatal(err)
	}
	cpRT.detectPublicIP = func(context.Context) (string, error) { return "198.51.100.200", nil }
	tokJSON2, err := runMeshCapture(t, cpRT, "", "token", "create", "--role", "exit", "--json")
	if err != nil {
		t.Fatalf("second token create failed: %v", err)
	}
	if err := json.Unmarshal([]byte(tokJSON2), &tokResp); err != nil {
		t.Fatal(err)
	}
	payload2, err := mesh.DecodeJoinToken(tokResp.JoinToken)
	if err != nil {
		t.Fatal(err)
	}
	if host2, _, _ := net.SplitHostPort(payload2.Endpoint); host2 != "198.51.100.200" {
		t.Fatalf("expected token create to upgrade legacy domain endpoint to public IPv4 198.51.100.200, got %q", payload2.Endpoint)
	}
}

func TestMeshNodeKickPruneAndPublicIPReporting(t *testing.T) {
	cpRT, _, _ := newMockMeshRuntime(t, "198.51.100.10", "HK")
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry", "--json"); err != nil {
		t.Fatalf("mesh init failed: %v", err)
	}

	// Add two member records (US01 Ready, US02 Removed/Offline) into cluster state.
	cpSrv, err := mesh.NewControlPlaneServer(cpRT.meshDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	st := cpSrv.StateSnapshot()
	now := time.Now().UTC()
	st.UsedNames["US01"] = true
	st.UsedNames["US02"] = true
	st.Nodes["us01-node-id"] = mesh.ClusterNodeRecord{
		NodeID: "us01-node-id", NodeName: "US01", Region: "US", Role: mesh.RoleExit,
		LeaseState: mesh.LeaseReady, JoinedAt: now, LastHeartbeat: now,
		Status: mesh.NodeStatus{NodeID: "us01-node-id", NodeName: "US01", Region: "US", Role: mesh.RoleExit, Host: "203.0.113.51", Port: 54433, SyncPhase: mesh.PhaseConverged},
	}
	st.Nodes["us02-node-id"] = mesh.ClusterNodeRecord{
		NodeID: "us02-node-id", NodeName: "US02", Region: "US", Role: mesh.RoleExit,
		LeaseState: mesh.LeaseRemoved, JoinedAt: now, LastHeartbeat: now.Add(-time.Hour), OfflineSince: now.Add(-time.Hour),
		Status: mesh.NodeStatus{NodeID: "us02-node-id", NodeName: "US02", Region: "US", Role: mesh.RoleExit, Host: "203.0.113.52", Port: 54433, SyncPhase: mesh.PhaseOffline},
	}
	if err := cpSrv.InitState(st); err != nil {
		t.Fatal(err)
	}

	var report bytes.Buffer
	var diagnosis clusterDoctorReport
	if err := runClusterDoctor(cpRT.statePath, true, &report); err != nil || json.Unmarshal(report.Bytes(), &diagnosis) != nil || diagnosis.Rollout.TotalNodes != 2 || diagnosis.Rollout.OfflineCnt != 0 {
		t.Fatalf("retired node must not block cluster doctor: %v", err)
	}

	// 1. mesh nodes, rollout status, and node describe all include public IPv4!
	nodesOut, err := runMeshCapture(t, cpRT, "", "nodes")
	if err != nil || !strings.Contains(nodesOut, "198.51.100.10") || !strings.Contains(nodesOut, "203.0.113.51") || !strings.Contains(nodesOut, "203.0.113.52") {
		t.Fatalf("mesh nodes must show public IPs:\n%s (err=%v)", nodesOut, err)
	}
	rolloutOut, err := runMeshCapture(t, cpRT, "", "rollout", "status")
	if err != nil || !strings.Contains(rolloutOut, "198.51.100.10") || !strings.Contains(rolloutOut, "203.0.113.51") {
		t.Fatalf("mesh rollout status must show public IPs:\n%s (err=%v)", rolloutOut, err)
	}
	descOut, err := runMeshCapture(t, cpRT, "", "node", "describe", "US01")
	if err != nil || !strings.Contains(descOut, "203.0.113.51:54433") {
		t.Fatalf("mesh node describe must show public IP:\n%s (err=%v)", descOut, err)
	}

	// 2. mesh node kick preview (default dry-run) prints public IP and preserves node.
	kickPreview, err := runMeshCapture(t, cpRT, "", "node", "kick", "US01")
	if err != nil || !strings.Contains(kickPreview, "203.0.113.51") || !strings.Contains(kickPreview, "--apply") {
		t.Fatalf("mesh node kick preview unexpected:\n%s (err=%v)", kickPreview, err)
	}
	if cpSrv2, _ := mesh.NewControlPlaneServer(cpRT.meshDir(), nil); len(cpSrv2.StateSnapshot().Nodes) != 3 {
		t.Fatal("dry-run kick must not remove node")
	}

	// 3. mesh kick US01 --apply (shortcut alias + positional arg) revokes & deletes US01 and reports IPs.
	kickOut, err := runMeshCapture(t, cpRT, "", "kick", "US01", "--apply")
	if err != nil || !strings.Contains(kickOut, "203.0.113.51") || !strings.Contains(kickOut, "198.51.100.10") {
		t.Fatalf("mesh kick --apply failed or missing public IPs:\n%s (err=%v)", kickOut, err)
	}
	if strings.Contains(kickOut, "US01   203.0.113.51") {
		t.Fatalf("kicked node US01 should no longer appear in remaining rollout:\n%s", kickOut)
	}

	// 4. mesh node prune --apply pauses xrayctl-mesh.service before mutating cluster_state.json
	//    and restarts it afterward so an older running daemon can never resurrect pruned nodes!
	var ctlCalls []string
	var prunedBeforeStart bool
	cpRT.systemd.ctl = func(args ...string) (string, error) {
		call := strings.Join(args, " ")
		ctlCalls = append(ctlCalls, call)
		if call == "start "+meshAgentUnit {
			srvNow, err := mesh.NewControlPlaneServer(cpRT.meshDir(), nil)
			prunedBeforeStart = err == nil && len(srvNow.StateSnapshot().Nodes) == 1
		}
		return "", nil
	}
	// Clear ControlPort in mock identity so verifyControlPlaneListening doesn't wait 5s without a real daemon.
	idTmp, err := mesh.LoadAgentIdentity(cpRT.meshDir())
	if err != nil {
		t.Fatal(err)
	}
	idTmp.ControlPlanes[0].ControlPort = 0
	if err := mesh.SaveAgentIdentity(cpRT.meshDir(), idTmp); err != nil {
		t.Fatal(err)
	}
	pruneOut, err := runMeshCapture(t, cpRT, "", "node", "prune", "--apply")
	if err != nil || !strings.Contains(pruneOut, "US02") || !strings.Contains(pruneOut, "203.0.113.52") || !strings.Contains(pruneOut, "198.51.100.10") {
		t.Fatalf("mesh node prune --apply failed:\n%s (err=%v)", pruneOut, err)
	}
	if len(ctlCalls) < 2 || ctlCalls[0] != "stop "+meshAgentUnit || ctlCalls[len(ctlCalls)-1] != "start "+meshAgentUnit || !prunedBeforeStart {
		t.Fatalf("expected stop -> prune on disk -> start sequence, got calls=%v prunedBeforeStart=%v", ctlCalls, prunedBeforeStart)
	}
	if cpSrv3, _ := mesh.NewControlPlaneServer(cpRT.meshDir(), nil); len(cpSrv3.StateSnapshot().Nodes) != 1 {
		t.Fatalf("expected only control plane HK01 remaining after kick+prune, got %d", len(cpSrv3.StateSnapshot().Nodes))
	}
}
