package mesh

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestClusterSpecStrictValidation(t *testing.T) {
	duplicateRegion := strings.Replace(ClusterExampleYAML, "HK: entry", "HK: entry\n    hk: exit", 1)
	if _, err := ParseClusterSpec([]byte(duplicateRegion)); err == nil || !strings.Contains(err.Error(), "归一化后重复") {
		t.Fatalf("conflicting aliases must fail deterministically: %v", err)
	}

	// Unknown field must be rejected by KnownFields(true).
	badUnknown := strings.Replace(ClusterExampleYAML, "apiVersion: xrayctl/v1", "apiVersion: xrayctl/v1\nunknownTypoField: true", 1)
	if _, err := ParseClusterSpec([]byte(badUnknown)); err == nil {
		t.Fatal("unknown YAML field should have been rejected")
	}

	// Self-signed Hy2 entry with non-uri format (universal) must be rejected at compile time.
	unsafeHy2 := `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: bad-hy2
    format: universal
    routes:
      - kind: direct
        entry:
          regions: [HK]
          protocol: hy2
`
	if _, err := ParseClusterSpec([]byte(unsafeHy2)); err == nil || !strings.Contains(err.Error(), "pinSHA256") {
		t.Fatalf("unsafe self-signed Hy2 universal format must be rejected, got: %v", err)
	}

	// Same subscription with format: uri passes.
	safeHy2 := strings.Replace(unsafeHy2, "format: universal", "format: uri", 1)
	if _, err := ParseClusterSpec([]byte(safeHy2)); err != nil {
		t.Fatalf("valid Hy2 uri spec rejected: %v", err)
	}

	// Direct route with exit must fail.
	badDirect := `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: bad-direct
    routes:
      - kind: direct
        entry:
          protocol: vless
        exit:
          protocol: vless
`
	if _, err := ParseClusterSpec([]byte(badDirect)); err == nil {
		t.Fatal("direct route with exit must fail")
	}

	// HTTP Sub-Store URL must be rejected in production parser.
	badCreds := `
apiVersion: xrayctl/v1
kind: SubStoreCredentials
backends:
  default:
    backendUrl: http://sub.example.com/secret
`
	if _, err := ParseSubStoreCredentials([]byte(badCreds)); err == nil {
		t.Fatal("non-HTTPS Sub-Store URL must be rejected")
	}
}

func TestCompilerReverseDerivationAndSingleNode(t *testing.T) {
	spec, err := ParseClusterSpec([]byte(ClusterExampleYAML))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Single control-plane node (HK01) still gets direct route & stays usable!
	hk := ClusterNodeRecord{
		NodeID:         "aaaa1111bbbb2222",
		NodeName:       "HK01",
		Region:         "HK",
		Role:           RoleEntry,
		IsControlPlane: true,
		LeaseState:     LeaseReady,
		StateGen:       1,
		Status: NodeStatus{
			NodeID:   "aaaa1111bbbb2222",
			NodeName: "HK01",
			Region:   "HK",
			Role:     RoleEntry,
			Host:     "203.0.113.1",
			Port:     54433,
			SNI:      "hk.example.com",
		},
	}
	singleCompiled, err := Compile(spec, "cluster1", []ClusterNodeRecord{hk}, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	hkSpec := singleCompiled.NodeSpecs[hk.NodeID]
	if !hkSpec.AllowDirect || hkSpec.Hy2.Enabled || len(hkSpec.Upstreams) != 0 {
		t.Fatalf("unexpected single-node spec: %+v", hkSpec)
	}
	if len(singleCompiled.Subscriptions["direct-nodes"].DesiredRoutes) != 1 {
		t.Fatalf("expected 1 direct route for single control-plane node, got %+v", singleCompiled.Subscriptions["direct-nodes"].DesiredRoutes)
	}

	for i := 1; i < len(spec.Subscriptions); i++ {
		if spec.Subscriptions[i].IsEnabled() {
			t.Fatalf("unexpected enabled template subscription %q", spec.Subscriptions[i].Name)
		}
		spec.Subscriptions[i].Enabled = boolPtr(true)
	}

	// 2. Multi-node fleet: HK01 (entry), SG01 (entry), TW01 (exit), JP01 (exit), US01 (exit, residential).
	sg := ClusterNodeRecord{
		NodeID: "bbbb1111cccc2222", NodeName: "SG01", Region: "SG", Role: RoleEntry, LeaseState: LeaseReady, StateGen: 1,
		Status: NodeStatus{NodeID: "bbbb1111cccc2222", NodeName: "SG01", Region: "SG", Role: RoleEntry, Host: "203.0.113.2", Port: 54433, StaticUpstreams: []string{"US-WARP"}},
	}
	tw := ClusterNodeRecord{
		NodeID: "cccc1111dddd2222", NodeName: "TW01", Region: "TW", Role: RoleExit, LeaseState: LeaseReady, StateGen: 2,
		Status: NodeStatus{
			NodeID: "cccc1111dddd2222", NodeName: "TW01", Region: "TW", Role: RoleExit,
			ExitEndpoints: []ExitEndpoint{{Protocol: ProtoVLESS, Host: "203.0.113.3", Port: 54433, SNI: "tw.example.com", UUID: "11111111-1111-4111-8111-111111111111", PublicKey: "pub", ShortID: "0102030405060708"}},
		},
	}
	jp := ClusterNodeRecord{
		NodeID: "dddd1111eeee2222", NodeName: "JP01", Region: "JP", Role: RoleExit, LeaseState: LeaseReady, StateGen: 3,
		Status: NodeStatus{
			NodeID: "dddd1111eeee2222", NodeName: "JP01", Region: "JP", Role: RoleExit,
			ExitEndpoints: []ExitEndpoint{
				{Protocol: ProtoVLESS, Host: "203.0.113.4", Port: 54433, SNI: "jp.example.com", UUID: "22222222-2222-4222-8222-222222222222", PublicKey: "pub", ShortID: "0102030405060708"},
				{Protocol: ProtoHy2, Host: "203.0.113.4", Port: 54433, SNI: "203.0.113.4", Auth: "hy2secret", Pin: strings.Repeat("a", 64)},
			},
		},
	}
	us := ClusterNodeRecord{
		NodeID: "eeee1111ffff2222", NodeName: "US01", Region: "US", Tags: []string{"residential"}, Role: RoleExit, LeaseState: LeaseReady, StateGen: 4,
		Status: NodeStatus{
			NodeID: "eeee1111ffff2222", NodeName: "US01", Region: "US", Tags: []string{"residential"}, Role: RoleExit,
			ExitEndpoints: []ExitEndpoint{
				{Protocol: ProtoVLESS, Host: "203.0.113.5", Port: 54433, SNI: "us.example.com", UUID: "33333333-3333-4333-8333-333333333333", PublicKey: "pub", ShortID: "0102030405060708"},
				{Protocol: ProtoHy2, Host: "203.0.113.5", Port: 54433, SNI: "203.0.113.5", Auth: "hy2secret2", Pin: strings.Repeat("b", 64)},
			},
		},
	}
	compiled, err := Compile(spec, "cluster1", []ClusterNodeRecord{hk, sg, tw, jp, us}, nil, 5)
	if err != nil {
		t.Fatal(err)
	}

	// Verify reverse-derived Hy2:
	// emergency-hy2 references HK entry and JP, US exit with hy2 -> HK01, JP01, US01 get Hy2.Enabled=true;
	// SG01 and TW01 are NOT referenced with hy2 -> Hy2.Enabled=false!
	if !compiled.NodeSpecs[hk.NodeID].Hy2.Enabled {
		t.Fatal("HK01 should auto-derive Hy2")
	}
	if compiled.NodeSpecs[sg.NodeID].Hy2.Enabled {
		t.Fatal("SG01 should NOT derive Hy2")
	}
	if compiled.NodeSpecs[tw.NodeID].Hy2.Enabled {
		t.Fatal("TW01 should NOT derive Hy2")
	}
	if !compiled.NodeSpecs[jp.NodeID].Hy2.Enabled || !compiled.NodeSpecs[jp.NodeID].ExposeHy2Exit {
		t.Fatal("JP01 should auto-derive Hy2 exit")
	}
	if !compiled.NodeSpecs[us.NodeID].Hy2.Enabled || !compiled.NodeSpecs[us.NodeID].ExposeHy2Exit {
		t.Fatal("US01 should auto-derive Hy2 exit")
	}

	// Verify HK01 upstreams: JP01, JP01-H, TW01, US01, US01-H (VLESS never renamed when Hy2 added!).
	var hkUpNames []string
	for _, u := range compiled.NodeSpecs[hk.NodeID].Upstreams {
		hkUpNames = append(hkUpNames, u.Name)
	}
	wantHKUps := []string{"JP01", "JP01-H", "TW01", "US01", "US01-H"}
	if !slices.Equal(hkUpNames, wantHKUps) {
		t.Fatalf("HK01 upstreams got %v, want %v", hkUpNames, wantHKUps)
	}

	// Verify emergency-hy2 excluded (vless, vless) combo: 2 exits (JP01, US01) * 3 combos = 6 desired routes.
	if got := len(compiled.Subscriptions["emergency-hy2"].DesiredRoutes); got != 6 {
		t.Fatalf("emergency-hy2 desired routes got %d, want 6", got)
	}

	// Verify us-special has US01 direct + SG01->US01 + SG01->static:US-WARP = 3 routes.
	if got := len(compiled.Subscriptions["us-special"].DesiredRoutes); got != 3 {
		t.Fatalf("us-special desired routes got %d, want 3", got)
	}

	// Disabling emergency-hy2 must automatically turn off Hy2 across all nodes!
	for i := range spec.Subscriptions {
		if spec.Subscriptions[i].Name == "emergency-hy2" {
			f := false
			spec.Subscriptions[i].Enabled = &f
		}
	}
	compiled2, err := Compile(spec, "cluster1", []ClusterNodeRecord{hk, sg, tw, jp, us}, nil, 6)
	if err != nil {
		t.Fatal(err)
	}
	for id, ns := range compiled2.NodeSpecs {
		if ns.Hy2.Enabled {
			t.Fatalf("node %s should have auto-disabled Hy2 when emergency-hy2 disabled", id)
		}
	}
}

func TestDetectRelayCycles(t *testing.T) {
	edges := map[string][]string{
		"A": {"B"},
		"B": {"C"},
		"C": {"A"},
		"D": {"E"},
	}
	cycles := DetectRelayCycles(edges)
	if len(cycles) == 0 {
		t.Fatal("expected cycle A->B->C->A")
	}
	acyclic := map[string][]string{"HK01": {"TW01", "JP01"}, "SG01": {"US01"}}
	if got := DetectRelayCycles(acyclic); len(got) != 0 {
		t.Fatalf("unexpected cycle in DAG: %v", got)
	}
}

func TestReconcileStaticConflictTombstoneAndLastUpstreamGuard(t *testing.T) {
	now := time.Now().UTC()
	var tombstones TombstoneStore

	// Static upstream named TW01 exists on node; mesh also desires TW01 -> auto-rename to TW01-cccc.
	snap := LocalNodeSnapshot{
		NodeID:   "aaaa1111bbbb2222",
		NodeName: "HK01",
		Region:   "HK",
		Role:     RoleEntry,
		Port:     54433,
		Upstreams: []LocalUpstreamSnapshot{
			{Name: "TW01", Host: "198.51.100.1", Port: 1080, Protocol: ProtoSocks, Source: ""},
		},
		Links: map[string]TombstoneLink{},
	}
	spec := NodeSpec{
		NodeID:   snap.NodeID,
		NodeName: snap.NodeName,
		Role:     RoleEntry,
		Upstreams: []DesiredUpstream{
			{
				Name: "TW01", PeerID: "cccc1111dddd2222", PeerName: "TW01", Protocol: ProtoVLESS,
				Endpoint: ExitEndpoint{Protocol: ProtoVLESS, Host: "203.0.113.3", Port: 54433, SNI: "tw.example.com", UUID: "11111111-1111-4111-8111-111111111111", PublicKey: "pub", ShortID: "0102030405060708"},
			},
		},
		Maintenance: DefaultMaintenanceConfig(),
	}
	plan := PlanLocalReconcile(snap, spec, LocalPolicy{}, &tombstones, now)
	if len(plan.KeptStatic) != 1 || plan.KeptStatic[0].Name != "TW01" {
		t.Fatal("static upstream must be preserved untouched")
	}
	if len(plan.ManagedUpstreams) != 1 || plan.ManagedUpstreams[0].FinalName != "TW01-cccc" {
		t.Fatalf("expected conflict-resolved name TW01-cccc, got %+v", plan.ManagedUpstreams)
	}
	if !slices.Contains(plan.WarningReasons, "static_conflict_renamed") {
		t.Fatalf("expected static_conflict_renamed warning, got %v", plan.WarningReasons)
	}

	// Test last-upstream guard: node has 1 managed upstream, AllowDirect=false, spec drops all upstreams -> guard triggers!
	snapOnlyManaged := LocalNodeSnapshot{
		NodeID:      "aaaa1111bbbb2222",
		NodeName:    "HK01",
		Region:      "HK",
		Role:        RoleEntry,
		AllowDirect: false,
		Upstreams: []LocalUpstreamSnapshot{
			{Name: "TW01", PeerID: "cccc1111dddd2222", PeerName: "TW01", Protocol: ProtoVLESS, Source: "mesh"},
		},
		Links: map[string]TombstoneLink{
			"vless/TW01": {Suffix: "m3Q8"},
			"hy2/TW01":   {Suffix: "p4R6", Auth: "hy2-saved-auth"},
		},
	}
	emptySpec := NodeSpec{NodeID: snapOnlyManaged.NodeID, NodeName: "HK01", Role: RoleEntry, AllowDirect: false, Maintenance: DefaultMaintenanceConfig()}
	guardPlan := PlanLocalReconcile(snapOnlyManaged, emptySpec, LocalPolicy{}, &tombstones, now)
	if !guardPlan.LastUpstreamGuard || len(guardPlan.ManagedUpstreams) != 1 {
		t.Fatalf("last-upstream guard should have preserved upstream: %+v", guardPlan)
	}

	// When AllowDirect=true is explicitly set (or another upstream remains), removing TW01 writes tombstone and later restores Suffix & Auth!
	emptySpec.AllowDirect = true
	rmPlan := PlanLocalReconcile(snapOnlyManaged, emptySpec, LocalPolicy{}, &tombstones, now)
	if rmPlan.LastUpstreamGuard || len(rmPlan.RemovedManaged) != 1 || len(tombstones.Entries) != 1 {
		t.Fatalf("expected TW01 removal and tombstone creation: %+v, tombstones=%+v", rmPlan, tombstones.Entries)
	}
	snapAfterRemove := snapOnlyManaged
	snapAfterRemove.Upstreams = nil
	snapAfterRemove.AllowDirect = true
	restorePlan := PlanLocalReconcile(snapAfterRemove, spec, LocalPolicy{}, &tombstones, now.Add(24*time.Hour))
	if restorePlan.RestoredLinks["vless/TW01"].Suffix != "m3Q8" || restorePlan.RestoredLinks["hy2/TW01"].Auth != "hy2-saved-auth" {
		t.Fatalf("tombstone did not restore link suffix/auth: %+v", restorePlan.RestoredLinks)
	}

	// Self-signed Hy2 cert auto-renewal when <= 30 days left; manual CA cert never renewed.
	snapHy2 := snapAfterRemove
	snapHy2.Hy2Enabled = true
	snapHy2.Hy2SelfSigned = true
	snapHy2.Hy2ExpiresAt = now.Add(10 * 24 * time.Hour)
	hy2Spec := NodeSpec{NodeID: snapHy2.NodeID, NodeName: "HK01", Role: RoleEntry, Hy2: DesiredHy2{Enabled: true, AutoRenewDays: 30}, Maintenance: DefaultMaintenanceConfig()}
	renewPlan := PlanLocalReconcile(snapHy2, hy2Spec, LocalPolicy{}, &tombstones, now)
	if renewPlan.Hy2Action != Hy2RenewCert {
		t.Fatalf("expected Hy2RenewCert, got %s", renewPlan.Hy2Action)
	}
	snapHy2.Hy2SelfSigned = false // Manual CA cert
	keepCAPlan := PlanLocalReconcile(snapHy2, hy2Spec, LocalPolicy{}, &tombstones, now)
	if keepCAPlan.Hy2Action != Hy2Keep {
		t.Fatalf("manual CA cert must never be overwritten, got %s", keepCAPlan.Hy2Action)
	}
	// Protocol freeze prevents disabling Hy2.
	hy2Spec.Hy2.Enabled = false
	frozenPlan := PlanLocalReconcile(snapHy2, hy2Spec, LocalPolicy{FreezeProtocols: true}, &tombstones, now)
	if frozenPlan.Hy2Action != Hy2Frozen || !slices.Contains(frozenPlan.WarningReasons, "frozen_protocols") {
		t.Fatalf("expected Hy2Frozen, got %+v", frozenPlan)
	}
}

func TestObserveSanitizerConditionsAndEventRing(t *testing.T) {
	secret := "super-secret-substore-path-xyz987"
	raw := "failed vless://11111111-1111-4111-8111-111111111111@1.2.3.4:443?pbk=abc path=" + secret + " -----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"
	clean := SanitizeMessage(raw, secret)
	for _, leaked := range []string{"11111111-1111-4111-8111-111111111111", secret, "BEGIN PRIVATE KEY", "pbk=abc"} {
		if strings.Contains(clean, leaked) {
			t.Fatalf("sanitizer leaked %q in %q", leaked, clean)
		}
	}

	// Event ring trims cleanly to MaxEventsRingSize (200).
	logPath := t.TempDir() + "/events.jsonl"
	evLog := NewEventLog(logPath)
	now := time.Now().UTC()
	for i := 0; i < MaxEventsRingSize+15; i++ {
		if err := evLog.Append(Event{Timestamp: now.Add(time.Duration(i) * time.Second), Level: "info", Type: "SpecApplied", NodeName: "HK01", Message: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	all, err := evLog.Query(EventFilter{})
	if err != nil || len(all) != MaxEventsRingSize {
		t.Fatalf("event ring expected %d entries, got %d (%v)", MaxEventsRingSize, len(all), err)
	}

	// 6 Conditions + Convergence Phase.
	conds := BuildConditions(ConditionInput{
		Now: now, LeaseState: LeaseReady, CertExpiresAt: now.Add(300 * 24 * time.Hour),
		DesiredGen: 3, DesiredHash: "abc", SeenGen: 3, AppliedGen: 3, AppliedHash: "abc",
		VLESSPort: 54433, VLESSListening: true, LocalHealthOK: true, PublishedCount: 2,
	})
	if len(conds) != 6 {
		t.Fatalf("expected 6 conditions, got %d", len(conds))
	}
	rec := ClusterNodeRecord{
		NodeID: "n1", NodeName: "HK01", LeaseState: LeaseReady,
		DesiredSpec: NodeSpec{DesiredGen: 3, DesiredHash: "abc"},
		Status:      NodeStatus{AppliedGen: 3, AppliedHash: "abc", SyncPhase: PhaseConverged, Conditions: conds},
	}
	if p := EvaluateNodePhase(rec); p != PhaseConverged {
		t.Fatalf("expected Converged, got %s", p)
	}
	rec.DesiredSpec.DesiredGen = 4
	if p := EvaluateNodePhase(rec); p != PhasePending {
		t.Fatalf("expected Pending when desired_gen > applied_gen, got %s", p)
	}
	rec.Status.SyncPhase = PhaseDegraded
	if p := EvaluateNodePhase(rec); p != PhaseDegraded {
		t.Fatalf("expected Degraded despite pending generation, got %s", p)
	}
	rec.Status.SyncPhase = PhaseFailed
	if p := EvaluateNodePhase(rec); p != PhaseFailed {
		t.Fatalf("expected Failed, got %s", p)
	}
	rec.LeaseState = LeaseOffline
	if p := EvaluateNodePhase(rec); p != PhaseOffline {
		t.Fatalf("expected Offline, got %s", p)
	}
}
