package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

func meshDirForState(statePath string) string {
	return filepath.Join(filepath.Dir(statePath), "mesh")
}

type meshSyncMeta struct {
	LastRestartAt time.Time `json:"last_restart_at,omitempty"`
	AutoRevisions []string  `json:"auto_revisions,omitempty"`
}

func loadMeshSyncMeta(meshDir string) meshSyncMeta {
	data, err := os.ReadFile(filepath.Join(meshDir, "sync_meta.json"))
	if err != nil {
		return meshSyncMeta{}
	}
	var m meshSyncMeta
	_ = json.Unmarshal(data, &m)
	return m
}

func saveMeshSyncMeta(meshDir string, m meshSyncMeta) error {
	return mesh.WriteFileAtomic(filepath.Join(meshDir, "sync_meta.json"), mesh.MarshalPrettyJSON(m), 0600)
}

// buildLocalNodeSnapshot converts an active internal/app node into a mesh.LocalNodeSnapshot.
func buildLocalNodeSnapshot(n node, id mesh.AgentIdentity, lastRestart time.Time) mesh.LocalNodeSnapshot {
	reg, _, _ := mesh.ExtractRegionAndTags(n.tagList())
	snap := mesh.LocalNodeSnapshot{
		NodeID:         id.NodeID,
		NodeName:       id.NodeName,
		Region:         reg,
		Role:           id.Role,
		Port:           n.Port,
		AllowDirect:    n.AllowDirect,
		DenyDirect:     n.Mesh != nil && n.Mesh.DenyDirect,
		NoProxy:        n.Mesh != nil && n.Mesh.NoProxy,
		HasExitUUID:    n.Mesh != nil && n.Mesh.ExitUUID != "",
		HasExitHy2Auth: n.Mesh != nil && n.Mesh.ExitHy2Auth != "",
		Links:          make(map[string]mesh.TombstoneLink, len(n.Links)),
		LastRestartAt:  lastRestart,
	}
	if n.Hy2 != nil {
		snap.Hy2Enabled = true
		snap.Hy2Port = n.Hy2.Port
		snap.Hy2SelfSigned = n.Hy2.Pin != ""
		if exp, err := n.Hy2.checkCertificate(); err == nil {
			snap.Hy2ExpiresAt = exp
		}
	}
	for k, v := range n.Links {
		snap.Links[k] = mesh.TombstoneLink{Suffix: v.Suffix, Auth: v.Auth}
	}
	for _, up := range n.Upstreams {
		snap.Upstreams = append(snap.Upstreams, mesh.LocalUpstreamSnapshot{
			Name:     up.Name,
			Host:     up.Host,
			Port:     up.Port,
			Protocol: up.protocol(),
			UUID:     up.UUID,
			SNI:      up.SNI,
			Public:   up.Public,
			ShortID:  up.ShortID,
			Auth:     up.Auth,
			Pin:      up.Pin,
			Source:   up.Source,
			PeerID:   up.PeerID,
			PeerName: up.PeerName,
			PeerGen:  up.PeerGen,
		})
	}
	return snap
}

// buildExitEndpoints exports ONLY cluster-dedicated mesh-exit credentials.
func buildExitEndpoints(n node) []mesh.ExitEndpoint {
	if n.Mesh == nil || n.Mesh.NoProxy || n.Mesh.ExitUUID == "" {
		return nil
	}
	if n.Mesh.Role != "" && !mesh.CanProvideExit(n.Mesh.Role) {
		return nil
	}
	pub, err := n.publicKey()
	if err != nil {
		return nil
	}
	eps := []mesh.ExitEndpoint{{
		Protocol:  mesh.ProtoVLESS,
		Host:      n.Host,
		Port:      n.Port,
		SNI:       n.SNI,
		UUID:      n.Mesh.ExitUUID,
		PublicKey: pub,
		ShortID:   n.ShortID,
	}}
	if n.Hy2 != nil && n.Mesh.ExitHy2Auth != "" {
		eps = append(eps, mesh.ExitEndpoint{
			Protocol: mesh.ProtoHy2,
			Host:     n.Host,
			Port:     n.Hy2.Port,
			SNI:      n.Hy2.SNI,
			Auth:     n.Mesh.ExitHy2Auth,
			Pin:      n.Hy2.Pin,
		})
	}
	return eps
}

// buildPublishedRoutes extracts ONLY client-facing connection parameters from
// a verified active revision. Never includes private keys or third-party proxy passwords.
func buildPublishedRoutes(n node, id mesh.AgentIdentity) []mesh.PublishedRoute {
	if n.Mesh != nil && n.Mesh.NoProxy {
		return nil
	}
	pub, err := n.publicKey()
	if err != nil {
		return nil
	}
	upByName := make(map[string]upstream, len(n.Upstreams))
	for _, up := range n.Upstreams {
		upByName[up.Name] = up
	}
	var routes []mesh.PublishedRoute
	for _, p := range n.paths() {
		client := n.clientEntry(p)
		pr := mesh.PublishedRoute{
			EntryNodeID:   id.NodeID,
			EntryNodeName: id.NodeName,
			EntryRole:     id.Role,
			EntryProtocol: p.protocol,
			ExitProtocol:  p.exit,
			UpstreamName:  p.name,
			DisplayName:   client.displayName(),
			Emergency:     p.emergency(),
			Host:          n.Host,
		}
		if p.name == directRoute {
			pr.ExitKind = "direct"
			pr.ExitKey = directRoute
		} else if up, ok := upByName[p.name]; ok {
			if up.isManaged() {
				pr.ExitKind = "mesh"
				pr.ExitKey = up.PeerID
				pr.ExitNodeName = up.PeerName
			} else {
				pr.ExitKind = "static"
				pr.ExitKey = up.Name
				pr.ExitNodeName = up.Name
			}
		}
		if p.protocol == hy2 && n.Hy2 != nil {
			pr.Port = n.Hy2.Port
			pr.SNI = n.Hy2.SNI
			pr.Auth = client.remote.Auth
			pr.Pin = n.Hy2.Pin
		} else {
			pr.Port = n.Port
			pr.SNI = n.SNI
			pr.UUID = client.UUID
			pr.PublicKey = pub
			pr.ShortID = n.ShortID
			pr.MLKEMHint = n.MLKEMHint
		}
		routes = append(routes, pr)
	}
	return routes
}

func buildStaticUpstreamNames(n node) []string {
	var names []string
	for _, up := range n.Upstreams {
		if !up.isManaged() {
			names = append(names, up.Name)
		}
	}
	slices.Sort(names)
	return names
}

// Report a sampled OS uptime. Join time is not an indication of host uptime.
func hostUptimeSeconds() int64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	seconds, _, _ := strings.Cut(string(raw), ".")
	n, err := strconv.ParseInt(seconds, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// buildNodeStatus constructs the sanitized NodeStatus uploaded to the control plane.
func buildNodeStatus(
	n node,
	coreVersion string,
	id mesh.AgentIdentity,
	spec mesh.NodeSpec,
	appliedGen uint64,
	appliedHash string,
	phase mesh.SyncPhase,
	specReason, specMsg string,
	upstreamIssues []string,
	hy2FallbackPort int,
	hy2Frozen bool,
	localHealthOK bool,
	localHealthMsg string,
	now time.Time,
) mesh.NodeStatus {
	reg, _, auxTags := mesh.ExtractRegionAndTags(n.tagList())
	pub, _ := n.publicKey()
	_, certExp, _ := mesh.NeedsCertRenewal(id.ClientCertPEM, now)
	pubRoutes := buildPublishedRoutes(n, id)
	exits := buildExitEndpoints(n)
	if !localHealthOK {
		pubRoutes, exits = nil, nil
	}

	var hy2Exp time.Time
	var hy2Port int
	var hy2SNI, hy2Pin string
	var hy2Enabled, hy2SelfSigned bool
	if n.Hy2 != nil {
		hy2Enabled = true
		hy2Port = n.Hy2.Port
		hy2SNI = n.Hy2.SNI
		hy2Pin = n.Hy2.Pin
		hy2SelfSigned = n.Hy2.Pin != ""
		hy2Exp, _ = n.Hy2.checkCertificate()
	}

	readyManaged := 0
	for _, up := range n.Upstreams {
		if up.isManaged() {
			readyManaged++
		}
	}

	conds := mesh.BuildConditions(mesh.ConditionInput{
		Now:              now,
		LeaseState:       mesh.LeaseReady,
		CertExpiresAt:    certExp,
		DesiredGen:       spec.DesiredGen,
		DesiredHash:      spec.DesiredHash,
		SeenGen:          spec.DesiredGen,
		AppliedGen:       appliedGen,
		AppliedHash:      appliedHash,
		SpecReason:       specReason,
		SpecMessage:      specMsg,
		VLESSPort:        n.Port,
		VLESSListening:   localHealthOK,
		Hy2Desired:       spec.Hy2.Enabled,
		Hy2Enabled:       hy2Enabled,
		Hy2Port:          hy2Port,
		Hy2Listening:     hy2Enabled && localHealthOK,
		Hy2ExpiresAt:     hy2Exp,
		Hy2FallbackPort:  hy2FallbackPort,
		Hy2Frozen:        hy2Frozen,
		UpstreamsDesired: len(spec.Upstreams),
		UpstreamsReady:   readyManaged,
		UpstreamIssues:   upstreamIssues,
		LocalHealthOK:    localHealthOK,
		LocalHealthMsg:   localHealthMsg,
		PublishedCount:   len(pubRoutes),
		NoProxy:          n.Mesh != nil && n.Mesh.NoProxy,
	})

	return mesh.NodeStatus{
		Software:        softwareVersion(coreVersion),
		UptimeSeconds:   hostUptimeSeconds(),
		NodeID:          id.NodeID,
		NodeName:        id.NodeName,
		Region:          reg,
		Tags:            auxTags,
		Role:            id.Role,
		Host:            n.Host,
		Port:            n.Port,
		SNI:             n.SNI,
		PublicKey:       pub,
		ShortID:         n.ShortID,
		Hy2Enabled:      hy2Enabled,
		Hy2Port:         hy2Port,
		Hy2SNI:          hy2SNI,
		Hy2Pin:          hy2Pin,
		Hy2SelfSigned:   hy2SelfSigned,
		Hy2ExpiresAt:    hy2Exp,
		ExitEndpoints:   exits,
		StaticUpstreams: buildStaticUpstreamNames(n),
		SeenGen:         spec.DesiredGen,
		SeenHash:        spec.DesiredHash,
		AppliedGen:      appliedGen,
		AppliedHash:     appliedHash,
		ActiveRevision:  n.id(),
		SyncPhase:       phase,
		SyncError:       mesh.SanitizeMessage(specMsg),
		EgressMode:      n.egressMode(),
		CertExpiresAt:   certExp,
		Conditions:      conds,
		PublishedRoutes: pubRoutes,
		UpdatedAt:       now.UTC(),
	}
}

type meshSyncResult struct {
	Applied          bool              `json:"applied"`
	NodeName         string            `json:"node_name"`
	Host             string            `json:"host,omitempty"`
	DesiredGen       uint64            `json:"desired_gen"`
	AppliedGen       uint64            `json:"applied_gen"`
	Phase            mesh.SyncPhase    `json:"phase"`
	EgressMode       string            `json:"egress_mode,omitempty"`
	DirectAllowed    bool              `json:"direct_allowed"`
	Hy2Action        string            `json:"hy2_action"`
	Hy2FallbackPort  int               `json:"hy2_fallback_port,omitempty"`
	ManagedUpstreams []string          `json:"managed_upstreams"`
	AddedOrChanged   []string          `json:"added_or_changed,omitempty"`
	RemovedManaged   []string          `json:"removed_managed,omitempty"`
	IsolatedPeers    []string          `json:"isolated_peers,omitempty"`
	Warnings         []string          `json:"warnings,omitempty"`
	Changed          bool              `json:"changed"`
	SubStorePushed   []string          `json:"substore_pushed,omitempty"`
	SubStoreErrors   map[string]string `json:"substore_errors,omitempty"`
	ActiveRevision   string            `json:"active_revision,omitempty"`
}

func updateControlFailure(dir string, id mesh.AgentIdentity, st mesh.NodeStatus) error {
	if !id.IsControlPlane {
		return nil
	}
	cp, err := mesh.NewControlPlaneServer(dir, nil)
	if err == nil {
		_, _, err = cp.UpdateControlPlaneSelfStatus(id.NodeID, st)
	}
	if err != nil {
		return fmt.Errorf("更新控制机异常状态失败，%w", err)
	}
	return nil
}

func (r meshSyncResult) syncError(err error) error {
	if len(r.SubStoreErrors) > 0 {
		return errors.Join(err, errors.New("控制面状态更新或订阅发布失败，请检查 mesh sub status 和 mesh alerts"))
	}
	return err
}

// loadVerifiedMeshTrustAndSpec implements strict fail-closed trust verification
// for the privileged root reconciler and rollback paths (SEC-03).
// Any missing/corrupt/bad-permission root_trust.json, uninitialized spec.json,
// missing/invalid Ed25519 signature, or ClusterID/NodeID mismatch aborts with
// zero side effects.
func loadVerifiedMeshTrustAndSpec(meshDir string, now time.Time) (mesh.RootTrust, mesh.AgentIdentity, mesh.NodeSpec, error) {
	trustPath := filepath.Join(meshDir, "root_trust.json")
	idPath := filepath.Join(meshDir, "agent", "identity.json")
	_, trustStatErr := os.Lstat(trustPath)
	_, idStatErr := os.Lstat(idPath)
	if os.IsNotExist(trustStatErr) && os.IsNotExist(idStatErr) {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, fmt.Errorf("本机尚未加入集群（未找到 %s 与 %s），禁止执行集群协调", trustPath, idPath)
	}
	trust, err := mesh.LoadRootTrust(meshDir)
	if err != nil {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, fmt.Errorf("集群根信任校验失败，已终止协调以保护本机配置：%w", err)
	}
	id, err := mesh.LoadAgentIdentity(meshDir)
	if err != nil {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, fmt.Errorf("读取节点集群身份失败，已终止协调：%s", mesh.SanitizeMessage(err.Error()))
	}
	// Pin all security-sensitive identity attributes strictly from root-only root_trust.json,
	// never trusting _xrayctl-mesh-writable agent/identity.json for IsControlPlane or CA.
	id.ClusterID = trust.ClusterID
	id.NodeID = trust.NodeID
	if trust.NodeName != "" {
		id.NodeName = trust.NodeName
	}
	id.IsControlPlane = trust.IsControlPlane
	id.CACertPEM = trust.CACertPEM

	spec, err := mesh.LoadAgentSpecStrict(meshDir)
	if err != nil {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, fmt.Errorf("拒绝应用未初始化或损坏的 NodeSpec（保留现有有效部署）：%w", err)
	}
	if spec.ClusterID != trust.ClusterID {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, errors.New("NodeSpec 集群 ID 与根信任锚不匹配，拒绝应用")
	}
	if spec.NodeID != trust.NodeID {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, errors.New("NodeSpec 节点 ID 与根信任锚不匹配，拒绝应用")
	}
	if spec.Role != "" && !mesh.ValidNodeRole(spec.Role) {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, fmt.Errorf("NodeSpec 包含无效角色 %q，拒绝应用", mesh.StripControlChars(spec.Role))
	}
	if strings.TrimSpace(spec.DesiredHash) == "" || spec.DesiredHash != spec.ComputeHash() {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, errors.New("NodeSpec 摘要校验失败，拒绝应用")
	}
	if err := mesh.VerifyNodeSpecSignature(spec, trust.CACertPEM, now); err != nil {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, fmt.Errorf("拒绝应用未通过控制面签名的 NodeSpec：%w", err)
	}
	return trust, id, spec, nil
}

// enforceCurrentMeshAuthOnRollback re-applies the node's current verified cluster
// role and security authorization when rolling back to a historical revision so
// revoked exit credentials, downgraded roles, or revoked peers can never be resurrected.
func enforceCurrentMeshAuthOnRollback(stateDir string, current node, target *node) error {
	meshDir := filepath.Join(stateDir, "mesh")
	_, trustStatErr := os.Lstat(filepath.Join(meshDir, "root_trust.json"))
	_, idStatErr := os.Lstat(filepath.Join(meshDir, "agent", "identity.json"))
	if os.IsNotExist(trustStatErr) && os.IsNotExist(idStatErr) {
		return nil // Standalone node.
	}
	trust, _, spec, err := loadVerifiedMeshTrustAndSpec(meshDir, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("历史修订回滚前集群授权校验失败，%w", err)
	}
	if target.Mesh == nil {
		return errors.New("本机已加入集群，拒绝回滚至未包含集群身份的历史单机修订（如需恢复单机请使用 mesh leave --apply）")
	}
	target.Mesh.ClusterID = trust.ClusterID
	target.Mesh.NodeID = trust.NodeID
	if spec.NodeName != "" {
		target.Mesh.NodeName = spec.NodeName
	}
	role := spec.Role
	target.Mesh.Role = role
	target.Mesh.NoProxy = spec.NoProxy || role == mesh.RoleNone

	// Enforce current exit authorization & never resurrect revoked/rotated historical exit credentials.
	allowExit := !target.Mesh.NoProxy && spec.ExposeExit && (role == "" || mesh.CanProvideExit(role))
	allowHy2Exit := allowExit && spec.ExposeHy2Exit && target.Hy2 != nil
	if !allowExit {
		target.Mesh.ExitUUID = ""
		target.Mesh.ExitHy2Auth = ""
	} else {
		if current.Mesh != nil && current.Mesh.ExitUUID != "" && target.Mesh.ExitUUID != current.Mesh.ExitUUID {
			target.Mesh.ExitUUID = current.Mesh.ExitUUID
		} else if target.Mesh.ExitUUID == "" {
			u, err := randomUUIDv4()
			if err != nil {
				return err
			}
			target.Mesh.ExitUUID = u
		}
		if !allowHy2Exit {
			target.Mesh.ExitHy2Auth = ""
		} else if current.Mesh != nil && current.Mesh.ExitHy2Auth != "" && target.Mesh.ExitHy2Auth != current.Mesh.ExitHy2Auth {
			target.Mesh.ExitHy2Auth = current.Mesh.ExitHy2Auth
		}
	}

	// Strip managed upstreams if current role cannot consume them or if peer is revoked.
	revokedSet := make(map[string]bool, len(spec.RevokedPeerIDs))
	for _, rid := range spec.RevokedPeerIDs {
		revokedSet[rid] = true
	}
	canConsume := !target.Mesh.NoProxy && (role == "" || mesh.CanConsumeUpstreams(role))
	kept := make([]upstream, 0, len(target.Upstreams))
	for _, up := range target.Upstreams {
		if up.isManaged() {
			if !canConsume || revokedSet[up.PeerID] {
				continue
			}
		}
		kept = append(kept, up)
	}
	target.Upstreams = kept

	// Enforce direct egress restriction.
	if target.Mesh.NoProxy {
		target.AllowDirect = false
		target.Mesh.DenyDirect = false
	} else if !spec.AllowDirect {
		target.AllowDirect = false
		target.Mesh.DenyDirect = len(target.Upstreams) == 0
	} else {
		target.Mesh.DenyDirect = false
	}
	return nil
}

// reconcileMeshNode executes local node reconciliation (dry-run preview or
// transactional apply via deployment.up), updates agent/status.json, logs
// events, prunes excess automatic revisions, and (on control plane) updates
// self state and publishes verified subscriptions to external Sub-Store.
func (d deployment) reconcileMeshNode(statePath string, apply, forceCooldown bool, subClient *mesh.SubStoreClient) (meshSyncResult, error) {
	meshDir := meshDirForState(statePath)
	now := time.Now().UTC()
	_, id, spec, err := loadVerifiedMeshTrustAndSpec(meshDir, now)
	if err != nil {
		return meshSyncResult{}, err
	}
	if spec.Hy2.FallbackRange != "" {
		if _, _, err := mesh.ParsePortRange(spec.Hy2.FallbackRange); err != nil {
			return meshSyncResult{}, fmt.Errorf("NodeSpec 中的 Hy2 端口范围无效：%w", err)
		}
	}
	policy, err := mesh.LoadLocalPolicy(filepath.Join(meshDir, "local_policy.json"))
	if err != nil {
		return meshSyncResult{}, err
	}
	tombPath := filepath.Join(meshDir, "tombstones.json")
	tombstones, err := mesh.LoadTombstoneStore(tombPath)
	if err != nil {
		return meshSyncResult{}, err
	}
	prevStatus, _ := mesh.LoadAgentStatus(meshDir)
	syncMeta := loadMeshSyncMeta(meshDir)

	s, err := load(statePath)
	if err != nil {
		return meshSyncResult{}, err
	}
	if s.Revision == "" {
		return meshSyncResult{}, errors.New("没有已部署的本机节点")
	}
	current, err := readNode(filepath.Dir(statePath), s.Revision)
	if err != nil {
		return meshSyncResult{}, err
	}
	effectiveRole := id.Role
	if spec.Role != "" && mesh.ValidNodeRole(spec.Role) {
		effectiveRole = spec.Role
	}
	snap := buildLocalNodeSnapshot(current, id, syncMeta.LastRestartAt)
	plan := mesh.PlanLocalReconcile(snap, spec, policy, &tombstones, now)

	res := meshSyncResult{
		Applied:       apply,
		NodeName:      id.NodeName,
		Host:          current.Host,
		DesiredGen:    spec.DesiredGen,
		AppliedGen:    prevStatus.AppliedGen,
		Phase:         mesh.PhasePending,
		EgressMode:    current.egressMode(),
		DirectAllowed: current.directMode() != directOff,
		Hy2Action:     string(plan.Hy2Action),
		Warnings:      slices.Clone(plan.Warnings),
		Changed:       plan.HasChanges,
	}
	for _, u := range plan.ManagedUpstreams {
		res.ManagedUpstreams = append(res.ManagedUpstreams, u.FinalName)
	}
	for _, u := range plan.AddedOrChanged {
		res.AddedOrChanged = append(res.AddedOrChanged, u.FinalName)
	}
	for _, u := range plan.RemovedManaged {
		res.RemovedManaged = append(res.RemovedManaged, u.Name)
	}

	if !apply {
		return res, nil
	}

	evLog := mesh.NewEventLog(filepath.Join(meshDir, "events.jsonl"))

	// Honor restart cooldown for routine updates unless forced (manual `upstream sync --apply`).
	if plan.DeferRestart && !forceCooldown && plan.HasChanges {
		res.Phase = mesh.PhasePending
		res.Warnings = append(res.Warnings, "处于常规重启冷却期 (restartCooldown)，稍后重试")
		st := buildNodeStatus(current, s.version(), id, spec, prevStatus.AppliedGen, prevStatus.AppliedHash, mesh.PhasePending, "cooldown", "处于常规重启冷却期", nil, 0, plan.Hy2Action == mesh.Hy2Frozen, true, "", now)
		if err := mesh.SaveAgentStatus(meshDir, st); err != nil {
			return res, err
		}
		if err := fixMeshOwnership(meshDir); err != nil {
			return res, err
		}
		return res, nil
	}

	// Fast no-op path: only skip reconciliation if local node is already converged
	// on the exact same DesiredGen/DesiredHash with zero data-plane, role, exit-credential,
	// or direct-policy changes.
	roleAligned := current.Mesh != nil && (effectiveRole == "" || current.Mesh.Role == effectiveRole) && id.Role == effectiveRole
	exitAligned := current.Mesh != nil &&
		(plan.ExposeExit == (current.Mesh.ExitUUID != "")) &&
		(plan.ExposeHy2Exit == (current.Mesh.ExitHy2Auth != "")) &&
		(plan.NoProxy == current.Mesh.NoProxy) &&
		(plan.DenyDirect == current.Mesh.DenyDirect)
	aligned := !plan.HasChanges && len(plan.WarningReasons) == 0 && prevStatus.SyncPhase == mesh.PhaseConverged &&
		prevStatus.AppliedGen == spec.DesiredGen && prevStatus.AppliedHash == spec.DesiredHash &&
		roleAligned && exitAligned
	// A matching generation says nothing about the current unit, listeners or
	// firewall. Let the normal deployment transaction repair any drift.
	if aligned && d.verifyBeforeCommit(filepath.Dir(statePath), s) != nil {
		res.Changed = true
		aligned = false
	}
	if aligned {
		newStatus := buildNodeStatus(current, s.version(), id, spec, spec.DesiredGen, spec.DesiredHash, mesh.PhaseConverged, "converged", "", nil, 0, plan.Hy2Action == mesh.Hy2Frozen, true, "", now)
		if err := mesh.SaveAgentStatus(meshDir, newStatus); err != nil {
			return res, err
		}
		if err := fixMeshOwnership(meshDir); err != nil {
			return res, err
		}
		res.AppliedGen = spec.DesiredGen
		res.Phase = mesh.PhaseConverged
		res.EgressMode = current.egressMode()
		res.DirectAllowed = current.directMode() != directOff
		res.ActiveRevision = current.id()
		if id.IsControlPlane {
			pushed, subErrs := publishControlPlaneSubscriptions(meshDir, id.NodeID, &newStatus, subClient, false, "")
			res.SubStorePushed = pushed
			if len(subErrs) > 0 {
				res.SubStoreErrors = subErrs
			}
		}
		return res, nil
	}

	// Build desired meshNodeConfig, strictly enforcing role exit lifecycle (SEC-02):
	// revoke ExitUUID / ExitHy2Auth immediately when exit authorization is removed,
	// and always generate fresh CSPRNG credentials when exit authorization is granted.
	meshCfg := meshNodeConfig{
		ClusterID:  id.ClusterID,
		NodeID:     id.NodeID,
		NodeName:   id.NodeName,
		Role:       effectiveRole,
		NoProxy:    plan.NoProxy,
		DenyDirect: plan.DenyDirect,
	}
	if current.Mesh != nil {
		meshCfg = *current.Mesh
		meshCfg.ClusterID = id.ClusterID
		meshCfg.NodeID = id.NodeID
		meshCfg.NodeName = id.NodeName
		meshCfg.Role = effectiveRole
		meshCfg.NoProxy = plan.NoProxy
		meshCfg.DenyDirect = plan.DenyDirect
	}
	if !plan.ExposeExit || plan.NoProxy {
		if meshCfg.ExitUUID != "" || meshCfg.ExitHy2Auth != "" {
			plan.HasChanges = true
		}
		meshCfg.ExitUUID = ""
		meshCfg.ExitHy2Auth = ""
	} else if meshCfg.ExitUUID == "" {
		u, err := randomUUIDv4()
		if err != nil {
			return res, err
		}
		meshCfg.ExitUUID = u
		plan.HasChanges = true
	}
	if !plan.ExposeHy2Exit || plan.NoProxy || plan.Hy2Action == mesh.Hy2Disable {
		if meshCfg.ExitHy2Auth != "" {
			plan.HasChanges = true
		}
		meshCfg.ExitHy2Auth = ""
	} else if meshCfg.ExitHy2Auth == "" {
		sec, err := randomHy2Secret()
		if err != nil {
			return res, err
		}
		meshCfg.ExitHy2Auth = sec
		plan.HasChanges = true
	}

	// Independent per-candidate preflight: isolate any failing peer without blocking healthy peers!
	revokedSet := make(map[string]bool, len(spec.RevokedPeerIDs))
	for _, rid := range spec.RevokedPeerIDs {
		if rid != "" {
			revokedSet[rid] = true
		}
	}
	var finalUpstreams []upstream
	for _, st := range plan.KeptStatic {
		for _, orig := range current.Upstreams {
			if orig.Name == st.Name && !orig.isManaged() {
				finalUpstreams = append(finalUpstreams, orig)
				break
			}
		}
	}
	var verifyOnly []string
	var upstreamIssues []string
	if len(plan.WarningReasons) > 0 {
		upstreamIssues = append(upstreamIssues, plan.Warnings...)
	}
	for _, pu := range plan.ManagedUpstreams {
		if revokedSet[pu.PeerID] {
			continue // Never allow a revoked peer into final upstreams.
		}
		if valErr := mesh.ValidateExitEndpoint(pu.Endpoint, false); valErr != nil {
			issue := fmt.Sprintf("%s (invalid_endpoint): %s", pu.FinalName, valErr.Error())
			upstreamIssues = append(upstreamIssues, issue)
			res.IsolatedPeers = append(res.IsolatedPeers, pu.FinalName)
			_ = evLog.Append(mesh.Event{
				Timestamp: now, Level: "warn", Type: "UpstreamPreflightFailed",
				NodeID: id.NodeID, NodeName: id.NodeName, Reason: "invalid_endpoint",
				Message: issue,
			})
			continue
		}
		up := desiredToAppUpstream(pu)
		// SEC-10: Uniformly resolve & validate public IPv4 for ALL cluster-managed
		// upstreams (VLESS and Hy2 alike) and pin ResolvedIP for domain endpoints
		// so Xray-core cannot suffer runtime DNS rebinding to private/IMDS ranges.
		resCtx, resCancel := context.WithTimeout(context.Background(), 8*time.Second)
		pinnedIP, resErr := resolveValidatedMeshHost(resCtx, up.Host)
		resCancel()
		if resErr != nil {
			issue := fmt.Sprintf("%s (restricted_upstream_address): %s", pu.FinalName, resErr.Error())
			upstreamIssues = append(upstreamIssues, issue)
			res.IsolatedPeers = append(res.IsolatedPeers, pu.FinalName)
			_ = evLog.Append(mesh.Event{
				Timestamp: now, Level: "warn", Type: "UpstreamPreflightFailed",
				NodeID: id.NodeID, NodeName: id.NodeName, Reason: "restricted_upstream_address",
				Message: issue,
			})
			continue
		}
		if pinnedIP.String() != up.Host {
			up.ResolvedIP = pinnedIP.String()
		}
		if pu.Changed {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			reason, preErr := d.preflightCandidateUpstream(ctx, current.SNI, up)
			cancel()
			if preErr != nil {
				issue := fmt.Sprintf("%s (%s): %s", pu.FinalName, reason, preErr.Error())
				upstreamIssues = append(upstreamIssues, issue)
				res.IsolatedPeers = append(res.IsolatedPeers, pu.FinalName)
				_ = evLog.Append(mesh.Event{
					Timestamp: now, Level: "warn", Type: "UpstreamPreflightFailed",
					NodeID: id.NodeID, NodeName: id.NodeName, Reason: reason,
					Message: issue,
				})
				continue
			}
			verifyOnly = append(verifyOnly, pu.FinalName)
		}
		finalUpstreams = append(finalUpstreams, up)
	}

	// SEC-01: Re-verify final egress security policy AFTER all preflight,
	// filtering, and cap enforcement. Never silently expose direct egress when
	// TargetAllowDirect is false and all upstreams failed preflight or were dropped.
	directDeniedBlock := false
	if !plan.NoProxy && !plan.TargetAllowDirect && len(finalUpstreams) == 0 {
		directDeniedBlock = true
		meshCfg.DenyDirect = true
		warnMsg := "所有候选上游不可用或已清理且策略禁止直出，已拒绝恢复本机直出"
		res.Warnings = append(res.Warnings, warnMsg)
		upstreamIssues = append(upstreamIssues, warnMsg)

		hasRevokedCurrent := false
		for _, up := range current.Upstreams {
			if up.isManaged() && revokedSet[up.PeerID] {
				hasRevokedCurrent = true
				break
			}
		}
		mustTightenNow := hasRevokedCurrent || plan.ExitRevoked || current.directMode() != directOff ||
			plan.Hy2Action != mesh.Hy2Keep || (current.Mesh != nil && current.Mesh.Role != effectiveRole)
		// If current deployment already satisfies no-direct, has non-revoked upstreams,
		// and has no security tightening pending, refuse to commit a 0-upstream wipe.
		if !mustTightenNow && len(current.Upstreams) > 0 && current.directMode() == directOff {
			_ = evLog.Append(mesh.Event{
				Timestamp: now, Level: "warn", Type: "DirectEgressDenied",
				NodeID: id.NodeID, NodeName: id.NodeName, Reason: "direct_egress_denied",
				Message: fmt.Sprintf("节点 %s 全部候选上游预检失败且禁止直出，已保留原安全配置不开放直出", id.NodeName),
			})
			specMsg := strings.Join(append(slices.Clone(res.Warnings), upstreamIssues...), "; ")
			st := buildNodeStatus(current, s.version(), id, spec, prevStatus.AppliedGen, prevStatus.AppliedHash, mesh.PhaseDegraded, "direct_egress_denied", specMsg, upstreamIssues, 0, plan.Hy2Action == mesh.Hy2Frozen, true, "", now)
			if err := mesh.SaveAgentStatus(meshDir, st); err != nil {
				return res, err
			}
			if err := errors.Join(updateControlFailure(meshDir, id, st), fixMeshOwnership(meshDir)); err != nil {
				return res, err
			}
			res.Phase = mesh.PhaseDegraded
			res.EgressMode = current.egressMode()
			res.DirectAllowed = false
			res.ActiveRevision = current.id()
			res.AppliedGen = prevStatus.AppliedGen
			return res, nil
		}
	} else if !plan.NoProxy {
		meshCfg.DenyDirect = false
	}

	// Prepare deployment request.
	req := request{
		options:          options{path: statePath},
		meshSync:         true,
		meshConfig:       &meshCfg,
		meshUpstreams:    finalUpstreams,
		meshUpstreamsSet: true,
		verifyOnlyRoutes: verifyOnly,
		restoredLinks:    make(map[string]linkIdentity, len(plan.RestoredLinks)),
	}
	for k, v := range plan.RestoredLinks {
		req.restoredLinks[k] = linkIdentity{Suffix: v.Suffix, Auth: v.Auth}
	}
	if !plan.NoProxy {
		if plan.TargetAllowDirect {
			req.allowDirect = true
		} else {
			req.noDirect = true
		}
	}

	// Handle Hy2 derivation + UDP port conflict fallback.
	var hy2FallbackPort int
	switch plan.Hy2Action {
	case mesh.Hy2Enable:
		if plan.Hy2PortMode == "auto" {
			p, err := pickFreeUDPPort(plan.Hy2FallbackRange, 0)
			if err != nil {
				return res, err
			}
			req.hy2Port = strconv.Itoa(p)
		} else {
			// portMode == same: check whether VLESS port UDP is free; if occupied, auto-fallback!
			if conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: current.Port}); err == nil {
				_ = conn.Close()
				req.hy2 = true
			} else {
				p, fbErr := pickFreeUDPPort(plan.Hy2FallbackRange, current.Port)
				if fbErr != nil {
					return res, fbErr
				}
				hy2FallbackPort = p
				req.hy2Port = strconv.Itoa(p)
				res.Hy2FallbackPort = p
				res.Warnings = append(res.Warnings, fmt.Sprintf("同号 %d/UDP 已被占用，Hy2 自动回退至 %d/UDP", current.Port, p))
			}
		}
	case mesh.Hy2Disable:
		req.noHy2 = true
	case mesh.Hy2RenewCert:
		req.rotateHy2Cert = true
	}

	// Run transactional deployment.up(), briefly retrying transient lock_busy
	// contention when foreground CLI and background xrayctl-sync overlap.
	var updated node
	var upErr error
	for attempt := 0; attempt < 4; attempt++ {
		updated, upErr = d.up(req)
		if upErr == nil || classifySyncError(upErr) != "lock_busy" {
			break
		}
		if attempt < 3 {
			time.Sleep(time.Duration(attempt+1) * time.Second)
		}
	}
	if upErr != nil {
		reason := classifySyncError(upErr)
		if reason == "lock_busy" {
			// Another xrayctl process is holding the state lock; do not misreport
			// a SyncRollback or overwrite an already-Converged node status with Failed.
			_ = evLog.Append(mesh.Event{
				Timestamp: now, Level: "warn", Type: "SyncDeferred",
				NodeID: id.NodeID, NodeName: id.NodeName, Reason: reason,
				Message: fmt.Sprintf("协调应用 gen=%d (ip=%s) 暂缓：已有其他 xrayctl 进程持有状态锁，将在下轮自动重试", spec.DesiredGen, current.Host),
			})
			res.Warnings = append(res.Warnings, "状态锁正被另一进程占用，已自动延后重试")
			res.ActiveRevision = current.id()
			if prevStatus.SyncPhase == mesh.PhaseConverged {
				res.Phase = mesh.PhaseConverged
			} else {
				res.Phase = mesh.PhasePending
			}
			if !forceCooldown {
				return res, nil
			}
			return res, upErr
		}
		// Deployment rolled back and preserved the previous revision.
		// Never advance applied_gen; report structured Failed status!
		_ = evLog.Append(mesh.Event{
			Timestamp: now, Level: "error", Type: "SyncRollback",
			NodeID: id.NodeID, NodeName: id.NodeName, Reason: reason,
			Message: fmt.Sprintf("协调应用 gen=%d (ip=%s) 失败并回滚保留旧修订：%s", spec.DesiredGen, current.Host, upErr.Error()),
		})
		healthErr := d.verifyBeforeCommit(filepath.Dir(statePath), s)
		healthMsg := ""
		if healthErr != nil {
			healthMsg = mesh.SanitizeMessage(healthErr.Error())
		}
		st := buildNodeStatus(current, s.version(), id, spec, prevStatus.AppliedGen, prevStatus.AppliedHash, mesh.PhaseFailed, reason, upErr.Error(), upstreamIssues, hy2FallbackPort, plan.Hy2Action == mesh.Hy2Frozen, healthErr == nil, healthMsg, now)
		st.RetryAfter = now.Add(2 * time.Minute)
		errs := []error{upErr}
		if sErr := mesh.SaveAgentStatus(meshDir, st); sErr != nil {
			errs = append(errs, fmt.Errorf("写入失败状态文件失败：%w", sErr))
		}
		if err := updateControlFailure(meshDir, id, st); err != nil {
			errs = append(errs, err)
		}
		if pErr := fixMeshOwnership(meshDir); pErr != nil {
			errs = append(errs, fmt.Errorf("修复集群目录权限失败：%w", pErr))
		}
		res.Phase = mesh.PhaseFailed
		res.ActiveRevision = current.id()
		return res, errors.Join(errs...)
	}

	// Commit succeeded! Persist tombstones, sync meta, and prune excess auto revisions.
	_ = mesh.SaveTombstoneStore(tombPath, tombstones)
	if updated.id() != current.id() {
		syncMeta.LastRestartAt = now
		if !slices.Contains(syncMeta.AutoRevisions, updated.id()) {
			syncMeta.AutoRevisions = append(syncMeta.AutoRevisions, updated.id())
		}
		syncMeta.AutoRevisions = d.pruneAutoRevisions(statePath, syncMeta.AutoRevisions, spec.Maintenance.MaxAutoRevisions)
		_ = saveMeshSyncMeta(meshDir, syncMeta)
	}

	if plan.Hy2Action == mesh.Hy2Enable || plan.Hy2Action == mesh.Hy2Disable {
		_ = evLog.Append(mesh.Event{
			Timestamp: now, Level: "info", Type: "ProtocolDerived",
			NodeID: id.NodeID, NodeName: id.NodeName,
			Message: fmt.Sprintf("按 ClusterSpec 自动执行 Hy2 协议动作: %s", plan.Hy2Action),
		})
	} else if plan.Hy2Action == mesh.Hy2RenewCert {
		_ = evLog.Append(mesh.Event{
			Timestamp: now, Level: "info", Type: "CertAutoRenewed",
			NodeID: id.NodeID, NodeName: id.NodeName,
			Message: "Hy2 自签证书临期自动续期并刷新 pinSHA256",
		})
	}

	phase := mesh.PhaseConverged
	specReason := "converged"
	specMsg := ""
	if directDeniedBlock || len(res.IsolatedPeers) > 0 || plan.Hy2Action == mesh.Hy2Frozen || plan.LastUpstreamGuard || hy2FallbackPort > 0 || len(plan.WarningReasons) > 0 {
		phase = mesh.PhaseDegraded
		if directDeniedBlock {
			specReason = "direct_egress_denied"
		} else if len(plan.WarningReasons) > 0 {
			specReason = plan.WarningReasons[0]
		} else if len(res.IsolatedPeers) > 0 {
			specReason = "upstream_degraded"
		} else if hy2FallbackPort > 0 {
			specReason = fmt.Sprintf("udp_port_fallback=%d", hy2FallbackPort)
		}
		specMsg = strings.Join(append(slices.Clone(res.Warnings), upstreamIssues...), "; ")
	}
	if effectiveRole != "" && effectiveRole != id.Role {
		id.Role = effectiveRole
		_ = mesh.SaveAgentIdentity(meshDir, id)
	}

	newStatus := buildNodeStatus(updated, s.version(), id, spec, spec.DesiredGen, spec.DesiredHash, phase, specReason, specMsg, upstreamIssues, hy2FallbackPort, plan.Hy2Action == mesh.Hy2Frozen, true, "", now)
	if err := mesh.SaveAgentStatus(meshDir, newStatus); err != nil {
		return res, err
	}
	if err := fixMeshOwnership(meshDir); err != nil {
		return res, err
	}
	_ = evLog.Append(mesh.Event{
		Timestamp: now, Level: "info", Type: "SpecApplied",
		NodeID: id.NodeID, NodeName: id.NodeName,
		Message: fmt.Sprintf("节点 %s (ip=%s) 已生效 gen=%d (phase=%s, egress=%s, 上报线路=%d)", id.NodeName, updated.Host, spec.DesiredGen, phase, updated.egressMode(), len(newStatus.PublishedRoutes)),
	})

	res.Host = updated.Host
	res.AppliedGen = spec.DesiredGen
	res.Phase = phase
	res.EgressMode = updated.egressMode()
	res.DirectAllowed = updated.directMode() != directOff
	res.ActiveRevision = updated.id()

	// On control plane, also update self status in cluster_state.json and run subscription aggregation + Sub-Store push.
	if id.IsControlPlane {
		pushed, subErrs := publishControlPlaneSubscriptions(meshDir, id.NodeID, &newStatus, subClient, false, "")
		res.SubStorePushed = pushed
		if len(subErrs) > 0 {
			res.SubStoreErrors = subErrs
		}
	}
	return res, nil
}

func desiredToAppUpstream(pu mesh.PlannedUpstream) upstream {
	return upstream{
		Name:     pu.FinalName,
		Host:     pu.Endpoint.Host,
		Port:     pu.Endpoint.Port,
		UUID:     pu.Endpoint.UUID,
		SNI:      pu.Endpoint.SNI,
		Public:   pu.Endpoint.PublicKey,
		ShortID:  pu.Endpoint.ShortID,
		Auth:     pu.Endpoint.Auth,
		Pin:      pu.Endpoint.Pin,
		Protocol: pu.Protocol,
		Source:   "mesh",
		PeerID:   pu.PeerID,
		PeerName: pu.PeerName,
		PeerGen:  pu.PeerGen,
	}
}

func classifySyncError(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "状态锁"):
		return "lock_busy"
	case strings.Contains(msg, ".pending"):
		return "pending_tx"
	case strings.Contains(msg, "firewalld") || strings.Contains(msg, "防火墙"):
		return "firewall_failed"
	case strings.Contains(msg, "验证失败"):
		return "verify_failed"
	default:
		return "rollback_kept_old"
	}
}

// pruneAutoRevisions removes oldest auto-created revisions past maxKeep,
// strictly protecting current, previous, and any manually created revisions.
func (d deployment) pruneAutoRevisions(statePath string, autoRevs []string, maxKeep int) []string {
	if maxKeep <= 0 {
		maxKeep = 10
	}
	if len(autoRevs) <= maxKeep {
		return autoRevs
	}
	s, err := load(statePath)
	if err != nil {
		return autoRevs
	}
	dir := filepath.Dir(statePath)
	keep := make([]string, 0, len(autoRevs))
	excess := len(autoRevs) - maxKeep
	for _, revID := range autoRevs {
		if excess > 0 && revID != s.Revision && revID != s.Previous {
			if err := pruneRevision(dir, revID, false); err == nil {
				excess--
				continue
			}
		}
		keep = append(keep, revID)
	}
	return keep
}

// publishControlPlaneSubscriptions updates control-plane self status (if provided),
// compiles ClusterSpec, aggregates all enabled subscriptions via Publish-After-Verify,
// writes local snapshots under mesh/subscriptions/, and pushes changed ones to external Sub-Store.
func publishControlPlaneSubscriptions(
	meshDir string,
	selfNodeID string,
	selfStatus *mesh.NodeStatus,
	subClient *mesh.SubStoreClient,
	forcePush bool,
	onlySub string,
) (pushed []string, pushErrors map[string]string) {
	pushErrors = map[string]string{}
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
	if err != nil {
		pushErrors["_cluster"] = mesh.SanitizeMessage(err.Error())
		return nil, pushErrors
	}
	var st mesh.ClusterState
	if selfNodeID != "" && selfStatus != nil {
		updatedSt, _, uErr := cpSrv.UpdateControlPlaneSelfStatus(selfNodeID, *selfStatus)
		if uErr != nil {
			pushErrors["_self_status"] = mesh.SanitizeMessage(fmt.Sprintf("更新控制面自身状态失败：%v", uErr))
			return nil, pushErrors
		}
		st = updatedSt
		if permErr := fixMeshOwnership(meshDir); permErr != nil {
			pushErrors["_permissions"] = mesh.SanitizeMessage(fmt.Sprintf("修复集群目录权限失败：%v", permErr))
		}
	} else {
		st = cpSrv.StateSnapshot()
	}
	specPath := filepath.Join(meshDir, "cluster.yaml")
	spec, err := mesh.LoadClusterSpecFile(specPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && onlySub == "" {
			if len(pushErrors) == 0 {
				return nil, nil // No cluster.yaml applied yet.
			}
			return nil, pushErrors
		}
		pushErrors["_spec"] = mesh.SanitizeMessage(fmt.Sprintf("读取或解析集群配置 %s 失败：%v", specPath, err))
		return nil, pushErrors
	}
	if onlySub != "" {
		if err := checkSubSelection(spec, onlySub); err != nil {
			pushErrors["_spec"] = err.Error()
			return nil, pushErrors
		}
	}
	revoked, err := mesh.RevokedIDs(meshDir)
	if err != nil {
		pushErrors["_compile"] = mesh.SanitizeMessage(err.Error())
		return nil, pushErrors
	}
	records := mesh.ManagedRecords(st, revoked)
	compiled, err := mesh.CompileState(spec, st, revoked, st.SpecGen)
	if err != nil {
		pushErrors["_compile"] = mesh.SanitizeMessage(err.Error())
		return nil, pushErrors
	}

	// Load optional external Sub-Store credentials strictly enforcing regular non-symlink,
	// size cap, root ownership, and 0600 permissions.
	credsPath, explicitCreds := mesh.SubStoreCredentialsPath(meshDir, spec.SubStore)
	var creds *mesh.SubStoreCredentials
	var credsErr string
	if rawCreds, err := mesh.ReadPrivateFileSafe(credsPath, mesh.MaxClusterYAMLSize); err == nil {
		var parsed mesh.SubStoreCredentials
		if subClient != nil && (subClient.AllowInsecureForTest || subClient.HTTPClient != nil) {
			parsed, err = mesh.ParseSubStoreCredentialsAllowHTTP(rawCreds)
		} else {
			parsed, err = mesh.ParseSubStoreCredentials(rawCreds)
		}
		if err == nil {
			creds = &parsed
		} else {
			credsErr = mesh.SanitizeMessage(fmt.Sprintf("解析 Sub-Store 凭据 %s 失败：%v", credsPath, err))
		}
	} else if explicitCreds || !os.IsNotExist(err) {
		credsErr = mesh.SanitizeMessage(fmt.Sprintf("读取 Sub-Store 凭据 %s 失败：%v", credsPath, err))
	}

	evLog := mesh.NewEventLog(filepath.Join(meshDir, "events.jsonl"))
	if subClient == nil {
		subClient = &mesh.SubStoreClient{}
	}

	metaUpdateErr := mesh.UpdateSubPushMetaMap(meshDir, func(metaMap map[string]mesh.SubPushMeta) error {
		for _, name := range compiled.SubOrder {
			if onlySub != "" && name != onlySub {
				continue
			}
			csub := compiled.Subscriptions[name]
			if !csub.Spec.IsEnabled() {
				meta := metaMap[name]
				meta.Subscription = name
				meta.Format = csub.Spec.Format
				meta.State = mesh.SubStateDisabled
				meta.LastError = ""
				metaMap[name] = meta
				continue
			}
			agg, err := mesh.AggregateSubscription(csub, records)
			if err != nil {
				safeErr := mesh.SanitizeMessage(err.Error())
				pushErrors[name] = safeErr
				meta := metaMap[name]
				meta.Subscription = name
				meta.Format = csub.Spec.Format
				meta.State = mesh.SubStateFailed
				meta.LastError = safeErr
				metaMap[name] = meta
				continue
			}
			meta := metaMap[name]
			meta.Subscription = agg.Name
			meta.Format = agg.Format
			meta.SubRevision = agg.SubRevision
			meta.RouteCount = len(agg.Routes)
			meta.DesiredCount = agg.DesiredCount
			meta.MissingRoutes = slices.Clone(agg.MissingRoutes)

			if _, snapErr := mesh.SaveSubscriptionSnapshot(meshDir, agg); snapErr != nil {
				safeErr := mesh.SanitizeMessage(fmt.Sprintf("保存本地订阅快照失败：%v", snapErr))
				meta.State = mesh.SubStateFailed
				meta.LastError = safeErr
				pushErrors[name] = safeErr
				metaMap[name] = meta
				continue
			}

			if credsErr != "" {
				meta.RemoteEnabled = true
				meta.State = mesh.SubStateFailed
				meta.LastError = credsErr
				pushErrors[name] = credsErr
			} else if creds != nil {
				meta.RemoteEnabled = true
				backend, ok := creds.Backends[agg.Backend]
				if !ok {
					errMsg := fmt.Sprintf("未在凭据文件中找到后端 %q", agg.Backend)
					meta.State = mesh.SubStateFailed
					meta.LastError = errMsg
					pushErrors[name] = errMsg
				} else {
					meta.TargetID = mesh.ComputeSubTargetID(agg.Backend, agg.TargetKind, agg.Name, backend)
					ctx, cancel := context.WithTimeout(context.Background(), backend.Timeout.Duration+5*time.Second)
					didPush, pErr := subClient.Push(ctx, backend, agg, &meta, forcePush)
					cancel()
					if pErr != nil {
						safeErr := mesh.SanitizeSubStoreError(pErr, backend).Error()
						meta.State = mesh.SubStateFailed
						meta.LastError = safeErr
						pushErrors[name] = safeErr
						_ = evLog.Append(mesh.Event{
							Level: "error", Type: "SubStorePushFailed", Subscription: name,
							Message: safeErr,
						}, backend.BackendURL)
					} else if didPush {
						pushed = append(pushed, name)
						_ = evLog.Append(mesh.Event{
							Level: "info", Type: "SubStorePushed", Subscription: name,
							Message: fmt.Sprintf("订阅 %s 已无损推送并确认生效至外部 Sub-Store（%d 条有效线路，rev=%s）", name, len(agg.Routes), agg.SubRevision[:12]),
						})
					}
				}
			} else {
				meta.RemoteEnabled = false
				meta.TargetID = ""
				meta.LastError = ""
				if len(agg.MissingRoutes) > 0 {
					meta.State = mesh.SubStatePending
				} else {
					meta.State = mesh.SubStateLocalOnly
				}
			}
			metaMap[name] = meta
		}
		return nil
	})
	if metaUpdateErr != nil {
		pushErrors["_meta"] = mesh.SanitizeMessage(fmt.Sprintf("保存订阅推送元数据失败：%v", metaUpdateErr))
	}
	if permErr := fixMeshOwnership(meshDir); permErr != nil {
		if _, exists := pushErrors["_permissions"]; !exists {
			pushErrors["_permissions"] = mesh.SanitizeMessage(fmt.Sprintf("修复集群目录权限失败：%v", permErr))
		}
	}
	if len(pushErrors) == 0 {
		return pushed, nil
	}
	return pushed, pushErrors
}
