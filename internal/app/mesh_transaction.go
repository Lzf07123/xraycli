package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"xrayctl/internal/mesh"
)

type specPlan struct {
	state          mesh.ClusterState
	records        []mesh.ClusterNodeRecord
	before, after  mesh.CompiledCluster
	base, next     specRevision
	drifted        map[string]specNode
	invalidTargets []string
	importBase     bool
	changed        bool
	targetsChanged bool
	repair         bool
}

func stateFile(dir string) string { return filepath.Join(dir, "agent", "cluster_state.json") }

func readSpecState(dir string, t mesh.RootTrust) (mesh.ClusterState, []string, error) {
	var st mesh.ClusterState
	raw, err := mesh.ReadFileSafe(stateFile(dir), mesh.MaxMeshStateFileSize)
	if err != nil {
		return st, nil, err
	}
	if json.Unmarshal(raw, &st) != nil || st.ClusterID != t.ClusterID || !st.Nodes[t.NodeID].IsControlPlane {
		return st, nil, errors.New("集群状态损坏或与根信任不一致")
	}
	for id, rec := range st.Nodes {
		if id != rec.NodeID || !mesh.NodeNamePattern.MatchString(rec.NodeName) {
			return st, nil, errors.New("集群节点标识无效")
		}
	}
	revoked, err := mesh.RevokedIDs(dir)
	return st, revoked, err
}

func previewSpec(dir string, t mesh.RootTrust, spec mesh.ClusterSpec) (specPlan, error) {
	var plan specPlan
	err := withSpecRead(dir, func() error {
		var e error
		plan, e = planSpec(dir, t, spec)
		return e
	})
	return plan, err
}

// Read-only views never create lock files or load the control plane signing key.
// Before the first state lock exists, reject a concurrent atomic replacement.
func withSpecRead(dir string, read func() error) error {
	lock, err := mesh.OpenRegularNoFollow(stateFile(dir)+".lock", os.O_RDONLY, 0)
	if err == nil {
		defer lock.Close()
		release, e := mesh.FlockFD(lock)
		if e != nil {
			return e
		}
		defer release()
	} else if !os.IsNotExist(err) {
		return err
	}
	paths := []string{stateFile(dir), filepath.Join(dir, "cluster.yaml"), filepath.Join(dir, "revoked.json")}
	prior := make([]os.FileInfo, len(paths))
	for i, path := range paths {
		prior[i], err = os.Lstat(path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := read(); err != nil {
		return err
	}
	for i, path := range paths {
		now, e := os.Lstat(path)
		if os.IsNotExist(e) && prior[i] == nil {
			continue
		}
		if e != nil || prior[i] == nil || !os.SameFile(prior[i], now) || !now.ModTime().Equal(prior[i].ModTime()) || now.Size() != prior[i].Size() {
			return errors.New("读取期间集群状态发生变化，请重试")
		}
	}
	return mesh.CheckSpecPending(dir)
}

// Caller holds the state lock. Read the persisted targets BEFORE compiling;
// constructing a server here would replace them during ReloadFromDisk.
func planSpec(dir string, t mesh.RootTrust, spec mesh.ClusterSpec) (specPlan, error) {
	var p specPlan
	if err := mesh.CheckSpecPending(dir); err != nil {
		return p, err
	}
	st, revoked, err := readSpecState(dir, t)
	if err != nil {
		return p, err
	}
	p.state = st
	p.records = mesh.ManagedRecords(st, revoked)
	current, err := currentDeclaration(dir)
	if err != nil {
		return p, err
	}
	head, err := latestRevision(dir, t.ClusterID)
	if err != nil {
		return p, err
	}
	if current.Kind == "" {
		if head.Revision != 0 {
			return p, errors.New("已有集群历史但 cluster.yaml 缺失，拒绝覆盖")
		}
		p.before = mesh.CompiledCluster{ClusterID: t.ClusterID, DesiredGen: st.SpecGen, NodeSpecs: map[string]mesh.NodeSpec{}}
		for _, rec := range p.records {
			if rec.LeaseState == mesh.LeaseReady || rec.LeaseState == mesh.LeaseSuspect {
				p.before.NodeSpecs[rec.NodeID] = rec.DesiredSpec
			}
		}
	} else {
		p.before, err = mesh.CompileState(current, st, revoked, st.SpecGen)
		if err != nil {
			return p, err
		}
	}
	rev := head.Revision
	p.importBase = head.Digest != mesh.SpecDigest(current)
	if p.importBase {
		rev++
	}
	p.base = describeSpec(current, p.before, rev)
	if p.importBase {
		if _, err = rollbackYAML(current); err != nil {
			return p, fmt.Errorf("当前声明无法导入历史，%w", err)
		}
		if err = p.base.seal("import", 0, head.Digest); err != nil {
			return p, err
		}
	}
	p.changed = mesh.SpecDigest(spec) != p.base.Digest
	if p.changed {
		rev++
	}
	p.after, err = mesh.CompileState(spec, st, revoked, st.SpecGen)
	if err != nil {
		return p, err
	}
	if _, ok := p.after.NodeSpecs[t.NodeID]; !ok {
		return p, errors.New("控制机不在当前有效成员列表中")
	}
	p.drifted = make(map[string]specNode)
	for id, n := range p.after.NodeSpecs {
		prev := st.Nodes[id].DesiredSpec
		validHash := prev.DesiredHash != "" && prev.ComputeHash() == prev.DesiredHash
		if prev.DesiredHash != n.DesiredHash && validHash {
			p.targetsChanged = true
		}
		if !validHash || prev.NodeID != id || prev.ClusterID != t.ClusterID || mesh.VerifyNodeSpecSignature(prev, t.CACertPEM, time.Now()) != nil {
			p.invalidTargets = append(p.invalidTargets, n.NodeName)
			p.repair = true
			continue
		}
		if prev.DesiredHash != p.base.Nodes[id].Hash {
			p.drifted[id] = describeNode(prev)
		}
		if prev.DesiredHash != n.DesiredHash || prev.DesiredGen != n.DesiredGen {
			p.repair = true
		}
	}
	if p.changed || p.targetsChanged {
		if st.SpecGen == ^uint64(0) {
			return p, errors.New("集群代数已到上限")
		}
		p.after.DesiredGen++
		for id, n := range p.after.NodeSpecs {
			prev := st.Nodes[id].DesiredSpec
			if prev.DesiredHash != n.DesiredHash || prev.DesiredGen == 0 {
				n.DesiredGen = p.after.DesiredGen
				p.after.NodeSpecs[id] = n
			}
		}
	}
	p.next = describeSpec(spec, p.after, rev)
	return p, nil
}

func stageTargets(dir string, st mesh.ClusterState, c mesh.CompiledCluster, id mesh.AgentIdentity) ([]byte, error) {
	if _, ok := c.NodeSpecs[id.NodeID]; !ok {
		return nil, errors.New("控制机目标缺失")
	}
	keys, err := mesh.LoadControlKeys(dir)
	if err != nil {
		return nil, err
	}
	for key, n := range c.NodeSpecs {
		if err := mesh.SignNodeSpec(&n, keys.SpecCert, keys.SpecKey); err != nil {
			return nil, err
		}
		if err := mesh.VerifyNodeSpecSignature(n, id.CACertPEM, time.Now()); err != nil {
			return nil, err
		}
		rec := st.Nodes[key]
		rec.DesiredSpec = n
		st.Nodes[key] = rec
		c.NodeSpecs[key] = n
	}
	st.SpecGen = c.DesiredGen
	st.LastCompiledAt = time.Now().UTC()
	st.UpdatedAt = st.LastCompiledAt
	raw := asJSON(st)
	if len(raw) > mesh.MaxMeshStateFileSize {
		return nil, errors.New("集群状态超过安全大小上限")
	}
	return raw, nil
}

func persistTargets(dir string, raw []byte, self mesh.NodeSpec) error {
	if err := writeAtomic(stateFile(dir), raw, 0600, true); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, "agent", "spec.json"), asJSON(self), 0600, true); err != nil {
		return err
	}
	return fixMeshOwnership(dir)
}

func finishRevision(dir string, r specRevision) error {
	if err := r.publish(dir); err != nil {
		return err
	}
	if err := removeFile(filepath.Join(dir, "spec.pending")); err != nil {
		return err
	}
	return mesh.NewEventLog(filepath.Join(dir, "events.jsonl")).Append(mesh.Event{
		Level: "info", Type: "SpecApplied", Reason: r.Action, Message: fmt.Sprintf("集群修订 %d gen=%d 操作 %s 回滚来源 %d", r.Revision, r.Gen, r.Action, r.RollbackFrom),
	})
}

// The active YAML is the commit point. Until the journal is cleared, agents
// and publishers must not consume a mixture of old and new targets.
func (p *specPlan) commit(dir string, id mesh.AgentIdentity, data []byte, source uint64) (bool, error) {
	if p.importBase {
		if err := p.base.publish(dir); err != nil {
			return false, err
		}
	}
	if !p.changed && !p.targetsChanged && !p.repair {
		return true, nil
	}
	raw, err := stageTargets(dir, p.state, p.after, id)
	if err != nil {
		return false, err
	}
	if p.changed {
		action := "apply"
		if source != 0 {
			action = "rollback"
		}
		if err = p.next.seal(action, source, p.base.Digest); err != nil {
			return false, err
		}
		if _, err = historyDir(dir, true); err != nil {
			return false, err
		}
		if err = writeAtomic(filepath.Join(dir, "spec.pending"), asJSON(p.next), 0600, false); err != nil {
			return false, err
		}
		if err = writeAtomic(filepath.Join(dir, "cluster.yaml"), data, 0640, true); err != nil {
			current, e := currentDeclaration(dir)
			if e == nil && mesh.SpecDigest(current) == p.base.Digest {
				return false, errors.Join(err, removeFile(filepath.Join(dir, "spec.pending")))
			}
			return e == nil && mesh.SpecDigest(current) == p.next.Digest, errors.Join(err, e)
		}
	}
	if err = persistTargets(dir, raw, p.after.NodeSpecs[id.NodeID]); err != nil {
		return p.changed, err
	}
	if p.changed {
		return true, finishRevision(dir, p.next)
	}
	return true, nil
}

func recoverSpec(dir string, t mesh.RootTrust, id mesh.AgentIdentity) error {
	unlock, err := mesh.LockFile(stateFile(dir)+".lock", 0600)
	if err != nil {
		return err
	}
	defer unlock()
	path := filepath.Join(dir, "spec.pending")
	r, err := readRevisionFile(path, t.ClusterID, 0)
	if err != nil {
		return err
	}
	head, err := latestRevision(dir, t.ClusterID)
	if err != nil {
		return err
	}
	published := head.Checksum == r.Checksum
	if !published && (head.Revision != r.Previous || head.Digest != r.Before) {
		return errors.New("待恢复修订与当前历史冲突")
	}
	cur, err := currentDeclaration(dir)
	if err != nil {
		return err
	}
	digest := mesh.SpecDigest(cur)
	if digest == r.Before && !published {
		return removeFile(path)
	}
	if digest != r.Digest {
		return errors.New("待恢复修订与现行声明不一致，已保留现场")
	}
	st, revoked, err := readSpecState(dir, t)
	if err != nil {
		return err
	}
	c, err := mesh.CompileState(cur, st, revoked, max(st.SpecGen, r.Gen))
	if err != nil {
		return err
	}
	raw, err := stageTargets(dir, st, c, id)
	if err != nil {
		return err
	}
	if err = persistTargets(dir, raw, c.NodeSpecs[t.NodeID]); err != nil {
		return err
	}
	return finishRevision(dir, r)
}

// Only an explicit sync on a legacy controller may generate new keys.
// Never regenerate lost keys after the upgrade has completed.
func (rt meshRuntime) upgradeControlKeys() error {
	dir := rt.meshDir()
	t, err := mesh.LoadRootTrust(dir)
	if errors.Is(err, mesh.ErrRootTrustMissing) || (err == nil && (!t.IsControlPlane || t.ControlKeysReady)) {
		return nil
	}
	if err != nil {
		return err
	}
	unlock, err := mesh.LockFile(filepath.Join(dir, "spec.lock"), 0600)
	if err != nil {
		return err
	}
	defer unlock()
	t, err = controlTrust(dir)
	if err != nil || t.ControlKeysReady {
		return err
	}
	id, ca, err := rt.requireControlPlane()
	if err != nil {
		return err
	}
	if ca.ClusterID != t.ClusterID || ca.CertPEM != t.CACertPEM || len(id.ControlPlanes) == 0 {
		return errors.New("控制机 CA 或入口与本机身份不一致，已中止密钥升级")
	}
	if _, err = os.Lstat(filepath.Join(dir, mesh.ControlKeysFile)); os.IsNotExist(err) {
		_, err = mesh.InitControlKeys(dir, ca)
	}
	if err != nil {
		return err
	}
	if _, err = mesh.LoadControlKeys(dir); err != nil {
		return err
	}
	if err = rt.systemd.stopAgent(); err != nil {
		return err
	}
	if err = migrateControlTargets(dir, t, id); err != nil {
		return errors.Join(err, rt.systemd.startAgent())
	}
	if err = rt.systemd.installUnits(true); err != nil {
		return fmt.Errorf("更新控制面服务失败，请修复后重新执行 upstream sync --apply，%w", err)
	}
	if rt.systemd.ctl != nil {
		if err = verifyControlPlaneListening(id.ControlPlanes[0].ControlPort, 5*time.Second); err != nil {
			return err
		}
	}
	t.ControlKeysReady = true
	return mesh.SaveRootTrust(dir, t)
}

func migrateControlTargets(dir string, t mesh.RootTrust, id mesh.AgentIdentity) error {
	if _, err := os.Lstat(filepath.Join(dir, "spec.pending")); err == nil {
		if err = recoverSpec(dir, t, id); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	unlock, err := mesh.LockFile(stateFile(dir)+".lock", 0600)
	if err != nil {
		return err
	}
	defer unlock()
	st, revoked, err := readSpecState(dir, t)
	if err != nil {
		return err
	}
	if st.Nodes[t.NodeID].NodeName != t.NodeName || !slices.Equal(st.ControlPlanes, id.ControlPlanes) {
		return errors.New("集群状态中的控制机身份或入口不一致")
	}
	targets, err := mesh.DeclaredTargets(dir, st, revoked)
	if err != nil {
		return err
	}
	for _, rec := range mesh.ManagedRecords(st, revoked) {
		if _, active := targets[rec.NodeID]; !active && rec.LeaseState == mesh.LeaseOffline {
			// Recovery recompiles the policy before sending the next target.
			targets[rec.NodeID] = mesh.DefaultNodeSpec(st, rec, revoked)
		}
	}
	raw, err := stageTargets(dir, st, mesh.CompiledCluster{DesiredGen: st.SpecGen, NodeSpecs: targets}, id)
	if err != nil {
		return err
	}
	if err = mesh.SaveAgentIdentity(dir, id); err != nil {
		return err
	}
	return persistTargets(dir, raw, targets[t.NodeID])
}

func (rt meshRuntime) lockControlMutation() (func(), error) {
	dir := rt.meshDir()
	t, err := mesh.LoadRootTrust(dir)
	if errors.Is(err, mesh.ErrRootTrustMissing) || (err == nil && !t.IsControlPlane) {
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	unlock, err := mesh.LockFile(filepath.Join(dir, "spec.lock"), 0600)
	if err != nil {
		return nil, err
	}
	if _, err = os.Lstat(filepath.Join(dir, "spec.pending")); os.IsNotExist(err) {
		return unlock, nil
	} else if err != nil {
		unlock()
		return nil, err
	}
	id, _, err := rt.requireControlPlane()
	if err == nil {
		port := 0
		if len(id.ControlPlanes) > 0 {
			port = id.ControlPlanes[0].ControlPort
		}
		err = rt.withControlPlaneDaemonPaused(port, func() error { return recoverSpec(dir, t, id) })
	}
	if err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}
