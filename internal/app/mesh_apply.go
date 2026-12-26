package app

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

func (rt meshRuntime) cmdSpecChange(command string, opts meshCLIOptions) error {
	dir := rt.meshDir()
	trust, err := controlTrust(dir)
	if err != nil {
		return err
	}
	if opts.from != 0 {
		a, err := loadRevision(dir, trust.ClusterID, opts.from)
		if err != nil {
			return err
		}
		b, err := loadRevision(dir, trust.ClusterID, opts.to)
		if err != nil {
			return err
		}
		return rt.writeSpecDiff(compareSpecs(a, b), opts.jsonOutput)
	}

	var data []byte
	var spec mesh.ClusterSpec
	if opts.revision != 0 {
		target, err := loadRevision(dir, trust.ClusterID, opts.revision)
		if err != nil {
			return err
		}
		spec = target.Spec
		data, err = rollbackYAML(spec)
		if err != nil {
			return err
		}
	} else {
		data, spec, err = loadCandidate(opts.file)
		if err != nil {
			return err
		}
	}
	if command == "diff" || opts.dryRun {
		p, err := previewSpec(dir, trust, spec)
		if err != nil {
			return err
		}
		if command == "apply" {
			if opts.jsonOutput {
				redacted := p.after.Redacted()
				redacted.SubStore.CredentialsFile = ""
				for key, n := range redacted.NodeSpecs {
					n.ControlPlanes = nil
					for i := range n.Upstreams {
						n.Upstreams[i].Endpoint = mesh.ExitEndpoint{Protocol: n.Upstreams[i].Protocol}
					}
					redacted.NodeSpecs[key] = n
				}
				_, err = rt.stdout.Write(asJSON(redacted))
				return err
			}
			return writeCompiledPreview(rt.stdout, p.after, nodeHostMap(p.records))
		}
		d, err := previewDiff(dir, p, opts.revision)
		if err != nil {
			return err
		}
		return rt.writeSpecDiff(d, opts.jsonOutput)
	}

	id, _, err := rt.requireControlPlane()
	if err != nil {
		return err
	}
	result, err := rt.applyDeclaration(trust, id, spec, data, opts.revision)
	if err != nil && result.Revision == 0 {
		return err
	}
	if err == nil && opts.wait {
		// A later successful publication can resolve a subscription error, but
		// cannot prove that this operation saved its state or fixed permissions.
		for key := range result.LocalSync.SubStoreErrors {
			if strings.HasPrefix(key, "_") {
				err = errors.New("发布阶段写入或校验失败，请检查集群状态及目录权限")
				result.FailureStage = "publish"
				break
			}
		}
	}
	if err == nil {
		if opts.wait {
			wait, _ := time.ParseDuration(opts.timeout)
			result.Rollout, err = rt.waitForRevision(result.Gen, wait, result.Revision, result.digest)
			if err != nil {
				result.FailureStage = "wait"
			}
		} else {
			var metaErr error
			result.Rollout, metaErr = rt.loadRolloutSummary()
			if metaErr != nil {
				result.FailureStage = "rollout"
			}
		}
	}
	result.Applied = result.LocalCommitted
	publishFailed := len(result.LocalSync.SubStoreErrors) > 0 && !(opts.wait && err == nil)
	result.ClusterConverged = result.Rollout.Converged && err == nil && !publishFailed
	result.SubscriptionSynced = result.Rollout.DesiredGen >= result.Gen && rolloutSubscriptionsSynced(result.Rollout) && !publishFailed
	if _, bad := result.LocalSync.SubStoreErrors["_permissions"]; bad {
		result.PermissionsVerified = false
	}
	if result.FailureStage == "" && publishFailed {
		result.FailureStage = "publish"
	}
	result.PartialFailure = err != nil || result.FailureStage != "" || !result.ServiceHealthy || !result.PermissionsVerified
	if err != nil {
		result.Errors = []string{mesh.SanitizeMessage(err.Error())}
	}
	if opts.jsonOutput {
		_, writeErr := rt.stdout.Write(asJSON(result))
		return errors.Join(err, writeErr)
	}
	fmt.Fprintf(rt.stdout, "ClusterSpec · %s · 修订 %d · gen=%d · 本地已提交 %t\n", result.Action, result.Revision, result.Gen, result.LocalCommitted)
	if result.RollbackFrom != 0 && result.LocalCommitted {
		fmt.Fprintf(rt.stdout, "已按修订 %d 重新编译。外部源文件未修改，再次应用前请先运行 mesh diff。\n", result.RollbackFrom)
	}
	if result.PartialFailure {
		fmt.Fprintf(rt.stdout, "部分失败 · 阶段 %s，请查看 mesh rollout status 和 mesh sub status\n", result.FailureStage)
	}
	if result.Rollout.DesiredGen != 0 {
		err = errors.Join(err, writeRolloutText(rt.stdout, result.Rollout))
	}
	return err
}

type specApplyResult struct {
	meshOpOutcome
	Revision     uint64              `json:"revision"`
	Gen          uint64              `json:"desired_gen"`
	RollbackFrom uint64              `json:"rollback_from,omitempty"`
	Action       string              `json:"action"`
	SpecChanged  bool                `json:"spec_changed"`
	Applied      bool                `json:"applied"`
	FailureStage string              `json:"failure_stage,omitempty"`
	LocalSync    meshSyncResult      `json:"local_sync"`
	Rollout      mesh.RolloutSummary `json:"rollout"`
	digest       string
}

// Serialize maintenance with other CLI writers, never holding the state
// flock across reconciliation (which reacquires it) or rollout polling.
func (rt meshRuntime) applyDeclaration(t mesh.RootTrust, id mesh.AgentIdentity, spec mesh.ClusterSpec, data []byte, source uint64) (specApplyResult, error) {
	var out specApplyResult
	dir := rt.meshDir()
	release, err := rt.lockControlMutation()
	if err != nil {
		return out, err
	}
	defer release()
	p, err := previewSpec(dir, t, spec)
	if err != nil {
		return out, err
	}
	if source != 0 {
		stored, e := loadRevision(dir, t.ClusterID, source)
		if e != nil {
			return out, e
		}
		if stored.Digest != p.next.Digest {
			return out, errors.New("回滚来源已变化")
		}
	}
	// A missing, stale or invalid local signed spec must also be repaired.
	local, e := mesh.LoadAgentSpecStrict(dir)
	expected := p.after.NodeSpecs[t.NodeID]
	repairSelf := e != nil || local.DesiredHash != expected.DesiredHash || local.DesiredGen != expected.DesiredGen || mesh.VerifyNodeSpecSignature(local, t.CACertPEM, time.Now()) != nil
	pause := p.changed || p.targetsChanged || p.repair || repairSelf
	port := 0
	if len(id.ControlPlanes) > 0 {
		port = id.ControlPlanes[0].ControlPort
	}
	if !pause && rt.systemd.ctl != nil {
		unit := rt.systemd.inspectUnit(meshAgentUnit)
		if !unit.Loaded || port <= 0 {
			return out, errors.New("无法确认控制面服务或监听端口，请运行 doctor --cluster")
		}
		pause = !unit.Active || verifyControlPlaneListening(port, time.Second) != nil
	}
	commit := func() error {
		unlock, err := mesh.LockFile(stateFile(dir)+".lock", 0600)
		if err != nil {
			return err
		}
		defer unlock()
		fresh, err := planSpec(dir, t, spec)
		if err != nil {
			return err
		}
		if fresh.base.Revision != p.base.Revision || fresh.base.Digest != p.base.Digest || (!pause && (fresh.repair || fresh.targetsChanged)) {
			return errors.New("提交基线已变化，请重新预览")
		}
		p = fresh
		p.repair = p.repair || repairSelf
		out.Revision, out.Gen, out.digest = p.next.Revision, p.next.Gen, p.next.Digest
		out.SpecChanged, out.RollbackFrom = p.changed, source
		switch {
		case p.changed && source != 0:
			out.Action = "rollback"
		case p.changed:
			out.Action = "apply"
		case p.importBase:
			out.Action = "import"
		case pause:
			out.Action = "reconcile"
		default:
			out.Action = "unchanged"
		}
		out.FailureStage = "commit"
		out.LocalCommitted, err = p.commit(dir, id, data, source)
		return err
	}
	apply := func() error {
		if err := commit(); err != nil {
			return err
		}
		out.FailureStage = "reconcile"
		res, syncErr := rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
		out.LocalSync = res
		if syncErr != nil {
			return fmt.Errorf("本机协调失败，%w", syncErr)
		}
		if out.Action == "unchanged" && (res.Changed || len(res.SubStorePushed) > 0 || len(res.SubStoreErrors) > 0 || res.Phase != mesh.PhaseConverged) {
			out.Action = "reconcile"
		}
		out.FailureStage = ""
		return nil
	}
	if !pause {
		err = apply()
		out.ServiceHealthy, out.PermissionsVerified = err == nil, err == nil
		return out, err
	}
	var fnErr, postErr error
	out.ServiceHealthy, out.PermissionsVerified, fnErr, postErr = rt.runWithControlPlaneDaemonPaused(port, apply)
	if fnErr != nil {
		out.ServiceHealthy = false
	}
	if postErr != nil && fnErr == nil {
		out.FailureStage = "service"
	}
	return out, errors.Join(fnErr, postErr)
}
