package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

type clusterAlert struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Target   string `json:"target"`
	Message  string `json:"message"`
}

type clusterView struct {
	mesh.RolloutSummary
	conditions map[string][]mesh.Condition
	alerts     []clusterAlert
	at         time.Time
}

// Read a consistent snapshot without instantiating a server, signing targets,
// or loading Sub-Store credentials. Release the state lock before aggregation.
func (rt meshRuntime) observeCluster() (clusterView, error) {
	dir := rt.meshDir()
	trust, err := controlTrust(dir)
	if err != nil {
		return clusterView{}, err
	}
	var st mesh.ClusterState
	var revoked []string
	var spec mesh.ClusterSpec
	err = withSpecRead(dir, func() error {
		var e error
		if e = mesh.CheckSpecPending(dir); e != nil {
			return e
		}
		st, revoked, e = readSpecState(dir, trust)
		if e != nil {
			return e
		}
		spec, e = currentDeclaration(dir)
		if e == nil && spec.Kind == "" {
			if _, statErr := os.Lstat(filepath.Join(dir, specHistoryDir)); !os.IsNotExist(statErr) {
				return errors.New("已有集群历史但无法确认现行声明")
			}
		}
		return e
	})
	if err != nil {
		return clusterView{}, err
	}
	records := mesh.ManagedRecords(st, revoked)
	compiled := mesh.CompiledCluster{ClusterID: st.ClusterID, DesiredGen: st.SpecGen}
	if spec.Kind != "" {
		compiled, err = mesh.CompileState(spec, st, revoked, st.SpecGen)
		if err != nil {
			return clusterView{}, err
		}
	}
	view := clusterView{at: time.Now().UTC(), conditions: make(map[string][]mesh.Condition), alerts: []clusterAlert{}}
	seen := make(map[string]bool)
	hasControl := false
	for i, rec := range records {
		if rec.NodeID == trust.NodeID {
			hasControl = true
		}
		if seen[rec.NodeName] || !mesh.ValidNodeRole(rec.Role) {
			return clusterView{}, errors.New("节点重名或角色无效，无法汇总集群状态")
		}
		seen[rec.NodeName] = true
		if desired, ok := compiled.NodeSpecs[rec.NodeID]; ok {
			records[i].DesiredSpec = desired
		}
		view.conditions[rec.NodeName] = rec.Status.Conditions
	}
	if !hasControl {
		return clusterView{}, errors.New("控制机不在有效成员中")
	}
	meta, metaErr := mesh.LoadSubPushMetaMap(dir)
	view.RolloutSummary = mesh.BuildRolloutSummaryWithOptions(compiled, records, meta, mesh.RolloutSummaryOptions{
		RemoteSubStoreRequired: mesh.IsRemoteSubStoreConfigured(dir, compiled.SubStore), SubMetaErr: metaErr,
	})
	view.collectAlerts(meta, metaErr)
	return view, nil
}

func (v *clusterView) collectAlerts(meta map[string]mesh.SubPushMeta, metaErr error) {
	for _, n := range v.Nodes {
		switch n.Phase {
		case mesh.PhaseOffline:
			v.alerts = append(v.alerts, clusterAlert{"critical", "node_offline", n.NodeName, "节点已离线，请检查心跳和控制面连接"})
		case mesh.PhaseFailed:
			v.alerts = append(v.alerts, clusterAlert{"critical", "node_failed", n.NodeName, "节点协调失败，请查看节点详情"})
		case mesh.PhaseDegraded:
			v.alerts = append(v.alerts, clusterAlert{"warning", "node_degraded", n.NodeName, "节点处于降级状态，请检查租约与健康条件"})
		}
		if exp := n.CertExpiresAt; !exp.IsZero() && !exp.After(v.at.Add(7*24*time.Hour)) {
			if exp.After(v.at) {
				v.alerts = append(v.alerts, clusterAlert{"warning", "cert_expiring", n.NodeName, "节点证书将在 7 天内到期，请检查续期"})
			} else {
				v.alerts = append(v.alerts, clusterAlert{"critical", "cert_expired", n.NodeName, "节点证书已过期"})
			}
		}
	}
	if metaErr != nil {
		v.Converged = false
		v.alerts = append(v.alerts, clusterAlert{"critical", "metadata_invalid", "cluster", "订阅发布元数据不可读，请检查文件与权限"})
		return
	}
	for _, sub := range v.Subscriptions {
		if !sub.Enabled || sub.PublishState != mesh.SubStateFailed {
			continue
		}
		m := meta[sub.Name]
		if m.EmptyGuarded && sub.Published == 0 && m.SubRevision == sub.SubRevision {
			v.alerts = append(v.alerts, clusterAlert{"critical", "empty_guard", sub.Name, "空内容保护已阻止推送，请核对选择器和可发布线路"})
		} else {
			v.alerts = append(v.alerts, clusterAlert{"critical", "subscription_failed", sub.Name, "订阅发布失败，请检查 mesh sub status"})
		}
	}
}

func (rt meshRuntime) runObserver(action string, opts meshCLIOptions) error {
	if action == "metrics" && opts.listen != "" {
		return rt.serveMetrics(opts.listen)
	}
	v, err := rt.observeCluster()
	if err != nil {
		return err
	}
	switch action {
	case "versions":
		return v.writeVersions(rt.stdout, opts.jsonOutput)
	case "metrics":
		return v.writeMetrics(rt.stdout)
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{"count": len(v.alerts), "alerts": v.alerts}))
	} else {
		var b strings.Builder
		fmt.Fprintf(&b, "当前告警 %d 条\n", len(v.alerts))
		for _, a := range v.alerts {
			fmt.Fprintf(&b, "[%s] %s · %s · %s\n", a.Severity, a.Target, a.Code, a.Message)
		}
		_, err = io.WriteString(rt.stdout, b.String())
	}
	if len(v.alerts) > 0 {
		return errors.Join(err, errors.New("集群存在活动告警"))
	}
	return err
}

func knownVersion(value string) string {
	if value == "" {
		return "unknown"
	}
	return value
}

func (v clusterView) writeVersions(out io.Writer, jsonOut bool) error {
	type group struct {
		mesh.SoftwareVersion
		Count   int      `json:"count"`
		Nodes   []string `json:"nodes"`
		Offline []string `json:"offline,omitempty"`
	}
	// Nodes arrive in name order. Preserve it within and between groups.
	index := map[mesh.SoftwareVersion]int{}
	groups := []group{}
	for _, node := range v.Nodes {
		ver := node.Software
		ver.Version, ver.CoreVersion = knownVersion(ver.Version), knownVersion(ver.CoreVersion)
		ver.BuildNumber, ver.GitCommit = knownVersion(ver.BuildNumber), knownVersion(ver.GitCommit)
		i, found := index[ver]
		if !found {
			i = len(groups)
			index[ver] = i
			groups = append(groups, group{SoftwareVersion: ver})
		}
		g := &groups[i]
		g.Count++
		g.Nodes = append(g.Nodes, node.NodeName)
		if node.Phase == mesh.PhaseOffline {
			g.Offline = append(g.Offline, node.NodeName)
		}
	}
	if jsonOut {
		_, err := out.Write(asJSON(object{"total_nodes": v.TotalNodes, "versions": groups}))
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "全网版本 · %d 个节点 · %d 组 · 离线节点显示最后上报值\n", v.TotalNodes, len(groups))
	fmt.Fprintln(&b, "CLI        BUILD     COMMIT        XRAY        COUNT  NODES")
	for _, g := range groups {
		fmt.Fprintf(&b, "%-10s %-9s %-13s %-11s %-6d %s", g.Version, g.BuildNumber, shortHash(g.GitCommit), g.CoreVersion, g.Count, strings.Join(g.Nodes, ", "))
		if len(g.Offline) > 0 {
			fmt.Fprintf(&b, "  离线 %s", strings.Join(g.Offline, ", "))
		}
		fmt.Fprintln(&b)
	}
	_, err := io.WriteString(out, b.String())
	return err
}
