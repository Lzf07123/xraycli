package app

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"xrayctl/internal/mesh"
)

var yamlLine = regexp.MustCompile(`line [0-9]+`)
var quotedSpecValue = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

func loadCandidate(path string) ([]byte, mesh.ClusterSpec, error) {
	if path == "" {
		return nil, mesh.ClusterSpec{}, errors.New("请用 --file 指定 ClusterSpec YAML")
	}
	data, err := mesh.ReadFileSafe(path, mesh.MaxClusterYAMLSize)
	if err != nil {
		return nil, mesh.ClusterSpec{}, fmt.Errorf("读取 ClusterSpec 失败，%w", err)
	}
	spec, err := mesh.ParseClusterSpec(data)
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "YAML 安全校验失败") || strings.HasPrefix(msg, "解析 ClusterSpec") {
			return nil, spec, fmt.Errorf("ClusterSpec YAML 无效 %s，请检查字段、类型、缩进及文档限制", yamlLine.FindString(msg))
		}
		return nil, spec, errors.New(quotedSpecValue.ReplaceAllString(mesh.StripControlChars(msg), "[已隐藏]"))
	}
	if _, err := rollbackYAML(spec); err != nil {
		return nil, spec, err
	}
	return data, spec, nil
}

func (rt meshRuntime) cmdValidate(opts meshCLIOptions) error {
	_, spec, err := loadCandidate(opts.file)
	if err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "ClusterSpec 校验通过 · 订阅 %d\n", len(spec.Subscriptions))
	result := object{"valid": true, "subscription_count": len(spec.Subscriptions), "simulated": opts.nodesFile != ""}
	if opts.nodesFile != "" {
		raw, err := mesh.ReadFileSafe(opts.nodesFile, mesh.MaxClusterYAMLSize)
		if err != nil {
			return err
		}
		records, err := mesh.ParseSimulationNodes(raw)
		if err != nil {
			return err
		}
		c, err := mesh.Compile(spec, "simulation", records, nil, 0)
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "模拟节点 %d · 可用上游、已验证条数与远端状态未知\n", len(records))
		result["node_count"] = len(records)
		rows := make([]object, 0, len(c.SubOrder))
		for _, name := range c.SubOrder {
			sub := c.Subscriptions[name]
			routes := make([]string, 0, len(sub.DesiredRoutes))
			fmt.Fprintf(&b, "  %s  enabled=%t  期望线路 %d\n", name, sub.Spec.IsEnabled(), len(sub.DesiredRoutes))
			for _, r := range sub.DesiredRoutes {
				label := r.Label
				if r.IncludesStatic {
					label = r.EntryNodeName + "(" + r.Key.EntryProtocol + ")->static"
				}
				routes = append(routes, label)
				fmt.Fprintf(&b, "    %s\n", label)
			}
			if sub.Spec.IsEnabled() && len(routes) == 0 {
				c.Warnings = append(c.Warnings, fmt.Sprintf("订阅 %s 未匹配线路，请检查地区、角色和选择器", name))
			}
			rows = append(rows, object{"name": name, "enabled": sub.Spec.IsEnabled(), "desired": len(routes), "routes": routes})
		}
		result["subscriptions"] = rows
		result["warnings"] = c.Warnings
		for _, w := range c.Warnings {
			fmt.Fprintln(&b, w)
		}
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(result))
	} else {
		_, err = fmt.Fprint(rt.stdout, b.String())
	}
	return err
}

type nodeDelta struct {
	Name    string   `json:"name"`
	Change  string   `json:"change"`
	From    int      `json:"from_upstreams"`
	To      int      `json:"to_upstreams"`
	Details []string `json:"details,omitempty"`
	Reload  bool     `json:"estimated_reload"`
}
type subDelta struct {
	Name            string   `json:"name"`
	Change          string   `json:"change"`
	From            int      `json:"from_desired"`
	To              int      `json:"to_desired"`
	Added           int      `json:"added"`
	Removed         int      `json:"removed"`
	Enabled         bool     `json:"enabled"`
	PublishableFrom *int     `json:"from_publishable,omitempty"`
	PublishableTo   *int     `json:"to_publishable,omitempty"`
	Fields          []string `json:"fields,omitempty"`
}
type specRisk struct {
	Code    string `json:"code"`
	Name    string `json:"name,omitempty"`
	Message string `json:"message"`
}
type specDiff struct {
	Mode          string      `json:"mode"`
	FromRevision  uint64      `json:"from_revision"`
	ToRevision    uint64      `json:"to_revision"`
	RollbackFrom  uint64      `json:"rollback_from,omitempty"`
	FromGen       uint64      `json:"from_gen"`
	ToGen         uint64      `json:"to_gen"`
	SpecChanged   bool        `json:"spec_changed"`
	Fields        []string    `json:"changed_fields"`
	Nodes         []nodeDelta `json:"nodes"`
	Subscriptions []subDelta  `json:"subscriptions"`
	Risks         []specRisk  `json:"risks"`
	Summary       struct {
		Changed   int `json:"changed_nodes"`
		Unchanged int `json:"unchanged_nodes"`
		Reload    int `json:"estimated_reloads"`
		Pending   int `json:"pending_nodes"`
	} `json:"summary"`
}

func changeKind(left, right, equal bool) string {
	switch {
	case !left:
		return "added"
	case !right:
		return "removed"
	case !equal:
		return "modified"
	default:
		return "unchanged"
	}
}

func compareNodes(a, b specRevision) []nodeDelta {
	all := maps.Clone(a.Nodes)
	maps.Copy(all, b.Nodes)
	rows := make([]nodeDelta, 0, len(all))
	for id, n := range all {
		prev, l := a.Nodes[id]
		next, r := b.Nodes[id]
		row := nodeDelta{Name: n.Name, Change: changeKind(l, r, prev.Hash == next.Hash), From: len(prev.Upstreams), To: len(next.Upstreams), Reload: r && prev.DataHash != next.DataHash}
		for _, u := range prev.Upstreams {
			if !slices.Contains(next.Upstreams, u) {
				row.Details = append(row.Details, "移除 "+u)
			}
		}
		for _, u := range next.Upstreams {
			if !slices.Contains(prev.Upstreams, u) {
				row.Details = append(row.Details, "新增 "+u)
			}
		}
		if l && r {
			for _, field := range []struct {
				name     string
				old, new any
			}{
				{"角色", prev.Role, next.Role}, {"直出", prev.Direct, next.Direct}, {"Hy2", prev.Hy2, next.Hy2},
				{"出口", prev.Exit, next.Exit}, {"Hy2 出口", prev.Hy2Exit, next.Hy2Exit}, {"订阅", prev.Memberships, next.Memberships},
			} {
				if !reflect.DeepEqual(field.old, field.new) {
					row.Details = append(row.Details, fmt.Sprintf("%s %v → %v", field.name, field.old, field.new))
				}
			}
			if row.Change == "modified" && len(row.Details) == 0 {
				row.Details = append(row.Details, "配置发生变化")
			}
		}
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b nodeDelta) int { return strings.Compare(a.Name, b.Name) })
	return rows
}

func indexSubs(s mesh.ClusterSpec) map[string]mesh.SubscriptionSpec {
	subs := map[string]mesh.SubscriptionSpec{}
	for _, sub := range s.Subscriptions {
		subs[sub.Name] = sub
	}
	return subs
}

// Only the schema's field names are public. Values can contain paths, tags
// and references to credentials and must never be dumped in a diff.
func changedFields(a, b any) []string {
	l, r := reflect.ValueOf(a), reflect.ValueOf(b)
	var fields []string
	for i := 0; i < l.NumField(); i++ {
		if !reflect.DeepEqual(l.Field(i).Interface(), r.Field(i).Interface()) {
			name, _, _ := strings.Cut(l.Type().Field(i).Tag.Get("json"), ",")
			fields = append(fields, name)
		}
	}
	return fields
}

func compareSpecs(a, b specRevision) specDiff {
	d := specDiff{Mode: "history", FromRevision: a.Revision, ToRevision: b.Revision, FromGen: a.Gen, ToGen: b.Gen, SpecChanged: a.Digest != b.Digest, Nodes: compareNodes(a, b), Subscriptions: []subDelta{}, Risks: []specRisk{}, Fields: []string{}}
	for _, n := range d.Nodes {
		if n.Change == "unchanged" {
			d.Summary.Unchanged++
		} else {
			d.Summary.Changed++
		}
		if n.Reload {
			d.Summary.Reload++
		}
	}
	left, right := mesh.CanonicalSpec(a.Spec), mesh.CanonicalSpec(b.Spec)
	if d.SpecChanged {
		for _, k := range changedFields(left.Nodes, right.Nodes) {
			d.Fields = append(d.Fields, "nodes."+k)
		}
		for _, k := range changedFields(left.SubStore, right.SubStore) {
			d.Fields = append(d.Fields, "substore."+k)
		}
		if !slices.EqualFunc(left.Subscriptions, right.Subscriptions, func(x, y mesh.SubscriptionSpec) bool { return x.Name == y.Name }) {
			d.Fields = append(d.Fields, "subscriptions")
		}
	}
	ls, rs := indexSubs(left), indexSubs(right)
	names := maps.Clone(ls)
	maps.Copy(names, rs)
	for _, name := range slices.Sorted(maps.Keys(names)) {
		l, lok := ls[name]
		r, rok := rs[name]
		row := subDelta{Name: name, From: len(a.Routes[name]), To: len(b.Routes[name]), Enabled: rok && r.IsEnabled()}
		old := make(map[mesh.SemanticRouteKey]bool, row.From)
		for _, key := range a.Routes[name] {
			old[key] = true
		}
		for _, key := range b.Routes[name] {
			if !old[key] {
				row.Added++
			}
			delete(old, key)
		}
		row.Removed = len(old)
		row.Fields = changedFields(l, r)
		row.Change = changeKind(lok, rok, len(row.Fields) == 0 && row.Added+row.Removed == 0)
		if lok && rok {
			for _, field := range row.Fields {
				d.Fields = append(d.Fields, "subscriptions."+name+"."+field)
			}
		}
		d.Subscriptions = append(d.Subscriptions, row)
	}
	return d
}

func (d *specDiff) warn(code, name, message string) {
	d.Risks = append(d.Risks, specRisk{code, name, message})
}

func previewDiff(dir string, p specPlan, rollback uint64) (specDiff, error) {
	// Compiling both declarations against today's members can hide a topology
	// change. Only the live diff uses the last signed targets as its baseline.
	base := p.base
	base.Nodes = maps.Clone(base.Nodes)
	maps.Copy(base.Nodes, p.drifted)
	d := compareSpecs(base, p.next)
	d.Mode = "file"
	if rollback != 0 {
		d.Mode = "rollback"
		d.RollbackFrom = rollback
	}
	if p.importBase {
		d.warn("untracked", "", "当前声明尚未归档，正式应用时将先导入")
	}
	for _, id := range slices.Sorted(maps.Keys(p.drifted)) {
		d.warn("target_drift", p.drifted[id].Name, "已保存的节点目标与当前声明重新编译结果不同")
	}
	slices.Sort(p.invalidTargets)
	for _, name := range p.invalidTargets {
		d.warn("target_repair", name, "已保存的节点目标缺失或校验失败，应用时将重新签发")
	}
	meta, metaErr := mesh.LoadCurrentSubPushMeta(dir, p.before)
	if metaErr != nil {
		d.warn("metadata_invalid", "", "发布元数据不可读，无法确认订阅同步状态")
	}
	remote := mesh.IsRemoteSubStoreConfigured(dir, p.after.SubStore)
	summary := mesh.BuildRolloutSummaryWithOptions(p.before, p.records, meta, mesh.RolloutSummaryOptions{RemoteSubStoreRequired: mesh.IsRemoteSubStoreConfigured(dir, p.before.SubStore), SubMetaErr: metaErr})
	for _, n := range summary.Nodes {
		if n.Phase != mesh.PhaseConverged {
			d.Summary.Pending++
			d.warn("node_drift", n.NodeName, fmt.Sprintf("%s · applied=%d desired=%d", n.Phase, n.AppliedGen, n.DesiredGen))
		}
	}
	for _, s := range summary.Subscriptions {
		if s.Enabled && !s.Synced {
			d.warn("subscription_pending", s.Name, "现有订阅尚未同步")
		}
	}
	for _, w := range p.after.Warnings {
		d.warn("compiler", "", w)
	}
	for i := range d.Subscriptions {
		row := &d.Subscriptions[i]
		before, had := p.before.Subscriptions[row.Name]
		after, has := p.after.Subscriptions[row.Name]
		var counts [2]int
		for j, sub := range []mesh.CompiledSubscription{before, after} {
			if sub.Spec.Name == "" || !sub.Spec.IsEnabled() {
				continue
			}
			agg, err := mesh.AggregateSubscription(sub, p.records)
			if err != nil {
				return d, fmt.Errorf("订阅 %s 聚合失败", row.Name)
			}
			counts[j] = len(agg.Routes)
		}
		row.PublishableFrom, row.PublishableTo = &counts[0], &counts[1]
		if !has || !after.Spec.IsEnabled() {
			if had && before.Spec.IsEnabled() {
				d.warn("unmanaged", row.Name, "停止推送，保留原有远端内容")
			}
			continue
		}
		if had && (before.Spec.TargetKind != after.Spec.TargetKind || before.Spec.Backend != after.Spec.Backend || slices.Contains(d.Fields, "substore.credentialsFile")) {
			d.warn("target_changed", row.Name, "发布目标或凭据引用变化，应用时重新核验")
		}
		if m := meta[row.Name]; !remote && (m.RemoteEnabled || m.LastPushedTargetID != "") {
			d.warn("target_unknown", row.Name, "已有远端发布记录，当前目标无法确认")
		}
		if counts[1] > 0 {
			continue
		}
		guard := after.Spec.EmptyGuard == nil || *after.Spec.EmptyGuard
		if row.To > 0 {
			d.warn("awaiting_verification", row.Name, fmt.Sprintf("等待验证 %d 条期望线路", row.To))
		} else if !remote {
			d.warn("no_match", row.Name, "当前无匹配线路，请检查地区、角色和选择器")
		}
		if remote {
			if !guard {
				d.warn("remote_clear_risk", row.Name, "空内容保护已关闭，可能清空远端内容")
			} else if row.To == 0 {
				d.warn("empty_guard", row.Name, "无匹配线路，将触发空内容保护，请检查地区、角色和选择器")
			} else {
				d.warn("guard_pending", row.Name, "验证前远端空推送将受 emptyGuard 保护")
			}
		}
	}
	return d, nil
}

func (rt meshRuntime) writeSpecDiff(d specDiff, jsonOut bool) error {
	if jsonOut {
		_, err := rt.stdout.Write(asJSON(d))
		return err
	}
	var b strings.Builder
	label := map[string]string{"history": "历史对比", "file": "变更预览", "rollback": "回滚预览"}[d.Mode]
	fmt.Fprintf(&b, "ClusterSpec %s · 修订 %d → %d · 集群代数 %d → %d\n", label, d.FromRevision, d.ToRevision, d.FromGen, d.ToGen)
	if d.RollbackFrom != 0 {
		fmt.Fprintf(&b, "恢复修订 %d 的声明，按当前成员重新编译。添加 --apply 执行。\n", d.RollbackFrom)
	}
	if len(d.Fields) > 0 {
		fmt.Fprintf(&b, "声明变更  %s\n", strings.Join(d.Fields, "、"))
	}
	names := map[string]string{"modified": "修改", "unchanged": "不变", "added": "新增", "removed": "移除"}
	fmt.Fprintln(&b, "\n节点变更")
	for _, n := range d.Nodes {
		fmt.Fprintf(&b, "  %-7s %s  上游 %d → %d  %s\n", n.Name, names[n.Change], n.From, n.To, strings.Join(n.Details, "，"))
	}
	fmt.Fprintln(&b, "\n订阅变更")
	for _, s := range d.Subscriptions {
		status := names[s.Change]
		if s.Change != "removed" {
			if !s.Enabled {
				status += " · 停用"
			} else if slices.Contains(s.Fields, "enabled") {
				status += " · 启用"
			}
		}
		fmt.Fprintf(&b, "  %-18s %s  期望 %d → %d (%+d)  新增 %d 移除 %d", s.Name, status, s.From, s.To, s.To-s.From, s.Added, s.Removed)
		if s.PublishableTo != nil {
			fmt.Fprintf(&b, "  当前可发布 %d → %d", *s.PublishableFrom, *s.PublishableTo)
		}
		fmt.Fprintln(&b)
	}
	if len(d.Risks) > 0 {
		fmt.Fprintln(&b, "\n风险提示")
	}
	for _, r := range d.Risks {
		fmt.Fprintf(&b, "  ! %s %s\n", r.Name, r.Message)
	}
	fmt.Fprintf(&b, "\n汇总  %d 个节点变更，%d 个不变，预计 %d 个需要重载", d.Summary.Changed, d.Summary.Unchanged, d.Summary.Reload)
	if d.Mode != "history" {
		fmt.Fprintf(&b, "，当前 %d 个待协调", d.Summary.Pending)
	}
	_, err := fmt.Fprintln(rt.stdout, b.String())
	return err
}
