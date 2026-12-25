package app

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
)

type configChange struct {
	Field              string `json:"field"`
	Name               string `json:"name,omitempty"`
	Before             any    `json:"before"`
	After              any    `json:"after"`
	CredentialsChanged bool   `json:"credentials_changed,omitempty"`
}

type diffEndpoint struct {
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	SNI      string `json:"sni,omitempty"`
	Auth     string `json:"auth,omitempty"`
	TLS      bool   `json:"tls,omitempty"`
}

func (e diffEndpoint) String() string {
	if e.Protocol == socks || e.Protocol == httpProxy {
		auth := "无"
		if e.Auth == "password" {
			auth = "密码"
		}
		if e.TLS {
			return fmt.Sprintf("https %s:%d (SNI %s，认证 %s)", e.Host, e.Port, e.SNI, auth)
		}
		return fmt.Sprintf("%s %s:%d (认证 %s)", e.Protocol, e.Host, e.Port, auth)
	}
	return fmt.Sprintf("%s %s:%d (SNI %s)", e.Protocol, e.Host, e.Port, e.SNI)
}

type revisionDiff struct {
	From          string         `json:"from"`
	To            string         `json:"to"`
	Changed       bool           `json:"changed"`
	ServerChanged bool           `json:"server_changed"`
	ClientChanged bool           `json:"client_changed"`
	Changes       []configChange `json:"changes"`
}

func showDiff(path, from, to string, jsonOutput bool, out io.Writer) error {
	if err := checkPending(path); err != nil {
		return err
	}
	s, err := load(path)
	if err != nil {
		return err
	}
	if s.Revision == "" {
		return errors.New("没有已部署的节点")
	}
	if from == "" {
		from = s.Previous
		if from == "" {
			return errors.New("没有上一修订，请用 history 查看可比较的修订")
		}
	}
	if to == "" {
		to = s.Revision
	}
	dir := filepath.Dir(path)
	current, err := readNode(dir, s.Revision)
	if err != nil {
		return err
	}
	before, err := current.relatedRevision(dir, from)
	if err != nil {
		return err
	}
	after := before
	if from != to {
		after, err = current.relatedRevision(dir, to)
		if err != nil {
			return err
		}
	}
	diff, err := compareRevisions(before, after)
	if err != nil {
		return err
	}
	if !jsonOutput {
		return diff.writeText(out)
	}
	_, err = out.Write(asJSON(diff))
	return err
}

func compareRevisions(a, b node) (revisionDiff, error) {
	d := revisionDiff{From: a.id(), To: b.id(), Changes: []configChange{}}
	if d.From == d.To {
		return d, nil
	}
	left, err := a.render()
	if err != nil {
		return d, err
	}
	right, err := b.render()
	if err != nil {
		return d, err
	}
	d.Changed = true
	d.ServerChanged = !bytes.Equal(left.server, right.server)
	d.ClientChanged = !bytes.Equal(left.uri, right.uri)
	// Only project explicitly public fields. Never serialize nodes, upstreams
	// or rendered bundles, even for a change that affects credentials alone.
	add := func(field string, before, after any) {
		d.Changes = append(d.Changes, configChange{Field: field, Before: before, After: after})
	}
	if a.Host != b.Host {
		add("host", a.Host, b.Host)
	}
	if a.Port != b.Port {
		add("port", a.Port, b.Port)
	}
	if a.SNI != b.SNI {
		add("sni", a.SNI, b.SNI)
	}
	if a.Hy2.mode() != b.Hy2.mode() || a.udpPort() != b.udpPort() || a.Hy2 != nil && b.Hy2 != nil && *a.Hy2 != *b.Hy2 {
		info := func(n node) string {
			if n.Hy2 == nil {
				return "off"
			}
			return fmt.Sprintf("%s %d/UDP %s %s", n.Hy2.mode(), n.Hy2.Port, n.Hy2.SNI, n.Hy2.Pin)
		}
		add("hy2", info(a), info(b))
	}
	if a.Links != nil || b.Links != nil {
		if changes := changedLinks(a, b); len(changes) > 0 {
			d.ClientChanged = true
			add("links", nil, changes)
		}
	}
	if a.Zone != b.Zone {
		add("zone", a.Zone, b.Zone)
	}
	if oldTags, newTags := a.tagList(), b.tagList(); !slices.Equal(oldTags, newTags) {
		add("tags", oldTags, newTags)
	}
	if a.directMode() != b.directMode() {
		add("direct", a.directMode(), b.directMode())
	}
	if a.RetiredDefault != b.RetiredDefault {
		add("retired_default", a.RetiredDefault, b.RetiredDefault)
	}
	if a.MLKEMHint != b.MLKEMHint {
		add("mlkem_hint", a.MLKEMHint, b.MLKEMHint)
	}
	if a.RouteLabels != b.RouteLabels || a.InOutLabels != b.InOutLabels || a.NameSuffix != b.NameSuffix ||
		(a.Tag == "") != (b.Tag == "") || (a.directMode() == b.directMode() && a.DirectUsesTag != b.DirectUsesTag) {
		names := func(n node) []string {
			routes := n.routeSummary()
			var labels []string
			for _, route := range routes.Upstreams {
				labels = append(labels, route.DisplayName)
			}
			if routes.DirectDisplayName != "" {
				labels = append(labels, routes.DirectDisplayName)
			}
			return labels
		}
		add("display_names", names(a), names(b))
	}
	if (a.Mesh == nil) != (b.Mesh == nil) || (a.Mesh != nil && b.Mesh != nil && *a.Mesh != *b.Mesh) {
		meshView := func(m *meshNodeConfig) any {
			if m == nil {
				return nil
			}
			return object{
				"cluster_id":   m.ClusterID,
				"node_id":      m.NodeID,
				"node_name":    m.NodeName,
				"control_port": m.ControlPort,
				"no_proxy":     m.NoProxy,
				"has_exit":     m.ExitUUID != "",
				"has_hy2_exit": m.ExitHy2Auth != "",
			}
		}
		credsChanged := a.Mesh != nil && b.Mesh != nil &&
			(a.Mesh.ControlUUID != b.Mesh.ControlUUID || a.Mesh.ExitUUID != b.Mesh.ExitUUID || a.Mesh.ExitHy2Auth != b.Mesh.ExitHy2Auth)
		d.Changes = append(d.Changes, configChange{
			Field:              "mesh",
			Before:             meshView(a.Mesh),
			After:              meshView(b.Mesh),
			CredentialsChanged: credsChanged,
		})
	}
	byName := make(map[string]upstream, len(b.Upstreams))
	for _, up := range b.Upstreams {
		byName[up.Name] = up
	}
	endpoint := func(u upstream) any {
		if u.Name == "" {
			return nil
		}
		return diffEndpoint{Protocol: u.protocol(), Host: u.Host, Port: u.Port, SNI: u.SNI, Auth: u.authMode(), TLS: u.TLS}
	}
	for _, prev := range a.Upstreams {
		next, exists := byName[prev.Name]
		if prev != next {
			d.Changes = append(d.Changes, configChange{
				Field: "upstream", Name: prev.Name, Before: endpoint(prev), After: endpoint(next),
				CredentialsChanged: exists && (prev.UUID != next.UUID || prev.Public != next.Public || prev.ShortID != next.ShortID || prev.Auth != next.Auth || prev.Pin != next.Pin || prev.User != next.User || prev.Pass != next.Pass),
			})
		}
	}
	for _, up := range b.Upstreams {
		if !a.hasUpstream(up.Name) {
			d.Changes = append(d.Changes, configChange{Field: "upstream", Name: up.Name, After: endpoint(up)})
		}
	}
	return d, nil
}

func (d revisionDiff) writeText(out io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "修订 %s → %s\n", d.From, d.To)
	if !d.Changed {
		_, err := io.WriteString(out, b.String()+"配置无变化\n")
		return err
	}
	labels := map[string]string{"hy2": "Hy2 入口", "links": "客户端链接", "host": "入口地址", "port": "端口", "sni": "SNI", "zone": "区域", "tags": "标签",
		"direct": "直出模式", "retired_default": "保留已停用的默认身份", "mlkem_hint": "握手提示", "display_names": "显示名", "upstream": "上游", "mesh": "集群配置"}
	for _, c := range d.Changes {
		label := labels[c.Field]
		if c.Name != "" {
			label += " " + c.Name
		}
		before, after := fmt.Sprint(c.Before), fmt.Sprint(c.After)
		if c.Field == "tags" || c.Field == "display_names" {
			before, after = fmt.Sprintf("%q", c.Before), fmt.Sprintf("%q", c.After)
		}
		switch {
		case c.Before == nil:
			fmt.Fprintf(&b, "+ %s · %s", label, after)
		case c.After == nil:
			fmt.Fprintf(&b, "- %s · %s", label, before)
		case c.CredentialsChanged && before == after:
			fmt.Fprintf(&b, "%s · %s", label, before)
		default:
			fmt.Fprintf(&b, "%s · %s → %s", label, before, after)
		}
		if c.CredentialsChanged {
			b.WriteString(" · 上游凭据已变更")
		}
		b.WriteByte('\n')
	}
	change := map[bool]string{true: "有变化", false: "不变"}
	fmt.Fprintf(&b, "服务端配置%s · 修订内客户端链接%s\n", change[d.ServerChanged], change[d.ClientChanged])
	_, err := io.WriteString(out, b.String())
	return err
}
