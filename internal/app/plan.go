package app

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"xrayctl/internal/core"
)

// Only project public connection settings. A node or bundle includes secrets.
type routeEndpoint struct {
	Protocol    string `json:"protocol"`
	Name        string `json:"name"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	DisplayName string `json:"display_name"`
	Auth        string `json:"auth,omitempty"`
	TLS         bool   `json:"tls,omitempty"`
	UDP         string `json:"udp,omitempty"`
	Source      string `json:"source,omitempty"`
	PeerID      string `json:"peer_id,omitempty"`
	PeerStatus  string `json:"peer_status,omitempty"`
}

type publicRoutes []routeEndpoint

type publicLink struct {
	Protocol    string `json:"protocol"`
	Port        int    `json:"port"`
	Upstream    string `json:"upstream,omitempty"`
	Exit        string `json:"exit_protocol"`
	ExitPort    int    `json:"exit_port,omitempty"`
	Emergency   bool   `json:"emergency"`
	DisplayName string `json:"display_name"`
}

type routeSummary struct {
	Hy2Mode           string       `json:"hy2_mode"`
	Hy2Port           int          `json:"hy2_port,omitempty"`
	Hy2SNI            string       `json:"hy2_sni,omitempty"`
	Trust             string       `json:"hy2_trust,omitempty"`
	Pin               string       `json:"hy2_pin_sha256,omitempty"`
	Expires           string       `json:"hy2_expires,omitempty"`
	Links             []publicLink `json:"links,omitempty"`
	Upstreams         publicRoutes `json:"upstreams"`
	Direct            string       `json:"direct,omitempty"`
	DirectDisplayName string       `json:"direct_display_name,omitempty"`
}

func (n node) routeSummary() routeSummary {
	routes := routeSummary{Hy2Mode: n.Hy2.mode(), Hy2Port: n.udpPort(), Upstreams: make(publicRoutes, 0, len(n.Upstreams)), Direct: n.directMode()}
	for _, up := range n.Upstreams {
		routes.Upstreams = append(routes.Upstreams, routeEndpoint{
			Protocol: up.protocol(), Name: up.Name, Host: up.Host, Port: up.Port,
			DisplayName: n.routeDisplayName(up.Name),
			Auth:        up.authMode(), TLS: up.TLS, UDP: up.udpCapability(),
			Source: up.sourceKind(), PeerID: up.PeerID,
		})
	}
	if n.AllowDirect || len(n.Upstreams) == 0 {
		routes.DirectDisplayName = n.routeDisplayName(directRoute)
	}
	if h := n.Hy2; h != nil {
		routes.Hy2SNI, routes.Trust, routes.Pin = h.SNI, "ca", h.Pin
		if h.Pin != "" || h.Cert == "" {
			routes.Trust = "pinSHA256"
		}
		if h.Cert == "" {
			routes.Expires = "待生成"
		} else if expiry, _ := h.checkCertificate(); !expiry.IsZero() {
			routes.Expires = expiry.UTC().Format(time.RFC3339)
		}
	}
	if n.Links != nil {
		for _, p := range n.paths() {
			link := publicLink{Protocol: p.protocol, Port: n.Port, Exit: p.exit, Emergency: p.emergency(), DisplayName: n.linkName(p.protocol, p.name)}
			if p.protocol == hy2 {
				link.Port = n.udpPort()
			}
			for _, up := range n.Upstreams {
				if up.Name == p.name {
					link.Upstream, link.ExitPort = up.Name, up.Port
					break
				}
			}
			routes.Links = append(routes.Links, link)
		}
	}
	return routes
}

func (routes routeSummary) description() string {
	if len(routes.Links) != 0 {
		var lines []string
		if routes.Hy2Port != 0 {
			lines = append(lines, fmt.Sprintf("Hy2 · %d/UDP · %s · SNI %s · %s · 到期 %s", routes.Hy2Port, routes.Hy2Mode, routes.Hy2SNI, routes.Trust, routes.Expires))
			if routes.Pin != "" {
				lines = append(lines, "SHA-256 · "+routes.Pin)
			}
		} else {
			lines = append(lines, "Hy2 入口已关闭")
		}
		for _, link := range routes.Links {
			group, exit := "日常", "本机直出"
			if link.Emergency {
				group = "应急"
			}
			if link.Upstream != "" {
				exit = fmt.Sprintf("%s %s:%d", link.Upstream, link.Exit, link.ExitPort)
			}
			lines = append(lines, fmt.Sprintf("%s · %s:%d → %s · %s", group, link.Protocol, link.Port, exit, link.DisplayName))
		}
		return strings.Join(lines, "\n")
	}
	if len(routes.Upstreams) == 0 {
		return "出站 · 直连 · 节点名称 " + routes.DirectDisplayName
	}
	var lines []string
	for _, route := range routes.Upstreams {
		if route.Protocol == socks || route.Protocol == httpProxy {
			udp := "UDP 未验证"
			if route.UDP == "unsupported" {
				udp = "不支持 UDP"
			}
			lines = append(lines, fmt.Sprintf("出站 · 中转 %s (%s，%s) → %s:%d · 节点名称 %s", route.Name, displayProtocol(route.Protocol, route.TLS), udp, route.Host, route.Port, route.DisplayName))
			continue
		}
		lines = append(lines, fmt.Sprintf("出站 · 中转 %s → %s:%d · 节点名称 %s", route.Name, route.Host, route.Port, route.DisplayName))
	}
	switch routes.Direct {
	case directOriginal:
		lines = append(lines, "出站 · 本机直出（原入口凭据） · 节点名称 "+routes.DirectDisplayName)
	case directSeparate:
		lines = append(lines, "出站 · 本机直出（独立凭据） · 节点名称 "+routes.DirectDisplayName)
	}
	return strings.Join(lines, "\n")
}

func (routes publicRoutes) names() []string {
	if len(routes) == 0 {
		return []string{defaultRoute}
	}
	names := make([]string, len(routes))
	for i, r := range routes {
		names[i] = r.Name
	}
	return names
}

type planEndpoint struct {
	routeSummary
	Host      string `json:"host,omitempty"`
	Port      int    `json:"port"`
	SNI       string `json:"sni"`
	Zone      string `json:"zone"`
	Version   string `json:"version,omitempty"`
	Tag       string `json:"tag,omitempty"`
	MLKEMHint bool   `json:"mlkem_hint,omitempty"`
	Revision  string `json:"revision,omitempty"`
}

type planRule struct {
	Protocol string `json:"protocol"`
	Action   string `json:"action"`
	Layer    string `json:"layer"`
	Zone     string `json:"zone"`
	Port     int    `json:"port"`
}

const pinChangeWarning = "证书信任将变化，所有引用此入口的客户端和中转服务器均须更新信任信息并复测。"

type deploymentPlan struct {
	LinkChanges     []string      `json:"link_changes,omitempty"`
	PinChanged      bool          `json:"hy2_pin_changed,omitempty"`
	Before          *planEndpoint `json:"before"`
	After           planEndpoint  `json:"after"`
	Changed         bool          `json:"changed"`
	Service         string        `json:"service"`
	Enable          bool          `json:"enable"`
	UpgradeCore     bool          `json:"upgrade_core"`
	OverwriteServer bool          `json:"overwrite_server,omitempty"`
	ClientChanged   bool          `json:"client_changed"`
	Firewall        []planRule    `json:"firewall"`
	Warnings        []string      `json:"warnings,omitempty"`
	AutoSNI         *sniReport    `json:"auto_sni,omitempty"`
}

func writePlan(out io.Writer, jsonOutput bool, prior serviceState, old selection, current, next node, changes []change, auto *sniReport) error {
	p := deploymentPlan{
		AutoSNI:         auto,
		OverwriteServer: prior.overwriteHash != "",
		After:           planEndpoint{Host: next.Host, Port: next.Port, SNI: next.SNI, Zone: next.Zone, Version: core.Version, Tag: next.displayName(), MLKEMHint: next.MLKEMHint, routeSummary: next.routeSummary()},
		Service:         "start", Enable: !prior.enabled, ClientChanged: true,
		Firewall: make([]planRule, 0, len(changes)),
	}
	for _, up := range next.Upstreams {
		p.Warnings = append(p.Warnings, up.warnings()...)
	}
	if w := next.hy2HostMismatchWarning(); w != "" {
		p.Warnings = append(p.Warnings, w)
	}
	if next.Links != nil || current.Links != nil {
		p.LinkChanges = changedLinks(current, next)
		p.PinChanged = current.Hy2 != nil && next.Hy2 != nil && (current.Hy2.Pin != next.Hy2.Pin || next.Hy2.Cert == "")
	}
	if old.Port != 0 {
		p.Before = &planEndpoint{Host: current.Host, Port: old.Port, SNI: old.SNI, Zone: old.Zone, Version: old.version()}
	}
	if old.Revision != "" {
		p.Before.routeSummary = current.routeSummary()
		p.Before.Tag = current.displayName()
		p.Before.MLKEMHint = current.MLKEMHint
		p.Before.Revision = old.Revision
		if !next.pendingLinks() {
			p.After.Revision = next.id()
		}
		before, err := current.render()
		if err != nil {
			return err
		}
		after, err := next.render()
		if err != nil {
			return err
		}
		p.UpgradeCore = old.version() != core.Version
		p.ClientChanged = !bytes.Equal(before.uri, after.uri) || len(p.LinkChanges) > 0
		if prior.active {
			p.Service = "keep"
			if p.OverwriteServer || p.UpgradeCore || !bytes.Equal(before.server, after.server) {
				p.Service = "restart"
			}
		}
	}
	p.Changed = p.Service != "keep" || p.Enable || old.Revision != p.After.Revision || len(changes) > 0
	for _, c := range changes {
		r := planRule{c.Rule.protocol(), "remove", "runtime", c.Rule.Zone, c.Rule.Port}
		if c.On {
			r.Action = "add"
		}
		if c.Rule.Permanent {
			r.Layer = "permanent"
		}
		p.Firewall = append(p.Firewall, r)
	}
	if jsonOutput {
		_, err := out.Write(asJSON(p))
		return err
	}
	_, err := io.WriteString(out, p.text())
	return err
}

func (p deploymentPlan) text() string {
	var b strings.Builder
	b.WriteString("变更预览 · 未写入，随机结果可能改变\n")
	endpoint := func(label string, e planEndpoint) {
		if e.Version == "" {
			fmt.Fprintf(&b, "%s · 已选参，尚未部署 · %d/TCP · SNI %s · 区域 %s\n", label, e.Port, e.SNI, e.Zone)
			return
		}
		fmt.Fprintf(&b, "%s · %s:%d/TCP · SNI %s · 区域 %s · Xray %s · 入口名称 %s\n", label, e.Host, e.Port, e.SNI, e.Zone, e.Version, e.Tag)
		fmt.Fprintln(&b, e.description())
	}
	if p.Before == nil {
		b.WriteString("当前 · 尚未部署\n")
	} else {
		endpoint("当前", *p.Before)
	}
	endpoint("计划", p.After)
	if p.OverwriteServer {
		b.WriteString("--force 将覆盖与当前修订不一致的 server.json，文件中的手动改动会丢失\n")
	}
	if len(p.After.Upstreams) != 0 {
		b.WriteString("正式部署时逐条验证全部线路，失败则不提交\n")
	} else if p.Before != nil && len(p.Before.Upstreams) > 0 {
		b.WriteString("恢复直连后，原入口凭据将生效，流量从本机出站\n")
	}
	for _, warning := range p.Warnings {
		fmt.Fprintf(&b, "提示 · %s\n", warning)
	}
	if p.AutoSNI != nil {
		fmt.Fprintf(&b, "目标站点 · %s · 正式部署时验证本机 REALITY 连接\n", p.AutoSNI)
	}
	if p.UpgradeCore {
		b.WriteString("迁移核心需执行 up --upgrade-core，原核心将保留\n")
	}
	action := map[string]string{"start": "启动", "restart": "重启", "keep": "保持运行"}[p.Service]
	fmt.Fprintf(&b, "服务 · %s", action)
	if p.Enable {
		b.WriteString("，启用开机启动")
	}
	if len(p.LinkChanges) > 0 {
		b.WriteString(" · 请更新以下客户端链接\n")
		for _, entry := range p.LinkChanges {
			fmt.Fprintln(&b, entry)
		}
		if p.PinChanged {
			b.WriteString(pinChangeWarning + "\n")
		}
	} else if p.ClientChanged && p.Before != nil && p.Before.Version != "" &&
		(p.Before.Direct != p.After.Direct || !slices.Equal(p.Before.Upstreams.names(), p.After.Upstreams.names())) {
		b.WriteString(" · 线路列表变更，已移除线路的链接将失效，请更新客户端\n")
	} else if p.ClientChanged && p.Before != nil && p.Before.Revision != "" && p.Before.MLKEMHint != p.After.MLKEMHint {
		b.WriteString(" · 修订中的 REALITY 握手参数变更，请用 export 重新导出并更新客户端\n")
	} else if p.ClientChanged && p.Before != nil && p.Before.Host == p.After.Host && p.Before.Port == p.After.Port && p.Before.SNI == p.After.SNI {
		b.WriteString(" · 链接显示名变更，连接参数不变\n")
	} else if p.ClientChanged {
		b.WriteString(" · 需导入新客户端配置\n")
	} else {
		b.WriteString(" · 客户端配置不变\n")
	}
	if len(p.Firewall) == 0 {
		b.WriteString("防火墙 · 规则不变\n")
	}
	for _, r := range p.Firewall {
		op, layer := "删除", "运行时"
		if r.Action == "add" {
			op = "新增"
		}
		if r.Layer == "permanent" {
			layer = "永久"
		}
		fmt.Fprintf(&b, "防火墙 · %s%s规则 · %s %d/%s\n", op, layer, r.Zone, r.Port, strings.ToUpper(r.Protocol))
	}
	return b.String()
}

func (n node) pendingLinks() bool {
	if n.Hy2 != nil && n.Hy2.Cert == "" {
		return true
	}
	for _, p := range n.paths() {
		link := n.Links[linkKey(p.protocol, p.name)]
		if n.Links != nil && (link.Suffix == "" || p.emergency() && link.Auth == "") {
			return true
		}
	}
	return false
}

// Compare the effective client parameters, then expose only public labels.
func changedLinks(before, after node) []string {
	var changes []string
	old := map[string]node{}
	if before.UUID != "" {
		for _, p := range before.paths() {
			old[linkKey(p.protocol, p.name)] = before.clientEntry(p)
		}
	}
	for _, p := range after.paths() {
		key := linkKey(p.protocol, p.name)
		prev, ok := old[key]
		next := after.clientEntry(p)
		switch {
		case !ok:
			changes = append(changes, "新增 · "+next.displayName())
		case prev.link("") != next.link(""):
			action := "重新导入"
			pendingAuth := p.emergency() && after.Links[key].Auth == ""
			if !pendingAuth && strings.SplitN(prev.link(""), "#", 2)[0] == strings.SplitN(next.link(""), "#", 2)[0] {
				action = "仅改名"
			}
			changes = append(changes, action+" · "+next.displayName())
		}
		delete(old, key)
	}
	for _, p := range before.paths() {
		if c, ok := old[linkKey(p.protocol, p.name)]; ok {
			changes = append(changes, "停用 · "+c.displayName())
		}
	}
	return changes
}
