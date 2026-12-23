package app

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"strings"

	"xrayctl/internal/core"
)

// Only project public connection settings. A node or bundle includes secrets.
type routeEndpoint struct {
	Name        string `json:"name"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	DisplayName string `json:"display_name"`
}

type publicRoutes []routeEndpoint

type routeSummary struct {
	Upstreams         publicRoutes `json:"upstreams"`
	Direct            string       `json:"direct,omitempty"`
	DirectDisplayName string       `json:"direct_display_name,omitempty"`
}

func (n node) routeSummary() routeSummary {
	routes := routeSummary{Upstreams: make(publicRoutes, 0, len(n.Upstreams)), Direct: n.directMode()}
	for _, up := range n.Upstreams {
		routes.Upstreams = append(routes.Upstreams, routeEndpoint{up.Name, up.Host, up.Port, n.routeDisplayName(up.Name)})
	}
	if n.AllowDirect || len(n.Upstreams) == 0 {
		routes.DirectDisplayName = n.routeDisplayName(directRoute)
	}
	return routes
}

func (routes routeSummary) description() string {
	if len(routes.Upstreams) == 0 {
		return "出站 · 直连 · 节点名称 " + routes.DirectDisplayName
	}
	var lines []string
	for _, route := range routes.Upstreams {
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
	Action string `json:"action"`
	Layer  string `json:"layer"`
	Zone   string `json:"zone"`
	Port   int    `json:"port"`
}

type deploymentPlan struct {
	Before          *planEndpoint `json:"before"`
	After           planEndpoint  `json:"after"`
	Changed         bool          `json:"changed"`
	Service         string        `json:"service"`
	Enable          bool          `json:"enable"`
	UpgradeCore     bool          `json:"upgrade_core"`
	OverwriteServer bool          `json:"overwrite_server,omitempty"`
	ClientChanged   bool          `json:"client_changed"`
	Firewall        []planRule    `json:"firewall"`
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
	if old.Port != 0 {
		p.Before = &planEndpoint{Host: current.Host, Port: old.Port, SNI: old.SNI, Zone: old.Zone, Version: old.version()}
	}
	if old.Revision != "" {
		p.Before.routeSummary = current.routeSummary()
		p.Before.Tag = current.displayName()
		p.Before.MLKEMHint = current.MLKEMHint
		p.Before.Revision = old.Revision
		p.After.Revision = next.id()
		before, err := current.render()
		if err != nil {
			return err
		}
		after, err := next.render()
		if err != nil {
			return err
		}
		p.UpgradeCore = old.version() != core.Version
		p.ClientChanged = !bytes.Equal(before.uri, after.uri)
		if prior.active {
			p.Service = "keep"
			if p.OverwriteServer || p.UpgradeCore || !bytes.Equal(before.server, after.server) {
				p.Service = "restart"
			}
		}
	}
	p.Changed = p.Service != "keep" || p.Enable || old.Revision != p.After.Revision || len(changes) > 0
	for _, c := range changes {
		r := planRule{"remove", "runtime", c.Rule.Zone, c.Rule.Port}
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
	if p.ClientChanged && p.Before != nil && p.Before.Version != "" &&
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
		fmt.Fprintf(&b, "防火墙 · %s%s规则 · %s %d/TCP\n", op, layer, r.Zone, r.Port)
	}
	return b.String()
}
