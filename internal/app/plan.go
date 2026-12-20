package app

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"xrayctl/internal/core"
)

// Only project public connection settings. A node or bundle includes secrets.
type planEndpoint struct {
	Host    string `json:"host,omitempty"`
	Port    int    `json:"port"`
	SNI     string `json:"sni"`
	Zone    string `json:"zone"`
	Version string `json:"version,omitempty"`
}

type planRule struct {
	Action string `json:"action"`
	Layer  string `json:"layer"`
	Zone   string `json:"zone"`
	Port   int    `json:"port"`
}

type deploymentPlan struct {
	Before        *planEndpoint `json:"before"`
	After         planEndpoint  `json:"after"`
	Service       string        `json:"service"`
	Enable        bool          `json:"enable"`
	UpgradeCore   bool          `json:"upgrade_core"`
	ClientChanged bool          `json:"client_changed"`
	Firewall      []planRule    `json:"firewall"`
	AutoSNI       *sniReport    `json:"auto_sni,omitempty"`
}

func writePlan(out io.Writer, jsonOutput bool, prior serviceState, old selection, current, next node, changes []change, auto *sniReport) error {
	p := deploymentPlan{
		AutoSNI: auto,
		After:   planEndpoint{next.Host, next.Port, next.SNI, next.Zone, core.Version},
		Service: "start", Enable: !prior.enabled, ClientChanged: true,
		Firewall: make([]planRule, 0, len(changes)),
	}
	if old.Port != 0 {
		p.Before = &planEndpoint{current.Host, old.Port, old.SNI, old.Zone, old.version()}
	}
	if old.Revision != "" {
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
			if p.UpgradeCore || !bytes.Equal(before.server, after.server) {
				p.Service = "restart"
			}
		}
	}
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
		fmt.Fprintf(&b, "%s · %s:%d/TCP · SNI %s · 区域 %s · Xray %s\n", label, e.Host, e.Port, e.SNI, e.Zone, e.Version)
	}
	if p.Before == nil {
		b.WriteString("当前 · 尚未部署\n")
	} else {
		endpoint("当前", *p.Before)
	}
	endpoint("计划", p.After)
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
	if p.ClientChanged {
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
