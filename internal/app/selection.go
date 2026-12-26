package app

import (
	"context"
	"errors"
	"slices"
	"strings"

	"xrayctl/internal/probe"
)

type options struct {
	path, pool, target, ports string
	port                      int
	rotatePort, rotateSNI     bool
	needUDP                   bool
	autoSNI                   bool
	sniDir                    string
	zone                      string
	dry                       bool
}

func selectParams(ctx context.Context, o options, check probe.CheckFunc, fw firewallCmd) ([]byte, error) {
	unlock, err := begin(o.path, o.dry)
	if err != nil {
		return nil, err
	}
	defer unlock()
	old, err := load(o.path)
	if err != nil {
		return nil, err
	}
	if old.Revision != "" {
		return nil, errors.New("已部署实例请使用 up 变更，避免独立修改防火墙")
	}
	next, err := choose(o, old, 0, func(names []string, exclude string) (string, error) {
		return probe.PickSNI(ctx, names, exclude, check)
	}, fw.zone)
	if err != nil {
		return nil, err
	}
	next, changes, err := fw.plan(old, next)
	if err != nil {
		return nil, err
	}
	if !o.dry {
		d := deployment{fw: fw}
		if err := d.apply(o.path, old, next, serviceState{}, changes, nil, nil); err != nil {
			return nil, err
		}
	}
	return asJSON(next), nil
}

func choose(o options, old selection, activePort int, pick func([]string, string) (string, error), resolveZone func(string) (string, error)) (selection, error) {
	var err error
	if o.path == "" || (o.target != "" && o.pool != "") || (o.port != 0 && o.ports != "") || o.port < 0 || o.port > 65535 ||
		(o.rotatePort && o.port != 0) || (o.rotateSNI && o.target != "") {
		return selection{}, errors.New("参数无效或冲突，参见子命令 --help")
	}
	if old.Schema == "" && (o.rotateSNI || o.rotatePort) {
		return selection{}, errors.New("首次选择无需指定轮换选项")
	}
	var names []string
	if o.pool != "" || o.sniDir != "" || (o.autoSNI && (old.SNI == "" || o.rotateSNI)) {
		names, err = candidates(o)
	} else if o.target != "" {
		names, err = probe.Domains(o.target)
		if err == nil && (len(names) != 1 || names[0] != strings.ToLower(o.target)) {
			return selection{}, errors.New("--target 仅接受单个域名")
		}
	} else if old.SNI != "" && !o.rotateSNI {
		names = []string{old.SNI}
	} else {
		return selection{}, errors.New("请通过 --sni-file 提供授权域名列表，或用 --target 指定域名")
	}
	if err != nil {
		return selection{}, err
	}
	exclude := ""
	if o.rotateSNI {
		exclude = old.SNI
	} else if old.SNI != "" && o.target == "" {
		if !slices.Contains(names, old.SNI) {
			return selection{}, errors.New("旧 SNI 已不在列表中，请用 --rotate-sni 明确更换")
		}
		names = []string{old.SNI}
	}
	ports := o.ports
	if ports == "" {
		ports = "49152-65535"
	}
	lo, hi, err := probe.PortRange(ports)
	if err != nil {
		return selection{}, err
	}
	skip := 0
	if o.port != 0 {
		lo, hi = o.port, o.port
	} else if o.rotatePort {
		skip = old.Port
	} else if old.Port != 0 {
		if o.ports != "" && (old.Port < lo || old.Port > hi) {
			return selection{}, errors.New("旧端口不在指定范围，请用 --rotate-port 明确更换")
		}
		lo, hi = old.Port, old.Port
	}
	if o.zone == "" {
		o.zone = old.Zone
	}
	zone, err := resolveZone(o.zone)
	if err != nil {
		return selection{}, err
	}
	name, err := pick(names, exclude)
	if err != nil {
		return selection{}, err
	}
	port := activePort
	if o.rotatePort || lo != hi || lo != activePort {
		port, err = probe.PickPortWithUDP(lo, hi, skip, o.needUDP)
	}
	if err != nil {
		return selection{}, err
	}
	next := selection{Schema: schema, Port: port, SNI: name, Target: name + ":443", Zone: zone}
	return next, nil
}
