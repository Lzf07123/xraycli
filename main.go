package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type selection struct {
	Schema       string `json:"schema"`
	Port         int    `json:"port"`
	SNI          string `json:"sni"`
	Target       string `json:"target"`
	Zone         string `json:"zone"`
	OwnRuntime   bool   `json:"managed_runtime"`
	OwnPermanent bool   `json:"managed_permanent"`
	Revision     string `json:"revision,omitempty"`
	Previous     string `json:"previous,omitempty"`
}

const schema = "xrayctl/selection/v1"

type options struct {
	path, pool, target, ports string
	port                      int
	rotatePort, rotateSNI     bool
	zone                      string
	dry                       bool
}

func readSmall(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 65537))
	if len(b) > 65536 {
		return "", errors.New("文件超过 64 KiB")
	}
	return string(b), err
}

func load(path string) (selection, error) {
	var s selection
	data, err := readSmall(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	dec := json.NewDecoder(strings.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&s) != nil || dec.Decode(new(any)) != io.EOF || !s.valid() {
		return selection{}, errors.New("状态文件格式错误或来自其他程序，拒绝覆盖")
	}
	return s, nil
}

func (s selection) valid() bool {
	if s.Schema != schema || s.Port < 1 || s.Port > 65535 || s.Target != s.SNI+":443" {
		return false
	}
	if s.Revision != "" && !revisionID.MatchString(s.Revision) || s.Previous != "" && (s.Revision == "" || !revisionID.MatchString(s.Previous)) {
		return false
	}
	names, err := domains(s.SNI)
	return err == nil && len(names) == 1 && names[0] == s.SNI &&
		(zoneName.MatchString(s.Zone) || (s.Zone == "" && !s.OwnRuntime && !s.OwnPermanent && s.Revision == ""))
}

func save(path string, data []byte) error {
	return saveMode(path, data, 0600)
}

func saveMode(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".selection-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func selectParams(ctx context.Context, o options, check checkFunc, fw firewallCmd) ([]byte, error) {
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
	next, err := choose(ctx, o, old, 0, check, fw)
	if err != nil {
		return nil, err
	}
	next, changes, err := fw.plan(old, next)
	if err != nil {
		return nil, err
	}
	if !o.dry {
		d := deployment{fw: fw}
		if err := d.apply(o.path, old, next, serviceState{}, changes, nil); err != nil {
			return nil, err
		}
	}
	return asJSON(next), nil
}

func choose(ctx context.Context, o options, old selection, activePort int, check checkFunc, fw firewallCmd) (selection, error) {
	var err error
	if o.path == "" || (o.target != "" && o.pool != "") || (o.port != 0 && o.ports != "") || o.port < 0 || o.port > 65535 ||
		(o.rotatePort && o.port != 0) || (o.rotateSNI && o.target != "") {
		return selection{}, errors.New("参数无效或冲突，参见子命令 -h")
	}
	if old.Schema == "" && (o.rotateSNI || o.rotatePort) {
		return selection{}, errors.New("首次选择无需指定轮换选项")
	}
	var names []string
	if o.pool != "" {
		data, e := readSmall(o.pool)
		if e != nil {
			return selection{}, e
		}
		names, err = domains(data)
	} else if o.target != "" {
		names, err = domains(o.target)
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
	lo, hi, err := portRange(ports)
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
	zone, err := fw.zone(o.zone)
	if err != nil {
		return selection{}, err
	}
	name, err := pickSNI(ctx, names, exclude, check)
	if err != nil {
		return selection{}, err
	}
	port := activePort
	if o.rotatePort || lo != hi || lo != activePort {
		port, err = pickPort(lo, hi, skip)
	}
	if err != nil {
		return selection{}, err
	}
	next := selection{Schema: schema, Port: port, SNI: name, Target: name + ":443", Zone: zone}
	return next, nil
}
