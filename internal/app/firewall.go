package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type firewallCmd func(...string) (string, int, error)

func runFirewallBinary(bin string, args ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return "", -1, ctx.Err()
	}
	var status *exec.ExitError
	if errors.As(err, &status) {
		return strings.TrimSpace(string(out)), status.ExitCode(), nil
	}
	return strings.TrimSpace(string(out)), 0, err
}

func firewallCLI(args ...string) (string, int, error) {
	return runFirewallBinary("/usr/bin/firewall-cmd", args...)
}

func offlineFirewallCLI(args ...string) (string, int, error) {
	return runFirewallBinary("/usr/bin/firewall-offline-cmd", args...)
}

var zoneName = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$")

func (fw firewallCmd) run(args ...string) (string, error) {
	out, rc, err := fw(args...)
	if err != nil {
		return "", fmt.Errorf("执行 firewall-cmd %s 失败 %w", strings.Join(args, " "), err)
	}
	if rc != 0 {
		return "", fmt.Errorf("firewall-cmd %s 退出码 %d，%s", strings.Join(args, " "), rc, out)
	}
	return out, nil
}

var errFirewalldStopped = errors.New("firewalld 未运行，请先检查管理端口放行策略并启动 firewalld")

func (fw firewallCmd) checkRunning() error {
	state, rc, err := fw("--state")
	if err != nil {
		return fmt.Errorf("执行 firewall-cmd --state 失败 %w", err)
	}
	if rc == 252 { // NOT_RUNNING, distinct from RUNNING_BUT_FAILED and NOT_AUTHORIZED.
		return errFirewalldStopped
	}
	if rc != 0 || state != "running" {
		return fmt.Errorf("firewalld 未正常运行，firewall-cmd --state 退出码 %d，%s", rc, state)
	}
	return nil
}

func parseActiveZones(data string, strict bool) ([]string, error) {
	var zones []string
	for _, line := range strings.Split(data, "\n") {
		if strings.TrimSpace(line) == "" || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name := fields[0]
		if !zoneName.MatchString(name) {
			if strict {
				return nil, fmt.Errorf("无法识别 firewalld 区域 %q", line)
			}
			continue
		}
		zones = append(zones, name)
	}
	return zones, nil
}

func (fw firewallCmd) activeZones() ([]string, error) {
	if err := fw.checkRunning(); err != nil {
		return nil, err
	}
	data, err := fw.run("--get-active-zones")
	if err != nil {
		return nil, err
	}
	return parseActiveZones(data, true)
}

func (fw firewallCmd) zone(want string) (string, error) {
	zones, err := fw.activeZones()
	if err != nil {
		return "", err
	}
	if len(zones) == 0 {
		return "", errors.New("没有活动的 firewalld 区域，请检查入站网卡绑定")
	}
	if want == "" && len(zones) == 1 {
		return zones[0], nil
	}
	if slices.Contains(zones, want) {
		return want, nil
	}
	return "", fmt.Errorf("请用 --zone 从活动区域中指定入站区域，可选 %s", strings.Join(zones, ", "))
}

type rule struct {
	Zone      string
	Port      int
	Permanent bool
	UDP       bool `json:",omitempty"`
}

func (r rule) protocol() string {
	if r.UDP {
		return "udp"
	}
	return "tcp"
}

func (r rule) args(op string) []string {
	args := []string{"--zone=" + r.Zone, fmt.Sprintf("--%s-port=%d/%s", op, r.Port, r.protocol())}
	if r.Permanent {
		args = append(args, "--permanent")
	}
	return args
}

func (r rule) offlineArgs(op string) []string {
	return []string{"--zone=" + r.Zone, fmt.Sprintf("--%s-port=%d/%s", op, r.Port, r.protocol())}
}

func (r rule) layer() string {
	if r.Permanent {
		return "permanent"
	}
	return "runtime"
}

func (fw firewallCmd) present(r rule) (bool, error) {
	args := r.args("query")
	out, rc, err := fw(args...)
	if err != nil {
		return false, err
	}
	if rc == 0 && out == "yes" {
		return true, nil
	}
	if rc == 1 && out == "no" {
		return false, nil
	}
	return false, fmt.Errorf("无法查询规则 %s，退出码 %d，%s", strings.Join(args, " "), rc, out)
}

type firewallState struct {
	zoneActive, runtime, permanent bool
}

// A zone can retain both rules after the last interface leaves it.
func (fw firewallCmd) inspectPort(zone string, port int, udp, zoneActive bool) (firewallState, error) {
	s := firewallState{zoneActive: zoneActive}
	var err error
	s.runtime, err = fw.present(rule{zone, port, false, udp})
	if err != nil {
		return s, err
	}
	s.permanent, err = fw.present(rule{zone, port, true, udp})
	return s, err
}

// parseSSHConnectionPort extracts the server-side SSH TCP port from SSH_CONNECTION
// ("<client_ip> <client_port> <server_ip> <server_port>").
func parseSSHConnectionPort(envVal string) int {
	fields := strings.Fields(envVal)
	if len(fields) != 4 {
		return 0
	}
	p, err := strconv.Atoi(fields[3])
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}

// offlineAllowsTCPPort inspects the offline firewalld configuration of the
// default zone to verify whether a management TCP port (such as the active SSH
// session port) will remain reachable before starting a stopped firewalld.
func offlineAllowsTCPPort(offline firewallCmd, port int) (bool, string, error) {
	if offline == nil || port < 1 || port > 65535 {
		return false, "", errors.New("无法调用 firewall-offline-cmd")
	}
	zoneOut, rc, err := offline("--get-default-zone")
	if err != nil {
		return false, "", err
	}
	if rc != 0 {
		return false, "", fmt.Errorf("firewall-offline-cmd --get-default-zone 退出码 %d，%s", rc, zoneOut)
	}
	zone := strings.TrimSpace(zoneOut)
	if !zoneName.MatchString(zone) {
		return false, "", fmt.Errorf("无法识别默认区域 %q", zone)
	}
	if targetOut, trc, terr := offline("--zone="+zone, "--get-target"); terr == nil && trc == 0 && strings.EqualFold(strings.TrimSpace(targetOut), "ACCEPT") {
		return true, zone, nil
	}
	portsOut, rc, err := offline("--zone="+zone, "--list-ports")
	if err != nil {
		return false, zone, err
	}
	if rc != 0 {
		return false, zone, fmt.Errorf("firewall-offline-cmd --list-ports 退出码 %d，%s", rc, portsOut)
	}
	for _, tok := range strings.Fields(portsOut) {
		pStr, proto, ok := strings.Cut(tok, "/")
		if !ok || !strings.EqualFold(proto, "tcp") {
			continue
		}
		if loStr, hiStr, isRange := strings.Cut(pStr, "-"); isRange {
			lo, e1 := strconv.Atoi(loStr)
			hi, e2 := strconv.Atoi(hiStr)
			if e1 == nil && e2 == nil && port >= lo && port <= hi {
				return true, zone, nil
			}
		} else if p, e := strconv.Atoi(pStr); e == nil && p == port {
			return true, zone, nil
		}
	}
	if port == 22 {
		svcOut, rc, err := offline("--zone="+zone, "--list-services")
		if err != nil {
			return false, zone, err
		}
		if rc != 0 {
			return false, zone, fmt.Errorf("firewall-offline-cmd --list-services 退出码 %d，%s", rc, svcOut)
		}
		if slices.Contains(strings.Fields(svcOut), "ssh") {
			return true, zone, nil
		}
	}
	return false, zone, nil
}

func (s firewallState) check(zone string) error {
	var err error
	if !s.zoneActive {
		err = fmt.Errorf("firewalld 区域 %s 未活动，请核对入站网卡绑定", zone)
	}
	if !s.runtime {
		err = errors.Join(err, fmt.Errorf("firewalld 区域 %s 缺少运行时规则", zone))
	}
	if !s.permanent {
		err = errors.Join(err, fmt.Errorf("firewalld 区域 %s 缺少永久规则", zone))
	}
	return err
}

func (fw firewallCmd) set(r rule, on bool) error {
	op := "remove"
	if on {
		op = "add"
	}
	_, err := fw.run(r.args(op)...)
	if err != nil {
		return err
	}
	yes, err := fw.present(r)
	if err != nil {
		return err
	}
	if yes != on {
		return fmt.Errorf("规则变更后验证失败 %v", r.args(op))
	}
	return nil
}

type change struct {
	Rule rule
	On   bool
}

// The journal and planner use the same mapping from zone, transport, port
// and layer to the ownership bit. A matching port number alone is insufficient.
func (s *selection) firewallRule(udp, permanent bool) (rule, *bool) {
	port, runtime, saved := s.Port, &s.OwnRuntime, &s.OwnPermanent
	if udp {
		port, runtime, saved = s.UDPPort, &s.OwnUDPRuntime, &s.OwnUDPPermanent
	}
	if permanent {
		runtime = saved
	}
	return rule{s.Zone, port, permanent, udp}, runtime
}

func (fw firewallCmd) plan(old, next selection) (selection, []change, error) {
	var add, remove []change
	for _, udp := range []bool{false, true} {
		for _, permanent := range []bool{false, true} {
			prev, owned := old.firewallRule(udp, permanent)
			r, manage := next.firewallRule(udp, permanent)
			if r.Port != 0 {
				present, err := fw.present(r)
				if err != nil {
					return selection{}, nil, err
				}
				if !present {
					add = append(add, change{r, true})
				}
				*manage = !present || (r == prev && *owned)
			}
			if prev != r && prev.Zone != "" && *owned {
				present, err := fw.present(prev)
				if err != nil {
					return selection{}, nil, err
				}
				if present {
					remove = append(remove, change{prev, false})
				}
			}
		}
	}
	return next, append(add, remove...), nil
}

type cleanupRuleItem struct {
	Zone     string `json:"zone"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Layer    string `json:"layer"`
	Managed  bool   `json:"managed"`
	Action   string `json:"action"`
}

type residualPortItem struct {
	Zone     string `json:"zone"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Layer    string `json:"layer"`
	Source   string `json:"source"`
	Action   string `json:"action"`
}

type cleanupFirewall struct {
	online  firewallCmd
	offline firewallCmd
	stopped bool
}

func newCleanupFirewall(online, offline firewallCmd) (cleanupFirewall, error) {
	err := online.checkRunning()
	if err == nil {
		return cleanupFirewall{online: online, offline: offline}, nil
	}
	if errors.Is(err, errFirewalldStopped) {
		return cleanupFirewall{online: online, offline: offline, stopped: true}, nil
	}
	return cleanupFirewall{}, err
}

func (cf cleanupFirewall) mode() string {
	if cf.stopped {
		return "offline"
	}
	return "online"
}

func isInvalidZone(rc int, out string) bool {
	return rc == 112 || strings.Contains(out, "INVALID_ZONE")
}

func (cf cleanupFirewall) zoneExists(zone string, permanent bool) (bool, error) {
	if cf.stopped {
		if cf.offline == nil {
			return true, errFirewalldStopped
		}
		if err := cf.online.checkRunning(); !errors.Is(err, errFirewalldStopped) {
			if err == nil {
				return true, errors.New("firewalld 已启动，请重试以在线清理规则")
			}
			return true, err
		}
		out, rc, err := cf.offline("--get-zones")
		if err != nil {
			return true, fmt.Errorf("执行 firewall-offline-cmd --get-zones 失败 %w", err)
		}
		if rc != 0 {
			return true, fmt.Errorf("firewall-offline-cmd --get-zones 退出码 %d，%s", rc, out)
		}
		return slices.Contains(strings.Fields(out), zone), nil
	}
	args := []string{"--get-zones"}
	if permanent {
		args = append(args, "--permanent")
	}
	out, err := cf.online.run(args...)
	if err != nil {
		return true, err
	}
	return slices.Contains(strings.Fields(out), zone), nil
}

func (cf cleanupFirewall) present(r rule) (present bool, zoneRemoved bool, err error) {
	if cf.stopped {
		if !r.Permanent {
			return false, false, nil
		}
		if cf.offline == nil {
			return false, false, errFirewalldStopped
		}
		if err := cf.online.checkRunning(); !errors.Is(err, errFirewalldStopped) {
			if err == nil {
				return false, false, errors.New("firewalld 已启动，请重试以在线清理规则")
			}
			return false, false, err
		}
		args := r.offlineArgs("query")
		out, rc, err := cf.offline(args...)
		if err != nil {
			return false, false, fmt.Errorf("执行 firewall-offline-cmd %s 失败 %w", strings.Join(args, " "), err)
		}
		if rc == 0 && out == "yes" {
			return true, false, nil
		}
		if rc == 1 && out == "no" {
			return false, false, nil
		}
		if isInvalidZone(rc, out) {
			exists, zErr := cf.zoneExists(r.Zone, true)
			if zErr == nil && !exists {
				return false, true, nil
			}
		}
		return false, false, fmt.Errorf("无法离线查询规则 %s，退出码 %d，%s", strings.Join(args, " "), rc, out)
	}
	args := r.args("query")
	out, rc, err := cf.online(args...)
	if err != nil {
		return false, false, err
	}
	if rc == 0 && out == "yes" {
		return true, false, nil
	}
	if rc == 1 && out == "no" {
		return false, false, nil
	}
	if isInvalidZone(rc, out) {
		exists, zErr := cf.zoneExists(r.Zone, r.Permanent)
		if zErr == nil && !exists {
			return false, true, nil
		}
	}
	return false, false, fmt.Errorf("无法查询规则 %s，退出码 %d，%s", strings.Join(args, " "), rc, out)
}

// asFirewallCmd adapts offline permanent-rule cleanup to the transactional
// firewallCmd interface without starting firewalld.
func (cf cleanupFirewall) asFirewallCmd() firewallCmd {
	if !cf.stopped {
		return cf.online
	}
	return func(args ...string) (string, int, error) {
		if len(args) == 1 && args[0] == "--state" {
			return cf.online(args...)
		}
		if cf.offline == nil {
			return "", -1, errFirewalldStopped
		}
		if err := cf.online.checkRunning(); !errors.Is(err, errFirewalldStopped) {
			if err == nil {
				return "", -1, errors.New("firewalld 已启动，请重试以在线清理规则")
			}
			return "", -1, err
		}
		if len(args) != 3 || args[2] != "--permanent" {
			return "", -1, errors.New("firewalld 未运行，仅支持离线处理永久规则")
		}
		return cf.offline(args[0], args[1])
	}
}

func (cf cleanupFirewall) planCleanup(old selection, extraOwned []rule) ([]cleanupRuleItem, []change, map[rule]bool, error) {
	type slot struct {
		rule  rule
		owned bool
	}
	var slots []slot
	index := make(map[rule]int)
	addSlot := func(r rule, owned bool) {
		if r.Zone == "" || r.Port == 0 {
			return
		}
		if i, ok := index[r]; ok {
			if owned {
				slots[i].owned = true
			}
			return
		}
		index[r] = len(slots)
		slots = append(slots, slot{rule: r, owned: owned})
	}
	if old.Zone != "" {
		for _, udp := range []bool{false, true} {
			for _, permanent := range []bool{false, true} {
				r, owned := old.firewallRule(udp, permanent)
				addSlot(r, *owned)
			}
		}
	}
	for _, r := range extraOwned {
		addSlot(r, true)
	}
	items := make([]cleanupRuleItem, 0, len(slots))
	var changes []change
	covered := make(map[rule]bool, len(slots))
	for _, s := range slots {
		covered[s.rule] = true
		item := cleanupRuleItem{
			Zone:     s.rule.Zone,
			Port:     s.rule.Port,
			Protocol: s.rule.protocol(),
			Layer:    s.rule.layer(),
			Managed:  s.owned,
		}
		if cf.stopped && !s.rule.Permanent {
			item.Action = "skipped_offline"
			items = append(items, item)
			continue
		}
		present, zoneRemoved, err := cf.present(s.rule)
		if err != nil {
			return nil, nil, nil, err
		}
		switch {
		case zoneRemoved:
			item.Action = "zone_removed"
		case s.owned && present:
			item.Action = "remove"
			changes = append(changes, change{Rule: s.rule, On: false})
		case s.owned && !present:
			item.Action = "already_absent"
		case !s.owned && present:
			item.Action = "keep_unmanaged"
		default:
			item.Action = "absent"
		}
		items = append(items, item)
	}
	return items, changes, covered, nil
}

func (cf cleanupFirewall) auditHistoricalPorts(dir string, covered map[rule]bool) ([]residualPortItem, []string) {
	root := filepath.Join(dir, "revisions")
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, nil
	}
	seen := make(map[rule]bool)
	var candidates []rule
	addCandidate := func(zone string, port int, udp bool) {
		if zone == "" || !zoneName.MatchString(zone) || port < 1 || port > 65535 {
			return
		}
		for _, permanent := range []bool{false, true} {
			if cf.stopped && !permanent {
				continue
			}
			r := rule{Zone: zone, Port: port, Permanent: permanent, UDP: udp}
			if covered[r] || seen[r] {
				continue
			}
			seen[r] = true
			candidates = append(candidates, r)
		}
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		id, _ := strings.CutPrefix(entry.Name(), prunePrefix)
		if !revisionID.MatchString(id) {
			continue
		}
		n, err := readNodeFile(filepath.Join(root, entry.Name()), id)
		if err != nil {
			continue
		}
		addCandidate(n.Zone, n.Port, false)
		if udpPort := n.udpPort(); udpPort != 0 {
			addCandidate(n.Zone, udpPort, true)
		}
	}
	slices.SortFunc(candidates, func(a, b rule) int {
		if c := strings.Compare(a.Zone, b.Zone); c != 0 {
			return c
		}
		if a.Port != b.Port {
			if a.Port < b.Port {
				return -1
			}
			return 1
		}
		if a.UDP != b.UDP {
			if !a.UDP {
				return -1
			}
			return 1
		}
		if a.Permanent != b.Permanent {
			if !a.Permanent {
				return -1
			}
			return 1
		}
		return 0
	})
	var residuals []residualPortItem
	var warnings []string
	auditFailed := false
	for _, r := range candidates {
		present, _, err := cf.present(r)
		if err != nil {
			if !auditFailed {
				auditFailed = true
				warnings = append(warnings, fmt.Sprintf("历史修订端口审计不完整，请人工检查 firewalld 规则（%v）", err))
			}
			continue
		}
		if present {
			residuals = append(residuals, residualPortItem{
				Zone:     r.Zone,
				Port:     r.Port,
				Protocol: r.protocol(),
				Layer:    r.layer(),
				Source:   "historical_revision",
				Action:   "audit_only",
			})
		}
	}
	return residuals, warnings
}
