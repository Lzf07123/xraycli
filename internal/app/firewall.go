package app

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"
)

type firewallCmd func(...string) (string, int, error)

func firewallCLI(args ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/firewall-cmd", args...)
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

func (fw firewallCmd) activeZones() ([]string, error) {
	if err := fw.checkRunning(); err != nil {
		return nil, err
	}
	data, err := fw.run("--get-active-zones")
	if err != nil {
		return nil, err
	}
	var zones []string
	for _, line := range strings.Split(data, "\n") {
		if strings.TrimSpace(line) == "" || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		name := strings.Fields(line)[0]
		if !zoneName.MatchString(name) {
			return nil, fmt.Errorf("无法识别 firewalld 区域 %q", line)
		}
		zones = append(zones, name)
	}
	return zones, nil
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
}

func (r rule) args(op string) []string {
	args := []string{"--zone=" + r.Zone, fmt.Sprintf("--%s-port=%d/tcp", op, r.Port)}
	if r.Permanent {
		args = append(args, "--permanent")
	}
	return args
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
func (fw firewallCmd) inspect(zone string, port int) (firewallState, error) {
	var s firewallState
	var err error
	s.runtime, err = fw.present(rule{zone, port, false})
	if err != nil {
		return s, err
	}
	s.permanent, err = fw.present(rule{zone, port, true})
	if err != nil {
		return s, err
	}
	zones, err := fw.activeZones()
	if err != nil {
		return s, err
	}
	s.zoneActive = slices.Contains(zones, zone)
	return s, nil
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

// Plan each layer independently. An empty destination removes only owned rules.
func (fw firewallCmd) plan(old, next selection) (selection, []change, error) {
	var changes []change
	moved := old.Port != next.Port || old.Zone != next.Zone
	if next.Port != 0 {
		for _, permanent := range []bool{false, true} {
			r := rule{next.Zone, next.Port, permanent}
			present, e := fw.present(r)
			if e != nil {
				return selection{}, nil, e
			}
			if !present {
				changes = append(changes, change{r, true})
			}
			if permanent {
				next.OwnPermanent = !present || (!moved && old.OwnPermanent)
			} else {
				next.OwnRuntime = !present || (!moved && old.OwnRuntime)
			}
		}
	}
	if moved && old.Zone != "" {
		for _, permanent := range []bool{false, true} {
			if (permanent && !old.OwnPermanent) || (!permanent && !old.OwnRuntime) {
				continue
			}
			r := rule{old.Zone, old.Port, permanent}
			present, e := fw.present(r)
			if e != nil {
				return selection{}, nil, e
			}
			if present {
				changes = append(changes, change{r, false})
			}
		}
	}
	return next, changes, nil
}
