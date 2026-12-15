package main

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

func (fw firewallCmd) zone(want string) (string, error) {
	state, err := fw.run("--state")
	if err != nil {
		return "", err
	}
	if state != "running" {
		return "", errors.New("firewalld 未正常运行")
	}
	data, err := fw.run("--get-active-zones")
	if err != nil {
		return "", err
	}
	var zones []string
	for _, line := range strings.Split(data, "\n") {
		if line == "" || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		name := strings.Fields(line)[0]
		if !zoneName.MatchString(name) {
			return "", fmt.Errorf("无法识别 firewalld 区域 %q", line)
		}
		zones = append(zones, name)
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
	zone      string
	port      int
	permanent bool
}

func (r rule) args(op string) []string {
	args := []string{"--zone=" + r.zone, fmt.Sprintf("--%s-port=%d/tcp", op, r.port)}
	if r.permanent {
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

// Reconcile both layers separately. Leave rules that existed before the
// first run in place. Commit the state only after both layers verify.
func (fw firewallCmd) reconcile(old, next selection, dry bool, commit func(selection) error) (err error) {
	type change struct {
		r  rule
		on bool
	}
	var changes []change
	moved := old.Port != next.Port || old.Zone != next.Zone
	for _, permanent := range []bool{false, true} {
		r := rule{next.Zone, next.Port, permanent}
		present, e := fw.present(r)
		if e != nil {
			return e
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
	if moved && old.Zone != "" {
		for _, permanent := range []bool{false, true} {
			if (permanent && !old.OwnPermanent) || (!permanent && !old.OwnRuntime) {
				continue
			}
			r := rule{old.Zone, old.Port, permanent}
			present, e := fw.present(r)
			if e != nil {
				return e
			}
			if present {
				changes = append(changes, change{r, false})
			}
		}
	}
	if dry {
		return commit(next)
	}
	var attempted []change
	defer func() {
		if err == nil {
			return
		}
		for i := len(attempted) - 1; i >= 0; i-- {
			c := attempted[i]
			// A timeout or failed verification may follow a successful write.
			current, e := fw.present(c.r)
			if e == nil && current == c.on {
				e = fw.set(c.r, !c.on)
			}
			if e != nil {
				err = errors.Join(err, fmt.Errorf("回滚未确认，请检查 %v，%w", c.r, e))
			}
		}
	}()
	for _, c := range changes {
		attempted = append(attempted, c)
		if e := fw.set(c.r, c.on); e != nil {
			return e
		}
	}
	return commit(next)
}
