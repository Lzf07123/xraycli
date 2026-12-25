package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// The selection rename (or unlink on uninstall) commits a transaction.
// Until then the journal describes how to return to the last committed state.
// Secrets stay in revisions, never in the journal.
type transaction struct {
	Old, Next       selection
	Active, Enabled bool
	Attempted       []change
	Preparing       bool   `json:",omitempty"`
	NewCore         bool   `json:",omitempty"`
	NewRevision     bool   `json:",omitempty"`
	OverwriteHash   string `json:",omitempty"`
}

func (t transaction) serviceChange() bool {
	return t.Old.Revision != "" || t.Next.Revision != ""
}

func begin(path string, dry bool) (func(), error) {
	unlock := func() {}
	if !dry {
		var err error
		unlock, err = acquire(path)
		if err != nil {
			return nil, err
		}
	}
	if err := checkPending(path); err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}

func checkPending(path string) error {
	_, err := os.Lstat(path + ".pending")
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("发现未完成的变更 %s.pending，请先运行 recover 检查", path)
}

var errRestoredRoutes = errors.New("原配置和规则已恢复，但原线路复查未通过，请运行 doctor")

func (d deployment) apply(path string, old, next selection, prior serviceState, changes []change, prepare func(*transaction) error, update func() error) error {
	t := transaction{Old: old, Next: next, Active: prior.active, Enabled: prior.enabled, OverwriteHash: prior.overwriteHash}
	journal := path + ".pending"
	started := false
	run := func() error {
		if prepare != nil {
			if err := prepare(&t); err != nil {
				return err
			}
		}
		// Recheck ownership after installation and target checks.
		if update != nil {
			current, err := d.service.checkDeployment(filepath.Dir(path), old, prior.overwriteHash != "")
			if err != nil {
				return err
			}
			if current != prior {
				return errors.New("预检期间服务状态发生变化，请重试")
			}
		}
		if update != nil || old != next || len(changes) > 0 {
			t.Preparing = false
			if err := save(journal, asJSON(t)); err != nil {
				return err
			}
			started = true
		}
		if update != nil {
			if err := update(); err != nil {
				return err
			}
		}
		for _, c := range changes {
			present, err := d.fw.present(c.Rule)
			if err != nil {
				return err
			}
			if present == c.On {
				return errors.New("防火墙规则已被其他进程更改")
			}
			// A process can die after firewall-cmd writes but before it replies.
			t.Attempted = append(t.Attempted, c)
			if err = save(journal, asJSON(t)); err != nil {
				return err
			}
			if err = d.fw.set(c.Rule, c.On); err != nil {
				return err
			}
		}
		if next.Schema == "" {
			if err := d.verifyUninstallBeforeCommit(filepath.Dir(path), old, prior, changes); err != nil {
				return fmt.Errorf("提交前检查失败，%w", err)
			}
		} else if err := d.verifyBeforeCommit(filepath.Dir(path), next); err != nil {
			return fmt.Errorf("提交前检查失败，%w", err)
		}
		current, err := load(path)
		if err != nil {
			return err
		}
		if current != old {
			return errors.New("状态文件在提交前发生变化")
		}
		if next == old {
			return nil
		}
		if next.Schema == "" {
			return removeFile(path)
		}
		return save(path, asJSON(next))
	}
	if err := run(); err != nil {
		if !started {
			if !t.NewCore && !t.NewRevision {
				return err
			}
			t.Preparing = true
		}
		if rollback := d.resolve(path, t); rollback != nil {
			if errors.Is(rollback, errRestoredRoutes) {
				return errors.Join(err, rollback)
			}
			return errors.Join(err, fmt.Errorf("恢复未完成，请运行 recover 检查 %w", rollback))
		}
		return err
	}
	if !started {
		return nil
	}
	return removeFile(journal)
}

// Firewall writes can outlive the process or zone checked during activation.
// Check even when the selection is unchanged, e.g. when repairing missing rules.
func (d deployment) verifyBeforeCommit(dir string, next selection) error {
	if next.Port == 0 { // Uninstall has no destination.
		return nil
	}
	zones, err := d.fw.activeZones()
	if err != nil {
		return err
	}
	zoneActive := slices.Contains(zones, next.Zone)
	fw, err := d.fw.inspectPort(next.Zone, next.Port, false, zoneActive)
	if err != nil {
		return err
	}
	if err = fw.check(next.Zone); err != nil {
		return err
	}
	if next.UDPPort != 0 {
		udp, err := d.fw.inspectPort(next.Zone, next.UDPPort, true, zoneActive)
		if err != nil {
			return err
		}
		if err = udp.check(next.Zone); err != nil {
			return fmt.Errorf("%d/UDP，%w", next.UDPPort, err)
		}
	}
	if next.Revision == "" { // Standalone selection has no service.
		return nil
	}
	state, err := d.service.checkFiles(dir, next)
	if err != nil {
		return err
	}
	return d.service.checkRunning(state, next)
}

func (d deployment) verifyUninstallBeforeCommit(dir string, old selection, prior serviceState, changes []change) error {
	for _, c := range changes {
		present, err := d.fw.present(c.Rule)
		if err != nil {
			return err
		}
		if present != c.On {
			return fmt.Errorf("防火墙规则未按预期清除 %s %d/%s (%s)", c.Rule.Zone, c.Rule.Port, c.Rule.protocol(), c.Rule.layer())
		}
	}
	if old.Revision == "" || d.service.unit == "" {
		return nil
	}
	state, err := d.service.inspect()
	if err != nil {
		return err
	}
	if state.loaded || state.active || state.pid > 0 {
		return errors.New("托管服务仍处于加载或运行状态")
	}
	if !d.service.portsReleased(prior, old) {
		return errors.New("原服务进程仍持有监听端口")
	}
	for _, p := range []string{d.service.unit, filepath.Join(dir, "server.json")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			return fmt.Errorf("托管文件仍存在 %s", p)
		}
	}
	return nil
}

func readTransaction(path string) (transaction, error) {
	var t transaction
	journal := path + ".pending"
	info, err := os.Lstat(journal)
	if err != nil {
		return t, err
	}
	if !info.Mode().IsRegular() {
		return t, errors.New("恢复记录必须为普通文件")
	}
	data, err := readSmall(journal)
	if err != nil {
		return t, err
	}
	if decodeStrictJSON(data, &t) != nil ||
		(t.Old == (selection{}) && t.Next == (selection{})) ||
		(t.Old != (selection{}) && !t.Old.valid()) || (t.Next != (selection{}) && !t.Next.valid()) ||
		len(t.Attempted) > 8 {
		return t, errors.New("恢复记录格式错误")
	}
	if t.OverwriteHash != "" && (t.Old.Revision == "" || (t.Next.Revision == "" && t.Next != (selection{})) || !revisionID.MatchString(t.OverwriteHash)) {
		return t, errors.New("服务端配置覆盖记录无效")
	}
	if t.Preparing || t.NewCore || t.NewRevision {
		if t.Old.Revision != "" || t.Next.Revision == "" || t.Next.Previous != "" || t.Active || t.Enabled ||
			(t.Preparing && (len(t.Attempted) > 0 || (!t.NewCore && !t.NewRevision))) {
			return t, errors.New("首次部署的恢复记录不一致")
		}
	}
	for _, c := range t.Attempted {
		s := t.Old
		if c.On {
			s = t.Next
		}
		expected, owned := s.firewallRule(c.Rule.UDP, c.Rule.Permanent)
		if s.Zone == "" || expected.Port == 0 || c.Rule != expected || !*owned {
			return t, errors.New("恢复记录含非托管规则")
		}
	}
	return t, nil
}

func (t transaction) committed(path string) (bool, error) {
	s, err := load(path)
	if err != nil {
		return false, err
	}
	if s == t.Old {
		return false, nil
	}
	if s == t.Next {
		return true, nil
	}
	return false, errors.New("当前状态与恢复记录不匹配，停止恢复")
}

func (d deployment) resolve(path string, t transaction) error {
	done, err := t.committed(path)
	if err != nil {
		return err
	}
	if !done && !t.Preparing {
		if t.serviceChange() {
			err = d.service.restore(filepath.Dir(path), t)
		}
		restoreFailed := err != nil
		fw := d.fw
		if len(t.Attempted) > 0 && d.offlineFw != nil && errors.Is(d.fw.checkRunning(), errFirewalldStopped) {
			allPermanent := true
			for _, c := range t.Attempted {
				if !c.Rule.Permanent {
					allPermanent = false
					break
				}
			}
			if allPermanent {
				fw = (cleanupFirewall{online: d.fw, offline: d.offlineFw, stopped: true}).asFirewallCmd()
			}
		}
		for i := len(t.Attempted) - 1; i >= 0; i-- {
			c := t.Attempted[i]
			// Withdraw new rules even on recovery failure. Reopen old ports
			// only after restoring their service.
			if restoreFailed && !c.On {
				continue
			}
			present, e := fw.present(c.Rule)
			if e == nil && present == c.On {
				e = fw.set(c.Rule, !c.On)
			}
			if e != nil {
				err = errors.Join(err, fmt.Errorf("无法还原规则 %v %w", c.Rule, e))
			}
		}
		if err != nil {
			return err
		}
	}
	// A failed forwarding check after a completed restoration must not trap
	// the administrator behind a journal that prevents fixing a failed exit.
	if !done && !t.Preparing && t.Active && t.Old.Revision != "" {
		n, err := readNode(filepath.Dir(path), t.Old.Revision)
		if err != nil {
			return err
		}
		recheck := n.Links != nil
		if !recheck && t.Next.Revision != "" && t.Next.Revision != t.Old.Revision {
			next, err := readNode(filepath.Dir(path), t.Next.Revision)
			if err != nil {
				return err
			}
			recheck = next.Links != nil
		}
		if recheck {
			_, checkErr := d.verifyRoutes(t.Old.version(), n, false)
			if err := removeFile(path + ".pending"); err != nil {
				return err
			}
			if checkErr != nil {
				return errors.Join(errRestoredRoutes, checkErr)
			}
			return nil
		}
	}
	if !done && (t.NewRevision || t.NewCore) {
		// On retry the revision may already be gone. Never restore a service
		// again after moving into the cleanup-only phase.
		if !t.Preparing {
			t.Preparing, t.Attempted = true, nil
			if err := save(path+".pending", asJSON(t)); err != nil {
				return err
			}
		}
		dir := filepath.Dir(path)
		if _, err := d.service.checkFiles(dir, t.Old); err != nil {
			return err
		}
		if t.NewRevision {
			if err := discardRevision(dir, t.Next.Revision); err != nil {
				return err
			}
		}
		if t.NewCore {
			if err := d.discardCore(t.Next.version()); err != nil {
				return err
			}
		}
	}
	return removeFile(path + ".pending")
}

func (d deployment) recover(path string, apply bool) error {
	if apply {
		unlock, err := acquire(path)
		if err != nil {
			return err
		}
		defer unlock()
	}
	t, err := readTransaction(path)
	if os.IsNotExist(err) {
		fmt.Println("没有待恢复的变更")
		return nil
	}
	if err != nil {
		return err
	}
	if t.serviceChange() && d.service.unit == "" {
		return errors.New("自定义状态路径仅支持独立选参恢复")
	}
	done, err := t.committed(path)
	if err != nil {
		return err
	}
	if done {
		fmt.Println("状态已提交，仅需清理恢复记录")
	} else {
		fmt.Printf("回到变更前的状态 · 涉及服务 %t · 待核对规则 %d\n", t.serviceChange() && !t.Preparing, len(t.Attempted))
		if t.NewCore || t.NewRevision {
			fmt.Printf("清理本次首次部署新增的文件 · 核心 %t · 修订 %t\n", t.NewCore, t.NewRevision)
		}
		if t.Old.Port != 0 {
			fmt.Printf("原端口 %d/TCP · 原区域 %s\n", t.Old.Port, t.Old.Zone)
			if t.Old.UDPPort != 0 {
				fmt.Printf("原 Hy2 端口 %d/UDP\n", t.Old.UDPPort)
			}
		}
		if t.Old.Revision != "" && t.Next.Revision != "" && t.Old.version() != t.Next.version() {
			fmt.Printf("撤销核心迁移 · 从 %s 恢复到 %s\n", t.Next.version(), t.Old.version())
		}
	}
	if !apply {
		fmt.Println("仅预览，添加 --apply 执行恢复")
		return nil
	}
	if err = d.resolve(path, t); err != nil {
		return err
	}
	fmt.Println("恢复记录已处理")
	return nil
}

// teardownPending cleanly dismantles a validated interrupted transaction
// without restarting the previous service. Keep .pending durable until every
// service, rule, and staged file has been removed and verified.
func (d deployment) teardownPending(path string, t transaction, committed bool, prior serviceState, changes []change) error {
	if committed {
		return removeFile(path + ".pending")
	}
	dir := filepath.Dir(path)
	if t.serviceChange() && d.service.unit != "" {
		if err := d.service.remove(dir, prior); err != nil {
			return err
		}
	}
	for _, c := range changes {
		present, err := d.fw.present(c.Rule)
		if err != nil {
			return err
		}
		if present {
			if err := d.fw.set(c.Rule, false); err != nil {
				return err
			}
		}
	}
	checkSel := t.Old
	if checkSel.Revision == "" {
		checkSel = t.Next
	}
	if err := d.verifyUninstallBeforeCommit(dir, checkSel, prior, changes); err != nil {
		return fmt.Errorf("拆解中断变更复核失败，%w", err)
	}
	if t.Next.Port != 0 && d.service.unit != "" && !d.service.portsReleased(prior, t.Next) {
		return errors.New("原服务进程仍持有新监听端口")
	}
	if t.NewRevision {
		if err := discardRevision(dir, t.Next.Revision); err != nil {
			return err
		}
	}
	if t.NewCore {
		if err := d.discardCore(t.Next.version()); err != nil {
			return err
		}
	}
	if t.Old.Schema != "" {
		// Transition the journal to a completed uninstall before unlinking selection.json
		// so even a crash between the two unlinks resolves cleanly as committed.
		final := transaction{Old: t.Old, Next: selection{}}
		if err := save(path+".pending", asJSON(final)); err != nil {
			return err
		}
		if err := removeFile(path); err != nil {
			return err
		}
	}
	return removeFile(path + ".pending")
}
