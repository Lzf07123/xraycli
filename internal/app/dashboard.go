package app

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

type dashboardState struct {
	page     byte
	selected int
	scroll   int
}

func (rt meshRuntime) dashboard(once bool, interval time.Duration) error {
	if interval < time.Second {
		return errors.New("--interval 不能小于 1s")
	}
	v, err := rt.observeCluster()
	if err != nil {
		return err
	}
	if !once {
		if handled, err := rt.interactiveDashboard(v, interval); handled || err != nil {
			return err
		}
	}
	d := dashboardState{}
	_, err = io.WriteString(rt.stdout, d.render(v, nil, 0, 0))
	return err
}

func (d *dashboardState) key(key byte, size int) bool {
	switch key {
	case 'q', 'Q', 3, 4:
		return true
	case 'e', 'E', 's', 'S', 'a', 'A':
		key |= 32
		if d.page == key {
			key = 0
		}
		d.page, d.scroll = key, 0
	case '\r', '\n':
		if d.page == 0 && size > 0 {
			d.page = 'd'
		} else {
			d.page = 0
		}
		d.scroll = 0
	case 'j', 'k', 'J', 'K':
		step := 1
		if key == 'k' || key == 'K' {
			step = -1
		}
		if d.page == 0 {
			d.selected = max(0, min(size-1, d.selected+step))
		} else {
			d.scroll = max(0, d.scroll+step)
		}
	}
	return false
}

func uptimeText(s int64) string {
	switch {
	case s <= 0:
		return "-"
	case s >= 86400:
		return fmt.Sprintf("%dd%02dh", s/86400, s/3600%24)
	case s >= 3600:
		return fmt.Sprintf("%dh%02dm", s/3600, s/60%60)
	default:
		return fmt.Sprintf("%dm", s/60)
	}
}

// Render only public fields. An unbounded plain snapshot includes all rows.
// Interactive pages keep navigation visible even for long fleets.
func (d *dashboardState) render(v clusterView, events []mesh.Event, width, height int) string {
	live := height > 0
	d.selected = max(0, min(len(v.Nodes)-1, d.selected))
	enabled, synced := 0, 0
	for _, s := range v.Subscriptions {
		if s.Enabled {
			enabled++
			if s.Synced {
				synced++
			}
		}
	}
	var lines []string
	line := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	line("xrayctl %s  /  CLUSTER    GEN %d    %s UTC", cliVersion, v.DesiredGen, v.at.Format("15:04:05"))
	if live && width < 66 {
		line("Nodes %d/%d   Subs %d/%d   Alerts %d", v.ConvergedCnt, v.TotalNodes, synced, enabled, len(v.alerts))
	} else {
		line("Nodes %d/%d converged    Subscriptions %d/%d synced    Alerts %d", v.ConvergedCnt, v.TotalNodes, synced, enabled, len(v.alerts))
	}
	line("")
	top := len(lines)
	if d.page == 'd' && len(v.Nodes) > 0 {
		n := v.Nodes[d.selected]
		s := n.Software
		line("%s    %s    %s    lease %s", n.NodeName, n.Role, n.Phase, mesh.StripControlChars(string(n.LeaseState)))
		line("Applied %d    Seen %d    Desired %d    Upstreams %s", n.AppliedGen, n.SeenGen, n.DesiredGen, n.UpstreamsReady)
		line("CLI %s    Build %s    Commit %s    Core %s", knownVersion(s.Version), knownVersion(s.BuildNumber), shortHash(knownVersion(s.GitCommit)), knownVersion(s.CoreVersion))
		if !n.LastHeartbeat.IsZero() {
			line("Last heartbeat %s    Uptime %s", n.LastHeartbeat.UTC().Format(time.RFC3339), uptimeText(n.UptimeSeconds))
		}
		if !n.CertExpiresAt.IsZero() {
			line("Certificate expires %s", n.CertExpiresAt.UTC().Format(time.RFC3339))
		}
		line("")
		for _, c := range v.conditions[n.NodeName] {
			line("  %-25s %-8s %s", mesh.StripControlChars(c.Type), mesh.StripControlChars(c.Status), mesh.SanitizeMessage(c.Reason))
		}
	} else if d.page == 'e' {
		line("RECENT EVENTS   UTC      LEVEL    TARGET         EVENT")
		for i := len(events) - 1; i >= 0; i-- {
			e := events[i]
			target := e.NodeName
			if target == "" {
				target = e.Subscription
			}
			line("%s   %-7s  %-14s %s", e.Timestamp.UTC().Format("01-02 15:04:05"), mesh.StripControlChars(e.Level), mesh.StripControlChars(target), mesh.StripControlChars(e.Type))
		}
		if len(events) == 0 {
			line("  暂无事件")
		}
	} else {
		if d.page == 0 {
			line("  NODE     ROLE    PHASE       GEN A/D    UPTIME   CLI          BUILD")
			for i, n := range v.Nodes {
				cursor := " "
				if live && i == d.selected {
					cursor = ">"
				}
				gen := fmt.Sprintf("%d/%d", n.AppliedGen, n.DesiredGen)
				line("%s %-8s %-7s %-11s %-10s %-8s %-12s %s", cursor, n.NodeName, n.Role, n.Phase, gen, uptimeText(n.UptimeSeconds), knownVersion(n.Software.Version), knownVersion(n.Software.BuildNumber))
			}
		}
		if d.page == 's' || !live {
			if !live {
				line("")
			}
			line("SUBSCRIPTION              STATE         ROUTES P/D")
			for _, s := range v.Subscriptions {
				if s.Enabled {
					line("%-25s %-13s %d/%d", s.Name, s.PublishState, s.Published, s.Desired)
				}
			}
			if enabled == 0 {
				line("  暂无已启用的订阅")
			}
		}
		if d.page == 'a' || !live {
			if !live {
				line("")
			}
			line("ACTIVE ALERTS")
			for _, a := range v.alerts {
				line("%-9s %-14s %s", a.Severity, a.Target, a.Message)
			}
			if len(v.alerts) == 0 {
				line("  暂无活动告警")
			}
		}
	}
	if !live {
		return strings.Join(lines, "\n") + "\n"
	}
	if height < 8 || width < 42 {
		return "请放大终端窗口，按 Q 退出"
	}
	// Pin the summary and column headings above the scrollable rows.
	rows := max(1, height-top-4)
	first := top + 1
	if d.page == 0 {
		d.scroll = max(0, d.selected-rows+1)
	}
	d.scroll = min(d.scroll, max(0, len(lines)-first-rows))
	end := min(len(lines), first+d.scroll+rows)
	footer := "[↑↓] 选择  [Enter] 详情/返回  [S] 订阅  [A] 告警  [E] 事件  [R] 刷新  [Q] 退出"
	if width < 79 {
		footer = "↑↓ Enter  S订阅 A告警 E事件 R刷新 Q退出"
	}
	lines = append(lines[:first], lines[first+d.scroll:end]...)
	lines = append(lines, "", footer)
	for i, line := range lines {
		// Keep the last column free to avoid terminal auto-wrap.
		cols := 0
		for pos, r := range line {
			cols++
			if r >= 0x2e80 {
				cols++
			}
			if cols >= width-1 {
				lines[i] = line[:pos] + "…"
				break
			}
		}
	}
	return strings.Join(lines, "\r\n")
}

func (rt meshRuntime) recentEvents() ([]mesh.Event, error) {
	return mesh.NewEventLog(filepath.Join(rt.meshDir(), "events.jsonl")).Query(mesh.EventFilter{})
}
