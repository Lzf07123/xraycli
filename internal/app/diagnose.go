package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type diagnosticCheck struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Message string `json:"message"`
}

type diagnosis struct {
	OK       bool              `json:"ok"`
	Revision string            `json:"revision,omitempty"`
	Version  string            `json:"version,omitempty"`
	Port     int               `json:"port,omitempty"`
	UDPPort  int               `json:"hy2_port,omitempty"`
	Zone     string            `json:"zone,omitempty"`
	Checks   []diagnosticCheck `json:"checks"`
	SNI      *sniResult        `json:"sni,omitempty"`
	Routes   []routeResult     `json:"routes"`
	External string            `json:"external"`
}

func (r *diagnosis) check(id string, passed bool, label, hint string) {
	item := diagnosticCheck{id, "pass", label}
	if !passed {
		item.Status = "fail"
		item.Message += "，" + hint
	}
	r.Checks = append(r.Checks, item)
}

func (r *diagnosis) skip(id, message string) {
	r.Checks = append(r.Checks, diagnosticCheck{id, "skipped", message})
}

func diagnosticFailure(out io.Writer, id, message string) error {
	r := diagnosis{External: "unverified", Routes: []routeResult{}, Checks: []diagnosticCheck{{id, "fail", message}}}
	return r.write(out, true, errors.New(message))
}

// Take one snapshot under the same lock as verify. A failed local check must
// not hide independent findings or trigger a repair.
func (d deployment) inspectCurrent(path string, full bool) (diagnosis, error) {
	r := diagnosis{External: "unverified", Routes: []routeResult{}}
	unlock, err := begin(path, false)
	if err != nil {
		r.check("state", false, "状态锁或未完成的变更", "检查并发操作和 recover 预览")
		return r, err
	}
	defer unlock()
	s, err := load(path)
	if err == nil && s.Revision == "" {
		err = errors.New("没有已部署的节点")
	}
	r.check("state", err == nil, "部署记录", "请检查选参文件和部署状态")
	if err != nil {
		return r, err
	}
	r.Revision, r.Version, r.Port, r.Zone = s.Revision, s.version(), s.Port, s.Zone
	dir := filepath.Dir(path)
	state, filesErr := d.service.checkFiles(dir, s)
	r.check("files", filesErr == nil, "托管单元与服务端配置", "检查 systemd 单元和 server.json 是否与修订一致")
	r.UDPPort = s.UDPPort
	listening, udpListening := false, false
	err = filesErr
	if filesErr == nil {
		listening = state.active && d.service.owns(state.pid, s.Port)
		r.check("active", state.active, "服务运行", "查看 journalctl -u "+unitName)
		r.check("enabled", state.enabled, "开机启动", "检查 systemctl is-enabled "+unitName)
		r.check("listening", listening, "主进程监听入口端口", "核对服务主进程和端口占用")
		err = state.healthError(s.Port, listening)
		if s.UDPPort != 0 {
			udpListening = state.active && d.service.ownsUDP(state.pid, s.UDPPort)
			r.check("hy2_listening", udpListening, fmt.Sprintf("主进程监听 %d/UDP", s.UDPPort), "核对 UDP 端口占用")
			if !udpListening {
				err = errors.Join(err, errors.New("未确认 Hy2 入口监听"))
			}
		}
	} else {
		r.skip("service", "无法确认托管服务，跳过运行状态和监听检查")
	}
	if !full && err != nil && !udpListening && !listening {
		r.skip("routes", "服务检查未通过，未验证线路")
		return r, err
	}
	if full {
		zones, zoneErr := d.fw.activeZones()
		zoneActive := zoneErr == nil && slices.Contains(zones, s.Zone)
		var fw firewallState
		fwErr := zoneErr
		if fwErr == nil {
			fw, fwErr = d.fw.inspectPort(s.Zone, s.Port, false, zoneActive)
		}
		if fwErr != nil {
			r.check("firewall", false, "firewalld 查询", "检查 firewall-cmd --state 和区域设置")
		} else {
			r.check("zone_active", fw.zoneActive, "入站区域活动", "检查网卡绑定")
			r.check("runtime", fw.runtime, "运行时端口规则", "检查当前放行规则")
			r.check("permanent", fw.permanent, "永久端口规则", "检查持久化放行规则")
			fwErr = fw.check(s.Zone)
		}
		if s.UDPPort != 0 {
			var udp firewallState
			udpErr := zoneErr
			if udpErr == nil {
				udp, udpErr = d.fw.inspectPort(s.Zone, s.UDPPort, true, zoneActive)
			}
			if udpErr != nil {
				r.check("hy2_firewall", false, "Hy2 防火墙查询", "检查 firewalld")
			} else {
				r.check("hy2_runtime", udp.runtime, "UDP 运行时端口规则", "检查当前放行规则")
				r.check("hy2_permanent", udp.permanent, "UDP 永久端口规则", "检查持久化放行规则")
				udpErr = udp.check(s.Zone)
			}
			fwErr = errors.Join(fwErr, udpErr)
		}
		revErr := verifyRevision(dir, s.Revision, false)
		r.check("revision", revErr == nil, "当前修订完整性", "检查 history 和修订目录")
		err = errors.Join(err, fwErr, revErr)
		if revErr != nil {
			r.skip("sni", "修订校验失败，未连接目标站点")
			r.skip("routes", "修订校验失败，未验证线路")
			return r, err
		}
	}
	n, readErr := readNode(dir, s.Revision)
	if readErr != nil || n.Port != s.Port || n.udpPort() != s.UDPPort || n.SNI != s.SNI || n.Zone != s.Zone {
		r.check("selection", false, "当前修订", "请核对修订和选参文件")
		r.skip("routes", "无法确认当前修订，未验证线路")
		return r, errors.Join(err, readErr, errors.New("无法确认当前修订与选参状态一致"))
	}
	if n.Hy2 != nil {
		expiry, certErr := n.Hy2.checkCertificate()
		label := fmt.Sprintf("Hy2 证书到期 %s", expiry.UTC().Format(time.RFC3339))
		if certErr == nil {
			if warn := hy2CertExpiryWarning(expiry); warn != "" {
				label += " · " + warn
			}
		}
		r.check("hy2_certificate", certErr == nil, label, "检查证书、私钥、有效期和信任配置")
		err = errors.Join(err, certErr)
		if certErr != nil {
			udpListening = false
		}
	}
	if full {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		result := d.measure(ctx, n.SNI)
		cancel()
		r.SNI = describeSNI(result)
		r.check("sni", result.Ready(), "目标站点 TLS 1.3 和 HTTP/2", "用 sni check 检查 DNS、证书和握手")
		if !result.Ready() {
			err = errors.Join(err, errors.New("目标站点检查失败"))
		}
	}
	if !listening && !udpListening {
		r.skip("routes", "无法确认主进程监听，未验证线路")
		return r, err
	}
	var routeErr error
	r.Routes, routeErr = d.verifyAvailable(s.version(), n, false, listening, udpListening)
	r.check("routes", routeErr == nil, "本机线路转发", "检查核心文件、DNS 和未通过的线路")
	err = errors.Join(err, routeErr)
	if full {
		err = errors.Join(err, d.appendLocalMeshChecks(path, &r))
	}
	return r, err
}

// Only public fields and fixed diagnostic messages reach the report. Raw
// command output or transport errors may contain private configuration.
func (r diagnosis) write(out io.Writer, jsonOutput bool, checkErr error) error {
	r.OK = checkErr == nil
	var err error
	if jsonOutput {
		_, err = out.Write(asJSON(r))
	} else {
		labels := map[string]string{"pass": "通过", "fail": "失败", "skipped": "跳过"}
		var b strings.Builder
		if r.Revision != "" {
			fmt.Fprintf(&b, "Xray %s · %d/TCP · 区域 %s · 修订 %s\n", r.Version, r.Port, r.Zone, r.Revision)
		}
		for _, item := range r.Checks {
			fmt.Fprintf(&b, "[%s] %s\n", labels[item.Status], item.Message)
			if item.ID == "sni" && r.SNI != nil {
				fmt.Fprintf(&b, "  %s · 握手 %d/%d\n", r.SNI.Name, r.SNI.Passed, r.SNI.Samples)
			}
		}
		reasons := map[string]string{"target_certificate": " · 目标站点证书验证失败", "entry_unavailable": " · 入口监听或信任未确认", "preparation_failed": " · 核心校验或目标解析失败", "timeout": " · 验证超时",
			"batch_timeout": " · 总验证时间已用尽", "verification_failed": " · 转发验证失败"}
		for _, route := range r.Routes {
			fmt.Fprintf(&b, "  [%s] %s%s\n", labels[route.Status], route.label(), reasons[route.Reason])
			if route.showStages() {
				fmt.Fprintln(&b, "   ", route.stages())
			}
		}
		b.WriteString("公网入口和出口 IP 未验证\n")
		_, err = io.WriteString(out, b.String())
	}
	if !r.OK {
		return errors.Join(err, errors.New("本机检查未通过，请查看检测结果"))
	}
	return err
}
