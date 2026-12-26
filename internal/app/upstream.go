package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"xrayctl/internal/mesh"
	"xrayctl/internal/probe"
)

// Store only the connection parameters, never the source file or its fragment.
type upstream struct {
	Name, Host                 string
	Port                       int
	UUID, SNI, Public, ShortID string
	Auth                       string `json:",omitempty"`
	Pin                        string `json:",omitempty"`
	Protocol                   string `json:",omitempty"`
	User                       string `json:",omitempty"`
	Pass                       string `json:",omitempty"`
	TLS                        bool   `json:",omitempty"`
	Source                     string `json:",omitempty"` // "" (static) | "mesh"
	PeerID                     string `json:",omitempty"` // Immutable remote NodeID
	PeerName                   string `json:",omitempty"` // Remote cluster NodeName, e.g. TW01
	PeerGen                    uint64 `json:",omitempty"` // Remote state generation
	ResolvedIP                 string `json:",omitempty"` // Pinned public IPv4 for domain-based mesh upstreams (SEC-10)
}

func (up upstream) isManaged() bool { return up.Source == "mesh" }

// dialAddress returns the pinned public IPv4 address for domain-based managed
// upstreams so Xray-core never re-resolves DNS to private/internal IPs at runtime.
func (up upstream) dialAddress() string {
	if up.isManaged() && up.ResolvedIP != "" {
		return up.ResolvedIP
	}
	return up.Host
}

func (up upstream) sourceKind() string {
	if up.isManaged() {
		return "mesh"
	}
	return "static"
}

const (
	defaultRoute   = "default"
	directRoute    = "@direct" // Unreachable through a user-supplied upstream name.
	directOff      = "off"
	directOriginal = "original"
	directSeparate = "separate"
)

var routeName = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N}_.-]{0,63}$`)
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func readUpstream(path string) (string, error) {
	data, err := mesh.ReadPrivateFileSafe(path, maxStateFileSize)
	if err != nil {
		return "", errors.New("上游链接须存放在仅所有者可读写的普通文件中，且不超过 64 KiB，请检查路径、所有者和权限")
	}
	return strings.TrimSpace(string(data)), nil
}

func parseUpstream(link string) (upstream, error) {
	var empty upstream
	// net/url errors can contain the entire bearer credential.
	u, err := url.Parse(link)
	if err != nil || strings.ContainsAny(link, "\r\n") {
		return empty, errors.New("文件应只包含一条 VLESS、Hysteria2、SOCKS5 或 HTTP(S) 链接")
	}
	switch u.Scheme {
	case "socks", "socks5", "socks5h", "http", "https":
		return parseProxy(u)
	case "vless", "hysteria2", "hy2":
	default:
		return empty, errors.New("文件应只包含一条 VLESS、Hysteria2、SOCKS5 或 HTTP(S) 链接")
	}
	if u.User == nil || (u.Path != "" && (u.Scheme == "vless" || u.Path != "/")) {
		return empty, errors.New("文件应只包含一条 VLESS、Hysteria2、SOCKS5 或 HTTP(S) 链接")
	}
	host, err := address(u.Hostname())
	port, portErr := strconv.Atoi(u.Port())
	if err != nil || portErr != nil || port < 1 || port > 65535 {
		return empty, errors.New("上游地址或端口无效")
	}
	if u.Scheme != "vless" {
		return parseHy2(u, host, port)
	}
	id := strings.ToLower(u.User.Username())
	if _, hasPassword := u.User.Password(); hasPassword || !uuidPattern.MatchString(id) {
		return empty, errors.New("上游用户标识无效")
	}
	q, err := url.ParseQuery(u.RawQuery)
	// A client hint only. The bundled Xray already offers this key exchange.
	if values, ok := q[mlkemParam]; ok {
		if len(values) != 1 || values[0] != "true" {
			return empty, errors.New("上游链接的 " + mlkemParam + " 只能指定一次且须为 true")
		}
		q.Del(mlkemParam)
	}
	if err != nil || len(q) != 8 || q.Get("security") != "reality" || q.Get("flow") != flow ||
		q.Get("encryption") != "none" || q.Get("type") != "tcp" || q.Get("fp") != "chrome" {
		return empty, errors.New("上游仅支持 xrayctl 的 VLESS + REALITY + Vision TCP 配置")
	}
	for _, values := range q {
		if len(values) != 1 {
			return empty, errors.New("上游链接包含重复参数")
		}
	}
	sni := strings.ToLower(q.Get("sni"))
	names, err := probe.Domains(sni)
	if err != nil || len(names) != 1 || names[0] != sni {
		return empty, errors.New("上游 SNI 无效")
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(q.Get("pbk"))
	sid, sidErr := hex.DecodeString(q.Get("sid"))
	if err != nil || len(key) != 32 || base64.RawURLEncoding.EncodeToString(key) != q.Get("pbk") || sidErr != nil || len(sid) != 8 {
		return empty, errors.New("上游 REALITY 公钥或 short ID 无效")
	}
	return upstream{Host: host, Port: port, UUID: id, SNI: sni, Public: q.Get("pbk"), ShortID: hex.EncodeToString(sid)}, nil
}

func loadUpstream(name, path string) (upstream, error) {
	link, err := readUpstream(path)
	if err != nil {
		return upstream{}, err
	}
	up, err := parseUpstream(link)
	up.Name = name
	return up, err
}

func sortedUpstreams(routes []upstream) ([]upstream, error) {
	for i, up := range routes {
		for _, prev := range routes[:i] {
			if prev.Name == up.Name {
				return nil, errors.New("上游名称重复，多个落地请用不同的 名称=路径")
			}
			if prev.protocol() == up.protocol() && prev.TLS == up.TLS &&
				prev.Host == up.Host && prev.Port == up.Port &&
				prev.UUID == up.UUID && prev.Auth == up.Auth && prev.User == up.User {
				return nil, errors.New("重复的上游节点")
			}
		}
	}
	slices.SortFunc(routes, func(a, b upstream) int { return strings.Compare(a.Name, b.Name) })
	return routes, nil
}

func (n node) editUpstream(action, name, path string) ([]upstream, error) {
	index := slices.IndexFunc(n.Upstreams, func(up upstream) bool { return up.Name == name })
	if action == "upstream add" && index >= 0 {
		return nil, errors.New("上游名称已存在，更换落地请用 upstream update")
	}
	if action != "upstream add" && index < 0 {
		return nil, errors.New("没有该上游，请用 upstream list 查看名称")
	}
	if index >= 0 && n.Upstreams[index].isManaged() && (action == "upstream update" || action == "upstream remove") {
		peerRef := n.Upstreams[index].PeerName
		if peerRef == "" {
			peerRef = name
		}
		return nil, fmt.Errorf("上游 %s 由集群自动托管，不能直接手工修改或删除；请使用 upstream policy set --exclude-peer %s 或 upstream detach --name %s", name, peerRef, name)
	}
	// The plan and rollback still need the unmodified current revision.
	routes := slices.Clone(n.Upstreams)
	if action == "upstream detach" {
		if !routes[index].isManaged() {
			return nil, fmt.Errorf("上游 %s 已经是静态上游，无需 detach", name)
		}
		routes[index].Source = ""
		routes[index].PeerID = ""
		routes[index].PeerName = ""
		routes[index].PeerGen = 0
		return routes, nil
	}
	if action == "upstream remove" {
		if len(routes) == 1 && n.directMode() != directOriginal {
			return nil, errors.New("删除最后一条上游会恢复原入口凭据的直出权限，请确认后用 upstream clear")
		}
		return slices.Delete(routes, index, index+1), nil
	}
	up, err := loadUpstream(name, path)
	if err != nil {
		return nil, err
	}
	if index < 0 {
		routes = append(routes, up)
	} else {
		routes[index] = up
	}
	return sortedUpstreams(routes)
}

// Verify the same live revision twice. Each round needs a working relay as
// a control, even when the entry also provides a working direct route.
func (d deployment) failedUpstreams(version string, n node) ([]string, error) {
	if len(n.Upstreams) == 0 {
		return nil, nil
	}
	failures := make(map[string]int)
	for range 2 {
		routes, err := d.verifyRoutes(version, n, false)
		if err == nil {
			return nil, nil
		}
		working := map[string]bool{}
		failed := map[string]int{}
		for _, route := range routes {
			if route.Status == "pass" {
				if route.Kind == "upstream" {
					working[route.Protocol] = true
				}
				continue
			}
			if route.Status != "fail" || !errors.Is(route.err, errForwarding) {
				return nil, fmt.Errorf("%s 检测未完成，未清理，请运行 doctor 检查", route.label())
			}
			if route.Kind == "direct" {
				return nil, errors.New("本机直出验证失败，未清理上游")
			}
			failed[route.Name]++
		}
		if !working[vless] || n.Hy2 != nil && !working[hy2] {
			return nil, errors.New("存在没有可用中转对照的入口，已保留全部线路")
		}
		for name, count := range failed {
			if n.Hy2 != nil && count != 2 {
				return nil, errors.New("不同入口检测结果不一致，无法确认上游故障，已保留全部线路")
			}
			failures[name]++
		}
	}
	var removed []string
	for _, up := range n.Upstreams {
		if failures[up.Name] != 2 {
			continue
		}
		if up.isProxy() {
			if d.checkUpstream == nil {
				return nil, fmt.Errorf("无法确认代理上游 %s 故障原因，已保留全部线路", up.Name)
			}
			err := d.checkUpstream(withProbeTarget(context.Background(), n.SNI), up)
			switch {
			case err == nil:
				return nil, fmt.Errorf("无法区分上游 %s 和目标站点故障，已保留全部线路", up.Name)
			case errors.Is(err, errProxyRefused):
				return nil, fmt.Errorf("代理上游 %s 拒绝转发目标，请检查代理商端口或目标白名单，已保留全部线路", up.Name)
			case errors.Is(err, errProxyUnreachable), errors.Is(err, errProxyAuth), errors.Is(err, errProxyTLS):
			default:
				return nil, fmt.Errorf("无法确认代理上游 %s 故障原因，已保留全部线路", up.Name)
			}
		} else if up.protocol() == hy2 {
			// A QUIC forwarding error alone cannot distinguish failed
			// upstream authentication from an unreachable test target.
			return nil, fmt.Errorf("无法区分上游 %s 和目标站点故障，已保留全部线路", up.Name)
		}
		removed = append(removed, up.Name)
	}
	return removed, nil
}

func (r request) reportPrune(removed []string, kept int) error {
	if r.preview == nil {
		return nil
	}
	if len(removed) == 0 {
		_, err := fmt.Fprintln(r.preview, "没有需要清理的上游，配置未变")
		return err
	}
	action, hint := "已清理", "剩余线路已通过转发验证，请更新客户端。"
	if r.dry {
		action, hint = "仅预览 · 待清理", "添加 --apply 重新检测并清理，变更会重启 "+unitName+"。"
	}
	_, err := fmt.Fprintf(r.preview, "%s %d 条连续两次转发失败的上游 · %s\n保留 %d 条上游，直出设置不变。%s\n",
		action, len(removed), strings.Join(removed, "、"), kept, hint)
	return err
}

func (n node) hasUpstream(name string) bool {
	return slices.ContainsFunc(n.Upstreams, func(up upstream) bool { return up.Name == name })
}

func (n node) directMode() string {
	if n.Mesh != nil && (n.Mesh.NoProxy || n.Mesh.DenyDirect) {
		return directOff
	}
	if len(n.Upstreams) == 0 {
		return directOriginal
	}
	if !n.AllowDirect {
		return directOff
	}
	if n.RetiredDefault || n.hasUpstream(defaultRoute) {
		return directSeparate
	}
	return directOriginal
}

func (n node) egressMode() string {
	if n.Mesh != nil && n.Mesh.NoProxy {
		return mesh.EgressNoProxy
	}
	directOn := n.directMode() != directOff
	if len(n.Upstreams) == 0 {
		if directOn {
			return mesh.EgressDirect
		}
		return mesh.EgressBlocked
	}
	if directOn {
		return mesh.EgressRelayAndDirect
	}
	return mesh.EgressRelay
}

func (n node) routeKey(name string) string {
	if name == directRoute && n.directMode() == directOriginal {
		return defaultRoute
	}
	return name
}

// The random entry identity and route key stay fixed across exports and tag edits.
func (n node) routeSuffix(name string) string {
	if n.UUID == "" {
		return "待生成" // A first-install preview has no identity yet.
	}
	const alphabet = suffixLetters + suffixDigits
	sum := sha256.Sum256([]byte(n.UUID + "/" + n.routeKey(name)))
	var suffix [4]byte
	for i := range suffix {
		suffix[i] = alphabet[int(sum[i])%len(alphabet)]
	}
	// Keep both character classes even when all four picks were alike.
	if !strings.ContainsAny(string(suffix[:]), suffixDigits) {
		suffix[sum[4]%4] = suffixDigits[int(sum[5])%len(suffixDigits)]
	} else if !strings.ContainsAny(string(suffix[:]), suffixLetters) {
		suffix[sum[4]%4] = suffixLetters[int(sum[5])%len(suffixLetters)]
	}
	return string(suffix[:])
}

func (n node) routeDisplayName(name string) string {
	if n.Links != nil {
		return n.linkName(vless, name)
	}
	base := n.displayName()
	if n.InOutLabels {
		suffix := ""
		if n.NameSuffix {
			suffix = "-" + n.routeSuffix(name)
		}
		directLabel := "直出"
		if n.DirectUsesTag {
			directLabel = n.entryLabel()
		}
		if name == directRoute {
			name = directLabel
		} else {
			if name == "直出" {
				name = "中转·直出"
			}
			if n.AllowDirect && name == directLabel {
				name = "中转·" + name
			}
		}
		return base + "-out-" + name + suffix
	}
	if name == directRoute {
		if n.RouteLabels || n.directMode() == directSeparate {
			return base + " [直出]"
		}
		return base
	}
	if n.RouteLabels {
		return base + " [中转·" + name + "]"
	}
	if name == defaultRoute {
		return base
	}
	return base + "-" + name
}

// Derive the credential from the route key, never from the client-facing label.
func (n node) entry(name string) node {
	entryUUID := n.UUID
	if saved := n.Links[linkKey(vless, name)]; saved.Auth != "" {
		entryUUID = saved.Auth
	} else if key := n.routeKey(name); key != defaultRoute {
		mac := hmac.New(sha256.New, []byte(n.Private))
		mac.Write([]byte("xrayctl/entry/" + key))
		entryUUID = formatUUID(mac.Sum(nil))
	}
	return node{
		Host:      n.Host,
		UUID:      entryUUID,
		Private:   n.Private,
		ShortID:   n.ShortID,
		Port:      n.Port,
		SNI:       n.SNI,
		Zone:      n.Zone,
		Tag:       n.routeDisplayName(name),
		MLKEMHint: n.MLKEMHint,
	}
}

func isSelfAddr(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	local, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range local {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(net.IP(ip.AsSlice())) {
			return true
		}
	}
	return false
}

func (n node) checkRoutes() error {
	for _, up := range n.Upstreams {
		if up.isManaged() {
			if err := mesh.ValidateHostForMesh(up.Host, false); err != nil {
				return fmt.Errorf("集群上游 %s 地址不符合公网策略，%w", up.Name, err)
			}
			if up.ResolvedIP != "" {
				ip, err := netip.ParseAddr(up.ResolvedIP)
				if err != nil || !mesh.IsPublicMeshIPv4(ip) {
					return fmt.Errorf("集群上游 %s 固定连接地址 %q 非公网 IPv4", up.Name, up.ResolvedIP)
				}
			}
		}
		switch up.protocol() {
		case hy2:
			if n.Hy2 != nil && ((up.Host == n.Host || isSelfAddr(up.Host)) && up.Port == n.Hy2.Port || up.Pin != "" && up.Pin == n.Hy2.Pin) {
				return errors.New("Hy2 上游不能指向当前入口")
			}
			if n.Mesh != nil && n.Mesh.ExitHy2Auth != "" && up.Auth == n.Mesh.ExitHy2Auth {
				return errors.New("上游不能使用本机集群出口凭据")
			}
			for _, link := range n.Links {
				if link.Auth == up.Auth {
					return errors.New("上游不能使用本机入口凭据")
				}
			}
		case socks, httpProxy:
			if (up.Host == n.Host || isSelfAddr(up.Host)) &&
				(up.Port == n.Port || (n.Hy2 != nil && up.Port == n.Hy2.Port) || (n.Mesh != nil && n.Mesh.ControlPort > 0 && up.Port == n.Mesh.ControlPort)) {
				return errors.New("代理上游不能指向当前入口或控制面端口")
			}
		default:
			if (up.Host == n.Host || isSelfAddr(up.Host)) && up.Port == n.Port || up.UUID == n.UUID {
				return errors.New("上游不能指向当前入口")
			}
			if n.Mesh != nil && ((n.Mesh.ControlUUID != "" && up.UUID == n.Mesh.ControlUUID) || (n.Mesh.ExitUUID != "" && up.UUID == n.Mesh.ExitUUID)) {
				return errors.New("上游不能使用本机集群控制或出口凭据")
			}
		}
	}
	return nil
}

var lookupUpstreamNetIP = net.DefaultResolver.LookupNetIP

// allowedManualProxyIP applies to administrator-configured manual SOCKS5/HTTP(S)
// proxies (allowing loopback/private LAN proxies like local WARP while blocking
// unspecified, link-local/cloud IMDS 169.254.0.0/16, multicast, and >=224).
func allowedManualProxyIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	b := ip.As4()
	if b[0] == 0 || b[0] >= 224 || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	return ip.IsLoopback() || ip.IsGlobalUnicast()
}

// allowedPublicUpstreamIP enforces strict public IPv4 classification for
// cluster-managed upstreams and non-proxy VLESS/Hy2 relays (SEC-10).
func allowedPublicUpstreamIP(ip netip.Addr) bool {
	return mesh.IsPublicMeshIPv4(ip)
}

func allowedUpstreamIP(ip netip.Addr, allowManualPrivate bool) bool {
	if allowManualPrivate {
		return allowedManualProxyIP(ip)
	}
	return allowedPublicUpstreamIP(ip)
}

// resolveValidatedMeshHost validates a mesh upstream host (IP literal or domain),
// checks ALL returned A/AAAA DNS answers against strict public IP rules, rejects
// mixed public+private multi-address responses, and returns a pinned public IPv4.
func resolveValidatedMeshHost(ctx context.Context, host string) (netip.Addr, error) {
	if err := mesh.ValidateHostForMesh(host, false); err != nil {
		return netip.Addr{}, err
	}
	if ip, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		ip = ip.Unmap()
		if !mesh.IsPublicMeshIPv4(ip) {
			return netip.Addr{}, fmt.Errorf("拒绝非公网集群上游地址 %s", ip.String())
		}
		return ip, nil
	}
	ips, err := lookupUpstreamNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(ips) == 0 {
		return netip.Addr{}, errors.New("集群上游域名未解析到有效地址")
	}
	var firstV4 netip.Addr
	for _, rawIP := range ips {
		ip := rawIP.Unmap()
		if !mesh.IsPublicMeshIP(ip) {
			return netip.Addr{}, fmt.Errorf("集群上游域名 %s 解析包含受限/非公网地址 %s", host, ip.String())
		}
		if ip.Is4() && !firstV4.IsValid() {
			firstV4 = ip
		}
	}
	if !firstV4.IsValid() {
		return netip.Addr{}, fmt.Errorf("集群上游域名 %s 未解析到公网 IPv4 地址", host)
	}
	return firstV4, nil
}

// dialValidatedUpstream separates manual proxy policy from strict public mesh/relay
// policy, rejects any DNS answer containing restricted/non-public addresses, and
// connects directly to the validated IP to prevent DNS-rebinding SSRF.
func dialValidatedUpstream(ctx context.Context, host string, port int, manualProxy bool) (net.Conn, error) {
	if !manualProxy {
		ip, err := resolveValidatedMeshHost(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("拒绝连接受限上游地址：%w", err)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !allowedManualProxyIP(ip) {
			return nil, fmt.Errorf("拒绝连接受限代理上游地址 %s", ip.String())
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(port)))
	}
	ips, err := lookupUpstreamNetIP(ctx, "ip4", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("上游域名未解析到 IPv4 地址")
	}
	for _, ip := range ips {
		if !allowedManualProxyIP(ip) {
			return nil, fmt.Errorf("代理上游域名解析到受限地址 %s", ip.String())
		}
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort(ips[0].Unmap().String(), strconv.Itoa(port)))
}

func probeUpstream(ctx context.Context, up upstream) error {
	if up.isProxy() {
		return probeProxy(ctx, up)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := dialValidatedUpstream(ctx, up.Host, up.Port, false)
	if err != nil {
		return fmt.Errorf("上游 %s TCP 连接失败，%w", up.Name, err)
	}
	return conn.Close()
}
