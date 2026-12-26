package app

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"xrayctl/internal/mesh"
	"xrayctl/internal/probe"
)

const flow = "xtls-rprx-vision"
const mlkemParam = "support-x25519mlkem768"

type meshNodeConfig struct {
	ClusterID   string `json:"cluster_id"`
	NodeID      string `json:"node_id"`
	NodeName    string `json:"node_name"`
	Role        string `json:"role,omitempty"`
	ControlPort int    `json:"control_port,omitempty"`
	ControlUUID string `json:"control_uuid,omitempty"`
	ExitUUID    string `json:"exit_uuid,omitempty"`
	ExitHy2Auth string `json:"exit_hy2_auth,omitempty"`
	NoProxy     bool   `json:"no_proxy,omitempty"`
	DenyDirect  bool   `json:"deny_direct,omitempty"`
}

type node struct {
	Host, UUID, Private, ShortID string
	Port                         int
	SNI, Zone                    string
	// Older revisions stored a complete name here. A selected entry also
	// uses Tag to keep its resolved label after dropping the route list.
	Tag string `json:",omitempty"`
	// Each CLI tag is a single line and can contain spaces.
	Tags        string     `json:",omitempty"`
	Upstreams   []upstream `json:",omitempty"`
	AllowDirect bool       `json:",omitempty"`
	// A removed default relay owned the original UUID. Do not grant it
	// direct access when direct service is later toggled back on.
	RetiredDefault bool `json:",omitempty"`
	// Older revisions must still reproduce their original uri.txt byte for byte.
	RouteLabels   bool                    `json:",omitempty"`
	MLKEMHint     bool                    `json:",omitempty"`
	InOutLabels   bool                    `json:",omitempty"`
	DirectUsesTag bool                    `json:",omitempty"`
	NameSuffix    bool                    `json:",omitempty"`
	Hy2           *hy2Listener            `json:",omitempty"`
	Links         map[string]linkIdentity `json:",omitempty"`
	Mesh          *meshNodeConfig         `json:",omitempty"`
	// A verification client may dial an upstream directly, without the local entry.
	remote *upstream
}

func (n *node) useCurrentLinkFormat() {
	n.RouteLabels = false
	n.InOutLabels = true
	n.DirectUsesTag = len(n.Upstreams) == 0 || n.AllowDirect
	n.NameSuffix = true
	n.MLKEMHint = true
}

func (n node) entryLabel() string {
	if n.Tag != "" {
		return n.Tag
	}
	if n.Tags == "" {
		return defaultRoute
	}
	return strings.ReplaceAll(n.Tags, "\n", "-")
}

func (n node) displayName() string {
	if n.InOutLabels {
		return "xrayctl-in-" + n.entryLabel()
	}
	if n.Tag != "" {
		return n.Tag
	}
	name := "xrayctl-" + n.Host
	if n.Tags != "" {
		name += "-" + strings.ReplaceAll(n.Tags, "\n", "-")
	}
	return name
}

func (n node) tagList() []string {
	if n.Tag != "" {
		return []string{n.Tag}
	}
	if n.Tags == "" {
		return []string{}
	}
	return strings.Split(n.Tags, "\n")
}

func (n *node) editTags(action string, values []string) error {
	switch action {
	case "tag set":
		n.Tag, n.Tags = "", ""
	case "tag remove":
		tags := n.tagList()
		for _, value := range values {
			if !slices.Contains(tags, value) {
				return fmt.Errorf("没有入口标签 %q", value)
			}
		}
		tags = slices.DeleteFunc(tags, func(tag string) bool { return slices.Contains(values, tag) })
		n.Tag, n.Tags = "", strings.Join(tags, "\n")
		return nil
	}
	n.appendTags(values)
	return nil
}

func (n *node) appendTags(values []string) {
	if len(values) == 0 {
		return
	}
	tags := n.tagList()
	n.Tag = ""
	for _, tag := range values {
		if tag == "" {
			tags = nil
		} else if !slices.Contains(tags, tag) {
			tags = append(tags, tag)
		}
	}
	n.Tags = strings.Join(tags, "\n")
}

func address(s string) (string, error) {
	if ip, e := netip.ParseAddr(s); e == nil && ip.Is4() && ip.As4()[0] != 0 && ip.As4()[0] < 224 && ip.IsGlobalUnicast() && !ip.IsLoopback() {
		return ip.String(), nil
	}
	names, e := probe.Domains(s)
	if e == nil && len(names) == 1 && names[0] == strings.ToLower(s) {
		return names[0], nil
	}
	return "", errors.New("请用 --host 指定客户端连接的 IPv4 或域名，不含协议和端口")
}

func newIdentity() (node, error) {
	key, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return node{}, e
	}
	var b [24]byte
	if _, e = rand.Read(b[:]); e != nil {
		return node{}, e
	}
	return node{UUID: formatUUID(b[:]), Private: base64.RawURLEncoding.EncodeToString(key.Bytes()), ShortID: hex.EncodeToString(b[16:])}, nil
}

func formatUUID(b []byte) string {
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

type object = map[string]any
type bundle struct{ server, client, uri []byte }

func asJSON(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	} // the internal schema contains only JSON primitives
	return append(b, '\n')
}

func stream(settings object) object {
	return object{"network": "raw", "security": "reality", "realitySettings": settings}
}

func (up upstream) outbound() object {
	switch up.protocol() {
	case hy2:
		return up.hy2Outbound()
	case socks, httpProxy:
		return up.proxyOutbound()
	}
	return object{
		"protocol": "vless", "settings": object{"address": up.dialAddress(), "port": up.Port, "id": up.UUID, "flow": flow, "encryption": "none"},
		"streamSettings": stream(object{"serverName": up.SNI, "password": up.Public, "shortId": up.ShortID, "fingerprint": "chrome"}),
	}
}

func (n node) link(public string) string {
	if n.remote != nil {
		return n.remote.hy2Link(n.displayName())
	}
	params := url.Values{"security": {"reality"}, "encryption": {"none"}, "type": {"tcp"}, "flow": {flow}, "sni": {n.SNI}, "fp": {"chrome"}, "pbk": {public}, "sid": {n.ShortID}}
	if n.MLKEMHint {
		params.Set(mlkemParam, "true")
	}
	u := url.URL{Scheme: "vless", User: url.User(n.UUID), Host: net.JoinHostPort(n.Host, strconv.Itoa(n.Port)), RawQuery: params.Encode(), Fragment: n.displayName()}
	return u.String() + "\n"
}

func (n node) publicKey() (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(n.Private)
	if err != nil {
		return "", errors.New("密钥格式无效")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", errors.New("密钥长度无效")
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// Sub-Store runs the operator after selecting the download target. Copy the
// affected fields so requesting one client never changes another's source.
const universalScript = `function operator(proxies, targetPlatform) {
    const shadowrocket = String(targetPlatform).toLowerCase() === "shadowrocket";
    return proxies.map(proxy => {
        if (proxy._xrayctl !== true) return proxy;
        const node = { ...proxy };
        delete node._xrayctl;
        if (shadowrocket && node["reality-opts"]) {
            node["reality-opts"] = { ...node["reality-opts"] };
            delete node["reality-opts"]["` + mlkemParam + `"];
        }
        return node;
    });
}
`

func (n node) subStoreSource(format string, paths []route) ([]byte, error) {
	public, err := n.publicKey()
	if err != nil {
		return nil, err
	}
	var proxies []object
	add := func(c node) {
		if c.remote != nil {
			proxies = append(proxies, object{"name": c.displayName(), "type": "hysteria2", "server": c.Host, "port": c.Port,
				"password": c.remote.Auth, "sni": c.remote.SNI, "alpn": []string{"h3"}, "skip-cert-verify": false, "udp": true})
			return
		}
		proxy := object{
			"name": c.displayName(), "type": "vless", "server": c.Host, "port": c.Port,
			"uuid": c.UUID, "flow": flow, "network": "tcp", "udp": true, "packet-encoding": "xudp",
			"tls": true, "sni": c.SNI, "client-fingerprint": "chrome", "skip-cert-verify": false,
			"reality-opts": object{"public-key": public, "short-id": c.ShortID, mlkemParam: true},
		}
		if format == "universal" {
			proxy["_xrayctl"] = true
			proxies = append(proxies, proxy)
			return
		}
		// Legacy sources use two entries filtered by supported[targetPlatform].
		shadowrocket := maps.Clone(proxy)
		proxy["supported"] = object{"ShadowRocket": false, "Shadowrocket": false, "shadowrocket": false}
		shadowrocket["supported"] = object{"Stash": false, "stash": false}
		shadowrocket["reality-opts"] = object{"public-key": public, "short-id": c.ShortID}
		proxies = append(proxies, proxy, shadowrocket)
	}
	for _, p := range paths {
		add(n.clientEntry(p))
	}
	if format != "substore" {
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		for _, proxy := range proxies {
			if err := encoder.Encode(proxy); err != nil {
				return nil, err
			}
		}
		return out.Bytes(), nil
	}
	return asJSON(object{"proxies": proxies}), nil
}

func (n node) render() (bundle, error) {
	public, err := n.publicKey()
	if err != nil {
		return bundle{}, err
	}
	log := object{"loglevel": "warning", "access": "none"}
	server := object{"log": log}
	users := []object{}
	hyUsers := []object{}
	var outbounds []object
	rules := []object{}
	if err := n.checkRoutes(); err != nil {
		return bundle{}, err
	}
	if len(n.Upstreams) == 0 && n.Hy2 == nil && n.Mesh == nil {
		users = []object{{"id": n.UUID, "flow": flow}}
		outbounds = []object{{"protocol": "freedom"}}
	} else {
		// An unmatched user must never fall through to any authorized exit.
		outbounds = []object{{"protocol": "blackhole"}}
		addRoute := func(name, tag string, outbound object) {
			email := tag + "@xrayctl.local"
			users = append(users, object{"id": n.entry(name).UUID, "flow": flow, "email": email})
			emails := []string{email}
			if n.Hy2 != nil {
				hyEmail := "hy2-" + email
				hyUsers = append(hyUsers, object{"auth": n.Links[linkKey(hy2, name)].Auth, "email": hyEmail})
				emails = append(emails, hyEmail)
			}
			outbound["tag"] = tag
			outbounds = append(outbounds, outbound)
			rules = append(rules, object{"user": emails, "outboundTag": tag})
		}
		if n.Mesh == nil || !n.Mesh.NoProxy {
			for i, up := range n.Upstreams {
				if up.Public != "" && up.Public == public {
					return bundle{}, errors.New("上游使用了当前入口的 REALITY 公钥")
				}
				addRoute(up.Name, "exit-"+strconv.Itoa(i+1), up.outbound())
			}
			if n.directMode() != directOff {
				addRoute(directRoute, "direct", object{"protocol": "freedom"})
			}
		}
		if n.Mesh != nil {
			// Control-over-REALITY restricted tunnel: only forwards exact virtual host+port to loopback CTRL_PORT.
			if n.Mesh.ControlPort > 0 && n.Mesh.ControlUUID != "" {
				users = append(users, object{"id": n.Mesh.ControlUUID, "flow": flow, "email": mesh.ControlUserEmail})
				outbounds = append(outbounds, object{
					"tag":      "mesh-ctrl",
					"protocol": "freedom",
					"settings": object{
						"redirect": fmt.Sprintf("127.0.0.1:%d", n.Mesh.ControlPort),
						"finalRules": []object{
							{"action": "allow", "ip": []string{"127.0.0.1/32"}, "port": n.Mesh.ControlPort},
						},
					},
				})
				rules = append(rules, object{
					"user":        []string{mesh.ControlUserEmail},
					"domain":      []string{"full:" + mesh.ControlDomain},
					"port":        strconv.Itoa(mesh.ControlVirtualPort),
					"outboundTag": "mesh-ctrl",
				})
			}
			// Cluster-dedicated forced-direct exit credential (loop-free by design, excluded from client exports).
			// Double-check authoritative role so downgraded nodes can never render mesh-exit users.
			canExit := n.Mesh.Role == "" || mesh.CanProvideExit(n.Mesh.Role)
			if !n.Mesh.NoProxy && canExit && n.Mesh.ExitUUID != "" {
				users = append(users, object{"id": n.Mesh.ExitUUID, "flow": flow, "email": mesh.ExitUserEmail})
				exitEmails := []string{mesh.ExitUserEmail}
				if n.Hy2 != nil && n.Mesh.ExitHy2Auth != "" {
					hyUsers = append(hyUsers, object{"auth": n.Mesh.ExitHy2Auth, "email": mesh.ExitHy2UserEmail})
					exitEmails = append(exitEmails, mesh.ExitHy2UserEmail)
				}
				outbounds = append(outbounds, object{"tag": "mesh-exit", "protocol": "freedom"})
				rules = append(rules, object{"user": exitEmails, "outboundTag": "mesh-exit"})
			}
		}
		server["routing"] = object{"rules": rules}
	}
	server["outbounds"] = outbounds
	inbounds := []object{{
		"listen": "0.0.0.0", "port": n.Port, "protocol": "vless",
		"settings":       object{"users": users, "decryption": "none"},
		"streamSettings": stream(object{"target": n.SNI + ":443", "serverNames": []string{n.SNI}, "privateKey": n.Private, "shortIds": []string{n.ShortID}}),
	}}
	if n.Hy2 != nil {
		inbounds = append(inbounds, n.Hy2.inbound(hyUsers))
	}
	server["inbounds"] = inbounds
	var links strings.Builder
	paths := n.paths()
	var clientCfg []byte
	if len(paths) == 0 {
		// Pure control-plane node (--role none): valid minimal client config without leaking control credentials.
		clientCfg = asJSON(object{
			"log": log,
			"inbounds": []object{{
				"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": object{"udp": true},
			}},
			"outbounds": []object{{"protocol": "blackhole"}},
		})
	} else {
		first := paths[0]
		for _, p := range paths {
			if !p.emergency() {
				if links.Len() == 0 {
					first = p
				}
				links.WriteString(n.clientEntry(p).link(public))
			}
		}
		clientCfg = n.clientEntry(first).clientConfig(public)
	}
	b := bundle{asJSON(server), clientCfg, []byte(links.String())}
	if len(b.uri) > maxStateFileSize || len(b.server) > maxStateFileSize || len(asJSON(n)) > maxStateFileSize {
		return bundle{}, errors.New("修订文件超过 64 KiB，请减少标签或上游数量")
	}
	return b, nil
}

var revisionID = regexp.MustCompile("^[0-9a-f]{64}$")

func (n node) id() string { return fmt.Sprintf("%x", sha256.Sum256(asJSON(n))) }

func (n node) sameIdentity(other node) bool {
	return n.UUID == other.UUID && n.Private == other.Private && n.ShortID == other.ShortID
}

func (n node) relatedRevision(dir, id string) (node, error) {
	if err := verifyRevision(dir, id, false); err != nil {
		return node{}, fmt.Errorf("无法验证目标修订 %s，%w", id, err)
	}
	other, err := readNode(dir, id)
	if err != nil {
		return node{}, err
	}
	if !n.sameIdentity(other) {
		return node{}, errors.New("目标修订不属于当前节点")
	}
	return other, nil
}

func readNode(dir, id string) (node, error) {
	var n node
	if !revisionID.MatchString(id) {
		return n, errors.New("无有效部署记录")
	}
	path, e := revisionDir(dir, id, false)
	if e != nil {
		return n, e
	}
	return readNodeFile(path, id)
}

func readNodeFile(path, id string) (node, error) {
	var n node
	data, e := privateManagedFile(filepath.Join(path, "node.json"))
	if e != nil {
		return n, e
	}
	if json.Unmarshal([]byte(data), &n) != nil || n.id() != id {
		return n, errors.New("修订参数校验失败")
	}
	return n, nil
}

func revisionDir(dir, id string, create bool) (string, error) {
	path := dir
	for _, name := range []string{"revisions", id} {
		path = filepath.Join(path, name)
		if create {
			if err := os.Mkdir(path, 0700); err == nil {
				if err = syncDir(filepath.Dir(path)); err != nil {
					return "", err
				}
			} else if !os.IsExist(err) {
				return "", err
			}
		}
		info, err := os.Lstat(path)
		if err != nil {
			return "", err
		}
		if !info.IsDir() || info.Mode().Perm()&0077 != 0 || (os.Geteuid() == 0 && !rootOwned(info)) {
			return "", fmt.Errorf("修订路径必须是仅所有者可访问的目录 %s", path)
		}
	}
	return path, nil
}

func (n node) files(b bundle) map[string][]byte {
	return map[string][]byte{"node.json": asJSON(n), "server.json": b.server, "client.json": b.client, "uri.txt": b.uri}
}

func storeNode(dir string, n node, b bundle) error {
	path, e := revisionDir(dir, n.id(), true)
	if e != nil {
		return e
	}
	// Write node.json first and remove it last, so even a partial first
	// deployment can be verified before cleanup.
	files := n.files(b)
	for i := len(pruneOrder) - 1; i >= 0; i-- {
		name := pruneOrder[i]
		content := files[name]
		file := filepath.Join(path, name)
		existing, e := privateManagedFile(file)
		if e == nil {
			if existing != string(content) {
				return fmt.Errorf("修订文件已被改动 %s", name)
			}
			continue
		}
		if !os.IsNotExist(e) {
			return e
		}
		if e = save(file, content); e != nil {
			return e
		}
	}
	return nil
}
