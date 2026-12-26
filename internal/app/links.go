package app

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"math/big"
	"regexp"
	"strings"
)

type linkIdentity struct {
	Suffix string
	Auth   string `json:",omitempty"`
}

type route struct {
	protocol, name, exit string
}

func (r route) emergency() bool { return r.protocol == hy2 || r.exit == hy2 }

func linkKey(protocol, name string) string { return protocol + "/" + name }

func (n node) paths() []route {
	if n.Mesh != nil && n.Mesh.NoProxy {
		return nil
	}
	var paths []route
	for _, protocol := range []string{vless, hy2} {
		if protocol == hy2 && n.Hy2 == nil {
			continue
		}
		for _, up := range n.Upstreams {
			paths = append(paths, route{protocol, up.Name, up.protocol()})
		}
		if n.directMode() != directOff {
			paths = append(paths, route{protocol, directRoute, "direct"})
		}
	}
	return paths
}

const suffixLetters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
const suffixDigits = "0123456789"

func randomSuffix() (string, error) {
	const alphabet = suffixLetters + suffixDigits
	for {
		var b [4]byte
		for i := range b {
			pick, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
			if err != nil {
				return "", err
			}
			b[i] = alphabet[pick.Int64()]
		}
		s := string(b[:])
		if strings.ContainsAny(s, suffixLetters) && strings.ContainsAny(s, suffixDigits) {
			return s, nil
		}
	}
}

var regionCode = regexp.MustCompile(`^[A-Z]{2,3}[0-9]*$`)

// Existing free-form tags remain usable. A region code or a familiar region
// label may be followed by a server number and an optional protocol marker.
func region(label string) string {
	parts := strings.FieldsFunc(strings.ToUpper(label), func(r rune) bool { return strings.ContainsRune("-_. ", r) })
	if len(parts) == 0 {
		return "DEFAULT"
	}
	code := parts[0]
	switch code {
	case "香港":
		code = "HK"
	case "台湾", "台灣":
		code = "TW"
	case "日本":
		code = "JP"
	case "新加坡":
		code = "SG"
	case "美国", "美國":
		code = "US"
	case "韩国", "韓國":
		code = "KR"
	}
	if len(parts) > 1 && strings.Trim(parts[1], suffixDigits) == "" {
		code += parts[1]
	}
	if regionCode.MatchString(code) {
		return code
	}
	return strings.ToUpper(label)
}

func (n node) linkBase(protocol, name string) string {
	code := func(p string) string {
		switch p {
		case hy2:
			return "H"
		case socks:
			return "S"
		case httpProxy:
			return "P"
		default:
			return "V"
		}
	}
	// Cluster nodes use Layer 4 unified naming with xrayctl- prefix and Cluster NodeName.
	if n.Mesh != nil && n.Mesh.NodeName != "" {
		base := "xrayctl-" + n.Mesh.NodeName + code(protocol)
		if name == directRoute {
			return base + "direct"
		}
		for _, up := range n.Upstreams {
			if up.Name == name {
				exitLabel := up.PeerName
				if exitLabel == "" {
					exitLabel = region(name)
				}
				return base + "to" + exitLabel + code(up.protocol())
			}
		}
		return ""
	}
	base := region(n.entryLabel()) + code(protocol)
	if name == directRoute {
		return base + "direct"
	}
	for _, up := range n.Upstreams {
		if up.Name == name {
			return base + "to" + region(name) + code(up.protocol())
		}
	}
	return ""
}

func (n node) linkName(protocol, name string) string {
	suffix := n.Links[linkKey(protocol, name)].Suffix
	if suffix == "" {
		suffix = "待生成"
	}
	return n.linkBase(protocol, name) + "-" + suffix
}

// Keep standalone pure VLESS revisions on their original naming scheme.
// Mesh nodes and Hy2-enabled revisions always persist link identities
// independently of names and ports.
func (n *node) prepareLinks(r request) error {
	paths := n.paths()
	if n.Mesh == nil && n.Links == nil && n.Hy2 == nil {
		mixed := false
		for _, p := range paths {
			mixed = mixed || p.emergency()
		}
		if !mixed {
			return nil
		}
	}
	if len(paths) == 0 && n.Mesh != nil && (n.Mesh.NoProxy || n.Mesh.DenyDirect) {
		n.Links = nil
		return nil
	}
	old := n.Links
	n.Links = make(map[string]linkIdentity, len(paths))
	taken := make(map[string]bool)
	isNew := make(map[string]bool, len(paths))
	rotate := r.rotateHy2Password
	if rotate != "" && rotate != directRoute && !n.hasUpstream(rotate) || rotate == directRoute && n.directMode() == directOff {
		return errors.New("--rotate-hy2-password 请指定已启用的上游名称或 @direct")
	}
	// Reserve existing names first, even when a new route sorts before them.
	for _, p := range paths {
		key := linkKey(p.protocol, p.name)
		link := old[key]
		if link.Suffix == "" && link.Auth == "" && r.restoredLinks != nil {
			if restored, ok := r.restoredLinks[key]; ok {
				link = restored
			}
		}
		if link.Suffix == "" {
			isNew[key] = true
		}
		full := n.linkBase(p.protocol, p.name) + "-" + link.Suffix
		if link.Suffix != "" && !taken[full] {
			taken[full] = true
		} else {
			link.Suffix = ""
		}
		if p.protocol == hy2 && rotate == p.name {
			link.Auth = ""
		}
		n.Links[key] = link
	}
	if r.dry {
		return nil
	}
	for _, p := range paths {
		key := linkKey(p.protocol, p.name)
		link := n.Links[key]
		for link.Suffix == "" {
			suffix, err := randomSuffix()
			if err != nil {
				return err
			}
			full := n.linkBase(p.protocol, p.name) + "-" + suffix
			if !taken[full] {
				link.Suffix, taken[full] = suffix, true
			}
		}
		// Generate independent CSPRNG credentials for all Hy2/emergency links
		// and for every newly created non-default VLESS route so removing and
		// re-adding an upstream name never resurrects a revoked client UUID.
		if link.Auth == "" && (p.emergency() || (p.protocol == vless && n.routeKey(p.name) != defaultRoute && isNew[key])) {
			var secret [32]byte
			if _, err := rand.Read(secret[:]); err != nil {
				return err
			}
			if p.protocol == hy2 {
				link.Auth = base64.RawURLEncoding.EncodeToString(secret[:])
			} else {
				link.Auth = formatUUID(secret[:])
			}
		}
		n.Links[key] = link
	}
	return nil
}

func (n node) clientEntry(p route) node {
	if p.protocol == vless {
		return n.entry(p.name)
	}
	h := n.Hy2
	up := upstream{Host: n.Host, Port: h.Port, SNI: h.SNI, Pin: h.Pin, Auth: n.Links[linkKey(hy2, p.name)].Auth}
	return node{Host: n.Host, Port: h.Port, SNI: n.SNI, Tag: n.linkName(hy2, p.name), remote: &up}
}

func (n node) clientConfig(public string) []byte {
	remote := upstream{Host: n.Host, Port: n.Port, UUID: n.UUID, SNI: n.SNI, Public: public, ShortID: n.ShortID}
	if n.remote != nil {
		remote = *n.remote
	}
	return asJSON(object{"log": object{"loglevel": "warning", "access": "none"}, "inbounds": []object{{
		"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": object{"udp": true},
	}}, "outbounds": []object{remote.outbound()}})
}

func (n node) checkIdentities() error {
	seen := map[string]bool{}
	for _, p := range n.paths() {
		link := n.Links[linkKey(p.protocol, p.name)]
		if n.Links != nil && (len(link.Suffix) != 4 || !strings.ContainsAny(link.Suffix, suffixLetters) || !strings.ContainsAny(link.Suffix, suffixDigits) || strings.Trim(link.Suffix, suffixLetters+suffixDigits) != "") {
			return errors.New("线路名称后缀缺失")
		}
		auth := link.Auth
		if p.protocol == vless {
			auth = n.entry(p.name).UUID
			if !uuidPattern.MatchString(auth) {
				return errors.New("VLESS 入口 UUID 无效")
			}
		}
		if auth == "" || seen[auth] || (p.emergency() && link.Auth == "") {
			return errors.New("入口认证信息缺失或重复")
		}
		seen[auth] = true
	}
	return nil
}
