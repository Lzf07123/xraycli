package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	vless             = "vless"
	hy2               = "hy2"
	hy2CertWarnWindow = 30 * 24 * time.Hour
)

type hy2Listener struct {
	Port           int
	Fixed          bool
	SNI, Cert, Key string
	Pin            string `json:",omitempty"` // Empty for certificates verified by the system roots.
}

func (n node) udpPort() int {
	if n.Hy2 == nil {
		return 0
	}
	return n.Hy2.Port
}

func (h *hy2Listener) mode() string {
	if h == nil {
		return "off"
	}
	if h.Fixed {
		return "fixed"
	}
	return "same"
}

func (r request) validateHy2() error {
	if r.noHy2 && (r.hy2 || r.hy2Port != "" || r.rotateHy2Cert || r.hy2Cert != "" || r.hy2Key != "" || r.hy2SNI != "" || r.rotateHy2Password != "") {
		return errors.New("--no-hy2 与启用或修改 Hy2 入口的选项互斥")
	}
	if r.hy2Port != "" && r.hy2Port != "same" {
		p, err := strconv.Atoi(r.hy2Port)
		if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != r.hy2Port {
			return errors.New("--hy2-port 仅接受 same 或单个 1–65535 端口")
		}
	}
	if (r.hy2Cert == "") != (r.hy2Key == "") || r.hy2Cert != "" && r.rotateHy2Cert || r.hy2SNI != "" && r.hy2Cert == "" {
		return errors.New("--hy2-certificate 和 --hy2-key 须成对提供，可指定 --hy2-sni，与 --rotate-hy2-certificate 互斥")
	}
	return nil
}

func (n node) hy2UsesSamePort(r request) bool {
	if r.noHy2 {
		return false
	}
	if r.hy2Port != "" {
		return r.hy2Port == "same"
	}
	if n.Hy2 != nil {
		return !n.Hy2.Fixed
	}
	return r.hy2
}

func (n *node) configureHy2(r request) error {
	if r.noHy2 {
		n.Hy2 = nil
		return nil
	}
	if n.Hy2 == nil && !r.hy2 && r.hy2Port == "" {
		if r.hy2Cert != "" || r.rotateHy2Cert || r.rotateHy2Password != "" {
			return errors.New("请先启用 --hy2 入口")
		}
		return nil
	}
	var h hy2Listener
	if n.Hy2 != nil {
		h = *n.Hy2
	}
	if r.hy2Port != "" {
		h.Fixed = r.hy2Port != "same"
		if h.Fixed {
			h.Port, _ = strconv.Atoi(r.hy2Port)
		}
	}
	if !h.Fixed {
		h.Port = n.Port
	}
	switch {
	case r.hy2Cert != "":
		if info, statErr := os.Lstat(r.hy2Cert); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
			return errors.New("Hy2 证书链不支持符号链接（如 Certbot live 目录），请指向实际证书文件或复制为独立文件")
		}
		cert, err := managedFile(r.hy2Cert)
		if err != nil || strings.TrimSpace(cert) == "" {
			return errors.New("无法读取 Hy2 证书链")
		}
		if info, statErr := os.Lstat(r.hy2Key); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
			return errors.New("Hy2 私钥不支持符号链接（如 Certbot live 目录），请指向仅所有者可访问的独立普通文件")
		}
		key, err := readUpstream(r.hy2Key)
		if err != nil {
			return errors.New("Hy2 私钥须为仅所有者可访问的普通文件")
		}
		h.Cert, h.Key, h.Pin, h.SNI = strings.TrimSpace(cert), key, "", strings.ToLower(r.hy2SNI)
		if h.SNI == "" {
			h.SNI = n.Host
		}
		if _, err := address(h.SNI); err != nil {
			return errors.New("Hy2 证书名称无效")
		}
	case h.Cert == "" || r.rotateHy2Cert:
		h.SNI, h.Cert, h.Key, h.Pin = n.Host, "", "", ""
		if !r.dry {
			if err := h.issue(); err != nil {
				return err
			}
		}
	}
	n.Hy2 = &h
	return nil
}

func (h *hy2Listener) issue() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	serial.Add(serial, big.NewInt(1))
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(h.SNI); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{h.SNI}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	h.Cert = strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	h.Key = strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})))
	h.Pin = fmt.Sprintf("%x", sha256.Sum256(der))
	return nil
}

// Time-dependent checks belong to activation and diagnostics, never rendering:
// historical revisions must still compare byte for byte after expiry.
func (h *hy2Listener) checkCertificate() (time.Time, error) {
	pair, err := tls.X509KeyPair([]byte(h.Cert), []byte(h.Key))
	if err != nil {
		return time.Time{}, errors.New("Hy2 证书与私钥不匹配或格式错误")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return time.Time{}, errors.New("Hy2 证书格式错误")
	}
	opts := x509.VerifyOptions{DNSName: h.SNI, Intermediates: x509.NewCertPool()}
	if h.Pin != "" {
		if fmt.Sprintf("%x", sha256.Sum256(leaf.Raw)) != h.Pin {
			return leaf.NotAfter, errors.New("Hy2 证书指纹不匹配")
		}
		opts.Roots = x509.NewCertPool()
		opts.Roots.AddCert(leaf)
	}
	for _, der := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return leaf.NotAfter, errors.New("Hy2 证书链无效")
		}
		opts.Intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(opts); err != nil {
		return leaf.NotAfter, errors.New("请检查 Hy2 证书有效期、名称和信任链")
	}
	return leaf.NotAfter, nil
}

func hy2CertExpiryWarning(expiry time.Time) string {
	if expiry.IsZero() {
		return ""
	}
	remaining := time.Until(expiry)
	if remaining <= 0 || remaining > hy2CertWarnWindow {
		return ""
	}
	days := int(math.Ceil(remaining.Hours() / 24))
	if days < 1 {
		days = 1
	}
	return fmt.Sprintf("Hy2 证书将在 %d 天内到期，请提前轮换或续期", days)
}

func (n node) hy2HostMismatchWarning() string {
	if n.Hy2 == nil || n.Hy2.Pin == "" || n.Hy2.SNI == "" || n.Hy2.SNI == n.Host {
		return ""
	}
	return fmt.Sprintf("Hy2 自签证书仍绑定旧地址 %s，若需随新地址更新请配合 --rotate-hy2-certificate", n.Hy2.SNI)
}

func parseHy2(u *url.URL, host string, port int) (upstream, error) {
	auth := u.User.Username()
	if pass, ok := u.User.Password(); ok {
		if auth == "" || pass == "" {
			return upstream{}, errors.New("Hy2 用户名和密码不能为空")
		}
		auth += ":" + pass
	}
	if strings.TrimSpace(auth) == "" || len(auth) > 1024 || !utf8.ValidString(auth) || strings.IndexFunc(auth, unicode.IsControl) >= 0 {
		return upstream{}, errors.New("Hy2 上游认证无效")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return upstream{}, errors.New("Hy2 上游参数无效")
	}
	for k, vals := range q {
		if len(vals) != 1 || vals[0] == "" || (k != "pinSHA256" && k != "sni" && k != "insecure" && k != "alpn") {
			return upstream{}, errors.New("Hy2 链接包含不支持、重复或空参数")
		}
	}
	if q.Has("alpn") && q.Get("alpn") != "h3" {
		return upstream{}, errors.New("Hy2 仅支持 ALPN h3")
	}
	sni := host
	if q.Has("sni") {
		sni, err = address(q.Get("sni"))
		if err != nil {
			return upstream{}, errors.New("Hy2 上游 SNI 无效")
		}
	}
	pin, err := parsePinSHA256(q.Get("pinSHA256"))
	if err != nil {
		return upstream{}, fmt.Errorf("Hy2 上游%w", err)
	}
	switch q.Get("insecure") {
	case "", "0", "false":
	case "1", "true":
		if pin == "" {
			return upstream{}, errors.New("禁止跳过 Hy2 证书验证，请提供 pinSHA256")
		}
	default:
		return upstream{}, errors.New("Hy2 证书验证参数无效")
	}
	return upstream{Host: host, Port: port, Auth: auth, SNI: sni, Pin: pin}, nil
}

func (up upstream) protocol() string {
	if up.Protocol != "" {
		return up.Protocol
	}
	if up.Auth != "" {
		return hy2
	}
	return vless
}

func hy2Stream(tlsConfig object, auth string) object {
	settings := object{"version": 2}
	if auth != "" {
		settings["auth"] = auth
	}
	tlsConfig["minVersion"], tlsConfig["alpn"] = "1.3", []string{"h3"}
	return object{"network": "hysteria", "security": "tls", "tlsSettings": tlsConfig,
		"hysteriaSettings": settings, "finalmask": object{"quicParams": object{"congestion": "bbr"}}}
}

func (h hy2Listener) inbound(users []object) object {
	certs := []object{{"certificate": strings.Split(h.Cert, "\n"), "key": strings.Split(h.Key, "\n")}}
	return object{"listen": "0.0.0.0", "port": h.Port, "protocol": "hysteria",
		"settings": object{"version": 2, "users": users}, "streamSettings": hy2Stream(object{"certificates": certs}, "")}
}

func (up upstream) hy2Outbound() object {
	tlsConfig := object{"serverName": up.SNI}
	if up.Pin != "" {
		tlsConfig["pinnedPeerCertSha256"] = up.Pin
	}
	return object{"protocol": "hysteria", "settings": object{"version": 2, "address": up.dialAddress(), "port": up.Port},
		"streamSettings": hy2Stream(tlsConfig, up.Auth)}
}

func (up upstream) hy2Link(label string) string {
	q := url.Values{"sni": {up.SNI}}
	if up.Pin != "" {
		// Pin the leaf SHA-256 without setting insecure=1 so clients that
		// ignore pinSHA256 fail closed instead of silently trusting any cert.
		q.Set("pinSHA256", up.Pin)
	}
	u := url.URL{Scheme: "hysteria2", User: url.User(up.Auth), Host: net.JoinHostPort(up.Host, strconv.Itoa(up.Port)), Path: "/", RawQuery: q.Encode(), Fragment: label}
	return u.String() + "\n"
}
