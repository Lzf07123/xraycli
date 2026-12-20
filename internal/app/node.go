package app

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"xrayctl/internal/probe"
)

const flow = "xtls-rprx-vision"

type node struct {
	Host, UUID, Private, ShortID string
	Port                         int
	SNI, Zone                    string
	// Omit the default so existing node.json files keep their revision IDs.
	Tag string `json:",omitempty"`
}

func (n node) displayName() string {
	if n.Tag != "" {
		return n.Tag
	}
	return "xrayctl-" + n.Host
}

func address(s string) (string, error) {
	if ip, e := netip.ParseAddr(s); e == nil && ip.Is4() && ip.IsGlobalUnicast() && !ip.IsLoopback() {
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
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	uuid := fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:16])
	return node{UUID: uuid, Private: base64.RawURLEncoding.EncodeToString(key.Bytes()), ShortID: hex.EncodeToString(b[16:])}, nil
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

func (n node) render() (bundle, error) {
	raw, err := base64.RawURLEncoding.DecodeString(n.Private)
	if err != nil {
		return bundle{}, errors.New("密钥格式无效")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return bundle{}, errors.New("密钥长度无效")
	}
	public := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	stream := func(settings object) object {
		return object{"network": "raw", "security": "reality", "realitySettings": settings}
	}
	log := object{"loglevel": "warning", "access": "none"}
	server := object{"log": log, "inbounds": []object{{
		"listen": "0.0.0.0", "port": n.Port, "protocol": "vless",
		"settings":       object{"users": []object{{"id": n.UUID, "flow": flow}}, "decryption": "none"},
		"streamSettings": stream(object{"target": n.SNI + ":443", "serverNames": []string{n.SNI}, "privateKey": n.Private, "shortIds": []string{n.ShortID}}),
	}}, "outbounds": []object{{"protocol": "freedom"}}}
	client := object{"log": log, "inbounds": []object{{
		"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": object{"udp": true},
	}}, "outbounds": []object{{
		"protocol": "vless", "settings": object{"address": n.Host, "port": n.Port, "id": n.UUID, "flow": flow, "encryption": "none"},
		"streamSettings": stream(object{"serverName": n.SNI, "password": public, "shortId": n.ShortID, "fingerprint": "chrome"}),
	}}}
	params := url.Values{"security": {"reality"}, "encryption": {"none"}, "type": {"tcp"}, "flow": {flow}, "sni": {n.SNI}, "fp": {"chrome"}, "pbk": {public}, "sid": {n.ShortID}}
	u := url.URL{Scheme: "vless", User: url.User(n.UUID), Host: net.JoinHostPort(n.Host, strconv.Itoa(n.Port)), RawQuery: params.Encode(), Fragment: n.displayName()}
	return bundle{asJSON(server), asJSON(client), []byte(u.String() + "\n")}, nil
}

var revisionID = regexp.MustCompile("^[0-9a-f]{64}$")

func (n node) id() string { return fmt.Sprintf("%x", sha256.Sum256(asJSON(n))) }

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
	data, e := managedFile(filepath.Join(path, "node.json"))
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
		if !info.IsDir() {
			return "", fmt.Errorf("修订路径不是普通目录 %s", path)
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
		existing, e := managedFile(file)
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
