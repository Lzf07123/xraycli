package mesh

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const ControlKeysFile = "control.keys.json"

// Only the root issuer and local management commands may open this file.
type ControlKeys struct {
	TLSCert  string `json:"tls_cert"`
	TLSKey   string `json:"tls_key"`
	SpecCert string `json:"spec_cert"`
	SpecKey  string `json:"spec_key"`
}

func InitControlKeys(dir string, ca ClusterCA) (ControlKeys, error) {
	var keys ControlKeys
	var err error
	keys.TLSCert, keys.TLSKey, err = IssueServerCertificate(ca)
	if err != nil {
		return ControlKeys{}, err
	}
	keys.SpecCert, keys.SpecKey, err = IssueSpecCertificate(ca)
	if err != nil {
		return ControlKeys{}, err
	}
	if err = WriteFileAtomic(filepath.Join(dir, ControlKeysFile), MarshalPrettyJSON(keys), 0600); err != nil {
		return ControlKeys{}, err
	}
	return keys, nil
}

func LoadControlKeys(dir string) (ControlKeys, error) {
	data, err := ReadPrivateFileSafe(filepath.Join(dir, ControlKeysFile), MaxMeshStateFileSize)
	if err != nil {
		return ControlKeys{}, err
	}
	var keys ControlKeys
	if json.Unmarshal(data, &keys) != nil {
		return ControlKeys{}, errors.New("控制面密钥文件损坏")
	}
	trust, err := LoadRootTrust(dir)
	if err != nil || !trust.IsControlPlane {
		return ControlKeys{}, errors.New("控制面根信任不可用")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(trust.CACertPEM)) {
		return ControlKeys{}, errors.New("控制面 CA 无效")
	}
	for _, pair := range []struct {
		cert, key string
		usage     x509.ExtKeyUsage
	}{{keys.TLSCert, keys.TLSKey, x509.ExtKeyUsageServerAuth}, {keys.SpecCert, keys.SpecKey, x509.ExtKeyUsageCodeSigning}} {
		cert, err := ParseCertPEM(pair.cert)
		if err != nil || cert.IsCA || len(cert.Subject.Locality) == 0 || cert.Subject.Locality[0] != trust.ClusterID ||
			slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) != (pair.usage == x509.ExtKeyUsageCodeSigning) {
			return ControlKeys{}, errors.New("控制面证书用途或集群身份无效")
		}
		if _, err = cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: ControlDomain, KeyUsages: []x509.ExtKeyUsage{pair.usage}}); err != nil {
			return ControlKeys{}, err
		}
		priv, err := ParsePrivateKeyPEM(pair.key)
		if err != nil || !priv.Public().(ed25519.PublicKey).Equal(cert.PublicKey) {
			return ControlKeys{}, errors.New("控制面证书与密钥不匹配")
		}
	}
	return keys, nil
}

// TLS 1.3 signs the server CertificateVerify context plus the transcript
// hash (RFC 8446 section 4.4.3). Never provide a general-purpose signing RPC.
func (k ControlKeys) signHandshake(message []byte) ([]byte, error) {
	prefix := append(bytes.Repeat([]byte{' '}, 64), "TLS 1.3, server CertificateVerify\x00"...)
	size := len(message) - len(prefix)
	if (size != 32 && size != 48) || !bytes.HasPrefix(message, prefix) {
		return nil, errors.New("只允许 TLS 1.3 服务端握手签名")
	}
	key, err := ParsePrivateKeyPEM(k.TLSKey)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(key, message), nil
}

type handshakeSigner struct {
	client *UnixSocketIssuerClient
	pub    ed25519.PublicKey
}

func (s handshakeSigner) Public() crypto.PublicKey { return s.pub }

func (s handshakeSigner) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != 0 {
		return nil, errors.New("控制面签名算法不匹配")
	}
	var sig []byte
	if err := s.client.doJSON(context.Background(), http.MethodPost, "/issuer/handshake", msg, &sig); err != nil {
		return nil, err
	}
	return sig, nil
}

func (c *UnixSocketIssuerClient) serverTLS(ctx context.Context, caPEM, revokedPath string) (*tls.Config, error) {
	var certPEM string
	if err := c.doJSON(ctx, http.MethodGet, "/issuer/certificate", nil, &certPEM); err != nil {
		return nil, err
	}
	leaf, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	ca, err := ParseCertPEM(caPEM)
	if err != nil {
		return nil, err
	}
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || leaf.CheckSignatureFrom(ca) != nil || leaf.VerifyHostname(ControlDomain) != nil {
		return nil, errors.New("无法确认控制面 TLS 证书")
	}
	pair := tls.Certificate{Certificate: [][]byte{leaf.Raw, ca.Raw}, Leaf: leaf, PrivateKey: handshakeSigner{c, pub}}
	return controlTLSConfig(pair, caPEM, revokedPath)
}

type targetRequest struct {
	State       ClusterState
	JoiningCert string
}

type signedTargets struct {
	Cert       string
	Signatures map[string]string
}

// A worker's previous signed target authorizes its identity and role. For
// a new member the issuer has just issued the corresponding client certificate.
func (req targetRequest) validate(trust RootTrust, revoked []string) error {
	st := req.State
	cp := st.Nodes[trust.NodeID]
	_, deleted := st.DeletedNodeIDs[trust.NodeID]
	_, blocked := slices.BinarySearch(revoked, trust.NodeID)
	if !trust.IsControlPlane || st.ClusterID != trust.ClusterID || !cp.IsControlPlane || cp.NodeName != trust.NodeName ||
		deleted || blocked || cp.LeaseState != LeaseReady || !slices.Equal(cp.DesiredSpec.ControlPlanes, st.ControlPlanes) {
		return errors.New("控制面身份或入口信息不一致")
	}
	now := time.Now()
	var joiningID, joiningName, joiningRole string
	if req.JoiningCert != "" {
		cert, err := ParseCertPEM(req.JoiningCert)
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM([]byte(trust.CACertPEM))
		if err != nil || cert.IsCA || now.Sub(cert.NotBefore) > 10*time.Minute {
			return errors.New("新节点证书无效")
		}
		if _, err = cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			return err
		}
		var clusterID string
		joiningID, joiningRole, joiningName, clusterID, err = ExtractCertIdentity(cert)
		if err != nil || clusterID != st.ClusterID || joiningID == trust.NodeID {
			return errors.New("新节点证书身份无效")
		}
	}
	for id, rec := range st.Nodes {
		if id == "" || rec.NodeID != id || rec.IsControlPlane != (id == trust.NodeID) || !ValidNodeRole(rec.Role) {
			return errors.New("拒绝签发身份不一致的节点目标")
		}
		if rec.LeaseState != LeaseReady && rec.LeaseState != LeaseSuspect {
			continue
		}
		if _, blocked := slices.BinarySearch(revoked, id); blocked {
			continue
		}
		prev := rec.DesiredSpec
		if id == joiningID && rec.NodeName == joiningName && rec.Role == joiningRole && prev.NodeID == "" {
			continue
		}
		if prev.ClusterID != st.ClusterID || prev.NodeID != id || prev.NodeName != rec.NodeName || prev.Role != rec.Role ||
			VerifyNodeSpecSignature(prev, trust.CACertPEM, now) != nil {
			return errors.New("节点身份或角色缺少可信授权")
		}
	}
	return nil
}

// A privileged sync can also recompile an agent-written snapshot. Validate
// membership before re-signing it, just as the socket issuer does.
func (s *ControlPlaneServer) authorizeStoredTargets(st ClusterState) error {
	if s.remoteSigner != nil || s.spec == nil {
		return nil
	}
	trust, err := LoadRootTrust(s.MeshDir)
	if err != nil {
		return err
	}
	revoked, err := RevokedIDs(s.MeshDir)
	if err != nil {
		return err
	}
	return (targetRequest{State: st}).validate(trust, revoked)
}

// Recompile under the root-owned declaration and revocation list. The
// agent can supply observations, never target payloads or hashes to sign.
func (r *RootIssuer) signTargets(req targetRequest, keys ControlKeys) (signedTargets, error) {
	if err := CheckSpecPending(r.MeshDir); err != nil {
		return signedTargets{}, err
	}
	trust, err := LoadRootTrust(r.MeshDir)
	if err != nil {
		return signedTargets{}, err
	}
	revoked, err := RevokedIDs(r.MeshDir)
	if err != nil {
		return signedTargets{}, err
	}
	if err := req.validate(trust, revoked); err != nil {
		return signedTargets{}, err
	}
	targets, err := DeclaredTargets(r.MeshDir, req.State, revoked)
	if err != nil {
		return signedTargets{}, err
	}
	result := signedTargets{Cert: keys.SpecCert, Signatures: make(map[string]string)}
	for id, ns := range targets {
		if err := SignNodeSpec(&ns, keys.SpecCert, keys.SpecKey); err != nil {
			return signedTargets{}, err
		}
		result.Signatures[id] = ns.Signature
	}
	return result, CheckSpecPending(r.MeshDir)
}

func DeclaredTargets(dir string, st ClusterState, revoked []string) (map[string]NodeSpec, error) {
	spec, err := LoadClusterSpecFile(filepath.Join(dir, "cluster.yaml"))
	if os.IsNotExist(err) {
		if _, statErr := os.Lstat(filepath.Join(dir, "spec-history")); !os.IsNotExist(statErr) {
			return nil, errors.New("当前集群声明缺失")
		}
		targets := make(map[string]NodeSpec)
		for _, rec := range ManagedRecords(st, revoked) {
			if rec.LeaseState == LeaseReady || rec.LeaseState == LeaseSuspect {
				targets[rec.NodeID] = DefaultNodeSpec(st, rec, revoked)
			}
		}
		return targets, nil
	}
	if err != nil {
		return nil, err
	}
	compiled, err := CompileState(spec, st, revoked, st.SpecGen)
	return compiled.NodeSpecs, err
}

func (s *ControlPlaneServer) signTargetsLocked(targets map[string]NodeSpec) error {
	var result signedTargets
	if s.remoteSigner != nil {
		req := targetRequest{State: s.state, JoiningCert: s.joiningCert}
		if err := s.remoteSigner.doJSON(context.Background(), http.MethodPost, "/issuer/targets", req, &result); err != nil {
			return err
		}
	}
	for id, ns := range targets {
		if s.remoteSigner != nil {
			ns.Signature, ns.SigningCertPEM = result.Signatures[id], result.Cert
			if err := VerifyNodeSpecSignature(ns, s.signingCA, time.Now()); err != nil {
				return err
			}
		} else {
			if err := SignNodeSpec(&ns, s.signingCertPEM, s.signingKeyPEM); err != nil {
				return err
			}
		}
		targets[id] = ns
	}
	return nil
}

func (r *RootIssuer) handleSigning(w http.ResponseWriter, req *http.Request) {
	keys, err := LoadControlKeys(r.MeshDir)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "控制面密钥不可用")
		return
	}
	var result any
	switch req.URL.Path {
	case "/issuer/certificate":
		result = keys.TLSCert
	case "/issuer/handshake":
		var message []byte
		if code, e := decodeJSONBody(w, req, 1024, &message); e != nil {
			writeJSONError(w, code, "握手请求无效")
			return
		}
		result, err = keys.signHandshake(message)
	case "/issuer/targets":
		var input targetRequest
		if code, e := decodeJSONBody(w, req, MaxMeshStateFileSize, &input); e != nil {
			writeJSONError(w, code, "节点签名请求无效")
			return
		}
		result, err = r.signTargets(input, keys)
	}
	if err != nil {
		writeJSONError(w, http.StatusForbidden, "拒绝签名，请检查当前集群声明、节点授权与吊销状态")
		return
	}
	writeJSON(w, http.StatusOK, result)
}
