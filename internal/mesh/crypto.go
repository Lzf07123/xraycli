package mesh

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"slices"
	"strings"
	"time"
)

const JoinTokenPrefix = "xrayctl-join://"

// ClusterCA holds the cluster's Ed25519 root CA certificate and private key.
type ClusterCA struct {
	ClusterID  string    `json:"cluster_id"`
	CertPEM    string    `json:"cert_pem"`
	KeyPEM     string    `json:"key_pem"`
	CACertHash string    `json:"ca_cert_hash"`
	CreatedAt  time.Time `json:"created_at"`
}

// GenerateClusterCA creates a new Ed25519 Cluster CA valid for 10 years.
func GenerateClusterCA() (ClusterCA, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return ClusterCA{}, err
	}
	clusterID := NodeIDFromPublicKey(pub)
	serial, err := randomSerial()
	if err != nil {
		return ClusterCA{}, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "xrayctl-mesh-ca-" + clusterID,
			Organization: []string{"xrayctl-mesh"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return ClusterCA{}, err
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyRaw, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return ClusterCA{}, err
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyRaw}))
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return ClusterCA{}, err
	}
	hash := CACertSPKIHash(cert)
	return ClusterCA{
		ClusterID:  clusterID,
		CertPEM:    strings.TrimSpace(certPEM),
		KeyPEM:     strings.TrimSpace(keyPEM),
		CACertHash: hash,
		CreatedAt:  now,
	}, nil
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

// NodeIDFromPublicKey derives the immutable 16-char lowercase hex NodeID from
// the first 8 bytes of SHA-256(ed25519_public_key).
func NodeIDFromPublicKey(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// GenerateNodeKeyPair creates a fresh Ed25519 key pair and immutable NodeID.
func GenerateNodeKeyPair() (pub ed25519.PublicKey, priv ed25519.PrivateKey, keyPEM string, nodeID string, err error) {
	pub, priv, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, "", "", err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, "", "", err
	}
	keyPEM = strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})))
	return pub, priv, keyPEM, NodeIDFromPublicKey(pub), nil
}

// ParsePrivateKeyPEM parses a PKCS#8 Ed25519 private key PEM.
func ParsePrivateKeyPEM(keyPEM string) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, errors.New("无法解析私钥 PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	edKey, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("私钥不是 Ed25519 类型")
	}
	return edKey, nil
}

// ParseCertPEM parses the first certificate from a PEM block.
func ParseCertPEM(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("无法解析证书 PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

// CACertSPKIHash computes the kubeadm-style "sha256:<64-hex>" fingerprint over
// the CA certificate's SubjectPublicKeyInfo.
func CACertSPKIHash(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// CACertHashFromPEM computes CACertSPKIHash from PEM bytes.
func CACertHashFromPEM(certPEM string) (string, error) {
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return "", err
	}
	return CACertSPKIHash(cert), nil
}

// VerifyCACertHash checks the certificate's SPKI hash in constant time.
func VerifyCACertHash(cert *x509.Certificate, expected string) error {
	expected = strings.ToLower(strings.TrimSpace(expected))
	if !strings.HasPrefix(expected, "sha256:") {
		expected = "sha256:" + expected
	}
	actual := CACertSPKIHash(cert)
	if len(actual) != len(expected) || subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return errors.New("控制机 CA 指纹与加入口令不匹配，可能遭遇中间人攻击")
	}
	return nil
}

// CreateNodeCSR builds a signed PKCS#10 CSR for a node.
func CreateNodeCSR(priv ed25519.PrivateKey, nodeID, nodeName, role string) (string, error) {
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:         nodeID,
			Organization:       []string{"xrayctl-mesh"},
			OrganizationalUnit: []string{"role:" + role, "name:" + nodeName},
		},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, priv)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))), nil
}

// ParseAndVerifyCSR parses a PEM CSR, checks its signature, and returns the
// Ed25519 public key and derived NodeID.
func ParseAndVerifyCSR(csrPEM string) (ed25519.PublicKey, string, error) {
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, "", errors.New("无效的证书签名请求 (CSR)")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("解析 CSR 失败，%w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, "", fmt.Errorf("CSR 签名验证失败，%w", err)
	}
	pub, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, "", errors.New("CSR 公钥必须为 Ed25519")
	}
	derivedID := NodeIDFromPublicKey(pub)
	if csr.Subject.CommonName != "" && csr.Subject.CommonName != derivedID {
		return nil, "", errors.New("CSR 的 CommonName 与公钥派生的 NodeID 不一致")
	}
	return pub, derivedID, nil
}

// IssueServerCertificate signs the control plane's loopback TLS server cert.
func IssueServerCertificate(ca ClusterCA) (certPEM, keyPEM string, err error) {
	caCert, err := ParseCertPEM(ca.CertPEM)
	if err != nil {
		return "", "", err
	}
	caKey, err := ParsePrivateKeyPEM(ca.KeyPEM)
	if err != nil {
		return "", "", err
	}
	pub, _, keyPEM, _, err := GenerateNodeKeyPair()
	if err != nil {
		return "", "", err
	}
	serial, err := randomSerial()
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   ControlDomain,
			Organization: []string{"xrayctl-mesh"},
			Locality:     []string{ca.ClusterID},
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    now.AddDate(5, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{ControlDomain, "localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		return "", "", err
	}
	certPEM = strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	return certPEM, keyPEM, nil
}

// IssueNodeCertificate signs a 1-year mTLS client certificate bound to NodeID,
// NodeName, role, and ClusterID.
func IssueNodeCertificate(ca ClusterCA, pub ed25519.PublicKey, nodeID, nodeName, role string, validFor time.Duration) (string, time.Time, error) {
	if validFor <= 0 {
		validFor = CertValidity
	}
	caCert, err := ParseCertPEM(ca.CertPEM)
	if err != nil {
		return "", time.Time{}, err
	}
	caKey, err := ParsePrivateKeyPEM(ca.KeyPEM)
	if err != nil {
		return "", time.Time{}, err
	}
	if derived := NodeIDFromPublicKey(pub); derived != nodeID {
		return "", time.Time{}, errors.New("节点公钥与 NodeID 不匹配")
	}
	serial, err := randomSerial()
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now().UTC()
	notAfter := now.Add(validFor)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         nodeID,
			Organization:       []string{"xrayctl-mesh"},
			OrganizationalUnit: []string{"role:" + role, "name:" + nodeName},
			Locality:           []string{ca.ClusterID},
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		return "", time.Time{}, err
	}
	certPEM := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	return certPEM, notAfter, nil
}

// ExtractCertIdentity reads NodeID, role, nodeName, and clusterID from a
// verified client mTLS certificate.
func ExtractCertIdentity(cert *x509.Certificate) (nodeID, role, nodeName, clusterID string, err error) {
	if cert == nil || cert.Subject.CommonName == "" {
		return "", "", "", "", errors.New("缺少客户端证书身份")
	}
	nodeID = cert.Subject.CommonName
	for _, ou := range cert.Subject.OrganizationalUnit {
		if v, ok := strings.CutPrefix(ou, "role:"); ok {
			role = v
		} else if v, ok := strings.CutPrefix(ou, "name:"); ok {
			nodeName = v
		}
	}
	if len(cert.Subject.Locality) >= 1 {
		clusterID = cert.Subject.Locality[0]
	}
	return nodeID, role, nodeName, clusterID, nil
}

// NeedsCertRenewal reports whether the certificate expires within CertRenewWindow.
func NeedsCertRenewal(certPEM string, now time.Time) (bool, time.Time, error) {
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return false, time.Time{}, err
	}
	return cert.NotAfter.Sub(now) <= CertRenewWindow, cert.NotAfter, nil
}

// ServerTLSConfig returns a TLS 1.3 server config presenting [serverCert, caCert]
// so bootstrap clients can cryptographically verify the CA SPKI hash while
// regular endpoints enforce mTLS via VerifyClientCertIfGiven.
func ServerTLSConfig(serverCertPEM, serverKeyPEM, caCertPEM string) (*tls.Config, error) {
	chainPEM := strings.TrimSpace(serverCertPEM) + "\n" + strings.TrimSpace(caCertPEM) + "\n"
	pair, err := tls.X509KeyPair([]byte(chainPEM), []byte(serverKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("加载控制面服务端证书失败，%w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caCertPEM)) {
		return nil, errors.New("加载集群 CA 证书失败")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    pool,
	}, nil
}

// BootstrapClientTLSConfig constructs a TLS 1.3 client config that verifies
// the control plane leaf cert against the CA pinned by caCertHash (MITM-proof).
func BootstrapClientTLSConfig(caCertHash string) (*tls.Config, error) {
	if strings.TrimSpace(caCertHash) == "" {
		return nil, errors.New("加入口令缺少 ca_cert_hash")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         ControlDomain,
		InsecureSkipVerify: true, // Verified strictly in VerifyPeerCertificate against pinned CA SPKI hash.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) < 2 {
				return errors.New("控制机未提供完整证书链，无法校验 CA 指纹")
			}
			certs := make([]*x509.Certificate, 0, len(rawCerts))
			for _, raw := range rawCerts {
				c, err := x509.ParseCertificate(raw)
				if err != nil {
					return fmt.Errorf("解析控制机证书失败，%w", err)
				}
				certs = append(certs, c)
			}
			var caCert *x509.Certificate
			for _, c := range certs[1:] {
				if c.IsCA {
					if err := VerifyCACertHash(c, caCertHash); err == nil {
						caCert = c
						break
					}
				}
			}
			if caCert == nil {
				return errors.New("控制机 CA 指纹与加入口令不匹配，可能遭遇中间人攻击")
			}
			roots := x509.NewCertPool()
			roots.AddCert(caCert)
			_, err := certs[0].Verify(x509.VerifyOptions{
				DNSName:   ControlDomain,
				Roots:     roots,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			if err != nil {
				return fmt.Errorf("控制机服务端证书未通过 pinned CA 验证，%w", err)
			}
			return nil
		},
	}, nil
}

// MTLSClientTLSConfig constructs a strict TLS 1.3 mTLS config for joined nodes.
func MTLSClientTLSConfig(clientCertPEM, clientKeyPEM, caCertPEM string) (*tls.Config, error) {
	pair, err := tls.X509KeyPair([]byte(clientCertPEM), []byte(clientKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("加载节点客户端证书失败，%w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caCertPEM)) {
		return nil, errors.New("加载集群 CA 证书失败")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ServerName:   ControlDomain,
		RootCAs:      pool,
		Certificates: []tls.Certificate{pair},
	}, nil
}

// --- Compact Join Token ---

// JoinPayload is the compact JSON encoded inside xrayctl-join://...
type JoinPayload struct {
	Version     int    `json:"v"`
	Endpoint    string `json:"e"`           // host:port of control plane VLESS+REALITY
	SNI         string `json:"sni"`         // REALITY SNI
	PublicKey   string `json:"pbk"`         // REALITY X25519 public key
	ShortID     string `json:"sid"`         // REALITY short ID
	ControlUUID string `json:"u"`           // mesh-ctrl@xrayctl.local UUID
	CACertHash  string `json:"h"`           // raw 64-hex SHA-256 of CA SPKI (without sha256: prefix for compactness)
	Token       string `json:"t"`           // <token_id>.<token_secret>
	Role        string `json:"r,omitempty"` // optional hint (auto / entry / exit / relay)
	NodeName    string `json:"n,omitempty"` // optional pre-assigned NodeName
}

func (p JoinPayload) FullCACertHash() string {
	h := strings.ToLower(strings.TrimSpace(p.CACertHash))
	if strings.HasPrefix(h, "sha256:") {
		return h
	}
	return "sha256:" + h
}

func (p JoinPayload) Validate() error {
	if p.Version != 1 {
		return errors.New("不支持的加入口令版本")
	}
	host, portStr, err := net.SplitHostPort(p.Endpoint)
	if err != nil || host == "" || portStr == "" {
		return errors.New("加入口令中的控制机地址无效")
	}
	if p.SNI == "" || p.PublicKey == "" || p.ShortID == "" || p.ControlUUID == "" {
		return errors.New("加入口令缺少 REALITY 控制隧道参数")
	}
	rawHash := strings.TrimPrefix(strings.ToLower(p.CACertHash), "sha256:")
	if len(rawHash) != 64 {
		return errors.New("加入口令中的 CA 指纹长度无效")
	}
	if _, err := hex.DecodeString(rawHash); err != nil {
		return errors.New("加入口令中的 CA 指纹格式无效")
	}
	if _, _, err := splitBootstrapToken(p.Token); err != nil {
		return err
	}
	return nil
}

func EncodeJoinToken(p JoinPayload) (string, error) {
	if p.Version == 0 {
		p.Version = 1
	}
	p.CACertHash = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(p.CACertHash)), "sha256:")
	if err := p.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return JoinTokenPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

func DecodeJoinToken(raw string) (JoinPayload, error) {
	s := strings.TrimSpace(raw)
	// Allow pasting multi-line heredoc or whitespace-wrapped token cleanly.
	s = strings.Join(strings.Fields(s), "")
	if !strings.HasPrefix(s, JoinTokenPrefix) {
		return JoinPayload{}, errors.New("无效的加入口令，须以 " + JoinTokenPrefix + " 开头")
	}
	encoded := strings.TrimPrefix(s, JoinTokenPrefix)
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return JoinPayload{}, errors.New("加入口令编码损坏")
	}
	var p JoinPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return JoinPayload{}, errors.New("加入口令内容损坏")
	}
	if err := p.Validate(); err != nil {
		return JoinPayload{}, err
	}
	return p, nil
}

// FormatJoinCommand produces the copy-paste heredoc command that passes the
// token via stdin so it never appears in ps/process arguments.
// Hosts running join are expected to have root privileges (no sudo prefix).
func FormatJoinCommand(joinURI, role, nodeName string) string {
	var args []string
	args = append(args, "xrayctl mesh join --token-stdin")
	if role != "" {
		args = append(args, "--role "+role)
	}
	if nodeName != "" {
		args = append(args, "--name "+nodeName)
	}
	return fmt.Sprintf("%s <<'EOF'\n%s\nEOF\n", strings.Join(args, " "), joinURI)
}

// --- Bootstrap Token Store (root-only tokens.json) ---

type TokenRecord struct {
	ID           string    `json:"id"`
	SecretHash   string    `json:"secret_hash"`
	AllowedRoles []string  `json:"allowed_roles"` // e.g. ["auto"] or ["exit"] or ["entry","exit"]
	NodeName     string    `json:"node_name,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	MaxUses      int       `json:"max_uses"`
	UsedCount    int       `json:"used_count"`
	Revoked      bool      `json:"revoked,omitempty"`
}

// TokenPublicView is safe to display in CLI and JSON outputs (never contains secret/hash).
type TokenPublicView struct {
	ID           string    `json:"id"`
	AllowedRoles []string  `json:"allowed_roles"`
	NodeName     string    `json:"node_name,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	MaxUses      int       `json:"max_uses"`
	UsedCount    int       `json:"used_count"`
	Status       string    `json:"status"` // active | expired | exhausted | revoked
}

func (r TokenRecord) Status(now time.Time) string {
	if r.Revoked {
		return "revoked"
	}
	if !now.Before(r.ExpiresAt) {
		return "expired"
	}
	if r.MaxUses > 0 && r.UsedCount >= r.MaxUses {
		return "exhausted"
	}
	return "active"
}

func (r TokenRecord) PublicView(now time.Time) TokenPublicView {
	return TokenPublicView{
		ID:           r.ID,
		AllowedRoles: slices.Clone(r.AllowedRoles),
		NodeName:     r.NodeName,
		CreatedAt:    r.CreatedAt,
		ExpiresAt:    r.ExpiresAt,
		MaxUses:      r.MaxUses,
		UsedCount:    r.UsedCount,
		Status:       r.Status(now),
	}
}

type TokenStore struct {
	Tokens []TokenRecord `json:"tokens"`
}

func LoadTokenStore(path string) (TokenStore, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return TokenStore{}, nil
	}
	if err != nil {
		return TokenStore{}, err
	}
	var store TokenStore
	if err := json.Unmarshal(data, &store); err != nil {
		return TokenStore{}, fmt.Errorf("解析 tokens.json 失败，%w", err)
	}
	return store, nil
}

func SaveTokenStore(path string, store TokenStore) error {
	return WriteFileAtomic(path, MarshalPrettyJSON(store), 0600)
}

func randomTokenString(n int) (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	buf := make([]byte, n)
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	for i := range buf {
		buf[i] = alphabet[int(raw[i])%len(alphabet)]
	}
	return string(buf), nil
}

func hashTokenSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func splitBootstrapToken(token string) (id, secret string, err error) {
	id, secret, ok := strings.Cut(strings.TrimSpace(token), ".")
	if !ok || len(id) < 4 || len(secret) < 12 {
		return "", "", errors.New("Bootstrap Token 格式无效")
	}
	return id, secret, nil
}

// CreateToken issues a new bootstrap token, storing only its secret SHA-256 hash.
func (s *TokenStore) CreateToken(allowedRoles []string, nodeName string, ttl time.Duration, maxUses int, now time.Time) (plainToken string, rec TokenRecord, err error) {
	if ttl <= 0 {
		ttl = DefaultTokenTTL
	}
	if ttl > 7*24*time.Hour {
		return "", TokenRecord{}, errors.New("令牌有效期不能超过 168h (7天)")
	}
	if maxUses <= 0 {
		maxUses = 1
	}
	if len(allowedRoles) == 0 {
		allowedRoles = []string{RoleAuto}
	}
	normRoles := make([]string, 0, len(allowedRoles))
	for _, r := range allowedRoles {
		r = strings.ToLower(strings.TrimSpace(r))
		if r != RoleAuto && !ValidMemberRole(r) {
			return "", TokenRecord{}, fmt.Errorf("无效的令牌角色边界 %q（支持 auto、entry、exit、relay）", r)
		}
		if !slices.Contains(normRoles, r) {
			normRoles = append(normRoles, r)
		}
	}
	if nodeName != "" {
		nodeName = strings.ToUpper(strings.TrimSpace(nodeName))
		if !NodeNamePattern.MatchString(nodeName) {
			return "", TokenRecord{}, fmt.Errorf("预指定节点名称 %q 格式无效（如 TW01）", nodeName)
		}
		if maxUses > 1 {
			return "", TokenRecord{}, errors.New("预指定 --name 时令牌使用次数必须为 1")
		}
	}
	id, err := randomTokenString(6)
	if err != nil {
		return "", TokenRecord{}, err
	}
	secret, err := randomTokenString(20)
	if err != nil {
		return "", TokenRecord{}, err
	}
	rec = TokenRecord{
		ID:           id,
		SecretHash:   hashTokenSecret(secret),
		AllowedRoles: normRoles,
		NodeName:     nodeName,
		CreatedAt:    now.UTC(),
		ExpiresAt:    now.UTC().Add(ttl),
		MaxUses:      maxUses,
	}
	s.Tokens = append(s.Tokens, rec)
	return id + "." + secret, rec, nil
}

// HasActiveTokens reports whether at least one unrevoked, unexpired, unused token exists.
func (s TokenStore) HasActiveTokens(now time.Time) bool {
	for _, t := range s.Tokens {
		if t.Status(now) == "active" {
			return true
		}
	}
	return false
}

// ValidateAndConsume validates token, checks TTL, remaining uses, and requested
// role against the token's role boundary, and increments UsedCount on success.
func (s *TokenStore) ValidateAndConsume(plainToken, requestedRole string, now time.Time) (TokenRecord, error) {
	id, secret, err := splitBootstrapToken(plainToken)
	if err != nil {
		return TokenRecord{}, err
	}
	gotHash := hashTokenSecret(secret)
	for i := range s.Tokens {
		rec := &s.Tokens[i]
		if rec.ID != id {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(rec.SecretHash), []byte(gotHash)) != 1 {
			return TokenRecord{}, errors.New("Bootstrap Token 校验失败")
		}
		switch rec.Status(now) {
		case "revoked":
			return TokenRecord{}, errors.New("Bootstrap Token 已被吊销")
		case "expired":
			return TokenRecord{}, errors.New("Bootstrap Token 已过期")
		case "exhausted":
			return TokenRecord{}, errors.New("Bootstrap Token 使用次数已耗尽")
		}
		req := strings.ToLower(strings.TrimSpace(requestedRole))
		if req != "" && req != RoleAuto {
			if !ValidMemberRole(req) {
				return TokenRecord{}, fmt.Errorf("成员节点不支持角色 %q", req)
			}
			// If token restricts explicit roles (not auto), requested role must be inside AllowedRoles.
			if !slices.Contains(rec.AllowedRoles, RoleAuto) && !slices.Contains(rec.AllowedRoles, req) {
				return TokenRecord{}, fmt.Errorf("越权申请角色 %q，该口令仅允许 %s", req, strings.Join(rec.AllowedRoles, ","))
			}
		}
		rec.UsedCount++
		return *rec, nil
	}
	return TokenRecord{}, errors.New("Bootstrap Token 不存在或已失效")
}

// RevokeToken marks a token revoked by ID.
func (s *TokenStore) RevokeToken(id string) error {
	for i := range s.Tokens {
		if s.Tokens[i].ID == id {
			s.Tokens[i].Revoked = true
			return nil
		}
	}
	return fmt.Errorf("未找到令牌 %q", id)
}

// --- Revoked Nodes CRL (revoked.json) ---

type RevokedNode struct {
	NodeID    string    `json:"node_id"`
	NodeName  string    `json:"node_name,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	RevokedAt time.Time `json:"revoked_at"`
}

type RevokedStore struct {
	Revoked []RevokedNode `json:"revoked"`
}

func LoadRevokedStore(path string) (RevokedStore, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return RevokedStore{}, nil
	}
	if err != nil {
		return RevokedStore{}, err
	}
	var store RevokedStore
	if err := json.Unmarshal(data, &store); err != nil {
		return RevokedStore{}, fmt.Errorf("解析 revoked.json 失败，%w", err)
	}
	return store, nil
}

func SaveRevokedStore(path string, store RevokedStore) error {
	return WriteFileAtomic(path, MarshalPrettyJSON(store), 0640)
}

func (s RevokedStore) IsRevoked(nodeID string) bool {
	for _, r := range s.Revoked {
		if r.NodeID == nodeID {
			return true
		}
	}
	return false
}

func (s *RevokedStore) Revoke(nodeID, nodeName, reason string, now time.Time) {
	if s.IsRevoked(nodeID) {
		return
	}
	s.Revoked = append(s.Revoked, RevokedNode{
		NodeID:    nodeID,
		NodeName:  nodeName,
		Reason:    reason,
		RevokedAt: now.UTC(),
	})
}
