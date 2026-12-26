package mesh

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// ControlClient talks to the control plane over TLS 1.3 (either bootstrap CA-pin
// or full mTLS) using a pluggable DialContext (direct loopback or Control-over-REALITY tunnel).
type ControlClient struct {
	HTTPClient *http.Client
	BaseURL    string
	caCertHash string
}

type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func disableRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// NewBootstrapClient builds a client pinned to caCertHash for POST /v1/bootstrap.
func NewBootstrapClient(caCertHash string, dial DialFunc) (*ControlClient, error) {
	if dial == nil {
		return nil, errors.New("缺少控制面连接拨号器")
	}
	tlsCfg, err := BootstrapClientTLSConfig(caCertHash)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		TLSClientConfig:       tlsCfg,
		DialContext:           dial,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		IdleConnTimeout:       60 * time.Second,
		ExpectContinueTimeout: time.Second,
		MaxIdleConns:          10,
	}
	return &ControlClient{
		HTTPClient: &http.Client{Transport: tr, Timeout: 20 * time.Second, CheckRedirect: disableRedirects},
		BaseURL:    fmt.Sprintf("https://%s:%d", ControlDomain, ControlVirtualPort),
		caCertHash: caCertHash,
	}, nil
}

// NewMTLSClient builds a strict mTLS client for joined nodes.
func NewMTLSClient(clientCertPEM, clientKeyPEM, caCertPEM string, dial DialFunc) (*ControlClient, error) {
	if dial == nil {
		return nil, errors.New("缺少控制面连接拨号器")
	}
	tlsCfg, err := MTLSClientTLSConfig(clientCertPEM, clientKeyPEM, caCertPEM)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		TLSClientConfig:       tlsCfg,
		DialContext:           dial,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		IdleConnTimeout:       60 * time.Second,
		ExpectContinueTimeout: time.Second,
		MaxIdleConns:          10,
	}
	return &ControlClient{
		HTTPClient: &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: disableRedirects},
		BaseURL:    fmt.Sprintf("https://%s:%d", ControlDomain, ControlVirtualPort),
	}, nil
}

func (c *ControlClient) Close() {
	if c != nil && c.HTTPClient != nil {
		c.HTTPClient.CloseIdleConnections()
	}
}

func (c *ControlClient) doJSON(ctx context.Context, method, path string, reqBody, respBody any) error {
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxMeshStateFileSize+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > MaxMeshStateFileSize {
		return fmt.Errorf("控制机响应超过大小上限 (%d 字节)", MaxMeshStateFileSize)
	}
	if resp.StatusCode >= 300 {
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &errObj) == nil && errObj.Error != "" {
			return fmt.Errorf("控制机拒绝请求 (HTTP %d): %s", resp.StatusCode, errObj.Error)
		}
		return fmt.Errorf("控制机返回错误 HTTP %d", resp.StatusCode)
	}
	if respBody != nil {
		return json.Unmarshal(raw, respBody)
	}
	return nil
}

func (c *ControlClient) Bootstrap(ctx context.Context, req BootstrapRequest) (BootstrapResponse, error) {
	var resp BootstrapResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/bootstrap", req, &resp); err != nil {
		return BootstrapResponse{}, err
	}
	// Cryptographically verify returned CACertPEM matches the pinned ca_cert_hash
	// and that ClientCertPEM chains to that pinned CA.
	caCert, err := ParseCertPEM(resp.CACertPEM)
	if err != nil {
		return BootstrapResponse{}, fmt.Errorf("控制机返回的 CA 证书无效，%w", err)
	}
	if !caCert.IsCA {
		return BootstrapResponse{}, errors.New("控制机返回的证书不是 CA 证书")
	}
	if c.caCertHash != "" {
		if err := VerifyCACertHash(caCert, c.caCertHash); err != nil {
			return BootstrapResponse{}, fmt.Errorf("控制机返回的 CA 证书与加入口令指纹不匹配，%w", err)
		}
	}
	clientCert, err := ParseCertPEM(resp.ClientCertPEM)
	if err != nil {
		return BootstrapResponse{}, fmt.Errorf("控制机返回的客户端证书无效，%w", err)
	}
	if clientCert.IsCA {
		return BootstrapResponse{}, errors.New("控制机返回的客户端证书不能为 CA")
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := clientCert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return BootstrapResponse{}, fmt.Errorf("控制机返回的客户端证书未通过 pinned CA 验证，%w", err)
	}
	return resp, nil
}

func (c *ControlClient) Heartbeat(ctx context.Context, req HeartbeatRequest) (HeartbeatResponse, error) {
	var resp HeartbeatResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/heartbeat", req, &resp)
	return resp, err
}

func (c *ControlClient) FetchSpec(ctx context.Context) (NodeSpec, error) {
	var resp NodeSpec
	err := c.doJSON(ctx, http.MethodGet, "/v1/spec", nil, &resp)
	return resp, err
}

func (c *ControlClient) Renew(ctx context.Context, req RenewRequest) (RenewResponse, error) {
	var resp RenewResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/renew", req, &resp)
	return resp, err
}

// --- Agent Persistence Helpers ---

func LoadAgentIdentity(meshDir string) (AgentIdentity, error) {
	path := filepath.Join(meshDir, "agent", "identity.json")
	data, err := ReadFileSafe(path, MaxMeshStateFileSize)
	if err != nil {
		return AgentIdentity{}, err
	}
	var id AgentIdentity
	if err := json.Unmarshal(data, &id); err != nil {
		return AgentIdentity{}, fmt.Errorf("解析 agent/identity.json 失败，%w", err)
	}
	return id, nil
}

func SaveAgentIdentity(meshDir string, id AgentIdentity) error {
	path := filepath.Join(meshDir, "agent", "identity.json")
	return WriteFileAtomic(path, MarshalPrettyJSON(id), 0600)
}

func LoadAgentSpec(meshDir string) (NodeSpec, error) {
	spec, err := LoadAgentSpecStrict(meshDir)
	if errors.Is(err, ErrSpecNotInitialized) {
		return NodeSpec{}, nil
	}
	return spec, err
}

// LoadAgentSpecStrict loads agent/spec.json and distinguishes an uninitialized
// (missing) spec from a valid persisted NodeSpec.
func LoadAgentSpecStrict(meshDir string) (NodeSpec, error) {
	path := filepath.Join(meshDir, "agent", "spec.json")
	data, err := ReadFileSafe(path, MaxMeshStateFileSize)
	if err != nil {
		if os.IsNotExist(err) {
			return NodeSpec{}, fmt.Errorf("%w (%s)", ErrSpecNotInitialized, path)
		}
		return NodeSpec{}, err
	}
	var spec NodeSpec
	if err := json.Unmarshal(data, &spec); err != nil {
		return NodeSpec{}, fmt.Errorf("解析 agent/spec.json 失败，%w", err)
	}
	return spec, nil
}

func SaveAgentSpec(meshDir string, spec NodeSpec) error {
	path := filepath.Join(meshDir, "agent", "spec.json")
	return WriteFileAtomic(path, MarshalPrettyJSON(spec), 0600)
}

func LoadAgentStatus(meshDir string) (NodeStatus, error) {
	path := filepath.Join(meshDir, "agent", "status.json")
	data, err := ReadFileSafe(path, MaxMeshStateFileSize)
	if os.IsNotExist(err) {
		return NodeStatus{}, nil
	}
	if err != nil {
		return NodeStatus{}, err
	}
	var status NodeStatus
	if err := json.Unmarshal(data, &status); err != nil {
		return NodeStatus{}, err
	}
	return status, nil
}

func SaveAgentStatus(meshDir string, status NodeStatus) error {
	path := filepath.Join(meshDir, "agent", "status.json")
	return WriteFileAtomic(path, MarshalPrettyJSON(status), 0600)
}

// TouchSyncTrigger updates agent/sync.trigger so xrayctl-sync.path wakes up the root reconciler.
func TouchSyncTrigger(meshDir string, reason string) error {
	path := filepath.Join(meshDir, "agent", "sync.trigger")
	payload := fmt.Sprintf("%s %s\n", time.Now().UTC().Format(time.RFC3339Nano), StripControlChars(reason))
	return WriteFileAtomic(path, []byte(payload), 0600)
}

// NodeAgent runs a single heartbeat + spec-pull + auto-cert-renewal cycle.
type NodeAgent struct {
	MeshDir string
	Dial    DialFunc
	Now     func() time.Time
	client  *ControlClient
	id      AgentIdentity
}

func NewNodeAgent(meshDir string, dial DialFunc) (*NodeAgent, error) {
	id, err := LoadAgentIdentity(meshDir)
	if err != nil {
		return nil, err
	}
	c, err := NewMTLSClient(id.ClientCertPEM, id.PrivateKeyPEM, id.CACertPEM, dial)
	if err != nil {
		return nil, err
	}
	return &NodeAgent{MeshDir: meshDir, Dial: dial, client: c, id: id}, nil
}

func (a *NodeAgent) Close() {
	if a.client != nil {
		a.client.Close()
	}
}

func (a *NodeAgent) now() time.Time {
	if a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

// Step performs one heartbeat round, saves any updated NodeSpec, touches
// sync.trigger on spec change, and renews the node mTLS certificate when within 30 days of expiry.
func (a *NodeAgent) Step(ctx context.Context) (specChanged bool, renewed bool, err error) {
	status, err := LoadAgentStatus(a.MeshDir)
	if err != nil {
		return false, false, err
	}
	status.NodeID = a.id.NodeID
	status.NodeName = a.id.NodeName
	status.Role = a.id.Role
	if _, exp, cerr := NeedsCertRenewal(a.id.ClientCertPEM, a.now()); cerr == nil {
		status.CertExpiresAt = exp
	}

	prevSpec, _ := LoadAgentSpec(a.MeshDir)
	if prevSpec.DesiredGen > status.SeenGen {
		status.SeenGen = prevSpec.DesiredGen
		status.SeenHash = prevSpec.DesiredHash
	}

	resp, err := a.client.Heartbeat(ctx, HeartbeatRequest{Status: status})
	if err != nil {
		return false, false, err
	}

	if resp.Spec.NodeID != a.id.NodeID || resp.Spec.ClusterID != a.id.ClusterID || resp.Spec.NodeName != a.id.NodeName {
		return false, false, errors.New("心跳返回的节点目标身份不匹配")
	}
	if err := VerifyNodeSpecSignature(resp.Spec, a.id.CACertPEM, time.Now()); err != nil {
		return false, false, err
	}
	if ValidNodeRole(resp.Spec.Role) {
		a.id.Role = resp.Spec.Role
	}
	if resp.Spec.DesiredGen != prevSpec.DesiredGen || resp.Spec.DesiredHash != prevSpec.DesiredHash ||
		resp.Spec.Signature != prevSpec.Signature || resp.Spec.SigningCertPEM != prevSpec.SigningCertPEM ||
		prevSpec.ComputeHash() != resp.Spec.DesiredHash {
		if err := SaveAgentSpec(a.MeshDir, resp.Spec); err != nil {
			return false, false, err
		}
		if err := TouchSyncTrigger(a.MeshDir, fmt.Sprintf("gen=%d", resp.Spec.DesiredGen)); err != nil {
			return true, false, fmt.Errorf("写入本地协调触发器失败，%w", err)
		}
		specChanged = true
	}

	// Automatic mTLS certificate renewal 30 days before expiry.
	needs, _, certErr := NeedsCertRenewal(a.id.ClientCertPEM, a.now())
	if certErr != nil {
		return specChanged, false, fmt.Errorf("检查节点 mTLS 证书有效期失败，%w", certErr)
	}
	if needs {
		priv, err := ParsePrivateKeyPEM(a.id.PrivateKeyPEM)
		if err != nil {
			return specChanged, false, fmt.Errorf("证书续签失败：%w", err)
		}
		csrPEM, err := CreateNodeCSR(priv, a.id.NodeID, a.id.NodeName, a.id.Role)
		if err != nil {
			return specChanged, false, fmt.Errorf("证书续签失败：%w", err)
		}
		renewResp, err := a.client.Renew(ctx, RenewRequest{CSRPEM: csrPEM})
		if err != nil {
			return specChanged, false, fmt.Errorf("证书续签失败：%w", err)
		}
		// Validate the renewed certificate (chain, CN, expiry, and keypair match)
		// BEFORE persisting to agent/identity.json so a corrupt response never bricks the node.
		newCert, err := ParseCertPEM(renewResp.ClientCertPEM)
		if err != nil {
			return specChanged, false, fmt.Errorf("续签返回的客户端证书无效，%w", err)
		}
		if newCert.IsCA {
			return specChanged, false, errors.New("续签返回的证书不能为 CA")
		}
		newID, _, _, _, err := ExtractCertIdentity(newCert)
		if err != nil || newID != a.id.NodeID {
			return specChanged, false, errors.New("续签返回的证书 NodeID 与本机不匹配")
		}
		caPool := x509.NewCertPool()
		if !caPool.AppendCertsFromPEM([]byte(a.id.CACertPEM)) {
			return specChanged, false, errors.New("加载本地集群 CA 失败")
		}
		if _, err := newCert.Verify(x509.VerifyOptions{
			Roots:       caPool,
			CurrentTime: a.now(),
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			return specChanged, false, fmt.Errorf("续签证书未通过集群 CA 校验，%w", err)
		}
		newClient, err := NewMTLSClient(renewResp.ClientCertPEM, a.id.PrivateKeyPEM, a.id.CACertPEM, a.Dial)
		if err != nil {
			return specChanged, false, err
		}
		nextID := a.id
		nextID.ClientCertPEM = renewResp.ClientCertPEM
		if err := SaveAgentIdentity(a.MeshDir, nextID); err != nil {
			newClient.Close()
			return specChanged, false, err
		}
		a.id = nextID
		a.client.Close()
		a.client = newClient
		renewed = true
	}
	return specChanged, renewed, nil
}

// SendDraining notifies the control plane that this node is leaving/uninstalling
// so peers remove it immediately without waiting for offlineGrace.
func (a *NodeAgent) SendDraining(ctx context.Context) error {
	if a.client == nil {
		return errors.New("客户端未初始化")
	}
	status, _ := LoadAgentStatus(a.MeshDir)
	status.NodeID = a.id.NodeID
	status.NodeName = a.id.NodeName
	status.Role = a.id.Role
	status.Draining = true
	_, err := a.client.Heartbeat(ctx, HeartbeatRequest{Status: status, Draining: true})
	return err
}
