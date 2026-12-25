package mesh

import (
	"bytes"
	"context"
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
}

type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// NewBootstrapClient builds a client pinned to caCertHash for POST /v1/bootstrap.
func NewBootstrapClient(caCertHash string, dial DialFunc) (*ControlClient, error) {
	tlsCfg, err := BootstrapClientTLSConfig(caCertHash)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		TLSClientConfig: tlsCfg,
		DialContext:     dial,
	}
	return &ControlClient{
		HTTPClient: &http.Client{Transport: tr, Timeout: 20 * time.Second},
		BaseURL:    fmt.Sprintf("https://%s:%d", ControlDomain, ControlVirtualPort),
	}, nil
}

// NewMTLSClient builds a strict mTLS client for joined nodes.
func NewMTLSClient(clientCertPEM, clientKeyPEM, caCertPEM string, dial DialFunc) (*ControlClient, error) {
	tlsCfg, err := MTLSClientTLSConfig(clientCertPEM, clientKeyPEM, caCertPEM)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		TLSClientConfig: tlsCfg,
		DialContext:     dial,
	}
	return &ControlClient{
		HTTPClient: &http.Client{Transport: tr, Timeout: 15 * time.Second},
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
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxMeshStateFileSize))
	if err != nil {
		return err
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
	err := c.doJSON(ctx, http.MethodPost, "/v1/bootstrap", req, &resp)
	return resp, err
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
	data, err := os.ReadFile(path)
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
	path := filepath.Join(meshDir, "agent", "spec.json")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return NodeSpec{}, nil
	}
	if err != nil {
		return NodeSpec{}, err
	}
	var spec NodeSpec
	if err := json.Unmarshal(data, &spec); err != nil {
		return NodeSpec{}, err
	}
	return spec, nil
}

func SaveAgentSpec(meshDir string, spec NodeSpec) error {
	path := filepath.Join(meshDir, "agent", "spec.json")
	return WriteFileAtomic(path, MarshalPrettyJSON(spec), 0640)
}

func LoadAgentStatus(meshDir string) (NodeStatus, error) {
	path := filepath.Join(meshDir, "agent", "status.json")
	data, err := os.ReadFile(path)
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
	return WriteFileAtomic(path, MarshalPrettyJSON(status), 0640)
}

// TouchSyncTrigger updates agent/sync.trigger so xrayctl-sync.path wakes up the root reconciler.
func TouchSyncTrigger(meshDir string, reason string) error {
	path := filepath.Join(meshDir, "agent", "sync.trigger")
	payload := fmt.Sprintf("%s %s\n", time.Now().UTC().Format(time.RFC3339Nano), reason)
	return WriteFileAtomic(path, []byte(payload), 0640)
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

	if resp.Spec.DesiredGen != prevSpec.DesiredGen || resp.Spec.DesiredHash != prevSpec.DesiredHash {
		if err := SaveAgentSpec(a.MeshDir, resp.Spec); err != nil {
			return false, false, err
		}
		_ = TouchSyncTrigger(a.MeshDir, fmt.Sprintf("gen=%d", resp.Spec.DesiredGen))
		specChanged = true
	}

	// Automatic mTLS certificate renewal 30 days before expiry.
	needs, _, certErr := NeedsCertRenewal(a.id.ClientCertPEM, a.now())
	if certErr == nil && needs {
		priv, err := ParsePrivateKeyPEM(a.id.PrivateKeyPEM)
		if err != nil {
			return specChanged, false, err
		}
		csrPEM, err := CreateNodeCSR(priv, a.id.NodeID, a.id.NodeName, a.id.Role)
		if err != nil {
			return specChanged, false, err
		}
		renewResp, err := a.client.Renew(ctx, RenewRequest{CSRPEM: csrPEM})
		if err != nil {
			return specChanged, false, err
		}
		a.id.ClientCertPEM = renewResp.ClientCertPEM
		if err := SaveAgentIdentity(a.MeshDir, a.id); err != nil {
			return specChanged, false, err
		}
		newClient, err := NewMTLSClient(a.id.ClientCertPEM, a.id.PrivateKeyPEM, a.id.CACertPEM, a.Dial)
		if err != nil {
			return specChanged, false, err
		}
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
