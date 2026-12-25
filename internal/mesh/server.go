package mesh

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// --- Wire Protocol Types ---

type BootstrapRequest struct {
	Token         string   `json:"token"`
	CSRPEM        string   `json:"csr_pem"`
	RequestedRole string   `json:"requested_role,omitempty"`
	RequestedName string   `json:"requested_name,omitempty"`
	Region        string   `json:"region,omitempty"`
	HintNum       int      `json:"hint_num,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	Host          string   `json:"host"`
	Port          int      `json:"port"`
	SNI           string   `json:"sni"`
	PublicKey     string   `json:"public_key,omitempty"`
	ShortID       string   `json:"short_id,omitempty"`
}

type BootstrapResponse struct {
	ClusterID     string    `json:"cluster_id"`
	NodeID        string    `json:"node_id"`
	NodeName      string    `json:"node_name"`
	NameAdjusted  bool      `json:"name_adjusted,omitempty"`
	Role          string    `json:"role"`
	ClientCertPEM string    `json:"client_cert_pem"`
	CACertPEM     string    `json:"ca_cert_pem"`
	CertExpiresAt time.Time `json:"cert_expires_at"`
	Spec          NodeSpec  `json:"spec"`
}

type HeartbeatRequest struct {
	Status   NodeStatus `json:"status"`
	Draining bool       `json:"draining,omitempty"`
}

type HeartbeatResponse struct {
	Spec       NodeSpec  `json:"spec"`
	DesiredGen uint64    `json:"desired_gen"`
	ServerTime time.Time `json:"server_time"`
}

type RenewRequest struct {
	CSRPEM string `json:"csr_pem"`
}

type RenewResponse struct {
	ClientCertPEM string    `json:"client_cert_pem"`
	CertExpiresAt time.Time `json:"cert_expires_at"`
}

// --- On-Demand Root Certificate Issuer (Unix Socket Isolation) ---

type IssuerBootstrapRequest struct {
	Token         string `json:"token"`
	CSRPEM        string `json:"csr_pem"`
	RequestedRole string `json:"requested_role,omitempty"`
	AssignedRole  string `json:"assigned_role"`
	AssignedName  string `json:"assigned_name"`
}

type IssuerBootstrapResult struct {
	ClusterID     string    `json:"cluster_id"`
	NodeID        string    `json:"node_id"`
	ClientCertPEM string    `json:"client_cert_pem"`
	CACertPEM     string    `json:"ca_cert_pem"`
	CertExpiresAt time.Time `json:"cert_expires_at"`
	TokenRoles    []string  `json:"token_roles,omitempty"`
	TokenNodeName string    `json:"token_node_name,omitempty"`
}

type IssuerTokenPeekResult struct {
	Valid        bool     `json:"valid"`
	AllowedRoles []string `json:"allowed_roles,omitempty"`
	NodeName     string   `json:"node_name,omitempty"`
	Error        string   `json:"error,omitempty"`
}

type IssuerRenewRequest struct {
	NodeID   string `json:"node_id"`
	NodeName string `json:"node_name"`
	Role     string `json:"role"`
	CSRPEM   string `json:"csr_pem"`
}

type Issuer interface {
	HasActiveTokens(ctx context.Context) (bool, error)
	PeekToken(ctx context.Context, token, requestedRole string) (IssuerTokenPeekResult, error)
	IssueBootstrap(ctx context.Context, req IssuerBootstrapRequest) (IssuerBootstrapResult, error)
	IssueRenew(ctx context.Context, req IssuerRenewRequest) (RenewResponse, error)
}

// RootIssuer runs in the root privilege domain (e.g. xrayctl-mesh-issuer.service)
// and is the sole component permitted to read ca.key.json and tokens.json.
type RootIssuer struct {
	mu      sync.Mutex
	MeshDir string
	Now     func() time.Time
}

func (r *RootIssuer) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *RootIssuer) loadCA() (ClusterCA, error) {
	data, err := os.ReadFile(filepath.Join(r.MeshDir, "ca.key.json"))
	if err != nil {
		return ClusterCA{}, fmt.Errorf("读取 Cluster CA 失败，%w", err)
	}
	var ca ClusterCA
	if err := json.Unmarshal(data, &ca); err != nil {
		return ClusterCA{}, err
	}
	return ca, nil
}

func (r *RootIssuer) HasActiveTokens(_ context.Context) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	store, err := LoadTokenStore(filepath.Join(r.MeshDir, "tokens.json"))
	if err != nil {
		return false, err
	}
	return store.HasActiveTokens(r.now()), nil
}

func (r *RootIssuer) PeekToken(_ context.Context, token, requestedRole string) (IssuerTokenPeekResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	store, err := LoadTokenStore(filepath.Join(r.MeshDir, "tokens.json"))
	if err != nil {
		return IssuerTokenPeekResult{}, err
	}
	// Validate on a copy without consuming.
	storeCopy := TokenStore{Tokens: slices.Clone(store.Tokens)}
	rec, err := storeCopy.ValidateAndConsume(token, requestedRole, r.now())
	if err != nil {
		return IssuerTokenPeekResult{Valid: false, Error: err.Error()}, nil
	}
	return IssuerTokenPeekResult{
		Valid:        true,
		AllowedRoles: rec.AllowedRoles,
		NodeName:     rec.NodeName,
	}, nil
}

func (r *RootIssuer) IssueBootstrap(_ context.Context, req IssuerBootstrapRequest) (IssuerBootstrapResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	pub, nodeID, err := ParseAndVerifyCSR(req.CSRPEM)
	if err != nil {
		return IssuerBootstrapResult{}, err
	}
	revoked, err := LoadRevokedStore(filepath.Join(r.MeshDir, "revoked.json"))
	if err != nil {
		return IssuerBootstrapResult{}, err
	}
	if revoked.IsRevoked(nodeID) {
		return IssuerBootstrapResult{}, errors.New("该节点密钥已被吊销，拒绝签发证书")
	}
	tokensPath := filepath.Join(r.MeshDir, "tokens.json")
	store, err := LoadTokenStore(tokensPath)
	if err != nil {
		return IssuerBootstrapResult{}, err
	}
	rec, err := store.ValidateAndConsume(req.Token, req.RequestedRole, now)
	if err != nil {
		return IssuerBootstrapResult{}, err
	}
	ca, err := r.loadCA()
	if err != nil {
		return IssuerBootstrapResult{}, err
	}
	role := req.AssignedRole
	if !ValidMemberRole(role) {
		return IssuerBootstrapResult{}, fmt.Errorf("无效的分配角色 %q", role)
	}
	// Double-check assigned role also obeys token boundary.
	if !slices.Contains(rec.AllowedRoles, RoleAuto) && !slices.Contains(rec.AllowedRoles, role) {
		return IssuerBootstrapResult{}, fmt.Errorf("分配角色 %q 超出口令允许范围 %s", role, strings.Join(rec.AllowedRoles, ","))
	}
	certPEM, expires, err := IssueNodeCertificate(ca, pub, nodeID, req.AssignedName, role, CertValidity)
	if err != nil {
		return IssuerBootstrapResult{}, err
	}
	if err := SaveTokenStore(tokensPath, store); err != nil {
		return IssuerBootstrapResult{}, err
	}
	return IssuerBootstrapResult{
		ClusterID:     ca.ClusterID,
		NodeID:        nodeID,
		ClientCertPEM: certPEM,
		CACertPEM:     ca.CertPEM,
		CertExpiresAt: expires,
		TokenRoles:    rec.AllowedRoles,
		TokenNodeName: rec.NodeName,
	}, nil
}

func (r *RootIssuer) IssueRenew(_ context.Context, req IssuerRenewRequest) (RenewResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	pub, derivedID, err := ParseAndVerifyCSR(req.CSRPEM)
	if err != nil {
		return RenewResponse{}, err
	}
	if derivedID != req.NodeID {
		return RenewResponse{}, errors.New("续签 CSR 的 NodeID 与当前已认证证书不一致")
	}
	revoked, err := LoadRevokedStore(filepath.Join(r.MeshDir, "revoked.json"))
	if err != nil {
		return RenewResponse{}, err
	}
	if revoked.IsRevoked(req.NodeID) {
		return RenewResponse{}, errors.New("该节点已被吊销，拒绝续签证书")
	}
	ca, err := r.loadCA()
	if err != nil {
		return RenewResponse{}, err
	}
	certPEM, expires, err := IssueNodeCertificate(ca, pub, req.NodeID, req.NodeName, req.Role, CertValidity)
	if err != nil {
		return RenewResponse{}, err
	}
	return RenewResponse{ClientCertPEM: certPEM, CertExpiresAt: expires}, nil
}

// IssuerHTTPHandler exposes RootIssuer over a root-owned local Unix socket.
func IssuerHTTPHandler(issuer *RootIssuer) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/issuer/has-active", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		active, err := issuer.HasActiveTokens(r.Context())
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"active": active})
	})
	mux.HandleFunc("/issuer/peek", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Token         string `json:"token"`
			RequestedRole string `json:"requested_role"`
		}
		if err := decodeJSONBody(r.Body, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := issuer.PeekToken(r.Context(), req.Token, req.RequestedRole)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("/issuer/bootstrap", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req IssuerBootstrapRequest
		if err := decodeJSONBody(r.Body, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := issuer.IssueBootstrap(r.Context(), req)
		if err != nil {
			writeJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("/issuer/renew", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req IssuerRenewRequest
		if err := decodeJSONBody(r.Body, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := issuer.IssueRenew(r.Context(), req)
		if err != nil {
			writeJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	return mux
}

// ServeIssuerUnixSocket listens on sockPath (or provided listener) and serves
// RootIssuer until ctx is cancelled or idleTimeout elapses.
func ServeIssuerUnixSocket(ctx context.Context, sockPath string, ln net.Listener, issuer *RootIssuer, idleTimeout time.Duration) error {
	systemdManaged := ln != nil
	if ln == nil {
		if err := os.MkdirAll(filepath.Dir(sockPath), 0755); err != nil {
			return err
		}
		_ = os.Remove(sockPath)
		var err error
		ln, err = net.Listen("unix", sockPath)
		if err != nil {
			return err
		}
		_ = os.Chmod(sockPath, 0660)
	}
	if systemdManaged {
		// Never unlink a systemd-activated socket path when exiting on idle timeout!
		if ul, ok := ln.(*net.UnixListener); ok {
			ul.SetUnlinkOnClose(false)
		}
	}
	defer ln.Close()

	lastActive := time.Now()
	var activeMu sync.Mutex
	baseHandler := IssuerHTTPHandler(issuer)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		activeMu.Lock()
		lastActive = time.Now()
		activeMu.Unlock()
		baseHandler.ServeHTTP(w, r)
	})

	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	var ticker *time.Ticker
	var tickCh <-chan time.Time
	if idleTimeout > 0 {
		ticker = time.NewTicker(time.Second)
		defer ticker.Stop()
		tickCh = ticker.C
	}

	for {
		select {
		case <-ctx.Done():
			_ = srv.Close()
			return nil
		case err := <-errCh:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-tickCh:
			activeMu.Lock()
			idle := time.Since(lastActive)
			activeMu.Unlock()
			if idle >= idleTimeout {
				_ = srv.Close()
				return nil
			}
		}
	}
}

// UnixSocketIssuerClient communicates with the on-demand root issuer over Unix socket.
type UnixSocketIssuerClient struct {
	SocketPath string
	HTTPClient *http.Client
}

func NewUnixSocketIssuerClient(sockPath string) *UnixSocketIssuerClient {
	return &UnixSocketIssuerClient{
		SocketPath: sockPath,
		HTTPClient: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", sockPath)
				},
			},
		},
	}
}

func (c *UnixSocketIssuerClient) doJSON(ctx context.Context, method, path string, reqBody, respBody any) error {
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://issuer.local"+path, body)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("连接按需根签发器失败，%w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &errObj) == nil && errObj.Error != "" {
			return errors.New(errObj.Error)
		}
		return fmt.Errorf("签发器返回 HTTP %d", resp.StatusCode)
	}
	if respBody != nil {
		return json.Unmarshal(raw, respBody)
	}
	return nil
}

func (c *UnixSocketIssuerClient) HasActiveTokens(ctx context.Context) (bool, error) {
	var resp struct {
		Active bool `json:"active"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/issuer/has-active", nil, &resp); err != nil {
		return false, err
	}
	return resp.Active, nil
}

func (c *UnixSocketIssuerClient) PeekToken(ctx context.Context, token, requestedRole string) (IssuerTokenPeekResult, error) {
	var resp IssuerTokenPeekResult
	err := c.doJSON(ctx, http.MethodPost, "/issuer/peek", map[string]string{
		"token": token, "requested_role": requestedRole,
	}, &resp)
	return resp, err
}

func (c *UnixSocketIssuerClient) IssueBootstrap(ctx context.Context, req IssuerBootstrapRequest) (IssuerBootstrapResult, error) {
	var resp IssuerBootstrapResult
	err := c.doJSON(ctx, http.MethodPost, "/issuer/bootstrap", req, &resp)
	return resp, err
}

func (c *UnixSocketIssuerClient) IssueRenew(ctx context.Context, req IssuerRenewRequest) (RenewResponse, error) {
	var resp RenewResponse
	err := c.doJSON(ctx, http.MethodPost, "/issuer/renew", req, &resp)
	return resp, err
}

// --- Control Plane Server ---

type bootstrapLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	maxHits int
	hits    []time.Time
}

func (l *bootstrapLimiter) Allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	l.hits = slices.DeleteFunc(l.hits, func(t time.Time) bool { return t.Before(cutoff) })
	if len(l.hits) >= l.maxHits {
		return false
	}
	l.hits = append(l.hits, now)
	return true
}

// ControlPlaneServer serves /v1/bootstrap, /v1/heartbeat, /v1/spec, and /v1/renew
// on loopback 127.0.0.1:<CTRL_PORT> behind Control-over-REALITY.
type ControlPlaneServer struct {
	mu             sync.RWMutex
	MeshDir        string
	StatePath      string
	SpecPath       string
	RevokedPath    string
	Events         *EventLog
	Issuer         Issuer
	Now            func() time.Time
	OnStateChanged func(state ClusterState, compiled CompiledCluster)

	state     ClusterState
	spec      *ClusterSpec
	compiled  CompiledCluster
	specInfo  os.FileInfo
	stateInfo os.FileInfo
	limiter   bootstrapLimiter
}

func diskFileChanged(prev, cur os.FileInfo) bool {
	if prev == nil {
		return true
	}
	return !os.SameFile(prev, cur) || !cur.ModTime().Equal(prev.ModTime()) || cur.Size() != prev.Size()
}

func NewControlPlaneServer(meshDir string, issuer Issuer) (*ControlPlaneServer, error) {
	s := &ControlPlaneServer{
		MeshDir:     meshDir,
		StatePath:   filepath.Join(meshDir, "agent", "cluster_state.json"),
		SpecPath:    filepath.Join(meshDir, "cluster.yaml"),
		RevokedPath: filepath.Join(meshDir, "revoked.json"),
		Events:      NewEventLog(filepath.Join(meshDir, "events.jsonl")),
		Issuer:      issuer,
		limiter:     bootstrapLimiter{window: time.Minute, maxHits: 30},
	}
	if err := s.ReloadFromDisk(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *ControlPlaneServer) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// ReloadFromDisk loads cluster_state.json and optional cluster.yaml from disk.
func (s *ControlPlaneServer) ReloadFromDisk() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if info, err := os.Stat(s.StatePath); err == nil {
		if data, err := os.ReadFile(s.StatePath); err == nil {
			var st ClusterState
			if err := json.Unmarshal(data, &st); err != nil {
				return fmt.Errorf("解析 cluster_state.json 失败，%w", err)
			}
			s.state = st
			s.stateInfo = info
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if s.state.Nodes == nil {
		s.state.Nodes = map[string]ClusterNodeRecord{}
	}
	if s.state.NextSeq == nil {
		s.state.NextSeq = map[string]int{}
	}
	if s.state.UsedNames == nil {
		s.state.UsedNames = map[string]bool{}
	}
	if s.state.DeletedNodeIDs == nil {
		s.state.DeletedNodeIDs = map[string]time.Time{}
	}
	if info, err := os.Stat(s.SpecPath); err == nil {
		if spec, err := LoadClusterSpecFile(s.SpecPath); err == nil {
			s.spec = &spec
			s.specInfo = info
			if compiled, err := s.compileLocked(); err == nil {
				s.compiled = compiled
			}
		}
	}
	return nil
}

// syncDiskChangesLocked reconciles external CLI writes to cluster.yaml or
// cluster_state.json (e.g. mesh apply, node set-role, revoke, kick, prune)
// into the running control-plane server using inode+mtime+size detection.
func (s *ControlPlaneServer) syncDiskChangesLocked() {
	reloaded := false
	if info, err := os.Stat(s.StatePath); err == nil && diskFileChanged(s.stateInfo, info) {
		if data, err := os.ReadFile(s.StatePath); err == nil {
			var diskSt ClusterState
			if json.Unmarshal(data, &diskSt) == nil && diskSt.ClusterID != "" {
				if diskSt.SpecGen > s.state.SpecGen {
					s.state.SpecGen = diskSt.SpecGen
					reloaded = true
				}
				if len(diskSt.ControlPlanes) > 0 && !slices.Equal(diskSt.ControlPlanes, s.state.ControlPlanes) {
					s.state.ControlPlanes = slices.Clone(diskSt.ControlPlanes)
					reloaded = true
				}
				if len(diskSt.DeletedNodeIDs) > 0 {
					if s.state.DeletedNodeIDs == nil {
						s.state.DeletedNodeIDs = map[string]time.Time{}
					}
					for delID, delAt := range diskSt.DeletedNodeIDs {
						s.state.DeletedNodeIDs[delID] = delAt
						if _, exists := s.state.Nodes[delID]; exists {
							delete(s.state.Nodes, delID)
							reloaded = true
						}
					}
				}
				for id, dRec := range diskSt.Nodes {
					if _, deleted := s.state.DeletedNodeIDs[id]; deleted {
						continue
					}
					if cur, ok := s.state.Nodes[id]; ok {
						if cur.Role != dRec.Role {
							cur.Role = dRec.Role
							cur.Status.Role = dRec.Role
							reloaded = true
						}
						if dRec.IsControlPlane && dRec.Status.UpdatedAt.After(cur.Status.UpdatedAt) {
							cur.Status = dRec.Status
							cur.Region = dRec.Region
							cur.Tags = dRec.Tags
							cur.LastHeartbeat = dRec.LastHeartbeat
							reloaded = true
						}
						if dRec.LeaseState == LeaseRemoved && cur.LeaseState != LeaseRemoved {
							cur.LeaseState = LeaseRemoved
							cur.Status.PublishedRoutes = nil
							reloaded = true
						}
						s.state.Nodes[id] = cur
					} else {
						s.state.Nodes[id] = dRec
						reloaded = true
					}
				}
				s.stateInfo = info
			}
		}
	}
	if info, err := os.Stat(s.SpecPath); err == nil && diskFileChanged(s.specInfo, info) {
		if spec, err := LoadClusterSpecFile(s.SpecPath); err == nil {
			s.spec = &spec
			s.specInfo = info
			reloaded = true
		}
	}
	if reloaded && s.spec != nil {
		if compiled, err := s.compileLocked(); err == nil {
			s.compiled = compiled
		}
	}
}

// InitState initializes or replaces the in-memory and on-disk ClusterState.
func (s *ControlPlaneServer) InitState(st ClusterState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.Nodes == nil {
		st.Nodes = map[string]ClusterNodeRecord{}
	}
	if st.NextSeq == nil {
		st.NextSeq = map[string]int{}
	}
	if st.UsedNames == nil {
		st.UsedNames = map[string]bool{}
	}
	if st.DeletedNodeIDs == nil {
		st.DeletedNodeIDs = map[string]time.Time{}
	}
	st.UpdatedAt = s.now()
	s.state = st
	if s.spec != nil {
		if compiled, err := s.compileLocked(); err == nil {
			s.compiled = compiled
		}
	}
	return s.saveStateLocked()
}

func (s *ControlPlaneServer) StateSnapshot() ClusterState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	raw, _ := json.Marshal(s.state)
	var cp ClusterState
	_ = json.Unmarshal(raw, &cp)
	return cp
}

func (s *ControlPlaneServer) CompiledSnapshot() CompiledCluster {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.compiled
}

// ApplySpec validates, saves, increments DesiredGen, and compiles a new ClusterSpec.
func (s *ControlPlaneServer) ApplySpec(spec ClusterSpec) (CompiledCluster, error) {
	if err := ValidateAndDefaultClusterSpec(&spec); err != nil {
		return CompiledCluster{}, err
	}
	s.mu.Lock()
	s.spec = &spec
	s.state.SpecGen++
	compiled, err := s.compileLocked()
	if err != nil {
		s.mu.Unlock()
		return CompiledCluster{}, err
	}
	s.compiled = compiled
	s.state.LastCompiledAt = s.now()
	s.state.UpdatedAt = s.now()
	if err := s.saveStateLocked(); err != nil {
		s.mu.Unlock()
		return CompiledCluster{}, err
	}
	stateCopy := s.cloneStateLocked()
	cb := s.OnStateChanged
	s.mu.Unlock()

	if s.Events != nil {
		_ = s.Events.Append(Event{
			Timestamp: s.now(), Level: "info", Type: "SpecApplied",
			Message: fmt.Sprintf("应用 ClusterSpec gen=%d，共 %d 个订阅，%d 个节点", compiled.DesiredGen, len(compiled.SubOrder), len(compiled.NodeSpecs)),
		})
	}
	if cb != nil {
		cb(stateCopy, compiled)
	}
	return compiled, nil
}

// SetNodeRole updates a node's runtime data-plane role and recompiles specs.
func (s *ControlPlaneServer) SetNodeRole(nodeName, newRole string) error {
	newRole = strings.ToLower(strings.TrimSpace(newRole))
	if !ValidNodeRole(newRole) {
		return fmt.Errorf("无效的角色 %q", newRole)
	}
	s.mu.Lock()
	var targetID string
	for id, rec := range s.state.Nodes {
		if strings.EqualFold(rec.NodeName, nodeName) || id == nodeName {
			targetID = id
			break
		}
	}
	if targetID == "" {
		s.mu.Unlock()
		return fmt.Errorf("未找到集群节点 %q", nodeName)
	}
	rec := s.state.Nodes[targetID]
	if newRole == RoleNone && !rec.IsControlPlane {
		s.mu.Unlock()
		return errors.New("仅控制机支持设置为 --role none")
	}
	oldRole := rec.Role
	rec.Role = newRole
	rec.Status.Role = newRole
	rec.StateGen++
	s.state.Nodes[targetID] = rec
	if s.spec != nil {
		s.state.SpecGen++
		if compiled, err := s.compileLocked(); err == nil {
			s.compiled = compiled
		}
	}
	s.state.UpdatedAt = s.now()
	err := s.saveStateLocked()
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if s.Events != nil {
		_ = s.Events.Append(Event{
			Timestamp: s.now(), Level: "info", Type: "RoleChanged",
			NodeID: rec.NodeID, NodeName: rec.NodeName,
			Message: fmt.Sprintf("节点 %s (ip=%s) 角色从 %s 变更为 %s", rec.NodeName, rec.Status.Host, oldRole, newRole),
		})
	}
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}
	return nil
}

// RevokeNode adds a node to revoked.json, marks it Removed, and recompiles immediately.
func (s *ControlPlaneServer) RevokeNode(nodeName, reason string) (ClusterNodeRecord, error) {
	s.mu.Lock()
	var target ClusterNodeRecord
	found := false
	for _, rec := range s.state.Nodes {
		if strings.EqualFold(rec.NodeName, nodeName) || rec.NodeID == nodeName {
			target = rec
			found = true
			break
		}
	}
	if !found {
		s.mu.Unlock()
		return ClusterNodeRecord{}, fmt.Errorf("未找到集群节点 %q", nodeName)
	}
	if target.IsControlPlane {
		s.mu.Unlock()
		return ClusterNodeRecord{}, errors.New("不能吊销当前控制机自身，如需退群请执行 mesh leave")
	}
	revoked, err := LoadRevokedStore(s.RevokedPath)
	if err != nil {
		s.mu.Unlock()
		return ClusterNodeRecord{}, err
	}
	revoked.Revoke(target.NodeID, target.NodeName, reason, s.now())
	if err := SaveRevokedStore(s.RevokedPath, revoked); err != nil {
		s.mu.Unlock()
		return ClusterNodeRecord{}, err
	}
	target.LeaseState = LeaseRemoved
	target.OfflineSince = s.now()
	target.Status.PublishedRoutes = nil
	s.state.Nodes[target.NodeID] = target
	if s.spec != nil {
		s.state.SpecGen++
		if compiled, err := s.compileLocked(); err == nil {
			s.compiled = compiled
		}
	}
	s.state.UpdatedAt = s.now()
	err = s.saveStateLocked()
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	s.mu.Unlock()
	if err != nil {
		return ClusterNodeRecord{}, err
	}
	if s.Events != nil {
		_ = s.Events.Append(Event{
			Timestamp: s.now(), Level: "warn", Type: "NodeRevoked",
			NodeID: target.NodeID, NodeName: target.NodeName, Reason: reason,
			Message: fmt.Sprintf("已吊销节点 %s (ip=%s, id=%s) 证书并从集群摘除", target.NodeName, target.Status.Host, target.NodeID),
		})
	}
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}
	return target, nil
}

// KickNode revokes a member node's certificate (preventing silent reconnection),
// completely removes its node record from cluster state, preserves its retired
// NodeName in UsedNames, and recompiles ClusterSpec immediately.
func (s *ControlPlaneServer) KickNode(nodeName, reason string) (ClusterNodeRecord, error) {
	s.mu.Lock()
	var target ClusterNodeRecord
	found := false
	for _, rec := range s.state.Nodes {
		if strings.EqualFold(rec.NodeName, nodeName) || rec.NodeID == nodeName {
			target = rec
			found = true
			break
		}
	}
	if !found {
		s.mu.Unlock()
		return ClusterNodeRecord{}, fmt.Errorf("未找到集群节点 %q", nodeName)
	}
	if target.IsControlPlane {
		s.mu.Unlock()
		return ClusterNodeRecord{}, errors.New("不能踢出当前控制机自身，如需退群请执行 mesh leave")
	}
	now := s.now()
	revoked, err := LoadRevokedStore(s.RevokedPath)
	if err != nil {
		s.mu.Unlock()
		return ClusterNodeRecord{}, err
	}
	revoked.Revoke(target.NodeID, target.NodeName, reason, now)
	if err := SaveRevokedStore(s.RevokedPath, revoked); err != nil {
		s.mu.Unlock()
		return ClusterNodeRecord{}, err
	}
	if s.state.UsedNames == nil {
		s.state.UsedNames = map[string]bool{}
	}
	if s.state.DeletedNodeIDs == nil {
		s.state.DeletedNodeIDs = map[string]time.Time{}
	}
	s.state.UsedNames[target.NodeName] = true
	s.state.DeletedNodeIDs[target.NodeID] = now
	delete(s.state.Nodes, target.NodeID)
	if s.spec != nil {
		s.state.SpecGen++
		if compiled, err := s.compileLocked(); err == nil {
			s.compiled = compiled
		}
	}
	s.state.UpdatedAt = now
	err = s.saveStateLocked()
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	s.mu.Unlock()
	if err != nil {
		return ClusterNodeRecord{}, err
	}
	if s.Events != nil {
		_ = s.Events.Append(Event{
			Timestamp: now, Level: "warn", Type: "NodeKicked",
			NodeID: target.NodeID, NodeName: target.NodeName, Reason: reason,
			Message: fmt.Sprintf("已踢出节点 %s (ip=%s, id=%s)，证书已吊销并从集群移除", target.NodeName, target.Status.Host, target.NodeID),
		})
	}
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}
	return target, nil
}

// PruneRemovedNodes deletes all non-control-plane Removed/Offline node records
// from cluster state and recompiles ClusterSpec.
func (s *ControlPlaneServer) PruneRemovedNodes() ([]ClusterNodeRecord, error) {
	s.mu.Lock()
	now := s.now()
	if s.state.DeletedNodeIDs == nil {
		s.state.DeletedNodeIDs = map[string]time.Time{}
	}
	var pruned []ClusterNodeRecord
	for id, rec := range s.state.Nodes {
		if rec.IsControlPlane {
			continue
		}
		if rec.LeaseState == LeaseRemoved || rec.LeaseState == LeaseOffline {
			pruned = append(pruned, rec)
			s.state.UsedNames[rec.NodeName] = true
			s.state.DeletedNodeIDs[id] = now
			delete(s.state.Nodes, id)
		}
	}
	if len(pruned) == 0 {
		s.mu.Unlock()
		return nil, nil
	}
	slices.SortFunc(pruned, func(a, b ClusterNodeRecord) int {
		return strings.Compare(a.NodeName, b.NodeName)
	})
	if s.spec != nil {
		s.state.SpecGen++
		if compiled, err := s.compileLocked(); err == nil {
			s.compiled = compiled
		}
	}
	s.state.UpdatedAt = now
	err := s.saveStateLocked()
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if s.Events != nil {
		var labels []string
		for _, r := range pruned {
			labels = append(labels, fmt.Sprintf("%s(%s)", r.NodeName, r.Status.Host))
		}
		_ = s.Events.Append(Event{
			Timestamp: now, Level: "info", Type: "NodesPruned",
			Message: fmt.Sprintf("已清理 %d 个已下线/已移除节点记录：%s", len(pruned), strings.Join(labels, ", ")),
		})
	}
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}
	return pruned, nil
}

// TickLeases executes the Node Lease state machine transitions:
// Ready -> Suspect (after suspectThreshold*heartbeatInterval, no restarts)
// Suspect -> Offline -> Removed (after offlineGrace, triggers recompile & Sub-Store update).
func (s *ControlPlaneServer) TickLeases(now time.Time) bool {
	s.mu.Lock()
	s.syncDiskChangesLocked()
	maint := DefaultMaintenanceConfig()
	if s.spec != nil {
		maint = s.spec.Nodes.Maintenance
	}
	suspectAfter := time.Duration(maint.SuspectThreshold) * maint.HeartbeatInterval.Duration
	offlineAfter := maint.OfflineGrace.Duration

	changed := false
	needRecompile := false
	var events []Event

	for id, rec := range s.state.Nodes {
		if rec.IsControlPlane || rec.LeaseState == LeaseDraining {
			continue
		}
		if rec.LeaseState == LeaseRemoved {
			removedAt := rec.OfflineSince
			if removedAt.IsZero() {
				removedAt = rec.DrainingSince
			}
			if removedAt.IsZero() {
				removedAt = rec.LastHeartbeat
			}
			gcAfter := maint.TombstoneTTL.Duration
			if gcAfter <= 0 {
				gcAfter = 24 * time.Hour
			}
			if !removedAt.IsZero() && now.Sub(removedAt) >= gcAfter {
				if s.state.DeletedNodeIDs == nil {
					s.state.DeletedNodeIDs = map[string]time.Time{}
				}
				s.state.DeletedNodeIDs[id] = now.UTC()
				delete(s.state.Nodes, id)
				changed = true
				events = append(events, Event{
					Timestamp: now.UTC(), Level: "info", Type: "NodePruned",
					NodeID: rec.NodeID, NodeName: rec.NodeName, Reason: "removed_gc_expired",
					Message: fmt.Sprintf("已自动清理超过保留期 (%s) 的离线节点记录 %s (ip=%s)", gcAfter, rec.NodeName, rec.Status.Host),
				})
			}
			continue
		}
		if rec.LastHeartbeat.IsZero() {
			continue
		}
		age := now.Sub(rec.LastHeartbeat)
		if age >= offlineAfter {
			rec.LeaseState = LeaseRemoved
			rec.OfflineSince = now.UTC()
			rec.Status.SyncPhase = PhaseOffline
			rec.Status.PublishedRoutes = nil
			s.state.Nodes[id] = rec
			changed = true
			needRecompile = true
			events = append(events, Event{
				Timestamp: now.UTC(), Level: "error", Type: "NodeOffline",
				NodeID: rec.NodeID, NodeName: rec.NodeName, Reason: "offline_grace_exceeded",
				Message: fmt.Sprintf("节点 %s (ip=%s) 持续失联 %s（超过宽限期 %s），已判定离线并从上游与订阅摘除", rec.NodeName, rec.Status.Host, age.Round(time.Second), offlineAfter),
			})
		} else if age >= suspectAfter && rec.LeaseState == LeaseReady {
			rec.LeaseState = LeaseSuspect
			rec.MissedHeartbeats = int(age / maint.HeartbeatInterval.Duration)
			s.state.Nodes[id] = rec
			changed = true
			events = append(events, Event{
				Timestamp: now.UTC(), Level: "warn", Type: "NodeSuspect",
				NodeID: rec.NodeID, NodeName: rec.NodeName, Reason: "heartbeat_missed",
				Message: fmt.Sprintf("节点 %s (ip=%s) 连续 %d 次未续约心跳，进入 Suspect 观察期（保持现有转发不重启）", rec.NodeName, rec.Status.Host, rec.MissedHeartbeats),
			})
		}
	}

	if needRecompile && s.spec != nil {
		s.state.SpecGen++
		if compiled, err := s.compileLocked(); err == nil {
			s.compiled = compiled
		}
	}
	if changed {
		s.state.UpdatedAt = now.UTC()
		_ = s.saveStateLocked()
	}
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	s.mu.Unlock()

	if s.Events != nil {
		for _, ev := range events {
			_ = s.Events.Append(ev)
		}
	}
	if changed && cb != nil {
		cb(stateCopy, compiledCopy)
	}
	return changed
}

// Handler returns the HTTP handler for the control plane TLS server.
func (s *ControlPlaneServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/bootstrap", s.handleBootstrap)
	mux.HandleFunc("/v1/heartbeat", s.handleHeartbeat)
	mux.HandleFunc("/v1/spec", s.handleSpec)
	mux.HandleFunc("/v1/renew", s.handleRenew)
	return mux
}

func (s *ControlPlaneServer) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	now := s.now()
	if !s.limiter.Allow(now) {
		writeJSONError(w, http.StatusTooManyRequests, "Bootstrap 请求过于频繁，请稍后重试")
		return
	}
	if s.Issuer == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "签发器未配置")
		return
	}
	active, err := s.Issuer.HasActiveTokens(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "无法检查活跃口令状态")
		return
	}
	if !active {
		writeJSONError(w, http.StatusForbidden, "当前无活跃加入口令，Bootstrap 接口已自动关闭")
		return
	}
	var req BootstrapRequest
	if err := decodeJSONBody(r.Body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	_, csrNodeID, err := ParseAndVerifyCSR(req.CSRPEM)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	peek, err := s.Issuer.PeekToken(r.Context(), req.Token, req.RequestedRole)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !peek.Valid {
		writeJSONError(w, http.StatusForbidden, peek.Error)
		return
	}

	s.mu.Lock()
	s.syncDiskChangesLocked()
	region := NormalizeRegion(req.Region)
	assignedRole, err := ResolveRole(s.spec, region, req.RequestedRole, peek.AllowedRoles)
	if err != nil {
		s.mu.Unlock()
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	// If token pre-specified a NodeName, enforce it; otherwise use request's or auto-allocate.
	explicitName := peek.NodeName
	if explicitName == "" {
		explicitName = req.RequestedName
	}
	var assignedName string
	var adjusted bool
	if existing, ok := s.state.Nodes[csrNodeID]; ok {
		assignedName = existing.NodeName
	} else {
		assignedName, adjusted, err = AllocateNodeName(explicitName, region, req.HintNum, s.state.UsedNames, s.state.NextSeq)
		if err != nil {
			s.mu.Unlock()
			writeJSONError(w, http.StatusConflict, err.Error())
			return
		}
	}
	s.mu.Unlock()

	// Call root issuer over Unix socket to consume token & sign mTLS cert.
	issued, err := s.Issuer.IssueBootstrap(r.Context(), IssuerBootstrapRequest{
		Token:         req.Token,
		CSRPEM:        req.CSRPEM,
		RequestedRole: req.RequestedRole,
		AssignedRole:  assignedRole,
		AssignedName:  assignedName,
	})
	if err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}

	s.mu.Lock()
	s.state.UsedNames[assignedName] = true
	rec := ClusterNodeRecord{
		NodeID:        issued.NodeID,
		NodeName:      assignedName,
		Region:        region,
		Tags:          slices.Clone(req.Tags),
		Role:          assignedRole,
		LeaseState:    LeaseReady,
		JoinedAt:      now,
		LastHeartbeat: now,
		StateGen:      1,
		Status: NodeStatus{
			NodeID:        issued.NodeID,
			NodeName:      assignedName,
			Region:        region,
			Tags:          slices.Clone(req.Tags),
			Role:          assignedRole,
			Host:          req.Host,
			Port:          req.Port,
			SNI:           req.SNI,
			PublicKey:     req.PublicKey,
			ShortID:       req.ShortID,
			CertExpiresAt: issued.CertExpiresAt,
			SyncPhase:     PhasePending,
			UpdatedAt:     now,
		},
	}
	s.state.Nodes[issued.NodeID] = rec
	if s.spec != nil {
		s.state.SpecGen++
		if compiled, err := s.compileLocked(); err == nil {
			s.compiled = compiled
		}
	} else {
		s.ensureDefaultNodeSpecLocked(issued.NodeID)
	}
	rec = s.state.Nodes[issued.NodeID]
	s.state.UpdatedAt = now
	_ = s.saveStateLocked()
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	s.mu.Unlock()

	if s.Events != nil {
		_ = s.Events.Append(Event{
			Timestamp: now, Level: "info", Type: "NodeJoined",
			NodeID: rec.NodeID, NodeName: rec.NodeName,
			Message: fmt.Sprintf("节点 %s (ip=%s, 地区=%s, 角色=%s) 完成 TLS Bootstrapping 加入集群", rec.NodeName, rec.Status.Host, rec.Region, rec.Role),
		})
	}
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}

	writeJSON(w, http.StatusOK, BootstrapResponse{
		ClusterID:     issued.ClusterID,
		NodeID:        issued.NodeID,
		NodeName:      assignedName,
		NameAdjusted:  adjusted,
		Role:          assignedRole,
		ClientCertPEM: issued.ClientCertPEM,
		CACertPEM:     issued.CACertPEM,
		CertExpiresAt: issued.CertExpiresAt,
		Spec:          rec.DesiredSpec,
	})
}

func (s *ControlPlaneServer) authenticateMTLS(r *http.Request) (nodeID string, status int, errMsg string) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return "", http.StatusUnauthorized, "缺少受信任集群 CA 签发的客户端 mTLS 证书"
	}
	leaf := r.TLS.VerifiedChains[0][0]
	id, _, _, clusterID, err := ExtractCertIdentity(leaf)
	if err != nil {
		return "", http.StatusUnauthorized, err.Error()
	}
	s.mu.RLock()
	expectedCluster := s.state.ClusterID
	s.mu.RUnlock()
	if expectedCluster != "" && clusterID != "" && clusterID != expectedCluster {
		return "", http.StatusForbidden, "证书不属于当前集群"
	}
	revoked, err := LoadRevokedStore(s.RevokedPath)
	if err == nil && revoked.IsRevoked(id) {
		return "", http.StatusForbidden, "节点证书已被吊销"
	}
	return id, 0, ""
}

func (s *ControlPlaneServer) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	certNodeID, errCode, errMsg := s.authenticateMTLS(r)
	if errCode != 0 {
		writeJSONError(w, errCode, errMsg)
		return
	}
	var req HeartbeatRequest
	if err := decodeJSONBody(r.Body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Status.NodeID != "" && req.Status.NodeID != certNodeID {
		writeJSONError(w, http.StatusForbidden, "心跳上报的 NodeID 与 mTLS 证书身份不匹配")
		return
	}
	req.Status.NodeID = certNodeID
	now := s.now()

	s.mu.Lock()
	s.syncDiskChangesLocked()
	rec, ok := s.state.Nodes[certNodeID]
	if !ok {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "节点未在集群注册")
		return
	}

	prevLease := rec.LeaseState
	prevMetaChanged := nodeRoutingMetadataChanged(rec, req.Status)
	rec.LastHeartbeat = now
	rec.MissedHeartbeats = 0
	// Keep control-plane authoritative NodeName and Role.
	req.Status.NodeName = rec.NodeName
	req.Status.Role = rec.Role
	req.Status.UpdatedAt = now
	if req.Status.Region != "" {
		if norm := NormalizeRegion(req.Status.Region); norm != "" {
			rec.Region = norm
			req.Status.Region = norm
		}
	}
	rec.Tags = slices.Clone(req.Status.Tags)
	rec.Status = req.Status

	var ev *Event
	needRecompile := prevMetaChanged
	if req.Draining || req.Status.Draining {
		rec.LeaseState = LeaseRemoved
		rec.DrainingSince = now
		rec.Status.PublishedRoutes = nil
		needRecompile = true
		ev = &Event{
			Timestamp: now, Level: "info", Type: "NodeDraining",
			NodeID: rec.NodeID, NodeName: rec.NodeName,
			Message: fmt.Sprintf("节点 %s (ip=%s) 主动通告下线 (draining)，已立即从上游与订阅摘除", rec.NodeName, rec.Status.Host),
		}
	} else {
		rec.LeaseState = LeaseReady
		if prevLease == LeaseSuspect || prevLease == LeaseOffline || prevLease == LeaseRemoved {
			needRecompile = true
			ev = &Event{
				Timestamp: now, Level: "info", Type: "NodeRecovered",
				NodeID: rec.NodeID, NodeName: rec.NodeName,
				Message: fmt.Sprintf("节点 %s (ip=%s) 心跳恢复（%s → Ready）", rec.NodeName, rec.Status.Host, prevLease),
			}
		}
	}
	if prevMetaChanged {
		rec.StateGen++
	}
	s.state.Nodes[certNodeID] = rec

	if needRecompile && s.spec != nil {
		s.state.SpecGen++
		if compiled, err := s.compileLocked(); err == nil {
			s.compiled = compiled
		}
	} else if s.spec == nil {
		s.ensureDefaultNodeSpecLocked(certNodeID)
	}
	rec = s.state.Nodes[certNodeID]
	s.state.UpdatedAt = now
	_ = s.saveStateLocked()
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	desiredGen := s.state.SpecGen
	cb := s.OnStateChanged
	s.mu.Unlock()

	if ev != nil && s.Events != nil {
		_ = s.Events.Append(*ev)
	}
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}

	writeJSON(w, http.StatusOK, HeartbeatResponse{
		Spec:       rec.DesiredSpec,
		DesiredGen: desiredGen,
		ServerTime: now,
	})
}

func (s *ControlPlaneServer) handleSpec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	certNodeID, errCode, errMsg := s.authenticateMTLS(r)
	if errCode != 0 {
		writeJSONError(w, errCode, errMsg)
		return
	}
	s.mu.Lock()
	s.syncDiskChangesLocked()
	rec, ok := s.state.Nodes[certNodeID]
	s.mu.Unlock()
	if !ok {
		writeJSONError(w, http.StatusNotFound, "节点未在集群注册")
		return
	}
	writeJSON(w, http.StatusOK, rec.DesiredSpec)
}

func (s *ControlPlaneServer) handleRenew(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	certNodeID, errCode, errMsg := s.authenticateMTLS(r)
	if errCode != 0 {
		writeJSONError(w, errCode, errMsg)
		return
	}
	var req RenewRequest
	if err := decodeJSONBody(r.Body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	s.syncDiskChangesLocked()
	rec, ok := s.state.Nodes[certNodeID]
	s.mu.Unlock()
	if !ok {
		writeJSONError(w, http.StatusNotFound, "节点未在集群注册")
		return
	}
	if s.Issuer == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "签发器未配置")
		return
	}
	res, err := s.Issuer.IssueRenew(r.Context(), IssuerRenewRequest{
		NodeID:   certNodeID,
		NodeName: rec.NodeName,
		Role:     rec.Role,
		CSRPEM:   req.CSRPEM,
	})
	if err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	if s.Events != nil {
		_ = s.Events.Append(Event{
			Timestamp: s.now(), Level: "info", Type: "CertAutoRenewed",
			NodeID: rec.NodeID, NodeName: rec.NodeName,
			Message: fmt.Sprintf("节点 %s mTLS 证书自动续签成功，新到期时间 %s", rec.NodeName, res.CertExpiresAt.Format(time.RFC3339)),
		})
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *ControlPlaneServer) compileLocked() (CompiledCluster, error) {
	if s.spec == nil {
		return CompiledCluster{}, nil
	}
	records := make([]ClusterNodeRecord, 0, len(s.state.Nodes))
	for _, rec := range s.state.Nodes {
		records = append(records, rec)
	}
	compiled, err := Compile(*s.spec, s.state.ClusterID, records, s.state.ControlPlanes, s.state.SpecGen)
	if err != nil {
		return CompiledCluster{}, err
	}
	for id, ns := range compiled.NodeSpecs {
		if rec, ok := s.state.Nodes[id]; ok {
			// Only advance a node's DesiredGen when its functional DesiredHash actually changed
			// (or on initial compilation), preventing false Pending states on unaffected nodes.
			if rec.DesiredSpec.DesiredGen > 0 && rec.DesiredSpec.DesiredHash == ns.DesiredHash {
				ns.DesiredGen = rec.DesiredSpec.DesiredGen
			}
			rec.DesiredSpec = ns
			s.state.Nodes[id] = rec
			compiled.NodeSpecs[id] = ns
		}
	}
	return compiled, nil
}

func (s *ControlPlaneServer) ensureDefaultNodeSpecLocked(nodeID string) {
	rec, ok := s.state.Nodes[nodeID]
	if !ok {
		return
	}
	ns := NodeSpec{
		ClusterID:     s.state.ClusterID,
		NodeID:        rec.NodeID,
		NodeName:      rec.NodeName,
		Role:          rec.Role,
		DesiredGen:    s.state.SpecGen,
		ControlPlanes: slices.Clone(s.state.ControlPlanes),
		Maintenance:   DefaultMaintenanceConfig(),
		AllowDirect:   rec.Role != RoleNone,
		NoProxy:       rec.Role == RoleNone,
		ExposeExit:    CanProvideExit(rec.Role),
	}
	ns.DesiredHash = ns.ComputeHash()
	rec.DesiredSpec = ns
	s.state.Nodes[nodeID] = rec
}

func (s *ControlPlaneServer) saveStateLocked() error {
	if s.StatePath == "" {
		return nil
	}
	if err := WriteFileAtomic(s.StatePath, MarshalPrettyJSON(s.state), 0640); err != nil {
		return err
	}
	if info, err := os.Stat(s.StatePath); err == nil {
		s.stateInfo = info
	}
	return nil
}

func (s *ControlPlaneServer) cloneStateLocked() ClusterState {
	raw, _ := json.Marshal(s.state)
	var cp ClusterState
	_ = json.Unmarshal(raw, &cp)
	return cp
}

func nodeRoutingMetadataChanged(rec ClusterNodeRecord, next NodeStatus) bool {
	prev := rec.Status
	if prev.Region != next.Region || prev.Host != next.Host || prev.Port != next.Port || prev.SNI != next.SNI ||
		prev.Hy2Enabled != next.Hy2Enabled || prev.Hy2Port != next.Hy2Port || prev.Hy2Pin != next.Hy2Pin {
		return true
	}
	if !slices.Equal(rec.Tags, next.Tags) || !slices.Equal(prev.StaticUpstreams, next.StaticUpstreams) {
		return true
	}
	prevEP, _ := json.Marshal(prev.ExitEndpoints)
	nextEP, _ := json.Marshal(next.ExitEndpoints)
	return !bytes.Equal(prevEP, nextEP)
}

func decodeJSONBody(r io.Reader, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r, MaxMeshStateFileSize))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": SanitizeMessage(msg)})
}

// ListenAndServeControlPlane starts the TLS 1.3 control plane listener strictly
// on 127.0.0.1:<port> (never exposed on 0.0.0.0).
func ListenAndServeControlPlane(ctx context.Context, port int, serverCertPEM, serverKeyPEM, caCertPEM string, srv *ControlPlaneServer) (net.Listener, error) {
	tlsCfg, err := ServerTLSConfig(serverCertPEM, serverKeyPEM, caCertPEM)
	if err != nil {
		return nil, err
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	rawLn, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, err
	}
	ln := tls.NewListener(rawLn, tlsCfg)
	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		_ = httpSrv.Close()
	}()
	go func() {
		_ = httpSrv.Serve(ln)
	}()
	return ln, nil
}
