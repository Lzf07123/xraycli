package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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

const (
	maxBootstrapBodyBytes = 32 << 10
	maxRenewBodyBytes     = 32 << 10
	maxIssuerBodyBytes    = 64 << 10
	maxHeartbeatBodyBytes = 512 << 10
	meshServiceUser       = "_xrayctl-mesh"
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
	NodeID         string `json:"node_id"`
	NodeName       string `json:"node_name"`
	Role           string `json:"role"`
	CSRPEM         string `json:"csr_pem"`
	CurrentCertPEM string `json:"current_cert_pem"`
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
	data, err := ReadPrivateFileSafe(filepath.Join(r.MeshDir, "ca.key.json"), MaxMeshStateFileSize)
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
	if !NodeNamePattern.MatchString(req.AssignedName) {
		return IssuerBootstrapResult{}, fmt.Errorf("无效的分配节点名称 %q", req.AssignedName)
	}
	role := req.AssignedRole
	if !ValidMemberRole(role) {
		return IssuerBootstrapResult{}, fmt.Errorf("无效的分配角色 %q", role)
	}
	revoked, err := LoadRevokedStore(filepath.Join(r.MeshDir, "revoked.json"))
	if err != nil {
		return IssuerBootstrapResult{}, err
	}
	if revoked.IsRevoked(nodeID) {
		return IssuerBootstrapResult{}, errors.New("该节点密钥已被吊销，拒绝签发证书")
	}
	ca, err := r.loadCA()
	if err != nil {
		return IssuerBootstrapResult{}, err
	}
	tokensPath := filepath.Join(r.MeshDir, "tokens.json")
	var result IssuerBootstrapResult
	if err := UpdateTokenStore(tokensPath, func(store *TokenStore) error {
		rec, err := store.ValidateAndConsume(req.Token, req.RequestedRole, now)
		if err != nil {
			return err
		}
		// Double-check assigned role and pre-assigned NodeName obey token boundary.
		if !slices.Contains(rec.AllowedRoles, RoleAuto) && !slices.Contains(rec.AllowedRoles, role) {
			return fmt.Errorf("分配角色 %q 超出口令允许范围 %s", role, strings.Join(rec.AllowedRoles, ","))
		}
		if rec.NodeName != "" && req.AssignedName != rec.NodeName {
			return fmt.Errorf("分配节点名称 %q 与口令限定名称 %q 不一致", req.AssignedName, rec.NodeName)
		}
		certPEM, expires, err := IssueNodeCertificate(ca, pub, nodeID, req.AssignedName, role, CertValidity)
		if err != nil {
			return err
		}
		result = IssuerBootstrapResult{
			ClusterID:     ca.ClusterID,
			NodeID:        nodeID,
			ClientCertPEM: certPEM,
			CACertPEM:     ca.CertPEM,
			CertExpiresAt: expires,
			TokenRoles:    rec.AllowedRoles,
			TokenNodeName: rec.NodeName,
		}
		return nil
	}); err != nil {
		return IssuerBootstrapResult{}, err
	}
	return result, nil
}

func (r *RootIssuer) IssueRenew(_ context.Context, req IssuerRenewRequest) (RenewResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if strings.TrimSpace(req.CurrentCertPEM) == "" {
		return RenewResponse{}, errors.New("续签请求缺少当前已认证的 CA 客户端证书")
	}
	if !ValidNodeRole(req.Role) || !NodeNamePattern.MatchString(req.NodeName) {
		return RenewResponse{}, errors.New("续签请求的节点名称或角色无效")
	}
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
	// Cryptographically verify that the caller holds a valid, non-expired,
	// CA-signed client certificate matching the same Ed25519 public key & NodeID,
	// and that it is inside the renewal window. This closes any CA signing oracle.
	curCert, err := ParseCertPEM(req.CurrentCertPEM)
	if err != nil {
		return RenewResponse{}, fmt.Errorf("解析当前客户端证书失败，%w", err)
	}
	if curCert.IsCA {
		return RenewResponse{}, errors.New("拒绝使用 CA 证书续签")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(ca.CertPEM)) {
		return RenewResponse{}, errors.New("加载集群 CA 证书失败")
	}
	if _, err := curCert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return RenewResponse{}, fmt.Errorf("当前客户端证书未通过集群 CA 验证，%w", err)
	}
	curID, _, curName, curCluster, err := ExtractCertIdentity(curCert)
	if err != nil || curID != req.NodeID || curID != derivedID {
		return RenewResponse{}, errors.New("当前客户端证书身份与续签请求不匹配")
	}
	if ca.ClusterID != "" && curCluster != ca.ClusterID {
		return RenewResponse{}, errors.New("当前客户端证书不属于当前集群")
	}
	if curName != "" && curName != req.NodeName {
		return RenewResponse{}, errors.New("续签请求的节点名称与当前证书不一致")
	}
	curPub, ok := curCert.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(curPub, pub) {
		return RenewResponse{}, errors.New("续签 CSR 公钥与当前证书公钥不一致")
	}
	if needs, _, err := NeedsCertRenewal(req.CurrentCertPEM, r.now()); err != nil || !needs {
		return RenewResponse{}, errors.New("当前客户端证书尚未进入续签窗口，拒绝提前续签")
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
	mux.HandleFunc("GET /issuer/certificate", issuer.handleSigning)
	mux.HandleFunc("POST /issuer/handshake", issuer.handleSigning)
	mux.HandleFunc("POST /issuer/targets", issuer.handleSigning)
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
		if code, err := decodeJSONBody(w, r, maxIssuerBodyBytes, &req); err != nil {
			writeJSONError(w, code, err.Error())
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
		if code, err := decodeJSONBody(w, r, maxIssuerBodyBytes, &req); err != nil {
			writeJSONError(w, code, err.Error())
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
		if code, err := decodeJSONBody(w, r, maxIssuerBodyBytes, &req); err != nil {
			writeJSONError(w, code, err.Error())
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

type peerCredListener struct {
	net.Listener
	allowedUser string
}

func (l *peerCredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := CheckUnixPeerCred(conn, l.allowedUser); err != nil {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}

// ServeIssuerUnixSocket listens on sockPath (or provided listener) and serves
// RootIssuer until ctx is cancelled or idleTimeout elapses.
func ServeIssuerUnixSocket(ctx context.Context, sockPath string, ln net.Listener, issuer *RootIssuer, idleTimeout time.Duration) error {
	systemdManaged := ln != nil
	if ln == nil {
		if err := os.MkdirAll(filepath.Dir(sockPath), 0750); err != nil {
			return err
		}
		_ = os.Remove(sockPath)
		var err error
		ln, err = net.Listen("unix", sockPath)
		if err != nil {
			return err
		}
		if err := os.Chmod(sockPath, 0660); err != nil {
			_ = ln.Close()
			return err
		}
	}
	if systemdManaged {
		// Never unlink a systemd-activated socket path when exiting on idle timeout!
		if ul, ok := ln.(*net.UnixListener); ok {
			ul.SetUnlinkOnClose(false)
		}
	}
	ln = &peerCredListener{Listener: ln, allowedUser: meshServiceUser}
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

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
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
			Timeout:       10 * time.Second,
			CheckRedirect: disableRedirects,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", sockPath)
				},
				ResponseHeaderTimeout: 10 * time.Second,
				IdleConnTimeout:       30 * time.Second,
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
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (256<<10)+1))
	if err != nil {
		return err
	}
	if len(raw) > 256<<10 {
		return errors.New("签发器响应超过大小上限")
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

type keyedLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	maxHits int
	hits    map[string][]time.Time
}

func (l *keyedLimiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hits == nil {
		l.hits = make(map[string][]time.Time)
	}
	cutoff := now.Add(-l.window)
	arr := slices.DeleteFunc(l.hits[key], func(t time.Time) bool { return t.Before(cutoff) })
	if len(arr) >= l.maxHits {
		l.hits[key] = arr
		return false
	}
	l.hits[key] = append(arr, now)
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

	state          ClusterState
	spec           *ClusterSpec
	compiled       CompiledCluster
	specInfo       os.FileInfo
	stateInfo      os.FileInfo
	signingCertPEM string
	signingKeyPEM  string
	remoteSigner   *UnixSocketIssuerClient
	signingCA      string
	joiningCert    string
	inFlightNames  map[string]bool
	limiter        bootstrapLimiter
	hbLimiter      keyedLimiter
	renewLimiter   keyedLimiter
}

func diskFileChanged(prev, cur os.FileInfo) bool {
	if prev == nil {
		return true
	}
	return !os.SameFile(prev, cur) || !cur.ModTime().Equal(prev.ModTime()) || cur.Size() != prev.Size()
}

func NewControlPlaneServer(meshDir string, issuer Issuer) (*ControlPlaneServer, error) {
	return newControlPlaneServer(meshDir, issuer, nil, "")
}

func NewAgentControlPlane(meshDir string, issuer *UnixSocketIssuerClient, ca string) (*ControlPlaneServer, error) {
	if issuer == nil || ca == "" {
		return nil, errors.New("缺少控制面签发器或 CA")
	}
	return newControlPlaneServer(meshDir, issuer, issuer, ca)
}

func newControlPlaneServer(meshDir string, issuer Issuer, remote *UnixSocketIssuerClient, ca string) (*ControlPlaneServer, error) {
	if err := CheckSpecPending(meshDir); err != nil {
		return nil, err
	}
	s := &ControlPlaneServer{
		MeshDir:       meshDir,
		StatePath:     filepath.Join(meshDir, "agent", "cluster_state.json"),
		SpecPath:      filepath.Join(meshDir, "cluster.yaml"),
		RevokedPath:   filepath.Join(meshDir, "revoked.json"),
		Events:        NewEventLog(filepath.Join(meshDir, "events.jsonl")),
		Issuer:        issuer,
		remoteSigner:  remote,
		signingCA:     ca,
		inFlightNames: map[string]bool{},
		limiter:       bootstrapLimiter{window: time.Minute, maxHits: 30},
		hbLimiter:     keyedLimiter{window: time.Minute, maxHits: 60},
		renewLimiter:  keyedLimiter{window: time.Hour, maxHits: 6},
	}
	if remote == nil {
		keys, err := LoadControlKeys(meshDir)
		if os.IsNotExist(err) {
			return nil, errors.New("缺少控制面专用密钥，请先在控制机执行 upstream sync --apply 完成升级或恢复备份")
		}
		if err != nil {
			return nil, err
		}
		s.signingCertPEM, s.signingKeyPEM = keys.SpecCert, keys.SpecKey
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

func (s *ControlPlaneServer) readStateLocked(info os.FileInfo) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("拒绝读取非普通状态文件 %s", s.StatePath)
	}
	data, err := ReadFileSafe(s.StatePath, MaxMeshStateFileSize)
	if err != nil {
		return err
	}
	var st ClusterState
	if err := json.Unmarshal(data, &st); err != nil {
		return fmt.Errorf("解析 cluster_state.json 失败，%w", err)
	}
	if s.state.ClusterID != "" && st.ClusterID != s.state.ClusterID {
		return errors.New("集群状态归属已变化，拒绝写回")
	}
	s.state = st
	s.stateInfo = info
	return nil
}

// ReloadFromDisk loads cluster_state.json and optional cluster.yaml from disk.
func (s *ControlPlaneServer) ReloadFromDisk() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if info, err := os.Lstat(s.StatePath); err == nil {
		if err := s.readStateLocked(info); err != nil {
			return err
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
	if info, err := os.Lstat(s.SpecPath); err == nil && info.Mode().IsRegular() {
		if spec, err := LoadClusterSpecFile(s.SpecPath); err == nil {
			s.spec = &spec
			s.specInfo = info
			if err := s.authorizeStoredTargets(s.state); err != nil {
				return err
			}
			if compiled, err := s.compileLocked(); err == nil {
				s.compiled = compiled
			} else if s.remoteSigner != nil {
				return err
			}
		} else if s.remoteSigner != nil {
			return err
		}
	}
	return nil
}

// syncDiskChangesLocked reconciles external CLI writes to cluster.yaml or
// cluster_state.json (e.g. mesh apply, node set-role, revoke, kick, prune)
// into the running control-plane server using inode+mtime+size detection.
func (s *ControlPlaneServer) syncDiskChangesLocked() {
	reloaded := false
	if info, err := os.Lstat(s.StatePath); err == nil && info.Mode().IsRegular() && diskFileChanged(s.stateInfo, info) {
		if data, err := ReadFileSafe(s.StatePath, MaxMeshStateFileSize); err == nil {
			var diskSt ClusterState
			if json.Unmarshal(data, &diskSt) == nil && diskSt.ClusterID == s.state.ClusterID && s.authorizeStoredTargets(diskSt) == nil {
				if diskSt.SpecGen > s.state.SpecGen {
					s.state.SpecGen = diskSt.SpecGen
					reloaded = true
				}
				if len(diskSt.ControlPlanes) > 0 && !slices.Equal(diskSt.ControlPlanes, s.state.ControlPlanes) {
					s.state.ControlPlanes = slices.Clone(diskSt.ControlPlanes)
					reloaded = true
				}
				for name, used := range diskSt.UsedNames {
					if used {
						if s.state.UsedNames == nil {
							s.state.UsedNames = map[string]bool{}
						}
						s.state.UsedNames[name] = true
					}
				}
				for reg, seq := range diskSt.NextSeq {
					if s.state.NextSeq == nil {
						s.state.NextSeq = map[string]int{}
					}
					if seq > s.state.NextSeq[reg] {
						s.state.NextSeq[reg] = seq
					}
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
							if s.remoteSigner != nil {
								ns := dRec.DesiredSpec
								if ns.NodeID != id || ns.ClusterID != s.state.ClusterID || ns.NodeName != cur.NodeName ||
									ns.Role != dRec.Role || VerifyNodeSpecSignature(ns, s.signingCA, time.Now()) != nil {
									continue
								}
								cur.DesiredSpec = ns
							}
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
	if info, err := os.Lstat(s.SpecPath); err == nil && info.Mode().IsRegular() && diskFileChanged(s.specInfo, info) {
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

// UpdateControlPlaneSelfStatus atomically updates ONLY the control plane's own
// node record under the cross-process cluster_state.json.lock, preventing
// concurrent xrayctl-sync runs from resurrecting kicked/pruned worker nodes.
func (s *ControlPlaneServer) UpdateControlPlaneSelfStatus(selfNodeID string, status NodeStatus) (ClusterState, CompiledCluster, error) {
	unlock, err := s.lockStateFile()
	if err != nil {
		return ClusterState{}, CompiledCluster{}, err
	}
	defer unlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	// The daemon may have saved worker heartbeats between construction and
	// the file lock. Merge the self update into that exact snapshot.
	if s.StatePath != "" {
		info, err := os.Lstat(s.StatePath)
		if err != nil {
			return ClusterState{}, CompiledCluster{}, err
		}
		if diskFileChanged(s.stateInfo, info) {
			if err := s.readStateLocked(info); err != nil {
				return ClusterState{}, CompiledCluster{}, err
			}
			if err := s.authorizeStoredTargets(s.state); err != nil {
				return ClusterState{}, CompiledCluster{}, err
			}
		}
	}
	s.syncDiskChangesLocked()
	rec, ok := s.state.Nodes[selfNodeID]
	if !ok || !rec.IsControlPlane {
		return ClusterState{}, CompiledCluster{}, fmt.Errorf("集群状态中未找到控制面节点 %s", selfNodeID)
	}
	status.NodeID = selfNodeID
	status.NodeName = rec.NodeName
	status.Role = rec.Role
	if status.UpdatedAt.IsZero() {
		status.UpdatedAt = s.now()
	}
	rec.Status = status
	rec.LastHeartbeat = s.now()
	rec.LeaseState = LeaseReady
	if status.Region != "" {
		if norm := NormalizeRegion(status.Region); norm != "" {
			rec.Region = norm
		}
	}
	if len(status.Tags) > 0 {
		rec.Tags = slices.Clone(status.Tags)
	}
	s.state.Nodes[selfNodeID] = rec
	var compileErr error
	if s.spec != nil {
		if compiled, err := s.compileLocked(); err == nil {
			s.compiled = compiled
		} else {
			compileErr = err
		}
	}
	s.state.UpdatedAt = s.now()
	if err := s.saveStateLockedNoFlock(); err != nil {
		return ClusterState{}, CompiledCluster{}, err
	}
	if compileErr != nil {
		return s.cloneStateLocked(), s.compiled, compileErr
	}
	return s.cloneStateLocked(), s.compiled, nil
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

// ApplySpec compiles the desired configuration without advancing an unchanged generation.
func (s *ControlPlaneServer) ApplySpec(spec ClusterSpec) (CompiledCluster, error) {
	if err := ValidateAndDefaultClusterSpec(&spec); err != nil {
		return CompiledCluster{}, err
	}
	unlock, err := s.lockStateFile()
	if err != nil {
		return CompiledCluster{}, err
	}
	defer unlock()
	s.mu.Lock()
	s.syncDiskChangesLocked()
	prevSpec := s.spec
	prevSpecGen := s.state.SpecGen
	if prevSpec == nil || SpecDigest(*prevSpec) != SpecDigest(spec) {
		s.state.SpecGen++
	}
	s.spec = &spec
	compiled, err := s.compileLocked()
	if err != nil {
		s.spec = prevSpec
		s.state.SpecGen = prevSpecGen
		s.mu.Unlock()
		return CompiledCluster{}, err
	}
	s.compiled = compiled
	s.state.LastCompiledAt = s.now()
	s.state.UpdatedAt = s.now()
	if err := s.saveStateLockedNoFlock(); err != nil {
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

// SetNodeRole updates a node's runtime data-plane role, revokes stale exit
// endpoints when the new role cannot provide exit, and recompiles specs.
func (s *ControlPlaneServer) SetNodeRole(nodeName, newRole string) error {
	newRole = strings.ToLower(strings.TrimSpace(newRole))
	if !ValidNodeRole(newRole) {
		return fmt.Errorf("无效的角色 %q", newRole)
	}
	unlock, err := s.lockStateFile()
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	s.syncDiskChangesLocked()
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
	prevRec := s.state.Nodes[targetID]
	prevSpecGen := s.state.SpecGen
	oldRole := rec.Role
	rec.Role = newRole
	rec.Status.Role = newRole
	if !CanProvideExit(newRole) {
		rec.Status.ExitEndpoints = nil
	}
	if newRole == RoleNone {
		rec.Status.ExitEndpoints = nil
		rec.Status.PublishedRoutes = nil
	}
	rec.StateGen++
	s.state.Nodes[targetID] = rec
	s.state.SpecGen++
	if s.spec != nil {
		if rec.LeaseState == LeaseOffline {
			// Offline members are excluded from compilation. Retain a signed,
			// non-serving identity so the next heartbeat can recover the role.
			if err := s.ensureDefaultNodeSpecLocked(targetID); err != nil {
				s.state.Nodes[targetID] = prevRec
				s.state.SpecGen = prevSpecGen
				s.mu.Unlock()
				return err
			}
		}
		compiled, cErr := s.compileLocked()
		if cErr != nil {
			s.state.Nodes[targetID] = prevRec
			s.state.SpecGen = prevSpecGen
			s.mu.Unlock()
			return fmt.Errorf("角色变更后重新编译 ClusterSpec 失败，%w", cErr)
		}
		s.compiled = compiled
	} else {
		if err := s.ensureDefaultNodeSpecLocked(targetID); err != nil {
			s.state.Nodes[targetID] = prevRec
			s.state.SpecGen = prevSpecGen
			s.mu.Unlock()
			return err
		}
	}
	s.state.UpdatedAt = s.now()
	err = s.saveStateLockedNoFlock()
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
	unlock, err := s.lockStateFile()
	if err != nil {
		return ClusterNodeRecord{}, err
	}
	defer unlock()
	s.mu.Lock()
	s.syncDiskChangesLocked()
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
	now := s.now()
	if err := UpdateRevokedStore(s.RevokedPath, func(revoked *RevokedStore) error {
		revoked.Revoke(target.NodeID, target.NodeName, reason, now)
		return nil
	}); err != nil {
		s.mu.Unlock()
		return ClusterNodeRecord{}, err
	}
	target.LeaseState = LeaseRemoved
	target.OfflineSince = now
	target.Status.ExitEndpoints = nil
	target.Status.PublishedRoutes = nil
	s.state.Nodes[target.NodeID] = target
	var compileErr error
	prevSpecGen := s.state.SpecGen
	s.state.SpecGen++
	if s.spec != nil {
		if compiled, cErr := s.compileLocked(); cErr == nil {
			s.compiled = compiled
		} else {
			s.state.SpecGen = prevSpecGen
			compileErr = cErr
		}
	} else {
		for id := range s.state.Nodes {
			if id != target.NodeID {
				if cErr := s.ensureDefaultNodeSpecLocked(id); cErr != nil && compileErr == nil {
					s.state.SpecGen = prevSpecGen
					compileErr = cErr
				}
			}
		}
	}
	s.state.UpdatedAt = now
	err = s.saveStateLockedNoFlock()
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	s.mu.Unlock()
	if err != nil {
		return target, fmt.Errorf("吊销记录已提交但保存集群状态失败，%w", err)
	}
	if s.Events != nil {
		_ = s.Events.Append(Event{
			Timestamp: now, Level: "warn", Type: "NodeRevoked",
			NodeID: target.NodeID, NodeName: target.NodeName, Reason: reason,
			Message: fmt.Sprintf("已吊销节点 %s (ip=%s, id=%s) 证书并从集群摘除", target.NodeName, target.Status.Host, target.NodeID),
		})
	}
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}
	if compileErr != nil {
		return target, fmt.Errorf("节点 %s 吊销已提交，但重新编译集群配置失败：%w", target.NodeName, compileErr)
	}
	return target, nil
}

// KickNode revokes a member node's certificate (preventing silent reconnection),
// completely removes its node record from cluster state, preserves its retired
// NodeName in UsedNames, and recompiles ClusterSpec immediately.
func (s *ControlPlaneServer) KickNode(nodeName, reason string) (ClusterNodeRecord, error) {
	unlock, err := s.lockStateFile()
	if err != nil {
		return ClusterNodeRecord{}, err
	}
	defer unlock()
	s.mu.Lock()
	s.syncDiskChangesLocked()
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
	if err := UpdateRevokedStore(s.RevokedPath, func(revoked *RevokedStore) error {
		revoked.Revoke(target.NodeID, target.NodeName, reason, now)
		return nil
	}); err != nil {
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
	var compileErr error
	prevSpecGen := s.state.SpecGen
	s.state.SpecGen++
	if s.spec != nil {
		if compiled, cErr := s.compileLocked(); cErr == nil {
			s.compiled = compiled
		} else {
			s.state.SpecGen = prevSpecGen
			compileErr = cErr
		}
	} else {
		for id := range s.state.Nodes {
			if cErr := s.ensureDefaultNodeSpecLocked(id); cErr != nil && compileErr == nil {
				s.state.SpecGen = prevSpecGen
				compileErr = cErr
			}
		}
	}
	s.state.UpdatedAt = now
	err = s.saveStateLockedNoFlock()
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	s.mu.Unlock()
	if err != nil {
		return target, fmt.Errorf("踢出与吊销已提交但保存集群状态失败，%w", err)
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
	if compileErr != nil {
		return target, fmt.Errorf("节点 %s 踢出与吊销已提交，但重新编译集群配置失败：%w", target.NodeName, compileErr)
	}
	return target, nil
}

// PruneRemovedNodes deletes all non-control-plane Removed/Offline node records
// from cluster state and recompiles ClusterSpec.
func (s *ControlPlaneServer) PruneRemovedNodes() ([]ClusterNodeRecord, error) {
	unlock, err := s.lockStateFile()
	if err != nil {
		return nil, err
	}
	defer unlock()
	s.mu.Lock()
	s.syncDiskChangesLocked()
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
	var compileErr error
	if s.spec != nil {
		prevSpecGen := s.state.SpecGen
		s.state.SpecGen++
		if compiled, cErr := s.compileLocked(); cErr == nil {
			s.compiled = compiled
		} else {
			s.state.SpecGen = prevSpecGen
			compileErr = cErr
		}
	}
	s.state.UpdatedAt = now
	err = s.saveStateLockedNoFlock()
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
	if compileErr != nil {
		return pruned, fmt.Errorf("离线节点已清理，但重新编译集群配置失败：%w", compileErr)
	}
	return pruned, nil
}

// TickLeases executes the Node Lease state machine transitions:
// Ready -> Suspect (after suspectThreshold*heartbeatInterval, no restarts)
// Suspect -> Offline after offlineGrace. Only explicit retirement uses Removed.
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
		if rec.LeaseState == LeaseRemoved || rec.LeaseState == LeaseOffline {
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
			rec.LeaseState = LeaseOffline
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

	// Prune DeletedNodeIDs older than 7 days so cluster_state.json stays bounded.
	delCutoff := now.Add(-7 * 24 * time.Hour)
	for delID, delAt := range s.state.DeletedNodeIDs {
		if !delAt.IsZero() && delAt.Before(delCutoff) {
			delete(s.state.DeletedNodeIDs, delID)
		}
	}
	if needRecompile && s.spec != nil {
		prevSpecGen := s.state.SpecGen
		s.state.SpecGen++
		if compiled, err := s.compileLocked(); err == nil {
			s.compiled = compiled
		} else {
			s.state.SpecGen = prevSpecGen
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
	// Parse and validate request JSON + CSR BEFORE waking the on-demand root issuer.
	var req BootstrapRequest
	if code, err := decodeJSONBody(w, r, maxBootstrapBodyBytes, &req); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	_, csrNodeID, err := ParseAndVerifyCSR(req.CSRPEM)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Host != "" {
		if err := ValidateHostForMesh(req.Host, false); err != nil {
			writeJSONError(w, http.StatusBadRequest, "节点地址无效: "+err.Error())
			return
		}
	}
	if req.Port < 0 || req.Port > 65535 {
		writeJSONError(w, http.StatusBadRequest, "节点端口无效")
		return
	}
	if req.SNI != "" {
		if err := ValidateHostForMesh(req.SNI, false); err != nil {
			writeJSONError(w, http.StatusBadRequest, "节点 SNI 无效: "+err.Error())
			return
		}
	}
	if len(req.Tags) > 32 {
		req.Tags = req.Tags[:32]
	}
	for i := range req.Tags {
		req.Tags[i] = strings.TrimSpace(StripControlChars(req.Tags[i]))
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
	var reservedNewName bool
	var prevNextSeq map[string]int
	if existing, ok := s.state.Nodes[csrNodeID]; ok {
		assignedName = existing.NodeName
	} else {
		combinedUsed := make(map[string]bool, len(s.state.UsedNames)+len(s.inFlightNames))
		for k, v := range s.state.UsedNames {
			if v {
				combinedUsed[k] = true
			}
		}
		for k, v := range s.inFlightNames {
			if v {
				combinedUsed[k] = true
			}
		}
		prevNextSeq = make(map[string]int, len(s.state.NextSeq))
		for k, v := range s.state.NextSeq {
			prevNextSeq[k] = v
		}
		assignedName, adjusted, err = AllocateNodeName(explicitName, region, req.HintNum, combinedUsed, s.state.NextSeq)
		if err != nil {
			s.state.NextSeq = prevNextSeq
			s.mu.Unlock()
			writeJSONError(w, http.StatusConflict, err.Error())
			return
		}
		if s.inFlightNames == nil {
			s.inFlightNames = map[string]bool{}
		}
		s.inFlightNames[assignedName] = true
		reservedNewName = true
	}
	s.mu.Unlock()

	releaseReservation := func(rollbackSeq bool) {
		if !reservedNewName {
			return
		}
		s.mu.Lock()
		delete(s.inFlightNames, assignedName)
		if rollbackSeq && prevNextSeq != nil {
			s.state.NextSeq = prevNextSeq
		}
		s.mu.Unlock()
	}

	// Call root issuer over Unix socket to consume token & sign mTLS cert.
	issued, err := s.Issuer.IssueBootstrap(r.Context(), IssuerBootstrapRequest{
		Token:         req.Token,
		CSRPEM:        req.CSRPEM,
		RequestedRole: req.RequestedRole,
		AssignedRole:  assignedRole,
		AssignedName:  assignedName,
	})
	if err != nil {
		releaseReservation(true)
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}

	s.mu.Lock()
	if reservedNewName {
		delete(s.inFlightNames, assignedName)
	}
	if s.state.UsedNames == nil {
		s.state.UsedNames = map[string]bool{}
	}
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
	previous, existed := s.state.Nodes[issued.NodeID]
	s.state.Nodes[issued.NodeID] = rec
	s.joiningCert = issued.ClientCertPEM
	var compileErr error
	if s.spec != nil {
		prevSpecGen := s.state.SpecGen
		s.state.SpecGen++
		if compiled, err := s.compileLocked(); err == nil {
			s.compiled = compiled
		} else {
			s.state.SpecGen = prevSpecGen
			compileErr = err
		}
	} else {
		compileErr = s.ensureDefaultNodeSpecLocked(issued.NodeID)
	}
	s.joiningCert = ""
	if compileErr != nil {
		if existed {
			s.state.Nodes[issued.NodeID] = previous
		} else {
			delete(s.state.Nodes, issued.NodeID)
		}
		s.mu.Unlock()
		writeJSONError(w, http.StatusServiceUnavailable, "无法签发节点目标，已拒绝入群")
		return
	}
	rec = s.state.Nodes[issued.NodeID]
	s.state.UpdatedAt = now
	saveErr := s.saveStateLocked()
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	s.mu.Unlock()

	if saveErr != nil {
		writeJSONError(w, http.StatusInternalServerError, "持久化集群状态失败，请稍后重试")
		return
	}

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

func (s *ControlPlaneServer) authenticateMTLS(r *http.Request) (nodeID string, leaf *x509.Certificate, status int, errMsg string) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return "", nil, http.StatusUnauthorized, "缺少受信任集群 CA 签发的客户端 mTLS 证书"
	}
	leaf = r.TLS.VerifiedChains[0][0]
	if leaf.IsCA {
		return "", nil, http.StatusForbidden, "拒绝使用 CA 证书作为客户端凭据"
	}
	wallNow := time.Now().UTC()
	if wallNow.Before(leaf.NotBefore) || wallNow.After(leaf.NotAfter) {
		return "", nil, http.StatusUnauthorized, "客户端 mTLS 证书已过期或尚未生效"
	}
	id, _, _, clusterID, err := ExtractCertIdentity(leaf)
	if err != nil {
		return "", nil, http.StatusUnauthorized, err.Error()
	}
	s.mu.RLock()
	expectedCluster := s.state.ClusterID
	s.mu.RUnlock()
	if expectedCluster != "" && clusterID != expectedCluster {
		return "", nil, http.StatusForbidden, "证书不属于当前集群"
	}
	// Fail-closed on CRL read errors so permission drift, corruption, or EMFILE
	// can never allow a revoked node back into the cluster.
	revoked, err := LoadRevokedStore(s.RevokedPath)
	if err != nil {
		return "", nil, http.StatusServiceUnavailable, "无法读取节点吊销列表，拒绝认证"
	}
	if revoked.IsRevoked(id) {
		return "", nil, http.StatusForbidden, "节点证书已被吊销"
	}
	return id, leaf, 0, ""
}

func sanitizeWorkerHeartbeatStatus(rec ClusterNodeRecord, status *NodeStatus) error {
	status.Software = status.Software.Validated()
	if status.UptimeSeconds < 0 || status.UptimeSeconds > 100*365*86400 {
		status.UptimeSeconds = 0
	}
	// Pin control-plane authoritative identity and selector metadata.
	status.NodeID = rec.NodeID
	status.NodeName = rec.NodeName
	status.Role = rec.Role
	status.Region = rec.Region
	status.Tags = slices.Clone(rec.Tags)

	if len(status.Conditions) > 16 {
		status.Conditions = status.Conditions[:16]
	}
	for i := range status.Conditions {
		status.Conditions[i].Type = StripControlChars(status.Conditions[i].Type)
		status.Conditions[i].Status = StripControlChars(status.Conditions[i].Status)
		status.Conditions[i].Reason = StripControlChars(status.Conditions[i].Reason)
		status.Conditions[i].Message = SanitizeMessage(status.Conditions[i].Message)
		if len(status.Conditions[i].Message) > 512 {
			status.Conditions[i].Message = status.Conditions[i].Message[:512]
		}
	}
	status.SyncPhase = SyncPhase(StripControlChars(string(status.SyncPhase)))
	status.SyncError = SanitizeMessage(status.SyncError)
	if len(status.SyncError) > 512 {
		status.SyncError = status.SyncError[:512]
	}
	if len(status.StaticUpstreams) > 32 {
		status.StaticUpstreams = status.StaticUpstreams[:32]
	}
	for i := range status.StaticUpstreams {
		status.StaticUpstreams[i] = strings.TrimSpace(StripControlChars(status.StaticUpstreams[i]))
	}
	if status.Host != "" {
		if err := ValidateHostForMesh(status.Host, false); err != nil {
			return fmt.Errorf("心跳上报的主机地址无效: %w", err)
		}
	} else {
		status.Host = rec.Status.Host
	}
	if status.Port < 0 || status.Port > 65535 {
		return errors.New("心跳上报的端口无效")
	}
	if status.Port == 0 {
		status.Port = rec.Status.Port
	}
	if status.SNI != "" {
		if err := ValidateHostForMesh(status.SNI, false); err != nil {
			return fmt.Errorf("心跳上报的 SNI 无效: %w", err)
		}
	}

	// Strictly validate ExitEndpoints (reject loopback/private/metadata SSRF & malformed configs).
	if len(status.ExitEndpoints) > 8 {
		status.ExitEndpoints = status.ExitEndpoints[:8]
	}
	validEPs := make([]ExitEndpoint, 0, len(status.ExitEndpoints))
	for _, ep := range status.ExitEndpoints {
		if !CanProvideExit(rec.Role) {
			continue
		}
		if err := ValidateExitEndpoint(ep, false); err != nil {
			return fmt.Errorf("心跳上报的 ExitEndpoint 无效: %w", err)
		}
		validEPs = append(validEPs, ep)
	}
	status.ExitEndpoints = validEPs

	// Strictly bind PublishedRoutes to the authenticated node (prevent cross-node subscription poisoning).
	if rec.Role == RoleNone {
		status.PublishedRoutes = nil
	} else {
		if len(status.PublishedRoutes) > 128 {
			status.PublishedRoutes = status.PublishedRoutes[:128]
		}
		validRoutes := make([]PublishedRoute, 0, len(status.PublishedRoutes))
		for _, pr := range status.PublishedRoutes {
			if pr.EntryNodeID != "" && pr.EntryNodeID != rec.NodeID {
				return errors.New("拒绝跨节点伪造 PublishedRoute EntryNodeID")
			}
			if pr.EntryProtocol != ProtoVLESS && pr.EntryProtocol != ProtoHy2 {
				continue
			}
			if pr.ExitKind != "direct" && pr.ExitKind != "mesh" && pr.ExitKind != "static" {
				continue
			}
			if pr.Port < 1 || pr.Port > 65535 || ValidateHostForMesh(pr.Host, false) != nil {
				continue
			}
			if status.Host != "" && pr.Host != status.Host {
				return errors.New("拒绝上报与本节点地址不匹配的 PublishedRoute Host")
			}
			pr.EntryNodeID = rec.NodeID
			pr.EntryNodeName = rec.NodeName
			pr.EntryRole = rec.Role
			pr.DisplayName = StripControlChars(pr.DisplayName)
			if len(pr.DisplayName) > 128 {
				pr.DisplayName = pr.DisplayName[:128]
			}
			pr.UpstreamName = StripControlChars(pr.UpstreamName)
			pr.ExitNodeName = StripControlChars(pr.ExitNodeName)
			validRoutes = append(validRoutes, pr)
		}
		status.PublishedRoutes = validRoutes
	}
	return nil
}

func (s *ControlPlaneServer) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	certNodeID, leaf, errCode, errMsg := s.authenticateMTLS(r)
	if errCode != 0 {
		writeJSONError(w, errCode, errMsg)
		return
	}
	now := s.now()
	if !s.hbLimiter.Allow(certNodeID, now) {
		writeJSONError(w, http.StatusTooManyRequests, "心跳请求过于频繁，请稍后重试")
		return
	}
	var req HeartbeatRequest
	if code, err := decodeJSONBody(w, r, maxHeartbeatBodyBytes, &req); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	if req.Status.NodeID != "" && req.Status.NodeID != certNodeID {
		writeJSONError(w, http.StatusForbidden, "心跳上报的 NodeID 与 mTLS 证书身份不匹配")
		return
	}
	req.Status.NodeID = certNodeID
	req.Status.CertExpiresAt = leaf.NotAfter.UTC()

	s.mu.Lock()
	s.syncDiskChangesLocked()
	rec, ok := s.state.Nodes[certNodeID]
	if !ok {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "节点未在集群注册")
		return
	}

	previous := rec
	// Only allow setting Region once if control-plane record had no region yet.
	if rec.Region == "" && req.Status.Region != "" {
		if norm := NormalizeRegion(req.Status.Region); norm != "" {
			rec.Region = norm
		}
	}
	if err := sanitizeWorkerHeartbeatStatus(rec, &req.Status); err != nil {
		s.mu.Unlock()
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	req.Status.UpdatedAt = now

	prevLease := rec.LeaseState
	prevMetaChanged := nodeRoutingMetadataChanged(rec, req.Status)
	prevPubJSON, _ := json.Marshal(rec.Status.PublishedRoutes)
	nextPubJSON, _ := json.Marshal(req.Status.PublishedRoutes)
	pubRoutesChanged := !bytes.Equal(prevPubJSON, nextPubJSON)

	rec.LastHeartbeat = now
	rec.MissedHeartbeats = 0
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
		rec.OfflineSince = time.Time{}
		rec.DrainingSince = time.Time{}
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

	var compileErr error
	if needRecompile && s.spec != nil {
		prevSpecGen := s.state.SpecGen
		s.state.SpecGen++
		if compiled, err := s.compileLocked(); err == nil {
			s.compiled = compiled
		} else {
			s.state.SpecGen = prevSpecGen
			compileErr = err
		}
	} else if s.spec == nil && rec.LeaseState == LeaseReady {
		compileErr = s.ensureDefaultNodeSpecLocked(certNodeID)
	}
	if compileErr != nil {
		s.state.Nodes[certNodeID] = previous
		s.mu.Unlock()
		writeJSONError(w, http.StatusServiceUnavailable, "无法更新节点目标，请稍后重试")
		return
	}
	rec = s.state.Nodes[certNodeID]
	s.state.UpdatedAt = now
	saveErr := s.saveStateLocked()
	notifyChange := needRecompile || pubRoutesChanged || prevLease != rec.LeaseState
	var stateCopy ClusterState
	var compiledCopy CompiledCluster
	var cb func(ClusterState, CompiledCluster)
	if notifyChange && s.OnStateChanged != nil {
		stateCopy = s.cloneStateLocked()
		compiledCopy = s.compiled
		cb = s.OnStateChanged
	}
	desiredGen := s.state.SpecGen
	s.mu.Unlock()

	if saveErr != nil {
		writeJSONError(w, http.StatusInternalServerError, "持久化集群状态失败")
		return
	}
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
	certNodeID, _, errCode, errMsg := s.authenticateMTLS(r)
	if errCode != 0 {
		writeJSONError(w, errCode, errMsg)
		return
	}
	if !s.hbLimiter.Allow(certNodeID, s.now()) {
		writeJSONError(w, http.StatusTooManyRequests, "请求过于频繁，请稍后重试")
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
	certNodeID, leaf, errCode, errMsg := s.authenticateMTLS(r)
	if errCode != 0 {
		writeJSONError(w, errCode, errMsg)
		return
	}
	if !s.renewLimiter.Allow(certNodeID, s.now()) {
		writeJSONError(w, http.StatusTooManyRequests, "证书续签请求过于频繁，请稍后重试")
		return
	}
	var req RenewRequest
	if code, err := decodeJSONBody(w, r, maxRenewBodyBytes, &req); err != nil {
		writeJSONError(w, code, err.Error())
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
	currentCertPEM := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})))
	res, err := s.Issuer.IssueRenew(r.Context(), IssuerRenewRequest{
		NodeID:         certNodeID,
		NodeName:       rec.NodeName,
		Role:           rec.Role,
		CSRPEM:         req.CSRPEM,
		CurrentCertPEM: currentCertPEM,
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

func (s *ControlPlaneServer) revokedPeerIDsLocked() ([]string, error) {
	if s.RevokedPath == "" {
		return nil, nil
	}
	return revokedIDsFromFile(s.RevokedPath)
}

func RevokedIDs(dir string) ([]string, error) {
	return revokedIDsFromFile(filepath.Join(dir, "revoked.json"))
}

func revokedIDsFromFile(path string) ([]string, error) {
	store, err := LoadRevokedStore(path)
	if err != nil {
		return nil, fmt.Errorf("吊销列表读取失败，已停止生成并签署新配置：%w", err)
	}
	ids := make([]string, 0, len(store.Revoked))
	for _, r := range store.Revoked {
		if r.NodeID != "" {
			ids = append(ids, r.NodeID)
		}
	}
	slices.Sort(ids)
	return ids, nil
}

func (s *ControlPlaneServer) emitRevocationCompileAlert(err error) {
	if s.Events == nil || err == nil {
		return
	}
	_ = s.Events.Append(Event{
		Timestamp: s.now(),
		Level:     "error",
		Type:      "RevocationListError",
		Reason:    "revoked_list_unreadable",
		Message:   fmt.Sprintf("吊销表读取失败，已停止生成和签署新配置并保留最后一次有效配置：%s", SanitizeMessage(err.Error())),
	})
}

func (s *ControlPlaneServer) compileLocked() (CompiledCluster, error) {
	if s.spec == nil {
		return CompiledCluster{}, nil
	}
	revokedIDs, err := s.revokedPeerIDsLocked()
	if err != nil {
		s.emitRevocationCompileAlert(err)
		return CompiledCluster{}, err
	}
	compiled, err := CompileState(*s.spec, s.state, revokedIDs, s.state.SpecGen)
	if err != nil {
		return CompiledCluster{}, err
	}
	if err := s.signTargetsLocked(compiled.NodeSpecs); err != nil {
		return CompiledCluster{}, err
	}
	for id, ns := range compiled.NodeSpecs {
		rec := s.state.Nodes[id]
		rec.DesiredSpec = ns
		s.state.Nodes[id] = rec
	}
	return compiled, nil
}

func (s *ControlPlaneServer) ensureDefaultNodeSpecLocked(nodeID string) error {
	rec, ok := s.state.Nodes[nodeID]
	if !ok {
		return nil
	}
	revokedIDs, err := s.revokedPeerIDsLocked()
	if err != nil {
		s.emitRevocationCompileAlert(err)
		return err
	}
	ns := DefaultNodeSpec(s.state, rec, revokedIDs)
	if s.remoteSigner != nil && rec.DesiredSpec.DesiredHash == ns.DesiredHash && rec.DesiredSpec.DesiredGen == ns.DesiredGen &&
		VerifyNodeSpecSignature(rec.DesiredSpec, s.signingCA, time.Now()) == nil {
		return nil
	}
	targets := map[string]NodeSpec{nodeID: ns}
	if err := s.signTargetsLocked(targets); err != nil {
		return err
	}
	rec.DesiredSpec = targets[nodeID]
	s.state.Nodes[nodeID] = rec
	return nil
}

func DefaultNodeSpec(st ClusterState, rec ClusterNodeRecord, revokedIDs []string) NodeSpec {
	cps := slices.Clone(st.ControlPlanes)
	if !rec.IsControlPlane {
		for i := range cps {
			cps[i].ControlPort = 0
		}
	}
	active := rec.LeaseState == LeaseReady || rec.LeaseState == LeaseSuspect
	allowDirect := active && rec.Role != RoleNone
	directPolicy := ""
	if allowDirect {
		directPolicy = "allow"
	}
	ns := NodeSpec{
		ClusterID:      st.ClusterID,
		NodeID:         rec.NodeID,
		NodeName:       rec.NodeName,
		Role:           rec.Role,
		DesiredGen:     st.SpecGen,
		ControlPlanes:  cps,
		Maintenance:    DefaultMaintenanceConfig(),
		AllowDirect:    allowDirect,
		DirectPolicy:   directPolicy,
		NoProxy:        !active || rec.Role == RoleNone,
		ExposeExit:     active && CanProvideExit(rec.Role),
		ExposeHy2Exit:  false,
		RevokedPeerIDs: revokedIDs,
	}
	ns.DesiredHash = ns.ComputeHash()
	return ns
}

func (s *ControlPlaneServer) lockStateFile() (func(), error) {
	if s.StatePath == "" {
		return func() {}, nil
	}
	return LockFile(s.StatePath+".lock", 0600)
}

func (s *ControlPlaneServer) saveStateLocked() error {
	if s.StatePath == "" {
		return nil
	}
	unlock, err := s.lockStateFile()
	if err != nil {
		return err
	}
	defer unlock()
	return s.saveStateLockedNoFlock()
}

func (s *ControlPlaneServer) saveStateLockedNoFlock() error {
	if s.StatePath == "" {
		return nil
	}
	if err := WriteFileAtomic(s.StatePath, MarshalPrettyJSON(s.state), 0600); err != nil {
		return err
	}
	if info, err := os.Lstat(s.StatePath); err == nil {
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

func decodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) (int, error) {
	if maxBytes <= 0 {
		maxBytes = maxHeartbeatBodyBytes
	}
	limited := http.MaxBytesReader(w, r.Body, maxBytes)
	raw, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge, errors.New("请求体超过允许大小上限")
		}
		return http.StatusBadRequest, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		return http.StatusBadRequest, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return http.StatusBadRequest, errors.New("请求 JSON 包含多余内容")
	}
	return 0, nil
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
	var revokedPath string
	if srv != nil {
		revokedPath = srv.RevokedPath
	}
	var tlsCfg *tls.Config
	var err error
	if srv != nil && srv.remoteSigner != nil {
		tlsCfg, err = srv.remoteSigner.serverTLS(ctx, caCertPEM, revokedPath)
	} else {
		tlsCfg, err = ServerTLSConfigWithRevocation(serverCertPEM, serverKeyPEM, caCertPEM, revokedPath)
	}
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
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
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
