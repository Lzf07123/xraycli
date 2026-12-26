package mesh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	vlessFlow  = "xtls-rprx-vision"
	mlkemParam = "support-x25519mlkem768"
)

// AggregatedSubscription is the deduplicated, deterministically sorted slice
// rendered for a single external Sub-Store subscription or local cluster export.
type AggregatedSubscription struct {
	Name          string           `json:"name"`
	Backend       string           `json:"backend"`
	TargetKind    string           `json:"target_kind"`
	Format        string           `json:"format"`
	Enabled       bool             `json:"enabled"`
	EmptyGuard    bool             `json:"empty_guard"`
	Routes        []PublishedRoute `json:"routes"`
	Content       []byte           `json:"-"`
	SubRevision   string           `json:"sub_revision"`
	DesiredCount  int              `json:"desired_count"`
	MissingRoutes []string         `json:"missing_routes,omitempty"`
}

func roleOrder(role string) int {
	switch role {
	case RoleEntry:
		return 0
	case RoleRelay:
		return 1
	case RoleExit:
		return 2
	default:
		return 3
	}
}

func protoOrder(proto string) int {
	switch proto {
	case ProtoVLESS:
		return 0
	case ProtoHy2:
		return 1
	case ProtoSocks:
		return 2
	case ProtoHTTP:
		return 3
	case "direct":
		return 4
	default:
		return 5
	}
}

// AggregateSubscription implements Publish-After-Verify gating, two-layer
// natural deduplication (semantic key + connection fingerprint), display name
// disambiguation, deterministic sorting, and per-subscription fingerprinting.
func AggregateSubscription(csub CompiledSubscription, records []ClusterNodeRecord) (AggregatedSubscription, error) {
	emptyGuard := csub.Spec.EmptyGuard == nil || *csub.Spec.EmptyGuard
	agg := AggregatedSubscription{
		Name:         csub.Spec.Name,
		Backend:      csub.Spec.Backend,
		TargetKind:   csub.Spec.TargetKind,
		Format:       csub.Spec.Format,
		Enabled:      csub.Spec.IsEnabled(),
		EmptyGuard:   emptyGuard,
		DesiredCount: len(csub.DesiredRoutes),
	}
	if !agg.Enabled {
		return agg, nil
	}

	// Collect ONLY verified published routes from active (Ready/Suspect) nodes,
	// sorted deterministically by NodeID and strictly bound to rec.NodeID.
	sortedRecs := slices.Clone(records)
	slices.SortFunc(sortedRecs, func(a, b ClusterNodeRecord) int {
		return strings.Compare(a.NodeID, b.NodeID)
	})
	bySemantic := make(map[SemanticRouteKey]PublishedRoute)
	byStatic := make(map[string]PublishedRoute) // entryNodeID|entryProto|staticName
	for _, rec := range sortedRecs {
		if rec.Role == RoleNone || (rec.LeaseState != LeaseReady && rec.LeaseState != LeaseSuspect) {
			continue
		}
		for _, pr := range rec.Status.PublishedRoutes {
			if pr.Host == "" || pr.Port <= 0 || pr.Port > 65535 {
				continue
			}
			// Never allow one node to publish or overwrite another node's routes.
			if pr.EntryNodeID != rec.NodeID {
				continue
			}
			pr.EntryNodeName = rec.NodeName
			pr.EntryRole = rec.Role
			bySemantic[pr.SemanticKey()] = pr
			if pr.ExitKind == "static" {
				byStatic[pr.EntryNodeID+"|"+pr.EntryProtocol+"|"+pr.ExitKey] = pr
			}
		}
	}

	// Match desired routes against verified published routes with Layer 1 & Layer 2 dedup.
	seenSemantic := make(map[SemanticRouteKey]bool)
	seenConn := make(map[string]bool)
	var routes []PublishedRoute
	for _, want := range csub.DesiredRoutes {
		var pr PublishedRoute
		var ok bool
		if want.IncludesStatic {
			pr, ok = byStatic[want.Key.EntryNodeID+"|"+want.Key.EntryProtocol+"|"+want.Key.ExitKey]
		} else {
			pr, ok = bySemantic[want.Key]
		}
		if !ok {
			agg.MissingRoutes = append(agg.MissingRoutes, want.Label)
			continue
		}
		semKey := pr.SemanticKey()
		if seenSemantic[semKey] {
			continue
		}
		connKey := pr.ConnectionFingerprint()
		if seenConn[connKey] {
			continue
		}
		seenSemantic[semKey] = true
		seenConn[connKey] = true
		routes = append(routes, pr)
	}

	// Deterministic global ordering: role -> NodeName -> upstream (then direct) -> protocol.
	SortPublishedRoutes(routes)

	// Disambiguate any remaining DisplayName collisions across distinct physical links.
	DisambiguateDisplayNames(routes)

	if csub.Spec.MaxRoutes > 0 && len(routes) > csub.Spec.MaxRoutes {
		routes = routes[:csub.Spec.MaxRoutes]
	}
	agg.Routes = routes

	content, err := RenderPublishedRoutes(agg.Format, routes)
	if err != nil {
		return AggregatedSubscription{}, err
	}
	agg.Content = content
	sum := sha256.Sum256(append([]byte(agg.Format+"\n"), content...))
	agg.SubRevision = fmt.Sprintf("%x", sum)
	return agg, nil
}

// SortPublishedRoutes sorts routes by role -> NodeName -> upstream name -> direct -> protocol.
func SortPublishedRoutes(routes []PublishedRoute) {
	slices.SortFunc(routes, func(a, b PublishedRoute) int {
		if ra, rb := roleOrder(a.EntryRole), roleOrder(b.EntryRole); ra != rb {
			return ra - rb
		}
		if c := strings.Compare(a.EntryNodeName, b.EntryNodeName); c != 0 {
			return c
		}
		aDirect := a.ExitKind == "direct"
		bDirect := b.ExitKind == "direct"
		if aDirect != bDirect {
			if !aDirect {
				return -1 // Relays first, then direct.
			}
			return 1
		}
		if c := strings.Compare(a.UpstreamName, b.UpstreamName); c != 0 {
			return c
		}
		if pa, pb := protoOrder(a.EntryProtocol), protoOrder(b.EntryProtocol); pa != pb {
			return pa - pb
		}
		if xa, xb := protoOrder(a.ExitProtocol), protoOrder(b.ExitProtocol); xa != xb {
			return xa - xb
		}
		return strings.Compare(a.EntryNodeID, b.EntryNodeID)
	})
}

// DisambiguateDisplayNames appends "-<EntryNodeID[:4]>" deterministically if
// two distinct physical routes share the exact same DisplayName.
func DisambiguateDisplayNames(routes []PublishedRoute) {
	counts := make(map[string][]int)
	for i, r := range routes {
		counts[r.DisplayName] = append(counts[r.DisplayName], i)
	}
	for _, idxs := range counts {
		if len(idxs) <= 1 {
			continue
		}
		// Order colliding indices by EntryNodeID ascending so the earliest stays untouched.
		slices.SortFunc(idxs, func(i, j int) int {
			return strings.Compare(routes[i].EntryNodeID, routes[j].EntryNodeID)
		})
		used := map[string]bool{routes[idxs[0]].DisplayName: true}
		for _, idx := range idxs[1:] {
			prefix := routes[idx].EntryNodeID
			if len(prefix) > 4 {
				prefix = prefix[:4]
			}
			cand := routes[idx].DisplayName + "-" + prefix
			for used[cand] {
				cand += "x"
			}
			routes[idx].DisplayName = cand
			used[cand] = true
		}
	}
}

// RenderPublishedRoutes formats deduplicated PublishedRoutes into any supported
// xrayctl export format (universal, uri, stash, shadowrocket, substore, substore-jsonl).
func RenderPublishedRoutes(format string, routes []PublishedRoute) ([]byte, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	switch format {
	case "uri", "stash", "shadowrocket":
		var b strings.Builder
		mlkem := format != "shadowrocket"
		for _, r := range routes {
			if r.EntryProtocol == ProtoHy2 {
				if r.Pin != "" && format != "uri" {
					return nil, fmt.Errorf("格式 %q 无法保留自签 Hy2 线路 %s 的 pinSHA256，请使用 uri", format, r.DisplayName)
				}
				b.WriteString(formatHy2URI(r))
			} else {
				b.WriteString(formatVLESSURI(r, mlkem))
			}
		}
		return []byte(b.String()), nil

	case "universal", "substore", "substore-jsonl":
		var proxies []map[string]any
		for _, r := range routes {
			if r.EntryProtocol == ProtoHy2 {
				if r.Pin != "" {
					return nil, fmt.Errorf("格式 %q 无法保留自签 Hy2 线路 %s 的 pinSHA256，请使用 uri", format, r.DisplayName)
				}
				proxies = append(proxies, map[string]any{
					"name":             r.DisplayName,
					"type":             "hysteria2",
					"server":           r.Host,
					"port":             r.Port,
					"password":         r.Auth,
					"sni":              r.SNI,
					"alpn":             []string{"h3"},
					"skip-cert-verify": false,
					"udp":              true,
				})
				continue
			}
			proxy := map[string]any{
				"name":               r.DisplayName,
				"type":               "vless",
				"server":             r.Host,
				"port":               r.Port,
				"uuid":               r.UUID,
				"flow":               vlessFlow,
				"network":            "tcp",
				"udp":                true,
				"packet-encoding":    "xudp",
				"tls":                true,
				"sni":                r.SNI,
				"client-fingerprint": "chrome",
				"skip-cert-verify":   false,
				"reality-opts":       map[string]any{"public-key": r.PublicKey, "short-id": r.ShortID, mlkemParam: true},
			}
			if format == "universal" {
				proxy["_xrayctl"] = true
				proxies = append(proxies, proxy)
				continue
			}
			// Legacy dual-entry format after logical route deduplication.
			sr := make(map[string]any, len(proxy)+1)
			for k, v := range proxy {
				sr[k] = v
			}
			proxy["supported"] = map[string]any{"ShadowRocket": false, "Shadowrocket": false, "shadowrocket": false}
			sr["supported"] = map[string]any{"Stash": false, "stash": false}
			sr["reality-opts"] = map[string]any{"public-key": r.PublicKey, "short-id": r.ShortID}
			proxies = append(proxies, proxy, sr)
		}
		if format == "substore" {
			return MarshalPrettyJSON(map[string]any{"proxies": proxies}), nil
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		for _, p := range proxies {
			if err := enc.Encode(p); err != nil {
				return nil, err
			}
		}
		return buf.Bytes(), nil

	default:
		return nil, fmt.Errorf("不支持的订阅格式 %q", format)
	}
}

func formatVLESSURI(r PublishedRoute, mlkem bool) string {
	params := url.Values{
		"security":   {"reality"},
		"encryption": {"none"},
		"type":       {"tcp"},
		"flow":       {vlessFlow},
		"sni":        {r.SNI},
		"fp":         {"chrome"},
		"pbk":        {r.PublicKey},
		"sid":        {r.ShortID},
	}
	if mlkem {
		params.Set(mlkemParam, "true")
	}
	u := url.URL{
		Scheme:   "vless",
		User:     url.User(r.UUID),
		Host:     net.JoinHostPort(r.Host, strconv.Itoa(r.Port)),
		RawQuery: params.Encode(),
		Fragment: r.DisplayName,
	}
	return u.String() + "\n"
}

func formatHy2URI(r PublishedRoute) string {
	q := url.Values{"sni": {r.SNI}}
	if r.Pin != "" {
		// Emit pinSHA256 WITHOUT insecure=1 so non-pinning clients/converters
		// cannot silently downgrade TLS verification to skip-cert-verify.
		q.Set("pinSHA256", r.Pin)
	}
	u := url.URL{
		Scheme:   "hysteria2",
		User:     url.User(r.Auth),
		Host:     net.JoinHostPort(r.Host, strconv.Itoa(r.Port)),
		Path:     "/",
		RawQuery: q.Encode(),
		Fragment: r.DisplayName,
	}
	return u.String() + "\n"
}

// --- Local subscription snapshot & push metadata persistence ---

func SubscriptionExt(format string) string {
	switch strings.ToLower(format) {
	case "universal", "substore-jsonl":
		return "jsonl"
	case "substore":
		return "json"
	default:
		return "txt"
	}
}

func SaveSubscriptionSnapshot(meshDir string, agg AggregatedSubscription) (string, error) {
	subDir := filepath.Join(meshDir, "subscriptions")
	if err := os.MkdirAll(subDir, 0700); err != nil {
		return "", err
	}
	path := filepath.Join(subDir, agg.Name+"."+SubscriptionExt(agg.Format))
	if err := WriteFileAtomic(path, agg.Content, 0600); err != nil {
		return "", err
	}
	return path, nil
}

// SubStoreCredentialsPath resolves the effective Sub-Store credentials path
// from meshDir and ClusterSpec.SubStore, plus whether an explicit non-default
// credentialsFile was declared in ClusterSpec.
func SubStoreCredentialsPath(meshDir string, cfg SubStoreConfig) (path string, explicit bool) {
	credsPath := strings.TrimSpace(cfg.CredentialsFile)
	explicit = credsPath != "" && credsPath != DefaultCredsFile
	if credsPath == "" || credsPath == DefaultCredsFile {
		return filepath.Join(meshDir, "substore.secret.yaml"), false
	}
	return credsPath, true
}

// IsRemoteSubStoreConfigured determines from effective cluster configuration
// (ClusterSpec.SubStore and credentials file presence), independent of
// subscriptions/meta.json, whether enabled subscriptions require external
// Sub-Store publishing (SEC-07).
func IsRemoteSubStoreConfigured(meshDir string, cfg SubStoreConfig) bool {
	credsPath, explicit := SubStoreCredentialsPath(meshDir, cfg)
	if explicit {
		return true
	}
	if strings.TrimSpace(meshDir) == "" {
		return false
	}
	_, err := os.Lstat(credsPath)
	return err == nil || !os.IsNotExist(err)
}

func LoadSubPushMetaMap(meshDir string) (map[string]SubPushMeta, error) {
	path := filepath.Join(meshDir, "subscriptions", "meta.json")
	data, err := ReadFileSafe(path, MaxMeshStateFileSize)
	if os.IsNotExist(err) {
		return map[string]SubPushMeta{}, nil
	}
	if err != nil {
		return nil, err
	}
	var m map[string]SubPushMeta
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	if m == nil {
		m = map[string]SubPushMeta{}
	}
	return m, nil
}

// LoadCurrentSubPushMeta checks the destination at read time. Never persist
// this view: only a verified push may update the historical target.
func LoadCurrentSubPushMeta(dir string, compiled CompiledCluster) (map[string]SubPushMeta, error) {
	meta, err := LoadSubPushMetaMap(dir)
	if err != nil || len(meta) == 0 {
		return meta, err
	}
	var creds SubStoreCredentials
	loaded := false
	for name, m := range meta {
		if m.State != SubStateVerified {
			continue
		}
		sub, ok := compiled.Subscriptions[name]
		if !ok || !sub.Spec.IsEnabled() {
			m.State = SubStateDisabled
			meta[name] = m
			continue
		}
		if !loaded {
			path, _ := SubStoreCredentialsPath(dir, compiled.SubStore)
			raw, readErr := ReadPrivateFileSafe(path, MaxClusterYAMLSize)
			if readErr == nil {
				// Only compute an opaque fingerprint here, never issue a request.
				creds, readErr = ParseSubStoreCredentials(raw)
			}
			if readErr != nil {
				creds = SubStoreCredentials{}
			}
			loaded = true
		}
		backend, found := creds.Backends[sub.Spec.Backend]
		if !found {
			m.State, m.TargetID = SubStateFailed, ""
			m.LastError = "无法确认当前 Sub-Store 后端，请检查凭据文件和订阅配置"
		} else {
			target := ComputeSubTargetID(sub.Spec.Backend, sub.Spec.TargetKind, name, backend)
			if m.TargetID != target || m.LastPushedTargetID != target {
				m.State, m.TargetID = SubStatePending, target
			}
		}
		meta[name] = m
	}
	return meta, nil
}

func SaveSubPushMetaMap(meshDir string, m map[string]SubPushMeta) error {
	subDir := filepath.Join(meshDir, "subscriptions")
	if err := os.MkdirAll(subDir, 0700); err != nil {
		return err
	}
	return WriteFileAtomic(filepath.Join(subDir, "meta.json"), MarshalPrettyJSON(m), 0600)
}

// UpdateSubPushMetaMap executes fn under an exclusive cross-process lock on subscriptions/meta.json.lock.
func UpdateSubPushMetaMap(meshDir string, fn func(map[string]SubPushMeta) error) error {
	subDir := filepath.Join(meshDir, "subscriptions")
	if err := os.MkdirAll(subDir, 0700); err != nil {
		return err
	}
	unlock, err := LockFile(filepath.Join(subDir, "meta.json.lock"), 0600)
	if err != nil {
		return err
	}
	defer unlock()
	m, err := LoadSubPushMetaMap(meshDir)
	if err != nil {
		return err
	}
	if err := fn(m); err != nil {
		return err
	}
	return SaveSubPushMetaMap(meshDir, m)
}

// --- External Sub-Store Lossless GET -> Merge -> PATCH Client ---

type SubStoreInspectResult struct {
	Subscription       string                     `json:"subscription"`
	TargetKind         string                     `json:"target_kind"`
	Source             string                     `json:"source,omitempty"`
	FileType           string                     `json:"file_type,omitempty"`
	SourceType         string                     `json:"source_type,omitempty"`
	ContentBytes       int                        `json:"content_bytes"`
	ContentLines       int                        `json:"content_lines"`
	ProcessCount       int                        `json:"process_count"`
	HasUniversalScript bool                       `json:"has_universal_script"`
	RawData            map[string]json.RawMessage `json:"-"`
}

type SubStoreClient struct {
	HTTPClient           *http.Client
	AllowInsecureForTest bool // Only for loopback httptest servers in unit tests.
}

func isAllowedSubStoreIP(ip netip.Addr) bool {
	return IsPublicMeshIP(ip)
}

func subStoreSecretList(backend SubStoreBackend) []string {
	secrets := make([]string, 0, len(backend.Headers)+2)
	if backend.BackendURL != "" {
		secrets = append(secrets, backend.BackendURL)
		if norm := normalizeSubStoreBaseURL(backend.BackendURL); norm != "" && norm != backend.BackendURL {
			secrets = append(secrets, norm)
		}
	}
	for _, v := range backend.Headers {
		if len(v) >= 6 {
			secrets = append(secrets, v)
		}
	}
	return secrets
}

// SanitizeSubStoreError strips secret URLs (including Go *url.Error.URL) and
// custom backend auth headers before returning or persisting any Sub-Store error.
func SanitizeSubStoreError(err error, backend SubStoreBackend) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		msg := SanitizeMessage(ue.Err.Error(), subStoreSecretList(backend)...)
		if ue.Op != "" {
			return fmt.Errorf("%s 请求失败: %s", ue.Op, msg)
		}
		return errors.New(msg)
	}
	return errors.New(SanitizeMessage(err.Error(), subStoreSecretList(backend)...))
}

func (c *SubStoreClient) httpClient(timeout time.Duration) *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialer := &net.Dialer{Timeout: min(timeout, 10*time.Second), KeepAlive: 30 * time.Second}
	allowInsecure := c != nil && c.AllowInsecureForTest
	tr := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          4,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if allowInsecure {
				return dialer.DialContext(ctx, network, addr)
			}
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, errors.New("DNS 未返回有效地址")
			}
			var allowed []netip.Addr
			for _, ip := range ips {
				if !isAllowedSubStoreIP(ip) {
					return nil, fmt.Errorf("拒绝连接非公网/内网地址 %s", ip.String())
				}
				allowed = append(allowed, ip)
			}
			var lastErr error
			for _, ip := range allowed {
				conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dErr == nil {
					return conn, nil
				}
				lastErr = dErr
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("外部 Sub-Store 拒绝跟随重定向（请检查 backendUrl 路径与协议配置）")
		},
	}
}

func (c *SubStoreClient) validateEndpointScheme(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return errors.New("外部 Sub-Store 地址无效")
	}
	if u.Scheme != "https" && !(c != nil && c.AllowInsecureForTest && u.Scheme == "http") {
		return errors.New("外部 Sub-Store 地址必须使用 https://")
	}
	return nil
}

func applySubStoreHeaders(req *http.Request, headers map[string]string, isPatch bool) {
	// Apply validated custom headers first so protocol headers cannot be clobbered.
	for k, v := range headers {
		if !headerNamePat.MatchString(k) || reservedSubStore[strings.ToLower(k)] {
			continue
		}
		req.Header.Set(k, v)
	}
	if isPatch {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "xrayctl")
}

func normalizeSubStoreBaseURL(raw string) string {
	base := strings.TrimRight(strings.TrimSpace(raw), "/")
	for _, marker := range []string{
		"/api/wholeFile/", "/api/wholeFiles",
		"/api/file/", "/api/files",
		"/api/sub/", "/api/subs",
		"/api/wholeFile", "/api/file", "/api/sub",
	} {
		if idx := strings.Index(base, marker); idx >= 0 {
			return strings.TrimRight(base[:idx], "/")
		}
	}
	if strings.HasSuffix(base, "/api") {
		return strings.TrimRight(strings.TrimSuffix(base, "/api"), "/")
	}
	return base
}

func subStoreInspectEndpoint(backend SubStoreBackend, targetKind, name string) string {
	base := normalizeSubStoreBaseURL(backend.BackendURL)
	if targetKind == "file" {
		// In Sub-Store, GET /api/file/:name downloads rendered plain text;
		// GET /api/wholeFile/:name returns the JSON metadata object.
		return base + "/api/wholeFile/" + url.PathEscape(name)
	}
	return base + "/api/sub/" + url.PathEscape(name)
}

func subStoreListEndpoint(backend SubStoreBackend, targetKind string) string {
	base := normalizeSubStoreBaseURL(backend.BackendURL)
	if targetKind == "file" {
		return base + "/api/wholeFiles"
	}
	return base + "/api/subs"
}

func subStorePatchEndpoint(backend SubStoreBackend, targetKind, name string) string {
	base := normalizeSubStoreBaseURL(backend.BackendURL)
	segment := "sub"
	if targetKind == "file" {
		segment = "file"
	}
	return base + "/api/" + segment + "/" + url.PathEscape(name)
}

type subStoreErrorDetail struct {
	Code    string `json:"code,omitempty"`
	Type    string `json:"type,omitempty"`
	Message string `json:"message,omitempty"`
	Details string `json:"details,omitempty"`
}

type subStoreEnvelope struct {
	Status  string               `json:"status"`
	Data    json.RawMessage      `json:"data"`
	Message string               `json:"message,omitempty"`
	Error   *subStoreErrorDetail `json:"error,omitempty"`
}

func (e subStoreEnvelope) errorDetail() string {
	var raw string
	if e.Error != nil {
		if msg := strings.TrimSpace(e.Error.Message); msg != "" {
			if code := strings.TrimSpace(e.Error.Code); code != "" {
				raw = code + ": " + msg
			} else {
				raw = msg
			}
		} else if code := strings.TrimSpace(e.Error.Code); code != "" {
			raw = code
		}
	}
	if raw == "" {
		raw = strings.TrimSpace(e.Message)
	}
	clean := StripControlChars(raw)
	runes := []rune(clean)
	if len(runes) > 256 {
		clean = string(runes[:256]) + "..."
	}
	return clean
}

func looksLikeHTML(trimmed []byte) bool {
	head := bytes.ToLower(trimmed[:min(len(trimmed), 512)])
	return bytes.HasPrefix(head, []byte("<!doctype html")) ||
		bytes.HasPrefix(head, []byte("<html")) ||
		bytes.Contains(head, []byte("<html"))
}

func looksLikeRawSubStoreObject(trimmed []byte) bool {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil || raw == nil {
		return false
	}
	if _, hasName := raw["name"]; !hasName {
		return false
	}
	for _, k := range []string{"source", "content", "type", "process", "url", "sourceType"} {
		if _, ok := raw[k]; ok {
			return true
		}
	}
	return false
}

// decodeSubStoreResponse parses Sub-Store JSON responses resiliently:
//   - Guards against frontend SPA HTML 200 responses.
//   - Recognizes valid Sub-Store JSON envelopes even when a proxy or Sub-Store
//     runtime sends Content-Type: text/plain (or duplicate Content-Type headers).
//   - Extracts structured Sub-Store error objects ({status:"failed", error:{...}}).
func decodeSubStoreResponse(resp *http.Response, body []byte, op string) (subStoreEnvelope, error) {
	ct := strings.ToLower(strings.TrimSpace(strings.Join(resp.Header.Values("Content-Type"), ", ")))
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(body, []byte{0xef, 0xbb, 0xbf}))

	// Try JSON parsing first whenever the body starts with '{', regardless of
	// whether a reverse proxy / Sub-Store default header sent text/plain.
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var env subStoreEnvelope
		if err := json.Unmarshal(trimmed, &env); err == nil {
			if env.Status == "success" {
				if resp.StatusCode < 200 || resp.StatusCode >= 300 {
					return subStoreEnvelope{}, fmt.Errorf("外部 Sub-Store %s 返回异常状态码 HTTP %d", op, resp.StatusCode)
				}
				return env, nil
			}
			if env.Status != "" {
				if detail := env.errorDetail(); detail != "" {
					return subStoreEnvelope{}, fmt.Errorf("外部 Sub-Store %s 返回 status=%q（HTTP %d: %s）", op, env.Status, resp.StatusCode, detail)
				}
				return subStoreEnvelope{}, fmt.Errorf("外部 Sub-Store %s 返回 status=%q（HTTP %d）", op, env.Status, resp.StatusCode)
			}
			if resp.StatusCode >= 200 && resp.StatusCode < 300 && looksLikeRawSubStoreObject(trimmed) {
				return subStoreEnvelope{Status: "success", Data: trimmed}, nil
			}
			return subStoreEnvelope{}, fmt.Errorf("外部 Sub-Store %s 返回的 JSON 缺少 status 字段（HTTP %d）", op, resp.StatusCode)
		}
	}

	if strings.Contains(ct, "text/html") || looksLikeHTML(trimmed) {
		return subStoreEnvelope{}, fmt.Errorf("外部 Sub-Store 返回了 HTML 页面而非 JSON（HTTP %d），请求可能落到了前端 SPA，请核对 backendUrl 中的安全路径前缀 SUB_STORE_FRONTEND_BACKEND_PATH", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return subStoreEnvelope{}, fmt.Errorf("外部 Sub-Store %s 返回错误状态码 HTTP %d（Content-Type: %s）", op, resp.StatusCode, ct)
	}
	return subStoreEnvelope{}, fmt.Errorf("外部 Sub-Store %s 返回了非 JSON 响应（HTTP %d, Content-Type: %s），请确认 backendUrl 为后端 API 根路径且 targetKind（sub/file）与 Sub-Store 资源类型匹配", op, resp.StatusCode, ct)
}

func (c *SubStoreClient) doGetRaw(ctx context.Context, backend SubStoreBackend, endpoint string) (*http.Response, []byte, error) {
	if err := c.validateEndpointScheme(endpoint); err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, nil, SanitizeSubStoreError(err, backend)
	}
	applySubStoreHeaders(req, backend.Headers, false)
	client := c.httpClient(backend.Timeout.Duration)
	if tr, ok := client.Transport.(*http.Transport); ok && (c == nil || c.HTTPClient == nil) {
		defer tr.CloseIdleConnections()
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("连接外部 Sub-Store 失败（请检查网络与地址配置），%w", SanitizeSubStoreError(err, backend))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxMeshStateFileSize+1))
	if err != nil {
		return nil, nil, SanitizeSubStoreError(err, backend)
	}
	if int64(len(body)) > MaxMeshStateFileSize {
		return nil, nil, fmt.Errorf("外部 Sub-Store 响应超过大小上限 (%d 字节)", MaxMeshStateFileSize)
	}
	return resp, body, nil
}

func (c *SubStoreClient) findInList(ctx context.Context, backend SubStoreBackend, targetKind, name string) (map[string]json.RawMessage, bool, error) {
	endpoint := subStoreListEndpoint(backend, targetKind)
	resp, body, err := c.doGetRaw(ctx, backend, endpoint)
	if err != nil {
		return nil, false, err
	}
	env, err := decodeSubStoreResponse(resp, body, "GET")
	if err != nil {
		return nil, false, err
	}
	var items []map[string]json.RawMessage
	if err := json.Unmarshal(env.Data, &items); err != nil {
		return nil, false, fmt.Errorf("外部 Sub-Store 列表返回的 data 不是有效 JSON 数组")
	}
	for _, item := range items {
		rawName, ok := item["name"]
		if !ok {
			continue
		}
		var itemName string
		if json.Unmarshal(rawName, &itemName) == nil && itemName == name {
			return item, true, nil
		}
	}
	return nil, false, nil
}

// Inspect performs a read-only GET against external Sub-Store, verifies the
// response envelope (guarding against SPA HTML 200 responses while tolerating
// valid JSON returned with non-standard Content-Type headers), checks
// source=="local", and parses data into map[string]json.RawMessage for lossless patching.
func (c *SubStoreClient) Inspect(ctx context.Context, backend SubStoreBackend, targetKind, name string) (SubStoreInspectResult, error) {
	endpoint := subStoreInspectEndpoint(backend, targetKind, name)
	resp, body, err := c.doGetRaw(ctx, backend, endpoint)
	if err != nil {
		return SubStoreInspectResult{}, err
	}

	var rawMap map[string]json.RawMessage
	env, envErr := decodeSubStoreResponse(resp, body, "GET")
	if envErr == nil {
		if err := json.Unmarshal(env.Data, &rawMap); err != nil || rawMap == nil {
			return SubStoreInspectResult{}, fmt.Errorf("外部 Sub-Store 返回的 data 不是有效 JSON 对象")
		}
	} else {
		// Fallback to list endpoint (/api/subs or /api/wholeFiles) when single-item
		// GET hits a non-JSON 200 (e.g. legacy route), 404, or Sub-Store's missing-sub
		// HTTP 500 bug, unless the response was clearly an SPA HTML page.
		if strings.Contains(envErr.Error(), "HTML 页面") {
			return SubStoreInspectResult{}, envErr
		}
		foundItem, found, listErr := c.findInList(ctx, backend, targetKind, name)
		if listErr != nil {
			// If targetKind=="file" and wholeFile/wholeFiles aren't implemented on a mock/older server,
			// try GET /api/file/:name strictly if it returns a JSON object.
			if targetKind == "file" {
				legacyResp, legacyBody, lErr := c.doGetRaw(ctx, backend, subStorePatchEndpoint(backend, targetKind, name))
				if lErr == nil {
					if lEnv, lDecErr := decodeSubStoreResponse(legacyResp, legacyBody, "GET"); lDecErr == nil {
						if json.Unmarshal(lEnv.Data, &rawMap) == nil && rawMap != nil {
							envErr = nil
						}
					}
				}
			}
			if envErr != nil {
				return SubStoreInspectResult{}, envErr
			}
		} else if !found {
			kindLabel, otherKind, otherLabel := "订阅", "file", "文件"
			if targetKind == "file" {
				kindLabel, otherKind, otherLabel = "文件", "sub", "订阅"
			}
			if _, foundOther, oErr := c.findInList(ctx, backend, otherKind, name); oErr == nil && foundOther {
				return SubStoreInspectResult{}, fmt.Errorf("外部 Sub-Store 中不存在%s %q，但检测到同名的%s，请在 cluster.yaml 中设置 targetKind: %s", kindLabel, name, otherLabel, otherKind)
			}
			return SubStoreInspectResult{}, fmt.Errorf("外部 Sub-Store 中不存在%s %q（请先在 Sub-Store 创建同名的本地%s，或核对 targetKind=%s）", kindLabel, name, kindLabel, targetKind)
		} else {
			rawMap = foundItem
		}
	}

	res := SubStoreInspectResult{
		Subscription: name,
		TargetKind:   targetKind,
		RawData:      rawMap,
	}
	if rawSrc, ok := rawMap["source"]; ok {
		var src string
		if json.Unmarshal(rawSrc, &src) == nil {
			res.Source = strings.TrimSpace(src)
		}
	}
	if rawType, ok := rawMap["type"]; ok {
		var ft string
		if json.Unmarshal(rawType, &ft) == nil {
			res.FileType = strings.TrimSpace(ft)
		}
	}
	if rawSrcType, ok := rawMap["sourceType"]; ok {
		var st string
		if json.Unmarshal(rawSrcType, &st) == nil {
			res.SourceType = strings.TrimSpace(st)
		}
	}
	if rawContent, ok := rawMap["content"]; ok {
		var contentStr string
		if json.Unmarshal(rawContent, &contentStr) == nil {
			res.ContentBytes = len(contentStr)
			for _, line := range strings.Split(contentStr, "\n") {
				if strings.TrimSpace(line) != "" {
					res.ContentLines++
				}
			}
		}
	}
	if targetKind == "file" {
		if res.FileType == "mihomoConfig" || res.FileType == "mihomoProfile" {
			if res.SourceType != "local" {
				return SubStoreInspectResult{}, fmt.Errorf("拒绝写入文件 %s（类型为 %s 且 sourceType=%q，Sub-Store 不会读取 content；请改用单条本地订阅 targetKind: sub，或将文件类型设为普通本地文件）", name, res.FileType, res.SourceType)
			}
			res.Source = res.SourceType
		} else if res.Source != "local" {
			return SubStoreInspectResult{}, fmt.Errorf("拒绝覆盖非本地文件 %s（source=%q，仅允许 source=\"local\"）", name, res.Source)
		}
	} else {
		if res.Source != "local" {
			return SubStoreInspectResult{}, fmt.Errorf("拒绝覆盖非本地订阅 %s（source=%q，仅允许 source=\"local\"；请在 Sub-Store 将该单条订阅来源设为「本地」）", name, res.Source)
		}
	}
	if rawProc, ok := rawMap["process"]; ok {
		var procs []json.RawMessage
		if json.Unmarshal(rawProc, &procs) == nil {
			res.ProcessCount = len(procs)
			if bytes.Contains(rawProc, []byte("_xrayctl")) || bytes.Contains(rawProc, []byte("Quick Setting Operator")) {
				res.HasUniversalScript = true
			}
		}
	}
	return res, nil
}

// ComputeSubTargetID computes an opaque, secret-free SHA-256 fingerprint
// binding a subscription push record to its exact remote Sub-Store destination
// (backend name, normalized API base URL, targetKind, and subscription name).
// Changing the external backend URL or targetKind changes the target ID so
// cached push state is never reused across different targets.
func ComputeSubTargetID(backendName, targetKind, subName string, backend SubStoreBackend) string {
	norm := normalizeSubStoreBaseURL(backend.BackendURL)
	sum := sha256.Sum256([]byte(fmt.Sprintf("substore-target-v1|%s|%s|%s|%s",
		strings.TrimSpace(backendName), strings.TrimSpace(targetKind), strings.TrimSpace(subName), norm)))
	return fmt.Sprintf("%x", sum[:16])
}

// Push executes the lossless GET -> replace only content -> PATCH workflow.
// Returns pushed=false with nil error only when BOTH sub_revision and target_id
// match the last verified push and !force.
func (c *SubStoreClient) Push(ctx context.Context, backend SubStoreBackend, agg AggregatedSubscription, meta *SubPushMeta, force bool) (bool, error) {
	targetID := ComputeSubTargetID(agg.Backend, agg.TargetKind, agg.Name, backend)
	if meta != nil {
		meta.Subscription = agg.Name
		meta.Format = agg.Format
		meta.SubRevision = agg.SubRevision
		meta.RemoteEnabled = true
		meta.TargetID = targetID
		meta.RouteCount = len(agg.Routes)
		meta.DesiredCount = agg.DesiredCount
		meta.MissingRoutes = slices.Clone(agg.MissingRoutes)
		meta.EmptyGuarded = false
	}
	if len(agg.Routes) == 0 && agg.EmptyGuard {
		err := fmt.Errorf("订阅 %s 聚合结果为 0 条有效线路，已触发 emptyGuard 拒绝清空远端 Sub-Store", agg.Name)
		if meta != nil {
			meta.EmptyGuarded = true
			meta.State = SubStateFailed
			meta.LastError = err.Error()
		}
		return false, err
	}
	targetMatches := meta != nil && meta.LastPushedTargetID != "" && meta.LastPushedTargetID == targetID
	if !force && meta != nil && meta.LastPushedRev != "" && meta.LastPushedRev == agg.SubRevision && targetMatches &&
		(meta.State == "" || meta.State == SubStateVerified) {
		meta.State = SubStateVerified
		meta.LastError = ""
		return false, nil
	}
	if meta != nil {
		meta.State = SubStatePublishing
	}

	inspected, err := c.Inspect(ctx, backend, agg.TargetKind, agg.Name)
	if err != nil {
		err = SanitizeSubStoreError(err, backend)
		if meta != nil {
			meta.State = SubStateFailed
			meta.LastError = err.Error()
		}
		return false, err
	}

	// Lossless merge: preserve every existing key (process, displayName, tag, icon, etc.),
	// replacing ONLY the content field.
	contentJSON, err := json.Marshal(string(agg.Content))
	if err != nil {
		if meta != nil {
			meta.State = SubStateFailed
			meta.LastError = SanitizeSubStoreError(err, backend).Error()
		}
		return false, err
	}
	inspected.RawData["content"] = json.RawMessage(contentJSON)
	patchBody, err := json.Marshal(inspected.RawData)
	if err != nil {
		if meta != nil {
			meta.State = SubStateFailed
			meta.LastError = SanitizeSubStoreError(err, backend).Error()
		}
		return false, err
	}

	endpoint := subStorePatchEndpoint(backend, agg.TargetKind, agg.Name)
	if err := c.validateEndpointScheme(endpoint); err != nil {
		if meta != nil {
			meta.State = SubStateFailed
			meta.LastError = err.Error()
		}
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, endpoint, bytes.NewReader(patchBody))
	if err != nil {
		err = SanitizeSubStoreError(err, backend)
		if meta != nil {
			meta.State = SubStateFailed
			meta.LastError = err.Error()
		}
		return false, err
	}
	applySubStoreHeaders(req, backend.Headers, true)
	client := c.httpClient(backend.Timeout.Duration)
	if tr, ok := client.Transport.(*http.Transport); ok && (c == nil || c.HTTPClient == nil) {
		defer tr.CloseIdleConnections()
	}
	resp, err := client.Do(req)
	if err != nil {
		err = fmt.Errorf("推送外部 Sub-Store PATCH 失败，%w", SanitizeSubStoreError(err, backend))
		if meta != nil {
			meta.State = SubStateFailed
			meta.LastError = err.Error()
		}
		return false, err
	}
	defer resp.Body.Close()

	if resp.Request != nil && resp.Request.Method != http.MethodPatch {
		err = fmt.Errorf("外部 Sub-Store PATCH 被重定向为 %s，未写入内容（请检查 backendUrl 是否存在路径/协议重定向）", resp.Request.Method)
		if meta != nil {
			meta.State = SubStateFailed
			meta.LastError = err.Error()
		}
		return false, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxMeshStateFileSize+1))
	if err != nil {
		err = SanitizeSubStoreError(err, backend)
		if meta != nil {
			meta.State = SubStateFailed
			meta.LastError = err.Error()
		}
		return false, err
	}
	if int64(len(body)) > MaxMeshStateFileSize {
		err = fmt.Errorf("外部 Sub-Store PATCH 响应超过大小上限 (%d 字节)", MaxMeshStateFileSize)
		if meta != nil {
			meta.State = SubStateFailed
			meta.LastError = err.Error()
		}
		return false, err
	}
	env, err := decodeSubStoreResponse(resp, body, "PATCH")
	if err != nil {
		err = SanitizeSubStoreError(err, backend)
		if meta != nil {
			meta.State = SubStateFailed
			meta.LastError = err.Error()
		}
		return false, err
	}
	// Verify Sub-Store actually persisted our exact content in its returned object
	// (prevents false "synced" reports if a proxy dropped the body or served cached GET JSON).
	var returnedObj map[string]json.RawMessage
	if err := json.Unmarshal(env.Data, &returnedObj); err != nil || returnedObj == nil {
		err = fmt.Errorf("外部 Sub-Store PATCH 响应缺少更新后的对象数据，无法确认写入生效")
		if meta != nil {
			meta.State = SubStateFailed
			meta.LastError = err.Error()
		}
		return false, err
	}
	var savedContent string
	rawSaved, hasContent := returnedObj["content"]
	if !hasContent || json.Unmarshal(rawSaved, &savedContent) != nil || strings.TrimSpace(savedContent) != strings.TrimSpace(string(agg.Content)) {
		err = fmt.Errorf("外部 Sub-Store PATCH 返回成功但 content 未生效（期望 %d 字节，远端返回 %d 字节），请检查反代是否缓存/改写了 PATCH 请求体", len(agg.Content), len(savedContent))
		if meta != nil {
			meta.State = SubStateFailed
			meta.LastError = err.Error()
		}
		return false, err
	}
	if meta != nil {
		meta.State = SubStateVerified
		meta.LastPushedRev = agg.SubRevision
		meta.LastPushedTargetID = targetID
		meta.LastPushAt = time.Now().UTC()
		meta.LastError = ""
	}
	return true, nil
}
