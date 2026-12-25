package mesh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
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

	// Collect ONLY verified published routes from active (Ready/Suspect) nodes.
	bySemantic := make(map[SemanticRouteKey]PublishedRoute)
	byStatic := make(map[string]PublishedRoute) // entryNodeID|entryProto|staticName
	for _, rec := range records {
		if rec.LeaseState != LeaseReady && rec.LeaseState != LeaseSuspect {
			continue
		}
		for _, pr := range rec.Status.PublishedRoutes {
			if pr.Host == "" || pr.Port <= 0 {
				continue
			}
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
		q.Set("pinSHA256", r.Pin)
		q.Set("insecure", "1")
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

func LoadSubPushMetaMap(meshDir string) (map[string]SubPushMeta, error) {
	path := filepath.Join(meshDir, "subscriptions", "meta.json")
	data, err := os.ReadFile(path)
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

func SaveSubPushMetaMap(meshDir string, m map[string]SubPushMeta) error {
	subDir := filepath.Join(meshDir, "subscriptions")
	if err := os.MkdirAll(subDir, 0700); err != nil {
		return err
	}
	return WriteFileAtomic(filepath.Join(subDir, "meta.json"), MarshalPrettyJSON(m), 0600)
}

// --- External Sub-Store Lossless GET -> Merge -> PATCH Client ---

type SubStoreInspectResult struct {
	Subscription       string                     `json:"subscription"`
	TargetKind         string                     `json:"target_kind"`
	Source             string                     `json:"source,omitempty"`
	ProcessCount       int                        `json:"process_count"`
	HasUniversalScript bool                       `json:"has_universal_script"`
	RawData            map[string]json.RawMessage `json:"-"`
}

type SubStoreClient struct {
	HTTPClient *http.Client
}

func (c *SubStoreClient) httpClient(timeout time.Duration) *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &http.Client{Timeout: timeout}
}

func subStoreEndpoint(backend SubStoreBackend, targetKind, name string) string {
	base := strings.TrimRight(backend.BackendURL, "/")
	segment := "sub"
	if targetKind == "file" {
		segment = "file"
	}
	return base + "/api/" + segment + "/" + url.PathEscape(name)
}

type subStoreEnvelope struct {
	Status  string          `json:"status"`
	Data    json.RawMessage `json:"data"`
	Message string          `json:"message,omitempty"`
}

// Inspect performs a read-only GET against external Sub-Store, strictly checks
// Content-Type (guarding against SPA HTML 200 responses), verifies status and
// source=="local", and parses data into map[string]json.RawMessage for lossless patching.
func (c *SubStoreClient) Inspect(ctx context.Context, backend SubStoreBackend, targetKind, name string) (SubStoreInspectResult, error) {
	endpoint := subStoreEndpoint(backend, targetKind, name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return SubStoreInspectResult{}, err
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range backend.Headers {
		req.Header.Set(k, v)
	}
	resp, err := c.httpClient(backend.Timeout.Duration).Do(req)
	if err != nil {
		return SubStoreInspectResult{}, fmt.Errorf("连接外部 Sub-Store 失败（请检查网络与地址配置），%w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxMeshStateFileSize))
	if err != nil {
		return SubStoreInspectResult{}, err
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(ct, "application/json") {
		if strings.Contains(ct, "text/html") || bytes.Contains(bytes.ToLower(body[:min(len(body), 512)]), []byte("<html")) {
			return SubStoreInspectResult{}, fmt.Errorf("外部 Sub-Store 返回了 HTML 页面而非 JSON（HTTP %d），请求可能落到了前端 SPA，请核对 backendUrl 中的安全路径前缀 SUB_STORE_FRONTEND_BACKEND_PATH", resp.StatusCode)
		}
		return SubStoreInspectResult{}, fmt.Errorf("外部 Sub-Store 返回了非 JSON 响应（HTTP %d, Content-Type: %s）", resp.StatusCode, ct)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SubStoreInspectResult{}, fmt.Errorf("外部 Sub-Store GET 返回错误状态码 HTTP %d", resp.StatusCode)
	}
	var env subStoreEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return SubStoreInspectResult{}, fmt.Errorf("解析外部 Sub-Store JSON 响应失败，%w", err)
	}
	if env.Status != "success" {
		return SubStoreInspectResult{}, fmt.Errorf("外部 Sub-Store 返回 status=%q（订阅 %s 可能尚未在 Sub-Store 创建）", env.Status, name)
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(env.Data, &rawMap); err != nil || rawMap == nil {
		return SubStoreInspectResult{}, fmt.Errorf("外部 Sub-Store 返回的 data 不是有效 JSON 对象")
	}

	res := SubStoreInspectResult{
		Subscription: name,
		TargetKind:   targetKind,
		RawData:      rawMap,
	}
	if rawSrc, ok := rawMap["source"]; ok {
		var src string
		if json.Unmarshal(rawSrc, &src) == nil {
			res.Source = src
		}
	}
	if targetKind != "file" && res.Source != "" && res.Source != "local" {
		return SubStoreInspectResult{}, fmt.Errorf("拒绝覆盖非本地订阅 %s（source=%q，仅允许 source=\"local\"）", name, res.Source)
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

// Push executes the lossless GET -> replace only content -> PATCH workflow.
// Returns pushed=false with nil error when sub_revision matches lastPushedRev and !force.
func (c *SubStoreClient) Push(ctx context.Context, backend SubStoreBackend, agg AggregatedSubscription, meta *SubPushMeta, force bool) (bool, error) {
	if meta != nil {
		meta.Subscription = agg.Name
		meta.Format = agg.Format
		meta.SubRevision = agg.SubRevision
		meta.RouteCount = len(agg.Routes)
		meta.DesiredCount = agg.DesiredCount
		meta.MissingRoutes = slices.Clone(agg.MissingRoutes)
		meta.EmptyGuarded = false
	}
	if len(agg.Routes) == 0 && agg.EmptyGuard {
		err := fmt.Errorf("订阅 %s 聚合结果为 0 条有效线路，已触发 emptyGuard 拒绝清空远端 Sub-Store", agg.Name)
		if meta != nil {
			meta.EmptyGuarded = true
			meta.LastError = err.Error()
		}
		return false, err
	}
	if !force && meta != nil && meta.LastPushedRev != "" && meta.LastPushedRev == agg.SubRevision {
		meta.LastError = ""
		return false, nil
	}

	inspected, err := c.Inspect(ctx, backend, agg.TargetKind, agg.Name)
	if err != nil {
		if meta != nil {
			meta.LastError = err.Error()
		}
		return false, err
	}

	// Lossless merge: preserve every existing key (process, displayName, tag, icon, etc.),
	// replacing ONLY the content field.
	contentJSON, err := json.Marshal(string(agg.Content))
	if err != nil {
		return false, err
	}
	inspected.RawData["content"] = json.RawMessage(contentJSON)
	patchBody, err := json.Marshal(inspected.RawData)
	if err != nil {
		return false, err
	}

	endpoint := subStoreEndpoint(backend, agg.TargetKind, agg.Name)
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, endpoint, bytes.NewReader(patchBody))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range backend.Headers {
		req.Header.Set(k, v)
	}
	resp, err := c.httpClient(backend.Timeout.Duration).Do(req)
	if err != nil {
		err = fmt.Errorf("推送外部 Sub-Store PATCH 失败，%w", err)
		if meta != nil {
			meta.LastError = err.Error()
		}
		return false, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxMeshStateFileSize))
	if err != nil {
		return false, err
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(ct, "application/json") {
		err = fmt.Errorf("外部 Sub-Store PATCH 返回了非 JSON 响应（HTTP %d, Content-Type: %s）", resp.StatusCode, ct)
		if meta != nil {
			meta.LastError = err.Error()
		}
		return false, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err = fmt.Errorf("外部 Sub-Store PATCH 返回 HTTP %d", resp.StatusCode)
		if meta != nil {
			meta.LastError = err.Error()
		}
		return false, err
	}
	var env subStoreEnvelope
	if err := json.Unmarshal(body, &env); err != nil || env.Status != "success" {
		err = fmt.Errorf("外部 Sub-Store PATCH 未返回 success（status=%q）", env.Status)
		if meta != nil {
			meta.LastError = err.Error()
		}
		return false, err
	}
	if meta != nil {
		meta.LastPushedRev = agg.SubRevision
		meta.LastPushAt = time.Now().UTC()
		meta.LastError = ""
	}
	return true, nil
}
