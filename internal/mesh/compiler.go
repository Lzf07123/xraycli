package mesh

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"
)

var (
	validSubFormats  = []string{"universal", "uri", "stash", "shadowrocket", "substore", "substore-jsonl"}
	subNamePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	headerNamePat    = regexp.MustCompile(`^[!#$%&'*+\-.^_` + "`" + `|~0-9A-Za-z]{1,128}$`)
	reservedSubStore = map[string]bool{
		"host":              true,
		"content-length":    true,
		"transfer-encoding": true,
		"content-type":      true,
		"connection":        true,
		"upgrade":           true,
	}
)

const (
	maxYAMLNodes         = 10000
	maxYAMLAliases       = 16
	maxYAMLDepth         = 32
	maxSubscriptionsCap  = 64
	maxRoutesPerSubCap   = 64
	maxBackendsCap       = 32
	maxHeadersPerBackend = 32
)

func checkYAMLSafety(data []byte) error {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return err
	}
	var nodes, aliases int
	var walk func(n *yaml.Node, depth int) error
	walk = func(n *yaml.Node, depth int) error {
		if n == nil {
			return nil
		}
		if depth > maxYAMLDepth {
			return errors.New("YAML 嵌套层级超过安全上限")
		}
		nodes++
		if nodes > maxYAMLNodes {
			return errors.New("YAML 节点数量超过安全上限")
		}
		if n.Kind == yaml.AliasNode {
			aliases++
			if aliases > maxYAMLAliases {
				return errors.New("YAML 别名引用过多，已拒绝以防资源耗尽")
			}
			return nil
		}
		for _, child := range n.Content {
			if err := walk(child, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(&root, 0)
}

// ParseClusterSpec strictly parses a ClusterSpec YAML document with
// KnownFields(true), YAML bomb guards, defaults, and full schema validation.
func ParseClusterSpec(data []byte) (ClusterSpec, error) {
	if len(data) > MaxClusterYAMLSize {
		return ClusterSpec{}, errors.New("ClusterSpec YAML 文件超过 512 KiB")
	}
	if err := checkYAMLSafety(data); err != nil {
		return ClusterSpec{}, fmt.Errorf("ClusterSpec YAML 安全校验失败，%w", err)
	}
	var spec ClusterSpec
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&spec); err != nil {
		return ClusterSpec{}, fmt.Errorf("解析 ClusterSpec YAML 失败（请检查字段拼写与缩进），%w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return ClusterSpec{}, errors.New("ClusterSpec YAML 仅允许单个文档")
	}
	if err := ValidateAndDefaultClusterSpec(&spec); err != nil {
		return ClusterSpec{}, err
	}
	return spec, nil
}

// LoadClusterSpecFile safely reads (O_NOFOLLOW + size cap) and parses cluster.yaml.
func LoadClusterSpecFile(path string) (ClusterSpec, error) {
	data, err := ReadFileSafe(path, MaxClusterYAMLSize)
	if err != nil {
		return ClusterSpec{}, err
	}
	return ParseClusterSpec(data)
}

func boolPtr(v bool) *bool { return &v }
func intPtr(v int) *int    { return &v }

// ValidateAndDefaultClusterSpec normalizes optional defaults and enforces all
// static schema, range, selector, and Hy2 format security rules.
func ValidateAndDefaultClusterSpec(spec *ClusterSpec) error {
	if spec.APIVersion != APIVersion {
		return fmt.Errorf("不支持的 apiVersion %q，当前仅支持 %q", spec.APIVersion, APIVersion)
	}
	if spec.Kind != KindClusterSpec {
		return fmt.Errorf("不支持的 kind %q，当前仅支持 %q", spec.Kind, KindClusterSpec)
	}

	// Normalize nodes.roleByRegion.
	if len(spec.Nodes.RoleByRegion) > 0 {
		normalized := make(map[string]string, len(spec.Nodes.RoleByRegion))
		for k, v := range spec.Nodes.RoleByRegion {
			reg := NormalizeRegion(k)
			if reg == "" {
				return fmt.Errorf("nodes.roleByRegion 包含无效地区码 %q", k)
			}
			if _, exists := normalized[reg]; exists {
				return fmt.Errorf("nodes.roleByRegion 地区 %s 归一化后重复，请仅保留一个映射", reg)
			}
			role := strings.ToLower(strings.TrimSpace(v))
			if !ValidNodeRole(role) {
				return fmt.Errorf("nodes.roleByRegion[%s] 角色 %q 无效（支持 entry|exit|relay|none）", k, v)
			}
			normalized[reg] = role
		}
		spec.Nodes.RoleByRegion = normalized
	}

	// Maintenance defaults and bounds.
	defM := DefaultMaintenanceConfig()
	m := &spec.Nodes.Maintenance
	if m.HeartbeatInterval.Duration == 0 {
		m.HeartbeatInterval = defM.HeartbeatInterval
	}
	if m.HeartbeatInterval.Duration < 10*time.Second || m.HeartbeatInterval.Duration > 5*time.Minute {
		return errors.New("nodes.maintenance.heartbeatInterval 须在 10s 到 5m 之间")
	}
	if m.SuspectThreshold == 0 {
		m.SuspectThreshold = defM.SuspectThreshold
	}
	if m.SuspectThreshold < 1 || m.SuspectThreshold > 20 {
		return errors.New("nodes.maintenance.suspectThreshold 须在 1 到 20 之间")
	}
	if m.OfflineGrace.Duration == 0 {
		m.OfflineGrace = defM.OfflineGrace
	}
	if m.OfflineGrace.Duration < 3*time.Minute || m.OfflineGrace.Duration > 24*time.Hour {
		return errors.New("nodes.maintenance.offlineGrace 须在 3m 到 24h 之间")
	}
	if m.TombstoneTTL.Duration == 0 {
		m.TombstoneTTL = defM.TombstoneTTL
	}
	if m.TombstoneTTL.Duration < time.Hour || m.TombstoneTTL.Duration > 90*24*time.Hour {
		return errors.New("nodes.maintenance.tombstoneTTL 须在 1h 到 2160h 之间")
	}
	if m.SyncDebounce.Duration == 0 {
		m.SyncDebounce = defM.SyncDebounce
	}
	if m.SyncDebounce.Duration < time.Second || m.SyncDebounce.Duration > 5*time.Minute {
		return errors.New("nodes.maintenance.syncDebounce 须在 1s 到 5m 之间")
	}
	if m.RestartCooldown.Duration == 0 {
		m.RestartCooldown = defM.RestartCooldown
	}
	if m.RestartCooldown.Duration < 0 || m.RestartCooldown.Duration > time.Hour {
		return errors.New("nodes.maintenance.restartCooldown 须在 0s 到 1h 之间")
	}
	if m.MaxAutoRevisions == 0 {
		m.MaxAutoRevisions = defM.MaxAutoRevisions
	}
	if m.MaxAutoRevisions < 1 || m.MaxAutoRevisions > 100 {
		return errors.New("nodes.maintenance.maxAutoRevisions 须在 1 到 100 之间")
	}
	if m.MaxUpstreamsPerNode == 0 {
		m.MaxUpstreamsPerNode = defM.MaxUpstreamsPerNode
	}
	if m.MaxUpstreamsPerNode < 1 || m.MaxUpstreamsPerNode > MaxUpstreamsHardCap {
		return fmt.Errorf("nodes.maintenance.maxUpstreamsPerNode 须在 1 到 %d 之间", MaxUpstreamsHardCap)
	}

	// Protocol defaults for Hy2.
	defH := DefaultHy2DefaultsConfig()
	h := &spec.Nodes.ProtocolDefaults.Hy2
	if h.PortMode == "" {
		h.PortMode = defH.PortMode
	}
	if h.PortMode != "same" && h.PortMode != "auto" {
		return fmt.Errorf("nodes.protocolDefaults.hy2.portMode %q 无效（仅支持 same 或 auto）", h.PortMode)
	}
	if h.FallbackRange == "" {
		h.FallbackRange = defH.FallbackRange
	}
	if _, _, err := ParsePortRange(h.FallbackRange); err != nil {
		return fmt.Errorf("nodes.protocolDefaults.hy2.fallbackRange 无效，%w", err)
	}
	if h.CertMode == "" {
		h.CertMode = defH.CertMode
	}
	if h.CertMode != "self-signed" {
		return fmt.Errorf("nodes.protocolDefaults.hy2.certMode %q 无效（当前仅支持 self-signed）", h.CertMode)
	}
	if h.AutoRenewDays == nil {
		h.AutoRenewDays = intPtr(*defH.AutoRenewDays)
	}
	if *h.AutoRenewDays < 0 || *h.AutoRenewDays > 365 {
		return errors.New("nodes.protocolDefaults.hy2.autoRenewDays 须在 0 到 365 之间")
	}

	// SubStore defaults.
	if spec.SubStore.DefaultBackend == "" {
		spec.SubStore.DefaultBackend = "default"
	}
	if spec.SubStore.DefaultFormat == "" {
		spec.SubStore.DefaultFormat = "universal"
	}
	spec.SubStore.DefaultFormat = strings.ToLower(strings.TrimSpace(spec.SubStore.DefaultFormat))
	if !slices.Contains(validSubFormats, spec.SubStore.DefaultFormat) {
		return fmt.Errorf("substore.defaultFormat %q 无效", spec.SubStore.DefaultFormat)
	}
	if spec.SubStore.EmptyGuard == nil {
		spec.SubStore.EmptyGuard = boolPtr(true)
	}

	// Subscriptions.
	if len(spec.Subscriptions) == 0 {
		return errors.New("subscriptions 不能为空，至少需声明 1 条订阅")
	}
	if len(spec.Subscriptions) > maxSubscriptionsCap {
		return fmt.Errorf("subscriptions 数量超过上限 (%d)", maxSubscriptionsCap)
	}
	seenSubs := make(map[string]bool, len(spec.Subscriptions))
	for i := range spec.Subscriptions {
		sub := &spec.Subscriptions[i]
		sub.Name = strings.TrimSpace(sub.Name)
		if !subNamePattern.MatchString(sub.Name) || sub.Name == "." || sub.Name == ".." || strings.Contains(sub.Name, "..") || strings.EqualFold(sub.Name, "meta") {
			return fmt.Errorf("subscriptions[%d].name %q 无效（仅支持字母数字及 ._-，且禁止路径片段与保留名 meta）", i, sub.Name)
		}
		if seenSubs[sub.Name] {
			return fmt.Errorf("订阅名称 %q 重复", sub.Name)
		}
		seenSubs[sub.Name] = true
		if sub.Backend == "" {
			sub.Backend = spec.SubStore.DefaultBackend
		}
		if sub.TargetKind == "" {
			sub.TargetKind = "sub"
		}
		if sub.TargetKind != "sub" && sub.TargetKind != "file" {
			return fmt.Errorf("订阅 %s 的 targetKind %q 无效（仅支持 sub 或 file）", sub.Name, sub.TargetKind)
		}
		if sub.Format == "" {
			sub.Format = spec.SubStore.DefaultFormat
		}
		sub.Format = strings.ToLower(strings.TrimSpace(sub.Format))
		if !slices.Contains(validSubFormats, sub.Format) {
			return fmt.Errorf("订阅 %s 的 format %q 无效", sub.Name, sub.Format)
		}
		if sub.Enabled == nil {
			sub.Enabled = boolPtr(true)
		}
		if sub.EmptyGuard == nil {
			sub.EmptyGuard = boolPtr(*spec.SubStore.EmptyGuard)
		}
		if sub.MaxRoutes < 0 {
			return fmt.Errorf("订阅 %s 的 maxRoutes 不能为负数", sub.Name)
		}
		if len(sub.Routes) == 0 {
			return fmt.Errorf("订阅 %s 的 routes 不能为空", sub.Name)
		}
		if len(sub.Routes) > maxRoutesPerSubCap {
			return fmt.Errorf("订阅 %s 的 routes 数量超过上限 (%d)", sub.Name, maxRoutesPerSubCap)
		}

		subUsesHy2Entry := false
		for j := range sub.Routes {
			rule := &sub.Routes[j]
			rule.Kind = strings.ToLower(strings.TrimSpace(rule.Kind))
			if rule.Kind != "direct" && rule.Kind != "relay" {
				return fmt.Errorf("订阅 %s routes[%d].kind %q 无效（仅支持 direct 或 relay）", sub.Name, j, rule.Kind)
			}
			if err := validateSelector(&rule.Entry, false); err != nil {
				return fmt.Errorf("订阅 %s routes[%d].entry 无效，%w", sub.Name, j, err)
			}
			entryProtos := rule.Entry.ResolvedProtocols()
			ruleUsesHy2 := slices.Contains(entryProtos, ProtoHy2)
			if rule.Kind == "direct" {
				if rule.Exit != nil {
					return fmt.Errorf("订阅 %s routes[%d] 为 direct 类型，禁止配置 exit", sub.Name, j)
				}
				if len(rule.ExcludeCombos) > 0 {
					return fmt.Errorf("订阅 %s routes[%d] 为 direct 类型，禁止配置 excludeCombos", sub.Name, j)
				}
				if len(rule.IncludeStatic) > 0 {
					return fmt.Errorf("订阅 %s routes[%d] 为 direct 类型，禁止配置 includeStatic", sub.Name, j)
				}
			} else {
				if rule.Exit == nil {
					return fmt.Errorf("订阅 %s routes[%d] 为 relay 类型，必须配置 exit", sub.Name, j)
				}
				if err := validateSelector(rule.Exit, true); err != nil {
					return fmt.Errorf("订阅 %s routes[%d].exit 无效，%w", sub.Name, j, err)
				}
				if rule.Exit.ExcludeSelfRegion == nil {
					rule.Exit.ExcludeSelfRegion = boolPtr(true)
				}
				if rule.Exit.MaxExitsPerEntry < 0 || rule.Exit.MaxExitsPerEntry > MaxUpstreamsHardCap {
					return fmt.Errorf("订阅 %s routes[%d].exit.maxExitsPerEntry 须在 0 到 %d 之间", sub.Name, j, MaxUpstreamsHardCap)
				}
				if len(rule.ExcludeCombos) > maxRoutesPerSubCap || len(rule.IncludeStatic) > maxRoutesPerSubCap {
					return fmt.Errorf("订阅 %s routes[%d] 规则项数量超过上限 (%d)", sub.Name, j, maxRoutesPerSubCap)
				}
				for k := range rule.ExcludeCombos {
					c := &rule.ExcludeCombos[k]
					c.Entry = strings.ToLower(strings.TrimSpace(c.Entry))
					c.Exit = strings.ToLower(strings.TrimSpace(c.Exit))
					if (c.Entry != ProtoVLESS && c.Entry != ProtoHy2) || (c.Exit != ProtoVLESS && c.Exit != ProtoHy2) {
						return fmt.Errorf("订阅 %s routes[%d].excludeCombos[%d] 协议组合无效", sub.Name, j, k)
					}
				}
				// If every combo with entry=hy2 is excluded and no includeStatic emits hy2,
				// this specific rule does not produce Hy2 entries (never clobber prior rules).
				if ruleUsesHy2 && len(rule.IncludeStatic) == 0 {
					exitProtos := rule.Exit.ResolvedProtocols()
					hasHy2Entry := false
					for _, xp := range exitProtos {
						if !isComboExcluded(ProtoHy2, xp, rule.ExcludeCombos) {
							hasHy2Entry = true
							break
						}
					}
					if !hasHy2Entry {
						ruleUsesHy2 = false
					}
				}
			}
			if ruleUsesHy2 {
				subUsesHy2Entry = true
			}
		}

		// Compile-time Hy2 self-signed format safety check (guards deploy.go#L530 invariant).
		if sub.IsEnabled() && subUsesHy2Entry && h.CertMode == "self-signed" && sub.Format != "uri" {
			return fmt.Errorf("订阅 %s 包含自签证书 hy2 入口，format %q 无法保留 pinSHA256，请改为 format: uri", sub.Name, sub.Format)
		}
	}
	return nil
}

func validateSelector(sel *SelectorSpec, isExit bool) error {
	if sel.Protocol != "" && len(sel.Protocols) > 0 {
		return errors.New("protocol 与 protocols 互斥，请二选一")
	}
	protos := sel.ResolvedProtocols()
	if len(protos) == 0 {
		return errors.New("必须指定 protocol 或 protocols（vless / hy2）")
	}
	for _, p := range protos {
		if p != ProtoVLESS && p != ProtoHy2 {
			return fmt.Errorf("不支持的协议 %q（仅支持 vless 或 hy2）", p)
		}
	}
	for i, r := range sel.Regions {
		norm := NormalizeRegion(r)
		if norm == "" {
			return fmt.Errorf("无效地区码 %q", r)
		}
		sel.Regions[i] = norm
	}
	for i, r := range sel.ExcludeRegions {
		norm := NormalizeRegion(r)
		if norm == "" {
			return fmt.Errorf("无效排除地区码 %q", r)
		}
		sel.ExcludeRegions[i] = norm
	}
	for i, role := range sel.Roles {
		role = strings.ToLower(strings.TrimSpace(role))
		if !ValidMemberRole(role) {
			return fmt.Errorf("无效角色选择器 %q（仅支持 entry|relay|exit）", role)
		}
		sel.Roles[i] = role
	}
	for i, n := range sel.Nodes {
		n = strings.ToUpper(strings.TrimSpace(n))
		if !NodeNamePattern.MatchString(n) {
			return fmt.Errorf("无效节点编号 %q", n)
		}
		sel.Nodes[i] = n
	}
	for i, n := range sel.ExcludeNodes {
		n = strings.ToUpper(strings.TrimSpace(n))
		if !NodeNamePattern.MatchString(n) {
			return fmt.Errorf("无效排除节点编号 %q", n)
		}
		sel.ExcludeNodes[i] = n
	}
	if !isExit && (sel.ExcludeSelfRegion != nil || sel.MaxExitsPerEntry != 0) {
		return errors.New("excludeSelfRegion 与 maxExitsPerEntry 仅可用于 exit 选择器")
	}
	return nil
}

func isComboExcluded(entryProto, exitProto string, excluded []ProtocolCombo) bool {
	for _, c := range excluded {
		if c.Entry == entryProto && c.Exit == exitProto {
			return true
		}
	}
	return false
}

// ParsePortRange parses "lo-hi" within [1024, 65535].
func ParsePortRange(s string) (int, int, error) {
	a, b, ok := strings.Cut(strings.TrimSpace(s), "-")
	if !ok {
		return 0, 0, errors.New("端口范围须为 起始端口-结束端口")
	}
	lo, e1 := strconv.Atoi(a)
	hi, e2 := strconv.Atoi(b)
	if e1 != nil || e2 != nil || lo < 1024 || hi > 65535 || lo > hi {
		return 0, 0, errors.New("端口范围须在 1024-65535 内且起始不大于结束")
	}
	return lo, hi, nil
}

// ParseSubStoreCredentials strictly parses substore.secret.yaml.
func ParseSubStoreCredentials(data []byte) (SubStoreCredentials, error) {
	return parseSubStoreCredentials(data, false)
}

// ParseSubStoreCredentialsAllowHTTP is only intended for loopback httptest servers.
func ParseSubStoreCredentialsAllowHTTP(data []byte) (SubStoreCredentials, error) {
	return parseSubStoreCredentials(data, true)
}

func parseSubStoreCredentials(data []byte, allowHTTP bool) (SubStoreCredentials, error) {
	if len(data) > MaxClusterYAMLSize {
		return SubStoreCredentials{}, errors.New("Sub-Store 凭据文件超过 512 KiB")
	}
	if err := checkYAMLSafety(data); err != nil {
		return SubStoreCredentials{}, fmt.Errorf("Sub-Store 凭据 YAML 安全校验失败，%w", err)
	}
	var creds SubStoreCredentials
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&creds); err != nil {
		return SubStoreCredentials{}, fmt.Errorf("解析 Sub-Store 凭据 YAML 失败，%w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return SubStoreCredentials{}, errors.New("Sub-Store 凭据 YAML 仅允许单个文档")
	}
	if creds.APIVersion != APIVersion || creds.Kind != KindSubStoreCredential {
		return SubStoreCredentials{}, fmt.Errorf("无效的 Sub-Store 凭据头（需要 apiVersion: %s, kind: %s）", APIVersion, KindSubStoreCredential)
	}
	if len(creds.Backends) == 0 {
		return SubStoreCredentials{}, errors.New("Sub-Store 凭据必须至少配置一个 backends 条目")
	}
	if len(creds.Backends) > maxBackendsCap {
		return SubStoreCredentials{}, fmt.Errorf("Sub-Store backends 数量超过上限 (%d)", maxBackendsCap)
	}
	for name, b := range creds.Backends {
		u, err := url.Parse(strings.TrimSpace(b.BackendURL))
		if err != nil || u.Host == "" {
			return SubStoreCredentials{}, fmt.Errorf("backends.%s.backendUrl 格式无效", name)
		}
		if u.Scheme != "https" && !(allowHTTP && u.Scheme == "http") {
			return SubStoreCredentials{}, fmt.Errorf("backends.%s.backendUrl 必须使用 https://", name)
		}
		if len(b.Headers) > maxHeadersPerBackend {
			return SubStoreCredentials{}, fmt.Errorf("backends.%s.headers 数量超过上限 (%d)", name, maxHeadersPerBackend)
		}
		for hk, hv := range b.Headers {
			if !headerNamePat.MatchString(hk) {
				return SubStoreCredentials{}, fmt.Errorf("backends.%s.headers 包含非法请求头名 %q", name, hk)
			}
			if reservedSubStore[strings.ToLower(hk)] {
				return SubStoreCredentials{}, fmt.Errorf("backends.%s.headers 禁止覆盖协议保留请求头 %q", name, hk)
			}
			if len(hv) > 4096 || strings.IndexFunc(hv, func(r rune) bool { return r == '\r' || r == '\n' || (unicode.IsControl(r) && r != '\t') }) >= 0 {
				return SubStoreCredentials{}, fmt.Errorf("backends.%s.headers[%q] 值包含非法控制字符或超长", name, hk)
			}
		}
		b.BackendURL = strings.TrimRight(strings.TrimSpace(b.BackendURL), "/")
		if b.Timeout.Duration == 0 {
			b.Timeout = Duration{15 * time.Second}
		}
		if b.Timeout.Duration < 3*time.Second || b.Timeout.Duration > 60*time.Second {
			return SubStoreCredentials{}, fmt.Errorf("backends.%s.timeout 须在 3s 到 60s 之间", name)
		}
		creds.Backends[name] = b
	}
	return creds, nil
}

// ResolveRole determines a newly joining member's concrete role from the
// requested role, token boundary, and ClusterSpec nodes.roleByRegion.
func ResolveRole(spec *ClusterSpec, region, requestedRole string, allowedRoles []string) (string, error) {
	req := strings.ToLower(strings.TrimSpace(requestedRole))
	if req != "" && req != RoleAuto {
		if !ValidMemberRole(req) {
			return "", fmt.Errorf("成员节点角色 %q 无效", req)
		}
		return req, nil
	}
	if spec != nil && region != "" {
		if mapped, ok := spec.Nodes.RoleByRegion[NormalizeRegion(region)]; ok && ValidMemberRole(mapped) {
			if len(allowedRoles) == 0 || slices.Contains(allowedRoles, RoleAuto) || slices.Contains(allowedRoles, mapped) {
				return mapped, nil
			}
		}
	}
	// If token explicitly allowed a single concrete role, use it.
	var concrete []string
	for _, r := range allowedRoles {
		if ValidMemberRole(r) {
			concrete = append(concrete, r)
		}
	}
	if len(concrete) == 1 {
		return concrete[0], nil
	}
	return RoleExit, nil
}

// --- Compilation output ---

type DesiredRouteEntry struct {
	Key            SemanticRouteKey `json:"key"`
	EntryNodeName  string           `json:"entry_node_name"`
	ExitNodeName   string           `json:"exit_node_name,omitempty"`
	Subscription   string           `json:"subscription"`
	Label          string           `json:"label"`
	IncludesStatic bool             `json:"includes_static,omitempty"`
}

type CompiledSubscription struct {
	Spec          SubscriptionSpec    `json:"spec"`
	DesiredRoutes []DesiredRouteEntry `json:"desired_routes"`
}

type CompiledCluster struct {
	ClusterID     string                          `json:"cluster_id"`
	DesiredGen    uint64                          `json:"desired_gen"`
	SubStore      SubStoreConfig                  `json:"substore,omitempty"`
	NodeSpecs     map[string]NodeSpec             `json:"node_specs"` // keyed by NodeID
	Subscriptions map[string]CompiledSubscription `json:"subscriptions"`
	SubOrder      []string                        `json:"sub_order"`
	Warnings      []string                        `json:"warnings,omitempty"`
}

// matchesSelector evaluates whether a node satisfies a SelectorSpec.
func matchesSelector(rec ClusterNodeRecord, sel SelectorSpec) bool {
	if rec.Role == RoleNone {
		return false
	}
	if len(sel.ExcludeNodes) > 0 && slices.Contains(sel.ExcludeNodes, rec.NodeName) {
		return false
	}
	if len(sel.Nodes) > 0 && !slices.Contains(sel.Nodes, rec.NodeName) {
		return false
	}
	if len(sel.ExcludeRegions) > 0 && rec.Region != "" && slices.Contains(sel.ExcludeRegions, rec.Region) {
		return false
	}
	if len(sel.Regions) > 0 && !slices.Contains(sel.Regions, rec.Region) {
		return false
	}
	if len(sel.Roles) > 0 && !slices.Contains(sel.Roles, rec.Role) {
		return false
	}
	// ExcludeTags: any match excludes.
	for _, ex := range sel.ExcludeTags {
		if slices.Contains(rec.Tags, ex) {
			return false
		}
	}
	// Tags: all required tags must be present.
	for _, req := range sel.Tags {
		if !slices.Contains(rec.Tags, req) {
			return false
		}
	}
	return true
}

// Compile compiles a validated ClusterSpec against the cluster's current nodes,
// reverse-deriving per-node protocols, direct flags, upstreams, and per-subscription slices.
func Compile(spec ClusterSpec, clusterID string, records []ClusterNodeRecord, controlPlanes []ControlPlaneEndpoint, gen uint64) (CompiledCluster, error) {
	return CompileWithRevoked(spec, clusterID, records, controlPlanes, gen, nil)
}

// CompileWithRevoked compiles a ClusterSpec and embeds sorted revoked peer IDs
// into each NodeSpec so member reconcilers never resurrect revoked peers via fallback.
func CompileWithRevoked(spec ClusterSpec, clusterID string, records []ClusterNodeRecord, controlPlanes []ControlPlaneEndpoint, gen uint64, revokedPeerIDs []string) (CompiledCluster, error) {
	if err := ValidateAndDefaultClusterSpec(&spec); err != nil {
		return CompiledCluster{}, err
	}
	var sortedRevoked []string
	if len(revokedPeerIDs) > 0 {
		seenRev := make(map[string]bool, len(revokedPeerIDs))
		for _, rid := range revokedPeerIDs {
			rid = strings.TrimSpace(rid)
			if rid != "" && !seenRev[rid] {
				seenRev[rid] = true
				sortedRevoked = append(sortedRevoked, rid)
			}
		}
		slices.Sort(sortedRevoked)
	}
	// Sort records deterministically by NodeName then NodeID.
	sorted := slices.Clone(records)
	slices.SortFunc(sorted, func(a, b ClusterNodeRecord) int {
		if c := strings.Compare(a.NodeName, b.NodeName); c != 0 {
			return c
		}
		return strings.Compare(a.NodeID, b.NodeID)
	})

	// Active pool: Ready and Suspect stay active (Suspect never triggers restarts).
	var active []ClusterNodeRecord
	byID := make(map[string]ClusterNodeRecord, len(sorted))
	for _, rec := range sorted {
		if _, revoked := slices.BinarySearch(sortedRevoked, rec.NodeID); revoked {
			continue
		}
		byID[rec.NodeID] = rec
		if rec.LeaseState == LeaseReady || rec.LeaseState == LeaseSuspect {
			active = append(active, rec)
		}
	}

	hy2Def := spec.Nodes.ProtocolDefaults.Hy2
	autoRenewDays := 30
	if hy2Def.AutoRenewDays != nil {
		autoRenewDays = *hy2Def.AutoRenewDays
	}

	// Initialize base NodeSpecs for all active nodes.
	nodeSpecs := make(map[string]NodeSpec, len(active))
	type upstreamKey struct {
		peerID string
		proto  string
	}
	nodeUpstreams := make(map[string]map[upstreamKey]DesiredUpstream, len(active))
	nodeSubs := make(map[string]map[string]bool, len(active))
	for _, rec := range active {
		cps := slices.Clone(controlPlanes)
		if !rec.IsControlPlane {
			// ControlPort is strictly local to the control plane; strip it from member specs.
			for i := range cps {
				cps[i].ControlPort = 0
			}
		}
		ns := NodeSpec{
			ClusterID:     clusterID,
			NodeID:        rec.NodeID,
			NodeName:      rec.NodeName,
			Role:          rec.Role,
			DesiredGen:    gen,
			ControlPlanes: cps,
			Maintenance:   spec.Nodes.Maintenance,
			Hy2: DesiredHy2{
				Enabled:       false,
				PortMode:      hy2Def.PortMode,
				FallbackRange: hy2Def.FallbackRange,
				CertMode:      hy2Def.CertMode,
				AutoRenewDays: autoRenewDays,
			},
			NoProxy:    rec.Role == RoleNone,
			ExposeExit: CanProvideExit(rec.Role),
		}
		nodeSpecs[rec.NodeID] = ns
		nodeUpstreams[rec.NodeID] = make(map[upstreamKey]DesiredUpstream)
		nodeSubs[rec.NodeID] = make(map[string]bool)
	}

	compiled := CompiledCluster{
		ClusterID:     clusterID,
		DesiredGen:    gen,
		SubStore:      spec.SubStore,
		NodeSpecs:     nodeSpecs,
		Subscriptions: make(map[string]CompiledSubscription, len(spec.Subscriptions)),
		SubOrder:      make([]string, 0, len(spec.Subscriptions)),
	}

	// Track relay edges for DFS cycle check (for non-direct-forced awareness)
	// and nodes explicitly bound to relay rules so direct egress is never
	// silently re-enabled when all exits fail or are revoked.
	relayEdges := make(map[string]map[string]bool)
	matchedRelayEntry := make(map[string]bool, len(active))

	for _, sub := range spec.Subscriptions {
		compiled.SubOrder = append(compiled.SubOrder, sub.Name)
		csub := CompiledSubscription{Spec: sub}
		if !sub.IsEnabled() {
			compiled.Subscriptions[sub.Name] = csub
			continue
		}
		seenRouteKeys := make(map[SemanticRouteKey]bool)
		addDesiredRoute := func(entry DesiredRouteEntry) {
			if seenRouteKeys[entry.Key] {
				return
			}
			seenRouteKeys[entry.Key] = true
			csub.DesiredRoutes = append(csub.DesiredRoutes, entry)
			nodeSubs[entry.Key.EntryNodeID][sub.Name] = true
		}

		for _, rule := range sub.Routes {
			entryProtos := rule.Entry.ResolvedProtocols()
			switch rule.Kind {
			case "direct":
				for _, entryRec := range active {
					if !matchesSelector(entryRec, rule.Entry) {
						continue
					}
					ns := nodeSpecs[entryRec.NodeID]
					ns.AllowDirect = true
					for _, ep := range entryProtos {
						if ep == ProtoHy2 {
							ns.Hy2.Enabled = true
						}
						addDesiredRoute(DesiredRouteEntry{
							Key: SemanticRouteKey{
								EntryNodeID:   entryRec.NodeID,
								EntryProtocol: ep,
								ExitKind:      "direct",
								ExitKey:       DirectRoute,
								ExitProtocol:  "direct",
							},
							EntryNodeName: entryRec.NodeName,
							Subscription:  sub.Name,
							Label:         fmt.Sprintf("%s(%s)->direct", entryRec.NodeName, ep),
						})
					}
					nodeSpecs[entryRec.NodeID] = ns
				}

			case "relay":
				exitSel := *rule.Exit
				exitProtos := exitSel.ResolvedProtocols()
				excludeSelfRegion := exitSel.ExcludeSelfRegion == nil || *exitSel.ExcludeSelfRegion
				maxExits := exitSel.MaxExitsPerEntry
				if maxExits == 0 {
					maxExits = spec.Nodes.Maintenance.MaxUpstreamsPerNode
				}

				for _, entryRec := range active {
					if !CanConsumeUpstreams(entryRec.Role) || !matchesSelector(entryRec, rule.Entry) {
						continue
					}
					matchedRelayEntry[entryRec.NodeID] = true
					// Collect candidate exits in deterministic order.
					var matchedExits []ClusterNodeRecord
					for _, exitRec := range active {
						if exitRec.NodeID == entryRec.NodeID {
							continue
						}
						if !CanProvideExit(exitRec.Role) || !matchesSelector(exitRec, exitSel) {
							continue
						}
						if excludeSelfRegion && entryRec.Region != "" && entryRec.Region == exitRec.Region {
							continue
						}
						matchedExits = append(matchedExits, exitRec)
					}

					entryNS := nodeSpecs[entryRec.NodeID]
					addedExitCount := 0
					for _, exitRec := range matchedExits {
						if maxExits > 0 && addedExitCount >= maxExits {
							compiled.Warnings = append(compiled.Warnings, fmt.Sprintf("订阅 %s 入口 %s 匹配落地数超过 maxExitsPerEntry=%d，已截断", sub.Name, entryRec.NodeName, maxExits))
							break
						}
						exitNS := nodeSpecs[exitRec.NodeID]
						exitUsed := false
						for _, ep := range entryProtos {
							for _, xp := range exitProtos {
								if isComboExcluded(ep, xp, rule.ExcludeCombos) {
									continue
								}
								exitUsed = true
								if ep == ProtoHy2 {
									entryNS.Hy2.Enabled = true
								}
								if xp == ProtoHy2 {
									exitNS.Hy2.Enabled = true
									exitNS.ExposeHy2Exit = true
								}
								uk := upstreamKey{peerID: exitRec.NodeID, proto: xp}
								if _, exists := nodeUpstreams[entryRec.NodeID][uk]; !exists {
									if epInfo, ok := findExitEndpoint(exitRec.Status, xp); ok {
										upName := exitRec.NodeName
										if xp == ProtoHy2 {
											upName = exitRec.NodeName + "-H"
										}
										nodeUpstreams[entryRec.NodeID][uk] = DesiredUpstream{
											Name:     upName,
											PeerID:   exitRec.NodeID,
											PeerName: exitRec.NodeName,
											PeerRole: exitRec.Role,
											PeerTags: slices.Clone(exitRec.Tags),
											PeerGen:  exitRec.StateGen,
											Protocol: xp,
											Endpoint: epInfo,
										}
									}
								}
								if relayEdges[entryRec.NodeID] == nil {
									relayEdges[entryRec.NodeID] = make(map[string]bool)
								}
								relayEdges[entryRec.NodeID][exitRec.NodeID] = true

								addDesiredRoute(DesiredRouteEntry{
									Key: SemanticRouteKey{
										EntryNodeID:   entryRec.NodeID,
										EntryProtocol: ep,
										ExitKind:      "mesh",
										ExitKey:       exitRec.NodeID,
										ExitProtocol:  xp,
									},
									EntryNodeName: entryRec.NodeName,
									ExitNodeName:  exitRec.NodeName,
									Subscription:  sub.Name,
									Label:         fmt.Sprintf("%s(%s)->%s(%s)", entryRec.NodeName, ep, exitRec.NodeName, xp),
								})
							}
						}
						nodeSpecs[exitRec.NodeID] = exitNS
						if exitUsed {
							addedExitCount++
						}
					}

					// Handle includeStatic: include named static upstreams on this entry node.
					for _, staticName := range rule.IncludeStatic {
						if !slices.Contains(entryRec.Status.StaticUpstreams, staticName) {
							continue
						}
						for _, ep := range entryProtos {
							if ep == ProtoHy2 {
								entryNS.Hy2.Enabled = true
							}
							addDesiredRoute(DesiredRouteEntry{
								Key: SemanticRouteKey{
									EntryNodeID:   entryRec.NodeID,
									EntryProtocol: ep,
									ExitKind:      "static",
									ExitKey:       staticName,
									ExitProtocol:  "*",
								},
								EntryNodeName:  entryRec.NodeName,
								ExitNodeName:   staticName,
								Subscription:   sub.Name,
								Label:          fmt.Sprintf("%s(%s)->static:%s", entryRec.NodeName, ep, staticName),
								IncludesStatic: true,
							})
						}
					}
					nodeSpecs[entryRec.NodeID] = entryNS
				}
			}
		}
		compiled.Subscriptions[sub.Name] = csub
	}

	// Finalize deterministic sorted Upstreams, cap by MaxUpstreamsPerNode, and compute DesiredHash.
	maxCap := spec.Nodes.Maintenance.MaxUpstreamsPerNode
	for nodeID, ns := range nodeSpecs {
		ups := make([]DesiredUpstream, 0, len(nodeUpstreams[nodeID]))
		for _, u := range nodeUpstreams[nodeID] {
			ups = append(ups, u)
		}
		slices.SortFunc(ups, func(a, b DesiredUpstream) int {
			return strings.Compare(a.Name, b.Name)
		})
		if len(ups) > maxCap {
			compiled.Warnings = append(compiled.Warnings, fmt.Sprintf("节点 %s 派生托管上游数 (%d) 超过上限 %d，已按字典序截断", ns.NodeName, len(ups), maxCap))
			ups = ups[:maxCap]
		}
		ns.Upstreams = ups

		subs := make([]string, 0, len(nodeSubs[nodeID]))
		for name := range nodeSubs[nodeID] {
			subs = append(subs, name)
		}
		slices.Sort(subs)
		ns.SubMemberships = subs
		if len(sortedRevoked) > 0 {
			ns.RevokedPeerIDs = slices.Clone(sortedRevoked)
		}
		// Enforce authoritative role boundaries on exit capabilities.
		if ns.NoProxy || !CanProvideExit(ns.Role) {
			ns.ExposeExit = false
			ns.ExposeHy2Exit = false
		}

		// Single-node guarantee: only grant fallback direct egress when a non-none
		// node has 0 upstreams AND is not bound as a relay-only entry in ClusterSpec.
		if !ns.NoProxy && len(ns.Upstreams) == 0 && !matchedRelayEntry[nodeID] {
			ns.AllowDirect = true
		}
		if !ns.NoProxy {
			if ns.AllowDirect {
				ns.DirectPolicy = "allow"
			} else {
				ns.DirectPolicy = "deny"
			}
		}

		ns.DesiredHash = ns.ComputeHash()
		nodeSpecs[nodeID] = ns
	}

	if len(relayEdges) > 0 {
		adj := make(map[string][]string, len(relayEdges))
		for src, dsts := range relayEdges {
			for dst := range dsts {
				adj[src] = append(adj[src], dst)
			}
		}
		if cycles := DetectRelayCycles(adj); len(cycles) > 0 {
			compiled.Warnings = append(compiled.Warnings, fmt.Sprintf("检测到 %d 条中继双向关系（mesh-exit 已强制直出防止路由环路）", len(cycles)))
		}
	}

	slices.Sort(compiled.Warnings)
	compiled.NodeSpecs = nodeSpecs
	return compiled, nil
}

func findExitEndpoint(status NodeStatus, proto string) (ExitEndpoint, bool) {
	for _, ep := range status.ExitEndpoints {
		if ep.Protocol == proto && ValidateExitEndpoint(ep, false) == nil {
			return ep, true
		}
	}
	return ExitEndpoint{}, false
}

// DetectRelayCycles runs DFS on a directed node forwarding graph and returns any
// detected simple cycles (e.g. A -> B -> A) for diagnostics or multi-hop safety.
func DetectRelayCycles(edges map[string][]string) [][]string {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(edges))
	var stack []string
	var cycles [][]string

	nodes := make([]string, 0, len(edges))
	for k := range edges {
		nodes = append(nodes, k)
	}
	slices.Sort(nodes)

	var dfs func(u string)
	dfs = func(u string) {
		state[u] = visiting
		stack = append(stack, u)
		neighbors := slices.Clone(edges[u])
		slices.Sort(neighbors)
		for _, v := range neighbors {
			switch state[v] {
			case visiting:
				idx := slices.Index(stack, v)
				if idx >= 0 {
					cycle := append(slices.Clone(stack[idx:]), v)
					cycles = append(cycles, cycle)
				}
			case unvisited:
				dfs(v)
			}
		}
		stack = stack[:len(stack)-1]
		state[u] = visited
	}
	for _, n := range nodes {
		if state[n] == unvisited {
			dfs(n)
		}
	}
	return cycles
}
