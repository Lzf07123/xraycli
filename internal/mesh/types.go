// Package mesh implements cluster discovery, mTLS bootstrapping, YAML
// declarative orchestration, local reconciliation, observability, and
// lossless external Sub-Store publishing for xrayctl.
package mesh

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"
)

const (
	APIVersion             = "xrayctl/v1"
	KindClusterSpec        = "ClusterSpec"
	KindSubStoreCredential = "SubStoreCredentials"

	RoleEntry = "entry"
	RoleExit  = "exit"
	RoleRelay = "relay"
	RoleNone  = "none"
	RoleAuto  = "auto"

	ProtoVLESS = "vless"
	ProtoHy2   = "hy2"
	ProtoSocks = "socks"
	ProtoHTTP  = "http"

	ControlDomain      = "mesh-ctrl.xrayctl.internal"
	ControlVirtualPort = 443
	ControlUserEmail   = "mesh-ctrl@xrayctl.local"
	ExitUserEmail      = "mesh-exit@xrayctl.local"
	ExitHy2UserEmail   = "hy2-mesh-exit@xrayctl.local"
	DirectRoute        = "@direct"

	DefaultMeshDir       = "/var/lib/xrayctl/mesh"
	DefaultIssuerSocket  = "/run/xrayctl-mesh/issuer.sock"
	DefaultCredsFile     = "/var/lib/xrayctl/mesh/substore.secret.yaml"
	DefaultClusterYAML   = "/var/lib/xrayctl/mesh/cluster.yaml"
	DefaultFallbackRange = "49152-65535"

	CertValidity         = 365 * 24 * time.Hour
	CertRenewWindow      = 30 * 24 * time.Hour
	DefaultTokenTTL      = 30 * time.Minute
	MaxUpstreamsHardCap  = 32
	MaxEventsRingSize    = 200
	MaxClusterYAMLSize   = 512 << 10
	MaxMeshStateFileSize = 4 << 20
)

type LeaseState string

const (
	LeaseReady    LeaseState = "Ready"
	LeaseSuspect  LeaseState = "Suspect"
	LeaseOffline  LeaseState = "Offline"
	LeaseDraining LeaseState = "Draining"
	LeaseRemoved  LeaseState = "Removed"
)

type SyncPhase string

const (
	PhaseConverged SyncPhase = "Converged"
	PhasePending   SyncPhase = "Pending"
	PhaseApplying  SyncPhase = "Applying"
	PhaseDegraded  SyncPhase = "Degraded"
	PhaseFailed    SyncPhase = "Failed"
	PhaseOffline   SyncPhase = "Offline"
)

// Duration wraps time.Duration for clean YAML and JSON serialization.
type Duration struct {
	time.Duration
}

func (d Duration) MarshalYAML() (any, error) {
	return d.Duration.String(), nil
}

func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return errors.New("时间字段须为字符串，例如 30s、15m、168h")
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(node.Value))
	if err != nil {
		return fmt.Errorf("无效的时间格式 %q，%w", node.Value, err)
	}
	d.Duration = parsed
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.Duration.String())
}

func (d *Duration) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		parsed, err := time.ParseDuration(s)
		if err != nil {
			return err
		}
		d.Duration = parsed
		return nil
	}
	var ns int64
	if err := json.Unmarshal(data, &ns); err != nil {
		return err
	}
	d.Duration = time.Duration(ns)
	return nil
}

// ValidNodeRole reports whether role is a valid runtime data-plane role.
func ValidNodeRole(role string) bool {
	switch role {
	case RoleEntry, RoleExit, RoleRelay, RoleNone:
		return true
	default:
		return false
	}
}

// ValidMemberRole reports whether role is allowed for non-control-plane members.
func ValidMemberRole(role string) bool {
	switch role {
	case RoleEntry, RoleExit, RoleRelay:
		return true
	default:
		return false
	}
}

// CanConsumeUpstreams reports whether a role may attach cluster exit peers.
func CanConsumeUpstreams(role string) bool {
	return role == RoleEntry || role == RoleRelay
}

// CanProvideExit reports whether a role exposes mesh-exit direct egress.
func CanProvideExit(role string) bool {
	return role == RoleExit || role == RoleRelay
}

var (
	NodeNamePattern  = regexp.MustCompile(`^[A-Z]{2,3}[0-9]{2,4}$`)
	RegionPattern    = regexp.MustCompile(`^[A-Z]{2,3}$`)
	regionNumSplit   = regexp.MustCompile(`^([A-Z]{2,3})[-_]?([0-9]+)$`)
	digitsOnly       = regexp.MustCompile(`^[0-9]+$`)
	meshUUIDPattern  = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	meshHex64Pattern = regexp.MustCompile(`(?i)^[0-9a-f]{64}$`)
	meshShortIDPat   = regexp.MustCompile(`(?i)^[0-9a-f]{1,16}$`)
	meshDomainPat    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)
	ansiEscapePat    = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]`)
)

const MaxNodeSeq = 9999

// StripControlChars removes ANSI terminal escape sequences and ASCII/Unicode
// control characters from untrusted or diagnostic strings.
func StripControlChars(s string) string {
	cleaned := ansiEscapePat.ReplaceAllString(s, "")
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, cleaned)
}

// IsPublicMeshIPv4 reports whether ip is a routable public IPv4 address
// (excluding loopback, RFC1918, CGNAT 100.64/10, link-local/IMDS 169.254/16,
// benchmark 198.18/15, IETF protocol 192.0.0/24, 0.0.0.0/8, multicast, and reserved >= 224.0.0.0).
func IsPublicMeshIPv4(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	b := ip.As4()
	if b[0] == 0 || b[0] >= 224 {
		return false
	}
	if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
		return false // CGNAT RFC 6598
	}
	if b[0] == 198 && (b[1] == 18 || b[1] == 19) {
		return false // Benchmark RFC 2544
	}
	if b[0] == 192 && b[1] == 0 && b[2] == 0 {
		return false // IETF Protocol Assignments RFC 6890
	}
	return true
}

var (
	ipv6NAT64Prefix = netip.MustParsePrefix("64:ff9b::/96")
	ipv6DocPrefix   = netip.MustParsePrefix("2001:db8::/32")
)

// IsPublicMeshIP reports whether ip (IPv4 or IPv6) is a globally routable public
// unicast address, rejecting IPv4-mapped private addresses, ULA fc00::/7,
// link-local fe80::/10, loopback, multicast, and NAT64-embedded private IPv4.
func IsPublicMeshIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if ip.Is4() {
		return IsPublicMeshIPv4(ip)
	}
	if !ip.IsGlobalUnicast() || ipv6DocPrefix.Contains(ip) {
		return false
	}
	if ipv6NAT64Prefix.Contains(ip) {
		b := ip.As16()
		embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		return IsPublicMeshIPv4(embedded)
	}
	return true
}

// ValidateHostForMesh validates a mesh node or exit endpoint host string.
func ValidateHostForMesh(host string, allowLoopback bool) error {
	h := strings.TrimSpace(host)
	if h == "" || len(h) > 253 || strings.IndexFunc(h, unicode.IsControl) >= 0 {
		return errors.New("主机地址为空或格式无效")
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if !ip.Is4() {
			return errors.New("节点地址必须为 IPv4 或域名")
		}
		if allowLoopback && ip.IsLoopback() {
			return nil
		}
		if !IsPublicMeshIPv4(ip) {
			return fmt.Errorf("拒绝非公网 IPv4 地址 %s", ip.String())
		}
		return nil
	}
	lower := strings.ToLower(strings.TrimSuffix(h, "."))
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") || strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".internal") {
		return fmt.Errorf("拒绝内部域名 %q", h)
	}
	if !meshDomainPat.MatchString(lower) {
		return fmt.Errorf("主机地址 %q 格式无效", h)
	}
	return nil
}

// ValidateExitEndpoint strictly validates a worker-reported or compiled ExitEndpoint.
func ValidateExitEndpoint(ep ExitEndpoint, allowLoopback bool) error {
	if ep.Protocol != ProtoVLESS && ep.Protocol != ProtoHy2 {
		return fmt.Errorf("不支持的出口协议 %q", ep.Protocol)
	}
	if err := ValidateHostForMesh(ep.Host, allowLoopback); err != nil {
		return fmt.Errorf("出口主机无效，%w", err)
	}
	if ep.Port < 1 || ep.Port > 65535 {
		return fmt.Errorf("出口端口 %d 无效", ep.Port)
	}
	if err := ValidateHostForMesh(ep.SNI, allowLoopback); err != nil {
		return fmt.Errorf("出口 SNI 无效，%w", err)
	}
	switch ep.Protocol {
	case ProtoVLESS:
		if !meshUUIDPattern.MatchString(ep.UUID) {
			return errors.New("VLESS 出口 UUID 无效")
		}
		if ep.PublicKey == "" || len(ep.PublicKey) > 128 {
			return errors.New("VLESS 出口 PublicKey 无效")
		}
		if raw, err := base64.RawURLEncoding.DecodeString(ep.PublicKey); err != nil || len(raw) == 0 {
			if strings.IndexFunc(ep.PublicKey, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
				return errors.New("VLESS 出口 PublicKey 格式无效")
			}
		}
		if !meshShortIDPat.MatchString(ep.ShortID) || len(ep.ShortID)%2 != 0 {
			return errors.New("VLESS 出口 ShortID 格式无效")
		}
	case ProtoHy2:
		if strings.TrimSpace(ep.Auth) == "" || len(ep.Auth) > 512 || strings.IndexFunc(ep.Auth, unicode.IsControl) >= 0 {
			return errors.New("Hy2 出口认证凭据无效")
		}
		if ep.Pin != "" {
			cleanPin := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(ep.Pin), ":", ""))
			if !meshHex64Pattern.MatchString(cleanPin) {
				return errors.New("Hy2 出口 pinSHA256 格式无效")
			}
		}
	}
	return nil
}

var chineseRegionAliases = map[string]string{
	"香港":   "HK",
	"台湾":   "TW",
	"台灣":   "TW",
	"日本":   "JP",
	"新加坡":  "SG",
	"美国":   "US",
	"美國":   "US",
	"韩国":   "KR",
	"韓國":   "KR",
	"英国":   "UK",
	"英國":   "UK",
	"德国":   "DE",
	"德國":   "DE",
	"法国":   "FR",
	"法國":   "FR",
	"荷兰":   "NL",
	"荷蘭":   "NL",
	"加拿大":  "CA",
	"澳大利亚": "AU",
	"澳洲":   "AU",
}

// NormalizeRegion normalizes an ASCII region code or supported Chinese alias.
func NormalizeRegion(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if alias, ok := chineseRegionAliases[s]; ok {
		return alias
	}
	upper := strings.ToUpper(s)
	if RegionPattern.MatchString(upper) {
		return upper
	}
	return ""
}

// ExtractRegionAndTags extracts the first region code (plus optional number
// hint) from a node's initialization tags and returns remaining auxiliary tags.
func ExtractRegionAndTags(tags []string) (region string, hintNum int, auxTags []string) {
	skipIdx := -1
	for i, raw := range tags {
		if i == skipIdx {
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if region == "" {
			if r, n, consumedNext := matchRegionToken(trimmed, tags, i); r != "" {
				region, hintNum = r, n
				if consumedNext {
					skipIdx = i + 1
				}
				continue
			}
		}
		if !slices.Contains(auxTags, trimmed) {
			auxTags = append(auxTags, trimmed)
		}
	}
	return region, hintNum, auxTags
}

func matchRegionToken(token string, all []string, idx int) (string, int, bool) {
	// Exact alias or 2-3 letter region code.
	if r := NormalizeRegion(token); r != "" {
		if idx+1 < len(all) {
			next := strings.TrimSpace(all[idx+1])
			if digitsOnly.MatchString(next) {
				if n, err := strconv.Atoi(next); err == nil && n > 0 {
					return r, n, true
				}
			}
		}
		return r, 0, false
	}
	// Chinese alias followed by digits or separator + digits, e.g., "台湾01" or "台湾-1".
	for alias, code := range chineseRegionAliases {
		if strings.HasPrefix(token, alias) {
			rest := strings.TrimLeft(strings.TrimPrefix(token, alias), "-_. ")
			if digitsOnly.MatchString(rest) {
				if n, err := strconv.Atoi(rest); err == nil && n > 0 {
					return code, n, false
				}
			}
		}
	}
	// ASCII region + number, e.g. TW01, TW-1, hk_2, "TW 01".
	parts := strings.FieldsFunc(strings.ToUpper(token), func(r rune) bool {
		return strings.ContainsRune("-_. ", r)
	})
	if len(parts) == 2 && RegionPattern.MatchString(parts[0]) && digitsOnly.MatchString(parts[1]) {
		if n, err := strconv.Atoi(parts[1]); err == nil && n > 0 {
			return parts[0], n, false
		}
	}
	upper := strings.ToUpper(token)
	if m := regionNumSplit.FindStringSubmatch(upper); m != nil {
		if n, err := strconv.Atoi(m[2]); err == nil && n > 0 {
			return m[1], n, false
		}
	}
	return "", 0, false
}

// FormatNodeName formats a region code and positive sequence number using
// at least 2 zero-padded digits (e.g. TW01, TW99, TW100).
func FormatNodeName(region string, seq int) string {
	if seq < 1 {
		seq = 1
	}
	return fmt.Sprintf("%s%02d", strings.ToUpper(region), seq)
}

// ParseNodeName splits a valid NodeName (e.g. "TW01") into region and number.
func ParseNodeName(name string) (string, int, bool) {
	if !NodeNamePattern.MatchString(name) {
		return "", 0, false
	}
	m := regionNumSplit.FindStringSubmatch(name)
	if m == nil {
		return "", 0, false
	}
	n, err := strconv.Atoi(m[2])
	if err != nil || n < 1 {
		return "", 0, false
	}
	return m[1], n, true
}

// AllocateNodeName allocates a cluster-wide unique NodeName following the
// Layer 2 priority rules: explicit --name -> tag hint -> monotonic sequence
// per region -> ND fallback. Retired names are never renumbered.
func AllocateNodeName(explicitName, region string, hintNum int, used map[string]bool, nextSeq map[string]int) (name string, adjusted bool, err error) {
	if nextSeq == nil {
		nextSeq = map[string]int{}
	}
	if explicitName != "" {
		explicitName = strings.ToUpper(strings.TrimSpace(explicitName))
		if !NodeNamePattern.MatchString(explicitName) {
			return "", false, fmt.Errorf("节点名称 %q 不符合集群编号规范（须为 2-3 位大写地区码+2-4位数字，如 HK01、TW01）", explicitName)
		}
		if used[explicitName] {
			return "", false, fmt.Errorf("节点名称 %q 已被集群占用", explicitName)
		}
		if r, num, ok := ParseNodeName(explicitName); ok && num >= nextSeq[r] && num < MaxNodeSeq {
			nextSeq[r] = num + 1
		}
		return explicitName, false, nil
	}
	reg := NormalizeRegion(region)
	if reg == "" {
		reg = "ND"
	}
	if hintNum > 0 && hintNum <= MaxNodeSeq {
		candidate := FormatNodeName(reg, hintNum)
		if !used[candidate] {
			if hintNum >= nextSeq[reg] && hintNum < MaxNodeSeq {
				nextSeq[reg] = hintNum + 1
			}
			return candidate, false, nil
		}
		adjusted = true
	}
	seq := nextSeq[reg]
	if seq < 1 {
		seq = 1
	}
	for seq <= MaxNodeSeq {
		candidate := FormatNodeName(reg, seq)
		seq++
		if !used[candidate] {
			nextSeq[reg] = seq
			return candidate, adjusted, nil
		}
	}
	return "", false, fmt.Errorf("地区 %s 可用节点编号已耗尽（上限 %d）", reg, MaxNodeSeq)
}

// --- YAML ClusterSpec schema ---

type ClusterSpec struct {
	APIVersion    string             `yaml:"apiVersion" json:"apiVersion"`
	Kind          string             `yaml:"kind" json:"kind"`
	Nodes         NodesConfig        `yaml:"nodes,omitempty" json:"nodes,omitempty"`
	SubStore      SubStoreConfig     `yaml:"substore,omitempty" json:"substore,omitempty"`
	Subscriptions []SubscriptionSpec `yaml:"subscriptions" json:"subscriptions"`
}

type NodesConfig struct {
	RoleByRegion     map[string]string      `yaml:"roleByRegion,omitempty" json:"roleByRegion,omitempty"`
	Maintenance      MaintenanceConfig      `yaml:"maintenance,omitempty" json:"maintenance,omitempty"`
	ProtocolDefaults ProtocolDefaultsConfig `yaml:"protocolDefaults,omitempty" json:"protocolDefaults,omitempty"`
}

type MaintenanceConfig struct {
	HeartbeatInterval   Duration `yaml:"heartbeatInterval,omitempty" json:"heartbeatInterval,omitempty"`
	SuspectThreshold    int      `yaml:"suspectThreshold,omitempty" json:"suspectThreshold,omitempty"`
	OfflineGrace        Duration `yaml:"offlineGrace,omitempty" json:"offlineGrace,omitempty"`
	TombstoneTTL        Duration `yaml:"tombstoneTTL,omitempty" json:"tombstoneTTL,omitempty"`
	SyncDebounce        Duration `yaml:"syncDebounce,omitempty" json:"syncDebounce,omitempty"`
	RestartCooldown     Duration `yaml:"restartCooldown,omitempty" json:"restartCooldown,omitempty"`
	MaxAutoRevisions    int      `yaml:"maxAutoRevisions,omitempty" json:"maxAutoRevisions,omitempty"`
	MaxUpstreamsPerNode int      `yaml:"maxUpstreamsPerNode,omitempty" json:"maxUpstreamsPerNode,omitempty"`
}

func DefaultMaintenanceConfig() MaintenanceConfig {
	return MaintenanceConfig{
		HeartbeatInterval:   Duration{30 * time.Second},
		SuspectThreshold:    3,
		OfflineGrace:        Duration{15 * time.Minute},
		TombstoneTTL:        Duration{168 * time.Hour},
		SyncDebounce:        Duration{15 * time.Second},
		RestartCooldown:     Duration{3 * time.Minute},
		MaxAutoRevisions:    10,
		MaxUpstreamsPerNode: 16,
	}
}

type ProtocolDefaultsConfig struct {
	Hy2 Hy2DefaultsConfig `yaml:"hy2,omitempty" json:"hy2,omitempty"`
}

type Hy2DefaultsConfig struct {
	PortMode      string `yaml:"portMode,omitempty" json:"portMode,omitempty"`
	FallbackRange string `yaml:"fallbackRange,omitempty" json:"fallbackRange,omitempty"`
	CertMode      string `yaml:"certMode,omitempty" json:"certMode,omitempty"`
	AutoRenewDays *int   `yaml:"autoRenewDays,omitempty" json:"autoRenewDays,omitempty"`
}

func DefaultHy2DefaultsConfig() Hy2DefaultsConfig {
	renew := 30
	return Hy2DefaultsConfig{
		PortMode:      "same",
		FallbackRange: DefaultFallbackRange,
		CertMode:      "self-signed",
		AutoRenewDays: &renew,
	}
}

type SubStoreConfig struct {
	CredentialsFile string `yaml:"credentialsFile,omitempty" json:"credentialsFile,omitempty"`
	DefaultBackend  string `yaml:"defaultBackend,omitempty" json:"defaultBackend,omitempty"`
	DefaultFormat   string `yaml:"defaultFormat,omitempty" json:"defaultFormat,omitempty"`
	EmptyGuard      *bool  `yaml:"emptyGuard,omitempty" json:"emptyGuard,omitempty"`
}

type SubscriptionSpec struct {
	Name       string      `yaml:"name" json:"name"`
	Backend    string      `yaml:"backend,omitempty" json:"backend,omitempty"`
	TargetKind string      `yaml:"targetKind,omitempty" json:"targetKind,omitempty"`
	Format     string      `yaml:"format,omitempty" json:"format,omitempty"`
	Enabled    *bool       `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	EmptyGuard *bool       `yaml:"emptyGuard,omitempty" json:"emptyGuard,omitempty"`
	MaxRoutes  int         `yaml:"maxRoutes,omitempty" json:"maxRoutes,omitempty"`
	Routes     []RouteRule `yaml:"routes" json:"routes"`
}

func (s SubscriptionSpec) IsEnabled() bool {
	return s.Enabled == nil || *s.Enabled
}

type RouteRule struct {
	Kind          string          `yaml:"kind" json:"kind"`
	Entry         SelectorSpec    `yaml:"entry" json:"entry"`
	Exit          *SelectorSpec   `yaml:"exit,omitempty" json:"exit,omitempty"`
	ExcludeCombos []ProtocolCombo `yaml:"excludeCombos,omitempty" json:"excludeCombos,omitempty"`
	IncludeStatic []string        `yaml:"includeStatic,omitempty" json:"includeStatic,omitempty"`
}

type SelectorSpec struct {
	Regions           []string `yaml:"regions,omitempty" json:"regions,omitempty"`
	ExcludeRegions    []string `yaml:"excludeRegions,omitempty" json:"excludeRegions,omitempty"`
	Roles             []string `yaml:"roles,omitempty" json:"roles,omitempty"`
	Nodes             []string `yaml:"nodes,omitempty" json:"nodes,omitempty"`
	ExcludeNodes      []string `yaml:"excludeNodes,omitempty" json:"excludeNodes,omitempty"`
	Tags              []string `yaml:"tags,omitempty" json:"tags,omitempty"`
	ExcludeTags       []string `yaml:"excludeTags,omitempty" json:"excludeTags,omitempty"`
	Protocol          string   `yaml:"protocol,omitempty" json:"protocol,omitempty"`
	Protocols         []string `yaml:"protocols,omitempty" json:"protocols,omitempty"`
	ExcludeSelfRegion *bool    `yaml:"excludeSelfRegion,omitempty" json:"excludeSelfRegion,omitempty"`
	MaxExitsPerEntry  int      `yaml:"maxExitsPerEntry,omitempty" json:"maxExitsPerEntry,omitempty"`
}

func (s SelectorSpec) ResolvedProtocols() []string {
	if s.Protocol != "" {
		return []string{strings.ToLower(strings.TrimSpace(s.Protocol))}
	}
	out := make([]string, 0, len(s.Protocols))
	for _, p := range s.Protocols {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

type ProtocolCombo struct {
	Entry string `yaml:"entry" json:"entry"`
	Exit  string `yaml:"exit" json:"exit"`
}

// --- Sub-Store Credentials YAML schema ---

type SubStoreCredentials struct {
	APIVersion string                     `yaml:"apiVersion" json:"apiVersion"`
	Kind       string                     `yaml:"kind" json:"kind"`
	Backends   map[string]SubStoreBackend `yaml:"backends" json:"backends"`
}

type SubStoreBackend struct {
	BackendURL string            `yaml:"backendUrl" json:"backendUrl"`
	Timeout    Duration          `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Headers    map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
}

// --- Runtime cluster protocol models ---

type ControlPlaneEndpoint struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	SNI         string `json:"sni"`
	PublicKey   string `json:"public_key"`
	ShortID     string `json:"short_id"`
	ControlUUID string `json:"control_uuid"`
	CACertHash  string `json:"ca_cert_hash"`
	ControlPort int    `json:"control_port,omitempty"` // Only used locally on the control plane itself.
}

type ExitEndpoint struct {
	Protocol  string `json:"protocol"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	SNI       string `json:"sni"`
	UUID      string `json:"uuid,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
	ShortID   string `json:"short_id,omitempty"`
	Auth      string `json:"auth,omitempty"`
	Pin       string `json:"pin,omitempty"`
}

type DesiredUpstream struct {
	Name     string       `json:"name"`
	PeerID   string       `json:"peer_id"`
	PeerName string       `json:"peer_name"`
	PeerRole string       `json:"peer_role,omitempty"`
	PeerTags []string     `json:"peer_tags,omitempty"`
	PeerGen  uint64       `json:"peer_gen"`
	Protocol string       `json:"protocol"`
	Endpoint ExitEndpoint `json:"endpoint"`
}

type DesiredHy2 struct {
	Enabled       bool   `json:"enabled"`
	PortMode      string `json:"port_mode,omitempty"`
	FallbackRange string `json:"fallback_range,omitempty"`
	CertMode      string `json:"cert_mode,omitempty"`
	AutoRenewDays int    `json:"auto_renew_days,omitempty"`
}

const (
	EgressNoProxy        = "no_proxy"
	EgressBlocked        = "blocked"
	EgressDirect         = "direct"
	EgressRelay          = "relay"
	EgressRelayAndDirect = "relay_and_direct"
)

type NodeSpec struct {
	ClusterID      string                 `json:"cluster_id"`
	NodeID         string                 `json:"node_id"`
	NodeName       string                 `json:"node_name"`
	Role           string                 `json:"role"`
	DesiredGen     uint64                 `json:"desired_gen"`
	DesiredHash    string                 `json:"desired_hash"`
	ControlPlanes  []ControlPlaneEndpoint `json:"control_planes,omitempty"`
	Maintenance    MaintenanceConfig      `json:"maintenance"`
	Hy2            DesiredHy2             `json:"hy2"`
	AllowDirect    bool                   `json:"allow_direct"`
	DirectPolicy   string                 `json:"direct_policy,omitempty"`
	NoProxy        bool                   `json:"no_proxy,omitempty"`
	ExposeExit     bool                   `json:"expose_exit,omitempty"`
	ExposeHy2Exit  bool                   `json:"expose_hy2_exit,omitempty"`
	Upstreams      []DesiredUpstream      `json:"upstreams,omitempty"`
	RevokedPeerIDs []string               `json:"revoked_peer_ids,omitempty"`
	SubMemberships []string               `json:"sub_memberships,omitempty"`
	Signature      string                 `json:"signature,omitempty"`
	SigningCertPEM string                 `json:"signing_cert_pem,omitempty"`
}

// ComputeHash calculates a deterministic SHA-256 hash of the functional parts
// of NodeSpec, excluding DesiredGen, DesiredHash, and signature envelope fields.
func (s NodeSpec) ComputeHash() string {
	clone := s
	clone.DesiredGen = 0
	clone.DesiredHash = ""
	clone.Signature = ""
	clone.SigningCertPEM = ""
	raw, _ := json.Marshal(clone)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

// Redacted returns a deep copy of NodeSpec with ControlUUID, exit UUIDs,
// and Hy2 passwords replaced by "[REDACTED]" for safe CLI/JSON display.
func (s NodeSpec) Redacted() NodeSpec {
	out := s
	if len(s.ControlPlanes) > 0 {
		out.ControlPlanes = make([]ControlPlaneEndpoint, len(s.ControlPlanes))
		for i, cp := range s.ControlPlanes {
			if cp.ControlUUID != "" {
				cp.ControlUUID = "[REDACTED]"
			}
			if cp.PublicKey != "" {
				cp.PublicKey = "[REDACTED]"
			}
			if cp.ShortID != "" {
				cp.ShortID = "[REDACTED]"
			}
			out.ControlPlanes[i] = cp
		}
	}
	if len(s.Upstreams) > 0 {
		out.Upstreams = make([]DesiredUpstream, len(s.Upstreams))
		for i, u := range s.Upstreams {
			if u.Endpoint.UUID != "" {
				u.Endpoint.UUID = "[REDACTED]"
			}
			if u.Endpoint.PublicKey != "" {
				u.Endpoint.PublicKey = "[REDACTED]"
			}
			if u.Endpoint.ShortID != "" {
				u.Endpoint.ShortID = "[REDACTED]"
			}
			if u.Endpoint.Auth != "" {
				u.Endpoint.Auth = "[REDACTED]"
			}
			u.PeerTags = slices.Clone(u.PeerTags)
			out.Upstreams[i] = u
		}
	}
	out.RevokedPeerIDs = slices.Clone(s.RevokedPeerIDs)
	out.SubMemberships = slices.Clone(s.SubMemberships)
	out.Signature = ""
	out.SigningCertPEM = ""
	return out
}

// Redacted returns a copy of CompiledCluster with all node spec credentials redacted.
func (c CompiledCluster) Redacted() CompiledCluster {
	out := c
	if len(c.NodeSpecs) > 0 {
		out.NodeSpecs = make(map[string]NodeSpec, len(c.NodeSpecs))
		for id, ns := range c.NodeSpecs {
			out.NodeSpecs[id] = ns.Redacted()
		}
	}
	out.SubOrder = slices.Clone(c.SubOrder)
	out.Warnings = slices.Clone(c.Warnings)
	return out
}

var (
	ErrRootTrustMissing   = errors.New("集群根信任记录缺失")
	ErrRootTrustInvalid   = errors.New("集群根信任记录无效或权限异常")
	ErrSpecNotInitialized = errors.New("集群节点期望配置尚未初始化")
	ErrRevokedListMissing = errors.New("集群节点吊销列表缺失")
)

// RootTrust stores immutable cluster trust anchor metadata in a root-only file
// (mesh/root_trust.json, 0600 root:root) outside _xrayctl-mesh's write boundary.
type RootTrust struct {
	ClusterID      string    `json:"cluster_id"`
	NodeID         string    `json:"node_id"`
	NodeName       string    `json:"node_name"`
	IsControlPlane bool      `json:"is_control_plane"`
	CACertPEM      string    `json:"ca_cert_pem"`
	SavedAt        time.Time `json:"saved_at"`
}

// ValidateRootTrust checks that a RootTrust record has valid cluster/node IDs
// and a parseable CA certificate.
func ValidateRootTrust(trust RootTrust) error {
	if strings.TrimSpace(trust.ClusterID) == "" {
		return fmt.Errorf("%w: 缺少 cluster_id", ErrRootTrustInvalid)
	}
	if strings.TrimSpace(trust.NodeID) == "" {
		return fmt.Errorf("%w: 缺少 node_id", ErrRootTrustInvalid)
	}
	if strings.TrimSpace(trust.CACertPEM) == "" {
		return fmt.Errorf("%w: 缺少 ca_cert_pem", ErrRootTrustInvalid)
	}
	caCert, err := ParseCertPEM(trust.CACertPEM)
	if err != nil || !caCert.IsCA {
		return fmt.Errorf("%w: 集群根 CA 证书无效", ErrRootTrustInvalid)
	}
	return nil
}

func LoadRootTrust(meshDir string) (RootTrust, error) {
	path := filepath.Join(meshDir, "root_trust.json")
	data, err := ReadPrivateFileSafe(path, MaxMeshStateFileSize)
	if err != nil {
		if os.IsNotExist(err) {
			return RootTrust{}, fmt.Errorf("%w (%s)", ErrRootTrustMissing, path)
		}
		return RootTrust{}, fmt.Errorf("%w (%s): %s", ErrRootTrustInvalid, path, SanitizeMessage(err.Error()))
	}
	var trust RootTrust
	if err := json.Unmarshal(data, &trust); err != nil {
		return RootTrust{}, fmt.Errorf("%w: 解析 root_trust.json 失败", ErrRootTrustInvalid)
	}
	if err := ValidateRootTrust(trust); err != nil {
		return RootTrust{}, err
	}
	return trust, nil
}

func SaveRootTrust(meshDir string, trust RootTrust) error {
	if err := ValidateRootTrust(trust); err != nil {
		return err
	}
	if trust.SavedAt.IsZero() {
		trust.SavedAt = time.Now().UTC()
	}
	path := filepath.Join(meshDir, "root_trust.json")
	return WriteFileAtomic(path, MarshalPrettyJSON(trust), 0600)
}

// SemanticRouteKey uniquely identifies a logical route for Layer 1 deduplication
// and rollout coverage comparison.
type SemanticRouteKey struct {
	EntryNodeID   string `json:"entry_node_id"`
	EntryProtocol string `json:"entry_protocol"`
	ExitKind      string `json:"exit_kind"` // "direct" | "mesh" | "static"
	ExitKey       string `json:"exit_key"`  // "@direct" | peer NodeID | static upstream name
	ExitProtocol  string `json:"exit_protocol"`
}

func (k SemanticRouteKey) String() string {
	return fmt.Sprintf("%s/%s->%s:%s/%s", k.EntryNodeID, k.EntryProtocol, k.ExitKind, k.ExitKey, k.ExitProtocol)
}

// PublishedRoute represents a verified active client route reported back to the
// control plane. It never carries server private keys or third-party proxy passwords.
type PublishedRoute struct {
	EntryNodeID   string `json:"entry_node_id"`
	EntryNodeName string `json:"entry_node_name"`
	EntryRole     string `json:"entry_role"`
	EntryProtocol string `json:"entry_protocol"` // vless | hy2
	ExitKind      string `json:"exit_kind"`      // direct | mesh | static
	ExitKey       string `json:"exit_key"`       // @direct | peer NodeID | static upstream name
	ExitNodeName  string `json:"exit_node_name,omitempty"`
	ExitProtocol  string `json:"exit_protocol"` // direct | vless | hy2 | socks | http
	UpstreamName  string `json:"upstream_name"` // local upstream name or @direct
	DisplayName   string `json:"display_name"`
	Emergency     bool   `json:"emergency,omitempty"`

	// Client-facing connection parameters only.
	Host      string `json:"host"`
	Port      int    `json:"port"`
	SNI       string `json:"sni"`
	UUID      string `json:"uuid,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
	ShortID   string `json:"short_id,omitempty"`
	MLKEMHint bool   `json:"mlkem_hint,omitempty"`
	Auth      string `json:"auth,omitempty"`
	Pin       string `json:"pin,omitempty"`
}

func (r PublishedRoute) SemanticKey() SemanticRouteKey {
	return SemanticRouteKey{
		EntryNodeID:   r.EntryNodeID,
		EntryProtocol: r.EntryProtocol,
		ExitKind:      r.ExitKind,
		ExitKey:       r.ExitKey,
		ExitProtocol:  r.ExitProtocol,
	}
}

// ConnectionFingerprint returns the Layer 2 deduplication key based on actual
// client connection credentials and endpoint.
func (r PublishedRoute) ConnectionFingerprint() string {
	if r.EntryProtocol == ProtoHy2 {
		return fmt.Sprintf("hy2|%s|%d|%s|%s|%s", r.Host, r.Port, r.Auth, r.SNI, r.Pin)
	}
	return fmt.Sprintf("vless|%s|%d|%s|%s|%s|%s", r.Host, r.Port, r.UUID, r.SNI, r.PublicKey, r.ShortID)
}

type Condition struct {
	Type      string    `json:"type"`
	Status    string    `json:"status"` // pass | warn | fail | skipped
	Reason    string    `json:"reason,omitempty"`
	Message   string    `json:"message"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SoftwareVersion is informational. It never participates in target hashes or routing.
type SoftwareVersion struct {
	Version     string `json:"version"`
	CoreVersion string `json:"core_version"`
	BuildNumber string `json:"build_number"`
	GitCommit   string `json:"git_commit"`
}

var (
	cliVersionPattern  = regexp.MustCompile(`^v[0-9]{1,5}\.[0-9]{1,5}(\.[0-9]{1,5})?$`)
	coreVersionPattern = regexp.MustCompile(`^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$`)
	buildNumberPattern = regexp.MustCompile(`^(dev|[1-9][0-9]{0,18})$`)
	commitPattern      = regexp.MustCompile(`^(unknown|[a-f0-9]{40}|[a-f0-9]{64})$`)
)

// Validated drops malformed labels independently, including on old mixed fleets.
func (v SoftwareVersion) Validated() SoftwareVersion {
	if !cliVersionPattern.MatchString(v.Version) {
		v.Version = ""
	}
	if !coreVersionPattern.MatchString(v.CoreVersion) {
		v.CoreVersion = ""
	}
	if !buildNumberPattern.MatchString(v.BuildNumber) {
		v.BuildNumber = ""
	}
	if !commitPattern.MatchString(v.GitCommit) {
		v.GitCommit = ""
	}
	return v
}

type NodeStatus struct {
	Software        SoftwareVersion  `json:"software,omitzero"`
	UptimeSeconds   int64            `json:"uptime_seconds,omitempty"`
	NodeID          string           `json:"node_id"`
	NodeName        string           `json:"node_name"`
	Region          string           `json:"region,omitempty"`
	Tags            []string         `json:"tags,omitempty"`
	Role            string           `json:"role"`
	Host            string           `json:"host"`
	Port            int              `json:"port"`
	SNI             string           `json:"sni"`
	PublicKey       string           `json:"public_key,omitempty"`
	ShortID         string           `json:"short_id,omitempty"`
	Hy2Enabled      bool             `json:"hy2_enabled,omitempty"`
	Hy2Port         int              `json:"hy2_port,omitempty"`
	Hy2SNI          string           `json:"hy2_sni,omitempty"`
	Hy2Pin          string           `json:"hy2_pin,omitempty"`
	Hy2SelfSigned   bool             `json:"hy2_self_signed,omitempty"`
	Hy2ExpiresAt    time.Time        `json:"hy2_expires_at,omitempty"`
	ExitEndpoints   []ExitEndpoint   `json:"exit_endpoints,omitempty"`
	StaticUpstreams []string         `json:"static_upstreams,omitempty"`
	SeenGen         uint64           `json:"seen_gen"`
	SeenHash        string           `json:"seen_hash,omitempty"`
	AppliedGen      uint64           `json:"applied_gen"`
	AppliedHash     string           `json:"applied_hash,omitempty"`
	ActiveRevision  string           `json:"active_revision,omitempty"`
	SyncPhase       SyncPhase        `json:"sync_phase"`
	SyncError       string           `json:"sync_error,omitempty"`
	EgressMode      string           `json:"egress_mode,omitempty"`
	RetryAfter      time.Time        `json:"retry_after,omitempty"`
	CertExpiresAt   time.Time        `json:"cert_expires_at,omitempty"`
	Conditions      []Condition      `json:"conditions,omitempty"`
	PublishedRoutes []PublishedRoute `json:"published_routes,omitempty"`
	Draining        bool             `json:"draining,omitempty"`
	UpdatedAt       time.Time        `json:"updated_at"`
}

type ClusterNodeRecord struct {
	NodeID           string     `json:"node_id"`
	NodeName         string     `json:"node_name"`
	Region           string     `json:"region,omitempty"`
	Tags             []string   `json:"tags,omitempty"`
	Role             string     `json:"role"`
	IsControlPlane   bool       `json:"is_control_plane,omitempty"`
	LeaseState       LeaseState `json:"lease_state"`
	JoinedAt         time.Time  `json:"joined_at"`
	LastHeartbeat    time.Time  `json:"last_heartbeat"`
	MissedHeartbeats int        `json:"missed_heartbeats,omitempty"`
	OfflineSince     time.Time  `json:"offline_since,omitempty"`
	DrainingSince    time.Time  `json:"draining_since,omitempty"`
	StateGen         uint64     `json:"state_gen"`
	Status           NodeStatus `json:"status"`
	DesiredSpec      NodeSpec   `json:"desired_spec"`
}

type ClusterState struct {
	ClusterID      string                       `json:"cluster_id"`
	SpecGen        uint64                       `json:"spec_gen"`
	ControlPlanes  []ControlPlaneEndpoint       `json:"control_planes"`
	NextSeq        map[string]int               `json:"next_seq"`
	UsedNames      map[string]bool              `json:"used_names"`
	Nodes          map[string]ClusterNodeRecord `json:"nodes"`
	DeletedNodeIDs map[string]time.Time         `json:"deleted_node_ids,omitempty"`
	LastCompiledAt time.Time                    `json:"last_compiled_at,omitempty"`
	UpdatedAt      time.Time                    `json:"updated_at"`
}

type AgentIdentity struct {
	ClusterID      string                 `json:"cluster_id"`
	NodeID         string                 `json:"node_id"`
	NodeName       string                 `json:"node_name"`
	Role           string                 `json:"role"`
	IsControlPlane bool                   `json:"is_control_plane,omitempty"`
	ControlPlanes  []ControlPlaneEndpoint `json:"control_planes"`
	PrivateKeyPEM  string                 `json:"private_key_pem"`
	ClientCertPEM  string                 `json:"client_cert_pem"`
	CACertPEM      string                 `json:"ca_cert_pem"`
	ServerCertPEM  string                 `json:"server_cert_pem,omitempty"`
	ServerKeyPEM   string                 `json:"server_key_pem,omitempty"`
	JoinedAt       time.Time              `json:"joined_at"`
}

type LocalPolicy struct {
	Auto              *bool    `json:"auto,omitempty"`
	FreezeProtocols   bool     `json:"freeze_protocols,omitempty"`
	MatchRoles        []string `json:"match_roles,omitempty"`
	MatchRegions      []string `json:"match_regions,omitempty"`
	ExcludeRegions    []string `json:"exclude_regions,omitempty"`
	ExcludeSelfRegion *bool    `json:"exclude_self_region,omitempty"`
	MatchTags         []string `json:"match_tags,omitempty"`
	ExcludeTags       []string `json:"exclude_tags,omitempty"`
	IncludePeers      []string `json:"include_peers,omitempty"`
	ExcludePeers      []string `json:"exclude_peers,omitempty"`
	Protocols         []string `json:"protocols,omitempty"`
	MaxUpstreams      int      `json:"max_upstreams,omitempty"`
	AllowDirect       *bool    `json:"allow_direct,omitempty"`
}

func (p LocalPolicy) AutoEnabled() bool {
	return p.Auto == nil || *p.Auto
}

type TombstoneLink struct {
	Suffix string `json:"suffix"`
	Auth   string `json:"auth,omitempty"`
}

type TombstoneEntry struct {
	PeerID       string                   `json:"peer_id"`
	PeerName     string                   `json:"peer_name"`
	Protocol     string                   `json:"protocol"`
	UpstreamName string                   `json:"upstream_name"`
	Links        map[string]TombstoneLink `json:"links"` // key: "vless" | "hy2"
	DeletedAt    time.Time                `json:"deleted_at"`
	ExpiresAt    time.Time                `json:"expires_at"`
}

type TombstoneStore struct {
	Entries []TombstoneEntry `json:"entries"`
}

// Event represents a single sanitized lifecycle transition in events.jsonl.
type Event struct {
	Timestamp    time.Time `json:"timestamp"`
	Level        string    `json:"level"` // info | warn | error
	Type         string    `json:"type"`
	NodeID       string    `json:"node_id,omitempty"`
	NodeName     string    `json:"node_name,omitempty"`
	Subscription string    `json:"subscription,omitempty"`
	Reason       string    `json:"reason,omitempty"`
	Message      string    `json:"message"`
}

// WriteFileAtomic writes data to a temporary file in the target directory,
// chmods, fsyncs, and atomically renames it into place.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".mesh-tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if tmp != "" {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	tmp = ""
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func MarshalPrettyJSON(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}
