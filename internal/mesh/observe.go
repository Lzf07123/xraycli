package mesh

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	secretURIPattern   = regexp.MustCompile(`(?i)(vless|hysteria2|hy2|socks5?h?|https?)://[^\s"'<>]+`)
	secretUUIDPattern  = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	secretTokenPattern = regexp.MustCompile(`xrayctl-join://[A-Za-z0-9_-]+`)
	secretPEMPattern   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
)

// SanitizeMessage removes any credential-bearing URIs, HTTP(S) secret paths,
// PEM blocks, join tokens, UUIDs, control/ANSI sequences, and explicitly
// provided secrets from diagnostic messages and events.
func SanitizeMessage(msg string, extraSecrets ...string) string {
	out := StripControlChars(msg)
	for _, s := range extraSecrets {
		if len(s) >= 6 {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
			// Also redact normalized base URL if caller passed a full endpoint URL.
			if strings.HasPrefix(strings.ToLower(s), "http://") || strings.HasPrefix(strings.ToLower(s), "https://") {
				if norm := normalizeSubStoreBaseURL(s); len(norm) >= 6 && norm != s {
					out = strings.ReplaceAll(out, norm, "[REDACTED]")
				}
			}
		}
	}
	out = secretPEMPattern.ReplaceAllString(out, "[REDACTED_PEM]")
	out = secretTokenPattern.ReplaceAllString(out, "[REDACTED_JOIN_TOKEN]")
	out = secretURIPattern.ReplaceAllStringFunc(out, func(match string) string {
		scheme, _, _ := strings.Cut(match, "://")
		lowerScheme := strings.ToLower(scheme)
		if lowerScheme == "http" || lowerScheme == "https" {
			if u, err := url.Parse(match); err == nil && u.Host != "" {
				if u.User != nil {
					return lowerScheme + "://[REDACTED]@" + u.Host + "/[REDACTED]"
				}
				if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
					return lowerScheme + "://" + u.Host + "/[REDACTED]"
				}
				return lowerScheme + "://" + u.Host
			}
			return lowerScheme + "://[REDACTED]"
		}
		if strings.Contains(match, "@") || strings.Contains(match, "pbk=") || strings.Contains(match, "auth=") {
			return scheme + "://[REDACTED]"
		}
		return match
	})
	out = secretUUIDPattern.ReplaceAllString(out, "[REDACTED_UUID]")
	return strings.TrimSpace(out)
}

// EventFilter filters events returned by EventLog.Query.
type EventFilter struct {
	NodeName string
	Level    string
	Since    time.Time
}

// EventLog manages a bounded ring log persisted as JSONL (up to MaxEventsRingSize entries).
type EventLog struct {
	mu   sync.Mutex
	path string
	max  int
}

func NewEventLog(path string) *EventLog {
	return &EventLog{path: path, max: MaxEventsRingSize}
}

func (l *EventLog) Append(ev Event, extraSecrets ...string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.Level == "" {
		ev.Level = "info"
	}
	ev.Message = SanitizeMessage(ev.Message, extraSecrets...)
	ev.Reason = StripControlChars(ev.Reason)

	if info, statErr := os.Lstat(l.path); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("事件日志路径 %s 必须为普通文件", l.path)
		}
		// Lock and update existing events.jsonl in place under flock(LOCK_EX)
		// so root, xrayctl-sync, and _xrayctl-mesh synchronize without replacing
		// the inode (preserving ProtectSystem=strict ReadWritePaths bind mounts).
		f, openErr := OpenRegularNoFollow(l.path, os.O_RDWR, 0660)
		if openErr != nil {
			return openErr
		}
		defer f.Close()
		unlockFD, lockErr := FlockFD(f)
		if lockErr != nil {
			return lockErr
		}
		defer unlockFD()

		events, _ := readEventsFromReader(f)
		events = append(events, ev)
		if len(events) > l.max {
			events = events[len(events)-l.max:]
		}
		data := encodeEventsJSONL(events)
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if err := f.Truncate(0); err != nil {
			return err
		}
		if _, err := f.Write(data); err != nil {
			return err
		}
		return f.Sync()
	}

	data := encodeEventsJSONL([]Event{ev})
	return WriteFileAtomic(l.path, data, 0660)
}

func encodeEventsJSONL(events []Event) []byte {
	var b strings.Builder
	for _, item := range events {
		line, err := json.Marshal(item)
		if err != nil {
			continue
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func (l *EventLog) Query(filter EventFilter) ([]Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	events, err := l.readLocked()
	if err != nil {
		return nil, err
	}
	out := make([]Event, 0, len(events))
	for _, ev := range events {
		if filter.NodeName != "" && !strings.EqualFold(ev.NodeName, filter.NodeName) && ev.NodeID != filter.NodeName {
			continue
		}
		if filter.Level != "" && !strings.EqualFold(ev.Level, filter.Level) {
			continue
		}
		if !filter.Since.IsZero() && ev.Timestamp.Before(filter.Since) {
			continue
		}
		out = append(out, ev)
	}
	return out, nil
}

func (l *EventLog) readLocked() ([]Event, error) {
	f, err := OpenRegularNoFollow(l.path, os.O_RDONLY, 0)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	unlockFD, lockErr := FlockFD(f)
	if lockErr == nil {
		defer unlockFD()
	}
	return readEventsFromReader(f)
}

func readEventsFromReader(r io.Reader) ([]Event, error) {
	var events []Event
	scanner := bufio.NewScanner(io.LimitReader(r, MaxMeshStateFileSize))
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev Event
		if json.Unmarshal([]byte(line), &ev) == nil {
			events = append(events, ev)
		}
	}
	return events, scanner.Err()
}

// EvaluateNodePhase determines the canonical 6-state convergence phase from
// lease state, desired vs applied generation/hash, and reported conditions.
func EvaluateNodePhase(rec ClusterNodeRecord) SyncPhase {
	if rec.LeaseState == LeaseOffline || rec.LeaseState == LeaseRemoved {
		return PhaseOffline
	}
	if rec.Status.SyncPhase == PhaseFailed {
		return PhaseFailed
	}
	if rec.Status.SyncPhase == PhaseApplying {
		return PhaseApplying
	}
	desired := rec.DesiredSpec
	if desired.DesiredGen > 0 {
		if rec.Status.AppliedGen < desired.DesiredGen || (desired.DesiredHash != "" && rec.Status.AppliedHash != desired.DesiredHash) {
			return PhasePending
		}
	}
	if rec.Status.SyncPhase == PhaseDegraded || rec.LeaseState == LeaseSuspect {
		return PhaseDegraded
	}
	for _, c := range rec.Status.Conditions {
		if c.Status == "fail" || c.Status == "warn" {
			return PhaseDegraded
		}
	}
	return PhaseConverged
}

// ConditionInput gathers sanitized facts for generating the 6 standard node Conditions.
type ConditionInput struct {
	Now              time.Time
	LeaseState       LeaseState
	HeartbeatAge     time.Duration
	CertExpiresAt    time.Time
	DesiredGen       uint64
	DesiredHash      string
	SeenGen          uint64
	AppliedGen       uint64
	AppliedHash      string
	SpecReason       string
	SpecMessage      string
	VLESSPort        int
	VLESSListening   bool
	Hy2Desired       bool
	Hy2Enabled       bool
	Hy2Port          int
	Hy2Listening     bool
	Hy2ExpiresAt     time.Time
	Hy2FallbackPort  int
	Hy2Frozen        bool
	UpstreamsDesired int
	UpstreamsReady   int
	UpstreamIssues   []string
	LocalHealthOK    bool
	LocalHealthMsg   string
	PublishedCount   int
	NoProxy          bool
}

// BuildConditions produces the 6 sanitized health Conditions defined in Section 7.2.
func BuildConditions(in ConditionInput) []Condition {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// 1. LeaseHealthy
	leaseCond := Condition{Type: "LeaseHealthy", Status: "pass", UpdatedAt: now}
	switch in.LeaseState {
	case LeaseOffline, LeaseRemoved:
		leaseCond.Status = "fail"
		leaseCond.Reason = "heartbeat_timeout"
		leaseCond.Message = "心跳超时，节点已离线"
	case LeaseSuspect:
		leaseCond.Status = "warn"
		leaseCond.Reason = "heartbeat_missed"
		leaseCond.Message = fmt.Sprintf("心跳延迟 %s，处于 Suspect 观察期", in.HeartbeatAge.Round(time.Second))
	default:
		msg := "心跳正常"
		if !in.CertExpiresAt.IsZero() {
			days := int(in.CertExpiresAt.Sub(now).Hours() / 24)
			if days <= 0 {
				leaseCond.Status = "fail"
				leaseCond.Reason = "cert_expired"
				msg = "mTLS 节点证书已过期"
			} else if days <= 30 {
				leaseCond.Status = "warn"
				leaseCond.Reason = "cert_expiring"
				msg = fmt.Sprintf("心跳正常 · mTLS 证书剩余 %d 天（待自动续签）", days)
			} else {
				msg = fmt.Sprintf("心跳正常 · mTLS 证书剩余 %d 天", days)
			}
		}
		leaseCond.Message = msg
	}

	// 2. SpecConverged
	specCond := Condition{Type: "SpecConverged", Status: "pass", UpdatedAt: now}
	if in.DesiredGen == 0 {
		specCond.Status = "skipped"
		specCond.Reason = "no_spec"
		specCond.Message = "尚未下发 ClusterSpec"
	} else if in.AppliedGen >= in.DesiredGen && (in.DesiredHash == "" || in.AppliedHash == in.DesiredHash) {
		specCond.Reason = "converged"
		specCond.Message = fmt.Sprintf("applied_gen=%d 与 desired_gen=%d 已对齐", in.AppliedGen, in.DesiredGen)
		if in.SpecReason != "" && in.SpecReason != "converged" {
			specCond.Status = "warn"
			specCond.Reason = in.SpecReason
			specCond.Message = SanitizeMessage(in.SpecMessage)
		}
	} else {
		specCond.Status = "fail"
		if in.SpecReason == "cooldown" || in.SpecReason == "pending_tx" || in.SpecReason == "lock_busy" || in.SpecReason == "pending" {
			specCond.Status = "warn"
		}
		specCond.Reason = in.SpecReason
		if specCond.Reason == "" {
			specCond.Reason = "pending"
		}
		specCond.Message = SanitizeMessage(in.SpecMessage)
		if specCond.Message == "" {
			specCond.Message = fmt.Sprintf("期望 gen=%d，当前已生效 gen=%d (seen=%d)", in.DesiredGen, in.AppliedGen, in.SeenGen)
		}
	}

	// 3. ProtocolsReady
	protoCond := Condition{Type: "ProtocolsReady", Status: "pass", UpdatedAt: now}
	var parts []string
	if in.VLESSPort > 0 {
		state := "listening"
		if !in.VLESSListening {
			state = "not_listening"
			protoCond.Status = "fail"
			protoCond.Reason = "vless_not_listening"
		}
		parts = append(parts, fmt.Sprintf("vless: %d/tcp %s", in.VLESSPort, state))
	}
	if in.Hy2Desired || in.Hy2Enabled {
		switch {
		case in.Hy2Frozen && in.Hy2Desired != in.Hy2Enabled:
			protoCond.Status = "warn"
			protoCond.Reason = "frozen_protocols"
			parts = append(parts, "hy2: 已冻结本机协议变更")
		case in.Hy2Enabled:
			state := "listening"
			if !in.Hy2Listening {
				state = "not_listening"
				protoCond.Status = "fail"
				protoCond.Reason = "hy2_not_listening"
			}
			extra := ""
			if !in.Hy2ExpiresAt.IsZero() {
				days := int(in.Hy2ExpiresAt.Sub(now).Hours() / 24)
				extra = fmt.Sprintf(" expires=%dd", days)
			}
			if in.Hy2FallbackPort > 0 {
				if protoCond.Status == "pass" {
					protoCond.Status = "warn"
					protoCond.Reason = fmt.Sprintf("udp_port_fallback=%d", in.Hy2FallbackPort)
				}
				extra += fmt.Sprintf(" udp_port_fallback=%d", in.Hy2FallbackPort)
			}
			parts = append(parts, fmt.Sprintf("hy2: %d/udp %s%s", in.Hy2Port, state, extra))
		case in.Hy2Desired && !in.Hy2Enabled:
			protoCond.Status = "warn"
			protoCond.Reason = "hy2_pending"
			parts = append(parts, "hy2: 待派生启用")
		}
	}
	protoCond.Message = strings.Join(parts, " · ")
	if protoCond.Message == "" {
		protoCond.Message = "无启用业务协议"
	}

	// 4. UpstreamsReady
	upCond := Condition{Type: "UpstreamsReady", Status: "pass", UpdatedAt: now}
	if in.UpstreamsDesired == 0 && len(in.UpstreamIssues) == 0 {
		upCond.Message = "0/0（无需挂载集群上游）"
	} else {
		upCond.Message = fmt.Sprintf("%d/%d 就绪", in.UpstreamsReady, in.UpstreamsDesired)
		if len(in.UpstreamIssues) > 0 {
			upCond.Status = "warn"
			if in.UpstreamsReady == 0 && in.UpstreamsDesired > 0 {
				upCond.Status = "fail"
			}
			upCond.Reason = "upstream_degraded"
			sanitized := make([]string, 0, len(in.UpstreamIssues))
			for _, issue := range in.UpstreamIssues {
				sanitized = append(sanitized, SanitizeMessage(issue))
			}
			upCond.Message += " · " + strings.Join(sanitized, "; ")
		} else if in.UpstreamsReady < in.UpstreamsDesired {
			upCond.Status = "warn"
			upCond.Reason = "upstreams_pending"
		}
	}

	// 5. LocalHealth
	healthCond := Condition{Type: "LocalHealth", Status: "pass", UpdatedAt: now, Message: "systemd 与 firewalld 状态正常"}
	if !in.LocalHealthOK {
		healthCond.Status = "fail"
		healthCond.Reason = "local_health_failed"
		healthCond.Message = SanitizeMessage(in.LocalHealthMsg)
		if healthCond.Message == "" {
			healthCond.Message = "本机服务或防火墙检查未通过"
		}
	}

	// 6. SubscriptionPublished
	pubCond := Condition{Type: "SubscriptionPublished", Status: "pass", UpdatedAt: now}
	if in.NoProxy {
		pubCond.Status = "skipped"
		pubCond.Reason = "control_plane_only"
		pubCond.Message = "纯控制机（role=none），不发布代理线路"
	} else {
		pubCond.Message = fmt.Sprintf("已验证并上报 %d 条有效线路", in.PublishedCount)
	}

	return []Condition{leaseCond, specCond, protoCond, upCond, healthCond, pubCond}
}

// --- Rollout status summary ---

// SubPublishState explicitly distinguishes local snapshot state from remote
// Sub-Store publish verification status (SEC-07).
type SubPublishState string

const (
	SubStateLocalOnly  SubPublishState = "LocalOnly"
	SubStatePending    SubPublishState = "Pending"
	SubStatePublishing SubPublishState = "Publishing"
	SubStateVerified   SubPublishState = "Verified"
	SubStateFailed     SubPublishState = "Failed"
	SubStateDisabled   SubPublishState = "Disabled"
)

type SubPushMeta struct {
	Subscription       string          `json:"subscription"`
	Format             string          `json:"format"`
	SubRevision        string          `json:"sub_revision"`
	State              SubPublishState `json:"state,omitempty"`
	RemoteEnabled      bool            `json:"remote_enabled,omitempty"`
	TargetID           string          `json:"target_id,omitempty"`
	LastPushedRev      string          `json:"last_pushed_rev,omitempty"`
	LastPushedTargetID string          `json:"last_pushed_target_id,omitempty"`
	LastPushAt         time.Time       `json:"last_push_at,omitempty"`
	LastError          string          `json:"last_error,omitempty"`
	RouteCount         int             `json:"route_count"`
	DesiredCount       int             `json:"desired_count"`
	MissingRoutes      []string        `json:"missing_routes,omitempty"`
	EmptyGuarded       bool            `json:"empty_guarded,omitempty"`
}

type RolloutNodeRow struct {
	NodeName       string     `json:"node_name"`
	NodeID         string     `json:"node_id"`
	Host           string     `json:"host,omitempty"`
	Region         string     `json:"region,omitempty"`
	Role           string     `json:"role"`
	LeaseState     LeaseState `json:"lease_state"`
	Protocols      []string   `json:"protocols"`
	DesiredGen     uint64     `json:"desired_gen"`
	SeenGen        uint64     `json:"seen_gen"`
	AppliedGen     uint64     `json:"applied_gen"`
	UpstreamsReady string     `json:"upstreams_ready"`
	Phase          SyncPhase  `json:"phase"`
	Issue          string     `json:"issue,omitempty"`
}

type RolloutSubRow struct {
	Name               string          `json:"name"`
	Enabled            bool            `json:"enabled"`
	Format             string          `json:"format"`
	Desired            int             `json:"desired"`
	Published          int             `json:"published"`
	Missing            []string        `json:"missing,omitempty"`
	SubRevision        string          `json:"sub_revision,omitempty"`
	LastPushedRev      string          `json:"last_pushed_rev,omitempty"`
	TargetID           string          `json:"target_id,omitempty"`
	LastPushedTargetID string          `json:"last_pushed_target_id,omitempty"`
	RemoteEnabled      bool            `json:"remote_enabled,omitempty"`
	PublishState       SubPublishState `json:"publish_state"`
	Synced             bool            `json:"synced"`
	LastError          string          `json:"last_error,omitempty"`
}

type RolloutSummary struct {
	ClusterID     string           `json:"cluster_id"`
	DesiredGen    uint64           `json:"desired_gen"`
	Converged     bool             `json:"converged"`
	TotalNodes    int              `json:"total_nodes"`
	ConvergedCnt  int              `json:"converged_nodes"`
	PendingCnt    int              `json:"pending_nodes"`
	ApplyingCnt   int              `json:"applying_nodes"`
	DegradedCnt   int              `json:"degraded_nodes"`
	FailedCnt     int              `json:"failed_nodes"`
	OfflineCnt    int              `json:"offline_nodes"`
	Nodes         []RolloutNodeRow `json:"nodes"`
	Subscriptions []RolloutSubRow  `json:"subscriptions"`
}

// RolloutSummaryOptions supplies control-plane context independent of
// subscriptions/meta.json so missing or corrupted push metadata can never
// downgrade remote subscriptions into LocalOnly / Converged=true (SEC-07).
type RolloutSummaryOptions struct {
	RemoteSubStoreRequired bool
	SubMetaErr             error
}

// BuildRolloutSummary computes cluster-wide convergence and per-subscription coverage gaps.
func BuildRolloutSummary(compiled CompiledCluster, records []ClusterNodeRecord, subMeta map[string]SubPushMeta) RolloutSummary {
	return BuildRolloutSummaryWithOptions(compiled, records, subMeta, RolloutSummaryOptions{})
}

// BuildRolloutSummaryWithOptions computes cluster-wide convergence using both
// subscription push metadata and independent effective Sub-Store configuration.
func BuildRolloutSummaryWithOptions(compiled CompiledCluster, records []ClusterNodeRecord, subMeta map[string]SubPushMeta, opts RolloutSummaryOptions) RolloutSummary {
	summary := RolloutSummary{
		ClusterID:     compiled.ClusterID,
		DesiredGen:    compiled.DesiredGen,
		Converged:     true,
		Nodes:         make([]RolloutNodeRow, 0, len(records)),
		Subscriptions: make([]RolloutSubRow, 0, len(compiled.SubOrder)),
	}
	sorted := slices.Clone(records)
	slices.SortFunc(sorted, func(a, b ClusterNodeRecord) int {
		return strings.Compare(a.NodeName, b.NodeName)
	})

	// Index verified published routes by semantic key (Publish-After-Verify).
	publishedKeys := make(map[SemanticRouteKey]bool)
	publishedStatic := make(map[string]bool) // entryNodeID|entryProto|staticName
	for _, rec := range sorted {
		if rec.Role != RoleNone && (rec.LeaseState == LeaseReady || rec.LeaseState == LeaseSuspect) {
			for _, pr := range rec.Status.PublishedRoutes {
				if pr.EntryNodeID != rec.NodeID {
					continue
				}
				publishedKeys[pr.SemanticKey()] = true
				if pr.ExitKind == "static" {
					publishedStatic[pr.EntryNodeID+"|"+pr.EntryProtocol+"|"+pr.ExitKey] = true
				}
			}
		}
		phase := EvaluateNodePhase(rec)
		summary.TotalNodes++
		switch phase {
		case PhaseConverged:
			summary.ConvergedCnt++
		case PhasePending:
			summary.PendingCnt++
			summary.Converged = false
		case PhaseApplying:
			summary.ApplyingCnt++
			summary.Converged = false
		case PhaseDegraded:
			summary.DegradedCnt++
			summary.Converged = false
		case PhaseFailed:
			summary.FailedCnt++
			summary.Converged = false
		case PhaseOffline:
			summary.OfflineCnt++
			summary.Converged = false
		}
		protos := []string{ProtoVLESS}
		if rec.Status.Hy2Enabled {
			protos = append(protos, ProtoHy2)
		}
		if rec.Role == RoleNone {
			protos = nil
		}
		readyUps := 0
		for _, pr := range rec.Status.PublishedRoutes {
			if pr.ExitKind == "mesh" && pr.EntryProtocol == ProtoVLESS {
				readyUps++
			}
		}
		issue := rec.Status.SyncError
		if issue == "" {
			for _, c := range rec.Status.Conditions {
				if c.Status == "fail" || c.Status == "warn" {
					issue = c.Reason + ": " + c.Message
					break
				}
			}
		}
		summary.Nodes = append(summary.Nodes, RolloutNodeRow{
			NodeName:       rec.NodeName,
			NodeID:         rec.NodeID,
			Host:           rec.Status.Host,
			Region:         rec.Region,
			Role:           rec.Role,
			LeaseState:     rec.LeaseState,
			Protocols:      protos,
			DesiredGen:     rec.DesiredSpec.DesiredGen,
			SeenGen:        rec.Status.SeenGen,
			AppliedGen:     rec.Status.AppliedGen,
			UpstreamsReady: fmt.Sprintf("%d/%d", readyUps, len(rec.DesiredSpec.Upstreams)),
			Phase:          phase,
			Issue:          SanitizeMessage(issue),
		})
	}

	for _, name := range compiled.SubOrder {
		csub := compiled.Subscriptions[name]
		meta, hasMeta := subMeta[name]
		row := RolloutSubRow{
			Name:               name,
			Enabled:            csub.Spec.IsEnabled(),
			Format:             csub.Spec.Format,
			Desired:            len(csub.DesiredRoutes),
			SubRevision:        meta.SubRevision,
			LastPushedRev:      meta.LastPushedRev,
			TargetID:           meta.TargetID,
			LastPushedTargetID: meta.LastPushedTargetID,
			RemoteEnabled:      meta.RemoteEnabled,
			LastError:          SanitizeMessage(meta.LastError),
		}
		if !csub.Spec.IsEnabled() {
			row.PublishState = SubStateDisabled
			row.Synced = true
			summary.Subscriptions = append(summary.Subscriptions, row)
			continue
		}
		for _, want := range csub.DesiredRoutes {
			found := publishedKeys[want.Key]
			if !found && want.IncludesStatic {
				found = publishedStatic[want.Key.EntryNodeID+"|"+want.Key.EntryProtocol+"|"+want.Key.ExitKey]
			}
			if found {
				row.Published++
			} else {
				row.Missing = append(row.Missing, want.Label)
			}
		}

		// Determine explicit PublishState and Synced consistently (SEC-07).
		// Remote requirement is derived independently from effective cluster
		// configuration as well as metadata so missing/corrupted meta.json can
		// never downgrade remote subscriptions into LocalOnly / Converged=true.
		explicitCreds := strings.TrimSpace(compiled.SubStore.CredentialsFile) != "" &&
			strings.TrimSpace(compiled.SubStore.CredentialsFile) != DefaultCredsFile
		remoteRequired := opts.RemoteSubStoreRequired || explicitCreds ||
			meta.RemoteEnabled || meta.TargetID != "" || meta.LastPushedRev != "" ||
			meta.State == SubStateVerified || meta.State == SubStatePublishing || meta.State == SubStateFailed
		row.RemoteEnabled = remoteRequired
		targetMatches := meta.TargetID == "" || (meta.LastPushedTargetID != "" && meta.LastPushedTargetID == meta.TargetID)
		revMatches := meta.SubRevision != "" && meta.LastPushedRev != "" && meta.SubRevision == meta.LastPushedRev

		switch {
		case opts.SubMetaErr != nil:
			row.PublishState = SubStateFailed
			row.Synced = false
			row.LastError = SanitizeMessage(fmt.Sprintf("订阅同步元数据读取或解析失败：%v", opts.SubMetaErr))
		case meta.LastError != "" || meta.State == SubStateFailed:
			row.PublishState = SubStateFailed
			row.Synced = false
		case len(row.Missing) > 0:
			row.PublishState = SubStatePending
			row.Synced = false
		case remoteRequired:
			if !hasMeta {
				row.PublishState = SubStatePending
				row.Synced = false
			} else if meta.State == SubStatePublishing {
				row.PublishState = SubStatePublishing
				row.Synced = false
			} else if revMatches && targetMatches && (meta.State == SubStateVerified || meta.State == "") {
				row.PublishState = SubStateVerified
				row.Synced = true
			} else {
				row.PublishState = SubStatePending
				row.Synced = false
			}
		default:
			if hasMeta && meta.State == SubStatePending {
				row.PublishState = SubStatePending
				row.Synced = false
			} else {
				row.PublishState = SubStateLocalOnly
				row.Synced = true
			}
		}

		// Cluster-wide convergence MUST include every enabled subscription's sync status.
		if !row.Synced {
			summary.Converged = false
		}
		summary.Subscriptions = append(summary.Subscriptions, row)
	}
	return summary
}
