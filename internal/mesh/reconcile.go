package mesh

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"time"
)

// LocalUpstreamSnapshot describes an upstream currently configured on a node.
type LocalUpstreamSnapshot struct {
	Name     string
	Host     string
	Port     int
	Protocol string
	UUID     string
	SNI      string
	Public   string
	ShortID  string
	Auth     string
	Pin      string
	Source   string // "" (static) | "mesh"
	PeerID   string
	PeerName string
	PeerGen  uint64
}

// LocalNodeSnapshot describes the node's current active state for planning.
type LocalNodeSnapshot struct {
	NodeID        string
	NodeName      string
	Region        string
	Role          string
	Port          int
	Hy2Enabled    bool
	Hy2Port       int
	Hy2SelfSigned bool
	Hy2ExpiresAt  time.Time
	AllowDirect   bool
	Upstreams     []LocalUpstreamSnapshot
	Links         map[string]TombstoneLink // key: "vless/<name>" or "hy2/<name>"
	LastRestartAt time.Time
}

type ReconcileHy2Action string

const (
	Hy2Keep      ReconcileHy2Action = "keep"
	Hy2Enable    ReconcileHy2Action = "enable"
	Hy2Disable   ReconcileHy2Action = "disable"
	Hy2RenewCert ReconcileHy2Action = "renew_cert"
	Hy2Frozen    ReconcileHy2Action = "frozen"
)

type PlannedUpstream struct {
	DesiredUpstream
	FinalName string // May differ from Name on static collision (e.g. TW01-9f8e)
	Changed   bool   // True when newly added or connection parameters changed
}

// ReconcilePlan captures the exact diff computed by PlanLocalReconcile.
type ReconcilePlan struct {
	Hy2Action         ReconcileHy2Action
	Hy2PortMode       string
	Hy2FallbackRange  string
	TargetAllowDirect bool
	ExposeExit        bool
	ExposeHy2Exit     bool
	NoProxy           bool
	KeptStatic        []LocalUpstreamSnapshot
	ManagedUpstreams  []PlannedUpstream
	AddedOrChanged    []PlannedUpstream
	RemovedManaged    []LocalUpstreamSnapshot
	RestoredLinks     map[string]TombstoneLink // key: "vless/<finalName>" or "hy2/<finalName>"
	Warnings          []string
	WarningReasons    []string
	LastUpstreamGuard bool
	DeferRestart      bool
	HasChanges        bool
}

// PlanLocalReconcile reconciles a node's local snapshot against the control
// plane's NodeSpec, honoring local_policy.json overrides, static upstream
// precedence, protocol freezing, last-upstream guard, and 7-day tombstones.
func PlanLocalReconcile(
	snap LocalNodeSnapshot,
	spec NodeSpec,
	policy LocalPolicy,
	tombstones *TombstoneStore,
	now time.Time,
) ReconcilePlan {
	plan := ReconcilePlan{
		Hy2Action:         Hy2Keep,
		Hy2PortMode:       spec.Hy2.PortMode,
		Hy2FallbackRange:  spec.Hy2.FallbackRange,
		TargetAllowDirect: spec.AllowDirect,
		ExposeExit:        spec.ExposeExit,
		ExposeHy2Exit:     spec.ExposeHy2Exit,
		NoProxy:           spec.NoProxy,
		RestoredLinks:     make(map[string]TombstoneLink),
	}
	if plan.Hy2PortMode == "" {
		plan.Hy2PortMode = "same"
	}
	if plan.Hy2FallbackRange == "" {
		plan.Hy2FallbackRange = DefaultFallbackRange
	}

	// Prune expired tombstones first.
	if tombstones != nil {
		tombstones.Prune(now)
	}

	// 1. Separate existing static vs managed upstreams.
	staticNames := make(map[string]bool)
	existingManagedByKey := make(map[string]LocalUpstreamSnapshot) // peerID|proto
	for _, up := range snap.Upstreams {
		if up.Source != "mesh" {
			plan.KeptStatic = append(plan.KeptStatic, up)
			staticNames[up.Name] = true
		} else {
			existingManagedByKey[up.PeerID+"|"+up.Protocol] = up
		}
	}

	// 2. Protocol derivation (Hy2 enable / disable / self-signed cert auto-renew / freeze).
	wantHy2 := spec.Hy2.Enabled
	if policy.FreezeProtocols {
		if wantHy2 != snap.Hy2Enabled {
			plan.Hy2Action = Hy2Frozen
			plan.Warnings = append(plan.Warnings, "本机已开启协议冻结 (--freeze-protocols)，跳过 Hy2 变更")
			plan.WarningReasons = append(plan.WarningReasons, "frozen_protocols")
		}
	} else {
		switch {
		case wantHy2 && !snap.Hy2Enabled:
			plan.Hy2Action = Hy2Enable
			plan.HasChanges = true
		case !wantHy2 && snap.Hy2Enabled:
			plan.Hy2Action = Hy2Disable
			plan.HasChanges = true
		case wantHy2 && snap.Hy2Enabled:
			// Check self-signed certificate renewal window. Manual CA certs (Hy2SelfSigned=false) are never touched.
			if snap.Hy2SelfSigned && spec.Hy2.AutoRenewDays > 0 && !snap.Hy2ExpiresAt.IsZero() {
				renewWindow := time.Duration(spec.Hy2.AutoRenewDays) * 24 * time.Hour
				if snap.Hy2ExpiresAt.Sub(now) <= renewWindow {
					plan.Hy2Action = Hy2RenewCert
					plan.HasChanges = true
				}
			}
		}
	}

	// 3. Reconcile managed upstreams (respecting LocalPolicy).
	if !policy.AutoEnabled() {
		// Keep existing managed upstreams as-is when local auto sync is off.
		for _, up := range snap.Upstreams {
			if up.Source == "mesh" {
				plan.ManagedUpstreams = append(plan.ManagedUpstreams, PlannedUpstream{
					DesiredUpstream: DesiredUpstream{
						Name:     up.Name,
						PeerID:   up.PeerID,
						PeerName: up.PeerName,
						PeerGen:  up.PeerGen,
						Protocol: up.Protocol,
						Endpoint: ExitEndpoint{
							Protocol:  up.Protocol,
							Host:      up.Host,
							Port:      up.Port,
							SNI:       up.SNI,
							UUID:      up.UUID,
							PublicKey: up.Public,
							ShortID:   up.ShortID,
							Auth:      up.Auth,
							Pin:       up.Pin,
						},
					},
					FinalName: up.Name,
					Changed:   false,
				})
			}
		}
	} else {
		filtered := filterDesiredUpstreams(snap, spec, policy)
		maxCap := spec.Maintenance.MaxUpstreamsPerNode
		if maxCap <= 0 {
			maxCap = 16
		}
		if policy.MaxUpstreams > 0 && policy.MaxUpstreams < maxCap {
			maxCap = policy.MaxUpstreams
		}
		if maxCap > MaxUpstreamsHardCap {
			maxCap = MaxUpstreamsHardCap
		}
		if len(filtered) > maxCap {
			filtered = filtered[:maxCap]
		}

		usedNames := make(map[string]bool, len(staticNames)+len(filtered))
		for k := range staticNames {
			usedNames[k] = true
		}

		desiredKeys := make(map[string]bool, len(filtered))
		for _, du := range filtered {
			key := du.PeerID + "|" + du.Protocol
			desiredKeys[key] = true
			finalName := du.Name
			if staticNames[finalName] {
				suffix := du.PeerID
				if len(suffix) > 4 {
					suffix = suffix[:4]
				}
				finalName = du.Name + "-" + suffix
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("托管上游 %s 与静态上游同名，已自动降级命名为 %s", du.Name, finalName))
				plan.WarningReasons = append(plan.WarningReasons, "static_conflict_renamed")
			}
			for usedNames[finalName] {
				suffix := du.PeerID
				if len(suffix) > 4 {
					suffix = suffix[:4]
				}
				finalName += "-" + suffix
			}
			usedNames[finalName] = true

			prev, existed := existingManagedByKey[key]
			changed := !existed || !sameUpstreamEndpoint(prev, du, finalName)
			pu := PlannedUpstream{
				DesiredUpstream: du,
				FinalName:       finalName,
				Changed:         changed,
			}
			plan.ManagedUpstreams = append(plan.ManagedUpstreams, pu)
			if changed {
				plan.AddedOrChanged = append(plan.AddedOrChanged, pu)
				plan.HasChanges = true
			}
			// Restore link identity from 7-day tombstone if this peer is returning.
			if !existed && tombstones != nil {
				if entry, ok := tombstones.Take(du.PeerID, du.Protocol, now); ok {
					for proto, link := range entry.Links {
						plan.RestoredLinks[proto+"/"+finalName] = link
					}
				}
			}
		}

		// Record removed managed upstreams into tombstones.
		ttl := spec.Maintenance.TombstoneTTL.Duration
		if ttl <= 0 {
			ttl = 168 * time.Hour
		}
		for _, up := range snap.Upstreams {
			if up.Source != "mesh" {
				continue
			}
			key := up.PeerID + "|" + up.Protocol
			if !desiredKeys[key] {
				plan.RemovedManaged = append(plan.RemovedManaged, up)
				plan.HasChanges = true
			}
		}

		// Last-upstream guard: never silently drop the last upstream and accidentally
		// expose direct egress when AllowDirect was false and spec didn't ask for AllowDirect.
		wantDirect := spec.AllowDirect
		if policy.AllowDirect != nil {
			wantDirect = *policy.AllowDirect
		}
		totalAfter := len(plan.KeptStatic) + len(plan.ManagedUpstreams)
		if len(snap.Upstreams) > 0 && totalAfter == 0 && !wantDirect && !spec.NoProxy {
			// Retain existing managed upstreams to prevent exposing direct exit unintentionally.
			plan.LastUpstreamGuard = true
			plan.RemovedManaged = nil
			plan.ManagedUpstreams = nil
			plan.AddedOrChanged = nil
			for _, up := range snap.Upstreams {
				if up.Source == "mesh" {
					plan.ManagedUpstreams = append(plan.ManagedUpstreams, PlannedUpstream{
						DesiredUpstream: DesiredUpstream{
							Name:     up.Name,
							PeerID:   up.PeerID,
							PeerName: up.PeerName,
							PeerGen:  up.PeerGen,
							Protocol: up.Protocol,
							Endpoint: ExitEndpoint{
								Protocol:  up.Protocol,
								Host:      up.Host,
								Port:      up.Port,
								SNI:       up.SNI,
								UUID:      up.UUID,
								PublicKey: up.Public,
								ShortID:   up.ShortID,
								Auth:      up.Auth,
								Pin:       up.Pin,
							},
						},
						FinalName: up.Name,
					})
				}
			}
			plan.Warnings = append(plan.Warnings, "触发最后一条上游保护：拒绝自动清空全部上游以免意外放开本机直出")
			plan.WarningReasons = append(plan.WarningReasons, "last_upstream_guard")
		} else if tombstones != nil && len(plan.RemovedManaged) > 0 {
			for _, rm := range plan.RemovedManaged {
				links := make(map[string]TombstoneLink)
				for _, p := range []string{ProtoVLESS, ProtoHy2} {
					if l, ok := snap.Links[p+"/"+rm.Name]; ok && (l.Suffix != "" || l.Auth != "") {
						links[p] = l
					}
				}
				if len(links) > 0 {
					tombstones.Put(TombstoneEntry{
						PeerID:       rm.PeerID,
						PeerName:     rm.PeerName,
						Protocol:     rm.Protocol,
						UpstreamName: rm.Name,
						Links:        links,
						DeletedAt:    now.UTC(),
						ExpiresAt:    now.UTC().Add(ttl),
					})
				}
			}
		}
	}

	if policy.AllowDirect != nil {
		plan.TargetAllowDirect = *policy.AllowDirect
	}
	if plan.TargetAllowDirect != snap.AllowDirect && (len(plan.KeptStatic)+len(plan.ManagedUpstreams) > 0) {
		plan.HasChanges = true
	}

	// Check restart cooldown for routine updates (non-urgent).
	if plan.HasChanges && !snap.LastRestartAt.IsZero() && spec.Maintenance.RestartCooldown.Duration > 0 {
		if now.Sub(snap.LastRestartAt) < spec.Maintenance.RestartCooldown.Duration {
			plan.DeferRestart = true
		}
	}

	return plan
}

func filterDesiredUpstreams(snap LocalNodeSnapshot, spec NodeSpec, policy LocalPolicy) []DesiredUpstream {
	out := make([]DesiredUpstream, 0, len(spec.Upstreams))
	for _, du := range spec.Upstreams {
		// Prevent self-loop.
		if du.PeerID == snap.NodeID {
			continue
		}
		if len(policy.Protocols) > 0 && !slices.Contains(policy.Protocols, du.Protocol) {
			continue
		}
		if len(policy.ExcludePeers) > 0 && (slices.Contains(policy.ExcludePeers, du.PeerName) || slices.Contains(policy.ExcludePeers, du.PeerID)) {
			continue
		}
		if len(policy.IncludePeers) > 0 && !slices.Contains(policy.IncludePeers, du.PeerName) && !slices.Contains(policy.IncludePeers, du.PeerID) {
			continue
		}
		peerRegion, _, _ := ParseNodeName(du.PeerName)
		if len(policy.ExcludeRegions) > 0 && peerRegion != "" && slices.Contains(policy.ExcludeRegions, peerRegion) {
			continue
		}
		if len(policy.MatchRegions) > 0 && (peerRegion == "" || !slices.Contains(policy.MatchRegions, peerRegion)) {
			continue
		}
		if policy.ExcludeSelfRegion != nil && *policy.ExcludeSelfRegion && snap.Region != "" && snap.Region == peerRegion {
			continue
		}
		if len(policy.MatchRoles) > 0 && (du.PeerRole == "" || !slices.Contains(policy.MatchRoles, du.PeerRole)) {
			continue
		}
		if len(policy.MatchTags) > 0 {
			matched := false
			for _, t := range policy.MatchTags {
				if slices.Contains(du.PeerTags, t) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if len(policy.ExcludeTags) > 0 {
			excluded := false
			for _, t := range policy.ExcludeTags {
				if slices.Contains(du.PeerTags, t) {
					excluded = true
					break
				}
			}
			if excluded {
				continue
			}
		}
		out = append(out, du)
	}
	return out
}

func sameUpstreamEndpoint(prev LocalUpstreamSnapshot, du DesiredUpstream, finalName string) bool {
	return prev.Name == finalName &&
		prev.Protocol == du.Protocol &&
		prev.Host == du.Endpoint.Host &&
		prev.Port == du.Endpoint.Port &&
		prev.SNI == du.Endpoint.SNI &&
		prev.UUID == du.Endpoint.UUID &&
		prev.Public == du.Endpoint.PublicKey &&
		prev.ShortID == du.Endpoint.ShortID &&
		prev.Auth == du.Endpoint.Auth &&
		prev.Pin == du.Endpoint.Pin
}

// --- TombstoneStore persistence ---

func LoadTombstoneStore(path string) (TombstoneStore, error) {
	data, err := ReadFileSafe(path, MaxMeshStateFileSize)
	if os.IsNotExist(err) {
		return TombstoneStore{}, nil
	}
	if err != nil {
		return TombstoneStore{}, err
	}
	var s TombstoneStore
	if err := json.Unmarshal(data, &s); err != nil {
		return TombstoneStore{}, err
	}
	return s, nil
}

func SaveTombstoneStore(path string, store TombstoneStore) error {
	return WriteFileAtomic(path, MarshalPrettyJSON(store), 0600)
}

func (s *TombstoneStore) Prune(now time.Time) {
	s.Entries = slices.DeleteFunc(s.Entries, func(e TombstoneEntry) bool {
		return !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt)
	})
}

func (s *TombstoneStore) Put(entry TombstoneEntry) {
	for i := range s.Entries {
		if s.Entries[i].PeerID == entry.PeerID && s.Entries[i].Protocol == entry.Protocol {
			s.Entries[i] = entry
			return
		}
	}
	s.Entries = append(s.Entries, entry)
}

func (s *TombstoneStore) Take(peerID, protocol string, now time.Time) (TombstoneEntry, bool) {
	s.Prune(now)
	for i, e := range s.Entries {
		if e.PeerID == peerID && e.Protocol == protocol {
			s.Entries = slices.Delete(s.Entries, i, i+1)
			return e, true
		}
	}
	return TombstoneEntry{}, false
}

// --- LocalPolicy persistence ---

func LoadLocalPolicy(path string) (LocalPolicy, error) {
	data, err := ReadFileSafe(path, MaxMeshStateFileSize)
	if os.IsNotExist(err) {
		return LocalPolicy{}, nil
	}
	if err != nil {
		return LocalPolicy{}, err
	}
	var p LocalPolicy
	if err := json.Unmarshal(data, &p); err != nil {
		return LocalPolicy{}, fmt.Errorf("解析 local_policy.json 失败，%w", err)
	}
	return p, nil
}

func SaveLocalPolicy(path string, p LocalPolicy) error {
	return WriteFileAtomic(path, MarshalPrettyJSON(p), 0600)
}
