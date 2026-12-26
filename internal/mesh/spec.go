package mesh

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// SpecDigest compares defaulted declarations. Keep ordered lists in their
// original order, but fold the two spellings of a single protocol.
func SpecDigest(spec ClusterSpec) string {
	if spec.Kind == "" {
		return ""
	}
	b, _ := json.Marshal(CanonicalSpec(spec))
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func CanonicalSpec(spec ClusterSpec) ClusterSpec {
	if strings.TrimSpace(spec.SubStore.CredentialsFile) == "" {
		spec.SubStore.CredentialsFile = DefaultCredsFile
	}
	spec.Subscriptions = slices.Clone(spec.Subscriptions)
	for i, sub := range spec.Subscriptions {
		rules := slices.Clone(sub.Routes)
		for j, rule := range rules {
			rules[j].Entry.Protocol = ""
			rules[j].Entry.Protocols = rule.Entry.ResolvedProtocols()
			if rule.Exit != nil {
				exit := *rule.Exit
				exit.Protocols = exit.ResolvedProtocols()
				exit.Protocol = ""
				if exit.MaxExitsPerEntry == 0 {
					exit.MaxExitsPerEntry = spec.Nodes.Maintenance.MaxUpstreamsPerNode
				}
				rules[j].Exit = &exit
			}
		}
		spec.Subscriptions[i].Routes = rules
	}
	return spec
}

func CheckSpecPending(dir string) error {
	_, err := os.Lstat(filepath.Join(dir, "spec.pending"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("集群配置提交未完成，等待控制机协调恢复或重新执行 mesh apply")
}

// ManagedRecords retains offline members for rollout diagnostics but never
// allows tombstoned or revoked peers to re-enter compilation or publication.
func ManagedRecords(st ClusterState, revoked []string) []ClusterNodeRecord {
	records := make([]ClusterNodeRecord, 0, len(st.Nodes))
	for id, rec := range st.Nodes {
		if _, deleted := st.DeletedNodeIDs[id]; deleted || rec.LeaseState == LeaseRemoved || rec.LeaseState == LeaseDraining {
			continue
		}
		if _, blocked := slices.BinarySearch(revoked, id); blocked {
			continue
		}
		records = append(records, rec)
	}
	return records
}

func CompileState(spec ClusterSpec, st ClusterState, revoked []string, gen uint64) (CompiledCluster, error) {
	c, err := CompileWithRevoked(spec, st.ClusterID, ManagedRecords(st, revoked), st.ControlPlanes, gen, revoked)
	if err != nil {
		return CompiledCluster{}, err
	}
	for id, ns := range c.NodeSpecs {
		prev := st.Nodes[id].DesiredSpec
		if prev.DesiredGen > 0 && prev.DesiredGen <= gen && prev.DesiredHash == ns.DesiredHash {
			ns.DesiredGen = prev.DesiredGen
			c.NodeSpecs[id] = ns
		}
	}
	return c, nil
}

// ParseSimulationNodes intentionally accepts no credentials, addresses or
// runtime status. Only selector inputs are required by the offline compiler.
func ParseSimulationNodes(raw []byte) ([]ClusterNodeRecord, error) {
	var input struct {
		Nodes []struct {
			Name   string   `yaml:"name"`
			Role   string   `yaml:"role"`
			Tags   []string `yaml:"tags"`
			Static []string `yaml:"staticUpstreams"`
		} `yaml:"nodes"`
	}
	if len(raw) > MaxClusterYAMLSize || checkYAMLSafety(raw) != nil {
		return nil, errors.New("模拟节点 YAML 安全校验失败")
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if dec.Decode(&input) != nil || input.Nodes == nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("模拟文件须为单个 YAML 文档，nodes 仅支持 name、role、tags、staticUpstreams")
	}
	seen := map[string]bool{}
	records := make([]ClusterNodeRecord, 0, len(input.Nodes))
	for i, n := range input.Nodes {
		region, _, ok := ParseNodeName(n.Name)
		if !ok || seen[n.Name] {
			return nil, fmt.Errorf("nodes[%d].name 无效或重复", i)
		}
		if !ValidNodeRole(n.Role) {
			return nil, fmt.Errorf("nodes[%d].role 无效", i)
		}
		seen[n.Name] = true
		records = append(records, ClusterNodeRecord{NodeID: n.Name, NodeName: n.Name, Region: region, Role: n.Role, Tags: n.Tags, LeaseState: LeaseReady, Status: NodeStatus{StaticUpstreams: n.Static}})
	}
	return records, nil
}
