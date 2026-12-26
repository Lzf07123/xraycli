package app

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"xrayctl/internal/mesh"

	"gopkg.in/yaml.v3"
)

const specHistoryDir = "spec-history"

type specHistoryRow struct {
	Revision     uint64    `json:"revision"`
	Previous     uint64    `json:"previous"`
	Gen          uint64    `json:"desired_gen"`
	Action       string    `json:"action"`
	RollbackFrom uint64    `json:"rollback_from,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	NodeCount    int       `json:"node_count"`
	SubCount     int       `json:"subscription_count"`
}

// Never archive NodeSpec, PublishedRoute or ClusterState: each may contain
// live credentials. History contains only declarations and comparison inputs.
type specNode struct {
	Name        string   `json:"name"`
	Role        string   `json:"role"`
	Hash        string   `json:"hash"`
	DataHash    string   `json:"data_hash"`
	Direct      bool     `json:"direct"`
	Hy2         bool     `json:"hy2"`
	Exit        bool     `json:"exit"`
	Hy2Exit     bool     `json:"hy2_exit"`
	Upstreams   []string `json:"upstreams,omitempty"`
	Memberships []string `json:"memberships,omitempty"`
}

type specRevision struct {
	specHistoryRow
	Version   int                                `json:"version"`
	ClusterID string                             `json:"cluster_id"`
	Before    string                             `json:"before"`
	Digest    string                             `json:"spec_digest"`
	Spec      mesh.ClusterSpec                   `json:"spec"`
	Nodes     map[string]specNode                `json:"nodes"`
	Routes    map[string][]mesh.SemanticRouteKey `json:"routes"`
	Checksum  string                             `json:"checksum,omitempty"`
}

// History stores defaulted declarations. Verify that the exact YAML rollback
// would write passes the same size, structure and schema checks as a new file.
func rollbackYAML(spec mesh.ClusterSpec) ([]byte, error) {
	data, err := yaml.Marshal(spec)
	if err != nil {
		return nil, errors.New("无法生成回滚声明")
	}
	parsed, err := mesh.ParseClusterSpec(data)
	if err != nil || mesh.SpecDigest(parsed) != mesh.SpecDigest(spec) {
		return nil, errors.New("补全默认值后的声明无法通过回滚校验，请精简配置并检查 YAML 大小和节点数限制")
	}
	return data, nil
}

func describeNode(n mesh.NodeSpec) specNode {
	row := specNode{Name: n.NodeName, Role: n.Role, Hash: n.DesiredHash, Direct: n.AllowDirect, Hy2: n.Hy2.Enabled, Exit: n.ExposeExit, Hy2Exit: n.ExposeHy2Exit, Memberships: n.SubMemberships}
	n.Maintenance = mesh.MaintenanceConfig{}
	n.SubMemberships = nil
	n.RevokedPeerIDs = nil
	if !n.Hy2.Enabled {
		n.Hy2 = mesh.DesiredHy2{}
	}
	n.Upstreams = slices.Clone(n.Upstreams)
	for i, u := range n.Upstreams {
		row.Upstreams = append(row.Upstreams, u.Name)
		n.Upstreams[i].PeerGen = 0
		n.Upstreams[i].PeerTags = nil
	}
	row.DataHash = n.ComputeHash()
	return row
}

func describeSpec(spec mesh.ClusterSpec, c mesh.CompiledCluster, rev uint64) specRevision {
	r := specRevision{Version: 1, ClusterID: c.ClusterID, Spec: spec, Digest: mesh.SpecDigest(spec),
		Nodes: make(map[string]specNode, len(c.NodeSpecs)), Routes: make(map[string][]mesh.SemanticRouteKey, len(c.SubOrder))}
	r.Revision, r.Gen, r.NodeCount, r.SubCount = rev, c.DesiredGen, len(c.NodeSpecs), len(c.SubOrder)
	if rev > 0 {
		r.Previous = rev - 1
	}
	for id, n := range c.NodeSpecs {
		r.Nodes[id] = describeNode(n)
	}
	for name, sub := range c.Subscriptions {
		keys := make([]mesh.SemanticRouteKey, 0, len(sub.DesiredRoutes))
		for _, route := range sub.DesiredRoutes {
			keys = append(keys, route.Key)
		}
		r.Routes[name] = keys
	}
	return r
}

func (r specRevision) checksum() string {
	r.Checksum = ""
	b, _ := json.Marshal(r)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func controlTrust(dir string) (mesh.RootTrust, error) {
	t, err := mesh.LoadRootTrust(dir)
	if err != nil {
		return t, fmt.Errorf("控制机根信任校验失败，%w", err)
	}
	if !t.IsControlPlane {
		return t, errors.New("该命令仅可在集群控制机上执行")
	}
	return t, nil
}

func historyDir(dir string, create bool) (string, error) {
	path := filepath.Join(dir, specHistoryDir)
	if create {
		if err := os.Mkdir(path, 0700); err == nil {
			if err = syncDir(dir); err != nil {
				return "", err
			}
		} else if !os.IsExist(err) {
			return "", err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 || (os.Geteuid() == 0 && !rootOwned(info)) {
		return "", errors.New("集群历史目录必须为受保护的 0700 普通目录")
	}
	return path, nil
}

func revisionNumbers(dir string) ([]uint64, error) {
	path, err := historyDir(dir, false)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	var nums []uint64
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".selection-") {
			continue
		}
		num, err := strconv.ParseUint(strings.TrimSuffix(name, ".json"), 10, 64)
		if err != nil || num == 0 || name != fmt.Sprintf("%d.json", num) || !entry.Type().IsRegular() {
			return nil, errors.New("集群历史目录包含非法修订文件")
		}
		nums = append(nums, num)
	}
	slices.Sort(nums)
	for i, n := range nums {
		if n != uint64(i+1) {
			return nil, fmt.Errorf("集群历史缺失修订 %d", i+1)
		}
	}
	slices.Reverse(nums)
	return nums, nil
}

func readRevisionFile(path, cluster string, num uint64) (specRevision, error) {
	var r specRevision
	raw, err := mesh.ReadPrivateFileSafe(path, mesh.MaxMeshStateFileSize)
	if err != nil {
		return r, fmt.Errorf("读取集群修订 %d 失败，%w", num, err)
	}
	if decodeStrictJSON(string(raw), &r) != nil || r.Version != 1 || r.ClusterID != cluster || r.Revision == 0 ||
		(num != 0 && r.Revision != num) || r.Previous != r.Revision-1 || r.Checksum != r.checksum() ||
		r.NodeCount != len(r.Nodes) || r.SubCount != len(r.Routes) || mesh.ValidateAndDefaultClusterSpec(&r.Spec) != nil || mesh.SpecDigest(r.Spec) != r.Digest {
		return specRevision{}, fmt.Errorf("集群修订 %d 完整性或集群归属校验失败", num)
	}
	return r, nil
}

func loadRevision(dir, cluster string, num uint64) (specRevision, error) {
	path, err := historyDir(dir, false)
	if err != nil {
		return specRevision{}, fmt.Errorf("无法读取修订 %d，%w", num, err)
	}
	return readRevisionFile(filepath.Join(path, fmt.Sprintf("%d.json", num)), cluster, num)
}

func latestRevision(dir, cluster string) (specRevision, error) {
	nums, err := revisionNumbers(dir)
	if err != nil || len(nums) == 0 {
		return specRevision{}, err
	}
	return loadRevision(dir, cluster, nums[0])
}

func listSpecHistory(dir, cluster string) ([]specHistoryRow, error) {
	nums, err := revisionNumbers(dir)
	if err != nil {
		return nil, err
	}
	rows := make([]specHistoryRow, 0, len(nums))
	for _, n := range nums {
		r, err := loadRevision(dir, cluster, n)
		if err != nil {
			return nil, err
		}
		rows = append(rows, r.specHistoryRow)
	}
	return rows, nil
}

func (r *specRevision) seal(action string, source uint64, before string) error {
	r.CreatedAt = time.Now().UTC()
	r.Action, r.RollbackFrom, r.Before = action, source, before
	r.Checksum = r.checksum()
	if len(asJSON(r)) > mesh.MaxMeshStateFileSize {
		return errors.New("集群修订超过安全大小上限")
	}
	return nil
}

func (r specRevision) publish(dir string) error {
	path, err := historyDir(dir, true)
	if err != nil {
		return err
	}
	file := filepath.Join(path, fmt.Sprintf("%d.json", r.Revision))
	if err = writeAtomic(file, asJSON(r), 0600, false); os.IsExist(err) {
		// Recovery after publishing but before removing spec.pending.
		existing, e := loadRevision(dir, r.ClusterID, r.Revision)
		if e != nil {
			return e
		}
		if existing.Checksum == r.Checksum {
			return syncDir(path)
		}
		return fmt.Errorf("修订 %d 已存在且内容不同", r.Revision)
	}
	return err
}

func currentDeclaration(dir string) (mesh.ClusterSpec, error) {
	spec, err := mesh.LoadClusterSpecFile(filepath.Join(dir, "cluster.yaml"))
	if os.IsNotExist(err) {
		return mesh.ClusterSpec{}, nil
	}
	if err != nil {
		return mesh.ClusterSpec{}, errors.New("无法读取或解析现行 cluster.yaml")
	}
	return spec, nil
}

func (rt meshRuntime) cmdHistory(opts meshCLIOptions) error {
	dir := rt.meshDir()
	trust, err := controlTrust(dir)
	if err != nil {
		return err
	}
	if err = mesh.CheckSpecPending(dir); err != nil {
		return err
	}
	rows, err := listSpecHistory(dir, trust.ClusterID)
	if err != nil {
		return err
	}
	spec, err := currentDeclaration(dir)
	if err != nil {
		return err
	}
	var current uint64
	if len(rows) > 0 {
		head, err := loadRevision(dir, trust.ClusterID, rows[0].Revision)
		if err != nil {
			return err
		}
		if head.Digest == mesh.SpecDigest(spec) {
			current = head.Revision
		}
	}
	untracked := current == 0 && spec.Kind != ""
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{"current_revision": current, "untracked": untracked, "revisions": rows}))
		return err
	}
	var b strings.Builder
	if untracked {
		b.WriteString("当前声明尚未归档，下次正式应用时会先导入。\n")
	}
	if len(rows) == 0 {
		b.WriteString("暂无集群配置修订。\n")
	}
	for _, row := range rows {
		mark := " "
		if row.Revision == current {
			mark = "*"
		}
		action := row.Action
		if row.RollbackFrom != 0 {
			action += fmt.Sprintf(" ← %d", row.RollbackFrom)
		}
		fmt.Fprintf(&b, "%s 修订 %d  %s  %s  gen=%d  节点 %d  订阅 %d\n", mark, row.Revision, row.CreatedAt.Format(time.RFC3339), action, row.Gen, row.NodeCount, row.SubCount)
	}
	_, err = fmt.Fprint(rt.stdout, b.String())
	return err
}
