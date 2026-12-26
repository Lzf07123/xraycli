package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"

	"xrayctl/internal/mesh"
)

type compDirective int

const (
	compDirDefault       compDirective = 0
	compDirError         compDirective = 1
	compDirNoSpace       compDirective = 2
	compDirNoFileComp    compDirective = 4
	compDirFilterFileExt compDirective = 8
	compDirFilterDirs    compDirective = 16
	compDirKeepOrder     compDirective = 32
)

const completionHelp = "xrayctl completion bash | zsh | fish\n" +
	"  输出指定 Shell 的自动补齐脚本到标准输出，不修改系统文件。\n" +
	"  通过 RPM 安装时会自动配置系统级补齐；单文件或完整包用户可按需手动保存或加载。"

const maxCompletionRevisions = 256

type completionEnv struct {
	statePath string
	sniDir    string
	checkRoot bool
	zones     func(context.Context) ([]string, error)
}

func defaultCompletionEnv() completionEnv {
	return completionEnv{
		statePath: defaultState,
		sniDir:    defaultSNIDir,
		checkRoot: true,
		zones:     completionActiveZones,
	}
}

func runCompletion(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "--help" {
		_, err := fmt.Fprintln(out, completionHelp)
		return err
	}
	if isSingleDashOption(args[0]) {
		return rejectShortOption(args[0])
	}
	if len(args) != 1 {
		return errors.New("请使用 completion bash、completion zsh 或 completion fish")
	}
	switch args[0] {
	case "bash":
		_, err := io.WriteString(out, bashCompletionScript)
		return err
	case "zsh":
		_, err := io.WriteString(out, zshCompletionScript)
		return err
	case "fish":
		_, err := io.WriteString(out, fishCompletionScript)
		return err
	default:
		return errors.New("仅支持 bash、zsh 或 fish 自动补齐脚本")
	}
}

func runComplete(args []string, out io.Writer) error {
	items, directive := completeWithEnv(args, defaultCompletionEnv())
	writeCompletionOutput(out, items, directive)
	return nil
}

func writeCompletionOutput(out io.Writer, items []compItem, directive compDirective) {
	for _, item := range items {
		if item.Value == "" || strings.IndexFunc(item.Value, unicode.IsControl) >= 0 {
			continue
		}
		desc := strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(item.Desc)
		desc = mesh.StripControlChars(desc)
		if desc != "" {
			fmt.Fprintf(out, "%s\t%s\n", item.Value, desc)
		} else {
			fmt.Fprintln(out, item.Value)
		}
	}
	fmt.Fprintf(out, ":%d\n", directive)
}

func completeWithEnv(args []string, env completionEnv) ([]compItem, compDirective) {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		args = []string{""}
	}
	preceding := args[:len(args)-1]
	toComplete := args[len(args)-1]

	cmds := completionCommands()
	if len(preceding) == 0 {
		return filterCommands(cmds, toComplete), compDirNoFileComp | compDirKeepOrder
	}
	cmd, ok := findCommand(cmds, preceding[0])
	if !ok {
		return nil, compDirNoFileComp
	}
	rest := preceding[1:]
	for len(cmd.Subcmds) > 0 {
		if len(rest) == 0 {
			return filterCommands(cmd.Subcmds, toComplete), compDirNoFileComp | compDirKeepOrder
		}
		sub, ok := findCommand(cmd.Subcmds, rest[0])
		if !ok {
			return nil, compDirNoFileComp
		}
		cmd = sub
		rest = rest[1:]
	}

	used := make(map[string]bool)
	values := make(map[string][]string)
	var expecting *flagSpec
	afterDoubleDash := false

	for _, tok := range rest {
		if expecting != nil {
			values[expecting.Name] = append(values[expecting.Name], tok)
			expecting = nil
			continue
		}
		if afterDoubleDash {
			continue
		}
		if tok == "--" {
			afterDoubleDash = true
			continue
		}
		if strings.HasPrefix(tok, "--") && tok != "--" {
			name, val, hasEq := splitFlagToken(tok)
			if spec := findFlag(cmd.Flags, name); spec != nil {
				used[spec.Name] = true
				if hasEq {
					values[spec.Name] = append(values[spec.Name], val)
				} else if spec.Kind != compBool {
					expecting = spec
				} else {
					values[spec.Name] = append(values[spec.Name], "true")
				}
			}
		}
	}

	if expecting != nil {
		return completeFlagValue(env, cmd, expecting, "", toComplete, used, values)
	}
	if afterDoubleDash {
		return nil, compDirNoFileComp
	}
	if strings.HasPrefix(toComplete, "--") && strings.Contains(toComplete, "=") {
		rawName, valPrefix, _ := strings.Cut(toComplete, "=")
		name := normalizeFlagName(rawName)
		spec := findFlag(cmd.Flags, name)
		if spec == nil {
			return nil, compDirNoFileComp
		}
		eqPrefix := rawName + "="
		if spec.Kind == compBool {
			return completeBoolValue(spec, eqPrefix, valPrefix)
		}
		return completeFlagValue(env, cmd, spec, eqPrefix, valPrefix, used, values)
	}

	return completeFlags(cmd.Flags, toComplete, used), compDirNoFileComp | compDirKeepOrder
}

func findCommand(cmds []cmdSpec, name string) (cmdSpec, bool) {
	for _, c := range cmds {
		if c.Name == name {
			return c, true
		}
	}
	return cmdSpec{}, false
}

func filterCommands(cmds []cmdSpec, prefix string) []compItem {
	var out []compItem
	for _, c := range cmds {
		if strings.HasPrefix(c.Name, prefix) {
			out = append(out, compItem{Value: c.Name, Desc: c.Desc})
		}
	}
	return out
}

func normalizeFlagName(raw string) string {
	return strings.TrimPrefix(raw, "--")
}

func splitFlagToken(tok string) (name, val string, hasEq bool) {
	rawName, val, hasEq := strings.Cut(tok, "=")
	return normalizeFlagName(rawName), val, hasEq
}

func findFlag(flags []flagSpec, name string) *flagSpec {
	for i := range flags {
		if flags[i].Name == name {
			return &flags[i]
		}
	}
	return nil
}

func completeFlags(flags []flagSpec, prefix string, used map[string]bool) []compItem {
	excluded := make(map[string]bool)
	for _, f := range flags {
		if used[f.Name] {
			if !f.Repeatable {
				excluded[f.Name] = true
			}
			for _, ex := range f.Exclusive {
				excluded[ex] = true
			}
		}
	}
	// Only complete double-hyphen long options; typing "-" completes to "--<option>".
	matchName := prefix
	hasDoubleDash := strings.HasPrefix(prefix, "--")
	if hasDoubleDash {
		matchName = prefix[2:]
	} else if isSingleDashOption(prefix) {
		return nil
	}
	var out []compItem
	for _, f := range flags {
		if excluded[f.Name] {
			continue
		}
		if hasDoubleDash && !strings.HasPrefix(f.Name, matchName) {
			continue
		}
		if !hasDoubleDash && prefix != "" && prefix != "-" && !strings.HasPrefix("--"+f.Name, prefix) && !strings.HasPrefix(f.Name, prefix) {
			continue
		}
		if f.DefaultTrue {
			out = append(out, compItem{Value: "--" + f.Name + "=false", Desc: "以可读文本显示服务检查结果"})
		}
		out = append(out, compItem{Value: "--" + f.Name, Desc: f.Desc})
	}
	return out
}

func completeBoolValue(spec *flagSpec, eqPrefix, valPrefix string) ([]compItem, compDirective) {
	var options []compItem
	if spec.DefaultTrue {
		options = []compItem{
			{Value: "false", Desc: "以可读文本显示检查结果"},
			{Value: "true", Desc: "以 JSON 显示检查结果（默认）"},
		}
	} else {
		options = []compItem{
			{Value: "true", Desc: "启用 " + spec.Name},
			{Value: "false", Desc: "关闭 " + spec.Name},
		}
	}
	return filterItems(options, eqPrefix, valPrefix), compDirNoFileComp | compDirKeepOrder
}

func completeFlagValue(
	env completionEnv,
	cmd cmdSpec,
	spec *flagSpec,
	eqPrefix, valPrefix string,
	used map[string]bool,
	values map[string][]string,
) ([]compItem, compDirective) {
	switch spec.Kind {
	case compEnum:
		return filterItems(spec.Enums, eqPrefix, valPrefix), compDirNoFileComp | compDirKeepOrder
	case compFile:
		if eqPrefix != "" {
			return completeLocalPaths(eqPrefix, valPrefix, false, "")
		}
		return nil, compDirDefault
	case compDir:
		if eqPrefix != "" {
			return completeLocalPaths(eqPrefix, valPrefix, true, "")
		}
		return nil, compDirFilterDirs
	case compZipFile:
		if eqPrefix != "" {
			return completeLocalPaths(eqPrefix, valPrefix, false, ".zip")
		}
		return []compItem{{Value: "zip"}}, compDirFilterFileExt
	case compDynamic:
		return completeDynamicValue(env, cmd, spec, eqPrefix, valPrefix, used, values)
	default:
		return nil, compDirNoFileComp
	}
}

func filterItems(items []compItem, eqPrefix, valPrefix string) []compItem {
	var out []compItem
	for _, item := range items {
		if strings.HasPrefix(item.Value, valPrefix) {
			out = append(out, compItem{Value: eqPrefix + item.Value, Desc: item.Desc})
		}
	}
	return out
}

func completeLocalPaths(eqPrefix, valPrefix string, dirsOnly bool, ext string) ([]compItem, compDirective) {
	if valPrefix == "~" {
		return []compItem{{Value: eqPrefix + "~/"}}, compDirNoFileComp | compDirNoSpace
	}
	displayDir, base := filepath.Split(valPrefix)
	readDir := displayDir
	if strings.HasPrefix(valPrefix, "~/") {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return nil, compDirNoFileComp
		}
		subDir, subBase := filepath.Split(valPrefix[2:])
		displayDir, base = "~/"+subDir, subBase
		readDir = filepath.Join(home, subDir)
	}
	if readDir == "" {
		readDir = "."
	}
	entries, err := os.ReadDir(readDir)
	if err != nil {
		return nil, compDirNoFileComp
	}
	var out []compItem
	hasDir := false
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, base) {
			continue
		}
		if strings.HasPrefix(name, ".") && !strings.HasPrefix(base, ".") {
			continue
		}
		isDir := entry.IsDir()
		if !isDir && entry.Type()&os.ModeSymlink != 0 {
			if info, err := os.Stat(filepath.Join(readDir, name)); err == nil && info.IsDir() {
				isDir = true
			}
		}
		if dirsOnly && !isDir {
			continue
		}
		if !isDir && ext != "" && !strings.EqualFold(filepath.Ext(name), ext) {
			continue
		}
		candidate := displayDir + name
		if isDir {
			candidate += string(filepath.Separator)
			hasDir = true
		}
		out = append(out, compItem{Value: eqPrefix + candidate})
	}
	directive := compDirNoFileComp
	if hasDir {
		directive |= compDirNoSpace
	}
	return out, directive
}

func completeDynamicValue(
	env completionEnv,
	cmd cmdSpec,
	spec *flagSpec,
	eqPrefix, valPrefix string,
	used map[string]bool,
	values map[string][]string,
) ([]compItem, compDirective) {
	switch spec.Dynamic {
	case "hy2-port":
		return filterItems([]compItem{{Value: "same", Desc: "跟随 TCP 端口"}}, eqPrefix, valPrefix), compDirNoFileComp
	case "export-format":
		return completeExportFormats(env, eqPrefix, valPrefix, used, values), compDirNoFileComp | compDirKeepOrder
	case "upstream":
		return filterItems(env.upstreamItems(false), eqPrefix, valPrefix), compDirNoFileComp | compDirKeepOrder
	case "hy2-password-target":
		return filterItems(env.upstreamItems(true), eqPrefix, valPrefix), compDirNoFileComp | compDirKeepOrder
	case "tag":
		items := env.tagItems(values["tag"])
		return filterItems(items, eqPrefix, valPrefix), compDirNoFileComp | compDirKeepOrder
	case "revision":
		items := env.revisionItems(cmd.Name, spec.Name, values["from"])
		return filterItems(items, eqPrefix, valPrefix), compDirNoFileComp | compDirKeepOrder
	case "zone":
		return filterItems(env.zoneItems(), eqPrefix, valPrefix), compDirNoFileComp | compDirKeepOrder
	case "sni":
		return filterItems(env.sniItems(values), eqPrefix, valPrefix), compDirNoFileComp | compDirKeepOrder
	case "mesh-revision":
		var items []compItem
		if env.canReadMeshState() {
			dir := meshDirForState(env.statePath)
			if trust, err := controlTrust(dir); err == nil {
				if rows, err := listSpecHistory(dir, trust.ClusterID); err == nil {
					for _, row := range rows {
						items = append(items, compItem{Value: fmt.Sprint(row.Revision), Desc: fmt.Sprintf("%s · gen=%d", row.Action, row.Gen)})
					}
				}
			}
		}
		return filterItems(items, eqPrefix, valPrefix), compDirNoFileComp | compDirKeepOrder
	case "mesh-node":
		return filterItems(env.meshNodeItems(), eqPrefix, valPrefix), compDirNoFileComp | compDirKeepOrder
	case "mesh-sub":
		return filterItems(env.meshSubItems(), eqPrefix, valPrefix), compDirNoFileComp | compDirKeepOrder
	case "mesh-token":
		return filterItems(env.meshTokenItems(), eqPrefix, valPrefix), compDirNoFileComp | compDirKeepOrder
	default:
		return nil, compDirNoFileComp
	}
}

func completeExportFormats(env completionEnv, eqPrefix, valPrefix string, used map[string]bool, values map[string][]string) []compItem {
	proto := vless
	if ps := values["protocol"]; len(ps) > 0 {
		proto = strings.ToLower(ps[len(ps)-1])
	}
	hasRouteFilter := used["direct"] || used["upstream"]
	hy2Pinned := false
	if proto == hy2 {
		if _, n, ok := env.readCurrentNode(); ok && n.Hy2 != nil && n.Hy2.Pin != "" {
			hy2Pinned = true
		}
	}
	var allowed []compItem
	for _, item := range exportFormatEnums {
		if item.Value == "universal-script" && (proto == hy2 || hasRouteFilter) {
			continue
		}
		if hy2Pinned && item.Value != "uri" && item.Value != "json" {
			continue
		}
		allowed = append(allowed, item)
	}
	return filterItems(allowed, eqPrefix, valPrefix)
}

func (env completionEnv) readCurrentNode() (selection, node, bool) {
	if env.statePath == "" {
		return selection{}, node{}, false
	}
	if env.checkRoot {
		if err := preparePath(env.statePath, true); err != nil {
			return selection{}, node{}, false
		}
	}
	info, err := os.Lstat(env.statePath)
	if err != nil || !info.Mode().IsRegular() {
		return selection{}, node{}, false
	}
	s, err := load(env.statePath)
	if err != nil || s.Revision == "" {
		return selection{}, node{}, false
	}
	n, err := readNode(filepath.Dir(env.statePath), s.Revision)
	if err != nil {
		return selection{}, node{}, false
	}
	return s, n, true
}

func (env completionEnv) upstreamItems(includeDirect bool) []compItem {
	_, n, ok := env.readCurrentNode()
	if !ok {
		return nil
	}
	items := make([]compItem, 0, len(n.Upstreams)+1)
	for _, up := range n.Upstreams {
		items = append(items, compItem{
			Value: up.Name,
			Desc:  fmt.Sprintf("%s · %s:%d", up.displayProtocol(), up.Host, up.Port),
		})
	}
	if includeDirect && n.directMode() != directOff {
		items = append(items, compItem{Value: directRoute, Desc: "本机直出线路"})
	}
	return items
}

func (env completionEnv) tagItems(already []string) []compItem {
	_, n, ok := env.readCurrentNode()
	if !ok {
		return nil
	}
	var items []compItem
	for _, tag := range n.tagList() {
		if slices.Contains(already, tag) {
			continue
		}
		items = append(items, compItem{Value: tag, Desc: "当前入口标签"})
	}
	return items
}

func (env completionEnv) revisionItems(cmdName, flagName string, fromValues []string) []compItem {
	s, current, ok := env.readCurrentNode()
	if !ok {
		return nil
	}
	dir := filepath.Dir(env.statePath)
	root := filepath.Join(dir, "revisions")
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	type revRow struct {
		id       string
		priority int
		modTime  time.Time
		desc     string
	}
	var fromID string
	if flagName == "to" && len(fromValues) > 0 {
		fromID = fromValues[len(fromValues)-1]
	}
	var candidateIDs []string
	queued := make(map[string]bool)
	enqueue := func(id string) {
		if id == "" || queued[id] || !revisionID.MatchString(id) {
			return
		}
		queued[id] = true
		candidateIDs = append(candidateIDs, id)
	}
	// Always include active and previous revisions before applying the scan cap.
	enqueue(s.Previous)
	enqueue(s.Revision)
	for _, entry := range entries {
		if len(candidateIDs) >= maxCompletionRevisions {
			break
		}
		enqueue(entry.Name())
	}
	var rows []revRow
	for _, id := range candidateIDs {
		if fromID != "" && id == fromID {
			continue
		}
		n, err := readNode(dir, id)
		if err != nil || !n.sameIdentity(current) {
			continue
		}
		nodeInfo, err := os.Lstat(filepath.Join(root, id, "node.json"))
		if err != nil {
			continue
		}
		label := "保留修订"
		priority := 1
		switch id {
		case s.Previous:
			label = "上一修订"
			if cmdName == "rollback" || flagName == "from" {
				priority = 0
			}
		case s.Revision:
			label = "当前修订"
			if flagName == "to" {
				priority = 0
			} else if cmdName == "rollback" {
				priority = 2
			}
		}
		mod := nodeInfo.ModTime().UTC()
		rows = append(rows, revRow{
			id:       id,
			priority: priority,
			modTime:  mod,
			desc:     fmt.Sprintf("%s · %d/TCP · %s · %s", label, n.Port, n.SNI, mod.Format("2006-01-02")),
		})
	}
	slices.SortStableFunc(rows, func(a, b revRow) int {
		if a.priority != b.priority {
			if a.priority < b.priority {
				return -1
			}
			return 1
		}
		return b.modTime.Compare(a.modTime)
	})
	items := make([]compItem, 0, len(rows))
	for _, row := range rows {
		items = append(items, compItem{Value: row.id, Desc: row.desc})
	}
	return items
}

func (env completionEnv) zoneItems() []compItem {
	if env.zones == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	zones, err := env.zones(ctx)
	if err != nil {
		return nil
	}
	items := make([]compItem, 0, len(zones))
	for _, z := range zones {
		items = append(items, compItem{Value: z, Desc: "firewalld 活动区域"})
	}
	return items
}

func (env completionEnv) sniItems(values map[string][]string) []compItem {
	o := options{sniDir: env.sniDir}
	if dirs := values["sni-directory"]; len(dirs) > 0 && dirs[len(dirs)-1] != "" {
		o.sniDir = dirs[len(dirs)-1]
	}
	if files := values["sni-file"]; len(files) > 0 && files[len(files)-1] != "" {
		o.pool = files[len(files)-1]
		o.sniDir = ""
	}
	names, err := candidates(o)
	if err != nil {
		return nil
	}
	items := make([]compItem, 0, len(names))
	for _, name := range names {
		items = append(items, compItem{Value: name, Desc: "授权 SNI 候选"})
	}
	return items
}

func completionActiveZones(ctx context.Context) ([]string, error) {
	if runtime.GOOS != "linux" {
		return nil, nil
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/firewall-cmd", "--get-active-zones")
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return parseActiveZones(string(out), false)
}

func (env completionEnv) canReadMeshState() bool {
	if env.statePath == "" {
		return false
	}
	if env.checkRoot {
		if os.Geteuid() != 0 {
			return false
		}
		if err := preparePath(env.statePath, true); err != nil {
			return false
		}
	}
	info, err := os.Lstat(meshDirForState(env.statePath))
	return err == nil && info.IsDir()
}

func (env completionEnv) meshNodeItems() []compItem {
	if !env.canReadMeshState() {
		return nil
	}
	cpSrv, err := mesh.NewControlPlaneServer(meshDirForState(env.statePath), nil)
	if err != nil {
		return nil
	}
	st := cpSrv.StateSnapshot()
	var items []compItem
	for _, rec := range st.Nodes {
		if !mesh.NodeNamePattern.MatchString(rec.NodeName) {
			continue
		}
		items = append(items, compItem{
			Value: rec.NodeName,
			Desc: fmt.Sprintf("%s · %s · %s · %s",
				mesh.StripControlChars(formatHostOrDash(rec.Status.Host)),
				mesh.StripControlChars(string(rec.Role)),
				mesh.StripControlChars(rec.Region),
				mesh.StripControlChars(string(rec.LeaseState))),
		})
	}
	slices.SortFunc(items, func(a, b compItem) int { return strings.Compare(a.Value, b.Value) })
	return items
}

func (env completionEnv) meshSubItems() []compItem {
	if !env.canReadMeshState() {
		return nil
	}
	spec, err := mesh.LoadClusterSpecFile(filepath.Join(meshDirForState(env.statePath), "cluster.yaml"))
	if err != nil {
		return nil
	}
	items := make([]compItem, 0, len(spec.Subscriptions))
	for _, sub := range spec.Subscriptions {
		name := mesh.StripControlChars(sub.Name)
		if name == "" {
			continue
		}
		items = append(items, compItem{
			Value: name,
			Desc:  fmt.Sprintf("%s · %s", mesh.StripControlChars(sub.TargetKind), mesh.StripControlChars(sub.Format)),
		})
	}
	return items
}

func (env completionEnv) meshTokenItems() []compItem {
	if !env.canReadMeshState() {
		return nil
	}
	store, err := mesh.LoadTokenStore(filepath.Join(meshDirForState(env.statePath), "tokens.json"))
	if err != nil {
		return nil
	}
	now := time.Now().UTC()
	var items []compItem
	for _, rec := range store.Tokens {
		if rec.Status(now) == "active" {
			id := mesh.StripControlChars(rec.ID)
			if id == "" {
				continue
			}
			items = append(items, compItem{
				Value: id,
				Desc:  fmt.Sprintf("角色 %s · 已用 %d/%d", mesh.StripControlChars(strings.Join(rec.AllowedRoles, ",")), rec.UsedCount, rec.MaxUses),
			})
		}
	}
	return items
}
