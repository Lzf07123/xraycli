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
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		_, err := fmt.Fprintln(out, completionHelp)
		return err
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
		if item.Value == "" || strings.ContainsAny(item.Value, "\r\n\t") {
			continue
		}
		desc := strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(item.Desc)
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
	if len(cmd.Subcmds) > 0 {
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
		if strings.HasPrefix(tok, "-") && tok != "-" {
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
	if strings.HasPrefix(toComplete, "-") && strings.Contains(toComplete, "=") {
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
	if strings.HasPrefix(raw, "--") {
		return raw[2:]
	}
	return strings.TrimPrefix(raw, "-")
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
	// Accept either empty prefix, "-", or "--" when matching flags.
	matchName := prefix
	hasDash := strings.HasPrefix(prefix, "-")
	if hasDash {
		matchName = normalizeFlagName(prefix)
	}
	var out []compItem
	for _, f := range flags {
		if excluded[f.Name] {
			continue
		}
		if hasDash && !strings.HasPrefix(f.Name, matchName) {
			continue
		}
		if !hasDash && prefix != "" && !strings.HasPrefix("--"+f.Name, prefix) && !strings.HasPrefix(f.Name, prefix) {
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
	dir, base := filepath.Split(valPrefix)
	readDir := dir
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
		candidate := dir + name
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
		proto := up.protocol()
		if proto == httpProxy && up.TLS {
			proto = "https"
		}
		items = append(items, compItem{
			Value: up.Name,
			Desc:  fmt.Sprintf("%s · %s:%d", proto, up.Host, up.Port),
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
	var rows []revRow
	scanned := 0
	for _, entry := range entries {
		if scanned >= maxCompletionRevisions {
			break
		}
		id := entry.Name()
		if !revisionID.MatchString(id) {
			continue
		}
		scanned++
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
	if dirs := values["sni-dir"]; len(dirs) > 0 && dirs[len(dirs)-1] != "" {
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
	var zones []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == "" || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || !zoneName.MatchString(fields[0]) {
			continue
		}
		zones = append(zones, fields[0])
	}
	return zones, nil
}

const bashCompletionScript = `# bash completion for xrayctl
# Generated by: xrayctl completion bash

__xrayctl_find_bin() {
    local candidate="$1"
    if [[ -n "$candidate" ]] && command -v -- "$candidate" >/dev/null 2>&1; then
        printf '%s' "$candidate"
        return 0
    fi
    if [[ -x /usr/local/bin/xrayctl ]]; then
        printf '%s' "/usr/local/bin/xrayctl"
        return 0
    fi
    return 1
}

__xrayctl_complete_files() {
    local cur="$1" mode="$2" ext="$3"
    if declare -F _filedir >/dev/null 2>&1; then
        case "$mode" in
            dirs) _filedir -d ;;
            ext)  _filedir "$ext" ;;
            *)    _filedir ;;
        esac
        return
    fi
    compopt -o filenames 2>/dev/null || true
    local item
    case "$mode" in
        dirs)
            while IFS= read -r item; do
                COMPREPLY+=("$item")
            done < <(compgen -d -- "$cur" || true)
            ;;
        ext)
            while IFS= read -r item; do
                COMPREPLY+=("$item")
            done < <(compgen -d -- "$cur" || true)
            while IFS= read -r item; do
                if [[ ! -d "$item" && "$item" == *."$ext" ]]; then
                    COMPREPLY+=("$item")
                fi
            done < <(compgen -f -- "$cur" || true)
            ;;
        *)
            while IFS= read -r item; do
                COMPREPLY+=("$item")
            done < <(compgen -f -- "$cur" || true)
            ;;
    esac
    return 0
}

__xrayctl_escape_bash() {
    local s="$1" ch i len=${#1}
    quoted=""
    for (( i = 0; i < len; i++ )); do
        ch="${s:i:1}"
        case "$ch" in
            ' '|$'\t'|\\|\'|\"|\&|\||\;|'<'|'>'|'('|')'|'$'|$'\x60'|'*'|'?'|'['|']'|'#'|'~')
                quoted+="\\$ch"
                ;;
            *)
                quoted+="$ch"
                ;;
        esac
    done
}

__start_xrayctl() {
    local cur prev words cword
    COMPREPLY=()
    if declare -F _init_completion >/dev/null 2>&1; then
        _init_completion -n =: || return
    else
        # Reassemble flag=value tokens split by default COMP_WORDBREAKS.
        words=()
        local i=0 tok
        while (( i < ${#COMP_WORDS[@]} )); do
            tok="${COMP_WORDS[i]}"
            if (( i + 1 < ${#COMP_WORDS[@]} )) && [[ "${COMP_WORDS[i+1]}" == "=" ]]; then
                tok="${tok}="
                if (( i + 2 < ${#COMP_WORDS[@]} )); then
                    tok="${tok}${COMP_WORDS[i+2]}"
                    if (( COMP_CWORD >= i && COMP_CWORD <= i + 2 )); then
                        cword=${#words[@]}
                    fi
                    i=$((i + 3))
                else
                    if (( COMP_CWORD >= i && COMP_CWORD <= i + 1 )); then
                        cword=${#words[@]}
                    fi
                    i=$((i + 2))
                fi
                words+=("$tok")
                continue
            fi
            if (( i == COMP_CWORD )); then
                cword=${#words[@]}
            fi
            words+=("$tok")
            i=$((i + 1))
        done
        cur="${words[cword]}"
        prev=""
        if (( cword > 0 )); then
            prev="${words[cword-1]}"
        fi
    fi

    local bin
    bin="$(__xrayctl_find_bin "${words[0]}")" || return 0

    local -a args=()
    local idx
    for (( idx = 1; idx < cword; idx++ )); do
        args+=("${words[idx]}")
    done
    args+=("$cur")

    local out
    out="$("$bin" __complete -- "${args[@]}" 2>/dev/null)" || return 0

    local -a lines=()
    local line
    while IFS= read -r line; do
        lines+=("$line")
    done <<< "$out"
    if (( ${#lines[@]} == 0 )); then
        return 0
    fi

    local last="${lines[${#lines[@]}-1]}"
    local directive=0
    if [[ "$last" =~ ^:[0-9]+$ ]]; then
        directive="${last#:}"
        unset 'lines[${#lines[@]}-1]'
    fi
    if (( directive & 1 )); then
        return 0
    fi

    if (( directive & 2 )); then
        compopt -o nospace 2>/dev/null || true
    fi

    if (( directive & 16 )); then
        __xrayctl_complete_files "$cur" dirs ""
        return 0
    fi
    if (( directive & 8 )); then
        if (( ${#lines[@]} > 0 )); then
            local ext="${lines[0]%%$'\t'*}"
            __xrayctl_complete_files "$cur" ext "$ext"
        fi
        return 0
    fi

    local eq_prefix=""
    if [[ "$COMP_WORDBREAKS" == *=* && "$cur" == *=* ]]; then
        eq_prefix="${cur%%=*}="
    fi

    local val quoted
    for line in "${lines[@]}"; do
        if [[ -z "$line" ]]; then
            continue
        fi
        val="${line%%$'\t'*}"
        if [[ -n "$eq_prefix" && "$val" == "$eq_prefix"* ]]; then
            val="${val#"$eq_prefix"}"
        fi
        if [[ ( "$val" == *[[:space:]\'\"\\\&\|\;\<\>\(\)\$\*?\[\]#~]* || "$val" == *$'\x60'* ) && "$cur" != \"* && "$cur" != \'* ]]; then
            __xrayctl_escape_bash "$val"
            COMPREPLY+=("$quoted")
        else
            COMPREPLY+=("$val")
        fi
    done

    if (( ${#COMPREPLY[@]} == 0 )) && (( (directive & 4) == 0 )); then
        __xrayctl_complete_files "$cur" files ""
        return 0
    fi

    if declare -F __ltrim_colon_completions >/dev/null 2>&1; then
        __ltrim_colon_completions "$cur"
    fi
}

complete -F __start_xrayctl xrayctl
`

const zshCompletionScript = `#compdef xrayctl
# zsh completion for xrayctl
# Generated by: xrayctl completion zsh

_xrayctl() {
    local bin="${words[1]}"
    if [[ -z "$bin" ]] || ! command -v -- "$bin" >/dev/null 2>&1; then
        if [[ -x /usr/local/bin/xrayctl ]]; then
            bin="/usr/local/bin/xrayctl"
        else
            return 0
        fi
    fi

    local -a args
    if (( CURRENT > 2 )); then
        args=("${words[2,CURRENT-1]}")
    fi
    args+=("${words[CURRENT]}")

    local out
    out="$("$bin" __complete -- "${args[@]}" 2>/dev/null)" || return 0

    local -a lines
    lines=("${(@f)out}")
    (( ${#lines[@]} == 0 )) && return 0

    local last="${lines[-1]}"
    local directive=0
    if [[ "$last" =~ ^:[0-9]+$ ]]; then
        directive="${last#:}"
        lines=("${lines[1,-2]}")
    fi
    (( directive & 1 )) && return 0

    if (( directive & 16 )); then
        _path_files -/
        return
    fi
    if (( directive & 8 )); then
        if (( ${#lines[@]} > 0 )); then
            local ext="${lines[1]%%$'\t'*}"
            _files -g "*.${ext}"
        fi
        return
    fi

    local -a comps
    local line val desc escaped
    for line in "${lines[@]}"; do
        if [[ -z "$line" ]]; then
            continue
        fi
        if [[ "$line" == *$'\t'* ]]; then
            val="${line%%$'\t'*}"
            desc="${line#*$'\t'}"
            escaped="${val//:/\\:}"
            comps+=("${escaped}:${desc}")
        else
            escaped="${line//:/\\:}"
            comps+=("${escaped}")
        fi
    done

    local -a opts=()
    if (( directive & 2 )); then
        opts+=(-S '')
    fi
    if (( ${#comps[@]} > 0 )); then
        if (( directive & 32 )); then
            _describe -V -t xrayctl 'xrayctl' comps "${opts[@]}"
        else
            _describe -t xrayctl 'xrayctl' comps "${opts[@]}"
        fi
        return
    fi
    if (( (directive & 4) == 0 )); then
        _files
    fi
}

if [[ "$funcstack[1]" == "_xrayctl" ]]; then
    _xrayctl "$@"
else
    compdef _xrayctl xrayctl
fi
`

const fishCompletionScript = `# fish completion for xrayctl
# Generated by: xrayctl completion fish

function __xrayctl_complete
    set -l tokens (commandline -opc)
    set -l cur (commandline -ct)
    set -l bin ""
    if test (count $tokens) -ge 1
        set bin $tokens[1]
        if test "$bin" = "sudo"; and test (count $tokens) -ge 2
            set tokens $tokens[2..-1]
            while test (count $tokens) -ge 2; and string match -q -- '-*' $tokens[1]
                set tokens $tokens[2..-1]
            end
            set bin $tokens[1]
        end
    end
    if test -z "$bin"; or not command -q -- "$bin"
        if test -x /usr/local/bin/xrayctl
            set bin /usr/local/bin/xrayctl
        else
            return
        end
    end

    set -l args
    if test (count $tokens) -ge 2
        set args $tokens[2..-1]
    end
    set -a args "$cur"

    set -l lines ($bin __complete -- $args 2>/dev/null)
    if test (count $lines) -eq 0
        return
    end

    set -l last $lines[-1]
    set -l directive 0
    if string match -qr '^:[0-9]+$' -- "$last"
        set directive (string sub -s 2 -- "$last")
        if test (count $lines) -gt 1
            set lines $lines[1..-2]
        else
            set lines
        end
    end
    if test (math "bitand($directive, 1)") -ne 0
        return
    end

    if test (math "bitand($directive, 16)") -ne 0
        __fish_complete_directories "$cur"
        return
    end
    if test (math "bitand($directive, 8)") -ne 0
        if test (count $lines) -ge 1
            set -l ext (string split -m 1 \t -- "$lines[1]")[1]
            __fish_complete_suffix ".$ext"
        end
        return
    end

    if test (count $lines) -gt 0
        for line in $lines
            if test -n "$line"
                printf '%s\n' "$line"
            end
        end
        return
    end

    if test (math "bitand($directive, 4)") -eq 0
        __fish_complete_path "$cur"
    end
end

complete -c xrayctl -e
complete -c xrayctl -f -k -a '(__xrayctl_complete)'
`
