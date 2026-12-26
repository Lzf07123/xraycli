package app

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCompletionSpecMatchesFlagSets(t *testing.T) {
	type boolFlag interface {
		IsBoolFlag() bool
	}
	checkLeaf := func(action string, spec cmdSpec, fs *flag.FlagSet) {
		t.Helper()
		type flagInfo struct {
			isBool      bool
			defaultTrue bool
		}
		actual := make(map[string]flagInfo)
		fs.VisitAll(func(f *flag.Flag) {
			bf, ok := f.Value.(boolFlag)
			isBool := ok && bf.IsBoolFlag()
			actual[f.Name] = flagInfo{isBool: isBool, defaultTrue: isBool && f.DefValue == "true"}
		})
		declared := make(map[string]flagSpec, len(spec.Flags))
		for _, f := range spec.Flags {
			if _, dup := declared[f.Name]; dup {
				t.Fatalf("%s: duplicate flag spec %q", action, f.Name)
			}
			declared[f.Name] = f
			info, exists := actual[f.Name]
			if !exists {
				t.Fatalf("%s: completion spec declares unknown flag --%s", action, f.Name)
			}
			if (f.Kind == compBool) != info.isBool {
				t.Fatalf("%s: flag --%s bool mismatch: spec=%v actual=%v", action, f.Name, f.Kind == compBool, info.isBool)
			}
			if f.DefaultTrue != info.defaultTrue {
				t.Fatalf("%s: flag --%s DefaultTrue mismatch: spec=%v actual=%v", action, f.Name, f.DefaultTrue, info.defaultTrue)
			}
		}
		for name := range actual {
			if len(name) < 2 {
				t.Fatalf("%s: flag --%s must be a multi-character long option name", action, name)
			}
			if _, ok := declared[name]; !ok {
				t.Fatalf("%s: flag --%s exists in FlagSet but is missing from completion spec", action, name)
			}
		}
		for _, f := range spec.Flags {
			for _, ex := range f.Exclusive {
				other, ok := declared[ex]
				if !ok {
					t.Fatalf("%s: flag --%s excludes unknown flag --%s", action, f.Name, ex)
				}
				if !slices.Contains(other.Exclusive, f.Name) {
					t.Fatalf("%s: exclusive relation --%s <-> --%s is not symmetric", action, f.Name, ex)
				}
			}
		}
	}

	for _, cmd := range completionCommands() {
		if len(cmd.Subcmds) == 0 {
			if cmd.Name == "help" {
				if len(cmd.Flags) != 0 {
					t.Fatalf("help should not declare flags")
				}
				continue
			}
			var opts cliOptions
			fs, ok := buildCommandFlagSet(cmd.Name, &opts)
			if !ok {
				t.Fatalf("command %q in completion spec is not handled by buildCommandFlagSet", cmd.Name)
			}
			checkLeaf(cmd.Name, cmd, fs)
			continue
		}
		for _, sub := range cmd.Subcmds {
			action := cmd.Name + " " + sub.Name
			switch cmd.Name {
			case "completion":
				if len(sub.Flags) != 0 {
					t.Fatalf("%s should not declare flags", action)
				}
			case "sni":
				var o options
				var jsonOut bool
				fs, ok := buildSNIFlagSet(sub.Name, &o, &jsonOut)
				if !ok {
					t.Fatalf("%s in completion spec is not handled by buildSNIFlagSet", action)
				}
				checkLeaf(action, sub, fs)
			case "mesh":
				if len(sub.Subcmds) > 0 {
					for _, leaf := range sub.Subcmds {
						leafAction := sub.Name + " " + leaf.Name
						var mOpts meshCLIOptions
						fs, ok := buildMeshFlagSet(leafAction, &mOpts)
						if !ok {
							t.Fatalf("mesh %s in completion spec is not handled by buildMeshFlagSet", leafAction)
						}
						checkLeaf("mesh "+leafAction, leaf, fs)
					}
				} else {
					var mOpts meshCLIOptions
					fs, ok := buildMeshFlagSet(sub.Name, &mOpts)
					if !ok {
						t.Fatalf("mesh %s in completion spec is not handled by buildMeshFlagSet", sub.Name)
					}
					checkLeaf(action, sub, fs)
				}
			default:
				if cmd.Name == "upstream" && sub.Name == "policy" {
					for _, leaf := range sub.Subcmds {
						var pOpts upstreamPolicyCLIOptions
						fs, ok := buildUpstreamPolicyFlagSet(leaf.Name, &pOpts)
						if !ok {
							t.Fatalf("upstream policy %s not handled by buildUpstreamPolicyFlagSet", leaf.Name)
						}
						checkLeaf("upstream policy "+leaf.Name, leaf, fs)
					}
					continue
				}
				var opts cliOptions
				fs, ok := buildCommandFlagSet(action, &opts)
				if !ok {
					t.Fatalf("%s in completion spec is not handled by buildCommandFlagSet", action)
				}
				checkLeaf(action, sub, fs)
			}
		}
	}
}

func TestRunCompletion(t *testing.T) {
	var helpBuf bytes.Buffer
	if err := runCompletion(nil, &helpBuf); err != nil {
		t.Fatalf("runCompletion(nil): %v", err)
	}
	if !strings.Contains(helpBuf.String(), "RPM") {
		t.Fatalf("completion help should mention RPM auto-configuration: %q", helpBuf.String())
	}

	cases := []struct {
		shell  string
		marker string
	}{
		{"bash", "__start_xrayctl"},
		{"zsh", "#compdef xrayctl"},
		{"fish", "__xrayctl_complete"},
	}
	for _, tc := range cases {
		var first, second bytes.Buffer
		if err := runCompletion([]string{tc.shell}, &first); err != nil {
			t.Fatalf("runCompletion(%s): %v", tc.shell, err)
		}
		if err := runCompletion([]string{tc.shell}, &second); err != nil {
			t.Fatalf("runCompletion(%s) second: %v", tc.shell, err)
		}
		if first.String() != second.String() {
			t.Fatalf("%s completion output is not deterministic", tc.shell)
		}
		if !strings.Contains(first.String(), tc.marker) {
			t.Fatalf("%s script missing marker %q", tc.shell, tc.marker)
		}
		if strings.Contains(first.String(), "eval ") {
			t.Fatalf("%s script must not use eval", tc.shell)
		}
	}

	for _, bad := range [][]string{{"tcsh"}, {"bash", "extra"}} {
		var buf bytes.Buffer
		if err := runCompletion(bad, &buf); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}

	if err := Run([]string{"completion", "--help"}, nil); err != nil {
		t.Fatalf("Run(completion --help) should work without root/RHEL: %v", err)
	}
	if err := Run([]string{"completion", "-h"}, nil); err == nil {
		t.Fatalf("Run(completion -h) must be rejected in strict long-option mode")
	}
}

func TestCompletionShellSyntax(t *testing.T) {
	for _, tc := range []struct {
		shell string
		bin   string
	}{
		{"bash", "bash"},
		{"zsh", "zsh"},
	} {
		path, err := exec.LookPath(tc.bin)
		if err != nil {
			continue
		}
		var script bytes.Buffer
		if err := runCompletion([]string{tc.shell}, &script); err != nil {
			t.Fatalf("runCompletion(%s): %v", tc.shell, err)
		}
		cmd := exec.Command(path, "-n")
		cmd.Stdin = bytes.NewReader(script.Bytes())
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s -n failed: %v\n%s", tc.bin, err, out)
		}
	}
}

func itemValues(items []compItem) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.Value)
	}
	return out
}

func TestCompleteStaticParsingAndExclusions(t *testing.T) {
	env := completionEnv{}

	// Top-level commands: includes completion, excludes hidden __complete.
	items, dir := completeWithEnv([]string{"--", ""}, env)
	vals := itemValues(items)
	if !slices.Contains(vals, "up") || !slices.Contains(vals, "completion") || slices.Contains(vals, "__complete") {
		t.Fatalf("unexpected top-level commands: %v", vals)
	}
	if dir&compDirNoFileComp == 0 {
		t.Fatalf("top-level commands should set NoFileComp, got %d", dir)
	}

	// Prefix match on top-level commands.
	items, _ = completeWithEnv([]string{"--", "u"}, env)
	vals = itemValues(items)
	wantU := []string{"up", "upstream", "uninstall"}
	if !slices.Equal(vals, wantU) {
		t.Fatalf("prefix 'u' got %v, want %v", vals, wantU)
	}

	// Subcommands.
	for parent, want := range map[string][]string{
		"upstream":   {"list", "add", "update", "remove", "detach", "clear", "prune", "policy", "sync"},
		"tag":        {"list", "add", "remove", "set"},
		"sni":        {"list", "best", "check"},
		"completion": {"bash", "zsh", "fish"},
	} {
		items, dir = completeWithEnv([]string{"--", parent, ""}, env)
		if !slices.Equal(itemValues(items), want) || dir&compDirNoFileComp == 0 {
			t.Fatalf("%s subcommands got %v (dir=%d), want %v", parent, itemValues(items), dir, want)
		}
	}

	// Unknown command returns empty with NoFileComp.
	items, dir = completeWithEnv([]string{"--", "nonexistent", ""}, env)
	if len(items) != 0 || dir != compDirNoFileComp {
		t.Fatalf("unknown command got %v dir=%d", items, dir)
	}

	// Mutual exclusions on up with strict double-hyphen long options.
	items, _ = completeWithEnv([]string{"--", "up", "--port", "54433", "--no-hy2", "--dry-run", "--tag", "香港", "--"}, env)
	vals = itemValues(items)
	for _, forbidden := range []string{"--port", "--port-range", "--rotate-port", "--no-hy2", "--hy2", "--hy2-port", "--hy2-certificate", "--rotate-hy2-certificate", "--rotate-hy2-password", "--dry-run", "--show-uri"} {
		if slices.Contains(vals, forbidden) {
			t.Fatalf("flag %s should have been excluded, got %v", forbidden, vals)
		}
	}
	// Single-hyphen option prefix is rejected; bare "-" completes to "--" long options.
	if items, _ := completeWithEnv([]string{"--", "up", "-p"}, env); len(items) != 0 {
		t.Fatalf("single-hyphen prefix -p should yield no completions, got %v", itemValues(items))
	}
	if items, _ := completeWithEnv([]string{"--", "up", "-"}, env); !slices.Contains(itemValues(items), "--port") {
		t.Fatalf("bare - should complete to --port, got %v", itemValues(items))
	}
	// Repeatable --tag remains available.
	if !slices.Contains(vals, "--tag") {
		t.Fatalf("repeatable --tag should remain available, got %v", vals)
	}

	// After -- terminator, no flags or files are suggested.
	items, dir = completeWithEnv([]string{"--", "up", "--", ""}, env)
	if len(items) != 0 || dir != compDirNoFileComp {
		t.Fatalf("after -- expected empty + NoFileComp, got %v dir=%d", items, dir)
	}

	// status --json default true hints --json=false and supports --json=value.
	items, _ = completeWithEnv([]string{"--", "status", ""}, env)
	if got := itemValues(items); !slices.Equal(got, []string{"--json=false", "--json"}) {
		t.Fatalf("status flags got %v", got)
	}
	items, _ = completeWithEnv([]string{"--", "status", "--json="}, env)
	if got := itemValues(items); !slices.Equal(got, []string{"--json=false", "--json=true"}) {
		t.Fatalf("status --json= got %v", got)
	}
	items, _ = completeWithEnv([]string{"--", "status", "--json=f"}, env)
	if got := itemValues(items); !slices.Equal(got, []string{"--json=false"}) {
		t.Fatalf("status --json=f got %v", got)
	}

	// export --protocol and --format contextual filtering.
	items, _ = completeWithEnv([]string{"--", "export", "--protocol", ""}, env)
	if got := itemValues(items); !slices.Equal(got, []string{"vless", "hy2"}) {
		t.Fatalf("export --protocol got %v", got)
	}
	items, _ = completeWithEnv([]string{"--", "export", "--format=sub"}, env)
	if got := itemValues(items); !slices.Equal(got, []string{"--format=substore", "--format=substore-jsonl"}) {
		t.Fatalf("export --format=sub got %v", got)
	}
	items, _ = completeWithEnv([]string{"--", "export", "--direct", "--format", ""}, env)
	if slices.Contains(itemValues(items), "universal-script") {
		t.Fatalf("export --direct --format must exclude universal-script")
	}
	items, _ = completeWithEnv([]string{"--", "export", "--protocol", "hy2", "--format", ""}, env)
	if slices.Contains(itemValues(items), "universal-script") {
		t.Fatalf("export --protocol hy2 --format must exclude universal-script")
	}

	// hy2-port suggests same.
	items, _ = completeWithEnv([]string{"--", "plan", "--hy2-port", ""}, env)
	if got := itemValues(items); !slices.Equal(got, []string{"same"}) {
		t.Fatalf("plan --hy2-port got %v", got)
	}

	// File, dir and zip directives.
	items, dir = completeWithEnv([]string{"--", "up", "--sni-file", ""}, env)
	if len(items) != 0 || dir != compDirDefault {
		t.Fatalf("--sni-file expected default file completion, got %v dir=%d", items, dir)
	}
	items, dir = completeWithEnv([]string{"--", "up", "--sni-directory", ""}, env)
	if len(items) != 0 || dir != compDirFilterDirs {
		t.Fatalf("--sni-directory expected FilterDirs, got %v dir=%d", items, dir)
	}
	items, dir = completeWithEnv([]string{"--", "up", "--archive", ""}, env)
	if got := itemValues(items); !slices.Equal(got, []string{"zip"}) || dir != compDirFilterFileExt {
		t.Fatalf("--archive expected zip FilterFileExt, got %v dir=%d", got, dir)
	}

	// Inline --flag=path local completion for file/dir/zip flags.
	tmp := t.TempDir()
	subDir := filepath.Join(tmp, "assets")
	if err := os.Mkdir(subDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "domains.txt"), []byte("example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "xray.zip"), []byte("zip"), 0644); err != nil {
		t.Fatal(err)
	}
	prefix := tmp + string(filepath.Separator)
	items, dir = completeWithEnv([]string{"--", "up", "--sni-directory=" + prefix}, env)
	if got := itemValues(items); !slices.Equal(got, []string{"--sni-directory=" + subDir + string(filepath.Separator)}) || dir&compDirNoSpace == 0 {
		t.Fatalf("--sni-directory=path got %v dir=%d", got, dir)
	}
	items, _ = completeWithEnv([]string{"--", "up", "--archive=" + prefix}, env)
	gotArchive := itemValues(items)
	if !slices.Contains(gotArchive, "--archive="+filepath.Join(tmp, "xray.zip")) || slices.Contains(gotArchive, "--archive="+filepath.Join(tmp, "domains.txt")) {
		t.Fatalf("--archive=path should include .zip and exclude .txt, got %v", gotArchive)
	}
}

func TestCompleteDynamicStateAndSecurity(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "selection.json")

	// Build three revisions belonging to the same node identity: retained -> previous -> current.
	base := testNode(t)
	base.Tags = "香港 01\n专线"
	base.AllowDirect = true
	base.Upstreams = []upstream{
		{
			Name:    "日本",
			Host:    "198.51.100.10",
			Port:    443,
			UUID:    "11111111-1111-4111-8111-111111111111",
			SNI:     "jp.example.com",
			Public:  "SUPER_SECRET_UPSTREAM_PUBKEY_VALUE_12345678",
			ShortID: "a1b2c3d4e5f60708",
		},
		{
			Name:     "美国代理",
			Host:     "198.51.100.20",
			Port:     1080,
			Protocol: socks,
			User:     "secret-proxy-user",
			Pass:     "secret-proxy-password",
		},
		{
			Name:     "台湾应急",
			Host:     "198.51.100.30",
			Port:     8443,
			Protocol: hy2,
			SNI:      "tw.example.com",
			Auth:     "super-secret-hy2-upstream-auth",
		},
	}
	hy2Listener := &hy2Listener{Port: 51983, SNI: base.Host}
	if err := hy2Listener.issue(); err != nil {
		t.Fatal(err)
	}
	base.Hy2 = hy2Listener
	if err := base.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}

	storeRev := func(n node, modTime time.Time) string {
		t.Helper()
		b, err := n.render()
		if err != nil {
			t.Fatal(err)
		}
		if err := storeNode(dir, n, b); err != nil {
			t.Fatal(err)
		}
		nodeFile := filepath.Join(dir, "revisions", n.id(), "node.json")
		if err := os.Chtimes(nodeFile, modTime, modTime); err != nil {
			t.Fatal(err)
		}
		return n.id()
	}

	now := time.Now().UTC().Truncate(time.Second)
	retainedNode := base
	retainedNode.Port = 51001
	retainedID := storeRev(retainedNode, now.Add(-48*time.Hour))

	prevNode := base
	prevNode.Port = 51002
	prevID := storeRev(prevNode, now.Add(-24*time.Hour))

	currNode := base
	currNode.Port = 51983
	currID := storeRev(currNode, now)

	// Unrelated node identity should be excluded from history completions.
	otherNode := testNode(t)
	otherID := storeRev(otherNode, now.Add(time.Hour))

	// Corrupted revision directory should be skipped silently.
	badID := strings.Repeat("a", 64)
	badDir := filepath.Join(dir, "revisions", badID)
	if err := os.MkdirAll(badDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "node.json"), []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}

	sel := selection{
		Schema:   schema,
		Port:     currNode.Port,
		SNI:      currNode.SNI,
		Target:   currNode.SNI + ":443",
		Zone:     "public",
		Revision: currID,
		Previous: prevID,
	}
	if err := save(statePath, asJSON(sel)); err != nil {
		t.Fatal(err)
	}

	sniDir := filepath.Join(dir, "sni.d")
	if err := os.Mkdir(sniDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sniDir, "sites.txt"), []byte("# comment\nalpha.example.com\nbeta.example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}

	env := completionEnv{
		statePath: statePath,
		sniDir:    sniDir,
		checkRoot: false,
		zones: func(context.Context) ([]string, error) {
			return []string{"public", "dmz"}, nil
		},
	}

	var allOutput bytes.Buffer
	record := func(args ...string) ([]compItem, compDirective) {
		items, directive := completeWithEnv(append([]string{"--"}, args...), env)
		writeCompletionOutput(&allOutput, items, directive)
		return items, directive
	}

	// Upstream names for update, remove, export.
	wantUpstreams := []string{"日本", "美国代理", "台湾应急"}
	for _, cmdArgs := range [][]string{
		{"upstream", "update", "--name", ""},
		{"upstream", "remove", "--name", ""},
		{"export", "--upstream", ""},
	} {
		items, _ := record(cmdArgs...)
		if got := itemValues(items); !slices.Equal(got, wantUpstreams) {
			t.Fatalf("%v got %v, want %v", cmdArgs, got, wantUpstreams)
		}
	}

	// Hy2 password rotation includes @direct when direct is enabled.
	items, _ := record("up", "--rotate-hy2-password", "")
	wantHy2Targets := append(slices.Clone(wantUpstreams), directRoute)
	if got := itemValues(items); !slices.Equal(got, wantHy2Targets) {
		t.Fatalf("--rotate-hy2-password got %v, want %v", got, wantHy2Targets)
	}

	// Self-signed Hy2 pin narrows export --protocol hy2 --format to uri and json.
	items, _ = record("export", "--protocol", "hy2", "--format", "")
	if got := itemValues(items); !slices.Equal(got, []string{"uri", "json"}) {
		t.Fatalf("pinned hy2 export --format got %v, want [uri json]", got)
	}

	// Tags including spaces, and excluding already-selected tags on repeat.
	items, _ = record("tag", "remove", "--tag", "")
	if got := itemValues(items); !slices.Equal(got, []string{"香港 01", "专线"}) {
		t.Fatalf("tag remove --tag got %v", got)
	}
	items, _ = record("tag", "remove", "--tag", "香港 01", "--tag", "")
	if got := itemValues(items); !slices.Equal(got, []string{"专线"}) {
		t.Fatalf("tag remove repeated --tag got %v", got)
	}

	// Rollback revisions prioritize previous, then retained, then current; exclude unrelated and corrupt.
	items, dirMask := record("rollback", "--revision", "")
	if dirMask&compDirKeepOrder == 0 {
		t.Fatalf("rollback --revision should preserve order, got dir=%d", dirMask)
	}
	if got := itemValues(items); !slices.Equal(got, []string{prevID, retainedID, currID}) {
		t.Fatalf("rollback --revision got %v, want [%s %s %s]", got, prevID, retainedID, currID)
	}
	if slices.Contains(itemValues(items), otherID) || slices.Contains(itemValues(items), badID) {
		t.Fatalf("rollback --revision must exclude unrelated/corrupt revisions")
	}

	// Diff revisions: --from prioritizes previous; --to prioritizes current and excludes --from.
	items, _ = record("diff", "--from", "")
	if got := itemValues(items); len(got) != 3 || got[0] != prevID {
		t.Fatalf("diff --from got %v, want previous first", got)
	}
	items, _ = record("diff", "--from", prevID, "--to", "")
	if got := itemValues(items); !slices.Equal(got, []string{currID, retainedID}) {
		t.Fatalf("diff --from prev --to got %v, want [%s %s]", got, currID, retainedID)
	}

	// Zones and local SNI candidates.
	items, _ = record("plan", "--zone", "")
	if got := itemValues(items); !slices.Equal(got, []string{"public", "dmz"}) {
		t.Fatalf("plan --zone got %v", got)
	}
	items, _ = record("plan", "--target", "")
	if got := itemValues(items); !slices.Equal(got, []string{"alpha.example.com", "beta.example.com"}) {
		t.Fatalf("plan --target got %v", got)
	}

	// Credential leak guard across ALL completion outputs.
	secrets := []string{
		currNode.UUID,
		currNode.Private,
		currNode.ShortID,
		currNode.Hy2.Key,
		currNode.Hy2.Pin,
		"11111111-1111-4111-8111-111111111111",
		"SUPER_SECRET_UPSTREAM_PUBKEY_VALUE_12345678",
		"a1b2c3d4e5f60708",
		"secret-proxy-user",
		"secret-proxy-password",
		"super-secret-hy2-upstream-auth",
	}
	for _, link := range currNode.Links {
		if link.Auth != "" {
			secrets = append(secrets, link.Auth)
		}
	}
	combined := allOutput.String()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(combined, secret) {
			t.Fatalf("completion output leaked secret %q", secret)
		}
	}

	// Completion must never create a lock file.
	if _, err := os.Lstat(statePath + ".lock"); !os.IsNotExist(err) {
		t.Fatalf("completion must not touch lock file, err=%v", err)
	}

	// Symlink statePath must be rejected silently.
	linkPath := filepath.Join(dir, "symlink.json")
	if err := os.Symlink(statePath, linkPath); err != nil {
		t.Fatal(err)
	}
	symEnv := env
	symEnv.statePath = linkPath
	if items, _ := completeWithEnv([]string{"--", "upstream", "remove", "--name", ""}, symEnv); len(items) != 0 {
		t.Fatalf("symlink statePath should degrade silently to empty, got %v", items)
	}

	// Zone failure/timeout degrades silently.
	errEnv := env
	errEnv.zones = func(context.Context) ([]string, error) {
		return nil, errors.New("firewalld stopped")
	}
	if items, _ := completeWithEnv([]string{"--", "plan", "--zone", ""}, errEnv); len(items) != 0 {
		t.Fatalf("zone error should degrade silently, got %v", items)
	}
}

func TestBashCompletionBehavior(t *testing.T) {
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found")
	}
	// Build a minimal fake binary that delegates __complete to a small test script.
	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "xrayctl")
	fakeScript := `#!/usr/bin/env bash
shift # __complete
shift # --
case "$*" in
  "status --json=f")
    printf '%s\t%s\n:36\n' "--json=false" "文本输出"
    ;;
  "tag remove --tag ")
    printf '%s\t%s\n:36\n' "香港 01" "当前入口标签"
    ;;
  "export --format=sub")
    printf '%s\t%s\n%s\t%s\n:36\n' "--format=substore" "JSON" "--format=substore-jsonl" "JSONL"
    ;;
  "unknown ")
    printf ':4\n'
    ;;
  "up --sni-directory "*)
    printf ':16\n'
    ;;
  "up --archive "*)
    printf 'zip\n:8\n'
    ;;
esac
`
	if err := os.WriteFile(fakeBin, []byte(fakeScript), 0755); err != nil {
		t.Fatal(err)
	}
	sampleDir := filepath.Join(tmp, "sample")
	if err := os.MkdirAll(filepath.Join(sampleDir, "subdir"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sampleDir, "core.zip"), []byte("zip"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sampleDir, "notes.txt"), []byte("txt"), 0644); err != nil {
		t.Fatal(err)
	}
	var compScript bytes.Buffer
	if err := runCompletion([]string{"bash"}, &compScript); err != nil {
		t.Fatal(err)
	}
	compFile := filepath.Join(tmp, "xrayctl.bash")
	if err := os.WriteFile(compFile, compScript.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}

	driver := `
set -euo pipefail
source "` + compFile + `"
COMP_WORDBREAKS=$' \t\n"\'><=;|&(:'

# Case 1: --flag=value with COMP_WORDBREAKS containing '=' must strip '--format=' to avoid double prefix.
COMP_WORDS=("` + fakeBin + `" export --format = sub)
COMP_CWORD=4
__start_xrayctl
printf 'CASE1:%s\n' "${COMPREPLY[*]}"

# Case 2: status --json=f -> 'false'
COMP_WORDS=("` + fakeBin + `" status --json = f)
COMP_CWORD=4
__start_xrayctl
printf 'CASE2:%s\n' "${COMPREPLY[*]}"

# Case 3: tag containing spaces must be shell-escaped without mangling UTF-8.
COMP_WORDS=("` + fakeBin + `" tag remove --tag "")
COMP_CWORD=4
__start_xrayctl
printf 'CASE3:%s\n' "${COMPREPLY[*]}"

# Case 4: NoFileComp must return empty even inside a directory with files.
cd "` + sampleDir + `"
COMP_WORDS=("` + fakeBin + `" unknown "")
COMP_CWORD=2
__start_xrayctl
printf 'CASE4:%d\n' "${#COMPREPLY[@]}"

# Case 5: FilterDirs must only suggest directories.
COMP_WORDS=("` + fakeBin + `" up --sni-directory "")
COMP_CWORD=3
__start_xrayctl
printf 'CASE5:%s\n' "${COMPREPLY[*]}"

# Case 6: FilterFileExt(zip) must suggest subdir and core.zip, never notes.txt.
COMP_WORDS=("` + fakeBin + `" up --archive "")
COMP_CWORD=3
__start_xrayctl
printf 'CASE6:%s\n' "${COMPREPLY[*]}"
`
	cmd := exec.Command(bashPath, "-c", driver)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bash driver failed: %v\n%s", err, out)
	}
	got := string(out)
	if !strings.Contains(got, "CASE1:substore substore-jsonl\n") {
		t.Fatalf("unexpected CASE1 output:\n%s", got)
	}
	if !strings.Contains(got, "CASE2:false\n") {
		t.Fatalf("unexpected CASE2 output:\n%s", got)
	}
	if !strings.Contains(got, `CASE3:香港\ 01`+"\n") {
		t.Fatalf("unexpected CASE3 output:\n%s", got)
	}
	if !strings.Contains(got, "CASE4:0\n") {
		t.Fatalf("unexpected CASE4 output:\n%s", got)
	}
	if !strings.Contains(got, "CASE5:subdir\n") {
		t.Fatalf("unexpected CASE5 output:\n%s", got)
	}
	if !strings.Contains(got, "CASE6:subdir core.zip\n") {
		t.Fatalf("unexpected CASE6 output:\n%s", got)
	}
}

func TestCompletionEdgeCases(t *testing.T) {
	// --target and --sni-directory must mutually exclude each other.
	items, _ := completeWithEnv([]string{"--", "up", "--target", "one.test", "--"}, completionEnv{})
	if slices.Contains(itemValues(items), "--sni-directory") {
		t.Fatalf("--target should exclude --sni-directory, got %v", itemValues(items))
	}
	items, _ = completeWithEnv([]string{"--", "up", "--sni-directory", "/etc/xrayctl/sni.d", "--"}, completionEnv{})
	if slices.Contains(itemValues(items), "--target") {
		t.Fatalf("--sni-directory should exclude --target, got %v", itemValues(items))
	}

	// completeLocalPaths should expand ~/ when completing --flag=~/...
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.WriteFile(filepath.Join(home, "domains.txt"), []byte("one.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	items, dirMask := completeWithEnv([]string{"--", "up", "--sni-file=~"}, completionEnv{})
	if got := itemValues(items); !slices.Equal(got, []string{"--sni-file=~/"}) || dirMask&compDirNoSpace == 0 {
		t.Fatalf("~ completion got %v (dir=%d)", got, dirMask)
	}
	items, _ = completeWithEnv([]string{"--", "up", "--sni-file=~/dom"}, completionEnv{})
	if got := itemValues(items); !slices.Equal(got, []string{"--sni-file=~/domains.txt"}) {
		t.Fatalf("~/ path completion got %v", got)
	}

	// revisionItems must retain current and previous revisions even past maxCompletionRevisions.
	dir := t.TempDir()
	statePath := filepath.Join(dir, "selection.json")
	revsDir := filepath.Join(dir, "revisions")
	if err := os.MkdirAll(revsDir, 0700); err != nil {
		t.Fatal(err)
	}
	curr := testNode(t)
	prev := curr
	prev.Port = curr.Port + 1
	// Ensure dummy revision directories sort before curr and prev (starting with "0000...").
	for i := range maxCompletionRevisions + 5 {
		dummyID := fmt.Sprintf("%064x", i+1)
		if err := os.MkdirAll(filepath.Join(revsDir, dummyID), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []node{prev, curr} {
		b, err := n.render()
		if err != nil {
			t.Fatal(err)
		}
		if err := storeNode(dir, n, b); err != nil {
			t.Fatal(err)
		}
	}
	sel := selection{Schema: schema, Port: curr.Port, SNI: curr.SNI, Target: curr.SNI + ":443", Zone: curr.Zone, Revision: curr.id(), Previous: prev.id()}
	if err := save(statePath, asJSON(sel)); err != nil {
		t.Fatal(err)
	}
	env := completionEnv{statePath: statePath, checkRoot: false}
	items, _ = completeWithEnv([]string{"--", "rollback", "--revision", ""}, env)
	got := itemValues(items)
	if !slices.Contains(got, prev.id()) || !slices.Contains(got, curr.id()) {
		t.Fatalf("revisionItems dropped previous/current past cap: got %v", got)
	}
	if got[0] != prev.id() {
		t.Fatalf("expected previous revision first, got %v", got)
	}

	// Version command outputs consistent text and JSON without requiring root.
	var verBuf bytes.Buffer
	if err := writeVersion(&verBuf, false); err != nil || !strings.Contains(verBuf.String(), "xrayctl "+cliVersion) {
		t.Fatalf("unexpected text version: %q (%v)", verBuf.String(), err)
	}
	verBuf.Reset()
	if err := writeVersion(&verBuf, true); err != nil || !strings.Contains(verBuf.String(), `"`+cliVersion+`"`) || !strings.Contains(verBuf.String(), `"core_version"`) || !strings.Contains(verBuf.String(), `"build_number"`) || !strings.Contains(verBuf.String(), `"git_commit"`) {
		t.Fatalf("unexpected json version: %q (%v)", verBuf.String(), err)
	}

	// Uninstall and prune expose new complete-cleanup and JSON flags in completion.
	items, _ = completeWithEnv([]string{"--", "uninstall", "--"}, completionEnv{})
	gotFlags := itemValues(items)
	for _, want := range []string{"--apply", "--purge", "--remove-core", "--force", "--resolve-pending", "--json", "--state"} {
		if !slices.Contains(gotFlags, want) {
			t.Fatalf("uninstall completion missing %s: got %v", want, gotFlags)
		}
	}
	items, _ = completeWithEnv([]string{"--", "prune", "--"}, completionEnv{})
	gotFlags = itemValues(items)
	for _, want := range []string{"--apply", "--all", "--json"} {
		if !slices.Contains(gotFlags, want) {
			t.Fatalf("prune completion missing %s: got %v", want, gotFlags)
		}
	}
}

func TestStrictLongOptionsAndUsageFormatting(t *testing.T) {
	// Single-hyphen options and legacy abbreviations must be rejected everywhere.
	for _, args := range [][]string{
		{"-h"},
		{"-version"},
		{"up", "-h"},
		{"up", "-help"},
		{"up", "-dry-run"},
		{"up", "--sni-dir", "/tmp"},
		{"up", "--hy2-cert", "/tmp/c.pem"},
		{"up", "--rotate-hy2-cert"},
		{"export", "--out", "/tmp/out.txt"},
		{"export", "--cluster", "--sub", "main"},
		{"list", "--cluster", "--sub", "main"},
		{"status", "-json=false"},
		{"upstream", "-h"},
		{"tag", "-h"},
		{"sni", "-h"},
		{"sni", "list", "--sni-dir", "/tmp"},
		{"completion", "-h"},
		{"mesh", "-h"},
		{"mesh", "token", "-h"},
		{"mesh", "apply", "-f", "cluster.yaml"},
		{"mesh", "spec", "init-template", "--out", "/tmp/cluster.yaml"},
		{"mesh", "sub", "test", "--sub", "main"},
	} {
		if err := Run(args, nil); err == nil {
			t.Fatalf("expected error for non-long/legacy option args %v, got nil", args)
		}
	}

	// Long --help must succeed and emit double-hyphen flags only.
	var buf bytes.Buffer
	var mOpts meshCLIOptions
	fs, ok := buildMeshFlagSet("apply", &mOpts)
	if !ok {
		t.Fatal("buildMeshFlagSet(apply) failed")
	}
	fs.SetOutput(&buf)
	if err := parseLongFlags(fs, []string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp, got %v", err)
	}
	usageOut := buf.String()
	for _, want := range []string{"--file", "--dry-run", "--wait", "--timeout", "--json"} {
		if !strings.Contains(usageOut, "  "+want) {
			t.Fatalf("mesh apply usage missing %s:\n%s", want, usageOut)
		}
	}
	if strings.Contains(usageOut, "\n  -f ") || strings.Contains(usageOut, "\n  -dry-run") {
		t.Fatalf("usage must not emit single-hyphen flags:\n%s", usageOut)
	}

	// Flag values starting with a single hyphen must still be accepted as values.
	var cOpts cliOptions
	tagFS, ok := buildCommandFlagSet("tag add", &cOpts)
	if !ok {
		t.Fatal("buildCommandFlagSet(tag add) failed")
	}
	if err := parseLongFlags(tagFS, []string{"--tag", "-edge", "--dry-run"}); err != nil {
		t.Fatalf("flag value starting with hyphen should be accepted: %v", err)
	}
	if !slices.Equal(cOpts.req.tags, []string{"-edge"}) || !cOpts.req.dry {
		t.Fatalf("unexpected parsed tag add options: tags=%v dry=%v", cOpts.req.tags, cOpts.req.dry)
	}
}
