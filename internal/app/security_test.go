package app

import (
	"bytes"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"xrayctl/internal/mesh"
)

func TestSecurityFixMeshOwnershipSymlinkImmunity(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("symlink openat/fchmod immunity test requires Linux")
	}
	tmp := t.TempDir()
	victim := filepath.Join(tmp, "victim.txt")
	if err := os.WriteFile(victim, []byte("root-secret"), 0644); err != nil {
		t.Fatal(err)
	}
	meshDir := filepath.Join(tmp, "mesh")
	agentDir := filepath.Join(meshDir, "agent")
	if err := os.MkdirAll(agentDir, 0750); err != nil {
		t.Fatal(err)
	}
	// Plant symlinks inside agent-writable locations pointing to victim outside meshDir.
	if err := os.Symlink(victim, filepath.Join(agentDir, "status.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(meshDir, "events.jsonl")); err != nil {
		t.Fatal(err)
	}
	// safeChownChmodRegular must silently skip symlinks without touching victim's permissions.
	if err := safeChownChmodRegular(filepath.Join(agentDir, "status.json"), os.Getuid(), os.Getgid(), 0600); err != nil {
		t.Fatalf("safeChownChmodRegular on symlink returned unexpected error: %v", err)
	}
	if err := safeChownChmodRegular(filepath.Join(meshDir, "events.jsonl"), os.Getuid(), os.Getgid(), 0600); err != nil {
		t.Fatalf("safeChownChmodRegular on events symlink returned unexpected error: %v", err)
	}
	info, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0644 {
		t.Fatalf("victim permissions were altered via symlink! got %o, want 0644", info.Mode().Perm())
	}

	// Hardlink (Nlink > 1) must also be rejected!
	hardTarget := filepath.Join(tmp, "hard-target.txt")
	if err := os.WriteFile(hardTarget, []byte("secret"), 0644); err != nil {
		t.Fatal(err)
	}
	hardLink := filepath.Join(agentDir, "spec.json")
	if err := os.Link(hardTarget, hardLink); err != nil {
		t.Fatal(err)
	}
	if err := safeChownChmodRegular(hardLink, os.Getuid(), os.Getgid(), 0600); err == nil {
		t.Fatal("expected safeChownChmodRegular to reject hardlinked file (Nlink > 1)")
	}
	hInfo, err := os.Stat(hardTarget)
	if err != nil {
		t.Fatal(err)
	}
	if hInfo.Mode().Perm() != 0644 {
		t.Fatalf("hardlinked target permissions were altered! got %o", hInfo.Mode().Perm())
	}
}

func TestSecurityReconcileRejectsForgedNodeSpec(t *testing.T) {
	d, r, _, _ := setup(t)
	meshDir := meshDirForState(r.path)
	ca, err := mesh.GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	// Save complete root_trust.json pinned to real Cluster CA and NodeID.
	if err := mesh.SaveRootTrust(meshDir, mesh.RootTrust{
		ClusterID: ca.ClusterID,
		NodeID:    "node-hk01",
		NodeName:  "HK01",
		CACertPEM: ca.CertPEM,
	}); err != nil {
		t.Fatal(err)
	}
	// Member node identity (not control plane).
	if err := mesh.SaveAgentIdentity(meshDir, mesh.AgentIdentity{
		ClusterID:      ca.ClusterID,
		NodeID:         "node-hk01",
		NodeName:       "HK01",
		Role:           mesh.RoleEntry,
		IsControlPlane: false,
	}); err != nil {
		t.Fatal(err)
	}
	// Write an UNSIGNED / forged agent/spec.json (as if tampered by compromised agent process).
	forgedSpec := mesh.NodeSpec{
		ClusterID:  ca.ClusterID,
		NodeID:     "node-hk01",
		NodeName:   "HK01",
		Role:       mesh.RoleEntry,
		DesiredGen: 99,
		Upstreams: []mesh.DesiredUpstream{
			{
				Name:     "EVIL",
				PeerID:   "evil-peer",
				PeerName: "EV01",
				Protocol: mesh.ProtoVLESS,
				Endpoint: mesh.ExitEndpoint{
					Protocol:  mesh.ProtoVLESS,
					Host:      "198.51.100.99",
					Port:      443,
					SNI:       "evil.example.com",
					UUID:      "11111111-1111-4111-8111-111111111111",
					PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
					ShortID:   "a1b2c3d4",
				},
			},
		},
	}
	forgedSpec.DesiredHash = forgedSpec.ComputeHash()
	if err := mesh.SaveAgentSpec(meshDir, forgedSpec); err != nil {
		t.Fatal(err)
	}
	if _, err := d.reconcileMeshNode(r.path, true, true, nil); err == nil {
		t.Fatal("expected reconcileMeshNode to reject unsigned/forged NodeSpec")
	}
}

func TestSecurityCompletionEscapingAndANSIStripping(t *testing.T) {
	// 1. writeCompletionOutput must drop values with ANSI/control chars and sanitize descriptions.
	var buf bytes.Buffer
	writeCompletionOutput(&buf, []compItem{
		{Value: "safe-node", Desc: "desc \x1b[31mRED\x1b[0m\tok"},
		{Value: "evil\x1b[2Jnode", Desc: "should-be-dropped"},
		{Value: "newline\nnode", Desc: "should-be-dropped"},
	}, compDirNoFileComp)
	got := buf.String()
	if strings.Contains(got, "\x1b") || strings.Contains(got, "evil") || strings.Contains(got, "newline") {
		t.Fatalf("completion output leaked control/ANSI sequences: %q", got)
	}
	if !strings.Contains(got, "safe-node\tdesc RED ok\n") {
		t.Fatalf("unexpected sanitized completion output: %q", got)
	}

	// 2. Bash completion script must escape $(...), ", !, {, } even when cur starts with a double quote.
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found")
	}
	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "xrayctl")
	fakeScript := `#!/usr/bin/env bash
printf '%s\t%s\n:36\n' '$(id)"!{a,b}' 'dangerous'
`
	if err := os.WriteFile(fakeBin, []byte(fakeScript), 0755); err != nil {
		t.Fatal(err)
	}
	compFile := filepath.Join(tmp, "xrayctl.bash")
	if err := os.WriteFile(compFile, []byte(bashCompletionScript), 0644); err != nil {
		t.Fatal(err)
	}
	driver := `
set -euo pipefail
source "` + compFile + `"
# Unquoted cur: must escape $, (, ), ", !, {, }
COMP_WORDS=("` + fakeBin + `" tag remove --tag "")
COMP_CWORD=4
__start_xrayctl
printf 'UNQUOTED:%s\n' "${COMPREPLY[0]}"

# Double-quoted cur: must escape $, ", !
COMP_WORDS=("` + fakeBin + `" tag remove --tag "\"")
COMP_CWORD=4
__start_xrayctl
printf 'DQUOTED:%s\n' "${COMPREPLY[0]}"
`
	out, err := exec.Command(bashPath, "-c", driver).CombinedOutput()
	if err != nil {
		t.Fatalf("bash escaping driver failed: %v\n%s", err, out)
	}
	outStr := string(out)
	if !strings.Contains(outStr, `UNQUOTED:\$\(id\)\"\!\{a,b\}`) {
		t.Fatalf("unquoted bash completion did not escape metacharacters:\n%s", outStr)
	}
	if !strings.Contains(outStr, `DQUOTED:\$(id)\"\!{a,b}`) {
		t.Fatalf("double-quoted bash completion allowed command substitution/expansion:\n%s", outStr)
	}

	// 3. Zsh script must escape backslashes before colons.
	if !strings.Contains(zshCompletionScript, `escaped="${val//\\/\\\\}"`) {
		t.Fatal("zsh completion script must escape backslashes before colons")
	}
}

func TestSecurityFirewalldSSHLockoutGuard(t *testing.T) {
	d, r, m, fw := setup(t)
	starts := 0
	d.service.ctl = func(args ...string) (string, error) {
		if strings.Join(args, " ") == "start firewalld.service" {
			starts++
			fw.inactive = false
			return "", nil
		}
		return m.ctl(args...)
	}
	fw.inactive = true
	d.sshPort = 2222
	allow2222 := false
	d.offlineFw = func(args ...string) (string, int, error) {
		joined := strings.Join(args, " ")
		switch joined {
		case "--get-default-zone":
			return "public", 0, nil
		case "--zone=public --get-target":
			return "default", 0, nil
		case "--zone=public --list-ports":
			if allow2222 {
				return "2222/tcp", 0, nil
			}
			return "", 0, nil
		case "--zone=public --list-services":
			return "ssh dhcpv6-client", 0, nil
		default:
			return "", 1, nil
		}
	}

	// Must refuse to start firewalld when custom SSH port 2222 is NOT allowed in offline config.
	if _, err := d.up(r); err == nil || starts != 0 || !strings.Contains(err.Error(), "2222/tcp") {
		t.Fatalf("expected SSH lockout guard to block firewalld start (starts=%d): %v", starts, err)
	}

	// Once 2222/tcp is allowed in offline config, starting firewalld succeeds.
	allow2222 = true
	if _, err := d.up(r); err != nil || starts != 1 {
		t.Fatalf("expected deployment to succeed once SSH port 2222/tcp is allowed (starts=%d): %v", starts, err)
	}
}

func TestSecurityHy2LinkConfigRedactionSNISymlinkAndFreshUUID(t *testing.T) {
	// 1. hy2Link with Pin must NOT emit insecure=1.
	up := upstream{
		Host: "198.51.100.5",
		Port: 8443,
		SNI:  "hy2.example.com",
		Auth: "secret-pass",
		Pin:  strings.Repeat("b", 64),
	}
	link := up.hy2Link("test-label")
	if strings.Contains(link, "insecure=") {
		t.Fatalf("hy2Link must not emit insecure=1: %s", link)
	}
	if !strings.Contains(link, "pinSHA256="+strings.Repeat("b", 64)) {
		t.Fatalf("hy2Link missing pinSHA256: %s", link)
	}

	// 2. summarizeConfigTestError must scrub PEM blocks, UUIDs, base64 keys, and ANSI escapes.
	rawErr := strings.Join([]string{
		"safe diagnostic message: invalid listen port 99999",
		"-----BEGIN PRIVATE KEY-----",
		"privateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		`failed parsing user "id": "11111111-1111-4111-8111-111111111111"`,
		"token MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=",
	}, "\n")
	summary := summarizeConfigTestError([]byte(rawErr))
	if summary != "safe diagnostic message: invalid listen port 99999" {
		t.Fatalf("summarizeConfigTestError did not skip secret lines, got: %q", summary)
	}

	// 3. --sni-file symlink must be rejected.
	tmp := t.TempDir()
	realSNI := filepath.Join(tmp, "real.txt")
	if err := os.WriteFile(realSNI, []byte("example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}
	linkSNI := filepath.Join(tmp, "link.txt")
	if err := os.Symlink(realSNI, linkSNI); err != nil {
		t.Fatal(err)
	}
	if _, err := candidates(options{pool: linkSNI}); err == nil {
		t.Fatal("expected symlink --sni-file to be rejected")
	}

	// 4. Deleting & re-adding a VLESS route on a node with Links (Hy2/Mesh) must generate a fresh CSPRNG UUID.
	n := testNode(t)
	n.Mesh = &meshNodeConfig{ClusterID: "cl-1", NodeID: "n1", NodeName: "HK01"}
	n.Upstreams = []upstream{
		{Name: "JP01", Host: "203.0.113.10", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", SNI: "jp.example.com", Public: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "0102030405060708"},
	}
	if err := n.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}
	firstUUID := n.entry("JP01").UUID
	if n.Links[linkKey(vless, "JP01")].Auth == "" {
		t.Fatal("expected newly created VLESS route on Links-enabled node to persist random Auth UUID")
	}
	// Updating existing route must preserve the UUID.
	if err := n.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}
	if n.entry("JP01").UUID != firstUUID {
		t.Fatal("existing VLESS route UUID changed unexpectedly on re-prepare")
	}
	// Removing JP01 and re-adding JP01 must generate a brand-new UUID (never resurrecting revoked firstUUID).
	n.Upstreams = nil
	if err := n.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}
	n.Upstreams = []upstream{
		{Name: "JP01", Host: "203.0.113.10", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", SNI: "jp.example.com", Public: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "0102030405060708"},
	}
	if err := n.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}
	secondUUID := n.entry("JP01").UUID
	if secondUUID == firstUUID {
		t.Fatalf("re-adding deleted VLESS route resurrected revoked UUID %s!", firstUUID)
	}

	// 5. Upstream SSRF & ControlPort loop check.
	n.Mesh.ControlPort = 18443
	n.Upstreams = []upstream{{Name: "loop", Protocol: socks, Host: "127.0.0.1", Port: 18443}}
	if err := n.checkRoutes(); err == nil {
		t.Fatal("expected proxy upstream targeting Mesh ControlPort to be rejected")
	}
	for _, tc := range []struct {
		ip            string
		allowLoopback bool
		want          bool
	}{
		{"169.254.169.254", true, false},
		{"169.254.169.254", false, false},
		{"0.0.0.0", true, false},
		{"224.0.0.1", true, false},
		{"127.0.0.1", false, false},
		{"127.0.0.1", true, true},
		{"203.0.113.10", false, true},
	} {
		if got := allowedUpstreamIP(netip.MustParseAddr(tc.ip), tc.allowLoopback); got != tc.want {
			t.Fatalf("allowedUpstreamIP(%s, %v) = %v, want %v", tc.ip, tc.allowLoopback, got, tc.want)
		}
	}
	_ = time.Second
}
