//go:build linux

package app

import (
	"os"
	"path/filepath"
	"testing"
)

// TestAuditSEC09PrivilegeDropStatusValidationAndFailClosed verifies SEC-09:
//   - parseProcStatusDroppedPrivileges validates UID, GID, supplementary Groups, CapEff, CapPrm
//   - when running as root on Linux, unprivilegedClientProcess drops to non-root
//     and fails closed (never falls back to root) when executable path is inaccessible
//   - fixMeshOwnership returns errors on hardlinked files instead of swallowing them (SEC-08)
func TestAuditSEC09PrivilegeDropStatusValidationAndFailClosed(t *testing.T) {
	validStatus := "Name:\txray\nUid:\t65534\t65534\t65534\t65534\nGid:\t65534\t65534\t65534\t65534\nGroups:\t\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n"
	if err := parseProcStatusDroppedPrivileges(validStatus, 65534, 65534); err != nil {
		t.Fatalf("valid dropped status rejected: %v", err)
	}

	badCases := []struct {
		name   string
		status string
	}{
		{"root_uid", "Uid:\t0\t0\t0\t0\nGid:\t65534\t65534\t65534\t65534\nGroups:\t\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n"},
		{"root_gid", "Uid:\t65534\t65534\t65534\t65534\nGid:\t0\t0\t0\t0\nGroups:\t\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n"},
		{"supplementary_root_group", "Uid:\t65534\t65534\t65534\t65534\nGid:\t65534\t65534\t65534\t65534\nGroups:\t0 65534\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n"},
		{"nonzero_cap_eff", "Uid:\t65534\t65534\t65534\t65534\nGid:\t65534\t65534\t65534\t65534\nGroups:\t\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000400\n"},
		{"nonzero_cap_prm", "Uid:\t65534\t65534\t65534\t65534\nGid:\t65534\t65534\t65534\t65534\nGroups:\t\nCapPrm:\t0000000000000400\nCapEff:\t0000000000000000\n"},
		{"missing_fields", "Uid:\t65534\t65534\t65534\t65534\n"},
	}
	for _, tc := range badCases {
		if err := parseProcStatusDroppedPrivileges(tc.status, 65534, 65534); err == nil {
			t.Errorf("expected parseProcStatusDroppedPrivileges to reject %s", tc.name)
		}
	}

	if os.Geteuid() == 0 {
		// Inaccessible 0700 directory must fail closed (never fall back to root).
		privDir := t.TempDir()
		if err := os.Chmod(privDir, 0700); err != nil {
			t.Fatal(err)
		}
		privExe := filepath.Join(privDir, "xray")
		if err := os.WriteFile(privExe, []byte("#!/bin/sh\n"), 0755); err != nil {
			t.Fatal(err)
		}
		if attr, err := unprivilegedClientProcess(privExe, false); err == nil {
			t.Fatalf("SEC-09 REGRESSION: unprivilegedClientProcess allowed inaccessible exe (attr=%+v)", attr)
		}

		// Accessible 0755 path in traversable /tmp dir must return non-root Credential with empty Groups.
		pubDir, err := os.MkdirTemp("/tmp", "xrayctl-sec09-pub-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(pubDir) })
		if err := os.Chmod(pubDir, 0755); err != nil {
			t.Fatal(err)
		}
		pubExe := filepath.Join(pubDir, "xray")
		if err := os.WriteFile(pubExe, []byte("#!/bin/sh\n"), 0755); err != nil {
			t.Fatal(err)
		}
		attr, err := unprivilegedClientProcess(pubExe, false)
		if err != nil {
			t.Fatalf("unprivilegedClientProcess on accessible exe: %v", err)
		}
		if attr == nil || attr.Credential == nil || attr.Credential.Uid == 0 || attr.Credential.Gid == 0 || len(attr.Credential.Groups) != 0 {
			t.Fatalf("expected non-root Credential with empty Groups, got %+v", attr)
		}

		// Verify fixMeshOwnership propagates error on hardlinked file (SEC-08).
		meshDir := filepath.Join(t.TempDir(), "mesh")
		if err := os.MkdirAll(filepath.Join(meshDir, "agent"), 0750); err != nil {
			t.Fatal(err)
		}
		if err := ensureMeshUserAndDirs(meshDir); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(t.TempDir(), "outside.txt")
		if err := os.WriteFile(target, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(target, filepath.Join(meshDir, "ca.key.json")); err != nil {
			t.Fatal(err)
		}
		if err := fixMeshOwnership(meshDir); err == nil {
			t.Fatal("SEC-08 REGRESSION: fixMeshOwnership swallowed hardlink error")
		}

		// Verify publishControlPlaneSubscriptions captures permission repair failure (SEC-08).
		cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.10", "HK")
		if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "relay", "--json"); err != nil {
			t.Fatalf("mesh init: %v", err)
		}
		if err := os.Link(target, filepath.Join(cpRT.meshDir(), "local_policy.json")); err != nil {
			t.Fatal(err)
		}
		specYAML := "apiVersion: xrayctl/v1\nkind: ClusterSpec\nsubscriptions:\n  - name: s1\n    targetKind: sub\n    format: uri\n    routes:\n      - kind: direct\n        entry:\n          regions: [HK]\n          protocol: vless\n"
		if err := os.WriteFile(filepath.Join(cpRT.meshDir(), "cluster.yaml"), []byte(specYAML), 0640); err != nil {
			t.Fatal(err)
		}
		_, subErrs := publishControlPlaneSubscriptions(cpRT.meshDir(), "", nil, nil, false, "")
		if subErrs["_permissions"] == "" {
			t.Fatalf("SEC-08 REGRESSION: publishControlPlaneSubscriptions swallowed fixMeshOwnership hardlink error: %v", subErrs)
		}
	}
}
