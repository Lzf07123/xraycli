package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestLockReleasedOnProcessExit(t *testing.T) {
	const key = "XRAYCTL_TEST_LOCK"
	if path := os.Getenv(key); path != "" {
		unlock, err := acquire(path)
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		os.Exit(23) // Skip deferred cleanup.
	}
	path := filepath.Join(t.TempDir(), "selection.json")
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockReleasedOnProcessExit$")
	cmd.Env = append(os.Environ(), key+"="+path)
	if err := cmd.Run(); err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 23 {
		t.Fatal("lock holder", err)
	}
	if info, err := os.Lstat(path + ".lock"); err != nil || !info.Mode().IsRegular() {
		t.Fatal("missing lock file", err)
	}
	unlock, err := acquire(path)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
}

func TestLockRejectsLegacyDirectoryAndSymlink(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"legacy", "link"} {
		path := filepath.Join(dir, name)
		var err error
		if name == "legacy" {
			err = os.Mkdir(path+".lock", 0700)
		} else {
			err = os.Symlink(filepath.Join(dir, "foreign"), path+".lock")
		}
		if err != nil {
			t.Fatal(err)
		}
		if unlock, err := acquire(path); err == nil {
			unlock()
			t.Fatal("unexpected lock", name)
		}
		if _, err := os.Lstat(path + ".lock"); err != nil {
			t.Fatal("lock was removed", err)
		}
	}
}
