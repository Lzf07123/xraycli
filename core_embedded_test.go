//go:build !externalcore && (amd64 || arm64)

package main

import (
	"bytes"
	"debug/elf"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"xrayctl/internal/core"
)

func TestEmbeddedCore(t *testing.T) {
	a, _ := core.ForArch(runtime.GOARCH)
	if core.Digest(embeddedArchive) != a.ArchiveHash {
		t.Fatal("unexpected embedded ZIP")
	}
	exe, err := a.Load("", defaultCore)
	if err != nil {
		t.Fatal(err)
	}
	if core.Digest(exe) != a.ExeHash {
		t.Fatal("unexpected extracted Xray")
	}
	bad := filepath.Join(t.TempDir(), a.Name)
	if err = os.WriteFile(bad, []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Load(bad, defaultCore); err == nil {
		t.Fatal("invalid explicit --archive silently replaced")
	}
}

// Inspect cross-built executables without executing code for a foreign CPU.
func TestStandaloneBinaries(t *testing.T) {
	dir := os.Getenv("XRAY_BINARIES")
	if dir == "" {
		t.Skip("set XRAY_BINARIES to inspect release binaries")
	}
	for arch, machine := range map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64} {
		t.Run(arch, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(dir, "xrayctl-linux-"+arch))
			if err != nil {
				t.Fatal(err)
			}
			f, err := elf.NewFile(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if f.Machine != machine || f.Class != elf.ELFCLASS64 {
				t.Fatal("wrong target architecture")
			}
			for _, p := range f.Progs {
				if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
					t.Fatal("executable requires a dynamic loader")
				}
			}
			for _, target := range []string{"amd64", "arm64"} {
				a, _ := core.ForArch(target)
				zip, err := os.ReadFile(filepath.Join("bin", a.Name))
				if err != nil {
					t.Fatal(err)
				}
				if core.Digest(zip) != a.ArchiveHash || bytes.Contains(data, zip) != (target == arch) {
					t.Fatalf("unexpected embedded archive %s", a.Name)
				}
			}
		})
	}
}
