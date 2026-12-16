package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPinnedAssets(t *testing.T) {
	folder := os.Getenv("XRAY_ARCHIVES")
	if folder == "" {
		t.Skip("set XRAY_ARCHIVES for official ZIP tests")
	}
	for _, a := range assets {
		if _, e := a.ReadFile(filepath.Join(folder, a.Name)); e != nil {
			t.Fatal(e)
		}
		if _, e := a.Unpack([]byte("damaged")); e == nil {
			t.Fatal("digest mismatch ignored")
		}
	}
}

func TestArchivePrecedence(t *testing.T) {
	a, ok := ForArch("amd64")
	if !ok {
		t.Fatal("missing amd64 asset")
	}
	calls := 0
	source := func(got Asset) ([]byte, error) {
		calls++
		if got != a {
			t.Fatal("wrong asset")
		}
		return []byte("verified"), nil
	}
	if _, err := a.Load(filepath.Join(t.TempDir(), "missing.zip"), source); !os.IsNotExist(err) || calls != 0 {
		t.Fatal("explicit file failure must not fall back", err)
	}
	if got, err := a.Load("", source); err != nil || calls != 1 || string(got) != "verified" {
		t.Fatal("default source", err)
	}
	if _, ok := ForArch("unknown"); ok {
		t.Fatal("accepted unknown architecture")
	}
}
