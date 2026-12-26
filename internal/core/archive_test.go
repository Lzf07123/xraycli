package core

import (
	"archive/zip"
	"bytes"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyExecutable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "xray")
	data := bytes.Repeat([]byte("core"), 20000)
	hash := Digest(data)
	if _, err := VerifyExecutable(path, hash); !os.IsNotExist(err) {
		t.Fatal("missing core", err)
	}
	if _, err := VerifyExecutable(dir, hash); err != errInvalidExecutable {
		t.Fatal("expected a regular file check", err)
	}
	if err := os.WriteFile(path, data, 0755); err != nil {
		t.Fatal(err)
	}
	if info, err := VerifyExecutable(path, hash); err != nil || info.Size() != int64(len(data)) {
		t.Fatal("valid core", err)
	}
	if _, err := VerifyExecutable(path, Digest(data[:len(data)-1])); err == nil {
		t.Fatal("accepted a matching prefix")
	}
	if err := os.Truncate(path, maxExecutableSize+1); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyExecutable(path, hash); err != errInvalidExecutable {
		t.Fatal("expected rejection before hashing oversized core", err)
	}
}

func TestUnpackChecksEntry(t *testing.T) {
	data := []byte("test executable")
	size, crc := uint64(len(data)), crc32.ChecksumIEEE(data)
	// Exercise ZIP metadata checks independently of both pinned digests.
	unpack := func(declared uint64, checksum uint32, hash string) ([]byte, error) {
		t.Helper()
		var buf bytes.Buffer
		w := zip.NewWriter(&buf)
		entry, err := w.CreateRaw(&zip.FileHeader{
			Name: "xray", Method: zip.Store, CRC32: checksum,
			CompressedSize64: size, UncompressedSize64: declared,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		a := Asset{ArchiveHash: Digest(buf.Bytes()), ExeHash: hash}
		return a.Unpack(buf.Bytes())
	}
	if got, err := unpack(size, crc, Digest(data)); err != nil || !bytes.Equal(got, data) {
		t.Fatal("valid archive", err)
	}
	if _, err := unpack(size, crc, Digest([]byte("different core"))); err == nil {
		t.Fatal("accepted mismatched core")
	}
	if _, err := unpack(size, crc+1, Digest(data)); err != zip.ErrChecksum {
		t.Fatal("expected ZIP checksum error", err)
	}
	if _, err := unpack(maxExecutableSize+1, crc, Digest(data)); err != errInvalidExecutable {
		t.Fatal("expected rejection before unpacking oversized entry", err)
	}
}

func BenchmarkCore(b *testing.B) {
	folder := os.Getenv("XRAY_ARCHIVES")
	if folder == "" {
		b.Skip("set XRAY_ARCHIVES to benchmark the pinned amd64 core")
	}
	a, _ := ForArch("amd64")
	archive, err := os.ReadFile(filepath.Join(folder, a.Name))
	if err != nil {
		b.Fatal(err)
	}
	b.Run("Unpack", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := a.Unpack(archive); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("VerifyExecutable", func(b *testing.B) {
		path := filepath.Join(b.TempDir(), "xray")
		exe, err := a.Unpack(archive)
		if err != nil {
			b.Fatal(err)
		}
		if err = os.WriteFile(path, exe, 0600); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := VerifyExecutable(path, a.ExeHash); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestPinnedAssets(t *testing.T) {
	folder := os.Getenv("XRAY_ARCHIVES")
	if folder == "" {
		t.Skip("set XRAY_ARCHIVES for official ZIP tests")
	}
	for _, arch := range []string{"amd64", "arm64"} {
		a, ok := ForArch(arch)
		if !ok {
			t.Fatal("missing archive pin", arch)
		}
		if _, e := a.ReadFile(filepath.Join(folder, a.Name)); e != nil {
			t.Fatal(e)
		}
		if _, e := a.Unpack([]byte("damaged")); e == nil {
			t.Fatal("digest mismatch ignored")
		}
	}
}

func TestVersionPins(t *testing.T) {
	versions := PinnedVersions()
	if len(versions) < 2 || versions[0] != LegacyVersion || versions[len(versions)-1] != Version {
		t.Fatal("missing pinned versions", versions)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		if a, ok := ForVersion(LegacyVersion, arch); !ok || len(a.ExeHash) != 64 {
			t.Fatal("missing legacy core pin", arch)
		}
		if a, ok := ForVersion(Version, arch); !ok || len(a.ExeHash) != 64 {
			t.Fatal("missing current core pin", arch)
		}
		if _, ok := ForVersion("unknown", arch); ok {
			t.Fatal("unrecognized version resolved to a bundled asset")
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
