package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStateAndRotation(t *testing.T) {
	fw := newFake()
	dir := t.TempDir()
	o := options{path: filepath.Join(dir, "state.json"), pool: filepath.Join(dir, "pool.txt")}
	if e := os.WriteFile(o.pool, []byte("one.test\ntwo.test"), 0600); e != nil {
		t.Fatal(e)
	}
	ok := func(context.Context, string) error { return nil }
	ctx := context.Background()
	run := func() selection {
		t.Helper()
		if _, e := selectParams(ctx, o, ok, fw.cmd); e != nil {
			t.Fatal(e)
		}
		s, e := load(o.path)
		if e != nil || s.Port < 49152 || s.Target != s.SNI+":443" {
			t.Fatal(s, e)
		}
		return s
	}
	first := run()
	if run() != first {
		t.Fatal("not idempotent")
	}
	o.rotatePort = true
	second := run()
	if second.Port == first.Port || second.SNI != first.SNI {
		t.Fatal(second)
	}
	o.rotatePort = false
	o.rotateSNI = true
	third := run()
	if third.Port != second.Port || third.SNI == second.SNI {
		t.Fatal(third)
	}
	before, _ := os.ReadFile(o.path)
	if _, e := selectParams(ctx, o, func(context.Context, string) error { return errors.New("unreachable") }, fw.cmd); e == nil {
		t.Fatal("expected failure")
	}
	after, _ := os.ReadFile(o.path)
	if !bytes.Equal(before, after) {
		t.Fatal("state changed on failure")
	}
	if e := os.WriteFile(o.path, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := selectParams(ctx, o, ok, fw.cmd); e == nil {
		t.Fatal("overwrote unrelated file")
	}
}

func TestSNIInventory(t *testing.T) {
	dir := t.TempDir()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"One.test", "*.test", "two.test"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "b.txt")
	if err := os.WriteFile(file, []byte("two.test # duplicate\nthree.test"), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runSNI([]string{"list", "--sni-dir", dir}, &out); err != nil || out.String() != "one.test\ntwo.test\nthree.test\n" {
		t.Fatal("inventory", out.String(), err)
	}
	if err := os.Symlink(file, filepath.Join(dir, "c.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := candidates(options{sniDir: dir}); err == nil {
		t.Fatal("followed inventory symlink")
	}
	for _, args := range [][]string{
		{"up", "--auto-sni", "--target", "one.test"},
		{"plan", "--sni-dir", dir},
		{"sni", "list", "--sni-file", file, "--sni-dir", dir},
	} {
		if err := Run(args, nil); err == nil {
			t.Fatal("accepted conflicting flags", args)
		}
	}
}
