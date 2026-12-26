package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xrayctl/internal/probe"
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
	if err := runSNI([]string{"list", "--sni-directory", dir}, &out); err != nil || out.String() != "one.test\ntwo.test\nthree.test\n" {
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
		{"plan", "--sni-directory", dir},
		{"sni", "list", "--sni-file", file, "--sni-directory", dir},
	} {
		if err := Run(args, nil); err == nil {
			t.Fatal("accepted conflicting flags", args)
		}
	}
}

func TestStructuredSNIResults(t *testing.T) {
	results := []probe.Result{
		{Name: "one.test", Passed: 3, Latency: 2500 * time.Microsecond, Expiry: time.Unix(1800000000, 0)},
		{Name: "two.test", Err: errors.New("private transport details")},
	}
	var out bytes.Buffer
	if err := writeSNIResults(&out, "best", results, nil); err != nil {
		t.Fatal(err)
	}
	var got struct {
		OK      bool
		Best    string
		Results []sniResult
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || !got.OK || got.Best != "one.test" ||
		len(got.Results) != 2 || got.Results[0].MeanMS != 2.5 || got.Results[0].ExpiresAt == "" || got.Results[1].OK ||
		strings.Contains(out.String(), "private") || strings.Contains(out.String(), "0001-01-01") {
		t.Fatal("inaccurate or sensitive SNI output", err)
	}
	out.Reset()
	if err := runSNI([]string{"best", "--sni-file", filepath.Join(t.TempDir(), "missing"), "--json"}, &out); err == nil ||
		!json.Valid(out.Bytes()) || !strings.Contains(out.String(), `"ok": false`) || !strings.Contains(out.String(), `"results": []`) {
		t.Fatal("missing structured input failure")
	}
}
