package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPorts(t *testing.T) {
	for _, r := range []string{"1023-2000", "a-10000", "65535-65536", "39999-30000"} {
		if _, _, e := portRange(r); e == nil {
			t.Fatal(r)
		}
	}
	l, e := net.Listen("tcp4", "0.0.0.0:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	p := l.Addr().(*net.TCPAddr).Port
	if _, e := pickPort(p, p, 0); e == nil {
		t.Fatal("selected occupied port")
	}
	if _, e := pickPort(p, p, p); e == nil {
		t.Fatal("selected excluded port")
	}
}

func TestCandidates(t *testing.T) {
	for _, s := range []string{"*.example.com", "localhost", "127.0.0.1", "a.com:443", "https://a.com", "-name.test", "example..com", ""} {
		if _, e := domains(s); e == nil {
			t.Fatal(s)
		}
	}
	for _, ip := range []string{"127.0.0.1", "10.0.1.2", "169.254.169.254", "100.64.0.1", "::1", "0.0.0.0"} {
		if publicIPv4(netip.MustParseAddr(ip)) {
			t.Fatal(ip)
		}
	}
	names, e := domains("One.test # first\r\none.test\n# comment\ntwo.test\n")
	if e != nil || len(names) != 2 {
		t.Fatal(names, e)
	}
	got, e := pickSNI(context.Background(), names, "", func(ctx context.Context, s string) error {
		if s == "two.test" {
			return nil
		}
		return errors.New("bad TLS")
	})
	if e != nil || got != "two.test" {
		t.Fatal(got, e)
	}
}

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

func TestHandshake(t *testing.T) {
	for _, tc := range []struct {
		name            string
		h2, trust, pass bool
		version         uint16
	}{
		{"example.com", true, true, true, tls.VersionTLS13},
		{"wrong.invalid", true, true, false, tls.VersionTLS13},
		{"example.com", true, false, false, tls.VersionTLS13},
		{"example.com", false, true, false, tls.VersionTLS13},
		{"example.com", true, true, false, tls.VersionTLS12},
	} {
		s := httptest.NewUnstartedServer(nil)
		s.Config.ErrorLog = log.New(io.Discard, "", 0)
		s.EnableHTTP2 = tc.h2
		s.TLS = &tls.Config{MaxVersion: tc.version}
		s.StartTLS()
		roots := x509.NewCertPool()
		if tc.trust {
			roots.AddCert(s.Certificate())
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := handshake(ctx, s.Listener.Addr().String(), tc.name, roots)
		cancel()
		s.Close()
		if (err == nil) != tc.pass {
			t.Fatalf("%+v: %v", tc, err)
		}
	}
}
