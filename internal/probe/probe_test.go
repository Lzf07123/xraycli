package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestPorts(t *testing.T) {
	for _, r := range []string{"1023-2000", "a-10000", "65535-65536", "39999-30000"} {
		if _, _, e := PortRange(r); e == nil {
			t.Fatal(r)
		}
	}
	l, e := net.Listen("tcp4", "0.0.0.0:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	p := l.Addr().(*net.TCPAddr).Port
	if _, e := PickPort(p, p, 0); e == nil {
		t.Fatal("selected occupied port")
	}
	if _, e := PickPort(p, p, p); e == nil {
		t.Fatal("selected excluded port")
	}
	if _, e := PickPort(p-1, p, p-1); e == nil {
		t.Fatal("selected an excluded or occupied port")
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := PickPort(p-1, p, p-1); err != nil || got != p {
		t.Fatal("missed the only eligible port", got, err)
	}
}

func TestCandidates(t *testing.T) {
	for _, s := range []string{"*.example.com", "localhost", "127.0.0.1", "a.com:443", "https://a.com", "-name.test", "example..com", ""} {
		if _, e := Domains(s); e == nil {
			t.Fatal(s)
		}
	}
	for _, ip := range []string{"127.0.0.1", "10.0.1.2", "169.254.169.254", "100.64.0.1", "::1", "0.0.0.0"} {
		if publicIPv4(netip.MustParseAddr(ip)) {
			t.Fatal(ip)
		}
	}
	names, e := Domains("One.test # first\r\none.test\n# comment\ntwo.test\n")
	if e != nil || len(names) != 2 {
		t.Fatal(names, e)
	}
	got, e := PickSNI(context.Background(), names, "", func(ctx context.Context, s string) error {
		if s == "two.test" {
			return nil
		}
		return errors.New("bad TLS")
	})
	if e != nil || got != "two.test" {
		t.Fatal(got, e)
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
		expiry, err := Handshake(ctx, s.Listener.Addr().String(), tc.name, roots)
		cancel()
		s.Close()
		if (err == nil) != tc.pass {
			t.Fatalf("%+v: %v", tc, err)
		}
		if tc.pass && !expiry.Equal(s.Certificate().NotAfter) {
			t.Fatal("wrong certificate expiration")
		}
	}
}
