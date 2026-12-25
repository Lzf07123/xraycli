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
	// PickPortWithUDP must skip a port whose UDP socket is occupied even when TCP is free.
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	up := u.LocalAddr().(*net.UDPAddr).Port
	if _, err := PickPortWithUDP(up, up, 0, true); err == nil {
		t.Fatal("selected UDP-occupied port when needUDP=true")
	}
	lo, hi := up, up+1
	if up == 65535 {
		lo, hi = up-1, up
	}
	if got, err := PickPortWithUDP(lo, hi, 0, true); err != nil || got == up {
		t.Fatalf("expected PickPortWithUDP to skip UDP-occupied port %d, got %d (%v)", up, got, err)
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

func TestRankPrefersHealthyCertMargin(t *testing.T) {
	now := time.Now()
	measure := func(_ context.Context, name string) Result {
		switch name {
		case "fast-expiring.example":
			return Result{Name: name, Passed: Samples, Latency: 10 * time.Millisecond, Expiry: now.Add(2 * time.Hour)}
		case "healthy.example":
			return Result{Name: name, Passed: Samples, Latency: 25 * time.Millisecond, Expiry: now.Add(60 * 24 * time.Hour)}
		default:
			return Result{Name: name, Err: errors.New("fail")}
		}
	}
	results, err := Rank(context.Background(), []string{"fast-expiring.example", "healthy.example"}, measure)
	if err != nil || results[0].Name != "healthy.example" {
		t.Fatalf("expected healthy cert candidate first, got %+v (err=%v)", results, err)
	}
	// If only a near-expiry candidate passes, Rank must still return it rather than failing.
	only, err := Rank(context.Background(), []string{"fast-expiring.example"}, measure)
	if err != nil || only[0].Name != "fast-expiring.example" {
		t.Fatalf("expected single near-expiry candidate to still qualify, got %+v (err=%v)", only, err)
	}
}
