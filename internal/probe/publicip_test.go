package probe

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIsPublicIPv4(t *testing.T) {
	for _, valid := range []string{"203.0.113.10", "1.1.1.1", "8.8.8.8"} {
		if !IsPublicIPv4(valid) {
			t.Fatalf("expected public IPv4: %s", valid)
		}
	}
	for _, invalid := range []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.169.254", "2001:db8::1", "example.com", ""} {
		if IsPublicIPv4(invalid) {
			t.Fatalf("expected non-public IPv4 rejected: %s", invalid)
		}
	}
}

func TestDetectPublicIPv4FromEndpoints(t *testing.T) {
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "10.0.0.1\n") // private IP must be rejected
	}))
	defer badSrv.Close()

	goodSrv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "203.0.113.88\n")
	}))
	defer goodSrv1.Close()

	goodSrv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "203.0.113.88\n")
	}))
	defer goodSrv2.Close()

	spoofSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "198.51.100.77\n")
	}))
	defer spoofSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, goodSrv1.URL, http.StatusFound)
	}))
	defer redirSrv.Close()

	// Quorum consensus: 2 agreeing endpoints succeed even with bad/spoof endpoints present.
	ip, err := detectPublicIPv4FromEndpoints(context.Background(), []string{badSrv.URL, spoofSrv.URL, goodSrv1.URL, goodSrv2.URL}, goodSrv1.Client())
	if err != nil || ip != "203.0.113.88" {
		t.Fatalf("expected consensus 203.0.113.88, got %q (%v)", ip, err)
	}

	// Disagreeing endpoints without quorum must fail instead of picking an arbitrary spoofed IP.
	if got, err := detectPublicIPv4FromEndpoints(context.Background(), []string{goodSrv1.URL, spoofSrv.URL}, goodSrv1.Client()); err == nil {
		t.Fatalf("disagreeing endpoints should fail without quorum, got %q", got)
	}

	// Single valid endpoint among multiple (others invalid/private) must fail quorum.
	if got, err := detectPublicIPv4FromEndpoints(context.Background(), []string{badSrv.URL, goodSrv1.URL}, goodSrv1.Client()); err == nil {
		t.Fatalf("single agreeing endpoint out of 2 should fail quorum, got %q", got)
	}

	// Redirect responses must never be followed.
	if got, err := detectPublicIPv4FromEndpoints(context.Background(), []string{redirSrv.URL, goodSrv1.URL}, goodSrv1.Client()); err == nil {
		t.Fatalf("redirect endpoint should not count toward quorum, got %q", got)
	}

	// Single explicit endpoint still works when len(endpoints) == 1.
	ip, err = detectPublicIPv4FromEndpoints(context.Background(), []string{goodSrv1.URL}, goodSrv1.Client())
	if err != nil || ip != "203.0.113.88" {
		t.Fatalf("single valid endpoint expected 203.0.113.88, got %q (%v)", ip, err)
	}

	if _, err := detectPublicIPv4FromEndpoints(context.Background(), []string{badSrv.URL}, badSrv.Client()); err == nil {
		t.Fatal("private-only endpoint should fail")
	}
}
