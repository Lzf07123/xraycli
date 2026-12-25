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

	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "203.0.113.88\n")
	}))
	defer goodSrv.Close()

	ip, err := detectPublicIPv4FromEndpoints(context.Background(), []string{badSrv.URL, goodSrv.URL}, goodSrv.Client())
	if err != nil || ip != "203.0.113.88" {
		t.Fatalf("expected 203.0.113.88, got %q (%v)", ip, err)
	}

	if _, err := detectPublicIPv4FromEndpoints(context.Background(), []string{badSrv.URL}, badSrv.Client()); err == nil {
		t.Fatal("private-only endpoint should fail")
	}
}
