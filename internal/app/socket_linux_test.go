package app

import (
	"net"
	"os"
	"strings"
	"testing"
)

func TestMainPIDSocket(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if !ownsUDPSocket(os.Getpid(), port) || ownsUDPSocket(0, port) || ownsUDPSocket(os.Getpid(), 0) {
		t.Fatal("UDP ownership")
	}
	if !ownsSocket(os.Getpid(), port) || ownsSocket(0, port) || ownsSocket(os.Getpid(), 70000) {
		t.Fatal("listener ownership")
	}
}

func TestScanProcNetInodes(t *testing.T) {
	sample := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000 100",
		"   1: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 99999 1 0000 100",
		"   2: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 67890 1 0000 100",
	}, "\n")
	targets := make(map[string]struct{})
	scanProcNetInodes(strings.NewReader(sample), ":1F90", "0A", targets)
	if len(targets) != 1 {
		t.Fatalf("expected 1 inode, got %v", targets)
	}
	if _, ok := targets["socket:[12345]"]; !ok {
		t.Fatalf("missing expected inode: %v", targets)
	}
}
