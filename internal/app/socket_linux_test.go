package app

import (
	"net"
	"os"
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
	if !ownsUDPSocket(os.Getpid(), port) || ownsUDPSocket(0, port) {
		t.Fatal("UDP ownership")
	}
	if !ownsSocket(os.Getpid(), port) || ownsSocket(0, port) {
		t.Fatal("listener ownership")
	}
}
