package main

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
	if !ownsSocket(os.Getpid(), port) || ownsSocket(0, port) {
		t.Fatal("listener ownership")
	}
}
