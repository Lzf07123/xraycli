package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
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
