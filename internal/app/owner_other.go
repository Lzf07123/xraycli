//go:build !linux

package app

import (
	"os"
	"syscall"
)

var clientProcess *syscall.SysProcAttr

func rootOwned(os.FileInfo) bool      { return false }
func meshGroupOwned(os.FileInfo) bool { return false }
