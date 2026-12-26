//go:build !linux

package app

import (
	"os"
	"syscall"
)

func unprivilegedClientProcess(string, bool) *syscall.SysProcAttr { return nil }
func rootOwned(os.FileInfo) bool                                  { return false }
func meshGroupOwned(os.FileInfo) bool                             { return false }
func safeChownChmodDir(string, int, int, uint32) error            { return nil }
func safeChownChmodRegular(string, int, int, uint32) error        { return nil }
func safeCreateRegularIfMissing(string, uint32) error             { return nil }
