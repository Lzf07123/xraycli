//go:build !linux

package app

import "os"

func rootOwned(os.FileInfo) bool { return false }
