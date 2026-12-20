package app

import (
	"os"
	"syscall"
)

// A killed controller must not leave a temporary verification client running.
var clientProcess = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}

func rootOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0
}
