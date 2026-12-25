package app

import (
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// A killed controller must not leave a temporary verification client running.
var clientProcess = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}

func rootOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0
}

// meshGroupOwned reports whether info's group is the dedicated unprivileged
// _xrayctl-mesh group, used to allow 0710 traverse-only access on /var/lib/xrayctl.
func meshGroupOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	u, err := user.Lookup(meshUserName)
	if err != nil {
		return false
	}
	gid, err := strconv.Atoi(u.Gid)
	return err == nil && uint32(gid) == stat.Gid
}
