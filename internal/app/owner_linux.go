package app

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// hasCapSysPtrace reports whether the current process holds CAP_SYS_PTRACE
// (bit 19 in CapEff), which Linux requires to inspect /proc/<pid>/fd/* of a
// child process that dropped privileges (and thus became non-dumpable).
func hasCapSysPtrace() bool {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	const capSysPtrace uint64 = 1 << 19
	for _, line := range strings.Split(string(data), "\n") {
		val, ok := strings.CutPrefix(line, "CapEff:")
		if !ok {
			continue
		}
		mask, err := strconv.ParseUint(strings.TrimSpace(val), 16, 64)
		return err == nil && mask&capSysPtrace != 0
	}
	return false
}

// unprivilegedClientProcess returns a SysProcAttr with Pdeathsig=SIGKILL that
// also drops privileges from root (UID 0) to an unprivileged user (nobody or
// _xrayctl-mesh) whenever the current process is root and exe is executable by
// unprivileged users (e.g. /usr/local/bin/xrayctl-core-* 0755). When
// needProcInspect is true (caller invokes ownsSocket on /proc/<pid>/fd),
// dropping UID requires CAP_SYS_PTRACE so the parent can still verify the
// child's listening socket inode.
func unprivilegedClientProcess(exe string, needProcInspect bool) *syscall.SysProcAttr {
	attr := &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if os.Geteuid() != 0 {
		return attr
	}
	if needProcInspect && !hasCapSysPtrace() {
		return attr
	}
	// Verify every parent directory and exe itself allow other-execute (--x)
	// so temporary root-owned 0700 test directories don't fail execve.
	if !pathAccessibleToOthers(exe) {
		return attr
	}
	uid, gid := uint32(65534), uint32(65534) // default nobody
	for _, name := range []string{meshUserName, "nobody"} {
		if u, err := user.Lookup(name); err == nil {
			if pu, e1 := strconv.ParseUint(u.Uid, 10, 32); e1 == nil && pu > 0 {
				if pg, e2 := strconv.ParseUint(u.Gid, 10, 32); e2 == nil && pg > 0 {
					uid, gid = uint32(pu), uint32(pg)
					break
				}
			}
		}
	}
	attr.Credential = &syscall.Credential{
		Uid:    uid,
		Gid:    gid,
		Groups: []uint32{},
	}
	return attr
}

func pathAccessibleToOthers(path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	info, err := os.Stat(abs)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0005 != 0005 {
		return false
	}
	for dir := filepath.Dir(abs); ; dir = filepath.Dir(dir) {
		dinfo, err := os.Stat(dir)
		if err != nil || !dinfo.IsDir() || dinfo.Mode().Perm()&0001 == 0 {
			return false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
	}
	return true
}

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
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	return err == nil && uint32(gid) == stat.Gid
}

// safeChownChmodDir opens dir with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC and applies
// fchown/fchmod on the file descriptor (never following symlinks).
func safeChownChmodDir(dir string, uid, gid int, mode uint32) error {
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return err
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return fmt.Errorf("拒绝修改非目录 %s", dir)
	}
	if err := syscall.Fchown(fd, uid, gid); err != nil {
		return err
	}
	return syscall.Fchmod(fd, mode)
}

// safeChownChmodRegular opens dir/name with openat(O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC),
// verifies it is a regular non-hardlinked file (S_IFREG, Nlink == 1), and applies
// fchown/fchmod strictly on the open file descriptor (preventing root symlink/hardlink LPE).
func safeChownChmodRegular(path string, uid, gid int, mode uint32) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	dirfd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return err
	}
	defer syscall.Close(dirfd)

	fd, err := syscall.Openat(dirfd, base, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ELOOP) {
			return nil
		}
		return err
	}
	defer syscall.Close(fd)

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return fmt.Errorf("拒绝修改非普通文件或硬链接 %s", path)
	}
	if err := syscall.Fchown(fd, uid, gid); err != nil {
		return err
	}
	return syscall.Fchmod(fd, mode)
}

// safeCreateRegularIfMissing atomically creates an empty regular file with
// O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC if it does not exist.
func safeCreateRegularIfMissing(path string, mode uint32) error {
	fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, mode)
	if err != nil {
		if errors.Is(err, syscall.EEXIST) {
			return nil
		}
		return err
	}
	return syscall.Close(fd)
}
