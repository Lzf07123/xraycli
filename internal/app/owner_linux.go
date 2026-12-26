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

// lookupUnprivilegedAccount resolves the dedicated low-privilege account used
// for temporary Xray-core helper processes (preferring _xrayctl-mesh, then
// nobody/nfsnobody). Refuses UID 0 or GID 0.
func lookupUnprivilegedAccount() (uint32, uint32, error) {
	for _, name := range []string{meshUserName, "nobody", "nfsnobody"} {
		u, err := user.Lookup(name)
		if err != nil {
			continue
		}
		pu, e1 := strconv.ParseUint(u.Uid, 10, 32)
		pg, e2 := strconv.ParseUint(u.Gid, 10, 32)
		if e1 == nil && e2 == nil && pu > 0 && pg > 0 {
			return uint32(pu), uint32(pg), nil
		}
	}
	return 0, 0, fmt.Errorf("未找到可用的低权限系统账户（%s 或 nobody），拒绝以 root 运行临时核心", meshUserName)
}

// unprivilegedClientProcess returns a SysProcAttr with Pdeathsig=SIGKILL that
// strictly drops privileges from root (UID 0) to a dedicated unprivileged
// account with zero supplementary groups (SEC-09). When running as root, any
// inability to drop privileges (missing unprivileged user, inaccessible exe
// path, or missing CAP_SYS_PTRACE when socket ownership inspection is needed)
// fails closed and returns an error instead of falling back to root.
func unprivilegedClientProcess(exe string, needProcInspect bool) (*syscall.SysProcAttr, error) {
	attr := &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if os.Geteuid() != 0 {
		return attr, nil
	}
	if needProcInspect && !hasCapSysPtrace() {
		return nil, errors.New("拒绝以 root 权限启动临时核心：当前环境缺少 CAP_SYS_PTRACE，无法在降权后校验套接字归属")
	}
	uid, gid, err := lookupUnprivilegedAccount()
	if err != nil {
		return nil, err
	}
	// Verify every parent directory and exe itself are executable by (uid, gid)
	// so temporary core helpers never fail silently or require elevated privileges.
	if !pathAccessibleToUser(exe, uid, gid) {
		return nil, fmt.Errorf("拒绝以 root 权限启动临时核心：可执行路径 %s 无法由低权限账户 (uid=%d, gid=%d) 访问或执行", exe, uid, gid)
	}
	attr.Credential = &syscall.Credential{
		Uid:         uid,
		Gid:         gid,
		Groups:      []uint32{},
		NoSetGroups: false,
	}
	return attr, nil
}

func modeAllows(st *syscall.Stat_t, uid, gid uint32, permMask uint32) bool {
	mode := uint32(st.Mode)
	if st.Uid == uid {
		return (mode>>6)&permMask == permMask
	}
	if st.Gid == gid {
		return (mode>>3)&permMask == permMask
	}
	return mode&permMask == permMask
}

func pathAccessibleToUser(path string, uid, gid uint32) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	info, err := os.Stat(abs)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !modeAllows(st, uid, gid, 05) { // r-x on executable
		return false
	}
	for dir := filepath.Dir(abs); ; dir = filepath.Dir(dir) {
		dinfo, err := os.Stat(dir)
		if err != nil || !dinfo.IsDir() {
			return false
		}
		dst, ok := dinfo.Sys().(*syscall.Stat_t)
		if !ok || !modeAllows(dst, uid, gid, 01) { // --x traverse on parent dirs
			return false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
	}
	return true
}

// verifyChildDroppedPrivileges inspects /proc/<pid>/status when running as root
// to verify the temporary core helper actually dropped UID, GID, supplementary
// groups, and effective/permitted capabilities.
func verifyChildDroppedPrivileges(pid int, wantUID, wantGID uint32) error {
	if os.Geteuid() != 0 || pid <= 0 {
		return nil
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return fmt.Errorf("无法校验临时核心进程 %d 的降权状态，%w", pid, err)
	}
	return parseProcStatusDroppedPrivileges(string(data), wantUID, wantGID)
}

func parseProcStatusDroppedPrivileges(status string, wantUID, wantGID uint32) error {
	var seenUID, seenGID, seenCapEff, seenCapPrm bool
	for _, line := range strings.Split(status, "\n") {
		if val, ok := strings.CutPrefix(line, "Uid:"); ok {
			fields := strings.Fields(val)
			if len(fields) < 4 {
				return errors.New("临时核心进程 Uid 状态格式异常")
			}
			for _, f := range fields[:4] {
				v, err := strconv.ParseUint(f, 10, 32)
				if err != nil || v == 0 || uint32(v) != wantUID {
					return fmt.Errorf("临时核心进程未正确降权（Uid=%s，期望 %d）", strings.TrimSpace(val), wantUID)
				}
			}
			seenUID = true
		} else if val, ok := strings.CutPrefix(line, "Gid:"); ok {
			fields := strings.Fields(val)
			if len(fields) < 4 {
				return errors.New("临时核心进程 Gid 状态格式异常")
			}
			for _, f := range fields[:4] {
				v, err := strconv.ParseUint(f, 10, 32)
				if err != nil || v == 0 || uint32(v) != wantGID {
					return fmt.Errorf("临时核心进程未正确降权（Gid=%s，期望 %d）", strings.TrimSpace(val), wantGID)
				}
			}
			seenGID = true
		} else if val, ok := strings.CutPrefix(line, "Groups:"); ok {
			for _, f := range strings.Fields(val) {
				if v, err := strconv.ParseUint(f, 10, 32); err == nil && v == 0 {
					return errors.New("临时核心进程仍保留 root (gid=0) 附加用户组")
				}
			}
		} else if val, ok := strings.CutPrefix(line, "CapEff:"); ok {
			mask, err := strconv.ParseUint(strings.TrimSpace(val), 16, 64)
			if err != nil || mask != 0 {
				return fmt.Errorf("临时核心进程仍保留有效特权能力 (CapEff=%s)", strings.TrimSpace(val))
			}
			seenCapEff = true
		} else if val, ok := strings.CutPrefix(line, "CapPrm:"); ok {
			mask, err := strconv.ParseUint(strings.TrimSpace(val), 16, 64)
			if err != nil || mask != 0 {
				return fmt.Errorf("临时核心进程仍保留许可特权能力 (CapPrm=%s)", strings.TrimSpace(val))
			}
			seenCapPrm = true
		}
	}
	if !seenUID || !seenGID || !seenCapEff || !seenCapPrm {
		return errors.New("临时核心进程 /proc/pid/status 缺少必需的降权校验字段")
	}
	return nil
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
