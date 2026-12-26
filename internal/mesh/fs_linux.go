//go:build linux

package mesh

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// ReadFileSafe reads a regular, non-symlink file up to maxSize bytes using
// O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC to prevent symlink attacks, FIFO hangs, and OOM.
func ReadFileSafe(path string, maxSize int64) ([]byte, error) {
	return readFileSafe(path, maxSize, false)
}

// ReadPrivateFileSafe additionally verifies 0600 permissions (no group/other bits),
// and verifies root ownership when the current process is running as root (euid == 0).
func ReadPrivateFileSafe(path string, maxSize int64) ([]byte, error) {
	return readFileSafe(path, maxSize, true)
}

func readFileSafe(path string, maxSize int64, requirePrivate bool) ([]byte, error) {
	if maxSize <= 0 {
		maxSize = MaxMeshStateFileSize
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("拒绝读取符号链接 %s", path)
		}
		if errors.Is(err, syscall.ENOENT) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("打开文件失败 %s", path)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("拒绝读取非普通文件 %s", path)
	}
	if requirePrivate {
		if info.Mode().Perm()&0077 != 0 {
			return nil, fmt.Errorf("敏感文件 %s 权限过于宽松，须为 0600 或更严", path)
		}
		if os.Geteuid() == 0 {
			if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Uid != 0 {
				return nil, fmt.Errorf("敏感文件 %s 必须归属 root", path)
			}
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxSize {
		return nil, fmt.Errorf("文件 %s 超过大小上限 (%d 字节)", path, maxSize)
	}
	return data, nil
}

// LockFile acquires an exclusive cross-process advisory flock on lockPath.
// The lock file is never unlinked so concurrent callers always synchronize on the same inode.
func LockFile(lockPath string, mode os.FileMode) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0750); err != nil {
		return nil, err
	}
	if mode == 0 {
		mode = 0600
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, mode)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("锁文件不能是符号链接 %s", lockPath)
		}
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("锁文件不是普通文件 %s", lockPath)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("获取文件锁失败 %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// FlockFD acquires an exclusive advisory flock on an already-open file descriptor.
func FlockFD(f *os.File) (func(), error) {
	if f == nil {
		return func() {}, nil
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	}, nil
}

// OpenRegularNoFollow opens an existing regular non-symlink file with O_NOFOLLOW|O_CLOEXEC.
func OpenRegularNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, flag|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, perm)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("拒绝打开符号链接 %s", path)
		}
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("拒绝操作非普通文件 %s", path)
	}
	return f, nil
}

// CheckUnixPeerCred verifies via SO_PEERCRED that a Unix socket peer is root,
// the current effective UID, or the dedicated _xrayctl-mesh service user/group.
func CheckUnixPeerCred(conn net.Conn, allowedUser string) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return nil
	}
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return fmt.Errorf("无法检查 Unix Socket 对端凭据，%w", err)
	}
	var ucred *syscall.Ucred
	var ctlErr error
	if err := rawConn.Control(func(fd uintptr) {
		ucred, ctlErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return fmt.Errorf("获取 Unix Socket 对端凭据失败，%w", err)
	}
	if ctlErr != nil {
		return fmt.Errorf("SO_PEERCRED 校验失败，%w", ctlErr)
	}
	if ucred.Uid == 0 {
		return nil
	}
	euid := os.Geteuid()
	if euid >= 0 && uint64(euid) == uint64(ucred.Uid) {
		return nil
	}
	if allowedUser != "" {
		if u, err := user.Lookup(allowedUser); err == nil {
			if uid, err := strconv.ParseUint(u.Uid, 10, 32); err == nil && ucred.Uid == uint32(uid) {
				return nil
			}
			if gid, err := strconv.ParseUint(u.Gid, 10, 32); err == nil && ucred.Gid == uint32(gid) {
				return nil
			}
		}
	}
	return fmt.Errorf("拒绝未授权本地进程 (uid=%d, gid=%d) 访问根签发器 Socket", ucred.Uid, ucred.Gid)
}
