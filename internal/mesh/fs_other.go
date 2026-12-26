//go:build !linux

package mesh

import (
	"fmt"
	"io"
	"net"
	"os"
	"sync"
)

var fallbackFileLocks sync.Map

// ReadFileSafe reads a regular, non-symlink file up to maxSize bytes.
func ReadFileSafe(path string, maxSize int64) ([]byte, error) {
	return readFileSafe(path, maxSize, false)
}

// ReadPrivateFileSafe additionally verifies 0600 permissions when running as root.
func ReadPrivateFileSafe(path string, maxSize int64) ([]byte, error) {
	return readFileSafe(path, maxSize, true)
}

func readFileSafe(path string, maxSize int64, requirePrivate bool) ([]byte, error) {
	if maxSize <= 0 {
		maxSize = MaxMeshStateFileSize
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("拒绝读取符号链接 %s", path)
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("拒绝读取非普通文件 %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(linfo, info) || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("文件在读取时发生变化或非普通文件 %s", path)
	}
	if requirePrivate && os.Geteuid() == 0 && info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("敏感文件 %s 权限过于宽松，须为 0600 或更严", path)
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

// LockFile provides an in-process fallback lock on non-Linux systems.
func LockFile(lockPath string, _ os.FileMode) (func(), error) {
	v, _ := fallbackFileLocks.LoadOrStore(lockPath, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return func() { mu.Unlock() }, nil
}

// FlockFD is a no-op fallback on non-Linux systems.
func FlockFD(_ *os.File) (func(), error) {
	return func() {}, nil
}

// OpenRegularNoFollow checks Lstat/SameFile before returning the opened regular file.
func OpenRegularNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("拒绝打开非普通文件或符号链接 %s", path)
	}
	f, err := os.OpenFile(path, flag, perm)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !os.SameFile(linfo, info) || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("拒绝操作非普通文件 %s", path)
	}
	return f, nil
}

// CheckUnixPeerCred is a no-op on non-Linux platforms (xrayctl targets RHEL Linux).
func CheckUnixPeerCred(_ net.Conn, _ string) error {
	return nil
}
