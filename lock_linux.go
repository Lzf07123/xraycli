package main

import (
	"fmt"
	"os"
	"syscall"
)

// Never unlink this file: two different inodes would permit concurrent locks.
// A v0.5 lock directory blocks opening it, so an older writer is not displaced.
func acquire(path string) (func(), error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, fmt.Errorf("无法打开状态锁，请检查旧版锁目录 %w", err)
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("状态锁不是普通文件 %s.lock", path)
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("无法取得状态锁，检查是否有其他进程正在操作 %w", err)
	}
	return func() { f.Close() }, nil
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
