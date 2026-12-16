package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"xrayctl/internal/core"
)

const corePath = "/usr/local/bin/xrayctl-core-" + core.Version

func ensureCore(archive string, source core.Source) error {
	a, ok := core.ForArch(runtime.GOARCH)
	if !ok {
		return errors.New("仅提供 amd64 和 arm64 安装包")
	}
	if e := os.MkdirAll(filepath.Dir(corePath), 0755); e != nil {
		return e
	}
	if e := preparePath(corePath, false); e != nil {
		return e
	}
	info, e := os.Lstat(corePath)
	if e == nil {
		data, err := os.ReadFile(corePath)
		if err != nil {
			return err
		}
		if core.Digest(data) != a.ExeHash || info.Mode().Perm() != 0755 {
			return errors.New("已有核心校验失败，未覆盖 " + corePath)
		}
		return restoreLabel(corePath)
	}
	if !os.IsNotExist(e) {
		return e
	}
	exe, e := a.Load(archive, source)
	if e != nil {
		return e
	}
	if e = saveMode(corePath, exe, 0755); e != nil {
		return e
	}
	return restoreLabel(corePath)
}

func verifyConfigs(path string, b bundle) error {
	for _, c := range []struct {
		name string
		data []byte
	}{{"服务端", b.server}, {"客户端", b.client}} {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cmd := exec.CommandContext(ctx, path, "run", "-test", "-format", "json", "-c", "stdin:")
		cmd.Stdin = bytes.NewReader(c.data)
		cmd.Dir = filepath.Dir(path)
		if runtime.GOOS == "linux" {
			cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
		}
		err := cmd.Run()
		cancel()
		if err != nil {
			return fmt.Errorf("%s配置未通过 xray run -test，%w", c.name, err)
		}
	}
	return nil
}
