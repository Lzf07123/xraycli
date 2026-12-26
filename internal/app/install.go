package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"xrayctl/internal/core"
	"xrayctl/internal/mesh"
)

const corePrefix = "/usr/local/bin/xrayctl-core-"
const corePath = corePrefix + core.Version

// The old executable must remain available for rollback before switching units.
func verifyPreviousCore(version string) error {
	asset, ok := core.ForVersion(version, runtime.GOARCH)
	if !ok {
		return fmt.Errorf("未知核心版本 %q，拒绝接管", version)
	}
	path := corePrefix + version
	if err := preparePath(path, true); err != nil {
		return err
	}
	info, err := core.VerifyExecutable(path, asset.ExeHash)
	if err != nil {
		return fmt.Errorf("无法校验原核心 %s，%w", path, err)
	}
	if info.Mode().Perm() != 0755 {
		return fmt.Errorf("原核心权限异常 %s", path)
	}
	return nil
}

func discardCore(version string) error {
	path := corePrefix + version
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil
	}
	if err := verifyPreviousCore(version); err != nil {
		return err
	}
	return removeFile(path)
}

func ensureCore(archive string, source core.Source, beforeInstall func() error) error {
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
	info, e := core.VerifyExecutable(corePath, a.ExeHash)
	if e == nil {
		if info.Mode().Perm() != 0755 {
			return errors.New("已有核心权限异常，未覆盖 " + corePath)
		}
		return restoreLabel(corePath)
	}
	if !os.IsNotExist(e) {
		return fmt.Errorf("已有核心校验失败，未覆盖 %s，%w", corePath, e)
	}
	exe, e := a.Load(archive, source)
	if e != nil {
		return e
	}
	if e = beforeInstall(); e != nil {
		return e
	}
	if e = saveMode(corePath, exe, 0755); e != nil {
		return e
	}
	return restoreLabel(corePath)
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	orig := len(p)
	if rem := l.max - l.buf.Len(); rem > 0 {
		if len(p) > rem {
			p = p[:rem]
		}
		_, _ = l.buf.Write(p)
	}
	return orig, nil
}

var secretTokenLike = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[A-Za-z0-9+/_-]{32,}={0,2}`)

func summarizeConfigTestError(output []byte) string {
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(mesh.SanitizeMessage(lines[i], ""))
		if line == "" {
			continue
		}
		if len(line) > 200 {
			line = line[:200] + "..."
		}
		// Never echo lines that look like raw PEM blocks, keys, UUIDs, or JSON credential fields.
		lower := strings.ToLower(line)
		if strings.Contains(lower, "private") || strings.Contains(lower, "password") ||
			strings.Contains(lower, "publickey") || strings.Contains(lower, "shortid") ||
			strings.Contains(lower, `"auth"`) || strings.Contains(lower, `"pass"`) ||
			strings.Contains(lower, `"user"`) || strings.Contains(lower, `"id"`) ||
			strings.Contains(lower, "-----begin") || strings.Contains(lower, "-----end") ||
			secretTokenLike.MatchString(line) {
			continue
		}
		return line
	}
	return ""
}

func verifyConfigs(path string, b bundle) error {
	for _, c := range []struct {
		name string
		data []byte
	}{{"服务端", b.server}, {"客户端", b.client}} {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cmd := exec.CommandContext(ctx, path, "run", "-test", "-format", "json", "-c", "stdin:")
		cmd.Stdin = bytes.NewReader(c.data)
		out := &limitedBuffer{max: 8 << 10}
		cmd.Stdout = io.Discard
		cmd.Stderr = out
		attr, attrErr := unprivilegedClientProcess(path, false)
		if attrErr != nil {
			cancel()
			return fmt.Errorf("%s配置校验中止，%w", c.name, attrErr)
		}
		cmd.SysProcAttr = attr
		if runtime.GOOS == "linux" {
			cmd.Dir = "/"
			cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/nonexistent"}
		} else {
			cmd.Dir = filepath.Dir(path)
		}
		err := cmd.Run()
		cancel()
		if err != nil {
			if detail := summarizeConfigTestError(out.buf.Bytes()); detail != "" {
				return fmt.Errorf("%s配置未通过 xray run -test（%s），%w", c.name, detail, err)
			}
			return fmt.Errorf("%s配置未通过 xray run -test，%w", c.name, err)
		}
	}
	return nil
}
