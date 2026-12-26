package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const defaultState = "/var/lib/xrayctl/selection.json"

func supportedRelease(release string) bool {
	for _, line := range strings.Split(release, "\n") {
		id, ok := strings.CutPrefix(strings.TrimSpace(line), "ID=")
		if !ok {
			continue
		}
		switch strings.Trim(strings.TrimSpace(id), "'\"") {
		case "rhel", "centos", "rocky", "almalinux", "ol":
			return true
		default:
			return false
		}
	}
	return false
}

func checkPlatform() error {
	if runtime.GOOS != "linux" {
		return errors.New("仅支持 RHEL 系 Linux")
	}
	data, err := readSmall("/etc/os-release")
	if err != nil {
		return err
	}
	if !supportedRelease(data) {
		return errors.New("仅支持 RHEL、Rocky Linux、AlmaLinux、CentOS / Stream 和 Oracle Linux")
	}
	if os.Geteuid() != 0 {
		return errors.New("请使用 sudo 运行，以查询和管理 firewalld")
	}
	return nil
}

// A saved ownership record can authorize removing old rules. Do not trust
// files or parent directories writable by unprivileged users.
func preparePath(path string, dry bool) error {
	if path == "" {
		return errors.New("状态文件路径不能为空")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if path == defaultState && !dry {
		if err := os.Mkdir(filepath.Dir(path), 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	stateDir := filepath.Dir(defaultState)
	for p := abs; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) || (p != abs && !dry) {
				return err
			}
		} else {
			permMask := os.FileMode(0022)
			specialMask := os.ModeSetuid | os.ModeSetgid
			if p == stateDir {
				permMask = 0077
				specialMask |= os.ModeSticky
				// When joined to a mesh cluster, /var/lib/xrayctl may use 0710
				// (root:_xrayctl-mesh) so the low-privilege agent can traverse
				// into /var/lib/xrayctl/mesh/agent without listing or reading
				// root-only files like selection.json or revisions/.
				if info.Mode().Perm() == 0710 && meshGroupOwned(info) {
					permMask = 0067
				}
			} else if p == abs {
				specialMask |= os.ModeSticky
				if strings.HasPrefix(abs, stateDir+string(filepath.Separator)) || strings.HasSuffix(abs, ".json") || strings.HasSuffix(abs, ".pending") {
					permMask = 0077
				}
			}
			if !rootOwned(info) || info.Mode()&specialMask != 0 || info.Mode().Perm()&permMask != 0 || (p == abs && !info.Mode().IsRegular()) || (p != abs && !info.IsDir()) {
				return fmt.Errorf("状态路径 %s 必须由 root 所有，不可为符号链接或允许其他用户访问", p)
			}
		}
		if p == filepath.Dir(p) {
			break
		}
	}
	return nil
}

func command(timeout time.Duration, path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "SYSTEMD_PAGER=cat"}
	output, e := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if e != nil {
		return "", fmt.Errorf("%s %v 失败 %w %s", filepath.Base(path), args, e, output)
	}
	return string(output), nil
}

func restoreLabel(path string) error {
	if _, e := os.Stat("/sys/fs/selinux/enforce"); os.IsNotExist(e) {
		return nil
	}
	_, e := command(15*time.Second, "/usr/sbin/restorecon", "--", path)
	return e
}
