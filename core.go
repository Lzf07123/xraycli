package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

const version = "26.11.9"
const corePath = "/usr/local/bin/xrayctl-core-" + version

type asset struct{ name, archiveHash, exeHash string }

var assets = map[string]asset{
	"amd64": {"Xray-linux-64.zip", "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82", "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"},
	"arm64": {"Xray-linux-arm64-v8a.zip", "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be", "c2d1e66a130556d32089adcf38202fcb6f9027e41fb456cc2cda9a5fabdc093a"},
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
func (a asset) unpack(data []byte) ([]byte, error) {
	if digest(data) != a.archiveHash {
		return nil, fmt.Errorf("安装包 SHA-256 不匹配，请使用 v%s 的 %s", version, a.name)
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	f, err := z.Open("xray")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<20))
	if err != nil {
		return nil, err
	}
	if digest(b) != a.exeHash {
		return nil, errors.New("核心文件摘要校验失败")
	}
	return b, nil
}

func (a asset) fetch(archive string) ([]byte, error) {
	var in io.ReadCloser
	if archive != "" {
		f, e := os.Open(archive)
		if e != nil {
			return nil, e
		}
		in = f
	} else {
		client := http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 5 || req.URL.Scheme != "https" {
				return errors.New("拒绝该下载重定向")
			}
			return nil
		}}
		resp, e := client.Get("https://github.com/XTLS/Xray-core/releases/download/v" + version + "/" + a.name)
		if e != nil {
			return nil, fmt.Errorf("下载核心失败，可用 --archive 指定官方 ZIP，%w", e)
		}
		in = resp.Body
		if resp.StatusCode != 200 {
			in.Close()
			return nil, fmt.Errorf("下载失败 %s", resp.Status)
		}
	}
	defer in.Close()
	data, e := io.ReadAll(io.LimitReader(in, 32<<20))
	if e != nil {
		return nil, e
	}
	return a.unpack(data)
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
	_, e := command(15*time.Second, "/usr/sbin/restorecon", path)
	return e
}

func ensureCore(archive string) error {
	a, ok := assets[runtime.GOARCH]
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
		if digest(data) != a.exeHash || info.Mode().Perm() != 0755 {
			return errors.New("已有核心校验失败，未覆盖 " + corePath)
		}
		return restoreLabel(corePath)
	}
	if !os.IsNotExist(e) {
		return e
	}
	// The full distribution ships the unmodified upstream archives next
	// to the CLI binaries. The same pinned hashes apply to all sources.
	if archive == "" {
		if self, err := os.Executable(); err == nil {
			local := filepath.Join(filepath.Dir(self), a.name)
			if _, err = os.Stat(local); err == nil {
				archive = local
			} else if !os.IsNotExist(err) {
				return err
			}
		}
	}
	exe, e := a.fetch(archive)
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
