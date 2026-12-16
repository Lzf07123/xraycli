//go:build externalcore || (!amd64 && !arm64)

package main

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func (a asset) defaultCore() ([]byte, error) {
	// The full distribution ships the unmodified upstream archives next
	// to the CLI binaries. The same pinned hashes apply to all sources.
	if self, err := os.Executable(); err == nil {
		local := filepath.Join(filepath.Dir(self), a.name)
		if _, err = os.Stat(local); err == nil {
			return a.fetch(local)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}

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
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("下载失败 %s", resp.Status)
	}
	return a.readArchive(resp.Body)
}
