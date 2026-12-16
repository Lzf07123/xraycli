// Package core verifies Xray distributions before installation.
package core

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
)

const Version = "26.11.9"

type Asset struct{ Name, ArchiveHash, ExeHash string }

var assets = map[string]Asset{
	"amd64": {"Xray-linux-64.zip", "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82", "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"},
	"arm64": {"Xray-linux-arm64-v8a.zip", "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be", "c2d1e66a130556d32089adcf38202fcb6f9027e41fb456cc2cda9a5fabdc093a"},
}

// ForArch returns the pinned archive and executable hashes for a Go architecture.
func ForArch(arch string) (Asset, bool) {
	a, ok := assets[arch]
	return a, ok
}

func Digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

// Unpack verifies both the original ZIP and the extracted executable.
func (a Asset) Unpack(data []byte) ([]byte, error) {
	if Digest(data) != a.ArchiveHash {
		return nil, fmt.Errorf("安装包 SHA-256 不匹配，请使用 v%s 的 %s", Version, a.Name)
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
	if Digest(b) != a.ExeHash {
		return nil, errors.New("核心文件摘要校验失败")
	}
	return b, nil
}

// Source supplies the default core for this build. An explicit archive takes precedence.
type Source func(Asset) ([]byte, error)

// Load uses the explicitly selected file or the default source, never both.
func (a Asset) Load(archive string, source Source) ([]byte, error) {
	if archive == "" {
		return source(a)
	}
	return a.ReadFile(archive)
}

func (a Asset) ReadFile(archive string) ([]byte, error) {
	in, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	return a.ReadArchive(in)
}

func (a Asset) ReadArchive(in io.Reader) ([]byte, error) {
	data, e := io.ReadAll(io.LimitReader(in, 32<<20))
	if e != nil {
		return nil, e
	}
	return a.Unpack(data)
}
