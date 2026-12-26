// Package core verifies Xray distributions before installation.
package core

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
)

// LegacyVersion is the core used before selection files recorded a version.
// Keep it fixed and retain the old digests when advancing Version.
const LegacyVersion = "26.11.9"
const Version = "26.12.22"

const (
	maxArchiveSize    = 32 << 20
	maxExecutableSize = 64 << 20
)

type Asset struct{ Name, ArchiveHash, ExeHash string }

var releases = map[string]map[string]Asset{
	LegacyVersion: {
		"amd64": {"Xray-linux-64.zip", "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82", "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"},
		"arm64": {"Xray-linux-arm64-v8a.zip", "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be", "c2d1e66a130556d32089adcf38202fcb6f9027e41fb456cc2cda9a5fabdc093a"},
	},
	Version: {
		"amd64": {"Xray-linux-64.zip", "70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e", "1c5640ac2686869b34620ced0677c46482279bd371fb290dc4bade4a5fec7fcd"},
		"arm64": {"Xray-linux-arm64-v8a.zip", "8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6", "8c93d7893cbd54510232fa30c3e0a53282b1b531bc949f077976f86ee473bd42"},
	},
}

// ForArch returns the pinned archive and executable hashes for a Go architecture.
func ForArch(arch string) (Asset, bool) {
	return ForVersion(Version, arch)
}

// ForVersion accepts only releases whose hashes were pinned at build time.
func ForVersion(version, arch string) (Asset, bool) {
	a, ok := releases[version][arch]
	return a, ok
}

// PinnedVersions returns all core versions pinned at build time, sorted ascending.
func PinnedVersions() []string {
	versions := make([]string, 0, len(releases))
	for v := range releases {
		versions = append(versions, v)
	}
	slices.Sort(versions)
	return versions
}

func Digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

var errInvalidExecutable = errors.New("核心必须是大小不超过 64 MiB 的非空普通文件")

func validExecutable(info fs.FileInfo) bool {
	return info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= maxExecutableSize
}

// VerifyExecutable checks an installed core without buffering the entire file.
// Return its metadata so installation can also enforce executable permissions.
func VerifyExecutable(path, hash string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !validExecutable(info) {
		return nil, errInvalidExecutable
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) || !validExecutable(opened) {
		return nil, errInvalidExecutable
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxExecutableSize+1))
	if err != nil {
		return nil, err
	}
	if n != opened.Size() || fmt.Sprintf("%x", h.Sum(nil)) != hash {
		return nil, errors.New("独立核心摘要校验失败")
	}
	return opened, nil
}

// Unpack verifies both the original ZIP and the extracted executable.
func (a Asset) Unpack(data []byte) ([]byte, error) {
	if Digest(data) != a.ArchiveHash {
		return nil, fmt.Errorf("安装包 SHA-256 不匹配，请使用 v%s 的 %s", Version, a.Name)
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	info, err := fs.Stat(z, "xray")
	if err != nil {
		return nil, err
	}
	// fs.ReadFile preallocates from the ZIP entry size. Check it first.
	if !validExecutable(info) {
		return nil, errInvalidExecutable
	}
	b, err := fs.ReadFile(z, "xray")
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
	data, e := io.ReadAll(io.LimitReader(in, maxArchiveSize+1))
	if e != nil {
		return nil, e
	}
	if len(data) > maxArchiveSize {
		return nil, errors.New("安装包超过 32 MiB")
	}
	return a.Unpack(data)
}
