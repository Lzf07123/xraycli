package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"xrayctl/internal/core"
	"xrayctl/internal/probe"
)

type selection struct {
	Schema          string `json:"schema"`
	Port            int    `json:"port"`
	SNI             string `json:"sni"`
	Target          string `json:"target"`
	Zone            string `json:"zone"`
	OwnRuntime      bool   `json:"managed_runtime"`
	OwnPermanent    bool   `json:"managed_permanent"`
	UDPPort         int    `json:"udp_port,omitempty"`
	OwnUDPRuntime   bool   `json:"managed_udp_runtime,omitempty"`
	OwnUDPPermanent bool   `json:"managed_udp_permanent,omitempty"`
	Revision        string `json:"revision,omitempty"`
	Previous        string `json:"previous,omitempty"`
	CoreVersion     string `json:"core_version,omitempty"`
}

const schema = "xrayctl/selection/v1"

var versionNumber = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,2}\.[0-9]{1,2}$`)

func (s selection) version() string {
	if s.CoreVersion == "" && s.Revision != "" {
		return core.LegacyVersion
	}
	return s.CoreVersion
}

const maxStateFileSize = 64 << 10

func readSmallFile(f *os.File) (string, error) {
	b, err := io.ReadAll(io.LimitReader(f, maxStateFileSize+1))
	if len(b) > maxStateFileSize {
		return "", errors.New("文件超过 64 KiB")
	}
	return string(b), err
}

func readSmall(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return readSmallFile(f)
}

func decodeStrictJSON(data string, dst any) error {
	dec := json.NewDecoder(strings.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func load(path string) (selection, error) {
	var s selection
	data, err := readSmall(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if decodeStrictJSON(data, &s) != nil || !s.valid() {
		return selection{}, errors.New("状态文件格式错误或来自其他程序，拒绝覆盖")
	}
	return s, nil
}

func (s selection) valid() bool {
	if s.UDPPort < 0 || s.UDPPort > 65535 || s.UDPPort != 0 && s.Revision == "" || s.UDPPort == 0 && (s.OwnUDPRuntime || s.OwnUDPPermanent) {
		return false
	}
	if s.CoreVersion != "" && (s.Revision == "" || !versionNumber.MatchString(s.CoreVersion)) {
		return false
	}
	if s.Schema != schema || s.Port < 1 || s.Port > 65535 || s.Target != s.SNI+":443" {
		return false
	}
	if s.Revision != "" && !revisionID.MatchString(s.Revision) || s.Previous != "" && (s.Revision == "" || !revisionID.MatchString(s.Previous)) {
		return false
	}
	names, err := probe.Domains(s.SNI)
	return err == nil && len(names) == 1 && names[0] == s.SNI &&
		(zoneName.MatchString(s.Zone) || (s.Zone == "" && !s.OwnRuntime && !s.OwnPermanent && s.Revision == ""))
}

func save(path string, data []byte) error {
	return saveMode(path, data, 0600)
}

func saveMode(path string, data []byte, mode os.FileMode) error {
	return writeAtomic(path, data, mode, true)
}

func writeAtomic(path string, data []byte, mode os.FileMode, replace bool) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".selection-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if tmp != "" {
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if replace {
		err = os.Rename(tmp, path)
	} else {
		// Link publishes a complete export only if the destination is absent.
		// Never fall back to a check followed by an overwriting rename.
		if err = os.Link(tmp, path); err == nil {
			err = os.Remove(tmp)
		}
	}
	if err != nil {
		return err
	}
	tmp = ""
	return syncDir(filepath.Dir(path))
}

func managedFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("拒绝操作非普通文件 %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return "", fmt.Errorf("受管文件在读取时发生变化 %s", path)
	}
	return readSmallFile(f)
}

func removeFile(path string) error {
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return syncDir(filepath.Dir(path))
}
