package app

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"xrayctl/internal/probe"
)

const defaultSNIDir = "/etc/xrayctl/sni.d"

// The directory is an explicit inventory. Never follow links or expand
// wildcards, and never use names from certificates fetched over the network.
func candidates(o options) ([]string, error) {
	if o.pool != "" {
		if o.sniDir != "" {
			return nil, errors.New("--sni-dir 与 --sni-file 互斥")
		}
		data, err := readSmall(o.pool)
		if err != nil {
			return nil, err
		}
		return probe.Domains(data)
	}
	dir := o.sniDir
	if dir == "" {
		dir = defaultSNIDir
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("请提供授权目录或 --sni-file，%w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("授权目录必须是普通目录")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var pool strings.Builder
	for _, entry := range entries {
		ext := filepath.Ext(entry.Name())
		if ext != ".txt" && ext != ".crt" {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		data, err := managedFile(path)
		if err != nil {
			return nil, err
		}
		if ext == ".txt" {
			pool.WriteString(data)
			pool.WriteByte('\n')
		} else {
			block, _ := pem.Decode([]byte(data))
			if block == nil || block.Type != "CERTIFICATE" || strings.Contains(data, "PRIVATE KEY-----") {
				return nil, fmt.Errorf("%s 应只包含 PEM 公共证书", path)
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil || cert.IsCA {
				return nil, fmt.Errorf("%s 缺少有效站点证书", path)
			}
			for _, name := range cert.DNSNames {
				if strings.HasPrefix(name, "*.") {
					continue
				}
				// A SAN must be one exact name, never a list or a comment.
				names, err := probe.Domains(name)
				if err != nil || len(names) != 1 || names[0] != strings.ToLower(name) {
					return nil, fmt.Errorf("%s 包含无效的 DNS 名称", path)
				}
				pool.WriteString(names[0])
				pool.WriteByte('\n')
			}
		}
		if pool.Len() > 65536 {
			return nil, errors.New("授权候选内容超过 64 KiB")
		}
	}
	return probe.Domains(pool.String())
}

type sniReport struct {
	Passed    int     `json:"passed"`
	Samples   int     `json:"samples"`
	MeanMS    float64 `json:"mean_ms"`
	ExpiresAt string  `json:"expires_at"`
}

func summarize(r probe.Result) *sniReport {
	return &sniReport{r.Passed, probe.Samples, float64(r.Latency.Microseconds()) / 1000, r.Expiry.UTC().Format(time.RFC3339)}
}

func (s sniReport) String() string {
	return fmt.Sprintf("握手 %d/%d · 平均 %.1f ms · 证书到期 %s", s.Passed, s.Samples, s.MeanMS, s.ExpiresAt)
}

func (d deployment) recommend(ctx context.Context, names []string, host, exclude string) (probe.Result, error) {
	names = slices.DeleteFunc(names, func(name string) bool { return name == host || name == exclude })
	results, err := probe.Rank(ctx, names, d.measure)
	if err == nil {
		return results[0], nil
	}
	for _, r := range results {
		if r.Err != nil {
			err = errors.Join(err, fmt.Errorf("%s · 握手 %d/%d · %w", r.Name, r.Passed, probe.Samples, r.Err))
		}
	}
	return probe.Result{}, err
}

func runSNI(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		_, err := fmt.Fprintln(out, "xrayctl sni list | best [--sni-dir 目录 | --sni-file 文件] 或 xrayctl sni check")
		return err
	}
	action := args[0]
	fs := flag.NewFlagSet("sni "+action, flag.ContinueOnError)
	var o options
	switch action {
	case "list", "best":
		fs.StringVar(&o.pool, "sni-file", "", "授权域名列表")
		fs.StringVar(&o.sniDir, "sni-dir", "", "授权资产目录，默认 "+defaultSNIDir)
	case "check":
		fs.Usage = func() { fmt.Fprintln(fs.Output(), "xrayctl sni check · 只检查当前站点") }
	default:
		return errors.New("请使用 sni list、sni best 或 sni check")
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("不接受额外的位置参数")
	}
	var names []string
	if action == "check" {
		if err := checkPlatform(); err != nil {
			return err
		}
		if err := preparePath(defaultState, true); err != nil {
			return err
		}
		if err := checkPending(defaultState); err != nil {
			return err
		}
		s, err := load(defaultState)
		if err != nil {
			return err
		}
		if s.SNI == "" {
			return errors.New("尚未选择 SNI")
		}
		names = []string{s.SNI}
	} else {
		var err error
		names, err = candidates(o)
		if err != nil {
			return err
		}
		if action == "list" {
			_, err = fmt.Fprintln(out, strings.Join(names, "\n"))
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	results, err := probe.Rank(ctx, names, probe.Measure)
	for _, r := range results {
		var writeErr error
		if r.Ready() {
			_, writeErr = fmt.Fprintf(out, "%s · %s\n", r.Name, summarize(r))
		} else {
			_, writeErr = fmt.Fprintf(out, "%s · 握手 %d/%d · %v\n", r.Name, r.Passed, probe.Samples, r.Err)
		}
		if writeErr != nil {
			return writeErr
		}
	}
	if err == nil && action == "best" {
		_, err = fmt.Fprintln(out, "推荐 SNI", results[0].Name)
	}
	return err
}
