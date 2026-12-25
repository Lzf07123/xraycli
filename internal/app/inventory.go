package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Inventory reads the saved configuration even when systemd or firewalld is down.
func showInventory(path, action string, jsonOutput bool, out io.Writer) error {
	if err := checkPending(path); err != nil {
		return err
	}
	s, err := load(path)
	if err != nil {
		return err
	}
	if s.Revision == "" {
		return errors.New("没有已部署的节点")
	}
	dir := filepath.Dir(path)
	n, err := readNode(dir, s.Revision)
	if err != nil {
		return err
	}
	if action == "history" {
		return showHistory(dir, s, n, jsonOutput, out)
	}
	// Match export's display names, including when reading a legacy revision.
	n.useCurrentLinkFormat()
	routes := n.routeSummary()
	var data any
	var text strings.Builder
	switch action {
	case "list":
		data = object{"revision": s.Revision, "host": n.Host, "port": n.Port, "sni": n.SNI, "tags": n.tagList(),
			"upstreams": routes.Upstreams, "direct": routes.Direct, "direct_display_name": routes.DirectDisplayName,
			"hy2_mode": routes.Hy2Mode, "hy2_port": routes.Hy2Port, "links": routes.Links}
		fmt.Fprintf(&text, "入口 %s:%d/TCP · SNI %s\n%s\n", n.Host, n.Port, n.SNI, routes.description())
	case "upstream list":
		data = routes.Upstreams
		if len(routes.Upstreams) == 0 {
			text.WriteString("没有上游\n")
		}
		for _, up := range routes.Upstreams {
			if up.Protocol == socks || up.Protocol == httpProxy {
				proto := up.Protocol
				if up.TLS {
					proto = "https"
				}
				fmt.Fprintf(&text, "%s · %s:%d · %s · 认证 %s · UDP %s · %s\n", up.Name, up.Host, up.Port, proto, up.Auth, up.UDP, up.DisplayName)
				continue
			}
			fmt.Fprintf(&text, "%s · %s:%d · %s · %s\n", up.Name, up.Host, up.Port, up.Protocol, up.DisplayName)
		}
	case "tag list":
		tags := n.tagList()
		data = tags
		if len(tags) == 0 {
			text.WriteString("没有入口标签\n")
		} else {
			fmt.Fprintln(&text, strings.Join(tags, "\n"))
		}
	default:
		return errors.New("未知查询命令")
	}
	if jsonOutput {
		_, err = out.Write(asJSON(data))
	} else {
		_, err = io.WriteString(out, text.String())
	}
	return err
}

// Revision IDs identify configurations, not deployment events. A rollback
// reuses the same files, so modified_at is not the last activation time.
type revisionInfo struct {
	Revision   string    `json:"revision"`
	Role       string    `json:"role"`
	ModifiedAt time.Time `json:"modified_at"`
	Host       string    `json:"host"`
	Port       int       `json:"port"`
	SNI        string    `json:"sni"`
	Zone       string    `json:"zone"`
	Tags       []string  `json:"tags"`
	routeSummary
}

func showHistory(dir string, s selection, current node, jsonOutput bool, out io.Writer) error {
	root := filepath.Join(dir, "revisions")
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	rows := []revisionInfo{}
	var issues error
	for _, entry := range entries {
		id := entry.Name()
		if !revisionID.MatchString(id) {
			continue
		}
		n, err := readNode(dir, id)
		if err == nil && !n.sameIdentity(current) {
			continue
		}
		if err == nil {
			err = verifyRevision(dir, id, false)
		}
		if err != nil {
			issues = errors.Join(issues, fmt.Errorf("跳过异常修订 %s，%w", id, err))
			continue
		}
		info, err := os.Lstat(filepath.Join(root, id, "node.json"))
		if err != nil {
			return err
		}
		role := "retained"
		switch id {
		case s.Revision:
			role = "current"
		case s.Previous:
			role = "previous"
		}
		rows = append(rows, revisionInfo{
			Revision: id, Role: role, ModifiedAt: info.ModTime().UTC(),
			Host: n.Host, Port: n.Port, SNI: n.SNI, Zone: n.Zone, Tags: n.tagList(), routeSummary: n.routeSummary(),
		})
	}
	for _, id := range []string{s.Revision, s.Previous} {
		if id != "" && !slices.ContainsFunc(rows, func(row revisionInfo) bool { return row.Revision == id }) {
			issues = errors.Join(issues, fmt.Errorf("未找到本节点的完整修订 %s", id))
		}
	}
	slices.SortStableFunc(rows, func(a, b revisionInfo) int { return b.ModifiedAt.Compare(a.ModifiedAt) })
	if jsonOutput {
		_, err = out.Write(asJSON(rows))
	} else {
		labels := map[string]string{"current": "当前", "previous": "上一", "retained": "保留"}
		for _, row := range rows {
			_, err = fmt.Fprintf(out, "%s · %s · %s\n入口 %s:%d/TCP · SNI %s · 区域 %s\n%s\n",
				labels[row.Role], row.Revision, row.ModifiedAt.Format(time.RFC3339), row.Host, row.Port, row.SNI, row.Zone, row.description())
			if err != nil {
				break
			}
		}
	}
	return errors.Join(issues, err)
}
