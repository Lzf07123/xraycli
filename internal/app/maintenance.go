package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"xrayctl/internal/core"
)

func (d deployment) uninstall(path string, apply, removeCore bool) error {
	unlock, err := begin(path, !apply)
	if err != nil {
		return err
	}
	defer unlock()
	old, err := load(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	var prior serviceState
	var update func() error
	if old.Revision != "" || removeCore {
		if d.service.unit == "" {
			return errors.New("自定义状态路径仅支持撤销独立选参")
		}
		prior, err = d.service.checkFiles(dir, old)
		if err != nil {
			return err
		}
	}
	if old.Revision != "" {
		fmt.Printf("停止并移除 %s 和当前服务端配置，保留历史修订\n", unitName)
		update = func() error { return d.service.remove(dir, prior) }
	}
	var coreHash string
	removePath := corePath
	if removeCore {
		version := core.Version
		if old.Revision != "" {
			version = old.version()
		}
		asset, ok := core.ForVersion(version, runtime.GOARCH)
		if !ok {
			return errors.New("未找到对应版本和架构的核心摘要，拒绝删除")
		}
		removePath = corePrefix + version
		coreHash = asset.ExeHash
		if err = preparePath(removePath, true); err != nil {
			return err
		}
		removeCore, err = verifiedCore(removePath, coreHash)
		if err != nil {
			return err
		}
		if removeCore {
			fmt.Println("删除独立核心", removePath)
		}
	}
	if old.Schema == "" && !removeCore {
		fmt.Println("没有可卸载的托管实例")
		return nil
	}
	_, changes, err := d.fw.plan(old, selection{})
	if err != nil {
		return err
	}
	if old.Schema != "" {
		fmt.Printf("移除状态文件 %s · 删除 %d 条托管规则 · %s %d/TCP\n", path, len(changes), old.Zone, old.Port)
		if old.UDPPort != 0 {
			fmt.Printf("Hy2 入口 %d/UDP，仅移除受管规则\n", old.UDPPort)
		}
	}
	if !apply {
		fmt.Println("仅预览，添加 --apply 执行卸载")
		return nil
	}
	if old.Schema != "" {
		if err = d.apply(path, old, selection{}, prior, changes, nil, update); err != nil {
			return err
		}
	}
	// Keep the executable available until any rollback is no longer needed.
	if removeCore {
		ok, err := verifiedCore(removePath, coreHash)
		if err != nil {
			return err
		}
		if ok {
			if err = removeFile(removePath); err != nil {
				return fmt.Errorf("卸载已提交，独立核心未清理 %w", err)
			}
		}
	}
	fmt.Println("卸载完成，历史凭据仍保留在修订目录")
	return nil
}

func verifiedCore(path, hash string) (bool, error) {
	_, err := core.VerifyExecutable(path, hash)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("拒绝删除 %s，%w", path, err)
	}
	return true, nil
}

func (d deployment) prune(path string, apply, all bool) error {
	unlock, err := begin(path, !apply)
	if err != nil {
		return err
	}
	defer unlock()
	s, err := load(path)
	if err != nil {
		return err
	}
	if all && s.Revision != "" {
		return errors.New("已有部署，不能用 --all 清理全部修订")
	}
	if s.Revision == "" && !all {
		return errors.New("没有已部署节点，如需清理所有历史凭据请显式指定 --all")
	}
	dir := filepath.Dir(path)
	if _, err = d.service.checkFiles(dir, s); err != nil {
		return err
	}
	root := filepath.Join(dir, "revisions")
	info, err := os.Lstat(root)
	if os.IsNotExist(err) {
		fmt.Println("没有历史修订")
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("修订根路径不是普通目录")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	count, skipped := 0, 0
	for _, entry := range entries {
		id, staged := strings.CutPrefix(entry.Name(), prunePrefix)
		if id == s.Revision || id == s.Previous {
			continue
		}
		if !entry.IsDir() || !revisionID.MatchString(id) {
			skipped++
			continue
		}
		if err := verifyRevision(dir, id, staged); err != nil {
			fmt.Fprintf(os.Stderr, "跳过修订 %s · %v\n", id, err)
			skipped++
			continue
		}
		if staged {
			fmt.Println("继续清理中断的修订", id)
		} else {
			fmt.Println("清理修订", id)
		}
		count++
		if apply {
			if err := pruneRevision(dir, id, staged); err != nil {
				return err
			}
		}
	}
	fmt.Printf("可清理修订 %d · 跳过异常或未知项 %d\n", count, skipped)
	if !apply {
		fmt.Println("仅预览，添加 --apply 永久删除上述修订")
	}
	return nil
}

const prunePrefix = ".pruning-"

// The rename records intent before deleting anything. Keep node.json until
// last so a retry can regenerate and verify every file still present.
var pruneOrder = []string{"uri.txt", "client.json", "server.json", "node.json"}

func pruneRevision(dir, id string, staged bool) error {
	root := filepath.Join(dir, "revisions")
	dest := filepath.Join(root, prunePrefix+id)
	if !staged {
		if _, err := os.Lstat(dest); !os.IsNotExist(err) {
			return fmt.Errorf("清理暂存路径冲突，未覆盖 %s", dest)
		}
		if err := os.Rename(filepath.Join(root, id), dest); err != nil {
			return err
		}
		if err := syncDir(root); err != nil {
			return err
		}
	}
	if err := verifyRevision(dir, id, true); err != nil {
		return err
	}
	return removeRevisionFiles(dest)
}

func discardRevision(dir, id string) error {
	rev, err := revisionDir(dir, id, false)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := verifyRevisionFiles(rev, id, true); err != nil {
		return err
	}
	return removeRevisionFiles(rev)
}

func removeRevisionFiles(dest string) error {
	for _, name := range pruneOrder {
		if err := removeFile(filepath.Join(dest, name)); err != nil {
			return err
		}
	}
	return removeFile(dest)
}

func verifyRevision(dir, id string, staged bool) error {
	if !revisionID.MatchString(id) {
		return errors.New("修订编号无效")
	}
	name := id
	if staged {
		name = prunePrefix + id
	}
	rev, err := revisionDir(dir, name, false)
	if err != nil {
		return err
	}
	return verifyRevisionFiles(rev, id, staged)
}

func verifyRevisionFiles(rev, id string, partial bool) error {
	entries, err := os.ReadDir(rev)
	if err != nil {
		return err
	}
	remaining := len(entries)
	if remaining > len(pruneOrder) || (!partial && remaining != len(pruneOrder)) {
		return errors.New("文件数量与预期不符")
	}
	if remaining == 0 {
		return nil // Interrupted after removing node.json.
	}
	n, err := readNodeFile(rev, id)
	if err != nil {
		return err
	}
	b, err := n.render()
	if err != nil {
		return err
	}
	files := n.files(b)
	// Only a prefix of pruneOrder may already have been removed.
	for _, name := range pruneOrder[len(pruneOrder)-remaining:] {
		got, err := managedFile(filepath.Join(rev, name))
		if err != nil {
			return err
		}
		if got != string(files[name]) {
			return fmt.Errorf("%s 已被修改", name)
		}
	}
	return nil
}
