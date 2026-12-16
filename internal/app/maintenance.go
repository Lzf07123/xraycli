package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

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
	if removeCore {
		asset, ok := core.ForArch(runtime.GOARCH)
		if !ok {
			return errors.New("仅提供 amd64 和 arm64 安装包")
		}
		coreHash = asset.ExeHash
		if err = preparePath(corePath, true); err != nil {
			return err
		}
		removeCore, err = verifiedCore(corePath, coreHash)
		if err != nil {
			return err
		}
		if removeCore {
			fmt.Println("删除独立核心", corePath)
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
	}
	if !apply {
		fmt.Println("仅预览，添加 --apply 执行卸载")
		return nil
	}
	if old.Schema != "" {
		if err = d.apply(path, old, selection{}, prior, changes, update); err != nil {
			return err
		}
	}
	// Keep the executable available until any rollback is no longer needed.
	if removeCore {
		ok, err := verifiedCore(corePath, coreHash)
		if err != nil {
			return err
		}
		if ok {
			if err = removeFile(corePath); err != nil {
				return fmt.Errorf("卸载已提交，独立核心未清理 %w", err)
			}
		}
	}
	fmt.Println("卸载完成，历史凭据仍保留在修订目录")
	return nil
}

func verifiedCore(path, hash string) (bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() || info.Size() > 64<<20 {
		return false, errors.New("独立核心文件异常，拒绝删除")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	if core.Digest(data) != hash {
		return false, errors.New("独立核心摘要不匹配，拒绝删除")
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
		id := entry.Name()
		if id == s.Revision || id == s.Previous {
			continue
		}
		if !entry.IsDir() || !revisionID.MatchString(id) {
			skipped++
			continue
		}
		if err := verifyRevision(dir, id); err != nil {
			fmt.Fprintf(os.Stderr, "跳过修订 %s · %v\n", id, err)
			skipped++
			continue
		}
		fmt.Println("清理修订", id)
		count++
		if apply {
			// No recursive deletion: never remove unfamiliar files or directories.
			rev := filepath.Join(root, id)
			for _, name := range []string{"uri.txt", "client.json", "server.json", "node.json"} {
				if err := removeFile(filepath.Join(rev, name)); err != nil {
					return err
				}
			}
			if err := removeFile(rev); err != nil {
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

func verifyRevision(dir, id string) error {
	n, err := readNode(dir, id)
	if err != nil {
		return err
	}
	b, err := n.render()
	if err != nil {
		return err
	}
	rev := filepath.Join(dir, "revisions", id)
	entries, err := os.ReadDir(rev)
	if err != nil {
		return err
	}
	files := n.files(b)
	if len(entries) != len(files) {
		return errors.New("文件数量与预期不符")
	}
	for name, content := range files {
		got, err := managedFile(filepath.Join(rev, name))
		if err != nil {
			return err
		}
		if got != string(content) {
			return fmt.Errorf("%s 已被修改", name)
		}
	}
	return nil
}
