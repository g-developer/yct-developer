// Package gitindex isolates Git operations that can update a source index.
package gitindex

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Command disables optional locks. When index is nonempty, it replaces any inherited GIT_INDEX_FILE.
func Command(ctx context.Context, dir, index string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", append([]string{"--no-optional-locks"}, args...)...)
	cmd.Dir = dir
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "GIT_OPTIONAL_LOCKS=") || (index != "" && strings.HasPrefix(entry, "GIT_INDEX_FILE=")) {
			continue
		}
		cmd.Env = append(cmd.Env, entry)
	}
	cmd.Env = append(cmd.Env, "GIT_OPTIONAL_LOCKS=0")
	if index != "" {
		cmd.Env = append(cmd.Env, "GIT_INDEX_FILE="+index)
	}
	return cmd
}

// WithCopy supplies a private index path to run. A missing source represents an empty index.
func WithCopy(ctx context.Context, dir string, run func(index string) (string, error)) (string, error) {
	source, custom := os.LookupEnv("GIT_INDEX_FILE")
	if !custom {
		out, err := Command(ctx, dir, "", "rev-parse", "--git-path", "index").Output()
		if err != nil {
			return "", fmt.Errorf("resolve git index path: %w", err)
		}
		source = strings.TrimSuffix(string(out), "\n")
	}
	if source == "" {
		return "", fmt.Errorf("resolve git index path: empty path")
	}
	if !filepath.IsAbs(source) {
		source = filepath.Join(dir, source)
	}

	tmpDir, err := os.MkdirTemp("", "yct-git-index-")
	if err != nil {
		return "", fmt.Errorf("create temp git index directory: %w", err)
	}
	// 私有目录同时收走 Git 可能留下的 index.lock。
	defer func() { _ = os.RemoveAll(tmpDir) }()
	index, err := filepath.Abs(filepath.Join(tmpDir, "index"))
	if err != nil {
		return "", fmt.Errorf("resolve temp git index path: %w", err)
	}
	if err := copyIndex(source, index); err != nil {
		return "", fmt.Errorf("copy git index %q: %w", source, err)
	}
	return run(index)
}

func copyIndex(source, index string) error {
	info, err := os.Stat(source)
	if os.IsNotExist(err) {
		return nil // 不创建零字节占位文件；Git 用不存在的路径表示空索引。
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("not a regular file")
	}
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	// 索引可能被 Git 原子替换；时间戳必须取自实际复制的文件。
	info, err = in.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("not a regular file")
	}
	out, err := os.OpenFile(index, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	// racy-git 用索引 mtime 判定是否要读取同秒同长度文件的内容。
	return os.Chtimes(index, info.ModTime(), info.ModTime())
}
