package hooks

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func readFileAndSHA(path string) (data []byte, exists bool, digest string, err error) {
	data, err = os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, "", nil
		}
		return nil, false, "", err
	}
	return data, true, sha256Hex(data), nil
}

type driftLockWriteRequest struct {
	target         string
	existed        bool
	origBytes      []byte
	beforeSHA      string
	newBytes       []byte
	mode           os.FileMode
	hook           func(string)
	backupOriginal bool
}

func writeWithDriftLockAndBackup(target string, existed bool, origBytes []byte, beforeSHA string, newBytes []byte, hook func(string)) (string, error) {
	return writeModeWithDriftLock(driftLockWriteRequest{
		target: target, existed: existed, origBytes: origBytes, beforeSHA: beforeSHA,
		newBytes: newBytes, mode: 0o644, hook: hook, backupOriginal: true,
	})
}

func writeExecutableWithDriftLockAndBackup(target string, existed bool, origBytes []byte, beforeSHA string, newBytes []byte, hook func(string)) (string, error) {
	return writeModeWithDriftLock(driftLockWriteRequest{
		target: target, existed: existed, origBytes: origBytes, beforeSHA: beforeSHA,
		newBytes: newBytes, mode: 0o755, hook: hook, backupOriginal: true,
	})
}

// WriterLockPath computes an out-of-repo lock file path in os.TempDir() keyed by SHA-256
// of the canonical target path, ensuring zero `.yct-lock` files are ever left inside project
// `.claude/`, `.agents/`, `.codex/`, or `.git/hooks/` directories.
func WriterLockPath(target string) string {
	canonical := canonicalPathBestEffort(target)
	return filepath.Join(os.TempDir(), "yct-developer-locks", sha256Hex([]byte(canonical))+".yct-lock")
}

func canonicalPathBestEffort(target string) string {
	abs, err := filepath.Abs(target)
	if err != nil {
		return filepath.Clean(target)
	}
	ancestor := abs
	for {
		if resolved, err := filepath.EvalSymlinks(ancestor); err == nil {
			if tail, rErr := filepath.Rel(ancestor, abs); rErr == nil {
				return filepath.Clean(filepath.Join(resolved, tail))
			}
			return filepath.Clean(resolved)
		}
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			return filepath.Clean(abs)
		}
		ancestor = parent
	}
}

func acquireHookWriterLock(target string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return nil, err
	}
	lockPath := WriterLockPath(target)
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return lock, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			_ = lock.Close()
			return nil, err
		}
		if !time.Now().Before(deadline) {
			_ = lock.Close()
			return nil, fmt.Errorf("hook config writer lock timeout: %s", target)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func createHookBackupWithMeta(req driftLockWriteRequest) (string, string, error) {
	if !req.existed || !req.backupOriginal {
		return "", "", nil
	}
	stamp := time.Now().UTC()
	var backupPath, metaPath string
	for attempt := 0; attempt < 1000; attempt++ {
		ts := stamp.Add(time.Duration(attempt) * time.Millisecond).Format("20060102T150405.000Z")
		candidate := req.target + ".yct-bak." + ts
		metaCandidate := candidate + ".meta.json"
		if _, err := os.Lstat(metaCandidate); err == nil {
			continue
		} else if !os.IsNotExist(err) {
			return "", "", fmt.Errorf("stat hook backup metadata %s: %w", metaCandidate, err)
		}
		err := writeHookBackupFile(candidate, req.origBytes, req.mode)
		if errors.Is(err, os.ErrExist) {
			// Sequential writes inside the same millisecond must advance monotonically
			// rather than colliding on O_CREATE|O_EXCL while keeping the timestamp format.
			continue
		}
		if err != nil {
			return "", "", err
		}
		backupPath = candidate
		metaPath = metaCandidate
		break
	}
	if backupPath == "" {
		return "", "", fmt.Errorf("allocate unique hook backup path for %s: exhausted millisecond attempts", req.target)
	}
	if req.newBytes == nil {
		return backupPath, "", nil
	}
	meta := BackupMeta{
		TargetPath:        req.target,
		BackupPath:        backupPath,
		PreInstallSHA256:  req.beforeSHA,
		PostInstallSHA256: sha256Hex(req.newBytes),
		CreatedAt:         time.Now().UTC().Format(time.RFC3339),
	}
	mb, err := marshalPrettyJSON(meta)
	if err != nil {
		return "", "", errors.Join(fmt.Errorf("encode hook backup metadata for %s: %w", req.target, err), removeHookTemp(backupPath))
	}
	if err := writeHookBackupFile(metaPath, mb, 0o600); err != nil {
		return "", "", errors.Join(err, removeHookTemp(backupPath))
	}
	return backupPath, metaPath, nil
}

func writeAtomicHookTarget(target string, data []byte, mode os.FileMode) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(target), ".yct-hook-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary hook file for %s: %w", target, err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			if closeErr := tmp.Close(); closeErr != nil && !errors.Is(closeErr, os.ErrClosed) {
				err = errors.Join(err, fmt.Errorf("close temporary hook file %s: %w", tmpName, closeErr))
			}
			err = errors.Join(err, removeHookTemp(tmpName))
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		return fmt.Errorf("set temporary hook mode for %s: %w", target, err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temporary hook file for %s: %w", target, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temporary hook file for %s: %w", target, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary hook file for %s: %w", target, err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("replace hook file %s: %w", target, err)
	}
	return nil
}

func writeModeWithDriftLock(req driftLockWriteRequest) (_ string, err error) {
	if req.hook != nil {
		req.hook(req.target)
	}
	lock, err := acquireHookWriterLock(req.target)
	if err != nil {
		return "", err
	}
	defer func() {
		if closeErr := lock.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close hook writer lock %s: %w", WriterLockPath(req.target), closeErr))
		}
	}()
	if err := verifyHookTargetDrift(req); err != nil {
		return "", err
	}
	backupPath, metaPath, err := createHookBackupWithMeta(req)
	if err != nil {
		return "", err
	}
	defer func() { err = rollbackHookBackupOnErr(err, metaPath, backupPath) }()
	if req.newBytes == nil {
		return backupPath, os.Remove(req.target)
	}
	if err := writeAtomicHookTarget(req.target, req.newBytes, req.mode); err != nil {
		return "", err
	}
	return backupPath, nil
}

func verifyHookTargetDrift(req driftLockWriteRequest) error {
	_, curExists, curSHA, err := readFileAndSHA(req.target)
	if err != nil {
		return err
	}
	if curExists != req.existed || (curExists && curSHA != req.beforeSHA) {
		return ErrConcurrentDrift
	}
	return nil
}

func rollbackHookBackupOnErr(err error, metaPath, backupPath string) error {
	if err == nil {
		return nil
	}
	if metaPath != "" {
		err = errors.Join(err, removeHookTemp(metaPath))
	}
	if backupPath != "" {
		err = errors.Join(err, removeHookTemp(backupPath))
	}
	return err
}

func writeHookBackupFile(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create hook backup file %s: %w", path, err)
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return errors.Join(fmt.Errorf("write hook backup file %s: %w", path, err), removeHookTemp(path))
	}
	return nil
}

func removeHookTemp(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove temporary hook artifact %s: %w", path, err)
	}
	return nil
}

func restoreBackup(opts Options) (HostActionResult, error) {
	backupPath := opts.RestorePath
	meta, err := readValidatedBackupMeta(opts.RepoRoot, backupPath)
	if err != nil {
		return HostActionResult{}, err
	}
	curBytes, curExists, curSHA, err := readFileAndSHA(meta.TargetPath)
	if err != nil {
		return HostActionResult{}, err
	}
	if curExists && meta.PostInstallSHA256 != "" && curSHA != meta.PostInstallSHA256 {
		return HostActionResult{Host: "restore", TargetPath: meta.TargetPath, Action: "refused"}, ErrExternalModOnRestore
	}
	bakData, err := os.ReadFile(backupPath)
	if err != nil {
		return HostActionResult{}, fmt.Errorf("read backup file %s: %w", backupPath, err)
	}
	mode := resolveBackupFileMode(backupPath)
	if _, err := writeModeWithDriftLock(driftLockWriteRequest{
		target: meta.TargetPath, existed: curExists, origBytes: curBytes,
		beforeSHA: curSHA, newBytes: bakData, mode: mode, hook: opts.BeforeWriteHook,
	}); err != nil {
		return HostActionResult{}, err
	}
	return HostActionResult{Host: "restore", TargetPath: meta.TargetPath, Action: "restored", BackupPath: backupPath}, nil
}

func readValidatedBackupMeta(repoRoot, backupPath string) (BackupMeta, error) {
	if err := validateProjectHookTarget(repoRoot, backupPath); err != nil {
		return BackupMeta{}, err
	}
	metaRaw, err := os.ReadFile(backupPath + ".meta.json")
	if err != nil {
		return BackupMeta{}, fmt.Errorf("read backup metadata %s.meta.json: %w", backupPath, err)
	}
	var meta BackupMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return BackupMeta{}, fmt.Errorf("parse backup metadata: %w", err)
	}
	if err := validateProjectHookTarget(repoRoot, meta.TargetPath); err != nil {
		return BackupMeta{}, err
	}
	return meta, nil
}

func resolveBackupFileMode(backupPath string) os.FileMode {
	if info, err := os.Stat(backupPath); err == nil {
		return info.Mode().Perm()
	}
	return 0o644
}

// 项目安装和还原只能写入项目内的实际路径；全局 hooksPath 由试点门禁另行授权。
func validateProjectHookTarget(root, target string) error {
	canonicalRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	full, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	for ancestor := full; ; {
		resolved, err := filepath.EvalSymlinks(ancestor)
		if err == nil {
			tail, err := filepath.Rel(ancestor, full)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(canonicalRoot, filepath.Join(resolved, tail))
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return fmt.Errorf("project hook target is outside project: %s: %w", target, ErrGlobalScopeBlocked)
			}
			return nil
		}
		if !os.IsNotExist(err) {
			return err
		}
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			return fmt.Errorf("cannot resolve project hook target %s", target)
		}
		ancestor = parent
	}
}
