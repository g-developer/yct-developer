package state

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/telemetry"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// LoadReadOnly reads existing authority without creating a directory or lock.
func (s *SessionStore) LoadReadOnly(host, contextID, repoRootHash string) (SessionStateV2, bool, error) {
	name := CollisionFreeSessionFilename(host, contextID, repoRootHash)
	return SessionStoreOps{Store: s}.load(name, host, contextID, repoRootHash)
}

// Clear removes the selected current state while retaining its stable lock.
func (s *SessionStore) Clear(ctx context.Context, host, contextID, repoRootHash string) error {
	return s.ClearContext(ctx, host, contextID, repoRootHash)
}

func (s *SessionStore) ClearContext(ctx context.Context, host, contextID, repoRootHash string) error {
	ops := SessionStoreOps{Store: s}
	name := CollisionFreeSessionFilename(host, contextID, repoRootHash)
	if err := ops.ProbeV3(name); err != nil {
		return err
	}
	return ops.withFileLock(ctx, name, func() error {
		_, found, err := ops.load(name, host, contextID, repoRootHash)
		if err != nil || !found {
			return err
		}
		path, paired, err := ops.removableSession(name)
		if err != nil {
			return err
		}
		if paired {
			return fmt.Errorf("cannot clear migrated session while its legacy source exists: %s", name)
		}
		if path == "" {
			return fmt.Errorf("cannot clear legacy session in %s mode: %s", SessionV3, name)
		}
		return os.Remove(path)
	})
}

// removableSession runs under the logical session lock. Removing a paired
// v3 file would make its legacy source authoritative again.
func (o SessionStoreOps) removableSession(name string) (path string, paired bool, err error) {
	s := o.Store
	v3 := SessionV3Path(s.StateRoot, name)
	hasV3, err := sessionFilePresent(v3)
	if err != nil {
		return "", false, err
	}
	if hasV3 && s.version != SessionV3 {
		return "", false, fmt.Errorf("%w: %s", ErrSessionVersionMismatch, v3)
	}
	legacy := filepath.Join(s.SessionsDir(), name)
	if s.version != SessionV3 {
		return legacy, false, nil
	}
	if !hasV3 {
		return "", false, nil
	}
	hasLegacy, err := sessionFilePresent(legacy)
	return v3, hasLegacy, err
}

// GCExpired removes expired state files in the selected version.
func (s *SessionStore) GCExpired(ctx context.Context, ttl time.Duration) (int, error) {
	return s.GCExpiredContext(ctx, ttl)
}

func collectExpiredCandidatesFromDir(dir, suffix string, cutoff time.Time, candidates map[string]struct{}) error {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, ent := range entries {
		if !strings.HasSuffix(ent.Name(), suffix) {
			continue
		}
		info, err := ent.Info()
		if err == nil && info.ModTime().Before(cutoff) {
			candidates[strings.TrimSuffix(ent.Name(), suffix)+".json"] = struct{}{}
		}
	}
	return nil
}

func (s *SessionStore) GCExpiredContext(ctx context.Context, ttl time.Duration) (int, error) {
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	ops := SessionStoreOps{Store: s}
	cutoff := time.Now().Add(-ttl)
	candidates, err := collectExpiredCandidates(s, cutoff)
	if err != nil {
		return 0, err
	}
	removed := 0
	var firstErr error
	for _, name := range slices.Sorted(maps.Keys(candidates)) {
		if err := ctx.Err(); err != nil {
			return removed, err
		}
		didRemove, gcErr := gcSingleExpiredCandidate(ctx, ops, name, cutoff)
		if didRemove {
			removed++
		}
		if gcErr != nil && firstErr == nil {
			firstErr = gcErr
		}
	}
	return removed, firstErr
}

func collectExpiredCandidates(s *SessionStore, cutoff time.Time) (map[string]struct{}, error) {
	candidates := make(map[string]struct{})
	type sessionDirectory struct{ dir, suffix string }
	dirs := []sessionDirectory{{SessionV3Dir(s.StateRoot), ".V3.json"}}
	if s.version != SessionV3 {
		dirs = append(dirs, sessionDirectory{s.SessionsDir(), ".json"})
	}
	for _, d := range dirs {
		if err := collectExpiredCandidatesFromDir(d.dir, d.suffix, cutoff, candidates); err != nil {
			return nil, err
		}
	}
	return candidates, nil
}

func gcSingleExpiredCandidate(ctx context.Context, ops SessionStoreOps, name string, cutoff time.Time) (bool, error) {
	removed := false
	err := ops.withFileLock(ctx, name, func() error {
		path, hasV3, ok, err := resolveExpiredCandidatePath(ops.Store, name, cutoff)
		if err != nil || !ok {
			return err
		}
		if _, paired, err := ops.removableSession(name); err != nil || paired {
			return err
		}
		st, err := readSessionForGC(path, hasV3)
		if err != nil {
			return err
		}
		if CollisionFreeSessionFilename(st.Host, st.ContextID, st.RepoRootHash) != name {
			return sessionStateError(path, errors.New("session identity does not match filename"))
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		removed = true
		return nil
	})
	return removed, err
}

func resolveExpiredCandidatePath(s *SessionStore, name string, cutoff time.Time) (string, bool, bool, error) {
	path := SessionV3Path(s.StateRoot, name)
	hasV3, err := sessionFilePresent(path)
	if err != nil {
		return "", false, false, err
	}
	if !hasV3 {
		if s.version == SessionV3 {
			return "", false, false, nil
		}
		path = filepath.Join(s.SessionsDir(), name)
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "", hasV3, false, nil
	}
	if err != nil || !info.ModTime().Before(cutoff) {
		return "", hasV3, false, err
	}
	return path, hasV3, true, nil
}

func readSessionForGC(path string, hasV3 bool) (SessionStateV2, error) {
	if hasV3 {
		return ReadSessionV3(path)
	}
	st, _, err := ReadLegacySession(path)
	return st, err
}

func AcquireFlockBounded(fd uintptr, timeout time.Duration, admitBy time.Time) error {
	deadline := time.Now().Add(timeout)
	strict := !admitBy.IsZero()
	if strict && admitBy.Before(deadline) {
		deadline = admitBy
	}
	// S3 的额外截止时间只限制争锁后的重试。
	for retry := false; ; retry = true {
		if strict && retry && !time.Now().Before(deadline) {
			return ErrLockTimeout
		}
		acquired, err := tryFlockOnce(fd, deadline, strict, retry)
		if err != nil || acquired {
			return err
		}
		remaining := time.Until(deadline)
		if remaining < 0 {
			return ErrLockTimeout
		}
		poll := 5 * time.Millisecond
		if strict {
			poll = min(poll, remaining)
		}
		time.Sleep(poll)
	}
}

func tryFlockOnce(fd uintptr, deadline time.Time, strict, retry bool) (bool, error) {
	err := syscall.Flock(int(fd), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		if strict && retry && !time.Now().Before(deadline) {
			if uErr := syscall.Flock(int(fd), syscall.LOCK_UN); uErr != nil {
				return false, errors.Join(ErrLockTimeout, uErr)
			}
			return false, ErrLockTimeout
		}
		return true, nil
	}
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return false, nil
	}
	return false, err
}

func ReadSessionFile(path string) (SessionStateV2, bool, error) {
	raw, err := readPersistedSession(path)
	if os.IsNotExist(err) {
		return SessionStateV2{}, false, nil
	}
	if err != nil {
		return SessionStateV2{}, false, err
	}
	st, err := decodeSessionState(raw)
	return st, err == nil, err
}

func decodeSessionState(raw []byte) (SessionStateV2, error) {
	var st SessionStateV2
	if err := telemetry.StrictJSONDecode(raw, &st); err != nil {
		return SessionStateV2{}, err
	}
	NormalizeSessionMaps(&st)
	st.ActiveScenes = slices.DeleteFunc(st.ActiveScenes, func(tag string) bool {
		switch tag {
		case "architecture.layering_and_boundaries", "refactoring.interface_segregation",
			"concurrency.subprocess_and_pipes", "deploy.container_limits_and_oom",
			"storage.zero_downtime_ddl", "observability.health_and_graceful_drain":
			return true
		}
		return false
	})
	return st, nil
}

func WriteSessionAtomic(ctx context.Context, path string, payload any) error {
	return WriteSessionAtomicContext(ctx, path, payload)
}

func WriteSessionAtomicContext(ctx context.Context, path string, payload any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmpName, err := writeTempSessionFile(dir, data)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return removeTempSessionFile(tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return removeTempSessionFile(tmpName, err)
	}
	return nil
}

func writeTempSessionFile(dir string, data []byte) (string, error) {
	tmp, err := os.CreateTemp(dir, ".sess-*.tmp")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	cleanup := func(cause error) error {
		if cErr := tmp.Close(); cErr != nil {
			cause = errors.Join(cause, cErr)
		}
		return removeTempSessionFile(tmpName, cause)
	}
	if err := tmp.Chmod(0o600); err != nil {
		return "", cleanup(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return "", cleanup(err)
	}
	if err := SyncSessionFile(tmp); err != nil {
		return "", cleanup(err)
	}
	if err := tmp.Close(); err != nil {
		return "", removeTempSessionFile(tmpName, err)
	}
	return tmpName, nil
}

func removeTempSessionFile(tmpName string, cause error) error {
	if rErr := os.Remove(tmpName); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
		return errors.Join(cause, rErr)
	}
	return cause
}
