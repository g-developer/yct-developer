package fsm

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestV3CommitFailurePreservesAuthority(t *testing.T) {
	ctx := context.Background()
	store, err := NewVersionedSessionStore(t.TempDir(), nil, SessionV3)
	if err != nil {
		t.Fatal(err)
	}
	host, id, hash := "claude", "v3-atomic", RepoRootHash(t.TempDir())
	legacy := store.SessionFilePath(host, id, hash)
	v3 := store.V3SessionFilePath(host, id, hash)
	old := NewDefaultSessionState(host, id, id, hash, "test-generation", RepoProfileV2{})
	old.TurnIndex = 3
	if err := writeSessionAtomic(ctx, legacy, old); err != nil {
		t.Fatal(err)
	}
	legacyBytes := sessionTestRead(t, legacy)

	// Occupy the destination after the locked read, reaching the real rename error.
	_, err = store.WithSessionLock(ctx, host, id, id, hash, nil, func(st *SessionStateV2) (bool, error) {
		st.TurnIndex = 4
		return true, os.MkdirAll(v3, 0700)
	})
	if !errors.Is(err, ErrSessionState) {
		t.Fatalf("rename failure: %v", err)
	}
	if err := os.Remove(v3); err != nil {
		t.Fatal(err)
	}

	_, err = store.WithSessionLock(ctx, host, id, id, hash, nil, func(st *SessionStateV2) (bool, error) {
		if st.TurnIndex != 3 {
			t.Fatalf("failed import changed authority: %+v", st)
		}
		st.TurnIndex++
		return true, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(v3)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("v3 permissions: %v %v", info, err)
	}
	v3Bytes := sessionTestRead(t, v3)

	interrupted, cancel := context.WithCancel(ctx)
	defer cancel()
	_, err = store.WithSessionLock(interrupted, host, id, id, hash, nil, func(st *SessionStateV2) (bool, error) {
		st.TurnIndex++
		cancel()
		return true, nil
	})
	if !errors.Is(err, ErrSessionState) {
		t.Fatalf("cancelled pre-rename commit: %v", err)
	}
	if !bytes.Equal(sessionTestRead(t, legacy), legacyBytes) || !bytes.Equal(sessionTestRead(t, v3), v3Bytes) {
		t.Fatal("failed commit changed a durable session")
	}
	entries, err := os.ReadDir(filepath.Dir(v3))
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(v3) {
		t.Fatalf("temporary file leaked: %v %v", entries, err)
	}
}

func TestV3ClearAndGCHoldStableLock(t *testing.T) {
	ctx := context.Background()
	store, err := NewVersionedSessionStore(t.TempDir(), nil, SessionV3)
	if err != nil {
		t.Fatal(err)
	}
	store.LockTimeout = 30 * time.Millisecond
	host, id, hash := "claude", "v3-cleanup", RepoRootHash(t.TempDir())
	write := func(st *SessionStateV2) (bool, error) {
		st.TurnIndex++
		return true, nil
	}
	if _, err := store.WithSessionLock(ctx, host, id, id, hash, nil, write); err != nil {
		t.Fatal(err)
	}
	path := store.V3SessionFilePath(host, id, hash)
	lockPath := store.LockFilePath(host, id, hash)
	lock, err := os.OpenFile(lockPath, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	age := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(path, age, age); err != nil {
		t.Fatal(err)
	}
	before := sessionTestRead(t, path)
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if err := store.Clear(ctx, host, id, hash); !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("clear crossed writer lock: %v", err)
	}
	if n, err := store.GCExpired(ctx, time.Hour); n != 0 || !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("GC crossed writer lock: %d %v", n, err)
	}
	if !bytes.Equal(sessionTestRead(t, path), before) {
		t.Fatal("cleanup changed locked authority")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}

	// A current commit replaces the expired candidate. GC must check the
	// current file, and a later clear must leave the lock inode in place.
	if _, err := store.WithSessionLock(ctx, host, id, id, hash, nil, write); err != nil {
		t.Fatal(err)
	}
	if n, err := store.GCExpired(ctx, time.Hour); n != 0 || err != nil {
		t.Fatalf("GC removed current state: %d %v", n, err)
	}
	if err := store.Clear(ctx, host, id, hash); err != nil {
		t.Fatal(err)
	}
	if _, found, err := store.LoadReadOnly(host, id, hash); found || err != nil {
		t.Fatalf("v3-only clear: %v %v", found, err)
	}
	initial, err := lock.Stat()
	if err != nil {
		t.Fatal(err)
	}
	current, err := os.Stat(lockPath)
	if err != nil || !os.SameFile(initial, current) {
		t.Fatalf("lock changed identity: %v %v", current, err)
	}
}

func sessionTestRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
