package fsm

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
)

func TestS3AdmissionUsesOnlyLocalV3PostToolUse(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	repo := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.go")
	for _, file := range []string{filepath.Join(repo, "local.go"), outside} {
		if err := os.WriteFile(file, []byte("package sample\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(repo, "alias.go")); err != nil {
		t.Fatal(err)
	}
	ctx := WithS3CLIStart(context.Background(), time.Now().Add(-time.Second))
	post := eventbus.EnvelopeV2{
		Host: eventbus.HostClaude, RawEvent: "PostToolUse", FSMTrigger: eventbus.StateS3CodingInFlight,
		SessionID: "admission", ContextID: "admission",
		TouchedFiles: []string{"local.go", filepath.Join(repo, "local.go"), outside, "../outside.go", "alias.go", "host:remote.go", ".git/config"},
	}
	v3, err := NewEngine(EngineOptions{RepoRoot: repo, StateRoot: t.TempDir(), SessionVersion: SessionV3,
		SnapshotPath: filepath.Join(repo, "missing-snapshot.json")})
	if err != nil {
		t.Fatal(err)
	}
	got, err := v3.ProcessEnvelope(ctx, post)
	if d := got.S3Diagnostic; err != nil || len(got.StdoutJSON) == 0 || d == nil ||
		d.FlockWaitMS == nil || d.SessionLoadMS == nil || d.S3AnalysisMS == nil || d.SessionCommitMS == nil {
		t.Fatalf("free lock did not complete S3 after the retry cutoff: %+v %v", got, err)
	}
	hash := v3.RepoHash()
	if st, exists, err := v3.store.LoadReadOnly(post.Host, post.ContextID, hash); err != nil ||
		!exists || st.CurrentState != eventbus.StateS3CodingInFlight {
		t.Fatalf("free lock did not persist S3: exists=%t state=%s err=%v", exists, st.CurrentState, err)
	}
	t.Run("contended", func(t *testing.T) {
		path := v3.store.V3SessionFilePath(post.Host, post.ContextID, hash)
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lock, err := os.OpenFile(v3.store.LockFilePath(post.Host, post.ContextID, hash), os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		got, err := v3.ProcessEnvelope(ctx, post)
		if !errors.Is(err, ErrLockTimeout) || !errors.Is(err, ErrSessionState) || len(got.StdoutJSON) != 0 {
			t.Fatalf("contended lock passed the retry cutoff: %+v %v", got, err)
		}
		if !slices.Equal(got.Envelope.TouchedFiles, post.TouchedFiles) {
			t.Fatalf("lock timeout changed wire paths: got %v want %v", got.Envelope.TouchedFiles, post.TouchedFiles)
		}
		if d := got.S3Diagnostic; d == nil || d.SnapshotStatus != "unavailable" ||
			!slices.Equal(d.Paths, []string{"local.go"}) || d.FlockWaitMS == nil ||
			d.SessionLoadMS != nil || d.SessionCommitMS != nil {
			t.Fatalf("unexpected diagnostic: %+v", d)
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(after, before) {
			t.Fatalf("contended lock changed the session: %v", err)
		}
	})
	for _, kind := range []string{"remote", "stop", "pretool", "legacy"} {
		t.Run(kind, func(t *testing.T) {
			e := v3
			env := post
			switch kind {
			case "remote":
				env.Host, env.ToolTargetIsRemote = eventbus.HostCodex, true
			case "stop":
				env.RawEvent, env.FSMTrigger, env.StopLoopGuard = "Stop", eventbus.StateS5PreDeliveryStop, true
			case "pretool":
				env.RawEvent, env.FSMTrigger, env.TouchedFiles = "PreToolUse", eventbus.StateS2ContractTouched, nil
			case "legacy":
				var err error
				e, err = NewEngine(EngineOptions{RepoRoot: repo, StateRoot: t.TempDir(), SessionVersion: SessionExpand})
				if err != nil {
					t.Fatal(err)
				}
				env.TouchedFiles = []string{"local.go"}
			}
			got, err := e.ProcessEnvelope(ctx, env)
			if err != nil || got.S3Diagnostic != nil || len(got.StdoutJSON) == 0 {
				t.Fatalf("S3 admission escaped its selector: %+v %v", got, err)
			}
		})
	}
}

func TestS3StoreAdmissionDoesNotCancelCommit(t *testing.T) {
	s, err := NewVersionedSessionStore(t.TempDir(), nil, SessionV3)
	if err != nil {
		t.Fatal(err)
	}
	hash := RepoRootHash(t.TempDir())
	d := &S3Diagnostic{}
	cutoff := time.Now().Add(500 * time.Millisecond)
	ctx := context.WithValue(context.Background(), s3SessionLockKey{}, s3SessionLock{admitBy: cutoff, timing: d})
	const host, id = "claude", "commit-after-admission"
	_, err = s.WithSessionLock(ctx, host, id, id, hash, nil, func(st *SessionStateV2) (bool, error) {
		time.Sleep(time.Until(cutoff) + time.Millisecond)
		st.TurnIndex = 1
		return true, nil
	})
	if err != nil || d.SessionCommitMS == nil {
		t.Fatalf("admitted mutation failed after admission expired: %+v %v", d, err)
	}
	st, exists, err := s.LoadReadOnly(host, id, hash)
	if err != nil || !exists || st.TurnIndex != 1 {
		t.Fatalf("missing committed state: exists=%t turn=%d err=%v", exists, st.TurnIndex, err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = s.WithSessionLock(cancelled, host, id, id, hash, nil, func(*SessionStateV2) (bool, error) {
		t.Fatal("cancelled caller ran the mutator")
		return false, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("free lock did not preserve caller cancellation: %v", err)
	}

	lock, err := os.OpenFile(s.LockFilePath(host, id, hash), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	caller, cancelDeadline := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancelDeadline()
	// The caller's earlier deadline must win over the admission ceiling.
	ctx = context.WithValue(caller, s3SessionLockKey{}, s3SessionLock{admitBy: time.Now().Add(5 * time.Second), timing: &S3Diagnostic{}})
	start := time.Now()
	_, err = s.WithSessionLock(ctx, host, id, id, hash, nil, func(*SessionStateV2) (bool, error) {
		t.Fatal("contended lock ran the mutator")
		return false, nil
	})
	if !errors.Is(err, ErrLockTimeout) || time.Since(start) >= DefaultFlockTimeout {
		t.Fatalf("caller deadline did not bound flock: %v after %v", err, time.Since(start))
	}
}

func TestS3TopologySkipsOnlyExplicitNonGoTouchedFiles(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	repo := t.TempDir()
	for name, content := range map[string]string{
		"config.yaml": "enabled: true\n",
		"handler.go":  "package sample\nfunc Handler() {}\n",
	} {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	tool := "Edit"
	run := func(t *testing.T, name string, files []string, scan bool) *S3Diagnostic {
		t.Helper()
		engine, err := NewEngine(EngineOptions{
			RepoRoot: repo, StateRoot: t.TempDir(), SnapshotPath: filepath.Join(repo, "missing-snapshot.json"),
			TopologyPath: filepath.Join(repo, "missing-topology.json"), SessionVersion: SessionV3,
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := engine.ProcessEnvelope(context.Background(), eventbus.EnvelopeV2{
			Host: eventbus.HostClaude, RawEvent: "PostToolUse", FSMTrigger: eventbus.StateS3CodingInFlight,
			SessionID: name, ContextID: name, CWD: repo, ToolName: &tool,
			TouchedFiles: files, NeedsWorktreeScan: scan,
		})
		if err != nil || got.S3Diagnostic == nil || len(got.StdoutJSON) == 0 {
			t.Fatalf("S3 did not complete: result=%+v err=%v", got, err)
		}
		return got.S3Diagnostic
	}

	t.Run("config skips missing topology", func(t *testing.T) {
		d := run(t, "config", []string{"config.yaml"}, false)
		if d.GoVerificationMS != nil || d.AnalysisState != "" || d.Stage != "" {
			t.Fatalf("non-Go edit should skip topology validation: %+v", d)
		}
	})
	t.Run("Go edit keeps old validation", func(t *testing.T) {
		d := run(t, "go", []string{"handler.go"}, false)
		if d.GoVerificationMS == nil || d.AnalysisState != "analysis_degraded" || d.Stage == "" {
			t.Fatalf("Go edit should preserve topology degradation: %+v", d)
		}
	})
	t.Run("worktree scan keeps old validation", func(t *testing.T) {
		d := run(t, "scan", []string{"config.yaml"}, true)
		if d.GoVerificationMS == nil || d.AnalysisState != "analysis_degraded" || d.Stage == "" {
			t.Fatalf("worktree scan should preserve topology validation: %+v", d)
		}
	})
	t.Run("empty touched files keep old validation", func(t *testing.T) {
		d := run(t, "empty", nil, false)
		if d.GoVerificationMS == nil || d.AnalysisState != "analysis_degraded" || d.Stage == "" {
			t.Fatalf("empty touched files should preserve topology validation: %+v", d)
		}
	})
	for _, file := range []string{"go.mod", "go.sum", "unknown", "file.unknown"} {
		t.Run(file+" keeps old validation", func(t *testing.T) {
			d := run(t, file, []string{file}, false)
			if d.GoVerificationMS == nil || d.AnalysisState != "analysis_degraded" || d.Stage == "" {
				t.Fatalf("%s should preserve topology validation: %+v", file, d)
			}
		})
	}
	t.Run("GOFLAGS overlay keeps old validation", func(t *testing.T) {
		t.Setenv("GOFLAGS", "-overlay=missing.overlay.json")
		d := run(t, "overlay", []string{"config.yaml"}, false)
		if d.GoVerificationMS == nil || d.AnalysisState != "analysis_degraded" || d.Stage == "" {
			t.Fatalf("GOFLAGS overlay should preserve topology validation: %+v", d)
		}
	})
}
