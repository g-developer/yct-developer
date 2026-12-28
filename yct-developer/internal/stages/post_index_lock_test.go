package stages

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/yctca"
)

func snapshotStageGitIndex(t *testing.T, indexPath string) (string, uint64) {
	t.Helper()
	raw, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatalf("read index %s: %v", indexPath, err)
	}
	info, err := os.Stat(indexPath)
	if err != nil {
		t.Fatalf("stat index %s: %v", indexPath, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("expected *syscall.Stat_t for %s", indexPath)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), st.Ino
}

func TestRunPostPreservesRealIndexOnStaleStatCache(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_SYSTEM", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_OPTIONAL_LOCKS", "1")
	t.Setenv("YCT_DEV_STATE_DIR", t.TempDir())

	repo := initTempGitRepo(t, map[string]string{
		"go.mod":               "module example.com/postnolock\n\ngo 1.24\n",
		".yct-dev/policy.yaml": "mode: balanced\nretrieval:\n  qdrant_url: http://127.0.0.1:1\n",
		"internal/svc/a.go":    "package svc\n\nfunc A() int { return 1 }\n",
		"internal/svc/b.go":    "package svc\n\nfunc B() int { return 1 }\n",
	})

	// Modify b.go, add untracked c.go, and make a.go stat cache stale (+10s).
	if err := os.WriteFile(filepath.Join(repo, "internal/svc/b.go"), []byte("package svc\n\nfunc B() int { return 2 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "internal/svc/c.go"), []byte("package svc\n\nfunc C() int { return 3 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	aPath := filepath.Join(repo, "internal/svc/a.go")
	aInfo, err := os.Stat(aPath)
	if err != nil {
		t.Fatal(err)
	}
	future := aInfo.ModTime().Add(10 * time.Second)
	if err := os.Chtimes(aPath, future, future); err != nil {
		t.Fatal(err)
	}

	indexPath := filepath.Join(repo, ".git", "index")
	lockPath := indexPath + ".lock"
	beforeSHA, beforeIno := snapshotStageGitIndex(t, indexPath)

	ret := retrieval.NewEngine()
	ret.HTTPClient = nil

	for _, tc := range []struct {
		name     string
		auditAll bool
	}{
		{name: "post_diff", auditAll: false},
		{name: "post_audit", auditAll: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := RunPostFlight(context.Background(), repo, PostOptions{
				AuditAll: tc.auditAll,
				SkipExec: true,
				ReadOnly: true,
			}, yctca.NewClient(), ret)
			if err != nil {
				t.Fatalf("RunPostFlight(audit=%v) error: %v", tc.auditAll, err)
			}
			if chk, ok := rep.Checks["git_scope"]; !ok || chk.Status != "pass" {
				t.Fatalf("expected git_scope pass, got ok=%v chk=%+v", ok, chk)
			}
			afterSHA, afterIno := snapshotStageGitIndex(t, indexPath)
			if afterSHA != beforeSHA || afterIno != beforeIno {
				t.Fatalf("RunPostFlight(audit=%v) mutated .git/index: before=(%s,%d) after=(%s,%d)",
					tc.auditAll, beforeSHA, beforeIno, afterSHA, afterIno)
			}
			if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
				t.Fatalf("RunPostFlight(audit=%v) left .git/index.lock (err=%v)", tc.auditAll, err)
			}
		})
	}

	// Control check: ordinary git status under GIT_OPTIONAL_LOCKS=1 must rewrite the stale index.
	cmd := exec.Command("git", "-C", repo, "status", "--porcelain")
	cmd.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("control git status failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	ctrlSHA, ctrlIno := snapshotStageGitIndex(t, indexPath)
	if ctrlSHA == beforeSHA || ctrlIno == beforeIno {
		t.Fatalf("control group failed: ordinary git status did not refresh stale index (before=(%s,%d) after=(%s,%d))",
			beforeSHA, beforeIno, ctrlSHA, ctrlIno)
	}
}
