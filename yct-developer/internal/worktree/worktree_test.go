package worktree

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestGitHookPathsDistinguishMissingConfigAndErrors(t *testing.T) {
	root := isolatedRepo(t, "sha1")
	gitTest(t, root, "config", "--unset", "core.hooksPath")
	ctx := context.Background()
	got, err := ResolveGitHooksPath(ctx, root)
	if err != nil || got.Manager != HookManagerNative {
		t.Fatalf("absent core.hooksPath did not select native hooks: %+v, %v", got, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := ResolveGitHooksPath(canceled, root); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Git hook resolution returned %v", err)
	}
	if changed, err := EnsureGitInfoExclude(canceled, root, ".claude/settings.local.json"); changed || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Git exclude changed=%v, error=%v", changed, err)
	}
	writeTest(t, root, ".git/config", "[broken\n")
	if _, err := ResolveGitHooksPath(ctx, root); err == nil {
		t.Fatal("damaged Git configuration selected a hook path")
	}
	if changed, err := EnsureGitInfoExclude(ctx, root, ".claude/settings.local.json"); changed || err == nil {
		t.Fatalf("damaged Git configuration changed exclude=%v, error=%v", changed, err)
	}
	if _, err := os.Stat(filepath.Join(root, ".git", "info", "exclude")); !os.IsNotExist(err) {
		t.Fatalf("Git exclude created despite preflight failure: %v", err)
	}
}

func TestTreeClassificationTempCleanup(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if root, cleanup, err := TreeClassificationRoot(ctx, "", "", []string{"src/client.go"}); root != "" || cleanup != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled tree classification returned root=%q, cleanup=%t, error=%v", root, cleanup != nil, err)
	}
	if _, _, err := TreeClassificationRoot(context.Background(), "", "", []string{"src/client.go", "../outside"}); err == nil {
		t.Fatal("invalid tree member accepted")
	}
	root, cleanup, err := TreeClassificationRoot(context.Background(), "", "", []string{"src/client.go"})
	if err != nil {
		t.Fatal(err)
	}
	cleanup()
	cleanup()
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("classification root remains after cleanup: %v", err)
	}
	entries, err := os.ReadDir(tmp)
	if err != nil || len(entries) != 0 {
		t.Fatalf("classification temporary directory leaked: %v, %v", entries, err)
	}
}

func isolatedRepo(t *testing.T, format string) string {
	t.Helper()
	root := initIsolatedRepo(t, format)
	writeTest(t, root, "client.go", "package sample\n")
	writeTest(t, root, ".gitignore", "ignored/\n")
	gitTest(t, root, "add", "--", ".")
	gitTest(t, root, "commit", "--quiet", "-m", "Initial fixture")
	return root
}

func initIsolatedRepo(t *testing.T, format string) string {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_SYSTEM", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	root := t.TempDir()
	gitTest(t, root, "init", "--quiet", "--template=", "--object-format="+format)
	gitTest(t, root, "config", "user.name", "Runtime Test")
	gitTest(t, root, "config", "user.email", "runtime@example.invalid")
	gitTest(t, root, "config", "core.hooksPath", t.TempDir())
	gitTest(t, root, "config", "commit.gpgsign", "false")
	return root
}

func gitTest(t *testing.T, root string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

func writeTest(t *testing.T, root, rel, text string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func treeTest(t *testing.T, root string) string {
	t.Helper()
	sha, err := ComputeWorktreeTreeSHA(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	return sha
}

func TestListWorktreeChangesPreservesIndex(t *testing.T) {
	t.Setenv("GIT_OPTIONAL_LOCKS", "1")
	root := isolatedRepo(t, "sha1")
	trackedPath := filepath.Join(root, "client.go")
	info, err := os.Stat(trackedPath)
	if err != nil {
		t.Fatal(err)
	}
	stamp := info.ModTime().Add(-time.Hour)
	if err := os.Chtimes(trackedPath, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(root, ".git", "index")
	before, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	writeTest(t, root, "untracked.go", "package sample\n")
	changes, truncated, err := ListWorktreeChanges(context.Background(), root, 50, time.Second)
	if err != nil || truncated {
		t.Fatalf("status failed: truncated=%v err=%v", truncated, err)
	}
	if len(changes) != 1 || changes[0].Status != "??" || changes[0].Path != "untracked.go" || changes[0].OldPath != "" {
		t.Fatalf("unexpected changes: %+v", changes)
	}
	after, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("ListWorktreeChanges refreshed the real index: index bytes changed")
	}
	if _, err := os.Stat(indexPath + ".lock"); !os.IsNotExist(err) {
		t.Errorf("index lock remains or cannot be checked: %v", err)
	}
	gitTest(t, root, "status", "--porcelain=v1", "--untracked-files=all")
	refreshed, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before, refreshed) {
		t.Fatal("fixture did not cause ordinary git status to refresh the index")
	}
	t.Log("ordinary git status refreshed the real index: index bytes changed")
}

func snapshotWorktreeIndex(t *testing.T, indexPath string) (string, uint64) {
	t.Helper()
	raw, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("expected *syscall.Stat_t for %s", indexPath)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), st.Ino
}

func TestListStagedFilesPreservesRealIndex(t *testing.T) {
	t.Setenv("GIT_OPTIONAL_LOCKS", "1")
	root := isolatedRepo(t, "sha1")

	writeTest(t, root, "staged.go", "package sample\nfunc Staged() {}\n")
	gitTest(t, root, "add", "--", "staged.go")
	// Add an unstaged modification and stale stat cache on committed client.go.
	writeTest(t, root, "staged.go", "package sample\nfunc Staged() { _ = 1 }\n")
	trackedPath := filepath.Join(root, "client.go")
	info, err := os.Stat(trackedPath)
	if err != nil {
		t.Fatal(err)
	}
	future := info.ModTime().Add(10 * time.Second)
	if err := os.Chtimes(trackedPath, future, future); err != nil {
		t.Fatal(err)
	}

	indexPath := filepath.Join(root, ".git", "index")
	beforeSHA, beforeIno := snapshotWorktreeIndex(t, indexPath)

	files, err := ListStagedFiles(context.Background(), root)
	if err != nil {
		t.Fatalf("ListStagedFiles failed: %v", err)
	}
	if !reflect.DeepEqual(files, []string{"staged.go"}) {
		t.Fatalf("ListStagedFiles=%v want [staged.go]", files)
	}
	afterSHA, afterIno := snapshotWorktreeIndex(t, indexPath)
	if afterSHA != beforeSHA || afterIno != beforeIno {
		t.Fatalf("ListStagedFiles mutated real .git/index: before=(%s,%d) after=(%s,%d)",
			beforeSHA, beforeIno, afterSHA, afterIno)
	}
	if _, err := os.Stat(indexPath + ".lock"); !os.IsNotExist(err) {
		t.Fatalf("ListStagedFiles left .git/index.lock: %v", err)
	}

	// Control check: ordinary git status refreshes stale index under GIT_OPTIONAL_LOCKS=1.
	gitTest(t, root, "status", "--porcelain")
	ctrlSHA, ctrlIno := snapshotWorktreeIndex(t, indexPath)
	if ctrlSHA == beforeSHA || ctrlIno == beforeIno {
		t.Fatalf("control group failed: ordinary git status did not refresh stale index (before=(%s,%d) after=(%s,%d))",
			beforeSHA, beforeIno, ctrlSHA, ctrlIno)
	}
}

func TestComputeStagedTreeSHASelectedIndex(t *testing.T) {
	t.Setenv("GIT_OPTIONAL_LOCKS", "1")
	root := isolatedRepo(t, "sha1")
	writeTest(t, root, "staged.go", "package sample\n")
	gitTest(t, root, "add", "--", "staged.go")
	ctx := context.Background()
	real := filepath.Join(root, ".git", "index")
	realSHA, realIno := snapshotWorktreeIndex(t, real)
	headTree := gitTest(t, root, "rev-parse", "HEAD^{tree}")
	altRel := filepath.Join(".git", "alternate index ")
	alt := filepath.Join(root, altRel)
	t.Setenv("GIT_INDEX_FILE", altRel)
	gitTest(t, root, "read-tree", "HEAD")
	altSHA, altIno := snapshotWorktreeIndex(t, alt)
	altInfo, err := os.Stat(alt)
	if err != nil {
		t.Fatal(err)
	}
	for _, selector := range []string{altRel, alt} {
		t.Setenv("GIT_INDEX_FILE", selector)
		got, err := ComputeStagedTreeSHA(ctx, root)
		if err != nil || got != headTree {
			t.Fatalf("selected index %q: tree=%q want=%q err=%v", selector, got, headTree, err)
		}
		sha, ino := snapshotWorktreeIndex(t, alt)
		info, err := os.Stat(alt)
		if err != nil || sha != altSHA || ino != altIno || !info.ModTime().Equal(altInfo.ModTime()) {
			t.Fatalf("selected index %q changed: SHA=%s inode=%d stat=%v err=%v", selector, sha, ino, info, err)
		}
	}

	missing := filepath.Join(root, ".git", "missing-index")
	t.Setenv("GIT_INDEX_FILE", missing)
	emptyTree := gitTest(t, root, "mktree")
	if got, err := ComputeStagedTreeSHA(ctx, root); err != nil || got != emptyTree {
		t.Fatalf("missing source index: tree=%q want=%q err=%v", got, emptyTree, err)
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatalf("missing source index was created or could not be checked: %v", err)
	}

	t.Setenv("GIT_INDEX_FILE", filepath.Join(root, ".git"))
	if got, err := ComputeStagedTreeSHA(ctx, root); err == nil || got != "" {
		t.Fatalf("directory source index must fail: tree=%q err=%v", got, err)
	}
	if sha, ino := snapshotWorktreeIndex(t, real); sha != realSHA || ino != realIno {
		t.Fatalf("default index changed under alternate selector: SHA=%s inode=%d", sha, ino)
	}
	for _, index := range []string{real, alt, missing} {
		if _, err := os.Lstat(index + ".lock"); !os.IsNotExist(err) {
			t.Fatalf("index lock remains or could not be checked: %s: %v", index, err)
		}
	}
}

func TestWorktreeSubjects(t *testing.T) {
	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			root := isolatedRepo(t, format)
			base := treeTest(t, root)
			staged := gitTest(t, root, "write-tree")
			wantLen := 40
			if format == "sha256" {
				wantLen = 64
			}
			if len(base) != wantLen || !GitTreeShaRe.MatchString(base) {
				t.Fatalf("invalid %s tree %s", format, base)
			}
			writeTest(t, root, "client.go", "package sample\nfunc edited() {}\n")
			changed := treeTest(t, root)
			if changed == base || gitTest(t, root, "write-tree") != staged {
				t.Fatal("unstaged edit missed or real index changed")
			}
			writeTest(t, root, "new.go", "package sample\n")
			untracked := treeTest(t, root)
			if untracked == changed {
				t.Fatal("untracked source missed")
			}
			writeTest(t, root, "ignored/cache.go", "package ignored\n")
			if treeTest(t, root) != untracked {
				t.Fatal("gitignored file changed worktree identity")
			}
			blob, err := ReadStagedFile(context.Background(), root, "client.go")
			if err != nil || string(blob) != "package sample\n" {
				t.Fatalf("staged read leaked worktree: %s %v", blob, err)
			}
			committed, err := CommittedTreeSHA(context.Background(), root)
			if err != nil || committed != base {
				t.Fatalf("commit leaked worktree: %s %v", committed, err)
			}
		})
	}
}

func TestLinkedWorktreeIndexIsolation(t *testing.T) {
	root := isolatedRepo(t, "sha1")
	linked := filepath.Join(t.TempDir(), "linked")
	gitTest(t, root, "worktree", "add", "--quiet", "--detach", linked)
	before := gitTest(t, root, "write-tree")
	writeTest(t, linked, "client.go", "package sample\nfunc linkedOnly() {}\n")
	if treeTest(t, linked) == treeTest(t, root) {
		t.Fatal("linked worktree edit lost identity")
	}
	if gitTest(t, root, "write-tree") != before || gitTest(t, linked, "write-tree") != before {
		t.Fatal("temporary index escaped into a real worktree index")
	}
}
