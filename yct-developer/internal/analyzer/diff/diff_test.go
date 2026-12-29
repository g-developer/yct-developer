package diff

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

type indexFingerprint struct {
	sha256 string
	inode  uint64
}

func snapshotIndexFingerprint(t *testing.T, path string) indexFingerprint {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read index %s: %v", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat index %s: %v", path, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("expected *syscall.Stat_t for %s", path)
	}
	sum := sha256.Sum256(raw)
	return indexFingerprint{
		sha256: hex.EncodeToString(sum[:]),
		inode:  st.Ino,
	}
}

func assertNoIndexLock(t *testing.T, indexPath string) {
	t.Helper()
	lockPath := indexPath + ".lock"
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("unexpected lock file %s (err=%v)", lockPath, err)
	}
}

func runGitFixture(t *testing.T, dir string, extraEnv []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v (%s)", args, err, strings.TrimSpace(string(out)))
	}
	return string(out)
}

func writeFixtureFile(t *testing.T, root, rel, content string) string {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return full
}

func setupIsolatedGitEnv(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_SYSTEM", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_OPTIONAL_LOCKS", "1")
}

func makeStaleStatDiffRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	runGitFixture(t, repo, nil, "init", "--quiet", "--template=")
	runGitFixture(t, repo, nil, "config", "user.name", "Diff Nolock Test")
	runGitFixture(t, repo, nil, "config", "user.email", "diff-nolock@example.invalid")
	runGitFixture(t, repo, nil, "config", "core.hooksPath", t.TempDir())
	runGitFixture(t, repo, nil, "config", "commit.gpgsign", "false")

	writeFixtureFile(t, repo, "go.mod", "module example.com/diffnolock\n\ngo 1.24\n")
	aPath := writeFixtureFile(t, repo, "a.go", "package diffnolock\n\nfunc A() int { return 1 }\n")
	writeFixtureFile(t, repo, "b.go", "package diffnolock\n\nfunc B() int {\n\treturn 1\n}\n")
	writeFixtureFile(t, repo, "staged.go", "package diffnolock\n\nfunc S() int { return 1 }\n")
	runGitFixture(t, repo, nil, "add", ".")
	runGitFixture(t, repo, nil, "commit", "--quiet", "-m", "initial")

	// Stage a change to staged.go, edit b.go in worktree, add untracked c.go, and stale-touch a.go.
	writeFixtureFile(t, repo, "staged.go", "package diffnolock\n\nfunc S() int { return 2 }\n")
	runGitFixture(t, repo, nil, "add", "staged.go")
	writeFixtureFile(t, repo, "b.go", "package diffnolock\n\nfunc B() int {\n\treturn 2\n}\n")
	writeFixtureFile(t, repo, "c.go", "package diffnolock\n\nfunc C() int { return 3 }\n")

	info, err := os.Stat(aPath)
	if err != nil {
		t.Fatal(err)
	}
	future := info.ModTime().Add(10 * time.Second)
	if err := os.Chtimes(aPath, future, future); err != nil {
		t.Fatal(err)
	}
	return repo
}

func TestDiffLinesDistinguishInitialSnapshotFromBrokenHEAD(t *testing.T) {
	setupIsolatedGitEnv(t)
	repo := t.TempDir()
	runGitFixture(t, repo, nil, "init", "-q", "-b", "main", "--template=")
	const file = "initial.go"
	writeFixtureFile(t, repo, file, "package initial\n\nvar Count = 1\n")
	runGitFixture(t, repo, nil, "add", file)
	writeFixtureFile(t, repo, file, "package initial\n\nvar Count = 2\nvar Name = \"sample\"\n")
	ctx := t.Context()
	workspace := CollectChangedWorkspace(ctx, repo, "")
	lines, deleted, err := CollectDiffLineChanges(ctx, repo, "")
	if err != nil || workspace.GitError != "" || workspace.HeadCommit != "" || workspace.BaseCommit != "" ||
		!reflect.DeepEqual(workspace.ChangedFiles, []string{file}) || len(deleted) != 0 ||
		!reflect.DeepEqual(lines[file], map[int]bool{1: true, 2: true, 3: true, 4: true}) {
		t.Fatalf("initial snapshot: workspace=%+v lines=%v deleted=%v err=%v", workspace, lines, deleted, err)
	}
	if _, _, err := CollectDiffLineChanges(ctx, repo, "missing-base"); err == nil {
		t.Fatal("an explicit missing base is not an initial snapshot")
	}
	writeFixtureFile(t, repo, ".git/refs/heads/main", "invalid-reference\n")
	if workspace = CollectChangedWorkspace(ctx, repo, ""); workspace.GitError == "" || len(workspace.ChangedFiles) != 0 {
		t.Fatalf("an unreadable HEAD is not an initial snapshot: %+v", workspace)
	}
	if lines, _, err = CollectDiffLineChanges(ctx, repo, ""); err == nil || len(lines) != 0 {
		t.Fatalf("broken HEAD: lines=%v err=%v", lines, err)
	}
}

func TestDiffLinesKeepGitPathIdentityAndHunkBoundaries(t *testing.T) {
	setupIsolatedGitEnv(t)
	repo := makeStaleStatDiffRepo(t)
	// The space and tab exercise both an unquoted separator and Git's C quoting.
	const plain = "plain name "
	const quoted = "文档\t名.txt"
	for _, path := range []string{plain, quoted} {
		writeFixtureFile(t, repo, path, "old\nkeep\nkeep\nold\n")
	}
	runGitFixture(t, repo, nil, "add", "--", plain, quoted)
	runGitFixture(t, repo, nil, "commit", "-qm", "add evidence fixtures")
	runGitFixture(t, repo, nil, "config", "diff.noprefix", "true")
	runGitFixture(t, repo, nil, "config", "diff.interHunkContext", "5")
	for _, path := range []string{plain, quoted} {
		writeFixtureFile(t, repo, path, "++ b/not-a-header.txt\nkeep\nkeep\n")
	}
	lines, deleted, err := CollectDiffLineChanges(t.Context(), repo, "HEAD")
	for _, path := range []string{plain, quoted} {
		if err != nil || !reflect.DeepEqual(lines[path], map[int]bool{1: true}) || !reflect.DeepEqual(deleted[path], map[int]bool{3: true}) {
			t.Errorf("%q: lines=%v deleted=%v err=%v", path, lines[path], deleted[path], err)
		}
	}
	if _, found := lines["not-a-header.txt"]; found {
		t.Errorf("hunk content was parsed as a file header: %v", lines)
	}
}

func TestCollectChangedWorkspaceAndDiffLinesPreserveRealIndex(t *testing.T) {
	setupIsolatedGitEnv(t)
	ctx := context.Background()

	t.Run("control_ordinary_git_status_refreshes_index", func(t *testing.T) {
		repo := makeStaleStatDiffRepo(t)
		indexPath := filepath.Join(repo, ".git", "index")
		before := snapshotIndexFingerprint(t, indexPath)

		runGitFixture(t, repo, []string{"GIT_OPTIONAL_LOCKS=1"}, "status", "--porcelain")

		after := snapshotIndexFingerprint(t, indexPath)
		if after.sha256 == before.sha256 || after.inode == before.inode {
			t.Fatalf("control group failed: ordinary git status did not rewrite .git/index (before=%+v after=%+v)", before, after)
		}
	})

	t.Run("collect_workspace_and_diff_lines_preserve_real_index", func(t *testing.T) {
		repo := makeStaleStatDiffRepo(t)
		indexPath := filepath.Join(repo, ".git", "index")
		before := snapshotIndexFingerprint(t, indexPath)

		wantFiles := []string{"b.go", "c.go", "staged.go"}
		cwHead := CollectChangedWorkspace(ctx, repo, "HEAD")
		if cwHead.GitError != "" || !cwHead.IsGitRepo {
			t.Fatalf("CollectChangedWorkspace(HEAD) failed: %+v", cwHead)
		}
		if !reflect.DeepEqual(cwHead.ChangedFiles, wantFiles) {
			t.Fatalf("CollectChangedWorkspace(HEAD) ChangedFiles=%v want %v", cwHead.ChangedFiles, wantFiles)
		}

		cwDefault := CollectChangedWorkspace(ctx, repo, "")
		if cwDefault.GitError != "" || !cwDefault.IsGitRepo {
			t.Fatalf("CollectChangedWorkspace('') failed: %+v", cwDefault)
		}
		if !reflect.DeepEqual(cwDefault.ChangedFiles, wantFiles) {
			t.Fatalf("CollectChangedWorkspace('') ChangedFiles=%v want %v", cwDefault.ChangedFiles, wantFiles)
		}

		diffLines := CollectDiffChangedLines(ctx, repo, "HEAD")
		if _, reportedA := diffLines["a.go"]; reportedA {
			t.Fatalf("stale-stat unchanged file a.go must not appear in diff lines: %+v", diffLines)
		}
		if !diffLines["b.go"][4] || len(diffLines["b.go"]) != 1 {
			t.Fatalf("unexpected diff lines for b.go: %+v", diffLines["b.go"])
		}
		if !diffLines["staged.go"][3] || len(diffLines["staged.go"]) != 1 {
			t.Fatalf("unexpected diff lines for staged.go: %+v", diffLines["staged.go"])
		}

		after := snapshotIndexFingerprint(t, indexPath)
		if after != before {
			t.Fatalf("real .git/index mutated: before=%+v after=%+v", before, after)
		}
		assertNoIndexLock(t, indexPath)
	})

	t.Run("fresh_git_init_without_index", func(t *testing.T) {
		repo := t.TempDir()
		runGitFixture(t, repo, nil, "init", "--quiet", "--template=")
		writeFixtureFile(t, repo, "untracked.go", "package fresh\n")
		indexPath := filepath.Join(repo, ".git", "index")
		if _, err := os.Stat(indexPath); !os.IsNotExist(err) {
			t.Fatalf("expected no .git/index in fresh repo, err=%v", err)
		}

		cw := CollectChangedWorkspace(ctx, repo, "")
		if !cw.IsGitRepo || cw.GitError != "" {
			t.Fatalf("fresh CollectChangedWorkspace failed: %+v", cw)
		}
		if !reflect.DeepEqual(cw.ChangedFiles, []string{"untracked.go"}) {
			t.Fatalf("fresh ChangedFiles=%v want [untracked.go]", cw.ChangedFiles)
		}
		if lines := CollectDiffChangedLines(ctx, repo, ""); len(lines) != 0 {
			t.Fatalf("fresh CollectDiffChangedLines expected empty, got %+v", lines)
		}
		if _, err := os.Stat(indexPath); !os.IsNotExist(err) {
			t.Fatalf("fresh repo must not create .git/index, err=%v", err)
		}
		assertNoIndexLock(t, indexPath)
	})

	t.Run("custom_git_index_file_respected_and_preserved", func(t *testing.T) {
		repo := makeStaleStatDiffRepo(t)
		realIndex := filepath.Join(repo, ".git", "index")
		customIndex := filepath.Join(t.TempDir(), "custom.index")
		raw, err := os.ReadFile(realIndex)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(customIndex, raw, 0600); err != nil {
			t.Fatalf("seed custom index: %v", err)
		}
		writeFixtureFile(t, repo, "custom_staged.go", "package diffnolock\n\nfunc Custom() int { return 9 }\n")
		runGitFixture(t, repo, []string{"GIT_INDEX_FILE=" + customIndex}, "add", "custom_staged.go")

		// Re-stale a.go so both realIndex and customIndex have stale stat entries for a.go.
		aPath := filepath.Join(repo, "a.go")
		info, err := os.Stat(aPath)
		if err != nil {
			t.Fatal(err)
		}
		future := info.ModTime().Add(20 * time.Second)
		if err := os.Chtimes(aPath, future, future); err != nil {
			t.Fatal(err)
		}

		beforeReal := snapshotIndexFingerprint(t, realIndex)
		beforeCustom := snapshotIndexFingerprint(t, customIndex)

		// Verify with relative GIT_INDEX_FILE path as well as absolute.
		relCustom, err := filepath.Rel(repo, customIndex)
		if err != nil {
			t.Fatal(err)
		}
		for _, envIdx := range []string{customIndex, relCustom} {
			t.Setenv("GIT_INDEX_FILE", envIdx)

			lines := CollectDiffChangedLines(ctx, repo, "HEAD")
			if _, ok := lines["custom_staged.go"]; !ok {
				t.Fatalf("GIT_INDEX_FILE=%q not honored: custom_staged.go missing from diff lines %+v", envIdx, lines)
			}
			if _, ok := lines["a.go"]; ok {
				t.Fatalf("GIT_INDEX_FILE=%q misreported stale-stat a.go: %+v", envIdx, lines)
			}
			cw := CollectChangedWorkspace(ctx, repo, "HEAD")
			if cw.GitError != "" {
				t.Fatalf("GIT_INDEX_FILE=%q CollectChangedWorkspace failed: %+v", envIdx, cw)
			}
			want := []string{"b.go", "c.go", "custom_staged.go", "staged.go"}
			if !reflect.DeepEqual(cw.ChangedFiles, want) {
				t.Fatalf("GIT_INDEX_FILE=%q ChangedFiles=%v want %v", envIdx, cw.ChangedFiles, want)
			}
		}

		afterReal := snapshotIndexFingerprint(t, realIndex)
		afterCustom := snapshotIndexFingerprint(t, customIndex)
		if afterReal != beforeReal {
			t.Fatalf("real .git/index mutated under custom GIT_INDEX_FILE: before=%+v after=%+v", beforeReal, afterReal)
		}
		if afterCustom != beforeCustom {
			t.Fatalf("custom GIT_INDEX_FILE mutated: before=%+v after=%+v", beforeCustom, afterCustom)
		}
		assertNoIndexLock(t, realIndex)
		assertNoIndexLock(t, customIndex)
	})

	t.Run("fail_closed_on_invalid_index_path", func(t *testing.T) {
		repo := makeStaleStatDiffRepo(t)
		realIndex := filepath.Join(repo, ".git", "index")
		beforeReal := snapshotIndexFingerprint(t, realIndex)

		// Directory as GIT_INDEX_FILE must fail closed without touching real .git/index.
		t.Setenv("GIT_INDEX_FILE", t.TempDir())
		cw := CollectChangedWorkspace(ctx, repo, "HEAD")
		if cw.GitError == "" {
			t.Fatalf("expected fail-closed GitError when GIT_INDEX_FILE is a directory, got %+v", cw)
		}
		afterReal := snapshotIndexFingerprint(t, realIndex)
		if afterReal != beforeReal {
			t.Fatalf("real .git/index mutated during fail-closed error: before=%+v after=%+v", beforeReal, afterReal)
		}
		assertNoIndexLock(t, realIndex)
	})

	t.Run("racy_same_second_same_size_edit_detected", func(t *testing.T) {
		repo := t.TempDir()
		runGitFixture(t, repo, nil, "init", "--quiet", "--template=")
		runGitFixture(t, repo, nil, "config", "user.name", "Racy Test")
		runGitFixture(t, repo, nil, "config", "user.email", "racy@example.invalid")
		runGitFixture(t, repo, nil, "config", "core.hooksPath", t.TempDir())
		runGitFixture(t, repo, nil, "config", "commit.gpgsign", "false")

		bPath := writeFixtureFile(t, repo, "b.go", "package racy\n\nfunc B() int { return 1 }\n")
		runGitFixture(t, repo, nil, "add", ".")
		runGitFixture(t, repo, nil, "commit", "--quiet", "-m", "init")

		// Same-size overwrite with mtime equal to .git/index (classic racy-git case)
		// followed by advancing wall clock so a temp copy without Chtimes would miss it.
		indexPath := filepath.Join(repo, ".git", "index")
		idxInfo, err := os.Stat(indexPath)
		if err != nil {
			t.Fatal(err)
		}
		writeFixtureFile(t, repo, "b.go", "package racy\n\nfunc B() int { return 2 }\n")
		if err := os.Chtimes(bPath, idxInfo.ModTime(), idxInfo.ModTime()); err != nil {
			t.Fatal(err)
		}
		// Backdate both b.go and .git/index by 5s to deterministically simulate wall clock > index mtime without sleeping.
		past := idxInfo.ModTime().Add(-5 * time.Second)
		if err := os.Chtimes(bPath, past, past); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(indexPath, past, past); err != nil {
			t.Fatal(err)
		}

		before := snapshotIndexFingerprint(t, indexPath)
		cw := CollectChangedWorkspace(ctx, repo, "HEAD")
		if cw.GitError != "" {
			t.Fatalf("racy CollectChangedWorkspace failed: %+v", cw)
		}
		if !reflect.DeepEqual(cw.ChangedFiles, []string{"b.go"}) {
			t.Fatalf("racy same-second same-size edit missed: got %v want [b.go]", cw.ChangedFiles)
		}
		lines := CollectDiffChangedLines(ctx, repo, "HEAD")
		if !lines["b.go"][3] {
			t.Fatalf("racy CollectDiffChangedLines missed b.go line 3: %+v", lines)
		}
		after := snapshotIndexFingerprint(t, indexPath)
		if after != before {
			t.Fatalf("real .git/index mutated on racy check: before=%+v after=%+v", before, after)
		}
		assertNoIndexLock(t, indexPath)
	})
}

func TestDiffPureTestToProdRenameAndDeletedBlockCommentCursor(t *testing.T) {
	setupIsolatedGitEnv(t)

	t.Run("pure_test_to_prod_git_mv", func(t *testing.T) {
		repo := t.TempDir()
		runGitFixture(t, repo, nil, "init", "--quiet", "--template=")
		runGitFixture(t, repo, nil, "config", "user.name", "Rename Test")
		runGitFixture(t, repo, nil, "config", "user.email", "rename@example.invalid")
		runGitFixture(t, repo, nil, "config", "commit.gpgsign", "false")

		writeFixtureFile(t, repo, "pkg/helper_test.go", "package pkg\n\nfunc Helper() int { return 1 }\n")
		runGitFixture(t, repo, nil, "add", ".")
		runGitFixture(t, repo, nil, "commit", "--quiet", "-m", "initial test file")

		runGitFixture(t, repo, nil, "mv", "pkg/helper_test.go", "pkg/helper.go")
		lines, _, err := CollectDiffLineChanges(context.Background(), repo, "HEAD")
		if err != nil {
			t.Fatal(err)
		}
		if !lines["pkg/helper.go"][0] {
			t.Fatalf("expected whole-file sentinel 0 on pure _test.go -> .go git mv, got %+v", lines)
		}
	})

	t.Run("deleted_block_comment_cursor", func(t *testing.T) {
		rawMixed := `diff --git a/sample.go b/sample.go
--- a/sample.go
+++ b/sample.go
@@ -2,2 +2,1 @@
-/*
-oldLine()
+newLine()
@@ -5 +4,0 @@
-*/
`
		lines := make(map[string]map[int]bool)
		deleted := make(map[string]map[int]bool)
		if err := parseGitDiffLineChanges(rawMixed, lines, deleted); err != nil {
			t.Fatal(err)
		}
		wantLines := map[int]bool{2: true, 3: true, 4: true}
		if !reflect.DeepEqual(lines["sample.go"], wantLines) {
			t.Fatalf("mixed-hunk deleted comment cursor mismatch: got %v want %v", lines["sample.go"], wantLines)
		}

		rawWholeDeleted := `diff --git a/clean.go b/clean.go
--- a/clean.go
+++ b/clean.go
@@ -2,3 +1,0 @@
-/*
-commentedOut()
-*/
`
		lines2 := make(map[string]map[int]bool)
		deleted2 := make(map[string]map[int]bool)
		if err := parseGitDiffLineChanges(rawWholeDeleted, lines2, deleted2); err != nil {
			t.Fatal(err)
		}
		if len(lines2["clean.go"]) != 0 {
			t.Fatalf("deleting a self-contained /* ... */ block must not mark surrounding lines: got %v", lines2["clean.go"])
		}
	})
}
