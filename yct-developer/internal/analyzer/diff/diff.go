package diff

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/gitindex"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

// ChangedWorkspace summarizes changed files and affected Go packages in a Git repo.
type ChangedWorkspace struct {
	Root               string            `json:"root"`
	IsGitRepo          bool              `json:"is_git_repo"`
	GitBranch          string            `json:"git_branch,omitempty"`
	HeadCommit         string            `json:"head_commit,omitempty"`
	BaseCommit         string            `json:"base_commit,omitempty"`
	GitError           string            `json:"git_error,omitempty"`
	ChangedFiles       []string          `json:"changed_files"`
	DeletedFiles       []string          `json:"deleted_files,omitempty"`
	RenamedFrom        map[string]string `json:"renamed_from,omitempty"`
	UntrackedFiles     map[string]bool   `json:"untracked_files,omitempty"`
	ChangedGoFiles     []string          `json:"changed_go_files"`
	AffectedGoPackages []string          `json:"affected_go_packages"`
}

// SignatureBreak records a Go API visibility or wire-serialization compatibility change compared to baseRef (or git HEAD).
type SignatureBreak struct {
	Symbol          string          `json:"symbol"`
	Before          string          `json:"before"`
	After           string          `json:"after"`
	Axis            string          `json:"axis,omitempty"`             // go_visibility | wire_compat | additive_struct_field
	Severity        policy.Severity `json:"severity,omitempty"`         // block | audit_required | advisory
	ReasonCode      string          `json:"reason_code,omitempty"`      // exported_api_break | public_wire_compat_mutation | public_struct_field_added
	WireCompat      bool            `json:"wire_compat,omitempty"`      // true when serialization/persistence wire contract is affected
	ExternalCallers string          `json:"external_callers,omitempty"` // uncertain when external module callers cannot be proven
	UnkeyedCallers  []string        `json:"unkeyed_callers,omitempty"`  // in-repo unkeyed composite literal sites constructing this struct
}

// IsExternallyImportablePackage reports whether a Go package at repo-relative directory pkgRelDir
// with package declaration pkgName can be imported by external modules per the Go compiler loader spec
// (only packages under an `internal` path segment or declared `package main` are non-importable;
// non-main packages under `cmd/<x>` remain externally importable).
func IsExternallyImportablePackage(pkgRelDir, pkgName string) bool {
	if strings.TrimSpace(pkgName) == "main" {
		return false
	}
	norm := strings.Trim(filepath.ToSlash(strings.TrimSpace(pkgRelDir)), "/")
	if norm != "" && norm != "." {
		for _, seg := range strings.Split(norm, "/") {
			if seg == "internal" {
				return false
			}
		}
	}
	return true
}

// RepoIdentity returns current git branch, HEAD SHA, and whether root is inside a git worktree.
func RepoIdentity(ctx context.Context, root string) (isGit bool, branch, headSHA string) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	if _, err := runGit(ctx, absRoot, "rev-parse", "--is-inside-work-tree"); err != nil {
		return false, "", ""
	}
	if b, err := runGit(ctx, absRoot, "rev-parse", "--abbrev-ref", "HEAD"); err == nil {
		branch = strings.TrimSpace(b)
	}
	if h, err := runGit(ctx, absRoot, "rev-parse", "HEAD"); err == nil {
		headSHA = strings.TrimSpace(h)
	}
	return true, branch, headSHA
}

// IsGitAncestor reports whether ancestor is an ancestor commit of (or equal to) descendant.
func IsGitAncestor(ctx context.Context, root, ancestor, descendant string) bool {
	if strings.TrimSpace(ancestor) == "" || strings.TrimSpace(descendant) == "" {
		return false
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	_, err = runGit(ctx, absRoot, "merge-base", "--is-ancestor", ancestor, descendant)
	return err == nil
}

// CollectDiffChangedLines returns changed new-file line ranges per repo-relative path for diff scoping.
// Line 0 acts as a whole-file sentinel when a tracked source file is marked `-diff` (binary in git diff).
func CollectDiffChangedLines(ctx context.Context, root, baseRef string) map[string]map[int]bool {
	lines, _, err := CollectDiffLineChanges(ctx, root, baseRef)
	if err != nil && len(lines) == 0 {
		return make(map[string]map[int]bool)
	}
	return lines
}

// CollectDiffLineChanges also records pure deletions at the gap after the given
// new-file line. A deletion before the first line has position zero.
func CollectDiffLineChanges(ctx context.Context, root, baseRef string) (lines, deletedAfter map[string]map[int]bool, err error) {
	lines = make(map[string]map[int]bool)
	deletedAfter = make(map[string]map[int]bool)
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	base := strings.TrimSpace(baseRef)
	if base == "" {
		head, headErr := runGit(ctx, absRoot, "rev-parse", "--verify", "HEAD")
		if headErr != nil {
			head = ""
		}
		base, err = gitHeadDiffBase(ctx, absRoot, strings.TrimSpace(head))
		if err != nil {
			return lines, deletedAfter, err
		}
	}
	// 固定补丁格式，使行范围与 -z 文件列表使用同一套路径和重命名语义。
	raw, err := runGit(ctx, absRoot, "diff", "-M", "-U0", "--inter-hunk-context=0", "--no-relative",
		"--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/",
		"--end-of-options", base, "--")
	if err != nil || raw == "" {
		return lines, deletedAfter, err
	}
	if err := parseGitDiffLineChanges(raw, lines, deletedAfter); err != nil {
		return nil, nil, err
	}
	return lines, deletedAfter, nil
}

type diffCommentFlushState struct {
	curFile      string
	renameFrom   string
	renameTo     string
	curNewLine   int
	prevNewLine  int
	hasHunkRange bool
	delOpens     []int
	delCloses    []int
}

func (s *diffCommentFlushState) flush(outMap map[string]map[int]bool) {
	if s.curFile == "" || (len(s.delOpens) == 0 && len(s.delCloses) == 0) {
		s.delOpens, s.delCloses = nil, nil
		return
	}
	lineSet := outMap[s.curFile]
	if lineSet == nil {
		lineSet = make(map[int]bool)
		outMap[s.curFile] = lineSet
	}
	closeIdx := 0
	for _, openLn := range s.delOpens {
		for closeIdx < len(s.delCloses) && s.delCloses[closeIdx] < openLn {
			lineSet[max(1, s.delCloses[closeIdx])] = true
			closeIdx++
		}
		if closeIdx < len(s.delCloses) {
			endLn := s.delCloses[closeIdx]
			closeIdx++
			for ln := max(1, openLn); ln <= endLn; ln++ {
				lineSet[ln] = true
			}
		} else {
			lineSet[max(1, openLn)] = true
		}
	}
	for ; closeIdx < len(s.delCloses); closeIdx++ {
		lineSet[max(1, s.delCloses[closeIdx])] = true
	}
	s.delOpens, s.delCloses = nil, nil
}

func isDiffBinarySourceExt(rel string) bool {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".go", ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".sql":
		return true
	}
	return false
}

func parseBinaryDiffSourcePath(line string) (string, bool) {
	if !strings.HasPrefix(line, "Binary files ") || !strings.HasSuffix(line, " differ") {
		return "", false
	}
	idx := strings.LastIndex(line, " and b/")
	if idx < 0 {
		return "", false
	}
	rel := filepath.ToSlash(strings.TrimSuffix(line[idx+7:], " differ"))
	return rel, isDiffBinarySourceExt(rel)
}

func decodeGitDiffPath(rawPath string) string {
	path := strings.TrimSpace(rawPath)
	if strings.HasPrefix(path, `"`) {
		if decoded, err := strconv.Unquote(path); err == nil {
			path = decoded
		}
	}
	return filepath.ToSlash(path)
}

func isTestToProdGoRename(fromPath, toPath string) bool {
	return strings.HasSuffix(fromPath, "_test.go") &&
		strings.HasSuffix(toPath, ".go") &&
		!strings.HasSuffix(toPath, "_test.go")
}

func recordDeletedCommentDelimiter(s *diffCommentFlushState, line string) {
	if !s.hasHunkRange {
		return
	}
	if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++ ") {
		s.prevNewLine = max(1, s.curNewLine)
		s.curNewLine++
		return
	}
	if strings.HasPrefix(line, " ") {
		s.prevNewLine = max(1, s.curNewLine)
		s.curNewLine++
		return
	}
	if !strings.HasPrefix(line, "-") || strings.HasPrefix(line, "--- ") {
		return
	}
	trimmed := strings.TrimSpace(line[1:])
	firstOpen := strings.Index(trimmed, "/*")
	firstClose := strings.Index(trimmed, "*/")
	lastOpen := strings.LastIndex(trimmed, "/*")
	lastClose := strings.LastIndex(trimmed, "*/")
	hasClose := firstClose >= 0 && (firstOpen < 0 || firstClose < firstOpen)
	hasOpen := lastOpen >= 0 && lastOpen > lastClose
	if hasClose {
		if len(s.delOpens) > 0 && s.delOpens[len(s.delOpens)-1] > s.prevNewLine {
			s.delOpens = s.delOpens[:len(s.delOpens)-1]
		} else {
			s.delCloses = append(s.delCloses, max(1, s.prevNewLine))
		}
	}
	if hasOpen {
		s.delOpens = append(s.delOpens, max(1, s.curNewLine))
	}
}

func parseGitDiffLineChanges(raw string, lines, deletedAfter map[string]map[int]bool) error {
	var st diffCommentFlushState
	inHunk := false
	for _, line := range strings.Split(raw, "\n") {
		switch {
		case strings.HasPrefix(line, "diff --git "):
			st.flush(lines)
			st.curFile, st.renameFrom, st.renameTo, st.hasHunkRange, inHunk = "", "", "", false, false
		case !inHunk && strings.HasPrefix(line, "rename from "):
			st.renameFrom = decodeGitDiffPath(strings.TrimPrefix(line, "rename from "))
		case !inHunk && strings.HasPrefix(line, "rename to "):
			st.renameTo = decodeGitDiffPath(strings.TrimPrefix(line, "rename to "))
			if isTestToProdGoRename(st.renameFrom, st.renameTo) {
				if lines[st.renameTo] == nil {
					lines[st.renameTo] = make(map[int]bool)
				}
				lines[st.renameTo][0] = true
			}
		case !inHunk && strings.HasPrefix(line, "Binary files "):
			if binRel, ok := parseBinaryDiffSourcePath(line); ok {
				st.flush(lines)
				st.curFile = ""
				if lines[binRel] == nil {
					lines[binRel] = make(map[int]bool)
				}
				lines[binRel][0] = true
			}
		case !inHunk && strings.HasPrefix(line, "+++ "):
			st.flush(lines)
			curFile, err := gitPatchNewPath(strings.TrimPrefix(line, "+++ "))
			if err != nil {
				return err
			}
			st.curFile = curFile
			if curFile != "" && lines[curFile] == nil {
				lines[curFile] = make(map[int]bool)
			}
		case st.curFile == "":
			continue
		case strings.HasPrefix(line, "@@ "):
			inHunk = true
			start, count, ok := parseDiffHunkNewRange(line)
			st.hasHunkRange = ok
			if count == 0 {
				st.curNewLine = start + 1
				st.prevNewLine = max(1, start)
			} else {
				st.curNewLine = start
				st.prevNewLine = max(1, start-1)
			}
			if !ok {
				continue
			}
			if count == 0 {
				if deletedAfter[st.curFile] == nil {
					deletedAfter[st.curFile] = make(map[int]bool)
				}
				deletedAfter[st.curFile][start] = true
			}
			for ln := start; start > 0 && ln < start+count; ln++ {
				lines[st.curFile][ln] = true
			}
		default:
			recordDeletedCommentDelimiter(&st, line)
		}
	}
	st.flush(lines)
	return nil
}

func gitPatchNewPath(header string) (string, error) {
	// Git uses a tab after a patch path containing spaces; tabs in the name are escaped.
	path, _, _ := strings.Cut(header, "\t")
	if path == "/dev/null" {
		return "", nil
	}
	if strings.HasPrefix(path, `"`) {
		decoded, err := strconv.Unquote(path)
		if err != nil {
			return "", fmt.Errorf("decode Git patch path %q: %w", path, err)
		}
		path = decoded
	}
	rel, ok := strings.CutPrefix(path, "b/")
	if !ok || rel == "" {
		return "", fmt.Errorf("invalid Git patch destination %q", path)
	}
	return filepath.ToSlash(rel), nil
}

func parseDiffHunkNewRange(header string) (int, int, bool) {
	_, after, ok := strings.Cut(header, " +")
	if !ok {
		return 0, 0, false
	}
	rangeText, _, _ := strings.Cut(after, " ")
	startText, countText, hasCount := strings.Cut(rangeText, ",")
	start, err := strconv.Atoi(startText)
	if err != nil {
		return 0, 0, false
	}
	if !hasCount {
		return start, 1, true
	}
	count, err := strconv.Atoi(countText)
	return start, count, err == nil
}

func runGitDirect(ctx context.Context, dir, index string, args ...string) (string, error) {
	out, err := gitindex.Command(ctx, dir, index, args...).Output()
	return string(out), err
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if len(args) > 0 && args[0] == "diff" {
		return gitindex.WithCopy(ctx, dir, func(index string) (string, error) {
			return runGitDirect(ctx, dir, index, args...)
		})
	}
	return runGitDirect(ctx, dir, "", args...)
}
