package diff

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/gitindex"
)

// CollectChangedWorkspace reads git status & diff relative to baseRef (or HEAD/worktree).
func CollectChangedWorkspace(ctx context.Context, root, baseRef string) ChangedWorkspace {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	res := ChangedWorkspace{
		Root:           absRoot,
		RenamedFrom:    make(map[string]string),
		UntrackedFiles: make(map[string]bool),
	}
	isGit, branch, headSHA := RepoIdentity(ctx, absRoot)
	if !isGit {
		if baseRef != "" {
			res.GitError = fmt.Sprintf("invalid git repository for --base %q", baseRef)
		}
		return res
	}
	res.IsGitRepo, res.GitBranch, res.HeadCommit = true, branch, headSHA

	fileSet := make(map[string]struct{})
	delSet := make(map[string]struct{})
	if !collectGitDiffSets(ctx, absRoot, baseRef, headSHA, &res, fileSet, delSet) {
		return res
	}
	outUntracked, uErr := runGit(ctx, absRoot, "ls-files", "-z", "--others", "--exclude-standard")
	if uErr != nil {
		res.GitError = fmt.Sprintf("git ls-files untracked failed: %v", uErr)
		return res
	}
	untrackedSet := make(map[string]struct{})
	parseNullFileList(outUntracked, untrackedSet)
	for f := range untrackedSet {
		fileSet[f] = struct{}{}
		if !strings.HasPrefix(f, ".yct-dev/") {
			res.UntrackedFiles[f] = true
		}
	}
	finalizeChangedWorkspace(&res, absRoot, fileSet, delSet)
	return res
}

func collectGitDiffSets(
	ctx context.Context,
	absRoot, baseRef, headSHA string,
	res *ChangedWorkspace,
	fileSet, delSet map[string]struct{},
) bool {
	base := headSHA
	if baseRef != "" {
		baseSHA, err := runGit(ctx, absRoot, "rev-parse", "--verify", "--end-of-options", baseRef)
		if err != nil {
			res.GitError = fmt.Sprintf("invalid git base ref %q: %v", baseRef, err)
			return false
		}
		base = strings.TrimSpace(baseSHA)
	}
	res.BaseCommit = base
	base, err := gitHeadDiffBase(ctx, absRoot, base)
	if err != nil {
		res.GitError = err.Error()
		return false
	}
	out, err := runGit(ctx, absRoot, "diff", "--name-status", "-M", "-z", "--no-relative", base, "--")
	if err != nil {
		res.GitError = fmt.Sprintf("git diff against %q failed: %v", base, err)
		return false
	}
	parseGitNameStatusZ(out, fileSet, delSet, res.RenamedFrom)
	return true
}

func gitHeadDiffBase(ctx context.Context, root, head string) (string, error) {
	if head != "" {
		return head, nil
	}
	if !GitHeadIsUnborn(ctx, root) {
		return "", fmt.Errorf("cannot resolve git HEAD or confirm an unborn branch")
	}
	// Git recognizes this empty tree without writing an object, including in SHA-256 repos.
	tree, err := runGit(ctx, root, "hash-object", "-t", "tree", "--stdin")
	if err != nil {
		return "", fmt.Errorf("resolve empty Git tree: %w", err)
	}
	return strings.TrimSpace(tree), nil
}

// GitHeadIsUnborn confirms that HEAD names a branch without a ref. A broken ref
// or a failed Git command is not evidence that the baseline is empty.
func GitHeadIsUnborn(ctx context.Context, root string) bool {
	out, err := runGit(ctx, root, "symbolic-ref", "--quiet", "HEAD")
	ref := strings.TrimSpace(out)
	if err != nil || !strings.HasPrefix(ref, "refs/heads/") {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	// for-each-ref can warn about a broken ref and still exit 0. Keep stderr.
	refs, err := gitindex.Command(ctx, root, "", "for-each-ref", "--format=%(refname)", "--", ref).CombinedOutput()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(strings.TrimSpace(string(refs)), "\n") {
		if line != "" && !strings.HasPrefix(line, ref+"/") {
			return false // The exact ref exists, or Git reported a warning.
		}
	}
	return true
}

type workspaceDiffSets struct {
	fileSet     map[string]struct{}
	delSet      map[string]struct{}
	renamedFrom map[string]string
}

func parseGitNameStatusZ(raw string, fileSet, delSet map[string]struct{}, renamedFrom map[string]string) {
	sets := &workspaceDiffSets{fileSet: fileSet, delSet: delSet, renamedFrom: renamedFrom}
	fields := strings.Split(raw, "\x00")
	for i := 0; i < len(fields); i++ {
		st := fields[i]
		if st == "" {
			continue
		}
		if i+1 >= len(fields) {
			break
		}
		p1 := filepath.ToSlash(strings.TrimPrefix(fields[i+1], "./"))
		i++
		i = applyNameStatusEntry(st[0], p1, fields, i, sets)
	}
}

func applyNameStatusEntry(code byte, p1 string, fields []string, i int, sets *workspaceDiffSets) int {
	switch code {
	case 'R', 'C':
		if i+1 < len(fields) {
			p2 := filepath.ToSlash(strings.TrimPrefix(fields[i+1], "./"))
			i++
			if p2 != "" {
				sets.fileSet[p2] = struct{}{}
				if code == 'R' && p1 != "" {
					sets.delSet[p1] = struct{}{}
					sets.renamedFrom[p2] = p1
				}
			}
		}
	case 'D':
		if p1 != "" {
			sets.delSet[p1] = struct{}{}
			delete(sets.fileSet, p1)
		}
	default:
		if p1 != "" {
			sets.fileSet[p1] = struct{}{}
		}
	}
	return i
}

func parseNullFileList(raw string, fileSet map[string]struct{}) {
	for _, line := range strings.Split(raw, "\x00") {
		if p := filepath.ToSlash(strings.TrimPrefix(line, "./")); p != "" {
			fileSet[p] = struct{}{}
		}
	}
}

func finalizeChangedWorkspace(res *ChangedWorkspace, absRoot string, fileSet, delSet map[string]struct{}) {
	pkgSet := make(map[string]struct{})
	for f := range fileSet {
		if strings.HasPrefix(f, ".yct-dev/") {
			continue
		}
		res.ChangedFiles = append(res.ChangedFiles, f)
		if strings.HasSuffix(f, ".go") {
			res.ChangedGoFiles = append(res.ChangedGoFiles, f)
			pkgSet[goPkgRelFromFile(f)] = struct{}{}
		}
	}
	for d := range delSet {
		if strings.HasPrefix(d, ".yct-dev/") {
			continue
		}
		res.DeletedFiles = append(res.DeletedFiles, d)
		if strings.HasSuffix(d, ".go") {
			addExistingDeletedGoPkg(absRoot, d, pkgSet)
		}
	}
	sort.Strings(res.ChangedFiles)
	sort.Strings(res.DeletedFiles)
	sort.Strings(res.ChangedGoFiles)
	res.AffectedGoPackages = make([]string, 0, len(pkgSet))
	for pkg := range pkgSet {
		res.AffectedGoPackages = append(res.AffectedGoPackages, pkg)
	}
	sort.Strings(res.AffectedGoPackages)
}

func goPkgRelFromFile(f string) string {
	dir := filepath.ToSlash(filepath.Dir(f))
	if dir == "." {
		return "."
	}
	return "./" + dir
}

func addExistingDeletedGoPkg(absRoot, d string, pkgSet map[string]struct{}) {
	dir := filepath.ToSlash(filepath.Dir(d))
	checkDir := absRoot
	pkgRel := "."
	if dir != "." {
		checkDir = filepath.Join(absRoot, filepath.FromSlash(dir))
		pkgRel = "./" + dir
	}
	if info, err := os.Stat(checkDir); err == nil && info.IsDir() {
		pkgSet[pkgRel] = struct{}{}
	}
}
