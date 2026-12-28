package worktree

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// MigrationTarget preserves both the event path and its in-worktree spellings.
// An unresolved target cannot qualify for a history exemption.
type MigrationTarget struct {
	root         string
	candidates   []migrationCandidate
	physicalPath string
	err          error
}

// Each entry owns only its own case spellings. Do not query history for a
// different symlink-chain entry just because this one matches the policy.
type migrationCandidate struct {
	entry string
	migrationSpellings
}

func (c migrationCandidate) exactPaths() [3]string {
	alias := c.alias
	if c.tentative {
		alias = ""
	}
	return [3]string{c.entry, c.stored, alias}
}

// MatchingPath returns a known candidate spelling, not a tentative case alias.
func (p MigrationTarget) MatchingPath(match func(string) bool) string {
	for _, c := range p.candidates {
		for _, path := range c.exactPaths() {
			if path != "" && match(path) {
				return path
			}
		}
	}
	return ""
}

func (p MigrationTarget) historyPaths(match func(string) bool) []string {
	var paths []string
	seen := make(map[string]bool)
	for _, c := range p.candidates {
		exact := c.exactPaths()
		if match != nil && !slices.ContainsFunc(exact[:], func(path string) bool { return path != "" && match(path) }) &&
			!(c.tentative && match(c.alias)) {
			continue
		}
		for _, path := range exact {
			if path != "" && !seen[path] {
				seen[path] = true
				paths = append(paths, path)
			}
		}
	}
	return paths
}

func (p MigrationTarget) Err() error { return p.err }

// ResolvedPath returns the physical worktree-relative path, or empty when the
// target could not be established without leaving the worktree.
func (p MigrationTarget) ResolvedPath() string { return p.physicalPath }

func HasParentPathComponent(path string) bool {
	for part := range strings.SplitSeq(filepath.FromSlash(path), string(filepath.Separator)) {
		if part == ".." {
			return true
		}
	}
	return false
}

// MigrationRelativePath rebases an absolute tool or link target only when its
// root spelling names the configured worktree. The suffix may not exist yet.
func MigrationRelativePath(root, name string) (string, bool) {
	if root == "" || !filepath.IsAbs(name) {
		return "", false
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return "", false
	}
	name = filepath.FromSlash(name)
	sep := string(filepath.Separator)
	if name == root {
		return ".", true
	}
	if rel, ok := strings.CutPrefix(name, strings.TrimSuffix(root, sep)+sep); ok {
		return strings.TrimLeft(rel, sep), true
	}
	rootInfo, err := os.Stat(root)
	if err != nil || !rootInfo.IsDir() {
		return "", false
	}
	// Use the first spelling of root, not a deeper prefix that might already
	// have left and reentered it through '..'. Leave the entire suffix intact.
	for start := len(filepath.VolumeName(name)) + 1; start < len(name); {
		i := strings.IndexByte(name[start:], filepath.Separator)
		if i < 0 {
			break
		}
		end := start + i
		if info, err := os.Stat(name[:end]); err == nil && os.SameFile(rootInfo, info) {
			return strings.TrimLeft(name[end+1:], sep), true
		}
		start = end + 1
	}
	if info, err := os.Stat(name); err == nil && os.SameFile(rootInfo, info) {
		return ".", true // A directory link may end at an alias of root itself.
	}
	return "", false
}

// ResolveMigrationTarget identifies spellings only after walking the original path.
func ResolveMigrationTarget(ctx context.Context, repoRoot, path string) MigrationTarget {
	p := MigrationTarget{root: repoRoot}
	p.err = p.resolve(ctx, filepath.FromSlash(path))
	return p
}

func (p *MigrationTarget) resolve(ctx context.Context, rel string) error {
	if filepath.IsAbs(rel) {
		var ok bool
		rel, ok = MigrationRelativePath(p.root, rel)
		if !ok {
			return fmt.Errorf("migration target is outside the worktree")
		}
	}
	if p.root == "" || rel == "" || rel == "." || filepath.VolumeName(rel) != "" {
		return fmt.Errorf("invalid migration path %q", rel)
	}
	// A direct entry can match even if its destination cannot be read. A
	// traversal entry must instead be established by walking its real parents.
	if !HasParentPathComponent(rel) {
		p.addCandidate(filepath.Clean(rel))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := filepath.Abs(p.root)
	if err != nil {
		return err
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	p.root = root

	target, targetErr := migrationPhysicalPath(ctx, root, rel, p.addCandidate)
	if targetErr == nil {
		p.physicalPath = filepath.ToSlash(target)
		p.addCandidate(target)
	}
	for i := range p.candidates {
		c := &p.candidates[i]
		spelling, err := migrationDiskSpellings(ctx, p.root, filepath.FromSlash(c.entry), migrationDirectoryCase)
		if err != nil {
			targetErr = errors.Join(targetErr, err)
			continue
		}
		spelling.stored = filepath.ToSlash(spelling.stored)
		spelling.alias = filepath.ToSlash(spelling.alias)
		c.migrationSpellings = spelling
	}
	return targetErr
}

type migrationLinkSeg struct {
	name      string
	isSymlink bool
}

type migrationLinkFrame struct {
	prefix string
	segs   []migrationLinkSeg
}

func (f migrationLinkFrame) pathWith(tail ...string) string {
	elems := make([]string, 0, 1+len(f.segs)+len(tail))
	elems = append(elems, f.prefix)
	for _, seg := range f.segs {
		elems = append(elems, seg.name)
	}
	for _, t := range tail {
		if t != "" {
			elems = append(elems, t)
		}
	}
	return filepath.Join(elems...)
}

func localUnderRoot(root, path string) (string, bool) {
	rel, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsLocal(rel) {
		return "", false
	}
	return rel, true
}

func pushMigrationFrameSeg(frames []migrationLinkFrame, name string, isSymlink bool) {
	for i := range frames {
		frames[i].segs = append(frames[i].segs, migrationLinkSeg{name: name, isSymlink: isSymlink})
	}
}

func popMigrationFramesOnParent(frames []migrationLinkFrame) []migrationLinkFrame {
	kept := frames[:0]
	for _, f := range frames {
		n := len(f.segs)
		if n == 0 || f.segs[n-1].isSymlink {
			continue
		}
		f.segs = f.segs[:n-1]
		kept = append(kept, f)
	}
	return kept
}

func recordMigrationFrameEntries(root string, frames []migrationLinkFrame, recordEntry func(string), tail ...string) {
	if recordEntry == nil {
		return
	}
	for _, f := range frames {
		if entry := f.pathWith(tail...); entry != "" {
			if _, err := filepath.Rel(root, filepath.Join(root, entry)); err == nil {
				recordEntry(entry)
			}
		}
	}
}

func migrationPhysicalPath(ctx context.Context, root, rel string, recordEntry func(string)) (string, error) {
	w := &migrationWalker{ctx: ctx, root: root, links: new(int), recordEntry: recordEntry}
	dir, _, err := w.walk(root, strings.Split(rel, string(filepath.Separator)), false, nil)
	if err != nil {
		return "", err
	}
	finalRel, ok := localUnderRoot(root, dir)
	if !ok {
		return "", fmt.Errorf("migration path escapes workspace: %q", rel)
	}
	return finalRel, nil
}

type migrationWalker struct {
	ctx         context.Context
	root        string
	links       *int
	recordEntry func(string)
}

func (w *migrationWalker) walk(startDir string, parts []string, crossedSymlink bool, frames []migrationLinkFrame) (string, []migrationLinkFrame, error) {
	dir := startDir
	for len(parts) > 0 {
		if err := w.ctx.Err(); err != nil {
			return "", nil, err
		}
		part := parts[0]
		parts = parts[1:]
		nextDir, nextFrames, done, retFrames, err := w.stepPart(dir, part, parts, crossedSymlink, frames)
		if err != nil {
			return "", nil, err
		}
		if done {
			return nextDir, retFrames, nil
		}
		dir, frames = nextDir, nextFrames
		crossedSymlink = crossedSymlink || len(nextFrames) > len(frames)
	}
	if w.recordEntry != nil {
		recordMigrationFrameEntries(w.root, frames, w.recordEntry)
	}
	return dir, frames, nil
}

func (w *migrationWalker) stepPart(dir, part string, parts []string, crossedSymlink bool, frames []migrationLinkFrame) (string, []migrationLinkFrame, bool, []migrationLinkFrame, error) {
	sep := string(filepath.Separator)
	switch part {
	case "", ".":
		return dir, frames, false, nil, nil
	case "..":
		if !crossedSymlink && dir == w.root {
			return "", nil, false, nil, fmt.Errorf("migration path escapes workspace: %q", strings.Join(parts, sep))
		}
		return filepath.Dir(dir), popMigrationFramesOnParent(frames), false, nil, nil
	}
	next := filepath.Join(dir, part)
	info, err := os.Lstat(next)
	if os.IsNotExist(err) && !slices.Contains(parts, "..") {
		candidate := filepath.Join(next, strings.Join(parts, sep))
		if _, ok := localUnderRoot(w.root, candidate); !ok {
			return "", nil, false, nil, fmt.Errorf("migration path escapes workspace: %q", part)
		}
		if w.recordEntry != nil {
			recordMigrationFrameEntries(w.root, frames, w.recordEntry, append([]string{part}, parts...)...)
		}
		return candidate, frames, true, frames, nil
	}
	if err != nil {
		return "", nil, false, nil, err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		if len(parts) > 0 && !info.IsDir() {
			return "", nil, false, nil, fmt.Errorf("migration path parent is not a directory: %q", next)
		}
		pushMigrationFrameSeg(frames, part, false)
		return next, frames, false, nil, nil
	}
	nextDir, nextFrames, err := w.followSymlink(dir, next, part, parts, frames)
	return nextDir, nextFrames, false, nil, err
}

func (w *migrationWalker) followSymlink(dir, next, part string, parts []string, frames []migrationLinkFrame) (string, []migrationLinkFrame, error) {
	sep := string(filepath.Separator)
	entry, entryLocal := localUnderRoot(w.root, next)
	if len(parts) == 0 && w.recordEntry != nil {
		if entryLocal {
			w.recordEntry(entry)
		}
		recordMigrationFrameEntries(w.root, frames, w.recordEntry, part)
	}
	pushMigrationFrameSeg(frames, part, true)
	*w.links++
	if *w.links > 40 {
		return "", nil, fmt.Errorf("too many symbolic links in migration path: %q", part)
	}
	target, err := os.Readlink(next)
	if err != nil {
		return "", nil, err
	}
	linkStart := dir
	if filepath.IsAbs(target) {
		var ok bool
		target, ok = MigrationRelativePath(w.root, target)
		if !ok {
			return "", nil, fmt.Errorf("migration path escapes workspace: %q", target)
		}
		linkStart = w.root
	}
	resolvedDir, subFrames, err := w.walk(linkStart, strings.Split(filepath.FromSlash(target), sep), true, nil)
	if err != nil {
		return "", nil, err
	}
	if len(parts) > 0 {
		if entryLocal && entry != "." {
			frames = append(frames, migrationLinkFrame{prefix: entry})
		}
		frames = append(frames, subFrames...)
	}
	return resolvedDir, frames, nil
}

func (p *MigrationTarget) addCandidate(entry string) {
	entry = filepath.ToSlash(entry)
	if !slices.ContainsFunc(p.candidates, func(c migrationCandidate) bool { return c.entry == entry }) {
		p.candidates = append(p.candidates, migrationCandidate{entry: entry})
	}
}

type migrationSpellings struct {
	stored    string
	alias     string
	tentative bool // Alias is plausible, but the filesystem case mode is unknown.
}

type migrationCaseLookup func(context.Context, string, string) (migrationCaseMode, error)

// Resolve stored names and, where possible, a lowercase spelling. Keep a
// tentative spelling for policy matching, not for exact Git lookup.
func migrationDiskSpellings(ctx context.Context, root, rel string, caseMode migrationCaseLookup) (migrationSpellings, error) {
	parts := strings.Split(rel, string(filepath.Separator))
	alias := slices.Clone(parts)
	tentative := false
	dir := root
	for i, part := range parts {
		if err := ctx.Err(); err != nil {
			return migrationSpellings{}, err
		}
		requested, err := os.Lstat(filepath.Join(dir, part))
		if os.IsNotExist(err) {
			tail := strings.Join(parts[i:], string(filepath.Separator))
			if lower := strings.ToLower(tail); lower != tail {
				mode, err := caseMode(ctx, root, dir)
				if err != nil {
					return migrationSpellings{}, err
				}
				if mode != migrationCaseSensitive {
					copy(alias[i:], strings.Split(lower, string(filepath.Separator)))
					tentative = mode == migrationCaseUnknown
				}
			}
			break
		}
		if err != nil {
			return migrationSpellings{}, err
		}
		name, err := migrationEntryName(dir, part, requested)
		if err != nil {
			return migrationSpellings{}, err
		}
		parts[i], alias[i] = name, name
		if lower := strings.ToLower(name); lower != name {
			info, err := os.Lstat(filepath.Join(dir, lower))
			if err == nil && os.SameFile(requested, info) {
				alias[i] = lower
			} else if err != nil && !os.IsNotExist(err) {
				return migrationSpellings{}, err
			}
		}
		dir = filepath.Join(dir, name)
		if requested.Mode()&os.ModeSymlink != 0 && i < len(parts)-1 {
			// Keep the lexical spelling for tree lookup, but verify the
			// destination before looking up names inside a linked directory.
			target, err := migrationPhysicalPath(ctx, root, filepath.Join(parts[:i+1]...), nil)
			if err != nil {
				return migrationSpellings{}, err
			}
			dir = filepath.Join(root, target)
		}
	}
	return migrationSpellings{filepath.Join(parts...), filepath.Join(alias...), tentative}, nil
}

func migrationEntryName(dir, part string, requested os.FileInfo) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	name := ""
	for _, entry := range entries {
		if entry.Name() == part {
			return part, nil
		}
		if !strings.EqualFold(entry.Name(), part) {
			continue
		}
		actual, err := entry.Info()
		if err != nil {
			return "", err
		}
		if os.SameFile(requested, actual) {
			name = entry.Name()
		}
	}
	if name == "" {
		return "", fmt.Errorf("cannot verify stored spelling for %q", filepath.Join(dir, part))
	}
	return name, nil
}

// Git finds case variants after exact lookup misses. An existing candidate must
// name the same live file; an absent candidate must have an equivalent spelling
// in the directory where it would be created.
type migrationCasePath struct {
	path string
	info os.FileInfo // nil when the path is absent
}

func migrationCaseAliasInTrees(ctx context.Context, root string, paths, trees []string) (bool, error) {
	var candidates []string
	var requested []migrationCasePath
	for _, path := range paths {
		info, err := os.Lstat(filepath.Join(root, path))
		if err != nil && !os.IsNotExist(err) {
			return false, err
		}
		candidates = append(candidates, ":(top,literal,icase)"+path)
		requested = append(requested, migrationCasePath{path, info})
	}
	empty, err := runMigrationGit(ctx, root, "hash-object", "-t", "tree", "--stdin")
	if err != nil {
		return false, err
	}
	empty = strings.TrimSuffix(empty, "\n")
	if !GitTreeShaRe.MatchString(empty) {
		return false, fmt.Errorf("invalid empty Git tree object ID")
	}
	for _, tree := range trees {
		args := append([]string{"diff-tree", "--no-renames", "--no-commit-id", "--name-only", "--no-relative", "-r", "-z", empty, tree, "--"}, candidates...)
		out, err := runMigrationGit(ctx, root, args...)
		if err != nil {
			return false, err
		}
		found, err := migrationAliasMatches(ctx, root, out, requested, migrationDirectoryCase)
		if found || err != nil {
			return found, err
		}
	}
	return false, nil
}

func migrationAliasMatches(ctx context.Context, root, listing string, requested []migrationCasePath, caseMode migrationCaseLookup) (bool, error) {
	for name := range strings.SplitSeq(listing, "\x00") {
		if name == "" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		info, err := os.Lstat(filepath.Join(root, name))
		if err == nil {
			if slices.ContainsFunc(requested, func(p migrationCasePath) bool { return p.info != nil && os.SameFile(p.info, info) }) {
				return true, nil
			}
			continue
		}
		if !os.IsNotExist(err) {
			return false, err
		}
		if !slices.ContainsFunc(requested, func(p migrationCasePath) bool { return p.info == nil && strings.EqualFold(p.path, name) }) {
			continue
		}
		candidate, err := migrationDiskSpellings(ctx, root, filepath.FromSlash(name), caseMode)
		if err != nil {
			return false, err
		}
		for _, p := range requested {
			if p.info != nil || !strings.EqualFold(p.path, name) {
				continue
			}
			if p.path == filepath.ToSlash(candidate.stored) || p.path == filepath.ToSlash(candidate.alias) {
				return true, nil
			}
			spelling, err := migrationDiskSpellings(ctx, root, filepath.FromSlash(p.path), caseMode)
			if err != nil {
				return false, err
			}
			// For a historical candidate, a matching tentative spelling is
			// also grounds to deny. Unknown mode never proves a draft exempt.
			if spelling.alias == candidate.alias {
				return true, nil
			}
		}
	}
	return false, nil
}
