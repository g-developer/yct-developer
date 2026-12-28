package analyzer

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/gitindex"
)

type rootVendorSpec struct {
	reason    string
	hasMarker func(*RepoFileClassifier) bool
}

var (
	repoMetadataDirs = map[string]bool{
		".git":       true,
		".codegraph": true,
		".serena":    true,
		".yct-dev":   true,
	}
	rootBuildArtifactDirs = map[string]bool{
		"build":  true,
		"dist":   true,
		"target": true,
	}
	rootVendorRegistry = map[string]rootVendorSpec{
		"vendor": {
			reason:    "root_vendor_with_marker",
			hasMarker: func(c *RepoFileClassifier) bool { return c.hasVendorModules },
		},
		"node_modules": {
			reason:    "root_node_modules_with_package_json",
			hasMarker: func(c *RepoFileClassifier) bool { return c.hasNodeModulesPkg },
		},
		"third_party": {
			reason:    "root_third_party_registered",
			hasMarker: func(*RepoFileClassifier) bool { return false },
		},
	}
)

func shouldSkipDir(c *RepoFileClassifier, rawRel string, skipFixtures bool) bool {
	rel := c.NormalizeRel(rawRel)
	if rel == "" {
		return false
	}
	if path.Base(rel) == ".git" || repoMetadataDirs[rel] || isVirtualEnvOrCacheDir(c, rel) {
		return true
	}
	if isRegisteredVendorRoot(c, rel) || isNestedVendorDir(c, rel) {
		return true
	}
	if rootBuildArtifactDirs[rel] {
		return shouldSkipRootBuildDir(c, rel)
	}
	return skipFixtures && isFixtureDirRel(rel)
}

func isRegisteredVendorRoot(c *RepoFileClassifier, rel string) bool {
	if isGitAttrVendored(c, rel+"/") {
		return true
	}
	if _, ok := matchedThirdPartyPrefix(c, rel); ok {
		return true
	}
	spec, ok := rootVendorRegistry[rel]
	return ok && spec.hasMarker(c)
}

func isNestedVendorDir(c *RepoFileClassifier, rel string) bool {
	segs := strings.Split(strings.Trim(rel, "/"), "/")
	ok, _ := matchedNestedVendorSegment(c, segs, len(segs))
	return ok
}

func isUnderNestedVendorDir(c *RepoFileClassifier, rel string) (bool, string) {
	segs := strings.Split(strings.Trim(rel, "/"), "/")
	if len(segs) <= 1 {
		return false, ""
	}
	return matchedNestedVendorSegment(c, segs, len(segs)-1)
}

// matchedNestedVendorSegment checks non-root segments [1:maxDirCount] for marker-verified
// subproject dependency directories (e.g. web/node_modules or services/api/vendor).
func matchedNestedVendorSegment(c *RepoFileClassifier, segs []string, maxDirCount int) (bool, string) {
	for i := 1; i < maxDirCount && i < len(segs); i++ {
		seg := segs[i]
		if seg != "node_modules" && seg != "vendor" {
			continue
		}
		subDirRel := strings.Join(segs[:i+1], "/")
		if hasVerifiedNestedVendorMarker(c, subDirRel, seg) {
			if seg == "node_modules" {
				return true, "nested_node_modules_with_package_json"
			}
			return true, "nested_vendor_with_marker"
		}
	}
	return false, ""
}

func hasVerifiedNestedVendorMarker(c *RepoFileClassifier, subDirRel, kind string) bool {
	if c == nil || c.absRoot == "" || subDirRel == "" {
		return false
	}
	if c.subVendor == nil {
		return checkNestedVendorMarker(c.absRoot, subDirRel, kind)
	}
	c.subVendor.mu.Lock()
	defer c.subVendor.mu.Unlock()
	if cached, ok := c.subVendor.entries[subDirRel]; ok {
		return cached
	}
	verified := checkNestedVendorMarker(c.absRoot, subDirRel, kind)
	c.subVendor.entries[subDirRel] = verified
	return verified
}

func checkNestedVendorMarker(absRoot, subDirRel, kind string) bool {
	absDir := filepath.Join(absRoot, filepath.FromSlash(subDirRel))
	switch kind {
	case "vendor":
		info, err := os.Stat(filepath.Join(absDir, "modules.txt"))
		return err == nil && !info.IsDir()
	case "node_modules":
		if info, err := os.Stat(filepath.Join(absDir, ".package-lock.json")); err == nil && !info.IsDir() {
			return true
		}
		return dirContainsPackageJSON(absDir)
	default:
		return false
	}
}

func shouldSkipRootBuildDir(c *RepoFileClassifier, rel string) bool {
	if c.isGitRepo {
		return !hasTrackedFilesUnder(c, rel)
	}
	return matchesSimpleGitIgnore(c, rel+"/")
}

func isVendoredOrThirdParty(c *RepoFileClassifier, rel string) (bool, string) {
	topSeg := topPathSegment(rel)
	if ok, reason := matchRootVendorOrMetadata(c, rel, topSeg); ok {
		return true, reason
	}
	if dir, ok := matchedThirdPartyPrefix(c, rel); ok {
		return true, "policy_third_party_dir:" + dir
	}
	if ok, reason := isUnderNestedVendorDir(c, rel); ok {
		return true, reason
	}
	if isGitAttrVendored(c, rel) {
		return true, "gitattributes_linguist_vendored"
	}
	if rootBuildArtifactDirs[topSeg] {
		return isRootBuildArtifactVendored(c, rel)
	}
	return false, ""
}

func topPathSegment(rel string) string {
	if slash := strings.IndexByte(rel, '/'); slash >= 0 {
		return rel[:slash]
	}
	return rel
}

func matchRootVendorOrMetadata(c *RepoFileClassifier, rel, topSeg string) (bool, string) {
	if repoMetadataDirs[topSeg] {
		return true, "repo_metadata_dir"
	}
	if ok, reason := isUnderVirtualEnvOrCache(c, rel); ok {
		return true, reason
	}
	spec, ok := rootVendorRegistry[topSeg]
	if ok && (spec.hasMarker(c) || isGitAttrVendored(c, rel) || c.thirdPartyDirs[topSeg]) {
		return true, spec.reason
	}
	return false, ""
}

func matchedThirdPartyPrefix(c *RepoFileClassifier, rel string) (string, bool) {
	for dir := range c.thirdPartyDirs {
		if rel == dir || strings.HasPrefix(rel, dir+"/") {
			return dir, true
		}
	}
	return "", false
}

func isRootBuildArtifactVendored(c *RepoFileClassifier, rel string) (bool, string) {
	if c.isGitRepo {
		if !isTrackedBuildFile(c, rel) || isGitIgnored(c, rel) {
			return true, "root_build_artifact_untracked_or_ignored"
		}
		return false, ""
	}
	if matchesSimpleGitIgnore(c, rel) {
		return true, "root_build_artifact_gitignored"
	}
	return false, ""
}

func isGeneratedCode(c *RepoFileClassifier, rel string, src []byte) (bool, string) {
	if HasGeneratedHeader(src) {
		return true, "standard_generated_header"
	}
	if isGitAttrGenerated(c, rel) {
		return true, "gitattributes_linguist_generated"
	}
	return false, ""
}

func isTestOrFixture(rel string) (bool, string) {
	if IsStandardTestFileName(rel) {
		return true, "standard_test_filename"
	}
	if isUnderFixtureDir(rel) {
		return true, "root_anchored_fixture_dir"
	}
	return false, ""
}

func isFixtureDirRel(rel string) bool {
	low := strings.ToLower(strings.Trim(rel, "/"))
	return low == "testdata" || low == "fixtures" || low == "__snapshots__" ||
		strings.HasSuffix(low, "/testdata") || strings.HasSuffix(low, "/__snapshots__")
}

func isUnderFixtureDir(rel string) bool {
	low := strings.ToLower(strings.Trim(rel, "/"))
	return strings.HasPrefix(low, "testdata/") || strings.HasPrefix(low, "fixtures/") ||
		strings.HasPrefix(low, "__snapshots__/") || strings.Contains(low, "/testdata/") ||
		strings.Contains(low, "/__snapshots__/")
}

func dirContainsPackageJSON(dir string) bool {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	found := false
	baseDepth := strings.Count(filepath.ToSlash(filepath.Clean(dir)), "/")
	if wErr := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || found {
			return filepath.SkipDir
		}
		depth := strings.Count(filepath.ToSlash(filepath.Clean(p)), "/") - baseDepth
		if d.IsDir() {
			if depth > 2 {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "package.json" {
			found = true
			return fs.SkipAll
		}
		return nil
	}); wErr != nil && !found {
		return false
	}
	return found
}

var gitAttrTokenValues = map[string]struct {
	isVendored bool
	val        bool
}{
	"linguist-vendored":        {isVendored: true, val: true},
	"linguist-vendored=true":   {isVendored: true, val: true},
	"-linguist-vendored":       {isVendored: true, val: false},
	"linguist-vendored=false":  {isVendored: true, val: false},
	"linguist-generated":       {isVendored: false, val: true},
	"linguist-generated=true":  {isVendored: false, val: true},
	"-linguist-generated":      {isVendored: false, val: false},
	"linguist-generated=false": {isVendored: false, val: false},
}

func parseGitAttributes(attrPath string) []gitAttrRule {
	data, err := os.ReadFile(attrPath)
	if err != nil || len(data) == 0 {
		return nil
	}
	var rules []gitAttrRule
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if r, ok := parseGitAttrLine(line); ok {
			rules = append(rules, r)
		}
	}
	return rules
}

func parseGitAttrLine(line string) (gitAttrRule, bool) {
	trim := strings.TrimSpace(line)
	if trim == "" || strings.HasPrefix(trim, "#") {
		return gitAttrRule{}, false
	}
	fields := strings.Fields(trim)
	if len(fields) < 2 {
		return gitAttrRule{}, false
	}
	r := gitAttrRule{pattern: filepath.ToSlash(strings.TrimPrefix(fields[0], "/"))}
	for _, tok := range fields[1:] {
		spec, ok := gitAttrTokenValues[tok]
		if !ok {
			continue
		}
		v := spec.val
		if spec.isVendored {
			r.vendored = &v
		} else {
			r.generated = &v
		}
	}
	return r, r.vendored != nil || r.generated != nil
}

func isGitAttrVendored(c *RepoFileClassifier, rel string) bool {
	matched := false
	for _, r := range c.gitAttrRules {
		if r.vendored != nil && matchGitAttrPattern(r.pattern, rel) {
			matched = *r.vendored
		}
	}
	return matched
}

func isGitAttrGenerated(c *RepoFileClassifier, rel string) bool {
	matched := false
	for _, r := range c.gitAttrRules {
		if r.generated != nil && matchGitAttrPattern(r.pattern, rel) {
			matched = *r.generated
		}
	}
	return matched
}

func matchGitAttrPattern(pattern, rel string) bool {
	pat := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(pattern)), "/")
	rel = strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(rel)), "/")
	if pat == "" || rel == "" {
		return false
	}
	for _, dirSuf := range []string{"/**", "/*", "/"} {
		if strings.HasSuffix(pat, dirSuf) {
			pref := strings.TrimSuffix(pat, dirSuf)
			return rel == pref || strings.HasPrefix(rel, pref+"/")
		}
	}
	if ok, err := path.Match(pat, rel); err == nil && ok {
		return true
	}
	if !strings.Contains(pat, "/") {
		ok, err := path.Match(pat, path.Base(rel))
		return err == nil && ok
	}
	return false
}

func parseSimpleGitIgnore(ignorePath string) []string {
	data, err := os.ReadFile(ignorePath)
	if err != nil || len(data) == 0 {
		return nil
	}
	var pats []string
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "!") {
			continue
		}
		pats = append(pats, strings.TrimPrefix(filepath.ToSlash(trim), "/"))
	}
	return pats
}

func matchesSimpleGitIgnore(c *RepoFileClassifier, rel string) bool {
	rel = strings.TrimPrefix(filepath.ToSlash(rel), "/")
	for _, pat := range c.gitIgnorePatterns {
		cleanPat := strings.TrimSuffix(pat, "/")
		if rel == cleanPat || strings.HasPrefix(rel, cleanPat+"/") || matchGitAttrPattern(pat, rel) {
			return true
		}
	}
	return false
}

func ensureTrackedBuildFiles(c *RepoFileClassifier) {
	if c.trackedBuildLoaded {
		return
	}
	c.trackedBuildLoaded = true
	c.trackedBuildFiles = make(map[string]bool)
	if !c.isGitRepo || c.absRoot == "" {
		return
	}
	baseCtx := c.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, 2*time.Second)
	defer cancel()
	out, err := gitindex.Command(ctx, c.absRoot, "", "ls-files", "-z", "--", "build", "dist", "target").Output()
	if err != nil || len(out) == 0 {
		return
	}
	for _, part := range bytes.Split(out, []byte{0}) {
		if p := filepath.ToSlash(strings.TrimPrefix(string(part), "./")); p != "" {
			c.trackedBuildFiles[p] = true
		}
	}
}

func hasTrackedFilesUnder(c *RepoFileClassifier, dir string) bool {
	ensureTrackedBuildFiles(c)
	pref := strings.TrimSuffix(dir, "/") + "/"
	for f := range c.trackedBuildFiles {
		if strings.HasPrefix(f, pref) && !isGitIgnored(c, f) {
			return true
		}
	}
	return false
}

func isTrackedBuildFile(c *RepoFileClassifier, rel string) bool {
	ensureTrackedBuildFiles(c)
	return c.trackedBuildFiles[rel]
}

func isGitIgnored(c *RepoFileClassifier, rel string) bool {
	if v, ok := c.ignoredCache[rel]; ok {
		return v
	}
	if !c.isGitRepo || c.absRoot == "" {
		v := matchesSimpleGitIgnore(c, rel)
		c.ignoredCache[rel] = v
		return v
	}
	baseCtx := c.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, 2*time.Second)
	defer cancel()
	err := gitindex.Command(ctx, c.absRoot, "", "check-ignore", "-q", "--", rel).Run()
	ignored := err == nil
	c.ignoredCache[rel] = ignored
	return ignored
}
