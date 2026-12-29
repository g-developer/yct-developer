package classifier

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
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
