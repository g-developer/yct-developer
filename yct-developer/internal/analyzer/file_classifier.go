package analyzer

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

// FileClass identifies the canonical file form & ownership class for Track A and Profiler routing.
type FileClass string

const (
	FileClassFirstParty  FileClass = "first_party_source"
	FileClassVendored    FileClass = "vendored_or_third_party"
	FileClassMinified    FileClass = "minified_or_bundle"
	FileClassGenerated   FileClass = "generated_code"
	FileClassTestFixture FileClass = "test_or_fixture"
	FileClassDocsOnly    FileClass = "docs_only"
)

// FileProvenance identifies the ownership origin of a classified file.
type FileProvenance string

const (
	ProvenanceFirstParty        FileProvenance = "first_party"
	ProvenanceThirdParty        FileProvenance = "third_party"
	ProvenanceThirdPartyPatched FileProvenance = "third_party_patched"
	ProvenanceGenerated         FileProvenance = "generated"
	ProvenanceUnknown           FileProvenance = "unknown"
)

// FileClassification captures the unified root-anchored classification and diff anti-bypass signals for a file.
type FileClassification struct {
	File                      string         `json:"file"`
	Classification            FileClass      `json:"classification"`
	Provenance                FileProvenance `json:"provenance"`
	Reason                    string         `json:"reason"`
	GeneratedHeaderIntroduced bool           `json:"generated_header_introduced,omitempty"`
	WaiverIntroduced          bool           `json:"waiver_introduced,omitempty"`
	WaiverLines               []int          `json:"waiver_lines,omitempty"`
	WaiverRules               []string       `json:"waiver_rules,omitempty"`
	ThirdPartyPatched         bool           `json:"third_party_patched,omitempty"`
}

// SkippedFileRecord records a file excluded (fully or partially) from Track A heuristics for report transparency.
type SkippedFileRecord struct {
	File           string         `json:"file"`
	Classification FileClass      `json:"classification"`
	Provenance     FileProvenance `json:"provenance"`
	Reason         string         `json:"reason"`
}

type gitAttrRule struct {
	pattern   string
	vendored  *bool
	generated *bool
}

// RepoFileClassifier provides unified root-anchored classification across all repository walkers and diff paths.
type RepoFileClassifier struct {
	ctx                context.Context
	absRoot            string
	isGitRepo          bool
	hasVendorModules   bool
	hasNodeModulesPkg  bool
	thirdPartyDirs     map[string]bool
	gitAttrRules       []gitAttrRule
	gitIgnorePatterns  []string
	trackedBuildFiles  map[string]bool
	trackedBuildLoaded bool
	ignoredCache       map[string]bool
	subVendor          *nestedVendorCache
}

type nestedVendorCache struct {
	mu      sync.Mutex
	entries map[string]bool
}

var (
	genHeaderGoRe    = regexp.MustCompile(`^//\s*Code generated\b.*\bDO NOT EDIT\.`)
	genHeaderAtRe    = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_-])@generated\b`)
	genHeaderToolRe  = regexp.MustCompile(`(?i)\bgenerated\s+by\s+(?:protoc|sqlc|openapi|ent|buf|mockgen|stringer|wire|oapi-codegen|swagger)\b`)
	sourceMapComment = regexp.MustCompile(`(?i)^//[#@]\s*sourceMappingURL=`)
)

// NewRepoFileClassifier initializes a root-anchored classifier using repository marker evidence,
// .gitattributes, .gitignore, git tracking metadata, and policy.RuntimeConfig.
func NewRepoFileClassifier(repoRoot string, rt policy.RuntimeConfig) *RepoFileClassifier {
	return NewRepoFileClassifierContext(nil, repoRoot, rt)
}

// NewRepoFileClassifierContext initializes a root-anchored classifier scoped to caller ctx.
func NewRepoFileClassifierContext(ctx context.Context, repoRoot string, rt policy.RuntimeConfig) *RepoFileClassifier {
	absRoot := repoRoot
	if repoRoot != "" {
		if a, err := filepath.Abs(repoRoot); err == nil {
			absRoot = a
		}
	}
	c := &RepoFileClassifier{
		ctx:            ctx,
		absRoot:        absRoot,
		thirdPartyDirs: make(map[string]bool, len(rt.ThirdPartyDirs)),
		ignoredCache:   make(map[string]bool),
		subVendor:      &nestedVendorCache{entries: make(map[string]bool)},
	}
	for _, d := range rt.ThirdPartyDirs {
		if norm := strings.Trim(filepath.ToSlash(strings.TrimSpace(d)), "/"); norm != "" {
			c.thirdPartyDirs[norm] = true
		}
	}
	if absRoot == "" {
		return c
	}
	if _, err := os.Stat(filepath.Join(absRoot, ".git")); err == nil {
		c.isGitRepo = true
	}
	if info, err := os.Stat(filepath.Join(absRoot, "vendor", "modules.txt")); err == nil && !info.IsDir() {
		c.hasVendorModules = true
	}
	c.hasNodeModulesPkg = dirContainsPackageJSON(filepath.Join(absRoot, "node_modules"))
	c.gitAttrRules = parseGitAttributes(filepath.Join(absRoot, ".gitattributes"))
	c.gitIgnorePatterns = parseSimpleGitIgnore(filepath.Join(absRoot, ".gitignore"))
	return c
}

// NormalizeRel converts path into a clean slash-separated repository-relative path.
func (c *RepoFileClassifier) NormalizeRel(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if filepath.IsAbs(p) && c != nil && c.absRoot != "" {
		if r, err := filepath.Rel(c.absRoot, p); err == nil && !strings.HasPrefix(r, "..") {
			p = r
		}
	}
	p = strings.TrimPrefix(filepath.ToSlash(filepath.Clean(p)), "./")
	if p == "." {
		return ""
	}
	return p
}

// ShouldSkipWalkDir reports whether a directory at repo-relative path rel should be skipped during WalkDir.
// Always skips VCS/tool metadata dirs (.git, .codegraph, .serena, .yct-dev) and root-anchored vendored dirs
// with verified marker evidence. Never skips internal/build or tracked build/ci directories.
func (c *RepoFileClassifier) ShouldSkipWalkDir(rel string) bool {
	return shouldSkipDir(c, rel, false)
}

// ShouldSkipWalkDirForSource is like ShouldSkipWalkDir and also skips fixture directories (testdata/, fixtures/, __snapshots__/).
func (c *RepoFileClassifier) ShouldSkipWalkDirForSource(rel string) bool {
	return shouldSkipDir(c, rel, true)
}

// ClassifyFile classifies a repository file by root-anchored ownership, minified/bundle heuristics,
// generated code headers, and test/fixture conventions.
func (c *RepoFileClassifier) ClassifyFile(relPath string, src []byte) FileClassification {
	rel := c.NormalizeRel(relPath)
	if rel == "" {
		rel = filepath.ToSlash(strings.TrimPrefix(filepath.Clean(relPath), "./"))
	}
	// 1. vendored_or_third_party (root-anchored + marker evidence)
	if ok, reason := isVendoredOrThirdParty(c, rel); ok {
		return FileClassification{File: rel, Classification: FileClassVendored, Provenance: ProvenanceThirdParty, Reason: reason}
	}
	// 2. minified_or_bundle (BEFORE any syntax check such as Node --check!)
	if ok, reason := isMinifiedOrBundle(rel, src); ok {
		return FileClassification{File: rel, Classification: FileClassMinified, Provenance: ProvenanceThirdParty, Reason: reason}
	}
	// 3. generated_code (first 20 lines standard header or .gitattributes linguist-generated)
	if ok, reason := isGeneratedCode(c, rel, src); ok {
		return FileClassification{File: rel, Classification: FileClassGenerated, Provenance: ProvenanceGenerated, Reason: reason}
	}
	// 4. test_or_fixture (standard test filenames or root-anchored fixture dirs)
	if ok, reason := isTestOrFixture(rel); ok {
		return FileClassification{File: rel, Classification: FileClassTestFixture, Provenance: ProvenanceFirstParty, Reason: reason}
	}
	// 5. docs_only (pure prose/documentation files; NEVER contract/config files like SQL/Proto/YAML/Dockerfile/nginx/sysctl)
	if ok, reason := isDocsOnlyFile(rel); ok {
		return FileClassification{File: rel, Classification: FileClassDocsOnly, Provenance: ProvenanceFirstParty, Reason: reason}
	}
	// 6. first_party_source
	return FileClassification{File: rel, Classification: FileClassFirstParty, Provenance: ProvenanceFirstParty, Reason: "controlled_first_party_source"}
}

// ClassifyDiffFile classifies a file within a diff and evaluates anti-bypass guardrails:
//   - modifying an existing vendored file -> provenance=third_party_patched
//   - introducing a generated header in diff -> GeneratedHeaderIntroduced=true (escalates to audit_required)
//   - introducing an inline waiver (`// yct:allow` / `// yct-dev:allow`) in diff -> WaiverIntroduced=true (escalates to audit_required)
func (c *RepoFileClassifier) ClassifyDiffFile(relPath string, currSrc, baseSrc []byte, isExistingModified bool) FileClassification {
	cls := c.ClassifyFile(relPath, currSrc)
	if cls.Classification == FileClassVendored && isExistingModified {
		cls.Provenance = ProvenanceThirdPartyPatched
		cls.ThirdPartyPatched = true
	}
	if HasGeneratedHeader(currSrc) && !HasGeneratedHeader(baseSrc) {
		cls.GeneratedHeaderIntroduced = true
	}
	if cls.Classification == FileClassFirstParty || cls.Classification == FileClassGenerated || cls.Classification == FileClassTestFixture {
		lines, rules := DetectDiffIntroducedWaivers(currSrc, baseSrc)
		if len(lines) > 0 {
			cls.WaiverIntroduced = true
			cls.WaiverLines = lines
			cls.WaiverRules = rules
		}
	}
	return cls
}

// IsRecognizedTestFile reports whether rel is an executable unit/integration test file
// (and NOT a fixture under testdata/fixtures/__snapshots__ or vendored directory).
func IsRecognizedTestFile(repoRoot, rel string) bool {
	c := NewRepoFileClassifier(repoRoot, policy.RuntimeConfig{})
	norm := c.NormalizeRel(rel)
	if norm == "" {
		return false
	}
	if ok, _ := isVendoredOrThirdParty(c, norm); ok || isUnderFixtureDir(norm) {
		return false
	}
	return IsStandardTestFileName(norm)
}

// IsStandardTestFileName reports whether path matches standard Go/JS/TS/Python/Java test naming conventions.
func IsStandardTestFileName(rel string) bool {
	low := strings.ToLower(filepath.ToSlash(strings.TrimSpace(rel)))
	base := path.Base(low)
	if strings.HasSuffix(base, "_test.go") {
		return true
	}
	for _, ext := range []string{".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"} {
		if strings.HasSuffix(base, ".test"+ext) || strings.HasSuffix(base, ".spec"+ext) {
			return true
		}
	}
	if strings.HasSuffix(base, ".py") && (strings.HasPrefix(base, "test_") || strings.HasSuffix(base, "_test.py")) {
		return true
	}
	origBase := path.Base(filepath.ToSlash(strings.TrimSpace(rel)))
	return strings.HasSuffix(origBase, "Test.java") || strings.HasSuffix(origBase, "Tests.java") || strings.HasSuffix(origBase, "IT.java")
}

// HasGeneratedHeader reports whether the first 20 lines of src contain a standard code-generator header.
func HasGeneratedHeader(src []byte) bool {
	if len(src) == 0 {
		return false
	}
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	limit := min(len(lines), 20)
	for i := 0; i < limit; i++ {
		if lineMatchesGeneratedHeader(strings.TrimSpace(lines[i])) {
			return true
		}
	}
	return false
}

func lineMatchesGeneratedHeader(line string) bool {
	if line == "" {
		return false
	}
	if genHeaderGoRe.MatchString(line) {
		return true
	}
	if !isCommentLine(line) {
		return false
	}
	if !strings.Contains(strings.ToLower(line), "@not-generated") && genHeaderAtRe.MatchString(line) {
		return true
	}
	return genHeaderToolRe.MatchString(line)
}

// DetectDiffIntroducedWaivers returns 1-based line numbers and rule IDs of inline allow comments
// (`// yct:allow ...` or `// yct-dev:allow ...`) newly introduced in currSrc compared to baseSrc.
func DetectDiffIntroducedWaivers(currSrc, baseSrc []byte) ([]int, []string) {
	if len(currSrc) == 0 {
		return nil, nil
	}
	currLines := strings.Split(strings.ReplaceAll(string(currSrc), "\r\n", "\n"), "\n")
	baseCounts := make(map[string]int)
	if len(baseSrc) > 0 {
		for _, bl := range strings.Split(strings.ReplaceAll(string(baseSrc), "\r\n", "\n"), "\n") {
			if allow, ok := policy.ParseInlineAllow(bl); ok {
				baseCounts[allow.RuleID+"|"+allow.Reason]++
			}
		}
	}
	var lines []int
	var rules []string
	for idx, cl := range currLines {
		allow, ok := policy.ParseInlineAllow(cl)
		if !ok {
			continue
		}
		key := allow.RuleID + "|" + allow.Reason
		if baseCounts[key] > 0 {
			baseCounts[key]--
			continue
		}
		lines = append(lines, idx+1)
		rules = append(rules, allow.RuleID)
	}
	return lines, rules
}

// SummarizeSkippedByClass returns sorted per-class counts for transparent report display.
func SummarizeSkippedByClass(skipped []SkippedFileRecord) map[string]int {
	if len(skipped) == 0 {
		return nil
	}
	counts := make(map[string]int, len(skipped))
	for _, s := range skipped {
		counts[string(s.Classification)]++
	}
	return counts
}

// FormatSkippedSummary formats a compact deterministic summary of skipped file classes.
func FormatSkippedSummary(counts map[string]int) string {
	if len(counts) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+itoaSmall(counts[k]))
	}
	return strings.Join(parts, ",")
}

func itoaSmall(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

var (
	contractConfigExts = map[string]bool{
		".sql": true, ".proto": true, ".avsc": true, ".graphql": true, ".gql": true, ".thrift": true,
		".yaml": true, ".yml": true, ".json": true, ".toml": true, ".conf": true, ".ini": true,
		".cfg": true, ".env": true, ".hcl": true, ".tf": true,
	}
	contractConfigExactFiles = map[string]bool{
		"go.mod":         true,
		"go.sum":         true,
		"package.json":   true,
		"pyproject.toml": true,
	}
	contractConfigPrefixes = []string{"dockerfile", "docker-compose", "compose.", "nginx", "sysctl", "makefile"}
	contractConfigDirParts = []string{"/migrations/", "/schema/", "/k8s/", "/helm/", "/openapi", "/proto/"}
	docsOnlyExactFilenames = map[string]bool{
		"license": true, "licence": true, "notice": true, "authors": true,
		"changelog": true, "copying": true, "readme": true,
	}
)

// IsContractOrConfigFile reports whether rel is a schema, API contract, migration, or infrastructure
// config file that MUST NEVER be skipped as docs_only (RFC-001 v1.2.1 §4.1.1 / P0-A).
func IsContractOrConfigFile(rel string) bool {
	norm := strings.ToLower(filepath.ToSlash(strings.TrimSpace(rel)))
	base := path.Base(norm)
	if contractConfigExts[path.Ext(base)] || contractConfigExactFiles[base] {
		return true
	}
	return hasAnyPrefix(base, contractConfigPrefixes) || hasAnySubstr(norm, contractConfigDirParts)
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func hasAnySubstr(s string, parts []string) bool {
	for _, p := range parts {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

func isDocsOnlyFile(rel string) (bool, string) {
	if IsContractOrConfigFile(rel) {
		return false, ""
	}
	norm := strings.ToLower(filepath.ToSlash(strings.TrimSpace(rel)))
	base := path.Base(norm)
	ext := path.Ext(base)
	switch ext {
	case ".md", ".mdx", ".rst", ".adoc", ".txt":
		return true, "docs_only_extension:" + ext
	}
	if docsOnlyExactFilenames[base] {
		return true, "docs_only_filename:" + base
	}
	return false, ""
}
