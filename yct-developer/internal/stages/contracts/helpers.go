package contracts

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

// AppendUniqueStr appends val to dst if not already present.
func AppendUniqueStr(dst []string, val string) []string {
	for _, existing := range dst {
		if existing == val {
			return dst
		}
	}
	return append(dst, val)
}

// AppendUniqueSlice returns a copy of base with unique elements from extras appended.
func AppendUniqueSlice(base, extras []string) []string {
	out := append([]string(nil), base...)
	for _, e := range extras {
		out = AppendUniqueStr(out, e)
	}
	return out
}

// ContainsAny reports whether s contains any of subs.
func ContainsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// ContainsAnySlice reports whether lowercased text contains any trimmed non-empty term in terms.
func ContainsAnySlice(text string, terms []string) bool {
	for _, t := range terms {
		lt := strings.ToLower(strings.TrimSpace(t))
		if lt != "" && strings.Contains(text, lt) {
			return true
		}
	}
	return false
}

// SplitTokenSet splits s into lowercased alphanumeric/underscore tokens (and sub-tokens split on '_').
func SplitTokenSet(s string) map[string]bool {
	out := make(map[string]bool)
	fields := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_')
	})
	for _, f := range fields {
		if f != "" {
			out[f] = true
			for _, sub := range strings.Split(f, "_") {
				if sub != "" {
					out[sub] = true
				}
			}
		}
	}
	return out
}

// ContainsWholeToken reports whether toks contains any of wants.
func ContainsWholeToken(toks map[string]bool, wants ...string) bool {
	for _, w := range wants {
		if toks[w] {
			return true
		}
	}
	return false
}

// ContainsStringInList reports whether target is an exact member of sl.
func ContainsStringInList(sl []string, target string) bool {
	for _, s := range sl {
		if s == target {
			return true
		}
	}
	return false
}

// NormalizeRelPath converts p into a clean slash-separated path relative to absRoot when inside it.
func NormalizeRelPath(absRoot, p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if filepath.IsAbs(p) && absRoot != "" {
		if r, err := filepath.Rel(absRoot, p); err == nil && !strings.HasPrefix(r, "..") {
			p = r
		} else {
			realRoot, err1 := filepath.EvalSymlinks(absRoot)
			realP, err2 := filepath.EvalSymlinks(p)
			if err1 == nil && err2 == nil {
				if r2, err3 := filepath.Rel(realRoot, realP); err3 == nil && !strings.HasPrefix(r2, "..") {
					p = r2
				}
			}
		}
	}
	return filepath.ToSlash(strings.TrimPrefix(filepath.Clean(p), "./"))
}

// ResolveAbsPath joins targetFile onto root when targetFile is relative.
func ResolveAbsPath(root, targetFile string) string {
	if filepath.IsAbs(targetFile) || root == "" {
		return targetFile
	}
	return filepath.Join(root, targetFile)
}

// SafeSessionSlug normalizes sessionID to a filesystem-safe identifier.
func SafeSessionSlug(sessionID string) string {
	raw := strings.TrimSpace(sessionID)
	if raw == "" {
		return ""
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, raw)
}

// WriteAtomicFile writes data to path via a temporary file in the same directory and rename.
func WriteAtomicFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".plan-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		if closeErr := tmp.Close(); closeErr != nil {
			return err
		}
		if rmErr := os.Remove(tmpName); rmErr != nil {
			return err
		}
		return err
	}
	if err := tmp.Close(); err != nil {
		if rmErr := os.Remove(tmpName); rmErr != nil {
			return err
		}
		return err
	}
	return os.Rename(tmpName, path)
}

// DirExists reports whether pkgRel under absRoot exists as a directory.
func DirExists(absRoot, pkgRel string) bool {
	p := absRoot
	clean := strings.TrimPrefix(filepath.ToSlash(pkgRel), "./")
	if clean != "" && clean != "." {
		p = filepath.Join(absRoot, clean)
	}
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

// NormalizeTargetSym strips Go receiver parentheses and pointer markers from a symbol name.
func NormalizeTargetSym(sym string) string {
	s := strings.TrimSpace(sym)
	if strings.HasPrefix(s, "(*") {
		if closeIdx := strings.Index(s, ")."); closeIdx > 2 {
			s = s[2:closeIdx] + "." + s[closeIdx+2:]
		}
	}
	if strings.HasPrefix(s, "(") {
		if closeIdx := strings.Index(s, ")."); closeIdx > 1 {
			s = strings.TrimPrefix(s[1:closeIdx], "*") + "." + s[closeIdx+2:]
		}
	}
	return strings.TrimPrefix(s, "*")
}

// CollectAllRepoFiles walks absRoot and returns sorted Go and supported multi-language file paths.
func CollectAllRepoFiles(absRoot string, clf *analyzer.RepoFileClassifier) []string {
	if clf == nil {
		clf = analyzer.NewRepoFileClassifier(absRoot, policy.RuntimeConfig{})
	}
	var files []string
	if walkErr := filepath.WalkDir(absRoot, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, relErr := filepath.Rel(absRoot, p)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && clf.ShouldSkipWalkDir(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".go") || analyzer.IsSupportedMultiLang(d.Name()) {
			files = append(files, rel)
		}
		return nil
	}); walkErr != nil {
		return files
	}
	sort.Strings(files)
	return files
}

var extToQueryLang = map[string]string{
	".go": "go", ".py": "python", ".ts": "typescript", ".tsx": "typescript",
	".js": "typescript", ".jsx": "typescript", ".mjs": "typescript", ".vue": "typescript",
	".java": "java", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp",
	".sql": "sql", ".rs": "rust", ".kt": "kotlin", ".cs": "csharp", ".rb": "ruby", ".swift": "swift", ".proto": "protobuf",
}

// HasGoModUnderRoot reports whether go.mod exists at absRoot or one directory level below it.
func HasGoModUnderRoot(absRoot string) bool {
	if info, err := os.Stat(filepath.Join(absRoot, "go.mod")); err == nil && info.Mode().IsRegular() {
		return true
	}
	entries, err := os.ReadDir(absRoot)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		candidate := filepath.Join(absRoot, entry.Name(), "go.mod")
		if info, statErr := os.Stat(candidate); statErr == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

// DetectQueryLanguage returns the primary inferred retrieval language for files.
func DetectQueryLanguage(absRoot string, files []string) string {
	langs := DetectQueryLanguages(absRoot, files)
	if len(langs) > 0 {
		return langs[0]
	}
	return ""
}

// DetectQueryLanguages infers up to 4 unique query languages from file extensions and go.mod presence.
func DetectQueryLanguages(absRoot string, files []string) []string {
	seen := make(map[string]bool)
	var langs []string
	for _, f := range files {
		ext := strings.ToLower(filepath.Ext(strings.TrimSpace(f)))
		if l := extToQueryLang[ext]; l != "" && !seen[l] {
			seen[l] = true
			langs = append(langs, l)
			if len(langs) >= 4 {
				break
			}
		}
	}
	if len(langs) == 0 && absRoot != "" && HasGoModUnderRoot(absRoot) {
		langs = append(langs, "go")
	}
	return langs
}

// Non-Go symbol declaration regexes shared across pre and post stages.
var (
	NonGoJSDeclRe  = regexp.MustCompile(`(?m)^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function|class|interface|type)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	NonGoJSVarFnRe = regexp.MustCompile(`(?m)^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=`)
	NonGoPyDeclRe  = regexp.MustCompile(`(?m)^\s*(?:async\s+)?(?:def|class)\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	NonGoSQLDeclRe = regexp.MustCompile(`(?im)^\s*create\s+(?:or\s+replace\s+)?(?:table|view|function|procedure|trigger)\s+(?:if\s+not\s+exists\s+)?([A-Za-z_][A-Za-z0-9_.]*)`)

	nonGoDeclRegexes = map[string][]*regexp.Regexp{
		".js": {NonGoJSDeclRe, NonGoJSVarFnRe}, ".jsx": {NonGoJSDeclRe, NonGoJSVarFnRe},
		".mjs": {NonGoJSDeclRe, NonGoJSVarFnRe}, ".cjs": {NonGoJSDeclRe, NonGoJSVarFnRe},
		".ts": {NonGoJSDeclRe, NonGoJSVarFnRe}, ".tsx": {NonGoJSDeclRe, NonGoJSVarFnRe},
		".py": {NonGoPyDeclRe}, ".sql": {NonGoSQLDeclRe},
	}
)

// ExtractNonGoDeclaredSymbols extracts declared top-level symbols from JS/TS/Python/SQL source.
func ExtractNonGoDeclaredSymbols(ext, src string) []string {
	regexes := nonGoDeclRegexes[ext]
	if len(regexes) == 0 {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, re := range regexes {
		for _, m := range re.FindAllStringSubmatch(src, -1) {
			if len(m) >= 2 && m[1] != "" && !seen[m[1]] {
				seen[m[1]] = true
				out = append(out, m[1])
			}
		}
	}
	return out
}

// FormatSignatureBreakMessage formats an exported API or wire break issue message.
func FormatSignatureBreakMessage(baseRef, pkgRel string, br analyzer.SignatureBreak) string {
	switch br.Axis {
	case "wire_compat":
		return fmt.Sprintf("wire serialization contract mutated vs %s in %s for %s: %s -> %s (reason=%s)", baseRef, pkgRel, br.Symbol, br.Before, br.After, br.ReasonCode)
	case "additive_struct_field":
		msg := fmt.Sprintf("public struct %s in %s added exported field(s) (%s); external_callers=%s", br.Symbol, pkgRel, br.After, br.ExternalCallers)
		if len(br.UnkeyedCallers) > 0 {
			msg += fmt.Sprintf("; unkeyed composite literals detected at [%s]", strings.Join(br.UnkeyedCallers, ", "))
		}
		return msg
	default:
		return fmt.Sprintf("exported signature changed vs %s in %s for %s: %s -> %s", baseRef, pkgRel, br.Symbol, br.Before, br.After)
	}
}

// StageFileClassPolicy encodes file classification audit policy flags.
type StageFileClassPolicy uint8

const (
	ClassFlagRecordSkipped StageFileClassPolicy = 1 << iota
	ClassFlagSkipAll
	ClassFlagSkipHeuristics
	ClassFlagRunHighOrder
	ClassFlagCountAudited
)

// Has reports whether flag is enabled in p.
func (p StageFileClassPolicy) Has(flag StageFileClassPolicy) bool {
	return p&flag != 0
}

var stageFileClassPolicyRegistry = map[analyzer.FileClass]StageFileClassPolicy{
	analyzer.FileClassFirstParty:  ClassFlagRunHighOrder | ClassFlagCountAudited,
	analyzer.FileClassVendored:    ClassFlagRecordSkipped | ClassFlagSkipAll,
	analyzer.FileClassMinified:    ClassFlagRecordSkipped | ClassFlagSkipAll,
	analyzer.FileClassGenerated:   ClassFlagRecordSkipped | ClassFlagSkipHeuristics,
	analyzer.FileClassTestFixture: ClassFlagRecordSkipped,
	analyzer.FileClassDocsOnly:    ClassFlagRecordSkipped,
}

// LookupStageFileClassPolicy returns the audit policy flags for a classified file.
func LookupStageFileClassPolicy(class analyzer.FileClass) StageFileClassPolicy {
	if pol, ok := stageFileClassPolicyRegistry[class]; ok {
		return pol
	}
	return ClassFlagRecordSkipped
}

// PkgOverlay stores in-memory overlay files and deletes for one Go package directory.
type PkgOverlay struct {
	AbsDir  string
	Files   map[string][]byte // basename -> content
	Deletes map[string]bool
}

// HookCandidateCallerFile tracks modified exported Go declarations during In-Flight checks.
type HookCandidateCallerFile struct {
	Rel           string
	DiskBytes     []byte
	Src           []byte
	ExportedDecls []string
}

// InFlightEnv holds immutable execution inputs for an In-Flight run.
type InFlightEnv struct {
	Ctx     context.Context
	AbsRoot string
	Pol     policy.Policy
	Opts    HookOptions
	CA      CodeIntelClient
	Rep     *GateReport
	Clf     *analyzer.RepoFileClassifier
}

// InFlightMutations tracks reconstructed mutations and overlays during an In-Flight run.
type InFlightMutations struct {
	PkgOverlays          map[string]*PkgOverlay
	FinalDeleted         map[string]bool
	IsPostTool           bool
	EmittedKeys          map[string]bool
	CandidateCallerFiles []HookCandidateCallerFile
	OverlayFiles         map[string][]byte
	TxResolver           *analyzer.TxPackageResolver
	TableOwnership       *crosslang.TableOwnershipIndex
	MutatedGoFiles       []string
}

// InFlightASTMetrics tracks AST parsing progress and retrieval hints during In-Flight checks.
type InFlightASTMetrics struct {
	Tags              []string
	QueryTokens       []string
	ASTParsedCount    int
	ASTHeuristicCount int
	ASTFailed         bool
	UnsupportedExt    string
}

// InFlightRunState holds the mutable state shared across In-Flight checks and audits.
type InFlightRunState struct {
	Env  InFlightEnv
	Muts InFlightMutations
	Ast  InFlightASTMetrics
}

// EmitUnique deduplicates iss by key and appends it to the In-Flight GateReport.
func (s *InFlightRunState) EmitUnique(iss Issue) {
	if iss.File != "" {
		iss.File = NormalizeRelPath(s.Env.AbsRoot, iss.File)
	}
	if s.Muts.EmittedKeys == nil {
		s.Muts.EmittedKeys = make(map[string]bool)
	}
	k := iss.RuleID + "|" + iss.File + "|" + strconv.Itoa(iss.Line) + "|" + iss.Symbol + "|" + iss.Scope
	unique := !s.Muts.EmittedKeys[k]
	s.Muts.EmittedKeys[k] = true
	AppendObservedIssue(s.Env.Rep, s.Env.Pol, iss, unique)
}

// GetOverlay returns or initializes the package overlay for relFile.
func (s *InFlightRunState) GetOverlay(relFile string) *PkgOverlay {
	dirRel := filepath.ToSlash(filepath.Dir(relFile))
	ov, ok := s.Muts.PkgOverlays[dirRel]
	if !ok {
		absDir := s.Env.AbsRoot
		if dirRel != "." && dirRel != "" {
			absDir = filepath.Join(s.Env.AbsRoot, dirRel)
		}
		ov = &PkgOverlay{AbsDir: absDir, Files: make(map[string][]byte), Deletes: make(map[string]bool)}
		s.Muts.PkgOverlays[dirRel] = ov
	}
	return ov
}

// ComputeFinalDeletedMap computes the net deleted relative paths across mutations.
func ComputeFinalDeletedMap(absRoot string, mutations []FileMutation) map[string]bool {
	finalDeleted := make(map[string]bool, len(mutations))
	for _, m := range mutations {
		tRel := NormalizeRelPath(absRoot, m.TargetFile)
		if tRel == "" {
			continue
		}
		switch m.Op {
		case MutationDelete:
			finalDeleted[tRel] = true
		case MutationRename:
			destRel := NormalizeRelPath(absRoot, m.MoveTo)
			if destRel != "" && destRel != tRel {
				finalDeleted[tRel] = true
				delete(finalDeleted, destRel)
			}
		default:
			delete(finalDeleted, tRel)
		}
	}
	return finalDeleted
}

// CollectInFlightOverlayFiles gathers Go file content overlays keyed by repository-relative path.
func CollectInFlightOverlayFiles(absRoot string, mutations []FileMutation) map[string][]byte {
	out := make(map[string][]byte)
	for _, mut := range mutations {
		if mut.Op == MutationDelete || !mut.HasContent {
			continue
		}
		target := mut.TargetFile
		if mut.Op == MutationRename && mut.MoveTo != "" {
			target = mut.MoveTo
		}
		rel := NormalizeRelPath(absRoot, target)
		if rel != "" && strings.HasSuffix(rel, ".go") {
			out[rel] = mut.Content
		}
	}
	return out
}

// MutationBaseState describes whether pre-mutation baseline bytes are present, absent, or unavailable.
type MutationBaseState uint8

const (
	MutationBaseUnavailable MutationBaseState = iota
	MutationBasePresent
	MutationBaseAbsent
)
