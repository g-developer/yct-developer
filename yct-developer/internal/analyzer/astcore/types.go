package astcore

import (
	"go/ast"
	"go/token"
	"os"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/classifier"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

// RelatedLocation links a finding (such as package-wide god_struct_srp) to secondary symbol locations
// so diff-hunk filtering can detect when a change expands an existing type.
type RelatedLocation struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

// Finding describes a deterministic static finding emitted by the AST analyzer.
type Finding struct {
	RuleID           string            `json:"rule_id"`
	File             string            `json:"file"`
	Line             int               `json:"line"`
	Symbol           string            `json:"symbol,omitempty"`
	Message          string            `json:"message"`
	Waived           bool              `json:"waived,omitempty"`
	WaiveNote        string            `json:"waive_note,omitempty"`
	Confidence       string            `json:"confidence"` // high | medium
	RelatedLocations []RelatedLocation `json:"-"`
	HeldLock         string            `json:"-"`
	RawMessages      []string          `json:"-"`
	complexitySymbol string
}

// SetComplexitySymbol attaches the normalized declaration symbol for complexity comparisons.
func (f *Finding) SetComplexitySymbol(sym string) {
	if f != nil {
		f.complexitySymbol = sym
	}
}

// PatternEvidence 属于执行分派、创建或转换的声明，同包声明只能帮助解析绑定。
type PatternEvidence struct {
	Symbol                 string
	Strategy, Factory, FSM bool
}

// FileAnalysis summarizes extracted AST signals, exported symbols, and findings.
type FileAnalysis struct {
	File                 string                           `json:"file"`
	Package              string                           `json:"package"`
	IsTest               bool                             `json:"is_test"`
	Classification       classifier.FileClassification    `json:"classification,omitempty"`
	HasConcurrency       bool                             `json:"has_concurrency"`
	HasMutex             bool                             `json:"has_mutex,omitempty"`
	HasSQLTx             bool                             `json:"has_sql_tx,omitempty"`
	HasSQLRead           bool                             `json:"has_sql_read,omitempty"`
	HasGoroutine         bool                             `json:"has_goroutine,omitempty"`
	HasDeferInLoop       bool                             `json:"has_defer_in_loop,omitempty"`
	HasHTTPClient        bool                             `json:"has_http_client,omitempty"`
	HasFloatMoney        bool                             `json:"has_float_money,omitempty"`
	HasWeakCrypto        bool                             `json:"has_weak_crypto,omitempty"`
	HasLayerViolation    bool                             `json:"has_layer_violation,omitempty"`
	HasSyncOnce          bool                             `json:"has_sync_once,omitempty"`
	HasFactoryFunc       bool                             `json:"has_factory_func,omitempty"`
	HasStrategyConstruct bool                             `json:"has_strategy_construct,omitempty"`
	PatternEvidence      []PatternEvidence                `json:"-"`
	Imports              []string                         `json:"imports,omitempty"`
	Tags                 []string                         `json:"tags"`
	ExportedDecls        []string                         `json:"exported_decls,omitempty"`
	DeclaredSymbols      []string                         `json:"declared_symbols,omitempty"`
	DeclaredIfaces       []string                         `json:"declared_ifaces,omitempty"`
	Functions            []string                         `json:"functions,omitempty"`
	CalledSymbols        []string                         `json:"called_symbols,omitempty"`
	ReferencedSymbols    []string                         `json:"referenced_symbols,omitempty"`
	Findings             []Finding                        `json:"findings,omitempty"`
	functionComplexity   map[string][]*ComplexityMeasures `json:"-"`
}

// InitFunctionComplexity initializes the per-symbol complexity map on fa.
func (fa *FileAnalysis) InitFunctionComplexity() {
	if fa != nil && fa.functionComplexity == nil {
		fa.functionComplexity = make(map[string][]*ComplexityMeasures)
	}
}

// HasFunctionComplexity reports whether complexity tracking was enabled for fa.
func (fa *FileAnalysis) HasFunctionComplexity() bool {
	return fa != nil && fa.functionComplexity != nil
}

// FunctionComplexityLen returns the number of tracked complexity symbols.
func (fa *FileAnalysis) FunctionComplexityLen() int {
	if fa == nil {
		return 0
	}
	return len(fa.functionComplexity)
}

// RecordFunctionComplexity records a complexity sample (or nil sentinel on duplicate symbol).
func (fa *FileAnalysis) RecordFunctionComplexity(sym string, cm *ComplexityMeasures) {
	if fa != nil && fa.functionComplexity != nil {
		fa.functionComplexity[sym] = append(fa.functionComplexity[sym], cm)
	}
}

// ExcludeFunctionComplexity drops a symbol declared in another file of the same package.
func (fa *FileAnalysis) ExcludeFunctionComplexity(sym string) {
	if fa != nil && fa.functionComplexity != nil {
		delete(fa.functionComplexity, sym)
	}
}

// PkgASTFile pairs a parsed AST file with its file set and normalized path.
type PkgASTFile struct {
	Path string
	Fset *token.FileSet
	File *ast.File
}

// PkgSymbolSets tracks package-level string constants, static maps, interfaces, and variables.
type PkgSymbolSets struct {
	ConstStrs  map[string]bool
	StaticMaps map[string]bool
	Ifaces     map[string]bool
	PkgVars    map[string]bool
}

// GoClassPolicy defines how a FileClass is parsed and audited for Go sources.
type GoClassPolicy struct {
	SkipParse          bool
	IsTest             bool
	CollectComplexity  bool
	GeneratedDeclsOnly bool
}

// GoClassRegistry maps each FileClass to its Go analysis policy.
var GoClassRegistry = map[classifier.FileClass]GoClassPolicy{
	classifier.FileClassVendored:    {SkipParse: true},
	classifier.FileClassMinified:    {SkipParse: true},
	classifier.FileClassTestFixture: {IsTest: true},
	classifier.FileClassFirstParty:  {CollectComplexity: true},
	classifier.FileClassGenerated:   {GeneratedDeclsOnly: true},
}

// NewGoFindingAdder returns a helper that records waived or active findings into res.
func NewGoFindingAdder(
	path string,
	fset *token.FileSet,
	lineComments map[int]policy.InlineAllow,
	res *FileAnalysis,
) func(string, token.Pos, string, string, string, []RelatedLocation) {
	normPath := filepath.ToSlash(path)
	return func(ruleID string, pos token.Pos, sym, msg, conf string, related []RelatedLocation) {
		line := fset.Position(pos).Line
		finding := Finding{
			RuleID: ruleID, File: normPath, Line: line, Symbol: sym, Message: msg, Confidence: conf, RelatedLocations: related,
		}
		if allow, ok := lineComments[line]; ok && allow.RuleID == ruleID {
			finding.Waived, finding.WaiveNote = true, allow.Reason
		} else if allow, ok := lineComments[line-1]; ok && allow.RuleID == ruleID {
			finding.Waived, finding.WaiveNote = true, allow.Reason
		}
		MarkAnalysisRuleFlags(ruleID, res)
		res.Findings = append(res.Findings, finding)
	}
}

// MarkAnalysisRuleFlags sets summary booleans on FileAnalysis for specific rules.
func MarkAnalysisRuleFlags(ruleID string, res *FileAnalysis) {
	switch ruleID {
	case policy.RuleFloatForMoneyRisk:
		res.HasFloatMoney = true
	case policy.RuleDependencyLayerRisk:
		res.HasLayerViolation = true
	case policy.RuleWeakCryptoRand, policy.RuleHardcodedFallbackSecret:
		res.HasWeakCrypto = true
	case policy.RuleHTTPNoTimeout:
		res.HasHTTPClient = true
	}
}

// CollectCommentAllows collects inline waiver directives from file comments keyed by line number.
func CollectCommentAllows(fset *token.FileSet, f *ast.File) map[int]policy.InlineAllow {
	out := make(map[int]policy.InlineAllow)
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			if allow, ok := policy.ParseInlineAllow(c.Text); ok {
				out[fset.Position(c.Pos()).Line] = allow
			}
		}
	}
	return out
}

// ResolveLayerRelPath resolves path relative to repoRoot using forward slashes when inside repoRoot.
func ResolveLayerRelPath(repoRoot, path string) string {
	layerPath := filepath.ToSlash(path)
	if repoRoot == "" {
		return layerPath
	}
	absRoot, err1 := filepath.Abs(repoRoot)
	absFile, err2 := filepath.Abs(path)
	if err1 == nil && err2 == nil {
		if rel, relErr := filepath.Rel(absRoot, absFile); relErr == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	return layerPath
}

// HasGoModFile reports whether dir contains a regular go.mod file.
func HasGoModFile(dir string) bool {
	if dir == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(dir, "go.mod"))
	return err == nil && !info.IsDir()
}

// FindGoModRoot walks up up to 8 parent directories from startDir looking for go.mod.
func FindGoModRoot(startDir string) string {
	dir := startDir
	for i := 0; i < 8 && dir != "" && dir != "/"; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return startDir
}

// GoModuleRoot returns the nearest enclosing module root for dir, or "".
func GoModuleRoot(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	root := FindGoModRoot(abs)
	if !HasGoModFile(root) {
		return ""
	}
	return root
}
