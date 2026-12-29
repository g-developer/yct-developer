package multilang

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/classifier"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/sql"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

var (
	cUnsafeStrRe    = regexp.MustCompile(`\b(?:strcpy|strcat|gets|sprintf)\s*\(`)
	cSystemRe       = regexp.MustCompile(`\bsystem\s*\(`)
	cGuardRe        = regexp.MustCompile(`(?m)^(?:#pragma\s+once|#ifndef\s+[A-Za-z_]\w*)`)
	sqlFloatMoneyRe = regexp.MustCompile(`(?i)\b(?:amount|amt|price|fee|balance|commission|cash|capital|principal|money|settlement)\w*\s+(?:DOUBLE\s+PRECISION|FLOAT8?|REAL)\b`)
)

// AnalyzeNonGoFile executes fast deterministic checks for TypeScript/JS, Python, C/C++, and Java files.
// Unified file classification always executes BEFORE Node/Python syntax checks so minified bundles
// and vendored third-party files never trigger false parse_or_io_error or multi_lang_security blocks.
func AnalyzeNonGoFile(path string, src []byte) (astcore.FileAnalysis, error) {
	return AnalyzeNonGoFileInRepoContext(nil, "", path, src, policy.RuntimeConfig{})
}

// AnalyzeNonGoFileInRepo classifies path relative to repoRoot before running syntax or heuristic checks.
func AnalyzeNonGoFileInRepo(repoRoot, path string, src []byte, rt policy.RuntimeConfig) (astcore.FileAnalysis, error) {
	return AnalyzeNonGoFileInRepoContext(nil, repoRoot, path, src, rt)
}

// AnalyzeNonGoFileInRepoContext classifies path relative to repoRoot using caller ctx.
func AnalyzeNonGoFileInRepoContext(ctx context.Context, repoRoot, path string, src []byte, rt policy.RuntimeConfig) (astcore.FileAnalysis, error) {
	if src == nil {
		var err error
		src, err = os.ReadFile(path)
		if err != nil {
			return astcore.FileAnalysis{}, err
		}
	}
	cls := classifier.NewRepoFileClassifierContext(ctx, repoRoot, rt).ClassifyFile(path, src)
	return AnalyzeNonGoFileWithClassificationContext(ctx, path, src, cls)
}

// AnalyzeNonGoFileWithClassification runs syntax/heuristic checks respecting a precomputed FileClassification.
func AnalyzeNonGoFileWithClassification(path string, src []byte, cls classifier.FileClassification) (astcore.FileAnalysis, error) {
	return AnalyzeNonGoFileWithClassificationContext(nil, path, src, cls)
}

// AnalyzeNonGoFileWithClassificationContext runs syntax/heuristic checks respecting cls and caller ctx.
func AnalyzeNonGoFileWithClassificationContext(ctx context.Context, path string, src []byte, cls classifier.FileClassification) (astcore.FileAnalysis, error) {
	if src == nil {
		var err error
		src, err = os.ReadFile(path)
		if err != nil {
			return astcore.FileAnalysis{}, err
		}
	}
	normPath := filepath.ToSlash(path)
	// Hard ordering invariant (§4.1.1): minified/vendored/generated files MUST be filtered BEFORE checkJSSyntaxWithNode.
	if cls.Classification == classifier.FileClassMinified || cls.Classification == classifier.FileClassVendored || cls.Classification == classifier.FileClassGenerated {
		return astcore.FileAnalysis{File: normPath, Classification: cls}, nil
	}

	ext := strings.ToLower(filepath.Ext(path))
	res := astcore.FileAnalysis{
		File:           normPath,
		IsTest:         cls.Classification == classifier.FileClassTestFixture,
		Classification: cls,
	}
	text := string(src)
	lines := strings.Split(text, "\n")
	allows := parseLineAllows(lines)
	tagSet := make(map[string]struct{})
	addTag := func(t string) { tagSet[t] = struct{}{} }
	addFinding := newNonGoFindingAdder(&res, allows)

	if handler, ok := multiLangRegistry[ext]; ok {
		if synErr := handler(multiLangAnalyzeCtx{
			ctx: ctx, ext: ext, text: text, lines: lines, isTest: res.IsTest,
			addTag: addTag, addFinding: addFinding,
		}); synErr != nil {
			return astcore.FileAnalysis{}, synErr
		}
	}
	for k := range tagSet {
		res.Tags = append(res.Tags, k)
	}
	sort.Strings(res.Tags)
	return res, nil
}

func newNonGoFindingAdder(res *astcore.FileAnalysis, allows map[int]policy.InlineAllow) func(string, int, string, string, string) {
	return func(ruleID string, line int, sym, msg, conf string) {
		f := astcore.Finding{
			RuleID: ruleID, File: res.File, Line: line, Symbol: sym, Message: msg, Confidence: conf,
		}
		if allow, ok := allows[line]; ok && allow.RuleID == ruleID {
			f.Waived, f.WaiveNote = true, allow.Reason
		} else if allow, ok := allows[line-1]; line > 1 && ok && allow.RuleID == ruleID {
			f.Waived, f.WaiveNote = true, allow.Reason
		}
		res.Findings = append(res.Findings, f)
	}
}

type multiLangAnalyzeCtx struct {
	ctx        context.Context
	ext        string
	text       string
	lines      []string
	isTest     bool
	addTag     func(string)
	addFinding func(string, int, string, string, string)
}

type multiLangHandler func(multiLangAnalyzeCtx) error

var multiLangRegistry = map[string]multiLangHandler{
	".ts":   analyzeTSorJSFile(false),
	".tsx":  analyzeTSorJSFile(false),
	".jsx":  analyzeTSorJSFile(false),
	".js":   analyzeTSorJSFile(true),
	".mjs":  analyzeTSorJSFile(true),
	".py":   analyzePythonFile,
	".c":    analyzeCandCPPFile(false),
	".cc":   analyzeCandCPPFile(false),
	".cpp":  analyzeCandCPPFile(false),
	".cxx":  analyzeCandCPPFile(false),
	".h":    analyzeCandCPPFile(true),
	".hpp":  analyzeCandCPPFile(true),
	".java": analyzeJavaFile,
	".sql":  analyzeSQLSourceFile,
}

func analyzePythonFile(ctx multiLangAnalyzeCtx) error {
	ctx.addTag("python")
	ran, synErr := checkPythonSyntax(ctx.ctx, ctx.text)
	if synErr != nil {
		return synErr
	}
	if ran {
		ctx.addTag("tier:syntax")
	} else {
		ctx.addTag("tier:heuristic")
	}
	if !ctx.isTest {
		analyzePython(ctx.lines, ctx.addTag, ctx.addFinding)
	}
	return nil
}

func analyzeCandCPPFile(isHeader bool) multiLangHandler {
	return func(ctx multiLangAnalyzeCtx) error {
		ctx.addTag("cpp")
		ctx.addTag("tier:heuristic")
		if !ctx.isTest {
			analyzeCandCPP(isHeader, ctx.text, ctx.lines, ctx.addTag, ctx.addFinding)
		}
		return nil
	}
}

func analyzeJavaFile(ctx multiLangAnalyzeCtx) error {
	ctx.addTag("java")
	ctx.addTag("tier:heuristic")
	if !ctx.isTest {
		analyzeJava(ctx.text, ctx.lines, ctx.addTag, ctx.addFinding)
	}
	return nil
}

func analyzeSQLSourceFile(ctx multiLangAnalyzeCtx) error {
	ctx.addTag("sql")
	ctx.addTag("tier:dialect")
	analyzeSQLFile(ctx.text, ctx.lines, ctx.addTag, ctx.addFinding)
	return nil
}

// IsSupportedMultiLang reports whether path has a non-Go source extension analyzed by AnalyzeNonGoFile.
func IsSupportedMultiLang(path string) bool {
	_, ok := multiLangRegistry[strings.ToLower(filepath.Ext(path))]
	return ok
}

func parseLineAllows(lines []string) map[int]policy.InlineAllow {
	out := make(map[int]policy.InlineAllow)
	for i, line := range lines {
		if allow, ok := policy.ParseInlineAllow(line); ok {
			out[i+1] = allow
		}
	}
	return out
}

func multiLineWindow(lines []string, idx, span int) string {
	end := idx + span
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[idx:end], " ")
}

func checkPythonSyntax(parentCtx context.Context, src string) (bool, error) {
	if strings.TrimSpace(src) == "" {
		return true, nil
	}
	pyBin, err := exec.LookPath("python3")
	if err != nil {
		return false, nil
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(parentCtx, 10*time.Second)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, pyBin, "-c", "import ast, sys; ast.parse(sys.stdin.read())")
	cmd.Stdin = strings.NewReader(src)
	cmd.Stdout = &out
	cmd.Stderr = &out
	if runErr := cmd.Run(); runErr != nil {
		msg := strings.TrimSpace(out.String())
		if strings.Contains(msg, "SyntaxError") || strings.Contains(msg, "IndentationError") || strings.Contains(msg, "TabError") {
			return true, fmt.Errorf("Python syntax error: %s", firstLineSummary(msg, runErr))
		}
		return false, nil
	}
	return true, nil
}

func firstLineSummary(msg string, fallback error) string {
	for _, ln := range strings.Split(msg, "\n") {
		if t := strings.TrimSpace(ln); t != "" && !strings.HasPrefix(t, "/") {
			return t
		}
	}
	if t := strings.TrimSpace(msg); t != "" {
		return t
	}
	return fallback.Error()
}

func analyzeCandCPP(isHeader bool, text string, lines []string, addTag func(string), addFinding func(string, int, string, string, string)) {
	if isHeader && !cGuardRe.MatchString(text) {
		addTag("header")
		addFinding(policy.RuleMultiLangPitfall, 1, "include_guard",
			"C/C++ header lacks #pragma once or #ifndef include guard", "medium")
	}
	inBlockComment := false
	for i, line := range lines {
		var skip bool
		inBlockComment, skip = stepCStyleCommentState(strings.TrimSpace(line), inBlockComment)
		if skip {
			continue
		}
		ln := i + 1
		if cUnsafeStrRe.MatchString(line) {
			addTag("memory_safety")
			addFinding(policy.RuleMultiLangSecurity, ln, "unsafe_c_str",
				"unbounded C string call (strcpy/strcat/sprintf/gets); use snprintf/strncpy or std::string", "high")
		}
		if cSystemRe.MatchString(line) {
			addTag("security")
			addFinding(policy.RuleMultiLangSecurity, ln, "system()",
				"system() invokes subshell and risks command injection; prefer execve/posix_spawn", "high")
		}
	}
}

func analyzeSQLFile(text string, lines []string, addTag func(string), addFinding func(string, int, string, string, string)) {
	for i, line := range lines {
		ln := i + 1
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "--") {
			continue
		}
		if sqlFloatMoneyRe.MatchString(line) {
			addTag("precision")
			addFinding(policy.RuleFloatForMoneyRisk, ln, "sql_float_money",
				"SQL monetary column uses floating-point FLOAT/REAL/DOUBLE PRECISION; use NUMERIC/DECIMAL or minor integer BIGINT", "high")
		}
	}
	sql.AnalyzeSQLHighOrder(text, addTag, addFinding)
}
