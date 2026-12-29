package diff

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

// FuncSpan records the line range of a parsed Go function or method declaration.
type FuncSpan struct {
	Name      string
	ShortName string
	StartLine int
	EndLine   int
}

func splitNormalizedLines(src []byte) []string {
	s := strings.ReplaceAll(string(src), "\r\n", "\n")
	if s == "" {
		return nil
	}
	lines := strings.Split(s, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func trimDiffPrefixSuffix(a, b []string, untouched map[int]int) (int, int) {
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		untouched[prefix+1] = prefix + 1
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		aIdx := len(a) - 1 - suffix
		bIdx := len(b) - 1 - suffix
		untouched[bIdx+1] = aIdx + 1
		suffix++
	}
	return prefix, suffix
}

func greedyLineDiff(aMid, bMid []string, prefix int, changedAfter map[int]bool, untouched map[int]int) {
	aPos := make(map[string][]int, len(aMid))
	for i, ln := range aMid {
		aPos[ln] = append(aPos[ln], i)
	}
	lastA := -1
	for j, ln := range bMid {
		matched := false
		for _, ai := range aPos[ln] {
			if ai > lastA {
				untouched[prefix+j+1] = prefix + ai + 1
				lastA = ai
				matched = true
				break
			}
		}
		if !matched {
			changedAfter[prefix+j+1] = true
		}
	}
}

func buildLCSMatrix(aMid, bMid []string) [][]int {
	m, n := len(aMid), len(bMid)
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if aMid[i] == bMid[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	return dp
}

func dpLineDiff(aMid, bMid []string, prefix int, changedAfter map[int]bool, untouched map[int]int) {
	m, n := len(aMid), len(bMid)
	dp := buildLCSMatrix(aMid, bMid)
	i, j := 0, 0
	for i < m && j < n {
		switch {
		case aMid[i] == bMid[j]:
			untouched[prefix+j+1] = prefix + i + 1
			i++
			j++
		case dp[i+1][j] >= dp[i][j+1]:
			i++
		default:
			changedAfter[prefix+j+1] = true
			j++
		}
	}
	for ; j < n; j++ {
		changedAfter[prefix+j+1] = true
	}
}

// ComputeLineDiff aligns after lines to before lines using prefix/suffix trim + bounded DP LCS.
// Lines in after that were inserted or modified appear in changedAfter (1-based).
// Unchanged lines map 1-based after line -> 1-based before line in untouchedAfterToBefore.
func ComputeLineDiff(before, after []byte) (changedAfter map[int]bool, untouchedAfterToBefore map[int]int) {
	a := splitNormalizedLines(before)
	b := splitNormalizedLines(after)
	changedAfter = make(map[int]bool, len(b))
	untouchedAfterToBefore = make(map[int]int, len(b))
	if len(b) == 0 {
		return changedAfter, untouchedAfterToBefore
	}
	if len(a) == 0 {
		for j := 1; j <= len(b); j++ {
			changedAfter[j] = true
		}
		return changedAfter, untouchedAfterToBefore
	}
	prefix, suffix := trimDiffPrefixSuffix(a, b, untouchedAfterToBefore)
	aMid := a[prefix : len(a)-suffix]
	bMid := b[prefix : len(b)-suffix]
	if len(bMid) == 0 {
		return changedAfter, untouchedAfterToBefore
	}
	if len(aMid) == 0 {
		for j := range bMid {
			changedAfter[prefix+j+1] = true
		}
		return changedAfter, untouchedAfterToBefore
	}
	const maxDPSizes = 1500
	if len(aMid) > maxDPSizes || len(bMid) > maxDPSizes {
		greedyLineDiff(aMid, bMid, prefix, changedAfter, untouchedAfterToBefore)
		return changedAfter, untouchedAfterToBefore
	}
	dpLineDiff(aMid, bMid, prefix, changedAfter, untouchedAfterToBefore)
	return changedAfter, untouchedAfterToBefore
}

// BaselineMatcher matches post-edit findings against pre-edit baseline findings across line shifts.
type BaselineMatcher struct {
	beforeLines            []string
	afterLines             []string
	afterSpans             []FuncSpan
	changedAfter           map[int]bool
	untouchedAfterToBefore map[int]int
	lineCounts             map[string]int
	fileLevelCounts        map[string]int
}

// ChangedAfterLines returns the 1-based changed line set in the post-edit file.
func (m *BaselineMatcher) ChangedAfterLines() map[int]bool {
	if m == nil {
		return nil
	}
	return m.changedAfter
}

func baselineLineKey(line int, ruleID, symbol string) string {
	return strconv.Itoa(line) + "|" + ruleID + "|" + symbol
}

// NewBaselineMatcher constructs a BaselineMatcher comparing before and after source bytes.
func NewBaselineMatcher(before, after []byte, beforeFindings []analyzer.Finding) *BaselineMatcher {
	changedAfter, untouched := ComputeLineDiff(before, after)
	bm := &BaselineMatcher{
		beforeLines:            splitNormalizedLines(before),
		afterLines:             splitNormalizedLines(after),
		afterSpans:             ParseGoFuncSpans(after),
		changedAfter:           changedAfter,
		untouchedAfterToBefore: untouched,
		lineCounts:             make(map[string]int, len(beforeFindings)),
		fileLevelCounts:        make(map[string]int),
	}
	for _, bf := range beforeFindings {
		if bf.Line <= 0 || bf.Symbol == "deep_js_nesting" {
			bm.fileLevelCounts[bf.RuleID+"|"+bf.Symbol]++
			continue
		}
		bm.lineCounts[baselineLineKey(bf.Line, bf.RuleID, bf.Symbol)]++
	}
	return bm
}

var dataflowSensitiveRules = map[string]bool{
	policy.RuleSQLStringConcatRisk:        true,
	policy.RuleIgnoredErrorRisk:           true,
	policy.RuleSQLTxMissingRollback:       true,
	policy.RuleLockWithoutDeferUnlock:     true,
	policy.RuleResourceLeakAndErr:         true,
	policy.RuleGoroutineLifecycleLeak:     true,
	policy.RuleIOInsideLock:               true,
	policy.RuleSQLQueryInLoop:             true,
	policy.RuleHandlerCtxDetached:         true,
	policy.RuleIdempotencyFallthrough:     true,
	policy.RuleUncheckedTypeAssertion:     true,
	policy.RuleRollbackContextRisk:        true,
	policy.RuleZipBombSizeHeader:          true,
	policy.RuleEmptyRowsSilentFallback:    true,
	policy.RuleNonAtomicCheckThenExternal: true,
	policy.RuleHostHeaderTrustFallback:    true,
	policy.RuleSiblingInvariantMismatch:   true,
	policy.RuleMultiLangSecurity:          true,
	policy.RuleMultiLangPitfall:           true,
	policy.RuleUnboundedReadAll:           true,
}

func isDataflowSensitiveRule(ruleID string) bool {
	return dataflowSensitiveRules[ruleID]
}

func findSmallestSpanAtLine(spans []FuncSpan, line int) (FuncSpan, bool) {
	var best FuncSpan
	found := false
	for _, sp := range spans {
		if line >= sp.StartLine && line <= sp.EndLine && (!found || (sp.EndLine-sp.StartLine) < (best.EndLine-best.StartLine)) {
			best = sp
			found = true
		}
	}
	return best, found
}

func (m *BaselineMatcher) enclosingFuncSpan(line int, symbol string) (FuncSpan, bool) {
	if len(m.afterSpans) == 0 {
		return FuncSpan{}, false
	}
	if best, found := findSmallestSpanAtLine(m.afterSpans, line); found {
		return best, true
	}
	if symbol == "" {
		return FuncSpan{}, false
	}
	for _, sp := range m.afterSpans {
		if sp.Name == symbol || sp.ShortName == symbol {
			return sp, true
		}
	}
	return FuncSpan{}, false
}

func (m *BaselineMatcher) hasUpstreamEditInFunc(afterLine int, symbol string) bool {
	sp, ok := m.enclosingFuncSpan(afterLine, symbol)
	if !ok {
		return false
	}
	limit := min(afterLine, sp.EndLine)
	for ln := sp.StartLine; ln < limit; ln++ {
		if m.changedAfter[ln] {
			return true
		}
	}
	for ln := sp.StartLine + 1; ln <= limit; ln++ {
		curOld, okCur := m.untouchedAfterToBefore[ln]
		prevOld, okPrev := m.untouchedAfterToBefore[ln-1]
		if !okCur || !okPrev || curOld != prevOld+1 {
			return true
		}
	}
	return false
}

func (m *BaselineMatcher) matchFileLevel(f analyzer.Finding) bool {
	k := f.RuleID + "|" + f.Symbol
	if m.fileLevelCounts[k] > 0 {
		m.fileLevelCounts[k]--
		return true
	}
	return false
}

func (m *BaselineMatcher) matchUntouchedLine(f analyzer.Finding) bool {
	oldLine, ok := m.untouchedAfterToBefore[f.Line]
	if !ok || f.Line-1 >= len(m.afterLines) || oldLine-1 >= len(m.beforeLines) {
		return false
	}
	if strings.TrimSpace(m.afterLines[f.Line-1]) != strings.TrimSpace(m.beforeLines[oldLine-1]) {
		return false
	}
	k := baselineLineKey(oldLine, f.RuleID, f.Symbol)
	if m.lineCounts[k] > 0 {
		m.lineCounts[k]--
		return true
	}
	return false
}

// MatchAndConsume reports whether f matches an unconsumed baseline finding and consumes it.
func (m *BaselineMatcher) MatchAndConsume(f analyzer.Finding) bool {
	if m == nil {
		return false
	}
	if f.Line <= 0 || f.Symbol == "deep_js_nesting" {
		return m.matchFileLevel(f)
	}
	if m.changedAfter[f.Line] {
		return false
	}
	if isDataflowSensitiveRule(f.RuleID) && m.hasUpstreamEditInFunc(f.Line, f.Symbol) {
		return false
	}
	return m.matchUntouchedLine(f)
}

// ParseGoFuncSpans parses function and method line spans from Go source bytes.
func ParseGoFuncSpans(src []byte) []FuncSpan {
	if len(src) == 0 {
		return nil
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "", src, 0)
	if err != nil || f == nil {
		return nil
	}
	var out []FuncSpan
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Name == nil {
			continue
		}
		full := fd.Name.Name
		if fd.Recv != nil && len(fd.Recv.List) > 0 {
			if recv := receiverTypeIdentName(fd.Recv.List[0].Type); recv != "" {
				full = recv + "." + fd.Name.Name
			}
		}
		out = append(out, FuncSpan{
			Name:      full,
			ShortName: fd.Name.Name,
			StartLine: fset.Position(fd.Pos()).Line,
			EndLine:   fset.Position(fd.End()).Line,
		})
	}
	return out
}

func unwrapReceiverExpr(expr ast.Expr) (ast.Expr, bool) {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return t.X, true
	case *ast.IndexExpr:
		return t.X, true
	case *ast.IndexListExpr:
		return t.X, true
	}
	return expr, false
}

func receiverTypeIdentName(expr ast.Expr) string {
	for {
		next, unwrapped := unwrapReceiverExpr(expr)
		if unwrapped {
			expr = next
			continue
		}
		if id, ok := expr.(*ast.Ident); ok {
			return id.Name
		}
		return ""
	}
}

// TouchedFunctionSet returns function names whose span overlaps changedLines.
func TouchedFunctionSet(spans []FuncSpan, changedLines map[int]bool) map[string]bool {
	out := make(map[string]bool)
	if len(spans) == 0 || len(changedLines) == 0 {
		return out
	}
	for _, sp := range spans {
		for ln := range changedLines {
			if ln >= sp.StartLine && ln <= sp.EndLine {
				out[sp.Name] = true
				out[sp.ShortName] = true
				break
			}
		}
	}
	return out
}

func spanTouchesChangedLines(sLine, eLine int, changedAfter map[int]bool) bool {
	for ln := range changedAfter {
		if ln >= sLine && ln <= eLine {
			return true
		}
	}
	return false
}

func recordTouchedDeclNames(decl ast.Decl, touched map[string]bool) {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		if d.Name == nil || !d.Name.IsExported() {
			return
		}
		touched[d.Name.Name] = true
		if d.Recv != nil && len(d.Recv.List) > 0 {
			if r := receiverTypeIdentName(d.Recv.List[0].Type); r != "" {
				touched[r+"."+d.Name.Name] = true
				touched["(*"+r+")."+d.Name.Name] = true
			}
		}
	case *ast.GenDecl:
		for _, spec := range d.Specs {
			if ts, ok := spec.(*ast.TypeSpec); ok && ts.Name.IsExported() {
				touched[ts.Name.Name] = true
			}
		}
	}
}

func collectTouchedGoDecls(after []byte, changedAfter map[int]bool) map[string]bool {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "", after, 0)
	if err != nil || f == nil {
		return nil
	}
	touched := make(map[string]bool)
	for _, decl := range f.Decls {
		sLine := fset.Position(decl.Pos()).Line
		eLine := fset.Position(decl.End()).Line
		if spanTouchesChangedLines(sLine, eLine, changedAfter) {
			recordTouchedDeclNames(decl, touched)
		}
	}
	return touched
}

// TouchedExportedDecls returns the subset of exportedDecls whose declarations touch changed lines between before and after.
func TouchedExportedDecls(before, after []byte, exportedDecls []string) []string {
	if len(exportedDecls) == 0 {
		return nil
	}
	if len(before) == 0 {
		if len(exportedDecls) > 3 {
			return exportedDecls[:3]
		}
		return exportedDecls
	}
	changedAfter, _ := ComputeLineDiff(before, after)
	if len(changedAfter) == 0 {
		return nil
	}
	touched := collectTouchedGoDecls(after, changedAfter)
	if len(touched) == 0 {
		return nil
	}
	var out []string
	for _, d := range exportedDecls {
		short := d
		if idx := strings.LastIndex(short, "."); idx >= 0 {
			short = short[idx+1:]
		}
		if touched[d] || touched[short] {
			out = append(out, d)
		}
	}
	return out
}
