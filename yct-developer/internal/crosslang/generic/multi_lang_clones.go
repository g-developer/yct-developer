package generic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
)

var (
	pyDefHeaderRe       = regexp.MustCompile(`^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)`)
	pyAssignRe          = regexp.MustCompile(`^(?:for\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:in\b|(?::[^=]+)?=\s*)`)
	tsCloneFuncHeaderRe = regexp.MustCompile(`^(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)`)
	tsVarDeclRe         = regexp.MustCompile(`^(?:for\s*\(\s*)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	cloneIdentToken     = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*|"[^"\n]*"|'[^'\n]*'|\d+|==|!=|<=|>=|&&|\|\||[+\-*/=<>!.,:;()[\]{}]`)
)

type scriptBlock struct {
	sym        string
	start, end int
	params     []string
	lines      []string
}

func isScriptCloneTestPath(rel string) bool {
	low := strings.ToLower(rel)
	return strings.Contains(low, "_test.") || strings.Contains(low, "/test_") ||
		strings.HasPrefix(low, "test_") || strings.Contains(low, ".test.") ||
		strings.Contains(low, ".spec.") || strings.Contains(low, ".min.")
}

func appendNormalizedLineTokens(trimmed string, bindings map[string]string, localDecls map[string]bool, buf *bytes.Buffer) int {
	locs := cloneIdentToken.FindAllStringIndex(trimmed, -1)
	for _, span := range locs {
		tok := trimmed[span[0]:span[1]]
		isDotProp := span[0] > 0 && trimmed[span[0]-1] == '.'
		isCallTarget := span[1] < len(trimmed) && trimmed[span[1]] == '('
		if !isDotProp && !isCallTarget && (bindings[tok] != "" || localDecls[tok]) {
			if v, ok := bindings[tok]; ok {
				tok = v
			} else {
				v = "local" + strconv.Itoa(len(bindings))
				bindings[tok] = v
				tok = v
			}
		}
		buf.WriteString(tok)
		buf.WriteByte(0)
	}
	buf.WriteByte('\n')
	return len(locs)
}

func normalizeScriptFunctionTokens(lines []string, paramNames []string, localDecls map[string]bool) ([]byte, int, int) {
	bindings := make(map[string]string, len(paramNames)+len(localDecls))
	for _, p := range paramNames {
		if p != "" && p != "self" && p != "cls" {
			bindings[p] = "local" + strconv.Itoa(len(bindings))
		}
	}
	var buf bytes.Buffer
	stmtCount, tokCount := 0, 0
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		stmtCount++
		tokCount += appendNormalizedLineTokens(trimmed, bindings, localDecls, &buf)
	}
	return buf.Bytes(), stmtCount, tokCount
}

func parseParamList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(part), "**"), "*"))
		if idx := strings.IndexAny(part, ":="); idx >= 0 {
			part = strings.TrimSpace(part[:idx])
		}
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func scanPythonBlockEnd(rawLines []string, startIdx, baseIndent int) ([]string, int) {
	var body []string
	end := startIdx + 1
	for j := startIdx + 1; j < len(rawLines); j++ {
		trimmed := strings.TrimSpace(rawLines[j])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if len(rawLines[j])-len(strings.TrimLeft(rawLines[j], " \t")) <= baseIndent {
			break
		}
		end = j + 1
		body = append(body, rawLines[j])
	}
	return body, end
}

func collectPythonBlocks(content []byte) []scriptBlock {
	rawLines := strings.Split(string(content), "\n")
	var out []scriptBlock
	for i := 0; i < len(rawLines); i++ {
		m := pyDefHeaderRe.FindStringSubmatch(rawLines[i])
		if m == nil {
			continue
		}
		body, end := scanPythonBlockEnd(rawLines, i, len(m[1]))
		if len(body) > 0 {
			out = append(out, scriptBlock{sym: m[2], start: i + 1, end: end, params: parseParamList(m[3]), lines: body})
		}
	}
	return out
}

func scanTSBlockEnd(rawLines []string, startIdx int) ([]string, int) {
	depth, end := 0, startIdx+1
	started := false
	var body []string
	for j := startIdx; j < len(rawLines); j++ {
		depth += strings.Count(rawLines[j], "{") - strings.Count(rawLines[j], "}")
		if strings.Contains(rawLines[j], "{") {
			started = true
		}
		if j > startIdx {
			body = append(body, rawLines[j])
		}
		end = j + 1
		if started && depth <= 0 {
			break
		}
	}
	if len(body) > 1 {
		return body[:len(body)-1], end
	}
	return nil, end
}

func collectTSBlocks(content []byte) []scriptBlock {
	rawLines := strings.Split(string(content), "\n")
	var out []scriptBlock
	for i := 0; i < len(rawLines); i++ {
		m := tsCloneFuncHeaderRe.FindStringSubmatch(strings.TrimSpace(rawLines[i]))
		if m == nil || !strings.Contains(rawLines[i], "{") {
			continue
		}
		if body, end := scanTSBlockEnd(rawLines, i); len(body) > 0 {
			out = append(out, scriptBlock{sym: m[1], start: i + 1, end: end, params: parseParamList(m[2]), lines: body})
		}
	}
	return out
}

func recordScriptLocals(lines []string, localRe *regexp.Regexp) map[string]bool {
	locals := map[string]bool{}
	for _, ln := range lines {
		if m := localRe.FindStringSubmatch(strings.TrimSpace(ln)); m != nil {
			locals[m[1]] = true
		}
	}
	return locals
}

func analyzeScriptBlocksInFile(
	ctx context.Context,
	input protocol.WorkspaceSourceFile,
	blocks []scriptBlock,
	localRe *regexp.Regexp,
	minStmts int,
	buckets map[[32]byte]protocol.CloneCandidate,
) []protocol.HighLevelSignal {
	var out []protocol.HighLevelSignal
	reportedPeers := map[string]bool{}
	for _, blk := range blocks {
		if ctx.Err() != nil {
			return out
		}
		norm, stmts, toks := normalizeScriptFunctionTokens(blk.lines, blk.params, recordScriptLocals(blk.lines, localRe))
		if stmts < minStmts || toks < 45 {
			continue
		}
		fp := sha256.Sum256(norm)
		cur := protocol.CloneCandidate{File: input.RelPath, Symbol: blk.sym, Line: blk.start, End: blk.end}
		if prior, exists := buckets[fp]; !exists {
			buckets[fp] = cur
		} else if prior.File != cur.File || prior.Symbol != cur.Symbol {
			out = appendScriptCloneSignals(out, prior, cur, input.LangKind, reportedPeers)
		}
	}
	return out
}

func appendScriptCloneSignals(
	out []protocol.HighLevelSignal,
	prior, cur protocol.CloneCandidate,
	lang string,
	reportedPeers map[string]bool,
) []protocol.HighLevelSignal {
	key := prior.File + "\x00" + prior.Symbol + "\x00" + cur.Symbol
	if reportedPeers[key] {
		return out
	}
	reportedPeers[key] = true
	detail := "Large normalized " + lang + " logic fragments match at " + prior.File + ":" + strconv.Itoa(prior.Line) +
		" (" + prior.Symbol + ") and " + cur.File + ":" + strconv.Itoa(cur.Line) +
		" (" + cur.Symbol + "); this is a syntactic clone candidate, not proof of semantic equivalence."
	for _, anchor := range []protocol.CloneCandidate{prior, cur} {
		out = append(out, protocol.HighLevelSignal{
			SignalID: protocol.SigGoLogicClone, Domain: protocol.DomainArchitecture, AdapterKind: lang,
			File: anchor.File, SectionOrSymbol: anchor.Symbol, LineStart: anchor.Line, LineEnd: anchor.End,
			Severity: "advisory", Confidence: "medium", Detail: detail,
			SuggestedAction: "Compare contracts and extract a shared parameterized helper if the sibling logic intentionally shares invariants.",
		})
	}
	return out
}

// AnalyzeMultiLangLogicClones detects substantial normalized Python and TypeScript/JS structural clones.
func AnalyzeMultiLangLogicClones(ctx context.Context, files []protocol.WorkspaceSourceFile) ([]protocol.HighLevelSignal, error) {
	pyBuckets := map[[32]byte]protocol.CloneCandidate{}
	tsBuckets := map[[32]byte]protocol.CloneCandidate{}
	ordered := append([]protocol.WorkspaceSourceFile(nil), files...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].RelPath < ordered[j].RelPath })
	var out []protocol.HighLevelSignal
	for _, input := range ordered {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if isScriptCloneTestPath(input.RelPath) {
			continue
		}
		switch input.LangKind {
		case "python":
			out = append(out, analyzeScriptBlocksInFile(ctx, input, collectPythonBlocks(input.Content), pyAssignRe, 9, pyBuckets)...)
		case "ts", "typescript", "js", "jsx", "tsx", "javascript":
			out = append(out, analyzeScriptBlocksInFile(ctx, input, collectTSBlocks(input.Content), tsVarDeclRe, 8, tsBuckets)...)
		}
	}
	return out, ctx.Err()
}
