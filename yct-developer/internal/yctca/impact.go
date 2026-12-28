package yctca

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
)

// GraphRef describes a caller or affected node from CodeGraph.
type GraphRef struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	FilePath  string `json:"filePath"`
	StartLine int    `json:"startLine"`
}

// ImpactReport combines CodeGraph callers and transitive impact for a target symbol.
type ImpactReport struct {
	Symbol        string     `json:"symbol"`
	Initialized   bool       `json:"initialized"`
	Callers       []GraphRef `json:"callers,omitempty"`
	Affected      []GraphRef `json:"affected,omitempty"`
	NodeCount     int        `json:"node_count"`
	EdgeCount     int        `json:"edge_count"`
	UnavailableBy string     `json:"unavailable_by,omitempty"`
}

type contextNodeRaw struct {
	ID            string `json:"id"`
	Kind          string `json:"kind"`
	Name          string `json:"name"`
	QualifiedName string `json:"qualifiedName"`
	FilePath      string `json:"filePath"`
	StartLine     int    `json:"startLine"`
}

type contextEdgeRaw struct {
	Source string `json:"source"`
	Target string `json:"target"`
	Kind   string `json:"kind"`
	Line   int    `json:"line"`
}

type contextRespRaw struct {
	Query        string           `json:"query"`
	Nodes        []contextNodeRaw `json:"nodes"`
	Edges        []contextEdgeRaw `json:"edges"`
	RelatedFiles []string         `json:"relatedFiles"`
	Stats        struct {
		NodeCount int `json:"nodeCount"`
		EdgeCount int `json:"edgeCount"`
		FileCount int `json:"fileCount"`
	} `json:"stats"`
}

// SymbolImpact queries `codegraph node` and `codegraph context` (v1.6.0+) for symbol inside root.
func (c *Client) SymbolImpact(ctx context.Context, root, symbol string, limit int) ImpactReport {
	return c.symbolImpact(ctx, root, symbol, limit, true)
}

// SymbolCallersFast queries only `codegraph node --symbols-only` for low-latency In-Flight hook checks.
func (c *Client) SymbolCallersFast(ctx context.Context, root, symbol string, limit int) ImpactReport {
	return c.symbolImpact(ctx, root, symbol, limit, false)
}

type callerRefRaw struct {
	Name          string `json:"name"`
	QualifiedName string `json:"qualifiedName"`
	Caller        string `json:"caller"`
	Kind          string `json:"kind"`
	FilePath      string `json:"filePath"`
	Path          string `json:"path"`
	Line          int    `json:"line"`
	StartLine     int    `json:"startLine"`
}

type callersRespRaw struct {
	Symbol  string         `json:"symbol"`
	Callers []callerRefRaw `json:"callers"`
}

func (c callerRefRaw) toGraphRef() GraphRef {
	ln := c.StartLine
	if ln == 0 {
		ln = c.Line
	}
	return GraphRef{
		Name:      firstNonEmptyStr(c.QualifiedName, c.Name, c.Caller),
		Kind:      c.Kind,
		FilePath:  firstNonEmptyStr(c.FilePath, c.Path),
		StartLine: ln,
	}
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func (c *Client) symbolImpact(ctx context.Context, root, symbol string, limit int, withContext bool) ImpactReport {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	rep := ImpactReport{Symbol: symbol}
	if strings.TrimSpace(symbol) == "" {
		rep.UnavailableBy = "empty symbol"
		return rep
	}
	if limit <= 0 {
		limit = 20
	}
	ctx, cancel := context.WithTimeout(ctx, c.DefaultTimout)
	defer cancel()

	callersErrOut, callersErr := c.queryCallersJSON(ctx, absRoot, symbol, limit, &rep)
	var nodeErrOut []byte
	var nodeErr error
	if !rep.Initialized {
		nodeErrOut, nodeErr = c.queryNodeCallers(ctx, absRoot, symbol, &rep)
	}
	var ctxErrOut []byte
	var ctxErr error
	if withContext {
		ctxErrOut, ctxErr = c.queryContextImpact(ctx, absRoot, symbol, limit, &rep)
	}
	if !rep.Initialized {
		msg := strings.TrimSpace(fmt.Sprintf("%s %s %s %v %v %v", string(callersErrOut), string(nodeErrOut), string(ctxErrOut), callersErr, nodeErr, ctxErr))
		rep.UnavailableBy = strings.TrimSpace(msg)
	}
	if len(rep.Callers) > limit {
		rep.Callers = rep.Callers[:limit]
	}
	if len(rep.Affected) > limit {
		rep.Affected = rep.Affected[:limit]
	}
	return rep
}

func (c *Client) queryCallersJSON(ctx context.Context, absRoot, symbol string, limit int, rep *ImpactReport) ([]byte, error) {
	out, errOut, err := c.Runner.Run(ctx, absRoot, c.CodeGraphBin, "callers", "-p", absRoot, "-l", strconv.Itoa(limit), "-j", symbol)
	if err != nil || len(bytes.TrimSpace(out)) == 0 {
		return errOut, err
	}
	var parsed callersRespRaw
	if json.Unmarshal(out, &parsed) == nil && (parsed.Symbol != "" || len(parsed.Callers) > 0) {
		rep.Initialized = true
		converted := make([]GraphRef, 0, len(parsed.Callers))
		for _, cr := range parsed.Callers {
			converted = append(converted, cr.toGraphRef())
		}
		rep.Callers = appendUniqueGraphRefs(rep.Callers, converted)
	}
	return errOut, nil
}

func (c *Client) queryNodeCallers(ctx context.Context, absRoot, symbol string, rep *ImpactReport) ([]byte, error) {
	out, errOut, err := c.Runner.Run(ctx, absRoot, c.CodeGraphBin, "node", "-p", absRoot, "--symbols-only", symbol)
	if err != nil || len(bytes.TrimSpace(out)) == 0 {
		return errOut, err
	}
	txt := string(out)
	if !strings.Contains(txt, "not initialized") {
		rep.Initialized = true
		rep.Callers = appendUniqueGraphRefs(rep.Callers, parseCalledByTrail(txt))
	}
	return errOut, nil
}

func (c *Client) queryContextImpact(ctx context.Context, absRoot, symbol string, limit int, rep *ImpactReport) ([]byte, error) {
	out, errOut, err := c.Runner.Run(ctx, absRoot, c.CodeGraphBin, "context", "-p", absRoot, "-f", "json", "--no-code", "-n", strconv.Itoa(limit), symbol)
	if err != nil || len(bytes.TrimSpace(out)) == 0 {
		return errOut, err
	}
	var cr contextRespRaw
	if json.Unmarshal(out, &cr) != nil || (len(cr.Nodes) == 0 && cr.Stats.NodeCount == 0 && len(cr.RelatedFiles) == 0) {
		return errOut, nil
	}
	rep.Initialized = true
	rep.NodeCount = cr.Stats.NodeCount
	rep.EdgeCount = cr.Stats.EdgeCount
	byID := make(map[string]contextNodeRaw, len(cr.Nodes))
	targetIDs := make(map[string]bool)
	for _, n := range cr.Nodes {
		byID[n.ID] = n
		if isMatchingContextSymbol(n, symbol) {
			targetIDs[n.ID] = true
		}
	}
	collectContextCallersAndAffected(cr, symbol, byID, targetIDs, rep)
	return errOut, nil
}

func isMatchingContextSymbol(n contextNodeRaw, symbol string) bool {
	return n.Name == symbol || strings.HasSuffix(n.QualifiedName, "::"+symbol) || strings.HasSuffix(n.QualifiedName, "."+symbol)
}

func collectContextCallersAndAffected(
	cr contextRespRaw,
	symbol string,
	byID map[string]contextNodeRaw,
	targetIDs map[string]bool,
	rep *ImpactReport,
) {
	for _, e := range cr.Edges {
		if !targetIDs[e.Target] || (e.Kind != "calls" && e.Kind != "references") {
			continue
		}
		if src, ok := byID[e.Source]; ok {
			rep.Callers = appendUniqueGraphRefs(rep.Callers, []GraphRef{{
				Name: src.Name, Kind: src.Kind, FilePath: src.FilePath, StartLine: src.StartLine,
			}})
		}
	}
	for _, n := range cr.Nodes {
		if n.Name == symbol {
			continue
		}
		rep.Affected = appendUniqueGraphRefs(rep.Affected, []GraphRef{{
			Name: n.Name, Kind: n.Kind, FilePath: n.FilePath, StartLine: n.StartLine,
		}})
	}
}

// AffectedTestsResult captures transitive dependent test discovery via `codegraph affected -j` (with `node` fallback).
type AffectedTestsResult struct {
	Initialized              bool     `json:"initialized"`
	Truncated                bool     `json:"truncated,omitempty"`
	ChangedFiles             []string `json:"changedFiles"`
	AffectedTests            []string `json:"affectedTests"`
	TotalDependentsTraversed int      `json:"totalDependentsTraversed"`
	UnavailableBy            string   `json:"unavailable_by,omitempty"`
}

func isRecognizedTestFile(root, rel string) bool {
	return analyzer.IsRecognizedTestFile(root, rel)
}

// AffectedTests queries CodeGraph v1.6.0 transitive affected test files (falling back to node/context if needed).
func (c *Client) AffectedTests(ctx context.Context, root string, files []string) AffectedTestsResult {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	res := AffectedTestsResult{ChangedFiles: files}
	if len(files) == 0 {
		return res
	}
	ctx, cancel := context.WithTimeout(ctx, c.DefaultTimout)
	defer cancel()

	depSet := make(map[string]bool)
	testSet := make(map[string]bool)
	cleanFiles := collectCleanTargetFiles(absRoot, files, testSet)
	if len(cleanFiles) == 0 {
		return res
	}

	ok, lastErr := c.queryAffectedJSON(ctx, absRoot, cleanFiles, &res, depSet, testSet)
	if ok {
		finalizeAffectedTests(&res, testSet)
		return res
	}

	capFiles := cleanFiles
	if len(capFiles) > 16 {
		capFiles = capFiles[:16]
		res.Truncated = true
	}
	lastErr = c.collectFallbackAffected(ctx, absRoot, capFiles, &res, depSet, testSet, lastErr)
	finalizeAffectedTests(&res, testSet)
	res.TotalDependentsTraversed = len(depSet)
	if !res.Initialized && lastErr != "" {
		res.UnavailableBy = lastErr
	}
	return res
}

func (c *Client) collectFallbackAffected(
	ctx context.Context,
	absRoot string,
	capFiles []string,
	res *AffectedTestsResult,
	depSet, testSet map[string]bool,
	lastErr string,
) string {
	if errMsg := c.queryFallbackNodeAffected(ctx, absRoot, capFiles, res, depSet, testSet); errMsg != "" {
		lastErr = errMsg
	}
	if len(testSet) == 0 {
		if errMsg := c.queryFallbackContextAffected(ctx, absRoot, capFiles, res, depSet, testSet); errMsg != "" && !res.Initialized {
			lastErr = errMsg
		}
	}
	return lastErr
}

func collectCleanTargetFiles(absRoot string, files []string, testSet map[string]bool) []string {
	cleanFiles := make([]string, 0, len(files))
	for _, rel := range files {
		rel = filepath.ToSlash(strings.TrimSpace(rel))
		if rel == "" {
			continue
		}
		cleanFiles = append(cleanFiles, rel)
		if isRecognizedTestFile(absRoot, rel) {
			testSet[rel] = true
		}
	}
	return cleanFiles
}

func (c *Client) queryAffectedJSON(
	ctx context.Context,
	absRoot string,
	cleanFiles []string,
	res *AffectedTestsResult,
	depSet, testSet map[string]bool,
) (bool, string) {
	affArgs := make([]string, 0, 3+len(cleanFiles))
	affArgs = append(affArgs, "affected", "-p", absRoot, "-j")
	affArgs = append(affArgs, cleanFiles...)
	affOut, affErrOut, affErr := c.Runner.Run(ctx, absRoot, c.CodeGraphBin, affArgs...)
	if affErr != nil {
		return false, strings.TrimSpace(string(affErrOut) + " " + affErr.Error())
	}
	if len(bytes.TrimSpace(affOut)) == 0 {
		return false, ""
	}
	var parsed struct {
		AffectedTests            []string `json:"affectedTests"`
		Files                    []string `json:"files"`
		TotalDependentsTraversed int      `json:"totalDependentsTraversed"`
		Truncated                bool     `json:"truncated"`
	}
	if json.Unmarshal(affOut, &parsed) != nil || (len(parsed.AffectedTests) == 0 && len(parsed.Files) == 0 && parsed.TotalDependentsTraversed == 0) {
		return false, ""
	}
	res.Initialized = true
	res.TotalDependentsTraversed = parsed.TotalDependentsTraversed
	res.Truncated = parsed.Truncated
	addAffectedTestFiles(absRoot, parsed.AffectedTests, depSet, testSet)
	addAffectedTestFiles(absRoot, parsed.Files, depSet, testSet)
	return true, ""
}

func addAffectedTestFiles(absRoot string, items []string, depSet, testSet map[string]bool) {
	for _, tf := range items {
		tf = filepath.ToSlash(strings.TrimSpace(tf))
		if tf == "" {
			continue
		}
		depSet[tf] = true
		if isRecognizedTestFile(absRoot, tf) {
			testSet[tf] = true
		}
	}
}

func (c *Client) queryFallbackNodeAffected(
	ctx context.Context,
	absRoot string,
	capFiles []string,
	res *AffectedTestsResult,
	depSet, testSet map[string]bool,
) string {
	lastErr := ""
	for _, rel := range capFiles {
		perCtx, perCancel := context.WithTimeout(ctx, 2*time.Second)
		out, errOut, runErr := c.Runner.Run(perCtx, absRoot, c.CodeGraphBin, "node", "-p", absRoot, "-f", rel)
		perCancel()
		if runErr == nil && len(bytes.TrimSpace(out)) > 0 {
			res.Initialized = true
			txt := string(out)
			if strings.Contains(txt, " more)") {
				res.Truncated = true
			}
			for _, dep := range parseUsedByFiles(txt) {
				depSet[dep] = true
				if isRecognizedTestFile(absRoot, dep) {
					testSet[dep] = true
				}
			}
		} else if runErr != nil {
			lastErr = strings.TrimSpace(string(errOut) + " " + runErr.Error())
		}
	}
	return lastErr
}

func (c *Client) queryFallbackContextAffected(
	ctx context.Context,
	absRoot string,
	capFiles []string,
	res *AffectedTestsResult,
	depSet, testSet map[string]bool,
) string {
	queryArgs := make([]string, 0, 7+len(capFiles))
	queryArgs = append(queryArgs, "context", "-p", absRoot, "-f", "json", "--no-code", "-n", "16")
	for _, f := range capFiles {
		queryArgs = append(queryArgs, strings.TrimSuffix(filepath.Base(f), filepath.Ext(f)))
	}
	ctxOut, errOut, runErr := c.Runner.Run(ctx, absRoot, c.CodeGraphBin, queryArgs...)
	if runErr != nil {
		return strings.TrimSpace(string(errOut) + " " + runErr.Error())
	}
	if len(bytes.TrimSpace(ctxOut)) == 0 {
		return ""
	}
	var cr contextRespRaw
	if json.Unmarshal(ctxOut, &cr) == nil && (len(cr.RelatedFiles) > 0 || len(cr.Nodes) > 0) {
		res.Initialized = true
		for _, rf := range cr.RelatedFiles {
			depSet[rf] = true
			if isRecognizedTestFile(absRoot, rf) {
				testSet[rf] = true
			}
		}
	}
	return ""
}

func finalizeAffectedTests(res *AffectedTestsResult, testSet map[string]bool) {
	for t := range testSet {
		res.AffectedTests = append(res.AffectedTests, t)
	}
	sort.Strings(res.AffectedTests)
}

func graphRefKey(r GraphRef) string {
	return r.Name + "|" + r.FilePath + "|" + strconv.Itoa(r.StartLine)
}

func appendUniqueGraphRefs(dst, items []GraphRef) []GraphRef {
	seen := make(map[string]bool, len(dst))
	for _, d := range dst {
		seen[graphRefKey(d)] = true
	}
	for _, it := range items {
		k := graphRefKey(it)
		if seen[k] {
			continue
		}
		seen[k] = true
		dst = append(dst, it)
	}
	return dst
}

// parseCalledByTrail parses CodeGraph `node` lines such as:
// "**Called by ←** Foo (a/b.go:10), Bar (c/d.go:22)"
func parseCalledByTrail(txt string) []GraphRef {
	lines := strings.Split(txt, "\n")
	out := make([]GraphRef, 0, len(lines))
	for _, line := range lines {
		out = append(out, parseCalledByLine(line)...)
	}
	return out
}

func parseCalledByLine(line string) []GraphRef {
	idx := strings.Index(line, "Called by")
	if idx < 0 {
		return nil
	}
	rest := line[idx:]
	if arrow := strings.Index(rest, "←"); arrow >= 0 {
		rest = strings.TrimSpace(strings.TrimPrefix(rest[arrow+len("←"):], "**"))
	} else if colon := strings.Index(rest, ":"); colon >= 0 {
		rest = strings.TrimSpace(rest[colon+1:])
	}
	var out []GraphRef
	for _, part := range strings.Split(rest, ",") {
		part = strings.TrimSpace(part)
		if part == "" || strings.HasPrefix(part, "+") {
			continue
		}
		open := strings.LastIndex(part, "(")
		closeIdx := strings.LastIndex(part, ")")
		if open <= 0 || closeIdx <= open {
			continue
		}
		name := strings.TrimSpace(part[:open])
		loc := strings.TrimSpace(part[open+1 : closeIdx])
		file := loc
		lineNum := 0
		if c := strings.LastIndex(loc, ":"); c > 0 {
			file = loc[:c]
			if parsed, err := strconv.Atoi(loc[c+1:]); err == nil {
				lineNum = parsed
			}
		}
		out = append(out, GraphRef{Name: name, Kind: "caller", FilePath: file, StartLine: lineNum})
	}
	return out
}

// parseUsedByFiles parses CodeGraph file node summary header lines:
// "**internal/kernel/money/money.go** — 17 symbols, used by 9 files: a_test.go, b.go, +1 more"
func parseUsedByFiles(txt string) []string {
	for _, line := range strings.Split(txt, "\n") {
		if files := parseUsedByLine(line); len(files) > 0 {
			return files
		}
	}
	return nil
}

func parseUsedByLine(line string) []string {
	idx := strings.Index(line, "files:")
	if idx < 0 {
		return nil
	}
	rest := strings.TrimSpace(line[idx+len("files:"):])
	parts := strings.Split(rest, ",")
	out := make([]string, 0, len(parts))
	for _, item := range parts {
		item = strings.TrimSpace(item)
		if item == "" || strings.HasPrefix(item, "+") {
			continue
		}
		out = append(out, filepath.ToSlash(item))
	}
	return out
}
