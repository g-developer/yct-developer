package crosslang

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/build"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

// GoPackageFile pairs a repo-relative Go source path with its raw file bytes for package-level analysis.
type GoPackageFile struct {
	RelPath string
	Src     []byte
}

type GoLockWitness struct {
	From, To string
	Function string
	Callee   string
}

func (c *GoLockOrderCycle) TouchesFile(matches func(string) bool) bool {
	return c.MatchingFile(matches) != ""
}

func (c *GoLockOrderCycle) MatchingFile(matches func(string) bool) string {
	if c == nil {
		return ""
	}
	for _, edge := range c.Edges {
		if matches(edge.Anchor.File) {
			return edge.Anchor.File
		}
		if matches(edge.Acquisition.File) {
			return edge.Acquisition.File
		}
		for _, call := range edge.CallChain {
			if matches(call.File) {
				return call.File
			}
		}
	}
	return ""
}

// UnconditionalGoFile is the same build-neutral check used by fixed-tree analysis.
func UnconditionalGoFile(file string, src []byte) bool {
	pf, err := parser.ParseFile(token.NewFileSet(), file, src, parser.ImportsOnly|parser.ParseComments)
	return err == nil && unconditionalGoSource(path.Base(file), src, pf)
}

// AnalyzeFixedGoLockOrder groups unconditional Go sources from one immutable tree.
func AnalyzeFixedGoLockOrder(sources []WorkspaceSourceFile, changed map[string]bool) ([]HighLevelSignal, error) {
	type packageKey struct{ dir, name string }
	packages := make(map[packageKey][]GoPackageFile)
	var order []packageKey
	for _, source := range sources {
		name := path.Base(source.RelPath)
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		pf, err := parser.ParseFile(token.NewFileSet(), source.RelPath, source.Content, parser.ImportsOnly|parser.ParseComments)
		if err != nil || !unconditionalGoSource(name, source.Content, pf) {
			continue
		}
		key := packageKey{path.Dir(source.RelPath), pf.Name.Name}
		if len(packages[key]) == 0 {
			order = append(order, key)
		}
		packages[key] = append(packages[key], GoPackageFile{RelPath: source.RelPath, Src: source.Content})
	}
	var signals []HighLevelSignal
	for _, key := range order {
		files := packages[key]
		if len(files) < 2 || !slices.ContainsFunc(files, func(f GoPackageFile) bool { return changed[f.RelPath] }) {
			continue
		}
		found, state := AnalyzeGoPackageLockOrderWithCoverage(files)
		if state != archfacts.Complete {
			return nil, fmt.Errorf("%s (%s): go-lock-order %s", key.dir, key.name, state)
		}
		signals = append(signals, found...)
	}
	return signals, nil
}

func commentHasBuildRestriction(group *ast.CommentGroup) bool {
	for _, comment := range group.List {
		if constraint.IsGoBuild(comment.Text) || constraint.IsPlusBuild(comment.Text) ||
			comment.Text == "//go:binary-only-package" {
			return true
		}
	}
	return false
}

func unconditionalGoSource(name string, src []byte, pf *ast.File) bool {
	for _, group := range pf.Comments {
		if group.Pos() >= pf.Package {
			break
		}
		if commentHasBuildRestriction(group) {
			return false
		}
	}
	for _, imp := range pf.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil || importPath == "C" {
			return false
		}
	}
	noTarget := build.Context{
		OpenFile: func(string) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(src)), nil
		},
	}
	matches, err := noTarget.MatchFile("", name)
	return err == nil && matches
}

// AnalyzeGoPackage runs single-file Go analysis across all files in a Go package together with
// the package-level cross-file Lock Order Graph and deduplication.
func AnalyzeGoPackage(files []GoPackageFile) []HighLevelSignal {
	return DeduplicateSignals(ObserveGoPackage(files))
}

// ObserveGoPackage returns file and package-graph emissions before deduplication.
func ObserveGoPackage(files []GoPackageFile) []HighLevelSignal {
	if len(files) == 0 {
		return nil
	}
	all := make([]HighLevelSignal, 0, len(files))
	for _, gf := range files {
		all = append(all, AnalyzeGoFile(gf.RelPath, gf.Src)...)
	}
	all = append(all, AnalyzeGoPackageLockOrder(files)...)
	return all
}

func AnalyzeGoPackageLockOrder(files []GoPackageFile) []HighLevelSignal {
	signals, _ := AnalyzeGoPackageLockOrderWithCoverage(files)
	return signals
}

type parsedGoLockFile struct {
	rel   string
	src   string
	lines []string
	fset  *token.FileSet
	pf    *ast.File
}

func parseGoLockFiles(files []GoPackageFile) ([]parsedGoLockFile, archfacts.CoverageState) {
	sorted := make([]GoPackageFile, len(files))
	copy(sorted, files)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].RelPath < sorted[j].RelPath })

	parsed := make([]parsedGoLockFile, 0, len(sorted))
	state := archfacts.Complete
	for _, gf := range sorted {
		fset := token.NewFileSet()
		pf, err := parser.ParseFile(fset, gf.RelPath, gf.Src, 0)
		if err != nil {
			state = archfacts.SyntaxInvalid
			continue
		}
		srcStr := string(gf.Src)
		parsed = append(parsed, parsedGoLockFile{
			rel: gf.RelPath, src: srcStr,
			lines: strings.Split(strings.ReplaceAll(srcStr, "\r\n", "\n"), "\n"),
			fset:  fset, pf: pf,
		})
	}
	return parsed, state
}

func collectKnownLockFuncs(parsed []parsedGoLockFile) map[string]bool {
	known := make(map[string]bool)
	for _, p := range parsed {
		for _, decl := range p.pf.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
				known[goFuncQualifiedName(fn)] = true
			}
		}
	}
	return known
}

func mergeCalleeLocksIntoSummary(sum *goFuncLockSummary, call callUnderLock, calleeLocks map[string]*lockAcquisition) bool {
	changed := false
	for lk, next := range calleeLocks {
		if sum.locks[lk] == nil {
			sum.locks[lk] = &lockAcquisition{
				at: archfacts.Anchor{File: call.file, Line: call.line}, next: next,
			}
			changed = true
		}
	}
	return changed
}

func propagateSummaryCallLocks(sum *goFuncLockSummary, summaries map[string]*goFuncLockSummary) bool {
	changed := false
	for _, call := range sum.calls {
		if mergeCalleeLocksIntoSummary(sum, call, summaries[call.callee].locks) {
			changed = true
		}
	}
	return changed
}

func propagateTransitiveLockAcq(orderedSummaries []*goFuncLockSummary, summaries map[string]*goFuncLockSummary) {
	changed := true
	for changed {
		changed = false
		for _, sum := range orderedSummaries {
			if propagateSummaryCallLocks(sum, summaries) {
				changed = true
			}
		}
	}
}

func keepExistingLockEdge(existing, candidate lockEdgeOrigin) bool {
	if existing.isDirect && !candidate.isDirect {
		return true
	}
	return existing.isDirect == candidate.isDirect &&
		(existing.file < candidate.file || (existing.file == candidate.file && existing.line <= candidate.line))
}

func recordLockOrderEdge(adj map[string]map[string]lockEdgeOrigin, from, to string, orig lockEdgeOrigin) {
	if from == "" || to == "" || from == to {
		return
	}
	if adj[from] == nil {
		adj[from] = make(map[string]lockEdgeOrigin)
	}
	if existing, ok := adj[from][to]; ok && keepExistingLockEdge(existing, orig) {
		return
	}
	adj[from][to] = orig
}

func addHeldLockEdges(adj map[string]map[string]lockEdgeOrigin, call callUnderLock, held string, calleeLocks map[string]*lockAcquisition) {
	for acquired, acquisition := range calleeLocks {
		if held == acquired {
			continue
		}
		recordLockOrderEdge(adj, held, acquired, lockEdgeOrigin{
			file: call.file, sym: call.sym, line: call.line, viaCall: call.callee,
			snippet: call.snippet, isDirect: false, acquisition: acquisition,
		})
	}
}

func addCallUnderLockEdges(adj map[string]map[string]lockEdgeOrigin, call callUnderLock, calleeLocks map[string]*lockAcquisition) {
	if len(calleeLocks) == 0 {
		return
	}
	for _, held := range call.heldLocks {
		addHeldLockEdges(adj, call, held, calleeLocks)
	}
}

func buildLockOrderAdjacency(orderedSummaries []*goFuncLockSummary, summaries map[string]*goFuncLockSummary) map[string]map[string]lockEdgeOrigin {
	adj := make(map[string]map[string]lockEdgeOrigin)
	for _, sum := range orderedSummaries {
		for _, pair := range sum.directEdges {
			ek := pair[0] + "->" + pair[1]
			recordLockOrderEdge(adj, pair[0], pair[1], sum.edgeOrigins[ek])
		}
		for _, call := range sum.calls {
			addCallUnderLockEdges(adj, call, summaries[call.callee].locks)
		}
	}
	return adj
}

func buildSortedLockNeighbors(adj map[string]map[string]lockEdgeOrigin) ([]string, map[string][]string) {
	nodes := make([]string, 0, len(adj))
	sortedNeighbors := make(map[string][]string, len(adj))
	for cur, edges := range adj {
		nodes = append(nodes, cur)
		neighbors := make([]string, 0, len(edges))
		for nxt := range edges {
			neighbors = append(neighbors, nxt)
		}
		sort.Strings(neighbors)
		sortedNeighbors[cur] = neighbors
	}
	sort.Strings(nodes)
	components := lockComponents(nodes, sortedNeighbors)
	for node, edges := range sortedNeighbors {
		sortedNeighbors[node] = slices.DeleteFunc(edges, func(next string) bool {
			return components[node] != components[next]
		})
	}
	return nodes, sortedNeighbors
}

func enumerateCyclesFromNode(
	start string,
	sortedNeighbors map[string][]string,
	adj map[string]map[string]lockEdgeOrigin,
	remainingEdges *int,
	signals *[]HighLevelSignal,
	state *archfacts.CoverageState,
) bool {
	const maxCycleLength = 8
	const maxSignals = 512
	var path []string
	inPath := make(map[string]bool)
	var dfs func(string) bool
	dfs = func(cur string) bool {
		path = append(path, cur)
		inPath[cur] = true
		for _, nxt := range sortedNeighbors[cur] {
			if *remainingEdges == 0 {
				return false
			}
			*remainingEdges--
			if nxt == start {
				if len(*signals) == maxSignals {
					return false
				}
				*signals = append(*signals, buildLockCycleSignal(path, adj))
			} else if nxt > start && !inPath[nxt] {
				if len(path) == maxCycleLength {
					*state = archfacts.Truncated
				} else if !dfs(nxt) {
					return false
				}
			}
		}
		delete(inPath, cur)
		path = path[:len(path)-1]
		return true
	}
	return dfs(start)
}

// AnalyzeGoPackageLockOrderWithCoverage builds a package-level lock order graph across files.
// 搜索不完整时仍保留已发现的环，但不能据此断言既有问题已消失。
func AnalyzeGoPackageLockOrderWithCoverage(files []GoPackageFile) ([]HighLevelSignal, archfacts.CoverageState) {
	if len(files) == 0 {
		return nil, archfacts.Complete
	}
	parsed, state := parseGoLockFiles(files)
	if len(parsed) == 0 {
		return nil, state
	}
	knownFuncs := collectKnownLockFuncs(parsed)
	summaries := make(map[string]*goFuncLockSummary)
	var orderedSummaries []*goFuncLockSummary
	for _, p := range parsed {
		collectFileLockSummaries(p, knownFuncs, summaries, &orderedSummaries)
	}
	propagateTransitiveLockAcq(orderedSummaries, summaries)
	adj := buildLockOrderAdjacency(orderedSummaries, summaries)
	nodes, sortedNeighbors := buildSortedLockNeighbors(adj)

	signals := make([]HighLevelSignal, 0, len(orderedSummaries))
	for _, sum := range orderedSummaries {
		signals = append(signals, sum.instanceSignals...)
	}
	remainingEdges := 200000
	for _, start := range nodes {
		if len(sortedNeighbors[start]) == 0 {
			continue
		}
		if !enumerateCyclesFromNode(start, sortedNeighbors, adj, &remainingEdges, &signals, &state) {
			return signals, archfacts.Truncated
		}
	}
	return signals, state
}

// 跨强连通分量的边不可能成环，先线性剔除，避免无环图消耗枚举预算。
func lockComponents(nodes []string, graph map[string][]string) map[string]string {
	reverse := make(map[string][]string)
	seen := make(map[string]bool)
	var finish []string
	var visit func(string)
	visit = func(node string) {
		if seen[node] {
			return
		}
		seen[node] = true
		for _, next := range graph[node] {
			reverse[next] = append(reverse[next], node)
			visit(next)
		}
		finish = append(finish, node)
	}
	for _, node := range nodes {
		visit(node)
	}
	component := make(map[string]string)
	var assign func(string, string)
	assign = func(node, root string) {
		if _, ok := component[node]; ok {
			return
		}
		component[node] = root
		for _, prev := range reverse[node] {
			assign(prev, root)
		}
	}
	for _, node := range slices.Backward(finish) {
		assign(node, node)
	}
	return component
}

func formatCycleEdgePart(from, to string, orig lockEdgeOrigin) string {
	via := ""
	if orig.viaCall != "" {
		via = " via " + orig.viaCall + "()"
	}
	return fmt.Sprintf("%s (%s:%d%s: %s -> %s)", orig.sym, orig.file, orig.line, via, from, to)
}

func buildLockCycleSignal(cycle []string, adj map[string]map[string]lockEdgeOrigin) HighLevelSignal {
	type cycleEdge struct {
		from, to string
		orig     lockEdgeOrigin
	}
	edges := make([]cycleEdge, 0, len(cycle))
	for i := 0; i < len(cycle); i++ {
		u := cycle[i]
		v := cycle[(i+1)%len(cycle)]
		edges = append(edges, cycleEdge{from: u, to: v, orig: adj[u][v]})
	}
	anchor := edges[0]
	for _, e := range edges[1:] {
		if e.orig.file > anchor.orig.file || (e.orig.file == anchor.orig.file && e.orig.line > anchor.orig.line) {
			anchor = e
		}
	}
	chainParts := make([]string, 0, len(edges))
	order := make([]GoLockWitness, 0, len(edges))
	proof := make([]GoLockOrderEdge, 0, len(edges))
	for _, e := range edges {
		chainParts = append(chainParts, formatCycleEdgePart(e.from, e.to, e.orig))
		order = append(order, GoLockWitness{From: e.from, To: e.to, Function: e.orig.sym, Callee: e.orig.viaCall})
		edge := GoLockOrderEdge{
			From: e.from, To: e.to, Function: e.orig.sym, Callee: e.orig.viaCall,
			Anchor: archfacts.Anchor{File: e.orig.file, Line: e.orig.line},
		}
		if e.orig.viaCall != "" {
			edge.CallChain = append(edge.CallChain, edge.Anchor)
		}
		acquired := e.orig.acquisition
		for acquired.next != nil {
			edge.CallChain = append(edge.CallChain, acquired.at)
			acquired = acquired.next
		}
		edge.Acquisition = acquired.at
		proof = append(proof, edge)
	}
	cycleStr := strings.Join(append(append([]string(nil), cycle...), cycle[0]), " -> ")
	detail := fmt.Sprintf("lock-order cycle %s across call graph: %s", cycleStr, strings.Join(chainParts, "; "))
	return HighLevelSignal{
		SignalID:         SigConcLockOrderInversion,
		Domain:           DomainConcurrency,
		AdapterKind:      "go",
		File:             anchor.orig.file,
		SectionOrSymbol:  anchor.orig.sym,
		LineStart:        anchor.orig.line,
		LineEnd:          anchor.orig.line,
		Severity:         "block",
		Confidence:       "high",
		Snippet:          anchor.orig.snippet,
		Detail:           detail,
		LockOrder:        order,
		GoLockOrderCycle: &GoLockOrderCycle{Edges: proof},
		Capability:       "go-lock-order",
		SuggestedAction:  "Establish and enforce a single strict global lock acquisition hierarchy across all functions and files, or unlock before invoking helpers.",
	}
}
