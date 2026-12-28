package crosslang

import (
	"fmt"
	"sort"
	"strings"
)

type genericLockEdge struct {
	from, to string
	sym      string
	line     int
	viaCall  string
	snippet  string
}

type genericFuncLockInfo struct {
	sym         string
	line        int
	directLocks map[string]bool
	directEdges []genericLockEdge
	callsHeld   []struct {
		held    []string
		callee  string
		line    int
		snippet string
	}
	allCalls []string
}

func indexGenericFuncsByName(funcs []*genericFuncLockInfo) map[string]*genericFuncLockInfo {
	byName := make(map[string]*genericFuncLockInfo, len(funcs)*2)
	for _, fn := range funcs {
		byName[fn.sym] = fn
		if dot := strings.LastIndexByte(fn.sym, '.'); dot >= 0 && dot+1 < len(fn.sym) {
			short := fn.sym[dot+1:]
			if _, exists := byName[short]; !exists {
				byName[short] = fn
			}
		}
	}
	return byName
}

func propagateCalleeLocks(
	fn *genericFuncLockInfo,
	byName map[string]*genericFuncLockInfo,
	transLocks map[*genericFuncLockInfo]map[string]bool,
) bool {
	changed := false
	for _, calleeName := range fn.allCalls {
		target := byName[calleeName]
		if target == nil || target == fn {
			continue
		}
		for lk := range transLocks[target] {
			if !transLocks[fn][lk] {
				transLocks[fn][lk] = true
				changed = true
			}
		}
	}
	return changed
}

func buildGenericTransitiveLocks(
	funcs []*genericFuncLockInfo,
	byName map[string]*genericFuncLockInfo,
) map[*genericFuncLockInfo]map[string]bool {
	transLocks := make(map[*genericFuncLockInfo]map[string]bool, len(funcs))
	for _, fn := range funcs {
		m := make(map[string]bool, len(fn.directLocks))
		for lk := range fn.directLocks {
			m[lk] = true
		}
		transLocks[fn] = m
	}
	changed := true
	for changed {
		changed = false
		for _, fn := range funcs {
			if propagateCalleeLocks(fn, byName, transLocks) {
				changed = true
			}
		}
	}
	return transLocks
}

func preferLockEdge(ex, e genericLockEdge) bool {
	if ex.viaCall == "" && e.viaCall != "" {
		return true
	}
	return (ex.viaCall == "") == (e.viaCall == "") && ex.line <= e.line
}

func recordGenericLockEdge(adj map[string]map[string]genericLockEdge, e genericLockEdge) {
	if e.from == "" || e.to == "" || e.from == e.to {
		return
	}
	if adj[e.from] == nil {
		adj[e.from] = make(map[string]genericLockEdge)
	}
	if ex, ok := adj[e.from][e.to]; ok && preferLockEdge(ex, e) {
		return
	}
	adj[e.from][e.to] = e
}

func addGenericCallSiteEdges(
	fn *genericFuncLockInfo,
	ch struct {
		held    []string
		callee  string
		line    int
		snippet string
	},
	acquired map[string]bool,
	adj map[string]map[string]genericLockEdge,
) {
	for _, held := range ch.held {
		for acq := range acquired {
			recordGenericLockEdge(adj, genericLockEdge{
				from: held, to: acq, sym: fn.sym, line: ch.line, viaCall: ch.callee, snippet: ch.snippet,
			})
		}
	}
}

func addHeldCallEdges(
	fn *genericFuncLockInfo,
	byName map[string]*genericFuncLockInfo,
	transLocks map[*genericFuncLockInfo]map[string]bool,
	adj map[string]map[string]genericLockEdge,
) {
	for _, ch := range fn.callsHeld {
		target := byName[ch.callee]
		if target == nil || target == fn {
			continue
		}
		addGenericCallSiteEdges(fn, ch, transLocks[target], adj)
	}
}

func buildGenericLockAdjacency(
	funcs []*genericFuncLockInfo,
	byName map[string]*genericFuncLockInfo,
	transLocks map[*genericFuncLockInfo]map[string]bool,
) map[string]map[string]genericLockEdge {
	adj := make(map[string]map[string]genericLockEdge)
	for _, fn := range funcs {
		for _, e := range fn.directEdges {
			recordGenericLockEdge(adj, e)
		}
		addHeldCallEdges(fn, byName, transLocks, adj)
	}
	return adj
}

func formatGenericLockEdgePart(e genericLockEdge) string {
	via := ""
	if e.viaCall != "" {
		via = " via " + e.viaCall + "()"
	}
	return fmt.Sprintf("%s (L%d%s: %s -> %s)", e.sym, e.line, via, e.from, e.to)
}

func buildGenericLockCycleSignal(
	relPath, adapterKind string,
	curPath []string,
	adj map[string]map[string]genericLockEdge,
	snippetAt func(int) string,
) HighLevelSignal {
	edges := make([]genericLockEdge, 0, len(curPath))
	for i := 0; i < len(curPath); i++ {
		edges = append(edges, adj[curPath[i]][curPath[(i+1)%len(curPath)]])
	}
	anchor := edges[0]
	for _, e := range edges[1:] {
		if e.line > anchor.line {
			anchor = e
		}
	}
	parts := make([]string, 0, len(edges))
	for _, e := range edges {
		parts = append(parts, formatGenericLockEdgePart(e))
	}
	cycleStr := strings.Join(append(append([]string(nil), curPath...), curPath[0]), " -> ")
	snip := anchor.snippet
	if snip == "" && snippetAt != nil {
		snip = snippetAt(anchor.line)
	}
	return HighLevelSignal{
		SignalID:        SigConcLockOrderInversion,
		Domain:          DomainConcurrency,
		AdapterKind:     adapterKind,
		File:            relPath,
		SectionOrSymbol: anchor.sym,
		LineStart:       anchor.line,
		LineEnd:         anchor.line,
		Severity:        "block",
		Confidence:      "high",
		Snippet:         snip,
		Detail:          fmt.Sprintf("lock-order cycle %s across methods: %s", cycleStr, strings.Join(parts, "; ")),
		SuggestedAction: "Establish and enforce a single strict global lock acquisition order across all methods or unlock before calling helpers.",
	}
}

func sortedLockNeighbors(m map[string]genericLockEdge) []string {
	neighbors := make([]string, 0, len(m))
	for nxt := range m {
		neighbors = append(neighbors, nxt)
	}
	sort.Strings(neighbors)
	return neighbors
}

type genericLockCycleSearch struct {
	relPath     string
	adapterKind string
	adj         map[string]map[string]genericLockEdge
	seenCycles  map[string]bool
	snippetAt   func(int) string
	signals     []HighLevelSignal
}

func (s *genericLockCycleSearch) searchFrom(start string) {
	var curPath []string
	inPath := make(map[string]bool)
	var dfs func(cur string)
	dfs = func(cur string) {
		if len(curPath) >= 8 {
			return
		}
		curPath = append(curPath, cur)
		inPath[cur] = true
		for _, nxt := range sortedLockNeighbors(s.adj[cur]) {
			if nxt == start && len(curPath) >= 2 {
				canon := strings.Join(curPath, "->")
				if !s.seenCycles[canon] {
					s.seenCycles[canon] = true
					s.signals = append(s.signals, buildGenericLockCycleSignal(s.relPath, s.adapterKind, curPath, s.adj, s.snippetAt))
				}
				continue
			}
			if nxt > start && !inPath[nxt] {
				dfs(nxt)
			}
		}
		delete(inPath, cur)
		curPath = curPath[:len(curPath)-1]
	}
	dfs(start)
}

// detectInterProcLockCycles runs transitive lock acquisition closure and elementary cycle detection
// (2-node AB-BA and N-node A->B->C->A) for non-Go thin adapters (Java, Python).
func detectInterProcLockCycles(
	relPath, adapterKind string,
	funcs []*genericFuncLockInfo,
	snippetAt func(int) string,
) []HighLevelSignal {
	if len(funcs) == 0 {
		return nil
	}
	byName := indexGenericFuncsByName(funcs)
	transLocks := buildGenericTransitiveLocks(funcs, byName)
	adj := buildGenericLockAdjacency(funcs, byName, transLocks)

	nodes := make([]string, 0, len(adj))
	for n := range adj {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)

	search := &genericLockCycleSearch{
		relPath:     relPath,
		adapterKind: adapterKind,
		adj:         adj,
		seenCycles:  make(map[string]bool),
		snippetAt:   snippetAt,
		signals:     make([]HighLevelSignal, 0, len(nodes)),
	}
	for _, start := range nodes {
		search.searchFrom(start)
	}
	return search.signals
}
