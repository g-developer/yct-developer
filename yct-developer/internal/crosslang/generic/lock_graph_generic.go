package generic

import (
	"fmt"
	"sort"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
)

// GenericLockEdge represents a direct lock-ordering edge A -> B inside a function or call site.
type GenericLockEdge struct {
	From, To string
	Sym      string
	Line     int
	ViaCall  string
	Snippet  string
}

// GenericLockCallHeld records a callee invocation while locks are held.
type GenericLockCallHeld struct {
	Held    []string
	Callee  string
	Line    int
	Snippet string
}

// GenericFuncLockInfo summarizes lock acquisitions and calls within one method/function.
type GenericFuncLockInfo struct {
	Sym         string
	Line        int
	DirectLocks map[string]bool
	DirectEdges []GenericLockEdge
	CallsHeld   []GenericLockCallHeld
	AllCalls    []string
}

func indexGenericFuncsByName(funcs []*GenericFuncLockInfo) map[string]*GenericFuncLockInfo {
	byName := make(map[string]*GenericFuncLockInfo, len(funcs)*2)
	for _, fn := range funcs {
		byName[fn.Sym] = fn
		if dot := strings.LastIndexByte(fn.Sym, '.'); dot >= 0 && dot+1 < len(fn.Sym) {
			short := fn.Sym[dot+1:]
			if _, exists := byName[short]; !exists {
				byName[short] = fn
			}
		}
	}
	return byName
}

func propagateCalleeLocks(
	fn *GenericFuncLockInfo,
	byName map[string]*GenericFuncLockInfo,
	transLocks map[*GenericFuncLockInfo]map[string]bool,
) bool {
	changed := false
	for _, calleeName := range fn.AllCalls {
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
	funcs []*GenericFuncLockInfo,
	byName map[string]*GenericFuncLockInfo,
) map[*GenericFuncLockInfo]map[string]bool {
	transLocks := make(map[*GenericFuncLockInfo]map[string]bool, len(funcs))
	for _, fn := range funcs {
		m := make(map[string]bool, len(fn.DirectLocks))
		for lk := range fn.DirectLocks {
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

func preferLockEdge(ex, e GenericLockEdge) bool {
	if ex.ViaCall == "" && e.ViaCall != "" {
		return true
	}
	return (ex.ViaCall == "") == (e.ViaCall == "") && ex.Line <= e.Line
}

func recordGenericLockEdge(adj map[string]map[string]GenericLockEdge, e GenericLockEdge) {
	if e.From == "" || e.To == "" || e.From == e.To {
		return
	}
	if adj[e.From] == nil {
		adj[e.From] = make(map[string]GenericLockEdge)
	}
	if ex, ok := adj[e.From][e.To]; ok && preferLockEdge(ex, e) {
		return
	}
	adj[e.From][e.To] = e
}

func addGenericCallSiteEdges(
	fn *GenericFuncLockInfo,
	ch GenericLockCallHeld,
	acquired map[string]bool,
	adj map[string]map[string]GenericLockEdge,
) {
	for _, held := range ch.Held {
		for acq := range acquired {
			recordGenericLockEdge(adj, GenericLockEdge{
				From: held, To: acq, Sym: fn.Sym, Line: ch.Line, ViaCall: ch.Callee, Snippet: ch.Snippet,
			})
		}
	}
}

func addHeldCallEdges(
	fn *GenericFuncLockInfo,
	byName map[string]*GenericFuncLockInfo,
	transLocks map[*GenericFuncLockInfo]map[string]bool,
	adj map[string]map[string]GenericLockEdge,
) {
	for _, ch := range fn.CallsHeld {
		target := byName[ch.Callee]
		if target == nil || target == fn {
			continue
		}
		addGenericCallSiteEdges(fn, ch, transLocks[target], adj)
	}
}

func buildGenericLockAdjacency(
	funcs []*GenericFuncLockInfo,
	byName map[string]*GenericFuncLockInfo,
	transLocks map[*GenericFuncLockInfo]map[string]bool,
) map[string]map[string]GenericLockEdge {
	adj := make(map[string]map[string]GenericLockEdge)
	for _, fn := range funcs {
		for _, e := range fn.DirectEdges {
			recordGenericLockEdge(adj, e)
		}
		addHeldCallEdges(fn, byName, transLocks, adj)
	}
	return adj
}

func formatGenericLockEdgePart(e GenericLockEdge) string {
	via := ""
	if e.ViaCall != "" {
		via = " via " + e.ViaCall + "()"
	}
	return fmt.Sprintf("%s (L%d%s: %s -> %s)", e.Sym, e.Line, via, e.From, e.To)
}

func buildGenericLockCycleSignal(
	relPath, adapterKind string,
	curPath []string,
	adj map[string]map[string]GenericLockEdge,
	snippetAt func(int) string,
) protocol.HighLevelSignal {
	edges := make([]GenericLockEdge, 0, len(curPath))
	for i := 0; i < len(curPath); i++ {
		edges = append(edges, adj[curPath[i]][curPath[(i+1)%len(curPath)]])
	}
	anchor := edges[0]
	for _, e := range edges[1:] {
		if e.Line > anchor.Line {
			anchor = e
		}
	}
	parts := make([]string, 0, len(edges))
	for _, e := range edges {
		parts = append(parts, formatGenericLockEdgePart(e))
	}
	cycleStr := strings.Join(append(append([]string(nil), curPath...), curPath[0]), " -> ")
	snip := anchor.Snippet
	if snip == "" && snippetAt != nil {
		snip = snippetAt(anchor.Line)
	}
	return protocol.HighLevelSignal{
		SignalID:        protocol.SigConcLockOrderInversion,
		Domain:          protocol.DomainConcurrency,
		AdapterKind:     adapterKind,
		File:            relPath,
		SectionOrSymbol: anchor.Sym,
		LineStart:       anchor.Line,
		LineEnd:         anchor.Line,
		Severity:        "block",
		Confidence:      "high",
		Snippet:         snip,
		Detail:          fmt.Sprintf("lock-order cycle %s across methods: %s", cycleStr, strings.Join(parts, "; ")),
		SuggestedAction: "Establish and enforce a single strict global lock acquisition order across all methods or unlock before calling helpers.",
	}
}

func sortedLockNeighbors(m map[string]GenericLockEdge) []string {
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
	adj         map[string]map[string]GenericLockEdge
	seenCycles  map[string]bool
	snippetAt   func(int) string
	signals     []protocol.HighLevelSignal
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

// DetectInterProcLockCycles runs transitive lock acquisition closure and elementary cycle detection
// (2-node AB-BA and N-node A->B->C->A) for non-Go thin adapters (Java, Python).
func DetectInterProcLockCycles(
	relPath, adapterKind string,
	funcs []*GenericFuncLockInfo,
	snippetAt func(int) string,
) []protocol.HighLevelSignal {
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
		signals:     make([]protocol.HighLevelSignal, 0, len(nodes)),
	}
	for _, start := range nodes {
		search.searchFrom(start)
	}
	return search.signals
}
