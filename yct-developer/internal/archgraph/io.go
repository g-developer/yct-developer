// Package archgraph builds consumer views from resolved architecture facts.
package archgraph

import (
	"sort"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

type IOPath struct {
	Entry archfacts.Function `json:"entry"`
	Edges []archfacts.Call   `json:"edges"`
}

func ConditionalIO(facts archfacts.Go) []IOPath {
	outgoing := collectOutgoingIOCalls(facts.Calls)
	var paths []IOPath
	for _, first := range facts.Calls {
		entry := facts.Functions[first.From]
		if !isConditionalIOEntryCall(first, entry, facts.Functions) {
			continue
		}
		paths = append(paths, expandConditionalIOPaths(entry, first, outgoing)...)
	}
	sort.SliceStable(paths, func(i, j int) bool { return paths[i].Entry.ID < paths[j].Entry.ID })
	return paths
}

func collectOutgoingIOCalls(calls []archfacts.Call) map[string][]archfacts.Call {
	outgoing := make(map[string][]archfacts.Call)
	for _, call := range calls {
		if call.Kind == "direct" || call.Kind == "concrete_io" {
			outgoing[call.From] = append(outgoing[call.From], call)
		}
	}
	return outgoing
}

func isConditionalIOEntryCall(first archfacts.Call, entry archfacts.Function, functions map[string]archfacts.Function) bool {
	if first.Kind != "direct" || first.Guard == nil || first.Package == entry.Package {
		return false
	}
	_, ok := functions[first.To]
	return ok
}

func expandConditionalIOPaths(entry archfacts.Function, first archfacts.Call, outgoing map[string][]archfacts.Call) []IOPath {
	var paths []IOPath
	queue := [][]archfacts.Call{{first}}
	seen := map[string]bool{first.From: true, first.To: true}
	for head := 0; head < len(queue); head++ {
		expandOutgoingIOEdges(entry, queue[head], outgoing[queue[head][len(queue[head])-1].To], seen, &paths, &queue)
	}
	return paths
}

func expandOutgoingIOEdges(entry archfacts.Function, current []archfacts.Call, edges []archfacts.Call, seen map[string]bool, paths *[]IOPath, queue *[][]archfacts.Call) {
	for _, edge := range edges {
		if seen[edge.To] {
			continue
		}
		seen[edge.To] = true
		next := append(append([]archfacts.Call(nil), current...), edge)
		if edge.Kind == "concrete_io" {
			*paths = append(*paths, IOPath{entry, next})
		} else {
			*queue = append(*queue, next)
		}
	}
}
