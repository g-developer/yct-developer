package pre

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"fmt"
	"strings"
)

func isFlowLockAcquire(label string) bool {
	l := strings.ToLower(label)
	return contracts.ContainsAny(l, "lock", "mutex", "rwmutex", "rlock", "加锁", "互斥锁", "acquire lock", "critical") && !contracts.ContainsAny(l, "unlock", "释放锁", "解锁")
}

func isFlowLockRelease(label string) bool {
	l := strings.ToLower(label)
	return contracts.ContainsAny(l, "unlock", "释放锁", "解锁", "release lock")
}

func isFlowBlockingIO(label string) bool {
	l := strings.ToLower(label)
	return contracts.ContainsAny(l, "http", "rpc", "grpc", "sql", "select ", "insert ", "update ", "db.", "postgres", "mysql", "redis", "kafka", "network", "sleep", "外呼")
}

type lockFlowWalkResult struct {
	ioViolations []string
	unreleased   []string
	asyncIssues  []string
}

type lockFlowStepCtx struct {
	g           parsedFlowGraph
	adj         map[string][]parsedFlowEdge
	start       string
	seenIO      map[string]bool
	seenAsync   map[string]bool
	visited     map[string]bool
	queue       *[]string
	res         *lockFlowWalkResult
	reachedUnlk *bool
	reachedTerm *bool
}

func recordLockFlowEdgeHazard(ctx lockFlowStepCtx, nextLabel string, edge parsedFlowEdge) {
	if isFlowBlockingIO(nextLabel + " " + edge.Label) {
		msg := ctx.g.Nodes[ctx.start] + " -> " + ctx.g.Nodes[edge.To] + " (" + edge.Label + ")"
		if !ctx.seenIO[msg] {
			ctx.seenIO[msg] = true
			ctx.res.ioViolations = append(ctx.res.ioViolations, msg)
		}
	}
	if edge.Async {
		msg := "async edge under lock: " + ctx.g.Nodes[ctx.start] + " -> " + ctx.g.Nodes[edge.To] + " (" + edge.Label + ")"
		if !ctx.seenAsync[msg] {
			ctx.seenAsync[msg] = true
			ctx.res.asyncIssues = append(ctx.res.asyncIssues, msg)
		}
	}
}

func visitLockFlowEdge(ctx lockFlowStepCtx, curLockedScope bool, edge parsedFlowEdge) {
	nextLabel := edge.To + " " + ctx.g.Nodes[edge.To]
	exitsSubgraphLock := curLockedScope && !ctx.g.NodeLockedScope[edge.To] && !isFlowLockAcquire(ctx.g.Nodes[ctx.start])
	if isFlowLockRelease(nextLabel) || exitsSubgraphLock {
		*ctx.reachedUnlk = true
		return
	}
	recordLockFlowEdgeHazard(ctx, nextLabel, edge)
	if len(ctx.adj[edge.To]) == 0 && isTerminalFlowNode(nextLabel) {
		*ctx.reachedTerm = true
	}
	if !ctx.visited[edge.To] {
		ctx.visited[edge.To] = true
		*ctx.queue = append(*ctx.queue, edge.To)
	}
}

type lockFlowWalkTracker struct {
	g         parsedFlowGraph
	adj       map[string][]parsedFlowEdge
	seenIO    map[string]bool
	seenAsync map[string]bool
	seenUnrel map[string]bool
	res       lockFlowWalkResult
}

func exploreLockFlowStart(tr *lockFlowWalkTracker, start string) {
	queue := []string{start}
	visited := map[string]bool{start: true}
	reachedUnlock := isFlowLockRelease(tr.g.Nodes[start])
	reachedTerminalWithoutUnlock := false
	stepCtx := lockFlowStepCtx{
		g: tr.g, adj: tr.adj, start: start, seenIO: tr.seenIO, seenAsync: tr.seenAsync,
		visited: visited, queue: &queue, res: &tr.res, reachedUnlk: &reachedUnlock, reachedTerm: &reachedTerminalWithoutUnlock,
	}
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		if len(tr.adj[cur]) == 0 && cur != start && !reachedUnlock && isTerminalFlowNode(tr.g.Nodes[cur]) {
			reachedTerminalWithoutUnlock = true
		}
		for _, edge := range tr.adj[cur] {
			visitLockFlowEdge(stepCtx, tr.g.NodeLockedScope[cur], edge)
		}
	}
	if reachedTerminalWithoutUnlock && !reachedUnlock && isFlowLockAcquire(start+" "+tr.g.Nodes[start]) {
		msg := fmt.Sprintf("lock node %q reaches terminal step without unlock", tr.g.Nodes[start])
		if !tr.seenUnrel[msg] {
			tr.seenUnrel[msg] = true
			tr.res.unreleased = append(tr.res.unreleased, msg)
		}
	}
}

func detectFlowchartLockViolations(g parsedFlowGraph) (ioViolations []string, unreleased []string, asyncIssues []string) {
	adj := make(map[string][]parsedFlowEdge, len(g.Nodes))
	for _, e := range g.Edges {
		adj[e.From] = append(adj[e.From], e)
	}
	tr := &lockFlowWalkTracker{
		g: g, adj: adj,
		seenIO: make(map[string]bool), seenAsync: make(map[string]bool), seenUnrel: make(map[string]bool),
	}
	for id, label := range g.Nodes {
		if isFlowLockAcquire(id+" "+label) || g.NodeLockedScope[id] {
			exploreLockFlowStart(tr, id)
		}
	}
	return tr.res.ioViolations, tr.res.unreleased, tr.res.asyncIssues
}

func isTerminalFlowNode(label string) bool {
	l := strings.ToLower(label)
	return contracts.ContainsAny(l, "done", "end", "finish", "return", "complete", "settled", "结束", "完成")
}

func detectFlowchartStateBypass(g parsedFlowGraph) []string {
	var bypass []string
	for _, e := range g.Edges {
		fromLow := strings.ToLower(e.From + " " + g.Nodes[e.From] + " " + e.Label)
		toLow := strings.ToLower(e.To + " " + g.Nodes[e.To])
		isReplayOrRetry := contracts.ContainsAny(fromLow, "retry", "replay", "redrive", "重试", "重放")
		reachesTerminal := contracts.ContainsAny(toLow, "done", "completed", "committed", "closed", "settled", "终态")
		if isReplayOrRetry && reachesTerminal && !contracts.ContainsAny(fromLow, "in_flight", "pending", "processing") {
			bypass = append(bypass, e.From+" --("+e.Label+")--> "+e.To)
		}
	}
	return bypass
}
