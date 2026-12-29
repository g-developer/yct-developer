package pre

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"fmt"
	"regexp"
	"strings"
)

type parsedFlowEdge struct {
	From  string
	To    string
	Label string
	Async bool
}

type subgraphScope struct {
	Name      string
	HoldsLock bool
	LockName  string
}

type parsedFlowGraph struct {
	DiagramType         string
	Kind                string
	Nodes               map[string]string
	NodeLockedScope     map[string]bool
	Edges               []parsedFlowEdge
	SubgraphCount       int
	Traits              map[string]bool
	LockIOViolations    []string
	AsyncTimingIssues   []string
	UnreleasedLockPaths []string
	StateBypassPaths    []string
}

func (g *parsedFlowGraph) setTrait(name string, on bool) {
	if !on {
		return
	}
	if g.Traits == nil {
		g.Traits = make(map[string]bool)
	}
	g.Traits[name] = true
}

func (g *parsedFlowGraph) hasTrait(name string) bool {
	return g.Traits != nil && g.Traits[name]
}

type diagramParserFunc func(kind, diagram string) parsedFlowGraph

var (
	edgeSplitRe      = regexp.MustCompile(`^(.+?)\s*(?:-\.->|==>|-->>|->>|--\)|-\)|-->|->)\s*(?:\|([^|]+)\|\s*)?(.+?)\s*$`)
	edgeLabeledMidRe = regexp.MustCompile(`^(.+?)\s*--\s*([^>-][^>\n]*?)\s*-->\s*(.+?)\s*$`)
	nodeBracketRe    = regexp.MustCompile(`^([A-Za-z0-9_.:/-]+)\s*(?:\(\((.+?)\)\)|\(\[(.+?)\]\)|\{\{(.+?)\}\}|\((.+?)\)|\[(.+?)\]|\{(.+?)\})?$`)
	seqMsgRe         = regexp.MustCompile(`^([A-Za-z0-9_.-]+)\s*(->>\+|-->>\+|->>-|-->>-|->>|-->>|-\)|--\)|->|-->)\s*([A-Za-z0-9_.-]+)\s*:\s*(.+?)\s*$`)
	seqDeclRe        = regexp.MustCompile(`(?i)^(?:participant|actor)\s+([A-Za-z0-9_.-]+)(?:\s+as\s+(.+))?$`)
	diagramParsers   = map[string]diagramParserFunc{
		"sequence":  parseSequenceDiagramGraph,
		"state":     parseFlowOrStateGraph,
		"flowchart": parseFlowOrStateGraph,
	}
)

var diagramKindTypeRegistry = map[string]string{
	"sequence":      "sequence",
	"state_machine": "state",
}

func classifyDiagramType(kind, diagram string) string {
	low := strings.ToLower(diagram)
	if mapped, ok := diagramKindTypeRegistry[kind]; ok {
		return mapped
	}
	if strings.Contains(low, "sequencediagram") {
		return "sequence"
	}
	if strings.Contains(low, "statediagram") {
		return "state"
	}
	return "flowchart"
}

func parseFlowchartGraph(kind, diagram string) parsedFlowGraph {
	dType := classifyDiagramType(kind, diagram)
	if parser, ok := diagramParsers[dType]; ok {
		return parser(kind, diagram)
	}
	return parseFlowOrStateGraph(kind, diagram)
}

type flowGraphParseState struct {
	graph      parsedFlowGraph
	scopeStack []subgraphScope
}

func (s *flowGraphParseState) scopeHoldsLock() bool {
	for _, sc := range s.scopeStack {
		if sc.HoldsLock {
			return true
		}
	}
	return false
}

func (s *flowGraphParseState) registerNode(raw string) string {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return ""
	}
	m := nodeBracketRe.FindStringSubmatch(clean)
	if len(m) == 0 {
		id := strings.Fields(clean)[0]
		if _, ok := s.graph.Nodes[id]; !ok {
			s.graph.Nodes[id] = clean
		}
		if s.scopeHoldsLock() {
			s.graph.NodeLockedScope[id] = true
		}
		return id
	}
	id := m[1]
	label := id
	for _, cand := range m[2:] {
		if strings.TrimSpace(cand) != "" {
			label = strings.TrimSpace(cand)
			break
		}
	}
	if prev, ok := s.graph.Nodes[id]; !ok || prev == id {
		s.graph.Nodes[id] = label
	}
	if s.scopeHoldsLock() {
		s.graph.NodeLockedScope[id] = true
	}
	return id
}

func (s *flowGraphParseState) tryHandleEdgeLine(trimmed string) bool {
	if m := edgeLabeledMidRe.FindStringSubmatch(trimmed); len(m) == 4 {
		if from, to := s.registerNode(m[1]), s.registerNode(m[3]); from != "" && to != "" {
			s.graph.Edges = append(s.graph.Edges, parsedFlowEdge{From: from, To: to, Label: strings.TrimSpace(m[2])})
		}
		return true
	}
	if m := edgeSplitRe.FindStringSubmatch(trimmed); len(m) == 4 {
		if from, to := s.registerNode(m[1]), s.registerNode(m[3]); from != "" && to != "" {
			async := strings.Contains(trimmed, "-)") || strings.Contains(trimmed, "--)") ||
				contracts.ContainsAny(strings.ToLower(m[2]), "async", "goroutine", "spawn", "callback")
			s.graph.Edges = append(s.graph.Edges, parsedFlowEdge{From: from, To: to, Label: strings.TrimSpace(m[2]), Async: async})
		}
		return true
	}
	return false
}

func (s *flowGraphParseState) tryHandleScopeBoundary(trimmed, low string) bool {
	if strings.HasPrefix(low, "subgraph ") || (strings.HasPrefix(low, "state ") && strings.HasSuffix(trimmed, "{")) {
		title := strings.TrimSpace(strings.TrimSuffix(trimmed, "{"))
		s.scopeStack = append(s.scopeStack, subgraphScope{Name: title, HoldsLock: isFlowLockAcquire(title), LockName: title})
		s.graph.SubgraphCount++
		return true
	}
	if trimmed == "end" || trimmed == "}" {
		if len(s.scopeStack) > 0 {
			s.scopeStack = s.scopeStack[:len(s.scopeStack)-1]
		}
		return true
	}
	return false
}

func (s *flowGraphParseState) processLine(line string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "%%") ||
		strings.HasPrefix(trimmed, "classDef ") || strings.HasPrefix(trimmed, "style ") {
		return
	}
	if s.tryHandleScopeBoundary(trimmed, strings.ToLower(trimmed)) || s.tryHandleEdgeLine(trimmed) {
		return
	}
	if strings.Contains(trimmed, "[") || strings.Contains(trimmed, "{") {
		s.registerNode(trimmed)
	}
}

func parseFlowOrStateGraph(kind, diagram string) parsedFlowGraph {
	st := flowGraphParseState{
		graph: parsedFlowGraph{
			DiagramType:     classifyDiagramType(kind, diagram),
			Kind:            kind,
			Nodes:           make(map[string]string),
			NodeLockedScope: make(map[string]bool),
		},
	}
	st.graph.setTrait("state_machine", st.graph.DiagramType == "state")
	for _, line := range strings.Split(diagram, "\n") {
		st.processLine(line)
	}
	lowAll := strings.ToLower(diagram)
	st.graph.setTrait("failure", contracts.ContainsAny(lowAll,
		"err", "fail", "timeout", "cancel", "reject", "rollback", "compensat", "dlq", "fallback", "retry", "abort",
		"失败", "异常", "超时", "取消", "拒绝", "回滚", "补偿", "降级", "死信",
	))
	st.graph.setTrait("io", contracts.ContainsAny(lowAll, "http", "rpc", "grpc", "sql", "db", "postgres", "mysql", "redis", "kafka", "mq", "fsync", "fetch"))
	st.graph.setTrait("lock", len(st.graph.NodeLockedScope) > 0 || contracts.ContainsAny(lowAll, "lock", "mutex", "rwmutex", "互斥锁", "加锁"))
	if st.graph.hasTrait("lock") {
		st.graph.LockIOViolations, st.graph.UnreleasedLockPaths, st.graph.AsyncTimingIssues = detectFlowchartLockViolations(st.graph)
	}
	if st.graph.hasTrait("state_machine") {
		st.graph.StateBypassPaths = detectFlowchartStateBypass(st.graph)
	}
	return st.graph
}

type seqDiagramParser struct {
	graph          parsedFlowGraph
	blockStack     []seqBlock
	activations    map[string]int
	lockHeldCount  int
	heldLockLabels []string
	lastMsgID      string
}

func (p *seqDiagramParser) inLockedBlock() bool {
	if p.lockHeldCount > 0 {
		return true
	}
	for _, b := range p.blockStack {
		if b.holdsLock {
			return true
		}
	}
	return false
}

func (p *seqDiagramParser) inParBlock() bool {
	for _, b := range p.blockStack {
		if b.kind == "par" {
			return true
		}
	}
	return false
}

func (p *seqDiagramParser) ensureParticipant(id string) {
	if _, ok := p.graph.Nodes[id]; !ok {
		p.graph.Nodes[id] = id
	}
}

func (p *seqDiagramParser) processMessage(m []string) {
	from, arrow, to, msg := m[1], m[2], m[3], m[4]
	p.ensureParticipant(from)
	p.ensureParticipant(to)
	isAsync := strings.HasSuffix(arrow, ")") || contracts.ContainsAny(strings.ToLower(msg), "async", "goroutine", "spawn", "callback", "webhook", "异步", "回调")
	p.graph.Edges = append(p.graph.Edges, parsedFlowEdge{From: from, To: to, Label: msg, Async: isAsync})
	if strings.HasSuffix(arrow, "+") {
		p.activations[to]++
	} else if strings.HasSuffix(arrow, "-") && p.activations[from] > 0 {
		p.activations[from]--
	}

	targetText := to + " " + p.graph.Nodes[to] + " " + msg
	if isFlowLockAcquire(targetText) {
		p.lockHeldCount++
		p.heldLockLabels = append(p.heldLockLabels, msg)
		p.graph.setTrait("lock", true)
	}
	if isFlowLockRelease(targetText) && p.lockHeldCount > 0 {
		p.lockHeldCount--
	}
	if isFlowBlockingIO(targetText) {
		p.graph.setTrait("io", true)
		if p.inLockedBlock() {
			p.graph.LockIOViolations = append(p.graph.LockIOViolations, from+" ->> "+to+": "+msg+" (lock active)")
		}
	}
	if isAsync {
		p.recordAsyncHazards(from, to, msg)
	}
	p.lastMsgID = to + ": " + msg
}

func (p *seqDiagramParser) recordAsyncHazards(from, to, msg string) {
	if p.inLockedBlock() || (p.inParBlock() && p.lockHeldCount > 0) {
		p.graph.AsyncTimingIssues = append(p.graph.AsyncTimingIssues, "async/callback spawned while lock held: "+from+" -> "+to+" ("+msg+")")
	}
	lowMsg := strings.ToLower(msg)
	if contracts.ContainsAny(lowMsg, "mutate", "update state", "write map", "set ", "状态", "写入") &&
		!contracts.ContainsAny(lowMsg, "lock", "mutex", "cas", "idempoten", "atomic") {
		p.graph.AsyncTimingIssues = append(p.graph.AsyncTimingIssues, "async callback mutates state without explicit synchronization/idempotency: "+from+" -> "+to+" ("+msg+")")
	}
}

func parseSequenceDiagramGraph(kind, diagram string) parsedFlowGraph {
	p := seqDiagramParser{
		graph:       parsedFlowGraph{DiagramType: "sequence", Kind: kind, Nodes: make(map[string]string)},
		activations: make(map[string]int),
	}
	for _, line := range strings.Split(diagram, "\n") {
		trimmed := strings.TrimSpace(line)
		low := strings.ToLower(trimmed)
		if trimmed == "" || strings.HasPrefix(trimmed, "%%") || strings.HasPrefix(low, "sequencediagram") {
			continue
		}
		if dm := seqDeclRe.FindStringSubmatch(trimmed); len(dm) >= 2 {
			label := strings.TrimSpace(dm[2])
			if label == "" {
				label = dm[1]
			}
			p.graph.Nodes[dm[1]] = label
			continue
		}
		if applySeqDirective(seqDirectiveInput{
			trimmed: trimmed, low: low, graph: &p.graph, blockStack: &p.blockStack,
			activations: p.activations, lockHeldCount: &p.lockHeldCount, heldLockLabels: &p.heldLockLabels,
		}) {
			continue
		}
		if m := seqMsgRe.FindStringSubmatch(trimmed); len(m) == 5 {
			p.processMessage(m)
		}
	}
	if p.lockHeldCount > 0 && len(p.heldLockLabels) > 0 {
		p.graph.UnreleasedLockPaths = append(p.graph.UnreleasedLockPaths,
			fmt.Sprintf("sequence lock %q acquired without matching unlock/deactivate (last step: %s)", p.heldLockLabels[len(p.heldLockLabels)-1], p.lastMsgID))
	}
	lowAll := strings.ToLower(diagram)
	p.graph.setTrait("failure", contracts.ContainsAny(lowAll,
		"err", "fail", "timeout", "cancel", "reject", "rollback", "compensat", "dlq", "fallback", "retry", "abort",
		"失败", "异常", "超时", "取消", "拒绝", "回滚", "补偿", "降级", "死信",
	))
	return p.graph
}

type seqBlock struct {
	kind      string
	holdsLock bool
	label     string
}

type seqParseState struct {
	graph          *parsedFlowGraph
	blockStack     *[]seqBlock
	activations    map[string]int
	lockHeldCount  *int
	heldLockLabels *[]string
}

type seqDirectiveHandler func(trimmed, low string, st seqParseState)

func seqHasFailureKeyword(low string) bool {
	return contracts.ContainsAny(low, "err", "fail", "timeout", "cancel", "abort", "rollback", "retry", "失败", "异常", "超时", "回滚")
}

func seqBranchDirective(raw, lowLine string, st seqParseState) {
	st.graph.setTrait("failure", seqHasFailureKeyword(lowLine))
	*st.blockStack = append(*st.blockStack, seqBlock{kind: "alt", label: raw})
}

var seqDirectiveHandlers = map[string]seqDirectiveHandler{
	"critical": func(raw, _ string, st seqParseState) {
		title := strings.TrimSpace(raw[len("critical "):])
		holdsLock := isFlowLockAcquire(title)
		*st.blockStack = append(*st.blockStack, seqBlock{kind: "critical", holdsLock: holdsLock, label: title})
		st.graph.setTrait("lock", holdsLock)
	},
	"par": func(raw, _ string, st seqParseState) {
		*st.blockStack = append(*st.blockStack, seqBlock{kind: "par", label: raw})
	},
	"alt":    seqBranchDirective,
	"opt":    seqBranchDirective,
	"else":   func(_, lowLine string, st seqParseState) { st.graph.setTrait("failure", seqHasFailureKeyword(lowLine)) },
	"option": func(_, lowLine string, st seqParseState) { st.graph.setTrait("failure", seqHasFailureKeyword(lowLine)) },
	"loop": func(raw, _ string, st seqParseState) {
		*st.blockStack = append(*st.blockStack, seqBlock{kind: "loop", label: raw})
	},
	"end": func(_, _ string, st seqParseState) {
		if len(*st.blockStack) > 0 {
			*st.blockStack = (*st.blockStack)[:len(*st.blockStack)-1]
		}
	},
	"activate": func(raw, _ string, st seqParseState) {
		p := strings.TrimSpace(raw[len("activate "):])
		st.activations[p]++
		if isFlowLockAcquire(p + " " + st.graph.Nodes[p]) {
			*st.lockHeldCount++
			*st.heldLockLabels = append(*st.heldLockLabels, p)
			st.graph.setTrait("lock", true)
		}
	},
	"deactivate": func(raw, _ string, st seqParseState) {
		p := strings.TrimSpace(raw[len("deactivate "):])
		if st.activations[p] > 0 {
			st.activations[p]--
		}
		if isFlowLockAcquire(p+" "+st.graph.Nodes[p]) && *st.lockHeldCount > 0 {
			*st.lockHeldCount--
		}
	},
}

type seqDirectiveInput struct {
	trimmed        string
	low            string
	graph          *parsedFlowGraph
	blockStack     *[]seqBlock
	activations    map[string]int
	lockHeldCount  *int
	heldLockLabels *[]string
}

func applySeqDirective(in seqDirectiveInput) bool {
	fields := strings.Fields(in.low)
	if len(fields) == 0 {
		return false
	}
	handler, ok := seqDirectiveHandlers[fields[0]]
	if !ok {
		return false
	}
	handler(in.trimmed, in.low, seqParseState{
		graph: in.graph, blockStack: in.blockStack, activations: in.activations,
		lockHeldCount: in.lockHeldCount, heldLockLabels: in.heldLockLabels,
	})
	return true
}
