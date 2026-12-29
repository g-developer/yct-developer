package post

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func compositeHasOnlyTopic(cl *ast.CompositeLit) bool {
	for _, elt := range cl.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if kID, ok := kv.Key.(*ast.Ident); ok && kID.Name == "OnlyTopic" {
				return true
			}
		}
	}
	return false
}

func changedTouchesOutbox(absRoot string, changedGo []string) bool {
	for _, rel := range changedGo {
		data, err := os.ReadFile(filepath.Join(absRoot, rel))
		if err != nil {
			continue
		}
		txt := string(data)
		if contracts.ContainsAny(txt, "EnqueuePubOutbox", "EventEnvelope{", "PubOutboxRelay", "OnlyTopic") ||
			strings.Contains(strings.ToLower(txt), "outbox_events") ||
			outboxTopicIdentRe.MatchString(txt) {
			return true
		}
	}
	return false
}

// checkOutboxTopicWiring verifies all topics across files (preserving test callers).
func CheckOutboxTopicWiring(rep *contracts.GateReport, pol policy.Policy, absRoot string, files []string) {
	checkOutboxTopicWiringFiltered(rep, pol, absRoot, files, nil)
}

func detectWildcardPubOutboxRelay(rel string, data []byte) bool {
	pf, pErr := parser.ParseFile(token.NewFileSet(), rel, data, 0)
	if pErr != nil {
		return false
	}
	hasWildcard := false
	ast.Inspect(pf, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		tn := ""
		switch t := cl.Type.(type) {
		case *ast.Ident:
			tn = t.Name
		case *ast.SelectorExpr:
			tn = t.Sel.Name
		}
		if tn == "PubOutboxRelay" && !compositeHasOnlyTopic(cl) {
			hasWildcard = true
			return false
		}
		return true
	})
	return hasWildcard
}

func classifyOutboxFileRole(txt string, rt policy.RuntimeConfig) (isProducer, isConsumer bool) {
	isProducer = strings.Contains(txt, "EnqueuePubOutbox") || strings.Contains(txt, "EventEnvelope{") ||
		containsAnyNonEmpty(txt, rt.OutboxProducerCalls)
	isConsumer = strings.Contains(txt, "PubOutboxRelay") || strings.Contains(txt, "OnlyTopic") ||
		strings.Contains(txt, "Subscriptions:") || containsAnyNonEmpty(txt, rt.OutboxConsumerMarkers)
	return isProducer, isConsumer
}

func scanSingleOutboxFile(absRoot, rel string, rt policy.RuntimeConfig, scanner outboxScanner) bool {
	if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
		return false
	}
	data, err := os.ReadFile(filepath.Join(absRoot, rel))
	if err != nil || len(data) == 0 {
		return false
	}
	txt := string(data)
	isProducer, isConsumerFile := classifyOutboxFileRole(txt, rt)
	if !isProducer && !isConsumerFile {
		return false
	}
	wildcard := isConsumerFile && detectWildcardPubOutboxRelay(rel, data)
	scanner.scanLines(txt, rel, isConsumerFile, isProducer)
	return wildcard
}

func containsAnyNonEmpty(txt string, markers []string) bool {
	for _, m := range markers {
		if m != "" && strings.Contains(txt, m) {
			return true
		}
	}
	return false
}

// checkOutboxTopicWiringFiltered parses Go AST composite literals across lines (fixing multi-line OnlyTopic false-wildcard)
// and verifies topics produced in scoped changed files have at least one production consumer/relay.
func checkOutboxTopicWiringFiltered(rep *contracts.GateReport, pol policy.Policy, absRoot string, files []string, scopeFiles map[string]bool) {
	checkOutboxTopicWiringWithBaseline(rep, pol, absRoot, files, scopeFiles, false, nil, nil)
}

func checkOutboxTopicWiringWithBaseline(
	rep *contracts.GateReport,
	pol policy.Policy,
	absRoot string,
	files []string,
	scopeFiles map[string]bool,
	auditBaselineOnly bool,
	changedSet map[string]bool,
	diffLines map[string]map[int]bool,
) {
	produced := make(map[string]outboxProdLoc)
	consumed := make(map[string]bool)
	hasWildcardRelay := false
	scanner := outboxScanner{scopeFiles: scopeFiles, consumed: consumed, produced: produced}
	for _, rel := range files {
		if scanSingleOutboxFile(absRoot, rel, pol.Runtime, scanner) {
			hasWildcardRelay = true
		}
	}
	if len(produced) == 0 || hasWildcardRelay {
		return
	}
	topics := make([]string, 0, len(produced))
	for t := range produced {
		if !consumed[t] {
			topics = append(topics, t)
		}
	}
	sort.Strings(topics)
	for _, t := range topics {
		loc := produced[t]
		if auditBaselineOnly {
			normFile := filepath.ToSlash(strings.TrimPrefix(loc.file, "./"))
			hunk := diffLines[normFile]
			isBaseline := !changedSet[normFile] || (len(hunk) > 0 && !hunk[0] && !hunk[loc.line])
			if isBaseline {
				contracts.AppendIssue(rep, pol, contracts.Issue{
					RuleID: policy.RuleOutboxTopicWiring, Stage: policy.StagePostFlight,
					Severity: policy.SeverityAdvisory, SeverityMode: contracts.SeverityPreserveExact,
					Scope: "baseline", File: loc.file, Line: loc.line, Symbol: t,
					Message:   "[baseline] outbox topic " + t + " writes topic " + t + ", but no production PubOutboxRelay/Consumer subscribes to or relays it",
					Waived:    true,
					WaiveNote: "pre-existing repo baseline finding",
				})
				continue
			}
		}
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID: policy.RuleOutboxTopicWiring, Stage: policy.StagePostFlight,
			File: loc.file, Line: loc.line, Symbol: t,
			Message: "outbox topic " + t + " writes topic " + t + ", but no production PubOutboxRelay/Consumer subscribes to or relays it",
		})
	}
}

type outboxProdLoc struct {
	file string
	line int
}

type outboxScanner struct {
	scopeFiles map[string]bool
	consumed   map[string]bool
	produced   map[string]outboxProdLoc
}

func (s outboxScanner) scanLines(txt, rel string, isConsumerFile, isProducer bool) {
	lines := strings.Split(txt, "\n")
	for idx, line := range lines {
		s.scanLineTokens(line, rel, idx+1, isConsumerFile, isProducer)
	}
}

func (s outboxScanner) scanLineTokens(line, rel string, ln int, isConsumerFile, isProducer bool) {
	consumerLine := isConsumerFile && contracts.ContainsAny(line, "OnlyTopic", "Subscriptions", "Subscribe", "TopicPublic")
	producerLine := isProducer && strings.Contains(line, "Topic:") && (len(s.scopeFiles) == 0 || s.scopeFiles[rel])
	if !consumerLine && !producerLine {
		return
	}
	for _, tok := range outboxTopicIdentRe.FindAllString(line, -1) {
		if consumerLine {
			s.consumed[tok] = true
		}
		if producerLine {
			if _, exists := s.produced[tok]; !exists {
				s.produced[tok] = outboxProdLoc{file: rel, line: ln}
			}
		}
	}
}
