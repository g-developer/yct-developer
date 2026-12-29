package review

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/yctca"
)


type reviewRuleBrief struct {
	ID     string `json:"id"`
	Tier   string `json:"tier,omitempty"`
	Title  string `json:"title"`
	Action string `json:"action,omitempty"`
}

type preReviewPayload struct {
	Plan              contracts.PlanInput              `json:"plan"`
	Coverage          *yctca.CoverageSummary `json:"coverage,omitempty"`
	Impacts           []yctca.ImpactReport   `json:"impacts,omitempty"`
	TargetSnippets    map[string]string      `json:"target_snippets,omitempty"`
	MigrationSnippets []string               `json:"migration_snippets,omitempty"`
	TopKRuleIDs       []string               `json:"top_k_rule_ids,omitempty"`
	TopKRules         []reviewRuleBrief      `json:"top_k_rules,omitempty"`
}

func collectReviewTargetSnippets(absRoot string, plan contracts.PlanInput, rep *contracts.GateReport) (map[string]string, []string) {
	targetSnippets := make(map[string]string)
	var evidenceFiles []string
	for _, tf := range plan.TargetFiles {
		tf = strings.TrimSpace(tf)
		if tf == "" || len(evidenceFiles) >= 6 {
			continue
		}
		absTF := contracts.ResolveAbsPath(absRoot, tf)
		if relCheck, relErr := filepath.Rel(absRoot, absTF); relErr != nil || strings.HasPrefix(relCheck, "..") {
			continue
		}
		data, err := os.ReadFile(absTF)
		if err != nil {
			continue
		}
		evidenceFiles = append(evidenceFiles, filepath.ToSlash(tf))
		targetSnippets[filepath.ToSlash(tf)] = redactSecrets(ExtractTargetFileSnippet(absTF, data, plan.TargetSymbols))
	}
	if notes := collectReviewCallerNotes(rep); notes != "" {
		targetSnippets["__callers__"] = notes
	}
	return targetSnippets, evidenceFiles
}

func collectReviewCallerNotes(rep *contracts.GateReport) string {
	if rep == nil || len(rep.Impacts) == 0 {
		return ""
	}
	var callerNotes []string
	for _, imp := range rep.Impacts {
		for i, c := range imp.Callers {
			if i >= 3 || len(callerNotes) >= 8 {
				break
			}
			callerNotes = append(callerNotes, imp.Symbol+" caller "+c.Name+" ("+c.FilePath+":"+strconv.Itoa(c.StartLine)+")")
		}
	}
	return strings.Join(callerNotes, "\n")
}

func buildPreReviewPayload(plan contracts.PlanInput, rep *contracts.GateReport, targetSnippets map[string]string, migSnippets []string) (preReviewPayload, []byte, string) {
	topIDs := make([]string, 0, len(rep.Retrieval.Rules))
	topBriefs := make([]reviewRuleBrief, 0, len(rep.Retrieval.Rules))
	for _, r := range rep.Retrieval.Rules {
		topIDs = append(topIDs, r.ID)
		topBriefs = append(topBriefs, reviewRuleBrief{ID: r.ID, Tier: r.Tier, Title: r.Title, Action: r.Action})
	}
	payload := preReviewPayload{
		Plan: redactPlanSecrets(plan), Coverage: rep.Coverage, Impacts: rep.Impacts,
		TargetSnippets: targetSnippets, MigrationSnippets: migSnippets, TopKRuleIDs: topIDs, TopKRules: topBriefs,
	}
	rawJSON, marshalErr := json.Marshal(payload)
	if marshalErr != nil {
		rawJSON = []byte("{}")
	}
	sum := sha256.Sum256(rawJSON)
	return payload, rawJSON, hex.EncodeToString(sum[:8])
}

func appendMissingReviewEvidence(plan contracts.PlanInput, rt policy.RuntimeConfig, evidenceFiles []string, res *contracts.ReviewResult) {
	if len(plan.TargetFiles) == 0 || len(evidenceFiles) > 0 {
		return
	}
	fullPlanLow := strings.ToLower(plan.Title + " " + plan.Summary + " " + plan.FlowOutline + " " + plan.DesignPattern)
	if contracts.ContainsAny(fullPlanLow, "refactor", "existing", "重构", "加固", "修复") || contracts.ContainsAnySlice(fullPlanLow, rt.EffectiveDomainVocab()) {
		res.Findings = append(res.Findings, contracts.ReviewFinding{
			Severity: policy.SeverityWarn, RuleRef: "review-evidence-insufficient",
			Description: "target_files could not be read from workspace; Pre-Flight red-team cannot verify existing code invariants",
			Falsifier:   "provide valid repo-relative target_files before claiming pass",
		})
	}
}

func emitPreReviewIssues(rep *contracts.GateReport, pol policy.Policy, res *contracts.ReviewResult) {
	emittedBlock := false
	for _, f := range res.Findings {
		if f.Severity == policy.SeverityBlock {
			res.Verdict = "block"
			emittedBlock = true
		} else if f.Severity == policy.SeverityWarn && res.Verdict == "pass" {
			res.Verdict = "warn"
		}
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID: policy.RulePreDesignRedTeamFinding, Stage: policy.StagePreFlight,
			Severity: f.Severity, File: f.File, Message: "[pre-review:" + res.Reviewer + "] " + f.Description,
		})
	}
	if res.Verdict == "block" && !emittedBlock {
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID: policy.RulePreDesignRedTeamFinding, Stage: policy.StagePreFlight,
			Severity: policy.SeverityBlock, Message: "[pre-review:" + res.Reviewer + "] reviewer returned blocking verdict (" + res.Summary + ")",
		})
	}
}

// RunPreFlightReview runs grounded built-in red-team review and optional external reviewer CLI.
func RunPreFlightReview(ctx context.Context, absRoot string, pol policy.Policy, plan contracts.PlanInput, rep *contracts.GateReport, migSnippets []string) contracts.ReviewResult {
	targetSnippets, evidenceFiles := collectReviewTargetSnippets(absRoot, plan, rep)
	_, rawJSON, digest := buildPreReviewPayload(plan, rep, targetSnippets, migSnippets)
	res := contracts.ReviewResult{
		Performed: true, Reviewer: "builtin-redteam", Verdict: "pass",
		PromptDigest: digest, EvidenceFiles: evidenceFiles, MigrationSnippets: migSnippets,
	}
	appendPlanDesignReview(&res, plan)
	res.Findings = append(res.Findings, RunBuiltinRedTeamChecks(plan, pol.Runtime, rep, migSnippets, targetSnippets)...)
	res.Findings = append(res.Findings, checkHighOrderPlanDesignSmells(plan)...)
	appendMissingReviewEvidence(plan, pol.Runtime, evidenceFiles, &res)
	applyExternalReviewerIfConfigured(ctx, absRoot, pol.Runtime, rawJSON, &res)
	emitPreReviewIssues(rep, pol, &res)
	if res.Summary == "" {
		res.Summary = fmt.Sprintf("red-team review verdict=%s findings=%d evidence_files=%d migrations=%d",
			res.Verdict, len(res.Findings), len(evidenceFiles), len(migSnippets))
	}
	return res
}

func collectRedTeamTargetText(targetSnippets map[string]string) string {
	var targetBuf strings.Builder
	for k, v := range targetSnippets {
		if k != "__callers__" {
			targetBuf.WriteByte('\n')
			targetBuf.WriteString(strings.ToLower(v))
		}
	}
	return targetBuf.String()
}

type redTeamProbeInput struct {
	plan           contracts.PlanInput
	rt             policy.RuntimeConfig
	fullPlan       string
	migText        string
	targetText     string
	tokens         map[string]bool
	migSnippets    []string
	targetSnippets map[string]string
}

func checkRedTeamSQLProbes(in redTeamProbeInput) []contracts.ReviewFinding {
	if len(in.migSnippets) == 0 || !planTouchesSQLOrDB(in.plan, in.fullPlan, in.tokens, in.targetSnippets) {
		return nil
	}
	var out []contracts.ReviewFinding
	if (contracts.ContainsAny(in.migText, "idempoten", "op_receipt") || contracts.ContainsAnySlice(in.migText, in.rt.EffectiveGuardKeys())) &&
		!contracts.ContainsAny(in.fullPlan, "idempoten", "receipt", "dedup", "replay", "幂等", "回执") {
		out = append(out, contracts.ReviewFinding{
			Severity: policy.SeverityAuditRequired, RuleRef: "sql-idempotency-contract",
			Description: "repository migrations define idempotency/receipt constraints, but plan omits receipt/idempotency conflict handling",
			Falsifier:   "duplicate command submission test verifies single side effect",
		})
	}
	if contracts.ContainsAny(in.migText, "create trigger", "raise exception", "sqlstate") &&
		!contracts.ContainsAny(in.fullPlan, "trigger", "sqlstate", "raise exception", "触发器") {
		out = append(out, contracts.ReviewFinding{
			Severity: policy.SeverityAuditRequired, RuleRef: "sql-trigger-fsm-contract",
			Description: "migrations enforce state/integrity invariants via DB triggers or RAISE EXCEPTION, but plan flow/error_contract omits database trigger behavior",
			Falsifier:   "verify trigger SQLSTATE / RAISE EXCEPTION mapping in error_contract and tests",
		})
	}
	return out
}

func planHasConcurrentScope(fullPlan string, tokens map[string]bool) bool {
	lockDesign := contracts.ContainsWholeToken(tokens, "lock", "locks") &&
		contracts.ContainsWholeToken(tokens, "distributed", "order", "ordering", "race", "acquire", "acquisition", "contention", "release", "held", "hold")
	return lockDesign ||
		contracts.ContainsWholeToken(tokens, "worker", "workers", "lease", "leases", "mutex", "rwmutex", "goroutine", "goroutines", "singleflight", "locking", "deadlock") ||
		contracts.ContainsAny(fullPlan, "分布式锁", "锁顺序", "死锁", "互斥锁")
}

func checkRedTeamConcurrencyProbes(in redTeamProbeInput) []contracts.ReviewFinding {
	var out []contracts.ReviewFinding
	concurrent := planHasConcurrentScope(in.fullPlan, in.tokens)
	needsNotes := concurrent || contracts.ContainsWholeToken(in.tokens, "fsm", "rcu", "concurrent", "concurrency") ||
		contracts.ContainsAny(in.fullPlan, "state machine", "状态机") || matchesReviewDomain(in.fullPlan, in.tokens, in.rt.EffectiveDomainVocab())
	if needsNotes && len([]rune(strings.TrimSpace(in.plan.ConcurrencyNotes))) < 8 {
		out = append(out, contracts.ReviewFinding{
			Severity: policy.SeverityWarn, RuleRef: "missing-concurrency-notes",
			Description: "concurrent/stateful plan has empty or trivial concurrency_notes; document lock ordering, context cancellation, and race boundaries",
			Falsifier:   "populate concurrency_notes and pass targeted go test -race",
		})
	}
	if (concurrent || contracts.ContainsAny(in.targetText, "sync.mutex", "sync.rwmutex", "go func(")) &&
		!contracts.ContainsAny(in.fullPlan, "timeout", "deadline", "ctx", "context", "stop", "backoff", "unlock", "defer") {
		out = append(out, contracts.ReviewFinding{
			Severity: policy.SeverityWarn, RuleRef: "concurrency-liveness-contract",
			Description: "plan modifies worker/lease/lock flow without specifying context cancellation, lock release boundaries, or shutdown backoff",
			Falsifier:   "cancelled context stops worker loop without holding locks across I/O",
		})
	}
	return out
}

func checkRedTeamGroundedClaims(fullPlan, targetText, migText string) []contracts.ReviewFinding {
	if targetText == "" || !contracts.ContainsAny(fullPlan, "atomic.pointer", "outbox") {
		return nil
	}
	var out []contracts.ReviewFinding
	if strings.Contains(fullPlan, "atomic.pointer") && !strings.Contains(targetText, "atomic.pointer") &&
		!contracts.ContainsAny(fullPlan, "add atomic.pointer", "introduce atomic.pointer", "新增", "迁移到 atomic.pointer") {
		out = append(out, contracts.ReviewFinding{
			Severity: policy.SeverityWarn, RuleRef: "grounded-claim-mismatch-atomic",
			Description: "plan claims atomic.Pointer RCU in target scope, but inspected target file snippets do not reference atomic.Pointer",
			Falsifier:   "cite authoritative file/symbol implementing atomic.Pointer or clarify new introduction",
		})
	}
	if strings.Contains(fullPlan, "outbox") && !strings.Contains(targetText, "outbox") &&
		!strings.Contains(migText, "outbox") && !contracts.ContainsAny(fullPlan, "add outbox", "introduce outbox", "新增 outbox") {
		out = append(out, contracts.ReviewFinding{
			Severity: policy.SeverityWarn, RuleRef: "grounded-claim-mismatch-outbox",
			Description: "plan asserts outbox pattern in target files, but neither target snippets nor migration snippets mention outbox tables/relays",
			Falsifier:   "bind authoritative outbox producer table/relay symbol",
		})
	}
	return out
}

func RunBuiltinRedTeamChecks(plan contracts.PlanInput, rt policy.RuntimeConfig, rep *contracts.GateReport, migSnippets []string, targetSnippets map[string]string) []contracts.ReviewFinding {
	fullPlan := strings.ToLower(plan.Title + " " + plan.Summary + " " + plan.DesignPattern + " " +
		plan.FlowOutline + " " + plan.ErrorContract + " " + plan.ConcurrencyNotes + " " + plan.LSPContracts)
	migText := strings.ToLower(strings.Join(migSnippets, "\n"))
	targetText := collectRedTeamTargetText(targetSnippets)
	in := redTeamProbeInput{
		plan: plan, rt: rt, fullPlan: fullPlan, migText: migText, targetText: targetText,
		tokens: contracts.SplitTokenSet(fullPlan), migSnippets: migSnippets, targetSnippets: targetSnippets,
	}

	var out []contracts.ReviewFinding
	out = append(out, checkRedTeamSQLProbes(in)...)
	out = append(out, checkRedTeamConcurrencyProbes(in)...)
	out = append(out, checkRedTeamGroundedClaims(fullPlan, targetText, migText)...)

	if contracts.ContainsAny(fullPlan, "money", "ledger", "balance", "cash", "settlement", "price", "fee", "reversal", "金额", "账本", "结算") &&
		hasUnnegatedFloatReference(fullPlan) {
		out = append(out, contracts.ReviewFinding{
			Severity: policy.SeverityBlock, RuleRef: policy.RuleFloatForMoneyRisk,
			Description: "financial/ledger plan references float32/float64 instead of decimal/integer minor units",
			Falsifier:   "exact decimal type verification across calculations",
		})
	}
	if rep != nil && rep.Coverage != nil && strings.HasPrefix(rep.Coverage.StructuralRoute, "degraded(") {
		out = append(out, contracts.ReviewFinding{
			Severity: policy.SeverityAdvisory, RuleRef: "structural-coverage-degraded",
			Description: "Pre-Flight index coverage is " + rep.Coverage.StructuralRoute + "; double-check callers manually before refactoring",
		})
	}
	return out
}

var floatNegationMarkers = []string{
	"no float", "not use float", "never use float", "don't use float", "do not use float",
	"reject float", "forbid float", "forbidding float", "prohibit float", "avoid float",
	"ban float", "disallow float", "without float", "instead of float", "rather than float",
	"no_float", "not float", "never float", "never float64", "never float32",
	"no float64", "no float32", "reject float64", "reject float32", "avoid float64", "avoid float32",
	"forbid float64", "forbid float32", "without float64", "without float32", "instead of float64", "instead of float32",
	"禁用 float", "禁止 float", "不用 float", "避免 float", "拒绝 float",
	"禁用float", "禁止float", "不用float", "避免float", "拒绝float", "不要用float", "不要用 float",
}

func hasUnnegatedFloatReference(text string) bool {
	clauses := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		switch r {
		case '\n', '\r', '.', ';', '!', '?', '。', '；', '！', '？', ',', '，', '|':
			return true
		default:
			return false
		}
	})
	for _, cl := range clauses {
		if contracts.ContainsAny(cl, "float64", "float32") && !contracts.ContainsAny(cl, floatNegationMarkers...) {
			return true
		}
	}
	return false
}

func checkHighOrderPlanDesignSmells(plan contracts.PlanInput) []contracts.ReviewFinding {
	var out []contracts.ReviewFinding
	full := strings.ToLower(plan.Title + " " + plan.Summary + " " + plan.DesignPattern + " " +
		plan.FlowOutline + " " + plan.ConcurrencyNotes + " " + plan.ErrorContract)
	dpLow := strings.ToLower(strings.TrimSpace(plan.DesignPattern))

	if f, ok := checkPlanBranchSmell(full, dpLow); ok {
		out = append(out, f)
	}
	if f, ok := checkPlanLockIOSmell(full); ok {
		out = append(out, f)
	}
	if f, ok := checkPlanPoolLifecycleSmell(full); ok {
		out = append(out, f)
	}
	if f, ok := checkPlanKernelFDSmell(full); ok {
		out = append(out, f)
	}
	return out
}

func checkPlanBranchSmell(full, dpLow string) (contracts.ReviewFinding, bool) {
	if !contracts.ContainsAny(full, "switch", "if/else", "分支") {
		return contracts.ReviewFinding{}, false
	}
	if contracts.ContainsAny(dpLow, "interface", "map", "table", "registry", "strategy", "factory", "策略", "注册", "表") {
		return contracts.ReviewFinding{}, false
	}
	return contracts.ReviewFinding{
		Severity:    policy.SeverityAuditRequired,
		RuleRef:     "card.refactoring.strategy_state_over_branch_chains",
		Description: "plan introduces switch/branch dispatch without declaring a Strategy interface or keyed registry in design_pattern",
		Falsifier:   "name the concrete interface or keyed registry table in design_pattern",
	}, true
}

func checkPlanLockIOSmell(full string) (contracts.ReviewFinding, bool) {
	hasLock := contracts.ContainsAny(full, "mutex", "rwmutex", "flock", "lock(", "lock mutex", "持锁")
	hasIO := contracts.ContainsAny(full, "http.", "client.do", "rpc", "grpc", "sql", "query", "network", "fetch", "sleep(", "网络请求")
	hasSplit := contracts.ContainsAny(full, "outside lock", "unlock before", "without holding", "snapshot", "singleflight", "锁外", "解锁后")
	if !hasLock || !hasIO || hasSplit {
		return contracts.ReviewFinding{}, false
	}
	return contracts.ReviewFinding{
		Severity:    policy.SeverityBlock,
		RuleRef:     "card.concurrency.no_blocking_io_under_lock",
		Description: "plan combines mutex/lock acquisition with blocking network/DB/sleep I/O without snapshotting and unlocking before I/O",
		Falsifier:   "move network/DB/sleep calls completely outside lock critical section or coalesce with singleflight",
	}, true
}

func checkPlanPoolLifecycleSmell(full string) (contracts.ReviewFinding, bool) {
	if !strings.Contains(full, "sync.pool") || contracts.ContainsAny(full, "reset", "copy", "defer", "escape", "逃逸") {
		return contracts.ReviewFinding{}, false
	}
	return contracts.ReviewFinding{
		Severity:    policy.SeverityAuditRequired,
		RuleRef:     "go-pool-lifecycle",
		Description: "plan uses sync.Pool without specifying buffer Reset(), Put()-before-return copy isolation, or bounded sizing",
		Falsifier:   "document Reset() + copy/ownership before Put() in flow_outline or concurrency_notes",
	}, true
}

func checkPlanKernelFDSmell(full string) (contracts.ReviewFinding, bool) {
	if !contracts.ContainsAny(full, "epoll", "mmap", "syscall.open", "syscall.socket") ||
		contracts.ContainsAny(full, "close", "munmap", "eagain", "ewouldblock", "defer") {
		return contracts.ReviewFinding{}, false
	}
	return contracts.ReviewFinding{
		Severity:    policy.SeverityAuditRequired,
		RuleRef:     "card.concurrency.scope_resources_and_streams",
		Description: "plan uses low-level kernel/FD primitives (epoll/mmap/socket) without specifying Close/Munmap cleanup or EAGAIN edge-drain semantics",
		Falsifier:   "document explicit Close/Munmap error cleanup and EAGAIN drain loop in flow_outline/error_contract",
	}, true
}

