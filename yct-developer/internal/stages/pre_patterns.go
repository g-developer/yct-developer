package stages

import (
	"strings"
	"unicode"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

var placeholderLiterals = map[string]bool{
	"": true, "todo": true, "tbd": true, "n/a": true, "na": true, "none": true,
	"fixme": true, "...": true, "-": true, "--": true, "---": true, "待定": true,
	"无": true, "无问题": true, "test": true, "ok": true, "pass": true,
	"placeholder": true, "dummy": true, "lorem ipsum": true, "to be decided": true,
	"same as above": true, "not applicable": true,
}

func hasPeriodicFillerPattern(nonWS []rune) bool {
	s := string(nonWS)
	for pLen := 2; pLen <= 4 && pLen*3 <= len(nonWS); pLen++ {
		pat := string(nonWS[:pLen])
		if strings.Repeat(pat, (len(nonWS)+pLen-1)/pLen)[:len(nonWS)] == s {
			return true
		}
	}
	return false
}

func collectNonWhitespaceRunes(low string) ([]rune, int, bool) {
	nonWS := make([]rune, 0, len(low))
	uniqRunes := make(map[rune]bool)
	isHex := true
	for _, r := range low {
		if unicode.IsSpace(r) {
			continue
		}
		nonWS = append(nonWS, r)
		uniqRunes[r] = true
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			isHex = false
		}
	}
	return nonWS, len(uniqRunes), isHex
}

func isPlaceholderText(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if placeholderLiterals[low] || (strings.Contains(low, "todo") && len([]rune(low)) <= 24) {
		return true
	}
	nonWS, uniqCount, isHex := collectNonWhitespaceRunes(low)
	if len(nonWS) == 0 || uniqCount <= 2 {
		return true
	}
	if !strings.ContainsAny(low, " \t\n") && isHex {
		return true
	}
	return hasPeriodicFillerPattern(nonWS)
}

func appendUniqueSlice(base, extras []string) []string {
	out := append([]string(nil), base...)
	for _, e := range extras {
		out = appendUniqueStr(out, e)
	}
	return out
}

func emitDesignPatternSmell(rep *GateReport, pol policy.Policy, msg string) {
	appendIssue(rep, pol, Issue{
		RuleID:  policy.RuleDesignPatternSmell,
		Stage:   policy.StagePreFlight,
		Message: msg,
	})
}

func checkSingletonDesignPattern(rep *GateReport, pol policy.Policy, dp, dpLow, titleSummaryLow string, plan PlanInput) {
	if !containsAny(dpLow, "singleton", "单例") && !containsAny(titleSummaryLow, "singleton", "单例") {
		return
	}
	combined := strings.ToLower(dp + " " + plan.ConcurrencyNotes + " " + plan.FlowOutline)
	if !containsAny(combined, "once", "inject", "注入") {
		emitDesignPatternSmell(rep, pol, "singleton design must explicitly choose sync.Once/OnceValue or dependency injection + test isolation/close lifecycle (avoid init() or unchecked lazy globals)")
	}
	if strings.Contains(combined, "init()") {
		emitDesignPatternSmell(rep, pol, "avoid implicit func init() for singletons; prefer explicit New*/Build* constructor or lazy sync.OnceValue")
	}
}

func checkStrategyFactoryDesignPattern(rep *GateReport, pol policy.Policy, dpLow string) {
	if !containsAny(dpLow, "strategy", "factory", "策略", "工厂") {
		return
	}
	if !containsAny(dpLow, "map", "table", "registry", "interface", "func", "表", "注册") {
		emitDesignPatternSmell(rep, pol, "strategy/factory design_pattern should name the dispatch/registry mechanism (interface, map table, functional option, or builder)")
	}
}

func checkDesignPatternPreFlight(rep *GateReport, pol policy.Policy, plan PlanInput) {
	dp := strings.TrimSpace(plan.DesignPattern)
	dpLow := strings.ToLower(dp)
	titleSummaryLow := strings.ToLower(plan.Title + " " + plan.Summary + " " + strings.Join(plan.Keywords, " "))

	if dp == "" && (len(plan.TargetFiles) >= 2 || len(plan.TargetSymbols) >= 2) {
		emitDesignPatternSmell(rep, pol, "multi-file/multi-symbol change has empty design_pattern; specify pattern rationale (strategy/factory/singleton/injected helper) or why direct code is simpler")
		return
	}
	if dp != "" && isPlaceholderText(dp) {
		emitDesignPatternSmell(rep, pol, "design_pattern uses trivial placeholder; explain chosen abstraction and lifecycle boundaries")
		return
	}

	checkSingletonDesignPattern(rep, pol, dp, dpLow, titleSummaryLow, plan)
	checkStrategyFactoryDesignPattern(rep, pol, dpLow)

	contractBody := strings.ToLower(dp + " " + plan.FlowOutline + " " + plan.ErrorContract + " " + plan.ConcurrencyNotes)
	if containsAny(titleSummaryLow+" "+dpLow, "fsm", "state machine", "transition", "lifecycle", "状态机", "状态迁移") &&
		!containsAny(contractBody, "terminal", "idempoten", "table", "matrix", "map", "cas", "终态", "不可逆", "迁移表", "幂等", "非法") {
		emitDesignPatternSmell(rep, pol, "state-machine plan must state allowed transitions, terminal-state immutability, and invalid-transition/idempotency handling")
	}
	if containsAny(titleSummaryLow+" "+dpLow, "event-driven", "event driven", "outbox", "consumer", "webhook", "rocketmq", "kafka", "事件驱动", "消息队列") &&
		!containsAny(contractBody, "outbox", "idempoten", "dedup", "dlq", "dead letter", "backoff", "retry", "backpressure", "幂等", "死信", "去重", "重试", "背压") {
		emitDesignPatternSmell(rep, pol, "event-driven plan must define delivery/atomicity (outbox), consumer idempotency key, and retry/DLQ/backpressure bounds")
	}
}

func splitTokenSet(s string) map[string]bool {
	out := make(map[string]bool)
	fields := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_')
	})
	for _, f := range fields {
		if f != "" {
			out[f] = true
			for _, sub := range strings.Split(f, "_") {
				if sub != "" {
					out[sub] = true
				}
			}
		}
	}
	return out
}

func containsWholeToken(toks map[string]bool, wants ...string) bool {
	for _, w := range wants {
		if toks[w] {
			return true
		}
	}
	return false
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
