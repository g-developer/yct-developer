package intent

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"regexp"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
)

// S4L2Enabled is explicitly FALSE in Phase 1b per RFC-001 v1.2.1 §4.3.1 Table 4-2 & §5.3.
const S4L2Enabled = false

// S4Classification captures the deterministic S4 error classification result with strict language/component isolation.
type S4Classification struct {
	Signature       string   `json:"signature"`
	SceneTag        string   `json:"scene_tag"`
	AllowedLangs    []string `json:"allowed_langs"`
	ForbiddenTopics []string `json:"forbidden_topics,omitempty"`
	L2Status        string   `json:"l2_status"` // always "not_enabled" in Phase 1b
	TailScanned     string   `json:"-"`
}

type s4PatternRule struct {
	signature       string
	sceneTag        string
	allowedLangs    []string
	forbiddenTopics []string
	re              *regexp.Regexp
}

// Canonical 11 deterministic error signatures from RFC-001 v1.2.1 Table 4-2.
// Strictly isolates go_runtime_deadlock (Go concurrency ONLY) from sql_tx_deadlock (SQL tx ONLY).
var s4Rules = []s4PatternRule{
	{
		signature:       "data_race",
		sceneTag:        "concurrency.shared_state_race",
		allowedLangs:    []string{"go", "any"},
		forbiddenTopics: []string{"sql", "mysql", "postgres"},
		re:              regexp.MustCompile(`(?i)WARNING:\s+DATA RACE|concurrent map (?:read and )?write`),
	},
	{
		signature:       "go_runtime_deadlock",
		sceneTag:        "concurrency.lock_granularity_and_io",
		allowedLangs:    []string{"go", "any"},
		forbiddenTopics: []string{"sql", "mysql", "postgres", "storage"},
		re:              regexp.MustCompile(`fatal error:\s+all goroutines are asleep\s*-\s*deadlock!`),
	},
	{
		signature:       "sql_tx_deadlock",
		sceneTag:        "storage.tx_and_locking",
		allowedLangs:    []string{"sql", "any", "go", "python", "java", "typescript"},
		forbiddenTopics: []string{"goroutine", "channel", "concurrency"},
		re:              regexp.MustCompile(`(?i)Error 1213\b|Deadlock found when trying to get lock|SQLSTATE\s+40P01|deadlock detected`),
	},
	{
		signature:    "upstream_timeout_orphan",
		sceneTag:     "resilience.timeout_and_retry",
		allowedLangs: []string{"go", "any", "sql"},
		re:           regexp.MustCompile(`(?i)context canceled.*(?:retry|rollback|tx|transaction)|(?:retry|rollback|tx).*context canceled`),
	},
	{
		signature:    "context_deadline_exceeded",
		sceneTag:     "resilience.timeout_and_retry",
		allowedLangs: []string{"go", "any", "python", "typescript", "java"},
		re:           regexp.MustCompile(`(?i)context deadline exceeded|i/o timeout|Client\.Timeout exceeded|ETIMEDOUT|ReadTimeoutError`),
	},
	{
		signature:    "sql_no_rows",
		sceneTag:     "contract.error_code_semantics",
		allowedLangs: []string{"go", "sql", "any"},
		re:           regexp.MustCompile(`sql:\s+no rows in result set|pgx\.ErrNoRows`),
	},
	{
		signature:    "sql_constraint_or_lock",
		sceneTag:     "storage.upsert_partial_write",
		allowedLangs: []string{"sql", "any", "go", "python", "java", "typescript"},
		re:           regexp.MustCompile(`(?i)duplicate key value violates unique|lock wait timeout|could not serialize`),
	},
	{
		signature:    "connection_reset_or_refused",
		sceneTag:     "performance.connection_pool_sizing",
		allowedLangs: []string{"any", "go", "python", "typescript", "java", "sql"},
		re:           regexp.MustCompile(`(?i)connection reset by peer|connection refused|too many connections|ECONNREFUSED|ECONNRESET`),
	},
	{
		signature:    "oom_or_panic",
		sceneTag:     "performance.streaming_and_payload_bounds",
		allowedLangs: []string{"any", "go", "python", "typescript", "java"},
		re:           regexp.MustCompile(`(?i)fatal error:\s+runtime:\s+out of memory|\bSIGKILL\b|JavaScript heap out of memory|OutOfMemoryError|^panic:\s+`),
	},
	{
		signature:    "flaky_or_test_timeout",
		sceneTag:     "testing.flaky_and_time_determinism",
		allowedLangs: []string{"any", "go", "python", "typescript", "java"},
		re:           regexp.MustCompile(`(?i)panic:\s+test timed out after|FAIL.*timeout`),
	},
	{
		signature:    "serialization_or_schema_error",
		sceneTag:     "contract.api_wire_compat",
		allowedLangs: []string{"any", "go", "python", "typescript", "java", "sql"},
		re:           regexp.MustCompile(`(?i)json:\s+cannot unmarshal|proto:|column\s+.+\s+does not exist`),
	},
}

// ClassifyS4Error scans strictly the trailing 60 lines / <= 4 KB of rawOutput (RFC Table 4-2)
// and returns the matched deterministic error signature with language/component isolation.
func ClassifyS4Error(rawOutput string) (S4Classification, bool) {
	tail := eventbus.TailErrorExcerpt(rawOutput, 60, 4096)
	if tail == "" {
		return S4Classification{L2Status: "not_enabled"}, false
	}
	for _, rule := range s4Rules {
		if rule.re.MatchString(tail) {
			return S4Classification{
				Signature:       rule.signature,
				SceneTag:        rule.sceneTag,
				AllowedLangs:    append([]string(nil), rule.allowedLangs...),
				ForbiddenTopics: append([]string(nil), rule.forbiddenTopics...),
				L2Status:        "not_enabled",
				TailScanned:     tail,
			}, true
		}
	}
	return S4Classification{L2Status: "not_enabled", TailScanned: tail}, false
}

// MatchS4LocalCards finds local snapshot cards matching cls while strictly enforcing
// language/component isolation (e.g. go_runtime_deadlock NEVER returns SQL cards!).
func MatchS4LocalCards(cls S4Classification, cards []tokenize.CardV2, repoLangs []string) []tokenize.CardV2 {
	if cls.Signature == "" {
		return nil
	}
	allowedSet := BuildLowerSet(cls.AllowedLangs)
	repoSet := BuildLowerSet(repoLangs)
	var out []tokenize.CardV2
	for _, c := range cards {
		if cardMatchesS4(c, cls, allowedSet, repoSet) {
			out = append(out, c)
		}
	}
	return out
}

func cardMatchesS4(c tokenize.CardV2, cls S4Classification, allowedSet, repoSet map[string]bool) bool {
	if c.Status != "active" {
		return false
	}
	if !langsOverlapSet(c.ApplicableLanguages, allowedSet) {
		return false
	}
	if len(repoSet) > 0 && !langsOverlapSet(c.ApplicableLanguages, repoSet) {
		return false
	}
	// Enforce forbidden topic isolation (e.g. Go deadlock never receives storage/SQL advice).
	if cardViolatesForbiddenTopics(c, cls.ForbiddenTopics) {
		return false
	}
	return cardHasErrorSignature(c, cls.Signature) || state.ContainsStr(c.SceneTags, cls.SceneTag)
}

func cardHasErrorSignature(c tokenize.CardV2, sig string) bool {
	if c.Activation == nil {
		return false
	}
	for _, spec := range c.Activation.TriggerSpecs {
		if spec.Kind == "error_pattern" && state.ContainsStr(spec.ErrorSignatures, sig) {
			return true
		}
	}
	return false
}

// L2EvidenceCandidate models an L2 evidence entry for Phase 2 S4 L2 filtering guard tests.
type L2EvidenceCandidate struct {
	PointID             string   `json:"point_id"`
	ApplicableLanguages []string `json:"applicable_languages"`
	AbstractionLayer    string   `json:"abstraction_layer"`
	Topic               string   `json:"topic"`
	Score               float64  `json:"score"`
}

// QueryS4L2Guarded enforces RFC §4.3.1 Table 4-2 & §6.3 negative guards:
//   - When l2Enabled == false (Phase 1b default: S4L2Enabled == false), returns empty + "not_enabled".
//   - When enabled (Phase 2 calibrated), strictly filters out foreign languages (applicable_languages ∩ repoLangs == ∅)
//     and un-unlocked os_kernel / compiler_runtime layers.
func QueryS4L2Guarded(l2Enabled bool, candidates []L2EvidenceCandidate, repoLangs []string, unlockedLayers map[string]bool) ([]L2EvidenceCandidate, string) {
	if !l2Enabled {
		return nil, "not_enabled"
	}
	repoSet := BuildLowerSet(repoLangs)
	var filtered []L2EvidenceCandidate
	for _, cand := range candidates {
		if len(repoSet) > 0 && !langsOverlapSet(cand.ApplicableLanguages, repoSet) {
			continue
		}
		if (cand.AbstractionLayer == "os_kernel" || cand.AbstractionLayer == "compiler_runtime") && !unlockedLayers[cand.AbstractionLayer] {
			continue
		}
		filtered = append(filtered, cand)
	}
	return filtered, "enabled_filtered"
}

func BuildLowerSet(items []string) map[string]bool {
	if len(items) == 0 {
		return nil
	}
	set := make(map[string]bool, len(items))
	for _, item := range items {
		set[strings.ToLower(item)] = true
	}
	return set
}

func LangsOverlap(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return true
	}
	return langsOverlapSet(a, BuildLowerSet(b))
}

func langsOverlapSet(a []string, bSet map[string]bool) bool {
	if len(a) == 0 || len(bSet) == 0 || bSet["any"] {
		return true
	}
	for _, x := range a {
		if x == "any" || bSet[strings.ToLower(x)] {
			return true
		}
	}
	return false
}

func cardViolatesForbiddenTopics(c tokenize.CardV2, forbidden []string) bool {
	if len(forbidden) == 0 {
		return false
	}
	for _, f := range forbidden {
		fl := strings.ToLower(f)
		if strings.EqualFold(c.FamilyID, fl) {
			return true
		}
		for _, comp := range c.RelatedComponents {
			if strings.Contains(strings.ToLower(comp), fl) {
				return true
			}
		}
		for _, st := range c.SceneTags {
			if strings.HasPrefix(strings.ToLower(st), fl+".") {
				return true
			}
		}
	}
	return false
}
