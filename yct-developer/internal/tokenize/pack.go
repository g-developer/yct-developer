package tokenize

import (
	"sort"
	"strings"
)

const (
	// DefaultBudgetS1 is the hard per-event token cap for S1_INTENT_RECEIVED (1 playbook + <=1 card, L0=0).
	DefaultBudgetS1 = 600
	// DefaultBudgetS2 is the hard per-event token cap for S2_CONTRACT_TOUCHED.
	DefaultBudgetS2 = 350
	// DefaultBudgetS3 is the hard per-event token cap for S3_CODING_IN_FLIGHT.
	DefaultBudgetS3 = 450
	// DefaultBudgetS4 is the hard per-event token cap for S4_DEBUGGING_FAILURE.
	DefaultBudgetS4 = 500
	// DefaultPlaybookMaxTokens is the hard upper bound for a single playbook short projection.
	DefaultPlaybookMaxTokens = 300
	// DefaultCardMaxTokens is the hard upper bound for a single review card projection.
	DefaultCardMaxTokens = 250
)

// PackEntity represents an atomic, indivisible knowledge entity (playbook or card projection).
// Whole-entity packing NEVER truncates or splits an entity's text mid-rule or mid-negation.
type PackEntity struct {
	ID         string
	Kind       string // "L1_scene_playbook" | "L1_card" | "L0_core"
	Priority   int
	Required   bool
	HostPrefix string
	Text       string
	MaxTokens  int // optional per-entity ceiling; 0 means unbounded beyond PackEntities budget
}

// VisibleText returns the final visible string including HostPrefix.
func (e PackEntity) VisibleText() string {
	return e.HostPrefix + e.Text
}

// PackedEntity records an accepted entity together with its exact canonical token count.
type PackedEntity struct {
	Entity PackEntity
	Tokens int
}

// PackResult captures the exact output of whole-entity packing.
type PackResult struct {
	Packed                 []PackedEntity
	Skipped                []PackEntity
	OverflowRequired       []PackEntity
	TotalTokens            int
	Budget                 int
	Rendered               string
	RemainingRequiredCount int
}

// PackEntities packs complete entities into budget tokens using the canonical CountTokens
// formula on the final visible text (including host prefixes and separators).
//
// Invariants (RFC §2.5.1 #2 & §3.3 #2):
//  1. NEVER truncates inside an entity (zero half-rule or half-negation slicing).
//  2. Required entities are prioritized ahead of optional entities; if a required entity
//     cannot fit within budget, it is surfaced explicitly in OverflowRequired and
//     RemainingRequiredCount instead of being silently dropped.
//  3. Final Rendered text always satisfies CountTokens(Rendered).Tokens <= budget.
func appendSkippedEntity(res *PackResult, ent PackEntity) {
	res.Skipped = append(res.Skipped, ent)
	if ent.Required {
		res.OverflowRequired = append(res.OverflowRequired, ent)
	}
}

func PackEntities(entities []PackEntity, budget int, separator string) PackResult {
	res := PackResult{Budget: budget}
	if budget <= 0 || len(entities) == 0 {
		for _, e := range entities {
			appendSkippedEntity(&res, e)
		}
		res.RemainingRequiredCount = len(res.OverflowRequired)
		return res
	}

	ordered := append([]PackEntity(nil), entities...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].Required != ordered[j].Required {
			return ordered[i].Required
		}
		return ordered[i].Priority > ordered[j].Priority
	})

	var renderedParts []string
	var currentRendered string
	currentTokens := 0

	for _, ent := range ordered {
		vis := ent.VisibleText()
		entCount := CountTokens(vis).Tokens
		if ent.MaxTokens > 0 && entCount > ent.MaxTokens {
			appendSkippedEntity(&res, ent)
			continue
		}

		candidate := vis
		if len(renderedParts) > 0 {
			candidate = currentRendered + separator + vis
		}
		candTokens := CountTokens(candidate).Tokens
		if candTokens <= budget {
			renderedParts = append(renderedParts, vis)
			currentRendered = candidate
			currentTokens = candTokens
			res.Packed = append(res.Packed, PackedEntity{Entity: ent, Tokens: entCount})
		} else {
			appendSkippedEntity(&res, ent)
		}
	}

	res.Rendered = strings.Join(renderedParts, separator)
	res.TotalTokens = currentTokens
	res.RemainingRequiredCount = len(res.OverflowRequired)
	return res
}

// PackS1 packs at most 1 primary scene playbook plus at most 1 linked card summary
// within the S1 budget (default <= 600 tokens, L0=0 in S1 per RFC §2.5.1 & Table 2-0).
func PackS1(playbooks []PackEntity, cards []PackEntity, budget int) PackResult {
	if budget <= 0 || budget > DefaultBudgetS1 {
		budget = DefaultBudgetS1
	}
	var candidates []PackEntity
	if len(playbooks) > 0 {
		sortedPBs := append([]PackEntity(nil), playbooks...)
		sort.SliceStable(sortedPBs, func(i, j int) bool {
			return sortedPBs[i].Priority > sortedPBs[j].Priority
		})
		pb := sortedPBs[0]
		if pb.MaxTokens <= 0 || pb.MaxTokens > DefaultPlaybookMaxTokens {
			pb.MaxTokens = DefaultPlaybookMaxTokens
		}
		candidates = append(candidates, pb)
	}
	if len(cards) > 0 {
		sortedCards := append([]PackEntity(nil), cards...)
		sort.SliceStable(sortedCards, func(i, j int) bool {
			return sortedCards[i].Priority > sortedCards[j].Priority
		})
		c := sortedCards[0]
		if c.MaxTokens <= 0 || c.MaxTokens > DefaultCardMaxTokens {
			c.MaxTokens = DefaultCardMaxTokens
		}
		candidates = append(candidates, c)
	}
	return PackEntities(candidates, budget, "\n\n")
}
