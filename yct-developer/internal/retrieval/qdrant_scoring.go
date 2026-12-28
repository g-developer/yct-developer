package retrieval

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func expandedTagSet(tags []string) map[string]struct{} {
	set := make(map[string]struct{}, len(tags)*3)
	for _, t := range tags {
		low := strings.ToLower(strings.TrimSpace(t))
		if low == "" {
			continue
		}
		set[low] = struct{}{}
		if mapped, ok := qdrantSignalAliases[low]; ok {
			for _, m := range mapped {
				set[m] = struct{}{}
			}
		}
	}
	return set
}

func buildQdrantShouldClauses(qreq QueryRequest) []map[string]any {
	toks := expandQuerySynonyms(tokenize(qreq.QueryText))
	candToks := make([]string, 0, len(toks))
	for tok := range toks {
		if len([]rune(tok)) >= 3 && !isNoiseQueryToken(tok) {
			candToks = append(candToks, tok)
		}
	}
	sort.Slice(candToks, func(i, j int) bool {
		if len(candToks[i]) != len(candToks[j]) {
			return len(candToks[i]) > len(candToks[j])
		}
		return candToks[i] < candToks[j]
	})
	if len(candToks) > 6 {
		candToks = candToks[:6]
	}

	tagSet := expandedTagSet(qreq.Tags)
	should := make([]map[string]any, 0, len(candToks)+1)
	if len(tagSet) > 0 {
		cleanTags := make([]string, 0, len(tagSet))
		for t := range tagSet {
			cleanTags = append(cleanTags, t)
		}
		sort.Strings(cleanTags)
		should = append(should, map[string]any{
			"key":   "ast_signals",
			"match": map[string]any{"any": cleanTags},
		})
	}
	for _, tok := range candToks {
		should = append(should, map[string]any{
			"key":   "search_text",
			"match": map[string]any{"text": tok},
		})
	}
	return should
}

func stageAliasValues(stage policy.Stage) []string {
	switch stage {
	case policy.StagePreFlight:
		return []string{"pre", "pre_flight"}
	case policy.StageInFlight:
		return []string{"in", "in_flight"}
	case policy.StagePostFlight:
		return []string{"post", "post_flight"}
	default:
		return nil
	}
}

func isNoiseQueryToken(tok string) bool {
	switch tok {
	case "go", "src", "internal", "cmd", "pkg", "test", "plan", "drift", "audit", "verify":
		return true
	default:
		return false
	}
}

func payloadToRuleItem(id any, payload map[string]any) RuleItem {
	ruleID := payloadStr(payload, "rule_id", "id")
	if ruleID == "" && id != nil {
		ruleID = fmt.Sprintf("qdrant_%v", id)
	}
	lang := strings.ToLower(payloadStr(payload, "language"))
	topic, bookTitle := payloadStr(payload, "topic"), payloadStr(payload, "book_title")
	framework, tier := payloadStr(payload, "framework"), payloadStr(payload, "tier")
	authority, origLoc := payloadStr(payload, "authority"), payloadStr(payload, "original_location")
	bodyText, fullText := payloadStr(payload, "body_text"), payloadStr(payload, "text")

	title := payloadStr(payload, "title", "rule_title", "name")
	if title == "" {
		title = synthesizeRuleTitle(bookTitle, topic, bodyText, fullText)
	}
	summary := firstNonEmpty(payloadStr(payload, "summary", "description", "rule"), bodyText, fullText)
	action := firstNonEmpty(payloadStr(payload, "action", "remediation", "fix"), fullText, bodyText)
	category := firstNonEmpty(payloadStr(payload, "category", "kind"), inferCategoryFromTopic(topic, tier))

	return RuleItem{
		ID:               ruleID,
		Title:            title,
		Summary:          summary,
		Action:           action,
		Category:         category,
		Stages:           normalizeRuleStages(payloadSlice(payload, "stages", "stage")),
		Tags:             mergeUniqueSlices(payloadSlice(payload, "tags", "primitives", "ast_signals"), topic, lang, framework),
		Keywords:         mergeUniqueSlices(payloadSlice(payload, "keywords"), topic, framework, bookTitle, payloadStr(payload, "asset_id")),
		Source:           "qdrant",
		Language:         lang,
		Tier:             tier,
		Authority:        authority,
		Topic:            topic,
		BookTitle:        bookTitle,
		OriginalLocation: origLoc,
		BodySHA:          payloadStr(payload, "body_sha256"),
	}
}

func payloadStr(payload map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := payload[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func payloadSlice(payload map[string]any, keys ...string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, k := range keys {
		arr, ok := payload[k].([]any)
		if !ok {
			continue
		}
		for _, x := range arr {
			s, okStr := x.(string)
			clean := strings.TrimSpace(s)
			if okStr && clean != "" && !seen[clean] {
				seen[clean] = true
				out = append(out, clean)
			}
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func synthesizeRuleTitle(bookTitle, topic, bodyText, fullText string) string {
	prefix := trimRunes(firstNonEmpty(bodyText, fullText), 48)
	if bookTitle != "" && topic != "" && prefix != "" {
		return fmt.Sprintf("[%s · %s] %s", bookTitle, topic, prefix)
	}
	if topic != "" && prefix != "" {
		return fmt.Sprintf("[%s] %s", topic, prefix)
	}
	return prefix
}

func trimRunes(s string, max int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return strings.TrimSpace(string(r[:max])) + "…"
}

var topicCategoryMap = map[string]string{
	"object_design":         "architecture_pattern",
	"api_design":            "architecture_pattern",
	"layered_architecture":  "architecture_pattern",
	"project_layout":        "architecture_pattern",
	"package_design":        "architecture_pattern",
	"interface_usage":       "contract_reuse",
	"dependency_management": "contract_reuse",
	"testing":               "idiom_pattern",
	"style":                 "idiom_pattern",
	"comments":              "idiom_pattern",
}

var pitfallTopicSet = map[string]bool{
	"concurrency": true, "error_handling": true, "database": true,
	"security_basics": true, "resilience": true, "data_precision": true,
	"performance": true, "logging": true, "async_usage": true,
}

func inferCategoryFromTopic(topic, tier string) string {
	norm := strings.ToLower(strings.TrimSpace(topic))
	if cat, ok := topicCategoryMap[norm]; ok {
		return cat
	}
	isCore := strings.EqualFold(strings.TrimSpace(tier), "core")
	if isCore {
		return "defect_audit"
	}
	if pitfallTopicSet[norm] {
		return "language_pitfall"
	}
	return "pitfall"
}

func normalizeRuleStages(raw []string) []string {
	out := make([]string, 0, len(raw)*2)
	seen := make(map[string]bool, len(raw)*2)
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	stageMap := map[string]string{
		"pre":  string(policy.StagePreFlight),
		"in":   string(policy.StageInFlight),
		"post": string(policy.StagePostFlight),
	}
	for _, s := range raw {
		add(s)
		if mapped, ok := stageMap[strings.ToLower(strings.TrimSpace(s))]; ok {
			add(mapped)
		}
	}
	return out
}

func mergeUniqueSlices(base []string, extras ...string) []string {
	out := append([]string(nil), base...)
	for _, e := range extras {
		out = appendUniqueRetrievalStr(out, e)
	}
	return out
}

func appendUniqueRetrievalStr(slice []string, val string) []string {
	val = strings.TrimSpace(val)
	if val == "" {
		return slice
	}
	for _, s := range slice {
		if strings.EqualFold(s, val) {
			return slice
		}
	}
	return append(slice, val)
}

func computeCorpusIDF(items []RuleItem) map[string]float64 {
	df := make(map[string]int)
	n := float64(len(items))
	for _, it := range items {
		toks := tokenize(it.Title + " " + it.Summary + " " + it.Action + " " + strings.Join(it.Keywords, " "))
		for t := range toks {
			df[t]++
		}
	}
	idf := make(map[string]float64, len(df))
	for t, freq := range df {
		idf[t] = math.Log((n+1.0)/(float64(freq)+1.0)) + 1.0
	}
	return idf
}

func expandQuerySynonyms(tokens map[string]struct{}) map[string]struct{} {
	out := make(map[string]struct{}, len(tokens)+8)
	for t := range tokens {
		out[t] = struct{}{}
		if syns, ok := domainSynonyms[t]; ok {
			for _, s := range syns {
				out[s] = struct{}{}
			}
		}
	}
	return out
}

type ruleScoreInput struct {
	item        RuleItem
	stage       string
	reqLangs    []string
	queryTokens map[string]struct{}
	tagSet      map[string]struct{}
	depText     string
	weights     policy.StageWeights
	idf         map[string]float64
}

func scoreRule(in ruleScoreInput) float64 {
	item := in.item
	score := 0.25 + scoreLanguageMatch(item.Language, in.reqLangs)
	for _, st := range item.Stages {
		if st == in.stage {
			score += 2.0
			break
		}
	}
	score += 2.5 * stageCategoryWeight(item.Category, in.weights)
	if strings.EqualFold(item.Tier, "core") {
		score += 2.6
	}
	if item.Source == "builtin" {
		score += 1.2
	}
	tagBonus, tagMatched := scoreRuleTags(item.Tags, in.tagSet)
	score += tagBonus

	docText := strings.ToLower(item.Title + " " + item.Summary + " " + item.Action + " " + strings.Join(item.Keywords, " "))
	weightedHits := scoreQueryTokenHits(item, docText, in.queryTokens, in.idf)
	if weightedHits > 0 {
		score += 3.2 * (weightedHits / (weightedHits + 2.0))
	}
	if stackNoisePenalty(item, docText, in.queryTokens, in.depText, in.reqLangs) {
		score -= 4.5
	}
	return score + scoreSourceOrigin(item, weightedHits, tagMatched)
}

func scoreLanguageMatch(itemLang string, reqLangs []string) float64 {
	if len(reqLangs) == 0 {
		return 0
	}
	norm := strings.ToLower(strings.TrimSpace(itemLang))
	if norm == "" || norm == "generic" || norm == "any" {
		return 0
	}
	for _, rl := range reqLangs {
		if rl == norm {
			return 0.6
		}
	}
	return -4.5
}

func scoreRuleTags(tags []string, tagSet map[string]struct{}) (float64, bool) {
	bonus := 0.0
	matched := false
	for _, tag := range tags {
		if _, ok := tagSet[strings.ToLower(tag)]; ok {
			bonus += 2.2
			matched = true
		}
	}
	if bonus > 4.4 {
		bonus = 4.4
	}
	return bonus, matched
}

func scoreQueryTokenHits(item RuleItem, docText string, queryTokens map[string]struct{}, idf map[string]float64) float64 {
	docTokens := tokenize(item.Title + " " + item.Summary + " " + item.Action + " " + strings.Join(item.Keywords, " "))
	weightedHits := 0.0
	for tok := range queryTokens {
		if len([]rune(tok)) < 2 {
			continue
		}
		_, exact := docTokens[tok]
		if !exact && !strings.Contains(docText, tok) {
			continue
		}
		w := idf[tok]
		if w <= 0 {
			w = 1.0
		}
		if exact {
			w *= 1.15
		}
		weightedHits += w
	}
	return weightedHits
}

func scoreSourceOrigin(item RuleItem, weightedHits float64, tagMatched bool) float64 {
	if item.Source == "local-md" || item.Source == "local-json" {
		if weightedHits > 0 || tagMatched {
			return 4.2
		}
		return 1.5
	}
	if item.Source == "qdrant" {
		boost := 0.4
		if item.Score > 0 {
			boost += 1.6 * (item.Score / (item.Score + 15.0))
		}
		return boost
	}
	return 0
}
