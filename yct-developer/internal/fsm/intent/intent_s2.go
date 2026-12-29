package intent

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
)

// PreEditProactiveMatch captures proactive cross-language S2 cards and scenes matched from
// file path patterns + pre-edit content/symbol/config features before editing begins.
type PreEditProactiveMatch struct {
	Signals   []string
	SceneTags []string
	Cards     []tokenize.CardV2
	Playbooks []tokenize.PlaybookV2
}

type PreEditFeatureRule struct {
	Name            string
	LangFilter      []string // empty means any supported language/infra
	PathKeywords    []string
	ContentPatterns []*regexp.Regexp
	Signals         []string
	SceneTags       []string
}

var preEditFeatureRules []PreEditFeatureRule

// RegisterPreEditFeatureRules registers the root-anchored S2 pre-edit feature rules.
func RegisterPreEditFeatureRules(rules []PreEditFeatureRule) {
	preEditFeatureRules = append([]PreEditFeatureRule(nil), rules...)
}

// PreEditFeatureRules returns a copy of the registered S2 pre-edit feature rules.
func PreEditFeatureRules() []PreEditFeatureRule {
	return append([]PreEditFeatureRule(nil), preEditFeatureRules...)
}

func MatchPreEditProactiveS2(
	touchedFiles []string,
	contentByFile map[string][]byte,
	snap tokenize.SnapshotV2,
	repoProfile state.RepoProfileV2,
) PreEditProactiveMatch {
	var res PreEditProactiveMatch
	sigScore := make(map[string]int)
	sceneScore := make(map[string]int)

	for _, rel := range touchedFiles {
		norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
		if norm == "" || norm == "." || strings.HasPrefix(norm, "../") {
			continue
		}
		scoreProactiveFile(norm, contentByFile[norm], sigScore, sceneScore)
	}
	if len(sigScore) == 0 && len(sceneScore) == 0 {
		return res
	}

	res.Signals = SortedMapKeys(sigScore)
	res.SceneTags = SortedMapKeys(sceneScore)
	res.Cards = selectProactiveCards(snap.L1Cards, sigScore, sceneScore)
	res.Playbooks = selectProactivePlaybook(snap.L1ScenePlaybooks, repoProfile.Languages, sigScore, sceneScore)
	return res
}

func inferProactiveLang(norm string, src []byte) string {
	if lang := crosslang.AdapterLanguageForFile(norm, src); lang != "" {
		return lang
	}
	lowPath := strings.ToLower(norm)
	ext := strings.ToLower(filepath.Ext(lowPath))
	// Allow K8s YAML or Nginx .conf even if brand-new file has empty content yet.
	if (ext == ".yaml" || ext == ".yml") && hasAnySubstr(lowPath, "k8s/", "deploy/", "manifests/", "helm/") {
		return "kubernetes"
	}
	if ext == ".conf" && strings.Contains(lowPath, "nginx") {
		return "nginx"
	}
	if strings.Contains(lowPath, "sysctl") {
		return "sysctl"
	}
	return ""
}

func hasAnySubstr(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func scoreProactiveFile(norm string, src []byte, sigScore, sceneScore map[string]int) {
	lang := inferProactiveLang(norm, src)
	if lang == "" {
		return
	}
	lowPath := strings.ToLower(norm)
	contentStr := string(src)
	for _, rule := range preEditFeatureRules {
		if len(rule.LangFilter) > 0 && !state.ContainsStr(rule.LangFilter, lang) {
			continue
		}
		hits := proactiveRuleHits(lowPath, contentStr, lang, rule)
		if hits == 0 {
			continue
		}
		for _, sig := range rule.Signals {
			sigScore[sig] += hits
		}
		for _, sc := range rule.SceneTags {
			sceneScore[sc] += hits
		}
	}
}

func proactiveRuleHits(lowPath, contentStr, lang string, rule PreEditFeatureRule) int {
	hits := 0
	if matchesAnyKeyword(lowPath, rule.PathKeywords) {
		hits += 2
	}
	if contentStr != "" && matchesAnyPattern(contentStr, rule.ContentPatterns) {
		hits += 3
	}
	// Infra files recognized by AdapterLanguageForFile always emit at least path-level hit.
	if hits == 0 && isProactiveInfraLang(lang) {
		return 2
	}
	return hits
}

func matchesAnyKeyword(lowPath string, keywords []string) bool {
	for _, kw := range keywords {
		if strings.Contains(lowPath, kw) {
			return true
		}
	}
	return false
}

func matchesAnyPattern(contentStr string, patterns []*regexp.Regexp) bool {
	for _, re := range patterns {
		if re.MatchString(contentStr) {
			return true
		}
	}
	return false
}

func isProactiveInfraLang(lang string) bool {
	switch lang {
	case "dockerfile", "docker_compose", "nginx", "kubernetes", "sysctl":
		return true
	}
	return false
}

func SortedMapKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func selectProactiveCards(cards []tokenize.CardV2, sigScore, sceneScore map[string]int) []tokenize.CardV2 {
	type scoredCard struct {
		card  tokenize.CardV2
		score int
	}
	var candidates []scoredCard
	for _, c := range cards {
		if c.Status != "active" {
			continue
		}
		sc := scoreProactiveCard(c, sigScore, sceneScore)
		if sc > 0 {
			candidates = append(candidates, scoredCard{card: c, score: sc})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		return candidates[i].card.CardID < candidates[j].card.CardID
	})
	out := make([]tokenize.CardV2, 0, min(len(candidates), 2))
	for i := 0; i < len(candidates) && i < 2; i++ {
		out = append(out, candidates[i].card)
	}
	return out
}

func scoreProactiveCard(c tokenize.CardV2, sigScore, sceneScore map[string]int) int {
	sc := 0
	for _, sig := range c.CrossLangSignals {
		if w, ok := sigScore[sig]; ok {
			sc += w * 10
		}
	}
	for _, tag := range c.SceneTags {
		if w, ok := sceneScore[tag]; ok {
			sc += w * 4
		}
	}
	if sc == 0 {
		return 0
	}
	if c.Stack == "lang_agnostic" {
		sc += 5
	}
	if c.SeverityHint == "block" {
		sc += 3
	}
	return sc
}

func selectProactivePlaybook(playbooks []tokenize.PlaybookV2, repoLangs []string, sigScore, sceneScore map[string]int) []tokenize.PlaybookV2 {
	type scoredPB struct {
		pb    tokenize.PlaybookV2
		score int
	}
	var candidates []scoredPB
	for _, pb := range playbooks {
		if pb.Status != "active" || !PlaybookMatchesRepoLang(pb.ApplicableLanguages, repoLangs) {
			continue
		}
		sc := sceneScore[pb.SceneTag] * 10
		for _, sig := range pb.CrossLangSignals {
			if w, ok := sigScore[sig]; ok {
				sc += w * 6
			}
		}
		if sc > 0 {
			candidates = append(candidates, scoredPB{pb: pb, score: sc})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		return candidates[i].pb.PlaybookID < candidates[j].pb.PlaybookID
	})
	if len(candidates) == 0 {
		return nil
	}
	return []tokenize.PlaybookV2{candidates[0].pb}
}
