package fsm

import (
	"math"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

// IntentMatch captures one matched scene playbook at S1 or S2/S3 late binding.
type IntentMatch struct {
	PlaybookID string   `json:"playbook_id"`
	SceneTag   string   `json:"scene_tag"`
	Score      float64  `json:"score"`
	StrongHits []string `json:"strong_hits,omitempty"`
	WeakHits   []string `json:"weak_hits,omitempty"`
	Source     string   `json:"source"` // s1_intent | s2_late_binding | s3_late_binding
}

// IntentMatchResult summarizes S1 intent matching (0-3 labels, or honest abstention).
type IntentMatchResult struct {
	Matches       []IntentMatch `json:"matches"`
	Abstained     bool          `json:"abstained"`
	AbstainReason string        `json:"abstain_reason,omitempty"`
}

// MatchIntentsS1 runs RFC-001 v1.2.1 word-boundary tokenized weighted intent matching over playbooks:
//   - Strong signals weight 1.0 (phrase-first; ASCII signals strictly enforce word boundaries so "bottleneck" never matches "ttl").
//   - Weak signals weight 0.5 (single weak signal cannot trigger when min_weighted_score >= 1.0 -> requires co-occurrence).
//   - Negative context vetoes the playbook cleanly (e.g., "把 gin 降级到 1.9.1" vetoed from resilience.rate_limit_and_degradation).
//   - repo_profile narrows candidates (applicable_languages) ONLY and NEVER triggers a playbook on its own.
//   - Outputs 0-3 highest-scoring non-excluded playbooks, abstaining on short/low-confidence prompts.
func MatchIntentsS1(prompt string, playbooks []tokenize.PlaybookV2, repoProfile RepoProfileV2) IntentMatchResult {
	trimmed := strings.TrimSpace(prompt)
	if trimmed == "" {
		return IntentMatchResult{Abstained: true, AbstainReason: "empty_prompt"}
	}
	// Very short generic prompts abstain at S1 and rely on S2/S3 late_binding_hints.
	if isShortGenericPrompt(trimmed) {
		return IntentMatchResult{Abstained: true, AbstainReason: "short_or_ambiguous_prompt"}
	}

	lowPrompt := strings.ToLower(trimmed)
	var candidates []IntentMatch
	byScene := make(map[string]tokenize.PlaybookV2, len(playbooks))

	for _, pb := range playbooks {
		if pb.Status != "active" || !playbookMatchesRepoLang(pb.ApplicableLanguages, repoProfile.Languages) {
			continue
		}
		byScene[pb.SceneTag] = pb
		if match, ok := scorePlaybookS1(lowPrompt, pb); ok {
			candidates = append(candidates, match)
		}
	}
	if len(candidates) == 0 {
		return IntentMatchResult{Abstained: true, AbstainReason: "below_threshold"}
	}
	return selectS1PlaybookMatches(candidates, byScene)
}

func scorePlaybookS1(lowPrompt string, pb tokenize.PlaybookV2) (IntentMatch, bool) {
	if hasS1NegativeVeto(lowPrompt, pb) {
		return IntentMatch{}, false
	}
	// Phrase-first matching: sort longer phrases before shorter substrings to avoid double-counting.
	strongHits, strongScore := collectStrongSignalHits(lowPrompt, pb.IntentSignals.StrongSignals)
	weakHits, weakScore := collectWeakSignalHits(lowPrompt, pb.IntentSignals.WeakSignals, strongHits)
	score := strongScore + weakScore

	minScore := pb.IntentSignals.MinWeightedScore
	if minScore < 1.0 {
		minScore = 1.0
	}
	if score < minScore {
		return IntentMatch{}, false
	}
	return IntentMatch{
		PlaybookID: pb.PlaybookID,
		SceneTag:   pb.SceneTag,
		Score:      score,
		StrongHits: strongHits,
		WeakHits:   weakHits,
		Source:     "s1_intent",
	}, true
}

func hasS1NegativeVeto(lowPrompt string, pb tokenize.PlaybookV2) bool {
	for _, neg := range pb.IntentSignals.NegativeContext {
		if matchSignalPhrase(lowPrompt, neg) {
			return true
		}
	}
	// Also check generic version-downgrade veto ("降级到 1.x" / "downgrade to v1") for degradation scenes.
	return pb.SceneTag == "resilience.rate_limit_and_degradation" && isVersionDowngradePrompt(lowPrompt)
}

func collectStrongSignalHits(lowPrompt string, signals []string) ([]string, float64) {
	var hits []string
	score := 0.0
	for _, sig := range sortedByDescLen(signals) {
		if matchSignalPhrase(lowPrompt, sig) {
			hits = append(hits, sig)
			score += 1.0
		}
	}
	return hits, score
}

func collectWeakSignalHits(lowPrompt string, signals, strongHits []string) ([]string, float64) {
	var hits []string
	score := 0.0
	for _, sig := range sortedByDescLen(signals) {
		// Skip weak signal if it is already covered inside an already-matched strong signal.
		if isCoveredByStrongHit(sig, strongHits) {
			continue
		}
		if matchSignalPhrase(lowPrompt, sig) {
			hits = append(hits, sig)
			score += 0.5
		}
	}
	return hits, score
}

func isCoveredByStrongHit(sig string, strongHits []string) bool {
	sigLow := strings.ToLower(strings.TrimSpace(sig))
	for _, sh := range strongHits {
		if strings.Contains(strings.ToLower(sh), sigLow) {
			return true
		}
	}
	return false
}

func selectS1PlaybookMatches(candidates []IntentMatch, byScene map[string]tokenize.PlaybookV2) IntentMatchResult {
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		if len(candidates[i].StrongHits) != len(candidates[j].StrongHits) {
			return len(candidates[i].StrongHits) > len(candidates[j].StrongHits)
		}
		return candidates[i].PlaybookID < candidates[j].PlaybookID
	})

	if isS1MutuallyExcludedTie(candidates, byScene) {
		return IntentMatchResult{Abstained: true, AbstainReason: "mutually_excluded_tie"}
	}

	// Select up to 3 mutually non-excluded playbooks.
	selected := make([]IntentMatch, 0, min(len(candidates), 3))
	excluded := make(map[string]bool)
	for _, cand := range candidates {
		if excluded[cand.SceneTag] {
			continue
		}
		selected = append(selected, cand)
		if pb, ok := byScene[cand.SceneTag]; ok {
			for _, ex := range pb.Excludes {
				excluded[ex] = true
			}
		}
		if len(selected) >= 3 {
			break
		}
	}
	return IntentMatchResult{Matches: selected}
}

func isS1MutuallyExcludedTie(candidates []IntentMatch, byScene map[string]tokenize.PlaybookV2) bool {
	if len(candidates) < 2 || candidates[0].Score != candidates[1].Score || len(candidates[0].StrongHits) != len(candidates[1].StrongHits) {
		return false
	}
	pb0 := byScene[candidates[0].SceneTag]
	pb1 := byScene[candidates[1].SceneTag]
	return containsStr(pb0.Excludes, candidates[1].SceneTag) || containsStr(pb1.Excludes, candidates[0].SceneTag)
}

// MatchLateBinding recovers playbooks at S2 (path_hints) or S3 (path_hints + import_hints + fingerprint_hints)
// when S1 abstained on a short/ambiguous prompt or when a new scene is first touched during coding.
func MatchLateBinding(
	stageSource string,
	playbooks []tokenize.PlaybookV2,
	touchedFiles []string,
	imports []string,
	fingerprints []string,
	repoProfile RepoProfileV2,
) []IntentMatch {
	normTouched := make([]string, len(touchedFiles))
	for i, rel := range touchedFiles {
		normTouched[i] = filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
	}
	impList := normalizeLowerUnique(imports)
	fpSet := make(map[string]bool, len(fingerprints))
	for _, fp := range fingerprints {
		fpSet[strings.TrimSpace(fp)] = true
	}

	var out []IntentMatch
	for _, pb := range playbooks {
		if pb.Status != "active" || !playbookMatchesRepoLang(pb.ApplicableLanguages, repoProfile.Languages) {
			continue
		}
		if match, ok := scorePlaybookLateBinding(stageSource, pb, normTouched, impList, fpSet); ok {
			out = append(out, match)
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].PlaybookID < out[j].PlaybookID
	})
	if len(out) > 3 {
		out = out[:3]
	}
	return out
}

func normalizeLowerUnique(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		norm := strings.ToLower(strings.TrimSpace(item))
		if norm != "" && !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out
}

func scorePlaybookLateBinding(
	stageSource string,
	pb tokenize.PlaybookV2,
	normTouched []string,
	impList []string,
	fpSet map[string]bool,
) (IntentMatch, bool) {
	score := 0.0
	var hits []string
	// Fingerprint hints have strongest signal (1.5).
	for _, fp := range pb.LateBindingHints.FingerprintHints {
		if fpSet[fp] {
			score += 1.5
			hits = append(hits, "fp:"+fp)
		}
	}
	// Path glob hints (1.0).
	for _, norm := range normTouched {
		if pat, ok := firstMatchingGlob(pb.LateBindingHints.PathHints, norm); ok {
			score += 1.0
			hits = append(hits, "path:"+pat)
		}
	}
	// Import hints (0.8).
	for _, ih := range pb.LateBindingHints.ImportHints {
		if matchLateBindingImport(impList, ih) {
			score += 0.8
			hits = append(hits, "import:"+ih)
		}
	}
	if score < 1.0 {
		return IntentMatch{}, false
	}
	return IntentMatch{
		PlaybookID: pb.PlaybookID,
		SceneTag:   pb.SceneTag,
		Score:      score,
		StrongHits: hits,
		Source:     stageSource,
	}, true
}

func firstMatchingGlob(patterns []string, norm string) (string, bool) {
	for _, pat := range patterns {
		if MatchGlobPath(pat, norm) {
			return pat, true
		}
	}
	return "", false
}

func matchLateBindingImport(impList []string, hint string) bool {
	lowIH := strings.ToLower(strings.TrimSpace(hint))
	if lowIH == "" {
		return false
	}
	for _, imp := range impList {
		if imp == lowIH || strings.Contains(imp, lowIH) {
			return true
		}
	}
	return false
}

// MatchGlobPath matches `**` and `*` globs against slash-separated repo-relative paths.
func MatchGlobPath(pattern, relPath string) bool {
	pat := filepath.ToSlash(strings.TrimSpace(pattern))
	rel := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(relPath), "./"))
	if pat == "" || rel == "" {
		return false
	}
	if ok, _ := path.Match(pat, rel); ok {
		return true
	}
	// Convert glob with `**` to a deterministic anchored regexp.
	var reBuf strings.Builder
	reBuf.WriteString("^")
	for i := 0; i < len(pat); {
		if strings.HasPrefix(pat[i:], "**/") {
			reBuf.WriteString("(?:.*/)?")
			i += 3
			continue
		}
		if strings.HasPrefix(pat[i:], "**") {
			reBuf.WriteString(".*")
			i += 2
			continue
		}
		ch := pat[i]
		switch ch {
		case '*':
			reBuf.WriteString("[^/]*")
		case '?':
			reBuf.WriteString("[^/]")
		case '.', '+', '(', ')', '|', '^', '$', '{', '}', '[', ']', '\\':
			reBuf.WriteByte('\\')
			reBuf.WriteByte(ch)
		default:
			reBuf.WriteByte(ch)
		}
		i++
	}
	reBuf.WriteString("$")
	re, err := regexp.Compile(reBuf.String())
	if err != nil {
		return false
	}
	return re.MatchString(rel)
}

// WilsonInterval95 returns the (point, lower, upper) 95% Wilson score confidence interval (z=1.959964).
func WilsonInterval95(successes, total int) (point, low, high float64) {
	if total <= 0 {
		return 0, 0, 0
	}
	n := float64(total)
	p := float64(successes) / n
	const z = 1.959963984540054
	z2 := z * z
	denom := 1.0 + z2/n
	center := (p + z2/(2.0*n)) / denom
	half := (z * math.Sqrt((p*(1.0-p)+z2/(4.0*n))/n)) / denom
	low = math.Max(0, center-half)
	high = math.Min(1, center+half)
	return p, low, high
}

var versionDowngradeRe = regexp.MustCompile(`(?i)(?:降级|回退|回滚|downgrade|rollback|upgrade|升级).{0,16}(?:v?\d+\.\d+(?:\.\d+)?)`)

func isVersionDowngradePrompt(lowPrompt string) bool {
	return versionDowngradeRe.MatchString(lowPrompt)
}

var shortGenericPrompts = map[string]bool{
	"继续": true, "改下这个 bug": true, "改一下这个bug": true, "修一下": true, "修这个 bug": true,
	"优化一下": true, "重构一下": true, "看看这个": true, "帮我改下": true, "帮我修一下": true,
	"fix this": true, "fix this bug": true, "continue": true, "go ahead": true,
	"refactor this": true, "clean this up": true, "update it": true, "check this": true,
}

func isShortGenericPrompt(trimmed string) bool {
	low := strings.ToLower(strings.TrimSpace(trimmed))
	return shortGenericPrompts[low]
}

// matchSignalPhrase enforces strict ASCII word boundaries for ASCII tokens (so "ttl" NEVER matches
// inside "bottleneck" or "little"), while allowing natural CJK phrase matching.
func matchSignalPhrase(lowText, signal string) bool {
	sig := strings.ToLower(strings.TrimSpace(signal))
	if sig == "" {
		return false
	}
	if isAllASCIIOrSpacePunct(sig) {
		pattern := `(?i)(?:^|[^a-z0-9_])` + regexp.QuoteMeta(sig) + `(?:$|[^a-z0-9_])`
		re, err := regexp.Compile(pattern)
		return err == nil && re.MatchString(lowText)
	}
	return matchMixedSignalPhrase(lowText, sig)
}

func matchMixedSignalPhrase(lowText, sig string) bool {
	// Mixed or CJK phrase: match directly and also verify ASCII edges if signal starts/ends with ASCII alnum.
	for idx := 0; idx < len(lowText); {
		pos := strings.Index(lowText[idx:], sig)
		if pos < 0 {
			return false
		}
		absStart := idx + pos
		absEnd := absStart + len(sig)
		if asciiEdgeOK(lowText, sig, absStart, absEnd) {
			return true
		}
		idx = absStart + 1
	}
	return false
}

func asciiEdgeOK(lowText, sig string, absStart, absEnd int) bool {
	if absStart > 0 && isASCIIAlnum(sig[0]) && isASCIIAlnum(lowText[absStart-1]) {
		return false
	}
	if absEnd < len(lowText) && isASCIIAlnum(sig[len(sig)-1]) && isASCIIAlnum(lowText[absEnd]) {
		return false
	}
	return true
}

func isAllASCIIOrSpacePunct(s string) bool {
	for _, r := range s {
		if r > unicode.MaxASCII {
			return false
		}
	}
	return true
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func sortedByDescLen(items []string) []string {
	out := append([]string(nil), items...)
	sort.SliceStable(out, func(i, j int) bool {
		return len(out[i]) > len(out[j])
	})
	return out
}

func playbookMatchesRepoLang(pbLangs, repoLangs []string) bool {
	if len(pbLangs) == 0 || len(repoLangs) == 0 {
		return true
	}
	repoSet := buildLowerSet(repoLangs)
	for _, l := range pbLangs {
		if l == "any" || repoSet[strings.ToLower(l)] {
			return true
		}
	}
	return false
}

func containsStr(sl []string, target string) bool {
	for _, s := range sl {
		if s == target {
			return true
		}
	}
	return false
}
