package fsm

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"gopkg.in/yaml.v3"
)

// isCandidateAdapterPath identifies any repo-relative path that could belong to Go/Java/Python/TS
// or any supported infra config (Dockerfile, Compose, Nginx, Kubernetes YAML, sysctl, SQL).
func isCandidateAdapterPath(rel string) bool {
	if crosslang.AdapterLanguageForFile(rel, nil) != "" {
		return true
	}
	ext := strings.ToLower(filepath.Ext(rel))
	return ext == ".yaml" || ext == ".yml" || ext == ".conf"
}

func isSourceParsableForTrackBClose(norm string, src []byte, goSQLParseOK bool) bool {
	if len(bytes.TrimSpace(src)) == 0 {
		return false
	}
	ext := strings.ToLower(filepath.Ext(norm))
	switch ext {
	case ".go", ".sql":
		return goSQLParseOK
	case ".yaml", ".yml":
		dec := yaml.NewDecoder(bytes.NewReader(src))
		for {
			var doc any
			err := dec.Decode(&doc)
			if errors.Is(err, io.EOF) {
				return true
			}
			if err != nil {
				return false
			}
		}
	default:
		return true
	}
}

func reconcileFileTrackBObligations(
	st *SessionStateV2,
	norm string,
	obs []crosslang.TrackBAnchorObligation,
	allowAutoClose bool,
	closeReason string,
) []crosslang.TrackBAnchorObligation {
	return reconcileFileTrackBObligationsWithLedger(newRuleInstanceLedger(st), norm, obs, allowAutoClose, closeReason)
}

func reconcileFileTrackBObligationsWithLedger(
	ledger *ruleInstanceLedger,
	norm string,
	obs []crosslang.TrackBAnchorObligation,
	allowAutoClose bool,
	closeReason string,
) []crosslang.TrackBAnchorObligation {
	activeScopes := make(map[string]bool, len(obs))
	activeObs := make([]crosslang.TrackBAnchorObligation, 0, len(obs))
	for _, ob := range obs {
		scope := "track_b:" + ob.ObligationID + "@" + ob.Anchor
		activeScopes[scope] = true
		if upsertTrackBObligation(ledger, ob, scope) {
			activeObs = append(activeObs, ob)
		}
	}
	if allowAutoClose {
		autoCloseAbsentTrackBObligations(ledger.state, norm, activeScopes, closeReason)
	}
	return activeObs
}

func upsertTrackBObligation(ledger *ruleInstanceLedger, ob crosslang.TrackBAnchorObligation, scope string) bool {
	if existing, ok := ledger.lookup(ob.CardID, scope); ok && existing.ObligationStatus == "resolved" {
		if existing.AutoResolvedReason != nil &&
			(*existing.AutoResolvedReason == "anchor_verified_safe" || *existing.AutoResolvedReason == "anchor_verified_violated") {
			return false
		}
		existing.TrackBVerdict = ""
		existing.TrackBOwner = ""
		existing.TrackBEvidence = ""
		existing.TrackBResolutionNote = ""
	}
	inst := ledger.upsert(ruleInstanceUpsert{
		EntityType:       "L1_card",
		EntityID:         ob.CardID,
		ScopeKey:         scope,
		ObligationStatus: "open_required",
		DisplayState:     "FIRED",
	})
	inst.TrackBSeverity, inst.TrackBSummary = ob.Severity, ob.CardTitle
	inst.TrackBPredicateID, inst.TrackBPredicateVersion = ob.PredicateID, ob.PredicateVersion
	if inst.TrackBSummary == "" {
		inst.TrackBSummary = ob.SignalID
	}
	return true
}

func autoCloseAbsentTrackBObligations(st *SessionStateV2, norm string, activeScopes map[string]bool, closeReason string) {
	now := time.Now().UTC().Format(time.RFC3339)
	reason := closeReason
	for i := range st.RuleInstances {
		inst := &st.RuleInstances[i]
		if inst.EntityType != "L1_card" || inst.ObligationStatus != "open_required" {
			continue
		}
		_, anchor, ok := trackBScope(inst.ScopeKey)
		if !ok || trackBFileFromAnchor(anchor) != norm || activeScopes[inst.ScopeKey] {
			continue
		}
		inst.ObligationStatus = "resolved"
		inst.DisplayState = "RESOLVED"
		inst.AutoResolvedReason = &reason
		inst.LastTransitionAt = now
	}
}

func resolveFileTrackBDeleted(st *SessionStateV2, rel, reason string) {
	norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
	now := time.Now().UTC().Format(time.RFC3339)
	r := reason
	for i := range st.RuleInstances {
		inst := &st.RuleInstances[i]
		if inst.EntityType != "L1_card" || inst.ObligationStatus != "open_required" {
			continue
		}
		_, anchor, ok := trackBScope(inst.ScopeKey)
		if !ok {
			continue
		}
		if trackBFileFromAnchor(anchor) == norm {
			inst.ObligationStatus = "resolved"
			inst.DisplayState = "RESOLVED"
			inst.AutoResolvedReason = &r
			inst.LastTransitionAt = now
		}
	}
}

// ResolveManualAck attempts to acknowledge a rule instance.
// P0-B IRON LAW: manual_ack MUST NEVER close an obligation with obligation_status == "open_required"!
func ResolveManualAck(st *SessionStateV2, entityID, scopeKey string) error {
	for i := range st.RuleInstances {
		inst := &st.RuleInstances[i]
		if inst.EntityID == entityID && inst.ScopeKey == scopeKey {
			if inst.ObligationStatus == "open_required" {
				return fmt.Errorf("manual_ack forbidden for open_required obligation %s (%s)", entityID, scopeKey)
			}
			reason := "manual_ack"
			inst.DisplayState = "RESOLVED"
			inst.AutoResolvedReason = &reason
			inst.LastTransitionAt = time.Now().UTC().Format(time.RFC3339)
			return nil
		}
	}
	return fmt.Errorf("rule instance not found: %s (%s)", entityID, scopeKey)
}

func checkAndConsumeBudget(st *SessionStateV2, tokens int, isNovelScene bool, isBlocking bool) (allowed bool, usedNovelty bool) {
	tb := &st.TokenBudget
	tb.advanceWindow(st.TurnIndex, st.TurnIndex)
	if isBlocking {
		tb.BlockingInjectedTokens += tokens
		tb.CurrentTurnInjectedTokens += tokens
		return true, false
	}
	if tb.WindowInjectedTokens+tokens <= tb.WindowLimitTokens {
		tb.WindowInjectedTokens += tokens
		tb.recordCharge(st.TurnIndex, tokens)
		tb.CurrentTurnInjectedTokens += tokens
		if tb.WindowInjectedTokens >= tb.WindowLimitTokens {
			tb.BudgetExhausted = true
		}
		return true, false
	}
	tb.BudgetExhausted = true
	// Novelty reserve: first NoveltyReserveMaxScenes unseen scenes each <= NoveltyReservePerSceneTokens are exempt!
	if isNovelScene && tb.NoveltyReserveUsedScenes < tb.NoveltyReserveMaxScenes && tokens <= tb.NoveltyReservePerSceneTokens {
		tb.NoveltyReserveUsedScenes++
		tb.CurrentTurnInjectedTokens += tokens
		return true, true
	}
	return false, false
}

func isMigrationSQLPath(rel string) bool {
	low := strings.ToLower(filepath.ToSlash(rel))
	return strings.HasSuffix(low, ".sql") && (strings.Contains(low, "migrations/") || strings.Contains(low, "migration/") || strings.Contains(low, "schema/"))
}

func probeRepoProfile(repoRoot string) RepoProfileV2 {
	profile := RepoProfileV2{
		Languages:  []string{},
		Frameworks: []string{},
		Datastores: []string{},
		BaseRef:    "HEAD",
	}
	addUniq := func(sl *[]string, v string) {
		if !containsStr(*sl, v) {
			*sl = append(*sl, v)
		}
	}
	for _, goMod := range discoverRepoGoMods(repoRoot) {
		scanGoModMetadata(goMod, &profile, addUniq)
	}
	detectMarkerLanguages(repoRoot, &profile.Languages, addUniq)
	profile.PolicySHA256 = computeRepoPolicySHA256(repoRoot)
	_ = analyzer.FileClassFirstParty
	return profile
}

func discoverRepoGoMods(repoRoot string) []string {
	goMods := []string{filepath.Join(repoRoot, "go.mod")}
	entries, err := os.ReadDir(repoRoot)
	if err != nil {
		return goMods
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		candidate := filepath.Join(repoRoot, entry.Name(), "go.mod")
		if info, statErr := os.Stat(candidate); statErr == nil && info.Mode().IsRegular() {
			goMods = append(goMods, candidate)
		}
	}
	return goMods
}

func scanGoModMetadata(goMod string, profile *RepoProfileV2, addUniq func(*[]string, string)) {
	data, err := os.ReadFile(goMod)
	if err != nil {
		return
	}
	addUniq(&profile.Languages, "go")
	low := strings.ToLower(string(data))
	if strings.Contains(low, "gin-gonic/gin") {
		addUniq(&profile.Frameworks, "gin")
	}
	if strings.Contains(low, "pgx") || strings.Contains(low, "lib/pq") {
		addUniq(&profile.Datastores, "postgres")
	}
	if strings.Contains(low, "go-sql-driver/mysql") {
		addUniq(&profile.Datastores, "mysql")
	}
	if strings.Contains(low, "go-redis") {
		addUniq(&profile.Datastores, "redis")
	}
}

func detectMarkerLanguages(repoRoot string, langs *[]string, addUniq func(*[]string, string)) {
	markers := []struct {
		file string
		lang string
	}{
		{"pyproject.toml", "python"},
		{"package.json", "typescript"},
		{"pom.xml", "java"},
	}
	for _, m := range markers {
		if _, err := os.Stat(filepath.Join(repoRoot, m.file)); err == nil {
			addUniq(langs, m.lang)
		}
	}
}

func computeRepoPolicySHA256(repoRoot string) string {
	polPath := policy.ProjectPolicyPath(repoRoot)
	if raw, err := os.ReadFile(polPath); err == nil {
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:])
	}
	sum := sha256.Sum256([]byte("default-policy"))
	return hex.EncodeToString(sum[:])
}
