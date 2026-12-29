package reconcile

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/evidence"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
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

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"gopkg.in/yaml.v3"
)

// isCandidateAdapterPath identifies any repo-relative path that could belong to Go/Java/Python/TS
// or any supported infra config (Dockerfile, Compose, Nginx, Kubernetes YAML, sysctl, SQL).
func IsCandidateAdapterPath(rel string) bool {
	if crosslang.AdapterLanguageForFile(rel, nil) != "" {
		return true
	}
	ext := strings.ToLower(filepath.Ext(rel))
	return ext == ".yaml" || ext == ".yml" || ext == ".conf"
}

func IsSourceParsableForTrackBClose(norm string, src []byte, goSQLParseOK bool) bool {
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

func ReconcileFileTrackBObligations(
	st *state.SessionStateV2,
	norm string,
	obs []crosslang.TrackBAnchorObligation,
	allowAutoClose bool,
	closeReason string,
) []crosslang.TrackBAnchorObligation {
	return ReconcileFileTrackBObligationsWithLedger(evidence.NewRuleInstanceLedger(st), norm, obs, allowAutoClose, closeReason)
}

func ReconcileFileTrackBObligationsWithLedger(
	ledger *evidence.RuleInstanceLedger,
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
		AutoCloseAbsentTrackBObligations(ledger.State(), norm, activeScopes, closeReason)
	}
	return activeObs
}

func upsertTrackBObligation(ledger *evidence.RuleInstanceLedger, ob crosslang.TrackBAnchorObligation, scope string) bool {
	if existing, ok := ledger.Lookup(ob.CardID, scope); ok && existing.ObligationStatus == "resolved" {
		if existing.AutoResolvedReason != nil &&
			(*existing.AutoResolvedReason == "anchor_verified_safe" || *existing.AutoResolvedReason == "anchor_verified_violated") {
			return false
		}
		existing.TrackBVerdict = ""
		existing.TrackBOwner = ""
		existing.TrackBEvidence = ""
		existing.TrackBResolutionNote = ""
	}
	inst := ledger.Upsert(evidence.RuleInstanceUpsert{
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

func AutoCloseAbsentTrackBObligations(st *state.SessionStateV2, norm string, activeScopes map[string]bool, closeReason string) {
	now := time.Now().UTC().Format(time.RFC3339)
	reason := closeReason
	for i := range st.RuleInstances {
		inst := &st.RuleInstances[i]
		if inst.EntityType != "L1_card" || inst.ObligationStatus != "open_required" {
			continue
		}
		_, anchor, ok := state.TrackBScope(inst.ScopeKey)
		if !ok || state.TrackBFileFromAnchor(anchor) != norm || activeScopes[inst.ScopeKey] {
			continue
		}
		inst.ObligationStatus = "resolved"
		inst.DisplayState = "RESOLVED"
		inst.AutoResolvedReason = &reason
		inst.LastTransitionAt = now
	}
}

func ResolveFileTrackBDeleted(st *state.SessionStateV2, rel, reason string) {
	norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
	now := time.Now().UTC().Format(time.RFC3339)
	r := reason
	for i := range st.RuleInstances {
		inst := &st.RuleInstances[i]
		if inst.EntityType != "L1_card" || inst.ObligationStatus != "open_required" {
			continue
		}
		_, anchor, ok := state.TrackBScope(inst.ScopeKey)
		if !ok {
			continue
		}
		if state.TrackBFileFromAnchor(anchor) == norm {
			inst.ObligationStatus = "resolved"
			inst.DisplayState = "RESOLVED"
			inst.AutoResolvedReason = &r
			inst.LastTransitionAt = now
		}
	}
}

// ResolveManualAck attempts to acknowledge a rule instance.
// P0-B IRON LAW: manual_ack MUST NEVER close an obligation with obligation_status == "open_required"!
func ResolveManualAck(st *state.SessionStateV2, entityID, scopeKey string) error {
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

func CheckAndConsumeBudget(st *state.SessionStateV2, tokens int, isNovelScene bool, isBlocking bool) (allowed bool, usedNovelty bool) {
	tb := &st.TokenBudget
	tb.AdvanceWindow(st.TurnIndex, st.TurnIndex)
	if isBlocking {
		tb.BlockingInjectedTokens += tokens
		tb.CurrentTurnInjectedTokens += tokens
		return true, false
	}
	if tb.WindowInjectedTokens+tokens <= tb.WindowLimitTokens {
		tb.WindowInjectedTokens += tokens
		tb.RecordCharge(st.TurnIndex, tokens)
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


func ProbeRepoProfile(repoRoot string) state.RepoProfileV2 {
	profile := state.RepoProfileV2{
		Languages:  []string{},
		Frameworks: []string{},
		Datastores: []string{},
		BaseRef:    "HEAD",
	}
	addUniq := func(sl *[]string, v string) {
		if !state.ContainsStr(*sl, v) {
			*sl = append(*sl, v)
		}
	}
	for _, goMod := range discoverRepoGoMods(repoRoot) {
		scanGoModMetadata(goMod, &profile, addUniq)
	}
	detectMarkerLanguages(repoRoot, &profile.Languages, addUniq)
	profile.PolicySHA256 = ComputeRepoPolicySHA256(repoRoot)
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

func scanGoModMetadata(goMod string, profile *state.RepoProfileV2, addUniq func(*[]string, string)) {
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

func ComputeRepoPolicySHA256(repoRoot string) string {
	polPath := policy.ProjectPolicyPath(repoRoot)
	if raw, err := os.ReadFile(polPath); err == nil {
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:])
	}
	sum := sha256.Sum256([]byte("default-policy"))
	return hex.EncodeToString(sum[:])
}
