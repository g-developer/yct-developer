package stages

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// canonicalPhase1b0SceneTags lists all 50 closed scene tags from RFC-001 v1.2.1 Appendix B-3.
var canonicalPhase1b0SceneTags = []string{
	"storage.schema_migration",
	"storage.upsert_partial_write",
	"storage.temporal_history_audit",
	"storage.tx_and_locking",
	"storage.pagination_and_indexing",
	"contract.api_wire_compat",
	"contract.protobuf_schema_evo",
	"contract.state_machine_exhaustiveness",
	"contract.idempotency_and_outbox",
	"contract.error_code_semantics",
	"cache.negative_and_invalidation",
	"cache.hotkey_and_stampede",
	"cache.local_vs_distributed",
	"cache.cluster_and_bigkey",
	"cache.http_cdn_caching",
	"concurrency.lock_granularity_and_io",
	"concurrency.worker_pool_and_backpressure",
	"concurrency.goroutine_lifecycle_and_cancel",
	"concurrency.shared_state_race",
	"concurrency.subprocess_and_pipe",
	"resilience.timeout_and_retry",
	"resilience.circuit_breaker_and_bulkhead",
	"resilience.graceful_shutdown_and_drain",
	"resilience.queue_and_dlq_recovery",
	"resilience.rate_limit_and_degradation",
	"security.authn_authz_boundary",
	"security.secret_and_crypto",
	"security.file_path_and_archive",
	"security.injection_and_input_validation",
	"security.ssrf_and_egress_control",
	"performance.batch_and_n_plus_1",
	"performance.streaming_and_payload_bounds",
	"performance.memory_and_pool_reuse",
	"performance.connection_pool_sizing",
	"performance.numeric_precision_and_time",
	"observability.structured_logging_and_redaction",
	"observability.metrics_cardinality_and_slo",
	"observability.distributed_tracing_propagation",
	"observability.healthcheck_and_readiness",
	"observability.incident_triage_and_diagnostics",
	"testing.concurrency_and_race_testing",
	"testing.contract_and_migration_testing",
	"testing.flaky_and_time_determinism",
	"testing.failure_injection_and_chaos",
	"testing.regression_and_boundary_cases",
	"refactoring.module_boundary_and_decoupling",
	"refactoring.legacy_strangler_and_dual_run",
	"deploy.container_and_runtime_limits",
	"deploy.zero_downtime_rollout_and_rollback",
	"deploy.config_and_feature_flags",
}

type spikeReportSpec struct {
	id              string
	filename        string
	requiredMarkers []string
}

var phase1b0SpikeSpecs = []spikeReportSpec{
	{
		id:       "S-1",
		filename: "S-1.md",
		requiredMarkers: []string{
			"FROZEN", "PreInvocation", "stepIdx", "PostToolUse", "transcriptPath", "edit_file", "Stop",
		},
	},
	{
		id:       "S-2",
		filename: "S-2.md",
		requiredMarkers: []string{
			"FROZEN", "CODEX_HOME", "async: false", "additionalContext", "PreToolUse", "Stop", "persona-node",
		},
	},
	{
		id:       "S-3",
		filename: "S-3.md",
		requiredMarkers: []string{
			"FROZEN", "settings.local.json", "context_id", "agent_id", "PostToolUseFailure", "tool_response", "Trust",
		},
	},
	{
		id:       "S-4",
		filename: "S-4.md",
		requiredMarkers: []string{
			"FROZEN", "eval/gold_v2/intents/", "Wilson", "cjk_chars", "non_cjk_utf8_bytes",
		},
	},
	{
		id:       "S-5",
		filename: "S-5.md",
		requiredMarkers: []string{
			"FROZEN", "worktree_tree_sha", "P95", "git rev-parse --git-path hooks", "core.hooksPath", "Husky", "Lefthook",
		},
	},
}

// ValidateSpikeReportsFrozen enforces RFC-001 v1.2.1 §5.3 Table 5-4:
// Phase 1b-2/1b-3 remain blocked until all 5 spike reports S-1..S-5 are frozen and non-empty
// with required empirical sections and markers.
func ValidateSpikeReportsFrozen(repoRoot string) error {
	spikesDir := filepath.Join(repoRoot, "eval", "spikes")
	for _, spec := range phase1b0SpikeSpecs {
		if err := validateSingleSpikeReport(spikesDir, spec); err != nil {
			return err
		}
	}
	return nil
}

func validateSingleSpikeReport(spikesDir string, spec spikeReportSpec) error {
	p := filepath.Join(spikesDir, spec.filename)
	raw, err := os.ReadFile(p)
	if err != nil {
		return fmt.Errorf("missing frozen spike report %s: %w", spec.filename, err)
	}
	text := strings.TrimSpace(string(raw))
	if len(text) < 500 {
		return fmt.Errorf("spike report %s is too short (%d bytes) to be a complete frozen report", spec.filename, len(text))
	}
	if !strings.Contains(text, "## 1.") || !strings.Contains(text, "## 2.") {
		return fmt.Errorf("spike report %s missing required structured sections (## 1. / ## 2.)", spec.filename)
	}
	if !strings.Contains(text, "| **Spike ID** | `"+spec.id+"` |") {
		return fmt.Errorf("spike report %s missing canonical Spike ID header for %s", spec.filename, spec.id)
	}
	if !strings.Contains(text, "| **状态（Status）** | `FROZEN` |") {
		return fmt.Errorf("spike report %s is not marked FROZEN", spec.filename)
	}
	for _, marker := range spec.requiredMarkers {
		if !strings.Contains(text, marker) {
			return fmt.Errorf("spike report %s missing required contract marker %q", spec.filename, marker)
		}
	}
	return nil
}

type intentGoldManifest struct {
	SchemaVersion         string   `json:"schema_version"`
	BenchmarkID           string   `json:"benchmark_id"`
	FrozenBeforePlaybooks bool     `json:"frozen_before_playbooks"`
	DatasetFile           string   `json:"dataset_file"`
	DatasetSHA256         string   `json:"dataset_sha256"`
	CanonicalSceneTags    []string `json:"canonical_scene_tags"`
}

type intentGoldRow struct {
	ID                        string   `json:"id"`
	Stratum                   string   `json:"stratum"`
	Prompt                    string   `json:"prompt"`
	ExpectedScenes            []string `json:"expected_scenes"`
	Provenance                string   `json:"provenance"`
	MinimalPairID             *string  `json:"minimal_pair_id"`
	SamePromptGroup           *string  `json:"same_prompt_group"`
	LateBindingExpectedScenes []string `json:"late_binding_expected_scenes"`
}

type intentGoldStats struct {
	total        int
	posCount     int
	shortCount   int
	negCount     int
	secondParty  int
	seenIDs      map[string]struct{}
	sceneCounts  map[string]int
	sameGroups   map[string]int
	minimalPairs map[string]map[string]bool
}

func parseAndValidateIntentManifest(intentsDir string) (intentGoldManifest, error) {
	mRaw, err := os.ReadFile(filepath.Join(intentsDir, "manifest.json"))
	if err != nil {
		return intentGoldManifest{}, fmt.Errorf("read intents manifest: %w", err)
	}
	var m intentGoldManifest
	if err := json.Unmarshal(mRaw, &m); err != nil {
		return intentGoldManifest{}, fmt.Errorf("parse intents manifest: %w", err)
	}
	if !m.FrozenBeforePlaybooks {
		return intentGoldManifest{}, fmt.Errorf("intents manifest must declare frozen_before_playbooks=true")
	}
	if m.DatasetFile == "" || len(m.DatasetSHA256) != 64 {
		return intentGoldManifest{}, fmt.Errorf("intents manifest missing dataset_file or 64-hex dataset_sha256")
	}
	if len(m.CanonicalSceneTags) != 50 {
		return intentGoldManifest{}, fmt.Errorf("intents manifest canonical_scene_tags must contain 50 scenes, got %d", len(m.CanonicalSceneTags))
	}
	return m, nil
}

func loadIntentGoldDataset(intentsDir string) ([]byte, map[string]struct{}, error) {
	m, err := parseAndValidateIntentManifest(intentsDir)
	if err != nil {
		return nil, nil, err
	}
	dRaw, err := os.ReadFile(filepath.Join(intentsDir, m.DatasetFile))
	if err != nil {
		return nil, nil, fmt.Errorf("read intents dataset: %w", err)
	}
	if actualSHA := sha256Hex(dRaw); actualSHA != m.DatasetSHA256 {
		return nil, nil, fmt.Errorf("intents dataset sha256 mismatch: manifest=%s actual=%s", m.DatasetSHA256, actualSHA)
	}
	allowedScenes := make(map[string]struct{}, len(canonicalPhase1b0SceneTags))
	for _, tag := range canonicalPhase1b0SceneTags {
		allowedScenes[tag] = struct{}{}
	}
	for _, tag := range m.CanonicalSceneTags {
		if _, ok := allowedScenes[tag]; !ok {
			return nil, nil, fmt.Errorf("manifest canonical_scene_tags contains unknown scene tag %q", tag)
		}
	}
	return dRaw, allowedScenes, nil
}

func recordPositiveIntentRow(row intentGoldRow, allowedScenes map[string]struct{}, st *intentGoldStats) error {
	st.posCount++
	if len(row.ExpectedScenes) == 0 {
		return fmt.Errorf("positive intent %s has empty expected_scenes", row.ID)
	}
	for _, sc := range row.ExpectedScenes {
		if _, ok := allowedScenes[sc]; !ok {
			return fmt.Errorf("positive intent %s references unknown scene %q", row.ID, sc)
		}
		st.sceneCounts[sc]++
	}
	return nil
}

func recordIntentStratum(row intentGoldRow, allowedScenes map[string]struct{}, st *intentGoldStats) error {
	switch row.Stratum {
	case "positive":
		return recordPositiveIntentRow(row, allowedScenes, st)
	case "short_or_ambiguous":
		st.shortCount++
		if row.SamePromptGroup != nil && *row.SamePromptGroup != "" {
			st.sameGroups[*row.SamePromptGroup]++
		}
	case "negative":
		st.negCount++
		if len(row.ExpectedScenes) != 0 {
			return fmt.Errorf("negative intent %s must have empty expected_scenes", row.ID)
		}
	default:
		return fmt.Errorf("intent %s has invalid stratum %q", row.ID, row.Stratum)
	}
	return nil
}

func recordIntentGoldRow(row intentGoldRow, lineNo int, allowedScenes map[string]struct{}, st *intentGoldStats) error {
	if row.ID == "" || strings.TrimSpace(row.Prompt) == "" {
		return fmt.Errorf("intents dataset line %d missing id or prompt", lineNo)
	}
	if _, dup := st.seenIDs[row.ID]; dup {
		return fmt.Errorf("duplicate intent id %q", row.ID)
	}
	st.seenIDs[row.ID] = struct{}{}
	if row.Provenance == "" {
		return fmt.Errorf("intent %s missing provenance", row.ID)
	}
	if row.Provenance != "first_party_author" {
		st.secondParty++
	}
	st.total++
	if err := recordIntentStratum(row, allowedScenes, st); err != nil {
		return err
	}
	if row.MinimalPairID != nil && *row.MinimalPairID != "" {
		mp := *row.MinimalPairID
		if st.minimalPairs[mp] == nil {
			st.minimalPairs[mp] = make(map[string]bool)
		}
		st.minimalPairs[mp][row.Stratum] = true
	}
	return nil
}

func verifyIntentGoldStats(st intentGoldStats) error {
	if st.total < 300 {
		return fmt.Errorf("intents dataset requires >=300 entries, got %d", st.total)
	}
	if st.posCount < 200 {
		return fmt.Errorf("intents dataset requires >=200 positive entries, got %d", st.posCount)
	}
	if st.shortCount < 60 {
		return fmt.Errorf("intents dataset requires >=60 short_or_ambiguous entries, got %d", st.shortCount)
	}
	if st.negCount < 40 {
		return fmt.Errorf("intents dataset requires >=40 negative entries, got %d", st.negCount)
	}
	for _, tag := range canonicalPhase1b0SceneTags {
		if st.sceneCounts[tag] < 4 {
			return fmt.Errorf("scene %q requires >=4 positive entries, got %d", tag, st.sceneCounts[tag])
		}
	}
	if float64(st.secondParty)/float64(st.total) < 0.50 {
		return fmt.Errorf("intents dataset requires >=50%% second-party provenance, got %d/%d (%.2f%%)",
			st.secondParty, st.total, float64(st.secondParty)*100/float64(st.total))
	}
	return verifyIntentGoldPairing(st)
}

func verifyIntentGoldPairing(st intentGoldStats) error {
	pairedSame := 0
	for _, cnt := range st.sameGroups {
		if cnt >= 2 {
			pairedSame++
		}
	}
	if pairedSame < 10 {
		return fmt.Errorf("intents dataset requires >=10 same-prompt different-intent groups, got %d", pairedSame)
	}
	completePairs := 0
	for _, strata := range st.minimalPairs {
		if strata["positive"] && strata["negative"] {
			completePairs++
		}
	}
	if completePairs < 15 {
		return fmt.Errorf("intents dataset requires >=15 complete positive/negative minimal pairs, got %d", completePairs)
	}
	return nil
}

// ValidateIntentGoldFrozen enforces RFC-001 v1.2.1 §5.1 Item 6 & P0-D:
// >=300 multi-label intent gold entries (50 scenes x >=4 positives >=200, >=60 short/ambiguous,
// >=40 negatives/minimal pairs, >=50% independent/second-party provenance, valid SHA-256 manifest,
// frozen prior to any playbook snapshot).
func ValidateIntentGoldFrozen(repoRoot string) error {
	dRaw, allowedScenes, err := loadIntentGoldDataset(filepath.Join(repoRoot, "eval", "gold_v2", "intents"))
	if err != nil {
		return err
	}
	st := intentGoldStats{
		seenIDs:      make(map[string]struct{}),
		sceneCounts:  make(map[string]int, 50),
		sameGroups:   make(map[string]int),
		minimalPairs: make(map[string]map[string]bool),
	}
	scanner := bufio.NewScanner(strings.NewReader(string(dRaw)))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		lineNo++
		var row intentGoldRow
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return fmt.Errorf("intents dataset line %d invalid JSON: %w", lineNo, err)
		}
		if err := recordIntentGoldRow(row, lineNo, allowedScenes, &st); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan intents dataset: %w", err)
	}
	if err := verifyIntentGoldStats(st); err != nil {
		return err
	}
	return verifyGoldNotAfterArtifact(repoRoot, "eval/gold_v2/intents", []string{"catalog/playbooks-v2*", "catalog/cards-v2.snapshot.json"})
}

type trackBManifest struct {
	SchemaVersion     string `json:"schema_version"`
	BenchmarkID       string `json:"benchmark_id"`
	FrozenBeforeCards bool   `json:"frozen_before_cards"`
	Files             struct {
		PosCases struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
			Count  int    `json:"count"`
		} `json:"pos_cases"`
		NegCases struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
			Count  int    `json:"count"`
		} `json:"neg_cases"`
	} `json:"files"`
}

type trackBPosFile struct {
	Cases []struct {
		ID                 string `json:"id"`
		TargetFingerprint  string `json:"target_fingerprint"`
		Provenance         string `json:"provenance"`
		ExpectedPosVerdict string `json:"expected_pos_verdict"`
		ExpectedFixVerdict string `json:"expected_fix_verdict"`
		BuggyCode          string `json:"buggy_code"`
		FixedCode          string `json:"fixed_code"`
	} `json:"cases"`
}

type trackBNegFile struct {
	Cases []struct {
		ID                   string `json:"id"`
		Provenance           string `json:"provenance"`
		ExpectedTrackABlocks int    `json:"expected_track_a_blocks"`
		Code                 string `json:"code"`
	} `json:"cases"`
}

func loadTrackBCases(repoRoot string) (trackBPosFile, trackBNegFile, error) {
	legacyNeg := filepath.Join(repoRoot, "eval", "gold_v2", "neg", "manifest.json")
	if _, err := os.Stat(legacyNeg); err != nil {
		return trackBPosFile{}, trackBNegFile{}, fmt.Errorf("existing eval/gold_v2/neg/manifest.json missing or inaccessible: %w", err)
	}
	tbDir := filepath.Join(repoRoot, "eval", "gold_v2", "track_b")
	mRaw, err := os.ReadFile(filepath.Join(tbDir, "manifest.json"))
	if err != nil {
		return trackBPosFile{}, trackBNegFile{}, fmt.Errorf("read track_b manifest: %w", err)
	}
	var m trackBManifest
	if err := json.Unmarshal(mRaw, &m); err != nil {
		return trackBPosFile{}, trackBNegFile{}, fmt.Errorf("parse track_b manifest: %w", err)
	}
	if !m.FrozenBeforeCards {
		return trackBPosFile{}, trackBNegFile{}, fmt.Errorf("track_b manifest must declare frozen_before_cards=true")
	}
	posRaw, err := os.ReadFile(filepath.Join(tbDir, m.Files.PosCases.Path))
	if err != nil {
		return trackBPosFile{}, trackBNegFile{}, fmt.Errorf("read track_b pos_cases: %w", err)
	}
	if got := sha256Hex(posRaw); got != m.Files.PosCases.SHA256 {
		return trackBPosFile{}, trackBNegFile{}, fmt.Errorf("track_b pos_cases sha256 mismatch: manifest=%s actual=%s", m.Files.PosCases.SHA256, got)
	}
	negRaw, err := os.ReadFile(filepath.Join(tbDir, m.Files.NegCases.Path))
	if err != nil {
		return trackBPosFile{}, trackBNegFile{}, fmt.Errorf("read track_b neg_cases: %w", err)
	}
	if got := sha256Hex(negRaw); got != m.Files.NegCases.SHA256 {
		return trackBPosFile{}, trackBNegFile{}, fmt.Errorf("track_b neg_cases sha256 mismatch: manifest=%s actual=%s", m.Files.NegCases.SHA256, got)
	}
	var pf trackBPosFile
	if err := json.Unmarshal(posRaw, &pf); err != nil {
		return trackBPosFile{}, trackBNegFile{}, fmt.Errorf("parse pos_cases: %w", err)
	}
	var nf trackBNegFile
	if err := json.Unmarshal(negRaw, &nf); err != nil {
		return trackBPosFile{}, trackBNegFile{}, fmt.Errorf("parse neg_cases: %w", err)
	}
	return pf, nf, nil
}

func formatTrackBCaseID(prefix string, idx int) string {
	if idx < 10 {
		return prefix + "0" + strconv.Itoa(idx)
	}
	return prefix + strconv.Itoa(idx)
}

func validateTrackBPosCases(pf trackBPosFile) (int, error) {
	posSeen := make(map[string]bool, len(pf.Cases))
	blindCount := 0
	for _, c := range pf.Cases {
		posSeen[c.ID] = true
		if strings.TrimSpace(c.BuggyCode) == "" || strings.TrimSpace(c.FixedCode) == "" {
			return 0, fmt.Errorf("track_b %s must include non-empty buggy_code and fixed_code", c.ID)
		}
		if c.BuggyCode == c.FixedCode {
			return 0, fmt.Errorf("track_b %s buggy_code and fixed_code must differ", c.ID)
		}
		if strings.TrimSpace(c.TargetFingerprint) == "" || strings.TrimSpace(c.Provenance) == "" {
			return 0, fmt.Errorf("track_b %s missing target_fingerprint or provenance", c.ID)
		}
		if c.Provenance != "first_party_author" {
			blindCount++
		}
	}
	for i := 1; i <= 12; i++ {
		id := formatTrackBCaseID("POS-", i)
		if !posSeen[id] {
			return 0, fmt.Errorf("track_b missing required positive case %s", id)
		}
	}
	return blindCount, nil
}

func validateTrackBNegCases(nf trackBNegFile) (int, error) {
	negSeen := make(map[string]bool, len(nf.Cases))
	blindCount := 0
	for _, c := range nf.Cases {
		negSeen[c.ID] = true
		if c.ExpectedTrackABlocks != 0 {
			return 0, fmt.Errorf("track_b %s must expect 0 Track A blocks, got %d", c.ID, c.ExpectedTrackABlocks)
		}
		if strings.TrimSpace(c.Code) == "" || strings.TrimSpace(c.Provenance) == "" {
			return 0, fmt.Errorf("track_b %s missing code or provenance", c.ID)
		}
		if c.Provenance != "first_party_author" {
			blindCount++
		}
	}
	for i := 1; i <= 9; i++ {
		id := formatTrackBCaseID("NEG-", i)
		if !negSeen[id] {
			return 0, fmt.Errorf("track_b missing required negative case %s", id)
		}
	}
	return blindCount, nil
}

// ValidateTrackBGoldFrozen enforces RFC-001 v1.2.1 §5.1 Table 5-1 & Table 5-2:
// POS-01..12 (paired buggy/fixed) + NEG-01..09 frozen before v2 seed cards with >=50% blind second-party provenance
// and intact SHA-256 manifest, coexisting cleanly with eval/gold_v2/neg/manifest.json.
func ValidateTrackBGoldFrozen(repoRoot string) error {
	pf, nf, err := loadTrackBCases(repoRoot)
	if err != nil {
		return err
	}
	posBlind, err := validateTrackBPosCases(pf)
	if err != nil {
		return err
	}
	negBlind, err := validateTrackBNegCases(nf)
	if err != nil {
		return err
	}
	total := len(pf.Cases) + len(nf.Cases)
	blindCount := posBlind + negBlind
	if total < 21 {
		return fmt.Errorf("track_b requires at least 21 cases (POS-01..12 + NEG-01..09), got %d", total)
	}
	if float64(blindCount)/float64(total) < 0.50 {
		return fmt.Errorf("track_b requires >=50%% second-party blind provenance, got %d/%d", blindCount, total)
	}
	return verifyGoldNotAfterArtifact(repoRoot, "eval/gold_v2/track_b", []string{"catalog/cards-v2.*"})
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func collectArtifactGlobMatches(repoRoot, pattern string) []string {
	matches, err := filepath.Glob(filepath.Join(repoRoot, pattern))
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if rel, err := filepath.Rel(repoRoot, m); err == nil {
			out = append(out, filepath.ToSlash(rel))
		}
	}
	return out
}

// verifyGoldNotAfterArtifact checks temporal isolation: if any target v2 card/playbook artifact exists
// in the repository, it must not predate the gold dataset in git commit history.
func verifyGoldNotAfterArtifact(repoRoot, goldRel string, artifactGlobs []string) error {
	foundArtifacts := make([]string, 0, len(artifactGlobs))
	for _, pattern := range artifactGlobs {
		foundArtifacts = append(foundArtifacts, collectArtifactGlobMatches(repoRoot, pattern)...)
	}
	if len(foundArtifacts) == 0 {
		return nil
	}
	goldFirstTS, err := gitFirstCommitUnix(repoRoot, goldRel)
	if err != nil {
		return fmt.Errorf("v2 artifacts %v exist before %s is committed in git history", foundArtifacts, goldRel)
	}
	for _, art := range foundArtifacts {
		artFirstTS, err := gitFirstCommitUnix(repoRoot, art)
		if err != nil {
			continue
		}
		if artFirstTS < goldFirstTS {
			return fmt.Errorf("temporal isolation violated: %s (ts=%d) committed before gold %s (ts=%d)", art, artFirstTS, goldRel, goldFirstTS)
		}
	}
	return nil
}

func gitFirstCommitUnix(repoRoot, relPath string) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "--no-optional-locks", "-C", repoRoot, "log", "--diff-filter=A", "--reverse", "--format=%ct", "--", relPath)
	cmd.Env = sanitizedGitEnv()
	out, err := cmd.Output()
	if err != nil {
		return 0, err
	}
	firstLine := strings.TrimSpace(strings.Split(strings.TrimSpace(string(out)), "\n")[0])
	if firstLine == "" {
		return 0, fmt.Errorf("no commit found for %s", relPath)
	}
	var ts int64
	if _, err := fmt.Sscanf(firstLine, "%d", &ts); err != nil {
		return 0, err
	}
	return ts, nil
}
