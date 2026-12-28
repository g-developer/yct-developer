package tokenize

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
)

// LegacyFamilyAliases maps v1.1 family_id names onto v1.2.1 11-domain CardFamilyV2 values.
var LegacyFamilyAliases = map[string]string{
	"data_persistence":       "storage",
	"timeout_resilience":     "resilience",
	"cache_consistency":      "cache",
	"concurrency_subprocess": "concurrency",
	"contract_state":         "contract",
	"security_file":          "security",
	"numeric_memory":         "performance",
}

// TriggerSpecV2 models an individual trigger inside ReactiveActivationV2.
// Note: response_mode lives STRICTLY on each trigger_spec, never at activation top level.
type TriggerSpecV2 struct {
	Kind            string   `json:"kind" yaml:"kind"`
	ResponseMode    string   `json:"response_mode" yaml:"response_mode"`
	SceneTags       []string `json:"scene_tags,omitempty" yaml:"scene_tags,omitempty"`
	MinConfidence   string   `json:"min_confidence,omitempty" yaml:"min_confidence,omitempty"`
	PathGlobs       []string `json:"path_globs,omitempty" yaml:"path_globs,omitempty"`
	Fingerprints    []string `json:"fingerprints,omitempty" yaml:"fingerprints,omitempty"`
	Transition      string   `json:"transition,omitempty" yaml:"transition,omitempty"`
	ErrorSignatures []string `json:"error_signatures,omitempty" yaml:"error_signatures,omitempty"`
	TrackARuleID    string   `json:"track_a_rule_id,omitempty" yaml:"track_a_rule_id,omitempty"`
	PolicyRuleRef   string   `json:"policy_rule_ref,omitempty" yaml:"policy_rule_ref,omitempty"`
}

// ReactiveActivationV2 models the v1.2.1 narrowed activation contract.
// Top-level response_mode is intentionally absent so strict KnownFields/DisallowUnknownFields rejects it.
type ReactiveActivationV2 struct {
	LifecycleEvents []string        `json:"lifecycle_events" yaml:"lifecycle_events"`
	TriggerSpecs    []TriggerSpecV2 `json:"trigger_specs" yaml:"trigger_specs"`
	CooldownScope   string          `json:"cooldown_scope" yaml:"cooldown_scope"`
	AutoResolveBy   []string        `json:"auto_resolve_by" yaml:"auto_resolve_by"`
	MaxInjectTokens int             `json:"max_inject_tokens" yaml:"max_inject_tokens"`
	Priority        int             `json:"priority" yaml:"priority"`
}

// ClaimSupportV2 links a claim to a source_refs entry with a strict support level.
type ClaimSupportV2 struct {
	RefIdx int    `json:"ref_idx" yaml:"ref_idx"`
	Level  string `json:"level" yaml:"level"`
}

// ClaimV2 represents a single atomic engineering claim.
type ClaimV2 struct {
	ClaimID string           `json:"claim_id" yaml:"claim_id"`
	Text    string           `json:"text" yaml:"text"`
	Origin  string           `json:"origin" yaml:"origin"`
	IsCore  bool             `json:"is_core" yaml:"is_core"`
	Support []ClaimSupportV2 `json:"support" yaml:"support"`
}

// SourceRefV2 anchors a card/playbook citation to (source_id, body_sha256).
type SourceRefV2 struct {
	SourceID            string `json:"source_id" yaml:"source_id"`
	BodySHA256          string `json:"body_sha256" yaml:"body_sha256"`
	BookTitle           string `json:"book_title" yaml:"book_title"`
	OriginalLocation    string `json:"original_location" yaml:"original_location"`
	QuoteExcerpt        string `json:"quote_excerpt" yaml:"quote_excerpt"`
	DisplayEvidenceUnit string `json:"display_evidence_unit,omitempty" yaml:"display_evidence_unit,omitempty"`
	DisplayLegacyRuleID string `json:"display_legacy_rule_id,omitempty" yaml:"display_legacy_rule_id,omitempty"`
}

// CardAntiPatternV2 captures concrete anti-pattern details for a checklist card.
type CardAntiPatternV2 struct {
	Summary         string   `json:"summary" yaml:"summary"`
	CodeIndicators  []string `json:"code_indicators" yaml:"code_indicators"`
	SafeAlternative string   `json:"safe_alternative" yaml:"safe_alternative"`
}

// ProvenanceV2 records card/playbook authoring and generation metadata.
type ProvenanceV2 struct {
	AuthoringMode string  `json:"authoring_mode" yaml:"authoring_mode"`
	GenerationID  string  `json:"generation_id" yaml:"generation_id"`
	ClusterID     *string `json:"cluster_id,omitempty" yaml:"cluster_id,omitempty"`
	DistillRunID  *string `json:"distill_run_id,omitempty" yaml:"distill_run_id,omitempty"`
	DistillModel  *string `json:"distill_model,omitempty" yaml:"distill_model,omitempty"`
	VerifierModel *string `json:"verifier_model,omitempty" yaml:"verifier_model,omitempty"`
	PromptSHA256  *string `json:"prompt_sha256,omitempty" yaml:"prompt_sha256,omitempty"`
	HumanReviewer *string `json:"human_reviewer,omitempty" yaml:"human_reviewer,omitempty"`
}

// CardShortProjectionV2 holds the compact <=250-token runtime projection fields.
type CardShortProjectionV2 struct {
	CardID            string   `json:"card_id" yaml:"card_id"`
	ContentSHA256     string   `json:"content_sha256" yaml:"content_sha256"`
	ObligationLevel   string   `json:"obligation_level" yaml:"obligation_level"`
	OriginTag         string   `json:"origin_tag" yaml:"origin_tag"`
	Title             string   `json:"title" yaml:"title"`
	FalsifierQuestion string   `json:"falsifier_question" yaml:"falsifier_question"`
	CodeIndicators    []string `json:"code_indicators" yaml:"code_indicators"`
}

// CardV2 models an L1 checklist card in cards-v2.snapshot.json.
// Legacy cards without `activation` decode cleanly with Activation == nil.
type CardV2 struct {
	CardID                string                 `json:"card_id" yaml:"card_id"`
	Version               string                 `json:"version" yaml:"version"`
	Status                string                 `json:"status" yaml:"status"`
	Supersedes            *string                `json:"supersedes,omitempty" yaml:"supersedes,omitempty"`
	AuthorityTier         string                 `json:"authority_tier" yaml:"authority_tier"`
	FamilyID              string                 `json:"family_id" yaml:"family_id"`
	SourceKind            string                 `json:"source_kind" yaml:"source_kind"`
	ContentSHA256         string                 `json:"content_sha256" yaml:"content_sha256"`
	Title                 string                 `json:"title" yaml:"title"`
	AbstractionLayer      string                 `json:"abstraction_layer" yaml:"abstraction_layer"`
	Scope                 string                 `json:"scope" yaml:"scope"`
	ApplicableLanguages   []string               `json:"applicable_languages" yaml:"applicable_languages"`
	Stack                 string                 `json:"stack,omitempty" yaml:"stack,omitempty"`
	CrossLangSignals      []string               `json:"cross_lang_signals,omitempty" yaml:"cross_lang_signals,omitempty"`
	RequiresComponents    []string               `json:"requires_components" yaml:"requires_components"`
	RelatedComponents     []string               `json:"related_components" yaml:"related_components"`
	Stages                []string               `json:"stages" yaml:"stages"`
	SceneTags             []string               `json:"scene_tags,omitempty" yaml:"scene_tags,omitempty"`
	UnlockPredicates      []string               `json:"unlock_predicates" yaml:"unlock_predicates"`
	TriggerFingerprints   []string               `json:"trigger_fingerprints,omitempty" yaml:"trigger_fingerprints,omitempty"`
	Activation            *ReactiveActivationV2  `json:"activation,omitempty" yaml:"activation,omitempty"`
	FailureMode           string                 `json:"failure_mode" yaml:"failure_mode"`
	AntiPattern           CardAntiPatternV2      `json:"anti_pattern" yaml:"anti_pattern"`
	FalsifierQuestion     string                 `json:"falsifier_question" yaml:"falsifier_question"`
	VerificationSteps     []string               `json:"verification_steps" yaml:"verification_steps"`
	SeverityHint          string                 `json:"severity_hint" yaml:"severity_hint"`
	Claims                []ClaimV2              `json:"claims" yaml:"claims"`
	SourceRefs            []SourceRefV2          `json:"source_refs" yaml:"source_refs"`
	Confidence            float64                `json:"confidence" yaml:"confidence"`
	ConfidenceBasis       string                 `json:"confidence_basis" yaml:"confidence_basis"`
	Provenance            ProvenanceV2           `json:"provenance" yaml:"provenance"`
	HasActivation         bool                   `json:"has_activation,omitempty" yaml:"has_activation,omitempty"`
	ShortProjection       *CardShortProjectionV2 `json:"short_projection,omitempty" yaml:"short_projection,omitempty"`
	ShortProjectionText   string                 `json:"short_projection_text,omitempty" yaml:"short_projection_text,omitempty"`
	ShortProjectionTokens int                    `json:"short_projection_tokens,omitempty" yaml:"short_projection_tokens,omitempty"`
}

// IntentSignalsV2 configures word-boundary tokenized S1 intent matching.
type IntentSignalsV2 struct {
	MatchingMode     string   `json:"matching_mode" yaml:"matching_mode"`
	StrongSignals    []string `json:"strong_signals" yaml:"strong_signals"`
	WeakSignals      []string `json:"weak_signals" yaml:"weak_signals"`
	NegativeContext  []string `json:"negative_context" yaml:"negative_context"`
	MinWeightedScore float64  `json:"min_weighted_score" yaml:"min_weighted_score"`
}

// LateBindingHintsV2 recovers short/ambiguous prompts at S2/S3.
type LateBindingHintsV2 struct {
	PathHints        []string `json:"path_hints" yaml:"path_hints"`
	ImportHints      []string `json:"import_hints" yaml:"import_hints"`
	FingerprintHints []string `json:"fingerprint_hints" yaml:"fingerprint_hints"`
}

// KeyRuleV2 is an actionable playbook rule bound to claims[].
type KeyRuleV2 struct {
	RuleCode  string   `json:"rule_code" yaml:"rule_code"`
	Action    string   `json:"action" yaml:"action"`
	Rationale string   `json:"rationale" yaml:"rationale"`
	ClaimIDs  []string `json:"claim_ids" yaml:"claim_ids"`
}

// PlaybookAntiPatternV2 is a compact anti-pattern bound to claims[].
type PlaybookAntiPatternV2 struct {
	Text     string   `json:"text" yaml:"text"`
	ClaimIDs []string `json:"claim_ids" yaml:"claim_ids"`
}

// PlaybookV2 models an L1-Scene tactical playbook in cards-v2.snapshot.json.
type PlaybookV2 struct {
	PlaybookID               string                  `json:"playbook_id" yaml:"playbook_id"`
	Version                  string                  `json:"version" yaml:"version"`
	Status                   string                  `json:"status" yaml:"status"`
	Supersedes               *string                 `json:"supersedes,omitempty" yaml:"supersedes,omitempty"`
	AuthorityTier            string                  `json:"authority_tier" yaml:"authority_tier"`
	SceneTag                 string                  `json:"scene_tag" yaml:"scene_tag"`
	SceneDomain              string                  `json:"scene_domain" yaml:"scene_domain"`
	SourceKind               string                  `json:"source_kind" yaml:"source_kind"`
	ContentSHA256            string                  `json:"content_sha256" yaml:"content_sha256"`
	Title                    string                  `json:"title" yaml:"title"`
	Disambiguation           string                  `json:"disambiguation" yaml:"disambiguation"`
	Excludes                 []string                `json:"excludes" yaml:"excludes"`
	ApplicableLanguages      []string                `json:"applicable_languages" yaml:"applicable_languages"`
	Stack                    string                  `json:"stack,omitempty" yaml:"stack,omitempty"`
	CrossLangSignals         []string                `json:"cross_lang_signals,omitempty" yaml:"cross_lang_signals,omitempty"`
	RelatedComponents        []string                `json:"related_components" yaml:"related_components"`
	EntryEvents              []string                `json:"entry_events" yaml:"entry_events"`
	IntentSignals            IntentSignalsV2         `json:"intent_signals" yaml:"intent_signals"`
	LateBindingHints         LateBindingHintsV2      `json:"late_binding_hints" yaml:"late_binding_hints"`
	MaxInjectTokens          int                     `json:"max_inject_tokens" yaml:"max_inject_tokens"`
	CooldownScope            string                  `json:"cooldown_scope" yaml:"cooldown_scope"`
	KeyRules                 []KeyRuleV2             `json:"key_rules" yaml:"key_rules"`
	AntiPatterns             []PlaybookAntiPatternV2 `json:"anti_patterns" yaml:"anti_patterns"`
	LinkedCardIDs            []string                `json:"linked_card_ids" yaml:"linked_card_ids"`
	Claims                   []ClaimV2               `json:"claims" yaml:"claims"`
	SourceRefs               []SourceRefV2           `json:"source_refs" yaml:"source_refs"`
	Provenance               ProvenanceV2            `json:"provenance" yaml:"provenance"`
	CanonicalShortProjection string                  `json:"canonical_short_projection,omitempty" yaml:"canonical_short_projection,omitempty"`
	ShortProjectionTokens    int                     `json:"short_projection_tokens,omitempty" yaml:"short_projection_tokens,omitempty"`
}

// L0CoreRuleV2 holds a core hard-constraint baseline entry in the single-source snapshot.
type L0CoreRuleV2 struct {
	RuleID        string `json:"rule_id" yaml:"rule_id"`
	Language      string `json:"language" yaml:"language"`
	Framework     string `json:"framework,omitempty" yaml:"framework,omitempty"`
	Topic         string `json:"topic" yaml:"topic"`
	AuthorityTier string `json:"authority_tier,omitempty" yaml:"authority_tier,omitempty"`
	BodySHA256    string `json:"body_sha256" yaml:"body_sha256"`
	BodyText      string `json:"body_text" yaml:"body_text"`
	SourceID      string `json:"source_id,omitempty" yaml:"source_id,omitempty"`
}

// SupportLedgerEntryV2 captures one global support_ledger entry.
type SupportLedgerEntryV2 struct {
	ClaimHash     string `json:"claim_hash" yaml:"claim_hash"`
	SourceID      string `json:"source_id" yaml:"source_id"`
	BodySHA256    string `json:"body_sha256" yaml:"body_sha256"`
	Level         string `json:"level" yaml:"level"`
	FirstEntityID string `json:"first_entity_id" yaml:"first_entity_id"`
	FirstClaimID  string `json:"first_claim_id" yaml:"first_claim_id"`
}

// SupportLedgerSummaryV2 summarizes global support_ledger entries compiled into the snapshot.
type SupportLedgerSummaryV2 struct {
	UniqueClaimAnchorEntries int                    `json:"unique_claim_anchor_entries" yaml:"unique_claim_anchor_entries"`
	UniqueClaimBodyEntries   int                    `json:"unique_claim_body_entries" yaml:"unique_claim_body_entries"`
	Entries                  []SupportLedgerEntryV2 `json:"entries" yaml:"entries"`
}

// SingleSourceTablesMetaV2 records closed-table counts bound into the snapshot generation.
type SingleSourceTablesMetaV2 struct {
	TotalScenes               int      `json:"total_scenes" yaml:"total_scenes"`
	SceneDomains              []string `json:"scene_domains" yaml:"scene_domains"`
	TotalComponents           int      `json:"total_components" yaml:"total_components"`
	TotalFingerprints         int      `json:"total_fingerprints" yaml:"total_fingerprints"`
	DeterministicFingerprints int      `json:"deterministic_fingerprints" yaml:"deterministic_fingerprints"`
}

// SnapshotCountsV2 summarizes entity counts inside a compiled snapshot.
type SnapshotCountsV2 struct {
	L0Core               int `json:"l0_core" yaml:"l0_core"`
	L1ScenePlaybooks     int `json:"l1_scene_playbooks" yaml:"l1_scene_playbooks"`
	L1Cards              int `json:"l1_cards" yaml:"l1_cards"`
	SupportLedgerEntries int `json:"support_ledger_entries" yaml:"support_ledger_entries"`
}

// SnapshotV2 is the single-source-of-truth runtime snapshot schema decoded with strict unknown-field rejection.
type SnapshotV2 struct {
	SchemaVersion           string                   `json:"schema_version" yaml:"schema_version"`
	GenerationID            string                   `json:"generation_id" yaml:"generation_id"`
	TokenizerVersion        string                   `json:"tokenizer_version" yaml:"tokenizer_version"`
	TokenizerFormulaVersion string                   `json:"tokenizer_formula_version,omitempty" yaml:"tokenizer_formula_version,omitempty"`
	TokenCounterFormula     string                   `json:"token_counter_formula" yaml:"token_counter_formula"`
	MixedSafetyFactor       float64                  `json:"mixed_safety_factor,omitempty" yaml:"mixed_safety_factor,omitempty"`
	ContentSHA256           string                   `json:"content_sha256" yaml:"content_sha256"`
	SingleSourceTables      SingleSourceTablesMetaV2 `json:"single_source_tables" yaml:"single_source_tables"`
	Counts                  SnapshotCountsV2         `json:"counts" yaml:"counts"`
	L0Core                  []L0CoreRuleV2           `json:"l0_core" yaml:"l0_core"`
	L1ScenePlaybooks        []PlaybookV2             `json:"l1_scene_playbooks" yaml:"l1_scene_playbooks"`
	L1Cards                 []CardV2                 `json:"l1_cards" yaml:"l1_cards"`
	IDFMap                  map[string]float64       `json:"idf_map" yaml:"idf_map"`
	SupportLedger           SupportLedgerSummaryV2   `json:"support_ledger" yaml:"support_ledger"`
}

// NormalizeLegacyFamily maps legacy v1.1 family_id aliases onto v1.2.1 11-domain names.
func NormalizeLegacyFamily(familyID string) string {
	if mapped, ok := LegacyFamilyAliases[familyID]; ok {
		return mapped
	}
	return familyID
}

// DecodeSnapshotJSON strictly decodes a JSON snapshot using DisallowUnknownFields().
// It rejects any unknown fields (including forbidden top-level activation.response_mode)
// and normalizes legacy family_id aliases while keeping legacy cards without activation valid.
func DecodeSnapshotJSON(data []byte) (SnapshotV2, error) {
	var snap SnapshotV2
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&snap); err != nil {
		return snap, fmt.Errorf("decode snapshot json: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return snap, errors.New("decode snapshot json: unexpected trailing data")
	}
	if snap.SchemaVersion == "" || snap.GenerationID == "" {
		return snap, errors.New("decode snapshot json: schema_version and generation_id are required")
	}
	for i := range snap.L1Cards {
		snap.L1Cards[i].FamilyID = NormalizeLegacyFamily(snap.L1Cards[i].FamilyID)
	}
	return snap, nil
}

// DecodeSnapshotYAML strictly decodes a YAML (or JSON) snapshot with yaml.v3 KnownFields(true).
func DecodeSnapshotYAML(data []byte) (SnapshotV2, error) {
	var snap SnapshotV2
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return snap, errors.New("decode snapshot yaml: empty input")
	}
	dec := yaml.NewDecoder(bytes.NewReader(trimmed))
	dec.KnownFields(true)
	if err := dec.Decode(&snap); err != nil {
		return snap, fmt.Errorf("decode snapshot yaml: %w", err)
	}
	if snap.SchemaVersion == "" || snap.GenerationID == "" {
		return snap, errors.New("decode snapshot yaml: schema_version and generation_id are required")
	}
	for i := range snap.L1Cards {
		snap.L1Cards[i].FamilyID = NormalizeLegacyFamily(snap.L1Cards[i].FamilyID)
	}
	return snap, nil
}
