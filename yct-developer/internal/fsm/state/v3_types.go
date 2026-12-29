package state

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
)

// Parse status enum strictly matching schemas/session-state.v2.json (P0-C observation iron law).
const (
	ParseStatusOK          = "ok"
	ParseStatusSyntaxError = "syntax_error"
	ParseStatusPartial     = "partial"
	ParseStatusUnparsed    = "unparsed"
)

// BlobFingerprintResult holds the parse status, imports, and deterministic site observations for a file blob.
type BlobFingerprintResult struct {
	BlobSHA256  string                `json:"blob_sha256"`
	ParseStatus string                `json:"parse_status"`
	Imports     []string              `json:"imports,omitempty"`
	Sites       []SiteObservationV2   `json:"sites"`
	WireShape   *analyzer.GoWireShape `json:"wire_shape,omitempty"`
}

// SiteDeltaResult captures the site-level delta computed from an edit observation.
type SiteDeltaResult struct {
	Introduced      []SiteObservationV2
	Persisted       []SiteObservationV2
	ResolvedSites   []SiteObservationV2 // ONLY when clean_absent_count reaches >= 2 consecutive ok parses!
	DeltaSuppressed string              // non-empty (e.g. "parse_error") when observation was incomplete
	BaselineUpdated bool
}

// SiteScopeKey builds the canonical site scope key `<rel_path>::<qualified_symbol>::<construct_identity>`.
func SiteScopeKey(s SiteObservationV2) string {
	return s.RelPath + "::" + s.QualifiedSymbol + "::" + s.ConstructIdentity
}

// BlobSHA256 returns the lowercase hex SHA-256 digest of data.
func BlobSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ChangeClass classifies a V3 evidence issue or topology transition across observations.
type ChangeClass string

const (
	ChangeIntroduced       ChangeClass = "introduced"
	ChangeWorsened         ChangeClass = "worsened"
	ChangeTouchedUnchanged ChangeClass = "touched_unchanged"
	ChangeUnchangedLegacy  ChangeClass = "unchanged_legacy"
	ChangeRemoved          ChangeClass = "removed"
	ChangeUnattributable   ChangeClass = "unattributable"
)

// V3Resolution records the review digest and rule revision for a resolved V3 finding.
type V3Resolution struct {
	Digest       string `json:"digest"`
	RuleRevision string `json:"rule_revision"`
}

// V3Issue records one persisted V3 Track B issue within a file's evidence ledger.
type V3Issue struct {
	IssueKey          string                           `json:"issue_key"`
	Finding           crosslang.TrackBAnchorObligation `json:"finding"`
	Fact              archfacts.FactDigest             `json:"fact"`
	RuleRevision      string                           `json:"rule_revision"`
	Change            ChangeClass                      `json:"change"`
	Present           bool                             `json:"present"`
	Resolution        *V3Resolution                    `json:"resolution,omitempty"`
	Validity          string                           `json:"resolution_validity,omitempty"`
	LocalGoStopSignal string                           `json:"-"`
}

// V3TopologyIssue records one persisted V3 cross-layer topology issue.
type V3TopologyIssue struct {
	IssueKey     string                 `json:"issue_key"`
	Kind         string                 `json:"kind"`
	Subject      string                 `json:"subject"`
	Witnesses    []archgraph.ScopedFact `json:"witnesses"`
	RuleRevision string                 `json:"rule_revision"`
	Change       ChangeClass            `json:"change"`
	Resolution   *V3Resolution          `json:"resolution,omitempty"`
	Validity     string                 `json:"resolution_validity,omitempty"`
}

// V3FileEvidence stores all persisted signals, issues, topology issues, and sites for one file.
type V3FileEvidence struct {
	File     string                      `json:"file"`
	Signals  []crosslang.HighLevelSignal `json:"signals"`
	Issues   []V3Issue                   `json:"issues"`
	Topology []V3TopologyIssue           `json:"topology,omitempty"`
	Sites    []SiteObservationV2         `json:"sites,omitempty"`
}

// V3Operation stores a pre-tool snapshot for a pending V3 workspace edit.
type V3Operation struct {
	File         string         `json:"file"`
	ToolID       string         `json:"tool_id"`
	Turn         int            `json:"turn"`
	BeforeSHA    string         `json:"before_sha256"`
	BeforeExists bool           `json:"before_exists"`
	AfterSHA     string         `json:"after_sha256"`
	Consumed     bool           `json:"consumed"`
	Before       *V3Observation `json:"before,omitempty"`
}

// V3ObservationInternal holds transient non-serialized Go analysis details attached to V3Observation.
type V3ObservationInternal struct {
	Local        archfacts.LocalGo
	Pkg          archfacts.LocalGo
	Revisions    map[string]string
	TopologyRule string
}

// V3Observation holds observed fingerprints, coverage, issues, and topology state for a file.
type V3Observation struct {
	Fingerprints BlobFingerprintResult  `json:"fingerprints"`
	Coverage     []archfacts.Coverage   `json:"coverage"`
	Issues       []V3Issue              `json:"issues"`
	LockInputs   string                 `json:"lock_inputs,omitempty"`
	Semantics    string                 `json:"semantics,omitempty"`
	Build        string                 `json:"build,omitempty"`
	SignalKeys   []string               `json:"signal_keys,omitempty"`
	State        *archgraph.StateScope  `json:"state_scope,omitempty"`
	Topology     []archgraph.ScopedFact `json:"topology,omitempty"`

	Internal V3ObservationInternal `json:"-"`
}

// SessionV3Data holds the persisted V3 evidence, coverage, and operations attached to SessionStateV2.
type SessionV3Data struct {
	Evidence   []V3FileEvidence
	Coverage   []archfacts.Coverage
	Operations []V3Operation
}

// S3FileObservation holds before/after V3 observation state for one file during an S3 batch.
type S3FileObservation struct {
	Name        string
	Src         []byte
	Before      *V3Observation
	After       V3Observation
	Signals     []crosslang.HighLevelSignal
	Unavailable bool
}

// EmptySlice returns an initialized empty slice when s is nil.
func EmptySlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// ValidV3File reports whether s is a normalized clean repository-relative path safe for V3 persistence.
func ValidV3File(s string) bool {
	return filepath.IsLocal(s) && s != "." && filepath.ToSlash(filepath.Clean(s)) == s &&
		!strings.ContainsAny(s, ":\\\x00")
}

// LocalEventPath resolves name into a clean repository-relative path, rejecting traversals and .git paths.
func LocalEventPath(configuredRoot, root, name string) string {
	for _, part := range strings.Split(name, string(filepath.Separator)) {
		if part == ".." {
			return ""
		}
	}
	if filepath.IsAbs(name) {
		name = resolveAbsLocalEventPath(configuredRoot, root, name)
	}
	if name == "" {
		return ""
	}
	if canon, err := crosslang.CanonicalWorkspaceRelPath(root, name); err == nil && canon != "" {
		name = canon
	} else {
		name = filepath.ToSlash(filepath.Clean(name))
	}
	top, _, _ := strings.Cut(name, "/")
	if !ValidV3File(name) || strings.EqualFold(top, ".git") {
		return ""
	}
	return name
}

func resolveAbsLocalEventPath(configuredRoot, root, name string) string {
	if rel := localRelPath(root, name); rel != "" {
		return rel
	}
	if rel := localRelPath(configuredRoot, name); rel != "" {
		return rel
	}
	for _, alias := range []string{"/tmp", "/var"} {
		tail, ok := strings.CutPrefix(name, alias+"/")
		if !ok {
			continue
		}
		if real, err := filepath.EvalSymlinks(alias); err == nil && real == "/private"+alias {
			return localRelPath(root, filepath.Join(real, tail))
		}
		return ""
	}
	return ""
}

func localRelPath(base, path string) string {
	rel, err := filepath.Rel(base, path)
	if err != nil || !filepath.IsLocal(rel) {
		return ""
	}
	return rel
}

// CardCanBlockSite reports whether card has an active blocking arm_obligation trigger matching site.
func CardCanBlockSite(card tokenize.CardV2, site SiteObservationV2) bool {
	if card.Status != "active" || card.SeverityHint != "block" || card.Activation == nil {
		return false
	}
	for _, spec := range card.Activation.TriggerSpecs {
		if SpecCanBlockSite(spec, site) {
			return true
		}
	}
	return false
}

// SpecCanBlockSite reports whether spec arms a blocking obligation for site.
func SpecCanBlockSite(spec tokenize.TriggerSpecV2, site SiteObservationV2) bool {
	if spec.Kind != "code_transition" || spec.ResponseMode != "arm_obligation" {
		return false
	}
	if !ContainsStr(spec.Fingerprints, site.Fingerprint) {
		return false
	}
	if spec.MinConfidence == "high" && site.Confidence != "high" {
		return false
	}
	return spec.TrackARuleID != "" || spec.PolicyRuleRef != ""
}

// ContainsStr reports whether target appears in sl.
func ContainsStr(sl []string, target string) bool {
	for _, s := range sl {
		if s == target {
			return true
		}
	}
	return false
}

// ValidV3SHA reports whether s is a 64-character lowercase hex SHA-256 string.
func ValidV3SHA(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
}

// ValidV3CoverageRows validates persisted V3 coverage predicate/subject/state rows.
func ValidV3CoverageRows(rows []archfacts.Coverage) bool {
	for _, row := range rows {
		if row.Predicate == "" || row.Subject == "" {
			return false
		}
		switch row.State {
		case archfacts.Complete, archfacts.Partial, archfacts.SyntaxInvalid, archfacts.Truncated,
			archfacts.ExternalUnavailable, archfacts.UnsupportedDomain:
		default:
			return false
		}
	}
	return true
}

// ValidV3Issue validates a persisted V3 issue record.
func ValidV3Issue(issue V3Issue) bool {
	return IsTrackBID(issue.IssueKey) && ValidV3SHA(strings.TrimPrefix(issue.IssueKey, "ob_")) &&
		issue.Finding.ObligationID == issue.IssueKey && issue.Finding.CardID != "" && ValidV3File(issue.Finding.File) &&
		issue.Fact.Subject != "" && issue.Fact.Capability != "" && issue.Fact.Scope != "" &&
		(issue.Resolution == nil || ValidV3SHA(issue.Resolution.Digest))
}

// ValidV3Change reports whether c is a recognized ChangeClass value.
func ValidV3Change(c ChangeClass) bool {
	switch c {
	case ChangeIntroduced, ChangeWorsened, ChangeTouchedUnchanged, ChangeUnchangedLegacy, ChangeRemoved, ChangeUnattributable:
		return true
	}
	return false
}

// Validate checks internal consistency of V3 evidence, coverage, and operations before loading or committing.
func (d SessionV3Data) Validate() error {
	if err := validateV3Evidence(d.Evidence); err != nil {
		return err
	}
	if !ValidV3CoverageRows(d.Coverage) {
		return errors.New("invalid v3 coverage")
	}
	return validateV3Operations(d.Operations)
}

func validateV3Evidence(evidence []V3FileEvidence) error {
	seenFiles := make(map[string]bool, len(evidence))
	for _, file := range evidence {
		if !ValidV3File(file.File) || seenFiles[file.File] || file.Signals == nil || file.Issues == nil {
			return fmt.Errorf("invalid v3 file evidence %q", file.File)
		}
		seenFiles[file.File] = true
		for _, issue := range file.Issues {
			if !ValidV3Issue(issue) {
				return fmt.Errorf("invalid v3 issue %q", issue.IssueKey)
			}
			if !ValidV3Change(issue.Change) {
				return fmt.Errorf("invalid v3 change %q", issue.Change)
			}
		}
	}
	return nil
}

func validateV3Operations(ops []V3Operation) error {
	seenOperations := make(map[[2]string]bool, len(ops))
	for _, op := range ops {
		key := [2]string{op.ToolID, op.File}
		if strings.TrimSpace(op.ToolID) == "" || !ValidV3File(op.File) || seenOperations[key] ||
			!ValidV3SHA(op.BeforeSHA) || !ValidV3SHA(op.AfterSHA) || op.Turn < 0 || op.Consumed != (op.Before == nil) {
			return fmt.Errorf("invalid v3 operation for %q", op.File)
		}
		seenOperations[key] = true
		if err := validateV3PreImage(op); err != nil {
			return err
		}
	}
	return nil
}

func validateV3PreImage(op V3Operation) error {
	if op.Before == nil {
		return nil
	}
	if op.Before.Fingerprints.BlobSHA256 != op.BeforeSHA || !ValidV3CoverageRows(op.Before.Coverage) {
		return fmt.Errorf("invalid v3 pre-image for %q", op.File)
	}
	for _, issue := range op.Before.Issues {
		if !ValidV3Issue(issue) {
			return fmt.Errorf("invalid v3 pre-image issue %q", issue.IssueKey)
		}
	}
	return nil
}
