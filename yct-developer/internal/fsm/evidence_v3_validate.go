package fsm

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

func v3NeedsRefresh(st *SessionStateV2, snap tokenize.SnapshotV2) bool {
	topologyRule := topologyRuleRevision(snap, false)
	cardVersions := make(map[string]string, len(snap.L1Cards))
	for _, card := range snap.L1Cards {
		cardVersions[card.CardID] = card.Version
	}
	for _, file := range st.v3.evidence {
		if v3FileNeedsRefresh(file, topologyRule, cardVersions) {
			return true
		}
	}
	return false
}

func v3FileNeedsRefresh(file v3FileEvidence, topologyRule string, cardVersions map[string]string) bool {
	for _, issue := range file.Topology {
		if issue.Resolution != nil && issue.RuleRevision != topologyRule {
			return true
		}
	}
	for _, issue := range file.Issues {
		if issue.Resolution == nil {
			continue
		}
		if ver, ok := cardVersions[issue.Finding.CardID]; !ok || ver != issue.RuleRevision {
			return true
		}
	}
	return false
}

func v3ResolvedBlocks(st *SessionStateV2) map[string]string {
	blocks := make(map[string]string)
	for _, inst := range st.RuleInstances {
		if inst.EntityType != "L1_card" || inst.ObligationStatus != "resolved" || inst.TrackBSeverity != "block" ||
			inst.AutoResolvedReason == nil || *inst.AutoResolvedReason != "attributed_fact_removed" {
			continue
		}
		if id, anchor, ok := trackBScope(inst.ScopeKey); ok && isTrackBID(id) {
			blocks[id] = anchor
		}
	}
	return blocks
}

func v3StopRechecks(st *SessionStateV2, blocks map[string]string, observed map[string]bool) (notes []string, incomplete bool) {
	// A fresh, complete absence can supersede an invalidated digest or rule revision.
	// Missing observations cannot supersede the old block.
	checks := make(map[string]string, len(blocks))
	for _, file := range st.v3.evidence {
		collectFileStopRechecks(file, blocks, observed[file.File], checks)
	}
	for id, anchor := range blocks {
		status := checks[id]
		if status == "clear" {
			continue
		}
		if status == "" {
			status = "unverified"
		}
		incomplete = incomplete || status == "unverified"
		notes = append(notes, "[v3 stop recheck: "+status+"] "+id+" @ "+anchor)
	}
	slices.Sort(notes)
	return notes, incomplete
}

func collectFileStopRechecks(file v3FileEvidence, blocks map[string]string, isObserved bool, checks map[string]string) {
	for _, issue := range file.Issues {
		id := issue.IssueKey
		if _, ok := blocks[id]; !ok || issue.Resolution == nil || checks[id] == "block" {
			continue
		}
		checks[id] = nextStopRecheckStatus(issue, isObserved, checks[id])
	}
}

func nextStopRecheckStatus(issue v3Issue, isObserved bool, prev string) string {
	const (
		clear      = "clear"
		unverified = "unverified"
		block      = "block"
	)
	if !isObserved || issue.Validity == unverified {
		return unverified
	}
	if issue.Present && v3MandatoryStop(issue) {
		return block
	}
	if issue.Present && issue.Finding.Severity == block {
		return unverified
	}
	if prev == "" {
		return clear
	}
	return prev
}

func validV3File(s string) bool {
	return filepath.IsLocal(s) && s != "." && filepath.ToSlash(filepath.Clean(s)) == s &&
		!strings.ContainsAny(s, ":\\\x00")
}

func validV3SHA(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
}

func validV3CoverageRows(rows []archfacts.Coverage) bool {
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

func validV3Issue(issue v3Issue) bool {
	return isTrackBID(issue.IssueKey) && validV3SHA(strings.TrimPrefix(issue.IssueKey, "ob_")) &&
		issue.Finding.ObligationID == issue.IssueKey && issue.Finding.CardID != "" && validV3File(issue.Finding.File) &&
		issue.Fact.Subject != "" && issue.Fact.Capability != "" && issue.Fact.Scope != "" &&
		(issue.Resolution == nil || validV3SHA(issue.Resolution.Digest))
}

func validV3Change(c ChangeClass) bool {
	switch c {
	case introduced, worsened, touchedUnchanged, unchangedLegacy, removed, unattributable:
		return true
	}
	return false
}

func (d sessionV3Data) validate() error {
	if err := validateV3Evidence(d.evidence); err != nil {
		return err
	}
	if !validV3CoverageRows(d.coverage) {
		return errors.New("invalid v3 coverage")
	}
	return validateV3Operations(d.operations)
}

func validateV3Evidence(evidence []v3FileEvidence) error {
	seenFiles := make(map[string]bool, len(evidence))
	for _, file := range evidence {
		if !validV3File(file.File) || seenFiles[file.File] || file.Signals == nil || file.Issues == nil {
			return fmt.Errorf("invalid v3 file evidence %q", file.File)
		}
		seenFiles[file.File] = true
		for _, issue := range file.Issues {
			if !validV3Issue(issue) {
				return fmt.Errorf("invalid v3 issue %q", issue.IssueKey)
			}
			if !validV3Change(issue.Change) {
				return fmt.Errorf("invalid v3 change %q", issue.Change)
			}
		}
	}
	return nil
}

func validateV3Operations(ops []v3Operation) error {
	seenOperations := make(map[[2]string]bool, len(ops))
	for _, op := range ops {
		key := [2]string{op.ToolID, op.File}
		if strings.TrimSpace(op.ToolID) == "" || !validV3File(op.File) || seenOperations[key] ||
			!validV3SHA(op.BeforeSHA) || !validV3SHA(op.AfterSHA) || op.Turn < 0 || op.Consumed != (op.Before == nil) {
			return fmt.Errorf("invalid v3 operation for %q", op.File)
		}
		seenOperations[key] = true
		if err := validateV3PreImage(op); err != nil {
			return err
		}
	}
	return nil
}

func validateV3PreImage(op v3Operation) error {
	if op.Before == nil {
		return nil
	}
	if op.Before.Fingerprints.BlobSHA256 != op.BeforeSHA || !validV3CoverageRows(op.Before.Coverage) {
		return fmt.Errorf("invalid v3 pre-image for %q", op.File)
	}
	for _, issue := range op.Before.Issues {
		if !validV3Issue(issue) {
			return fmt.Errorf("invalid v3 pre-image issue %q", issue.IssueKey)
		}
	}
	return nil
}
