package fsm

import (
	"context"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/evidence"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
)

func loadSnapshot(root, path string) (tokenize.SnapshotV2, string, error) {
	return evidence.LoadSnapshot(root, path)
}

func minTime(a, b time.Time) time.Time {
	return evidence.MinTime(a, b)
}

func workspaceEditTargets(ctx context.Context, root string, env eventbus.EnvelopeV2) ([]workspaceEditTarget, error) {
	return evidence.WorkspaceEditTargets(ctx, root, env)
}

func workspaceObservationPaths(targets []workspaceEditTarget) []string {
	return evidence.WorkspaceObservationPaths(targets)
}

func checkS2HardContracts(ctx context.Context, root string, targets []workspaceEditTarget, resolvedPaths map[string]string, snap tokenize.SnapshotV2) string {
	return evidence.CheckS2HardContracts(ctx, root, targets, resolvedPaths, snap)
}

func applyS2SoftContracts(ctx context.Context, root string, targets []workspaceEditTarget, resolvedPaths map[string]string, snap tokenize.SnapshotV2, st *SessionStateV2) {
	evidence.ApplyS2SoftContracts(ctx, root, targets, resolvedPaths, snap, st)
}

func collectContractPathRules(cards []tokenize.CardV2) []contractPathRule {
	return evidence.CollectContractPathRules(cards)
}

func newV3Observation(e *Engine, in evidence.ObserveV3Input) (v3Observation, []crosslang.HighLevelSignal) {
	return evidence.ObserveV3(e.opts.RepoRoot, in)
}

func newRuleInstanceLedger(st *SessionStateV2) *ruleInstanceLedger {
	return evidence.NewRuleInstanceLedger(st)
}

func upsertRuleInstance(st *SessionStateV2, up ruleInstanceUpsert) *RuleInstanceV2 {
	return evidence.UpsertRuleInstance(st, up)
}

func recordDisplaySuppressed(st *SessionStateV2, entityType, entityID, scopeKey string) {
	evidence.RecordDisplaySuppressed(st, entityType, entityID, scopeKey)
}

func newCodeTransitionMatcher(cards []tokenize.CardV2) codeTransitionMatcher {
	return evidence.NewCodeTransitionMatcher(cards)
}

func takeV3Operations(st *SessionStateV2, env eventbus.EnvelopeV2, targets []workspaceEditTarget, configuredRoot, root string) (map[string]*v3Observation, map[string]v3FileImage) {
	return evidence.TakeV3Operations(st, env, targets, configuredRoot, root)
}

func recordV3Evidence(st *SessionStateV2, file string, before *v3Observation, after v3Observation, raw []crosslang.HighLevelSignal) []crosslang.TrackBAnchorObligation {
	return evidence.RecordV3Evidence(st, file, before, after, raw)
}

func markV3Unavailable(st *SessionStateV2, file string) {
	evidence.MarkV3Unavailable(st, file)
}

func attributedSites(before, after BlobFingerprintResult, st *SessionStateV2) SiteDeltaResult {
	return evidence.AttributedSites(before, after, st)
}

func coverageFor(o v3Observation, predicate string) archfacts.CoverageState {
	return evidence.CoverageFor(o, predicate)
}

func v3NeedsRefresh(st *SessionStateV2, snap tokenize.SnapshotV2) bool {
	return evidence.V3NeedsRefresh(st, snap)
}

func v3ResolvedBlocks(st *SessionStateV2) map[string]string {
	return evidence.V3ResolvedBlocks(st)
}

func v3StopRechecks(st *SessionStateV2, blocks map[string]string, observed map[string]bool) ([]string, bool) {
	return evidence.V3StopRechecks(st, blocks, observed)
}

func preEditDir(e *Engine, st *SessionStateV2) string {
	return evidence.PreEditDir(e.opts.StateRoot, e.repoRootHash, st)
}

func (c evidenceCoordinator) preEditDir(st *SessionStateV2) string {
	return preEditDir(c.engine, st)
}
