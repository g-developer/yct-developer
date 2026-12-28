package fsm

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/worktree"
)

type workspaceEditTarget struct {
	raw       string
	path      string
	migration *worktree.MigrationTarget
}

// workspaceEditTargets keeps one identity per tool argument for the gate.
// Reading and observing the resulting file can deduplicate later; distinct entries may alias one file.
func workspaceEditTargets(ctx context.Context, root string, env eventbus.EnvelopeV2) ([]workspaceEditTarget, error) {
	input := env.RawTouchedFiles
	if len(input) == 0 {
		input = env.TouchedFiles
	}
	var targets []workspaceEditTarget
	var pathErr error
	for _, raw := range input {
		entry := workspaceEditTarget{raw: raw, path: raw}
		if worktree.HasParentPathComponent(raw) {
			target := worktree.ResolveMigrationTarget(ctx, root, raw)
			if target.ResolvedPath() == "" {
				if pathErr == nil {
					pathErr = fmt.Errorf("cannot resolve tool target %q inside the worktree", raw)
				}
				// S2 rejects the edit. S3 can still observe other files, but
				// this empty identity invalidates exact attribution for the call.
				targets = append(targets, workspaceEditTarget{raw: raw})
				continue
			}
			entry.path, entry.migration = target.ResolvedPath(), &target
		} else if filepath.IsAbs(raw) {
			if rel, ok := worktree.MigrationRelativePath(root, raw); ok {
				entry.path = rel
			}
		}
		entry.path = filepath.ToSlash(filepath.Clean(entry.path))
		targets = append(targets, entry)
	}
	return targets, pathErr
}

func workspaceObservationPaths(targets []workspaceEditTarget) []string {
	paths := make([]string, 0, len(targets))
	seen := make(map[string]bool, len(targets))
	for _, target := range targets {
		if !seen[target.path] {
			seen[target.path] = true
			paths = append(paths, target.path)
		}
	}
	return paths
}

type s2ContractEvaluator struct {
	root          string
	resolvedPaths map[string]string
	baseline      *worktree.MigrationBaselineCheck
	st            *SessionStateV2
	hardOnly      bool
}

func checkS2Contracts(
	ctx context.Context,
	root string,
	targets []workspaceEditTarget,
	resolvedPaths map[string]string,
	snap tokenize.SnapshotV2,
	st *SessionStateV2,
) string {
	baseline := worktree.NewMigrationBaselineCheck(ctx, root)
	defer baseline.Close()
	return runS2ContractEvaluation(ctx, targets, snap, s2ContractEvaluator{
		root: root, resolvedPaths: resolvedPaths, baseline: baseline, st: st,
	})
}

func checkS2HardContracts(
	ctx context.Context,
	root string,
	targets []workspaceEditTarget,
	resolvedPaths map[string]string,
	snap tokenize.SnapshotV2,
) string {
	baseline := worktree.NewMigrationBaselineCheck(ctx, root)
	defer baseline.Close()
	return runS2ContractEvaluation(ctx, targets, snap, s2ContractEvaluator{
		root: root, resolvedPaths: resolvedPaths, baseline: baseline, hardOnly: true,
	})
}

func applyS2SoftContracts(
	ctx context.Context,
	root string,
	targets []workspaceEditTarget,
	resolvedPaths map[string]string,
	snap tokenize.SnapshotV2,
	st *SessionStateV2,
) {
	_ = runS2ContractEvaluation(ctx, targets, snap, s2ContractEvaluator{
		root: root, resolvedPaths: resolvedPaths, st: st,
	})
}

func runS2ContractEvaluation(ctx context.Context, targets []workspaceEditTarget, snap tokenize.SnapshotV2, eval s2ContractEvaluator) string {
	rules := collectContractPathRules(snap.L1Cards)
	if len(rules) == 0 {
		return ""
	}
	for _, entry := range targets {
		if reason := eval.applyForTarget(ctx, entry, rules); reason != "" {
			return reason
		}
	}
	return ""
}

func (e s2ContractEvaluator) applyForTarget(ctx context.Context, entry workspaceEditTarget, rules []contractPathRule) string {
	norm := entry.path
	if !filepath.IsLocal(norm) {
		return ""
	}
	resolved := e.resolvedPaths[norm]
	target := entry.migration
	mayHaveAliases := target != nil || isMigrationSQLPath(norm) || resolved != norm || isMigrationSQLPath(resolved)
	for _, rule := range rules {
		hard := isHardContractRule(rule)
		if !e.shouldApplyRule(hard) {
			continue
		}
		var matched string
		matched, target = e.matchRuleTarget(ctx, contractTargetMatchInput{
			norm: norm, resolved: resolved, target: target, mayHaveAliases: mayHaveAliases, rule: rule, hard: hard,
		})
		if matched == "" {
			continue
		}
		if hard {
			return "S2 hard_block [" + rule.card.CardID + "]: " + rule.card.Title + " (" + matched + ")"
		}
		// Non-blocking contract_path: set ARMED ONLY (NEVER open_required!).
		upsertRuleInstance(e.st, ruleInstanceUpsert{
			EntityType:       "L1_card",
			EntityID:         rule.card.CardID,
			ScopeKey:         matched,
			ObligationStatus: "armed",
			DisplayState:     "ARMED",
		})
	}
	return ""
}

func (e s2ContractEvaluator) shouldApplyRule(hard bool) bool {
	if e.hardOnly && !hard {
		return false
	}
	if !hard && e.st == nil {
		return false
	}
	return !hard || e.baseline != nil
}

func isHardContractRule(rule contractPathRule) bool {
	return rule.spec.ResponseMode == "hard_block" && rule.card.SeverityHint == "block" &&
		(rule.spec.TrackARuleID != "" || rule.spec.PolicyRuleRef != "")
}

type contractTargetMatchInput struct {
	norm           string
	resolved       string
	target         *worktree.MigrationTarget
	mayHaveAliases bool
	rule           contractPathRule
	hard           bool
}

func (e s2ContractEvaluator) matchRuleTarget(ctx context.Context, in contractTargetMatchInput) (string, *worktree.MigrationTarget) {
	matches := func(path string) bool {
		return slices.ContainsFunc(in.rule.spec.PathGlobs, func(glob string) bool { return MatchGlobPath(glob, path) })
	}
	matchesDirect := func(path string) bool {
		return (!in.hard || !isMigrationSQLPath(path)) && matches(path)
	}
	if matched := firstMatchingPath(matchesDirect, in.norm, in.resolved); matched != "" {
		return matched, in.target
	}
	if !in.mayHaveAliases {
		return "", in.target
	}
	target := in.target
	if target == nil {
		res := worktree.ResolveMigrationTarget(ctx, e.root, in.norm)
		target = &res
	}
	if matched := target.MatchingPath(matchesDirect); matched != "" {
		return matched, target
	}
	return e.matchHardMigrationTarget(ctx, in, target, matches), target
}

func firstMatchingPath(match func(string) bool, candidates ...string) string {
	for _, path := range candidates {
		if path != "" && match(path) {
			return path
		}
	}
	return ""
}

func (e s2ContractEvaluator) matchHardMigrationTarget(
	ctx context.Context,
	in contractTargetMatchInput,
	target *worktree.MigrationTarget,
	matches func(string) bool,
) string {
	if !in.hard || e.baseline == nil {
		return ""
	}
	matchMigration := func(path string) bool {
		return isMigrationSQLPath(path) && matches(path)
	}
	if e.baseline.IsMatchingCommitted(*target, matchMigration) {
		return in.norm
	}
	if target.Err() == nil || in.resolved == "" || in.resolved == in.norm || !matchMigration(in.resolved) {
		return ""
	}
	resTarget := worktree.ResolveMigrationTarget(ctx, e.root, in.resolved)
	if e.baseline.IsMatchingCommitted(resTarget, matchMigration) {
		return in.resolved
	}
	return ""
}
