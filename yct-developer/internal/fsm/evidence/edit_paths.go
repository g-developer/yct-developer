package evidence

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/intent"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/worktree"
)

type WorkspaceEditTarget struct {
	Raw       string
	Path      string
	Migration *worktree.MigrationTarget
}

// WorkspaceEditTargets keeps one identity per tool argument for the gate.
// Reading and observing the resulting file can deduplicate later; distinct entries may alias one file.
func WorkspaceEditTargets(ctx context.Context, root string, env eventbus.EnvelopeV2) ([]WorkspaceEditTarget, error) {
	input := env.RawTouchedFiles
	if len(input) == 0 {
		input = env.TouchedFiles
	}
	var targets []WorkspaceEditTarget
	var pathErr error
	for _, raw := range input {
		entry := WorkspaceEditTarget{Raw: raw, Path: raw}
		if worktree.HasParentPathComponent(raw) {
			target := worktree.ResolveMigrationTarget(ctx, root, raw)
			if target.ResolvedPath() == "" {
				if pathErr == nil {
					pathErr = fmt.Errorf("cannot resolve tool target %q inside the worktree", raw)
				}
				// S2 rejects the edit. S3 can still observe other files, but
				// this empty identity invalidates exact attribution for the call.
				targets = append(targets, WorkspaceEditTarget{Raw: raw})
				continue
			}
			entry.Path, entry.Migration = target.ResolvedPath(), &target
		} else if filepath.IsAbs(raw) {
			if rel, ok := worktree.MigrationRelativePath(root, raw); ok {
				entry.Path = rel
			}
		}
		entry.Path = filepath.ToSlash(filepath.Clean(entry.Path))
		targets = append(targets, entry)
	}
	return targets, pathErr
}

func WorkspaceObservationPaths(targets []WorkspaceEditTarget) []string {
	paths := make([]string, 0, len(targets))
	seen := make(map[string]bool, len(targets))
	for _, target := range targets {
		if !seen[target.Path] {
			seen[target.Path] = true
			paths = append(paths, target.Path)
		}
	}
	return paths
}

type s2ContractEvaluator struct {
	root          string
	resolvedPaths map[string]string
	baseline      *worktree.MigrationBaselineCheck
	st            *state.SessionStateV2
	hardOnly      bool
}

func CheckS2Contracts(
	ctx context.Context,
	root string,
	targets []WorkspaceEditTarget,
	resolvedPaths map[string]string,
	snap tokenize.SnapshotV2,
	st *state.SessionStateV2,
) string {
	baseline := worktree.NewMigrationBaselineCheck(ctx, root)
	defer baseline.Close()
	return runS2ContractEvaluation(ctx, targets, snap, s2ContractEvaluator{
		root: root, resolvedPaths: resolvedPaths, baseline: baseline, st: st,
	})
}

func CheckS2HardContracts(
	ctx context.Context,
	root string,
	targets []WorkspaceEditTarget,
	resolvedPaths map[string]string,
	snap tokenize.SnapshotV2,
) string {
	baseline := worktree.NewMigrationBaselineCheck(ctx, root)
	defer baseline.Close()
	return runS2ContractEvaluation(ctx, targets, snap, s2ContractEvaluator{
		root: root, resolvedPaths: resolvedPaths, baseline: baseline, hardOnly: true,
	})
}

func ApplyS2SoftContracts(
	ctx context.Context,
	root string,
	targets []WorkspaceEditTarget,
	resolvedPaths map[string]string,
	snap tokenize.SnapshotV2,
	st *state.SessionStateV2,
) {
	_ = runS2ContractEvaluation(ctx, targets, snap, s2ContractEvaluator{
		root: root, resolvedPaths: resolvedPaths, st: st,
	})
}

func runS2ContractEvaluation(ctx context.Context, targets []WorkspaceEditTarget, snap tokenize.SnapshotV2, eval s2ContractEvaluator) string {
	rules := CollectContractPathRules(snap.L1Cards)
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

func (e s2ContractEvaluator) applyForTarget(ctx context.Context, entry WorkspaceEditTarget, rules []ContractPathRule) string {
	norm := entry.Path
	if !filepath.IsLocal(norm) {
		return ""
	}
	resolved := e.resolvedPaths[norm]
	target := entry.Migration
	mayHaveAliases := target != nil || IsMigrationSQLPath(norm) || resolved != norm || IsMigrationSQLPath(resolved)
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
			return "S2 hard_block [" + rule.Card.CardID + "]: " + rule.Card.Title + " (" + matched + ")"
		}
		// Non-blocking contract_Path: set ARMED ONLY (NEVER open_required!).
		UpsertRuleInstance(e.st, RuleInstanceUpsert{
			EntityType:       "L1_card",
			EntityID:         rule.Card.CardID,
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

func isHardContractRule(rule ContractPathRule) bool {
	return rule.Spec.ResponseMode == "hard_block" && rule.Card.SeverityHint == "block" &&
		(rule.Spec.TrackARuleID != "" || rule.Spec.PolicyRuleRef != "")
}

type contractTargetMatchInput struct {
	norm           string
	resolved       string
	target         *worktree.MigrationTarget
	mayHaveAliases bool
	rule           ContractPathRule
	hard           bool
}

func (e s2ContractEvaluator) matchRuleTarget(ctx context.Context, in contractTargetMatchInput) (string, *worktree.MigrationTarget) {
	matches := func(path string) bool {
		return slices.ContainsFunc(in.rule.Spec.PathGlobs, func(glob string) bool { return intent.MatchGlobPath(glob, path) })
	}
	matchesDirect := func(path string) bool {
		return (!in.hard || !IsMigrationSQLPath(path)) && matches(path)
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
		return IsMigrationSQLPath(path) && matches(path)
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

// ContractPathRule pairs an active L1 card with a contract_path trigger spec.
type ContractPathRule struct {
	Card tokenize.CardV2
	Spec tokenize.TriggerSpecV2
}

// CollectContractPathRules indexes all active contract_path trigger rules from cards.
func CollectContractPathRules(cards []tokenize.CardV2) []ContractPathRule {
	rules := make([]ContractPathRule, 0, len(cards))
	for _, card := range cards {
		rules = appendCardContractPathRules(rules, card)
	}
	return rules
}

func appendCardContractPathRules(rules []ContractPathRule, card tokenize.CardV2) []ContractPathRule {
	if card.Status != "active" || card.Activation == nil {
		return rules
	}
	for _, spec := range card.Activation.TriggerSpecs {
		if spec.Kind == "contract_path" {
			rules = append(rules, ContractPathRule{Card: card, Spec: spec})
		}
	}
	return rules
}

// IsMigrationSQLPath reports whether rel points to a SQL migration/schema file.
func IsMigrationSQLPath(rel string) bool {
	low := strings.ToLower(filepath.ToSlash(rel))
	return strings.HasSuffix(low, ".sql") && (strings.Contains(low, "migrations/") || strings.Contains(low, "migration/") || strings.Contains(low, "schema/"))
}
