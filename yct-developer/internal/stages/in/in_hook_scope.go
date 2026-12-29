package in

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/diff"
	"context"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)



func validateHookInputs(absRoot string, opts contracts.HookOptions, pol policy.Policy, rep *contracts.GateReport) ([]contracts.FileMutation, bool) {
	if opts.PayloadError != "" {
		contracts.SetCheck(rep, "hook_payload", "error", opts.PayloadError)
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID: policy.RuleParseOrIOError, Stage: policy.StageInFlight,
			SeverityMode: contracts.SeverityForceBlock, File: contracts.NormalizeRelPath(absRoot, opts.TargetFile), Message: opts.PayloadError,
		})
		return nil, false
	}
	mutations := opts.Mutations
	if len(mutations) == 0 && opts.TargetFile != "" {
		mutations = []contracts.FileMutation{{Op: contracts.MutationUpdate, TargetFile: opts.TargetFile, Content: opts.InlineContent, HasContent: opts.HasInline}}
	}
	for _, m := range mutations {
		if m.Error != "" {
			contracts.SetCheck(rep, "hook_payload", "error", m.Error)
			contracts.AppendIssue(rep, pol, contracts.Issue{
				RuleID: policy.RuleParseOrIOError, Stage: policy.StageInFlight,
				SeverityMode: contracts.SeverityForceBlock, File: contracts.NormalizeRelPath(absRoot, m.TargetFile), Message: m.Error,
			})
			return nil, false
		}
	}
	return mutations, true
}

func collectHookTouchedPaths(absRoot string, mutations []contracts.FileMutation) []string {
	var touched []string
	for _, m := range mutations {
		if r := contracts.NormalizeRelPath(absRoot, m.TargetFile); r != "" {
			touched = contracts.AppendUniqueStr(touched, r)
		}
		if m.Op == contracts.MutationRename && m.MoveTo != "" {
			if r := contracts.NormalizeRelPath(absRoot, m.MoveTo); r != "" {
				touched = contracts.AppendUniqueStr(touched, r)
			}
		}
	}
	return touched
}

func appendUndeclaredRelPaths(paths []string, declared map[string]bool, extra []string) []string {
	for _, rel := range paths {
		if !strings.HasPrefix(rel, ".yct-dev/") && !declared[rel] {
			extra = contracts.AppendUniqueStr(extra, rel)
		}
	}
	return extra
}

func computeHookPendingDrift(ctx context.Context, absRoot, sessionID string, touchedRelPaths []string, rep *contracts.GateReport) (contracts.PlanInput, []string) {
	if len(touchedRelPaths) == 0 {
		return contracts.PlanInput{}, nil
	}
	plan, hasPlan, planErr := contracts.LoadPlanSnapshotForSession(absRoot, "", sessionID)
	if planErr != nil {
		contracts.SetCheck(rep, "plan_scope_drift", "warn", "unable to load pre-flight plan snapshot: "+planErr.Error())
		return contracts.PlanInput{}, nil
	}
	if !hasPlan || len(plan.TargetFiles) == 0 {
		return contracts.PlanInput{}, nil
	}
	declared := make(map[string]bool, len(plan.TargetFiles))
	for _, pf := range plan.TargetFiles {
		declared[contracts.NormalizeRelPath(absRoot, pf)] = true
	}
	extra := appendUndeclaredRelPaths(touchedRelPaths, declared, nil)
	extra = appendUndeclaredRelPaths(diff.GitDirtyRelPaths(ctx, absRoot), declared, extra)
	return plan, extra
}


func buildOverlayGoMap(ov *contracts.PkgOverlay) map[string][]byte {
	currGoMap := make(map[string][]byte, len(ov.Files)+len(ov.Deletes))
	for delRel := range ov.Deletes {
		currGoMap[delRel] = nil
	}
	for relPath, content := range ov.Files {
		currGoMap[relPath] = content
	}
	return currGoMap
}

func collectInHookPkgSigBreaks(
	ctx context.Context,
	absRoot string,
	pkgRel string,
	ov *contracts.PkgOverlay,
	sigBreaks map[string]bool,
	emitHookUnique func(contracts.Issue),
) {
	currGoMap := buildOverlayGoMap(ov)
	for _, br := range analyzer.DetectPackageSignatureBreaks(ctx, absRoot, "HEAD", pkgRel, currGoMap) {
		sigBreaks[br.Symbol] = true
		sev := br.Severity
		if sev == "" {
			sev = policy.SeverityBlock
		}
		emitHookUnique(contracts.Issue{
			RuleID: policy.RuleExportSignatureBreak, Stage: policy.StageInFlight, Severity: sev,
			ReasonCode: br.ReasonCode, SeverityMode: contracts.SeverityPreserveExact, File: pkgRel, Symbol: br.Symbol,
			Message: contracts.FormatSignatureBreakMessage("HEAD", pkgRel, br),
		})
	}
}
