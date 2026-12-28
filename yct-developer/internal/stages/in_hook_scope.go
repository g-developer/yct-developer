package stages

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

type pkgOverlay struct {
	absDir  string
	files   map[string][]byte // basename -> content
	deletes map[string]bool
}

func normalizeRelPath(absRoot, p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if filepath.IsAbs(p) && absRoot != "" {
		if r, err := filepath.Rel(absRoot, p); err == nil && !strings.HasPrefix(r, "..") {
			p = r
		} else {
			realRoot, err1 := filepath.EvalSymlinks(absRoot)
			realP, err2 := filepath.EvalSymlinks(p)
			if err1 == nil && err2 == nil {
				if r2, err3 := filepath.Rel(realRoot, realP); err3 == nil && !strings.HasPrefix(r2, "..") {
					p = r2
				}
			}
		}
	}
	return filepath.ToSlash(strings.TrimPrefix(filepath.Clean(p), "./"))
}

func validateHookInputs(absRoot string, opts HookOptions, pol policy.Policy, rep *GateReport) ([]FileMutation, bool) {
	if opts.PayloadError != "" {
		setCheck(rep, "hook_payload", "error", opts.PayloadError)
		appendIssue(rep, pol, Issue{
			RuleID: policy.RuleParseOrIOError, Stage: policy.StageInFlight,
			SeverityMode: SeverityForceBlock, File: normalizeRelPath(absRoot, opts.TargetFile), Message: opts.PayloadError,
		})
		return nil, false
	}
	mutations := opts.Mutations
	if len(mutations) == 0 && opts.TargetFile != "" {
		mutations = []FileMutation{{Op: MutationUpdate, TargetFile: opts.TargetFile, Content: opts.InlineContent, HasContent: opts.HasInline}}
	}
	for _, m := range mutations {
		if m.Error != "" {
			setCheck(rep, "hook_payload", "error", m.Error)
			appendIssue(rep, pol, Issue{
				RuleID: policy.RuleParseOrIOError, Stage: policy.StageInFlight,
				SeverityMode: SeverityForceBlock, File: normalizeRelPath(absRoot, m.TargetFile), Message: m.Error,
			})
			return nil, false
		}
	}
	return mutations, true
}

func collectHookTouchedPaths(absRoot string, mutations []FileMutation) []string {
	var touched []string
	for _, m := range mutations {
		if r := normalizeRelPath(absRoot, m.TargetFile); r != "" {
			touched = appendUniqueStr(touched, r)
		}
		if m.Op == MutationRename && m.MoveTo != "" {
			if r := normalizeRelPath(absRoot, m.MoveTo); r != "" {
				touched = appendUniqueStr(touched, r)
			}
		}
	}
	return touched
}

func appendUndeclaredRelPaths(paths []string, declared map[string]bool, extra []string) []string {
	for _, rel := range paths {
		if !strings.HasPrefix(rel, ".yct-dev/") && !declared[rel] {
			extra = appendUniqueStr(extra, rel)
		}
	}
	return extra
}

func computeHookPendingDrift(ctx context.Context, absRoot, sessionID string, touchedRelPaths []string, rep *GateReport) (PlanInput, []string) {
	if len(touchedRelPaths) == 0 {
		return PlanInput{}, nil
	}
	plan, hasPlan, planErr := LoadPlanSnapshotForSession(absRoot, "", sessionID)
	if planErr != nil {
		setCheck(rep, "plan_scope_drift", "warn", "unable to load pre-flight plan snapshot: "+planErr.Error())
		return PlanInput{}, nil
	}
	if !hasPlan || len(plan.TargetFiles) == 0 {
		return PlanInput{}, nil
	}
	declared := make(map[string]bool, len(plan.TargetFiles))
	for _, pf := range plan.TargetFiles {
		declared[normalizeRelPath(absRoot, pf)] = true
	}
	extra := appendUndeclaredRelPaths(touchedRelPaths, declared, nil)
	extra = appendUndeclaredRelPaths(gitDirtyRelPaths(ctx, absRoot), declared, extra)
	return plan, extra
}

func computeFinalDeletedMap(absRoot string, mutations []FileMutation) map[string]bool {
	finalDeleted := make(map[string]bool, len(mutations))
	for _, m := range mutations {
		tRel := normalizeRelPath(absRoot, m.TargetFile)
		if tRel == "" {
			continue
		}
		switch m.Op {
		case MutationDelete:
			finalDeleted[tRel] = true
		case MutationRename:
			finalDeleted[tRel] = true
			if m.MoveTo != "" {
				finalDeleted[normalizeRelPath(absRoot, m.MoveTo)] = false
			}
		case MutationAdd, MutationUpdate:
			finalDeleted[tRel] = false
		}
	}
	return finalDeleted
}

func buildOverlayGoMap(ov *pkgOverlay) map[string][]byte {
	currGoMap := make(map[string][]byte, len(ov.files)+len(ov.deletes))
	for delRel := range ov.deletes {
		currGoMap[delRel] = nil
	}
	for relPath, content := range ov.files {
		currGoMap[relPath] = content
	}
	return currGoMap
}

func collectInHookPkgSigBreaks(
	ctx context.Context,
	absRoot string,
	pkgRel string,
	ov *pkgOverlay,
	sigBreaks map[string]bool,
	emitHookUnique func(Issue),
) {
	currGoMap := buildOverlayGoMap(ov)
	for _, br := range analyzer.DetectPackageSignatureBreaks(ctx, absRoot, "HEAD", pkgRel, currGoMap) {
		sigBreaks[br.Symbol] = true
		sev := br.Severity
		if sev == "" {
			sev = policy.SeverityBlock
		}
		emitHookUnique(Issue{
			RuleID: policy.RuleExportSignatureBreak, Stage: policy.StageInFlight, Severity: sev,
			ReasonCode: br.ReasonCode, SeverityMode: SeverityPreserveExact, File: pkgRel, Symbol: br.Symbol,
			Message: formatSignatureBreakMessage("HEAD", pkgRel, br),
		})
	}
}
