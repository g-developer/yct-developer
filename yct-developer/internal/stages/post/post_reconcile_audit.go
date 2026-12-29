package post

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/diff"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/audit"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func inspectDeletedPackages(r *postFlightRunner) {
	baseRef := r.env.opts.BaseRef
	if baseRef == "" {
		baseRef = "HEAD"
	}
	for _, d := range r.scope.cw.DeletedFiles {
		if !strings.HasSuffix(d, ".go") || strings.HasSuffix(d, "_test.go") {
			continue
		}
		dir := filepath.ToSlash(filepath.Dir(d))
		if contracts.DirExists(r.env.absRoot, dir) {
			r.scope.changedPkgRelSet[dir] = true
			continue
		}
		if r.scope.cw.IsGitRepo {
			for _, br := range analyzer.DetectPackageSignatureBreaks(r.env.ctx, r.env.absRoot, baseRef, dir, map[string][]byte{}) {
				emitPostSigBreak(r.emitUnique, baseRef, dir, d, br)
			}
		}
	}
}

func emitAntiBypassAudits(r *postFlightRunner, rel string, cls analyzer.FileClassification) {
	if cls.ThirdPartyPatched {
		r.env.rep.FileAudit.ThirdPartyPatchedCount++
		r.env.rep.FileAudit.PatchedThirdPartyFiles = contracts.AppendUniqueStr(r.env.rep.FileAudit.PatchedThirdPartyFiles, rel)
		r.emitUnique(contracts.Issue{
			RuleID: "third_party_patched", Stage: policy.StagePostFlight, Severity: policy.SeverityAuditRequired,
			ReasonCode: "third_party_patched", SeverityMode: contracts.SeverityPreserveExact, Scope: "diff", File: rel,
			Message: "modified existing vendored/third-party file " + rel + " (provenance=" + string(cls.Provenance) + "); explicit audit review required",
		})
	}
	if cls.GeneratedHeaderIntroduced {
		r.env.rep.FileAudit.GeneratedHeaderCount++
		r.emitUnique(contracts.Issue{
			RuleID: "generated_header_introduced", Stage: policy.StagePostFlight, Severity: policy.SeverityAuditRequired,
			ReasonCode: "generated_header_introduced", SeverityMode: contracts.SeverityPreserveExact, Scope: "diff", File: rel, Line: 1,
			Message: "diff newly introduced generated-code header in " + rel + "; verify genuine codegen origin rather than gate bypass",
		})
	}
	if cls.WaiverIntroduced {
		r.env.rep.FileAudit.WaiverIntroducedCount += len(cls.WaiverLines)
		firstLine := 0
		if len(cls.WaiverLines) > 0 {
			firstLine = cls.WaiverLines[0]
		}
		r.emitUnique(contracts.Issue{
			RuleID: "waiver_introduced", Stage: policy.StagePostFlight, Severity: policy.SeverityAuditRequired,
			ReasonCode: "waiver_introduced", SeverityMode: contracts.SeverityPreserveExact, Scope: "diff", File: rel, Line: firstLine,
			Message: fmt.Sprintf("diff newly introduced %d inline waiver(s) in %s (%s); explicit audit review required", len(cls.WaiverLines), rel, strings.Join(cls.WaiverRules, ", ")),
		})
	}
}

func loadBaseSrcForDiff(r *postFlightRunner, rel, baseRefForDiff string, compareComplexity bool) ([]byte, bool) {
	if !r.scope.cw.IsGitRepo || (r.env.opts.AuditAll && !r.isAuditBaselineRepoMode() && !compareComplexity) || r.scope.cw.UntrackedFiles[rel] {
		return nil, false
	}
	oldPath := rel
	if prev, ok := r.scope.cw.RenamedFrom[rel]; ok && prev != "" {
		oldPath = prev
	}
	return diff.GitShowFileBytes(r.env.ctx, r.env.absRoot, baseRefForDiff, oldPath)
}

func classifyAndReadAuditFile(r *postFlightRunner, rel, fullPath string, isGo bool, baseRefForDiff string) ([]byte, []byte, analyzer.FileClassification, bool, bool) {
	src, readErr := os.ReadFile(fullPath)
	if readErr != nil {
		if r.isAuditBaselineRepoMode() && !r.scope.changedSet[rel] {
			r.emitUnique(contracts.Issue{
				RuleID: policy.RuleParseOrIOError, Stage: policy.StagePostFlight, Severity: policy.SeverityAdvisory,
				Scope: "baseline", File: rel, Message: "[baseline] failed to read file " + rel + ": " + readErr.Error(),
				Waived: true, WaiveNote: "pre-existing repo baseline read error",
			})
			return nil, nil, analyzer.FileClassification{}, false, false
		}
		r.audit.parseFailures++
		r.emitUnique(contracts.Issue{RuleID: policy.RuleParseOrIOError, Stage: policy.StagePostFlight, File: rel, Message: "failed to read file " + rel + ": " + readErr.Error()})
		return nil, nil, analyzer.FileClassification{}, false, false
	}
	_, renamed := r.scope.cw.RenamedFrom[rel]
	compareComplexity := isGo && !renamed && r.scope.cw.GitError == "" && (!r.env.opts.AuditAll || r.env.opts.BaseRef != "" || (r.isAuditBaselineRepoMode() && r.scope.changedSet[rel]))
	baseSrc, isExistingModified := loadBaseSrcForDiff(r, rel, baseRefForDiff, compareComplexity)
	var cls analyzer.FileClassification
	if (!r.env.opts.AuditAll || (r.isAuditBaselineRepoMode() && r.scope.changedSet[rel])) && r.scope.cw.IsGitRepo {
		cls = r.env.clf.ClassifyDiffFile(rel, src, baseSrc, isExistingModified)
	} else {
		cls = r.env.clf.ClassifyFile(rel, src)
	}
	return src, baseSrc, cls, compareComplexity, true
}

func recordGoQueryHints(r *postFlightRunner, fa analyzer.FileAnalysis) {
	for _, t := range fa.Tags {
		r.query.tagSet[t] = struct{}{}
	}
	for _, fn := range fa.Functions {
		if len(r.query.queryFuncs) < 24 {
			r.query.queryFuncs = contracts.AppendUniqueStr(r.query.queryFuncs, fn)
		}
	}
	for _, imp := range fa.Imports {
		if len(r.query.queryImports) < 16 {
			r.query.queryImports = contracts.AppendUniqueStr(r.query.queryImports, filepath.Base(imp))
		}
	}
}

func recordGoAuditMetadata(r *postFlightRunner, rel, fullPath string, fa analyzer.FileAnalysis) {
	if !fa.IsTest {
		r.audit.auditedPkgDirs[filepath.Dir(fullPath)] = true
		if r.scope.changedSet[rel] || !r.env.opts.AuditAll {
			r.scope.changedPkgRelSet[filepath.ToSlash(filepath.Dir(rel))] = true
		}
		if r.scope.changedSet[rel] && contracts.ContainsStringInList(fa.Imports, "net/http") && hasHTTPServerRegistration(fa.CalledSymbols) {
			r.audit.touchesWebOrHTTP = true
		}
	}
	recordGoQueryHints(r, fa)
	if fa.HasConcurrency {
		r.scope.concurrentPkgSet[pkgDirFromRel(rel)] = true
	}
}

type goWorkspaceAuditInput struct {
	rel               string
	fullPath          string
	src               []byte
	baseSrc           []byte
	cls               analyzer.FileClassification
	classPolicy       contracts.StageFileClassPolicy
	compareComplexity bool
	txResolver        *analyzer.TxPackageResolver
}

func auditGoWorkspaceFile(r *postFlightRunner, in goWorkspaceAuditInput) {
	fa, parseErr := analyzer.AnalyzeGoFileWithResolver(r.env.absRoot, in.fullPath, in.src, r.env.pol.Runtime, in.cls, in.txResolver)
	if parseErr != nil {
		if r.isAuditBaselineRepoMode() && !r.scope.changedSet[in.rel] {
			r.emitUnique(contracts.Issue{
				RuleID: policy.RuleParseOrIOError, Stage: policy.StagePostFlight, Severity: policy.SeverityAdvisory,
				Scope: "baseline", File: in.rel, Message: "[baseline] Go syntax/parse error in " + in.rel + ": " + parseErr.Error(),
				Waived: true, WaiveNote: "pre-existing repo baseline parse error",
			})
			return
		}
		r.audit.parseFailures++
		r.emitUnique(contracts.Issue{RuleID: policy.RuleParseOrIOError, Stage: policy.StagePostFlight, File: in.rel, Message: "Go syntax/parse error in " + in.rel + ": " + parseErr.Error()})
		return
	}
	if in.classPolicy.Has(contracts.ClassFlagSkipHeuristics) {
		r.audit.skipHeuristicsFiles[in.rel] = true
		if r.scope.changedSet[in.rel] || !r.env.opts.AuditAll {
			r.scope.changedPkgRelSet[filepath.ToSlash(filepath.Dir(in.rel))] = true
		}
		for _, imp := range fa.Imports {
			if len(r.query.queryImports) < 16 {
				r.query.queryImports = contracts.AppendUniqueStr(r.query.queryImports, filepath.Base(imp))
			}
		}
		return
	}
	recordGoAuditMetadata(r, in.rel, in.fullPath, fa)
	if in.classPolicy.Has(contracts.ClassFlagCountAudited) {
		r.audit.auditedCodeFiles++
	}
	scopeMode := diff.ResolveDiffScopeMode(r.env.opts, r.scope.cw.IsGitRepo)
	bf := diff.NewFileDiffBaselineFilter(diff.FileDiffBaselineFilterInput{
		ScopeMode: scopeMode, IsGo: true,
		AbsRoot: r.env.absRoot, FullPath: in.fullPath, RelPath: in.rel,
		Src: in.src, BaseSrc: in.baseSrc, Rt: r.env.pol.Runtime, Clf: r.env.clf, FileHunkLines: r.scope.diffLines[in.rel],
	})
	emitPostFileAnalysisFindings(postFileFindingsInput{
		fa: fa, bf: bf, absRoot: r.env.absRoot, fullPath: in.fullPath, rel: in.rel,
		scopeMode: scopeMode, forceBaseline: r.isAuditBaselineRepoMode() && !r.scope.changedSet[in.rel],
		compareComplexity: in.compareComplexity,
		changedSet:        r.scope.changedSet, diffLines: r.scope.diffLines,
		pendingFileMethodSRP: r.audit.pendingFileMethodSRP, emitUnique: r.emitUnique,
	})
}

func auditNonGoWorkspaceFile(r *postFlightRunner, in goWorkspaceAuditInput) {
	fa, parseErr := analyzer.AnalyzeNonGoFileWithClassification(in.fullPath, in.src, in.cls)
	if parseErr != nil {
		if r.isAuditBaselineRepoMode() && !r.scope.changedSet[in.rel] {
			r.emitUnique(contracts.Issue{
				RuleID: policy.RuleParseOrIOError, Stage: policy.StagePostFlight, Severity: policy.SeverityAdvisory,
				Scope: "baseline", File: in.rel, Message: "[baseline] failed to inspect " + in.rel + ": " + parseErr.Error(),
				Waived: true, WaiveNote: "pre-existing repo baseline parse error",
			})
			return
		}
		r.audit.parseFailures++
		r.emitUnique(contracts.Issue{RuleID: policy.RuleParseOrIOError, Stage: policy.StagePostFlight, File: in.rel, Message: "failed to inspect " + in.rel + ": " + parseErr.Error()})
		return
	}
	if in.classPolicy.Has(contracts.ClassFlagCountAudited) {
		r.audit.auditedCodeFiles++
	}
	for _, t := range fa.Tags {
		r.query.tagSet[t] = struct{}{}
	}
	forceBaseline := r.isAuditBaselineRepoMode() && !r.scope.changedSet[in.rel]
	bf := diff.NewFileDiffBaselineFilter(diff.FileDiffBaselineFilterInput{
		ScopeMode: diff.ResolveDiffScopeMode(r.env.opts, r.scope.cw.IsGitRepo), IsGo: false,
		AbsRoot: r.env.absRoot, FullPath: in.fullPath, RelPath: in.rel,
		Src: in.src, BaseSrc: in.baseSrc, Rt: r.env.pol.Runtime, Clf: r.env.clf, FileHunkLines: r.scope.diffLines[in.rel],
	})
	for _, f := range fa.Findings {
		if forceBaseline || bf.IsBaseline(f) {
			r.emitUnique(contracts.Issue{
				RuleID: f.RuleID, Stage: policy.StagePostFlight, Severity: policy.SeverityAdvisory,
				Confidence: f.Confidence, Scope: "baseline", File: in.rel, Line: f.Line, Symbol: f.Symbol,
				Message: "[baseline] " + f.Message, Waived: true, WaiveNote: "pre-existing finding outside changed git hunks",
			})
			continue
		}
		r.emitUnique(contracts.Issue{
			RuleID: f.RuleID, Stage: policy.StagePostFlight, Confidence: f.Confidence, Scope: "diff",
			File: in.rel, Line: f.Line, Symbol: f.Symbol, Message: f.Message, Waived: f.Waived, WaiveNote: f.WaiveNote,
		})
	}
}

func auditSingleWorkspaceFile(r *postFlightRunner, rel, baseRefForDiff string, txResolver *analyzer.TxPackageResolver) {
	isGo := strings.HasSuffix(rel, ".go")
	isMulti := !isGo && analyzer.IsSupportedMultiLang(rel)
	if !isGo && !isMulti {
		return
	}
	fullPath := filepath.Join(r.env.absRoot, rel)
	src, baseSrc, cls, compareComplexity, ok := classifyAndReadAuditFile(r, rel, fullPath, isGo, baseRefForDiff)
	if !ok {
		return
	}
	r.audit.fileClassMap[rel] = cls
	classPolicy := contracts.LookupStageFileClassPolicy(cls.Classification)
	if classPolicy.Has(contracts.ClassFlagRecordSkipped) {
		contracts.RecordSkippedFile(r.env.rep, cls)
	}
	if (!r.env.opts.AuditAll || (r.isAuditBaselineRepoMode() && r.scope.changedSet[rel])) && r.scope.cw.IsGitRepo {
		emitAntiBypassAudits(r, rel, cls)
	}
	if classPolicy.Has(contracts.ClassFlagSkipAll) {
		r.audit.skipHeuristicsFiles[rel] = true
		return
	}
	if isGo {
		auditGoWorkspaceFile(r, goWorkspaceAuditInput{
			rel: rel, fullPath: fullPath, src: src, baseSrc: baseSrc,
			cls: cls, classPolicy: classPolicy, compareComplexity: compareComplexity, txResolver: txResolver,
		})
		return
	}
	auditNonGoWorkspaceFile(r, goWorkspaceAuditInput{
		rel: rel, fullPath: fullPath, src: src, baseSrc: baseSrc,
		cls: cls, classPolicy: classPolicy,
	})
}

func admittedWholeDiffFiles(cw analyzer.ChangedWorkspace, diffLines map[string]map[int]bool) map[string]bool {
	out := make(map[string]bool, len(cw.UntrackedFiles)+len(cw.RenamedFrom))
	for rel, ok := range cw.UntrackedFiles {
		if ok {
			out[rel] = true
		}
	}
	// Renaming *_test.go -> *.go promotes previously excluded test code into production builds.
	for newRel, oldRel := range cw.RenamedFrom {
		if strings.HasSuffix(oldRel, "_test.go") && !strings.HasSuffix(newRel, "_test.go") {
			out[newRel] = true
			if diffLines != nil {
				if diffLines[newRel] == nil {
					diffLines[newRel] = map[int]bool{}
				}
				diffLines[newRel][0] = true
			}
		}
	}
	return out
}

func auditWorkspaceFiles(r *postFlightRunner) {
	r.scope.changedSet = make(map[string]bool, len(r.scope.cw.ChangedFiles))
	for _, cf := range r.scope.cw.ChangedFiles {
		r.scope.changedSet[cf] = true
		if strings.HasSuffix(strings.ToLower(cf), ".sql") {
			r.scope.changedSQLFiles = append(r.scope.changedSQLFiles, cf)
		}
		if isWebOrHTTPFilePath(cf) {
			r.audit.touchesWebOrHTTP = true
		}
	}
	gitScoped := !r.env.opts.AuditAll && r.scope.cw.IsGitRepo && len(r.scope.cw.ChangedFiles) > 0
	collectDiff := (!r.env.opts.AuditAll || r.env.opts.FailOnNewOnly) && r.scope.cw.IsGitRepo && len(r.scope.cw.ChangedFiles) > 0
	d := audit.PostHighOrderDiff{Untracked: r.scope.cw.UntrackedFiles, RenamedFrom: r.scope.cw.RenamedFrom, GitScoped: gitScoped}
	if collectDiff {
		d.Lines, d.DeletedAfter, d.Err = analyzer.CollectDiffLineChanges(r.env.ctx, r.env.absRoot, r.scope.cw.BaseCommit)
		r.scope.diffLines = d.Lines
	}
	admittedWhole := admittedWholeDiffFiles(r.scope.cw, r.scope.diffLines)
	d.Untracked = admittedWhole
	audit.RunPostHighOrderWithScope(r.env.ctx, audit.PostHighOrderScopeInput{
		Rep: r.env.rep, Pol: r.env.pol, Opts: r.env.opts, Changed: r.scope.cw.ChangedFiles,
		ChangedSet: r.scope.changedSet, IsGitRepo: r.scope.cw.IsGitRepo,
		Untracked: admittedWhole, DiffLines: r.scope.diffLines, Diff: d, Classifier: r.env.clf,
	})
	inspectDeletedPackages(r)

	baseRefForDiff := r.env.opts.BaseRef
	if baseRefForDiff == "" {
		baseRefForDiff = "HEAD"
	}
	txResolver := analyzer.NewTxPackageResolver(analyzer.NewDiskGoSourceReader(r.env.absRoot, nil, nil), "")
	for _, rel := range r.scope.auditFiles {
		auditSingleWorkspaceFile(r, rel, baseRefForDiff, txResolver)
	}
	auditChangedGoDependentTxCallers(r, baseRefForDiff, txResolver)
}

func auditChangedGoDependentTxCallers(r *postFlightRunner, baseRefForDiff string, txResolver *analyzer.TxPackageResolver) {
	if r.env.opts.AuditAll || !r.scope.cw.IsGitRepo || len(r.scope.cw.ChangedGoFiles) == 0 {
		return
	}
	baseDirty := make(map[string]bool, len(r.scope.cw.ChangedFiles)+len(r.scope.cw.DeletedFiles)+len(r.scope.cw.RenamedFrom))
	for _, cf := range r.scope.cw.ChangedFiles {
		baseDirty[cf] = true
	}
	for _, df := range r.scope.cw.DeletedFiles {
		baseDirty[df] = true
	}
	for newP, oldP := range r.scope.cw.RenamedFrom {
		baseDirty[newP] = true
		baseDirty[oldP] = true
	}
	audit.AuditDependentTxCallers(audit.DependentTxAuditInput{
		Ctx: r.env.ctx, AbsRoot: r.env.absRoot, Pol: r.env.pol, Clf: r.env.clf,
		ChangedGoFiles: r.scope.cw.ChangedGoFiles, BaseRef: baseRefForDiff,
		BaseDirty: baseDirty, CurrResolver: txResolver,
		EmitFinding: func(depRel string, f analyzer.Finding) {
			r.emitUnique(contracts.Issue{
				RuleID: f.RuleID, Stage: policy.StagePostFlight, Confidence: f.Confidence, Scope: "diff",
				File: depRel, Line: f.Line, Symbol: f.Symbol, Message: f.Message,
			})
		},
	})
}
