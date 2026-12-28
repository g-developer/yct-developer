package stages

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

type dependentTxAuditInput struct {
	ctx            context.Context
	absRoot        string
	pol            policy.Policy
	clf            *analyzer.RepoFileClassifier
	changedGoFiles []string
	baseRef        string
	baseDirty      map[string]bool
	overlay        map[string][]byte
	deletes        map[string]bool
	currResolver   *analyzer.TxPackageResolver
	emitFinding    func(rel string, f analyzer.Finding)
}

func auditDependentTxCallers(in dependentTxAuditInput) {
	if len(in.changedGoFiles) == 0 || in.absRoot == "" {
		return
	}
	allGo := collectDependentAuditGoFiles(in)
	currReader := analyzer.NewDiskGoSourceReader(in.absRoot, in.overlay, in.deletes)
	depFiles := analyzer.FindDependentGoFiles(currReader, allGo, in.changedGoFiles, in.changedGoFiles[0])
	if len(depFiles) == 0 {
		return
	}
	if in.currResolver == nil {
		in.currResolver = analyzer.NewTxPackageResolver(currReader, in.changedGoFiles[0])
	}
	getBaseResolver := makeLazyBaseTxResolver(in, allGo)
	for _, depRel := range depFiles {
		auditSingleDependentTxFile(in, currReader, getBaseResolver, depRel)
	}
}

func collectDependentAuditGoFiles(in dependentTxAuditInput) []string {
	var allGo []string
	for _, f := range collectAllRepoFiles(in.absRoot, in.clf) {
		if isNonTestGoFile(f) {
			allGo = append(allGo, f)
		}
	}
	for rel := range in.overlay {
		if isNonTestGoFile(rel) && !containsStringInList(allGo, rel) {
			allGo = append(allGo, rel)
		}
	}
	return allGo
}

func isNonTestGoFile(rel string) bool {
	return strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go")
}

func makeLazyBaseTxResolver(in dependentTxAuditInput, allGo []string) func() *analyzer.TxPackageResolver {
	var (
		baseResolver     *analyzer.TxPackageResolver
		baseResolverInit bool
	)
	return func() *analyzer.TxPackageResolver {
		if !baseResolverInit {
			baseResolver = newGitBaseTxResolver(in, allGo)
			baseResolverInit = true
		}
		return baseResolver
	}
}

type cachedBaseRead struct {
	data []byte
	err  error
}

func buildBaseDirtySet(in dependentTxAuditInput) map[string]bool {
	dirty := make(map[string]bool, len(in.baseDirty)+len(in.changedGoFiles)+len(in.overlay)+len(in.deletes))
	for k, v := range in.baseDirty {
		if v {
			dirty[k] = true
		}
	}
	if in.baseDirty == nil {
		for _, p := range gitDirtyRelPaths(in.ctx, in.absRoot) {
			dirty[p] = true
		}
	}
	for _, gf := range in.changedGoFiles {
		dirty[gf] = true
	}
	for k := range in.overlay {
		dirty[k] = true
	}
	for k, v := range in.deletes {
		if v {
			dirty[k] = true
		}
	}
	return dirty
}

func newGitBaseTxResolver(in dependentTxAuditInput, allGo []string) *analyzer.TxPackageResolver {
	baseRef := in.baseRef
	if baseRef == "" {
		baseRef = "HEAD"
	}
	dirty := buildBaseDirtySet(in)
	cache := make(map[string]cachedBaseRead)
	treeReader := analyzer.NewTreeGoSourceReader(allGo, func(rel string) ([]byte, error) {
		if hit, ok := cache[rel]; ok {
			return hit.data, hit.err
		}
		var (
			raw []byte
			err error
		)
		if !dirty[rel] {
			raw, err = os.ReadFile(filepath.Join(in.absRoot, filepath.FromSlash(rel)))
		} else {
			if b, ok := gitShowFileBytes(in.ctx, in.absRoot, baseRef, rel); ok {
				raw = b
			} else {
				err = os.ErrNotExist
			}
		}
		cache[rel] = cachedBaseRead{data: raw, err: err}
		return raw, err
	})
	return analyzer.NewTxPackageResolver(treeReader, in.changedGoFiles[0])
}

func auditSingleDependentTxFile(
	in dependentTxAuditInput,
	currReader analyzer.GoSourceReader,
	getBaseResolver func() *analyzer.TxPackageResolver,
	depRel string,
) {
	src, err := currReader.ReadFile(depRel)
	if err != nil {
		return
	}
	cls := in.clf.ClassifyFile(depRel, src)
	if cls.Classification != analyzer.FileClassFirstParty {
		return
	}
	fullPath := filepath.Join(in.absRoot, filepath.FromSlash(depRel))
	currFA, err := analyzer.AnalyzeGoFileTxRollbackOnly(fullPath, src, cls, in.currResolver)
	if err != nil {
		return
	}
	var activeTxFindings []analyzer.Finding
	for _, f := range currFA.Findings {
		if isTxRollbackRule(f.RuleID) && !f.Waived {
			activeTxFindings = append(activeTxFindings, f)
		}
	}
	if len(activeTxFindings) == 0 {
		return
	}
	baseKeys := collectBaseTxFindingKeys(in, fullPath, depRel, getBaseResolver())
	for _, f := range activeTxFindings {
		if baseKeys[txFindingKey(f)] {
			continue
		}
		in.emitFinding(depRel, f)
	}
}

func collectBaseTxFindingKeys(
	in dependentTxAuditInput,
	fullPath, depRel string,
	baseResolver *analyzer.TxPackageResolver,
) map[string]bool {
	keys := make(map[string]bool)
	if baseResolver == nil {
		return keys
	}
	baseRef := in.baseRef
	if baseRef == "" {
		baseRef = "HEAD"
	}
	baseSrc, ok := gitShowFileBytes(in.ctx, in.absRoot, baseRef, depRel)
	if !ok {
		return keys
	}
	baseCls := in.clf.ClassifyFile(depRel, baseSrc)
	baseFA, err := analyzer.AnalyzeGoFileTxRollbackOnly(fullPath, baseSrc, baseCls, baseResolver)
	if err != nil {
		return keys
	}
	for _, f := range baseFA.Findings {
		if isTxRollbackRule(f.RuleID) {
			keys[txFindingKey(f)] = true
		}
	}
	return keys
}

func isTxRollbackRule(ruleID string) bool {
	return ruleID == policy.RuleSQLTxMissingRollback || ruleID == policy.RuleRollbackContextRisk
}

func txFindingKey(f analyzer.Finding) string {
	return f.RuleID + "|" + f.Symbol
}

func collectInFlightOverlayFiles(absRoot string, mutations []FileMutation) map[string][]byte {
	out := make(map[string][]byte)
	for _, mut := range mutations {
		if mut.Op == MutationDelete || !mut.HasContent {
			continue
		}
		target := mut.TargetFile
		if mut.Op == MutationRename && mut.MoveTo != "" {
			target = mut.MoveTo
		}
		rel := normalizeRelPath(absRoot, target)
		if rel != "" && strings.HasSuffix(rel, ".go") {
			out[rel] = mut.Content
		}
	}
	return out
}

type inFlightStateInitInput struct {
	ctx             context.Context
	absRoot         string
	pol             policy.Policy
	opts            HookOptions
	ca              CodeIntelClient
	rep             *GateReport
	mutations       []FileMutation
	touchedRelPaths []string
}

func newInFlightRunState(in inFlightStateInitInput) *inFlightRunState {
	queryTokens := make([]string, 0, len(in.touchedRelPaths))
	for _, rp := range in.touchedRelPaths {
		queryTokens = appendUniqueStr(queryTokens, filepath.Base(rp))
	}
	overlayFiles := collectInFlightOverlayFiles(in.absRoot, in.mutations)
	deletes := computeFinalDeletedMap(in.absRoot, in.mutations)
	return &inFlightRunState{
		env: inFlightEnv{
			ctx: in.ctx, absRoot: in.absRoot, pol: in.pol, opts: in.opts, ca: in.ca, rep: in.rep,
			clf: analyzer.NewRepoFileClassifier(in.absRoot, in.pol.Runtime),
		},
		muts: inFlightMutations{
			pkgOverlays:  make(map[string]*pkgOverlay),
			finalDeleted: deletes,
			emittedKeys:  make(map[string]bool),
			isPostTool:   strings.EqualFold(in.opts.HookEvent, "PostToolUse") || strings.EqualFold(in.opts.HookEvent, "AfterTool"),
			overlayFiles: overlayFiles,
			txResolver:   analyzer.NewTxPackageResolver(analyzer.NewDiskGoSourceReader(in.absRoot, overlayFiles, deletes), ""),
		},
		ast: inFlightASTMetrics{queryTokens: queryTokens},
	}
}

func runInFlightDependentTxAudit(ctx context.Context, st *inFlightRunState) {
	auditDependentTxCallers(dependentTxAuditInput{
		ctx: ctx, absRoot: st.env.absRoot, pol: st.env.pol, clf: st.env.clf,
		changedGoFiles: st.muts.mutatedGoFiles, baseRef: "HEAD",
		overlay: st.muts.overlayFiles, deletes: st.muts.finalDeleted, currResolver: st.muts.txResolver,
		emitFinding: func(depRel string, f analyzer.Finding) {
			st.emitUnique(Issue{
				RuleID: f.RuleID, Stage: policy.StageInFlight, Confidence: f.Confidence, Scope: "diff",
				File: depRel, Line: f.Line, Symbol: f.Symbol, Message: f.Message,
			})
		},
	})
}
