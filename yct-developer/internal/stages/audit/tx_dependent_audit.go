package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/diff"
)

// DependentTxAuditInput configures cross-file dependent transaction-caller auditing.
type DependentTxAuditInput struct {
	Ctx            context.Context
	AbsRoot        string
	Pol            policy.Policy
	Clf            *analyzer.RepoFileClassifier
	ChangedGoFiles []string
	BaseRef        string
	BaseDirty      map[string]bool
	Overlay        map[string][]byte
	Deletes        map[string]bool
	CurrResolver   *analyzer.TxPackageResolver
	EmitFinding    func(rel string, f analyzer.Finding)
}

// AuditDependentTxCallers inspects Go files importing modified packages for newly introduced transaction rollback omissions.
func AuditDependentTxCallers(in DependentTxAuditInput) {
	if len(in.ChangedGoFiles) == 0 || in.AbsRoot == "" {
		return
	}
	allGo := collectDependentAuditGoFiles(in)
	currReader := analyzer.NewDiskGoSourceReader(in.AbsRoot, in.Overlay, in.Deletes)
	depFiles := analyzer.FindDependentGoFiles(currReader, allGo, in.ChangedGoFiles, in.changedFirstGo())
	if len(depFiles) == 0 {
		return
	}
	if in.CurrResolver == nil {
		in.CurrResolver = analyzer.NewTxPackageResolver(currReader, in.ChangedGoFiles[0])
	}
	getBaseResolver := makeLazyBaseTxResolver(in, allGo)
	for _, depRel := range depFiles {
		auditSingleDependentTxFile(in, currReader, getBaseResolver, depRel)
	}
}

func (in DependentTxAuditInput) changedFirstGo() string {
	return in.ChangedGoFiles[0]
}

func collectDependentAuditGoFiles(in DependentTxAuditInput) []string {
	var allGo []string
	for _, f := range contracts.CollectAllRepoFiles(in.AbsRoot, in.Clf) {
		if isNonTestGoFile(f) {
			allGo = append(allGo, f)
		}
	}
	for rel := range in.Overlay {
		if isNonTestGoFile(rel) && !contracts.ContainsStringInList(allGo, rel) {
			allGo = append(allGo, rel)
		}
	}
	return allGo
}

func isNonTestGoFile(rel string) bool {
	return strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go")
}

func makeLazyBaseTxResolver(in DependentTxAuditInput, allGo []string) func() *analyzer.TxPackageResolver {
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

func buildBaseDirtySet(in DependentTxAuditInput) map[string]bool {
	dirty := make(map[string]bool, len(in.BaseDirty)+len(in.ChangedGoFiles)+len(in.Overlay)+len(in.Deletes))
	for k, v := range in.BaseDirty {
		if v {
			dirty[k] = true
		}
	}
	if in.BaseDirty == nil {
		for _, p := range diff.GitDirtyRelPaths(in.Ctx, in.AbsRoot) {
			dirty[p] = true
		}
	}
	for _, gf := range in.ChangedGoFiles {
		dirty[gf] = true
	}
	for k := range in.Overlay {
		dirty[k] = true
	}
	for k, v := range in.Deletes {
		if v {
			dirty[k] = true
		}
	}
	return dirty
}

func newGitBaseTxResolver(in DependentTxAuditInput, allGo []string) *analyzer.TxPackageResolver {
	baseRef := in.BaseRef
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
			raw, err = os.ReadFile(filepath.Join(in.AbsRoot, filepath.FromSlash(rel)))
		} else {
			if b, ok := diff.GitShowFileBytes(in.Ctx, in.AbsRoot, baseRef, rel); ok {
				raw = b
			} else {
				err = os.ErrNotExist
			}
		}
		cache[rel] = cachedBaseRead{data: raw, err: err}
		return raw, err
	})
	return analyzer.NewTxPackageResolver(treeReader, in.ChangedGoFiles[0])
}

func auditSingleDependentTxFile(
	in DependentTxAuditInput,
	currReader analyzer.GoSourceReader,
	getBaseResolver func() *analyzer.TxPackageResolver,
	depRel string,
) {
	src, err := currReader.ReadFile(depRel)
	if err != nil {
		return
	}
	cls := in.Clf.ClassifyFile(depRel, src)
	if cls.Classification != analyzer.FileClassFirstParty {
		return
	}
	fullPath := filepath.Join(in.AbsRoot, filepath.FromSlash(depRel))
	currFA, err := analyzer.AnalyzeGoFileTxRollbackOnly(fullPath, src, cls, in.CurrResolver)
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
		in.EmitFinding(depRel, f)
	}
}

func collectBaseTxFindingKeys(
	in DependentTxAuditInput,
	fullPath, depRel string,
	baseResolver *analyzer.TxPackageResolver,
) map[string]bool {
	keys := make(map[string]bool)
	if baseResolver == nil {
		return keys
	}
	baseRef := in.BaseRef
	if baseRef == "" {
		baseRef = "HEAD"
	}
	baseSrc, ok := diff.GitShowFileBytes(in.Ctx, in.AbsRoot, baseRef, depRel)
	if !ok {
		return keys
	}
	baseCls := in.Clf.ClassifyFile(depRel, baseSrc)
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

// InFlightStateInitInput parameterizes NewInFlightRunState.
type InFlightStateInitInput struct {
	Ctx             context.Context
	AbsRoot         string
	Pol             policy.Policy
	Opts            contracts.HookOptions
	CA              contracts.CodeIntelClient
	Rep             *contracts.GateReport
	Mutations       []contracts.FileMutation
	TouchedRelPaths []string
}

// NewInFlightRunState initializes shared In-Flight state and transaction overlays.
func NewInFlightRunState(in InFlightStateInitInput) *contracts.InFlightRunState {
	queryTokens := make([]string, 0, len(in.TouchedRelPaths))
	for _, rp := range in.TouchedRelPaths {
		queryTokens = contracts.AppendUniqueStr(queryTokens, filepath.Base(rp))
	}
	overlayFiles := contracts.CollectInFlightOverlayFiles(in.AbsRoot, in.Mutations)
	deletes := contracts.ComputeFinalDeletedMap(in.AbsRoot, in.Mutations)
	return &contracts.InFlightRunState{
		Env: contracts.InFlightEnv{
			Ctx: in.Ctx, AbsRoot: in.AbsRoot, Pol: in.Pol, Opts: in.Opts, CA: in.CA, Rep: in.Rep,
			Clf: analyzer.NewRepoFileClassifier(in.AbsRoot, in.Pol.Runtime),
		},
		Muts: contracts.InFlightMutations{
			PkgOverlays:  make(map[string]*contracts.PkgOverlay),
			FinalDeleted: deletes,
			EmittedKeys:  make(map[string]bool),
			IsPostTool:   strings.EqualFold(in.Opts.HookEvent, "PostToolUse") || strings.EqualFold(in.Opts.HookEvent, "AfterTool"),
			OverlayFiles: overlayFiles,
			TxResolver:   analyzer.NewTxPackageResolver(analyzer.NewDiskGoSourceReader(in.AbsRoot, overlayFiles, deletes), ""),
		},
		Ast: contracts.InFlightASTMetrics{QueryTokens: queryTokens},
	}
}

// RunInFlightDependentTxAudit audits Go callers affected by in-flight mutations.
func RunInFlightDependentTxAudit(ctx context.Context, st *contracts.InFlightRunState) {
	AuditDependentTxCallers(DependentTxAuditInput{
		Ctx: ctx, AbsRoot: st.Env.AbsRoot, Pol: st.Env.Pol, Clf: st.Env.Clf,
		ChangedGoFiles: st.Muts.MutatedGoFiles, BaseRef: "HEAD",
		Overlay: st.Muts.OverlayFiles, Deletes: st.Muts.FinalDeleted, CurrResolver: st.Muts.TxResolver,
		EmitFinding: func(depRel string, f analyzer.Finding) {
			st.EmitUnique(contracts.Issue{
				RuleID: f.RuleID, Stage: policy.StageInFlight, Confidence: f.Confidence, Scope: "diff",
				File: depRel, Line: f.Line, Symbol: f.Symbol, Message: f.Message,
			})
		},
	})
}
