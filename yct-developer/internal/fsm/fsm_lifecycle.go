package fsm

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/worktree"
)

type s3StageRunner struct {
	engine *Engine
}

type evidenceCoordinator struct {
	engine *Engine
}

type lifecycleHelper struct {
	engine *Engine
}

type s3StageInput struct {
	env        eventbus.EnvelopeV2
	targets    []workspaceEditTarget
	state      *SessionStateV2
	snapshot   tokenize.SnapshotV2
	hostOut    *eventbus.HostOutput
	result     *ProcessResult
	prepared   *archgraph.VerifiedPack
	knownStart time.Time
}

type s3ObservationBatch struct {
	filesToScan       []string
	observations      []s3FileObservation
	highOrderComplete map[string]bool
	highOrderIssues   []crosslang.HighOrderIssue
	highOrderGaps     []crosslang.HighOrderGap
}

type s3ReconcileContext struct {
	env               eventbus.EnvelopeV2
	state             *SessionStateV2
	snapshot          tokenize.SnapshotV2
	result            *ProcessResult
	highOrderComplete map[string]bool
	ledger            *ruleInstanceLedger
	matcher           codeTransitionMatcher
	versionSpec       sessionVersionSpec
}

type s3ReconcileState struct {
	allImports     []string
	introducedFPs  []string
	injectEntities []tokenize.PackEntity
	injectCardIDs  []string
	trackBNotice   bool
}

func (r s3StageRunner) run(ctx context.Context, in s3StageInput) {
	e := r.engine
	env, st, snap, out, res := in.env, in.state, in.snapshot, in.hostOut, in.result
	// Spike S-2 remote guard: NEVER read local workspace files or scan worktree when tool_target_is_remote == true.
	if env.ToolTargetIsRemote {
		return
	}
	versionSpec := resolveSessionVersionSpec(e.store.version)
	hostSpec := resolveHostSpec(env.Host)
	filesToScan, highOrderGaps := collectS3FilesToScan(ctx, e.opts.RepoRoot, env, st, versionSpec)
	pol := loadS3AnalysisPolicy(e.opts.RepoRoot, res.S3Diagnostic)
	classifier := analyzer.NewRepoFileClassifier(e.opts.RepoRoot, pol.Runtime)

	var pack *archgraph.VerifiedPack
	if res.S3Diagnostic == nil {
		pack = evidenceCoordinator{engine: e}.v3Topology(ctx, env, res)
	}

	batch := observeS3Batch(ctx, e, s3ObserveBatchInput{
		stage:         in,
		filesToScan:   filesToScan,
		highOrderGaps: highOrderGaps,
		versionSpec:   versionSpec,
		classifier:    classifier,
		pack:          pack,
		runtimeConfig: pol.Runtime,
	})
	rec := reconcileS3Batch(ctx, s3ReconcileBatchInput{
		engine:      e,
		env:         env,
		state:       st,
		snapshot:    snap,
		result:      res,
		versionSpec: versionSpec,
		batch:       batch,
	})
	highOrderNotice := appendHighOrderNoticeEntities(&rec, batch)

	usedS3Tokens := deliverS3Injections(e, s3DeliveryInput{
		env:             env,
		state:           st,
		hostSpec:        hostSpec,
		hostOut:         out,
		result:          res,
		rec:             rec,
		highOrderNotice: highOrderNotice,
	})
	remainingS3Budget := tokenize.DefaultBudgetS3 - usedS3Tokens
	if remainingS3Budget > 0 && len(snap.L1ScenePlaybooks) > 0 && (len(filesToScan) > 0 || len(rec.allImports) > 0 || len(rec.introducedFPs) > 0) {
		lbMatches := MatchLateBinding("s3_late_binding", snap.L1ScenePlaybooks, filesToScan, rec.allImports, rec.introducedFPs, st.RepoProfile)
		lifecycleHelper{engine: e}.applyLateBindingPlaybooks(lateBindingInput{
			state:    st,
			snapshot: snap,
			matches:  lbMatches,
			env:      env,
			hostOut:  out,
			result:   res,
			budget:   remainingS3Budget,
		})
	}
}

func collectS3FilesToScan(
	ctx context.Context,
	repoRoot string,
	env eventbus.EnvelopeV2,
	st *SessionStateV2,
	versionSpec sessionVersionSpec,
) ([]string, []crosslang.HighOrderGap) {
	filesToScan := append([]string(nil), env.TouchedFiles...)
	if !env.NeedsWorktreeScan {
		return filesToScan, nil
	}
	changes, truncated, scanErr := worktree.ListWorktreeChanges(ctx, repoRoot, 50, 0)
	highOrderGaps := appendS3WorktreeScanGaps(len(env.TouchedFiles), truncated, scanErr)
	if scanErr != nil {
		return filesToScan, highOrderGaps
	}
	return mergeS3WorktreeChanges(st, changes, filesToScan, versionSpec.useV3Evidence), highOrderGaps
}

func appendS3WorktreeScanGaps(touchedLen int, truncated bool, scanErr error) []crosslang.HighOrderGap {
	if touchedLen != 0 {
		return nil
	}
	var gaps []crosslang.HighOrderGap
	if scanErr != nil {
		gaps = append(gaps, crosslang.HighOrderGap{File: ".", Reason: "工作区变更扫描失败：" + scanErr.Error()})
	}
	if truncated {
		gaps = append(gaps, crosslang.HighOrderGap{File: ".", Reason: "工作区变更超过 50 个文件；须补齐明确文件范围或用 post 检查完整范围"})
	}
	return gaps
}

func mergeS3WorktreeChanges(st *SessionStateV2, changes []worktree.DirtyChange, filesToScan []string, useV3 bool) []string {
	seenFiles := make(map[string]bool, len(filesToScan))
	for _, f := range filesToScan {
		seenFiles[f] = true
	}
	for _, ch := range changes {
		if !useV3 && ch.OldPath != "" && ch.OldPath != ch.Path {
			MigrateFileRename(st, ch.OldPath, ch.Path)
		}
		if !seenFiles[ch.Path] {
			filesToScan = append(filesToScan, ch.Path)
			seenFiles[ch.Path] = true
		}
	}
	return filesToScan
}

func loadS3AnalysisPolicy(repoRoot string, d *S3Diagnostic) policy.Policy {
	policyStart := d.stageStart()
	pol, _, polErr := policy.LoadEffective(repoRoot)
	if polErr != nil {
		pol = policy.DefaultPolicy()
	}
	if d != nil {
		d.AnalysisPolicyMS = durationMS(time.Since(policyStart))
	}
	return pol
}

type s3ObserveBatchInput struct {
	stage         s3StageInput
	filesToScan   []string
	highOrderGaps []crosslang.HighOrderGap
	versionSpec   sessionVersionSpec
	classifier    *analyzer.RepoFileClassifier
	pack          *archgraph.VerifiedPack
	runtimeConfig policy.RuntimeConfig
}

func observeS3Batch(ctx context.Context, e *Engine, in s3ObserveBatchInput) s3ObservationBatch {
	stage := in.stage
	localStart := stage.result.S3Diagnostic.stageStart()
	v3WS := prepareS3V3Workspace(e, stage.env, stage.targets, stage.state, stage.result, in.versionSpec)
	// 新增原生观察共享一秒预算，并复用 CLI 注入的宿主截止时间，预留交付时间。
	highOrderCtx, cancelHighOrder := context.WithDeadline(ctx, s3HighOrderDeadline(ctx))
	defer cancelHighOrder()

	batch := s3ObservationBatch{
		filesToScan:       in.filesToScan,
		highOrderComplete: make(map[string]bool, len(in.filesToScan)),
		highOrderGaps:     in.highOrderGaps,
	}
	observeWorkspace := newS3WorkspaceObserver(ctx, highOrderCtx, e.opts.RepoRoot, &batch)
	observedPaths := make(map[string]bool, len(in.filesToScan))
	for _, rel := range in.filesToScan {
		obs, ok := observeS3File(e, s3FileObserveInput{
			rel:               rel,
			observedPaths:     observedPaths,
			v3:                v3WS,
			versionSpec:       in.versionSpec,
			classifier:        in.classifier,
			snap:              stage.snapshot,
			pack:              in.pack,
			highOrderComplete: batch.highOrderComplete,
			observeWorkspace:  observeWorkspace,
			res:               stage.result,
		})
		if ok {
			batch.observations = append(batch.observations, obs)
		}
	}
	if d := stage.result.S3Diagnostic; d != nil {
		d.LocalObservationMS = durationMS(time.Since(localStart))
		if stage.prepared != nil || (d.GoVerificationMS != nil && d.Stage == "go_package_load") {
			e.recheckS3Topology(ctx, stage.env, d, stage.knownStart, stage.prepared, in.runtimeConfig, batch.observations)
		}
	}
	return batch
}

func prepareS3V3Workspace(
	e *Engine,
	env eventbus.EnvelopeV2,
	targets []workspaceEditTarget,
	st *SessionStateV2,
	res *ProcessResult,
	versionSpec sessionVersionSpec,
) s3V3Workspace {
	if !versionSpec.useV3Evidence {
		return s3V3Workspace{}
	}
	root := e.opts.RepoRoot
	if evalRoot, evalErr := filepath.EvalSymlinks(root); evalErr == nil {
		root = evalRoot
	}
	beforeImages, afterImages := takeV3Operations(st, env, targets, e.opts.RepoRoot, root)
	res.validatedV3Edit = len(beforeImages) > 0
	return s3V3Workspace{
		root:         root,
		beforeImages: beforeImages,
		afterImages:  afterImages,
		lockView:     newV3LockView(afterImages),
	}
}

func s3HighOrderDeadline(ctx context.Context) time.Time {
	highOrderDeadline := time.Now().Add(time.Second)
	if hostDeadline, ok := ctx.Value(telemetryDeadlineKey{}).(time.Time); ok && !hostDeadline.IsZero() {
		highOrderDeadline = minTime(highOrderDeadline, hostDeadline.Add(-250*time.Millisecond))
	}
	return highOrderDeadline
}

func newS3WorkspaceObserver(ctx, highOrderCtx context.Context, repoRoot string, batch *s3ObservationBatch) func(string, []byte) []crosslang.HighLevelSignal {
	var ownership *crosslang.TableOwnershipIndex
	return func(file string, src []byte) []crosslang.HighLevelSignal {
		// 复用本事件原有的惰性 ownership 索引，原生 bridge 只运行一次。
		if ownership == nil && strings.EqualFold(filepath.Ext(file), ".go") {
			ownership = crosslang.BuildTableOwnershipIndexFromRoot(repoRoot)
		}
		observationCtx := highOrderCtx
		language := crosslang.AdapterLanguageForFile(file, src)
		if language != "python" && language != "typescript" && language != "java" {
			// 新增原生架构预算不能截断原有 Go/SQL/配置硬绑定观察。
			observationCtx = ctx
		}
		raw, _, issues, gaps := crosslang.ObserveHighOrderFile(observationCtx, repoRoot, file, src, ownership)
		batch.highOrderComplete[file] = len(gaps) == 0
		batch.highOrderIssues = append(batch.highOrderIssues, issues...)
		batch.highOrderGaps = append(batch.highOrderGaps, gaps...)
		return raw
	}
}

type s3ReconcileBatchInput struct {
	engine      *Engine
	env         eventbus.EnvelopeV2
	state       *SessionStateV2
	snapshot    tokenize.SnapshotV2
	result      *ProcessResult
	versionSpec sessionVersionSpec
	batch       s3ObservationBatch
}

func reconcileS3Batch(ctx context.Context, in s3ReconcileBatchInput) s3ReconcileState {
	reconcileStart := in.result.S3Diagnostic.stageStart()
	recCtx := s3ReconcileContext{
		env:               in.env,
		state:             in.state,
		snapshot:          in.snapshot,
		result:            in.result,
		highOrderComplete: in.batch.highOrderComplete,
		ledger:            newRuleInstanceLedger(in.state),
		matcher:           newCodeTransitionMatcher(in.snapshot.L1Cards),
		versionSpec:       in.versionSpec,
	}
	var rec s3ReconcileState
	for _, obs := range in.batch.observations {
		reconcileS3Observation(ctx, in.engine, obs, recCtx, &rec)
	}
	if !in.versionSpec.useV3Evidence {
		reconcileS3DependentTxFiles(in.engine, recCtx, &rec, in.batch.filesToScan)
	}
	if d := in.result.S3Diagnostic; d != nil && len(in.batch.observations) > 0 {
		d.EvidenceReconcileMS = durationMS(time.Since(reconcileStart))
	}
	return rec
}

func reconcileS3DependentTxFiles(e *Engine, recCtx s3ReconcileContext, rec *s3ReconcileState, touched []string) {
	var changes []worktree.DirtyChange
	for _, f := range touched {
		changes = append(changes, worktree.DirtyChange{Path: f})
	}
	classifier := analyzer.NewRepoFileClassifier(e.opts.RepoRoot, policy.RuntimeConfig{})
	depFiles := collectDiskDependentTxGoFiles(e.opts.RepoRoot, classifier, changes)
	if len(depFiles) == 0 {
		return
	}
	txResolver := newDiskTxResolver(e.opts.RepoRoot, "")
	st := recCtx.state
	for _, rel := range depFiles {
		norm, src, err := crosslang.ReadWorkspaceFile(e.opts.RepoRoot, rel)
		if err != nil {
			continue
		}
		if isExcludedSourceDir(classifier, norm) || classifier.ClassifyFile(norm, src).Classification != analyzer.FileClassFirstParty {
			continue
		}
		newObs := ExtractFileSitesWithTxResolver(e.opts.StateRoot, e.repoRootHash, norm, src, txResolver)
		prevPtr := lookupPrevFingerprintState(st, norm)
		nextState, delta := ReconcileFileObservation(prevPtr, newObs, nil, st.TurnIndex)
		if prevPtr != nil {
			reanchorSiteInstances(st, prevPtr.Sites, nextState.Sites)
		}
		st.FileFingerprints[norm] = nextState
		if delta.DeltaSuppressed != "" {
			continue
		}
		resolveObservedSites(st, filterTxBoundarySites(delta.ResolvedSites), "fingerprint_removed_2x_clean")
		for _, site := range filterTxBoundarySites(delta.Introduced) {
			recordIntroducedSite(recCtx, site, rec)
		}
	}
}

func appendHighOrderNoticeEntities(rec *s3ReconcileState, batch s3ObservationBatch) string {
	if len(batch.highOrderIssues)+len(batch.highOrderGaps) == 0 {
		return ""
	}
	notice := "MUST_FIX：高阶设计问题 " + strconv.Itoa(len(batch.highOrderIssues)) +
		" 项，覆盖缺口 " + strconv.Itoa(len(batch.highOrderGaps)) + " 项。修复后再继续；未展示项用 in/post 定位。"
	for i, issue := range batch.highOrderIssues {
		id := "high_order_" + strconv.Itoa(i)
		prefix := "MUST_FIX"
		if strings.EqualFold(strings.TrimSpace(issue.Severity), "advisory") {
			prefix = "ADVISORY"
		}
		text := prefix + " [" + issue.ID + "] " + issue.File + ":" + strconv.Itoa(issue.Line) + "。" + issue.Action
		rec.injectEntities = append(rec.injectEntities, tokenize.PackEntity{ID: id, Kind: "high_order_issue", Priority: 120, Required: true, Text: text})
		rec.injectCardIDs = append(rec.injectCardIDs, id)
	}
	for i, gap := range batch.highOrderGaps {
		id := "high_order_gap_" + strconv.Itoa(i)
		text := "MUST_FIX [high_order_analysis_incomplete] " + gap.File + "：" + gap.Reason
		rec.injectEntities = append(rec.injectEntities, tokenize.PackEntity{ID: id, Kind: "analysis_coverage", Priority: 120, Required: true, Text: text})
		rec.injectCardIDs = append(rec.injectCardIDs, id)
	}
	return notice
}

type s3DeliveryInput struct {
	env             eventbus.EnvelopeV2
	state           *SessionStateV2
	hostSpec        hostSpec
	hostOut         *eventbus.HostOutput
	result          *ProcessResult
	rec             s3ReconcileState
	highOrderNotice string
}

func deliverS3Injections(e *Engine, in s3DeliveryInput) int {
	if len(in.rec.injectEntities) == 0 {
		return 0
	}
	budget, total := s3PackingBudget(e, in.env, in.state, in.rec.trackBNotice, in.highOrderNotice)
	packed := tokenize.PackEntities(in.rec.injectEntities, budget, "\n\n")
	packedIDs, shownCount := collectPackedS3IDs(packed.Packed)
	if in.rec.trackBNotice {
		notice := formatTrackBNotice(e.opts, e.store.version, in.env, shownCount, total)
		if !in.hostSpec.queueSameTurnInjection {
			if packed.Rendered != "" {
				packed.Rendered += "\n\n"
			}
			packed.Rendered += notice
			packed.TotalTokens = tokenize.CountTokens(packed.Rendered).Tokens
		} else {
			packed.TotalTokens += tokenize.CountTokens(notice).Tokens
		}
	}
	if in.highOrderNotice != "" {
		if packed.Rendered != "" {
			packed.Rendered += "\n\n"
		}
		packed.Rendered += in.highOrderNotice
		packed.TotalTokens += tokenize.CountTokens("\n\n" + in.highOrderNotice).Tokens
	}
	if packed.Rendered == "" && !in.rec.trackBNotice && in.highOrderNotice == "" {
		return 0
	}
	recordDeliveredS3Tokens(in, packed, packedIDs)
	return packed.TotalTokens
}

func s3PackingBudget(e *Engine, env eventbus.EnvelopeV2, st *SessionStateV2, trackBNotice bool, highOrderNotice string) (int, int) {
	budget := tokenize.DefaultBudgetS3
	if highOrderNotice != "" {
		budget -= tokenize.CountTokens("\n\n" + highOrderNotice).Tokens
	}
	total := 0
	if trackBNotice {
		total = countOpenTrackB(st)
		budget -= tokenize.CountTokens("\n\n" + formatTrackBNotice(e.opts, e.store.version, env, total, total)).Tokens
		if budget < 0 {
			budget = 0
		}
	}
	return budget, total
}

func collectPackedS3IDs(entries []tokenize.PackedEntity) ([]string, int) {
	packedIDs := make([]string, 0, len(entries))
	shown := make(map[string]bool, len(entries))
	for _, entry := range entries {
		id := entry.Entity.ID
		packedIDs = append(packedIDs, id)
		if isTrackBID(id) {
			shown[id] = true
		}
	}
	return packedIDs, len(shown)
}

func recordDeliveredS3Tokens(in s3DeliveryInput, packed tokenize.PackResult, packedIDs []string) {
	st, env := in.state, in.env
	st.TokenBudget.BlockingInjectedTokens += packed.TotalTokens
	st.TokenBudget.CurrentTurnInjectedTokens += packed.TotalTokens
	if !in.hostSpec.queueSameTurnInjection {
		in.hostOut.InjectMessages = append(in.hostOut.InjectMessages, packed.Rendered)
		in.result.InjectedTokens += packed.TotalTokens
		return
	}
	// AGY PostToolUse NEVER sets overwriteResult; enqueue same-turn at-most-once item!
	stepPart := "step0"
	if env.StepIdx != nil {
		stepPart = "step" + strconv.Itoa(*env.StepIdx)
	}
	callPart := "call0"
	if env.ToolCallID != nil && *env.ToolCallID != "" {
		callPart = *env.ToolCallID
	}
	dedupKey := "agy:" + HashIdentifier(st.ContextID) + ":" + stepPart + ":" + callPart + ":" + strings.Join(in.rec.injectCardIDs, ",")
	st.EnqueueSameTurnInjection(PendingInjectionV2{
		InjectionID:     "inj_t" + strconv.Itoa(st.TurnIndex) + "_" + strconv.Itoa(len(st.PendingInjections)+1),
		EventDedupKey:   dedupKey,
		SourceEvent:     env.RawEvent,
		FSMState:        eventbus.StateS3CodingInFlight,
		EntityIDs:       packedIDs,
		TrackBNotice:    in.rec.trackBNotice,
		TokenEstimate:   packed.TotalTokens,
		PayloadMarkdown: packed.Rendered,
	})
}
