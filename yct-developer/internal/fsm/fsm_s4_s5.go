package fsm

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/evidence"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/reconcile"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/worktree"
)

func (h lifecycleHelper) handleS4(env eventbus.EnvelopeV2, st *SessionStateV2, snap tokenize.SnapshotV2, out *eventbus.HostOutput, res *ProcessResult) {
	// Phase 1b hard invariant: S4 L2 is explicitly disabled (`s4_l2_enabled = false`).
	res.S4L2Status = "not_enabled"
	if env.CmdErrorExcerpt == nil || strings.TrimSpace(*env.CmdErrorExcerpt) == "" {
		return
	}
	cls, matched := ClassifyS4Error(*env.CmdErrorExcerpt)
	res.S4L2Status = cls.L2Status
	if !matched {
		return
	}

	localCards := MatchS4LocalCards(cls, snap.L1Cards, st.RepoProfile.Languages)
	entities, ids := collectS4CardEntities(st, cls, localCards)
	statusPrefix := "[yct-developer S4 l2_status=not_enabled]\n"
	if len(entities) == 0 {
		statusPrefix = ""
		// Emit concise deterministic troubleshooting hint strictly obeying language/component isolation (zero raw stderr!).
		hint := fmt.Sprintf("[yct-developer S4:%s] 检测到确定性错误签名 %s（域 %s，l2_status=not_enabled）；请结合最小复现定位并修复根因。",
			cls.Signature, cls.Signature, cls.SceneTag)
		entities = append(entities, tokenize.PackEntity{
			ID:        "s4." + cls.Signature,
			Kind:      "L1_card",
			Priority:  80,
			Text:      hint,
			MaxTokens: tokenize.DefaultBudgetS4,
		})
		ids = append(ids, "s4."+cls.Signature)
	}
	deliverS4Packed(s4DeliveryInput{
		env: env, st: st, signature: cls.Signature, entities: entities, ids: ids,
		statusPrefix: statusPrefix, out: out, res: res,
	})
}

func collectS4CardEntities(st *SessionStateV2, cls S4Classification, localCards []tokenize.CardV2) ([]tokenize.PackEntity, []string) {
	var entities []tokenize.PackEntity
	var ids []string
	for _, c := range localCards {
		ck := CooldownKey(st.ContextID, c.CardID, "s4:"+cls.Signature)
		if _, cooled := st.CooldownRegistry[ck]; cooled {
			continue
		}
		txt := c.ShortProjectionText
		if strings.TrimSpace(txt) == "" {
			txt = "[yct-developer S4:" + cls.Signature + "] " + c.CardID + ": " + c.Title
		}
		entities = append(entities, tokenize.PackEntity{
			ID:        c.CardID,
			Kind:      "L1_card",
			Priority:  85,
			Text:      txt,
			MaxTokens: tokenize.DefaultCardMaxTokens,
		})
		ids = append(ids, c.CardID)
		// S4 error_pattern is strictly nudge_inject ONLY (NEVER arm_obligation -> obligation_status="none").
		upsertRuleInstance(st, ruleInstanceUpsert{
			EntityType:       "L1_card",
			EntityID:         c.CardID,
			ScopeKey:         "s4:" + cls.Signature,
			ObligationStatus: "none",
			DisplayState:     "FIRED",
		})
		st.CooldownRegistry[ck] = CooldownEntryV2{
			LastFiredTurn: st.TurnIndex,
			CooldownScope: "once_per_session",
			RearmEligible: false,
		}
	}
	return entities, ids
}

type s4DeliveryInput struct {
	env          eventbus.EnvelopeV2
	st           *SessionStateV2
	signature    string
	entities     []tokenize.PackEntity
	ids          []string
	statusPrefix string
	out          *eventbus.HostOutput
	res          *ProcessResult
}

func deliverS4Packed(in s4DeliveryInput) {
	packed := tokenize.PackEntities(in.entities, tokenize.DefaultBudgetS4-tokenize.CountTokens(in.statusPrefix).Tokens, "\n\n")
	if strings.TrimSpace(packed.Rendered) == "" {
		return
	}
	packed.Rendered = in.statusPrefix + packed.Rendered
	packed.TotalTokens = tokenize.CountTokens(packed.Rendered).Tokens
	if !resolveHostSpec(in.env.Host).queueSameTurnInjection {
		in.out.InjectMessages = append(in.out.InjectMessages, packed.Rendered)
		in.res.InjectedTokens += packed.TotalTokens
		return
	}
	stepPart := "step0"
	if in.env.StepIdx != nil {
		stepPart = "step" + strconv.Itoa(*in.env.StepIdx)
	}
	in.st.EnqueueSameTurnInjection(PendingInjectionV2{
		InjectionID:     "inj_s4_t" + strconv.Itoa(in.st.TurnIndex) + "_" + strconv.Itoa(len(in.st.PendingInjections)+1),
		EventDedupKey:   "agy:" + HashIdentifier(in.st.ContextID) + ":s4:" + stepPart + ":" + in.signature,
		SourceEvent:     in.env.RawEvent,
		FSMState:        eventbus.StateS4DebuggingFailure,
		EntityIDs:       in.ids,
		TokenEstimate:   packed.TotalTokens,
		PayloadMarkdown: packed.Rendered,
	})
}

func (h lifecycleHelper) handleS5(ctx context.Context, env eventbus.EnvelopeV2, st *SessionStateV2, snap tokenize.SnapshotV2, out *eventbus.HostOutput, res *ProcessResult) int {
	e := h.engine
	ev := evidenceCoordinator{engine: e}
	versionSpec := resolveSessionVersionSpec(e.store.RawVersion())
	hostSpec := resolveHostSpec(env.Host)
	h.prepareS5TurnCleanup(ctx, env, st, res, versionSpec)

	// 5th Hard Gate: Stop anti-loop guard ALWAYS allows unconditionally!
	if env.StopLoopGuard {
		st.StopGuard.LastStopDecision = "allow"
		out.Decision = "allow"
		return 0
	}
	if hostSpec.isDelivery() {
		code := reconcileDelivery(e, ctx, env, st, snap, out, res)
		st.StopGuard.LastStopDecision = out.Decision
		return code
	}

	wtSHA, wtErr := worktree.ComputeWorktreeTreeSHA(ctx, e.opts.RepoRoot)
	if wtErr == nil {
		res.WorktreeTreeSHA = wtSHA
	}
	if st.StopGuard.BaselineDirtyFilesCount > 0 {
		res.PreExistingDirty = true
	}

	resolvedBlocks, observed, fastAllowed := checkS5FastPath(e, st, snap, wtSHA, versionSpec)
	if fastAllowed {
		res.FastPathUsed = true
		st.StopGuard.LastStopDecision = "noop"
		out.Decision = "allow"
		return 0
	}

	pol, scanIncomplete := h.loadS5Policy(st, wtErr != nil)
	stopMode, maxContinuations, allowDeferred := h.resolveStopRuntimeConfig(pol)
	st.StopGuard.StopMode = stopMode

	pack := ev.v3Topology(ctx, env, res)
	scanIncomplete = h.scanS5Worktree(ctx, s5ScanInput{
		st: st, snap: snap, pack: pack, res: res, rt: pol.Runtime,
		versionSpec: versionSpec, observed: observed, scanIncomplete: scanIncomplete,
	})
	var rechecks []string
	scanIncomplete, rechecks = runS5StopRechecks(st, wtSHA, resolvedBlocks, observed, scanIncomplete)
	openCount := st.SyncOpenRequiredCount()
	tiers := st.SummarizeOpenTiers(snap.L1Cards)
	if openCount == 0 && !scanIncomplete && len(rechecks) == 0 {
		st.StopGuard.LastStopDecision = "allow"
		out.Decision = "allow"
		return 0
	}

	summary := buildS5Summary(s5SummaryInput{
		opts: e.opts, version: e.store.RawVersion(), env: env, st: st, res: res,
		wtSHA: wtSHA, openCount: openCount, tiers: tiers,
		scanIncomplete: scanIncomplete, rechecks: rechecks, versionSpec: versionSpec,
	})
	out.StopAdvisory = summary
	applyS5StopDecision(s5StopDecisionInput{
		env: env, st: st, hostSpec: hostSpec, out: out, res: res,
		summary: summary, tiers: tiers, rechecks: rechecks,
		maxContinuations: maxContinuations, allowDeferred: allowDeferred,
	})
	return 0
}

func runS5StopRechecks(
	st *SessionStateV2,
	wtSHA string,
	resolvedBlocks map[string]string,
	observed map[string]bool,
	scanIncomplete bool,
) (bool, []string) {
	var rechecks []string
	if len(resolvedBlocks) > 0 {
		var incomplete bool
		rechecks, incomplete = v3StopRechecks(st, resolvedBlocks, observed)
		scanIncomplete = scanIncomplete || incomplete
	}
	if wtSHA != "" && !scanIncomplete {
		st.StopGuard.LastWorktreeSHA = &wtSHA
	}
	return scanIncomplete, rechecks
}

func (h lifecycleHelper) prepareS5TurnCleanup(ctx context.Context, env eventbus.EnvelopeV2, st *SessionStateV2, res *ProcessResult, versionSpec sessionVersionSpec) {
	if !versionSpec.useV3Evidence {
		h.topologyStop(ctx, env, res)
	}
	// Always drop unemitted same-turn queue items on Stop so hints NEVER cross turns!
	st.DropUnemittedTurnInjections()
	if !versionSpec.useV3Evidence {
		if err := os.RemoveAll(preEditDir(h.engine, st)); err != nil {
			res.DeltaSuppressed = "pre_edit_cleanup_failed"
		}
	}
}

func checkS5FastPath(
	e *Engine,
	st *SessionStateV2,
	snap tokenize.SnapshotV2,
	wtSHA string,
	versionSpec sessionVersionSpec,
) (map[string]string, map[string]bool, bool) {
	lastSHA := ""
	if st.StopGuard.LastWorktreeSHA != nil {
		lastSHA = *st.StopGuard.LastWorktreeSHA
	}
	openCount := st.SyncOpenRequiredCount()
	refreshV3 := versionSpec.useV3Evidence && (v3NeedsRefresh(st, snap) || e.opts.TopologyPath != "")
	var resolvedBlocks map[string]string
	var observed map[string]bool
	if versionSpec.useV3Evidence && st.StopGuard.StopMode == "enforce" {
		resolvedBlocks = v3ResolvedBlocks(st)
		if len(resolvedBlocks) > 0 {
			observed = make(map[string]bool)
		}
	}
	fastAllowed := wtSHA != "" && wtSHA == lastSHA && openCount == 0 && !refreshV3 && len(resolvedBlocks) == 0
	return resolvedBlocks, observed, fastAllowed
}

func (h lifecycleHelper) loadS5Policy(st *SessionStateV2, scanIncomplete bool) (policy.Policy, bool) {
	pol, _, policyErr := policy.LoadEffective(h.engine.opts.RepoRoot)
	if policyErr != nil {
		scanIncomplete = true
	}
	return pol, scanIncomplete
}

type s5ScanInput struct {
	st             *SessionStateV2
	snap           tokenize.SnapshotV2
	pack           *archgraph.VerifiedPack
	res            *ProcessResult
	rt             policy.RuntimeConfig
	versionSpec    sessionVersionSpec
	observed       map[string]bool
	scanIncomplete bool
}

func (h lifecycleHelper) scanS5Worktree(ctx context.Context, in s5ScanInput) bool {
	e := h.engine
	// 复核既有站点与全语言 Track B 义务时，同时覆盖 git 脏文件、历史指纹文件与所有开放 Track B 锚点文件。
	changes, truncated, cErr := worktree.ListWorktreeChanges(ctx, e.opts.RepoRoot, 100, 200*time.Millisecond)
	if cErr != nil {
		return true
	}
	scanState := s5WorktreeScanState{
		deleted:        collectS5CandidateChanges(e.opts.RepoRoot, in.st, in.versionSpec, &changes),
		scanIncomplete: in.scanIncomplete || truncated,
	}
	classifier := analyzer.NewRepoFileClassifier(e.opts.RepoRoot, in.rt)
	s5Ctx := s5WorktreeContext{
		engine:           e,
		st:               in.st,
		snap:             in.snap,
		pack:             in.pack,
		res:              in.res,
		versionSpec:      in.versionSpec,
		classifier:       classifier,
		txResolver:       newDiskTxResolver(e.opts.RepoRoot, ""),
		observeWorkspace: crosslang.NewWorkspaceObserver(e.opts.RepoRoot),
		observed:         in.observed,
		ledger:           newRuleInstanceLedger(in.st),
		matcher:          newCodeTransitionMatcher(in.snap.L1Cards),
	}
	depTxFiles := collectDiskDependentTxGoFiles(e.opts.RepoRoot, classifier, changes)
	for _, ch := range changes {
		reconcileS5Change(s5Ctx, ch, &scanState)
	}
	reconcileS5DependentTxFiles(s5Ctx, depTxFiles, &scanState)
	if !scanState.scanIncomplete && len(scanState.deleted) > 0 {
		reconcileS5DeletedFiles(in.st, scanState.deleted, in.versionSpec)
	}
	return scanState.scanIncomplete
}

type s5SummaryInput struct {
	opts           EngineOptions
	version        string
	env            eventbus.EnvelopeV2
	st             *SessionStateV2
	res            *ProcessResult
	wtSHA          string
	openCount      int
	tiers          TieredObligationSummary
	scanIncomplete bool
	rechecks       []string
	versionSpec    sessionVersionSpec
}

func buildS5Summary(in s5SummaryInput) string {
	var b strings.Builder
	dirtyTag := ""
	if in.res.PreExistingDirty {
		dirtyTag = " [pre_existing_dirty: baseline had pre-existing uncommitted files; not attributed to current turn]"
	}
	fmt.Fprintf(&b, "[yct-developer S5] worktree_tree_sha=%s 存在 %d 项未闭合必检义务（stop_mode=%s; block=%d audit_required=%d deferred=%d advisory=%d）%s",
		in.wtSHA, in.openCount, in.st.StopGuard.StopMode, in.tiers.TotalBlock(), in.tiers.TotalAuditRequired(),
		in.tiers.DeferredTrackB, in.tiers.AdvisoryTrackA+in.tiers.AdvisoryTrackB, dirtyTag)
	if in.scanIncomplete {
		in.res.DeltaSuppressed = "worktree_review_incomplete"
		b.WriteString(" [review incomplete: scan, read or parse failed]")
	}
	if len(in.rechecks) > 0 {
		b.WriteString("\n已核销阻断复验未通过 ")
		b.WriteString(strconv.Itoa(len(in.rechecks)))
		b.WriteString(" 项\n")
		b.WriteString(strings.Join(in.rechecks[:min(len(in.rechecks), 5)], "\n"))
	}
	appendS5TrackBRows(&b, in)
	return b.String()
}

func appendS5TrackBRows(b *strings.Builder, in s5SummaryInput) {
	rows := in.st.TrackBObligations(true)
	if len(rows) == 0 {
		return
	}
	shown := min(len(rows), 5)
	for _, row := range rows[:shown] {
		b.WriteByte('\n')
		b.WriteString(row.ObligationID)
		b.WriteByte(' ')
		b.WriteString(row.CardID)
		b.WriteString(" @ ")
		b.WriteString(row.Anchor)
		if row.Verdict == "DEFERRED" {
			b.WriteString(" [DEFERRED owner=")
			b.WriteString(row.OwnerOrTicket)
			b.WriteString(" evidence=")
			b.WriteString(row.Evidence)
			b.WriteByte(']')
		} else if row.Severity != "" {
			b.WriteString(" [")
			b.WriteString(row.Severity)
			b.WriteByte(']')
		}
	}
	b.WriteByte('\n')
	b.WriteString(formatTrackBNotice(in.opts, in.version, in.env, shown, len(rows)))
	if in.versionSpec.enforceHint != "" && in.st.StopGuard.StopMode == "enforce" && in.tiers.TotalAuditRequired() > 0 {
		b.WriteString(in.versionSpec.enforceHint)
	}
}

type s5StopDecisionInput struct {
	env              eventbus.EnvelopeV2
	st               *SessionStateV2
	hostSpec         hostSpec
	out              *eventbus.HostOutput
	res              *ProcessResult
	summary          string
	tiers            TieredObligationSummary
	rechecks         []string
	maxContinuations int
	allowDeferred    bool
}

func applyS5StopDecision(in s5StopDecisionInput) {
	st, out := in.st, in.out
	enforceableCount := in.tiers.TotalEnforceable(in.allowDeferred)
	if st.StopGuard.StopMode != "enforce" || (enforceableCount == 0 && len(in.rechecks) == 0) {
		st.StopGuard.LastStopDecision = "advisory_summary"
		out.Decision = "allow"
		return
	}
	// Anti-loop escape valve #2: cap continuations per turn (default 3) so enforce NEVER infinite-loops.
	if in.maxContinuations > 0 && st.StopGuard.ContinuationCount >= in.maxContinuations {
		st.StopGuard.LastStopDecision = "allow"
		out.Decision = "allow"
		out.StopAdvisory = in.summary + fmt.Sprintf("\n[escape_valve] continuation_count=%d reached max_stop_continuations=%d; safely allowing stop (degraded_reason=max_stop_continuations_exceeded)", st.StopGuard.ContinuationCount, in.maxContinuations)
		in.res.telemetryEvents = append(in.res.telemetryEvents, TelemetryEvent{
			Host:           in.env.Host,
			FSMState:       eventbus.StateS5PreDeliveryStop,
			RawEvent:       in.env.RawEvent,
			DegradedReason: "max_stop_continuations_exceeded",
		})
		return
	}
	st.StopGuard.ContinuationCount++
	decision := in.hostSpec.enforceStopDecision
	if decision == "" {
		decision = "block"
	}
	st.StopGuard.LastStopDecision = decision
	out.Decision = decision
	out.Reason = in.summary
}

type s5WorktreeContext struct {
	engine           *Engine
	st               *SessionStateV2
	snap             tokenize.SnapshotV2
	pack             *archgraph.VerifiedPack
	res              *ProcessResult
	versionSpec      sessionVersionSpec
	classifier       *analyzer.RepoFileClassifier
	txResolver       *analyzer.TxPackageResolver
	observeWorkspace func(string, []byte) []crosslang.HighLevelSignal
	observed         map[string]bool
	ledger           *ruleInstanceLedger
	matcher          codeTransitionMatcher
}

type s5WorktreeScanState struct {
	deleted        []string
	scanIncomplete bool
}

func collectS5CandidateChanges(repoRoot string, st *SessionStateV2, versionSpec sessionVersionSpec, changes *[]worktree.DirtyChange) []string {
	var deleted []string
	seen := make(map[string]bool, len(*changes))
	for _, ch := range *changes {
		if !versionSpec.useV3Evidence && ch.OldPath != "" && ch.OldPath != ch.Path {
			MigrateFileRename(st, ch.OldPath, ch.Path)
			// Mark old path for Track B cleanup if no longer present on disk.
			if _, err := os.Lstat(filepath.Join(repoRoot, ch.OldPath)); os.IsNotExist(err) {
				deleted = append(deleted, filepath.ToSlash(strings.TrimPrefix(filepath.Clean(ch.OldPath), "./")))
			}
		}
		seen[ch.Path] = true
	}
	appendMissingSessionChangePaths(st, seen, changes)
	return deleted
}

func appendMissingSessionChangePaths(st *SessionStateV2, seen map[string]bool, changes *[]worktree.DirtyChange) {
	addPath := func(rel string) {
		if rel != "" && !seen[rel] {
			*changes = append(*changes, worktree.DirtyChange{Path: rel})
			seen[rel] = true
		}
	}
	for rel := range st.FileFingerprints {
		addPath(rel)
	}
	for _, evidence := range st.V3.Evidence {
		addPath(evidence.File)
	}
	for _, row := range st.TrackBObligations(true) {
		addPath(trackBFileFromAnchor(row.Anchor))
	}
}

func reconcileS5Change(in s5WorktreeContext, ch worktree.DirtyChange, scan *s5WorktreeScanState) {
	e, st := in.engine, in.st
	if !isCandidateAdapterPath(ch.Path) {
		return
	}
	norm, src, rErr := crosslang.ReadWorkspaceFile(e.opts.RepoRoot, ch.Path)
	if rErr != nil {
		reconcileS5ReadError(in, ch, rErr, scan)
		return
	}
	if isExcludedSourceDir(in.classifier, norm) ||
		in.classifier.ClassifyFile(norm, src).Classification != analyzer.FileClassFirstParty ||
		crosslang.AdapterLanguageForFile(norm, src) == "" {
		return
	}
	if in.versionSpec.useV3Evidence {
		after, raw := newV3Observation(e, evidence.ObserveV3Input{
			File: norm, Src: src, Snap: in.snap, Pack: in.pack, Observe: in.observeWorkspace,
		})
		recordV3Evidence(st, norm, nil, after, raw)
		if in.observed != nil && in.res.SnapshotLoaded && in.snap.GenerationID != emptyLocalSnapshotGeneration {
			in.observed[norm] = true
		}
		scan.scanIncomplete = scan.scanIncomplete || coverageFor(after, "local-syntax") == archfacts.SyntaxInvalid
		return
	}
	reconcileS5V2File(in, norm, src, scan)
}

func reconcileS5ReadError(in s5WorktreeContext, ch worktree.DirtyChange, rErr error, scan *s5WorktreeScanState) {
	e, st := in.engine, in.st
	if in.versionSpec.useV3Evidence {
		markV3Unavailable(st, ch.Path)
	}
	// Git 确认删除且目录项不存在；悬空链接和其它读错误不能消警。
	if strings.Contains(ch.Status, "D") && os.IsNotExist(rErr) {
		if _, err := os.Lstat(filepath.Join(e.opts.RepoRoot, ch.Path)); os.IsNotExist(err) {
			scan.deleted = append(scan.deleted, filepath.ToSlash(strings.TrimPrefix(filepath.Clean(ch.Path), "./")))
			return
		}
	}
	if prev, ok := st.FileFingerprints[ch.Path]; ok {
		for i := range prev.Sites {
			prev.Sites[i].CleanAbsentCount = 0
		}
		st.FileFingerprints[ch.Path] = prev
	}
	scan.scanIncomplete = true
}

func reconcileS5V2File(in s5WorktreeContext, norm string, src []byte, scan *s5WorktreeScanState) {
	e, st := in.engine, in.st
	parseOK := true
	ext := strings.ToLower(filepath.Ext(norm))
	if ext == ".go" || ext == ".sql" {
		obs := ExtractFileSitesWithTxResolver(e.opts.StateRoot, e.repoRootHash, norm, src, in.txResolver)
		if obs.ParseStatus != ParseStatusOK {
			parseOK = false
			scan.scanIncomplete = true
		}
		var prevPtr *FileFingerprintStateV2
		if prev, ok := st.FileFingerprints[norm]; ok {
			cp := prev
			prevPtr = &cp
		}
		nextState, delta := ReconcileFileObservation(prevPtr, obs, nil, st.TurnIndex)
		if prevPtr != nil {
			reanchorSiteInstances(st, prevPtr.Sites, nextState.Sites)
		}
		st.FileFingerprints[norm] = nextState
		for _, site := range delta.Introduced {
			recordS5IntroducedSite(in.ledger, in.matcher, site)
		}
		resolveObservedSites(st, delta.ResolvedSites, "s5_worktree_verified_absent")
	}
	// Full cross-language (Go/Java/Python/TS/Infra) Track B reconciliation on Stop!
	tbObs := crosslang.BindSignalsToLangAgnosticCards(crosslang.DeduplicateSignals(in.observeWorkspace(norm, src)), in.snap.L1Cards)
	allowTBClose := !in.versionSpec.useV3Evidence && isSourceParsableForTrackBClose(norm, src, parseOK)
	reconcileFileTrackBObligationsWithLedger(in.ledger, norm, tbObs, allowTBClose, "s5_track_b_verified_absent")
}

func recordS5IntroducedSite(ledger *ruleInstanceLedger, matcher codeTransitionMatcher, site SiteObservationV2) {
	scope := SiteScopeKey(site)
	for _, card := range matcher.Match(site) {
		ledger.Upsert(ruleInstanceUpsert{
			EntityType:       "L1_card",
			EntityID:         card.CardID,
			ScopeKey:         scope,
			ObligationStatus: "open_required",
			DisplayState:     "FIRED",
		})
	}
}

type siteIdentityKey struct {
	fingerprint       string
	constructIdentity string
}

func collectLiveSiteKeys(fileFingerprints map[string]FileFingerprintStateV2, deletedSet map[string]bool) map[siteIdentityKey]bool {
	live := make(map[siteIdentityKey]bool)
	for rel, state := range fileFingerprints {
		if deletedSet[rel] {
			continue
		}
		for _, site := range state.Sites {
			live[siteIdentityKey{
				fingerprint:       site.Fingerprint,
				constructIdentity: site.ConstructIdentity,
			}] = true
		}
	}
	return live
}

func hasLiveIsomorphicSite(sites []SiteObservationV2, liveSiteKeys map[siteIdentityKey]bool) bool {
	for _, oldSite := range sites {
		if liveSiteKeys[siteIdentityKey{
			fingerprint:       oldSite.Fingerprint,
			constructIdentity: oldSite.ConstructIdentity,
		}] {
			return true
		}
	}
	return false
}

func reconcileS5DeletedFiles(st *SessionStateV2, deleted []string, versionSpec sessionVersionSpec) {
	deletedSet := make(map[string]bool, len(deleted))
	for _, rel := range deleted {
		deletedSet[rel] = true
	}
	liveSiteKeys := collectLiveSiteKeys(st.FileFingerprints, deletedSet)
	// 先观测其它路径，再确认删除；其它路径仍有同构站点时保留移动歧义。
	for _, rel := range deleted {
		if prev, ok := st.FileFingerprints[rel]; ok {
			if !hasLiveIsomorphicSite(prev.Sites, liveSiteKeys) {
				obs := BlobFingerprintResult{ParseStatus: ParseStatusOK, BlobSHA256: BlobSHA256(nil)}
				next, delta := ReconcileFileObservation(&prev, obs, nil, st.TurnIndex)
				st.FileFingerprints[rel] = next
				if !versionSpec.useV3Evidence {
					resolveObservedSites(st, delta.ResolvedSites, "s5_worktree_verified_deleted")
				}
			}
		}
		if !versionSpec.useV3Evidence {
			resolveFileTrackBDeleted(st, rel, "s5_worktree_verified_deleted")
		}
	}
}

// resolveStopRuntimeConfig resolves effective (stop_mode, max_stop_continuations, allow_deferred_stop_pass)
// with precedence: explicit CLI/EngineOptions > environment variables > project policy.yaml > DEC-07 defaults.
func (h lifecycleHelper) resolveStopRuntimeConfig(pol policy.Policy) (stopMode string, maxContinuations int, allowDeferred bool) {
	return resolveStopModeOption(h.engine.opts, pol),
		resolveMaxContinuationsOption(h.engine.opts, pol),
		resolveAllowDeferredOption(h.engine.opts, pol)
}

func resolveStopModeOption(opts EngineOptions, pol policy.Policy) string {
	if opts.StopModeExplicit {
		if strings.EqualFold(strings.TrimSpace(opts.StopMode), "enforce") {
			return "enforce"
		}
		return "advisory"
	}
	if strings.EqualFold(strings.TrimSpace(opts.StopMode), "enforce") {
		return "enforce"
	}
	if envSM := strings.ToLower(strings.TrimSpace(os.Getenv("YCT_STOP_MODE"))); envSM == "enforce" || envSM == "advisory" {
		return envSM
	}
	return pol.Runtime.EffectiveStopMode()
}

func resolveMaxContinuationsOption(opts EngineOptions, pol policy.Policy) int {
	if opts.MaxStopContinuations > 0 {
		return opts.MaxStopContinuations
	}
	if envMax := strings.TrimSpace(os.Getenv("YCT_MAX_STOP_CONTINUATIONS")); envMax != "" {
		if parsed, err := strconv.Atoi(envMax); err == nil && parsed > 0 {
			return parsed
		}
	}
	return pol.Runtime.EffectiveMaxStopContinuations()
}

func resolveAllowDeferredOption(opts EngineOptions, pol policy.Policy) bool {
	if opts.AllowDeferredStopPass != nil {
		return *opts.AllowDeferredStopPass
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("YCT_ALLOW_DEFERRED_STOP_PASS"))) {
	case "1", "true", "yes":
		return true
	case "0", "false", "no":
		return false
	default:
		return pol.Runtime.AllowDeferredStopPass
	}
}

func reconcileDelivery(e *Engine, ctx context.Context, env eventbus.EnvelopeV2, st *SessionStateV2, snap tokenize.SnapshotV2, out *eventbus.HostOutput, res *ProcessResult) int {
	outcome := reconcile.AuditDeliveryTree(ctx, reconcile.DeliveryConfig{
		RepoRoot:       e.opts.RepoRoot,
		SnapshotPath:   e.opts.SnapshotPath,
		StateRoot:      e.opts.StateRoot,
		RepoRootHash:   e.repoRootHash,
		SnapshotLoaded: res.SnapshotLoaded,
	}, env, st, snap, out)
	if outcome.StagedTreeSHA != "" {
		res.StagedTreeSHA = outcome.StagedTreeSHA
	}
	if outcome.SnapshotLoaded {
		res.SnapshotLoaded = true
	}
	return outcome.ExitCode
}

func reconcileS5DependentTxFiles(in s5WorktreeContext, depFiles []string, scan *s5WorktreeScanState) {
	if in.versionSpec.useV3Evidence || len(depFiles) == 0 {
		return
	}
	e, st := in.engine, in.st
	for _, rel := range depFiles {
		norm, src, err := crosslang.ReadWorkspaceFile(e.opts.RepoRoot, rel)
		if err != nil {
			continue
		}
		if isExcludedSourceDir(in.classifier, norm) || in.classifier.ClassifyFile(norm, src).Classification != analyzer.FileClassFirstParty {
			continue
		}
		obs := ExtractFileSitesWithTxResolver(e.opts.StateRoot, e.repoRootHash, norm, src, in.txResolver)
		if obs.ParseStatus != ParseStatusOK {
			scan.scanIncomplete = true
			continue
		}
		var prevPtr *FileFingerprintStateV2
		if prev, ok := st.FileFingerprints[norm]; ok {
			cp := prev
			prevPtr = &cp
		}
		nextState, delta := ReconcileFileObservation(prevPtr, obs, nil, st.TurnIndex)
		if prevPtr != nil {
			reanchorSiteInstances(st, prevPtr.Sites, nextState.Sites)
		}
		st.FileFingerprints[norm] = nextState
		for _, site := range filterTxBoundarySites(delta.Introduced) {
			recordS5IntroducedSite(in.ledger, in.matcher, site)
		}
		resolveObservedSites(st, filterTxBoundarySites(delta.ResolvedSites), "s5_worktree_verified_absent")
	}
}
