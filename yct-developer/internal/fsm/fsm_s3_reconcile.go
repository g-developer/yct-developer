package fsm

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/evidence"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
)

type s3V3Workspace struct {
	root         string
	beforeImages map[string]*v3Observation
	afterImages  map[string]v3FileImage
	lockView     *v3LockView
}

type s3FileObserveInput struct {
	rel               string
	observedPaths     map[string]bool
	v3                s3V3Workspace
	versionSpec       sessionVersionSpec
	classifier        *analyzer.RepoFileClassifier
	snap              tokenize.SnapshotV2
	pack              *archgraph.VerifiedPack
	highOrderComplete map[string]bool
	observeWorkspace  func(string, []byte) []crosslang.HighLevelSignal
	res               *ProcessResult
}

func observeS3File(e *Engine, in s3FileObserveInput) (s3FileObservation, bool) {
	norm, src, ok, unavailable := readS3ObservedSource(e.opts.RepoRoot, in)
	if unavailable {
		return s3FileObservation{Name: norm, Unavailable: true}, true
	}
	if !ok {
		return s3FileObservation{}, false
	}
	if in.classifier.ClassifyFile(norm, src).Classification != analyzer.FileClassFirstParty || isExcludedSourceDir(in.classifier, norm) {
		return s3FileObservation{}, false
	}
	obs := s3FileObservation{Name: norm, Src: src, Before: in.v3.beforeImages[norm]}
	if !in.versionSpec.useV3Evidence {
		obs.Signals = in.observeWorkspace(norm, src)
		return obs, true
	}
	if strings.EqualFold(filepath.Ext(norm), ".java") {
		// 完整原生观察接收高阶提示；V3 JDBC scoped 证据继续走原特路。
		in.observeWorkspace(norm, src)
	}
	obs.After, obs.Signals = newV3Observation(e, evidence.ObserveV3Input{
		File: norm, Src: src, Snap: in.snap, Pack: in.pack, Observe: in.observeWorkspace, LockView: in.v3.lockView,
	})
	if complete, observed := in.highOrderComplete[norm]; observed && !complete {
		// 不完整的观察不能证明旧 Track B finding 已消失；JDBC 等独立 scoped 证据保持原值。
		invalidateLocalSyntaxCoverage(&obs.After)
	}
	return obs, true
}

func readS3ObservedSource(repoRoot string, in s3FileObserveInput) (string, []byte, bool, bool) {
	rel := in.rel
	if in.versionSpec.useV3Evidence {
		rel = localEventPath(repoRoot, in.v3.root, rel)
	}
	if image, frozen := in.v3.afterImages[rel]; frozen {
		if in.observedPaths[rel] {
			return "", nil, false, false
		}
		in.observedPaths[rel] = true
		return rel, image.Src, true, false
	}
	norm, physical, err := crosslang.ResolveWorkspaceFile(repoRoot, rel)
	if err != nil {
		return markS3Unreadable(in, rel)
	}
	if in.observedPaths[norm] {
		return "", nil, false, false
	}
	in.observedPaths[norm] = true
	if image, ok := in.v3.afterImages[norm]; ok {
		return norm, image.Src, true, false
	}
	src, err := os.ReadFile(physical)
	if err != nil {
		return markS3Unreadable(in, norm)
	}
	return norm, src, true, false
}

func markS3Unreadable(in s3FileObserveInput, name string) (string, []byte, bool, bool) {
	in.res.DeltaSuppressed = "unreadable_or_outside_workspace"
	if in.versionSpec.useV3Evidence && name != "" {
		return name, nil, false, true
	}
	return "", nil, false, false
}

func isExcludedSourceDir(classifier *analyzer.RepoFileClassifier, norm string) bool {
	for dir := filepath.Dir(norm); dir != "."; dir = filepath.Dir(dir) {
		if classifier.ShouldSkipWalkDirForSource(filepath.ToSlash(dir)) {
			return true
		}
	}
	return false
}

func invalidateLocalSyntaxCoverage(obs *v3Observation) {
	for i := range obs.Coverage {
		if obs.Coverage[i].Predicate == "local-syntax" {
			obs.Coverage[i].State = archfacts.ExternalUnavailable
		}
	}
}

func reconcileS3Observation(ctx context.Context, e *Engine, obs s3FileObservation, recCtx s3ReconcileContext, rec *s3ReconcileState) {
	if obs.Unavailable {
		markV3Unavailable(recCtx.state, obs.Name)
		return
	}
	newObs, v3Debt := collectReconciledFileObs(e, obs, recCtx, rec)
	rec.allImports = append(rec.allImports, newObs.Imports...)
	reconcileS3TrackB(obs, newObs, v3Debt, recCtx, rec)

	preEdit, ok := consumeS3PreEdit(e, obs.Name, recCtx)
	if !ok {
		return
	}
	preObs := selectPreEditObs(preEdit, obs.Before)
	if !recCtx.versionSpec.useV3Evidence {
		rec.injectEntities = append(rec.injectEntities, s3StageRunner{engine: e}.topologyS3(ctx, topologyS3Input{
			env: recCtx.env, rel: obs.Name, src: obs.Src, pre: preEdit, next: newObs, snap: recCtx.snapshot, res: recCtx.result,
		})...)
	}
	reconcileS3TrackASites(obs, newObs, preObs, recCtx, rec)
}

func collectReconciledFileObs(
	e *Engine,
	obs s3FileObservation,
	recCtx s3ReconcileContext,
	rec *s3ReconcileState,
) (BlobFingerprintResult, []crosslang.TrackBAnchorObligation) {
	if recCtx.versionSpec.useV3Evidence {
		v3Debt := recordV3Evidence(recCtx.state, obs.Name, obs.Before, obs.After, obs.Signals)
		if obs.Before != nil {
			rec.injectEntities = append(rec.injectEntities, topologyEntities(obs.Name, obs.Before.State, obs.After.State, recCtx.snapshot, recCtx.result)...)
		}
		return obs.After.Fingerprints, v3Debt
	}
	return ExtractFileSitesWithTxResolver(e.opts.StateRoot, e.repoRootHash, obs.Name, obs.Src, newDiskTxResolver(e.opts.RepoRoot, obs.Name)), nil
}

func reconcileS3TrackB(
	obs s3FileObservation,
	newObs BlobFingerprintResult,
	v3Debt []crosslang.TrackBAnchorObligation,
	recCtx s3ReconcileContext,
	rec *s3ReconcileState,
) {
	// Track B cross-language reconciliation: never auto-resolve on empty or unparsable files.
	if crosslang.AdapterLanguageForFile(obs.Name, obs.Src) == "" {
		return
	}
	tbObs := v3Debt
	if !recCtx.versionSpec.useV3Evidence {
		tbObs = crosslang.BindSignalsToLangAgnosticCards(crosslang.DeduplicateSignals(obs.Signals), recCtx.snapshot.L1Cards)
	}
	allowTBClose := !recCtx.versionSpec.useV3Evidence && recCtx.highOrderComplete[obs.Name] &&
		isSourceParsableForTrackBClose(obs.Name, obs.Src, newObs.ParseStatus == ParseStatusOK)
	activeObs := reconcileFileTrackBObligationsWithLedger(recCtx.ledger, obs.Name, tbObs, allowTBClose, "s3_track_b_verified_absent")
	emitTrackBEntities(recCtx, activeObs, rec)
}

func consumeS3PreEdit(e *Engine, norm string, recCtx s3ReconcileContext) (*preEditObservation, bool) {
	if recCtx.versionSpec.useV3Evidence {
		return nil, true
	}
	preEdit, preErr := evidence.ConsumePreEditObservation(e.opts.StateRoot, e.repoRootHash, recCtx.state, recCtx.env, norm)
	if preErr != nil {
		recCtx.result.DeltaSuppressed = "pre_edit_observation_unavailable"
		return nil, false
	}
	return preEdit, true
}

func selectPreEditObs(preEdit *preEditObservation, beforeV3 *v3Observation) *BlobFingerprintResult {
	if preEdit != nil {
		return &preEdit.Observation
	}
	if beforeV3 != nil {
		return &beforeV3.Fingerprints
	}
	return nil
}

func reconcileS3TrackASites(
	obs s3FileObservation,
	newObs BlobFingerprintResult,
	preObs *BlobFingerprintResult,
	recCtx s3ReconcileContext,
	rec *s3ReconcileState,
) {
	st := recCtx.state
	prevPtr := lookupPrevFingerprintState(st, obs.Name)
	if recCtx.env.ToolCallID != nil && *recCtx.env.ToolCallID != "" {
		addWireTransitionSites(obs.Name, &newObs, preObs, prevPtr)
	}
	nextState, delta := ReconcileFileObservation(prevPtr, newObs, preObs, st.TurnIndex)
	if prevPtr != nil && (!recCtx.versionSpec.useV3Evidence || obs.Before != nil) {
		reanchorSiteInstances(st, prevPtr.Sites, nextState.Sites)
	}
	st.FileFingerprints[obs.Name] = nextState

	if delta.DeltaSuppressed != "" {
		recordS3DeltaSuppressed(recCtx, delta.DeltaSuppressed)
		return
	}
	delta, ok := finalizeTrackASiteDelta(obs, newObs, recCtx, delta)
	if !ok {
		return
	}
	for _, site := range delta.Introduced {
		recordIntroducedSite(recCtx, site, rec)
	}
}

func lookupPrevFingerprintState(st *SessionStateV2, name string) *FileFingerprintStateV2 {
	if prev, ok := st.FileFingerprints[name]; ok {
		pCopy := prev
		return &pCopy
	}
	return nil
}

func finalizeTrackASiteDelta(
	obs s3FileObservation,
	newObs BlobFingerprintResult,
	recCtx s3ReconcileContext,
	delta SiteDeltaResult,
) (SiteDeltaResult, bool) {
	if !recCtx.versionSpec.useV3Evidence {
		resolveObservedSites(recCtx.state, delta.ResolvedSites, "fingerprint_removed_2x_clean")
		return delta, true
	}
	if obs.Before == nil || obs.Before.Fingerprints.ParseStatus != ParseStatusOK {
		return SiteDeltaResult{}, false
	}
	return attributedSites(obs.Before.Fingerprints, newObs, recCtx.state), true
}

func recordS3DeltaSuppressed(recCtx s3ReconcileContext, reason string) {
	recCtx.result.DeltaSuppressed = reason
	recCtx.result.telemetryEvents = append(recCtx.result.telemetryEvents, TelemetryEvent{
		Host:           recCtx.state.Host,
		FSMState:       eventbus.StateS3CodingInFlight,
		RawEvent:       recCtx.env.RawEvent,
		DegradedReason: "delta_suppressed:" + reason,
	})
}

func emitTrackBEntities(recCtx s3ReconcileContext, activeObs []crosslang.TrackBAnchorObligation, rec *s3ReconcileState) {
	st := recCtx.state
	for _, ob := range activeObs {
		scope := "track_b:" + ob.ObligationID + "@" + ob.Anchor
		ck := CooldownKey(st.ContextID, ob.CardID, scope)
		if _, cooled := st.CooldownRegistry[ck]; cooled {
			recCtx.ledger.RecordSuppressed("L1_card", ob.CardID, scope)
			continue
		}
		rec.trackBNotice = true
		sevLabel := ob.Severity
		if sevLabel == "" {
			sevLabel = "audit_required"
		}
		hint := "[Track B " + sevLabel + "] " + ob.ObligationID + " " + ob.CardID + " @ " + ob.Anchor + recCtx.versionSpec.trackBHintSuffix + ob.CardTitle
		rec.injectEntities = append(rec.injectEntities, tokenize.PackEntity{
			ID: ob.ObligationID, Kind: "L1_card", Priority: 95, Required: true,
			Text:      hint,
			MaxTokens: tokenize.DefaultCardMaxTokens,
		})
		rec.injectCardIDs = append(rec.injectCardIDs, ob.ObligationID)
		st.CooldownRegistry[ck] = CooldownEntryV2{LastFiredTurn: st.TurnIndex, CooldownScope: "once_per_session"}
	}
}

func recordIntroducedSite(recCtx s3ReconcileContext, site SiteObservationV2, rec *s3ReconcileState) {
	st := recCtx.state
	rec.introducedFPs = append(rec.introducedFPs, site.Fingerprint)
	scope := SiteScopeKey(site)
	for _, card := range recCtx.matcher.Match(site) {
		required := !recCtx.versionSpec.useV3Evidence || cardCanBlockSite(card, site)
		status := "none"
		if required {
			status = "open_required"
		}
		recCtx.ledger.Upsert(ruleInstanceUpsert{
			EntityType:       "L1_card",
			EntityID:         card.CardID,
			ScopeKey:         scope,
			ObligationStatus: status,
			DisplayState:     "FIRED",
		})
		ck := CooldownKey(st.ContextID, card.CardID, scope)
		if _, cooled := st.CooldownRegistry[ck]; cooled {
			// P0-C IRON LAW: Cooldown ONLY suppresses display; NEVER closes open_required obligation!
			recCtx.ledger.RecordSuppressed("L1_card", card.CardID, scope)
			continue
		}
		msg := "[yct-developer S3] " + site.RelPath + "::" + site.QualifiedSymbol +
			" 新增 " + site.Fingerprint + "（" + site.Confidence + "）：" + card.Title + recCtx.versionSpec.s3SiteNoteSuffix
		rec.injectEntities = append(rec.injectEntities, tokenize.PackEntity{
			ID:        card.CardID,
			Kind:      "L1_card",
			Priority:  95,
			Required:  required,
			Text:      msg,
			MaxTokens: tokenize.DefaultCardMaxTokens,
		})
		rec.injectCardIDs = append(rec.injectCardIDs, card.CardID)
		cooldownScope := "on_reintroduce"
		if card.Activation != nil && card.Activation.CooldownScope != "" {
			cooldownScope = card.Activation.CooldownScope
		}
		st.CooldownRegistry[ck] = CooldownEntryV2{
			LastFiredTurn: st.TurnIndex,
			CooldownScope: cooldownScope,
			RearmEligible: cooldownScope == "on_reintroduce",
		}
	}
}

type lateBindingInput struct {
	state    *SessionStateV2
	snapshot tokenize.SnapshotV2
	matches  []IntentMatch
	env      eventbus.EnvelopeV2
	hostOut  *eventbus.HostOutput
	result   *ProcessResult
	budget   int
}

func (h lifecycleHelper) applyLateBindingPlaybooks(in lateBindingInput) int {
	snap, matches, budget := in.snapshot, in.matches, in.budget
	if len(matches) == 0 || budget <= 0 {
		return 0
	}
	pbByID := make(map[string]tokenize.PlaybookV2, len(snap.L1ScenePlaybooks))
	for _, pb := range snap.L1ScenePlaybooks {
		pbByID[pb.PlaybookID] = pb
	}
	for _, m := range matches {
		pb, ok := pbByID[m.PlaybookID]
		if !ok {
			continue
		}
		if tokCost := applySingleLateBindingPlaybook(in, pb); tokCost > 0 {
			return tokCost // inject at most 1 late-bound playbook per edit event
		}
	}
	return 0
}

func applySingleLateBindingPlaybook(in lateBindingInput, pb tokenize.PlaybookV2) int {
	st, env, budget := in.state, in.env, in.budget
	ck := CooldownKey(st.ContextID, pb.PlaybookID, "session")
	if _, cooled := st.CooldownRegistry[ck]; cooled {
		recordDisplaySuppressed(st, "L1_scene_playbook", pb.PlaybookID, "session")
		return 0
	}
	projText := pb.CanonicalShortProjection
	if strings.TrimSpace(projText) == "" {
		projText = "[yct-developer " + env.FSMTrigger + ":" + pb.SceneTag + "] " + pb.Title
	}
	tokCost := tokenize.CountTokens(projText).Tokens
	if tokCost > budget {
		return 0
	}
	isNovel := !containsStr(st.ActiveScenes, pb.SceneTag)
	allowed, usedNovelty := checkAndConsumeBudget(st, tokCost, isNovel, false)
	if !allowed {
		in.result.BudgetSuppressed = true
		return 0
	}
	if isNovel {
		st.ActiveScenes = append(st.ActiveScenes, pb.SceneTag)
	}
	if usedNovelty {
		in.result.NoveltyReserveUsed = true
	}
	upsertRuleInstance(st, ruleInstanceUpsert{
		EntityType:       "L1_scene_playbook",
		EntityID:         pb.PlaybookID,
		ScopeKey:         "session",
		ObligationStatus: "none",
		DisplayState:     "FIRED",
	})
	st.CooldownRegistry[ck] = CooldownEntryV2{
		LastFiredTurn: st.TurnIndex,
		CooldownScope: pb.CooldownScope,
		RearmEligible: pb.CooldownScope == "on_reintroduce",
	}
	deliverLateBindingInjection(in, pb.PlaybookID, tokCost, projText)
	return tokCost
}

func deliverLateBindingInjection(in lateBindingInput, playbookID string, tokCost int, projText string) {
	st, env := in.state, in.env
	if resolveHostSpec(env.Host).queueSameTurnInjection {
		turnStr := strconv.Itoa(st.TurnIndex)
		st.EnqueueSameTurnInjection(PendingInjectionV2{
			InjectionID:     "inj_lb_t" + turnStr + "_" + strconv.Itoa(len(st.PendingInjections)+1),
			EventDedupKey:   "agy:" + HashIdentifier(st.ContextID) + ":lb:" + playbookID + ":t" + turnStr,
			SourceEvent:     env.RawEvent,
			FSMState:        env.FSMTrigger,
			EntityIDs:       []string{playbookID},
			TokenEstimate:   tokCost,
			PayloadMarkdown: projText,
		})
		return
	}
	in.hostOut.InjectMessages = append(in.hostOut.InjectMessages, projText)
	in.result.InjectedTokens += tokCost
}
