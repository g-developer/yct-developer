package fsm

import (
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
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/evidence"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/reconcile"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/worktree"
)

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
