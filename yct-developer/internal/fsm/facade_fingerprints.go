package fsm

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/fingerprints"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/reconcile"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/worktree"
)

func SiteScopeKey(s SiteObservationV2) string {
	return state.SiteScopeKey(s)
}

func BlobSHA256(data []byte) string {
	return state.BlobSHA256(data)
}

func ExtractFileSitesCached(stateRoot, repoRootHash, rel string, src []byte) BlobFingerprintResult {
	return fingerprints.ExtractFileSitesCached(stateRoot, repoRootHash, rel, src)
}

func ExtractFileSitesWithTxResolver(stateRoot, repoRootHash, rel string, src []byte, txResolver *analyzer.TxPackageResolver) BlobFingerprintResult {
	return fingerprints.ExtractFileSitesWithTxResolver(stateRoot, repoRootHash, rel, src, txResolver)
}

func ExtractFileSites(rel string, src []byte) BlobFingerprintResult {
	return fingerprints.ExtractFileSites(rel, src)
}

func ReconcileFileObservation(prev *FileFingerprintStateV2, next BlobFingerprintResult, pre *BlobFingerprintResult, currentTurn int) (FileFingerprintStateV2, SiteDeltaResult) {
	return fingerprints.ReconcileFileObservation(prev, next, pre, currentTurn)
}

func MigrateFileRename(st *SessionStateV2, oldRel, newRel string) int {
	return fingerprints.MigrateFileRename(st, oldRel, newRel)
}

func newDiskTxResolver(repoRoot, hintRel string) *analyzer.TxPackageResolver {
	return fingerprints.NewDiskTxResolver(repoRoot, hintRel)
}

func collectDiskDependentTxGoFiles(repoRoot string, classifier *analyzer.RepoFileClassifier, changes []worktree.DirtyChange) []string {
	return fingerprints.CollectDiskDependentTxGoFiles(repoRoot, classifier, changes)
}

func newV3LockView(images map[string]v3FileImage) *v3LockView {
	return fingerprints.NewV3LockView(images)
}

func reanchorSiteInstances(st *SessionStateV2, oldSites, newSites []SiteObservationV2) {
	fingerprints.ReanchorSiteInstances(st, oldSites, newSites)
}

func resolveObservedSites(st *SessionStateV2, resolved []SiteObservationV2, reason string) {
	fingerprints.ResolveObservedSites(st, resolved, reason)
}

func (e *Engine) scanGoLockPackage(dir string, images map[string]v3FileImage) fingerprints.V3LockPackage {
	return fingerprints.ScanGoLockPackage(e.opts.RepoRoot, dir, images)
}

func filterTxBoundarySites(sites []SiteObservationV2) []SiteObservationV2 {
	return reconcile.FilterTxBoundarySites(sites)
}

func checkAndConsumeBudget(st *SessionStateV2, tokens int, isNovelScene bool, isBlocking bool) (allowed bool, usedNovelty bool) {
	return reconcile.CheckAndConsumeBudget(st, tokens, isNovelScene, isBlocking)
}

func isCandidateAdapterPath(rel string) bool {
	return reconcile.IsCandidateAdapterPath(rel)
}

func isSourceParsableForTrackBClose(norm string, src []byte, goSQLParseOK bool) bool {
	return reconcile.IsSourceParsableForTrackBClose(norm, src, goSQLParseOK)
}

func reconcileFileTrackBObligationsWithLedger(ledger *ruleInstanceLedger, norm string, obs []crosslang.TrackBAnchorObligation, allowAutoClose bool, closeReason string) []crosslang.TrackBAnchorObligation {
	return reconcile.ReconcileFileTrackBObligationsWithLedger(ledger, norm, obs, allowAutoClose, closeReason)
}

func resolveFileTrackBDeleted(st *SessionStateV2, rel, reason string) {
	reconcile.ResolveFileTrackBDeleted(st, rel, reason)
}

func probeRepoProfile(repoRoot string) RepoProfileV2 {
	return reconcile.ProbeRepoProfile(repoRoot)
}
