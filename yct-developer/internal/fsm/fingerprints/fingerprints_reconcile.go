package fingerprints

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"path/filepath"
	"strings"
	"time"
)

type siteReconcileLookup struct {
	newObs         state.BlobFingerprintResult
	preEditObs     *state.BlobFingerprintResult
	newByScope     map[string]state.SiteObservationV2
	newByConstruct map[string]state.SiteObservationV2
	preByConstruct map[string]bool
	matched        map[string]bool
}

// ReconcileFileObservation implements the P0-C site-level observation iron law:
//  1. If newObs.ParseStatus != "ok": freeze previous trusted baseline, keep ALL open sites, emit delta_suppressed="parse_error" (NEVER auto-resolve!).
//  2. If preEditSites is non-nil (parallel agent attribution): only sites absent in post AND present in preEditSites
//     count as removed by THIS edit; foreign removals not touched by this edit are not falsely credited!
//  3. Function split resilience: if a site disappears under old qualified_symbol but an identical
//     (rel_path, construct_identity, fingerprint) appears under a new qualified_symbol in the same file, migrate identity cleanly!
//  4. Auto-resolve requires 2 consecutive `parse_status == "ok"` observations where the site is absent (`clean_absent_count >= 2`).
func ReconcileFileObservation(
	prev *state.FileFingerprintStateV2,
	newObs state.BlobFingerprintResult,
	preEditObs *state.BlobFingerprintResult,
	turnIndex int,
) (state.FileFingerprintStateV2, state.SiteDeltaResult) {
	// P0-C IRON LAW: Incomplete/broken parse NEVER clears alerts or updates trusted baseline!
	if newObs.ParseStatus != state.ParseStatusOK {
		return freezeUnparsedFileState(prev, newObs, turnIndex)
	}

	trustedSHA := newObs.BlobSHA256
	prevSites := []state.SiteObservationV2(nil)
	if prev != nil {
		prevSites = prev.Sites
	}
	lookup := buildSiteReconcileLookup(newObs, preEditObs)
	nextSites, delta := reconcilePrevSites(prevSites, lookup)
	nextSites = appendIntroducedSites(newObs.Sites, lookup, nextSites, &delta)
	delta.BaselineUpdated = true
	if nextSites == nil {
		nextSites = []state.SiteObservationV2{}
	}
	return state.FileFingerprintStateV2{
		BlobSHA256:            newObs.BlobSHA256,
		ParseStatus:           state.ParseStatusOK,
		LastTrustedBlobSHA256: &trustedSHA,
		Sites:                 nextSites,
		UpdatedAtTurn:         turnIndex,
	}, delta
}

func freezeUnparsedFileState(prev *state.FileFingerprintStateV2, newObs state.BlobFingerprintResult, turnIndex int) (state.FileFingerprintStateV2, state.SiteDeltaResult) {
	delta := state.SiteDeltaResult{DeltaSuppressed: "parse_error"}
	if prev == nil {
		return state.FileFingerprintStateV2{
			BlobSHA256:            newObs.BlobSHA256,
			ParseStatus:           newObs.ParseStatus,
			LastTrustedBlobSHA256: nil,
			Sites:                 []state.SiteObservationV2{},
			UpdatedAtTurn:         turnIndex,
		}, delta
	}
	frozen := *prev
	frozen.BlobSHA256 = newObs.BlobSHA256
	frozen.ParseStatus = newObs.ParseStatus
	frozen.UpdatedAtTurn = turnIndex
	// 保留可信站点；失败观测中断连续干净计数。
	frozen.Sites = append([]state.SiteObservationV2(nil), prev.Sites...)
	for i := range frozen.Sites {
		frozen.Sites[i].CleanAbsentCount = 0
	}
	delta.Persisted = append([]state.SiteObservationV2(nil), frozen.Sites...)
	return frozen, delta
}

func buildSiteReconcileLookup(newObs state.BlobFingerprintResult, preEditObs *state.BlobFingerprintResult) siteReconcileLookup {
	newByScope := make(map[string]state.SiteObservationV2, len(newObs.Sites))
	newByConstruct := make(map[string]state.SiteObservationV2, len(newObs.Sites))
	for _, ns := range newObs.Sites {
		ns.CleanAbsentCount = 0
		newByScope[state.SiteScopeKey(ns)] = ns
		newByConstruct[ns.Fingerprint+"|"+ns.ConstructIdentity] = ns
	}
	var preByConstruct map[string]bool
	if preEditObs != nil && preEditObs.ParseStatus == state.ParseStatusOK {
		preByConstruct = make(map[string]bool, len(preEditObs.Sites))
		for _, ps := range preEditObs.Sites {
			preByConstruct[ps.Fingerprint+"|"+ps.ConstructIdentity] = true
		}
	}
	return siteReconcileLookup{
		newObs:         newObs,
		preEditObs:     preEditObs,
		newByScope:     newByScope,
		newByConstruct: newByConstruct,
		preByConstruct: preByConstruct,
		matched:        make(map[string]bool, len(newObs.Sites)),
	}
}

func reconcilePrevSites(prevSites []state.SiteObservationV2, lookup siteReconcileLookup) ([]state.SiteObservationV2, state.SiteDeltaResult) {
	var nextSites []state.SiteObservationV2
	var delta state.SiteDeltaResult
	for _, ps := range prevSites {
		ckey := ps.Fingerprint + "|" + ps.ConstructIdentity
		if ns, ok := matchPersistedSite(ps, ckey, lookup); ok {
			nextSites = append(nextSites, ns)
			delta.Persisted = append(delta.Persisted, ns)
			lookup.matched[ckey] = true
			continue
		}
		if !isConfirmedSiteAbsent(ps, ckey, lookup) {
			ps.CleanAbsentCount = 0
			nextSites = append(nextSites, ps)
			delta.Persisted = append(delta.Persisted, ps)
			continue
		}
		// Increment clean_absent_count; auto-resolve ONLY on 2 consecutive clean parses!
		updated := ps
		updated.CleanAbsentCount++
		if updated.CleanAbsentCount >= 2 {
			delta.ResolvedSites = append(delta.ResolvedSites, updated)
		} else {
			nextSites = append(nextSites, updated)
			delta.Persisted = append(delta.Persisted, updated)
		}
	}
	return nextSites, delta
}

func matchPersistedSite(ps state.SiteObservationV2, ckey string, lookup siteReconcileLookup) (state.SiteObservationV2, bool) {
	if ns, ok := lookup.newByScope[state.SiteScopeKey(ps)]; ok {
		ns.CleanAbsentCount = 0
		return ns, true
	}
	// Function split preservation: same construct_identity & fingerprint moved to another symbol in same file!
	if ns, ok := lookup.newByConstruct[ckey]; ok {
		ns.SiteID = ps.SiteID
		ns.CleanAbsentCount = 0
		return ns, true
	}
	return state.SiteObservationV2{}, false
}

func isConfirmedSiteAbsent(ps state.SiteObservationV2, ckey string, lookup siteReconcileLookup) bool {
	if ps.Fingerprint == WireFingerprintProducerID {
		return WireFieldRestored(lookup.newObs.WireShape, ps) &&
			(lookup.preEditObs == nil || WireRiskBeforeEdit(lookup.preEditObs, lookup.newObs.WireShape, ps))
	}
	return lookup.preEditObs == nil || lookup.preByConstruct[ckey]
}

func appendIntroducedSites(
	newSites []state.SiteObservationV2,
	lookup siteReconcileLookup,
	nextSites []state.SiteObservationV2,
	delta *state.SiteDeltaResult,
) []state.SiteObservationV2 {
	for _, ns := range newSites {
		ckey := ns.Fingerprint + "|" + ns.ConstructIdentity
		if lookup.matched[ckey] {
			continue
		}
		ns.CleanAbsentCount = 0
		nextSites = append(nextSites, ns)
		if lookup.preByConstruct != nil && lookup.preByConstruct[ckey] {
			delta.Persisted = append(delta.Persisted, ns)
			continue
		}
		delta.Introduced = append(delta.Introduced, ns)
	}
	return nextSites
}

// 同一站点跨函数重定位时同步账本和冷却键，避免留下旧符号的悬挂义务。
func ReanchorSiteInstances(st *state.SessionStateV2, previous, next []state.SiteObservationV2) {
	byID := make(map[string]state.SiteObservationV2, len(next))
	for _, site := range next {
		byID[site.SiteID] = site
	}
	for _, old := range previous {
		site, ok := byID[old.SiteID]
		if !ok || state.SiteScopeKey(old) == state.SiteScopeKey(site) {
			continue
		}
		oldScope, newScope := state.SiteScopeKey(old), state.SiteScopeKey(site)
		for i := range st.RuleInstances {
			inst := &st.RuleInstances[i]
			if inst.ScopeKey != oldScope {
				continue
			}
			inst.ScopeKey = newScope
			oldKey := state.CooldownKey(st.ContextID, inst.EntityID, oldScope)
			if ce, ok := st.CooldownRegistry[oldKey]; ok {
				st.CooldownRegistry[state.CooldownKey(st.ContextID, inst.EntityID, newScope)] = ce
				delete(st.CooldownRegistry, oldKey)
			}
		}
	}
}

func ResolveObservedSites(st *state.SessionStateV2, sites []state.SiteObservationV2, reason string) {
	for _, site := range sites {
		scope := state.SiteScopeKey(site)
		for i := range st.RuleInstances {
			inst := &st.RuleInstances[i]
			if inst.ScopeKey != scope || inst.ObligationStatus != "open_required" {
				continue
			}
			inst.ObligationStatus = "resolved"
			inst.DisplayState = "RESOLVED"
			inst.AutoResolvedReason = &reason
			inst.LastTransitionAt = time.Now().UTC().Format(time.RFC3339)
			key := state.CooldownKey(st.ContextID, inst.EntityID, scope)
			if ce, ok := st.CooldownRegistry[key]; ok && ce.RearmEligible {
				delete(st.CooldownRegistry, key)
			}
		}
	}
}

// MigrateFileRename migrates file_fingerprints, rule_instances, and cooldown_registry entries
// when a file is moved/renamed (`git diff -M` or identical blob SHA), preventing dangling FIRED obligations.
func MigrateFileRename(st *state.SessionStateV2, oldRel, newRel string) int {
	oldNorm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(oldRel), "./"))
	newNorm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(newRel), "./"))
	if oldNorm == "" || newNorm == "" || oldNorm == newNorm {
		return 0
	}
	migrated := 0
	if fpState, ok := st.FileFingerprints[oldNorm]; ok {
		for i := range fpState.Sites {
			fpState.Sites[i].RelPath = newNorm
		}
		st.FileFingerprints[newNorm] = fpState
		delete(st.FileFingerprints, oldNorm)
		migrated++
	}
	oldPrefix := oldNorm + "::"
	newPrefix := newNorm + "::"
	for i := range st.RuleInstances {
		if strings.HasPrefix(st.RuleInstances[i].ScopeKey, oldPrefix) {
			oldScope := st.RuleInstances[i].ScopeKey
			newScope := newPrefix + strings.TrimPrefix(oldScope, oldPrefix)
			st.RuleInstances[i].ScopeKey = newScope
			migrated++
			// Migrate matching cooldown entry key too.
			oldCK := state.CooldownKey(st.ContextID, st.RuleInstances[i].EntityID, oldScope)
			newCK := state.CooldownKey(st.ContextID, st.RuleInstances[i].EntityID, newScope)
			if ce, ok := st.CooldownRegistry[oldCK]; ok {
				st.CooldownRegistry[newCK] = ce
				delete(st.CooldownRegistry, oldCK)
			}
		}
	}
	return migrated
}
