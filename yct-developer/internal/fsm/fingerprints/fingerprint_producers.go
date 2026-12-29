package fingerprints

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"encoding/json"
	"go/ast"
	"go/token"
	"sort"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
)

const (
	UnboundedQueryFingerprint = "unbounded_query_or_pagination"
	TxBoundaryFingerprint     = "tx_boundary_and_rollback_ctx"
)

var SQLSiteProducers = []struct {
	id  string
	run func(string, string) []state.SiteObservationV2
}{
	{"sql_upsert_partial_overwrite", sqlUpsertSites},
	{"temporal_history_in_place_mutation", sqlHistorySites},
	{UnboundedQueryFingerprint, UnboundedSQLSites},
}

var LegacyGoProducers = []struct {
	ids []string
	run func(*ast.FuncDecl, string, string, *token.FileSet, func(string, string, string, string))
}{
	{[]string{"negative_result_caching"}, detectGoNegativeResultCaching},
	{[]string{"nested_timeout_truncation", "missing_deadline_propagation"}, func(fn *ast.FuncDecl, sym, src string, fset *token.FileSet, add func(string, string, string, string)) {
		detectGoTimeoutSites(fn, sym, funcHasContextParam(fn), src, fset, add)
	}},
	{[]string{"lock_across_blocking_io"}, detectGoLockIOSites},
	{[]string{"unbounded_subprocess_pipe", "unbounded_payload_memory", "sql_upsert_partial_overwrite", "symlink_traversal_guard"}, detectGoOtherDeterministicSites},
}

const WireFingerprintProducerID = "public_wire_compat_mutation"

var WireFingerprintProducer = struct {
	ID      string
	Compare func(*analyzer.GoWireShape, *analyzer.GoWireShape) []string
}{WireFingerprintProducerID, analyzer.ChangedGoWireFields}

// FingerprintProducerIDs enumerates the callbacks used by static extraction and S3 comparison.
func BaseFingerprintProducerIDs(extraIDs ...string) []string {
	ids := map[string]bool{
		WireFingerprintProducerID: true,
		TxBoundaryFingerprint:      true,
	}
	for _, id := range extraIDs {
		ids[id] = true
	}
	for _, producer := range SQLSiteProducers {
		ids[producer.id] = true
	}
	for _, producer := range LegacyGoProducers {
		for _, id := range producer.ids {
			ids[id] = true
		}
	}
	for _, producer := range NarrowGoProducers {
		ids[producer.id] = true
	}
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func UnboundedSQLSites(rel, text string) []state.SiteObservationV2 {
	if !analyzer.IsSimpleUnboundedSelect(text) {
		return nil
	}
	const symbol = "sql.statement"
	cid := StableConstructID(UnboundedQueryFingerprint, "standalone_unbounded_select")
	return []state.SiteObservationV2{{
		SiteID: "site_" + cid[:12], RelPath: rel, QualifiedSymbol: symbol,
		ConstructIdentity: cid, Fingerprint: UnboundedQueryFingerprint, Confidence: "medium",
	}}
}

func AddWireTransitionSites(rel string, next *state.BlobFingerprintResult, prev *state.BlobFingerprintResult, tracked *state.FileFingerprintStateV2) {
	if prev == nil || prev.ParseStatus != state.ParseStatusOK || next.ParseStatus != state.ParseStatusOK {
		return
	}
	active := make(map[string]bool)
	if tracked != nil {
		for _, site := range tracked.Sites {
			if site.Fingerprint == WireFingerprintProducerID {
				active[site.QualifiedSymbol] = true
			}
		}
	}
	for _, field := range WireFingerprintProducer.Compare(prev.WireShape, next.WireShape) {
		if active[field] {
			continue
		}
		cid := WireBaselineID(prev.WireShape, field)
		next.Sites = append(next.Sites, state.SiteObservationV2{
			SiteID: "site_" + cid[:12], RelPath: rel, QualifiedSymbol: field,
			ConstructIdentity: cid, Fingerprint: WireFingerprintProducerID, Confidence: "medium",
		})
	}
}

func WireBaselineID(shape *analyzer.GoWireShape, field string) string {
	if shape != nil {
		if value, ok := shape.Fields[field]; ok {
			value.ExplicitJSON = false
			raw, _ := json.Marshal(value)
			return StableConstructID(WireFingerprintProducerID, shape.Package+"."+field+"="+string(raw))
		}
	}
	return ""
}

func WireFieldRestored(shape *analyzer.GoWireShape, site state.SiteObservationV2) bool {
	baseline := WireBaselineID(shape, site.QualifiedSymbol)
	return baseline != "" && baseline == site.ConstructIdentity
}

func WireRiskBeforeEdit(pre *state.BlobFingerprintResult, restored *analyzer.GoWireShape, site state.SiteObservationV2) bool {
	if pre.ParseStatus != state.ParseStatusOK || pre.WireShape == nil || pre.WireShape.Package != restored.Package {
		return false
	}
	if _, ok := pre.WireShape.Fields[site.QualifiedSymbol]; !ok || WireFieldRestored(pre.WireShape, site) {
		return false
	}
	for _, field := range WireFingerprintProducer.Compare(pre.WireShape, restored) {
		if field == site.QualifiedSymbol {
			return true
		}
	}
	return false
}
