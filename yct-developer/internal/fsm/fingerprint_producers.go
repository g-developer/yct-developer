package fsm

import (
	"encoding/json"
	"go/ast"
	"go/token"
	"sort"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
)

const (
	unboundedQueryFingerprint = "unbounded_query_or_pagination"
	txBoundaryFingerprint     = "tx_boundary_and_rollback_ctx"
)

var sqlSiteProducers = []struct {
	id  string
	run func(string, string) []SiteObservationV2
}{
	{"sql_upsert_partial_overwrite", sqlUpsertSites},
	{"temporal_history_in_place_mutation", sqlHistorySites},
	{unboundedQueryFingerprint, unboundedSQLSites},
}

var legacyGoProducers = []struct {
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

var wireFingerprintProducer = struct {
	id      string
	compare func(*analyzer.GoWireShape, *analyzer.GoWireShape) []string
}{"public_wire_compat_mutation", analyzer.ChangedGoWireFields}

// FingerprintProducerIDs enumerates the callbacks used by static extraction and S3 comparison.
func FingerprintProducerIDs() []string {
	ids := map[string]bool{
		wireFingerprintProducer.id: true,
		txBoundaryFingerprint:      true,
	}
	for _, producer := range topologyProducers {
		ids[producer.id] = true
	}
	for _, producer := range sqlSiteProducers {
		ids[producer.id] = true
	}
	for _, producer := range legacyGoProducers {
		for _, id := range producer.ids {
			ids[id] = true
		}
	}
	for _, producer := range narrowGoProducers {
		ids[producer.id] = true
	}
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func unboundedSQLSites(rel, text string) []SiteObservationV2 {
	if !analyzer.IsSimpleUnboundedSelect(text) {
		return nil
	}
	const symbol = "sql.statement"
	cid := stableConstructID(unboundedQueryFingerprint, "standalone_unbounded_select")
	return []SiteObservationV2{{
		SiteID: "site_" + cid[:12], RelPath: rel, QualifiedSymbol: symbol,
		ConstructIdentity: cid, Fingerprint: unboundedQueryFingerprint, Confidence: "medium",
	}}
}

func addWireTransitionSites(rel string, next *BlobFingerprintResult, prev *BlobFingerprintResult, tracked *FileFingerprintStateV2) {
	if prev == nil || prev.ParseStatus != ParseStatusOK || next.ParseStatus != ParseStatusOK {
		return
	}
	active := make(map[string]bool)
	if tracked != nil {
		for _, site := range tracked.Sites {
			if site.Fingerprint == wireFingerprintProducer.id {
				active[site.QualifiedSymbol] = true
			}
		}
	}
	for _, field := range wireFingerprintProducer.compare(prev.WireShape, next.WireShape) {
		if active[field] {
			continue
		}
		cid := wireBaselineID(prev.WireShape, field)
		next.Sites = append(next.Sites, SiteObservationV2{
			SiteID: "site_" + cid[:12], RelPath: rel, QualifiedSymbol: field,
			ConstructIdentity: cid, Fingerprint: wireFingerprintProducer.id, Confidence: "medium",
		})
	}
}

func wireBaselineID(shape *analyzer.GoWireShape, field string) string {
	if shape != nil {
		if value, ok := shape.Fields[field]; ok {
			value.ExplicitJSON = false
			raw, _ := json.Marshal(value)
			return stableConstructID(wireFingerprintProducer.id, shape.Package+"."+field+"="+string(raw))
		}
	}
	return ""
}

func wireFieldRestored(shape *analyzer.GoWireShape, site SiteObservationV2) bool {
	baseline := wireBaselineID(shape, site.QualifiedSymbol)
	return baseline != "" && baseline == site.ConstructIdentity
}

func wireRiskBeforeEdit(pre *BlobFingerprintResult, restored *analyzer.GoWireShape, site SiteObservationV2) bool {
	if pre.ParseStatus != ParseStatusOK || pre.WireShape == nil || pre.WireShape.Package != restored.Package {
		return false
	}
	if _, ok := pre.WireShape.Fields[site.QualifiedSymbol]; !ok || wireFieldRestored(pre.WireShape, site) {
		return false
	}
	for _, field := range wireFingerprintProducer.compare(pre.WireShape, restored) {
		if field == site.QualifiedSymbol {
			return true
		}
	}
	return false
}
