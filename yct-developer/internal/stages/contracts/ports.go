package contracts

import (
	"context"
	"reflect"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/yctca"
)

// GoLoads aliases analyzer.GoLoads for CLI callers driving stage entrypoints.
type GoLoads = analyzer.GoLoads

// NewGoLoads constructs a shared lazy Go workspace loader for stage entrypoints.
func NewGoLoads(ctx context.Context) *GoLoads {
	return analyzer.NewGoLoads(ctx)
}

// FormatSkippedSummary formats skipped file counts by classification.
func FormatSkippedSummary(skipped map[string]int) string {
	return analyzer.FormatSkippedSummary(skipped)
}

// CodeIntelClient defines the consumer-owned port required by stages for
// structural coverage, prior art, caller fan-in, and affected-test discovery (DIP).
type CodeIntelClient interface {
	Coverage(ctx context.Context, root string) yctca.CoverageSummary
	Prior(ctx context.Context, root string, keywords []string, symbol string, limit int) yctca.PriorResult
	SymbolImpact(ctx context.Context, root, symbol string, maxDepth int) yctca.ImpactReport
	SymbolCallersFast(ctx context.Context, root, symbol string, limit int) yctca.ImpactReport
	AffectedTests(ctx context.Context, root string, files []string) yctca.AffectedTestsResult
}

// RuleRetriever defines the consumer-owned port required by stages for
// rule recall and session deduplication state updates (DIP).
type RuleRetriever interface {
	Query(ctx context.Context, req retrieval.QueryRequest, pol policy.Policy, root string) retrieval.QueryResult
	MarkSeen(root string, stage policy.Stage, sessionID string, pol policy.Policy, rules []retrieval.RuleItem)
}

// PreArchReviewInput packages Pre-Flight architecture artifacts for review.
type PreArchReviewInput struct {
	Plan        PlanInput
	Opts        PreOptions
	MigSnippets []string
	Docs        []LoadedDesignArtifact
	Flowcharts  []PlanFlowchart
}

// ResolveCodeIntelClient returns ca when non-nil or a default yctca client.
func ResolveCodeIntelClient(ca CodeIntelClient) CodeIntelClient {
	if IsNilInterface(ca) {
		return yctca.NewClient()
	}
	return ca
}

// IsNilInterface reports whether an interface value is nil or holds a typed nil pointer/slice/map/func.
func IsNilInterface(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Ptr, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func:
		return rv.IsNil()
	}
	return false
}
