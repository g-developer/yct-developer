package retrieval

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestV1BinaryAgainstV2CollectionFailsLoud(t *testing.T) {
	// Mock local HTTP Qdrant server (zero contact with live 127.0.0.1:6333).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/collections/yct_evidence_active":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": map[string]any{
					"status":       "green",
					"points_count": 40722,
					"config": map[string]any{
						"params": map[string]any{
							"vectors":        map[string]any{"dense": map[string]any{"size": 512}},
							"sparse_vectors": map[string]any{"sparse": map[string]any{}},
						},
					},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/collections/yct_meta_active/points/scroll":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": map[string]any{
					"points": []map[string]any{
						{
							"id": "meta-v2",
							"payload": map[string]any{
								"record_type":    "meta",
								"schema_version": "yct-qdrant-v2",
								"generation_id":  "v2-g1",
							},
						},
					},
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"points": []any{}, "count": 0}})
		}
	}))
	defer srv.Close()

	// 1. Direct schema compatibility guard check
	if err := CheckV1CollectionSchemaCompat("yct-qdrant-v2"); err == nil {
		t.Fatalf("expected CheckV1CollectionSchemaCompat to fail on yct-qdrant-v2")
	}
	if err := CheckV1CollectionSchemaCompat("2.1"); err == nil {
		t.Fatalf("expected CheckV1CollectionSchemaCompat to fail on 2.1")
	}
	if err := CheckV1CollectionSchemaCompat("yct-qdrant-v1"); err != nil {
		t.Fatalf("expected yct-qdrant-v1 to be allowed, got: %v", err)
	}

	// 2. Engine.Query against v2 meta_collection MUST fail loud (never silently return 0 recall as online(empty))
	eng := NewEngine()
	eng.HTTPClient = srv.Client()
	pol := policy.DefaultPolicy()
	pol.Retrieval.QdrantURL = srv.URL
	pol.Retrieval.Collection = "yct_evidence_active"
	pol.Retrieval.MetaCollection = "yct_meta_active"

	res := eng.Query(context.Background(), QueryRequest{
		Stage:     policy.StagePreFlight,
		Language:  "go",
		QueryText: "cache negative result poisoning",
		ReadOnly:  true,
	}, pol, "")
	if !strings.HasPrefix(res.QdrantStatus, "error:schema-version-mismatch") {
		t.Fatalf("expected loud schema-version-mismatch status, got %q", res.QdrantStatus)
	}
	if !res.CoverageGap || len(res.CoverageGaps) == 0 {
		t.Fatalf("expected explicit CoverageGap on v1-vs-v2 mismatch, got %+v", res)
	}

	// 3. InspectQdrantSchemaWithMeta MUST emit an explicit warning on schema_version >= 2
	rep := InspectQdrantSchemaWithMeta(context.Background(), srv.URL, "yct_evidence_active", "yct_meta_active")
	if rep.SchemaVersion != "yct-qdrant-v2" {
		t.Fatalf("expected schema_version=yct-qdrant-v2, got %q", rep.SchemaVersion)
	}
	foundWarn := false
	for _, w := range rep.Warnings {
		if strings.Contains(w, "yct-qdrant-v2") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("expected InspectQdrantSchemaWithMeta warning for v2 schema, got %+v", rep.Warnings)
	}
}
