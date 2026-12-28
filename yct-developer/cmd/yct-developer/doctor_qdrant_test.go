package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestDoctorInspectAndCheckParityFlagsStaleQdrant(t *testing.T) {
	root := t.TempDir()
	catDir := filepath.Join(root, "catalog")
	if err := os.MkdirAll(catDir, 0o755); err != nil {
		t.Fatal(err)
	}
	srcBytes := []byte(`{"sources":[{"id":"new_linux_book"}]}`)
	assetBytes := []byte(`{"assets":[{"asset_id":"asset_go_perf"}]}`)
	if err := os.WriteFile(filepath.Join(catDir, "source-map.json"), srcBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(catDir, "asset-map.json"), assetBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	sumAsset := sha256.Sum256(assetBytes)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/collections/yct_rules_v1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": map[string]any{
					"status":       "green",
					"points_count": 43690,
					"config": map[string]any{
						"params": map[string]any{
							"vectors":        map[string]any{"dense": map[string]any{"size": 512}},
							"sparse_vectors": map[string]any{"sparse": map[string]any{}},
						},
					},
				},
			})
		case "/collections/yct_meta_v1/points/scroll":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": map[string]any{
					"points": []map[string]any{{
						"payload": map[string]any{
							"schema_version":    "yct-qdrant-v1",
							"built_at":          "2026-12-11T03:42:15Z",
							"source_map_sha256": "stale0000000000",
							"asset_map_sha256":  hex.EncodeToString(sumAsset[:]),
							"rule_count":        43690,
							"idf_map_json":      `{"linux":1.5}`,
						},
					}},
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"count": 10}})
		}
	}))
	defer srv.Close()

	pol := policy.DefaultPolicy()
	pol.Retrieval.QdrantURL = srv.URL
	pol.Retrieval.Collection = "yct_rules_v1"
	pol.Retrieval.MetaCollection = "yct_meta_v1"

	rep := doctorInspectAndCheckParity(context.Background(), pol, root)
	if !rep.Stale || rep.RuleCount != 43690 {
		t.Fatalf("expected stale Qdrant parity report, got: %+v", rep)
	}
}
