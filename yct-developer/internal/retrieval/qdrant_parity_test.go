package retrieval

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckQdrantCatalogParityDetectsStaleAndFresh(t *testing.T) {
	root := t.TempDir()
	catDir := filepath.Join(root, "catalog")
	if err := os.MkdirAll(catDir, 0o755); err != nil {
		t.Fatal(err)
	}
	srcBytes := []byte(`{"sources":[{"id":"s1"}]}`)
	assetBytes := []byte(`{"assets":[{"asset_id":"a1"}]}`)
	if err := os.WriteFile(filepath.Join(catDir, "source-map.json"), srcBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(catDir, "asset-map.json"), assetBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	sumHex := func(b []byte) string {
		h := sha256.Sum256(b)
		return hex.EncodeToString(h[:])
	}

	fresh := SchemaCheckReport{
		Status:       "green",
		MetaStatus:   "ok",
		SourceMapSHA: sumHex(srcBytes),
		AssetMapSHA:  sumHex(assetBytes),
	}
	CheckQdrantCatalogParity(&fresh, root)
	if fresh.Stale || len(fresh.Warnings) != 0 {
		t.Fatalf("expected fresh parity report, got: %+v", fresh)
	}

	stale := SchemaCheckReport{
		Status:       "green",
		MetaStatus:   "ok",
		SourceMapSHA: "deadbeef12345678",
		AssetMapSHA:  sumHex(assetBytes),
	}
	CheckQdrantCatalogParity(&stale, root)
	if !stale.Stale || !strings.Contains(stale.StaleReason, "source_map_sha256 mismatch") {
		t.Fatalf("expected stale warning on SHA mismatch, got: %+v", stale)
	}
}

func TestExpandQuerySynonymsCoversLinuxAndNetwork(t *testing.T) {
	tokens := expandQuerySynonyms(tokenize("kernel epoll mmap cgroup tcp fsync"))
	for _, want := range []string{"epoll", "reactor", "sendfile", "splice", "ulimit", "somaxconn", "so_reuseport", "o_direct", "writeback"} {
		if _, ok := tokens[want]; !ok {
			t.Fatalf("expected synonym %q in expanded tokens %+v", want, tokens)
		}
	}
}
