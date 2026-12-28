package retrieval

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// CheckQdrantCatalogParity compares a live SchemaCheckReport against catalog SHA256 hashes under skillRoot.
func CheckQdrantCatalogParity(rep *SchemaCheckReport, skillRoot string) {
	if !canCheckCatalogParity(rep, skillRoot) {
		return
	}
	srcSHA := readExpectedCatalogSHA(filepath.Join(skillRoot, "catalog", "source-map.json"), &rep.ExpectedSourceSHA)
	assetSHA := readExpectedCatalogSHA(filepath.Join(skillRoot, "catalog", "asset-map.json"), &rep.ExpectedAssetSHA)
	var reasons []string
	appendParityMismatch("source_map_sha256", srcSHA, rep.SourceMapSHA, &reasons)
	appendParityMismatch("asset_map_sha256", assetSHA, rep.AssetMapSHA, &reasons)
	if len(reasons) > 0 {
		rep.Stale = true
		rep.StaleReason = strings.Join(reasons, "; ")
		rep.Warnings = append(rep.Warnings, "qdrant index stale: "+rep.StaleReason+"; sync or rebuild Qdrant index")
	}
}

func canCheckCatalogParity(rep *SchemaCheckReport, skillRoot string) bool {
	return rep != nil && strings.TrimSpace(skillRoot) != "" && rep.Status != "offline" && rep.MetaStatus == "ok"
}

func readExpectedCatalogSHA(path string, dst *string) string {
	sha, err := fileSHA256Hex(path)
	if err != nil {
		return ""
	}
	*dst = sha
	return sha
}

func appendParityMismatch(field, expected, actual string, reasons *[]string) {
	if expected == "" || actual == "" || expected == actual {
		return
	}
	*reasons = append(*reasons, fmt.Sprintf("%s mismatch (qdrant=%s catalog=%s)", field, shortSHA(actual), shortSHA(expected)))
}

func shortSHA(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:12]
}

func fileSHA256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
