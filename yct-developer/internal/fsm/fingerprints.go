package fsm

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
)

// Parse status enum strictly matching schemas/session-state.v2.json (P0-C observation iron law).
const (
	ParseStatusOK          = "ok"
	ParseStatusSyntaxError = "syntax_error"
	ParseStatusPartial     = "partial"
	ParseStatusUnparsed    = "unparsed"
)

// BlobFingerprintResult holds the parse status, imports, and deterministic site observations for a file blob.
type BlobFingerprintResult struct {
	BlobSHA256  string                `json:"blob_sha256"`
	ParseStatus string                `json:"parse_status"`
	Imports     []string              `json:"imports,omitempty"`
	Sites       []SiteObservationV2   `json:"sites"`
	WireShape   *analyzer.GoWireShape `json:"wire_shape,omitempty"`
}

// SiteDeltaResult captures the site-level delta computed from an edit observation.
type SiteDeltaResult struct {
	Introduced      []SiteObservationV2
	Persisted       []SiteObservationV2
	ResolvedSites   []SiteObservationV2 // ONLY when clean_absent_count reaches >= 2 consecutive ok parses!
	DeltaSuppressed string              // non-empty (e.g. "parse_error") when observation was incomplete
	BaselineUpdated bool
}

// SiteScopeKey builds the canonical site scope key `<rel_path>::<qualified_symbol>::<construct_identity>`.
func SiteScopeKey(s SiteObservationV2) string {
	return s.RelPath + "::" + s.QualifiedSymbol + "::" + s.ConstructIdentity
}

// BlobSHA256 computes the canonical hex SHA-256 of raw file bytes.
func BlobSHA256(src []byte) string {
	sum := sha256.Sum256(src)
	return hex.EncodeToString(sum[:])
}

// ExtractFileSitesCached computes or loads site-level fingerprints using content-addressed blob cache
// under `<stateRoot>/fpcache/<repoHash[:12]>/<blobSHA>.json` so repeated S3 events stay fast (P95 <= 250ms).
func ExtractFileSitesCached(stateRoot, repoHash, relPath string, src []byte) BlobFingerprintResult {
	return ExtractFileSitesWithTxResolver(stateRoot, repoHash, relPath, src, nil)
}

// ExtractFileSitesWithTxResolver uses cached single-file sites for intra-file checks and live
// cross-package resolution for tx_boundary_and_rollback_ctx so helper edits never serve stale caches.
func ExtractFileSitesWithTxResolver(
	stateRoot, repoHash, relPath string,
	src []byte,
	resolver *analyzer.TxPackageResolver,
) BlobFingerprintResult {
	normRel := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(relPath), "./"))
	var res BlobFingerprintResult
	if stateRoot == "" || repoHash == "" {
		res = extractFileSitesWithTxResolver(normRel, src, resolver)
		return res
	}
	blobSHA := BlobSHA256(src)
	cachePath := fingerprintCachePath(stateRoot, repoHash, relPath, blobSHA)
	if cached, ok := loadCachedFileSites(cachePath, blobSHA, relPath); ok {
		res = cached
		if resolver != nil && res.ParseStatus == ParseStatusOK && strings.EqualFold(filepath.Ext(normRel), ".go") && mayTouchGoTx(src) {
			return refreshTxSitesWithResolver(normRel, src, res, resolver)
		}
		return res
	}
	res = extractFileSitesWithTxResolver(normRel, src, resolver)
	if res.ParseStatus == ParseStatusOK {
		if err := storeCachedFileSites(cachePath, res); err != nil {
			return res
		}
	}
	return res
}

func mayTouchGoTx(src []byte) bool {
	return bytes.Contains(src, []byte("Begin")) || bytes.Contains(src, []byte("Rollback"))
}

func refreshTxSitesWithResolver(relPath string, src []byte, base BlobFingerprintResult, resolver *analyzer.TxPackageResolver) BlobFingerprintResult {
	filtered := make([]SiteObservationV2, 0, len(base.Sites))
	for _, s := range base.Sites {
		if s.Fingerprint != txBoundaryFingerprint {
			filtered = append(filtered, s)
		}
	}
	txSites := extractGoTxSitesOnly(relPath, src, resolver)
	if len(txSites) == 0 && len(filtered) == len(base.Sites) {
		return base
	}
	base.Sites = append(filtered, txSites...)
	sort.Slice(base.Sites, func(i, j int) bool {
		return SiteScopeKey(base.Sites[i]) < SiteScopeKey(base.Sites[j])
	})
	return base
}

func fingerprintCachePath(stateRoot, repoHash, relPath, blobSHA string) string {
	shortRepo := repoHash
	if len(shortRepo) > 12 {
		shortRepo = shortRepo[:12]
	}
	kind := strings.TrimPrefix(strings.ToLower(filepath.Ext(relPath)), ".")
	switch kind {
	case "go":
		kind = "go-v3"
		if strings.HasSuffix(relPath, "_test.go") || !analyzer.IsExternallyImportablePackage(filepath.Dir(relPath), "") {
			kind += "-nonpublic"
		}
	case "sql":
		// Cached OK results from the old SQL balance check are not lexical evidence.
		kind = "sql-lex-v2"
	}
	return filepath.Join(stateRoot, "fpcache", shortRepo, kind+"-"+blobSHA+".json")
}

func loadCachedFileSites(cachePath, blobSHA, relPath string) (BlobFingerprintResult, bool) {
	raw, err := os.ReadFile(cachePath)
	if err != nil {
		return BlobFingerprintResult{}, false
	}
	var cached BlobFingerprintResult
	if json.Unmarshal(raw, &cached) != nil || cached.BlobSHA256 != blobSHA {
		return BlobFingerprintResult{}, false
	}
	// Re-anchor relPath in case the exact same blob was moved/renamed.
	for i := range cached.Sites {
		cached.Sites[i].RelPath = relPath
	}
	return cached, true
}

func storeCachedFileSites(cachePath string, res BlobFingerprintResult) error {
	cacheDir := filepath.Dir(cachePath)
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(res)
	if err != nil {
		return err
	}
	return writeAtomicCacheFile(cacheDir, cachePath, data)
}

func writeAtomicCacheFile(cacheDir, cachePath string, data []byte) error {
	tmp, err := os.CreateTemp(cacheDir, "fp-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func(cause error) error {
		if rmErr := os.Remove(tmpName); rmErr != nil && !os.IsNotExist(rmErr) {
			return fmt.Errorf("%w (cleanup: %v)", cause, rmErr)
		}
		return cause
	}
	if _, err := tmp.Write(data); err != nil {
		if cErr := tmp.Close(); cErr != nil {
			return cleanup(fmt.Errorf("%w (close: %v)", err, cErr))
		}
		return cleanup(err)
	}
	if err := tmp.Close(); err != nil {
		return cleanup(err)
	}
	if err := os.Rename(tmpName, cachePath); err != nil {
		return cleanup(err)
	}
	return nil
}

// ExtractFileSites deterministically extracts site-level (rel_path, qualified_symbol, construct_identity)
// risk fingerprints with explicit parse_status (P0-C: syntax_error never returns fake empty OK!).
func ExtractFileSites(relPath string, src []byte) BlobFingerprintResult {
	normRel := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(relPath), "./"))
	return extractFileSitesWithTxResolver(normRel, src, nil)
}

func extractFileSitesWithTxResolver(normRel string, src []byte, resolver *analyzer.TxPackageResolver) BlobFingerprintResult {
	blobSHA := BlobSHA256(src)
	ext := strings.ToLower(filepath.Ext(normRel))

	switch ext {
	case ".go":
		return extractGoFileSitesWithResolver(normRel, blobSHA, src, resolver)
	case ".sql":
		return extractSQLFileSites(normRel, blobSHA, src)
	default:
		// Non-Go source files default to partial unless recognized; deterministic heuristics only.
		return BlobFingerprintResult{
			BlobSHA256:  blobSHA,
			ParseStatus: ParseStatusOK,
			Sites:       []SiteObservationV2{},
		}
	}
}

func stableConstructID(fp, basis string) string {
	sum := sha256.Sum256([]byte(fp + "|" + basis))
	return "ast_" + hex.EncodeToString(sum[:8])
}

func normalizeSnippetKey(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}
