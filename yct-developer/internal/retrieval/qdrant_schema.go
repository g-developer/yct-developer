package retrieval

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

// IsV2SchemaVersion reports whether a Qdrant meta schema_version string represents schema v2 or newer.
func IsV2SchemaVersion(schemaVersion string) bool {
	v := strings.ToLower(strings.TrimSpace(schemaVersion))
	if v == "" {
		return false
	}
	if strings.HasPrefix(v, "yct-qdrant-v") {
		rest := strings.TrimPrefix(v, "yct-qdrant-v")
		return len(rest) > 0 && rest[0] >= '2' && rest[0] <= '9'
	}
	if v[0] >= '2' && v[0] <= '9' {
		return len(v) == 1 || v[1] == '.' || v[1] == '-'
	}
	return false
}

// CheckV1CollectionSchemaCompat enforces the RFC §5.2 contract guard:
// a v1 retrieval path encountering a schema_version >= 2 collection MUST fail loud
// instead of silently returning zero recall.
func CheckV1CollectionSchemaCompat(schemaVersion string) error {
	if IsV2SchemaVersion(schemaVersion) {
		return fmt.Errorf("v1 retrieval path refuses schema_version=%q (>=2); switch to v2 snapshot/evidence client or v1 alias", schemaVersion)
	}
	return nil
}

func (e *Engine) fetchMetaSchemaVersion(ctx context.Context, baseURL, metaCollection string) string {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" || e.HTTPClient == nil {
		return ""
	}
	if strings.TrimSpace(metaCollection) == "" {
		metaCollection = "yct_meta_v1"
	}
	reqBody, err := json.Marshal(qdrantScrollReq{
		Filter: map[string]any{
			"must": []map[string]any{
				{"key": "record_type", "match": map[string]any{"value": "meta"}},
			},
		},
		Limit:       2,
		WithPayload: true,
		WithVector:  false,
	})
	if err != nil {
		return ""
	}
	var parsed qdrantPointsResp
	if !doQdrantJSON(ctx, e.HTTPClient, http.MethodPost, baseURL+"/collections/"+metaCollection+"/points/scroll", reqBody, &parsed) {
		return ""
	}
	if len(parsed.Result.Points) == 0 {
		return ""
	}
	return payloadStr(parsed.Result.Points[0].Payload, "schema_version")
}

// InspectQdrantSchema verifies vector indices, yct_meta_v1 parity, IDF presence, and signal alignment.
func InspectQdrantSchema(ctx context.Context, baseURL, collection string) SchemaCheckReport {
	return InspectQdrantSchemaWithMeta(ctx, baseURL, collection, "yct_meta_v1")
}

// InspectQdrantSchemaWithMeta verifies vector indices, meta_collection parity, and v1/v2 schema compatibility.
func InspectQdrantSchemaWithMeta(ctx context.Context, baseURL, collection, metaCollection string) SchemaCheckReport {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if strings.TrimSpace(metaCollection) == "" {
		metaCollection = "yct_meta_v1"
	}
	rep := SchemaCheckReport{URL: baseURL, Collection: collection, Status: "offline", MetaStatus: "offline"}
	if baseURL == "" || collection == "" {
		return rep
	}
	cli := &http.Client{Timeout: 1500 * time.Millisecond}
	if !populateCollectionInfo(ctx, cli, baseURL, collection, &rep) {
		return rep
	}
	eng := NewEngine()
	eng.HTTPClient = cli
	idf := eng.ensureMetaIDF(ctx, baseURL, metaCollection, false)
	rep.IDFTokens = len(idf)
	if rep.IDFTokens == 0 {
		rep.Warnings = append(rep.Warnings, metaCollection+" missing idf_map_json")
	}
	populateMetaSchemaInfo(ctx, cli, baseURL, metaCollection, &rep)
	populateSchemaCoverageCounts(ctx, cli, baseURL, collection, &rep)
	return rep
}

func populateCollectionInfo(ctx context.Context, cli *http.Client, baseURL, collection string, rep *SchemaCheckReport) bool {
	var colResp struct {
		Result struct {
			Status      string `json:"status"`
			PointsCount int    `json:"points_count"`
			Config      struct {
				Params struct {
					Vectors       map[string]any `json:"vectors"`
					SparseVectors map[string]any `json:"sparse_vectors"`
				} `json:"params"`
			} `json:"config"`
		} `json:"result"`
	}
	if !doQdrantJSON(ctx, cli, http.MethodGet, baseURL+"/collections/"+collection, nil, &colResp) {
		return false
	}
	rep.Status = colResp.Result.Status
	if rep.Status == "" {
		rep.Status = "online"
	}
	rep.PointsCount = colResp.Result.PointsCount
	_, rep.HasDense = colResp.Result.Config.Params.Vectors["dense"]
	_, rep.HasSparse = colResp.Result.Config.Params.SparseVectors["sparse"]
	if !rep.HasSparse {
		rep.Warnings = append(rep.Warnings, "missing sparse vector index")
	}
	return true
}

func populateMetaSchemaInfo(ctx context.Context, cli *http.Client, baseURL, metaCollection string, rep *SchemaCheckReport) {
	var metaResp qdrantPointsResp
	metaBody, metaErr := json.Marshal(qdrantScrollReq{
		Filter:      map[string]any{"must": []map[string]any{{"key": "record_type", "match": map[string]any{"value": "meta"}}}},
		Limit:       2,
		WithPayload: true,
	})
	if metaErr != nil || !doQdrantJSON(ctx, cli, http.MethodPost, baseURL+"/collections/"+metaCollection+"/points/scroll", metaBody, &metaResp) || len(metaResp.Result.Points) == 0 {
		rep.Warnings = append(rep.Warnings, metaCollection+" meta record missing")
		return
	}
	rep.MetaStatus = "ok"
	p := metaResp.Result.Points[0].Payload
	rep.SchemaVersion = payloadStr(p, "schema_version")
	rep.BuiltAt = payloadStr(p, "built_at")
	rep.SourceMapSHA = payloadStr(p, "source_map_sha256")
	rep.AssetMapSHA = payloadStr(p, "asset_map_sha256")
	if rc, ok := p["rule_count"].(float64); ok {
		rep.RuleCount = int(rc)
	}
	if compatErr := CheckV1CollectionSchemaCompat(rep.SchemaVersion); compatErr != nil {
		rep.Warnings = append(rep.Warnings, compatErr.Error())
	}
}

func populateSchemaCoverageCounts(ctx context.Context, cli *http.Client, baseURL, collection string, rep *SchemaCheckReport) {
	sigs := []string{"mutex_lock", "design_interface", "sql_tx", "goroutine_concurrency", "decimal_precision", "go_db_n_plus_one_in_loop", "ignored_error", "go_lock_no_blocking_io", "exec_command_without_context", "file_io"}
	rep.SignalCoverage = make(map[string]int, len(sigs))
	for _, sig := range sigs {
		if cnt, ok := countQdrantKeyMatch(ctx, cli, baseURL, collection, "ast_signals", map[string]any{"any": []string{sig}}); ok {
			rep.SignalCoverage[sig] = cnt
		}
	}
	langs := []string{"go", "typescript", "python", "java", "c", "cpp", "sql", "rust"}
	rep.LanguageCoverage = make(map[string]int, len(langs))
	for _, lang := range langs {
		if cnt, ok := countQdrantKeyMatch(ctx, cli, baseURL, collection, "language", map[string]any{"value": lang}); ok {
			rep.LanguageCoverage[lang] = cnt
		}
	}
}

func countQdrantKeyMatch(ctx context.Context, cli *http.Client, baseURL, collection, key string, match map[string]any) (int, bool) {
	cntBody, err := json.Marshal(map[string]any{
		"filter": map[string]any{"must": []map[string]any{{"key": key, "match": match}}},
		"exact":  false,
	})
	if err != nil {
		return 0, false
	}
	var cntResp struct {
		Result struct {
			Count int `json:"count"`
		} `json:"result"`
	}
	if !doQdrantJSON(ctx, cli, http.MethodPost, baseURL+"/collections/"+collection+"/points/count", cntBody, &cntResp) {
		return 0, false
	}
	return cntResp.Result.Count, true
}

func readRepoDependencies(root string) []string {
	deps := readGoModDependencies(root)
	manifests := []string{"package.json", "web/package.json", "pyproject.toml", "requirements.txt", "pom.xml"}
	known := []string{"react", "next", "vitest", "vite", "tailwind", "pydantic", "fastapi", "sqlalchemy", "pytest", "spring", "junit", "postgres", "redis"}
	for _, mf := range manifests {
		data, err := os.ReadFile(filepath.Join(root, mf))
		if err != nil || len(data) == 0 {
			continue
		}
		low := strings.ToLower(string(data))
		for _, pkg := range known {
			if strings.Contains(low, pkg) {
				deps = append(deps, pkg)
			}
		}
	}
	return deps
}

func readGoModDependencies(root string) []string {
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return nil
	}
	var deps []string
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if isIgnoredGoModLine(line) {
			continue
		}
		line = strings.TrimPrefix(line, "require ")
		if fields := strings.Fields(line); len(fields) > 0 {
			deps = append(deps, strings.ToLower(fields[0]))
		}
	}
	return deps
}

func isIgnoredGoModLine(line string) bool {
	return line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "module ") ||
		strings.HasPrefix(line, "go ") || line == "require (" || line == ")"
}

func tokenize(text string) map[string]struct{} {
	list := tokenizeOrdered(text)
	out := make(map[string]struct{}, len(list))
	for _, tok := range list {
		out[tok] = struct{}{}
	}
	return out
}

type orderedTokenizer struct {
	out    []string
	seen   map[string]bool
	cur    strings.Builder
	cjkRun []rune
}

func (t *orderedTokenizer) add(tok string) {
	if tok != "" && !t.seen[tok] {
		t.seen[tok] = true
		t.out = append(t.out, tok)
	}
}

func (t *orderedTokenizer) flushWord() {
	if t.cur.Len() > 0 {
		t.add(strings.ToLower(t.cur.String()))
		t.cur.Reset()
	}
}

func (t *orderedTokenizer) flushCJK() {
	if len(t.cjkRun) == 1 {
		t.add(string(t.cjkRun[0]))
		t.cjkRun = t.cjkRun[:0]
		return
	}
	for i := 0; i+1 < len(t.cjkRun); i++ {
		t.add(string(t.cjkRun[i : i+2]))
	}
	if len(t.cjkRun) >= 3 && len(t.cjkRun) <= 8 {
		for i := 0; i+2 < len(t.cjkRun); i++ {
			t.add(string(t.cjkRun[i : i+3]))
		}
	}
	t.cjkRun = t.cjkRun[:0]
}

func tokenizeOrdered(text string) []string {
	t := orderedTokenizer{seen: make(map[string]bool)}
	runes := []rune(text)
	for i, r := range runes {
		if r >= 0x4e00 && r <= 0x9fff {
			t.flushWord()
			t.cjkRun = append(t.cjkRun, r)
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			t.flushCJK()
			if shouldSplitCamelBoundary(runes, i, r, t.cur.Len()) {
				t.flushWord()
			}
			t.cur.WriteRune(r)
			continue
		}
		t.flushWord()
		t.flushCJK()
	}
	t.flushWord()
	t.flushCJK()
	return t.out
}

func shouldSplitCamelBoundary(runes []rune, i int, r rune, curLen int) bool {
	if !unicode.IsUpper(r) || curLen == 0 || i == 0 {
		return false
	}
	prev := runes[i-1]
	nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
	return !unicode.IsUpper(prev) || nextIsLower
}
