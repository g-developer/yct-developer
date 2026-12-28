package retrieval

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestQdrantGzipResponseLimits(t *testing.T) {
	for _, tc := range []struct {
		name       string
		idf        bool
		size       int
		jsonPrefix bool
		wantOK     bool
	}{
		{"idf_above_4_mib", true, (4 << 20) + 1, false, true},
		{"idf_observed_size", true, 4276869, false, true},
		{"idf_at_8_mib", true, 8 << 20, false, true},
		{"idf_above_8_mib", true, (8 << 20) + 1, false, false},
		{"idf_oversized_valid_json_prefix", true, (8 << 20) + 1, true, false},
		{"ordinary_at_4_mib", false, 4 << 20, false, true},
		{"ordinary_above_4_mib", false, (4 << 20) + 1, false, false},
		{"ordinary_oversized_valid_json_prefix", false, (4 << 20) + 1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := func(padding int) []byte {
				idfJSON, err := json.Marshal(map[string]float64{"neutral": 1.25, strings.Repeat("n", padding): 2.5})
				if err != nil {
					t.Fatal(err)
				}
				raw, err := json.Marshal(map[string]any{
					"result": map[string]any{"points": []map[string]any{{"payload": map[string]any{"idf_map_json": string(idfJSON)}}}},
				})
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			raw := response(0)
			if tc.jsonPrefix {
				raw = append(raw, bytes.Repeat([]byte(" "), tc.size-len(raw))...)
			} else {
				raw = response(tc.size - len(raw))
			}
			if len(raw) != tc.size || !json.Valid(raw) {
				t.Fatalf("invalid synthetic response: size=%d want=%d", len(raw), tc.size)
			}
			var compressed bytes.Buffer
			zw := gzip.NewWriter(&compressed)
			if _, err := zw.Write(raw); err != nil {
				t.Fatal(err)
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			var gzipScrollSeen atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/collections/yct_rules_v1":
					_, _ = w.Write([]byte(`{"result":{"status":"green","points_count":1,"config":{"params":{"vectors":{"dense":{}},"sparse_vectors":{"sparse":{}}}}}}`))
				case "/collections/yct_meta_v1/points/scroll":
					var req qdrantScrollReq
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
						t.Errorf("decode scroll request: %v", err)
						http.Error(w, "invalid request", http.StatusBadRequest)
						return
					}
					filter, err := json.Marshal(req.Filter)
					if err != nil {
						t.Errorf("encode scroll filter: %v", err)
						return
					}
					isIDF := bytes.Equal(filter, []byte(`{"must":[{"key":"record_type","match":{"value":"idf"}}]}`))
					if isIDF != tc.idf {
						_, _ = w.Write([]byte(`{"result":{"points":[{"payload":{"record_type":"meta"}}]}}`))
						return
					}
					if req.Limit != 2 || !req.WithPayload || req.WithVector {
						t.Errorf("unexpected scroll options: %+v", req)
					}
					if r.Header.Get("Accept-Encoding") != "gzip" {
						t.Error("expected the real HTTP transport to request gzip")
					}
					gzipScrollSeen.Store(true)
					w.Header().Set("Content-Encoding", "gzip")
					if _, err := w.Write(compressed.Bytes()); err != nil {
						t.Errorf("write gzip response: %v", err)
					}
				case "/collections/yct_rules_v1/points/count":
					_, _ = w.Write([]byte(`{"result":{"count":1}}`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			if tc.idf {
				rep := InspectQdrantSchema(context.Background(), srv.URL, "yct_rules_v1")
				if tc.wantOK {
					if rep.IDFTokens != 2 || len(rep.Warnings) != 0 {
						t.Fatalf("expected complete IDF schema: %+v", rep)
					}
				} else if rep.IDFTokens != 0 || !strings.Contains(strings.Join(rep.Warnings, "; "), "missing idf_map_json") {
					t.Fatalf("expected oversized IDF rejection: %+v", rep)
				}
			} else {
				var parsed qdrantPointsResp
				ok := doQdrantJSON(context.Background(), srv.Client(), http.MethodPost, srv.URL+"/collections/yct_meta_v1/points/scroll", []byte(`{"filter":{"must":[{"key":"record_type","match":{"value":"meta"}}]},"limit":2,"with_payload":true,"with_vector":false}`), &parsed)
				if ok != tc.wantOK {
					t.Fatalf("ordinary response accepted=%v want=%v (decompressed size=%d)", ok, tc.wantOK, tc.size)
				}
				if ok && len(parsed.Result.Points) != 1 {
					t.Fatalf("expected complete ordinary response, got %+v", parsed)
				}
			}
			if !gzipScrollSeen.Load() {
				t.Fatal("expected a matching scroll request to reach the gzip response branch")
			}
		})
	}
}

const localIDFTestRequestHeader = "X-Yct-Test-Local-IDF"

type localIDFTestTransport struct {
	*http.Transport
}

func (tr localIDFTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	marked := req.Clone(req.Context())
	marked.Header.Set(localIDFTestRequestHeader, "1")
	return tr.Transport.RoundTrip(marked)
}

func TestQueryLocalIDFResponseLimits(t *testing.T) {
	for _, tc := range []struct {
		name       string
		size       int
		gzip       bool
		localhost  bool
		corruption string
		wantOK     bool
	}{
		{name: "identity_at_8_mib", size: 8 << 20, wantOK: true},
		{name: "gzip_at_8_mib", size: 8 << 20, gzip: true, wantOK: true},
		{name: "localhost_identity", localhost: true, wantOK: true},
		{name: "identity_above_8_mib", size: (8 << 20) + 1},
		{name: "gzip_above_8_mib", size: (8 << 20) + 1, gzip: true},
		{name: "gzip_invalid_header", gzip: true, corruption: "header"},
		{name: "gzip_invalid_checksum", gzip: true, corruption: "checksum"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantIDF := map[string]float64{"neutral": 1.25, "alpha": 2.5, "beta": 3.75}
			idfJSON, err := json.Marshal(wantIDF)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(map[string]any{
				"result": map[string]any{"points": []map[string]any{{"payload": map[string]any{"idf_map_json": string(idfJSON)}}}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if tc.size > 0 {
				raw = append(raw, bytes.Repeat([]byte(" "), tc.size-len(raw))...)
			}
			wire := raw
			if tc.gzip {
				var compressed bytes.Buffer
				zw := gzip.NewWriter(&compressed)
				if _, err := zw.Write(raw); err != nil {
					t.Fatal(err)
				}
				if err := zw.Close(); err != nil {
					t.Fatal(err)
				}
				wire = compressed.Bytes()
				if tc.corruption == "header" {
					wire[0] ^= 0xff
				} else if tc.corruption == "checksum" {
					wire[len(wire)-8] ^= 0xff
				}
			}
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get(localIDFTestRequestHeader) != "1" {
					http.NotFound(w, r)
					return
				}
				requests.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/collections/yct_meta_v1/points/scroll" {
					t.Errorf("unexpected IDF request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
					return
				}
				if got := r.Header.Get("Accept-Encoding"); got != "identity" {
					t.Errorf("IDF Accept-Encoding=%q want identity", got)
				}
				var req qdrantScrollReq
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Errorf("decode IDF scroll: %v", err)
					http.Error(w, "invalid request", http.StatusBadRequest)
					return
				}
				filter, err := json.Marshal(req.Filter)
				if err != nil {
					t.Errorf("encode IDF filter: %v", err)
					return
				}
				if string(filter) != `{"must":[{"key":"record_type","match":{"value":"idf"}}]}` || req.Limit != 2 || !req.WithPayload || req.WithVector {
					t.Errorf("unexpected IDF scroll options: %+v", req)
				}
				if tc.gzip {
					w.Header().Set("Content-Encoding", "gzip")
				}
				if _, err := w.Write(wire); err != nil {
					t.Errorf("write IDF response: %v", err)
				}
			}))
			defer srv.Close()
			baseURL := srv.URL
			if tc.localhost {
				baseURL = strings.Replace(baseURL, "127.0.0.1", "localhost", 1)
			}
			client := srv.Client()
			client.Transport = localIDFTestTransport{Transport: client.Transport.(*http.Transport)}
			eng := &Engine{HTTPClient: client}
			got := eng.ensureMetaIDF(context.Background(), baseURL, "yct_meta_v1", true)
			if tc.wantOK {
				for _, idf := range []map[string]float64{got, eng.ensureMetaIDF(context.Background(), baseURL, "yct_meta_v1", true)} {
					if len(idf) != len(wantIDF) {
						t.Fatalf("IDF terms=%d want=%d", len(idf), len(wantIDF))
					}
					for term, want := range wantIDF {
						if value, ok := idf[term]; !ok || value != want {
							t.Errorf("IDF[%q]=%v present=%v want=%v", term, value, ok, want)
						}
					}
				}
			} else if got != nil {
				t.Fatalf("expected invalid IDF response to be rejected, got %v", got)
			}
			if got := requests.Load(); got != 1 {
				t.Errorf("IDF requests=%d want=1", got)
			}
		})
	}
}

func TestRetrievalTopK10AndSessionDedup(t *testing.T) {
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	unreachableURL := closedSrv.URL
	closedSrv.Close()

	pol := policy.DefaultPolicy()
	if pol.Retrieval.TopK != 10 {
		t.Fatalf("expected top_k=10, got %d", pol.Retrieval.TopK)
	}
	pol.Retrieval.QdrantURL = unreachableURL

	tmp := t.TempDir()
	eng := NewEngine()

	res1 := eng.Query(context.Background(), QueryRequest{
		Stage:     policy.StageInFlight,
		QueryText: "mutex lock sql query goroutine ctx",
		Tags:      []string{"mutex", "sql", "goroutine"},
		SessionID: "sess-1",
	}, pol, tmp)

	if res1.QdrantStatus != "offline-fallback" {
		t.Fatalf("expected offline-fallback when Qdrant not running, got %s", res1.QdrantStatus)
	}
	if len(res1.Rules) != 10 {
		t.Fatalf("expected strictly 10 rules, got %d", len(res1.Rules))
	}
	if res1.Rules[0].AlreadySeen {
		t.Fatal("first run rules should not be marked already_seen")
	}

	// Second query in same stage+session should prioritize unseen rules first.
	res2 := eng.Query(context.Background(), QueryRequest{
		Stage:     policy.StageInFlight,
		QueryText: "mutex lock sql query goroutine ctx plan drift bench",
		Tags:      []string{"mutex", "sql", "goroutine"},
		SessionID: "sess-1",
	}, pol, tmp)

	if len(res2.Rules) != 10 {
		t.Fatalf("expected 10 rules on second query, got %d", len(res2.Rules))
	}
	if res2.DedupSkipped == 0 {
		t.Fatal("expected dedup_skipped > 0 on repeated stage+session query")
	}
	if res2.Rules[0].AlreadySeen {
		t.Fatal("expected unseen rules to rank ahead of previously seen rules")
	}

	// Cross-stage isolation: Post-Flight query in same session must not treat In-Flight rules as seen.
	resPost := eng.Query(context.Background(), QueryRequest{
		Stage:     policy.StagePostFlight,
		QueryText: "mutex lock sql query goroutine ctx plan drift bench",
		Tags:      []string{"mutex", "sql", "goroutine"},
		SessionID: "sess-1",
	}, pol, tmp)
	if resPost.DedupSkipped != 0 {
		t.Fatalf("expected stage-isolated session dedup to keep Post-Flight dedup_skipped=0, got %d", resPost.DedupSkipped)
	}
}

func TestRetrievalLiveQdrantMockAndCap16(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/collections/yct_rules_v1/points/scroll" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"points": []map[string]any{
					{
						"id": "pt-1",
						"payload": map[string]any{
							"rule_id":  "qdrant_custom_lsp",
							"title":    "Qdrant 实库规则：LSP 前置契约检查",
							"summary":  "自定义 Qdrant 注入测试规则",
							"action":   "保持接口契约兼容",
							"category": "contract_reuse",
							"stages":   []string{"pre_flight"},
							"tags":     []string{"interface"},
							"keywords": []string{"lsp", "interface", "contract"},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	pol := policy.DefaultPolicy()
	pol.Retrieval.QdrantURL = srv.URL
	pol.Retrieval.TopK = 16

	eng := NewEngine()
	res := eng.Query(context.Background(), QueryRequest{
		Stage:     policy.StagePreFlight,
		QueryText: "interface contract lsp design",
		Tags:      []string{"interface"},
		SessionID: "sess-qdrant",
	}, pol, t.TempDir())

	if res.QdrantStatus != "online" {
		t.Fatalf("expected online status from mock Qdrant, got %s", res.QdrantStatus)
	}
	if res.TopKApplied != 16 || len(res.Rules) != 16 {
		t.Fatalf("expected 16 rules with top_k=16, got topK=%d len=%d", res.TopKApplied, len(res.Rules))
	}
	foundQdrant := false
	for _, r := range res.Rules {
		if r.ID == "qdrant_custom_lsp" {
			foundQdrant = true
			break
		}
	}
	if !foundQdrant {
		t.Fatal("expected live Qdrant rule to be retrieved and ranked")
	}
}

func TestRetrievalLocalMarkdownKnowledgeAndCJKBigram(t *testing.T) {
	tmp := t.TempDir()
	rulesDir := filepath.Join(tmp, ".yct-dev", "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	md := `# 本地规则库
## 数据库事务必须及时回滚与控制超时
任何开启数据库事务的路径，必须在判错后立即 defer Rollback 并设置上下文超时。
`
	if err := os.WriteFile(filepath.Join(rulesDir, "db_tx.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}

	pol := policy.DefaultPolicy()
	eng := NewEngine()
	res := eng.Query(context.Background(), QueryRequest{
		Stage:     policy.StageInFlight,
		QueryText: "事务回滚 上下文超时",
		SessionID: "sess-md",
	}, pol, tmp)

	found := false
	for _, r := range res.Rules {
		if r.Source == "local-md" && r.ID == "md_db_tx_1" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected local-md rule md_db_tx_1 to rank into Top-10, got %+v", res.Rules)
	}
}

func TestRetrievalYctRulesV1PayloadAndBodyDedup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/collections/yct_rules_v1/points/scroll" {
			http.NotFound(w, r)
			return
		}
		var reqBody qdrantScrollReq
		if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
			t.Fatalf("decode qdrant scroll req: %v", err)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"points": []map[string]any{
					{
						"id": "pt-v1-a",
						"payload": map[string]any{
							"rule_id":     "asset_go_concurrency#1",
							"asset_id":    "asset_go_concurrency",
							"language":    "go",
							"topic":       "concurrency",
							"tier":        "core",
							"book_title":  "Linux内核源代码情景分析",
							"body_text":   "禁止在持锁临界区执行网络或磁盘阻塞 I/O",
							"text":        "禁止在持锁临界区执行网络或磁盘阻塞 I/O（来源：第3章）。",
							"body_sha256": "dup_sha_1",
							"stages":      []string{"in", "post"},
							"ast_signals": []string{"mutex"},
						},
					},
					{
						"id": "pt-v1-dup",
						"payload": map[string]any{
							"rule_id":     "asset_go_concurrency#2",
							"asset_id":    "asset_go_concurrency",
							"language":    "go",
							"topic":       "concurrency",
							"tier":        "reference",
							"book_title":  "Linux内核设计与实现",
							"body_text":   "禁止在持锁临界区执行网络或磁盘阻塞 I/O",
							"text":        "禁止在持锁临界区执行网络或磁盘阻塞 I/O（来源：第9章）。",
							"body_sha256": "dup_sha_1",
							"stages":      []string{"in"},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	pol := policy.DefaultPolicy()
	pol.Retrieval.QdrantURL = srv.URL
	pol.Retrieval.TopK = 10

	eng := NewEngine()
	res := eng.Query(context.Background(), QueryRequest{
		Stage:     policy.StageInFlight,
		Language:  "go",
		QueryText: "mutex lock io blocking",
		Tags:      []string{"mutex"},
		SessionID: "sess-v1",
	}, pol, t.TempDir())

	if res.QdrantStatus != "online" {
		t.Fatalf("expected online status, got %s", res.QdrantStatus)
	}
	dupCount := 0
	foundTitle := false
	for _, r := range res.Rules {
		if r.BodySHA == "dup_sha_1" {
			dupCount++
			if r.ID == "asset_go_concurrency#1" && r.Category == "defect_audit" {
				foundTitle = true
			}
		}
	}
	if dupCount != 1 {
		t.Fatalf("expected body_sha256 deduplication to keep exactly 1 copy, got %d", dupCount)
	}
	if !foundTitle {
		t.Fatalf("expected v1 schema mapping to populate rule title & defect_audit category, got %+v", res.Rules)
	}
}

func TestRetrievalCoreScrollAfterSparseMiss(t *testing.T) {
	for _, tc := range []struct {
		name           string
		query          string
		tags           []string
		language       string
		stage          string
		sparseCore     bool
		stageCore      bool
		sparseFailure  bool
		scrollFailure  bool
		wantCore       string
		wantCoreScroll int32
	}{
		{name: "ast_alias", query: "neutral", tags: []string{"mutex"}, wantCore: "signal-core", wantCoreScroll: 1},
		{name: "fulltext", query: "synchronization", wantCore: "signal-core", wantCoreScroll: 1},
		{name: "unrelated", query: "neutral", wantCoreScroll: 1},
		{name: "other_language", query: "synchronization", language: "python", wantCoreScroll: 1},
		{name: "other_stage", query: "synchronization", stage: "pre", wantCoreScroll: 1},
		{name: "no_signal", query: "go"},
		{name: "core_sparse_hit", query: "synchronization", sparseCore: true, wantCore: "sparse-core"},
		{name: "stage_sparse_hit", query: "synchronization", stageCore: true, wantCore: "stage-core"},
		{name: "core_sparse_error", query: "synchronization", sparseFailure: true},
		{name: "core_scroll_error", query: "synchronization", scrollFailure: true, wantCoreScroll: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			point := func(id, tier, bodySHA string) qdrantPoint {
				return qdrantPoint{ID: id, Payload: map[string]any{
					"rule_id": id, "title": id, "tier": tier, "language": "go",
					"stages": []string{"in"}, "ast_signals": []string{"mutex_lock"},
					"body_text": "Preserve protected state", "body_sha256": bodySHA,
				}}
			}
			core := point("signal-core", "core", "shared-body")
			core.Payload["search_text"] = "synchronization"
			if tc.sparseCore || tc.stageCore {
				core.Payload["body_sha256"] = "scroll-only-body"
			}
			if tc.language != "" {
				core.Payload["language"] = tc.language
			}
			if tc.stage != "" {
				core.Payload["stages"] = []string{tc.stage}
			}
			references := []qdrantPoint{point("body-copy", "reference", "shared-body"), point("reference", "reference", "reference-body")}
			hasMatch := func(clauses []any, key, value string) bool {
				for _, raw := range clauses {
					clause, _ := raw.(map[string]any)
					if clause["key"] != key {
						continue
					}
					match, _ := clause["match"].(map[string]any)
					if match["value"] == value {
						return true
					}
					values, _ := match["any"].([]any)
					for _, candidate := range values {
						if candidate == value {
							return true
						}
					}
				}
				return false
			}
			var coreScrolls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/collections/yct_rules_v1/points/query" && r.URL.Path != "/collections/yct_rules_v1/points/scroll" {
					http.NotFound(w, r)
					return
				}
				var body qdrantScrollReq
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("decode Qdrant request: %v", err)
					http.Error(w, "invalid request", http.StatusBadRequest)
					return
				}
				must, _ := body.Filter["must"].([]any)
				coreOnly := hasMatch(must, "tier", "core")
				points := references
				if strings.HasSuffix(r.URL.Path, "/query") {
					if coreOnly {
						if tc.sparseFailure {
							http.Error(w, "sparse unavailable", http.StatusServiceUnavailable)
							return
						}
						points = nil
						if tc.sparseCore {
							points = []qdrantPoint{point("sparse-core", "core", "shared-body")}
						}
					} else if tc.stageCore {
						points = append([]qdrantPoint{point("stage-core", "core", "shared-body")}, references...)
					}
				} else if coreOnly {
					coreScrolls.Add(1)
					should, _ := body.Filter["should"].([]any)
					if !hasMatch(must, "language", "go") || !hasMatch(must, "stages", "in") || len(should) == 0 {
						t.Errorf("core scroll lost language, stage or signal constraints: %+v", body.Filter)
						http.Error(w, "missing constraints", http.StatusBadRequest)
						return
					}
					if body.Limit != 12 || !body.WithPayload || body.WithVector {
						t.Errorf("unexpected core scroll options: %+v", body)
					}
					if tc.scrollFailure {
						http.Error(w, "scroll unavailable", http.StatusServiceUnavailable)
						return
					}
					signalMatch := hasMatch(should, "ast_signals", "mutex_lock")
					for _, raw := range should {
						clause, _ := raw.(map[string]any)
						match, _ := clause["match"].(map[string]any)
						text, _ := match["text"].(string)
						if clause["key"] == "search_text" && text != "" && strings.Contains(core.Payload["search_text"].(string), text) {
							signalMatch = true
						}
					}
					points = nil
					if signalMatch && hasMatch(must, "language", core.Payload["language"].(string)) && hasMatch(must, "stages", core.Payload["stages"].([]string)[0]) {
						points = []qdrantPoint{core, core}
					}
				}
				if err := json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"points": points}}); err != nil {
					t.Errorf("encode Qdrant response: %v", err)
				}
			}))
			defer srv.Close()

			pol := policy.DefaultPolicy()
			pol.Retrieval.QdrantURL = srv.URL
			eng := NewEngine()
			eng.Corpus = nil
			res := eng.Query(context.Background(), QueryRequest{
				Stage: policy.StageInFlight, Language: "go", QueryText: tc.query,
				Tags: tc.tags, RepoDeps: []string{"neutral"}, ReadOnly: true,
			}, pol, t.TempDir())
			if got := coreScrolls.Load(); got != tc.wantCoreScroll {
				t.Fatalf("expected %d core scrolls, got %d", tc.wantCoreScroll, got)
			}
			if res.QdrantStatus != "online" || res.SearchMode != "sparse-hybrid" || res.CoverageGap {
				t.Fatalf("expected sparse reference coverage to survive: %+v", res)
			}
			if tc.wantCore == "" {
				if len(res.ApplicableConstraints) != 0 {
					t.Fatalf("unexpected applicable constraints: %+v", res.ApplicableConstraints)
				}
			} else if len(res.ApplicableConstraints) != 1 || res.ApplicableConstraints[0].ID != tc.wantCore {
				t.Fatalf("expected applicable core %s, got %+v", tc.wantCore, res.ApplicableConstraints)
			}
			foundReference, sharedBodies := false, 0
			for _, rule := range res.Rules {
				if strings.EqualFold(rule.Tier, "core") && rule.ID != tc.wantCore {
					t.Errorf("unexpected core in final rules: %+v", rule)
				}
				if rule.ID == "reference" {
					foundReference = true
				}
				if rule.BodySHA == "shared-body" {
					sharedBodies++
				}
			}
			if !foundReference || sharedBodies != 1 || res.QdrantCnt != 2 {
				t.Fatalf("expected sparse reference and one shared body after dedup: %+v", res)
			}
		})
	}
}

func TestRetrievalCoreScrollPreservesGeneralFallback(t *testing.T) {
	for _, tc := range []struct {
		name       string
		references int
		duplicate  bool
		sharedCore bool
		wantScroll bool
	}{
		{name: "19_references_and_distinct_core", references: 19, wantScroll: true},
		{name: "20_sparse_points_with_one_duplicate", references: 19, duplicate: true, wantScroll: true},
		{name: "20_references_and_distinct_core", references: 20},
		{name: "19_references_and_shared_core", references: 19, sharedCore: true, wantScroll: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			point := func(id, tier, body string) qdrantPoint {
				return qdrantPoint{ID: id, Payload: map[string]any{
					"rule_id": id, "title": id, "tier": tier, "language": "go",
					"stages": []string{"in"}, "ast_signals": []string{"mutex_lock"},
					"body_text": body, "body_sha256": body,
				}}
			}
			references := make([]qdrantPoint, 0, tc.references+1)
			for i := 0; i < tc.references; i++ {
				id := fmt.Sprintf("reference-%02d", i)
				references = append(references, point(id, "reference", id+"-body"))
			}
			if tc.duplicate {
				references = append(references, point("body-copy", "reference", "reference-00-body"))
			}
			coreBody := "core-body"
			if tc.sharedCore {
				coreBody = "reference-00-body"
			}
			core := point("supplemental-core", "core", coreBody)
			var coreScrolls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/collections/yct_rules_v1/points/query" && r.URL.Path != "/collections/yct_rules_v1/points/scroll" {
					http.NotFound(w, r)
					return
				}
				var body qdrantScrollReq
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("decode Qdrant request: %v", err)
					http.Error(w, "invalid request", http.StatusBadRequest)
					return
				}
				coreOnly := false
				must, _ := body.Filter["must"].([]any)
				for _, raw := range must {
					clause, _ := raw.(map[string]any)
					match, _ := clause["match"].(map[string]any)
					if clause["key"] == "tier" && match["value"] == "core" {
						coreOnly = true
					}
				}
				var points []qdrantPoint
				if strings.HasSuffix(r.URL.Path, "/query") {
					if !coreOnly {
						points = references
					}
				} else if coreOnly {
					coreScrolls.Add(1)
					if body.Limit != 12 {
						t.Errorf("expected core scroll limit 12, got %d", body.Limit)
					}
					points = []qdrantPoint{core}
				} else {
					points = []qdrantPoint{point("scroll-reference", "reference", "scroll-reference-body")}
				}
				if err := json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"points": points}}); err != nil {
					t.Errorf("encode Qdrant response: %v", err)
				}
			}))
			defer srv.Close()

			eng := NewEngine()
			items, status, mode, gap := eng.fetchQdrantCandidates(context.Background(), srv.URL, "yct_rules_v1", 40,
				QueryRequest{Stage: policy.StageInFlight, Language: "go", QueryText: "synchronization", Tags: []string{"mutex"}}, []string{"go"}, nil)
			if status != "online" || mode != "sparse-hybrid" || gap {
				t.Fatalf("unexpected retrieval status: status=%s mode=%s gap=%v", status, mode, gap)
			}
			if got := coreScrolls.Load(); got != 1 {
				t.Fatalf("expected one core scroll, got %d", got)
			}
			foundScroll, coreBodies := false, 0
			for _, item := range items {
				if item.ID == "scroll-reference" {
					foundScroll = true
				}
				if item.BodySHA == coreBody {
					coreBodies++
					if item.ID != "supplemental-core" || item.Tier != "core" {
						t.Errorf("expected core to win body dedup, got %+v", item)
					}
				}
			}
			wantCount := tc.references + 1
			if tc.sharedCore {
				wantCount--
			}
			if tc.wantScroll {
				wantCount++
			}
			if foundScroll != tc.wantScroll || len(items) != wantCount || coreBodies != 1 {
				t.Fatalf("general fallback or body dedup changed: scroll=%v want=%v count=%d want=%d coreBodies=%d", foundScroll, tc.wantScroll, len(items), wantCount, coreBodies)
			}
		})
	}
}

func TestTokenToSparseIDMatchesPythonBLAKE2b(t *testing.T) {
	cases := map[string]uint32{
		"mutex":      1621139925,
		"事务":         608449426,
		"goroutine":  1245771073,
		"dependency": 1388794791,
		"并发安全":       1230386684,
	}
	for tok, want := range cases {
		if got := tokenToSparseID(tok); got != want {
			t.Fatalf("tokenToSparseID(%q) = %d, want %d", tok, got, want)
		}
	}

	// RFC 7693 sigma[7][15] verification for lengths requiring >= 8 rounds/multi-block input.
	vecCases := map[int]uint32{
		81:  194082023,
		96:  1589331212,
		100: 44576050,
		140: 1259303216,
	}
	for n, want := range vecCases {
		tok := ""
		for i := 0; i < n; i++ {
			tok += "x"
		}
		if got := tokenToSparseID(tok); got != want {
			t.Fatalf("tokenToSparseID(len=%d) = %d, want %d", n, got, want)
		}
	}
}

func TestTokenizeOrderedCamelCaseReadOnlyAndLanguageCoverageGap(t *testing.T) {
	ordered := tokenizeOrdered("newCounterWithStart HTTPHandler")
	for _, want := range []string{"new", "counter", "with", "start", "http", "handler"} {
		found := false
		for _, tok := range ordered {
			if tok == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected ordered camelCase subword %q in %v", want, ordered)
		}
	}

	// Empty language coverage (c/sql) must report online(no-coverage:c) + CoverageGap=true without unfiltered scroll.
	var scrollBodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/collections/yct_rules_v1/points/scroll":
			var reqBody map[string]any
			_ = json.NewDecoder(r.Body).Decode(&reqBody)
			b, _ := json.Marshal(reqBody)
			scrollBodies = append(scrollBodies, string(b))
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"points": []any{}}})
		case "/collections/yct_rules_v1/points/query":
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"points": []any{}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pol := policy.DefaultPolicy()
	pol.Retrieval.QdrantURL = srv.URL
	repo := t.TempDir()
	eng := NewEngine()
	res := eng.Query(context.Background(), QueryRequest{
		Stage:     policy.StageInFlight,
		Language:  "c",
		QueryText: "buffer strcpy malloc",
		SessionID: "sess-ro",
		ReadOnly:  true,
	}, pol, repo)

	if !res.CoverageGap || res.QdrantStatus != "online(no-coverage:c)" {
		t.Fatalf("expected online(no-coverage:c) & CoverageGap=true, got status=%s gap=%v", res.QdrantStatus, res.CoverageGap)
	}
	for _, body := range scrollBodies {
		if !strings.Contains(body, `"filter"`) {
			t.Fatalf("expected NO unfiltered scroll contamination on empty C coverage, got %s", body)
		}
	}
	if _, err := os.Stat(filepath.Join(repo, ".yct-dev")); !os.IsNotExist(err) {
		t.Fatalf("expected ReadOnly query not to create .yct-dev state files, stat err=%v", err)
	}
}
