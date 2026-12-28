package yctca

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeRunner struct {
	fn func(dir, name string, args ...string) ([]byte, []byte, error)
}

func (f fakeRunner) Run(_ context.Context, dir, name string, args ...string) ([]byte, []byte, error) {
	return f.fn(dir, name, args...)
}

func TestCoverageAndPriorParsing(t *testing.T) {
	client := &Client{
		YctCABin:      "yct-ca",
		CodeGraphBin:  "codegraph",
		DefaultTimout: 2 * time.Second,
		Runner: fakeRunner{
			fn: func(_, name string, args ...string) ([]byte, []byte, error) {
				joined := name + " " + strings.Join(args, " ")
				switch {
				case strings.Contains(joined, "coverage"):
					return []byte(`{
						"root":"/tmp/repo",
						"summary":{
							"files":12,
							"codegraph_indexed":12,
							"serena_indexed":12,
							"stale":0,
							"gaps":0,
							"codegraph_policy":{"state":"verified"}
						}
					}`), nil, nil
				case strings.Contains(joined, "prior"):
					return []byte(`{
						"keywords":["pool","worker"],
						"verdict":"FOUND",
						"counts":{"candidates":2,"docs":1},
						"codegraph":{"state":"ready"},
						"paths":["internal/pool/worker.go"],
						"symbols":[{"symbol":"NewWorkerPool","path":"internal/pool/worker.go","line":42,"kind":"function"}]
					}`), nil, nil
				case strings.Contains(joined, "node ") && strings.Contains(joined, " -f "):
					return []byte("**internal/pool/worker.go** — 3 symbols, used by 2 files: internal/pool/worker_test.go, internal/app/app.go"), nil, nil
				case strings.Contains(joined, "node "):
					return []byte("**NewWorkerPool** (function)\n**Called by ←** Start (internal/app/app.go:19)"), nil, nil
				case strings.Contains(joined, "context "):
					return []byte(`{"query":"NewWorkerPool","nodes":[{"id":"fn:1","kind":"function","name":"NewWorkerPool","qualifiedName":"NewWorkerPool","filePath":"internal/pool/worker.go","startLine":42},{"id":"fn:2","kind":"method","name":"Start","qualifiedName":"App::Start","filePath":"internal/app/app.go","startLine":19}],"edges":[{"source":"fn:2","target":"fn:1","kind":"calls","line":19}],"relatedFiles":["internal/pool/worker.go","internal/app/app.go"],"stats":{"nodeCount":5,"edgeCount":4,"fileCount":2}}`), nil, nil
				default:
					return nil, []byte("not initialized"), errors.New("exit 1")
				}
			},
		},
	}

	ctx := context.Background()
	cov := client.Coverage(ctx, "/tmp/repo")
	if !cov.CodeGraphReady || cov.StructuralRoute != "codegraph+serena" {
		t.Fatalf("unexpected coverage result: %+v", cov)
	}

	pr := client.Prior(ctx, "/tmp/repo", []string{"pool", "worker"}, "NewWorkerPool", 10)
	if pr.Verdict != "FOUND" || pr.CandidateCount != 2 || len(pr.Symbols) != 1 || pr.Symbols[0].Symbol != "NewWorkerPool" {
		t.Fatalf("unexpected prior result: %+v", pr)
	}

	imp := client.SymbolImpact(ctx, "/tmp/repo", "NewWorkerPool", 10)
	if !imp.Initialized || len(imp.Callers) != 1 || imp.NodeCount != 5 {
		t.Fatalf("unexpected impact result: %+v", imp)
	}

	aff := client.AffectedTests(ctx, "/tmp/repo", []string{"internal/pool/worker.go"})
	if !aff.Initialized || len(aff.AffectedTests) != 1 || aff.TotalDependentsTraversed != 2 {
		t.Fatalf("unexpected affected result: %+v", aff)
	}
}

func TestDegradedWhenCodeGraphAbsent(t *testing.T) {
	client := &Client{
		YctCABin:      "yct-ca",
		CodeGraphBin:  "codegraph",
		DefaultTimout: 2 * time.Second,
		Runner: fakeRunner{
			fn: func(_, name string, args ...string) ([]byte, []byte, error) {
				if strings.Contains(strings.Join(args, " "), "coverage") {
					return []byte(`{"root":"/tmp/repo","summary":{"files":10,"codegraph_indexed":0,"gaps":10}}`), nil, nil
				}
				return nil, []byte("CodeGraph not initialized"), errors.New("exit 1")
			},
		},
	}

	cov := client.Coverage(context.Background(), "/tmp/repo")
	if cov.CodeGraphReady || cov.StructuralRoute != "degraded(no-index)" {
		t.Fatalf("expected degraded(no-index), got %+v", cov)
	}
	dirs := BuildSerenaDirectives([]string{"HandleOrder"}, cov)
	if len(dirs) != 1 || dirs[0].Tool != "find_referencing_symbols" {
		t.Fatalf("unexpected Serena directives: %+v", dirs)
	}
}

func TestCoverageErrorsDegraded(t *testing.T) {
	client := &Client{
		YctCABin:      "yct-ca",
		CodeGraphBin:  "codegraph",
		DefaultTimout: 2 * time.Second,
		Runner: fakeRunner{
			fn: func(_, _ string, _ ...string) ([]byte, []byte, error) {
				return []byte(`{"root":"/tmp/repo","errors":["sqlite schema corrupted"],"summary":{"files":10,"codegraph_indexed":0,"gaps":10}}`), nil, errors.New("exit 1")
			},
		},
	}
	cov := client.Coverage(context.Background(), "/tmp/repo")
	if cov.CodeGraphReady || cov.StructuralRoute != "degraded(error)" || len(cov.Errors) != 1 {
		t.Fatalf("expected degraded(error) with 1 error, got %+v", cov)
	}
}

func TestLiveCLIContractCallersAffectedJSONAndErrors(t *testing.T) {
	client := &Client{
		YctCABin:      "yct-ca",
		CodeGraphBin:  "codegraph",
		DefaultTimout: 2 * time.Second,
		Runner: fakeRunner{
			fn: func(_, name string, args ...string) ([]byte, []byte, error) {
				joined := name + " " + strings.Join(args, " ")
				switch {
				case strings.Contains(joined, "coverage"):
					return []byte(`{
						"root":"/tmp/repo",
						"summary":{
							"files":10,
							"codegraph_indexed":10,
							"serena_indexed":10,
							"stale":0,
							"gaps":0,
							"unverified":2,
							"errors":["parse error in foo.go"],
							"codegraph_policy":{"state":"verified"}
						}
					}`), nil, nil
				case strings.Contains(joined, "prior"):
					return []byte(`{
						"keywords":["ledger"],
						"verdict":"FOUND",
						"counts":{"candidates":1},
						"codegraph":{
							"state":"ready",
							"definitions":[{"symbol":"LedgerRepo","filePath":"internal/ledger/repo.go","startLine":15,"kind":"struct"}]
						}
					}`), nil, nil
				case strings.Contains(joined, "callers ") && strings.Contains(joined, " -j "):
					return []byte(`{
						"symbol":"SaveReceipt",
						"callers":[
							{"qualifiedName":"Ledger::Commit","filePath":"internal/ledger/commit.go","line":48},
							{"qualifiedName":"pkg.Replay","filePath":"internal/ledger/replay.go","line":21}
						]
					}`), nil, nil
				case strings.Contains(joined, "affected ") && strings.Contains(joined, " -j "):
					return []byte(`{
						"affectedTests":["internal/ledger/commit_test.go","internal/ledger/testdata/fixture_test.go","internal/ledger/a_test.go"],
						"totalDependentsTraversed":5,
						"truncated":true
					}`), nil, nil
				default:
					return nil, []byte("not expected"), errors.New("exit 1")
				}
			},
		},
	}

	ctx := context.Background()
	cov := client.Coverage(ctx, "/tmp/repo")
	if len(cov.Errors) == 0 || cov.Unverified != 2 || cov.CodeGraphReady {
		t.Fatalf("expected summary.errors/unverified to fail CodeGraphReady, got %+v", cov)
	}
	pr := client.Prior(ctx, "/tmp/repo", []string{"ledger"}, "LedgerRepo", 10)
	if len(pr.Symbols) != 1 || pr.Symbols[0].Path != "internal/ledger/repo.go" {
		t.Fatalf("expected codegraph.definitions[] mapped into Prior.Symbols, got %+v", pr)
	}
	imp := client.SymbolImpact(ctx, "/tmp/repo", "SaveReceipt", 10)
	if !imp.Initialized || len(imp.Callers) != 2 || imp.Callers[0].Name != "Ledger::Commit" {
		t.Fatalf("expected live callers -j parsed cleanly, got %+v", imp)
	}
	aff := client.AffectedTests(ctx, "/tmp/repo", []string{"internal/ledger/commit.go"})
	if !aff.Truncated || len(aff.AffectedTests) != 2 || aff.AffectedTests[0] != "internal/ledger/a_test.go" {
		t.Fatalf("expected deterministic non-testdata AffectedTests + Truncated=true, got %+v", aff)
	}
}

func TestPriorDefinitionsNoiseFiltering(t *testing.T) {
	client := &Client{
		YctCABin:      "yct-ca",
		CodeGraphBin:  "codegraph",
		DefaultTimout: 2 * time.Second,
		Runner: fakeRunner{
			fn: func(dir, bin string, args ...string) ([]byte, []byte, error) {
				return []byte(`{
					"keywords":["order"],
					"verdict":"FOUND",
					"counts":{"candidates":6},
					"definitions":[
						"sql/orders.sql:10: SELECT id FROM orders WHERE status = $1",
						"internal/svc/order.go:55: return db.Query(ctx, q)",
						{"symbol":"SELECT","path":"sql/orders.sql","line":10,"kind":"text"},
						{"symbol":"func","path":"internal/svc/order.go","line":1,"kind":"text"},
						"internal/svc/order.go:22: func CreateOrder(ctx context.Context) error {",
						{"symbol":"OrderStore","path":"internal/svc/store.go","line":8,"kind":"struct"},
						"web/app.js:14: export async function renderOrders() {",
						"sql/schema.sql:3: CREATE TABLE orders (id TEXT PRIMARY KEY);"
					]
				}`), nil, nil
			},
		},
	}

	pr := client.Prior(context.Background(), "/tmp/repo", []string{"order"}, "CreateOrder", 10)
	if len(pr.Definitions) != 4 {
		t.Fatalf("expected exactly 4 clean AST/declaration definitions (filtering SQL keywords & call sites), got %d: %+v", len(pr.Definitions), pr.Definitions)
	}
	gotNames := map[string]bool{}
	for _, d := range pr.Definitions {
		gotNames[d.Name] = true
	}
	for _, want := range []string{"CreateOrder", "OrderStore", "renderOrders", "orders"} {
		if !gotNames[want] {
			t.Fatalf("expected kept definition %q in %+v", want, pr.Definitions)
		}
	}
	for _, bad := range []string{"SELECT", "func", "return"} {
		if gotNames[bad] {
			t.Fatalf("expected noisy token %q filtered from prior.definitions, got %+v", bad, pr.Definitions)
		}
	}
}
