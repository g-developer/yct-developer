package archgraph

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestGoSQLHTTPSourceOrder(t *testing.T) {
	const src = `package overlap
import (
	"context"
	sql "database/sql"
	web "net/http"
)
const url = "https://example.test"
func held(db *sql.DB, client *web.Client) error {
	tx, err := db.Begin()
	if err != nil { return err }
	defer tx.Rollback()
	_, err = client.Head(url)
	return err
}
func cancellable(ctx context.Context, db *sql.DB, client *web.Client) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil { return err }
	defer tx.Rollback()
	_, err = client.Get(url)
	return err
}
func closed(db *sql.DB, client *web.Client) error {
	tx, err := db.Begin()
	if err != nil { return err }
	defer tx.Rollback()
	_ = tx.Commit()
	_, err = client.Get(url)
	return err
}
func async(db *sql.DB, client *web.Client) error {
	tx, err := db.Begin()
	if err != nil { return err }
	defer tx.Rollback()
	go client.Head(url)
	return nil
}
func delayed(db *sql.DB, client *web.Client) error {
	tx, err := db.Begin()
	if err != nil { return err }
	defer tx.Rollback()
	defer client.Head(url)
	return nil
}
func operand(db *sql.DB, client *web.Client) error {
	tx, err := db.Begin()
	if err != nil { return err }
	defer tx.Rollback()
	_, err = client.Get(func() string { _ = tx.Rollback(); return url }())
	return err
}
func release(tx *sql.Tx) int { _ = tx.Rollback(); return 0 }
func lhs(db *sql.DB, client *web.Client, out []*web.Response) error {
	tx, err := db.Begin()
	if err != nil { return err }
	defer tx.Rollback()
	out[release(tx)], err = client.Get(url)
	return err
}
func wrongErr(db *sql.DB, client *web.Client, other error) error {
	tx, err := db.Begin()
	if other != nil { return other }
	defer tx.Rollback()
	_, err = client.Get(url)
	return err
}
func wrongTx(db *sql.DB, client *web.Client, other *sql.Tx) error {
	tx, err := db.Begin()
	if err != nil { return err }
	defer other.Rollback()
	_, err = client.Get(url)
	return tx.Commit()
}
type lookalikeDB struct{}
func (lookalikeDB) Begin() (*sql.Tx, error) { return nil, nil }
func fakeBegin(db lookalikeDB, client *web.Client) (*web.Response, error) {
	tx, err := db.Begin()
	if err != nil { return nil, err }
	defer tx.Rollback()
	return client.Get(url)
}
type lookalikeClient struct{}
func (lookalikeClient) Get(string) (*web.Response, error) { return nil, nil }
func fakeGet(db *sql.DB, client lookalikeClient) (*web.Response, error) {
	tx, err := db.Begin()
	if err != nil { return nil, err }
	defer tx.Rollback()
	return client.Get(url)
}
`
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":     "module example.test/sqlhttp\n\ngo 1.26.0\n",
		"overlap.go": src,
	})
	_, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if graph.Version != sqlHTTPOrderGraphVersion || len(graph.AuditCandidates) != 0 {
		t.Fatalf("graph version %q, candidates %+v", graph.Version, graph.AuditCandidates)
	}
	want := map[string]string{
		"held":        "",
		"cancellable": "begin_tx_context_may_roll_back",
		"closed":      "http_call_outside_supported_entry_sequence",
		"async":       "asynchronous_http_call",
		"delayed":     "deferred_http_call",
		"operand":     "http_call_operand_references_transaction",
		"lhs":         "http_assignment_target_evaluation_unproven",
		"wrongErr":    "unproven_transaction_error_guard",
		"wrongTx":     "unproven_deferred_transaction_rollback",
	}
	lines := strings.Split(src, "\n")
	for _, edge := range graph.Edges {
		detail := edge.SQLHTTPOrder
		if detail == nil {
			continue
		}
		anchors := edge.EvidenceAnchors
		if len(anchors) < 4 || anchors[0].File != "overlap.go" || anchors[0].Line < 2 {
			t.Fatalf("missing acquisition and request anchors: %+v", edge)
		}
		name := strings.TrimPrefix(strings.SplitN(lines[anchors[0].Line-2], "(", 2)[0], "func ")
		reason, ok := want[name]
		if !ok || edge.Reason != reason {
			t.Fatalf("unexpected edge for %q: %+v", name, edge)
		}
		delete(want, name)
		state, resolution := "unknown", "unknown"
		if name == "held" {
			state, resolution = "held_at_call_entry", "resolved"
			begin := anchors[0].Line
			var got []int
			for _, anchor := range anchors {
				got = append(got, anchor.Line)
			}
			if !slices.Equal(got, []int{begin, begin, begin, begin + 1, begin + 2, begin + 3}) {
				t.Fatalf("missing Begin, Tx, err, guard, rollback or call anchor: %v", anchors)
			}
		}
		method := "Get"
		if name == "held" || name == "async" || name == "delayed" {
			method = "Head"
		}
		if edge.Kind != "DependsOn" || edge.AnalysisScope != sqlHTTPOrderScope ||
			edge.EvidenceVersion != sqlHTTPOrderEvidenceVersion || edge.FrameworkOrigin != "database/sql" ||
			!strings.HasPrefix(edge.Source, "Transaction:*database/sql.Tx@overlap.go:") ||
			edge.Target != "Method:(*net/http.Client)."+method || edge.ResolutionState != resolution ||
			detail.LocalHoldState != state || detail.Outcome != "insufficient_evidence" {
			t.Fatalf("%s: invalid SQL/HTTP order evidence: %+v, %+v", name, edge, detail)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing SQL/HTTP order evidence: %+v", want)
	}
}
