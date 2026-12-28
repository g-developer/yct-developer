package archgraph

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

const (
	decodedArgument = "go-json-decoded-argument"
	scannedReturn   = "go-json-sql-scan-return"
	txArgument      = "go-sql-tx-domain-argument"
	repoArgument    = "go-local-port-sql-tx-field"
	beginTx         = "go-sql-db-begin-tx"
	repoField       = "go-constructor-sql-tx-field"
	rollback        = "go-sql-tx-rollback-deferred"
	commit          = "go-sql-tx-commit"
)

func TestGoJSONAndSQLBoundaryEvidence(t *testing.T) {
	const module = "example.test/typedboundary"
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod": "module " + module + "\n\ngo 1.26\n",
		"storage/rows.go": `package storage
import "database/sql"
type Row struct { ID string }
func Read(rows *sql.Rows) (Row, error) {
	var row Row
	err := rows.Scan(&row.ID)
	return row, err
}
func ReadOther(rows *sql.Rows) (Row, error) {
	var row, other Row
	err := rows.Scan(&other.ID)
	return row, err
}
type Adapter struct { tx, other *sql.Tx }
func New(tx *sql.Tx) *Adapter { return &Adapter{tx: tx} }
func (a *Adapter) Save(key string) error {
	_, err := a.tx.Exec("insert", key)
	return err
}
func NewOther(tx *sql.Tx) *Adapter { return &Adapter{other: tx} }
func clearTx(tx **sql.Tx) *sql.Tx { *tx = nil; return nil }
func NewCleared(tx *sql.Tx) *Adapter { return &Adapter{other: clearTx(&tx), tx: tx} }
type IdleAdapter struct { tx *sql.Tx }
func NewIdle(tx *sql.Tx) *IdleAdapter { return &IdleAdapter{tx: tx} }
func (a *IdleAdapter) Idle() error {
	_, err := a.tx.Exec("insert")
	return err
}
`,
		"wire/types.go": `package wire
type Input struct { ID string }
type Output struct { ID string }
`,
		"domain/use.go": `package domain
import (
	"database/sql"
	"example.test/typedboundary/storage"
	"example.test/typedboundary/wire"
)
type State int
const (Open State = iota; Closed)
type Record struct { State State }
func Allowed(s State) bool {
	switch s { case Open: return true; case Closed: return false; default: return false }
}
func (r *Record) Close() {
	switch r.State { case Open: r.State = Closed }
}
type Port interface { Save(string) error }
type Command struct { ID string }
func Use(p Port) error { return p.Save("key") }
func Raw(input wire.Input) string { return input.ID }
func Mapped(input Command) string { return input.ID }
type Batch struct { Adapter *storage.Adapter; Transaction *sql.Tx }
func BatchWith(a *storage.Adapter, tx *sql.Tx) *Batch { return &Batch{Adapter:a, Transaction:tx} }
type IdlePort interface { Idle() error }
const never = 1 > 2
func UseIdle(p IdlePort) error {
	if never { return p.Idle() }
	return nil
}
type IdleBatch struct { Adapter *storage.IdleAdapter; Transaction *sql.Tx }
func IdleBatchWith(a *storage.IdleAdapter, tx *sql.Tx) *IdleBatch {
	return &IdleBatch{Adapter:a, Transaction:tx}
}
`,
		"edge/handler.go": `package edge
import (
	"context"
	"database/sql"
	j "encoding/json"
	"example.test/typedboundary/domain"
	"example.test/typedboundary/storage"
	"example.test/typedboundary/wire"
)
func Input(b []byte) (string, error) {
	var input wire.Input
	if err := j.Unmarshal(b, &input); err != nil { return "", err }
	copied := input
	return domain.Raw(copied), nil
}
func MappedInput(b []byte) (string, error) {
	var input wire.Input
	if err := j.Unmarshal(b, &input); err != nil { return "", err }
	return domain.Mapped(domain.Command{ID:input.ID}), nil
}
func ChangedInput(b []byte) (string, error) {
	var input wire.Input
	if err := j.Unmarshal(b, &input); err != nil { return "", err }
	input.ID = "local"
	return domain.Raw(input), nil
}
func Output(r *sql.Rows) ([]byte, error) {
	row, err := storage.Read(r)
	if err != nil { return nil, err }
	copied := row
	row = storage.Row{}
	return j.Marshal(copied)
}
func MappedOutput(r *sql.Rows) ([]byte, error) {
	row, err := storage.Read(r)
	if err != nil { return nil, err }
	return j.Marshal(wire.Output{ID:row.ID})
}
func ChangedOutput(r *sql.Rows) ([]byte, error) {
	row, err := storage.Read(r)
	if err != nil { return nil, err }
	row = storage.Row{}
	return j.Marshal(row)
}
func OtherOutput(r *sql.Rows) ([]byte, error) {
	row, err := storage.ReadOther(r)
	if err != nil { return nil, err }
	return j.Marshal(row)
}
type Transaction = sql.Tx
func Boundary(ctx context.Context, db *sql.DB) (*domain.Batch, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil { return nil, err }
	a := storage.New(tx)
	var alias *Transaction
	alias = tx
	return domain.BatchWith(a, alias), nil
}
func Rebound(ctx context.Context, db *sql.DB, replace func() *Transaction) (*domain.Batch, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil { return nil, err }
	tx = replace()
	return domain.BatchWith(storage.New(tx), tx), nil
}
func Altered(ctx context.Context, db *sql.DB, mutate func(*storage.Adapter)) (*domain.Batch, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil { return nil, err }
	a := storage.New(tx)
	alias := a
	mutate(alias)
	return domain.BatchWith(a, tx), nil
}
func OtherField(ctx context.Context, db *sql.DB) (*domain.Batch, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil { return nil, err }
	return domain.BatchWith(storage.NewOther(tx), tx), nil
}
func Scope(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil { return err }
	defer tx.Rollback()
	if err := domain.Use(storage.New(tx)); err != nil { return err }
	return tx.Commit()
}
`,
		"edge/rebind.go": `package edge
import ("context"; "database/sql")
func Rebind(ctx context.Context, first, second *sql.DB) error {
	tx, err := first.BeginTx(ctx, nil)
	if err != nil { return err }
	alias := tx
	defer alias.Rollback()
	tx, err = second.BeginTx(ctx, nil)
	if err != nil { return err }
	return tx.Commit()
}
func WrongGuard(ctx context.Context, db *sql.DB, wrong error) error {
	tx, err := db.BeginTx(ctx, nil)
	_ = err
	if wrong != nil { return wrong }
	return tx.Commit()
}
func RewrittenError(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	err = nil
	if err != nil { return err }
	return tx.Commit()
}
type MemoryDB struct{}
type MemoryTx struct{}
func (MemoryDB) BeginTx(context.Context, *sql.TxOptions) (*MemoryTx, error) { return &MemoryTx{}, nil }
func (*MemoryTx) Commit() error { return nil }
func NotSQL(ctx context.Context, db MemoryDB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil { return err }
	return tx.Commit()
}
`,
		"edge/unreachable.go": `package edge
import (
	"context"
	"database/sql"
	j "encoding/json"
	"example.test/typedboundary/domain"
	"example.test/typedboundary/storage"
	"example.test/typedboundary/wire"
)
func earlyError(bool) error { return nil }
func UnreachableInput(b []byte, flag bool) (string, error) {
	return "", earlyError(flag && flag)
	var input wire.Input
	if err := j.Unmarshal(b, &input); err != nil { return "", err }
	return domain.Raw(input), nil
}
func UnreachableOutput(rows *sql.Rows, flag bool) ([]byte, error) {
	return nil, earlyError(flag || flag)
	row, err := storage.Read(rows)
	if err != nil { return nil, err }
	return j.Marshal(row)
}
func UnreachableTx(ctx context.Context, db *sql.DB, flag bool) (*domain.Batch, error) {
	return nil, earlyError(flag && flag)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil { return nil, err }
	return domain.BatchWith(storage.New(tx), tx), nil
}
`,
		"edge/overwritten.go": `package edge
import ("context"; "database/sql"; "example.test/typedboundary/domain"; "example.test/typedboundary/storage")
func Overwritten(ctx context.Context, db *sql.DB) (*domain.Batch, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil { return nil, err }
	a := storage.New(tx)
	alias := tx
	*alias = sql.Tx{}
	return domain.BatchWith(a, tx), nil
}
`,
		"edge/cleared.go": `package edge
import ("context"; "database/sql"; "example.test/typedboundary/domain"; "example.test/typedboundary/storage")
func Cleared(ctx context.Context, db *sql.DB) (*domain.Batch, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil { return nil, err }
	return domain.BatchWith(storage.NewCleared(tx), tx), nil
}
`,
		"edge/dead_port.go": `package edge
import ("context"; "database/sql"; "example.test/typedboundary/domain"; "example.test/typedboundary/storage")
func DeadPort(ctx context.Context, db *sql.DB) (*domain.IdleBatch, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil { return nil, err }
	return domain.IdleBatchWith(storage.NewIdle(tx), tx), nil
}
`,
		"edge/reassigned.go": `package edge
import ("context"; "database/sql"; "example.test/typedboundary/domain"; "example.test/typedboundary/storage")
func Reassigned(ctx context.Context, db *sql.DB) (*domain.Batch, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil { return nil, err }
	a := storage.New(tx)
	alias := tx
	tx = nil
	return domain.BatchWith(a, alias), nil
}
`,
		"broken/bad.go": "package broken\nvar _ int = \"broken\"\n",
	})

	_, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if graph.Version != "semantic-graph/3" {
		t.Fatalf("unexpected semantic graph version: %s", graph.Version)
	}
	entityKinds := []string{"Module", "Type", "Function", "Method", "Constructor", "Provider", "Interface", "Resource", "Transaction", "Framework Entry"}
	edgeKinds := []string{"Import", "Call", "Implements", "Injects", "Constructs", "DependsOn", "Reads", "Writes",
		"Acquires", "Releases", "Cancels", "Awaits", "Commits", "Compensates", "Dispatches"}
	for _, entity := range graph.Entities {
		if !slices.Contains(entityKinds, entity.Kind) {
			t.Errorf("entity kind outside the contract: %+v", entity)
		}
	}
	boundaryKinds := map[string]string{
		decodedArgument: "Call", scannedReturn: "Call", txArgument: "Injects", repoArgument: "Injects",
		beginTx: "Acquires", repoField: "DependsOn", rollback: "Releases", commit: "Commits",
	}
	for _, edge := range graph.Edges {
		if !slices.Contains(edgeKinds, edge.Kind) {
			t.Errorf("edge kind outside the contract: %+v", edge)
		}
		if kind, ok := boundaryKinds[edge.AnalysisScope]; ok {
			origin := "database/sql"
			if edge.AnalysisScope == decodedArgument || edge.AnalysisScope == scannedReturn {
				origin = "encoding/json"
			}
			if edge.Kind != kind || edge.FrameworkOrigin != origin || edge.EvidenceVersion != graph.Version {
				t.Errorf("unexpected boundary kind, origin or version: %+v", edge)
			}
		}
	}
	if len(graph.TypeCoverage) != 5 {
		t.Fatalf("unexpected coverage: %+v", graph.TypeCoverage)
	}
	for _, row := range graph.TypeCoverage {
		if (row.State == archfacts.Partial) != strings.HasSuffix(row.Subject, "/broken") {
			t.Errorf("unexpected coverage: %+v", row)
		}
	}

	const (
		inbound    = "arch.dto.inbound_transport_leak_to_core"
		outbound   = "arch.dto.persistence_entity_outbound_leak"
		repository = "arch.boundary.repository_impl_to_domain"
		tx         = "arch.boundary.transaction_handle_to_domain"
	)
	type evidence struct{ rule, outcome string }
	find := func(scope, owner string) []SemanticEdge {
		var edges []SemanticEdge
		for _, edge := range graph.Edges {
			if edge.AnalysisScope == scope && edge.Source == "Function:"+module+"/edge."+owner {
				edges = append(edges, edge)
			}
		}
		return edges
	}
	check := func(edge SemanticEdge, want evidence, files ...string) {
		t.Helper()
		if want.rule == "" && edge.Boundary != nil ||
			want.rule != "" && (edge.Boundary == nil || edge.Boundary.Rule != want.rule || edge.Boundary.Outcome != want.outcome) {
			t.Errorf("unexpected assessment for %+v, want %+v", edge, want)
		}
		if want.outcome == "insufficient_evidence" && (edge.ResolutionState != "unknown" || edge.Reason == "") ||
			want.outcome == "confirmed_violation" && edge.ResolutionState != "resolved" {
			t.Errorf("unexpected resolution for %+v, want %+v", edge, want)
		}
		for _, file := range files {
			if !slices.ContainsFunc(edge.EvidenceAnchors, func(at archfacts.Anchor) bool {
				return at.File == file && at.Line > 0 && at.Column > 0
			}) {
				t.Errorf("missing evidence in %s: %+v", file, edge)
			}
		}
	}
	for _, tc := range []struct {
		owner, scope string
		want         evidence
		files        []string
	}{
		{"Input", decodedArgument, evidence{inbound, "confirmed_violation"}, []string{"edge/handler.go"}},
		{"MappedInput", decodedArgument, evidence{}, []string{"edge/handler.go"}},
		{"ChangedInput", decodedArgument, evidence{inbound, "insufficient_evidence"}, []string{"edge/handler.go"}},
		{"Output", scannedReturn, evidence{outbound, "confirmed_violation"}, []string{"edge/handler.go", "storage/rows.go"}},
		{"MappedOutput", scannedReturn, evidence{}, []string{"edge/handler.go", "storage/rows.go"}},
		{"ChangedOutput", scannedReturn, evidence{outbound, "insufficient_evidence"}, []string{"edge/handler.go"}},
		{"OtherOutput", scannedReturn, evidence{outbound, "insufficient_evidence"}, []string{"edge/handler.go"}},
		{"Rebound", txArgument, evidence{tx, "insufficient_evidence"}, []string{"edge/handler.go", "domain/use.go"}},
		{"Rebound", repoArgument, evidence{repository, "insufficient_evidence"}, []string{"edge/handler.go", "domain/use.go"}},
		{"Altered", repoArgument, evidence{repository, "insufficient_evidence"}, []string{"edge/handler.go", "domain/use.go"}},
		{"OtherField", repoArgument, evidence{repository, "insufficient_evidence"}, []string{"edge/handler.go", "domain/use.go"}},
	} {
		edges := find(tc.scope, tc.owner)
		if len(edges) != 1 {
			t.Errorf("%s: got %+v, want one %s edge", tc.owner, edges, tc.scope)
			continue
		}
		check(edges[0], tc.want, tc.files...)
	}
	acquired := find(beginTx, "Boundary")
	if len(acquired) != 1 {
		t.Fatalf("expected one Boundary acquisition: %+v", acquired)
	}
	object := acquired[0].Target
	if !strings.HasPrefix(object, "Transaction:") {
		t.Fatalf("acquisition target must be a transaction: %s", object)
	}
	batch := "Function:" + module + "/domain.BatchWith"
	var actualTx, adapter, binding []SemanticEdge
	for _, edge := range graph.Edges {
		switch {
		case edge.AnalysisScope == txArgument && edge.Source == object && edge.Target == batch:
			actualTx = append(actualTx, edge)
		case edge.AnalysisScope == repoField && edge.Target == object && strings.HasPrefix(edge.Source, "Resource:"):
			binding = append(binding, edge)
		}
	}
	if len(actualTx) != 1 || len(binding) != 1 {
		t.Fatalf("expected same acquired handle at crossing and adapter: %+v / %+v", actualTx, binding)
	}
	for _, edge := range graph.Edges {
		if edge.AnalysisScope == repoArgument && edge.Source == binding[0].Source && edge.Target == batch {
			adapter = append(adapter, edge)
		}
	}
	if len(adapter) != 1 {
		t.Fatalf("expected one adapter crossing: %+v", adapter)
	}
	check(actualTx[0], evidence{tx, "confirmed_violation"}, "edge/handler.go", "domain/use.go")
	check(adapter[0], evidence{repository, "confirmed_violation"}, "edge/handler.go", "domain/use.go", "storage/rows.go")
	scope := find(beginTx, "Scope")
	if len(scope) != 1 {
		t.Fatalf("expected one Scope acquisition: %+v", scope)
	}
	for _, methodScope := range []string{rollback, commit} {
		edges := find(methodScope, "Scope")
		if len(edges) != 1 || edges[0].Target != scope[0].Target || edges[0].Boundary != nil {
			t.Errorf("%s must refer to the same Scope handle: %+v", methodScope, edges)
		}
	}
	for _, edge := range graph.Edges {
		if edge.Source == scope[0].Target && edge.Boundary != nil || edge.Target == "Function:"+module+"/domain.Use" && edge.Boundary != nil {
			t.Errorf("port assembly or lifecycle misclassified: %+v", edge)
		}
	}

	rebound := find(beginTx, "Rebind")
	if len(rebound) != 2 || rebound[0].Target == rebound[1].Target {
		t.Fatalf("expected two distinct acquisitions: %+v", rebound)
	}
	for _, site := range []struct {
		scope              string
		begin, guard, call int
	}{
		{rollback, 4, 5, 7},
		{commit, 8, 9, 10},
	} {
		index := slices.IndexFunc(rebound, func(edge SemanticEdge) bool { return edge.EvidenceAnchors[0].Line == site.begin })
		methods := find(site.scope, "Rebind")
		if index < 0 || len(methods) != 1 || methods[0].Target != rebound[index].Target ||
			methods[0].ResolutionState != "resolved" || methods[0].Boundary != nil {
			t.Fatalf("wrong acquisition at %s: %+v / %+v", site.scope, methods, rebound)
		}
		for _, line := range []int{site.begin, site.guard, site.call} {
			if !slices.ContainsFunc(methods[0].EvidenceAnchors, func(at archfacts.Anchor) bool {
				return at.File == "edge/rebind.go" && at.Line == line && at.Column > 0
			}) {
				t.Errorf("missing rebind anchor at line %d: %+v", line, methods[0])
			}
		}
	}
	for _, owner := range []string{"WrongGuard", "RewrittenError"} {
		methods := find(commit, owner)
		if len(methods) != 1 || methods[0].ResolutionState != "unknown" || methods[0].Target != "" ||
			methods[0].Reason != "transaction_acquisition_unproven" || methods[0].Boundary != nil ||
			len(methods[0].EvidenceAnchors) != 2 {
			t.Errorf("%s must retain the observed call with unknown acquisition: %+v", owner, methods)
		}
	}
	for _, edge := range graph.Edges {
		if edge.FrameworkOrigin == "database/sql" && edge.Source == "Function:"+module+"/edge.NotSQL" {
			t.Errorf("same-name test double reported as database/sql: %+v", edge)
		}
		if _, boundaryScope := boundaryKinds[edge.AnalysisScope]; boundaryScope &&
			slices.ContainsFunc(edge.EvidenceAnchors, func(at archfacts.Anchor) bool { return at.File == "edge/unreachable.go" }) {
			t.Errorf("boundary evidence after unconditional return: %+v", edge)
		}
	}
	for _, tc := range []struct {
		file, txOutcome, repoOutcome string
	}{
		{"edge/overwritten.go", "insufficient_evidence", "insufficient_evidence"},
		{"edge/cleared.go", "confirmed_violation", "insufficient_evidence"},
		{"edge/dead_port.go", "confirmed_violation", "insufficient_evidence"},
		{"edge/reassigned.go", "confirmed_violation", "confirmed_violation"},
	} {
		for _, want := range []evidence{{tx, tc.txOutcome}, {repository, tc.repoOutcome}} {
			var found []SemanticEdge
			for _, edge := range graph.Edges {
				if edge.Boundary != nil && edge.Boundary.Rule == want.rule && edge.EvidenceAnchors[0].File == tc.file {
					found = append(found, edge)
				}
			}
			if len(found) != 1 {
				t.Errorf("%s: got %+v, want one edge for %s", tc.file, found, want.rule)
				continue
			}
			check(found[0], want, tc.file, "domain/use.go")
		}
	}
}
