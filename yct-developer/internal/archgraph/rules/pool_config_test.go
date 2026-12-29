package rules

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph/pack"
)

func TestGoSQLPoolConfigUsesTypedLocalValues(t *testing.T) {
	root := t.TempDir()
	const module = "example.test/poolproof"
	writeFiles(t, root, map[string]string{
		"go.mod": "module " + module + "\n\ngo 1.26.0\n",
		"config/budget.go": `package config
type Budget struct { Low, High int }
const limit = 3
func Report() Budget { return Budget{High: 12, Low: 2 * limit} }
func Background() Budget { return Budget{16, 5} }
func Unlimited() Budget { return Budget{0, 12} }
func Runtime() Budget { return Budget{Low: read(), High: 12} }
func read() int { return 6 }
`,
		"fake/sql.go": `package sql
type DB struct{}
func (*DB) SetMaxOpenConns(int) {}
func (*DB) SetMaxIdleConns(int) {}
`,
		"pool/pool.go": `package pool
import (
	"database/sql"
	settings "example.test/poolproof/config"
	fake "example.test/poolproof/fake"
)
func Reporting(db *sql.DB) {
	cfg := settings.Report()
	db.SetMaxOpenConns(cfg.Low)
	db.SetMaxIdleConns(cfg.High)
}
func Background(db *sql.DB) {
	var cfg = settings.Background()
	db.SetMaxIdleConns(cfg.High)
	db.SetMaxOpenConns(cfg.Low)
}
func Unlimited(db *sql.DB) {
	cfg := settings.Unlimited()
	db.SetMaxOpenConns(cfg.Low)
	db.SetMaxIdleConns(cfg.High)
}
func Runtime(db *sql.DB, cfg settings.Budget) {
	db.SetMaxOpenConns(cfg.Low)
	db.SetMaxIdleConns(cfg.High)
}
func RuntimeConstructor(db *sql.DB) {
	cfg := settings.Runtime()
	db.SetMaxOpenConns(cfg.Low)
	db.SetMaxIdleConns(cfg.High)
}
func Changed(db *sql.DB) {
	cfg := settings.Report()
	db.SetMaxOpenConns(cfg.Low)
	cfg.High++
	db.SetMaxIdleConns(cfg.High)
}
func Rebound(db *sql.DB) {
	cfg := settings.Report()
	cfg = settings.Background()
	db.SetMaxOpenConns(cfg.Low)
	db.SetMaxIdleConns(cfg.High)
}
func Aliased(db *sql.DB) {
	cfg := settings.Report()
	alias := &cfg
	alias.High = 4
	db.SetMaxOpenConns(cfg.Low)
	db.SetMaxIdleConns(cfg.High)
}
func ReceiverRebound(db, other *sql.DB) {
	cfg := settings.Report()
	db.SetMaxOpenConns(cfg.Low)
	db = other
	db.SetMaxIdleConns(cfg.High)
}
func Branch(db *sql.DB, open bool) {
	cfg := settings.Report()
	if open { db.SetMaxOpenConns(cfg.Low) } else { db.SetMaxIdleConns(cfg.High) }
}
func Different(db, other *sql.DB) {
	cfg := settings.Report()
	db.SetMaxOpenConns(cfg.Low)
	other.SetMaxIdleConns(cfg.High)
}
func Fake(db *fake.DB) {
	cfg := settings.Report()
	db.SetMaxOpenConns(cfg.Low)
	db.SetMaxIdleConns(cfg.High)
}
func Direct(db *sql.DB) {
	db.SetMaxOpenConns(6)
	db.SetMaxIdleConns(12)
}
func ReturnedBeforeUse(db *sql.DB) {
	cfg := settings.Report()
	return
	db.SetMaxOpenConns(cfg.Low)
	db.SetMaxIdleConns(cfg.High)
}
func NestedReturn(db *sql.DB) {
	cfg := settings.Report()
	{ return }
	db.SetMaxOpenConns(cfg.Low)
	db.SetMaxIdleConns(cfg.High)
}
func NotConstructed() {
	var db *sql.DB
	cfg := settings.Report()
	db.SetMaxOpenConns(cfg.Low)
	db.SetMaxIdleConns(cfg.High)
}
func ExplicitNil() {
	db := (*sql.DB)(nil)
	cfg := settings.Report()
	db.SetMaxOpenConns(cfg.Low)
	db.SetMaxIdleConns(cfg.High)
}
func UnknownReceiver(load func() *sql.DB) {
	db := load()
	cfg := settings.Report()
	db.SetMaxOpenConns(cfg.Low)
	db.SetMaxIdleConns(cfg.High)
}
`,
		"partial/pool.go": `package partial
import (
	"database/sql"
	"example.test/poolproof/config"
)
func Partial(db *sql.DB) {
	cfg := config.Report()
	db.SetMaxOpenConns(cfg.Low)
	db.SetMaxIdleConns(cfg.High)
}
var _ = missing
`,
	})
	gotPack, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if gotPack.Version != pack.PackVersion || graph.Version != poolConfigGraphVersion {
		t.Fatalf("topology = %q, graph = %q", gotPack.Version, graph.Version)
	}
	tests := map[string]struct {
		open, idle      int64
		outcome, reason string
	}{
		"Reporting":          {6, 12, "confirmed_violation", ""},
		"Background":         {16, 5, "", ""},
		"Unlimited":          {0, 12, "", ""},
		"Runtime":            {0, 0, "insufficient_evidence", "sql_pool_config_constructor_unproven"},
		"RuntimeConstructor": {0, 0, "insufficient_evidence", "sql_pool_constructor_not_constant_struct_return"},
		"Changed":            {0, 0, "insufficient_evidence", "sql_pool_config_modified_or_escaped"},
		"Rebound":            {0, 0, "insufficient_evidence", "sql_pool_config_modified_or_escaped"},
		"Aliased":            {0, 0, "insufficient_evidence", "sql_pool_config_modified_or_escaped"},
		"ReceiverRebound":    {0, 0, "insufficient_evidence", "sql_pool_receiver_rebound_or_aliased"},
		"Branch":             {0, 0, "insufficient_evidence", "sql_pool_setters_not_linear"},
		"Partial":            {0, 0, "insufficient_evidence", "sql_pool_caller_type_coverage_partial"},
		"ReturnedBeforeUse":  {0, 0, "insufficient_evidence", "sql_pool_setters_unreachable"},
		"NestedReturn":       {0, 0, "insufficient_evidence", "sql_pool_setter_prefix_unproven"},
		"NotConstructed":     {0, 0, "insufficient_evidence", "sql_pool_receiver_nil"},
		"ExplicitNil":        {0, 0, "insufficient_evidence", "sql_pool_receiver_nil"},
		"UnknownReceiver":    {0, 0, "insufficient_evidence", "sql_pool_receiver_value_unproven"},
	}
	candidates := make(map[string]SemanticAuditCandidate)
	for _, candidate := range graph.AuditCandidates {
		if candidate.Rule == poolConfigRule {
			if _, exists := candidates[candidate.Discriminator]; exists {
				t.Fatalf("duplicate candidate: %+v", candidate)
			}
			candidates[candidate.Discriminator] = candidate
		}
	}
	receivers := make(map[string]bool)
	for _, edge := range graph.Edges {
		pool := edge.PoolConfig
		if pool == nil {
			continue
		}
		name := edge.Source[strings.LastIndex(edge.Source, ".")+1:]
		want, ok := tests[name]
		if !ok {
			t.Fatalf("unexpected pool evidence for %s", edge.Source)
		}
		delete(tests, name)
		if receivers[edge.Target] || !slices.ContainsFunc(graph.Entities, func(e ProgramEntity) bool {
			return e.ID == edge.Target && e.Kind == "Resource" && e.Module == module
		}) {
			t.Fatalf("unexpected declaration identity for %s: %s", name, edge.Target)
		}
		receivers[edge.Target] = true
		if edge.Kind != "DependsOn" || edge.FrameworkOrigin != "database/sql" || edge.EvidenceVersion != poolConfigEvidenceVersion ||
			edge.Reason != want.reason || pool.Outcome != want.outcome {
			t.Fatalf("%s: unexpected evidence %+v %+v", name, edge, pool)
		}
		if pool.MaxOpen.Setter == pool.MaxIdle.Setter || pool.MaxOpen.Setter.File == "" || pool.MaxIdle.Setter.File == "" ||
			!slices.Contains(edge.EvidenceAnchors, pool.MaxOpen.Setter) || !slices.Contains(edge.EvidenceAnchors, pool.MaxIdle.Setter) {
			t.Fatalf("%s: missing actual setter sites: %+v", name, pool)
		}
		candidate, found := candidates[edge.Target]
		delete(candidates, edge.Target)
		if found != (want.outcome != "") || (found && candidate.Outcome != want.outcome) {
			t.Fatalf("%s: candidate %+v, exists = %v", name, candidate, found)
		}
		if want.reason != "" {
			if edge.ResolutionState != "unknown" || pool.MaxOpen.Declared != nil || pool.MaxIdle.Declared != nil || pool.EffectiveRule != "" {
				t.Fatalf("%s: unknown pool config treated as known: %+v", name, pool)
			}
			switch name {
			case "ReturnedBeforeUse", "NestedReturn", "NotConstructed", "ExplicitNil", "UnknownReceiver":
				for _, value := range []archfacts.PoolConfigValue{pool.MaxOpen, pool.MaxIdle} {
					if value.Argument.File != "pool/pool.go" || !slices.Contains(edge.EvidenceAnchors, value.Argument) ||
						value.Source == nil || value.Source.File != "config/budget.go" ||
						!slices.Contains(edge.EvidenceAnchors, *value.Source) {
						t.Fatalf("%s: lost setter argument or cross-file initializer: %+v", name, value)
					}
				}
			}
			continue
		}
		if edge.ResolutionState != "resolved" || pool.ConstructorCall == nil || pool.ConstructorCall.File != "pool/pool.go" ||
			pool.Constructor == nil || pool.Constructor.File != "config/budget.go" {
			t.Fatalf("%s: missing cross-package construction: %+v", name, pool)
		}
		for i, check := range []struct {
			value archfacts.PoolConfigValue
			num   int64
			field string
		}{{pool.MaxOpen, want.open, "Low"}, {pool.MaxIdle, want.idle, "High"}} {
			if check.value.Declared == nil || *check.value.Declared != check.num ||
				check.value.Field != check.field || check.value.Source == nil ||
				check.value.Source.File != "config/budget.go" || !slices.Contains(edge.EvidenceAnchors, *check.value.Source) {
				t.Fatalf("%s: setting %d has wrong value or provenance: %+v", name, i, check.value)
			}
		}
		if (pool.EffectiveRule != "") != (want.outcome == "confirmed_violation") {
			t.Fatalf("%s: unexpected clamp statement: %q", name, pool.EffectiveRule)
		}
	}
	if len(tests) != 0 || len(candidates) != 0 {
		t.Fatalf("missing evidence: %v, unmatched candidates: %v", tests, candidates)
	}
}
