package perf_test

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"strings"
	"testing"
)

func TestGoSQLPoolSettingsRequireSameReceiverAndPath(t *testing.T) {
	const filename = "pools.go"
	src := []byte(`package pools

import (
	dbsql "database/sql"
	"database/sql/driver"
	clock "time"
)

type customPool struct{}
func (*customPool) SetMaxOpenConns(int) {}
func (*customPool) SetMaxIdleConns(int) {}
func (*customPool) Open(string, string) (*customPool, error) { return nil, nil }

func separate(report, archive *dbsql.DB) {
	report.SetMaxOpenConns(5)
	archive.SetMaxIdleConns(10)
	report.SetConnMaxLifetime(clock.Minute)
	archive.SetConnMaxIdleTime(2 * clock.Minute)
}

func clamped(report *dbsql.DB) {
	report.SetMaxOpenConns(5)
	report.SetMaxIdleConns(10)
	report.SetConnMaxLifetime(clock.Minute)
	report.SetConnMaxIdleTime(2 * clock.Minute)
}

func custom(report *customPool) {
	report.SetMaxOpenConns(5)
	report.SetMaxIdleConns(10)
}

func shadowedImport(dbsql *customPool) {
	report, _ := dbsql.Open("", "")
	report.SetMaxOpenConns(5)
	report.SetMaxIdleConns(10)
}

func oppositeBranches(report *dbsql.DB, enabled bool) {
	if enabled {
		report.SetMaxOpenConns(5)
	} else {
		report.SetMaxIdleConns(10)
	}
}

func shadowedReceiver(report, archive *dbsql.DB) {
	report.SetMaxOpenConns(5)
	{
		report := archive
		report.SetMaxIdleConns(10)
	}
}

func rebound(report, archive *dbsql.DB) {
	report.SetMaxOpenConns(5)
	report = archive
	report.SetMaxIdleConns(10)
}

func unknownOverride(report *dbsql.DB, runtimeOpen int) {
	report.SetMaxOpenConns(5)
	report.SetMaxOpenConns(runtimeOpen)
	report.SetMaxIdleConns(10)
}

func fakeDuration(report *dbsql.DB, clock struct{ Minute clock.Duration }) {
	report.SetConnMaxLifetime(clock.Minute)
	report.SetConnMaxIdleTime(2 * clock.Minute)
}

func fromOpen() {
	report, err := dbsql.Open("unused", "")
	if err != nil {
		return
	}
	report.SetMaxOpenConns(5)
	report.SetMaxIdleConns(10)
}

func fromOpenDB(connector driver.Connector, enabled bool) {
	var report *dbsql.DB
	report = dbsql.OpenDB(connector)
	if enabled {
		report.SetMaxOpenConns(5)
		report.SetMaxIdleConns(10)
	}
}
`)

	want := map[string][]int{
		"clamped":    {22, 25, 25},
		"fromOpen":   {77},
		"fromOpenDB": {85},
	}
	for _, s := range crosslang.AnalyzeGoFile(filename, src) {
		if s.SignalID != crosslang.SigNetConnPoolOrKeepAliveMissing {
			continue
		}
		lines := want[s.SectionOrSymbol]
		if len(lines) == 0 || s.LineStart != lines[0] || s.LineEnd != lines[0] ||
			s.Severity != "audit_required" || s.Confidence != "high" || s.File != filename {
			t.Errorf("unexpected pool finding: %+v", s)
			continue
		}
		want[s.SectionOrSymbol] = lines[1:]
	}
	for symbol, lines := range want {
		if len(lines) > 0 {
			t.Errorf("%s missing audit at %v", symbol, lines)
		}
	}
}

func TestGoSQLPoolSettingsRequireFeasibleContinuousConfiguration(t *testing.T) {
	const filename = "pools.go"
	const prefix = `package pools
import "database/sql"

const disabled bool = false
const enabled = !disabled

func configure(db, other *sql.DB, condition bool) {
`
	const settings = `db.SetMaxOpenConns(5)
	db.SetMaxIdleConns(10)`
	const open = `db, err := sql.Open("fixture-only", "")
	`
	tests := []struct {
		name   string
		body   string
		anchor string
	}{
		{"open failed branch", open + "if err != nil {\n" + settings + "\nreturn\n}", ""},
		{"open success branch", open + "if nil == err {\n" + settings + "\n}", "db.SetMaxOpenConns(5)"},
		{"open success else", open + "if err != nil { return } else {\n" + settings + "\n}", "db.SetMaxOpenConns(5)"},
		{"open discarded error", "db, _ = sql.Open(\"fixture-only\", \"\")\n" + settings, ""},
		{"open wrong error", open + "if err := other.Ping(); err != nil { return }\n_ = err\n" + settings, ""},
		{"open overwritten error", open + "err = nil\nif err != nil { return }\n" + settings, ""},
		{"open shadowed nil", "nil := other.Ping()\n" + open + "if err != nil { return }\n" + settings, ""},
		{"open var declaration", "{\nvar db, err = sql.Open(\"fixture-only\", \"\")\nif err != nil { return }\n" + settings + "\n}", "db.SetMaxOpenConns(5)"},
		{"literal false", "if (false) {\n" + settings + "\n}", ""},
		{"file bool constant", "if disabled {\n" + settings + "\n}", ""},
		{"constant true else", "if enabled {} else {\n" + settings + "\n}", ""},
		{"constant false else", "if disabled {} else {\n" + settings + "\n}", "db.SetMaxOpenConns(5)"},
		{"shadowed constant", "disabled := condition\nif disabled {\n" + settings + "\n}", "db.SetMaxOpenConns(5)"},
		{"shadowed false", "false := condition\nif false {\n" + settings + "\n}", "db.SetMaxOpenConns(5)"},
		{"after return", "return\n" + settings, ""},
		{"after constant true return", "if enabled { return }\n" + settings, ""},
		{"after runtime return", "if condition { return }\n" + settings, "db.SetMaxOpenConns(5)"},
		{"possibly shared pool", "db.SetMaxOpenConns(5)\nother.SetMaxOpenConns(20)\ndb.SetMaxIdleConns(10)", ""},
		{"new continuous group", "other.SetMaxOpenConns(20)\n" + settings, "db.SetMaxOpenConns(5)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := prefix + tt.body + "\n}\n"
			wantLine := 0
			if tt.anchor != "" {
				wantLine = 1 + strings.Count(src[:strings.Index(src, tt.anchor)], "\n")
			}
			found := 0
			for _, s := range crosslang.AnalyzeGoFile(filename, []byte(src)) {
				if s.SignalID != crosslang.SigNetConnPoolOrKeepAliveMissing {
					continue
				}
				found++
				if wantLine == 0 || s.SectionOrSymbol != "configure" || s.LineStart != wantLine || s.LineEnd != wantLine ||
					s.Severity != "audit_required" || s.Confidence != "high" || s.File != filename {
					t.Errorf("unexpected pool finding: %+v", s)
				}
			}
			if wantLine != 0 && found != 1 {
				t.Errorf("got %d pool findings, want one audit at line %d", found, wantLine)
			}
		})
	}
}
