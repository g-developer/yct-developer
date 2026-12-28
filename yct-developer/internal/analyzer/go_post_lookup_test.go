package analyzer

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

func TestConflictReadBackQueryRow(t *testing.T) {
	base := `package fixture
 func save() error {
 start := in.Start.Format(time.DateOnly)
 query := "INSERT INTO widgets (request_key, owner, begins, budget) VALUES ($1::text,$2,$3::date,$4)"
 if in.Key != "" { query += " ON CONFLICT (request_key) DO NOTHING" }
 _, err := db.ExecContext(ctx, query, in.Key, in.Owner, start, in.Budget)
 if err != nil { return err }
 var stored Plan
 var storedBudget string
 if in.Key != "" {
 err := db.QueryRow(ctx, "SELECT owner,begins,budget FROM widgets w WHERE w.request_key=$1", in.Key).Scan(&stored.Person, &stored.Day, &storedBudget)
 if err != nil { return err }
 if stored.Person != in.Owner || stored.Day.Format(time.DateOnly) != start || storedBudget != in.Budget { return ErrIdempotencyConflict }
 }
 return nil
 }`
	tests := []struct {
		name, old, replacement string
		want                   bool
	}{
		{name: "guarded", want: true},
		{"unconditional conflict with guarded suffix", "if in.Key != \"\" { query += \" ON CONFLICT (request_key) DO NOTHING\" }", "query += \" ON CONFLICT (request_key) DO NOTHING\"\n if in.Key != \"\" { query += \";\" }", false},
		{"projected cast", "SELECT owner,begins,budget", "SELECT w.owner,w.begins,w.budget::text", true},
		{"read declarations inside guard", "var stored Plan\n var storedBudget string\n if in.Key != \"\" {", "if in.Key != \"\" {\n var stored Plan\n var storedBudget string", true},
		{"swapped targets", "Scan(&stored.Person, &stored.Day, &storedBudget)", "Scan(&storedBudget, &stored.Day, &stored.Person)", false},
		{"reassigned start", "var stored Plan", "start = other\n var stored Plan", false},
		{"reassigned layout", "var stored Plan", "time.DateOnly = other\n var stored Plan", false},
		{"read guard init", "if in.Key != \"\" {\n err", "if x := true; in.Key != \"\" {\n _ = x\n err", false},
		{"append guard init", "if in.Key != \"\" { query +=", "if x := true; in.Key != \"\" { _ = x; query +=", false},
		{"reassigned guard before write", "_, err := db.ExecContext", "in.Key = other\n _, err := db.ExecContext", false},
		{"partial scalar", " || storedBudget != in.Budget", "", false},
		{"partial date", " || stored.Day.Format(time.DateOnly) != start", "", false},
		{"layout", "stored.Day.Format(time.DateOnly)", "stored.Day.Format(time.RFC3339)", false},
		{"table", "FROM widgets w", "FROM gadgets w", false},
		{"key column", "w.request_key=$1", "w.other_key=$1", false},
		{"placeholder overflow", "w.request_key=$1", "w.request_key=$999999999999999999999999999999", false},
		{"key argument", "in.Key).Scan", "in.Other).Scan", false},
		{"receiver", "db.QueryRow", "other.QueryRow", false},
		{"extra filter", "w.request_key=$1", "w.request_key=$1 AND active=true", false},
		{"guard", "if in.Key != \"\" {\n err", "if in.Other != \"\" {\n err", false},
		{"ignored read error", "if err != nil { return err }\n if stored", "if err != nil { _ = err }\n if stored", false},
		{"ignored write error", "if err != nil { return err }\n var", "if err != nil { _ = err }\n var", false},
		{"reset read error", "if err != nil { return err }\n if stored", "if err = nil; err != nil { return err }\n if stored", false},
		{"reset write error", "if err != nil { return err }\n var", "if err = nil; err != nil { return err }\n var", false},
		{"and", " || ", " && ", false},
		{"wrong error", "return ErrIdempotencyConflict", "return ErrOther", false},
		{"overlap", "&storedBudget", "&stored.Person", false},
		{"reassigned key", "var stored Plan", "in.Key = other\n var stored Plan", false},
		{"reassigned payload", "var stored Plan", "in.Budget = other\n var stored Plan", false},
		{"reassigned guard", "var stored Plan", "in = other\n var stored Plan", false},
		{"reused unchecked", "return nil", "db.ExecContext(ctx, query, in.Key, in.Owner, start, in.Budget)\n return nil", false},
		{"reuse after unknown suffix", "return nil", "query += suffix\n db.ExecContext(ctx, query, in.Key, in.Owner, start, in.Budget)\n return nil", false},
		{"unknown SQL write", "_, err := db.ExecContext", "query = unknown()\n _, err := db.ExecContext", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := base
			if tt.old != "" {
				src = strings.ReplaceAll(src, tt.old, tt.replacement)
			}
			assertConflictReadBack(t, src, tt.want)
		})
	}
}

func assertConflictReadBack(t *testing.T, src string, want bool) {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var pos token.Pos
	ast.Inspect(file, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && strings.Contains(lit.Value, "ON CONFLICT") {
			pos = lit.Pos()
		}
		return true
	})
	if pos == token.NoPos {
		t.Fatal("missing conflict literal")
	}
	fn := file.Decls[0].(*ast.FuncDecl)
	if got := verifiesConflictReadBack(fn.Body, pos); got != want {
		t.Fatalf("verifiesConflictReadBack = %v, want %v", got, want)
	}
}

func TestConflictReadBackVariants(t *testing.T) {
	const insert = `INSERT INTO records (idempotency_key, item_code) VALUES ($1::text,$2) ON CONFLICT DO NOTHING`
	const selectSQL = `SELECT item_code FROM records WHERE idempotency_key=$1`
	separate := `_, err := db.ExecContext(ctx, query, key, item)
 if err != nil { return err }`
	inline := `if _, err := db.ExecContext(ctx, query, key, item); err != nil { return err }`
	scan := `var stored string
 err = db.QueryRowContext(ctx, "` + selectSQL + `", key).Scan(&stored)
 if err != nil { return err }
 if stored != item { return pkg.ErrIdempotencyConflict }`
	inlineScan := `var stored string
 if err := db.QueryRow(ctx, "` + selectSQL + `", key).Scan(&stored); err != nil { return err }
 if item != stored { return ErrIdempotencyConflict }`
	helper := `stored, err := repo.GetRecord(ctx, key)
 if err != nil { return fmt.Errorf("read: %w", err) }
 if stored.ItemCode != item { return ErrIdempotencyConflict }`
	cases := []struct {
		name, query, write, read string
		want                     bool
	}{
		{"separate", `query := "` + insert + `"`, separate, scan, true},
		{"inline write", `query := "` + insert + `"`, inline, inlineScan, true},
		{"inline read", `query := "` + insert + `"`, separate, inlineScan, true},
		{"helper separate", `query := "` + insert + `"`, separate, helper, true},
		{"quoted inline helper", "", strings.ReplaceAll(separate, "query", "`INSERT INTO \"records\" (\"idempotency_key\", \"item_code\") VALUES ($1,$2) ON CONFLICT DO NOTHING`"), helper, true},
		{"inline helper in loop", "for i := 0; i < 1; i++ {", strings.ReplaceAll(separate, "query", `"`+strings.ReplaceAll(insert, "::text", "")+`"`), helper + "\n }", true},
		{"helper inline write", `query := "` + insert + `"`, inline, helper, true},
		{"constant", `const query = "` + insert + `"`, separate, scan, true},
		{"variable", `var query = "` + insert + `"`, separate, scan, true},
		{"assignment", `var query string; query = "` + insert + `"`, separate, scan, true},
		{"concatenation", `query := "INSERT INTO records (idempotency_key, item_code) VALUES ($1,$2)"; query += " ON CONFLICT DO NOTHING"`, separate, scan, true},
		{"inline literal", ``, strings.ReplaceAll(separate, "query", `"`+insert+`"`), scan, true},
		{"shadow query", `query := "` + insert + `"; {query := other(); _ = query}`, separate, scan, true},
		{"SQL address escape", `query := "` + insert + `"; result := mutate(&query); _ = result`, separate, scan, false},
		{"SQL closure write", `query := "` + insert + `"; f := func(){query=other()}; f()`, separate, scan, false},
		{"reused closure write", `query := "` + insert + `"`, separate, scan + `; f := func(){db.ExecContext(ctx,query,key,item)}; f()`, false},
		{"helper inline read", `query := "` + insert + `"`, separate, `var stored Plan; if stored,err = repo.GetRecord(ctx,key); err != nil {return err}; if stored.ItemCode != item {return ErrIdempotencyConflict}`, true},
		{"overwrite query", `query := "` + insert + `"; query = other()`, separate, scan, false},
		{"conditional read", `query := "` + insert + `"`, separate, `if key != "" {` + scan + `}`, false},
		{"no write check", `query := "` + insert + `"`, `_,err := db.ExecContext(ctx,query,key,item)`, scan, false},
		{"no read check", `query := "` + insert + `"`, separate, strings.ReplaceAll(scan, `if err != nil { return err }`, ``), false},
		{"read shadow payload", `query := "` + insert + `"`, separate, strings.ReplaceAll(scan, `if stored != item`, `item := other; if stored != item`), false},
		{"unsupported value", `query := "` + strings.ReplaceAll(insert, "$2", "coalesce($2,'')") + `"`, separate, scan, false},
		{"missing payload projection", `query := "` + insert + `"`, separate, strings.ReplaceAll(scan, "SELECT item_code", "SELECT other_code"), false},
		{"mismatched projection", `query := "` + strings.ReplaceAll(insert, "item_code)", "item_code, label)") + `"`, separate, scan, false},
		{"reused in loop", `query := "` + insert + `"`, separate, scan + `; for again { db.ExecContext(ctx,query,key,item) }`, false},
		{"nested unknown write", `query := "` + insert + `"; for again {query=other()}`, separate, scan, false},
		{"extra unchecked assignment", `query := "` + insert + `"`, separate, scan + `; result := db.ExecContext(ctx,query,key,item); _ = result`, false},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			assertConflictReadBack(t, `package fixture; func save() error {`+tt.query+"\n"+tt.write+"\n"+tt.read+"\n return nil }", tt.want)
		})
	}
}

func TestConflictReadBackGuardBindings(t *testing.T) {
	const source = `package fixture
 func save() error {
 const insert = "INSERT INTO jobs (job_key, label) VALUES ($1,$2)"
 query := insert
 keyed := key != ""
 if keyed {query += " ON CONFLICT (job_key) DO NOTHING"}
 _,err := db.Exec(ctx,query,key,label)
 if err != nil {return err}
 if keyed {
 var stored Row
 if err := db.QueryRow(ctx,"SELECT j.label::text FROM jobs AS j WHERE j.job_key=$1",key).Scan(&stored.Unrelated); err != nil {return err}
 if stored.Unrelated != label {return ErrIdempotencyConflict}
 }
 return nil
 }`
	t.Run("boolean guard", func(t *testing.T) { assertConflictReadBack(t, source, true) })
	t.Run("reassigned boolean", func(t *testing.T) {
		assertConflictReadBack(t, strings.ReplaceAll(source, "_,err :=", "keyed = other\n _,err :="), false)
	})
	t.Run("same name different binding", func(t *testing.T) {
		src := strings.ReplaceAll(source, "if keyed {\n var stored", "{keyed := other\n if keyed {\n var stored")
		src = strings.ReplaceAll(src, "return nil", "}\n return nil")
		assertConflictReadBack(t, src, false)
	})
	t.Run("unconditional read", func(t *testing.T) {
		src := strings.ReplaceAll(source, "if keyed {\n var stored", "var stored")
		src = strings.ReplaceAll(src, "\n }\n return nil", "\n return nil")
		assertConflictReadBack(t, src, true)
	})
	t.Run("read guard else", func(t *testing.T) {
		assertConflictReadBack(t, strings.ReplaceAll(source, "\n }\n return nil", "\n } else {return nil}\n return nil"), false)
	})
}
