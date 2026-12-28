package stages

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

var secretLinePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._\-]{12,}`),
	regexp.MustCompile(`(?i)((?:api[_-]?key|secret|password|passwd|token|hmac[_-]?key)\s*[:=]\s*["']?)[^\s"']{6,}`),
	regexp.MustCompile(`\b(sk-[A-Za-z0-9_\-]{12,}|tb_[A-Za-z0-9_\-]{12,})\b`),
}

func redactSecrets(in string) string {
	out := in
	for i, re := range secretLinePatterns {
		if i == 2 {
			out = re.ReplaceAllString(out, "[REDACTED_TOKEN]")
			continue
		}
		out = re.ReplaceAllString(out, "${1}[REDACTED]")
	}
	return out
}

func trimRunesReview(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "..."
}

func redactPlanSecrets(plan PlanInput) PlanInput {
	plan.Title = redactSecrets(plan.Title)
	plan.Summary = redactSecrets(plan.Summary)
	plan.FlowOutline = redactSecrets(plan.FlowOutline)
	plan.ConcurrencyNotes = redactSecrets(plan.ConcurrencyNotes)
	plan.ErrorContract = redactSecrets(plan.ErrorContract)
	plan.LSPContracts = redactSecrets(plan.LSPContracts)
	plan.DesignPattern = redactSecrets(plan.DesignPattern)
	plan.SkipPriorJustification = redactSecrets(plan.SkipPriorJustification)
	return plan
}

// CollectMigrationSnippets finds relevant SQL DDL / constraint lines from repository migrations recursively.
func CollectMigrationSnippets(absRoot string, plan PlanInput) []string {
	return CollectMigrationSnippetsWithRuntime(absRoot, plan, policy.RuntimeConfig{})
}

type scoredMigrationSnippet struct {
	score   int
	rel     string
	excerpt string
}

func walkSQLMigrationFiles(absRoot string, clf *analyzer.RepoFileClassifier) []string {
	var sqlFiles []string
	if err := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rErr := filepath.Rel(absRoot, path)
		if rErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && clf.ShouldSkipWalkDirForSource(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(strings.ToLower(d.Name()), ".sql") {
			sqlFiles = append(sqlFiles, path)
		}
		return nil
	}); err != nil {
		return sqlFiles
	}
	sort.Strings(sqlFiles)
	return sqlFiles
}

func computeSQLMigrationScore(low string, kwSet, domainVocab, guardKeys []string) int {
	score := 0
	for _, kw := range kwSet {
		if strings.Contains(low, kw) {
			score += 5
		}
	}
	if containsAny(low, "create trigger", "create or replace function", "raise exception", "sqlstate") {
		score += 6
	}
	if containsAny(low, "idempoten", "lease", "outbox", "op_receipt", "receipt") ||
		containsAnySlice(low, domainVocab) || containsAnySlice(low, guardKeys) {
		score += 4
	}
	return score
}

func scoreSQLMigrationFile(absRoot, fullPath string, kwSet, domainVocab, guardKeys []string) (scoredMigrationSnippet, bool) {
	raw, err := os.ReadFile(fullPath)
	if err != nil || len(raw) == 0 {
		return scoredMigrationSnippet{}, false
	}
	txt := string(raw)
	score := computeSQLMigrationScore(strings.ToLower(txt), kwSet, domainVocab, guardKeys)
	if score == 0 {
		return scoredMigrationSnippet{}, false
	}
	rel, relErr := filepath.Rel(absRoot, fullPath)
	if relErr != nil {
		rel = filepath.Base(fullPath)
	}
	rel = filepath.ToSlash(rel)
	excerpt := redactSecrets(extractSQLConstraintSummary(rel, txt))
	if excerpt == "" {
		return scoredMigrationSnippet{}, false
	}
	return scoredMigrationSnippet{score: score, rel: rel, excerpt: excerpt}, true
}

// CollectMigrationSnippetsWithRuntime finds relevant SQL DDL / constraint lines using the unified
// root-anchored file classifier and declarative domain_vocab / guard_keys.
func CollectMigrationSnippetsWithRuntime(absRoot string, plan PlanInput, rt policy.RuntimeConfig) []string {
	kwSet := collectPlanKeywordsLower(plan)
	clf := analyzer.NewRepoFileClassifier(absRoot, rt)
	domainVocab := rt.EffectiveDomainVocab()
	guardKeys := rt.EffectiveGuardKeys()
	sqlFiles := walkSQLMigrationFiles(absRoot, clf)

	var scored []scoredMigrationSnippet
	for _, fullPath := range sqlFiles {
		if item, ok := scoreSQLMigrationFile(absRoot, fullPath, kwSet, domainVocab, guardKeys); ok {
			scored = append(scored, item)
		}
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		return scored[i].rel < scored[j].rel
	})
	const maxMigrationSnippets = 12
	snippets := make([]string, 0, min(maxMigrationSnippets, len(scored)))
	for _, sm := range scored {
		snippets = append(snippets, sm.excerpt)
		if len(snippets) >= maxMigrationSnippets {
			break
		}
	}
	return snippets
}

func collectPlanKeywordsLower(plan PlanInput) []string {
	raw := strings.ToLower(plan.Title + " " + plan.Summary + " " + strings.Join(plan.Keywords, " ") + " " + strings.Join(plan.TargetFiles, " "))
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_')
	})
	seen := make(map[string]bool)
	var out []string
	for _, f := range fields {
		if len(f) < 4 || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	return out
}

var (
	sqlRealTypeRe = regexp.MustCompile(`\bREAL\b`)

	sqlHighConstraintMarkers = []string{
		"CREATE TRIGGER", "CREATE OR REPLACE FUNCTION", "RAISE EXCEPTION", "SQLSTATE",
		"BEFORE UPDATE", "BEFORE INSERT", "BEFORE DELETE", "FOR EACH ROW",
		"CREATE OR REPLACE VIEW", "CREATE VIEW", "CHECK (", "ON CONFLICT",
	}
	sqlNormalConstraintMarkers = []string{
		"CREATE TABLE", "ALTER TABLE", "CREATE UNIQUE", "PRIMARY KEY",
		"UNIQUE", "REFERENCES ", "NUMERIC", "DECIMAL", "DOUBLE PRECISION",
	}
)

func containsAnyUpper(upper string, markers []string) bool {
	for _, m := range markers {
		if strings.Contains(upper, m) {
			return true
		}
	}
	return false
}

func extractSQLConstraintSummary(fileName, sqlText string) string {
	var high, normal []string
	for _, line := range strings.Split(sqlText, "\n") {
		trim := strings.TrimSpace(line)
		upper := strings.ToUpper(trim)
		if containsAnyUpper(upper, sqlHighConstraintMarkers) {
			high = append(high, trim)
			continue
		}
		if containsAnyUpper(upper, sqlNormalConstraintMarkers) || sqlRealTypeRe.MatchString(upper) {
			normal = append(normal, trim)
		}
	}
	kept := make([]string, 0, 28)
	for _, l := range high {
		kept = append(kept, l)
		if len(kept) >= 28 {
			break
		}
	}
	for _, l := range normal {
		if len(kept) >= 28 {
			break
		}
		kept = append(kept, l)
	}
	if len(kept) == 0 {
		return ""
	}
	return trimRunesReview(fileName+": "+strings.Join(kept, " | "), 1200)
}

type targetSymbolMatcher struct {
	wantFull  []string
	wantShort []string
}

func newTargetSymbolMatcher(targetSymbols []string) targetSymbolMatcher {
	m := targetSymbolMatcher{
		wantFull:  make([]string, 0, len(targetSymbols)),
		wantShort: make([]string, 0, len(targetSymbols)),
	}
	for _, s := range targetSymbols {
		t := strings.ToLower(strings.TrimSpace(s))
		if t == "" {
			continue
		}
		m.wantFull = append(m.wantFull, t)
		if idx := strings.LastIndex(t, "."); idx >= 0 {
			m.wantShort = append(m.wantShort, t[idx+1:])
		} else {
			m.wantShort = append(m.wantShort, t)
		}
	}
	return m
}

func (m targetSymbolMatcher) matches(fullLow, shortLow string) bool {
	for i := range m.wantFull {
		if m.wantFull[i] == fullLow || (m.wantFull[i] == m.wantShort[i] && shortLow == m.wantShort[i]) {
			return true
		}
	}
	return false
}

func declMatchesTargetSymbol(decl ast.Decl, matcher targetSymbolMatcher) bool {
	switch d := decl.(type) {
	case *ast.GenDecl:
		for _, spec := range d.Specs {
			if ts, ok := spec.(*ast.TypeSpec); ok {
				nm := strings.ToLower(ts.Name.Name)
				if matcher.matches(nm, nm) {
					return true
				}
			}
		}
	case *ast.FuncDecl:
		shortLow := strings.ToLower(d.Name.Name)
		fullLow := shortLow
		if d.Recv != nil && len(d.Recv.List) > 0 {
			t := d.Recv.List[0].Type
			if st, ok := t.(*ast.StarExpr); ok {
				t = st.X
			}
			if id, ok := t.(*ast.Ident); ok {
				fullLow = strings.ToLower(id.Name) + "." + shortLow
			}
		}
		return matcher.matches(fullLow, shortLow)
	}
	return false
}

func collectTargetDeclChunks(fset *token.FileSet, f *ast.File, data []byte, matcher targetSymbolMatcher, headByteBoundary int) []string {
	var extras []string
	budget := 6000
	for _, decl := range f.Decls {
		if budget <= 0 {
			break
		}
		if !declMatchesTargetSymbol(decl, matcher) {
			continue
		}
		startOff := fset.Position(decl.Pos()).Offset
		endOff := fset.Position(decl.End()).Offset
		if startOff >= 0 && endOff > startOff && endOff <= len(data) && endOff > headByteBoundary {
			chunk := trimRunesReview(string(data[startOff:endOff]), budget)
			extras = append(extras, chunk)
			budget -= len([]rune(chunk))
		}
	}
	return extras
}

func extractTargetFileSnippet(absPath string, data []byte, targetSymbols []string) string {
	const headRunes = 4000
	head := trimRunesReview(string(data), headRunes)
	if !strings.HasSuffix(absPath, ".go") || len([]rune(string(data))) <= headRunes || len(targetSymbols) == 0 {
		return trimRunesReview(string(data), 6000)
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, absPath, data, parser.ParseComments)
	if err != nil {
		return head
	}
	extras := collectTargetDeclChunks(fset, f, data, newTargetSymbolMatcher(targetSymbols), len(head))
	if len(extras) == 0 {
		return head
	}
	return head + "\n// --- extracted target symbols (funcs/types/interfaces) ---\n" + strings.Join(extras, "\n\n")
}

func containsAnySlice(text string, terms []string) bool {
	for _, t := range terms {
		lt := strings.ToLower(strings.TrimSpace(t))
		if lt != "" && strings.Contains(text, lt) {
			return true
		}
	}
	return false
}

var (
	reviewWord         = regexp.MustCompile(`^[a-z0-9_]+$`)
	reviewSQLStatement = regexp.MustCompile(`(?i)\b(?:create\s+table|insert\s+into|select\s+[^{};]+?\s+from|update\s+[\w."]+\s+set|delete\s+from|(?:sql|gorm)\.db)\b`)
	sqlTargetDirNames  = map[string]bool{"db": true, "repository": true, "repo": true, "dao": true, "migrations": true}
)

func matchesReviewDomain(plan string, tokens map[string]bool, vocab []string) bool {
	for _, term := range vocab {
		term = strings.ToLower(term)
		if tokens[term] || (!reviewWord.MatchString(term) && strings.Contains(plan, term)) {
			return true
		}
	}
	return false
}

func targetFilesTouchSQLDir(targetFiles []string) bool {
	for _, tf := range targetFiles {
		low := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(tf), "\\", "/"))
		if filepath.Ext(low) == ".sql" {
			return true
		}
		for _, dir := range strings.Split(filepath.ToSlash(filepath.Dir(low)), "/") {
			if sqlTargetDirNames[dir] {
				return true
			}
		}
	}
	return false
}

func parseGoASTLenient(file, src string) *ast.File {
	f, err := parser.ParseFile(token.NewFileSet(), file, src, parser.SkipObjectResolution)
	if err != nil && f == nil {
		return nil
	}
	return f
}

func goSnippetTouchesSQL(file, src string) bool {
	f := parseGoASTLenient(file, src)
	if f == nil {
		return false
	}
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		if found {
			return false
		}
		switch expr := n.(type) {
		case *ast.CallExpr:
			found = analyzer.IsSQLCallWithArgs(types.ExprString(expr.Fun), len(expr.Args))
		case *ast.BasicLit:
			found = expr.Kind == token.STRING && reviewSQLStatement.MatchString(expr.Value)
		case *ast.SelectorExpr:
			pkg, ok := expr.X.(*ast.Ident)
			found = ok && (pkg.Name == "sql" || pkg.Name == "gorm") && expr.Sel.Name == "DB"
		}
		return !found
	})
	return found
}

func planTouchesSQLOrDB(plan PlanInput, fullPlan string, tokens map[string]bool, snippets map[string]string) bool {
	if targetFilesTouchSQLDir(plan.TargetFiles) {
		return true
	}
	if containsWholeToken(tokens, "sql", "migration", "migrations", "schema", "database", "trigger", "sqlstate", "postgres", "postgresql", "mysql", "sqlite", "gorm", "sqlx", "idempotent", "idempotency", "outbox") ||
		containsAny(fullPlan, "数据库", "迁移", "触发器") {
		return true
	}
	for file, src := range snippets {
		if file == "__callers__" {
			continue
		}
		if !strings.HasSuffix(file, ".go") {
			if reviewSQLStatement.MatchString(src) || containsAny(strings.ToLower(src), ".query(", ".queryrow(", ".exec(") {
				return true
			}
			continue
		}
		if goSnippetTouchesSQL(file, src) {
			return true
		}
	}
	return false
}
