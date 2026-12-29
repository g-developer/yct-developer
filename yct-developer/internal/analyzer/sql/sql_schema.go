package sql

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/classifier"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

var (
	sqlFromJoinRe     = regexp.MustCompile(`(?i)\b(FROM|JOIN|INTO|UPDATE)\s+(?:ONLY\s+)?(?:LATERAL\s+)?(?:"?([A-Za-z_][A-Za-z0-9_]*)"?\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?`)
	sqlMutateTargetRe = regexp.MustCompile(`(?i)\b(UPDATE|DELETE\s+FROM)\s+(?:ONLY\s+)?(?:([A-Za-z_][A-Za-z0-9_]*)\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?`)
)

// AnalyzeSQLDDL validates internal consistency of a single SQL DDL buffer without walking the repo.
func AnalyzeSQLDDL(rel string, src []byte) []astcore.Finding {
	return parseSQLTablesInto(string(src), rel, make(map[string]map[string]bool))
}

// AnalyzeSQLMigrationsAndGo validates internal consistency of SQL DDL files (missing referenced
// key columns) and cross-checks Go SQL queries in changedGoFiles against parsed table schemas.
func AnalyzeSQLMigrationsAndGo(root string, changedSQLFiles, changedGoFiles []string) []astcore.Finding {
	tables := make(map[string]map[string]bool)

	sqlPaths := mergeSQLMigrationPaths(root, changedSQLFiles)
	findings := make([]astcore.Finding, 0, len(sqlPaths)+len(changedGoFiles))
	changedSQLSet := make(map[string]bool, len(changedSQLFiles))
	for _, s := range changedSQLFiles {
		changedSQLSet[filepath.ToSlash(s)] = true
	}
	for _, rel := range sqlPaths {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			continue
		}
		errs := parseSQLTablesInto(string(data), rel, tables)
		if changedSQLSet[filepath.ToSlash(rel)] || len(changedSQLFiles) == 0 {
			findings = append(findings, errs...)
		}
	}
	if len(tables) == 0 || len(changedGoFiles) == 0 {
		return findings
	}
	for _, rel := range changedGoFiles {
		findings = append(findings, checkGoFileSQLSchemaDrift(root, rel, tables)...)
	}
	return findings
}

func mergeSQLMigrationPaths(root string, changedSQLFiles []string) []string {
	sqlPaths := collectAllMigrationSQL(root)
	seenSQL := make(map[string]bool, len(sqlPaths)+len(changedSQLFiles))
	for _, p := range sqlPaths {
		seenSQL[filepath.ToSlash(p)] = true
	}
	for _, p := range changedSQLFiles {
		norm := filepath.ToSlash(p)
		if !seenSQL[norm] {
			seenSQL[norm] = true
			sqlPaths = append(sqlPaths, p)
		}
	}
	return sqlPaths
}

func checkGoFileSQLSchemaDrift(root, rel string, tables map[string]map[string]bool) []astcore.Finding {
	if strings.HasSuffix(rel, "_test.go") {
		return nil
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(root, rel), nil, 0)
	if err != nil {
		return nil
	}
	findings := make([]astcore.Finding, 0, len(f.Decls))
	normRel := filepath.ToSlash(rel)
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		sqlVars := astcore.CollectFnSQLStringVars(fn.Body)
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || !astcore.IsSQLCall(astcore.ExprName(call.Fun)) {
				return true
			}
			ln := fset.Position(call.Pos()).Line
			for _, sqlText := range extractSQLCallCandidates(call, sqlVars) {
				findings = append(findings, checkSQLQueryAgainstTables(normRel, ln, sqlText, tables)...)
			}
			return true
		})
	}
	return findings
}

func extractSQLCallCandidates(call *ast.CallExpr, sqlVars map[string]string) []string {
	candidates := make([]string, 0, len(call.Args))
	for _, a := range call.Args {
		switch arg := a.(type) {
		case *ast.BasicLit:
			if arg.Kind == token.STRING {
				candidates = append(candidates, astcore.UnquoteGoStringLit(arg.Value))
			}
		case *ast.Ident:
			if sVal, ok := sqlVars[arg.Name]; ok {
				candidates = append(candidates, sVal)
			}
		}
	}
	return candidates
}

var sqlIgnoredTableTokens = map[string]bool{
	"set": true, "values": true, "where": true, "select": true, "lateral": true,
	"unnest": true, "generate_series": true, "generate_subscripts": true, "excluded": true,
	"jsonb_each": true, "jsonb_each_text": true, "json_each": true, "json_each_text": true,
	"jsonb_object_keys": true, "json_object_keys": true,
	"jsonb_array_elements": true, "jsonb_array_elements_text": true,
	"json_array_elements": true, "json_array_elements_text": true,
	"jsonb_to_recordset": true, "json_to_recordset": true,
	"jsonb_populate_recordset": true, "json_populate_recordset": true,
	"jsonb_to_record": true, "json_to_record": true,
	"jsonb_populate_record": true, "json_populate_record": true,
	"jsonb_path_query": true, "jsonb_path_query_tz": true, "jsonb_path_query_array": true,
	"regexp_matches": true, "regexp_split_to_table": true, "string_to_table": true,
	"rows_from": true, "xmltable": true,
	"case": true, "when": true, "then": true, "else": true, "end": true,
	"null": true, "true": true, "false": true, "coalesce": true,
	"skip": true, "only": true, "any": true, "all": true,
	"now": true, "date_trunc": true, "current_timestamp": true,
}

func isIgnoredSQLTableRef(schema, tbl string, ctes map[string]bool) bool {
	if len(tbl) < 3 || ctes[tbl] {
		return true
	}
	if schema == "excluded" || (len(schema) == 1 && schema != "") || schema == "pg_catalog" || schema == "information_schema" {
		return true
	}
	return strings.HasPrefix(tbl, "pg_") || sqlIgnoredTableTokens[tbl]
}

func stripSQLCommentsAndStrings(sqlText string) string {
	var b strings.Builder
	b.Grow(len(sqlText))
	for i := 0; i < len(sqlText); {
		if next, ok := skipSQLNonCodeSpan(sqlText, i); ok {
			b.WriteByte(' ')
			i = next
			continue
		}
		b.WriteByte(sqlText[i])
		i++
	}
	return b.String()
}

func skipSQLNonCodeSpan(src string, i int) (int, bool) {
	if strings.HasPrefix(src[i:], "--") {
		j := i + 2
		for j < len(src) && src[j] != '\n' {
			j++
		}
		return j, true
	}
	if strings.HasPrefix(src[i:], "/*") {
		return skipBalancedBlockComment(src, i), true
	}
	if src[i] == '\'' {
		return skipSingleQuoteSpan(src, i), true
	}
	return 0, false
}

func skipBalancedBlockComment(src string, i int) int {
	depth := 1
	i += 2
	for i < len(src) && depth > 0 {
		if strings.HasPrefix(src[i:], "/*") {
			depth++
			i += 2
		} else if strings.HasPrefix(src[i:], "*/") {
			depth--
			i += 2
		} else {
			i++
		}
	}
	return i
}

func skipSingleQuoteSpan(src string, i int) int {
	i++
	for i < len(src) {
		if src[i] == '\'' {
			i++
			if i < len(src) && src[i] == '\'' {
				i++
				continue
			}
			return i
		}
		i++
	}
	return i
}

var sqlFromFunctionRe = regexp.MustCompile(`(?i)\b(?:EXTRACT|SUBSTRING|TRIM|OVERLAY)\s*\(`)

func stripBalancedFromFunctions(sqlText string) string {
	out := sqlText
	for {
		loc := sqlFromFunctionRe.FindStringIndex(out)
		if loc == nil {
			return out
		}
		lparen := loc[1] - 1
		end := findMatchingRParenByte(out, lparen)
		if end <= lparen {
			return out
		}
		out = out[:loc[0]] + " " + out[end+1:]
	}
}

func findMatchingRParenByte(s string, lparen int) int {
	depth := 0
	for i := lparen; i < len(s); i++ {
		if s[i] == '(' {
			depth++
		} else if s[i] == ')' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func nextNonSpaceByte(s string, pos int) byte {
	for pos < len(s) {
		ch := s[pos]
		if ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n' {
			return ch
		}
		pos++
	}
	return 0
}

func isFromJoinTVFCall(cleanedSQL string, m []int, tbl string) bool {
	kw := strings.ToLower(cleanedSQL[m[2]:m[3]])
	if kw != "from" && kw != "join" {
		return false
	}
	if tbl == "values" || tbl == "lateral" || tbl == "only" {
		return false
	}
	return nextNonSpaceByte(cleanedSQL, m[1]) == '('
}

func checkSQLQueryAgainstTables(rel string, ln int, sqlText string, tables map[string]map[string]bool) []astcore.Finding {
	stripped := stripSQLCommentsAndStrings(sqlText)
	low := strings.ToLower(stripped)
	if !astcore.ContainsAnySub(low, "select ", "insert ", "update ", "delete ") {
		return nil
	}
	ctes := extractSQLCTENames(stripped)
	cleanedSQL := stripBalancedFromFunctions(stripped)
	var findings []astcore.Finding
	for _, m := range sqlFromJoinRe.FindAllStringSubmatchIndex(cleanedSQL, -1) {
		if len(m) < 8 {
			continue
		}
		var schema string
		if m[4] >= 0 && m[5] > m[4] {
			schema = strings.ToLower(cleanedSQL[m[4]:m[5]])
		}
		tbl := strings.ToLower(cleanedSQL[m[6]:m[7]])
		if isFromJoinTVFCall(cleanedSQL, m, tbl) || isIgnoredSQLTableRef(schema, tbl, ctes) {
			continue
		}
		fullTbl := tbl
		if schema != "" {
			fullTbl = schema + "." + tbl
		}
		if _, okTable := tables[fullTbl]; !okTable {
			findings = append(findings, astcore.Finding{
				RuleID:     policy.RuleSQLSchemaDrift,
				File:       rel,
				Line:       ln,
				Symbol:     fullTbl,
				Message:    "Go SQL references table \"" + fullTbl + "\" not defined in repository migrations/SQL schema",
				Confidence: "medium",
			})
		}
	}
	return findings
}

func collectAllMigrationSQL(root string) []string {
	var out []string
	clf := classifier.NewRepoFileClassifier(root, policy.RuntimeConfig{})
	if wErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && clf.ShouldSkipWalkDir(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(strings.ToLower(d.Name()), ".sql") {
			out = append(out, rel)
		}
		return nil
	}); wErr != nil {
		return nil
	}
	return out
}

// TemporalHistoryMutationHit records an in-place SQL UPDATE/DELETE targeting a temporal/history table.
type TemporalHistoryMutationHit struct {
	File      string `json:"file"`
	Line      int    `json:"line"`
	Operation string `json:"operation"` // UPDATE | DELETE
	Table     string `json:"table"`
	Reason    string `json:"reason"`
}

// IsTemporalHistoryTableName splits table name strictly on '_' boundaries and matches only whole tokens
// {history, snapshot, audit, ledger} or adjacent token pair {as, of} (as_of).
// Never performs substring matching (e.g. catalog/login/blog/dialog strictly return false; RFC NEG-08).
func IsTemporalHistoryTableName(table string) bool {
	t := strings.ToLower(strings.Trim(strings.TrimSpace(table), `"`))
	if dot := strings.LastIndexByte(t, '.'); dot >= 0 {
		t = t[dot+1:]
	}
	if t == "" {
		return false
	}
	parts := strings.Split(t, "_")
	for i, tok := range parts {
		switch tok {
		case "history", "snapshot", "audit", "ledger":
			return true
		case "as":
			if i+1 < len(parts) && parts[i+1] == "of" {
				return true
			}
		}
	}
	return false
}

// DetectTemporalHistoryMutations inspects Go SQL call arguments (verifying actual SQL UPDATE/DELETE statements,
// ignoring in-memory Go method names such as UpdateSnapshot()) and flags in-place mutations on temporal/history tables
// identified by '_' word boundaries or DDL columns {valid_from, valid_to, effective_at}.
func DetectTemporalHistoryMutations(file string, src []byte, ddlTables map[string]map[string]bool) []TemporalHistoryMutationHit {
	if len(src) == 0 {
		return nil
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, src, 0)
	if err != nil {
		return nil
	}
	normFile := filepath.ToSlash(file)
	hits := make([]TemporalHistoryMutationHit, 0, len(f.Decls))
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		hits = append(hits, scanFuncTemporalMutations(normFile, fset, fn, ddlTables)...)
	}
	return hits
}

func scanFuncTemporalMutations(normFile string, fset *token.FileSet, fn *ast.FuncDecl, ddlTables map[string]map[string]bool) []TemporalHistoryMutationHit {
	var hits []TemporalHistoryMutationHit
	sqlVars := astcore.CollectFnSQLStringVars(fn.Body)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || !astcore.IsSQLCall(astcore.ExprName(call.Fun)) {
			return true
		}
		ln := fset.Position(call.Pos()).Line
		for _, sqlText := range extractSQLCallCandidates(call, sqlVars) {
			hits = append(hits, matchTemporalMutationSQL(normFile, ln, sqlText, ddlTables)...)
		}
		return true
	})
	return hits
}

func matchTemporalMutationSQL(normFile string, ln int, sqlText string, ddlTables map[string]map[string]bool) []TemporalHistoryMutationHit {
	var hits []TemporalHistoryMutationHit
	for _, m := range sqlMutateTargetRe.FindAllStringSubmatch(sqlText, -1) {
		if len(m) < 4 {
			continue
		}
		op := strings.ToUpper(strings.Fields(m[1])[0])
		schema, tbl := strings.ToLower(m[2]), strings.ToLower(m[3])
		fullTbl := tbl
		if schema != "" {
			fullTbl = schema + "." + tbl
		}
		matchedByDDL := hasTemporalDDLColumns(ddlTables, fullTbl, tbl)
		if IsTemporalHistoryTableName(tbl) || matchedByDDL {
			reason := "table_token_match"
			if matchedByDDL {
				reason = "temporal_ddl_column"
			}
			hits = append(hits, TemporalHistoryMutationHit{
				File: normFile, Line: ln, Operation: op, Table: fullTbl, Reason: reason,
			})
		}
	}
	return hits
}

func hasTemporalDDLColumns(ddlTables map[string]map[string]bool, fullTbl, tbl string) bool {
	cols := ddlTables[fullTbl]
	if cols == nil {
		cols = ddlTables[tbl]
	}
	return cols != nil && (cols["valid_from"] || cols["valid_to"] || cols["effective_at"])
}
