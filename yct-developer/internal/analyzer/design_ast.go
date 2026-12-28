package analyzer

import (
	"fmt"
	"go/ast"
	"go/token"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func layerSegmentMatch(normPath, ruleMatch string) bool {
	if ruleMatch == "" {
		return false
	}
	cleanRule := strings.Trim(filepath.ToSlash(ruleMatch), "/")
	if cleanRule == "" {
		return false
	}
	return strings.Contains(normPath, "/"+cleanRule+"/") || strings.HasSuffix(normPath, "/"+cleanRule)
}

func importPatternMatches(impPath, bad string) bool {
	if bad == "" {
		return false
	}
	cleanBad := strings.TrimSuffix(filepath.ToSlash(bad), "/")
	if strings.Contains(impPath, bad) || strings.HasSuffix(impPath, cleanBad) {
		return true
	}
	if bad == "github.com/redis/" && (strings.Contains(impPath, "github.com/go-redis/") || strings.Contains(impPath, "github.com/redis/")) {
		return true
	}
	return false
}

func checkLayerImports(
	filePath string,
	f *ast.File,
	rt policy.RuntimeConfig,
	addTag func(string),
	addFinding func(string, token.Pos, string, string, string),
) []string {
	imports := make([]string, 0, len(f.Imports))
	norm := "/" + strings.TrimPrefix(filepath.ToSlash(filePath), "./")
	for _, imp := range f.Imports {
		if imp == nil || imp.Path == nil {
			continue
		}
		impPath := strings.Trim(imp.Path.Value, `"`)
		imports = append(imports, impPath)
		checkImportAgainstLayerRules(norm, imp.Pos(), impPath, rt.LayerRules, addTag, addFinding)
	}
	return imports
}

func checkImportAgainstLayerRules(
	norm string,
	pos token.Pos,
	impPath string,
	rules []policy.LayerRule,
	addTag func(string),
	addFinding func(string, token.Pos, string, string, string),
) {
	for _, rule := range rules {
		if !layerSegmentMatch(norm, rule.LayerPathMatch) {
			continue
		}
		if hasForbiddenLayerImport(impPath, rule.ForbiddenImports) {
			addTag("architecture")
			addFinding(policy.RuleDependencyLayerRisk, pos, impPath,
				"layer \""+rule.LayerPathMatch+"\" imports forbidden dependency \""+impPath+"\"; invert via consumer-side interface (DIP)",
				"high")
		}
		if len(rule.AllowImports) > 0 && strings.Contains(impPath, ".") && !hasAllowedLayerImport(impPath, rule.AllowImports) {
			addTag("architecture")
			addFinding(policy.RuleDependencyLayerRisk, pos, impPath,
				"layer \""+rule.LayerPathMatch+"\" imports \""+impPath+"\" outside declared allow_imports policy",
				"high")
		}
	}
}

func hasForbiddenLayerImport(impPath string, forbidden []string) bool {
	for _, bad := range forbidden {
		if importPatternMatches(impPath, bad) {
			return true
		}
	}
	return false
}

func hasAllowedLayerImport(impPath string, allowedList []string) bool {
	for _, al := range allowedList {
		if importPatternMatches(impPath, al) {
			return true
		}
	}
	return false
}

type structCohesionCheckInput struct {
	filePath              string
	fset                  *token.FileSet
	ts                    *ast.TypeSpec
	st                    *ast.StructType
	methodCount           int
	rt                    policy.RuntimeConfig
	addTag                func(string)
	addFindingWithRelated func(string, token.Pos, string, string, string, []RelatedLocation)
}

func checkStructCohesionAndMoneyFloat(in structCohesionCheckInput) {
	if in.st == nil || in.st.Fields == nil {
		return
	}
	isMoneyPath := isMoneyDomainName(in.filePath) || isMoneyDomainName(in.ts.Name.Name)
	fieldLocs := make([]RelatedLocation, 0, len(in.st.Fields.List))
	for _, field := range in.st.Fields.List {
		if in.fset != nil && field.Pos().IsValid() {
			p := in.fset.Position(field.Pos())
			fieldLocs = append(fieldLocs, RelatedLocation{File: filepath.ToSlash(p.Filename), Line: p.Line})
		}
		checkStructFieldMoneyFloat(in.ts.Name.Name, field, isMoneyPath, in.addTag, in.addFindingWithRelated)
	}
	maxFields := in.rt.EffectiveThresholds().MaxStructFields
	if fieldCount := BehavioralFieldCount(in.ts.Name.Name, in.st, in.methodCount); fieldCount > maxFields {
		in.addTag("srp")
		in.addFindingWithRelated(policy.RuleGodStructSRP, in.ts.Pos(), in.ts.Name.Name,
			fmt.Sprintf("struct %s has %d fields (> threshold %d); split cohesive sub-structs or services (SRP)", in.ts.Name.Name, fieldCount, maxFields),
			"medium", fieldLocs)
	}
}

func checkStructFieldMoneyFloat(
	structName string,
	field *ast.Field,
	isMoneyPath bool,
	addTag func(string),
	addFindingWithRelated func(string, token.Pos, string, string, string, []RelatedLocation),
) {
	if !isFloatTypeExpr(field.Type) {
		return
	}
	for _, nm := range field.Names {
		if isMoneyPath || isFinancialIdentifier(nm.Name) {
			addTag("precision")
			addFindingWithRelated(policy.RuleFloatForMoneyRisk, field.Pos(), structName+"."+nm.Name,
				"float field "+structName+"."+nm.Name+" used for financial/monetary quantity; use fixed-point Decimal or integer minor units",
				"high", nil)
		}
	}
}

// BehavioralFieldCount 只统计有行为的类型，普通记录和纯序列化结构不计入职责指标。
func BehavioralFieldCount(name string, st *ast.StructType, methodCount int) int {
	if st == nil || st.Fields == nil {
		return 0
	}
	deps := structHasBehavioralDeps(st)
	if !deps && methodCount == 0 && !isBehavioralTypeName(name) {
		return 0
	}
	count, allTagged := countStructFieldsAndTags(st)
	if allTagged && !deps {
		return 0
	}
	return count
}

func countStructFieldsAndTags(st *ast.StructType) (int, bool) {
	count, allTagged := 0, true
	for _, field := range st.Fields.List {
		count += max(1, len(field.Names))
		if !hasSerializationTag(field) {
			allTagged = false
		}
	}
	return count, allTagged
}

func hasSerializationTag(field *ast.Field) bool {
	if field.Tag == nil {
		return false
	}
	v := field.Tag.Value
	return strings.Contains(v, "json:") || strings.Contains(v, "db:") || strings.Contains(v, "yaml:")
}

func isBehavioralTypeName(name string) bool {
	low := strings.ToLower(name)
	for _, kw := range []string{"service", "manager", "handler", "coordinator", "controller", "engine", "worker", "server", "gateway", "store", "repo", "repository", "client"} {
		if strings.HasSuffix(low, kw) {
			return true
		}
	}
	return false
}

func structHasBehavioralDeps(st *ast.StructType) bool {
	if st == nil || st.Fields == nil {
		return false
	}
	for _, fld := range st.Fields.List {
		switch ast.Unparen(fld.Type).(type) {
		case *ast.FuncType, *ast.ChanType:
			return true
		}
		tLow := strings.ToLower(exprName(fld.Type))
		for _, suffix := range []string{"mutex", "pool", "client", "service", "store", "logger"} {
			if strings.HasSuffix(tLow, suffix) {
				return true
			}
		}
	}
	return false
}

func NonContextParamCount(file *ast.File, fn *ast.FuncDecl) int {
	count := 0
	ctxType := "context.Context"
	for _, imp := range file.Imports {
		if imp.Name != nil && strings.Trim(imp.Path.Value, "\"`") == "context" {
			ctxType = imp.Name.Name + ".Context"
			if imp.Name.Name == "." {
				ctxType = "Context"
			}
		}
	}
	if fn.Type != nil && fn.Type.Params != nil {
		for _, field := range fn.Type.Params.List {
			if exprName(field.Type) != ctxType {
				count += max(1, len(field.Names))
			}
		}
	}
	return count
}

func checkFuncSignatureAndPrecision(
	filePath string,
	file *ast.File,
	fn *ast.FuncDecl,
	rt policy.RuntimeConfig,
	addTag func(string),
	addFinding func(string, token.Pos, string, string, string),
) {
	if fn.Type == nil || fn.Type.Params == nil {
		return
	}
	fnName := fn.Name.Name
	isMoneyScope := isMoneyDomainName(filePath) || isMoneyDomainName(fnName)

	for _, p := range fn.Type.Params.List {
		if !isFloatTypeExpr(p.Type) {
			continue
		}
		for _, nm := range p.Names {
			if isMoneyScope || isFinancialIdentifier(nm.Name) {
				addTag("precision")
				addFinding(policy.RuleFloatForMoneyRisk, p.Pos(), fnName,
					"float parameter "+nm.Name+" in "+fnName+" risks rounding error for monetary values; use Decimal",
					"high")
			}
		}
	}

	maxParams := rt.EffectiveThresholds().MaxFuncParams
	if nonCtxParams := NonContextParamCount(file, fn); nonCtxParams > maxParams {
		addTag("design")
		addFinding(policy.RuleExcessiveParamsOptions, fn.Pos(), fnName,
			fmt.Sprintf("%s takes %d non-context parameters (> %d); group into an Options/Input struct", fnName, nonCtxParams, maxParams),
			"medium")
	}
}

func containsStringSlice(sl []string, target string) bool {
	for _, s := range sl {
		if s == target {
			return true
		}
	}
	return false
}

func isFloatTypeExpr(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && (id.Name == "float64" || id.Name == "float32")
}

func splitIdentTokens(s string) []string {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	for _, r := range s {
		if r == '_' || r == '-' || r == '.' || r == '/' {
			flush()
			continue
		}
		if r >= 'A' && r <= 'Z' && cur.Len() > 0 {
			flush()
		}
		cur.WriteRune(r)
	}
	flush()
	return toks
}

func isMoneyDomainName(name string) bool {
	low := strings.ToLower(name)
	for _, kw := range []string{"/money/", "/ledger/", "/settlement/", "/billing/", "/payment/", "ledgerentry", "cashpool", "settlement"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func isFinancialIdentifier(name string) bool {
	toks := splitIdentTokens(name)
	if len(toks) == 0 {
		return false
	}
	for _, t := range toks {
		switch t {
		case "ratio", "pct", "percent", "score", "weight", "latency", "elapsed", "duration", "seconds", "ms", "timeout":
			return false
		}
	}
	for _, t := range toks {
		switch t {
		case "amount", "amt", "price", "fee", "fees", "balance", "commission", "pnl", "cash", "capital", "principal", "currency", "money", "cents":
			return true
		}
	}
	return false
}

func receiverTypeName(recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 {
		return ""
	}
	t := recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}
