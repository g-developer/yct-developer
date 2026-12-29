package design

import (
	"fmt"
	"go/ast"
	"go/token"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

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

// CheckLayerImports enforces layer import allow/forbid rules on f and returns all import paths.
func CheckLayerImports(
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
		if !astcore.LayerSegmentMatch(norm, rule.LayerPathMatch) {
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

// StructCohesionCheckInput bundles inputs for CheckStructCohesionAndMoneyFloat.
type StructCohesionCheckInput struct {
	FilePath              string
	Fset                  *token.FileSet
	Ts                    *ast.TypeSpec
	St                    *ast.StructType
	MethodCount           int
	Rt                    policy.RuntimeConfig
	AddTag                func(string)
	AddFindingWithRelated func(string, token.Pos, string, string, string, []astcore.RelatedLocation)
}

// CheckStructCohesionAndMoneyFloat checks struct field count (SRP) and monetary float fields.
func CheckStructCohesionAndMoneyFloat(in StructCohesionCheckInput) {
	if in.St == nil || in.St.Fields == nil {
		return
	}
	isMoneyPath := astcore.IsMoneyDomainName(in.FilePath) || astcore.IsMoneyDomainName(in.Ts.Name.Name)
	fieldLocs := make([]astcore.RelatedLocation, 0, len(in.St.Fields.List))
	for _, field := range in.St.Fields.List {
		if in.Fset != nil && field.Pos().IsValid() {
			p := in.Fset.Position(field.Pos())
			fieldLocs = append(fieldLocs, astcore.RelatedLocation{File: filepath.ToSlash(p.Filename), Line: p.Line})
		}
		checkStructFieldMoneyFloat(in.Ts.Name.Name, field, isMoneyPath, in.AddTag, in.AddFindingWithRelated)
	}
	maxFields := in.Rt.EffectiveThresholds().MaxStructFields
	if fieldCount := BehavioralFieldCount(in.Ts.Name.Name, in.St, in.MethodCount); fieldCount > maxFields {
		in.AddTag("srp")
		in.AddFindingWithRelated(policy.RuleGodStructSRP, in.Ts.Pos(), in.Ts.Name.Name,
			fmt.Sprintf("struct %s has %d fields (> threshold %d); split cohesive sub-structs or services (SRP)", in.Ts.Name.Name, fieldCount, maxFields),
			"medium", fieldLocs)
	}
}

func checkStructFieldMoneyFloat(
	structName string,
	field *ast.Field,
	isMoneyPath bool,
	addTag func(string),
	addFindingWithRelated func(string, token.Pos, string, string, string, []astcore.RelatedLocation),
) {
	if !astcore.IsFloatTypeExpr(field.Type) {
		return
	}
	for _, nm := range field.Names {
		if isMoneyPath || astcore.IsFinancialIdentifier(nm.Name) {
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
		tLow := strings.ToLower(astcore.ExprName(fld.Type))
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
			if astcore.ExprName(field.Type) != ctxType {
				count += max(1, len(field.Names))
			}
		}
	}
	return count
}

// CheckFuncSignatureAndPrecision checks function parameter count and float-for-money parameters.
func CheckFuncSignatureAndPrecision(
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
	isMoneyScope := astcore.IsMoneyDomainName(filePath) || astcore.IsMoneyDomainName(fnName)

	for _, p := range fn.Type.Params.List {
		if !astcore.IsFloatTypeExpr(p.Type) {
			continue
		}
		for _, nm := range p.Names {
			if isMoneyScope || astcore.IsFinancialIdentifier(nm.Name) {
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
