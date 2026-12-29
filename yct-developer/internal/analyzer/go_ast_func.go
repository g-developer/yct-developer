package analyzer

import (
	"fmt"
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/design"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/gotypes"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

type funcAuditPkgContext struct {
	constStrs          map[string]bool
	staticMaps         map[string]bool
	ifaceNames         map[string]bool
	varNames           map[string]bool
	smallConstSlices   map[string]bool
	helpers            gotypes.PkgHelperFacts
	fixedGlobalArrays  map[string]token.Pos
	writtenFixedArrays map[string]bool
}

type funcAuditInput struct {
	rt              policy.RuntimeConfig
	filePath        string
	mathRandAlias   string
	cryptoRandAlias string
	modernGoTimerGC bool
	txResolver      *TxPackageResolver
	pkg             funcAuditPkgContext
	addTag          func(string)
	addFinding      func(string, token.Pos, string, string, string)
}

func analyzeFuncDecl(
	fset *token.FileSet,
	file *ast.File,
	fn *ast.FuncDecl,
	res *FileAnalysis,
	input funcAuditInput,
) {
	fnName := fn.Name.Name
	checkFuncPrologue(file, fn, res, input)

	batchResultVars := make(map[string]bool)
	checkFuncFieldList(fn.Recv, fnName, batchResultVars, res, input)
	if fn.Type != nil {
		checkFuncFieldList(fn.Type.Params, fnName, batchResultVars, res, input)
	}

	complexityName := ""
	if res.HasFunctionComplexity() {
		complexityName = astcore.ComplexitySymbol(fn)
	}
	if fn.Body == nil {
		if complexityName != "" {
			res.RecordFunctionComplexity(complexityName, nil)
		}
		return
	}

	if !res.IsTest {
		recordFuncComplexityFinding(fset, fn, fnName, complexityName, res, input)
	}

	usesOnce := bodyUsesSyncOnce(fn.Body)
	if usesOnce {
		res.HasSyncOnce = true
	}
	v := newFuncAuditVisitor(fn, fnName, usesOnce, batchResultVars, res, input)
	walkAuditNode(v, fn.Body)
	propagateResourceOwnership(v)
	reportFuncPostWalkFindings(fset, file, fn, v, input)
}

func checkFuncPrologue(file *ast.File, fn *ast.FuncDecl, res *FileAnalysis, input funcAuditInput) {
	if res.IsTest {
		return
	}
	fnName := fn.Name.Name
	design.CheckFuncSignatureAndPrecision(input.filePath, file, fn, input.rt, input.addTag, input.addFinding)
	if fn.Recv == nil && fnName == "init" && fn.Body != nil && len(fn.Body.List) > 0 {
		input.addTag("singleton")
		input.addFinding(policy.RuleSingletonAntiPattern, fn.Pos(), fnName,
			"implicit func init() hides initialization order and blocks test isolation; prefer sync.OnceValue or explicit constructor injection",
			"medium")
	}
	if fn.Recv == nil && (strings.HasPrefix(fnName, "New") || strings.HasPrefix(fnName, "Create") || strings.HasPrefix(fnName, "Open")) {
		if retIface := constructorReturnedInterface(fn.Type, input.pkg.ifaceNames); retIface != "" {
			input.addTag("interface")
			input.addFinding(policy.RuleReturnInterfaceSmell, fn.Pos(), fnName,
				fmt.Sprintf("constructor %s returns interface %s; prefer returning concrete struct so consumers define small interfaces (ISP)", fnName, retIface),
				"medium")
		}
	}
}

func checkFuncFieldList(
	fields *ast.FieldList,
	fnName string,
	batchResultVars map[string]bool,
	res *FileAnalysis,
	input funcAuditInput,
) {
	if fields == nil {
		return
	}
	for _, field := range fields.List {
		if isSyncMutexExpr(field.Type) {
			input.addTag("mutex")
			res.HasConcurrency = true
			res.HasMutex = true
			input.addFinding(policy.RuleGoMutexCopy, field.Pos(), fnName,
				"sync.Mutex/RWMutex passed or received by value copies lock state; pass a pointer instead",
				"high")
		}
		tName := astcore.ExprName(field.Type)
		tLow := strings.ToLower(tName)
		if strings.HasSuffix(tName, ".Tx") || tName == "Tx" || tName == "*Tx" || (strings.HasSuffix(tName, "Tx") && strings.Contains(tLow, "sql")) {
			res.HasSQLTx = true
		}
		if strings.Contains(tLow, "batchresults") {
			recordBatchResultFieldNames(field.Names, batchResultVars)
		}
	}
}

func recordBatchResultFieldNames(names []*ast.Ident, batchResultVars map[string]bool) {
	for _, nm := range names {
		if nm != nil && nm.Name != "" && nm.Name != "_" {
			batchResultVars[nm.Name] = true
		}
	}
}

func recordFuncComplexityFinding(
	fset *token.FileSet,
	fn *ast.FuncDecl,
	fnName, complexityName string,
	res *FileAnalysis,
	input funcAuditInput,
) {
	th := input.rt.EffectiveThresholds()
	span := fset.Position(fn.End()).Line - fset.Position(fn.Pos()).Line + 1
	depth := maxBlockDepth(fn.Body)
	cc := ComputeGoCyclomatic(fn.Body)
	overLong, tooDeep, tooComplex := span > th.MaxFuncLines, depth > th.MaxNestingDepth, cc >= th.MaxCyclomaticComplexity
	if complexityName != "" {
		res.RecordFunctionComplexity(complexityName, &ComplexityMeasures{
			Span: span, Depth: depth, Cyclomatic: cc,
			Overlong: overLong, TooDeep: tooDeep, TooComplex: tooComplex,
			SpanThreshold: th.MaxFuncLines, DepthThreshold: th.MaxNestingDepth, CyclomaticThreshold: th.MaxCyclomaticComplexity,
		})
	}
	reasons, rawMessages := buildComplexityReasons(fnName, span, depth, cc, th)
	if len(reasons) == 0 {
		return
	}
	msg := rawMessages[0]
	if len(reasons) > 1 {
		msg = fmt.Sprintf("function %s %s; decompose helpers and use early returns", fnName, strings.Join(reasons, ", "))
	}
	input.addFinding(policy.RuleFunctionComplexityWarn, fn.Pos(), fnName, msg, "medium")
	if len(rawMessages) > 1 {
		res.Findings[len(res.Findings)-1].RawMessages = rawMessages
	}
	res.Findings[len(res.Findings)-1].SetComplexitySymbol(complexityName)
}

func buildComplexityReasons(fnName string, span, depth, cc int, th policy.StructuralThresholds) ([]string, []string) {
	var reasons, rawMessages []string
	if span > th.MaxFuncLines {
		reasons = append(reasons, fmt.Sprintf("spans %d lines (threshold %d)", span, th.MaxFuncLines))
		rawMessages = append(rawMessages, fmt.Sprintf("function %s spans %d lines (threshold %d); consider decomposing cohesive helpers", fnName, span, th.MaxFuncLines))
	}
	if depth > th.MaxNestingDepth {
		reasons = append(reasons, fmt.Sprintf("reaches nesting depth %d (threshold %d)", depth, th.MaxNestingDepth))
		rawMessages = append(rawMessages, fmt.Sprintf("function %s reaches nesting depth %d (threshold %d); use early returns", fnName, depth, th.MaxNestingDepth))
	}
	if cc >= th.MaxCyclomaticComplexity {
		reasons = append(reasons, fmt.Sprintf("has cyclomatic complexity %d (threshold %d)", cc, th.MaxCyclomaticComplexity))
		rawMessages = append(rawMessages, fmt.Sprintf("function %s has cyclomatic complexity %d (threshold %d); decompose decision branches", fnName, cc, th.MaxCyclomaticComplexity))
	}
	return reasons, rawMessages
}

func newFuncAuditVisitor(
	fn *ast.FuncDecl,
	fnName string,
	usesOnce bool,
	batchResultVars map[string]bool,
	res *FileAnalysis,
	input funcAuditInput,
) *funcAuditVisitor {
	return &funcAuditVisitor{
		visitorMeta: visitorMeta{
			fnName:           fnName,
			hasReceiverOrExp: fn.Recv != nil || fn.Name.IsExported(),
			returnsTx:        funcReturnsTxType(fn.Type),
			funcHasSyncTool:  bodyMentionsConcurrencyGuard(fn.Body),
			funcUsesOnce:     usesOnce,
			mathRandAlias:    input.mathRandAlias,
			cryptoRandAlias:  input.cryptoRandAlias,
			modernGoTimerGC:  input.modernGoTimerGC,
			hasLimitReader:   astcore.BodyMentionsLimitReader(fn.Body),
			parentHasStopper: blockHasShutdownOrCancel(fn.Body),
		},
		visitorAliases: visitorAliases{
			constStrVars:       collectSafeFnStrVars(fn.Body, input.pkg.constStrs, input.pkg.staticMaps),
			staticMapVars:      astcore.CopyBoolMap(input.pkg.staticMaps),
			smallConstSlices:   astcore.CopyBoolMap(input.pkg.smallConstSlices),
			batchResultVars:    batchResultVars,
			pkgVarNames:        input.pkg.varNames,
			pkgHelpers:         input.pkg.helpers,
			txRollbackHelpers:  input.pkg.helpers.TxRollback,
			fixedGlobalArrays:  input.pkg.fixedGlobalArrays,
			writtenFixedArrays: input.pkg.writtenFixedArrays,
		},
		visitorResources: visitorResources{
			taintedSQLVars:    make(map[string]bool),
			returnedNames:     make(map[string]bool),
			resourceAliases:   make(map[string][]string),
			directBodyAliases: make(map[string][]string),
			closedResources:   make(map[string]bool),
			errCheckedRows:    make(map[string]bool),
		},
		visitorCallbacks: visitorCallbacks{
			res:        res,
			addTag:     input.addTag,
			addFinding: input.addFinding,
		},
	}
}

func propagateAliasFlagMap(aliases map[string][]string, flags map[string]bool) bool {
	changed := false
	for alias, targets := range aliases {
		if !flags[alias] {
			continue
		}
		for _, tgt := range targets {
			if !flags[tgt] {
				flags[tgt] = true
				changed = true
			}
		}
	}
	return changed
}

func propagateResourceOwnership(v *funcAuditVisitor) {
	for propagateAliasFlagMap(v.resourceAliases, v.returnedNames) ||
		propagateAliasFlagMap(v.directBodyAliases, v.closedResources) ||
		propagateAliasFlagMap(v.directBodyAliases, v.errCheckedRows) {
	}
}

func reportFuncPostWalkFindings(
	fset *token.FileSet,
	file *ast.File,
	fn *ast.FuncDecl,
	v *funcAuditVisitor,
	input funcAuditInput,
) {
	fnName, res := v.fnName, v.res
	if res.IsTest {
		return
	}
	sym := astcore.ComplexitySymbol(fn)
	if sym == "" {
		sym = fnName
	}
	for _, txIss := range AnalyzeGoFuncTxRollback(fset, file, fn, sym, input.txResolver) {
		if txIss.Kind == "missing_rollback" {
			input.addFinding(policy.RuleSQLTxMissingRollback, txIss.Pos, fnName, txIss.Message, "high")
		}
	}
	var ownership map[token.Pos]*ResourceOwnershipOutcome
	if len(v.resources) > 0 {
		origins := make([]ResourceOriginSpec, len(v.resources))
		for i, r := range v.resources {
			origins[i] = ResourceOriginSpec{Pos: r.pos, Name: r.name}
		}
		helpers := v.pkgHelpers.ResourceHelpers
		if len(helpers.ClosesParamFields) == 0 && len(helpers.ErrChecksParamFields) == 0 && len(helpers.TransfersParamFields) == 0 {
			helpers = CollectFileResourceHelperSummary(file, nil)
		}
		ownership = AnalyzeFuncResourceOwnership(file, fn, helpers, origins)
	}
	for _, r := range v.resources {
		if out := ownership[r.pos]; out != nil {
			if out.Returned {
				continue
			}
			reportSingleResourceLeak(r, fnName, out.Closed, out.ErrChecked, input.addFinding)
			continue
		}
		if v.returnedNames[r.name] {
			continue
		}
		reportSingleResourceLeak(r, fnName, v.closedResources[r.name], v.errCheckedRows[r.name], input.addFinding)
	}
}

func reportSingleResourceLeak(
	r candidateResource,
	fnName string,
	closed, errChecked bool,
	addFinding func(string, token.Pos, string, string, string),
) {
	if r.kind == "http_body" && !closed {
		addFinding(policy.RuleResourceLeakAndErr, r.pos, fnName,
			"HTTP response "+r.name+" obtained in "+fnName+" without matching "+r.name+".Body.Close()",
			"high")
		return
	}
	if r.kind != "sql_rows" {
		return
	}
	if !closed {
		addFinding(policy.RuleResourceLeakAndErr, r.pos, fnName,
			"sql.Rows "+r.name+" obtained in "+fnName+" without "+r.name+".Close()",
			"high")
		return
	}
	if !errChecked {
		addFinding(policy.RuleResourceLeakAndErr, r.pos, fnName,
			"sql.Rows "+r.name+" closed in "+fnName+" without checking "+r.name+".Err()",
			"medium")
	}
}

func isSyncMutexExpr(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == "sync" && (sel.Sel.Name == "Mutex" || sel.Sel.Name == "RWMutex")
}

func maxStmtListDepth(stmts []ast.Stmt, depth int) int {
	maxD := depth
	for _, st := range stmts {
		maxD = max(maxD, walkBlockDepth(st, depth))
	}
	return maxD
}

func walkBlockDepth(stmt ast.Stmt, depth int) int {
	if stmt == nil {
		return depth
	}
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		return maxStmtListDepth(s.List, depth)
	case *ast.IfStmt:
		m := walkBlockDepth(s.Body, depth+1)
		if s.Else != nil {
			m = max(m, walkBlockDepth(s.Else, depth+1))
		}
		return m
	case *ast.CaseClause:
		return maxStmtListDepth(s.Body, depth)
	case *ast.CommClause:
		return maxStmtListDepth(s.Body, depth)
	}
	return walkLoopOrSwitchDepth(stmt, depth)
}

func walkLoopOrSwitchDepth(stmt ast.Stmt, depth int) int {
	switch s := stmt.(type) {
	case *ast.ForStmt:
		return walkBlockDepth(s.Body, depth+1)
	case *ast.RangeStmt:
		return walkBlockDepth(s.Body, depth+1)
	case *ast.SwitchStmt:
		return walkBlockDepth(s.Body, depth+1)
	}
	if ts, ok := stmt.(*ast.TypeSwitchStmt); ok {
		return walkBlockDepth(ts.Body, depth+1)
	}
	if sel, ok := stmt.(*ast.SelectStmt); ok {
		return walkBlockDepth(sel.Body, depth+1)
	}
	return depth
}

func maxBlockDepth(block *ast.BlockStmt) int {
	return walkBlockDepth(block, 0)
}

func formatThresholdSummary(label string, count, threshold int) string {
	return label + " " + strconv.Itoa(count) + " (> threshold " + strconv.Itoa(threshold) + ")"
}
