package analyzer

import (
	"go/ast"
	"go/token"
	"go/types"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func checkTypedIgnoredErrors(body *ast.BlockStmt, fnName string, info *types.Info, addFinding func(string, token.Pos, string, string, string)) {
	ast.Inspect(body, func(child ast.Node) bool {
		if child == nil {
			return false
		}
		if _, isDefer := child.(*ast.DeferStmt); isDefer {
			return false
		}
		if as, ok := child.(*ast.AssignStmt); ok {
			checkTypedIgnoredAssign(as, fnName, info, addFinding)
		}
		return true
	})
}

func checkTypedIgnoredAssign(as *ast.AssignStmt, fnName string, info *types.Info, addFinding func(string, token.Pos, string, string, string)) {
	if len(as.Rhs) != 1 || len(as.Lhs) == 0 {
		return
	}
	call, ok := as.Rhs[0].(*ast.CallExpr)
	if !ok {
		return
	}
	lastID, ok := as.Lhs[len(as.Lhs)-1].(*ast.Ident)
	if !ok || lastID.Name != "_" {
		return
	}
	tv, exists := info.Types[call]
	if !exists || !endsWithErrorType(tv.Type) {
		return
	}
	callee := exprName(call.Fun)
	if !isHarmlessIgnoredErrCall(callee) && !isHarmlessTypedWriterReceiver(call.Fun, info) {
		addFinding(policy.RuleIgnoredErrorRisk, as.Pos(), fnName,
			"call "+callee+" returns error assigned to '_' in "+fnName+" (verified via go/types)", "high")
	}
}

func endsWithErrorType(t types.Type) bool {
	if t == nil {
		return false
	}
	if tup, ok := t.(*types.Tuple); ok && tup.Len() > 0 {
		return tup.At(tup.Len()-1).Type().String() == "error"
	}
	return t.String() == "error"
}

var harmlessWriterMethods = map[string]bool{
	"Write": true, "WriteString": true, "WriteByte": true, "WriteRune": true,
}

func isHarmlessTypedWriterReceiver(fun ast.Expr, info *types.Info) bool {
	if info == nil || info.Types == nil {
		return false
	}
	se, ok := fun.(*ast.SelectorExpr)
	if !ok || !harmlessWriterMethods[se.Sel.Name] {
		return false
	}
	tv, ok := info.Types[se.X]
	if !ok || tv.Type == nil {
		return false
	}
	return isHarmlessWriterTypeStr(tv.Type.String())
}

func isHarmlessWriterTypeStr(tStr string) bool {
	return tStr == "hash.Hash" || tStr == "hash.Hash32" || tStr == "hash.Hash64" ||
		strings.Contains(tStr, "hash.Hash") || strings.HasSuffix(tStr, "bytes.Buffer") ||
		strings.HasSuffix(tStr, "strings.Builder")
}

func isHarmlessIgnoredErrCall(callee string) bool {
	low := strings.ToLower(callee)
	return strings.HasPrefix(low, "fmt.") ||
		containsAnySub(low, "builder.", "buf.", "mac.", "hmac.", "hash.", "sha256.", "sha512.") ||
		strings.HasSuffix(low, ".writestring") || strings.HasSuffix(low, ".writebyte") || strings.HasSuffix(low, ".close")
}

func normalizeGuardKey(name string) string {
	return strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToLower(r)
	}, name)
}

var guardDeclSkipParentTypes = map[reflect.Type]bool{
	reflect.TypeOf((*ast.Field)(nil)):       true,
	reflect.TypeOf((*ast.TypeSpec)(nil)):    true,
	reflect.TypeOf((*ast.BranchStmt)(nil)):  true,
	reflect.TypeOf((*ast.LabeledStmt)(nil)): true,
}

func guardReferenceName(n ast.Node, parents []ast.Node) string {
	if len(parents) == 0 {
		return ""
	}
	name := extractGuardNodeName(n)
	if name == "" {
		return ""
	}
	parent := parents[len(parents)-1]
	if guardDeclSkipParentTypes[reflect.TypeOf(parent)] {
		return ""
	}
	if isGuardDeclLHS(n, parent) {
		return ""
	}
	return name
}

func extractGuardNodeName(n ast.Node) string {
	switch x := n.(type) {
	case *ast.SelectorExpr:
		return x.Sel.Name
	case *ast.Ident:
		return x.Name
	}
	return ""
}

func isGuardDeclLHS(n, parent ast.Node) bool {
	if sel, ok := parent.(*ast.SelectorExpr); ok {
		return sel.Sel == n
	}
	switch x := parent.(type) {
	case *ast.ValueSpec:
		for _, v := range x.Values {
			if v == n {
				return false
			}
		}
		return true
	case *ast.AssignStmt:
		for _, v := range x.Lhs {
			if v == n {
				return true
			}
		}
	case *ast.RangeStmt:
		return x.Key == n || x.Value == n
	case *ast.KeyValueExpr:
		return x.Key == n
	}
	return false
}

func summarizeSiblingMethod(fset *token.FileSet, fn *ast.FuncDecl, analysis *siblingGuardAnalysis) (SiblingSummary, bool) {
	if fn.Recv == nil || len(fn.Recv.List) == 0 || !fn.Name.IsExported() || fn.Body == nil {
		return SiblingSummary{}, false
	}
	recv := strings.TrimPrefix(exprName(fn.Recv.List[0].Type), "*")
	if recv == "" {
		return SiblingSummary{}, false
	}
	sum := SiblingSummary{
		Receiver: recv, Method: fn.Name.Name, Line: fset.Position(fn.Pos()).Line, Guards: make(map[string]bool),
	}
	siblingSummarize(analysis, fn, &sum)
	return sum, sum.IsMutating
}

func checkSiblingConsistency(siblings []SiblingSummary, files []*ast.File, fset *token.FileSet, guardKeys []string, addFinding func(string, token.Pos, string, string, string)) {
	byRecv := make(map[string][]SiblingSummary, len(siblings))
	for _, s := range siblings {
		byRecv[s.Receiver] = append(byRecv[s.Receiver], s)
	}
	configuredSet, checkOrder := buildSiblingGuardCheckOrder(guardKeys)
	methodPositions := indexMethodPositions(files)
	for recv, methods := range byRecv {
		if len(methods) < 2 {
			continue
		}
		checkReceiverSiblingGuards(recv, methods, checkOrder, configuredSet, methodPositions, addFinding)
	}
	_ = fset
}

func buildSiblingGuardCheckOrder(guardKeys []string) (map[string]bool, []string) {
	configuredSet := make(map[string]bool, len(guardKeys))
	checkOrder := make([]string, 0, len(guardKeys)+1)
	seenKey := make(map[string]bool, len(guardKeys)+1)
	for _, gk := range guardKeys {
		gk = strings.TrimSpace(gk)
		if gk != "" && !seenKey[gk] {
			seenKey[gk] = true
			configuredSet[gk] = true
			checkOrder = append(checkOrder, gk)
		}
	}
	if !seenKey["command_auth_or_receipt"] {
		checkOrder = append(checkOrder, "command_auth_or_receipt")
	}
	return configuredSet, checkOrder
}

func checkReceiverSiblingGuards(
	recv string,
	methods []SiblingSummary,
	checkOrder []string,
	configuredSet map[string]bool,
	methodPositions map[string]token.Pos,
	addFinding func(string, token.Pos, string, string, string),
) {
	for _, guardKey := range checkOrder {
		withGuard, withoutGuard := partitionSiblingMethodsByGuard(methods, guardKey)
		minQuorum := 2
		if configuredSet[guardKey] {
			minQuorum = 1
		}
		if len(withGuard) >= minQuorum && len(withoutGuard) >= 1 {
			sort.Slice(withoutGuard, func(i, j int) bool { return withoutGuard[i].Method < withoutGuard[j].Method })
			for _, m := range withoutGuard {
				sym := recv + "." + m.Method
				msg := "sibling mutating command " + sym + " omits " + guardKey + " guard used by " + strconv.Itoa(len(withGuard)) + " sibling command(s) (e.g. " + withGuard[0].Method + ")"
				addFinding(policy.RuleSiblingInvariantMismatch, methodPositions[sym], sym, msg, "medium")
			}
		}
	}
}

func partitionSiblingMethodsByGuard(methods []SiblingSummary, guardKey string) (withGuard, withoutGuard []SiblingSummary) {
	idempotency := normalizeGuardKey(guardKey) == normalizeGuardKey(siblingIdempotencyKey)
	for _, m := range methods {
		if m.Guards[guardKey] {
			withGuard = append(withGuard, m)
		} else if !idempotency || !m.idempotencyInputAbsent {
			withoutGuard = append(withoutGuard, m)
		}
	}
	return withGuard, withoutGuard
}

func indexMethodPositions(files []*ast.File) map[string]token.Pos {
	out := make(map[string]token.Pos)
	for _, f := range files {
		indexFileMethodPositions(f, out)
	}
	return out
}

func indexFileMethodPositions(f *ast.File, out map[string]token.Pos) {
	if f == nil {
		return
	}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Recv == nil || len(fn.Recv.List) == 0 {
			continue
		}
		recv := strings.TrimPrefix(exprName(fn.Recv.List[0].Type), "*")
		if recv != "" {
			key := recv + "." + fn.Name.Name
			if _, exists := out[key]; !exists {
				out[key] = fn.Pos()
			}
		}
	}
}

func qualifiedFnName(fn *ast.FuncDecl) string {
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		return strings.TrimPrefix(exprName(fn.Recv.List[0].Type), "*") + "." + fn.Name.Name
	}
	return fn.Name.Name
}
