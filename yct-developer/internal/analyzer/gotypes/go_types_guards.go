package gotypes

import (
	"go/ast"
	"go/token"
	"go/types"
	"sort"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/goflow"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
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
	callee := astcore.ExprName(call.Fun)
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
		astcore.ContainsAnySub(low, "builder.", "buf.", "mac.", "hmac.", "hash.", "sha256.", "sha512.") ||
		strings.HasSuffix(low, ".writestring") || strings.HasSuffix(low, ".writebyte") || strings.HasSuffix(low, ".close")
}

func summarizeSiblingMethod(fset *token.FileSet, fn *ast.FuncDecl, analysis *goflow.SiblingGuardAnalysis) (goflow.SiblingSummary, bool) {
	if fn.Recv == nil || len(fn.Recv.List) == 0 || !fn.Name.IsExported() || fn.Body == nil {
		return goflow.SiblingSummary{}, false
	}
	recv := strings.TrimPrefix(astcore.ExprName(fn.Recv.List[0].Type), "*")
	if recv == "" {
		return goflow.SiblingSummary{}, false
	}
	sum := goflow.SiblingSummary{
		Receiver: recv, Method: fn.Name.Name, Line: fset.Position(fn.Pos()).Line, Guards: make(map[string]bool),
	}
	goflow.SiblingSummarize(analysis, fn, &sum)
	return sum, sum.IsMutating
}

func checkSiblingConsistency(siblings []goflow.SiblingSummary, files []*ast.File, fset *token.FileSet, guardKeys []string, addFinding func(string, token.Pos, string, string, string)) {
	byRecv := make(map[string][]goflow.SiblingSummary, len(siblings))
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
	methods []goflow.SiblingSummary,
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

func partitionSiblingMethodsByGuard(methods []goflow.SiblingSummary, guardKey string) (withGuard, withoutGuard []goflow.SiblingSummary) {
	idempotency := astcore.NormalizeGuardKey(guardKey) == astcore.NormalizeGuardKey(goflow.SiblingIdempotencyKey)
	for _, m := range methods {
		if m.Guards[guardKey] {
			withGuard = append(withGuard, m)
		} else if !idempotency || !m.IdempotencyInputAbsent() {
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
		recv := strings.TrimPrefix(astcore.ExprName(fn.Recv.List[0].Type), "*")
		if recv != "" {
			key := recv + "." + fn.Name.Name
			if _, exists := out[key]; !exists {
				out[key] = fn.Pos()
			}
		}
	}
}
