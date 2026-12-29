package protocol

import (
	"fmt"
	"go/ast"
	"go/importer"
	"go/token"
	"go/types"
	"strconv"
	"strings"
	"sync"
)

type cachedStdPkg struct {
	pkg *types.Package
	err error
}

var (
	stdImporterMu    sync.Mutex
	stdImporterBase  = importer.Default()
	stdImporterCache = make(map[string]cachedStdPkg)
)

type cachingStdImporter struct{}

func (cachingStdImporter) Import(pkgPath string) (*types.Package, error) {
	firstSeg, _, _ := strings.Cut(pkgPath, "/")
	if strings.Contains(firstSeg, ".") {
		return nil, fmt.Errorf("skip non-stdlib package %s", pkgPath)
	}
	stdImporterMu.Lock()
	defer stdImporterMu.Unlock()
	if hit, ok := stdImporterCache[pkgPath]; ok {
		return hit.pkg, hit.err
	}
	pkg, err := stdImporterBase.Import(pkgPath)
	stdImporterCache[pkgPath] = cachedStdPkg{pkg: pkg, err: err}
	return pkg, err
}

// IsStringTypesType reports whether go/types type t is a string basic type.
func IsStringTypesType(t types.Type) bool {
	if t == nil {
		return false
	}
	basic, ok := types.Unalias(t).Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsString != 0
}

// CheckGoFileTypes runs stdlib-cached go/types checking on a parsed Go file.
func CheckGoFileTypes(fset *token.FileSet, pf *ast.File) *types.Info {
	if pf == nil || pf.Name == nil {
		return nil
	}
	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
	}
	conf := types.Config{
		Importer: cachingStdImporter{},
		Error:    func(error) {},
	}
	_, _ = conf.Check(pf.Name.Name, fset, []*ast.File{pf}, info)
	return info
}

// GoFuncQualifiedName returns Receiver.Method or FuncName for fn.
func GoFuncQualifiedName(fn *ast.FuncDecl) string {
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		recv := GoExprIdent(fn.Recv.List[0].Type)
		if recv != "" {
			return recv + "." + fn.Name.Name
		}
	}
	return fn.Name.Name
}

// GoExprIdent extracts a dotted identifier chain from an AST expression.
func GoExprIdent(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return GoExprIdent(t.X)
	case *ast.SelectorExpr:
		return GoExprIdent(t.X) + "." + t.Sel.Name
	default:
		return ""
	}
}

// GoNodeText slices src at the AST node span.
func GoNodeText(fset *token.FileSet, src string, n ast.Node) string {
	if n == nil {
		return ""
	}
	s := fset.Position(n.Pos()).Offset
	e := fset.Position(n.End()).Offset
	if s < 0 || e > len(src) || s >= e {
		return ""
	}
	return src[s:e]
}

// GoLiteralValue unquotes string literals or returns the raw BasicLit value.
func GoLiteralValue(lit *ast.BasicLit) string {
	if lit == nil {
		return ""
	}
	if lit.Kind == token.STRING {
		if value, err := strconv.Unquote(lit.Value); err == nil {
			return value
		}
	}
	return lit.Value
}

// IfElseChainLen returns the branch count of an if/else-if/else chain.
func IfElseChainLen(x *ast.IfStmt) int {
	chain := 1
	cur := x
	for {
		if nextIf, ok := cur.Else.(*ast.IfStmt); ok {
			chain++
			cur = nextIf
		} else {
			if cur.Else != nil {
				chain++
			}
			return chain
		}
	}
}

// MaxGoBranchChain returns the largest switch or if-else chain length in body.
func MaxGoBranchChain(fset *token.FileSet, body *ast.BlockStmt) (int, int, string) {
	maxB, bestLine, bestKind := 0, 0, ""
	record := func(cnt int, pos token.Pos, kind string) {
		if cnt > maxB {
			maxB, bestLine, bestKind = cnt, fset.Position(pos).Line, kind
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SwitchStmt:
			if x.Body != nil {
				record(len(x.Body.List), x.Pos(), "switch")
			}
		case *ast.TypeSwitchStmt:
			if x.Body != nil {
				record(len(x.Body.List), x.Pos(), "switch")
			}
		case *ast.IfStmt:
			record(IfElseChainLen(x), x.Pos(), "if_else")
		}
		return true
	})
	return maxB, bestLine, bestKind
}

var (
	goDownstreamHTTPMethods = map[string]map[string]bool{
		"net/http": {"Get": true, "Post": true, "Head": true, "PostForm": true},
	}
	goContextAcceptingPkgMethods = map[string]map[string]bool{
		"net/http": {"NewRequestWithContext": true},
		"os/exec":  {"CommandContext": true},
	}
)

func isDownstreamClientRecvName(recvLow, name string) bool {
	isClient := strings.Contains(recvLow, "httpclient") || strings.Contains(recvLow, "rpcclient") ||
		strings.Contains(recvLow, "grpcclient") || strings.Contains(recvLow, "downstream") ||
		strings.Contains(recvLow, "upstream")
	if !isClient {
		return false
	}
	switch name {
	case "Get", "Post", "Put", "Delete", "Call", "Send", "Do":
		return true
	}
	return false
}

// IsGoDownstreamHTTPRPCSelector reports whether sel invokes a downstream HTTP/RPC client method.
func IsGoDownstreamHTTPRPCSelector(sel *ast.SelectorExpr, imports map[string]string) bool {
	name := sel.Sel.Name
	if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok && id.Obj == nil {
		if goDownstreamHTTPMethods[imports[id.Name]][name] {
			return true
		}
	}
	if name == "Do" || name == "Invoke" || name == "NewStream" {
		return true
	}
	return isDownstreamClientRecvName(strings.ToLower(GoExprIdent(sel.X)), name)
}

// IsGoTypedDownstreamHTTPRPCSelector checks only package-typed net/http calls.
func IsGoTypedDownstreamHTTPRPCSelector(sel *ast.SelectorExpr, imports map[string]string) bool {
	if sel == nil {
		return false
	}
	if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok {
		return goDownstreamHTTPMethods[imports[id.Name]][sel.Sel.Name]
	}
	return false
}

// IsGoContextAcceptingIOCall reports whether sel is a known context-accepting I/O call.
func IsGoContextAcceptingIOCall(sel *ast.SelectorExpr, imports map[string]string) bool {
	name := sel.Sel.Name
	if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok {
		if goContextAcceptingPkgMethods[imports[id.Name]][name] {
			return true
		}
	}
	switch name {
	case "NewRequestWithContext", "QueryContext", "QueryRowContext", "ExecContext", "PingContext", "DialContext", "Invoke":
		return true
	}
	return false
}

// IsGoDetachedBlankContext reports whether expr is context.Background() or context.TODO().
func IsGoDetachedBlankContext(expr ast.Expr, imports map[string]string) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Background" && sel.Sel.Name != "TODO") {
		return false
	}
	id, ok := ast.Unparen(sel.X).(*ast.Ident)
	return ok && (id.Name == "context" || imports[id.Name] == "context")
}

// GoFuncHasContextParam reports whether fn accepts a context.Context parameter.
func GoFuncHasContextParam(fn *ast.FuncDecl) bool {
	if fn.Type == nil || fn.Type.Params == nil {
		return false
	}
	for _, p := range fn.Type.Params.List {
		if GoExprIdent(p.Type) == "context.Context" {
			return true
		}
	}
	return false
}

func hasEntryFrameworkParam(fn *ast.FuncDecl) bool {
	if fn.Type == nil || fn.Type.Params == nil {
		return false
	}
	for _, p := range fn.Type.Params.List {
		tn := strings.ToLower(GoExprIdent(p.Type))
		if strings.Contains(tn, "http.responsewriter") || strings.Contains(tn, "gin.context") ||
			strings.Contains(tn, "echo.context") || strings.Contains(tn, "fiber.ctx") {
			return true
		}
	}
	return false
}

// IsGoEntryOrConsumerFunc reports whether fn looks like an HTTP/RPC handler or message consumer entrypoint.
func IsGoEntryOrConsumerFunc(fn *ast.FuncDecl) bool {
	if fn == nil {
		return false
	}
	name := fn.Name.Name
	lowName := strings.ToLower(name)
	if name == "ServeHTTP" || strings.HasPrefix(lowName, "handle") || strings.HasPrefix(lowName, "consume") ||
		strings.HasPrefix(lowName, "onmessage") || strings.HasPrefix(lowName, "processmessage") {
		return true
	}
	return hasEntryFrameworkParam(fn)
}

// GoLoopScopeWalk traverses body without descending into nested loops or closures.
func GoLoopScopeWalk(body *ast.BlockStmt, visit func(ast.Node) bool) {
	if body == nil {
		return
	}
	ast.Inspect(body, func(node ast.Node) bool {
		if node == nil || node == body {
			return true
		}
		switch node.(type) {
		case *ast.ForStmt, *ast.RangeStmt, *ast.FuncLit:
			return false
		}
		return visit(node)
	})
}

// GoDirectLoopSpawns returns all direct `go` statements inside loop body (excluding nested loops/closures).
func GoDirectLoopSpawns(body *ast.BlockStmt) []*ast.GoStmt {
	var spawns []*ast.GoStmt
	GoLoopScopeWalk(body, func(node ast.Node) bool {
		if stmt, ok := node.(*ast.GoStmt); ok {
			spawns = append(spawns, stmt)
		}
		return true
	})
	return spawns
}

// GoLoopHasGuard reports whether a loop body contains a concurrency bound guard (SetLimit or semaphore channel).
func GoLoopHasGuard(_ *token.FileSet, _ string, body *ast.BlockStmt) bool {
	guarded := false
	GoLoopScopeWalk(body, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.CallExpr:
			if selector, ok := ast.Unparen(n.Fun).(*ast.SelectorExpr); ok && selector.Sel.Name == "SetLimit" {
				guarded = true
				return false
			}
		case *ast.SendStmt:
			if n.Chan != nil {
				guarded = true
				return false
			}
		case *ast.ChanType:
			if element, ok := ast.Unparen(n.Value).(*ast.StructType); ok && element.Fields != nil && len(element.Fields.List) == 0 {
				guarded = true
				return false
			}
		}
		return true
	})
	return guarded
}
