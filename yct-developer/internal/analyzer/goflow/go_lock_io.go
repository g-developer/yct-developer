package goflow

import (
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

func initializedIOType(values []ast.Expr) ast.Expr {
	if len(values) != 1 {
		return nil
	}
	x := ast.Unparen(values[0])
	if addr, ok := x.(*ast.UnaryExpr); ok && addr.Op == token.AND {
		x = ast.Unparen(addr.X)
	}
	switch init := x.(type) {
	case *ast.CompositeLit:
		return init.Type
	case *ast.CallExpr:
		if fn, ok := init.Fun.(*ast.Ident); ok && fn.Name == "new" && fn.Obj == nil && len(init.Args) == 1 {
			return init.Args[0]
		}
	}
	return nil
}

func declaredIOType(x ast.Expr) ast.Expr {
	switch e := ast.Unparen(x).(type) {
	case *ast.Ident:
		return declaredIdentIOType(e)
	case *ast.SelectorExpr:
		return declaredSelectorFieldType(e)
	}
	return nil
}

func declaredIdentIOType(e *ast.Ident) ast.Expr {
	if e.Obj == nil {
		return nil
	}
	switch decl := e.Obj.Decl.(type) {
	case *ast.Field:
		return decl.Type
	case *ast.ValueSpec:
		if decl.Type == nil {
			return initializedIOType(decl.Values)
		}
		return decl.Type
	case *ast.AssignStmt:
		return initializedIOType(decl.Rhs)
	}
	return nil
}

func declaredSelectorFieldType(e *ast.SelectorExpr) ast.Expr {
	base := declaredIOType(e.X)
	if p, ok := base.(*ast.StarExpr); ok {
		base = p.X
	}
	id, ok := base.(*ast.Ident)
	if !ok || id.Obj == nil {
		return nil
	}
	spec, ok := id.Obj.Decl.(*ast.TypeSpec)
	if !ok {
		return nil
	}
	st, ok := spec.Type.(*ast.StructType)
	if !ok {
		return nil
	}
	return findStructFieldType(st, e.Sel.Name)
}

func findStructFieldType(st *ast.StructType, fieldName string) ast.Expr {
	for _, field := range st.Fields.List {
		if fieldHasName(field, fieldName) {
			return field.Type
		}
	}
	return nil
}

func fieldHasName(field *ast.Field, fieldName string) bool {
	for _, name := range field.Names {
		if name.Name == fieldName {
			return true
		}
	}
	return false
}

func importedIOType(x ast.Expr, imports map[string]string) (string, string) {
	if p, ok := x.(*ast.StarExpr); ok {
		x = p.X
	}
	if sel, ok := x.(*ast.SelectorExpr); ok {
		if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Obj == nil {
			return imports[pkg.Name], sel.Sel.Name
		}
	}
	return "", ""
}

func IsGoSyncOnceDo(sel *ast.SelectorExpr, imports map[string]string) bool {
	if sel.Sel.Name != "Do" {
		return false
	}
	pkg, typ := importedIOType(declaredIOType(sel.X), imports)
	return pkg == "sync" && typ == "Once"
}

func IsGoHTTPBlocking(sel *ast.SelectorExpr, imports map[string]string, remoteOnly bool) bool {
	if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Obj == nil && imports[pkg.Name] == "net/http" {
		return httpBlockingCall("", sel.Sel.Name, remoteOnly)
	}
	if pkg, name := importedIOType(sel.X, imports); pkg == "net/http" && name == "DefaultClient" {
		return httpBlockingCall("Client", sel.Sel.Name, remoteOnly)
	}
	pkg, typ := importedIOType(declaredIOType(sel.X), imports)
	return pkg == "net/http" && httpBlockingCall(typ, sel.Sel.Name, remoteOnly)
}

var httpClientCallNames = map[string]bool{
	"Get":      true,
	"Post":     true,
	"PostForm": true,
	"Head":     true,
}

var httpServeFileCallNames = map[string]bool{
	"ServeFile":    true,
	"ServeFileFS":  true,
	"ServeContent": true,
}

var httpServeListenerCallNames = map[string]bool{
	"ListenAndServe":    true,
	"ListenAndServeTLS": true,
	"Serve":             true,
	"ServeTLS":          true,
}

func httpBlockingCall(receiver, name string, remoteOnly bool) bool {
	if httpClientCallNames[name] {
		return receiver == "" || receiver == "Client"
	}
	if name == "Do" {
		return receiver == "Client"
	}
	if name == "RoundTrip" {
		return receiver == "Transport" || receiver == "RoundTripper"
	}
	if remoteOnly {
		return false
	}
	if httpServeFileCallNames[name] {
		return receiver == ""
	}
	return httpServeListenerCallNames[name] && (receiver == "" || receiver == "Server")
}

func goCallObject(fun ast.Expr, info *types.Info) types.Object {
	if info == nil {
		return nil
	}
	switch e := siblingCallTarget(fun).(type) {
	case *ast.Ident:
		return info.ObjectOf(e)
	case *ast.SelectorExpr:
		return info.ObjectOf(e.Sel)
	}
	return nil
}

func typedReceiverName(fn *types.Func) string {
	recv := fn.Signature().Recv()
	if recv == nil {
		return ""
	}
	t := types.Unalias(recv.Type())
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	if typ, ok := t.(*types.Named); ok {
		return typ.Obj().Name()
	}
	return ""
}

// BlockingIOCall reports whether call invokes a blocking I/O operation.
func BlockingIOCall(call *ast.CallExpr, info *types.Info, imports map[string]string) bool {
	if fn, ok := goCallObject(call.Fun, info).(*types.Func); ok && fn.Pkg() != nil {
		receiver := typedReceiverName(fn)
		pkgPath := fn.Pkg().Path()
		if pkgPath == "sync" && receiver == "Once" && fn.Name() == "Do" {
			return false
		}
		if pkgPath == "net/http" {
			return httpBlockingCall(receiver, fn.Name(), false)
		}
	} else if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
		if IsGoSyncOnceDo(sel, imports) {
			return false
		}
		if IsGoHTTPBlocking(sel, imports, false) {
			return true
		}
	}
	return astcore.IsBlockingIOCall(astcore.ExprName(call.Fun))
}

// IOHelper summarizes blocking I/O calls made inside a helper function.
type IOHelper struct {
	Calls []string
	Locs  []astcore.RelatedLocation
}

// CollectHelperIO collects blocking I/O or transaction calls within body.
func CollectHelperIO(body *ast.BlockStmt, fset *token.FileSet, info *types.Info, imports map[string]string) IOHelper {
	var helper IOHelper
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		callee := astcore.ExprName(call.Fun)
		if BlockingIOCall(call, info, imports) || strings.HasSuffix(callee, ".RunAppTx") || strings.HasSuffix(callee, ".RunLedgerTx") {
			pos := fset.PositionFor(call.Pos(), false)
			helper.Calls = append(helper.Calls, callee)
			helper.Locs = append(helper.Locs, astcore.RelatedLocation{File: filepath.ToSlash(pos.Filename), Line: pos.Line})
		}
		return true
	})
	return helper
}

// IOHelperIndex indexes package helper functions and their transitive blocking I/O calls.
type IOHelperIndex struct {
	byFunc map[*types.Func]IOHelper
	unique map[string]IOHelper
}

// NewIOHelperIndex creates an empty IOHelperIndex.
func NewIOHelperIndex() IOHelperIndex {
	return IOHelperIndex{
		byFunc: make(map[*types.Func]IOHelper),
		unique: make(map[string]IOHelper),
	}
}

// Add registers fn and its collected I/O summary into the index.
func (index IOHelperIndex) Add(fn *ast.FuncDecl, info *types.Info, helper IOHelper) {
	if info != nil {
		if obj, ok := info.Defs[fn.Name].(*types.Func); ok {
			index.byFunc[obj] = helper
		}
	}
	// 非 I/O 方法也会使短名产生歧义。
	if _, exists := index.unique[fn.Name.Name]; exists {
		helper = IOHelper{}
	}
	index.unique[fn.Name.Name] = helper
}

func (index IOHelperIndex) lookup(fun ast.Expr, info *types.Info) (IOHelper, string) {
	if obj := goCallObject(fun, info); obj != nil {
		if fn, ok := obj.(*types.Func); ok {
			return index.byFunc[fn.Origin()], "high"
		}
		return IOHelper{}, ""
	}
	name := astcore.ExprName(fun)
	return index.unique[name[strings.LastIndexByte(name, '.')+1:]], "medium"
}

// LockedHelperCall describes a helper performing blocking I/O while a lock is held.
type LockedHelperCall struct {
	Call       *ast.CallExpr
	Lock       string
	Acquire    token.Pos
	Helper     IOHelper
	Confidence string
}

type lockHoldState struct {
	lock     string
	acquire  token.Pos
	deferred bool
}

func updateLockHoldFromStmt(stmt ast.Stmt, st *lockHoldState) bool {
	if ds, ok := stmt.(*ast.DeferStmt); ok && ds.Call != nil {
		callee := astcore.ExprName(ds.Call.Fun)
		if strings.HasSuffix(callee, ".Unlock") || strings.HasSuffix(callee, ".RUnlock") {
			st.deferred = true
		}
		return true
	}
	es, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := es.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	callee := astcore.ExprName(call.Fun)
	if strings.HasSuffix(callee, ".Lock") || strings.HasSuffix(callee, ".RLock") {
		st.acquire = call.Pos()
		st.lock = strings.TrimSuffix(strings.TrimSuffix(callee, ".RLock"), ".Lock")
		return true
	}
	if strings.HasSuffix(callee, ".Unlock") || strings.HasSuffix(callee, ".RUnlock") {
		st.acquire = token.NoPos
		st.deferred = false
		return true
	}
	return false
}

func inspectStmtLockedHelpers(stmt ast.Stmt, st lockHoldState, info *types.Info, helpers IOHelperIndex, out *[]LockedHelperCall) {
	ast.Inspect(stmt, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		helper, confidence := helpers.lookup(call.Fun, info)
		if len(helper.Locs) > 0 {
			*out = append(*out, LockedHelperCall{call, st.lock, st.acquire, helper, confidence})
		}
		return true
	})
}

func walkLockedChildStmt(stmt ast.Stmt, st lockHoldState, info *types.Info, helpers IOHelperIndex, out *[]LockedHelperCall) {
	switch s := stmt.(type) {
	case *ast.IfStmt:
		collectLockedHelpersFromBlock(s.Body, info, helpers, st, out)
		if eb, ok := s.Else.(*ast.BlockStmt); ok {
			collectLockedHelpersFromBlock(eb, info, helpers, st, out)
		}
	case *ast.ForStmt:
		collectLockedHelpersFromBlock(s.Body, info, helpers, st, out)
	case *ast.RangeStmt:
		collectLockedHelpersFromBlock(s.Body, info, helpers, st, out)
	case *ast.BlockStmt:
		collectLockedHelpersFromBlock(s, info, helpers, st, out)
	}
}

func collectLockedHelpersFromBlock(block *ast.BlockStmt, info *types.Info, helpers IOHelperIndex, inherited lockHoldState, out *[]LockedHelperCall) {
	if block == nil {
		return
	}
	st := inherited
	for _, stmt := range block.List {
		if updateLockHoldFromStmt(stmt, &st) {
			continue
		}
		if st.acquire.IsValid() {
			inspectStmtLockedHelpers(stmt, st, info, helpers, out)
			continue
		}
		walkLockedChildStmt(stmt, st, info, helpers, out)
	}
}

// LockedHelpers finds helper calls executing blocking I/O under held locks in block.
func LockedHelpers(block *ast.BlockStmt, info *types.Info, helpers IOHelperIndex) []LockedHelperCall {
	var found []LockedHelperCall
	collectLockedHelpersFromBlock(block, info, helpers, lockHoldState{}, &found)
	return found
}
