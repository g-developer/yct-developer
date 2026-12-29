package perf

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"maps"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

type goSQLPoolValue struct {
	value int64
	line  int
	known bool
}

type goSQLPoolOpenOutcome struct {
	thenBound bool
	elseBound bool
}

var goSQLPoolOpenOutcomes = map[token.Token]goSQLPoolOpenOutcome{
	token.EQL: {thenBound: true},
	token.NEQ: {elseBound: true},
}

type goSQLPoolInspector struct {
	fset     *token.FileSet
	fn       *ast.FuncDecl
	sym      string
	imports  map[string]string
	unsafe   map[*ast.Object]bool
	add      func(string, protocol.Domain, string, int, int, string, string, string, string)
	decorate func(func(*protocol.HighLevelSignal))
}

func (ins *goSQLPoolInspector) isDBPointer(expr ast.Expr) bool {
	ptr, ok := ast.Unparen(expr).(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := ast.Unparen(ptr.X).(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "DB" && astutil.GoImportedSelector(sel, ins.imports, "database/sql")
}

func (ins *goSQLPoolInspector) isTimePackage(id *ast.Ident) bool {
	return id.Obj == nil && ins.imports[id.Name] == "time"
}

func (ins *goSQLPoolInspector) emitSettings(receiver *ast.Object, settings map[string]goSQLPoolValue) {
	open, idle := settings["SetMaxOpenConns"], settings["SetMaxIdleConns"]
	if open.known && idle.known && open.value > 0 && idle.value > open.value {
		ins.add(protocol.SigNetConnPoolOrKeepAliveMissing, protocol.DomainNetworkLB, ins.sym, open.line, open.line, "audit_required", "high",
			fmt.Sprintf("sql.DB pool inversion: declared SetMaxIdleConns(%d) exceeds declared SetMaxOpenConns(%d); database/sql clamps the effective idle limit", idle.value, open.value),
			"Keep SetMaxIdleConns <= SetMaxOpenConns so the configured idle limit matches the intended capacity.")
	}
	life, idleTime := settings["SetConnMaxLifetime"], settings["SetConnMaxIdleTime"]
	if life.known && idleTime.known && life.value > 0 && idleTime.value > life.value {
		ins.emitTimeoutInversion(open, life, idleTime)
	}
	emitGoSQLPoolNetworkContracts(goSQLPoolContractInput{
		fset: ins.fset, fn: ins.fn, sym: ins.sym, receiver: receiver,
		settings: settings, add: ins.add, decorate: ins.decorate,
	})
}

func (ins *goSQLPoolInspector) emitTimeoutInversion(open, life, idleTime goSQLPoolValue) {
	ins.add(protocol.SigNetConnPoolOrKeepAliveMissing, protocol.DomainNetworkLB, ins.sym, idleTime.line, idleTime.line, "audit_required", "high",
		fmt.Sprintf("sql.DB timeout inversion: SetConnMaxIdleTime(%s) exceeds SetConnMaxLifetime(%s)", time.Duration(idleTime.value), time.Duration(life.value)),
		"Ensure SetConnMaxIdleTime <= SetConnMaxLifetime.")
	if !open.known || open.value <= 0 {
		return
	}
	ln := idleTime.line
	ins.add(protocol.SigNetConnPoolOrKeepAliveMissing, protocol.DomainNetworkLB, ins.sym, ln, ln, "audit_required", "high",
		fmt.Sprintf("sql.DB idle lifetime mismatch: SetConnMaxIdleTime(%s) exceeds SetConnMaxLifetime(%s)", time.Duration(idleTime.value), time.Duration(life.value)),
		"Keep the idle lifetime no greater than the connection lifetime on the same database instance.")
	ins.decorate(func(sig *protocol.HighLevelSignal) {
		sig.Capability = "go-db-idle-lifetime-mismatch"
		sig.GoDBPoolContract = &protocol.GoDBPoolContractDeclaration{
			DBAnchor:           archfacts.Anchor{File: sig.File, Line: open.line, Column: 1},
			CapacityAnchor:     archfacts.Anchor{File: sig.File, Line: open.line, Column: 1},
			Capacity:           open.value,
			LifetimeAnchor:     archfacts.Anchor{File: sig.File, Line: life.line, Column: 1},
			IdleLifetimeAnchor: archfacts.Anchor{File: sig.File, Line: idleTime.line, Column: 1},
			Lifetime:           life.value,
			IdleLifetime:       idleTime.value,
			Operation:          "idle_lifetime_mismatch",
		}
	})
}

func (ins *goSQLPoolInspector) parseSettingValue(method string, arg ast.Expr, call *ast.CallExpr) (goSQLPoolValue, bool) {
	var value goSQLPoolValue
	if method == "SetMaxOpenConns" || method == "SetMaxIdleConns" {
		value.value, value.known = astutil.ParseGoIntLit(arg)
	} else {
		duration, known := astutil.ParseGoDurationWithPackage(arg, ins.isTimePackage)
		value.value, value.known = int64(duration), known
	}
	if !value.known && goSQLPoolArgHasCall(arg) {
		return goSQLPoolValue{}, false
	}
	value.line = ins.fset.Position(call.Pos()).Line
	return value, true
}

func (ins *goSQLPoolInspector) isLocalDBAssign(id *ast.Ident, s *ast.AssignStmt, block *ast.BlockStmt, bound map[*ast.Object]bool) bool {
	if id.Obj.Decl == s || bound[id.Obj] {
		return true
	}
	spec, ok := id.Obj.Decl.(*ast.ValueSpec)
	return ok && block.Pos() < spec.Pos() && spec.Pos() < s.Pos() && ins.isDBPointer(spec.Type)
}

func (ins *goSQLPoolInspector) bindAssignedDBObj(lhs ast.Expr, constructor string, s *ast.AssignStmt, block *ast.BlockStmt, bound map[*ast.Object]bool) (*ast.Object, bool) {
	id, ok := ast.Unparen(lhs).(*ast.Ident)
	if !ok || id.Obj == nil || id.Name == "_" {
		return nil, false
	}
	localDB := ins.isLocalDBAssign(id, s, block, bound)
	delete(bound, id.Obj)
	if !localDB {
		return nil, false
	}
	if constructor == "OpenDB" {
		bound[id.Obj] = true
		return nil, false
	}
	return id.Obj, constructor == "Open"
}

func (ins *goSQLPoolInspector) handleAssignStmt(s *ast.AssignStmt, block *ast.BlockStmt, bound map[*ast.Object]bool) (*ast.Object, *ast.Object) {
	constructor := goSQLPoolConstructor(s.Rhs, len(s.Lhs), ins.imports)
	var openedDB, openErr *ast.Object
	for i, lhs := range s.Lhs {
		dbObj, isOpen := ins.bindAssignedDBObj(lhs, constructor, s, block, bound)
		if i != 0 || !isOpen {
			continue
		}
		if result, ok := ast.Unparen(s.Lhs[1]).(*ast.Ident); ok && result.Obj != nil && result.Name != "_" {
			openedDB, openErr = dbObj, result.Obj
		}
	}
	return openedDB, openErr
}

func (ins *goSQLPoolInspector) handleDeclStmt(s *ast.DeclStmt, bound map[*ast.Object]bool) (*ast.Object, *ast.Object) {
	decl, ok := s.Decl.(*ast.GenDecl)
	if !ok || decl.Tok != token.VAR {
		return nil, nil
	}
	var openedDB, openErr *ast.Object
	for _, spec := range decl.Specs {
		v, ok := spec.(*ast.ValueSpec)
		if !ok || (v.Type != nil && !ins.isDBPointer(v.Type)) {
			continue
		}
		switch goSQLPoolConstructor(v.Values, len(v.Names), ins.imports) {
		case "OpenDB":
			bound[v.Names[0].Obj] = true
		case "Open":
			if len(decl.Specs) == 1 && v.Names[1].Name != "_" {
				openedDB, openErr = v.Names[0].Obj, v.Names[1].Obj
			}
		}
	}
	return openedDB, openErr
}

func (ins *goSQLPoolInspector) inspectIfSubBlock(body *ast.BlockStmt, bound map[*ast.Object]bool, db *ast.Object, bind, known bool) bool {
	if body == nil {
		return false
	}
	subBound := maps.Clone(bound)
	if bind {
		subBound[db] = true
	}
	return ins.inspectBlock(body, subBound) && known
}

func (ins *goSQLPoolInspector) handleIfStmt(s *ast.IfStmt, bound map[*ast.Object]bool, db, err *ast.Object) bool {
	condition, known := goSQLPoolBool(s.Cond, ins.imports, make(map[*ast.Object]bool))
	outcome := resolveSQLPoolOpenOutcome(s, err, ins.imports, ins.unsafe[err])
	if (!known || condition) && ins.inspectIfSubBlock(s.Body, bound, db, outcome.thenBound, known) {
		return true
	}
	if other, ok := s.Else.(*ast.BlockStmt); ok && (!known || !condition) && ins.inspectIfSubBlock(other, bound, db, outcome.elseBound, known) {
		return true
	}
	if outcome.elseBound && s.Else == nil && blockIsSingleReturn(s.Body) {
		bound[db] = true
	}
	return false
}

func (ins *goSQLPoolInspector) dispatchBlockStmt(stmt ast.Stmt, block *ast.BlockStmt, bound map[*ast.Object]bool, db, err *ast.Object) (*ast.Object, *ast.Object, bool) {
	switch s := stmt.(type) {
	case *ast.AssignStmt:
		odb, oerr := ins.handleAssignStmt(s, block, bound)
		return odb, oerr, false
	case *ast.DeclStmt:
		odb, oerr := ins.handleDeclStmt(s, bound)
		return odb, oerr, false
	case *ast.IfStmt:
		return nil, nil, ins.handleIfStmt(s, bound, db, err)
	default:
		if sub, ok := stmt.(*ast.BlockStmt); ok {
			return nil, nil, ins.inspectBlock(sub, maps.Clone(bound))
		}
		_, isRet := stmt.(*ast.ReturnStmt)
		return nil, nil, isRet
	}
}

func (ins *goSQLPoolInspector) inspectBlock(block *ast.BlockStmt, bound map[*ast.Object]bool) bool {
	settings := make(map[string]goSQLPoolValue)
	var receiver, openedDB, openErr *ast.Object
	flush := func() {
		ins.emitSettings(receiver, settings)
		clear(settings)
		receiver = nil
	}
	for _, stmt := range block.List {
		db, err := openedDB, openErr
		openedDB, openErr = nil, nil
		if obj, method, call := goSQLPoolSetter(stmt); obj != nil && bound[obj] && !ins.unsafe[obj] {
			if receiver != nil && receiver != obj {
				flush()
			}
			val, ok := ins.parseSettingValue(method, call.Args[0], call)
			if !ok {
				clear(settings)
				receiver = nil
				continue
			}
			receiver = obj
			settings[method] = val
			continue
		}
		flush()
		var returned bool
		openedDB, openErr, returned = ins.dispatchBlockStmt(stmt, block, bound, db, err)
		if returned {
			return true
		}
	}
	flush()
	return false
}

func InspectGoSQLPoolSettings(
	fset *token.FileSet,
	fn *ast.FuncDecl,
	sym string,
	imports map[string]string,
	add func(string, protocol.Domain, string, int, int, string, string, string, string),
	decorate func(func(*protocol.HighLevelSignal)),
) {
	if fn.Body == nil || !hasGoSQLImport(imports) {
		return
	}
	ins := &goSQLPoolInspector{
		fset: fset, fn: fn, sym: sym, imports: imports,
		unsafe: goSQLPoolUnstableBindings(fn.Body), add: add, decorate: decorate,
	}
	bindings := make(map[*ast.Object]bool)
	for _, param := range fn.Type.Params.List {
		if ins.isDBPointer(param.Type) {
			for _, name := range param.Names {
				bindings[name.Obj] = true
			}
		}
	}
	ins.inspectBlock(fn.Body, bindings)
}

func hasGoSQLImport(imports map[string]string) bool {
	for name, path := range imports {
		if path == "database/sql" && name != "_" && name != "." {
			return true
		}
	}
	return false
}

func goSQLPoolArgHasCall(arg ast.Expr) bool {
	found := false
	ast.Inspect(arg, func(n ast.Node) bool {
		_, call := n.(*ast.CallExpr)
		found = found || call
		return !found
	})
	return found
}

type goSQLPoolContractInput struct {
	fset     *token.FileSet
	fn       *ast.FuncDecl
	sym      string
	receiver *ast.Object
	settings map[string]goSQLPoolValue
	add      func(string, protocol.Domain, string, int, int, string, string, string, string)
	decorate func(func(*protocol.HighLevelSignal))
}

func isPlainBoolTypeExpr(typ ast.Expr, imports map[string]string) bool {
	if typ == nil {
		return true
	}
	id, ok := ast.Unparen(typ).(*ast.Ident)
	return ok && id.Name == "bool" && id.Obj == nil && imports["bool"] == ""
}

func goSQLConstBool(e *ast.Ident, imports map[string]string, seen map[*ast.Object]bool) (bool, bool) {
	if e.Obj.Kind != ast.Con || seen[e.Obj] {
		return false, false
	}
	spec, ok := e.Obj.Decl.(*ast.ValueSpec)
	if !ok || len(spec.Names) != len(spec.Values) || !isPlainBoolTypeExpr(spec.Type, imports) {
		return false, false
	}
	seen[e.Obj] = true
	for i, name := range spec.Names {
		if name.Obj == e.Obj {
			return goSQLPoolBool(spec.Values[i], imports, seen)
		}
	}
	return false, false
}

func goSQLPoolBool(expr ast.Expr, imports map[string]string, seen map[*ast.Object]bool) (bool, bool) {
	switch e := ast.Unparen(expr).(type) {
	case *ast.UnaryExpr:
		if e.Op == token.NOT {
			value, known := goSQLPoolBool(e.X, imports, seen)
			return !value, known
		}
	case *ast.Ident:
		if e.Obj == nil {
			return e.Name == "true", (e.Name == "true" || e.Name == "false") && imports[e.Name] == ""
		}
		return goSQLConstBool(e, imports, seen)
	}
	return false, false
}

func goSQLPoolSetter(stmt ast.Stmt) (*ast.Object, string, *ast.CallExpr) {
	sel, call := astutil.GoStatementSelector(stmt)
	if sel == nil || len(call.Args) != 1 || call.Ellipsis.IsValid() {
		return nil, "", nil
	}
	id, ok := ast.Unparen(sel.X).(*ast.Ident)
	if !ok {
		return nil, "", nil
	}
	switch sel.Sel.Name {
	case "SetMaxOpenConns", "SetMaxIdleConns", "SetConnMaxLifetime", "SetConnMaxIdleTime":
		return id.Obj, sel.Sel.Name, call
	}
	return nil, "", nil
}

func markUnstableSQLIdent(expr ast.Expr, declaration ast.Node, unstable map[*ast.Object]bool) {
	if id, ok := ast.Unparen(expr).(*ast.Ident); ok && id.Obj != nil && id.Obj.Decl != declaration {
		unstable[id.Obj] = true
	}
}

func goSQLPoolUnstableBindings(body *ast.BlockStmt) map[*ast.Object]bool {
	unstable := make(map[*ast.Object]bool)
	direct := make(map[*ast.AssignStmt]bool, len(body.List))
	for _, stmt := range body.List {
		if as, ok := stmt.(*ast.AssignStmt); ok {
			direct[as] = true
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		if s, ok := n.(*ast.AssignStmt); ok && !direct[s] {
			for _, lhs := range s.Lhs {
				markUnstableSQLIdent(lhs, s, unstable)
			}
		} else if s, ok := n.(*ast.RangeStmt); ok && s.Tok == token.ASSIGN {
			markUnstableSQLIdent(s.Key, s, unstable)
			markUnstableSQLIdent(s.Value, s, unstable)
		} else if s, ok := n.(*ast.UnaryExpr); ok && s.Op == token.AND {
			markUnstableSQLIdent(s.X, s, unstable)
		}
		return true
	})
	return unstable
}
