package goflow

import (
	"go/ast"
	"go/types"
	"regexp"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

func siblingSeedType(a *SiblingGuardAnalysis, typ ast.Expr, owner *types.Package, depth int) siblingGuardValue {
	if a.info != nil && typ != nil {
		if t := a.info.TypeOf(typ); t != nil {
			return siblingSeedGoType(a, t, owner, depth)
		}
	}
	v := siblingGuardValue{typeName: strings.TrimPrefix(astcore.ExprName(typ), "*")}
	if depth > 3 {
		return v
	}
	st := a.structs[v.typeName]
	if inline, ok := typ.(*ast.StructType); ok {
		st = inline
	}
	if st != nil {
		v.fields = map[string]siblingGuardValue{}
		for _, field := range st.Fields.List {
			for _, id := range field.Names {
				f := siblingSeedType(a, field.Type, owner, depth+1)
				f.keys = siblingNamedKeys(a, id.Name)
				v.fields[id.Name] = f
			}
		}
		return v
	}
	if arr, ok := ast.Unparen(typ).(*ast.ArrayType); ok && arr.Len == nil && depth < 3 {
		elem := siblingSeedType(a, arr.Elt, owner, depth+1)
		v.element = &elem
		v.isSlice = true
	}
	return v
}

func siblingUnwrapGoType(typ types.Type) types.Type {
	typ = types.Unalias(typ)
	for range 4 {
		ptr, ok := typ.Underlying().(*types.Pointer)
		if !ok {
			break
		}
		typ = types.Unalias(ptr.Elem())
	}
	return typ
}

func siblingSeedStructFields(a *SiblingGuardAnalysis, st *types.Struct, owner *types.Package, depth int) (map[string]siblingGuardValue, bool) {
	fields := make(map[string]siblingGuardValue, st.NumFields())
	known := true
	for i := 0; i < st.NumFields(); i++ {
		field := st.Field(i)
		if !field.Exported() && !field.Embedded() && field.Pkg() != owner {
			continue // An external type's private implementation is not part of the command shape.
		}
		value := siblingSeedGoType(a, field.Type(), owner, depth+1)
		value.keys = siblingNamedKeys(a, field.Name())
		fields[field.Name()] = value
		known = known && value.knownInputShape
	}
	return fields, known
}

func siblingSeedNamedMeta(typ types.Type) (typeName string, isContext bool) {
	named, ok := typ.(*types.Named)
	if !ok {
		return "", false
	}
	obj := named.Obj()
	return obj.Name(), obj.Pkg() != nil && obj.Pkg().Path() == "context" && obj.Name() == "Context"
}

func siblingContainerElemType(typ types.Type) types.Type {
	switch t := typ.Underlying().(type) {
	case *types.Array:
		return t.Elem()
	case *types.Slice:
		return t.Elem()
	}
	return nil
}

func siblingSeedGoType(a *SiblingGuardAnalysis, typ types.Type, owner *types.Package, depth int) siblingGuardValue {
	v := siblingGuardValue{}
	if depth > 3 {
		return v
	}
	typ = siblingUnwrapGoType(typ)
	if _, ok := typ.(*types.TypeParam); ok {
		return v
	}
	typeName, isContext := siblingSeedNamedMeta(typ)
	v.typeName = typeName
	if isContext {
		// Context is ambient, not a command input contract.
		v.knownInputShape = true
		return v
	}
	switch t := typ.Underlying().(type) {
	case *types.Basic:
		v.knownInputShape = t.Kind() != types.Invalid && t.Kind() != types.UnsafePointer
	case *types.Struct:
		v.fields, v.knownInputShape = siblingSeedStructFields(a, t, owner, depth)
	default:
		if elem := siblingContainerElemType(typ); elem != nil {
			element := siblingSeedGoType(a, elem, owner, depth+1)
			v.element, v.knownInputShape = &element, element.knownInputShape
			_, v.isSlice = typ.Underlying().(*types.Slice)
		}
	}
	return v
}

func siblingAttachSliceKeys(env siblingGuardEnv, v siblingGuardValue) siblingGuardValue {
	if len(v.fields) > 0 {
		fields := make(map[string]siblingGuardValue, len(v.fields))
		for k, fv := range v.fields {
			fields[k] = siblingAttachSliceKeys(env, fv)
		}
		v.fields = fields
	}
	if v.element != nil {
		elem := siblingAttachSliceKeys(env, *v.element)
		v.element = &elem
	}
	if v.isSlice && v.sliceKey == nil {
		key := &sliceBackingKey{}
		v.sliceKey = key
		env[key] = v
	}
	return v
}

func siblingFuncPackageOwner(a *SiblingGuardAnalysis, fn *ast.FuncDecl) *types.Package {
	if a.info == nil {
		return nil
	}
	if def := a.info.Defs[fn.Name]; def != nil {
		return def.Pkg()
	}
	return nil
}

func siblingBindFuncParams(a *SiblingGuardAnalysis, fn *ast.FuncDecl, env map[any]siblingGuardValue, owner *types.Package) bool {
	keyName := astcore.NormalizeGuardKey(SiblingIdempotencyKey)
	keys := a.keys[keyName]
	// A partial or opaque command shape does not prove the token is absent.
	absent := owner != nil && len(keys) > 0
	if fn.Type.Params == nil {
		return absent
	}
	for _, field := range fn.Type.Params.List {
		seed := siblingSeedType(a, field.Type, owner, 0)
		absent = absent && seed.knownInputShape && !siblingValueHasGuardKey(seed, keys)
		for _, id := range field.Names {
			v := siblingAttachSliceKeys(env, seed)
			v.keys = siblingNamedKeys(a, id.Name)
			env[siblingBinding(a, id)] = v
			absent = absent && astcore.NormalizeGuardKey(id.Name) != keyName
		}
	}
	return absent
}

func siblingBindFuncReceivers(a *SiblingGuardAnalysis, fn *ast.FuncDecl, env map[any]siblingGuardValue) {
	if fn.Recv == nil {
		return
	}
	for _, field := range fn.Recv.List {
		for _, id := range field.Names {
			env[siblingBinding(a, id)] = siblingGuardValue{typeName: astcore.ReceiverTypeName(fn.Recv)}
		}
	}
}

// SiblingSummarize summarizes guard usage and mutation behavior for fn into sum.
func SiblingSummarize(a *SiblingGuardAnalysis, fn *ast.FuncDecl, sum *SiblingSummary) {
	a.helperSteps = 0
	a.helperCounts = make(map[*ast.FuncDecl]int)
	env := siblingCopyEnv(a.globals)
	owner := siblingFuncPackageOwner(a, fn)
	sum.idempotencyInputAbsent = siblingBindFuncParams(a, fn, env, owner)
	siblingBindFuncReceivers(a, fn, env)
	siblingBlock(a, fn.Body, env, sum, map[*ast.FuncDecl]bool{fn: true}, 0)
}

var (
	siblingSQLStart = regexp.MustCompile(`(?is)^\s*(?:insert\s+into\s+|update\s+\S+\s+set\s+|delete\s+from\s+|select\s+\S+)`)
	siblingSQLWord  = regexp.MustCompile(`[a-zA-Z_][a-zA-Z0-9_]*`)
)

func siblingSQLEvidence(a *SiblingGuardAnalysis, text string, sum *SiblingSummary) {
	if !siblingSQLStart.MatchString(text) {
		return
	}
	low := astcore.NormalizeSQLText(text)
	if strings.HasPrefix(low, "insert ") || strings.HasPrefix(low, "update ") || strings.HasPrefix(low, "delete ") {
		sum.IsMutating = true
	}
	for _, word := range siblingSQLWord.FindAllString(text, -1) {
		normal := astcore.NormalizeGuardKey(word)
		keys := a.keys[normal]
		// SQL 夹具沿用复数关系名；Go 字段仍要求完整名称相等。
		if len(keys) == 0 && strings.HasSuffix(normal, "s") {
			keys = a.keys[strings.TrimSuffix(normal, "s")]
		}
		for _, key := range keys {
			sum.Guards[key] = true
		}
	}
}

func siblingDiagnostic(name string) bool {
	low := strings.ToLower(name)
	if low == "fmt.sprintf" {
		return false
	}
	if strings.HasPrefix(low, "fmt.print") || strings.HasPrefix(low, "fmt.fprint") || low == "fmt.errorf" || low == "errors.new" {
		return true
	}
	for _, part := range strings.Split(low, ".") {
		if part == "log" || part == "slog" || part == "zap" || astcore.ContainsAnySub(part, "logger", "trace", "span", "otel") {
			return true
		}
	}
	return false
}

type persistenceRouteKind uint8

const (
	persistWriteSink persistenceRouteKind = iota + 1
	persistReadSink
	persistReadIfSQL
	persistSinkOnly
)

var siblingPersistenceRegistry = map[string]persistenceRouteKind{
	"Exec":         persistWriteSink,
	"NamedExec":    persistWriteSink,
	"Query":        persistReadSink,
	"QueryRow":     persistReadSink,
	"NamedQuery":   persistReadSink,
	"Get":          persistReadIfSQL,
	"Select":       persistReadIfSQL,
	"Prepare":      persistSinkOnly,
	"PrepareNamed": persistSinkOnly,
}

func siblingPersistence(name string, args []siblingGuardValue) (write, read, sink bool) {
	short := name[strings.LastIndexByte(name, '.')+1:]
	short = strings.TrimSuffix(strings.TrimSuffix(short, "Context"), "x")
	switch siblingPersistenceRegistry[short] {
	case persistWriteSink:
		return true, false, true
	case persistReadSink:
		return false, true, true
	case persistReadIfSQL:
		okSQL := hasSQLArg(args)
		return false, okSQL, okSQL
	case persistSinkOnly:
		return false, false, true
	}
	return matchPersistenceMethodPrefix(short)
}

func hasSQLArg(args []siblingGuardValue) bool {
	for _, arg := range args {
		if siblingSQLStart.MatchString(arg.sql) {
			return true
		}
	}
	return false
}

func matchPersistenceMethodPrefix(short string) (write, read, sink bool) {
	low := strings.ToLower(short)
	for _, prefix := range []string{"get", "read", "load", "find", "lookup"} {
		if strings.HasPrefix(low, prefix) && len(short) > len(prefix) && short[len(prefix)] >= 'A' && short[len(prefix)] <= 'Z' {
			return false, true, true
		}
	}
	for _, prefix := range []string{"save", "insert", "upsert", "persist"} {
		if strings.HasPrefix(low, prefix) && (len(short) == len(prefix) || (short[len(prefix)] >= 'A' && short[len(prefix)] <= 'Z')) {
			return true, false, true
		}
	}
	return false, false, false
}

func siblingHelper(a *SiblingGuardAnalysis, fun ast.Expr, env siblingGuardEnv) *ast.FuncDecl {
	fun = siblingCallTarget(fun)
	id := siblingTargetIdent(fun)
	if id == nil {
		return nil
	}
	if a.info != nil {
		if obj := a.info.ObjectOf(id); obj != nil {
			return siblingResolveTypedHelper(a, obj)
		}
	}
	if x, ok := fun.(*ast.Ident); ok {
		if fn := a.funcs[x.Name]; fn != nil && fn.Recv == nil {
			return fn
		}
	}
	if x, ok := fun.(*ast.SelectorExpr); ok {
		if root, ok := x.X.(*ast.Ident); ok {
			return a.funcs[env[siblingBinding(a, root)].typeName+"."+x.Sel.Name]
		}
	}
	return nil
}

func siblingResolveTypedHelper(a *SiblingGuardAnalysis, obj types.Object) *ast.FuncDecl {
	fnObject, ok := obj.(*types.Func)
	if !ok {
		return nil
	}
	origin := fnObject.Origin()
	fn := a.byPos[origin.Pos()]
	if fn != nil && a.info.ObjectOf(fn.Name) == origin {
		return fn
	}
	return nil
}

func siblingTargetIdent(fun ast.Expr) *ast.Ident {
	switch x := fun.(type) {
	case *ast.Ident:
		return x
	case *ast.SelectorExpr:
		return x.Sel
	}
	return nil
}
