package goflow

import (
	"go/ast"
	"go/token"
	"go/types"
	"regexp"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

// SiblingSummary records guard calls inside an exported receiver method for consistency analysis.
type SiblingSummary struct {
	Receiver               string
	Method                 string
	Line                   int
	IsMutating             bool
	Guards                 map[string]bool
	idempotencyInputAbsent bool
}

// IdempotencyInputAbsent reports whether the method's inputs omit any idempotency key field/parameter.
func (s SiblingSummary) IdempotencyInputAbsent() bool {
	return s.idempotencyInputAbsent
}

type sliceBackingKey struct{}

// sibling 值流只服务于守卫摘要；冲突 INSERT 的候选筛选仍使用原来的宽松规则。
type siblingGuardValue struct {
	keys             map[string]bool
	fields           map[string]siblingGuardValue
	element          *siblingGuardValue          // default evidence for indices without an override
	indexed          map[int64]siblingGuardValue // evidence at statically known indices
	sliceKey         *sliceBackingKey
	sliceOffset      int64
	isSlice          bool
	knownInputShape  bool
	read             bool
	sql              string
	typeName         string
	closure          *ast.FuncLit
	capturedEnv      siblingGuardEnv
	condNonEmptyKeys map[string]bool
	condEmptyKeys    map[string]bool
}

type siblingGuardEnv map[any]siblingGuardValue

type SiblingGuardAnalysis struct {
	info         *types.Info
	keys         map[string][]string
	funcs        map[string]*ast.FuncDecl
	byPos        map[token.Pos]*ast.FuncDecl
	structs      map[string]*ast.StructType
	globals      map[any]siblingGuardValue
	branchViews  []siblingGuardEnv
	helperSteps  int
	helperCounts map[*ast.FuncDecl]int
}

// NewSiblingGuardAnalysis builds an inter-procedural guard analysis context for files.
func NewSiblingGuardAnalysis(files []*ast.File, info *types.Info, keys []string) *SiblingGuardAnalysis {
	a := &SiblingGuardAnalysis{
		info:    info,
		keys:    map[string][]string{},
		funcs:   map[string]*ast.FuncDecl{},
		byPos:   map[token.Pos]*ast.FuncDecl{},
		structs: map[string]*ast.StructType{},
		globals: map[any]siblingGuardValue{},
	}
	for _, key := range keys {
		if normal := astcore.NormalizeGuardKey(key); normal != "" {
			a.keys[normal] = append(a.keys[normal], key)
		}
	}
	for _, file := range files {
		for _, decl := range file.Decls {
			siblingIndexFileDecl(a, decl)
		}
	}
	return a
}

func siblingIndexFileDecl(a *SiblingGuardAnalysis, decl ast.Decl) {
	switch x := decl.(type) {
	case *ast.FuncDecl:
		if x.Body != nil {
			a.funcs[astcore.QualifiedFnName(x)] = x
			a.byPos[x.Name.Pos()] = x
		}
	case *ast.GenDecl:
		for _, spec := range x.Specs {
			siblingIndexGenSpec(a, spec)
		}
	}
}

func siblingIndexGenSpec(a *SiblingGuardAnalysis, spec ast.Spec) {
	if ts, ok := spec.(*ast.TypeSpec); ok {
		if st, ok := ts.Type.(*ast.StructType); ok {
			a.structs[ts.Name.Name] = st
		}
		return
	}
	vs, ok := spec.(*ast.ValueSpec)
	if !ok {
		return
	}
	for i, id := range vs.Names {
		if i < len(vs.Values) {
			if text, ok := astcore.EvalStaticSQLStringExpr(vs.Values[i], nil); ok {
				a.globals[siblingBinding(a, id)] = siblingGuardValue{sql: text}
			}
		}
	}
}

func siblingBinding(a *SiblingGuardAnalysis, id *ast.Ident) any {
	if a.info != nil {
		if obj := a.info.ObjectOf(id); obj != nil {
			return obj
		}
	}
	if id.Obj != nil {
		return id.Obj
	}
	return id.Name
}

func isASCIIWordByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func commonPrefixLen(left, right string) int {
	i := 0
	for i < len(left) && i < len(right) && left[i] == right[i] {
		i++
	}
	return i
}

func siblingSQLPrefix(left, right string) string {
	if left == right {
		return left
	}
	i := commonPrefixLen(left, right)
	if i > 0 && ((i < len(left) && isASCIIWordByte(left[i])) || (i < len(right) && isASCIIWordByte(right[i]))) {
		for i > 0 && isASCIIWordByte(left[i-1]) {
			i--
		}
	}
	prefix := left[:i]
	if !siblingSQLStart.MatchString(prefix) {
		return ""
	}
	return prefix
}

// SiblingCallTarget unwraps parenthesized/indexed call target expressions.
func SiblingCallTarget(fun ast.Expr) ast.Expr {
	return siblingCallTarget(fun)
}

func siblingCallTarget(fun ast.Expr) ast.Expr {
	for {
		fun = ast.Unparen(fun)
		switch x := fun.(type) {
		case *ast.IndexExpr:
			fun = x.X
		case *ast.IndexListExpr:
			fun = x.X
		default:
			return fun
		}
	}
}

func siblingBuiltin(a *SiblingGuardAnalysis, fun ast.Expr, name string) bool {
	id, ok := ast.Unparen(fun).(*ast.Ident)
	if !ok || id.Name != name {
		return false
	}
	if a.info != nil {
		if obj := a.info.ObjectOf(id); obj != nil {
			_, ok := obj.(*types.Builtin)
			return ok
		}
	}
	return id.Obj == nil
}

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

func siblingNamedKeys(a *SiblingGuardAnalysis, name string) map[string]bool {
	matched := a.keys[astcore.NormalizeGuardKey(name)]
	out := make(map[string]bool, len(matched))
	for _, key := range matched {
		out[key] = true
	}
	return out
}

const SiblingIdempotencyKey = "idempotency_key"

func siblingValueHasGuardKey(v siblingGuardValue, keys []string) bool {
	for _, key := range keys {
		if v.keys[key] {
			return true
		}
	}
	for _, field := range v.fields {
		if siblingValueHasGuardKey(field, keys) {
			return true
		}
	}
	return v.element != nil && siblingValueHasGuardKey(*v.element, keys)
}

func siblingMarkKeys(v siblingGuardValue, sum *SiblingSummary) {
	for key := range v.keys {
		sum.Guards[key] = true
	}
	for _, field := range v.fields {
		siblingMarkKeys(field, sum)
	}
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
