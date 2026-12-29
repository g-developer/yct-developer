package diff

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

var binaryEitherTypePrecedence = []string{
	"time.Duration",
	"untyped_float",
	"untyped_string",
}

func resolveBinaryOperandType(lt, rt string) string {
	for _, typ := range binaryEitherTypePrecedence {
		if lt == typ || rt == typ {
			return typ
		}
	}
	if lt == "untyped_int" && rt == "untyped_int" {
		return "untyped_int"
	}
	if lt != "" && !strings.HasPrefix(lt, "untyped_") {
		return lt
	}
	if rt != "" && !strings.HasPrefix(rt, "untyped_") {
		return rt
	}
	return lt
}

var basicLitTypeMap = map[token.Token]string{
	token.INT:    "untyped_int",
	token.FLOAT:  "untyped_float",
	token.IMAG:   "untyped_complex",
	token.CHAR:   "untyped_rune",
	token.STRING: "untyped_string",
}

var durationSelectorNames = map[string]bool{
	"time.Nanosecond": true, "time.Microsecond": true, "time.Millisecond": true,
	"time.Second": true, "time.Minute": true, "time.Hour": true,
}

var builtinTypeNames = map[string]bool{
	"bool": true, "byte": true, "complex64": true, "complex128": true, "error": true,
	"float32": true, "float64": true, "int": true, "int8": true, "int16": true,
	"int32": true, "int64": true, "rune": true, "string": true, "uint": true,
	"uint8": true, "uint16": true, "uint32": true, "uint64": true, "uintptr": true,
}

func inferConstOrVarType(fset *token.FileSet, explicit ast.Expr, val ast.Expr, prevConstType string) string {
	if explicit != nil {
		return renderNode(fset, explicit)
	}
	if val == nil {
		if prevConstType != "" {
			return prevConstType
		}
		return "untyped_int"
	}
	if typ, ok := inferConstSimpleExpr(fset, val, prevConstType); ok {
		return typ
	}
	return inferConstCompoundExpr(fset, val, prevConstType)
}

func inferConstSimpleExpr(fset *token.FileSet, val ast.Expr, prevConstType string) (string, bool) {
	switch x := val.(type) {
	case *ast.BasicLit:
		if t, ok := basicLitTypeMap[x.Kind]; ok {
			return t, true
		}
		return "inferred", true
	case *ast.Ident:
		return inferIdentConstType(x.Name), true
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			if cl, ok := x.X.(*ast.CompositeLit); ok && cl.Type != nil {
				return "*" + renderNode(fset, cl.Type), true
			}
		}
		return inferConstOrVarType(fset, nil, x.X, prevConstType), true
	case *ast.ParenExpr:
		return inferConstOrVarType(fset, nil, x.X, prevConstType), true
	}
	return "", false
}

func inferConstCompoundExpr(fset *token.FileSet, val ast.Expr, prevConstType string) string {
	switch x := val.(type) {
	case *ast.CompositeLit:
		if x.Type != nil {
			return renderNode(fset, x.Type)
		}
	case *ast.BinaryExpr:
		lt := inferConstOrVarType(fset, nil, x.X, prevConstType)
		rt := inferConstOrVarType(fset, nil, x.Y, prevConstType)
		return resolveBinaryOperandType(lt, rt)
	case *ast.SelectorExpr:
		sel := renderNode(fset, x)
		if durationSelectorNames[sel] {
			return "time.Duration"
		}
		return "selector:" + sel
	case *ast.CallExpr:
		return inferCallConstType(fset, x)
	}
	return "inferred"
}

var identConstTypeRegistry = map[string]string{
	"true":  "untyped_bool",
	"false": "untyped_bool",
	"iota":  "untyped_int",
	"nil":   "nil",
}

func inferIdentConstType(name string) string {
	if typ, ok := identConstTypeRegistry[name]; ok {
		return typ
	}
	return "ident:" + name
}

func inferCallConstType(fset *token.FileSet, x *ast.CallExpr) string {
	fnName := astcore.ExprName(x.Fun)
	if resolver, ok := specialCallTypeRegistry[fnName]; ok {
		if t, okResolved := resolver(fset, x); okResolved {
			return t
		}
	}
	if builtinTypeNames[fnName] {
		return fnName
	}
	if _, ok := x.Fun.(*ast.ArrayType); ok {
		return renderNode(fset, x.Fun)
	}
	if _, ok := x.Fun.(*ast.SelectorExpr); ok && strings.HasSuffix(fnName, ".Duration") {
		return "time.Duration"
	}
	if fnName != "" {
		return "call:" + fnName
	}
	return "inferred"
}

var specialCallTypeRegistry = map[string]func(*token.FileSet, *ast.CallExpr) (string, bool){
	"errors.New": func(*token.FileSet, *ast.CallExpr) (string, bool) { return "error", true },
	"fmt.Errorf": func(*token.FileSet, *ast.CallExpr) (string, bool) { return "error", true },
	"make": func(fset *token.FileSet, x *ast.CallExpr) (string, bool) {
		if len(x.Args) > 0 {
			return renderNode(fset, x.Args[0]), true
		}
		return "", false
	},
	"new": func(fset *token.FileSet, x *ast.CallExpr) (string, bool) {
		if len(x.Args) > 0 {
			return "*" + renderNode(fset, x.Args[0]), true
		}
		return "", false
	},
}
