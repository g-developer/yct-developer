package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"
	"strings"
	"sync"
)

func identObject(src functionSource, expr ast.Expr) types.Object {
	if expr == nil {
		return nil
	}
	if id, ok := ast.Unparen(expr).(*ast.Ident); ok {
		return src.pkg.TypesInfo.ObjectOf(id)
	}
	return nil
}

type Protocol struct {
	Field    string `json:"field"`
	Function string `json:"function"`
	Value    string `json:"value"`
	Operator string `json:"operator"`
	At       Anchor `json:"at"`
	FieldAt  Anchor `json:"field_at"`
}

func protocolFacts(root string, src functionSource) []Protocol {
	var out []Protocol
	add := func(field, value ast.Expr, operator string) {
		selector, ok := ast.Unparen(field).(*ast.SelectorExpr)
		if !ok {
			return
		}
		info := src.pkg.TypesInfo
		selection := info.Selections[selector]
		constant := info.Types[value].Value
		if selection == nil || selection.Kind() != types.FieldVal || len(selection.Index()) != 1 || constant == nil {
			return
		}
		id := strings.TrimPrefix(typeID(selection.Recv()), "*") + "." + selection.Obj().Name()
		switch id {
		case "net/http.Response.StatusCode", "net/http.Request.Method", "net/http.Request.ProtoMajor", "net/http.Request.ProtoMinor":
			out = append(out, Protocol{
				Field: id, Function: src.fn.FullName(), Value: constant.ExactString(), Operator: operator,
				At: anchor(root, src.pkg.Fset, value.Pos()), FieldAt: anchor(root, src.pkg.Fset, field.Pos()),
			})
		}
	}
	ast.Inspect(src.decl.Body, func(node ast.Node) bool {
		return inspectProtocolNode(node, add)
	})
	return out
}

var reverseProtocolOpMap = sync.OnceValue(func() map[token.Token]token.Token {
	return map[token.Token]token.Token{
		token.GTR: token.LSS,
		token.GEQ: token.LEQ,
		token.LSS: token.GTR,
		token.LEQ: token.GEQ,
	}
})

func reverseProtocolOp(op token.Token) token.Token {
	if rev, ok := reverseProtocolOpMap()[op]; ok {
		return rev
	}
	return op
}

func inspectProtocolNode(node ast.Node, add func(ast.Expr, ast.Expr, string)) bool {
	switch n := node.(type) {
	case *ast.FuncLit:
		return false
	case *ast.SwitchStmt:
		if n.Tag != nil {
			appendSwitchProtocolFacts(n, add)
		}
	case *ast.BinaryExpr:
		recordBinaryProtocolFacts(n, add)
	}
	return true
}

func appendSwitchProtocolFacts(n *ast.SwitchStmt, add func(ast.Expr, ast.Expr, string)) {
	for _, stmt := range n.Body.List {
		clause, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		appendClauseProtocolFacts(n.Tag, clause, add)
	}
}

func appendClauseProtocolFacts(tag ast.Expr, clause *ast.CaseClause, add func(ast.Expr, ast.Expr, string)) {
	for _, expr := range clause.List {
		add(tag, expr, "==")
	}
}

func recordBinaryProtocolFacts(n *ast.BinaryExpr, add func(ast.Expr, ast.Expr, string)) {
	switch n.Op {
	case token.EQL, token.NEQ:
		add(n.X, n.Y, n.Op.String())
		add(n.Y, n.X, n.Op.String())
	case token.GTR, token.GEQ, token.LSS, token.LEQ:
		add(n.X, n.Y, n.Op.String())
		add(n.Y, n.X, reverseProtocolOp(n.Op).String())
	}
}
