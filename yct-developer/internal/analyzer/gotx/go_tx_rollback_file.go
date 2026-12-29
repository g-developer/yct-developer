package gotx

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/classifier"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

// AnalyzeGoFileTxRollbackOnly parses a single Go source file and checks only SQL transaction
// rollback guards and rollback context risks using txResolver, avoiding expensive full-file
// semantic type-checking when auditing unchanged dependent callers.
func AnalyzeGoFileTxRollbackOnly(
	path string,
	src []byte,
	cls classifier.FileClassification,
	txResolver *TxPackageResolver,
) (astcore.FileAnalysis, error) {
	var err error
	if src == nil {
		if src, err = os.ReadFile(path); err != nil {
			return astcore.FileAnalysis{}, err
		}
	}
	classPolicy := astcore.GoClassRegistry[cls.Classification]
	if classPolicy.SkipParse || classPolicy.GeneratedDeclsOnly {
		return astcore.FileAnalysis{File: path, Classification: cls}, nil
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		return astcore.FileAnalysis{}, err
	}
	res := astcore.FileAnalysis{
		File:           path,
		Package:        f.Name.Name,
		IsTest:         classPolicy.IsTest || strings.HasSuffix(path, "_test.go"),
		Classification: cls,
	}
	if res.IsTest {
		return res, nil
	}
	addFinding := astcore.NewGoFindingAdder(path, fset, astcore.CollectCommentAllows(fset, f), &res)
	auditFileDeclsTxRollback(fset, f, txResolver, addFinding)
	return res, nil
}

func auditFileDeclsTxRollback(
	fset *token.FileSet,
	f *ast.File,
	txResolver *TxPackageResolver,
	addFinding func(string, token.Pos, string, string, string, []astcore.RelatedLocation),
) {
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || fn.Name == nil {
			continue
		}
		auditSingleFuncTxRollback(fset, f, fn, txResolver, addFinding)
	}
}

func auditSingleFuncTxRollback(
	fset *token.FileSet,
	f *ast.File,
	fn *ast.FuncDecl,
	txResolver *TxPackageResolver,
	addFinding func(string, token.Pos, string, string, string, []astcore.RelatedLocation),
) {
	fnName := fn.Name.Name
	sym := astcore.ComplexitySymbol(fn)
	if sym == "" {
		sym = fnName
	}
	qName := astcore.QualifiedFnName(fn)
	for _, txIss := range AnalyzeGoFuncTxRollback(fset, f, fn, sym, txResolver) {
		switch txIss.Kind {
		case "missing_rollback":
			addFinding(policy.RuleSQLTxMissingRollback, txIss.Pos, fnName, txIss.Message, "high", nil)
		case "unsafe_rollback_ctx":
			addFinding(txIss.RuleID, txIss.Pos, qName, txIss.Message, "high", nil)
		}
	}
}
