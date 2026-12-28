package analyzer

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

// AnalyzeGoFileTxRollbackOnly parses a single Go source file and checks only SQL transaction
// rollback guards and rollback context risks using txResolver, avoiding expensive full-file
// semantic type-checking when auditing unchanged dependent callers.
func AnalyzeGoFileTxRollbackOnly(
	path string,
	src []byte,
	cls FileClassification,
	txResolver *TxPackageResolver,
) (FileAnalysis, error) {
	var err error
	if src == nil {
		if src, err = os.ReadFile(path); err != nil {
			return FileAnalysis{}, err
		}
	}
	classPolicy := goClassRegistry[cls.Classification]
	if classPolicy.skipParse || classPolicy.generatedDeclsOnly {
		return FileAnalysis{File: path, Classification: cls}, nil
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		return FileAnalysis{}, err
	}
	res := FileAnalysis{
		File:           path,
		Package:        f.Name.Name,
		IsTest:         classPolicy.isTest || strings.HasSuffix(path, "_test.go"),
		Classification: cls,
	}
	if res.IsTest {
		return res, nil
	}
	addFinding := newGoFindingAdder(path, fset, collectCommentAllows(fset, f), &res)
	auditFileDeclsTxRollback(fset, f, txResolver, addFinding)
	return res, nil
}

func auditFileDeclsTxRollback(
	fset *token.FileSet,
	f *ast.File,
	txResolver *TxPackageResolver,
	addFinding func(string, token.Pos, string, string, string, []RelatedLocation),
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
	addFinding func(string, token.Pos, string, string, string, []RelatedLocation),
) {
	fnName := fn.Name.Name
	sym := complexitySymbol(fn)
	if sym == "" {
		sym = fnName
	}
	qName := qualifiedFnName(fn)
	for _, txIss := range AnalyzeGoFuncTxRollback(fset, f, fn, sym, txResolver) {
		switch txIss.Kind {
		case "missing_rollback":
			addFinding(policy.RuleSQLTxMissingRollback, txIss.Pos, fnName, txIss.Message, "high", nil)
		case "unsafe_rollback_ctx":
			addFinding(txIss.RuleID, txIss.Pos, qName, txIss.Message, "high", nil)
		}
	}
}
