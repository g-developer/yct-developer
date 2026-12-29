package astcore

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

type ComplexityAttribution string

const (
	ComplexityExisting       ComplexityAttribution = "existing"
	ComplexityNewOrWorsened  ComplexityAttribution = "new_or_worsened"
	ComplexityUnattributable ComplexityAttribution = "unattributable"
)

type ComplexityMeasures struct {
	Span                int  `json:"span"`
	Depth               int  `json:"depth"`
	Cyclomatic          int  `json:"cyclomatic,omitempty"`
	SpanThreshold       int  `json:"span_threshold"`
	DepthThreshold      int  `json:"depth_threshold"`
	CyclomaticThreshold int  `json:"cyclomatic_threshold,omitempty"`
	Overlong            bool `json:"overlong"`
	TooDeep             bool `json:"too_deep"`
	TooComplex          bool `json:"too_complex,omitempty"`
}

type ComplexityComparison struct {
	Attribution ComplexityAttribution `json:"-"`
	Package     string                `json:"package"`
	Symbol      string                `json:"symbol"`
	Before      ComplexityMeasures    `json:"before"`
	After       ComplexityMeasures    `json:"after"`
}

// CyclomaticIncreased reports whether a modified existing function increased
// its cyclomatic complexity above the configured threshold.
func (c *ComplexityComparison) CyclomaticIncreased() bool {
	return c != nil && c.After.TooComplex && c.After.Cyclomatic > c.Before.Cyclomatic
}

// ComputeGoCyclomatic computes standard McCabe cyclomatic complexity for a Go function body.
func ComputeGoCyclomatic(body *ast.BlockStmt) int {
	if body == nil {
		return 1
	}
	cc := 1
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt:
			cc++
		case *ast.CaseClause:
			if x.List != nil {
				cc++
			}
		case *ast.CommClause:
			if x.Comm != nil {
				cc++
			}
		case *ast.BinaryExpr:
			if x.Op == token.LAND || x.Op == token.LOR {
				cc++
			}
		}
		return true
	})
	return cc
}

// ComplexitySymbol returns the canonical declaration name for a function or method.
func ComplexitySymbol(fn *ast.FuncDecl) string {
	name := fn.Name.Name
	if name == "_" {
		return ""
	}
	if fn.Recv == nil {
		if name == "init" {
			return ""
		}
		return name
	}
	if len(fn.Recv.List) != 1 {
		return ""
	}
	receiver := fn.Recv.List[0].Type
	if star, ok := receiver.(*ast.StarExpr); ok {
		receiver = star.X
	}
	switch instance := receiver.(type) {
	case *ast.IndexExpr:
		receiver = instance.X
	case *ast.IndexListExpr:
		receiver = instance.X
	}
	if id, ok := receiver.(*ast.Ident); ok && id.Name != "_" {
		return id.Name + "." + name
	}
	return ""
}

// OrdinaryGoComplexityScope reports whether f is free of build constraints and eligible for complexity comparisons.
func OrdinaryGoComplexityScope(f *ast.File) bool {
	for _, group := range f.Comments {
		if group.Pos() >= f.Package {
			break
		}
		for _, c := range group.List {
			if strings.HasPrefix(c.Text, "//go:build") || strings.HasPrefix(c.Text, "// +build") {
				return false
			}
		}
	}
	return true
}

// CompareFunctionComplexity uses only declarations with a unique identity in
// both parsed versions of the same first-party file.
func (current FileAnalysis) CompareFunctionComplexity(base *FileAnalysis, finding Finding) *ComplexityComparison {
	if !canCompareComplexity(current, base, finding) {
		return nil
	}
	before := base.functionComplexity[finding.complexitySymbol]
	after := current.functionComplexity[finding.complexitySymbol]
	if len(before) != 1 || len(after) != 1 || before[0] == nil || after[0] == nil {
		return nil
	}
	b, a := *before[0], *after[0]
	if !complexityThresholdsCompatible(b, a) {
		return nil
	}
	return &ComplexityComparison{
		Attribution: classifyComplexityAttribution(b, a),
		Package:     current.Package,
		Symbol:      finding.complexitySymbol,
		Before:      b,
		After:       a,
	}
}

func canCompareComplexity(current FileAnalysis, base *FileAnalysis, finding Finding) bool {
	return finding.RuleID == policy.RuleFunctionComplexityWarn &&
		finding.complexitySymbol != "" &&
		base != nil &&
		current.File == base.File &&
		current.Package != "" &&
		current.Package == base.Package
}

func complexityThresholdsCompatible(b, a ComplexityMeasures) bool {
	if b.SpanThreshold != a.SpanThreshold || b.DepthThreshold != a.DepthThreshold {
		return false
	}
	return !(a.CyclomaticThreshold > 0 && b.CyclomaticThreshold > 0 && a.CyclomaticThreshold != b.CyclomaticThreshold)
}

func classifyComplexityAttribution(b, a ComplexityMeasures) ComplexityAttribution {
	switch {
	case a.TooComplex && a.Cyclomatic > b.Cyclomatic:
		return ComplexityNewOrWorsened
	case a.TooDeep && a.Depth > b.Depth:
		return ComplexityNewOrWorsened
	case a.Overlong && a.Span > b.Span:
		// 行数增加也可能只来自注释或空行。
		return ComplexityUnattributable
	default:
		return ComplexityExisting
	}
}
