package analyzer

import (
	"go/ast"
	"regexp"
	"strings"
)

// IsFinancialFloatParameter shares the identifier and float rules with the Go design audit.
func IsFinancialFloatParameter(field *ast.Field, name *ast.Ident) bool {
	return isFloatTypeExpr(field.Type) && isFinancialIdentifier(name.Name)
}

const simpleSQLIdentifier = `[a-z_][a-z_0-9]*(?:\.[a-z_][a-z_0-9]*)?`

var (
	simpleUnboundedSelect = regexp.MustCompile(`(?i)^select\s+(?:\*|` + simpleSQLIdentifier +
		`(?:\s*,\s*` + simpleSQLIdentifier + `)*)\s+from\s+` + simpleSQLIdentifier + `\s*;?$`)
	simpleKeyedDelete = regexp.MustCompile(`(?i)^delete\s+from\s+` + simpleSQLIdentifier +
		`\s+where\s+` + simpleSQLIdentifier + `\s*=\s*\$1\s*;?$`)
)

func IsSimpleUnboundedSelect(sql string) bool {
	return simpleUnboundedSelect.MatchString(strings.TrimSpace(sql))
}

func IsSingleKeyDelete(sql string) bool {
	return simpleKeyedDelete.MatchString(strings.TrimSpace(sql))
}
