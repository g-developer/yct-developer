package analyzer

import (
	"go/ast"
	"go/token"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode"
)

// GoWireShape contains only field semantics needed for same-file comparison.
type GoWireShape struct {
	Package string                      `json:"package"`
	Fields  map[string]GoWireFieldShape `json:"fields"`
}

type GoWireFieldShape struct {
	Type         string `json:"type"`
	JSON         string `json:"json,omitempty"`
	ExplicitJSON bool   `json:"explicit_json,omitempty"`
}

func wireFieldChange(oldType, newType string, oldTags, newTags map[string]string) (typeChanged, tagsChanged bool) {
	return oldType != newType, !wireTagsEqual(oldTags, newTags)
}

// ExtractGoWireShape reuses the exported struct API model. Scalar fields avoid
// attributing a file-local spelling change to an unresolved package type.
func ExtractGoWireShape(rel string, fset *token.FileSet, f *ast.File) *GoWireShape {
	if strings.HasSuffix(rel, "_test.go") || !IsExternallyImportablePackage(filepath.Dir(rel), f.Name.Name) {
		return nil
	}
	api := packageAPI{NonStruct: make(map[string]string), Structs: make(map[string]structContract)}
	extractFileAPI(fset, f, &api)
	shape := &GoWireShape{Package: f.Name.Name, Fields: make(map[string]GoWireFieldShape)}
	// 仅比较可从当前文件确认的内置标量字段。
	for _, decl := range f.Decls {
		group, ok := decl.(*ast.GenDecl)
		if !ok || group.Tok != token.TYPE {
			continue
		}
		extractGenDeclWireFields(group, &api, shape)
	}
	return shape
}

func extractGenDeclWireFields(group *ast.GenDecl, api *packageAPI, shape *GoWireShape) {
	for _, spec := range group.Specs {
		ts, ok := spec.(*ast.TypeSpec)
		if !ok {
			continue
		}
		st, ok := ts.Type.(*ast.StructType)
		if !ok || ts.Assign.IsValid() || !ts.Name.IsExported() {
			continue
		}
		extractStructWireFields(ts.Name.Name, st, api.Structs[ts.Name.Name], shape)
	}
}

var builtinScalarAliases = map[string]string{
	"byte":    "uint8",
	"rune":    "int32",
	"bool":    "bool",
	"string":  "string",
	"int":     "int",
	"int8":    "int8",
	"int16":   "int16",
	"int32":   "int32",
	"int64":   "int64",
	"uint":    "uint",
	"uint8":   "uint8",
	"uint16":  "uint16",
	"uint32":  "uint32",
	"uint64":  "uint64",
	"float32": "float32",
	"float64": "float64",
}

func extractStructWireFields(structName string, st *ast.StructType, contract structContract, shape *GoWireShape) {
	for _, field := range st.Fields.List {
		id, ok := field.Type.(*ast.Ident)
		if !ok || id.Obj != nil {
			continue
		}
		typ, ok := builtinScalarAliases[id.Name]
		if !ok {
			continue
		}
		for _, name := range field.Names {
			if fld, exists := contract.Fields[name.Name]; exists {
				jsonTag, tagged := fld.WireTags["json"]
				shape.Fields[structName+"."+name.Name] = GoWireFieldShape{
					Type: typ, JSON: canonicalJSONWireTag(name.Name, jsonTag), ExplicitJSON: tagged,
				}
			}
		}
	}
}

func hasInvalidJSONTagRune(name string) bool {
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("!#$%&()*+-./:;<=>?@[]^_{|}~ ", r) {
			return true
		}
	}
	return false
}

func canonicalJSONWireTag(field, tag string) string {
	if tag == "-" {
		return tag
	}
	name, options, _ := strings.Cut(tag, ",")
	if name == "" || hasInvalidJSONTagRune(name) {
		name = field
	}
	parts := []string{name}
	opts := strings.Split(options, ",")
	// 对内置标量，omitempty 与 omitzero 的空值行为相同。
	if slices.Contains(opts, "omitempty") || slices.Contains(opts, "omitzero") {
		parts = append(parts, "omitempty")
	}
	if slices.Contains(opts, "string") {
		parts = append(parts, "string")
	}
	if len(parts) == 1 && name == "-" {
		return "-,"
	}
	return strings.Join(parts, ",")
}

// ChangedGoWireFields compares named fields of the same public type,
// requiring an explicit JSON tag on one side of the change.
func ChangedGoWireFields(before, after *GoWireShape) []string {
	if before == nil || after == nil || before.Package != after.Package {
		return nil
	}
	var fields []string
	for name, old := range before.Fields {
		next, ok := after.Fields[name]
		if !ok || (!old.ExplicitJSON && !next.ExplicitJSON) {
			continue
		}
		typeChanged, tagChanged := wireFieldChange(old.Type, next.Type, map[string]string{"json": old.JSON}, map[string]string{"json": next.JSON})
		if tagChanged || (typeChanged && old.JSON != "-") {
			fields = append(fields, name)
		}
	}
	sort.Strings(fields)
	return fields
}
