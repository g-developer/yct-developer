package archfacts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/build"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// FactDigest contains only semantic inputs. Witness locations and byte-level
// view identity belong to the observation that produced it.
type FactDigest struct {
	Subject      string   `json:"subject"`
	Capability   string   `json:"capability"`
	Scope        string   `json:"scope"`
	Build        []string `json:"build,omitempty"`
	Signatures   []string `json:"signatures,omitempty"`
	Dependencies []string `json:"dependencies,omitempty"`
	Sequence     []string `json:"sequence,omitempty"`
	Severity     string   `json:"severity,omitempty"`
}

func (f FactDigest) Canonical() FactDigest {
	f.Build = sortedSet(f.Build)
	f.Signatures = sortedSet(f.Signatures)
	f.Dependencies = sortedSet(f.Dependencies)
	return f
}

func (f FactDigest) ID() string {
	raw, _ := json.Marshal(f.Canonical())
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func sortedSet(values []string) []string {
	values = slices.Clone(values)
	slices.Sort(values)
	return slices.Compact(values)
}

type CoverageState string

const (
	Complete            CoverageState = "complete"
	Partial             CoverageState = "partial"
	SyntaxInvalid       CoverageState = "syntax_invalid"
	Truncated           CoverageState = "truncated"
	ExternalUnavailable CoverageState = "external_unavailable"
	UnsupportedDomain   CoverageState = "unsupported_domain"
)

type Coverage struct {
	Predicate string        `json:"predicate"`
	Subject   string        `json:"subject"`
	State     CoverageState `json:"state"`
}

type LocalGo struct {
	Package string
	Build   []string
	Decls   map[string]string
	Imports []string
	Refs    map[string][]string
	Locals  map[string]map[string]string
}

func ParseLocalGo(file string, src []byte) (LocalGo, error) {
	pf, err := parser.ParseFile(token.NewFileSet(), file, src, parser.ParseComments)
	if err != nil {
		return LocalGo{}, err
	}
	out := LocalGo{
		Package: pf.Name.Name,
		Build:   append(LocalBuild(), collectBuildDirectives(pf)...),
		Decls:   make(map[string]string), Refs: make(map[string][]string), Locals: make(map[string]map[string]string),
	}
	stripASTDocs(pf)
	var aliases map[string]string
	out.Imports, aliases = collectImportAliases(pf)
	for _, decl := range pf.Decls {
		recordLocalDecl(decl, pf.Scope, aliases, &out)
	}
	return out, nil
}

func collectBuildDirectives(pf *ast.File) []string {
	var directives []string
	for _, group := range pf.Comments {
		for _, comment := range group.List {
			if constraint.IsGoBuild(comment.Text) || constraint.IsPlusBuild(comment.Text) ||
				strings.HasPrefix(comment.Text, "//go:embed ") || strings.HasPrefix(comment.Text, "//go:linkname ") {
				directives = append(directives, strings.Join(strings.Fields(comment.Text), " "))
			}
		}
	}
	return directives
}

func stripASTDocs(pf *ast.File) {
	ast.Inspect(pf, func(n ast.Node) bool {
		if stripTopLevelDocs(n) {
			return true
		}
		stripMemberDocs(n)
		return true
	})
}

func stripTopLevelDocs(n ast.Node) bool {
	switch node := n.(type) {
	case *ast.File:
		node.Doc, node.Comments = nil, nil
	case *ast.FuncDecl:
		node.Doc = nil
	case *ast.GenDecl:
		node.Doc = nil
	default:
		return false
	}
	return true
}

func stripMemberDocs(n ast.Node) {
	switch node := n.(type) {
	case *ast.Field:
		node.Doc, node.Comment = nil, nil
	case *ast.TypeSpec:
		node.Doc, node.Comment = nil, nil
	case *ast.ValueSpec:
		node.Doc, node.Comment = nil, nil
	case *ast.ImportSpec:
		node.Doc, node.Comment = nil, nil
	}
}

func collectImportAliases(pf *ast.File) ([]string, map[string]string) {
	imports := make([]string, 0, len(pf.Imports))
	aliases := make(map[string]string, len(pf.Imports))
	for _, imp := range pf.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		alias := filepath.Base(path)
		if imp.Name != nil {
			alias = imp.Name.Name
		}
		if alias != "_" && alias != "." {
			aliases[alias] = path
		}
		imports = append(imports, path)
	}
	return imports, aliases
}

func recordLocalDecl(decl ast.Decl, scope *ast.Scope, aliases map[string]string, out *LocalGo) {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		name := d.Name.Name
		if d.Recv != nil && len(d.Recv.List) > 0 {
			name = receiverName(d.Recv.List[0].Type) + "." + name
		}
		out.Locals[name] = normalizeLocals(d, scope, aliases)
		out.Decls[name] = semanticNode(d)
		out.Refs[name] = referencedNames(d)
	case *ast.GenDecl:
		if d.Tok == token.IMPORT {
			return
		}
		for _, spec := range d.Specs {
			recordGenDeclSpec(spec, out)
		}
	}
}

func recordGenDeclSpec(spec ast.Spec, out *LocalGo) {
	switch v := spec.(type) {
	case *ast.TypeSpec:
		out.Decls[v.Name.Name] = semanticNode(v)
		out.Refs[v.Name.Name] = referencedNames(v.Type)
	case *ast.ValueSpec:
		for _, name := range v.Names {
			out.Decls[name.Name] = semanticNode(v)
			out.Refs[name.Name] = referencedNames(v)
		}
	}
}

func LocalBuild() []string {
	out := []string{
		"GOOS=" + build.Default.GOOS, "GOARCH=" + build.Default.GOARCH,
		"CGO_ENABLED=" + strconv.FormatBool(build.Default.CgoEnabled), "tool=" + runtime.Version(),
	}
	for _, key := range []string{"GOOS", "GOARCH", "GOAMD64", "GOARM", "GOARM64", "CGO_ENABLED", "GOEXPERIMENT", "GOFLAGS", "GOWORK", "GOTOOLCHAIN"} {
		if value := os.Getenv(key); value != "" {
			out = append(out, key+"="+value)
		}
	}
	return out
}

func referencedNames(node ast.Node) []string {
	var names []string
	ast.Inspect(node, func(n ast.Node) bool {
		if ident, ok := n.(*ast.Ident); ok && !strings.HasPrefix(ident.Name, "_local_") {
			names = append(names, ident.Name)
		}
		return true
	})
	return sortedSet(names)
}

// DeclarationDependencies collects semantic bodies reachable from the named
// declarations. Paths and declaration order across files do not affect it.
func (g LocalGo) DeclarationDependencies(names ...string) []string {
	seen := make(map[string]bool)
	var out []string
	for len(names) > 0 {
		name := names[len(names)-1]
		names = names[:len(names)-1]
		if seen[name] || g.Decls[name] == "" {
			continue
		}
		seen[name] = true
		id := sha256.Sum256([]byte(g.Decls[name]))
		out = append(out, name+":"+hex.EncodeToString(id[:]))
		names = append(names, g.Refs[name]...)
	}
	return sortedSet(out)
}

func (g LocalGo) Semantics() string {
	names := make([]string, 0, len(g.Decls))
	for name := range g.Decls {
		names = append(names, name)
	}
	return (FactDigest{
		Subject: g.Package, Build: g.Build,
		Dependencies: append(slices.Clone(g.Imports), g.DeclarationDependencies(names...)...),
	}).ID()
}

func receiverName(expr ast.Expr) string {
	switch n := expr.(type) {
	case *ast.StarExpr:
		return receiverName(n.X)
	case *ast.IndexExpr:
		return receiverName(n.X)
	case *ast.IndexListExpr:
		return receiverName(n.X)
	case *ast.Ident:
		return n.Name
	}
	return ""
}

func normalizeLocals(decl *ast.FuncDecl, globals *ast.Scope, aliases map[string]string) map[string]string {
	localNames := make(map[*ast.Object]string)
	names := make(map[string]string)
	ast.Inspect(decl, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.StructType, *ast.InterfaceType:
			return false
		case *ast.SelectorExpr:
			if id, ok := node.X.(*ast.Ident); ok && id.Obj == nil && aliases[id.Name] != "" {
				id.Name = "_pkg_" + hex.EncodeToString([]byte(aliases[id.Name]))
			}
		case *ast.Ident:
			rewriteLocalIdent(node, decl, globals, localNames, names)
		}
		return true
	})
	return names
}

func rewriteLocalIdent(node *ast.Ident, decl *ast.FuncDecl, globals *ast.Scope, localNames map[*ast.Object]string, names map[string]string) {
	obj := node.Obj
	if obj == nil || node == decl.Name || globals.Lookup(node.Name) == obj {
		return
	}
	name, exists := localNames[obj]
	if !exists {
		if obj.Pos() < decl.Pos() {
			return
		}
		name = "_local_" + strconv.Itoa(len(localNames))
		localNames[obj] = name
		if _, exists := names[node.Name]; exists {
			names[node.Name] = ""
		} else {
			names[node.Name] = name
		}
	}
	node.Name = name
}

func semanticNode(node ast.Node) string {
	raw, _ := json.Marshal(astValue(reflect.ValueOf(node)))
	return string(raw)
}

var tokenPosition = reflect.TypeFor[token.Pos]()

func astValue(value reflect.Value) any {
	switch value.Kind() {
	case reflect.Pointer, reflect.Interface:
		if value.IsNil() {
			return nil
		}
		return astValue(value.Elem())
	case reflect.Slice:
		out := make([]any, value.Len())
		for i := range out {
			out[i] = astValue(value.Index(i))
		}
		return out
	case reflect.Struct:
		typ := value.Type()
		out := []any{typ.Name()}
		for i := range typ.NumField() {
			field := typ.Field(i)
			switch field.Name {
			case "Obj", "Doc", "Comment", "Comments":
				continue
			}
			if field.Type == tokenPosition {
				switch field.Name {
				case "Assign", "Ellipsis":
					out = append(out, token.Pos(value.Field(i).Int()).IsValid())
				}
				continue
			}
			out = append(out, astValue(value.Field(i)))
		}
		return out
	default:
		return value.Interface()
	}
}
