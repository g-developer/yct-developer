package diff

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/classifier"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

var wireTagKeys = []string{"json", "yaml", "protobuf", "db"}

func extractWireTags(rawTag string) map[string]string {
	rawTag = strings.TrimSpace(rawTag)
	if rawTag == "" {
		return nil
	}
	unquoted, err := strconv.Unquote(rawTag)
	if err != nil {
		unquoted = strings.Trim(rawTag, "`\"")
	}
	st := reflect.StructTag(unquoted)
	var out map[string]string
	for _, k := range wireTagKeys {
		if val, ok := st.Lookup(k); ok && val != "-" {
			if out == nil {
				out = make(map[string]string)
			}
			out[k] = val
		}
	}
	return out
}

func wireTagsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || vb != va {
			return false
		}
	}
	return true
}

func formatWireTags(m map[string]string) string {
	if len(m) == 0 {
		return "<none>"
	}
	parts := make([]string, 0, len(m))
	for _, k := range wireTagKeys {
		if v, ok := m[k]; ok {
			parts = append(parts, k+":"+strconv.Quote(v))
		}
	}
	return strings.Join(parts, " ")
}

type pkgDiffTarget struct {
	absRoot          string
	pkgRelDir        string
	pkgName          string
	publicImportable bool
}

func diffPackageAPI(absRoot, pkgRelDir string, before, after packageAPI) []SignatureBreak {
	pkgName := before.PkgName
	if pkgName == "" {
		pkgName = after.PkgName
	}
	target := pkgDiffTarget{
		absRoot:          absRoot,
		pkgRelDir:        pkgRelDir,
		pkgName:          pkgName,
		publicImportable: IsExternallyImportablePackage(pkgRelDir, pkgName),
	}

	var breaks []SignatureBreak
	if target.publicImportable {
		breaks = appendNonStructBreaks(breaks, before.NonStruct, after.NonStruct)
	}
	for sName, oldStruct := range before.Structs {
		breaks = diffStructContract(target, sName, oldStruct, after.Structs, breaks)
	}
	sort.Slice(breaks, func(i, j int) bool {
		if breaks[i].Symbol != breaks[j].Symbol {
			return breaks[i].Symbol < breaks[j].Symbol
		}
		return breaks[i].Axis < breaks[j].Axis
	})
	return breaks
}

func appendNonStructBreaks(breaks []SignatureBreak, before, after map[string]string) []SignatureBreak {
	for sym, oldSig := range before {
		newSig, exists := after[sym]
		if !exists {
			breaks = append(breaks, SignatureBreak{
				Symbol: sym, Before: oldSig, After: "<removed>",
				Axis: "go_visibility", Severity: policy.SeverityBlock, ReasonCode: "exported_api_break",
			})
			continue
		}
		if newSig != oldSig {
			breaks = append(breaks, SignatureBreak{
				Symbol: sym, Before: oldSig, After: newSig,
				Axis: "go_visibility", Severity: policy.SeverityBlock, ReasonCode: "exported_api_break",
			})
		}
	}
	return breaks
}

func diffStructContract(
	target pkgDiffTarget,
	sName string,
	oldStruct structContract,
	afterStructs map[string]structContract,
	breaks []SignatureBreak,
) []SignatureBreak {
	newStruct, exists := afterStructs[sName]
	if !exists {
		return appendRemovedStructBreak(breaks, target.publicImportable, sName, oldStruct)
	}
	for _, fname := range oldStruct.Order {
		breaks = diffExistingStructField(breaks, target.publicImportable, sName, oldStruct, fname, newStruct)
	}
	if target.publicImportable && oldStruct.Exported {
		breaks = appendAddedStructFieldBreaks(breaks, target, sName, oldStruct, newStruct)
	}
	return breaks
}

func appendRemovedStructBreak(breaks []SignatureBreak, publicImportable bool, sName string, oldStruct structContract) []SignatureBreak {
	if publicImportable && oldStruct.Exported {
		return append(breaks, SignatureBreak{
			Symbol: sName, Before: oldStruct.summary(), After: "<removed>",
			Axis: "go_visibility", Severity: policy.SeverityBlock, ReasonCode: "exported_api_break", WireCompat: oldStruct.hasWireTags(),
		})
	}
	if oldStruct.hasWireTags() {
		return append(breaks, SignatureBreak{
			Symbol: sName, Before: oldStruct.summary(), After: "<removed>",
			Axis: "wire_compat", Severity: policy.SeverityAuditRequired, ReasonCode: "public_wire_compat_mutation", WireCompat: true,
		})
	}
	return breaks
}

func diffExistingStructField(
	breaks []SignatureBreak,
	publicImportable bool,
	sName string,
	oldStruct structContract,
	fname string,
	newStruct structContract,
) []SignatureBreak {
	oldFld := oldStruct.Fields[fname]
	newFld, fieldExists := newStruct.Fields[fname]
	if !fieldExists {
		return appendRemovedStructFieldBreak(breaks, publicImportable, sName, fname, oldStruct, oldFld)
	}
	typeChanged, wireChanged := wireFieldChange(oldFld.Type, newFld.Type, oldFld.WireTags, newFld.WireTags)
	if typeChanged {
		return appendChangedFieldTypeBreak(breaks, publicImportable, sName+"."+fname, oldStruct.Exported, oldFld, newFld)
	}
	if wireChanged {
		return append(breaks, SignatureBreak{
			Symbol: sName + "." + fname, Before: formatWireTags(oldFld.WireTags), After: formatWireTags(newFld.WireTags),
			Axis: "wire_compat", Severity: policy.SeverityAuditRequired, ReasonCode: "public_wire_compat_mutation", WireCompat: true,
		})
	}
	return breaks
}

func appendRemovedStructFieldBreak(
	breaks []SignatureBreak,
	publicImportable bool,
	sName, fname string,
	oldStruct structContract,
	oldFld structFieldSpec,
) []SignatureBreak {
	hadWire := len(oldFld.WireTags) > 0
	if publicImportable && oldStruct.Exported && oldFld.Exported {
		return append(breaks, SignatureBreak{
			Symbol: sName + "." + fname, Before: oldFld.Type + " " + formatWireTags(oldFld.WireTags), After: "<removed>",
			Axis: "go_visibility", Severity: policy.SeverityBlock, ReasonCode: "exported_api_break", WireCompat: hadWire,
		})
	}
	if hadWire {
		return append(breaks, SignatureBreak{
			Symbol: sName + "." + fname, Before: oldFld.Type + " " + formatWireTags(oldFld.WireTags), After: "<removed>",
			Axis: "wire_compat", Severity: policy.SeverityAuditRequired, ReasonCode: "public_wire_compat_mutation", WireCompat: true,
		})
	}
	return breaks
}

func appendChangedFieldTypeBreak(
	breaks []SignatureBreak,
	publicImportable bool,
	sym string,
	structExported bool,
	oldFld, newFld structFieldSpec,
) []SignatureBreak {
	wireImpact := len(oldFld.WireTags) > 0 || len(newFld.WireTags) > 0
	if publicImportable && structExported && oldFld.Exported {
		return append(breaks, SignatureBreak{
			Symbol: sym, Before: oldFld.Type, After: newFld.Type,
			Axis: "go_visibility", Severity: policy.SeverityBlock, ReasonCode: "exported_api_break", WireCompat: wireImpact,
		})
	}
	if wireImpact {
		return append(breaks, SignatureBreak{
			Symbol: sym, Before: oldFld.Type + " (" + formatWireTags(oldFld.WireTags) + ")", After: newFld.Type + " (" + formatWireTags(newFld.WireTags) + ")",
			Axis: "wire_compat", Severity: policy.SeverityAuditRequired, ReasonCode: "public_wire_compat_mutation", WireCompat: true,
		})
	}
	return breaks
}

func appendAddedStructFieldBreaks(
	breaks []SignatureBreak,
	target pkgDiffTarget,
	sName string,
	oldStruct, newStruct structContract,
) []SignatureBreak {
	var added []string
	for _, fname := range newStruct.Order {
		newFld := newStruct.Fields[fname]
		if !newFld.Exported {
			continue
		}
		if _, existed := oldStruct.Fields[fname]; !existed {
			added = append(added, fname+" "+newFld.Type)
		}
	}
	if len(added) == 0 {
		return breaks
	}
	return append(breaks, SignatureBreak{
		Symbol:          sName,
		Before:          oldStruct.summary(),
		After:           "added field(s): " + strings.Join(added, ", "),
		Axis:            "additive_struct_field",
		Severity:        policy.SeverityAdvisory,
		ReasonCode:      "public_struct_field_added",
		ExternalCallers: "uncertain",
		UnkeyedCallers:  findUnkeyedStructLiterals(target.absRoot, target.pkgRelDir, target.pkgName, sName),
	})
}

// findUnkeyedStructLiterals scans in-repo Go files for unkeyed positional composite literals constructing structName.
func findUnkeyedStructLiterals(absRoot, pkgRelDir, pkgName, structName string) []string {
	if absRoot == "" || structName == "" {
		return nil
	}
	clf := classifier.NewRepoFileClassifier(absRoot, policy.RuntimeConfig{})
	var hits []string
	if wErr := filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rErr := filepath.Rel(absRoot, p)
		if rErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && clf.ShouldSkipWalkDir(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".go") {
			hits = append(hits, scanFileUnkeyedLiterals(p, rel, pkgRelDir, pkgName, structName)...)
		}
		return nil
	}); wErr != nil && len(hits) == 0 {
		return nil
	}
	sort.Strings(hits)
	return hits
}

func scanFileUnkeyedLiterals(absPath, rel, pkgRelDir, pkgName, structName string) []string {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, absPath, nil, 0)
	if err != nil {
		return nil
	}
	fileDir := filepath.ToSlash(filepath.Dir(rel))
	samePkg := fileDir == pkgRelDir || (pkgRelDir == "." && fileDir == ".")
	importedAliases := importedPackageAliases(f, samePkg, pkgRelDir, pkgName)
	if !samePkg && len(importedAliases) == 0 {
		return nil
	}
	var hits []string
	ast.Inspect(f, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if isMatchingUnkeyedLiteral(cl, ok, samePkg, structName, importedAliases) {
			hits = append(hits, rel+":"+strconv.Itoa(fset.Position(cl.Pos()).Line))
		}
		return true
	})
	return hits
}

func importedPackageAliases(f *ast.File, samePkg bool, pkgRelDir, pkgName string) map[string]bool {
	if samePkg || pkgName == "" {
		return nil
	}
	aliases := make(map[string]bool, len(f.Imports))
	for _, imp := range f.Imports {
		if alias, ok := resolveImportAlias(imp, pkgRelDir, pkgName); ok {
			aliases[alias] = true
		}
	}
	return aliases
}

func resolveImportAlias(imp *ast.ImportSpec, pkgRelDir, pkgName string) (string, bool) {
	impPath, err := strconv.Unquote(imp.Path.Value)
	if err != nil {
		return "", false
	}
	if impPath != pkgRelDir && !strings.HasSuffix(impPath, "/"+pkgRelDir) && filepath.Base(impPath) != pkgName {
		return "", false
	}
	if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "_" && imp.Name.Name != "." {
		return imp.Name.Name, true
	}
	return pkgName, true
}

func isMatchingUnkeyedLiteral(cl *ast.CompositeLit, ok, samePkg bool, structName string, importedAliases map[string]bool) bool {
	if !ok || len(cl.Elts) == 0 || cl.Type == nil {
		return false
	}
	if _, isKeyed := cl.Elts[0].(*ast.KeyValueExpr); isKeyed {
		return false
	}
	switch t := cl.Type.(type) {
	case *ast.Ident:
		return samePkg && t.Name == structName
	case *ast.SelectorExpr:
		id, isID := t.X.(*ast.Ident)
		return isID && t.Sel.Name == structName && importedAliases[id.Name]
	}
	return false
}
