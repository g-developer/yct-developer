package post

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func normalizeResolutionTestPkg(raw string) string {
	p := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(raw)), "./")
	if strings.HasSuffix(p, ".go") {
		p = filepath.ToSlash(filepath.Dir(p))
	}
	return p
}

func lookupPackageQualifiedTestOutcome(observedPkgTests map[string]string, wantPkg, wantTest string) (string, bool) {
	if out, ok := observedPkgTests[wantPkg+"#"+wantTest]; ok {
		return out, true
	}
	agg := ""
	matched := false
	for k, v := range observedPkgTests {
		kHash := strings.IndexByte(k, '#')
		if kHash < 0 || k[kHash+1:] != wantTest {
			continue
		}
		pkg := k[:kHash]
		if pkg == wantPkg || strings.HasSuffix(pkg, "/"+wantPkg) || strings.HasSuffix(wantPkg, "/"+pkg) {
			agg = worseOutcomeStr(agg, v)
			matched = true
		}
	}
	return agg, matched
}

func lookupRequiredTestOutcome(observedTests, observedPkgTests map[string]string, reqTest string) (string, bool) {
	reqTest = strings.TrimSpace(reqTest)
	if reqTest == "" {
		return "", false
	}
	if hash := strings.IndexByte(reqTest, '#'); hash >= 0 {
		wantPkg := normalizeResolutionTestPkg(reqTest[:hash])
		wantTest := strings.TrimSpace(reqTest[hash+1:])
		if wantPkg == "" || wantTest == "" {
			return "", false
		}
		return lookupPackageQualifiedTestOutcome(observedPkgTests, wantPkg, wantTest)
	}
	out, ok := observedTests[reqTest]
	return out, ok
}

func isGoResolutionTestName(reqTest string) bool {
	name := strings.TrimSpace(reqTest)
	if hash := strings.IndexByte(name, '#'); hash >= 0 {
		name = strings.TrimSpace(name[hash+1:])
	}
	return strings.HasPrefix(name, "Test")
}

func verifySingleRequiredTestOutcome(rep *contracts.GateReport, pol policy.Policy, reqTest string, ranGoTest bool, observedTests, observedPkgTests map[string]string) bool {
	outcome, ok := lookupRequiredTestOutcome(observedTests, observedPkgTests, reqTest)
	var msg string
	switch {
	case !ranGoTest || !ok:
		msg = fmt.Sprintf("required regression test %q was not executed in go_test run", reqTest)
	case outcome == "skip":
		msg = fmt.Sprintf("required regression test %q called t.Skip() instead of passing real verification", reqTest)
	case outcome != "pass":
		msg = fmt.Sprintf("required regression test %q did not pass in go_test run (outcome=%s)", reqTest, outcome)
	default:
		return false
	}
	contracts.AppendIssue(rep, pol, contracts.Issue{
		RuleID: policy.RulePlanVsCodeDrift, Stage: policy.StagePostFlight,
		Severity: policy.SeverityBlock, SeverityMode: contracts.SeverityForceBlock,
		Symbol: reqTest, Message: msg,
	})
	return true
}

func VerifyRequiredResolutionTestsPassed(
	rep *contracts.GateReport,
	pol policy.Policy,
	requiredTests []string,
	ranGoTest bool,
	observedTests, observedPkgTests map[string]string,
) bool {
	failed := false
	for _, reqTest := range requiredTests {
		if isGoResolutionTestName(reqTest) && verifySingleRequiredTestOutcome(rep, pol, reqTest, ranGoTest, observedTests, observedPkgTests) {
			failed = true
		}
	}
	return failed
}

func isStubTestBody(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Body == nil || len(fn.Body.List) == 0 {
		return true
	}
	hasSubstantiveStmt := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if hasSubstantiveStmt || n == nil {
			return false
		}
		switch s := n.(type) {
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.GoStmt, *ast.DeferStmt:
			hasSubstantiveStmt = true
			return false
		case *ast.CallExpr:
			if sel, ok := s.Fun.(*ast.SelectorExpr); ok {
				switch sel.Sel.Name {
				case "Log", "Logf", "Helper", "Parallel":
					return true
				}
			}
			hasSubstantiveStmt = true
			return false
		}
		return true
	})
	return !hasSubstantiveStmt
}

type resolutionTestIndex struct {
	root              string
	foundTestFuncs    map[string]bool
	foundPkgTestFuncs map[string]bool
	stubTestFuncs     map[string]bool
	stubPkgTestFuncs  map[string]bool
	checkedDirs       map[string]bool
	foundPkgByName    map[string][]string
}

func (idx *resolutionTestIndex) scanTestFile(fullPath, relDir string) {
	pf, err := parser.ParseFile(token.NewFileSet(), fullPath, nil, 0)
	if err != nil {
		return
	}
	for _, decl := range pf.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name == nil {
			continue
		}
		name := fn.Name.Name
		idx.foundTestFuncs[name] = true
		idx.foundPkgTestFuncs[relDir+"#"+name] = true
		if strings.HasPrefix(name, "Test") && isStubTestBody(fn) {
			idx.stubTestFuncs[name] = true
			idx.stubPkgTestFuncs[relDir+"#"+name] = true
		}
	}
}

func (idx *resolutionTestIndex) scanDir(dir string) {
	if idx.checkedDirs[dir] {
		return
	}
	idx.checkedDirs[dir] = true
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	relDir := "."
	if r, rErr := filepath.Rel(idx.root, dir); rErr == nil {
		relDir = strings.TrimPrefix(filepath.ToSlash(filepath.Clean(r)), "./")
	}
	for _, ent := range entries {
		if !ent.IsDir() && strings.HasSuffix(ent.Name(), "_test.go") {
			idx.scanTestFile(filepath.Join(dir, ent.Name()), relDir)
		}
	}
}

func (idx *resolutionTestIndex) rebuildPkgByName() {
	idx.foundPkgByName = make(map[string][]string, len(idx.foundPkgTestFuncs))
	for k := range idx.foundPkgTestFuncs {
		if kHash := strings.IndexByte(k, '#'); kHash >= 0 {
			fn := k[kHash+1:]
			idx.foundPkgByName[fn] = append(idx.foundPkgByName[fn], k[:kHash])
		}
	}
}

func (idx *resolutionTestIndex) verifySingleWantTest(rep *contracts.GateReport, pol policy.Policy, want string) {
	emitDrift := func(msg string) {
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID: policy.RulePlanVsCodeDrift, Stage: policy.StagePostFlight,
			Severity: policy.SeverityBlock, SeverityMode: contracts.SeverityForceBlock, Symbol: want, Message: msg,
		})
	}
	if hash := strings.IndexByte(want, '#'); hash >= 0 {
		wantPkg := normalizeResolutionTestPkg(want[:hash])
		baseTest := strings.SplitN(strings.TrimSpace(want[hash+1:]), "/", 2)[0]
		if wantPkg != "" && contracts.DirExists(idx.root, wantPkg) {
			idx.scanDir(filepath.Join(idx.root, wantPkg))
			idx.rebuildPkgByName()
		}
		if !matchesWantTestPkg(idx.foundPkgByName[baseTest], wantPkg) {
			emitDrift("Pre-Flight rule_resolution declared regression test \"" + want + "\", which was not found in package " + wantPkg + " *_test.go files")
			return
		}
		for pkgKey := range idx.stubPkgTestFuncs {
			if kHash := strings.IndexByte(pkgKey, '#'); kHash >= 0 && pkgKey[kHash+1:] == baseTest && matchesWantTestPkg([]string{pkgKey[:kHash]}, wantPkg) {
				emitDrift("Pre-Flight rule_resolution declared regression test \"" + want + "\" is an empty or log-only stub without real verification")
				return
			}
		}
		return
	}
	baseTest := strings.SplitN(want, "/", 2)[0]
	if !idx.foundTestFuncs[baseTest] {
		emitDrift("Pre-Flight rule_resolution declared regression test \"" + want + "\", which was not found in modified package *_test.go files")
	} else if idx.stubTestFuncs[baseTest] {
		emitDrift("Pre-Flight rule_resolution declared regression test \"" + want + "\" is an empty or log-only stub without real verification")
	}
}

func collectWantResolutionTests(resolutions []contracts.RuleResolution) []string {
	var want []string
	for _, rr := range resolutions {
		if t := strings.TrimSpace(rr.TestName); t != "" {
			want = append(want, t)
		}
	}
	return want
}

func checkResolutionTestsInChangedFiles(rep *contracts.GateReport, pol policy.Policy, root string, plan contracts.PlanInput, changedGo []string) {
	wantTests := collectWantResolutionTests(plan.RuleResolutions)
	if len(wantTests) == 0 {
		return
	}
	idx := &resolutionTestIndex{
		root:              root,
		foundTestFuncs:    make(map[string]bool),
		foundPkgTestFuncs: make(map[string]bool),
		stubTestFuncs:     make(map[string]bool),
		stubPkgTestFuncs:  make(map[string]bool),
		checkedDirs:       make(map[string]bool),
	}
	for _, gf := range changedGo {
		idx.scanDir(filepath.Join(root, filepath.Dir(gf)))
	}
	if rep.AffectedTests != nil {
		for _, tf := range rep.AffectedTests.AffectedTests {
			if strings.HasSuffix(tf, "_test.go") {
				idx.scanDir(filepath.Join(root, filepath.Dir(tf)))
			}
		}
	}
	for _, extraRel := range []string{"tests", "tests/e2e"} {
		if contracts.DirExists(root, extraRel) {
			idx.scanDir(filepath.Join(root, extraRel))
		}
	}
	idx.rebuildPkgByName()
	for _, want := range wantTests {
		idx.verifySingleWantTest(rep, pol, want)
	}
}
