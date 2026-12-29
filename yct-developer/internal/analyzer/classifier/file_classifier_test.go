package classifier_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func initClassifierGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	run("init")
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run("add", ".")
	run("commit", "-m", "initial")
	return dir
}

func TestInternalBuildPackageIsFirstParty(t *testing.T) {
	// RFC §4.1.1: root-anchored build/dist/target skip ONLY when untracked or gitignored;
	// internal/build/*.go and git-tracked build/ci/*.go MUST always classify as first_party_source!
	repo := initClassifierGitRepo(t, map[string]string{
		".gitignore":               "dist/\nbuild/out/\n",
		"internal/build/runner.go": "package build\nfunc Run() error { return nil }\n",
		"build/ci/pipeline.go":     "package ci\nfunc RunCI() error { return nil }\n",
		"pkg/dist/router.go":       "package dist\nfunc Route() {}\n",
	})
	// Untracked build artifact under root build/ and gitignored dist/
	_ = os.MkdirAll(filepath.Join(repo, "build", "out"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "build", "out", "artifact.js"), []byte("console.log(1)\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(repo, "dist"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "dist", "app.js"), []byte("console.log(2)\n"), 0o644)

	clf := analyzer.NewRepoFileClassifier(repo, policy.DefaultPolicy().Runtime)

	for _, rel := range []string{"internal/build/runner.go", "build/ci/pipeline.go", "pkg/dist/router.go"} {
		src, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		cls := clf.ClassifyFile(rel, src)
		if cls.Classification != analyzer.FileClassFirstParty {
			t.Fatalf("expected %s to classify as first_party_source, got %+v", rel, cls)
		}
	}

	// Untracked / gitignored root build artifacts must classify as vendored_or_third_party.
	for _, rel := range []string{"build/out/artifact.js", "dist/app.js"} {
		src, _ := os.ReadFile(filepath.Join(repo, filepath.FromSlash(rel)))
		cls := clf.ClassifyFile(rel, src)
		if cls.Classification != analyzer.FileClassVendored {
			t.Fatalf("expected untracked/ignored %s to classify as vendored_or_third_party, got %+v", rel, cls)
		}
	}

	// Directory walker MUST NOT skip `build` when it contains tracked `build/ci/pipeline.go`,
	// and MUST NEVER skip `internal/build`.
	if clf.ShouldSkipWalkDir("internal/build") {
		t.Fatal("ShouldSkipWalkDir must NEVER skip internal/build")
	}
	if clf.ShouldSkipWalkDir("build") {
		t.Fatal("ShouldSkipWalkDir must NOT skip root build/ when tracked files exist under build/ci/")
	}
	if !clf.ShouldSkipWalkDir("dist") {
		t.Fatal("ShouldSkipWalkDir expected to skip gitignored/untracked root dist/")
	}
}

func TestMinifiedClassifiedBeforeNodeSyntaxCheck(t *testing.T) {
	// NEG-01: minified *.min.js and non-standard-name minified bundle containing `new Function` / `.innerHTML=`
	// and non-standard syntax that would trip Node --check MUST classify as minified_or_bundle BEFORE Node check
	// and yield 0 parse errors and 0 security findings!
	repo := t.TempDir()
	clf := analyzer.NewRepoFileClassifier(repo, policy.DefaultPolicy().Runtime)

	// 1. Standard *.min.js with eval/new Function/innerHTML and ESM syntax that trips `node --check` on .js
	minJS := []byte(`export default (function(e,t){var n=new Function("return this")();e.innerHTML=t;for(var r=0;r<100;r++){n[r]=e[r]}})`)
	minPath := filepath.Join(repo, "web", "static", "chart.min.js")
	_ = os.MkdirAll(filepath.Dir(minPath), 0o755)
	_ = os.WriteFile(minPath, minJS, 0o644)

	clsMin := clf.ClassifyFile("web/static/chart.min.js", minJS)
	if clsMin.Classification != analyzer.FileClassMinified {
		t.Fatalf("expected chart.min.js to classify as minified_or_bundle, got %+v", clsMin)
	}
	faMin, err := analyzer.AnalyzeNonGoFileWithClassification(minPath, minJS, clsMin)
	if err != nil {
		t.Fatalf("minified file must skip Node syntax check and never return parse error, got %v", err)
	}
	if len(faMin.Findings) != 0 {
		t.Fatalf("minified file must emit 0 security findings, got %+v", faMin.Findings)
	}

	// 2. Non-standard filename bundle (`web/static/vendor_runtime.js`) with compact minified lexical signature (>500 chars, mean>160, high punct density, no comments)
	var b strings.Builder
	b.WriteString("export const bundle=(function(a,b,c){")
	for i := 0; i < 25; i++ {
		b.WriteString("var fn" + string(rune('a'+i%26)) + "=new Function('x','return x+1');a.innerHTML=b[c]+(fn" + string(rune('a'+i%26)) + "(c));")
	}
	b.WriteString("return a;});")
	nonStdBundle := []byte(b.String())
	nonStdPath := filepath.Join(repo, "web", "static", "vendor_runtime.js")
	_ = os.WriteFile(nonStdPath, nonStdBundle, 0o644)

	clsBundle := clf.ClassifyFile("web/static/vendor_runtime.js", nonStdBundle)
	if clsBundle.Classification != analyzer.FileClassMinified {
		t.Fatalf("expected non-standard minified bundle to classify as minified_or_bundle, got %+v", clsBundle)
	}
	faBundle, err := analyzer.AnalyzeNonGoFileWithClassification(nonStdPath, nonStdBundle, clsBundle)
	if err != nil || len(faBundle.Findings) != 0 {
		t.Fatalf("expected 0 errors & 0 findings for non-standard bundle, err=%v findings=%+v", err, faBundle.Findings)
	}
}

func TestLongDataLineTsNotMinified(t *testing.T) {
	// NEG-07 paired contrast:
	// 1. First-party TypeScript file containing a long inline SVG / base64 data URI (>800 chars)
	//    MUST NOT be misclassified as minified_or_bundle (stays first_party_source).
	// 2. testdata/fixtures/mock_auth.js classifies as test_or_fixture (0 prod secret findings).
	// 3. Broken first-party JS syntax MUST still be caught as parse error.
	repo := t.TempDir()
	clf := analyzer.NewRepoFileClassifier(repo, policy.DefaultPolicy().Runtime)

	longSVG := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><path d="` + strings.Repeat("M10 10 H 90 V 90 H 10 Z ", 40) + `"/></svg>`
	longB64 := "data:image/png;base64," + strings.Repeat("iVBORw0KGgoAAAANSUhEUgAA", 35)
	tsSrc := []byte("export const LOGO_SVG = '" + longSVG + "';\nexport const ICON_DATA = \"" + longB64 + "\";\nexport function renderIcon(el: HTMLElement) {\n  el.textContent = LOGO_SVG.slice(0, 16);\n}\n")

	clsTS := clf.ClassifyFile("web/src/icons.ts", tsSrc)
	if clsTS.Classification != analyzer.FileClassFirstParty {
		t.Fatalf("long inline SVG/base64 .ts must remain first_party_source, got %+v", clsTS)
	}

	// Single-line data-only TS module (even without comments and mean line > 160) must STILL remain first_party_source!
	singleLineDataTS := []byte("export const INLINE_SVG = '" + longSVG + "';\n")
	clsSingle := clf.ClassifyFile("web/src/inline_logo.ts", singleLineDataTS)
	if clsSingle.Classification != analyzer.FileClassFirstParty {
		t.Fatalf("single-line inline SVG .ts must NOT be misclassified as minified_or_bundle, got %+v", clsSingle)
	}

	// testdata/fixtures/mock_auth.js -> test_or_fixture -> skips prod secret findings
	fixtureJS := []byte("export const mockSecret = 'sk_test_fake_1234567890abcdef';\nconst fallback = 'mock-dev-secret-value';\n")
	clsFix := clf.ClassifyFile("testdata/fixtures/mock_auth.js", fixtureJS)
	if clsFix.Classification != analyzer.FileClassTestFixture {
		t.Fatalf("expected testdata/fixtures/mock_auth.js -> test_or_fixture, got %+v", clsFix)
	}
	faFix, err := analyzer.AnalyzeNonGoFileWithClassification(filepath.Join(repo, "testdata/fixtures/mock_auth.js"), fixtureJS, clsFix)
	if err != nil {
		t.Fatalf("valid fixture JS should parse cleanly, got %v", err)
	}
	if len(faFix.Findings) != 0 {
		t.Fatalf("expected 0 prod findings on test_or_fixture JS, got %+v", faFix.Findings)
	}

	// Broken first-party JS syntax MUST still fail syntax check!
	brokenJS := []byte("function broken(a, b {\n  return a + ;\n}\n")
	brokenPath := filepath.Join(repo, "web", "src", "broken.js")
	_ = os.MkdirAll(filepath.Dir(brokenPath), 0o755)
	_ = os.WriteFile(brokenPath, brokenJS, 0o644)
	clsBroken := clf.ClassifyFile("web/src/broken.js", brokenJS)
	if clsBroken.Classification != analyzer.FileClassFirstParty {
		t.Fatalf("expected broken.js to be first_party_source, got %+v", clsBroken)
	}
	if _, err := analyzer.AnalyzeNonGoFileWithClassification(brokenPath, brokenJS, clsBroken); err == nil {
		t.Fatalf("expected broken first-party JS syntax to be rejected with parse error")
	}
}

func TestClassifierVendoredMarkersAndAntiBypass(t *testing.T) {
	repo := initClassifierGitRepo(t, map[string]string{
		".gitattributes":                  "third_party/** linguist-vendored\n*.pb.go linguist-generated\n",
		"vendor/modules.txt":              "# github.com/foo/bar v1.0.0\n",
		"vendor/foo/lib.go":               "package foo\nfunc Lib() {}\n",
		"node_modules/pkg/package.json":   `{"name":"pkg"}`,
		"node_modules/pkg/index.js":       "module.exports = {};\n",
		"third_party/ext/util.go":         "package ext\nfunc Util() {}\n",
		"pkg/sub/vendor/not_root.go":      "package vendor\nfunc Mine() {}\n",
		"api/v1/order.pb.go":              "// Code generated by protoc-gen-go. DO NOT EDIT.\npackage v1\n",
		"internal/service/handwritten.go": "package service\nfunc Run() {}\n",
	})
	clf := analyzer.NewRepoFileClassifier(repo, policy.DefaultPolicy().Runtime)

	// Root-anchored vendored with marker evidence
	for _, rel := range []string{"vendor/foo/lib.go", "node_modules/pkg/index.js", "third_party/ext/util.go"} {
		cls := clf.ClassifyFile(rel, []byte("package x\n"))
		if cls.Classification != analyzer.FileClassVendored {
			t.Fatalf("expected %s -> vendored_or_third_party, got %+v", rel, cls)
		}
	}
	// Non-root `pkg/sub/vendor/not_root.go` MUST NOT be treated as vendored!
	clsSub := clf.ClassifyFile("pkg/sub/vendor/not_root.go", []byte("package vendor\nfunc Mine() {}\n"))
	if clsSub.Classification != analyzer.FileClassFirstParty {
		t.Fatalf("non-root pkg/sub/vendor/ must remain first_party_source, got %+v", clsSub)
	}

	// Modifying existing vendored file -> provenance=third_party_patched
	patched := clf.ClassifyDiffFile("vendor/foo/lib.go", []byte("package foo\nfunc Lib() { _ = 1 }\n"), []byte("package foo\nfunc Lib() {}\n"), true)
	if !patched.ThirdPartyPatched || patched.Provenance != analyzer.ProvenanceThirdPartyPatched {
		t.Fatalf("expected modified vendored file to carry third_party_patched provenance, got %+v", patched)
	}

	// Diff-introduced generated header -> GeneratedHeaderIntroduced=true
	baseHand := []byte("package service\nfunc Run() {}\n")
	forgedGen := []byte("// Code generated by hand. DO NOT EDIT.\npackage service\nfunc Run() {}\n")
	genDiff := clf.ClassifyDiffFile("internal/service/handwritten.go", forgedGen, baseHand, true)
	if genDiff.Classification != analyzer.FileClassGenerated || !genDiff.GeneratedHeaderIntroduced {
		t.Fatalf("expected diff-introduced generated header flag, got %+v", genDiff)
	}

	// Pre-existing generated header edited -> GeneratedHeaderIntroduced=false
	preGenBase := []byte("// Code generated by sqlc. DO NOT EDIT.\npackage db\nfunc A() {}\n")
	preGenCurr := []byte("// Code generated by sqlc. DO NOT EDIT.\npackage db\nfunc A() {}\nfunc B() {}\n")
	genPre := clf.ClassifyDiffFile("internal/db/queries.sql.go", preGenCurr, preGenBase, true)
	if genPre.Classification != analyzer.FileClassGenerated || genPre.GeneratedHeaderIntroduced {
		t.Fatalf("expected pre-existing generated header NOT to set GeneratedHeaderIntroduced, got %+v", genPre)
	}

	// Diff-introduced inline waiver (`// yct:allow` and `// yct-dev:allow`)
	waiverCurr := []byte("package service\n// yct:allow http_client_no_timeout reason=legacy-endpoint\nfunc Run() {}\n")
	waiverDiff := clf.ClassifyDiffFile("internal/service/handwritten.go", waiverCurr, baseHand, true)
	if !waiverDiff.WaiverIntroduced || len(waiverDiff.WaiverRules) != 1 || waiverDiff.WaiverRules[0] != "http_client_no_timeout" {
		t.Fatalf("expected diff-introduced waiver detected, got %+v", waiverDiff)
	}

	// Unmarked third_party/ without .gitattributes or policy.yaml registration MUST remain first_party_source!
	unmarkedRepo := t.TempDir()
	unmarkedClf := analyzer.NewRepoFileClassifier(unmarkedRepo, policy.DefaultPolicy().Runtime)
	if cls := unmarkedClf.ClassifyFile("third_party/foo.go", []byte("package foo\n")); cls.Classification != analyzer.FileClassFirstParty {
		t.Fatalf("unregistered third_party/ without .gitattributes or policy must stay first_party_source, got %+v", cls)
	}
	// When registered via policy.Runtime.ThirdPartyDirs, it becomes vendored_or_third_party.
	rt := policy.DefaultPolicy().Runtime
	rt.ThirdPartyDirs = []string{"third_party"}
	regClf := analyzer.NewRepoFileClassifier(unmarkedRepo, rt)
	if cls := regClf.ClassifyFile("third_party/foo.go", []byte("package foo\n")); cls.Classification != analyzer.FileClassVendored {
		t.Fatalf("policy-registered third_party/ expected vendored_or_third_party, got %+v", cls)
	}
}

func TestDeclarativeGuardKeysAndDomainVocabConsumers(t *testing.T) {
	// Verify runtime.guard_keys and runtime.domain_vocab have real consumers in go_types_semantic.go.
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "internal", "billing")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	src := `package billing

import "encoding/json"

type database interface {
	Exec(string) error
}

type Service struct{ db database }

func (s *Service) CustomFlowAlpha(raw []byte) error {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	_ = s.db.Exec("INSERT INTO custom_audit_tokens VALUES (1)")
	_ = s.db.Exec("UPDATE accounts SET balance = 1")
	return nil
}

func (s *Service) CustomFlowBeta() error {
	_ = s.db.Exec("UPDATE accounts SET balance = 2")
	return nil
}
`
	filePath := filepath.Join(pkgDir, "service.go")
	if err := os.WriteFile(filePath, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	// With default runtime config: "CustomFlowAlpha" doesn't match default domain_vocab and "custom_audit_tokens" doesn't match default guard_keys.
	defRT := policy.DefaultPolicy().Runtime
	faDef, err := analyzer.AnalyzeGoFileInRepo(tmp, filePath, []byte(src), defRT)
	if err != nil {
		t.Fatal(err)
	}
	pkgDef, err := analyzer.AnalyzeGoPackageSemantics(context.Background(), pkgDir, defRT)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range append(faDef.Findings, pkgDef...) {
		if f.RuleID == policy.RuleIdempotencyFallthrough || f.RuleID == policy.RuleSiblingInvariantMismatch {
			t.Fatalf("did not expect custom domain/guard findings under default config, got %+v", f)
		}
	}

	// Inject custom domain_vocab & guard_keys declaratively via policy.RuntimeConfig -> both rules fire!
	customRT := policy.DefaultPolicy().Runtime
	customRT.DomainVocab = []string{"customflow"}
	customRT.GuardKeys = []string{"custom_audit_tokens"}
	faCustom, err := analyzer.AnalyzeGoFileInRepo(tmp, filePath, []byte(src), customRT)
	if err != nil {
		t.Fatal(err)
	}
	pkgCustom, err := analyzer.AnalyzeGoPackageSemantics(context.Background(), pkgDir, customRT)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range append(faCustom.Findings, pkgCustom...) {
		got[f.RuleID] = true
	}
	if !got[policy.RuleIdempotencyFallthrough] {
		t.Fatalf("expected declarative domain_vocab consumer to trigger idempotency_unmarshal_fallthrough, got %+v", faCustom.Findings)
	}
	if !got[policy.RuleSiblingInvariantMismatch] {
		t.Fatalf("expected declarative guard_keys consumer to trigger sibling_invariant_mismatch, got %+v", pkgCustom)
	}
}
