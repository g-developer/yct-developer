package arch_test

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"strings"
	"testing"
)

func TestDesignSevereFilesAndClosures(t *testing.T) {
	funcs := func(pattern string, n int) string {
		var s strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&s, pattern+"\n", i)
		}
		return s.String()
	}
	const god = "arch_god_file"
	const closure = "arch_stateful_closure"
	async := `const controller = new AbortController()
 setTimeout(refresh, 200)
 const observer = new MutationObserver(refresh)
 fetch(url, {signal: controller.signal})
 panel.replaceChildren()
 `
	body := strings.Repeat("refresh()\n", 121)
	for _, tc := range []struct {
		name, path, src, id, sym, wantSev string
		want                              int
	}{
		{"large workbench", "workbench.js", funcs("function f%d() {}", 36) + strings.Repeat("// line\n", 1250), god, "", "audit_required", 1},
		{"many arrows", "ui.ts", funcs("export const f%d = () => 1", 36), god, "", "audit_required", 1},
		{"many go", "app.go", "package app\n" + funcs("func f%d() {}", 36), god, "", "audit_required", 1},
		{"large go", "app.go", "package app\n" + strings.Repeat("// line\n", 1200), god, "", "audit_required", 1},
		{"large js", "app.js", strings.Repeat("run()\n", 1201), god, "", "audit_required", 1},
		{"advisory lines go", "app.go", "package app\n" + strings.Repeat("// line\n", 805), god, "", "advisory", 1},
		{"advisory funcs go", "app.go", "package app\n" + funcs("func f%d() {}", 26), god, "", "advisory", 1},
		{"advisory lines ts", "app.ts", strings.Repeat("run()\n", 805), god, "", "advisory", 1},
		{"advisory funcs ts", "app.ts", funcs("export const f%d = () => 1", 26), god, "", "advisory", 1},
		{"boundary", "app.js", funcs("function f%d() {}", 25) + strings.Repeat("// line\n", 775), god, "", "", 0},
		{"boundary go", "app.go", "package app\n" + funcs("func f%d() {}", 25) + strings.Repeat("// line\n", 774), god, "", "", 0},
		{"nested helpers", "app.js", "function outer() {\n" + funcs("function f%d() {}", 36) + "}\n", god, "", "", 0},
		{"comments", "app.ts", "/*\n" + funcs("function f%d() {}", 36) + "*/", god, "", "", 0},
		{"drawer", "workbench.js", "function openFunnelItemsDrawer() {\nconst label='}'\nfunction refresh(){\n" + async + "}\n" + body + "}", closure, "openFunnelItemsDrawer", "audit_required", 1},
		{"arrow drawer", "app.ts", "const drawer = async () => {\n" + body + async + "}", closure, "drawer", "audit_required", 1},
		{"typed drawer", "app.ts", "const drawer = async ({id}: Request): Promise<void> => {\n" + body + async + "}", closure, "drawer", "audit_required", 1},
		{"event callback", "app.js", "panel.addEventListener('show',async () => {\n" + body + async + "})", closure, "", "audit_required", 1},
		{"plain long", "app.js", "function plain() {\n" + body + "// " + strings.ReplaceAll(async, "\n", " ") + "\n}", closure, "", "", 0},
		{"single async", "app.js", "function plain() {\n" + body + "fetch(url)\n}", closure, "", "", 0},
		{"separate scopes", "app.js", "function a(){\n" + body + "fetch(url)\n}\nfunction b(){\npanel.append(child)\nsetTimeout(f,1)\n}", closure, "", "", 0},
		{"ordinary helper", "app.js", "function helper() {\n" + strings.Repeat("refresh()\n", 80) + async + "}", closure, "", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signals := crosslang.AnalyzeFile(tc.path, []byte(tc.src))
			if got := architectureSignalCount(signals, tc.id); got != tc.want {
				t.Fatalf("%s got %d want %d: %+v", tc.id, got, tc.want, signals)
			}
			for _, s := range signals {
				if s.SignalID == tc.id && (s.Severity != tc.wantSev || (tc.sym != "" && s.SectionOrSymbol != tc.sym) || len(crosslang.ProjectHighOrderIssues([]crosslang.HighLevelSignal{s})) != 1) {
					t.Errorf("unanchored, wrong severity (%q != %q), or not projected: %+v", s.Severity, tc.wantSev, s)
				}
			}
		})
	}
}

func TestDesignSessionObservesArchitecture(t *testing.T) {
	files := []crosslang.WorkspaceSourceFile{
		{RelPath: "api/httpserver/query.go", LangKind: "go", Content: []byte("package httpserver\nfunc handle(){db.Query(`SELECT id FROM leads`)}")},
		{RelPath: "api/application/read.go", LangKind: "go", Content: []byte("package application")},
		{RelPath: "app/runner.go", LangKind: "go", Content: []byte("package app\ntype runner struct{a,b,c,d,e,f,g,h,i,j,k,l,m int}")},
		{RelPath: "app/execute.go", LangKind: "go", Content: []byte("package app\nfunc (r *runner) execute(){}")},
	}
	index := crosslang.BuildTableOwnershipIndexFromFiles(files)
	for i, want := range map[int]string{0: "arch_transport_sql", 2: "arch_god_struct"} {
		file := files[i]
		_, _, issues, gaps := crosslang.ObserveHighOrderFile(t.Context(), t.TempDir(), file.RelPath, file.Content, index)
		if len(issues) != 1 || issues[0].ID != want || len(gaps) != 0 {
			t.Errorf("wanted %s in edit-time observations: %+v, gaps %+v", want, issues, gaps)
		}
	}
}

func TestDesignTransportSQLRequiresSibling(t *testing.T) {
	for _, tc := range []struct {
		dir, other, query string
		want              int
	}{
		{"httpserver", "api/application", "WITH page AS MATERIALIZED (SELECT id FROM leads) SELECT * FROM page", 1},
		{"handler", "api/service", "SELECT id FROM leads", 1},
		{"controller", "api/repository", "INSERT INTO leads VALUES (1)", 1},
		{"routes", "api/service", "UPDATE leads SET name='x'", 1},
		{"httpserver", "other/service", "SELECT id FROM leads", 0},
		{"repository", "api/service", "SELECT id FROM leads", 0},
		{"httpserver", "api/application", "Select a date", 0},
		{"httpserver", "api/service", "update your settings", 0},
	} {
		t.Run(tc.dir+" "+tc.query, func(t *testing.T) {
			path := "api/" + tc.dir + "/read.go"
			src := "package " + tc.dir + "\n// SELECT x FROM y\nconst query = `" + tc.query + "`"
			files := []crosslang.WorkspaceSourceFile{{RelPath: path, LangKind: "go", Content: []byte(src)}, {RelPath: tc.other + "/svc.go", LangKind: "go", Content: []byte("package svc")}}
			got, _, _, gaps := crosslang.ObserveHighOrderFile(t.Context(), t.TempDir(), path, []byte(src), crosslang.BuildTableOwnershipIndexFromFiles(files))
			if len(gaps) != 0 {
				t.Fatal(gaps)
			}
			if architectureSignalCount(got, "arch_transport_sql") != tc.want {
				t.Fatalf("want %d: %+v", tc.want, got)
			}
			for _, s := range got {
				if s.SignalID == "arch_transport_sql" && (s.LineStart != 3 || s.File != path || s.SectionOrSymbol != "query") {
					t.Errorf("wrong source: %+v", s)
				}
			}
		})
	}
}

func TestDesignRoutingAndOptions(t *testing.T) {
	for _, tc := range []struct {
		name, src, id string
		want          int
	}{
		{"memos", `func page(scope Scope){
    switch scope.list {case Parent:read();case Legacy:write()}
    switch {case scope.list==Legacy:write();case scope.list==V1 && valid():read()}
   }
   func (s Scope) location(){switch s.list{case Parent:read();case V1:write()}}`, crosslang.SigArchFactoryRegistryGap, 1},
		{"repeated if", `func route(codec string){ if codec=="json"{a()}else if codec=="yaml"{b()}; if codec=="json"{c()}else if codec=="yaml"{d()};if codec=="json"{e()}else if codec=="yaml"{f()} }`, crosslang.SigArchFactoryRegistryGap, 1},
		{"single chain", `func route(codec string){ if codec=="json"{a()}else if codec=="yaml"{b()}else if codec=="xml"{c()} }`, crosslang.SigArchFactoryRegistryGap, 0},
		{"unrelated validators", `func channel(value string)bool{switch value{case "email":return true};return false}
func status(value string)bool{switch value{case "open":return true};return false}
func grade(value string)bool{switch value{case "A":return true};return false}`, crosslang.SigArchFactoryRegistryGap, 0},
		{"unrelated checks", `type facts struct{a,b,c bool};func check(f facts, n int){if f.a && n>1 {a()};if f.b {b()};if f.c {c()}}`, "arch_boolean_options", 0},
		{"option dependency", `type flags struct{scheduled,force,dbOnly,regular bool}
func plan(o flags){if o.scheduled{o.regular=!o.dbOnly}; if o.force{force()}; if o.dbOnly {load()};if o.regular {run()}}`, "arch_boolean_options", 1},
		{"mode switches", `type options struct{regularCatchUp,dbOnly,ForceRevision bool}
   func run(o options){if o.regularCatchUp && !o.dbOnly {runOnce()}; if !o.ForceRevision {wait()} }`, "arch_boolean_options", 1},
		{"boolean params", `func run(fast, cold, urgent bool){ if fast && !cold {start()}; if urgent {runNow()} }`, "arch_boolean_options", 1},
		{"independent data", `type row struct{A,B,C bool};func run(v row){log(v.A,v.B,v.C)}`, "arch_boolean_options", 0},
		{"two options", `func run(a,b bool){if a && b {start()}}`, "arch_boolean_options", 0},
		{"private design", `type catchUpRunner struct{ a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t,u func() }`, "arch_god_struct", 1},
		{"private params", `func run(a,b,c,d,e,f,g int){}`, "arch_excessive_params", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := crosslang.AnalyzeGoFile("cmd/app/flow.go", []byte("package app\n"+tc.src))
			if architectureSignalCount(got, tc.id) != tc.want {
				t.Errorf("%s want %d: %+v", tc.id, tc.want, got)
			}
		})
	}
}
