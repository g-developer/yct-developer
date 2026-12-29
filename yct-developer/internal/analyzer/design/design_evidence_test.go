package design_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func TestDesignBehavioralMetrics(t *testing.T) {
	const fields = "a,b,c,d,e,f,g,h,i,j,k,l int"
	for _, tc := range []struct {
		name, decl, rule string
		want             bool
	}{
		{"catchUpRunner", "type catchUpRunner struct { " + fields + "; m,n,o,p,q,r,s,t,u func() }", policy.RuleGodStructSRP, true},
		{"callback", "type callback struct { " + fields + "; apply func() }", policy.RuleGodStructSRP, true},
		{"inbox", "type inbox struct { " + fields + "; work <-chan int }", policy.RuleGodStructSRP, true},
		{"runner", "type runner struct { " + fields + "; mu sync.Mutex }", policy.RuleGodStructSRP, true},
		{"Runner", "type Runner struct { " + fields + "; x int }; func (*Runner) run() {}", policy.RuleGodStructSRP, true},
		{"private", "type private struct { " + fields + "; x int }; func (*private) run() {}", policy.RuleGodStructSRP, true},
		{"row", "type row struct { a,b,c,d,e,f,g,h,i,j,k,l,m int `db:\"x\"` }; func (row) String() string { return \"\" }", policy.RuleGodStructSRP, false},
		{"payload", "type payload struct { a,b,c,d,e,f,g,h,i,j,k,l,m int `json:\"x\"` }", policy.RuleGodStructSRP, false},
		{"record", "type record struct { " + fields + "; x int }", policy.RuleGodStructSRP, false},
		{"restoreOptions", "type restoreOptions struct { " + fields + "; x int }", policy.RuleGodStructSRP, false},
		{"snapshot", "type snapshot struct { a,b,c,d,e,f,g,h,i,j,k,l,m StoredProvenance `json:\"x\"` }", policy.RuleGodStructSRP, false},
		{"job", "type job struct { " + fields + "; backend *queryStore }", policy.RuleGodStructSRP, true},
		{"run", "func run(ctx context.Context, a,b,c,d,e,f,g int) {}", policy.RuleExcessiveParamsOptions, true},
		{"run", "func run(a,b,c,d,e,f int, ctx context.Context) {}", policy.RuleExcessiveParamsOptions, false},
		{"run", "import stdctx \"context\";func run(ctx stdctx.Context,a,b,c,d,e,f int) {}", policy.RuleExcessiveParamsOptions, false},
		{"Run", "func Run(a,b,c,d,e,f int, ctx context.Context) {}", policy.RuleExcessiveParamsOptions, false},
		{"route", "func route(k int) int { switch k {case 1:return a();case 2:return b();case 3:return c();case 4:return d();case 5:return e()};return 0 }", policy.RuleStrategyBranchSmell, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := analyzer.AnalyzeGoFile(filepath.Join(t.TempDir(), "flow.go"), []byte("package flow\n"+tc.decl), policy.DefaultPolicy().Runtime)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, f := range res.Findings {
				if f.RuleID == tc.rule && f.Symbol == tc.name {
					found = true
					if tc.name == "catchUpRunner" && !strings.Contains(f.Message, "21") {
						t.Errorf("incorrect grouped field count: %+v", f)
					}
				}
			}
			if found != tc.want {
				t.Errorf("%s for %s = %t, want %t: %+v", tc.rule, tc.name, found, tc.want, res.Findings)
			}
		})
	}
}

func TestDesignDeclaredNamesAreNotPatterns(t *testing.T) {
	src := `package app
 type leadDiscoveryStore interface { List() []string }
 type callback func(string)
 type Radar struct{}
 func BuildRadarV3() Radar { return Radar{} }
 var labels = map[string]string{"ready":"yes","waiting":"no"}
 `
	res, err := analyzer.AnalyzeGoFile(filepath.Join(t.TempDir(), "discovery.go"), []byte(src), policy.DefaultPolicy().Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if res.HasFactoryFunc || res.HasStrategyConstruct {
		t.Fatalf("ordinary declarations passed as patterns: factory=%t strategy=%t", res.HasFactoryFunc, res.HasStrategyConstruct)
	}
}
