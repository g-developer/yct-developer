package stages

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/yctca"
)

func TestPostLockCycleUsesExactWitnessFiles(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const helper = "package p\nfunc takeB(){ b.Lock() }\n"
	const bridge = "package p\nfunc bridge(){ takeB() }\n"
	for _, tc := range []struct {
		file, before, after string
		want                bool
	}{
		{"helper.go", "package p\nfunc takeB(){}\n", helper, true},
		{"bridge.go", "package p\nfunc bridge(){}\n", bridge, true},
		{"a.go", "package p\n", "package p\nfunc harmless(){}\n", false},
	} {
		t.Run(tc.file, func(t *testing.T) {
			files := map[string]string{
				"go.mod":    "module example.com/locks\n\ngo 1.25\n",
				"data.go":   "package p\nimport \"sync\"\nvar a,b sync.Mutex\nfunc forward(){ a.Lock(); bridge() }\n",
				"b.go":      "package p\nfunc reverse(){ b.Lock(); a.Lock() }\n",
				"bridge.go": bridge, "helper.go": helper,
			}
			files[tc.file] = tc.before
			root := initTempGitRepo(t, files)
			if err := os.WriteFile(filepath.Join(root, tc.file), []byte(tc.after), 0600); err != nil {
				t.Fatal(err)
			}
			rep, err := RunPostFlight(t.Context(), root, PostOptions{SkipExec: true}, &yctca.Client{Runner: stubCARunner{}}, retrieval.NewEngine())
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, issue := range rep.HighOrderIssues {
				if issue.ID == crosslang.SigConcLockOrderInversion {
					found = true
				}
			}
			if found != tc.want {
				t.Fatalf("cycle=%v for %s, checks=%v", found, tc.file, rep.Checks)
			}
		})
	}
}

func TestPostTruncatedPackageLockGraphDegrades(t *testing.T) {
	var src [2]strings.Builder
	for i := range src {
		src[i].WriteString("package p\n")
	}
	for i := range 9 {
		for j := range 9 {
			if i != j {
				fmt.Fprintf(&src[i%2], "func f%d_%d(){ mu%d.Lock(); mu%d.Lock() }\n", i, j, i, j)
			}
		}
	}
	root := initTempGitRepo(t, map[string]string{"p/a.go": src[0].String(), "p/b.go": src[1].String()})
	pol := policy.DefaultPolicy()
	rep := GateReport{Root: root}
	runPostHighOrder(t.Context(), &rep, pol, PostOptions{}, []string{"p/b.go"}, analyzer.NewRepoFileClassifier(root, pol.Runtime))
	if rep.Checks["high_order_design"].Status != "degraded" || len(rep.HighOrderIssues) == 0 || len(rep.HighOrderGaps) == 0 {
		t.Fatalf("want partial findings and gap, got %v", rep.Checks)
	}
}
