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
)

func TestHighOrderRecursivePackagePrecedesUnrelatedOverflow(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"a", "z/service"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// 用字节上限占满预算，避免重复构造文件数量边界用例中的 5001 个文件。
	migration := []byte(strings.Repeat("SELECT 1;\n", 200000))
	for i := range 34 {
		if err := os.WriteFile(filepath.Join(root, "a", fmt.Sprintf("%04d.sql", i)), migration, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "z/service/broken.go"), []byte("package service\nfunc ("), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := GateReport{Root: root}
	pol := policy.DefaultPolicy()
	runPostHighOrder(t.Context(), &rep, pol, PostOptions{Packages: []string{"./z/..."}}, nil, analyzer.NewRepoFileClassifier(root, pol.Runtime))
	if rep.Checks["high_order_design"].Status != "degraded" || len(rep.HighOrderGaps) != 1 || rep.HighOrderGaps[0].File != "z/service/broken.go" {
		t.Fatalf("recursive source must reach syntax analysis, got checks %v gaps %v", rep.Checks, rep.HighOrderGaps)
	}
}

func TestHighOrderGapsReachOnlyAffectedPackages(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{
		"z/run.go":        "package z",
		"z/sibling.go":    strings.Repeat(" ", 2<<20+1),
		"z2/unrelated.go": strings.Repeat(" ", 2<<20+1),
	})
	pol := policy.DefaultPolicy()
	clf := analyzer.NewRepoFileClassifier(root, pol.Runtime)
	for _, tc := range []struct {
		name          string
		pkgs, changed []string
		want          string
	}{
		{"sibling", nil, []string{"z/run.go"}, "z/sibling.go"},
		{"recursive", []string{"./z/..."}, nil, "z/sibling.go"},
		{"missing", []string{"./uncovered/..."}, nil, "uncovered"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := GateReport{Root: root}
			runPostHighOrder(t.Context(), &rep, pol, PostOptions{Packages: tc.pkgs}, tc.changed, clf)
			if rep.Checks["high_order_design"].Status != "degraded" || len(rep.HighOrderGaps) != 1 || rep.HighOrderGaps[0].File != tc.want {
				t.Fatalf("want degraded at %q, got checks %v gaps %v", tc.want, rep.Checks, rep.HighOrderGaps)
			}
		})
	}
}

func TestRunPostHighOrderProjectsContainerCgroupOOM(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{
		"Dockerfile": "FROM alpine:latest\nCMD [\"/app\"]\n",
	})
	pol := policy.DefaultPolicy()
	clf := analyzer.NewRepoFileClassifier(root, pol.Runtime)
	rep := GateReport{Root: root, Stage: policy.StagePostFlight}
	runPostHighOrder(t.Context(), &rep, pol, PostOptions{}, []string{"Dockerfile"}, clf)
	for _, iss := range rep.HighOrderIssues {
		if iss.ID == crosslang.SigLinuxContainerCgroupOOM {
			return
		}
	}
	t.Fatalf("expected %s in Post-Flight HighOrderIssues, got %+v", crosslang.SigLinuxContainerCgroupOOM, rep.HighOrderIssues)
}
