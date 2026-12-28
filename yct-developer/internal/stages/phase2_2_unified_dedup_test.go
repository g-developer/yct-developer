package stages

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestMergePostAndDeepAuditFindingsEliminatesCrossTrackDuplicates(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.invalid/deduptest\n\ngo 1.26.0\n")

	var src strings.Builder
	src.WriteString("package domain\n\nimport \"net/http\"\n\ntype FatPort interface {\n\tA()\n\tB()\n\tC()\n\tD()\n\tE()\n\tF()\n}\n\n")
	src.WriteString("func ComplexRoute(kind string, n int) int {\n\t_ = http.StatusOK\n\tswitch kind {\n\tcase \"a\":\n\t\tx := 1\n\t\tn += x\n\tcase \"b\":\n\t\tx := 2\n\t\tn += x\n\tcase \"c\":\n\t\tx := 3\n\t\tn += x\n\tcase \"d\":\n\t\tx := 4\n\t\tn += x\n\tcase \"e\":\n\t\tx := 5\n\t\tn += x\n\t}\n")
	for i := 0; i < 12; i++ {
		src.WriteString("\tif n > 0 {\n\t\tn++\n\t}\n")
	}
	for i := 0; i < 45; i++ {
		src.WriteString("\tn++\n")
	}
	src.WriteString("\treturn n\n}\n")
	write("internal/domain/service.go", src.String())

	postRep, err := RunPostFlight(context.Background(), root, PostOptions{
		AuditAll: true,
		SkipExec: true,
		ReadOnly: true,
	}, nil, nil)
	if err != nil {
		t.Fatalf("RunPostFlight failed: %v", err)
	}
	deepSigs := crosslang.AnalyzeWorkspaceFile(root, "internal/domain/service.go", []byte(src.String()))

	// Verify both tracks fired independently before merge.
	postArch := 0
	for _, iss := range postRep.Issues {
		if iss.CanonicalFamily != "" {
			postArch++
		}
	}
	if postArch < 4 {
		t.Fatalf("expected >=4 canonical Track A architecture issues, got %d: %+v", postArch, postRep.Issues)
	}
	if len(deepSigs) < 4 {
		t.Fatalf("expected >=4 Track B architecture signals, got %d: %+v", len(deepSigs), deepSigs)
	}

	// Merge Track A + Track B: each of the 4 families must appear ONCE (zero double/triple reporting).
	merged := MergePostAndDeepAuditFindings(postRep, deepSigs)
	famCount := make(map[string]int)
	famHit := make(map[string]crosslang.UnifiedFinding)
	for _, u := range merged {
		if u.CanonicalFamily != "" {
			famCount[u.CanonicalFamily]++
			famHit[u.CanonicalFamily] = u
		}
	}
	for _, fam := range []policy.CanonicalRuleFamily{
		policy.FamilyFunctionComplexity,
		policy.FamilyInterfaceISP,
		policy.FamilyStrategyBranch,
		policy.FamilyDependencyBoundary,
	} {
		k := string(fam)
		if famCount[k] != 1 {
			t.Fatalf("family %s expected exactly 1 merged finding, got %d (merged=%+v)", k, famCount[k], merged)
		}
		u := famHit[k]
		if len(u.TrackARules) == 0 || len(u.TrackBSignals) == 0 {
			t.Fatalf("family %s expected both Track A and Track B merged, got %+v", k, u)
		}
	}
	if famHit[string(policy.FamilyDependencyBoundary)].Severity != "block" {
		t.Fatalf("expected Track A block severity preserved for dependency_boundary, got %+v", famHit[string(policy.FamilyDependencyBoundary)])
	}
	if famHit[string(policy.FamilyFunctionComplexity)].Severity != "audit_required" {
		t.Fatalf("expected Track B audit_required severity preserved for function_complexity, got %+v", famHit[string(policy.FamilyFunctionComplexity)])
	}
}
