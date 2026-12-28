package deepaudit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLockBudgetCannotProveAuditClosure(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	root := t.TempDir()
	write := func(name, text string) string {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	opts := Options{RepoRoot: root, SkipExternal: true, ResolutionsPath: write("resolutions.json", "[]"),
		SnapshotPath: write("snapshot.json", `{"schema_version":"2.1","generation_id":"lock-budget"}`)}
	write("a.go", "package p\n")
	before, err := Run(t.Context(), opts)
	if err != nil || before.Closure == nil || !before.Closure.Passed {
		t.Fatalf("clean audit: %v %+v", err, before.Closure)
	}
	for _, part := range []int{0, 1} {
		var src strings.Builder
		src.WriteString("package p\n")
		for i := part; i < 9; i += 2 {
			for j := range 9 {
				if i != j {
					fmt.Fprintf(&src, "func f%d_%d(){ mu%d.Lock(); mu%d.Lock() }\n", i, j, i, j)
				}
			}
		}
		write([]string{"a.go", "b.go"}[part], src.String())
	}
	after, err := Run(t.Context(), opts)
	if err != nil || len(after.HighOrderGaps) == 0 || after.Closure == nil || after.Closure.Passed {
		t.Fatalf("truncated audit: %v %+v", err, after.Closure)
	}
}
