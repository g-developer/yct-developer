package stages

import (
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
)

func TestHighOrderTouchedGoFuncExpansionAndDeepMode(t *testing.T) {
	src := `package svc

func ProcessBatch() {
	line4 := 1
	_ = line4
	// touched hunk only modifies lines below
	doWork()
}

func UntouchedHelper() {
	other := 2
	_ = other
}
`
	files := []crosslang.WorkspaceSourceFile{{
		RelPath:  "internal/svc/worker.go",
		LangKind: "go",
		Content:  []byte(src),
	}}
	diffLines := map[string]map[int]bool{
		"internal/svc/worker.go": {7: true},
	}
	issues := []crosslang.HighOrderIssue{
		{ID: crosslang.SigConcIOUnderLock, File: "internal/svc/worker.go", Line: 4, Severity: "block", Detail: "lock acquired above touched call"},
		{ID: crosslang.SigConcIOUnderLock, File: "internal/svc/worker.go", Line: 11, Severity: "block", Detail: "unrelated function issue"},
	}

	gotNormal := filterPostHighOrderIssuesByDiffWithScope(issues, false, false, files, nil, diffLines)
	if len(gotNormal) != 1 || gotNormal[0].Line != 4 {
		t.Fatalf("normal touched-func mode: got %+v, want only line 4", gotNormal)
	}

	gotDeep := filterPostHighOrderIssuesByDiffWithScope(issues, false, true, files, nil, diffLines)
	if len(gotDeep) != 2 {
		t.Fatalf("deep whole-file mode: got %+v, want both line 4 and line 11", gotDeep)
	}
}

func TestProjectDeepHighOrderAdmitsMediumSignals(t *testing.T) {
	sigs := []crosslang.HighLevelSignal{{
		SignalID:   crosslang.SigPipeWatermarkRollback,
		File:       "internal/pipe/run.go",
		LineStart:  12,
		LineEnd:    12,
		Confidence: "medium",
		Severity:   "audit_required",
		Detail:     "medium confidence watermark signal",
	}}
	if got := crosslang.ProjectPostHighOrderIssues(sigs); len(got) != 0 {
		t.Fatalf("expected standard Post projection to skip medium signal, got %+v", got)
	}
	gotDeep := crosslang.ProjectDeepHighOrderIssues(sigs)
	if len(gotDeep) != 1 || gotDeep[0].ID != crosslang.SigPipeWatermarkRollback {
		t.Fatalf("expected Deep projection to admit medium signal, got %+v", gotDeep)
	}
}

func TestApplyPatchIgnoresHunkContentPlusHeader(t *testing.T) {
	patch := "diff --git a/docs/notes.md b/docs/notes.md\n" +
		"--- a/docs/notes.md\n" +
		"+++ b/docs/notes.md\n" +
		"@@ -1,2 +1,3 @@\n" +
		" keep\n" +
		"+++ ../notes\n" +
		" tail\n"
	read := func(string) ([]byte, error) {
		return []byte("keep\ntail\n"), nil
	}
	muts, ok := applyCodexOrUnifiedMultiPatchWithReader("/repo", "", patch, read, true)
	if !ok || len(muts) != 1 || muts[0].Error != "" || muts[0].TargetFile != "docs/notes.md" {
		t.Fatalf("unexpected patch mutations: ok=%v muts=%+v", ok, muts)
	}
	if !strings.Contains(string(muts[0].Content), "++ ../notes\n") {
		t.Fatalf("expected added hunk text preserved, got:\n%s", string(muts[0].Content))
	}
}
