package eventbus

import (
	"reflect"
	"testing"
)

func TestExtractApplyPatchFilesIgnoresHunkContentDirectives(t *testing.T) {
	unified := "diff --git a/docs/notes.md b/docs/notes.md\n" +
		"index 1111111..2222222 100644\n" +
		"--- a/docs/notes.md\n" +
		"+++ b/docs/notes.md\n" +
		"@@ -1,2 +1,4 @@\n" +
		" existing line\n" +
		"+++ ../notes\n" +
		"+*** Update File: ../escaped.txt\n" +
		" end line\n"
	got := ExtractApplyPatchFiles(unified)
	want := []string{"docs/notes.md"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unified hunk paths: got %v, want %v", got, want)
	}

	codex := "*** Begin Patch\n" +
		"*** Add File: docs/added.md\n" +
		"+first\n" +
		"++++ ../outside.txt\n" +
		"+*** Update File: ../escaped.txt\n" +
		"*** Update File: pkg/app.go\n" +
		"@@ func Update()\n" +
		" context\n" +
		"+++ ../evil.go\n" +
		"*** End Patch\n"
	gotCodex := ExtractApplyPatchFiles(codex)
	wantCodex := []string{"docs/added.md", "pkg/app.go"}
	if !reflect.DeepEqual(gotCodex, wantCodex) {
		t.Fatalf("codex hunk paths: got %v, want %v", gotCodex, wantCodex)
	}
}
