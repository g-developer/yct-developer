package sql_test

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func ownershipFile(rel, body string) crosslang.WorkspaceSourceFile {
	return crosslang.WorkspaceSourceFile{RelPath: rel, LangKind: "go", Content: []byte("package adapter\n" + body + "\n")}
}

func ownershipSQLSignals(rel string, src []byte, idx *crosslang.TableOwnershipIndex) []crosslang.HighLevelSignal {
	var out []crosslang.HighLevelSignal
	for _, sig := range crosslang.AnalyzeFileWithRelatedFiles(rel, src, nil, idx) {
		if sig.SignalID == crosslang.SigArchCrossLayerCoupling {
			out = append(out, sig)
		}
	}
	return out
}

func TestTableOwnershipDecisions(t *testing.T) {
	for _, verb := range []string{"INSERT INTO", "UPDATE", "DELETE FROM"} {
		t.Run(verb, func(t *testing.T) {
			writer := ownershipFile("internal/alpha/adapter/store.go", "const query = `"+verb+" priv_samplevault.records`\nfunc read(){ _ = `SELECT * FROM priv_samplevault.records FOR UPDATE` }")
			idx := crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{writer})
			if !idx.RepoScoped || !idx.WritersByTable["priv_samplevault.records"]["alpha"] {
				t.Fatalf("missing literal writer: %+v", idx)
			}
			if got := ownershipSQLSignals(writer.RelPath, writer.Content, idx); len(got) != 0 {
				t.Fatalf("single writer/self read: %+v", got)
			}
			if got := ownershipSQLSignals(writer.RelPath, writer.Content, nil); len(got) != 2 {
				t.Fatalf("isolated compatibility: %+v", got)
			}
			idx = crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{writer, ownershipFile("internal/samplevault/model.go", "")})
			got := ownershipSQLSignals(writer.RelPath, writer.Content, idx)
			if len(got) != 1 || got[0].Severity != "advisory" || got[0].Confidence != "medium" || got[0].LineStart != 2 {
				t.Fatalf("schema collision: %+v", got)
			}
			idx = crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{writer, ownershipFile("internal/zeta/store.go", "const q = `UPDATE priv_samplevault.records`"), ownershipFile("internal/beta/store.go", "const q = `DELETE FROM priv_samplevault.records`")})
			got = ownershipSQLSignals(writer.RelPath, writer.Content, idx)
			if len(got) != 2 || got[0].Severity != "audit_required" || got[0].Confidence != "high" || !strings.Contains(got[0].Detail, "beta, zeta") || got[1].Severity != "advisory" {
				t.Fatalf("shared writer/read: %+v", got)
			}
		})
	}
}

func TestTableOwnershipUsesTheSameStaticSQLAsObservation(t *testing.T) {
	writer := ownershipFile("internal/alpha/store.go", `const q = "UPDATE priv_samplevault.re" +
  ("cords SET state=1 " + "WHERE id=1")`)
	other := ownershipFile("internal/beta/store.go", `const q = "INSERT INTO " + ("priv_samplevault." + "records VALUES (1)")`)
	dynamic := ownershipFile("internal/beta/store.go", `func q(part string) string { return "INSERT INTO priv_samplevault.re" + part + "cords VALUES (1)" }`)
	for _, tc := range []struct {
		file crosslang.WorkspaceSourceFile
		want bool
	}{{other, true}, {dynamic, false}} {
		idx := crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{writer, tc.file})
		if writers := idx.WritersByTable["priv_samplevault.records"]; !writers["alpha"] || writers["beta"] != tc.want {
			t.Fatalf("want beta writer=%t, got %v", tc.want, writers)
		}
		got := ownershipSQLSignals(writer.RelPath, writer.Content, idx)
		if !tc.want && len(got) != 0 || tc.want && (len(got) != 1 || got[0].Severity != "audit_required" || got[0].LineStart != 2 || got[0].LineEnd != 3) {
			t.Fatalf("want foreign write=%t with full physical span, got %+v", tc.want, got)
		}
	}
}

func TestTableOwnershipReadAndEvidenceBoundaries(t *testing.T) {
	reader := ownershipFile("internal/alpha/adapter/read.go", "func read(){ _ = `SELECT * FROM priv_samplevault.records FOR UPDATE` }")
	cases := []struct {
		name       string
		files      []crosslang.WorkspaceSourceFile
		incomplete bool
		want       string
	}{
		{"unknown schema", []crosslang.WorkspaceSourceFile{reader}, false, ""},
		{"known module", []crosslang.WorkspaceSourceFile{reader, ownershipFile("internal/samplevault/model.go", "")}, false, "advisory"},
		{"other writer", []crosslang.WorkspaceSourceFile{reader, ownershipFile("internal/beta/store.go", "const q = `UPDATE priv_samplevault.records`")}, false, "advisory"},
		{"partial", []crosslang.WorkspaceSourceFile{reader}, true, "advisory"},
		{"parse error", []crosslang.WorkspaceSourceFile{reader, ownershipFile("internal/beta/broken.go", "func {")}, false, "advisory"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idx := crosslang.BuildTableOwnershipIndexFromFiles(tc.files)
			if tc.incomplete {
				idx.RepoScoped = false
			}
			got := ownershipSQLSignals(reader.RelPath, reader.Content, idx)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected signals: %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Severity != tc.want {
				t.Fatalf("read decision: %+v", got)
			}
		})
	}
	writer := ownershipFile("internal/alpha/store.go", "const q = `UPDATE priv_samplevault.records`")
	idx := crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{reader})
	if got := ownershipSQLSignals(writer.RelPath, writer.Content, idx); len(got) != 0 {
		t.Fatalf("missing writer evidence alone is not foreign ownership: %+v", got)
	}
	idx = crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{ownershipFile("internal/beta/store.go", "const q = `INSERT INTO priv_samplevault.records VALUES (1)`")})
	idx.RepoScoped = false
	if got := ownershipSQLSignals(writer.RelPath, writer.Content, idx); len(got) != 1 || got[0].Severity != "audit_required" || !strings.Contains(got[0].Detail, "beta") {
		t.Fatalf("observed foreign writer remains evidence in a partial inventory: %+v", got)
	}
	// Comments and excluded files cannot establish shared ownership.
	idx = crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{writer,
		ownershipFile("internal/beta/comment.go", "// UPDATE priv_samplevault.records"),
		ownershipFile("internal/beta/store_test.go", "const q = `UPDATE priv_samplevault.records`"),
		ownershipFile("testdata/internal/beta/store.go", "const q = `UPDATE priv_samplevault.records`"),
		ownershipFile("../internal/beta/store.go", "const q = `UPDATE priv_samplevault.records`"),
		ownershipFile("internal/beta/generated.go", "// Code generated by fixture. DO NOT EDIT.\nconst q = `UPDATE priv_samplevault.records`"),
	})
	if len(idx.WritersByTable["priv_samplevault.records"]) != 1 {
		t.Fatalf("invalid ownership evidence: %+v", idx)
	}
}

func TestTableOwnershipGenericRootsAndOutbox(t *testing.T) {
	writer := ownershipFile("internal/samplegw/store.go", "const q = `UPDATE priv_samplevault.sample_tasks`")
	idx := crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{writer, ownershipFile("internal/samplevault/model.go", "")})
	if got := ownershipSQLSignals(writer.RelPath, writer.Content, idx); len(got) != 0 {
		t.Fatalf("common generic root: %+v", got)
	}
	for _, table := range []string{"outbox", "OUTBOX_EVENTS", "outbox_messages", "task_outbox", "task_outbox_events", "task_outbox_messages", "outboxes", "outbox_event", "xoutbox"} {
		f := ownershipFile("internal/alpha/store.go", "const q = `UPDATE priv_samplevault."+table+"`")
		got := ownershipSQLSignals(f.RelPath, f.Content, nil)
		want := 1
		if table == "outbox" || table == "OUTBOX_EVENTS" || table == "outbox_messages" || table == "task_outbox" || table == "task_outbox_events" || table == "task_outbox_messages" {
			want = 0
		}
		if len(got) != want {
			t.Fatalf("table %s: %+v", table, got)
		}
	}
}

func TestTableOwnershipRootBoundaries(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("package adapter\n"+body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("internal/alpha/store.go", "const q = `UPDATE priv_samplevault.records`")
	write("internal/beta/store_test.go", "const q = `DELETE FROM priv_samplevault.records`")
	write("testdata/internal/beta/store.go", "const q = `INSERT INTO priv_samplevault.records`")
	write("internal/beta/comment.go", "// UPDATE priv_samplevault.records")
	write(".yct-dev/internal/beta/store.go", "const q = `UPDATE priv_samplevault.records`")
	if err := os.WriteFile(filepath.Join(outside, "foreign.go"), []byte("package p\nconst q = `UPDATE priv_samplevault.records`"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "foreign.go"), filepath.Join(root, "internal/beta/link.go")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "internal/beta/pipe.go"), 0600); err != nil {
		t.Fatal(err)
	}
	idx := crosslang.BuildTableOwnershipIndexFromRoot(root)
	if !idx.RepoScoped || len(idx.WritersByTable["priv_samplevault.records"]) != 1 {
		t.Fatalf("root index: %+v", idx)
	}
	raw, err := os.ReadFile(filepath.Join(root, "internal/alpha/store.go"))
	if err != nil {
		t.Fatal(err)
	}
	if got := crosslang.AnalyzeWorkspaceFile(root, "internal/alpha/store.go", raw); countSignal(got, crosslang.SigArchCrossLayerCoupling) != 0 {
		t.Fatalf("workspace dispatch: %+v", got)
	}
	write("internal/beta/store.go", "const q = `UPDATE priv_samplevault.records`")
	if got := crosslang.AnalyzeWorkspaceFile(root, "internal/alpha/store.go", raw); countSignal(got, crosslang.SigArchCrossLayerCoupling) != 1 {
		t.Fatalf("workspace shared writer: %+v", got)
	}
}

func TestOwnershipRetainsMethodSitesAndImportBoundaries(t *testing.T) {
	f := ownershipFile("internal/alpha/domain/store.go", "import _ \"database/sql\"\nimport _ \"example.invalid/internal/beta/repository\"\ntype Store struct{}\nfunc (s *Store) Write(){ _ = `UPDATE priv_samplevault.records` }")
	idx := crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{f})
	got := ownershipSQLSignals(f.RelPath, f.Content, idx)
	if len(got) != 2 {
		t.Fatalf("import boundaries suppressed: %+v", got)
	}
	for _, sig := range got {
		if sig.Severity != "audit_required" || sig.Confidence != "high" || !strings.HasPrefix(sig.SectionOrSymbol, "import:") {
			t.Fatalf("import boundary changed: %+v", sig)
		}
	}
	got = ownershipSQLSignals(f.RelPath, f.Content, nil)
	if len(got) != 3 {
		t.Fatalf("isolated method findings: %+v", got)
	}
	for _, sig := range got {
		if strings.Contains(sig.Detail, "directly writes") && sig.SectionOrSymbol != "Store.Write" {
			t.Fatalf("method site lost qualified name: %+v", sig)
		}
	}
}

func TestOwnershipIncompleteAndInvalidRoots(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "single.go")
	if err := os.WriteFile(path, []byte("package p\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"", path, filepath.Join(root, "missing")} {
		if idx := crosslang.BuildTableOwnershipIndexFromRoot(input); idx.RepoScoped {
			t.Fatalf("non-workspace certified: %q %+v", input, idx)
		}
	}
	idx := crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{ownershipFile("cmd/tool/main.go", "const q = `UPDATE priv_samplevault.records`")})
	if !idx.RepoScoped || len(idx.WritersByTable) != 0 {
		t.Fatalf("complete unattributed source changed business coverage: %+v", idx)
	}
}

func TestOwnershipUnattributedSourcesPreserveModuleEvidence(t *testing.T) {
	writer := ownershipFile("internal/alpha/store.go", "const q = `UPDATE priv_samplevault.records`\nfunc read(){ _ = `SELECT * FROM priv_samplevault.records` }")
	for _, rel := range []string{"cmd/tool/main.go", "internal/shared/store.go"} {
		t.Run(rel, func(t *testing.T) {
			files := []crosslang.WorkspaceSourceFile{writer, ownershipFile(rel, "const q = `DELETE FROM priv_samplevault.records`")}
			idx := crosslang.BuildTableOwnershipIndexFromFiles(files)
			if !idx.RepoScoped || len(idx.WritersByTable["priv_samplevault.records"]) != 1 {
				t.Fatalf("unattributed writer changed module evidence: %+v", idx)
			}
			if got := ownershipSQLSignals(writer.RelPath, writer.Content, idx); len(got) != 0 {
				t.Fatalf("single writer/self read: %+v", got)
			}
			files = append(files, ownershipFile("internal/beta/store.go", "const q = `UPDATE priv_samplevault.records`"))
			idx = crosslang.BuildTableOwnershipIndexFromFiles(files)
			got := ownershipSQLSignals(writer.RelPath, writer.Content, idx)
			if len(got) != 2 || got[0].Severity != "audit_required" || got[0].Confidence != "high" || !strings.Contains(got[0].Detail, "beta") {
				t.Fatalf("shared writer hidden: %+v", got)
			}
		})
	}
	idx := crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{writer, ownershipFile("cmd/tool/broken.go", "func {")})
	if idx.RepoScoped {
		t.Fatal("malformed production Go certified completeness")
	}
}

func TestOwnershipExclusiveWriterCollisionMatrix(t *testing.T) {
	for _, tc := range []struct {
		mod, table string
		advisory   bool
	}{
		{"cobaltwavegw", "cobaltwave_tasks", false},
		{"cobaltwavegw", "records", true},
		{"cobaltwave_worker", "records", true},
		{"cobaltwave_service", "records", false},
		{"alpha", "alpha_tasks", false},
		{"alpha", "records", true},
	} {
		t.Run(tc.mod+"/"+tc.table, func(t *testing.T) {
			writer := ownershipFile("internal/"+tc.mod+"/store.go", "const q = `UPDATE priv_cobaltwave_service."+tc.table+"`")
			idx := crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{writer, ownershipFile("internal/cobaltwave_service/model.go", "")})
			got := ownershipSQLSignals(writer.RelPath, writer.Content, idx)
			if !tc.advisory {
				if len(got) != 0 {
					t.Fatalf("same table root: %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Severity != "advisory" || got[0].Confidence != "medium" ||
				!strings.Contains(got[0].Detail, "only observed writing module") ||
				!strings.Contains(got[0].Detail, "physical schema") ||
				!strings.Contains(got[0].Detail, "cobaltwave_service") ||
				strings.Contains(got[0].Detail, "across module boundary") {
				t.Fatalf("exclusive writer collision evidence: %+v", got)
			}
		})
	}
}

func countSignal(signals []crosslang.HighLevelSignal, sigID string) int {
	n := 0
	for _, s := range signals {
		if s.SignalID == sigID {
			n++
		}
	}
	return n
}
