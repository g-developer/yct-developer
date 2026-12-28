package archgraph

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestGoConditionalIOAndPort(t *testing.T) {
	root := os.Getenv("YCT_GO_ARCH_CANARY")
	if root == "" {
		root = t.TempDir()
		for path, content := range map[string]string{
			"go.mod":            "module example.org/phase3check\n\ngo 1.26.0\n",
			"flow/approve.go":   "package flow\n\nimport \"example.org/phase3check/journal\"\n\nfunc Approve(score int, path string) error {\n if score >= 10 {\n return journal.Record(path)\n }; return nil\n}\n",
			"journal/record.go": "package journal\n\nimport \"os\"\n\nfunc Record(path string) error {\n return os.WriteFile(path, nil, 0600)\n}\ntype FileStore struct{}\nfunc (FileStore) Record(path string) error { return Record(path) }\n",
			"ports/approve.go":  "package ports\ntype Store interface { Record(string) error }\nfunc Approve(score int, path string, store Store) error {\n if score >= 10 { return store.Record(path) }; return nil\n}\n",
			"main.go":           "package main\nimport (\"example.org/phase3check/ports\"; \"example.org/phase3check/journal\")\nfunc main() { _ = ports.Approve(0, \"unused\", journal.FileStore{}) }\n",
		} {
			full := filepath.Join(root, path)
			if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	loads := analyzer.NewGoLoads(context.Background())
	ws := loads.Workspace(root)
	facts := archfacts.GoWorkspace(root, ws, policy.DefaultPolicy().Runtime)
	if len(facts.Unknown) > 0 {
		t.Fatal(facts.Unknown)
	}
	paths := ConditionalIO(facts)
	if len(paths) != 1 || paths[0].Entry.ID != "example.org/phase3check/flow.Approve" {
		t.Fatalf("wanted one direct conditional I/O path, got %+v", paths)
	}
	edges := paths[0].Edges
	if len(edges) != 2 || edges[0].At.File != "flow/approve.go" || edges[0].At.Line != 7 ||
		edges[1].At.File != "journal/record.go" || edges[1].At.Line != 6 || edges[1].To != "os.WriteFile" {
		t.Fatalf("two-hop witness incorrect: %+v", edges)
	}
	if len(facts.Bindings) != 1 {
		t.Fatalf("wanted one assembled port, got %+v", facts.Bindings)
	}
	binding := facts.Bindings[0]
	if binding.Dispatch.From != "example.org/phase3check/ports.Approve" ||
		binding.Assembly.At.File != "main.go" || !strings.HasSuffix(binding.Adapter, "journal.FileStore).Record") {
		t.Fatalf("incorrect port binding: %+v", binding)
	}
	if loads.Workspace(root) != ws {
		t.Fatal("typed view was reloaded")
	}

	link := filepath.Join(t.TempDir(), "linked-repo")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	if loads.Workspace(link) != ws {
		t.Fatal("symlink selected a different typed view")
	}
	linked := archfacts.GoWorkspace(link, ws, policy.DefaultPolicy().Runtime)
	linkedPaths := ConditionalIO(linked)
	if len(linked.Unknown) != 0 || len(linkedPaths) != 1 ||
		linkedPaths[0].Entry != paths[0].Entry || len(linkedPaths[0].Edges) != len(edges) ||
		linkedPaths[0].Edges[0].At != edges[0].At || linkedPaths[0].Edges[1].At != edges[1].At ||
		len(linked.Bindings) != 1 || linked.Bindings[0].Implementation != binding.Implementation {
		t.Fatalf("symlink lost first-party sources or relative anchors: paths=%+v bindings=%+v unknown=%v", linkedPaths, linked.Bindings, linked.Unknown)
	}
}
