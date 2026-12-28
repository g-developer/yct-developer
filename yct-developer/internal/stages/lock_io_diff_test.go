package stages

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/yctca"
)

func TestLockIODiffAttribution(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const helper = `package store
import "os"
func (s *Store) notify() {
	_, _ = os.ReadFile("old")
}
`
	for _, tc := range []struct {
		name, calls, change string
		wantLine            int
	}{
		{"second helper", "s.readConfig()\n s.notify()", "replace", 8},
		{"second IO", "s.notify()", "add", 7},
		{"same name different receiver", "s.load()", "load", 7},
		{"other receiver only", "s.load()", "other", 0},
		{"declaration only", "s.notify()", "header", 0},
		{"second call only", "s.notify()", "caller", 8},
		{"repeated calls to changed helper", "s.notify()\n s.notify()", "replace", 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller := `package store
import "sync"
type Store struct{ mu sync.Mutex }
func (s *Store) Handle() {
 s.mu.Lock()
 defer s.mu.Unlock()
 ` + tc.calls + `
}
`
			files := map[string]string{
				"go.mod":    "module example.com/lockio\n\ngo 1.25.0\n",
				"caller.go": caller,
				"config.go": "package store\nimport \"os\"\nfunc (s *Store) readConfig(){ _, _ = os.ReadFile(\"config\") }\n",
				"notify.go": helper,
				"load.go":   strings.Replace(helper, "notify", "load", 1),
				"zother.go": "package store\nimport \"os\"\ntype Other struct{}\nfunc (o *Other) load(){ _, _ = os.ReadFile(\"other\") }\n",
			}
			repo := initTempGitRepo(t, files)
			path := "notify.go"
			var after string
			switch tc.change {
			case "replace":
				after = strings.NewReplacer("\"os\"", "\"net/http\"", "os.ReadFile", "http.Get").Replace(helper)
			case "add", "load":
				if tc.change == "load" {
					path = "load.go"
				}
				after = strings.Replace(files[path], "import \"os\"", "import (\"os\"; \"net/http\")", 1)
				after = strings.Replace(after, "\n}", "\n _, _ = http.Get(\"https://example.com\")\n}", 1)
			case "other":
				path = "zother.go"
				after = strings.Replace(files[path], "\"other\"", "\"new\"", 1)
			case "header":
				after = strings.Replace(helper, "notify() {", "notify() { // comment", 1)
			case "caller":
				path = "caller.go"
				after = strings.Replace(caller, "\n}", "\n s.notify()\n}", 1)
			}
			if after == files[path] {
				t.Fatal("empty fixture diff")
			}
			if err := os.WriteFile(filepath.Join(repo, path), []byte(after), 0o644); err != nil {
				t.Fatal(err)
			}
			ca := &yctca.Client{Runner: stubCARunner{}, YctCABin: "yct-ca", CodeGraphBin: "codegraph", DefaultTimout: time.Second}
			rep, err := RunPostFlight(context.Background(), repo, PostOptions{SkipExec: true, CaptureFindings: true}, ca, retrieval.NewEngine())
			if err != nil {
				t.Fatal(err)
			}
			var got []Issue
			for _, issue := range rep.Issues {
				if issue.RuleID == policy.RuleIOInsideLock && !issue.Waived {
					got = append(got, issue)
				}
			}
			if tc.wantLine == 0 {
				if len(got) != 0 {
					t.Fatalf("unrelated diff: %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].File != "caller.go" || got[0].Line != tc.wantLine || got[0].Scope != "diff" {
				t.Fatalf("expected one finding on caller.go:%d, got %+v", tc.wantLine, got)
			}
			if strings.Count(tc.calls, "s.notify()") == 2 {
				lines := map[int]bool{}
				for _, raw := range *rep.RawIssues {
					if raw.RuleID == policy.RuleIOInsideLock && raw.File == "caller.go" {
						lines[raw.Line] = true
					}
				}
				if !lines[7] || !lines[8] {
					t.Fatalf("raw observations must retain both call sites: %v", lines)
				}
			}
		})
	}
}
