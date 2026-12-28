package fsm

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProbeRepoProfileDiscoversOneLevelGoModules(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rootMod  string
		childMod string
		deepMod  string
		wantGo   bool
		wantGin  bool
		wantPG   bool
	}{
		{name: "root-only", rootMod: "module root\nrequire github.com/gin-gonic/gin v1.0.0\n", wantGo: true, wantGin: true},
		{name: "child-only", childMod: "module child\nrequire github.com/jackc/pgx/v5 v5.0.0\n", wantGo: true, wantPG: true},
		{name: "root-and-child-dedup", rootMod: "module root\n", childMod: "module child\nrequire github.com/go-sql-driver/mysql v1.0.0\n", wantGo: true},
		{name: "second-level-negative", deepMod: "module deep\n", wantGo: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if tc.rootMod != "" {
				writeProfileFile(t, filepath.Join(root, "go.mod"), tc.rootMod)
			}
			if tc.childMod != "" {
				writeProfileFile(t, filepath.Join(root, "child", "go.mod"), tc.childMod)
			}
			if tc.deepMod != "" {
				writeProfileFile(t, filepath.Join(root, "child", "deep", "go.mod"), tc.deepMod)
			}
			profile := probeRepoProfile(root)
			if containsStr(profile.Languages, "go") != tc.wantGo {
				t.Fatalf("languages=%v", profile.Languages)
			}
			if containsStr(profile.Frameworks, "gin") != tc.wantGin || containsStr(profile.Datastores, "postgres") != tc.wantPG {
				t.Fatalf("signals frameworks=%v datastores=%v", profile.Frameworks, profile.Datastores)
			}
			count := 0
			for _, lang := range profile.Languages {
				if lang == "go" {
					count++
				}
			}
			if count > 1 {
				t.Fatalf("duplicate go language: %v", profile.Languages)
			}
		})
	}
}

func writeProfileFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}
