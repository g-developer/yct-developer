package deepaudit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGolangciCLIOutputCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name, script, status string
		findings             int
	}{
		{"v1", `if [ "$2" = "--help" ]; then echo ' --out-format string'; exit 0; fi
if [ "$2" != "--out-format=line-number" ]; then echo 'wrong flag'; exit 2; fi
echo 'source.go:7:3: unchecked error (errcheck)'; exit 1`, "completed", 1},
		{"help failure", `echo 'help failed'; exit 2`, "tool_error", 0},
		{"run failure", `if [ "$2" = "--help" ]; then echo ' --out-format string'; exit 0; fi
echo 'configuration cannot load'; exit 3`, "tool_error", 0},
		{"missing tool", "", "not_run", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if tc.script != "" {
				if err := os.WriteFile(filepath.Join(root, "golangci-lint"), []byte("#!/bin/sh\n"+tc.script+"\n"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", root)
			got := runOptionalLineAnalyzer(context.Background(), root, "golangci-lint", nil, ".", Options{ExternalTimeout: 20 * time.Second}, false)
			if string(got.Status) != tc.status || len(got.Findings) != tc.findings {
				t.Fatalf("result: %+v", got)
			}
			if tc.findings > 0 && (got.Findings[0].Line != 7 || got.Findings[0].File != "source.go" || !strings.Contains(got.Command, "--out-format=line-number")) {
				t.Fatalf("v1 output lost: %+v", got)
			}
			t.Logf("status=%s command=%s detail=%s", got.Status, got.Command, got.Detail)
		})
	}
}
