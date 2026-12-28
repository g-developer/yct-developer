package deepaudit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
)

func TestDeepAuditOwnershipCoverageAndFilters(t *testing.T) {
	root := t.TempDir()
	write := func(rel, src string) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const target = "internal/alpha/store.go"
	write(target, "package alpha\nconst q = `UPDATE priv_samplevault.records`\n")
	write("internal/shared/store.go", "package shared\nconst q = `DELETE FROM priv_samplevault.records`\n")
	signals := func(opts Options) (DeepAuditReport, []crosslang.HighLevelSignal) {
		t.Helper()
		opts.RepoRoot = root
		opts.SkipExternal = true
		report, err := Run(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		var out []crosslang.HighLevelSignal
		for _, sig := range report.Signals {
			if sig.File == target && sig.SignalID == crosslang.SigArchCrossLayerCoupling {
				out = append(out, sig)
			}
		}
		return report, out
	}
	if _, got := signals(Options{}); len(got) != 0 {
		t.Fatalf("single writer: %+v", got)
	}
	write("internal/beta/store.go", "package beta\nconst q = `DELETE FROM priv_samplevault.records`\n")
	if _, got := signals(Options{Modules: []string{"internal/alpha"}}); len(got) != 1 || got[0].Severity != "audit_required" {
		t.Fatalf("module filter hid writer: %+v", got)
	}
	// A truncated inventory must never certify exclusive ownership.
	report, got := signals(Options{MaxFiles: 1})
	if !report.TruncatedByLimit || len(got) != 1 || got[0].Severity != "audit_required" {
		t.Fatalf("truncation certified ownership: %+v %+v", report, got)
	}
	write("internal/beta/store.go", "package beta\n")
	write("internal/beta/broken.go", "package beta\nfunc {")
	if _, got := signals(Options{}); len(got) != 1 || got[0].Severity != "audit_required" {
		t.Fatalf("invalid AST certified exclusivity: %+v", got)
	}
}

func TestDeepAuditGoOwnershipIgnoresNonGoCoverageGaps(t *testing.T) {
	for _, kind := range []string{"report limit", "oversize non-Go", "oversize Go"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			write := func(rel, src string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(root, rel), []byte(src), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(filepath.Join(root, "internal/alpha"), 0700); err != nil {
				t.Fatal(err)
			}
			write("internal/alpha/store.go", "package alpha\nconst q = `UPDATE priv_samplevault.records`\n")
			opts := Options{RepoRoot: root, SkipExternal: true}
			switch kind {
			case "report limit":
				opts.MaxFiles = 1
				write("z.py", "print(1)\n")
				write("zz.py", "print(2)\n")
			case "oversize non-Go":
				opts.MaxFileBytes = 128
				write("z.py", strings.Repeat("# padding\n", 100))
			case "oversize Go":
				opts.MaxFileBytes = 128
				write("internal/alpha/extra.go", "package alpha\n"+strings.Repeat("// padding\n", 100))
			}
			report, err := Run(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			var found []crosslang.HighLevelSignal
			for _, sig := range report.Signals {
				if sig.SignalID == crosslang.SigArchCrossLayerCoupling {
					found = append(found, sig)
				}
			}
			if kind == "oversize Go" {
				if len(found) != 1 || found[0].Severity != "audit_required" {
					t.Fatalf("Go gap certified ownership: %+v", found)
				}
			} else if len(found) != 0 {
				t.Fatalf("non-Go gap tainted Go ownership: %+v", found)
			}
			if kind == "report limit" && !report.TruncatedByLimit {
				t.Fatal("report was not truncated")
			}
		})
	}
}
