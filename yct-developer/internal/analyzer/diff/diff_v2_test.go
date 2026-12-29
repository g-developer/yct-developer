package diff

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func initDiffGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	run("init")
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run("add", ".")
	run("commit", "-m", "initial")
	return dir
}

func TestInternalFieldAddIsPass(t *testing.T) {
	// NEG-03: internal/ struct adds optional exported field without modifying existing serialization tags -> PASS (0 breaks).
	repo := initDiffGitRepo(t, map[string]string{
		"internal/service/order.go": "package service\n\ntype Order struct {\n\tID     string `json:\"id\"`\n\tAmount int64  `json:\"amount\"`\n}\n",
	})
	updated := []byte("package service\n\ntype Order struct {\n\tID      string `json:\"id\"`\n\tAmount  int64  `json:\"amount\"`\n\tTraceID string `json:\"trace_id,omitempty\"`\n}\n")
	breaks := DetectPackageSignatureBreaks(context.Background(), repo, "HEAD", "internal/service", map[string][]byte{
		"internal/service/order.go": updated,
	})
	if len(breaks) != 0 {
		t.Fatalf("NEG-03 failed: expected 0 breaks for additive optional field in internal/, got %+v", breaks)
	}
}

func TestInternalJsonTagChangeIsAuditNotPass(t *testing.T) {
	// NEG-03 counterexample: modifying a json/yaml/protobuf/db tag (or removing/retyping a tagged field)
	// in internal/ MUST NOT pass; it MUST emit audit_required with reason_code="public_wire_compat_mutation"!
	repo := initDiffGitRepo(t, map[string]string{
		"internal/service/order.go": "package service\n\ntype Order struct {\n\tID     string `json:\"order_id\"`\n\tAmount int64  `json:\"amount\" db:\"amount_cents\"`\n\tStatus string `yaml:\"status\"`\n}\n",
	})

	// Case 1: json tag renamed
	tagRenamed := []byte("package service\n\ntype Order struct {\n\tID     string `json:\"id\"`\n\tAmount int64  `json:\"amount\" db:\"amount_cents\"`\n\tStatus string `yaml:\"status\"`\n}\n")
	breaks := DetectPackageSignatureBreaks(context.Background(), repo, "HEAD", "internal/service", map[string][]byte{
		"internal/service/order.go": tagRenamed,
	})
	if len(breaks) != 1 {
		t.Fatalf("expected 1 wire compat break for internal/ json tag rename, got %+v", breaks)
	}
	br := breaks[0]
	if br.Axis != "wire_compat" || br.Severity != policy.SeverityAuditRequired || br.ReasonCode != "public_wire_compat_mutation" || !br.WireCompat {
		t.Fatalf("expected wire_compat / audit_required / public_wire_compat_mutation, got %+v", br)
	}

	// Case 2: tagged field removed in internal/
	fieldRemoved := []byte("package service\n\ntype Order struct {\n\tID     string `json:\"order_id\"`\n\tStatus string `yaml:\"status\"`\n}\n")
	brRem := DetectPackageSignatureBreaks(context.Background(), repo, "HEAD", "internal/service", map[string][]byte{
		"internal/service/order.go": fieldRemoved,
	})
	if len(brRem) != 1 || brRem[0].Severity != policy.SeverityAuditRequired || brRem[0].ReasonCode != "public_wire_compat_mutation" {
		t.Fatalf("expected audit_required public_wire_compat_mutation on removed tagged field in internal/, got %+v", brRem)
	}

	// Case 3: tagged field wire type changed in internal/
	typeChanged := []byte("package service\n\ntype Order struct {\n\tID     string `json:\"order_id\"`\n\tAmount string `json:\"amount\" db:\"amount_cents\"`\n\tStatus string `yaml:\"status\"`\n}\n")
	brType := DetectPackageSignatureBreaks(context.Background(), repo, "HEAD", "internal/service", map[string][]byte{
		"internal/service/order.go": typeChanged,
	})
	if len(brType) != 1 || brType[0].Severity != policy.SeverityAuditRequired || brType[0].ReasonCode != "public_wire_compat_mutation" {
		t.Fatalf("expected audit_required public_wire_compat_mutation on retyped tagged field in internal/, got %+v", brType)
	}
}

func TestExportedConstRemovalDetected(t *testing.T) {
	// NEG-04 & counterexamples (RFC §4.1.2):
	// 1. Removing or changing the type of an exported const or var in a public package -> block.
	// 2. Non-main package under cmd/<x> MUST be treated as externally importable (NOT private!).
	// 3. Purely additive optional exported struct field on a public package -> advisory (0 block), external_callers=uncertain, unkeyed literals flagged.
	repo := initDiffGitRepo(t, map[string]string{
		"pkg/api/types.go": `package api

const (
	MaxRetries int = 3
	StatusOK       = "ok"
)

const (
	ModeA uint8 = iota
	ModeB
)

var DefaultVersion = "v1"

type Config struct {
	Host string
	Port int
}
`,
		"cmd/helper/lib.go": `package helper

const SharedLimit int = 100

func Compute(x int) int { return x }
`,
		"cmd/app/main.go": `package main

const InternalFlag = 1

func main() {}
`,
		"caller/use.go": `package caller

import "example.com/demo/pkg/api"

func UseKeyed() api.Config {
	return api.Config{Host: "localhost", Port: 8080}
}

func UseUnkeyed() api.Config {
	return api.Config{"localhost", 8080}
}
`,
	})

	// 1a. Verify IsExternallyImportablePackage rules strictly follow Go compiler loader spec
	if IsExternallyImportablePackage("internal/service", "service") {
		t.Fatal("internal/service must NOT be externally importable")
	}
	if IsExternallyImportablePackage("pkg/internal/sub", "sub") {
		t.Fatal("pkg/internal/sub must NOT be externally importable")
	}
	if IsExternallyImportablePackage("cmd/app", "main") {
		t.Fatal("package main must NOT be externally importable")
	}
	if !IsExternallyImportablePackage("cmd/helper", "helper") {
		t.Fatal("non-main package under cmd/helper MUST be externally importable")
	}
	if !IsExternallyImportablePackage("pkg/api", "api") {
		t.Fatal("pkg/api MUST be externally importable")
	}

	// 1b. Removed exported const + retyped exported const + retyped exported var -> ALL block
	brokenConsts := []byte(`package api

const (
	MaxRetries int64 = 3
)

const (
	ModeA uint8 = iota
)

var DefaultVersion = 2

type Config struct {
	Host string
	Port int
}
`)
	br := DetectPackageSignatureBreaks(context.Background(), repo, "HEAD", "pkg/api", map[string][]byte{
		"pkg/api/types.go": brokenConsts,
	})
	bySym := map[string]SignatureBreak{}
	for _, b := range br {
		bySym[b.Symbol] = b
	}
	for _, sym := range []string{"MaxRetries", "StatusOK", "ModeB", "DefaultVersion"} {
		b, ok := bySym[sym]
		if !ok {
			t.Fatalf("expected exported const/var break for %s, got %+v", sym, br)
		}
		if b.Severity != policy.SeverityBlock || b.Axis != "go_visibility" {
			t.Fatalf("expected block/go_visibility for %s, got %+v", sym, b)
		}
	}

	// 1c. Value-only change on exported const (same type) must NOT false-trigger break
	valueOnly := []byte(`package api

const (
	MaxRetries int = 5
	StatusOK       = "OK_V2"
)

const (
	ModeA uint8 = iota
	ModeB
)

var DefaultVersion = "v2"

type Config struct {
	Host string
	Port int
}
`)
	if brVal := DetectPackageSignatureBreaks(context.Background(), repo, "HEAD", "pkg/api", map[string][]byte{
		"pkg/api/types.go": valueOnly,
	}); len(brVal) != 0 {
		t.Fatalf("value-only change with identical types must NOT break signature, got %+v", brVal)
	}

	// 2. Non-main package under cmd/helper removing exported const MUST block!
	cmdBroken := []byte("package helper\nfunc Compute(x int) int { return x }\n")
	brCmd := DetectPackageSignatureBreaks(context.Background(), repo, "HEAD", "cmd/helper", map[string][]byte{
		"cmd/helper/lib.go": cmdBroken,
	})
	if len(brCmd) != 1 || brCmd[0].Symbol != "SharedLimit" || brCmd[0].Severity != policy.SeverityBlock {
		t.Fatalf("expected cmd/helper (non-main) exported const removal to block, got %+v", brCmd)
	}

	// package main removing exported const with no wire tags -> 0 breaks
	mainBroken := []byte("package main\nfunc main() {}\n")
	if brMain := DetectPackageSignatureBreaks(context.Background(), repo, "HEAD", "cmd/app", map[string][]byte{
		"cmd/app/main.go": mainBroken,
	}); len(brMain) != 0 {
		t.Fatalf("expected package main exported const removal to produce 0 breaks, got %+v", brMain)
	}

	// 3. NEG-04: Public package purely additive optional exported struct field -> advisory (NOT block!),
	// external_callers=uncertain, and detects in-repo unkeyed literal in caller/use.go!
	addedField := []byte(`package api

const (
	MaxRetries int = 3
	StatusOK       = "ok"
)

const (
	ModeA uint8 = iota
	ModeB
)

var DefaultVersion = "v1"

type Config struct {
	Host    string
	Port    int
	TraceID string
}
`)
	brAdd := DetectPackageSignatureBreaks(context.Background(), repo, "HEAD", "pkg/api", map[string][]byte{
		"pkg/api/types.go": addedField,
	})
	if len(brAdd) != 1 {
		t.Fatalf("expected 1 additive advisory for Config, got %+v", brAdd)
	}
	if brAdd[0].Severity != policy.SeverityAdvisory || brAdd[0].Axis != "additive_struct_field" || brAdd[0].ExternalCallers != "uncertain" {
		t.Fatalf("expected advisory + additive_struct_field + external_callers=uncertain, got %+v", brAdd[0])
	}
	if len(brAdd[0].UnkeyedCallers) != 1 || !strings.HasPrefix(brAdd[0].UnkeyedCallers[0], "caller/use.go:") {
		t.Fatalf("expected in-repo unkeyed composite literal detected in caller/use.go, got %+v", brAdd[0].UnkeyedCallers)
	}
}
