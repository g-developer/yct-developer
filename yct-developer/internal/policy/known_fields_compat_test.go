package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestPolicyKnownFieldsV1AndV2AliasCompatAndUnknownFieldBlock(t *testing.T) {
	// Plan 1 (RFC §5.2 #2): v2 switches collections solely via existing retrieval.collection
	// and retrieval.meta_collection fields — zero new unknown YAML keys added so old binaries
	// with KnownFields(true) never crash on rollback.
	v2AliasPolicy := []byte(`
version: 1
mode: balanced
retrieval:
  collection: yct_evidence_active
  meta_collection: yct_meta_active
  top_k: 10
  max_top_k: 16
gates:
  post_flight:
    sql_schema_drift: warn
    io_inside_lock: audit_required
`)
	p := DefaultPolicy()
	if err := p.ApplyOverlay(v2AliasPolicy); err != nil {
		t.Fatalf("expected v2 alias overlay to pass KnownFields(true): %v", err)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("expected merged v2 alias policy to validate: %v", err)
	}
	if p.Retrieval.Collection != "yct_evidence_active" || p.Retrieval.MetaCollection != "yct_meta_active" {
		t.Fatalf("unexpected retrieval collections: %+v", p.Retrieval)
	}
	if got := p.SeverityFor(StagePostFlight, RuleSQLSchemaDrift, SeverityAdvisory); got != SeverityAuditRequired {
		t.Fatalf("legacy warn alias must canonicalize to audit_required, got %q", got)
	}

	// Negative: unknown field (such as uncoordinated retrieval.schema_version) MUST be rejected by KnownFields(true).
	badPolicy := []byte(`
version: 1
retrieval:
  collection: yct_evidence_active
  schema_version: 2
`)
	pBad := DefaultPolicy()
	err := pBad.ApplyOverlay(badPolicy)
	if err == nil {
		t.Fatalf("expected KnownFields(true) to reject unknown field retrieval.schema_version")
	}
	if !strings.Contains(err.Error(), "schema_version") {
		t.Fatalf("expected error mentioning unknown field schema_version, got: %v", err)
	}
}

func TestAllV2CatalogYAMLsParseWithStandardYAMLv3(t *testing.T) {
	repoRoot := filepath.Clean(filepath.Join("..", "..", ".."))
	files := []string{
		"catalog/v2-scenes.yaml",
		"catalog/v2-components.yaml",
		"catalog/v2-fingerprint-unlocks.yaml",
		"catalog/v2-book-priors.yaml",
	}
	for _, rel := range files {
		full := filepath.Join(repoRoot, rel)
		raw, err := os.ReadFile(full)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("standard yaml.v3 failed to parse %s: %v", rel, err)
		}
		if len(doc) == 0 {
			t.Fatalf("expected non-empty YAML document in %s", rel)
		}
	}
}
