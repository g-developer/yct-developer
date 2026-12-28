package fsm

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestSQLFileSitesIgnoreCommentsAndLiterals(t *testing.T) {
	const migration = `-- 1) 建表
-- 2) ON CONFLICT DO UPDATE SET a=1;
/* 嵌套 /* ) */ 注释，UPDATE audit_history SET a=1; */
CREATE TABLE example (x text CHECK (x ~ '^[a-z)]$'), "name)""(" text, example$tag$ int);
SELECT 'it''s )', E'it\'s (', e'\\', $body$ SELECT ')' $body$, $$UPDATE audit_history SET x=')'$$;
SELECT example$tag$ FROM example;
`
	result := ExtractFileSites("migrations/001.sql", []byte(migration))
	if result.ParseStatus != ParseStatusOK || len(result.Sites) != 0 {
		t.Fatalf("valid migration produced a parse error or false finding: %+v", result)
	}
}

func TestSQLFileSitesRejectTruncation(t *testing.T) {
	for _, tc := range []struct{ name, sql string }{
		{"missing close parenthesis", "CREATE TABLE example (id int;"},
		{"extra close parenthesis", "SELECT 1);"},
		{"premature close with balanced total", "SELECT ) (1;"},
		{"unclosed nested comment", "SELECT 1; /* outside /* inside */"},
		{"unclosed string", "SELECT 'value"},
		{"unclosed escape string", `SELECT E'it\'s`},
		{"unclosed identifier", `SELECT "quoted""name`},
		{"unclosed untagged dollar quote", "SELECT $$value"},
		{"unclosed tagged dollar quote", "SELECT $body$value$Body$"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := ExtractFileSites("migrations/001.sql", []byte(tc.sql))
			if result.ParseStatus != ParseStatusSyntaxError || len(result.Sites) != 0 {
				t.Fatalf("invalid migration should fail with no site evidence: %+v", result)
			}
		})
	}
}

func TestSQLFileSitesDoNotReuseLegacyParseStatus(t *testing.T) {
	root := t.TempDir()
	const repo = "123456789012"
	src := []byte("SELECT $$unclosed")
	blob := BlobSHA256(src)
	legacyDir := filepath.Join(root, "fpcache", repo)
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := fmt.Sprintf(`{"blob_sha256":%q,"parse_status":"ok","sites":[]}`, blob)
	if err := os.WriteFile(filepath.Join(legacyDir, "sql-"+blob+".json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := ExtractFileSitesCached(root, repo, "migrations/001.sql", src); res.ParseStatus != ParseStatusSyntaxError {
		t.Fatalf("legacy cache masked an unterminated SQL literal: %+v", res)
	}
}

func TestSQLFileSitesRetainExecutableFindings(t *testing.T) {
	const migration = `INSERT INTO example (id, name) VALUES (1, 'value')
ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name /* COALESCE(name, ''), CASE WHEN true */;
UPDATE audit_history SET name = 'value';`
	result := ExtractFileSites("migrations/001.sql", []byte(migration))
	if result.ParseStatus != ParseStatusOK || len(result.Sites) != 2 {
		t.Fatalf("expected a valid parse and both executable findings, got %+v", result)
	}
	for i, want := range []string{"sql_upsert_partial_overwrite", "temporal_history_in_place_mutation"} {
		if result.Sites[i].Fingerprint != want {
			t.Errorf("site %d = %+v; want %s", i, result.Sites[i], want)
		}
	}
}
