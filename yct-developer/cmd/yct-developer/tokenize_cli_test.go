package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

func TestInternalTokenizeCLICountModes(t *testing.T) {
	// 1. Stdin --count --json
	sample := "[yct-developer S1:cache.negative_and_invalidation] 空值负缓存隔离"
	var out, errBuf bytes.Buffer
	code := runInternalTokenize([]string{"--count", "--json"}, strings.NewReader(sample), &out, &errBuf)
	if code != 0 {
		t.Fatalf("stdin --count --json failed (code=%d): %s", code, errBuf.String())
	}
	var got tokenize.TokenCount
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal count json: %v (raw=%q)", err, out.String())
	}
	want := tokenize.CountTokens(sample)
	if got != want {
		t.Fatalf("stdin count mismatch: got %+v, want %+v", got, want)
	}

	// 2. --file + --prefix plain integer output
	tmp := t.TempDir()
	f := filepath.Join(tmp, "sample.txt")
	body := "跨进程调用必须设置显式超时与取消传导。"
	if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
		t.Fatalf("write temp sample: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	prefix := "[yct-developer S3] "
	code = runInternalTokenize([]string{"--count", "--file", f, "--prefix", prefix}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("--file --count failed (code=%d): %s", code, errBuf.String())
	}
	wantPrefix := tokenize.CountWithHostPrefix(prefix, body)
	if strings.TrimSpace(out.String()) != strings.TrimSpace(jsonInt(wantPrefix.Tokens)) {
		t.Fatalf("--file --prefix count mismatch: got %q, want %d", strings.TrimSpace(out.String()), wantPrefix.Tokens)
	}

	// 3. Positional args tokenization mode (no --count)
	out.Reset()
	errBuf.Reset()
	code = runInternalTokenize([]string{"--text", "cacheInvalidation 缓存失效"}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("tokenize mode failed (code=%d): %s", code, errBuf.String())
	}
	var tokResp struct {
		Tokens           []string `json:"tokens"`
		Count            int      `json:"count"`
		TokenizerVersion string   `json:"tokenizer_version"`
	}
	if err := json.Unmarshal(out.Bytes(), &tokResp); err != nil {
		t.Fatalf("unmarshal tokens json: %v", err)
	}
	if tokResp.Count == 0 || tokResp.Count != len(tokResp.Tokens) || tokResp.TokenizerVersion != tokenize.TokenizerVersion {
		t.Fatalf("unexpected token response: %+v", tokResp)
	}

	// 4. Negative: missing --file returns non-zero exit code
	out.Reset()
	errBuf.Reset()
	code = runInternalTokenize([]string{"--count", "--file", filepath.Join(tmp, "missing.txt")}, nil, &out, &errBuf)
	if code == 0 {
		t.Fatalf("expected non-zero exit on missing --file")
	}
}

func jsonInt(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
