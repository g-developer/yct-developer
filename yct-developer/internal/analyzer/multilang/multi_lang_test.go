package multilang

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckJSSyntaxWithNodeDegradesOnKilledProcess(t *testing.T) {
	dir := t.TempDir()
	fakeNode := filepath.Join(dir, "node")
	if err := os.WriteFile(fakeNode, []byte("#!/bin/sh\nkill -KILL $$\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	ran, err := checkJSSyntaxWithNode(context.Background(), ".js", "const x = 1;\n")
	if err != nil {
		t.Fatalf("killed node must degrade rather than report JS syntax error: %v", err)
	}
	if ran {
		t.Fatalf("killed node must report ran=false for heuristic fallback")
	}
}

func TestCheckJSSyntaxWithNodeDegradesOnCanceledContext(t *testing.T) {
	dir := t.TempDir()
	fakeNode := filepath.Join(dir, "node")
	if err := os.WriteFile(fakeNode, []byte("#!/bin/sh\necho 'ignored stderr' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ran, err := checkJSSyntaxWithNode(ctx, ".js", "const x = 1;\n")
	if err != nil {
		t.Fatalf("canceled context must degrade rather than report JS syntax error: %v", err)
	}
	if ran {
		t.Fatalf("canceled context must report ran=false")
	}
}
