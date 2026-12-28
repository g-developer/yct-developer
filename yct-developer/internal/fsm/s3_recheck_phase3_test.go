package fsm

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestS3RecheckRecordsMetricWhenPreparedPackIsNil(t *testing.T) {
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.test/s3\n\ngo 1.26\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	engine := &Engine{opts: EngineOptions{RepoRoot: repo, TopologyPath: filepath.Join(repo, "missing-topology.json")}}
	d := &S3Diagnostic{}
	env := eventbus.EnvelopeV2{Host: eventbus.HostClaude, TouchedFiles: []string{"main.go"}}
	engine.recheckS3Topology(context.Background(), env, d, time.Now(), nil, policy.RuntimeConfig{}, []s3FileObservation{{name: "main.go", src: []byte("package main\n")}})
	if d.GoViewRecheckMS == nil {
		t.Fatal("nil prepared pack did not record go_view_recheck_ms")
	}
	if *d.GoViewRecheckMS >= float64(s3ViewRecheckLimit/time.Millisecond) {
		t.Fatalf("go_view_recheck_ms=%v exceeds bounded fallback budget", *d.GoViewRecheckMS)
	}
}
