package fsm

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/worktree"
)

// 基准只测热路径；仓库构造、编译和队列准备不计入 P95。
func BenchmarkRuntimeP95(b *testing.B) {
	for _, name := range []string{"WorktreeTreeSHA2000Files", "AgyPreInvocationQueue", "S3StableEdit"} {
		b.Run(name, func(b *testing.B) {
			b.StopTimer()
			b.Setenv("HOME", b.TempDir())
			b.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
			b.Setenv("GIT_CONFIG_SYSTEM", "/dev/null")
			b.Setenv("GIT_CONFIG_NOSYSTEM", "1")
			root := b.TempDir()
			git := func(args ...string) {
				b.Helper()
				cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
				if out, err := cmd.CombinedOutput(); err != nil {
					b.Fatalf("git %v: %v %s", args, err, out)
				}
			}
			git("init", "--quiet", "--template=")
			for i := 0; i < 2000; i++ {
				if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("source_%04d.go", i)), []byte("package bench\n"), 0600); err != nil {
					b.Fatal(err)
				}
			}
			git("add", "--", ".")
			git("-c", "user.name=Runtime Test", "-c", "user.email=runtime@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "--quiet", "-m", "Benchmark fixture")
			if err := os.WriteFile(filepath.Join(root, "client.go"), []byte("package bench\nimport \"net/http\"\nfunc client() { _ = http.Client{} }\n"), 0600); err != nil {
				b.Fatal(err)
			}
			e, err := NewEngine(EngineOptions{RepoRoot: root, StateRoot: b.TempDir()})
			if err != nil {
				b.Fatal(err)
			}
			e.SetSnapshot(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "benchmark-runtime", L1Cards: []tokenize.CardV2{{CardID: "card.bench.timeout", Status: "active", Activation: &tokenize.ReactiveActivationV2{TriggerSpecs: []tokenize.TriggerSpecV2{{Kind: "code_transition", ResponseMode: "arm_obligation", Fingerprints: []string{"missing_deadline_propagation"}}}}}}})
			ctx := context.Background()
			var run func() error
			switch name {
			case "WorktreeTreeSHA2000Files":
				run = func() error { _, err := worktree.ComputeWorktreeTreeSHA(ctx, root); return err }
			case "AgyPreInvocationQueue":
				run = func() error {
					_, err := e.HandleRawEvent(ctx, eventbus.HostAGY, "", []byte(`{"hookEventName":"PreInvocation","conversationId":"bench-agy","invocationNum":1}`))
					return err
				}
			default:
				run = func() error {
					_, err := e.HandleRawEvent(ctx, eventbus.HostClaude, "", []byte(`{"hook_event_name":"PostToolUse","session_id":"bench-claude","tool_name":"Write","tool_input":{"file_path":"client.go"}}`))
					return err
				}
			}
			if err := run(); err != nil {
				b.Fatal(err)
			}
			samples := make([]float64, 0, b.N)
			for i := 0; i < b.N; i++ {
				if name == "AgyPreInvocationQueue" {
					_, err := e.store.WithSessionLock(ctx, eventbus.HostAGY, "bench-agy", "bench-agy", e.repoRootHash, nil, func(st *SessionStateV2) (bool, error) {
						st.PendingInjections = nil
						st.EnqueueSameTurnInjection(PendingInjectionV2{InjectionID: "bench", EventDedupKey: "bench", PayloadMarkdown: "Benchmark queued hint", TokenEstimate: 6})
						return true, nil
					})
					if err != nil {
						b.Fatal(err)
					}
				}
				b.StartTimer()
				start := time.Now()
				err := run()
				duration := time.Since(start)
				b.StopTimer()
				if err != nil {
					b.Fatal(err)
				}
				samples = append(samples, float64(duration)/float64(time.Millisecond))
			}
			sort.Float64s(samples)
			b.ReportMetric(samples[int(math.Ceil(float64(len(samples))*0.95))-1], "p95-ms")
		})
	}
}

func BenchmarkSessionAtomicWriteP95(b *testing.B) {
	st := NewDefaultSessionState(eventbus.HostAGY, "bench-agy", "bench-agy", RepoRootHash(b.TempDir()), "v2-seed-g1", RepoProfileV2{})
	st.EnqueueSameTurnInjection(PendingInjectionV2{InjectionID: "bench", EventDedupKey: "bench", PayloadMarkdown: "Benchmark queued hint", TokenEstimate: 6})
	st.DequeueSameTurnInjections(nil)
	path := filepath.Join(b.TempDir(), "session.json")
	if err := writeSessionAtomic(context.Background(), path, st); err != nil {
		b.Fatal(err)
	}
	samples := make([]float64, 0, b.N)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		start := time.Now()
		if err := writeSessionAtomic(context.Background(), path, st); err != nil {
			b.Fatal(err)
		}
		samples = append(samples, float64(time.Since(start))/float64(time.Millisecond))
	}
	b.StopTimer()
	sort.Float64s(samples)
	b.ReportMetric(samples[int(math.Ceil(float64(len(samples))*0.95))-1], "p95-ms")
}

// 诊断同一原子落盘序列；各阶段分位数不能相加。
func BenchmarkSessionAtomicStagesP95(b *testing.B) {
	st := NewDefaultSessionState(eventbus.HostAGY, "bench-agy", "bench-agy", RepoRootHash(b.TempDir()), "v2-seed-g1", RepoProfileV2{})
	st.EnqueueSameTurnInjection(PendingInjectionV2{InjectionID: "bench", EventDedupKey: "bench", PayloadMarkdown: "Benchmark queued hint", TokenEstimate: 6})
	st.DequeueSameTurnInjections(nil)
	dir := b.TempDir()
	path := filepath.Join(dir, "session.json")
	samples := map[string][]float64{}
	measure := func(name string, fn func() error) {
		start := time.Now()
		if err := fn(); err != nil {
			b.Fatal(err)
		}
		samples[name] = append(samples[name], float64(time.Since(start))/float64(time.Millisecond))
	}
	for i := 0; i < b.N; i++ {
		start := time.Now()
		measure("mkdir", func() error { return os.MkdirAll(dir, 0700) })
		var data []byte
		measure("marshal", func() error {
			var err error
			data, err = json.MarshalIndent(st, "", "  ")
			data = append(data, '\n')
			return err
		})
		var file *os.File
		measure("create", func() error { var err error; file, err = os.CreateTemp(dir, ".sess-*.tmp"); return err })
		measure("chmod", func() error { return file.Chmod(0600) })
		measure("write", func() error { _, err := file.Write(data); return err })
		measure("fsync", file.Sync)
		measure("close", file.Close)
		measure("rename", func() error { return os.Rename(file.Name(), path) })
		samples["total"] = append(samples["total"], float64(time.Since(start))/float64(time.Millisecond))
	}
	for name, values := range samples {
		sort.Float64s(values)
		b.ReportMetric(values[int(math.Ceil(float64(len(values))*0.95))-1], name+"-p95-ms")
	}
}
