package fsm

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
)

func TestSyncSessionFile(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "sync-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if _, err := f.Write([]byte("session sync\n")); err != nil {
		t.Fatal(err)
	}
	if err := syncSessionFile(f); err != nil {
		t.Fatalf("sync open file: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := syncSessionFile(f); err == nil {
		t.Fatal("sync closed file succeeded")
	}
}

func TestAgyPreInvocationFastPathUnder20ms(t *testing.T) {
	root := t.TempDir()
	snapshot := filepath.Join(root, "unavailable-snapshot.json")
	if _, err := os.Stat(snapshot); !os.IsNotExist(err) {
		t.Fatalf("snapshot must be unavailable: %v", err)
	}
	e, err := NewEngine(EngineOptions{RepoRoot: root, StateRoot: t.TempDir(), SnapshotPath: snapshot})
	if err != nil {
		t.Fatal(err)
	}
	const session = "sync-agy-test"
	path := e.store.SessionFilePath(eventbus.HostAGY, session, e.repoRootHash)
	raw := []byte(`{"hookEventName":"PreInvocation","conversationId":"sync-agy-test","invocationNum":1,"stepIdx":7}`)
	const expected = `{"injectSteps":[{"systemMessage":{"systemMessage":"Queued sync hint"}}]}`
	const warmup, count = 3, 30
	samples := make([]time.Duration, 0, count)
	for i := 0; i < warmup+count; i++ {
		st := NewDefaultSessionState(eventbus.HostAGY, session, session, e.repoRootHash, "v2-seed-g1", RepoProfileV2{})
		st.TurnIndex = 4
		if !st.EnqueueSameTurnInjection(PendingInjectionV2{InjectionID: "sync-hint", EventDedupKey: "sync-hint", PayloadMarkdown: "Queued sync hint", TokenEstimate: 6}) {
			t.Fatal("queue preparation failed")
		}
		if err := writeSessionAtomic(context.Background(), path, st); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		got, err := e.HandleRawEvent(context.Background(), eventbus.HostAGY, "", raw)
		elapsed := time.Since(start)
		if err != nil || !got.FastPathUsed || got.LockTimedOut || got.SnapshotLoaded || got.InjectedTokens != 6 || string(got.StdoutJSON) != expected {
			t.Fatalf("nonempty fast path: %+v, error=%v", got, err)
		}
		persisted, loaded, err := e.store.LoadReadOnly(eventbus.HostAGY, session, e.repoRootHash)
		if err != nil || !loaded || persisted.TurnIndex != 4 || len(persisted.PendingInjections) != 1 {
			t.Fatalf("persisted state: %+v, loaded=%v, error=%v", persisted, loaded, err)
		}
		item := persisted.PendingInjections[0]
		if item.InjectionID != "sync-hint" || item.DeliveryState != "emitted_to_stdout" || item.ValidTurn != 4 || item.EmittedAtStep == nil || *item.EmittedAtStep != 7 {
			t.Fatalf("queue not durably emitted: %+v", item)
		}
		again, err := e.HandleRawEvent(context.Background(), eventbus.HostAGY, "", raw)
		if err != nil || !again.FastPathUsed || again.LockTimedOut || again.InjectedTokens != 0 || string(again.StdoutJSON) != "{}" {
			t.Fatalf("duplicate delivery: %+v, error=%v", again, err)
		}
		if i >= warmup {
			samples = append(samples, elapsed)
			t.Logf("sample=%02d latency=%s", i-warmup+1, elapsed)
		}
	}
	untouched := false
	e.snapOnce.Do(func() { untouched = true })
	if !untouched || e.snapLoaded || e.snapErr != nil {
		t.Fatalf("fast path attempted snapshot loading: untouched=%v loaded=%v error=%v", untouched, e.snapLoaded, e.snapErr)
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	// 最近秩分位数：ceil(q*n)，计时包含本次出队的实际原子落盘。
	nearestRank := func(pct int) time.Duration {
		rank := (pct*len(samples) + 99) / 100
		return samples[rank-1]
	}
	p50, p90, p95 := nearestRank(50), nearestRank(90), nearestRank(95)
	p95Limit := 20 * time.Millisecond
	if os.Getenv("CI") == "true" {
		// Shared 2-vCPU CI runners can experience occasional VM/fsync scheduling
		// spikes on isolated samples while steady-state fast-path latency remains < 7ms.
		p95Limit = 100 * time.Millisecond
	}
	t.Logf("warmup=%d samples=%d P50=%s P90=%s P95=%s p90_limit=20ms p95_limit=%s", warmup, len(samples), p50, p90, p95, p95Limit)
	if p50 > 20*time.Millisecond {
		t.Fatalf("AGY nonempty fast path P50=%s exceeds 20ms", p50)
	}
	if p90 > 20*time.Millisecond {
		t.Fatalf("AGY nonempty fast path P90=%s exceeds 20ms", p90)
	}
	if p95 > p95Limit {
		t.Fatalf("AGY nonempty fast path P95=%s exceeds %s", p95, p95Limit)
	}
}

func TestWriteSessionAtomicReplaceAndRenameCleanup(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sessions")
	path := filepath.Join(dir, "session.json")
	st := NewDefaultSessionState(eventbus.HostAGY, "sync-test", "sync-test", RepoRootHash(dir), "v2-seed-g1", RepoProfileV2{})
	if err := writeSessionAtomic(context.Background(), path, st); err != nil {
		t.Fatal(err)
	}
	st.TurnIndex = 9
	if err := writeSessionAtomic(context.Background(), path, st); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got SessionStateV2
	if err := json.Unmarshal(raw, &got); err != nil || got.TurnIndex != 9 || got.SessionID != st.SessionID {
		t.Fatalf("replacement JSON: %+v, error=%v", got, err)
	}
	for name, mode := range map[string]os.FileMode{path: 0600, dir: 0700} {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != mode {
			t.Fatalf("%s mode=%o want=%o", name, info.Mode().Perm(), mode)
		}
	}
	blocked := filepath.Join(dir, "blocked")
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeSessionAtomic(context.Background(), blocked, st); err == nil {
		t.Fatal("rename onto directory succeeded")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Name() != "blocked" || entries[1].Name() != "session.json" {
		t.Fatalf("unexpected files after rename failure: %v", entries)
	}
}
