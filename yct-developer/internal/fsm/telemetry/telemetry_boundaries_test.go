package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
)

func TestTelemetryLogMonthlyRotation(t *testing.T) {
	for _, previousMonth := range []bool{false, true} {
		t.Run(fmt.Sprint(previousMonth), func(t *testing.T) {
			logger := NewTelemetryLogger(t.TempDir())
			if err := logTelemetryFixture(logger, "cache.hotkey_and_stampede", 0); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			stamp := now
			if previousMonth {
				stamp = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).Add(-time.Hour)
			}
			if err := os.Chtimes(logger.EventsPath(), stamp, stamp); err != nil {
				t.Fatal(err)
			}
			if err := logTelemetryFixture(logger, "cache.local_vs_distributed", 0); err != nil {
				t.Fatal(err)
			}
			archives, err := filepath.Glob(filepath.Join(logger.Dir, "events-*.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			if previousMonth {
				if len(archives) != 1 {
					t.Fatalf("monthly Log did not rotate small file: %v", archives)
				}
				old, err := os.ReadFile(archives[0])
				if err != nil || !bytes.Contains(old, []byte(`"playbook.cache.hotkey_and_stampede"`)) || bytes.Contains(old, []byte(`"playbook.cache.local_vs_distributed"`)) {
					t.Fatalf("wrong archive rows: %s %v", old, err)
				}
			} else if len(archives) != 0 {
				t.Fatal("same month rotated small file")
			}
			current, err := os.ReadFile(logger.EventsPath())
			if err != nil || !bytes.Contains(current, []byte(`"playbook.cache.local_vs_distributed"`)) || previousMonth && bytes.Contains(current, []byte(`"playbook.cache.hotkey_and_stampede"`)) {
				t.Fatalf("wrong active rows: %s %v", current, err)
			}
		})
	}
}

func TestTelemetryConcurrentAppendAndRotation(t *testing.T) {
	logger := NewTelemetryLogger(t.TempDir())
	logger.MaxFileSize = 700
	const writers = 8
	const records = 20
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for worker := 0; worker < writers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for n := 0; n < records; n++ {
				if err := logTelemetryFixture(logger, "cache.hotkey_and_stampede", worker*records+n+1); err != nil {
					errs <- err
					return
				}
			}
		}(worker)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(logger.Dir, "*.jsonl"))
	if err != nil || len(files) < 2 {
		t.Fatalf("no size rotation: %v %v", files, err)
	}
	seen := map[int64]bool{}
	for _, path := range files {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("telemetry permissions: %v %v", info, err)
		}
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(body) == 0 || body[len(body)-1] != '\n' {
			t.Fatal("partial JSONL record")
		}
		for _, line := range bytes.Split(bytes.TrimSuffix(body, []byte("\n")), []byte("\n")) {
			var ev TelemetryEvent
			if len(line)+1 > MaxTelemetryRecordBytes || json.Unmarshal(line, &ev) != nil || ev.EntityID != "playbook.cache.hotkey_and_stampede" || seen[ev.LatencyMS] {
				t.Fatalf("corrupt or duplicate record: %s", line)
			}
			seen[ev.LatencyMS] = true
		}
	}
	if len(seen) != writers*records {
		t.Fatalf("lost records: got=%d want=%d", len(seen), writers*records)
	}
	for worker := 0; worker < writers; worker++ {
		for n := 0; n < records; n++ {
			if !seen[int64(worker*records+n+1)] {
				t.Fatalf("missing worker %d record %d", worker, n)
			}
		}
	}
}

func TestTelemetryRotationHonorsFlock(t *testing.T) {
	logger := NewTelemetryLogger(t.TempDir())
	if err := logTelemetryFixture(logger, "cache.hotkey_and_stampede", 0); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(logger.EventsPath())
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(logger.Dir, "events.jsonl.lock"), os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	logger.MaxFileSize = 1
	if err := logger.RotateIfNeeded(time.Now().UTC()); err == nil {
		t.Fatal("rotation ignored held lock")
	}
	if err := logTelemetryFixture(logger, "cache.negative_and_invalidation", 0); err == nil {
		t.Fatal("Log swallowed rotation lock failure")
	}
	after, err := os.ReadFile(logger.EventsPath())
	if err != nil || !bytes.Equal(after, before) {
		t.Fatal("failed rotation changed rows")
	}
}

func TestEntityHealthDebiasBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		noise, total, sessions int
		second                 bool
		want                   string
	}{
		{"18_of_30", 18, 30, 5, true, "healthy"},
		{"19_of_30", 19, 30, 5, true, "review_needed"},
		{"too_few_samples", 19, 29, 5, true, "healthy"},
		{"four_sessions", 19, 30, 4, true, "healthy"},
		{"no_second_signal", 19, 30, 5, false, "healthy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := []TelemetryEvent{}
			for n := 0; n < tc.total; n++ {
				outcome := OutcomePrevented
				if n < tc.noise {
					outcome = OutcomeIrrelevant
					if n%2 == 0 {
						outcome = OutcomeNAFalsePositive
					}
				}
				events = append(events, TelemetryEvent{EntityID: "playbook.test", Outcome: outcome, SessionHash: fmt.Sprint(n % tc.sessions)})
			}
			// 未展示和未知结果不进入标注分母；外来实体不污染计数。
			events = append(events, TelemetryEvent{EntityID: "playbook.test", Outcome: OutcomeBudgetSuppressed}, TelemetryEvent{EntityID: "playbook.test", Outcome: OutcomeUnknown}, TelemetryEvent{EntityID: "foreign", Outcome: OutcomeIrrelevant, SessionHash: "foreign"})
			before, err := json.Marshal(events)
			if err != nil {
				t.Fatal(err)
			}
			rep := EvaluateEntityHealth("playbook.test", events, tc.second)
			if rep.StatusFlag != tc.want || rep.LabeledShownFires != tc.total || rep.IrrelevantCount+rep.NAFalsePositive != tc.noise || rep.BudgetSuppressed != 1 || rep.UnknownCount != 1 || rep.DistinctSessions != tc.sessions || rep.NoiseRate != float64(tc.noise)/float64(tc.total) {
				t.Fatalf("wrong debias result: %+v", rep)
			}
			after, err := json.Marshal(events)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("health evaluation mutated input")
			}
		})
	}
	for _, tc := range []struct {
		shown, edited, fired, resolved bool
		want                           string
	}{
		{false, true, true, true, OutcomeBudgetSuppressed},
		{true, false, false, false, OutcomeIrrelevant},
		{true, true, false, false, OutcomePrevented},
		{true, true, true, false, OutcomeIgnored},
		{true, true, true, true, OutcomeAdopted},
	} {
		if got := DerivePlaybookOutcome(tc.shown, tc.edited, tc.fired, tc.resolved); got != tc.want {
			t.Fatalf("outcome=%s want=%s", got, tc.want)
		}
	}
}

var telemetryFixtureIdentity = TelemetryIdentity{
	Session: "synthetic-session",
	Repo:    "synthetic-project",
}

func telemetryFixture(scene string, count int) TelemetryEvent {
	return TelemetryEvent{
		Host:       eventbus.HostClaude,
		FSMState:   eventbus.StateS1IntentReceived,
		RawEvent:   "UserPromptSubmit",
		EntityType: "L1_scene_playbook",
		EntityID:   "playbook." + scene,
		SceneTag:   scene,
		Outcome:    OutcomeShown,
		LatencyMS:  int64(count),
	}
}

func logTelemetryFixture(logger *TelemetryLogger, scene string, count int) error {
	timing, err := logger.Log(context.Background(), telemetryFixtureIdentity, telemetryFixture(scene, count))
	if err != nil {
		return fmt.Errorf("%w (wait=%s held=%s)", err, timing.LockWait, timing.LockHeld)
	}
	return nil
}

func TestTelemetryColdProcessesShareCommittedKey(t *testing.T) {
	const scene = "cache.hotkey_and_stampede"
	const processes = 16
	if root := os.Getenv("YCT_TEST_TELEMETRY_COLD_ROOT"); root != "" {
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			t.Fatal(err)
		}
		logger := NewTelemetryLogger(root)
		logger.MaxFileSize = 700
		if err := logTelemetryFixture(logger, scene, 0); err != nil {
			t.Fatal(err)
		}
		return
	}

	root := t.TempDir()
	gate, release, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	children := make([]*exec.Cmd, 0, processes)
	outputs := make([]bytes.Buffer, processes)
	var startErr error
	for i := range outputs {
		cmd := exec.Command(os.Args[0], "-test.run=^TestTelemetryColdProcessesShareCommittedKey$")
		cmd.Env = append(os.Environ(), "YCT_TEST_TELEMETRY_COLD_ROOT="+root, "GORACE=atexit_sleep_ms=0")
		cmd.Stdin = gate
		cmd.Stdout, cmd.Stderr = &outputs[i], &outputs[i]
		if startErr = cmd.Start(); startErr != nil {
			break
		}
		children = append(children, cmd)
	}
	release.Close()
	for i, cmd := range children {
		if err := cmd.Wait(); err != nil {
			t.Errorf("child %d failed: %v %s", i, err, outputs[i].String())
		}
	}
	if startErr != nil {
		t.Fatal(startErr)
	}
	if t.Failed() {
		return
	}

	logger := NewTelemetryLogger(root)
	first, _, err := logger.ScopedDigest(context.Background(), eventbus.HostClaude, TelemetrySession, telemetryFixtureIdentity.Session)
	if err != nil || first.KeyGen != 1 || len(first.Scope) != 32 || len(first.Digest) != 64 {
		t.Fatalf("no committed generation 1 key: %v", err)
	}
	files, err := filepath.Glob(filepath.Join(logger.Dir, "*.jsonl"))
	if err != nil || len(files) < 2 {
		t.Fatal("cross-process rotation did not execute")
	}
	count := 0
	for _, path := range files {
		body, err := os.ReadFile(path)
		if err != nil || len(body) == 0 || body[len(body)-1] != '\n' {
			t.Fatal("missing or partial JSONL")
		}
		for _, line := range bytes.Split(body[:len(body)-1], []byte("\n")) {
			var event TelemetryEvent
			if json.Unmarshal(line, &event) != nil || event.KeyGen != first.KeyGen ||
				event.Scope != first.Scope || event.SessionHash != first.Digest || event.EntityID != "playbook."+scene {
				t.Fatal("child row disagrees with the committed generation and digest")
			}
			count++
		}
	}
	if count != processes {
		t.Fatalf("committed records = %d, want %d", count, processes)
	}
	t.Logf("%d independent processes, %d archives, %d records checked against generation 1 on disk", processes, len(files)-1, count)
}

func TestTelemetryShortWriteKeepsExistingRecords(t *testing.T) {
	root := os.Getenv("YCT_TEST_TELEMETRY_SHORT_ROOT")
	if root != "" {
		logger := NewTelemetryLogger(root)
		var limit syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(logger.EventsPath())
		if err != nil {
			t.Fatal(err)
		}
		limit.Cur = uint64(info.Size() + 32)
		if runtime.GOOS == "darwin" {
			// Darwin 以当前文件偏移量而非 O_APPEND 的实际位置检查写入上限。
			limit.Cur = 32
		}
		signal.Ignore(syscall.SIGXFSZ)
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		err = logTelemetryFixture(logger, "cache.local_vs_distributed", 1)
		if !errors.Is(err, ErrTelemetryShortWrite) {
			t.Fatalf("expected physical short write, got %v", err)
		}
		if runtime.GOOS == "darwin" && !errors.Is(err, ErrTelemetryCorrupt) {
			t.Fatalf("expected rollback failure under file size limit, got %v", err)
		}
		return
	}
	root = t.TempDir()
	logger := NewTelemetryLogger(root)
	if err := logTelemetryFixture(logger, "cache.hotkey_and_stampede", 0); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(logger.EventsPath())
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestTelemetryShortWriteKeepsExistingRecords$")
	cmd.Env = append(os.Environ(), "YCT_TEST_TELEMETRY_SHORT_ROOT="+root, "GORACE=atexit_sleep_ms=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("short write process: %v %s", err, output)
	}
	after, err := os.ReadFile(logger.EventsPath())
	if runtime.GOOS == "darwin" {
		if err != nil || len(after) <= len(before) || !bytes.HasPrefix(after, before) {
			t.Fatal("short write damaged committed rows or failed to leave a partial tail")
		}
		if err := logTelemetryFixture(logger, "cache.local_vs_distributed", 2); !errors.Is(err, ErrTelemetryCorrupt) {
			t.Fatalf("expected corrupt tail rejection, got %v", err)
		}
		current, err := os.ReadFile(logger.EventsPath())
		if err != nil || !bytes.Equal(after, current) {
			t.Fatal("rejected append modified the damaged log")
		}
		return
	}
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("short write corrupted the committed log")
	}
	if err := logTelemetryFixture(logger, "cache.local_vs_distributed", 2); err != nil {
		t.Fatal(err)
	}
}
