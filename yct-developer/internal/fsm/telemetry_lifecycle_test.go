package fsm

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
)

func TestEditTelemetryExpiredHostDeadline(t *testing.T) {
	repo := t.TempDir()
	payload := []byte(`{"hook_event_name":"PreToolUse","session_id":"synthetic-deadline","tool_use_id":"test-id","tool_name":"Write","tool_input":{"file_path":"client.go","content":"package sample"}}`)
	var coreOutput []byte
	for _, expired := range []bool{false, true} {
		engine, err := NewEngine(EngineOptions{RepoRoot: repo, StateRoot: t.TempDir(), SessionVersion: SessionV3})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		if expired {
			ctx = WithTelemetryDeadline(ctx, time.Now().Add(-time.Millisecond))
		} else {
			ctx = WithTelemetryDeadline(ctx, time.Now().Add(time.Minute))
		}
		result, err := engine.HandleRawEvent(ctx, eventbus.HostClaude, "", payload)
		if err != nil || result.ExitCode != 0 {
			t.Fatalf("core callback failed: exit=%d, err=%v", result.ExitCode, err)
		}
		_, found, err := engine.Store().LoadReadOnly(eventbus.HostClaude, "synthetic-deadline", engine.RepoHash())
		if err != nil || !found {
			t.Fatalf("core session was not committed: found=%t err=%v", found, err)
		}
		log, err := os.ReadFile(engine.Telemetry().EventsPath())
		if !expired {
			if err != nil || !bytes.Contains(log, []byte(`"lifecycle":"observed"`)) {
				t.Fatalf("control callback was not recorded: %v", err)
			}
			coreOutput = result.StdoutJSON
		} else if !os.IsNotExist(err) || !bytes.Equal(coreOutput, result.StdoutJSON) {
			t.Fatalf("expired telemetry budget changed core output or left a log: %v", err)
		}
	}
}
