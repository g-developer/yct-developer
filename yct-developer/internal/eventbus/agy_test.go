package eventbus

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgyTranscriptCorrelationBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, body, source string
		step, code         int
		hasCode            bool
	}{
		{"structured_wins", "{\"step_index\":4,\"exit_code\":0,\"content\":\"Command exited with code 1\\nWARNING: DATA RACE\"}\n", ExitSourceStructuredExitCode, 4, 0, true},
		{"different_step_abstains", "{\"step_index\":3,\"exit_code\":1,\"content\":\"WARNING: DATA RACE\"}\n", ExitSourceUncorrelatedAbstain, 4, 0, false},
		{"background_is_unobservable", "{\"step_index\":4,\"exit_code\":null,\"content\":\"Command exited with code 1\"}\n", ExitSourceUnobservableBackground, 4, 0, false},
		{"oversize_abstains", "{\"step_index\":4,\"exit_code\":1,\"content\":\"" + strings.Repeat("x", AGYTranscriptWindowBytes+20) + "\"}\n", ExitSourceUncorrelatedAbstain, 4, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "transcript.jsonl")
			if err := os.WriteFile(path, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			got := CorrelateAGYTranscriptByStepIdx(path, tc.step)
			if got.HasExitCode != tc.hasCode || got.ExitCode != tc.code || got.ExitSource != tc.source {
				t.Fatalf("unexpected correlation: %+v", got)
			}
			if !tc.hasCode && got.Excerpt != "" {
				t.Fatalf("abstention guessed output: %+v", got)
			}
		})
	}
}

func TestAgyArgsMappingClosedTable(t *testing.T) {
	for _, name := range []string{"edit_file", "write_file", "write_to_file", "replace_file_content", "multi_replace_file_content"} {
		key := "TargetFile"
		if name == "edit_file" || name == "write_file" {
			key = "Path"
		}
		got := ExtractClosedToolArgs(HostAGY, name, map[string]any{key: "client.go"}, "/tmp/example")
		if !got.Known || !got.IsEditTool || len(got.TouchedFiles) != 1 || got.TouchedFiles[0] != "client.go" {
			t.Fatalf("%s: %+v", name, got)
		}
	}
	got := ExtractClosedToolArgs(HostAGY, "new_edit_tool", nil, "/tmp/example")
	if !got.UnknownEditTool || !got.NeedsWorktreeScan {
		t.Fatalf("unknown edit silently ignored: %+v", got)
	}
}

func TestClaudeToolFailureDistinctFromNonzeroCommand(t *testing.T) {
	for _, tc := range []struct {
		event  string
		fields map[string]any
		want   string
	}{
		{"PostToolUse", map[string]any{"tool_response": map[string]any{"exit_code": 1, "stderr": "WARNING: DATA RACE"}}, OutcomeToolSucceededNonZeroCmd},
		{"PostToolUseFailure", map[string]any{"error": "tool unavailable"}, OutcomeToolFailed},
	} {
		p := map[string]any{"hook_event_name": tc.event, "session_id": "runtime-claude", "tool_name": "Bash"}
		for k, v := range tc.fields {
			p[k] = v
		}
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		env, err := NormalizeClaude(raw, t.TempDir(), 1)
		if err != nil || env.ToolInvocationOutcome == nil || *env.ToolInvocationOutcome != tc.want || env.FSMTrigger != StateS4DebuggingFailure {
			t.Fatalf("%s: %+v %v", tc.event, env, err)
		}
	}
}
