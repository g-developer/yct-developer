package eventbus

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNormalizeCodexAllEventsAndSpikeS2Invariants(t *testing.T) {
	t.Run("SessionStart_and_SubagentStart", func(t *testing.T) {
		raw := []byte(`{"hook_event_name":"SubagentStart","session_id":"codex-sess-1","agent_id":"sub-42","cwd":"/repo","source":"startup"}`)
		env, err := NormalizeCodex(raw, "/repo", 0)
		if err != nil {
			t.Fatalf("NormalizeCodex SubagentStart: %v", err)
		}
		if env.Host != HostCodex || env.RawEvent != "SessionStart" || env.FSMTrigger != StateS0SessionInit {
			t.Fatalf("unexpected envelope: %+v", env)
		}
		if env.ContextID != "codex-sess-1:sub-42" {
			t.Fatalf("expected subagent context isolation codex-sess-1:sub-42, got %q", env.ContextID)
		}
		if !env.HostCapabilities.SupportsSyncInject || !env.HostCapabilities.SupportsPreToolDeny || env.HostCapabilities.SupportsPostToolFailure {
			t.Fatalf("unexpected Codex capabilities: %+v", env.HostCapabilities)
		}
	})

	t.Run("UserPromptSubmit", func(t *testing.T) {
		raw := []byte(`{"hook_event_name":"UserPromptSubmit","session_id":"codex-sess-1","turn_id":"t1","cwd":"/repo","prompt":"优化并发锁和连接池"}`)
		env, err := NormalizeCodex(raw, "/repo", 1)
		if err != nil {
			t.Fatalf("NormalizeCodex UserPromptSubmit: %v", err)
		}
		if env.FSMTrigger != StateS1IntentReceived || env.PromptText == nil || !strings.Contains(*env.PromptText, "并发锁") {
			t.Fatalf("unexpected S1 envelope: %+v", env)
		}
	})

	t.Run("PreToolUse_apply_patch_local_and_snippet", func(t *testing.T) {
		raw := []byte(`{
			"hook_event_name":"PreToolUse",
			"session_id":"codex-sess-1",
			"cwd":"/repo",
			"workspace_cwd":"/repo",
			"tool_name":"apply_patch",
			"tool_use_id":"tu-1",
			"parent_tool_use_id":"call-ap-1",
			"tool_target_is_remote":false,
			"tool_input":{"command":"*** Begin Patch\n*** Update File: pkg/worker.go\n@@\n+mu.Lock()\n+http.Get(u)\n*** Add File: deploy/k8s.yaml\n+apiVersion: apps/v1\n+kind: Deployment\n*** End Patch"}
		}`)
		env, err := NormalizeCodex(raw, "/repo", 1)
		if err != nil {
			t.Fatalf("NormalizeCodex PreToolUse apply_patch: %v", err)
		}
		if env.FSMTrigger != StateS2ContractTouched || env.ToolTargetIsRemote {
			t.Fatalf("unexpected S2 envelope: %+v", env)
		}
		if len(env.TouchedFiles) != 2 || env.TouchedFiles[0] != "pkg/worker.go" || env.TouchedFiles[1] != "deploy/k8s.yaml" {
			t.Fatalf("expected 2 extracted apply_patch files, got %v", env.TouchedFiles)
		}
		if !strings.Contains(env.PreEditSnippet, "mu.Lock()") {
			t.Fatalf("expected pre-edit snippet captured, got %q", env.PreEditSnippet)
		}
	})

	t.Run("PreToolUse_keeps_raw_paths_out_of_wire_envelope", func(t *testing.T) {
		raw := []byte(`{"hook_event_name":"PreToolUse","session_id":"codex-paths","tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Update File: V0001_init.sql\n*** Move to: a/linked_nested/../V0001_init.sql\n*** End Patch"}}`)
		env, err := NormalizeCodex(raw, "/repo", 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(env.TouchedFiles) != 1 || env.TouchedFiles[0] != "V0001_init.sql" {
			t.Fatalf("legacy paths changed: %v", env.TouchedFiles)
		}
		if len(env.RawTouchedFiles) != 2 || env.RawTouchedFiles[1] != "a/linked_nested/../V0001_init.sql" {
			t.Fatalf("distinct tool paths were lost: %v", env.RawTouchedFiles)
		}
		wire, err := json.Marshal(env)
		if err != nil || strings.Contains(string(wire), "linked_nested") {
			t.Fatalf("internal path leaked into wire envelope: %s (%v)", wire, err)
		}
	})

	t.Run("RemoteToolGuard_NeverTouchesLocalFilesOrWorktree", func(t *testing.T) {
		for _, evName := range []string{"PreToolUse", "PostToolUse"} {
			raw := []byte(`{
				"hook_event_name":"` + evName + `",
				"session_id":"codex-remote-1",
				"cwd":"/repo",
				"tool_name":"apply_patch",
				"tool_target_is_remote":true,
				"tool_input":{"command":"*** Begin Patch\n*** Update File: secret.go\n*** End Patch"},
				"tool_response":"Exit code: 0\nM secret.go\n"
			}`)
			env, err := NormalizeCodex(raw, "/repo", 1)
			if err != nil {
				t.Fatalf("NormalizeCodex remote %s: %v", evName, err)
			}
			if !env.ToolTargetIsRemote {
				t.Fatalf("expected ToolTargetIsRemote=true")
			}
			if len(env.TouchedFiles) != 0 || len(env.RawTouchedFiles) != 0 || env.NeedsWorktreeScan {
				t.Fatalf("remote tool violated Spike S-2 guard: touched=%v raw=%v scan=%v", env.TouchedFiles, env.RawTouchedFiles, env.NeedsWorktreeScan)
			}
		}
	})

	t.Run("PostToolUse_Bash_S4_DeterministicSignatureWithoutExitCode", func(t *testing.T) {
		// Spike S-2 §4.2: Codex Bash tool_response omits structured exit_code on non-zero failure.
		raw := []byte(`{
			"hook_event_name":"PostToolUse",
			"session_id":"codex-s4-1",
			"cwd":"/repo",
			"tool_name":"Bash",
			"tool_use_id":"call-2",
			"tool_input":{"command":"go test -race ./..."},
			"tool_response":"==================\nWARNING: DATA RACE\nWrite at 0x00c000012340 by goroutine 7\n"
		}`)
		env, err := NormalizeCodex(raw, "/repo", 1)
		if err != nil {
			t.Fatalf("NormalizeCodex PostToolUse Bash S4: %v", err)
		}
		if env.FSMTrigger != StateS4DebuggingFailure || env.CmdErrorExcerpt == nil || !strings.Contains(*env.CmdErrorExcerpt, "WARNING: DATA RACE") {
			t.Fatalf("expected S4 trigger on deterministic signature, got trigger=%s excerpt=%v", env.FSMTrigger, env.CmdErrorExcerpt)
		}
		if !env.NeedsWorktreeScan {
			t.Fatalf("expected Bash PostToolUse to mark NeedsWorktreeScan=true")
		}
	})

	t.Run("PostToolUse_apply_patch_ResponseFallbackFiles", func(t *testing.T) {
		raw := []byte(`{
			"hook_event_name":"PostToolUse",
			"session_id":"codex-ap-resp",
			"cwd":"/repo",
			"tool_name":"apply_patch",
			"tool_input":{},
			"tool_response":"Exit code: 0\nOutput:\nSuccess. Updated the following files:\nM service/OrderService.java\n"
		}`)
		env, err := NormalizeCodex(raw, "/repo", 1)
		if err != nil {
			t.Fatalf("NormalizeCodex apply_patch fallback: %v", err)
		}
		if env.FSMTrigger != StateS3CodingInFlight || len(env.TouchedFiles) != 1 || env.TouchedFiles[0] != "service/OrderService.java" {
			t.Fatalf("expected fallback file extraction, got trigger=%s files=%v", env.FSMTrigger, env.TouchedFiles)
		}
	})

	t.Run("PostToolUse_ResponseFallbackKeepsTraversal", func(t *testing.T) {
		raw := []byte(`{"hook_event_name":"PostToolUse","session_id":"codex-ap-resp","cwd":"/repo","tool_name":"apply_patch","tool_input":{},"tool_response":"Exit code: 0\nM linked_nested/../client.go\n"}`)
		env, err := NormalizeCodex(raw, "/repo", 1)
		if err != nil || len(env.TouchedFiles) != 1 || env.TouchedFiles[0] != "client.go" ||
			len(env.RawTouchedFiles) != 1 || env.RawTouchedFiles[0] != "linked_nested/../client.go" {
			t.Fatalf("fallback changed wire spelling or lost tool path: wire=%v raw=%v err=%v", env.TouchedFiles, env.RawTouchedFiles, err)
		}
	})

	t.Run("Stop_SubagentStop_and_Interrupt_Guards", func(t *testing.T) {
		rawStopActive := []byte(`{"hook_event_name":"Stop","session_id":"codex-stop-1","stop_hook_active":true,"cwd":"/repo"}`)
		envActive, err := NormalizeCodex(rawStopActive, "/repo", 1)
		if err != nil || !envActive.StopLoopGuard || envActive.FSMTrigger != StateS5PreDeliveryStop {
			t.Fatalf("expected stop_hook_active=true -> StopLoopGuard=true: %+v err=%v", envActive, err)
		}

		rawSubStop := []byte(`{"hook_event_name":"SubagentStop","session_id":"codex-stop-1","agent_id":"worker-9","stop_hook_active":false,"cwd":"/repo"}`)
		envSub, err := NormalizeCodex(rawSubStop, "/repo", 1)
		if err != nil || envSub.ContextID != "codex-stop-1:worker-9" || envSub.StopLoopGuard {
			t.Fatalf("unexpected SubagentStop envelope: %+v err=%v", envSub, err)
		}

		rawInterrupt := []byte(`{"hook_event_name":"Interrupt","session_id":"codex-stop-1","cwd":"/repo"}`)
		envInt, err := NormalizeCodex(rawInterrupt, "/repo", 1)
		if err != nil || !envInt.StopLoopGuard || envInt.RawEvent != "Interrupt" {
			t.Fatalf("expected Interrupt -> non-blocking StopLoopGuard=true: %+v err=%v", envInt, err)
		}
	})

	t.Run("FormatCodexResponse_Schemas", func(t *testing.T) {
		b, err := FormatCodexResponse("PreToolUse", HostOutput{Decision: "deny", Reason: "committed migration"})
		if err != nil {
			t.Fatal(err)
		}
		var pre map[string]any
		if err := json.Unmarshal(b, &pre); err != nil {
			t.Fatal(err)
		}
		hso := pre["hookSpecificOutput"].(map[string]any)
		if hso["hookEventName"] != "PreToolUse" || hso["permissionDecision"] != "deny" {
			t.Fatalf("unexpected PreToolUse deny JSON: %s", b)
		}

		b, err = FormatCodexResponse("PreToolUse", HostOutput{InjectMessages: []string{"[S2] check lock"}})
		if err != nil || !strings.Contains(string(b), `"additionalContext"`) {
			t.Fatalf("unexpected PreToolUse inject JSON: %s err=%v", b, err)
		}

		b, err = FormatCodexResponse("Stop", HostOutput{Decision: "block", Reason: "open audit_required"})
		if err != nil || !strings.Contains(string(b), `"decision":"block"`) {
			t.Fatalf("unexpected Stop block JSON: %s err=%v", b, err)
		}

		b, err = FormatCodexResponse("Interrupt", HostOutput{Decision: "block", Reason: "must not block", StopAdvisory: "interrupted"})
		if err != nil || strings.Contains(string(b), `"decision"`) || !strings.Contains(string(b), `"systemMessage"`) {
			t.Fatalf("Interrupt must never emit decision:block: %s err=%v", b, err)
		}
	})
}
