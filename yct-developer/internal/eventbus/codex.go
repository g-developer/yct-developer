package eventbus

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// CodexPayload decodes Codex CLI (0.177.4) snake_case JSON stdin payloads
// strictly conforming to Spike S-2 frozen empirical observations (eval/spikes/S-2.md).
type CodexPayload struct {
	HookEventName       string          `json:"hook_event_name"`
	SessionID           string          `json:"session_id"`
	TurnID              string          `json:"turn_id"`
	TranscriptPath      string          `json:"transcript_path"`
	AgentTranscriptPath string          `json:"agent_transcript_path"`
	CWD                 string          `json:"cwd"`
	WorkspaceCWD        string          `json:"workspace_cwd"`
	Model               string          `json:"model"`
	PermissionMode      string          `json:"permission_mode"`
	Source              string          `json:"source"`
	Prompt              string          `json:"prompt"`
	ToolName            string          `json:"tool_name"`
	ToolUseID           string          `json:"tool_use_id"`
	ParentToolUseID     string          `json:"parent_tool_use_id"`
	ToolInput           map[string]any  `json:"tool_input"`
	ToolResponse        json.RawMessage `json:"tool_response"`
	ToolTargetIsRemote  bool            `json:"tool_target_is_remote"`
	AgentID             string          `json:"agent_id"`
	AgentType           string          `json:"agent_type"`
	StopHookActive      bool            `json:"stop_hook_active"`
	LastAssistantMsg    string          `json:"last_assistant_message"`
}

var (
	codexExitCodeRe      = regexp.MustCompile(`(?m)^Exit code:\s*(\d+)\b`)
	codexUpdatedFileRe   = regexp.MustCompile(`(?m)^[AMD]\s+(.+)$`)
	codexS4Deterministic = regexp.MustCompile(`(?i)WARNING:\s+DATA RACE|concurrent map (?:read and )?write|fatal error:\s+all goroutines are asleep\s*-\s*deadlock!|Error 1213\b|Deadlock found when trying to get lock|SQLSTATE\s+40P01|deadlock detected|context deadline exceeded|i/o timeout|Client\.Timeout exceeded|\bETIMEDOUT\b|ReadTimeoutError|sql:\s+no rows in result set|pgx\.ErrNoRows|duplicate key value violates unique|lock wait timeout|could not serialize|connection reset by peer|connection refused|too many connections|\bECONNREFUSED\b|\bECONNRESET\b|fatal error:\s+runtime:\s+out of memory|JavaScript heap out of memory|OutOfMemoryError|^panic:\s+|panic:\s+test timed out after|json:\s+cannot unmarshal|column\s+.+\s+does not exist`)
)

// CodexCapabilities returns the honest capability profile verified in Spike S-2 (codex-cli 0.177.4).
func CodexCapabilities() HostCapabilities {
	return HostCapabilities{
		SupportsSyncInject:      true,
		SupportsPreToolDeny:     true,
		PreToolDenyReliability:  "enforced",
		UsesDeferredQueue:       false,
		SupportsPostToolFailure: false,
	}
}

func containsPath(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

type codexEventHandler func(env *EnvelopeV2, p CodexPayload, repoRoot string)

var codexEventHandlers = map[string]codexEventHandler{
	"SessionStart":  handleCodexSessionStart,
	"SubagentStart": handleCodexSessionStart,
	"UserPromptSubmit": func(env *EnvelopeV2, p CodexPayload, _ string) {
		env.FSMTrigger = StateS1IntentReceived
		if strings.TrimSpace(p.Prompt) != "" {
			env.PromptText = strPtr(truncateString(p.Prompt, 4000))
		}
	},
	"PreToolUse": func(env *EnvelopeV2, p CodexPayload, repoRoot string) {
		env.FSMTrigger = StateS2ContractTouched
		applyCodexTool(env, p, repoRoot)
	},
	"PostToolUse": func(env *EnvelopeV2, p CodexPayload, repoRoot string) {
		env.FSMTrigger = StateS3CodingInFlight
		applyCodexTool(env, p, repoRoot)
		classifyCodexPostToolUse(env, p, repoRoot)
	},
	"ContextCompact": handleCodexCompact,
	"PreCompact":     handleCodexCompact,
	"PostCompact":    handleCodexCompact,
	"Stop":           handleCodexStop,
	"SubagentStop":   handleCodexStop,
	"Interrupt": func(env *EnvelopeV2, _ CodexPayload, _ string) {
		env.RawEvent = "Interrupt"
		env.FSMTrigger = StateS5PreDeliveryStop
		env.StopLoopGuard = true
	},
	"SessionEnd": func(env *EnvelopeV2, _ CodexPayload, _ string) {
		env.RawEvent = "Stop"
		env.FSMTrigger = StateS5PreDeliveryStop
		env.StopLoopGuard = true
	},
}

func handleCodexSessionStart(env *EnvelopeV2, _ CodexPayload, _ string) {
	env.RawEvent = "SessionStart"
	env.FSMTrigger = StateS0SessionInit
}

func handleCodexCompact(env *EnvelopeV2, _ CodexPayload, _ string) {
	env.RawEvent = "ContextCompact"
	env.FSMTrigger = StateS0SessionInit
}

func handleCodexStop(env *EnvelopeV2, p CodexPayload, _ string) {
	env.RawEvent = "Stop"
	env.FSMTrigger = StateS5PreDeliveryStop
	if p.StopHookActive {
		env.StopLoopGuard = true
	}
}

// NormalizeCodex converts a Codex CLI 0.177.4 snake_case JSON stdin payload into YCTEventEnvelopeV2.
func NormalizeCodex(raw []byte, repoRoot string, currentTurn int) (EnvelopeV2, error) {
	var p CodexPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return EnvelopeV2{}, fmt.Errorf("parse codex hook payload: %w", err)
	}
	handler, ok := codexEventHandlers[p.HookEventName]
	if !ok {
		return EnvelopeV2{}, fmt.Errorf("unsupported codex hook_event_name %q", p.HookEventName)
	}
	now := time.Now().UTC()
	sid := strings.TrimSpace(p.SessionID)
	if len(sid) < 4 {
		sid = "codex-default-session"
	}
	contextID := sid
	if aid := strings.TrimSpace(p.AgentID); aid != "" {
		contextID = sid + ":" + aid
	}
	cwd := firstNonEmptyEventStr(strings.TrimSpace(p.WorkspaceCWD), strings.TrimSpace(p.CWD), repoRoot, ".")
	env := EnvelopeV2{
		SchemaVersion:      EnvelopeSchemaVersion,
		EventID:            newEventID(HostCodex, now),
		ReceivedAt:         now.Format(time.RFC3339),
		Host:               HostCodex,
		RawEvent:           p.HookEventName,
		SessionID:          sid,
		ContextID:          contextID,
		CWD:                cwd,
		TurnIndex:          currentTurn,
		TouchedFiles:       []string{},
		HostCapabilities:   CodexCapabilities(),
		ToolTargetIsRemote: p.ToolTargetIsRemote,
	}
	if tp := firstNonEmptyEventStr(strings.TrimSpace(p.TranscriptPath), strings.TrimSpace(p.AgentTranscriptPath)); tp != "" {
		env.TranscriptPath = strPtr(tp)
	}
	handler(&env, p, repoRoot)
	return env, nil
}

func applyCodexTool(env *EnvelopeV2, p CodexPayload, repoRoot string) {
	if p.ToolName != "" {
		env.ToolName = strPtr(p.ToolName)
	}
	if p.ToolUseID != "" {
		env.ToolCallID = strPtr(p.ToolUseID)
	} else if p.ParentToolUseID != "" {
		env.ToolCallID = strPtr(p.ParentToolUseID)
		env.InheritedToolCallID = true
	}
	mapped := ExtractClosedToolArgs(HostCodex, p.ToolName, p.ToolInput, repoRoot)
	if mapped.CmdLine != "" {
		env.CmdLine = strPtr(truncateString(mapped.CmdLine, 2000))
	}
	if mapped.PreEditSnippet != "" {
		env.PreEditSnippet = mapped.PreEditSnippet
	}
	if mapped.UnknownEditTool {
		env.UnknownEditTool = p.ToolName
	}
	if p.ToolTargetIsRemote {
		env.TouchedFiles = []string{}
		env.RawTouchedFiles = nil
		env.NeedsWorktreeScan = false
		return
	}
	env.RawTouchedFiles = mapped.RawTouchedFiles
	if len(mapped.TouchedFiles) > 0 {
		env.TouchedFiles = mapped.TouchedFiles
	}
	env.NeedsWorktreeScan = mapped.NeedsWorktreeScan
}

func decodeCodexToolResponseText(raw json.RawMessage) (text string, exitCode *int) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, nil
	}
	var obj struct {
		Stdout   string `json:"stdout"`
		Stderr   string `json:"stderr"`
		Output   string `json:"output"`
		ExitCode *int   `json:"exit_code"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil {
		parts := make([]string, 0, 3)
		for _, field := range []string{obj.Stderr, obj.Stdout, obj.Output} {
			if strings.TrimSpace(field) != "" {
				parts = append(parts, field)
			}
		}
		return strings.Join(parts, "\n"), obj.ExitCode
	}
	return trimmed, nil
}

func classifyCodexPostToolUse(env *EnvelopeV2, p CodexPayload, repoRoot string) {
	respText, structCode := decodeCodexToolResponseText(p.ToolResponse)
	if p.ToolName == "apply_patch" && !p.ToolTargetIsRemote && len(env.TouchedFiles) == 0 && respText != "" {
		extractCodexPatchResponseFiles(env, respText, repoRoot)
	}
	if applyCodexExitOutcome(env, respText, structCode) {
		return
	}
	if applyCodexDeterministicS4(env, p.ToolName, respText) {
		return
	}
	env.ToolInvocationOutcome = strPtr(OutcomeToolSucceeded)
}

func extractCodexPatchResponseFiles(env *EnvelopeV2, respText, repoRoot string) {
	for _, m := range codexUpdatedFileRe.FindAllStringSubmatch(respText, -1) {
		if len(m) < 2 {
			continue
		}
		cand := strings.TrimSpace(m[1])
		if cand == "" {
			continue
		}
		if !containsPath(env.RawTouchedFiles, cand) {
			env.RawTouchedFiles = append(env.RawTouchedFiles, cand)
		}
		if filepath.IsAbs(cand) && repoRoot != "" {
			if rel, err := filepath.Rel(repoRoot, cand); err == nil && !strings.HasPrefix(rel, "..") {
				cand = rel
			}
		}
		cand = filepath.ToSlash(strings.TrimPrefix(filepath.Clean(cand), "./"))
		if cand != "" && !containsPath(env.TouchedFiles, cand) {
			env.TouchedFiles = append(env.TouchedFiles, cand)
		}
	}
}

func applyCodexExitOutcome(env *EnvelopeV2, respText string, structCode *int) bool {
	if structCode != nil {
		env.CmdExitCode = intPtr(*structCode)
		env.ExitSource = strPtr(ExitSourceStructuredExitCode)
		if *structCode != 0 {
			setCodexNonZeroOutcome(env, respText)
			return true
		}
		return false
	}
	if m := codexExitCodeRe.FindStringSubmatch(respText); len(m) >= 2 {
		if code, err := strconv.Atoi(m[1]); err == nil {
			env.CmdExitCode = intPtr(code)
			env.ExitSource = strPtr(ExitSourceProseExitLine)
			if code != 0 {
				setCodexNonZeroOutcome(env, respText)
				return true
			}
		}
	}
	return false
}

func setCodexNonZeroOutcome(env *EnvelopeV2, respText string) {
	env.ToolInvocationOutcome = strPtr(OutcomeToolSucceededNonZeroCmd)
	if tail := TailErrorExcerpt(respText, 60, 4096); tail != "" {
		env.CmdErrorExcerpt = strPtr(truncateString(tail, 2000))
	}
	env.FSMTrigger = StateS4DebuggingFailure
}

func applyCodexDeterministicS4(env *EnvelopeV2, toolName, respText string) bool {
	switch toolName {
	case "Bash", "shell_command", "exec_command", "write_stdin":
	default:
		return false
	}
	if strings.TrimSpace(respText) == "" {
		return false
	}
	tail := TailErrorExcerpt(respText, 60, 4096)
	if tail == "" || !codexS4Deterministic.MatchString(tail) {
		return false
	}
	env.CmdErrorExcerpt = strPtr(truncateString(tail, 2000))
	env.ToolInvocationOutcome = strPtr(OutcomeToolSucceededNonZeroCmd)
	env.FSMTrigger = StateS4DebuggingFailure
	return true
}

type codexDecisionHandler func(rawEvent string, out HostOutput) ([]byte, bool, error)

var codexDecisionHandlers = map[string]codexDecisionHandler{
	"block": func(_ string, out HostOutput) ([]byte, bool, error) {
		if strings.TrimSpace(out.Reason) == "" {
			return nil, false, nil
		}
		b, err := json.Marshal(map[string]any{"decision": "block", "reason": out.Reason})
		return b, true, err
	},
	"deny": func(rawEvent string, out HostOutput) ([]byte, bool, error) {
		b, err := json.Marshal(map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":            rawEvent,
				"permissionDecision":       "deny",
				"permissionDecisionReason": out.Reason,
			},
		})
		return b, true, err
	},
}

type codexResponseSpec struct {
	decisions   map[string]bool
	renderAllow func(rawEvent string, out HostOutput) ([]byte, error)
}

func renderCodexEmpty(_ string, _ HostOutput) ([]byte, error) {
	return []byte("{}"), nil
}

func renderCodexAdditionalContext(rawEvent string, out HostOutput) ([]byte, error) {
	joined := strings.TrimSpace(strings.Join(out.InjectMessages, "\n\n"))
	if joined == "" {
		return []byte("{}"), nil
	}
	return json.Marshal(map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":     rawEvent,
			"additionalContext": joined,
		},
	})
}

func renderCodexSystemMessage(_ string, out HostOutput) ([]byte, error) {
	if strings.TrimSpace(out.StopAdvisory) == "" {
		return []byte("{}"), nil
	}
	return json.Marshal(map[string]any{"systemMessage": out.StopAdvisory})
}

var codexResponseRegistry = map[string]codexResponseSpec{
	"ContextCompact":   {renderAllow: renderCodexEmpty},
	"SessionStart":     {renderAllow: renderCodexAdditionalContext},
	"UserPromptSubmit": {decisions: map[string]bool{"block": true}, renderAllow: renderCodexAdditionalContext},
	"PreToolUse":       {decisions: map[string]bool{"deny": true}, renderAllow: renderCodexAdditionalContext},
	"PostToolUse":      {decisions: map[string]bool{"block": true}, renderAllow: renderCodexAdditionalContext},
	"Stop":             {decisions: map[string]bool{"block": true}, renderAllow: renderCodexSystemMessage},
	"Interrupt":        {renderAllow: renderCodexSystemMessage},
}

// FormatCodexResponse renders HostOutput strictly conforming to Codex CLI 0.177.4 hook output schema (Spike S-2 §3).
func FormatCodexResponse(rawEvent string, out HostOutput) ([]byte, error) {
	spec, ok := codexResponseRegistry[rawEvent]
	if !ok {
		return []byte("{}"), nil
	}
	if spec.decisions[out.Decision] {
		if handler := codexDecisionHandlers[out.Decision]; handler != nil {
			if body, handled, err := handler(rawEvent, out); handled || err != nil {
				return body, err
			}
		}
	}
	return spec.renderAllow(rawEvent, out)
}
