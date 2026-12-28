package eventbus

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ClaudeBackgroundTask represents a running background task/subagent in Claude Stop payloads (Spike S-3 §3.4).
type ClaudeBackgroundTask struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Status      string `json:"status"`
	Description string `json:"description"`
	AgentType   string `json:"agent_type"`
}

// ClaudePayload decodes Claude Code (2.1.325) snake_case JSON stdin payloads
// strictly conforming to Spike S-3 frozen empirical observations.
type ClaudePayload struct {
	HookEventName       string                 `json:"hook_event_name"`
	SessionID           string                 `json:"session_id"`
	AgentID             string                 `json:"agent_id"`
	AgentType           string                 `json:"agent_type"`
	TranscriptPath      string                 `json:"transcript_path"`
	AgentTranscriptPath string                 `json:"agent_transcript_path"`
	CWD                 string                 `json:"cwd"`
	Prompt              string                 `json:"prompt"`
	ToolName            string                 `json:"tool_name"`
	ToolUseID           string                 `json:"tool_use_id"`
	ToolInput           map[string]any         `json:"tool_input"`
	ToolResponse        json.RawMessage        `json:"tool_response"`
	Error               string                 `json:"error"`
	IsInterrupt         bool                   `json:"is_interrupt"`
	StopHookActive      bool                   `json:"stop_hook_active"`
	LastAssistantMsg    string                 `json:"last_assistant_message"`
	BackgroundTasks     []ClaudeBackgroundTask `json:"background_tasks"`
}

var claudeExitCodeRe = regexp.MustCompile(`(?m)^Exit code (\d+)\b`)

// ClaudeCapabilities returns the honest capability profile verified in Spike S-3.
func ClaudeCapabilities() HostCapabilities {
	return HostCapabilities{
		SupportsSyncInject:      true,
		SupportsPreToolDeny:     true,
		PreToolDenyReliability:  "enforced",
		UsesDeferredQueue:       false,
		SupportsPostToolFailure: true,
	}
}

type claudeEventHandler func(env *EnvelopeV2, p ClaudePayload, repoRoot string)

var claudeEventHandlers = map[string]claudeEventHandler{
	"SessionStart": func(env *EnvelopeV2, _ ClaudePayload, _ string) {
		env.FSMTrigger = StateS0SessionInit
	},
	"UserPromptSubmit": func(env *EnvelopeV2, p ClaudePayload, _ string) {
		env.FSMTrigger = StateS1IntentReceived
		if strings.TrimSpace(p.Prompt) != "" {
			env.PromptText = strPtr(truncateString(p.Prompt, 4000))
		}
	},
	"PreToolUse": func(env *EnvelopeV2, p ClaudePayload, repoRoot string) {
		env.FSMTrigger = StateS2ContractTouched
		applyClaudeTool(env, p, repoRoot)
	},
	"PostToolUse": func(env *EnvelopeV2, p ClaudePayload, repoRoot string) {
		env.FSMTrigger = StateS3CodingInFlight
		applyClaudeTool(env, p, repoRoot)
		classifyClaudePostToolUse(env, p)
	},
	"PostToolUseFailure": func(env *EnvelopeV2, p ClaudePayload, repoRoot string) {
		env.FSMTrigger = StateS4DebuggingFailure
		applyClaudeTool(env, p, repoRoot)
		classifyClaudePostToolUseFailure(env, p)
	},
	"ContextCompact": func(env *EnvelopeV2, _ ClaudePayload, _ string) {
		env.RawEvent = "ContextCompact"
		env.FSMTrigger = StateS0SessionInit
	},
	"PreCompact": func(env *EnvelopeV2, _ ClaudePayload, _ string) {
		env.RawEvent = "ContextCompact"
		env.FSMTrigger = StateS0SessionInit
	},
	"PostCompact": func(env *EnvelopeV2, _ ClaudePayload, _ string) {
		env.RawEvent = "ContextCompact"
		env.FSMTrigger = StateS0SessionInit
	},
	"Stop":         handleClaudeStop,
	"SubagentStop": handleClaudeStop,
}

func handleClaudeStop(env *EnvelopeV2, p ClaudePayload, _ string) {
	env.RawEvent = "Stop"
	env.FSMTrigger = StateS5PreDeliveryStop
	hasRunningBg := hasRunningClaudeTask(p.BackgroundTasks)
	env.SubagentActive = hasRunningBg
	if p.StopHookActive || hasRunningBg {
		env.StopLoopGuard = true
	}
}

func hasRunningClaudeTask(tasks []ClaudeBackgroundTask) bool {
	for _, bg := range tasks {
		if strings.EqualFold(bg.Status, "running") {
			return true
		}
	}
	return false
}

// NormalizeClaude converts a Claude Code snake_case JSON stdin payload into YCTEventEnvelopeV2.
func NormalizeClaude(raw []byte, repoRoot string, currentTurn int) (EnvelopeV2, error) {
	var p ClaudePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return EnvelopeV2{}, fmt.Errorf("parse claude hook payload: %w", err)
	}
	handler, ok := claudeEventHandlers[p.HookEventName]
	if !ok {
		return EnvelopeV2{}, fmt.Errorf("unsupported claude hook_event_name %q", p.HookEventName)
	}
	now := time.Now().UTC()
	sid := strings.TrimSpace(p.SessionID)
	if len(sid) < 4 {
		sid = "claude-default-session"
	}
	contextID := sid
	if aid := strings.TrimSpace(p.AgentID); aid != "" {
		contextID = sid + ":" + aid
	}
	cwd := firstNonEmptyEventStr(strings.TrimSpace(p.CWD), repoRoot, ".")
	env := EnvelopeV2{
		SchemaVersion:    EnvelopeSchemaVersion,
		EventID:          newEventID(HostClaude, now),
		ReceivedAt:       now.Format(time.RFC3339),
		Host:             HostClaude,
		RawEvent:         p.HookEventName,
		SessionID:        sid,
		ContextID:        contextID,
		CWD:              cwd,
		TurnIndex:        currentTurn,
		TouchedFiles:     []string{},
		HostCapabilities: ClaudeCapabilities(),
	}
	if tp := strings.TrimSpace(p.TranscriptPath); tp != "" {
		env.TranscriptPath = strPtr(tp)
	}
	handler(&env, p, repoRoot)
	return env, nil
}

func applyClaudeTool(env *EnvelopeV2, p ClaudePayload, repoRoot string) {
	if p.ToolName != "" {
		env.ToolName = strPtr(p.ToolName)
	}
	if p.ToolUseID != "" {
		env.ToolCallID = strPtr(p.ToolUseID)
	}
	mapped := ExtractClosedToolArgs(HostClaude, p.ToolName, p.ToolInput, repoRoot)
	env.RawTouchedFiles = mapped.RawTouchedFiles
	if len(mapped.TouchedFiles) > 0 {
		env.TouchedFiles = mapped.TouchedFiles
	}
	if mapped.CmdLine != "" {
		env.CmdLine = strPtr(truncateString(mapped.CmdLine, 2000))
	}
	if mapped.PreEditSnippet != "" {
		env.PreEditSnippet = mapped.PreEditSnippet
	}
	env.NeedsWorktreeScan = mapped.NeedsWorktreeScan
	if mapped.UnknownEditTool {
		env.UnknownEditTool = p.ToolName
	}
}

func classifyClaudePostToolUse(env *EnvelopeV2, p ClaudePayload) {
	if p.ToolName != "Bash" || len(p.ToolResponse) == 0 {
		env.ToolInvocationOutcome = strPtr(OutcomeToolSucceeded)
		return
	}
	var respObj struct {
		Stdout      string `json:"stdout"`
		Stderr      string `json:"stderr"`
		ExitCode    *int   `json:"exit_code"`
		Interrupted bool   `json:"interrupted"`
	}
	if err := json.Unmarshal(p.ToolResponse, &respObj); err == nil {
		if respObj.ExitCode != nil {
			env.CmdExitCode = intPtr(*respObj.ExitCode)
			env.ExitSource = strPtr(ExitSourceStructuredExitCode)
			if *respObj.ExitCode != 0 {
				env.ToolInvocationOutcome = strPtr(OutcomeToolSucceededNonZeroCmd)
				combined := strings.TrimSpace(respObj.Stderr + "\n" + respObj.Stdout)
				env.CmdErrorExcerpt = strPtr(truncateString(TailErrorExcerpt(combined, 60, 4096), 2000))
				env.FSMTrigger = StateS4DebuggingFailure
				return
			}
		} else {
			env.CmdExitCode = intPtr(0)
			env.ExitSource = strPtr(ExitSourceStructuredExitCode)
		}
		if strings.TrimSpace(respObj.Stderr) != "" {
			env.CmdErrorExcerpt = strPtr(truncateString(TailErrorExcerpt(respObj.Stderr, 60, 4096), 2000))
		}
	}
	env.ToolInvocationOutcome = strPtr(OutcomeToolSucceeded)
}

func classifyClaudePostToolUseFailure(env *EnvelopeV2, p ClaudePayload) {
	errText := strings.TrimSpace(p.Error)
	if p.IsInterrupt {
		env.ToolInvocationOutcome = strPtr(OutcomeToolCanceled)
		if errText != "" {
			env.CmdErrorExcerpt = strPtr(truncateString(TailErrorExcerpt(errText, 60, 4096), 2000))
		}
		return
	}
	if p.ToolName == "Bash" {
		if m := claudeExitCodeRe.FindStringSubmatch(errText); len(m) >= 2 {
			if code, err := strconv.Atoi(m[1]); err == nil {
				env.CmdExitCode = intPtr(code)
				env.ExitSource = strPtr(ExitSourceProseExitLine)
				env.ToolInvocationOutcome = strPtr(OutcomeToolSucceededNonZeroCmd)
				env.CmdErrorExcerpt = strPtr(truncateString(TailErrorExcerpt(errText, 60, 4096), 2000))
				return
			}
		}
	}
	env.ToolInvocationOutcome = strPtr(OutcomeToolFailed)
	if errText != "" {
		env.CmdErrorExcerpt = strPtr(truncateString(TailErrorExcerpt(errText, 60, 4096), 2000))
	}
}

var claudeResponseFormatters = map[string]func(string, HostOutput) ([]byte, error){
	"SessionStart":       func(string, HostOutput) ([]byte, error) { return []byte("{}"), nil },
	"ContextCompact":     func(string, HostOutput) ([]byte, error) { return []byte("{}"), nil },
	"UserPromptSubmit":   formatClaudeAdditionalContext,
	"PostToolUse":        formatClaudeAdditionalContext,
	"PostToolUseFailure": formatClaudeAdditionalContext,
	"PreToolUse":         formatClaudePreToolUse,
	"Stop":               formatClaudeStop,
}

// FormatClaudeResponse renders HostOutput strictly conforming to Claude Code 2.1.325 hook output protocol.
func FormatClaudeResponse(rawEvent string, out HostOutput) ([]byte, error) {
	if fn, ok := claudeResponseFormatters[rawEvent]; ok {
		return fn(rawEvent, out)
	}
	return []byte("{}"), nil
}

func formatClaudeAdditionalContext(rawEvent string, out HostOutput) ([]byte, error) {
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

func formatClaudePreToolUse(_ string, out HostOutput) ([]byte, error) {
	if out.Decision == "deny" {
		return json.Marshal(map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":            "PreToolUse",
				"permissionDecision":       "deny",
				"permissionDecisionReason": out.Reason,
			},
		})
	}
	return formatClaudeAdditionalContext("PreToolUse", out)
}

func formatClaudeStop(_ string, out HostOutput) ([]byte, error) {
	if out.Decision == "block" && strings.TrimSpace(out.Reason) != "" {
		return json.Marshal(map[string]any{"decision": "block", "reason": out.Reason})
	}
	if strings.TrimSpace(out.StopAdvisory) != "" {
		return json.Marshal(map[string]any{"systemMessage": out.StopAdvisory})
	}
	return []byte("{}"), nil
}
