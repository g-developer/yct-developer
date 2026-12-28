package eventbus

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// AGYPayload decodes Antigravity (agy 1.5.31) camelCase protojson stdin payloads
// strictly conforming to Spike S-1 frozen empirical observations.
type AGYPayload struct {
	HookEventName         string   `json:"hookEventName"`
	ConversationID        string   `json:"conversationId"`
	RootConversationID    string   `json:"rootConversationId"`
	CWD                   string   `json:"cwd"`
	WorkspacePaths        []string `json:"workspacePaths"`
	TranscriptPath        string   `json:"transcriptPath"`
	ArtifactDirectoryPath string   `json:"artifactDirectoryPath"`
	ModelName             string   `json:"modelName"`
	LastUserInput         string   `json:"lastUserInput"`

	InvocationNum   *int `json:"invocationNum"`
	InitialNumSteps *int `json:"initialNumSteps"`

	StepIdx  *int         `json:"stepIdx"`
	ToolCall *AGYToolCall `json:"toolCall"`
	Error    string       `json:"error"`
	Result   string       `json:"result"`

	ExecutionNum       *int   `json:"executionNum"`
	TerminationReason  string `json:"terminationReason"`
	FullyIdle          *bool  `json:"fullyIdle"`
	ContinuationActive bool   `json:"continuationActive"`
}

// AGYToolCall models AGY toolCall.{id, name, args}.
type AGYToolCall struct {
	ID   string         `json:"id"`
	Name string         `json:"name"`
	Args map[string]any `json:"args"`
}

// AGYCapabilities returns the honest capability profile verified in Spike S-1.
func AGYCapabilities() HostCapabilities {
	return HostCapabilities{
		SupportsSyncInject:      false,
		SupportsPreToolDeny:     true,
		PreToolDenyReliability:  "best_effort_fail_open",
		UsesDeferredQueue:       true,
		SupportsPostToolFailure: false,
	}
}

type agyEventHandler func(env *EnvelopeV2, p AGYPayload, repoRoot string)

var agyEventHandlers = map[string]agyEventHandler{
	"SessionStart": func(env *EnvelopeV2, _ AGYPayload, _ string) {
		env.FSMTrigger = StateS0SessionInit
	},
	"PreInvocation": func(env *EnvelopeV2, p AGYPayload, _ string) {
		env.FSMTrigger = StateS1IntentReceived
		if p.InvocationNum != nil && *p.InvocationNum == 0 && strings.TrimSpace(p.LastUserInput) != "" {
			env.PromptText = strPtr(truncateString(p.LastUserInput, 4000))
		}
	},
	"PostInvocation": func(env *EnvelopeV2, _ AGYPayload, _ string) {
		env.FSMTrigger = StateS3CodingInFlight
	},
	"PreToolUse": func(env *EnvelopeV2, p AGYPayload, repoRoot string) {
		env.FSMTrigger = StateS2ContractTouched
		applyAGYToolCall(env, p, repoRoot)
	},
	"PostToolUse": func(env *EnvelopeV2, p AGYPayload, repoRoot string) {
		env.FSMTrigger = StateS3CodingInFlight
		applyAGYToolCall(env, p, repoRoot)
		classifyAGYPostToolOutcome(env, p)
	},
	"ContextCompact": func(env *EnvelopeV2, _ AGYPayload, _ string) {
		env.FSMTrigger = StateS0SessionInit
	},
	"Stop": func(env *EnvelopeV2, p AGYPayload, _ string) {
		env.FSMTrigger = StateS5PreDeliveryStop
		if p.TerminationReason != "" && KnownAGYTerminationReasons[p.TerminationReason] {
			env.TerminationReason = strPtr(p.TerminationReason)
		}
		env.FullyIdle = p.FullyIdle
		if p.ContinuationActive || (p.FullyIdle != nil && !*p.FullyIdle) || (p.TerminationReason != "" && p.TerminationReason != "NO_TOOL_CALL") {
			env.StopLoopGuard = true
		}
	},
}

// NormalizeAGY converts an Antigravity camelCase protojson stdin payload into YCTEventEnvelopeV2.
func NormalizeAGY(raw []byte, repoRoot string, currentTurn int) (EnvelopeV2, error) {
	var p AGYPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return EnvelopeV2{}, fmt.Errorf("parse agy hook payload: %w", err)
	}
	handler, ok := agyEventHandlers[p.HookEventName]
	if !ok {
		return EnvelopeV2{}, fmt.Errorf("unsupported agy hookEventName %q", p.HookEventName)
	}
	now := time.Now().UTC()
	sid := strings.TrimSpace(p.ConversationID)
	if len(sid) < 4 {
		sid = "agy-default-session"
	}
	cwd := resolveAGYCWD(p, repoRoot)
	env := EnvelopeV2{
		SchemaVersion:    EnvelopeSchemaVersion,
		EventID:          newEventID(HostAGY, now),
		ReceivedAt:       now.Format(time.RFC3339),
		Host:             HostAGY,
		RawEvent:         p.HookEventName,
		SessionID:        sid,
		ContextID:        sid,
		CWD:              cwd,
		TurnIndex:        currentTurn,
		InvocationNum:    p.InvocationNum,
		StepIdx:          p.StepIdx,
		TouchedFiles:     []string{},
		HostCapabilities: AGYCapabilities(),
		WorkspacePaths:   p.WorkspacePaths,
	}
	if tp := strings.TrimSpace(p.TranscriptPath); tp != "" {
		env.TranscriptPath = strPtr(tp)
	}
	handler(&env, p, repoRoot)
	return env, nil
}

func resolveAGYCWD(p AGYPayload, repoRoot string) string {
	if cwd := strings.TrimSpace(p.CWD); cwd != "" {
		return cwd
	}
	if len(p.WorkspacePaths) > 0 {
		if cwd := strings.TrimSpace(p.WorkspacePaths[0]); cwd != "" {
			return cwd
		}
	}
	if repoRoot != "" {
		return repoRoot
	}
	return "."
}

func applyAGYToolCall(env *EnvelopeV2, p AGYPayload, repoRoot string) {
	if p.ToolCall == nil {
		return
	}
	if p.ToolCall.Name != "" {
		env.ToolName = strPtr(p.ToolCall.Name)
	}
	if p.ToolCall.ID != "" {
		env.ToolCallID = strPtr(p.ToolCall.ID)
	}
	mapped := ExtractClosedToolArgs(HostAGY, p.ToolCall.Name, p.ToolCall.Args, repoRoot)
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
		env.UnknownEditTool = p.ToolCall.Name
	}
}

func classifyAGYPostToolOutcome(env *EnvelopeV2, p AGYPayload) {
	if strings.TrimSpace(p.Error) != "" {
		env.ToolInvocationOutcome = strPtr(OutcomeToolFailed)
		env.CmdErrorExcerpt = strPtr(truncateString(TailErrorExcerpt(p.Error, 60, 4096), 2000))
		env.FSMTrigger = StateS4DebuggingFailure
		return
	}
	isRunCmd := p.ToolCall != nil && p.ToolCall.Name == "run_command"
	if strings.TrimSpace(p.Result) != "" {
		if applyAGYCommandResult(env, p.Result, isRunCmd) {
			return
		}
	}
	if isRunCmd && p.StepIdx != nil && strings.TrimSpace(p.TranscriptPath) != "" {
		applyAGYTranscriptCorrelation(env, p.TranscriptPath, *p.StepIdx)
		return
	}
	env.ToolInvocationOutcome = strPtr(OutcomeToolSucceeded)
}

func applyAGYCommandResult(env *EnvelopeV2, result string, isRunCmd bool) bool {
	exitCode, hasExit, excerpt := ParseAGYCommandResult(result)
	if !hasExit {
		if !isRunCmd {
			env.ToolInvocationOutcome = strPtr(OutcomeToolSucceeded)
			return true
		}
		return false
	}
	env.CmdExitCode = intPtr(exitCode)
	env.ExitSource = strPtr(ExitSourceProseExitLine)
	if exitCode != 0 {
		env.ToolInvocationOutcome = strPtr(OutcomeToolSucceededNonZeroCmd)
		env.CmdErrorExcerpt = strPtr(truncateString(excerpt, 2000))
		env.FSMTrigger = StateS4DebuggingFailure
		return true
	}
	env.ToolInvocationOutcome = strPtr(OutcomeToolSucceeded)
	return true
}

func applyAGYTranscriptCorrelation(env *EnvelopeV2, transcriptPath string, stepIdx int) {
	corr := CorrelateAGYTranscriptByStepIdx(transcriptPath, stepIdx)
	if corr.ExitSource != "" {
		env.ExitSource = strPtr(corr.ExitSource)
	}
	if corr.AbstainReason != "" {
		env.AbstainReason = corr.AbstainReason
	}
	if corr.HasExitCode && corr.ExitCode != 0 {
		env.CmdExitCode = intPtr(corr.ExitCode)
		env.ToolInvocationOutcome = strPtr(OutcomeToolSucceededNonZeroCmd)
		if corr.Excerpt != "" {
			env.CmdErrorExcerpt = strPtr(truncateString(corr.Excerpt, 2000))
		}
		env.FSMTrigger = StateS4DebuggingFailure
		return
	}
	if corr.HasExitCode {
		env.CmdExitCode = intPtr(corr.ExitCode)
	}
	env.ToolInvocationOutcome = strPtr(OutcomeToolSucceeded)
}

// ParseAGYCommandResult extracts exit code and tail error excerpt from AGY PostToolUse stdin `result`,
// following `file://.../steps/<stepIdx>/output.txt` pointer (tail 60 lines / <= 4 KB) when present.
func ParseAGYCommandResult(result string) (exitCode int, hasExit bool, excerpt string) {
	if m := agyExitCodeRe.FindStringSubmatch(result); len(m) >= 2 {
		if code, err := strconv.Atoi(m[1]); err == nil {
			exitCode = code
			hasExit = true
		}
	}
	content := result
	if pm := agyOutputPtrRe.FindStringSubmatch(result); len(pm) >= 2 {
		if tail, ok := readFileTailBounded(pm[1], 4096); ok && strings.TrimSpace(tail) != "" {
			content = tail
		}
	}
	excerpt = TailErrorExcerpt(content, 60, 4096)
	return exitCode, hasExit, excerpt
}

// HostOutput represents the structured FSM decision rendered into host-specific stdout JSON.
type HostOutput struct {
	Decision       string
	Reason         string
	InjectMessages []string
	StopAdvisory   string
	HookEventName  string
}

var agyResponseFormatters = map[string]func(HostOutput) ([]byte, error){
	"SessionStart":   func(HostOutput) ([]byte, error) { return []byte("{}"), nil },
	"PostInvocation": func(HostOutput) ([]byte, error) { return []byte("{}"), nil },
	"PostToolUse":    func(HostOutput) ([]byte, error) { return []byte("{}"), nil },
	"ContextCompact": func(HostOutput) ([]byte, error) { return []byte("{}"), nil },
	"PreInvocation":  formatAGYPreInvocation,
	"PreToolUse":     formatAGYPreToolUse,
	"Stop":           formatAGYStop,
}

// FormatAGYResponse renders HostOutput strictly conforming to AGY 1.5.31 protojson schema.
func FormatAGYResponse(rawEvent string, out HostOutput) ([]byte, error) {
	if fn, ok := agyResponseFormatters[rawEvent]; ok {
		return fn(out)
	}
	return []byte("{}"), nil
}

func formatAGYPreInvocation(out HostOutput) ([]byte, error) {
	if len(out.InjectMessages) == 0 {
		return []byte("{}"), nil
	}
	type sysMsg struct {
		SystemMessage string `json:"systemMessage"`
	}
	type step struct {
		SystemMessage sysMsg `json:"systemMessage"`
	}
	payload := struct {
		InjectSteps []step `json:"injectSteps"`
	}{
		InjectSteps: make([]step, 0, len(out.InjectMessages)),
	}
	for _, msg := range out.InjectMessages {
		if strings.TrimSpace(msg) != "" {
			payload.InjectSteps = append(payload.InjectSteps, step{SystemMessage: sysMsg{SystemMessage: msg}})
		}
	}
	if len(payload.InjectSteps) == 0 {
		return []byte("{}"), nil
	}
	return json.Marshal(payload)
}

func formatAGYPreToolUse(out HostOutput) ([]byte, error) {
	dec := out.Decision
	if dec != "deny" && dec != "ask" && dec != "force_ask" {
		dec = "allow"
	}
	resp := map[string]any{"decision": dec}
	if dec != "allow" && strings.TrimSpace(out.Reason) != "" {
		resp["reason"] = out.Reason
	}
	return json.Marshal(resp)
}

func formatAGYStop(out HostOutput) ([]byte, error) {
	if out.Decision == "continue" && strings.TrimSpace(out.Reason) != "" {
		return json.Marshal(map[string]any{"decision": "continue", "reason": out.Reason})
	}
	resp := map[string]any{"decision": "allow"}
	if strings.TrimSpace(out.StopAdvisory) != "" {
		resp["reason"] = out.StopAdvisory
	}
	return json.Marshal(resp)
}

var _ = slices.Contains[[]string, string]
