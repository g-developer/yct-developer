package eventbus

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// EnvelopeSchemaVersion matches schemas/event-envelope.v2.json (`const: "2.1"`).
const EnvelopeSchemaVersion = "2.1"

// Host names matching schemas/event-envelope.v2.json enum.
const (
	HostAGY    = "agy"
	HostClaude = "claude"
	HostCodex  = "codex"
	HostGit    = "git"
	HostCI     = "ci"
)

// Lifecycle FSM states matching schemas/shared-defs.v2.json#/$defs/LifecycleEventV2.
const (
	StateS0SessionInit      = "S0_SESSION_INIT"
	StateS1IntentReceived   = "S1_INTENT_RECEIVED"
	StateS2ContractTouched  = "S2_CONTRACT_TOUCHED"
	StateS3CodingInFlight   = "S3_CODING_IN_FLIGHT"
	StateS4DebuggingFailure = "S4_DEBUGGING_FAILURE"
	StateS5PreDeliveryStop  = "S5_PRE_DELIVERY_STOP"
)

// Exit source classifications matching schemas/event-envelope.v2.json.
const (
	ExitSourceStructuredExitCode     = "structured_exit_code"
	ExitSourceProseExitLine          = "prose_exit_line"
	ExitSourceUnobservableBackground = "unobservable_background"
	ExitSourceUncorrelatedAbstain    = "uncorrelated_abstain"
)

// Tool invocation outcome classifications matching schemas/event-envelope.v2.json.
const (
	OutcomeToolSucceeded           = "tool_succeeded"
	OutcomeToolSucceededNonZeroCmd = "tool_succeeded_nonzero_cmd"
	OutcomeToolFailed              = "tool_failed"
	OutcomeToolDenied              = "tool_denied"
	OutcomeToolCanceled            = "tool_canceled"
)

// All 9 AGY Stop terminationReason enum values (RFC §4.3.2 & hooks.md).
var KnownAGYTerminationReasons = map[string]bool{
	"NO_TOOL_CALL":              true,
	"MAX_INVOCATIONS":           true,
	"MAX_FORCED_INVOCATIONS":    true,
	"MAX_TOKEN_BUDGET_EXCEEDED": true,
	"ERROR":                     true,
	"USER_CANCELED":             true,
	"TERMINAL_STEP_TYPE":        true,
	"TERMINAL_CUSTOM_HOOK":      true,
	"INJECTED_RESPONSE":         true,
}

// CodexHookTrustContract captures the frozen Spike S-2 positional-key hook trust invariant
// preserved for Phase 2 Codex full adapter implementation:
// Codex 0.177.4 stores trust by positional key `<canonical_path>:<event_snake_case>:<group_idx>:<handler_idx>`.
// Any prepend/reorder shifts existing `:0:0` entries (e.g. persona-node) to `modified` and breaks them.
// Therefore Codex global hooks MUST strictly APPEND at tail and NEVER PREPEND.
type CodexHookTrustContract struct {
	InsertMode            string `json:"insert_mode"` // strictly "APPEND_ONLY"
	ForbidPrepend         bool   `json:"forbid_prepend"`
	PositionalKeyFormat   string `json:"positional_key_format"`
	Phase1bAdapterEnabled bool   `json:"phase1b_adapter_enabled"`
	Phase2AdapterEnabled  bool   `json:"phase2_adapter_enabled"`
	ForbidBypassTrustFlag bool   `json:"forbid_bypass_trust_flag"`
}

// DefaultCodexTrustContract returns the immutable Spike S-2 contract preserved across Phase 1b-2 -> Phase 2.
func DefaultCodexTrustContract() CodexHookTrustContract {
	return CodexHookTrustContract{
		InsertMode:            "APPEND_ONLY",
		ForbidPrepend:         true,
		PositionalKeyFormat:   "<canonical_source_path>:<event_snake_case>:<group_index>:<handler_index>",
		Phase1bAdapterEnabled: false,
		Phase2AdapterEnabled:  true,
		ForbidBypassTrustFlag: true,
	}
}

// HostCapabilities models host-specific protocol guarantees matching schemas/event-envelope.v2.json.
type HostCapabilities struct {
	SupportsSyncInject      bool   `json:"supports_sync_inject"`
	SupportsPreToolDeny     bool   `json:"supports_pre_tool_deny"`
	PreToolDenyReliability  string `json:"pre_tool_deny_reliability"` // best_effort_fail_open | enforced | unsupported
	UsesDeferredQueue       bool   `json:"uses_deferred_queue"`
	SupportsPostToolFailure bool   `json:"supports_post_tool_failure"`
}

// EnvelopeV2 is the unified cross-host event envelope matching schemas/event-envelope.v2.json (`schema_version="2.1"`).
type EnvelopeV2 struct {
	SchemaVersion         string           `json:"schema_version"`
	EventID               string           `json:"event_id"`
	ReceivedAt            string           `json:"received_at"`
	Host                  string           `json:"host"`
	RawEvent              string           `json:"raw_event"`
	FSMTrigger            string           `json:"fsm_trigger"`
	SessionID             string           `json:"session_id"`
	ContextID             string           `json:"context_id"`
	CWD                   string           `json:"cwd"`
	TurnIndex             int              `json:"turn_index"`
	InvocationNum         *int             `json:"invocation_num"`
	StepIdx               *int             `json:"step_idx"`
	PromptText            *string          `json:"prompt_text"`
	ToolName              *string          `json:"tool_name"`
	ToolCallID            *string          `json:"tool_call_id"`
	TouchedFiles          []string         `json:"touched_files"`
	CmdLine               *string          `json:"cmd_line"`
	CmdExitCode           *int             `json:"cmd_exit_code"`
	CmdErrorExcerpt       *string          `json:"cmd_error_excerpt"`
	ExitSource            *string          `json:"exit_source"`
	ToolInvocationOutcome *string          `json:"tool_invocation_outcome"`
	TranscriptPath        *string          `json:"transcript_path"`
	TerminationReason     *string          `json:"termination_reason"`
	FullyIdle             *bool            `json:"fully_idle"`
	StopLoopGuard         bool             `json:"stop_loop_guard"`
	HostCapabilities      HostCapabilities `json:"host_capabilities"`

	// Internal normalization metadata (omitted from wire schema JSON so additionalProperties=false holds strictly).
	UnknownEditTool      string   `json:"-"`
	NeedsWorktreeScan    bool     `json:"-"`
	WorkspacePaths       []string `json:"-"`
	SubagentActive       bool     `json:"-"`
	AbstainReason        string   `json:"-"`
	DeliveryCommits      []string `json:"-"`
	DeliveryRefsProvided bool     `json:"-"`
	ToolTargetIsRemote   bool     `json:"-"`
	RawTouchedFiles      []string `json:"-"` // Local edit paths before lexical cleaning.
	PreEditSnippet       string   `json:"-"`
	MutationInput        []byte   `json:"-"`
	InheritedToolCallID  bool     `json:"-"`
}

// ToolArgMappingResult captures the result of RFC Table 4-3b closed tool parameter extraction.
type ToolArgMappingResult struct {
	Known             bool
	IsEditTool        bool
	IsCommandTool     bool
	IsReadOnlyTool    bool
	UnknownEditTool   bool
	TouchedFiles      []string
	RawTouchedFiles   []string
	CmdLine           string
	PreEditSnippet    string
	NeedsWorktreeScan bool
}

type closedToolSpec struct {
	kind     string // "edit", "patch", "command", "readonly"
	pathKeys []string
	snipKeys []string
	cmdKeys  []string
}

var closedToolRegistry = map[string]map[string]closedToolSpec{
	HostAGY: {
		"edit_file":                  {kind: "edit", pathKeys: []string{"Path"}, snipKeys: []string{"Content", "Replacement", "Target"}},
		"write_file":                 {kind: "edit", pathKeys: []string{"Path"}, snipKeys: []string{"Content", "Replacement", "Target"}},
		"write_to_file":              {kind: "edit", pathKeys: []string{"TargetFile"}, snipKeys: []string{"CodeContent", "ReplacementContent"}},
		"replace_file_content":       {kind: "edit", pathKeys: []string{"TargetFile"}, snipKeys: []string{"CodeContent", "ReplacementContent"}},
		"multi_replace_file_content": {kind: "edit", pathKeys: []string{"TargetFile"}, snipKeys: []string{"CodeContent", "ReplacementContent"}},
		"run_command":                {kind: "command", cmdKeys: []string{"CommandLine"}},
		"read_file":                  {kind: "readonly"},
		"search_web":                 {kind: "readonly"},
		"list_resources":             {kind: "readonly"},
		"read_resource":              {kind: "readonly"},
		"update_steps":               {kind: "readonly"},
		"ask_question":               {kind: "readonly"},
		"manage_task":                {kind: "readonly"},
		"manage_subagents":           {kind: "readonly"},
		"send_message":               {kind: "readonly"},
	},
	HostClaude: {
		"Edit":         {kind: "edit", pathKeys: []string{"file_path"}, snipKeys: []string{"content", "new_string"}},
		"MultiEdit":    {kind: "edit", pathKeys: []string{"file_path"}, snipKeys: []string{"content", "new_string"}},
		"Write":        {kind: "edit", pathKeys: []string{"file_path"}, snipKeys: []string{"content", "new_string"}},
		"NotebookEdit": {kind: "edit", pathKeys: []string{"notebook_path"}, snipKeys: []string{"new_source"}},
		"Bash":         {kind: "command", cmdKeys: []string{"command"}},
		"Read":         {kind: "readonly"},
		"Glob":         {kind: "readonly"},
		"Grep":         {kind: "readonly"},
		"LS":           {kind: "readonly"},
		"WebFetch":     {kind: "readonly"},
		"WebSearch":    {kind: "readonly"},
		"TodoWrite":    {kind: "readonly"},
		"Agent":        {kind: "readonly"},
		"Task":         {kind: "readonly"},
	},
	// Spike S-2 §5 #2 closed tool table for codex-cli 0.177.4:
	// Bash/shell_command/exec_command/write_stdin + apply_patch + read-only built-ins.
	HostCodex: {
		"apply_patch":        {kind: "patch", pathKeys: []string{"file_path", "path", "Path"}, snipKeys: []string{"command", "patch", "input"}},
		"Bash":               {kind: "command", cmdKeys: []string{"command", "cmd", "chars"}},
		"shell_command":      {kind: "command", cmdKeys: []string{"command", "cmd", "chars"}},
		"exec_command":       {kind: "command", cmdKeys: []string{"command", "cmd", "chars"}},
		"write_stdin":        {kind: "command", cmdKeys: []string{"command", "cmd", "chars"}},
		"request_user_input": {kind: "readonly"},
		"view_image":         {kind: "readonly"},
		"read_file":          {kind: "readonly"},
		"list_dir":           {kind: "readonly"},
		"grep_files":         {kind: "readonly"},
		"web_search":         {kind: "readonly"},
		"update_plan":        {kind: "readonly"},
	},
}

type closedToolExtractCtx struct {
	spec     closedToolSpec
	getStr   func(...string) string
	addPath  func(raw, lexical string)
	addArg   func(...string)
}

var closedToolHandlers = map[string]func(c closedToolExtractCtx) ToolArgMappingResult{
	"edit": func(c closedToolExtractCtx) ToolArgMappingResult {
		res := ToolArgMappingResult{Known: true, IsEditTool: true}
		c.addArg(c.spec.pathKeys...)
		res.PreEditSnippet = truncateString(c.getStr(c.spec.snipKeys...), 8192)
		return res
	},
	"patch": func(c closedToolExtractCtx) ToolArgMappingResult {
		res := ToolArgMappingResult{Known: true, IsEditTool: true}
		patchText := c.getStr(c.spec.snipKeys...)
		res.PreEditSnippet = truncateString(patchText, 8192)
		VisitApplyPatchPaths(patchText, c.addPath)
		return res
	},
	"command": func(c closedToolExtractCtx) ToolArgMappingResult {
		return ToolArgMappingResult{
			Known:             true,
			IsCommandTool:     true,
			CmdLine:           c.getStr(c.spec.cmdKeys...),
			NeedsWorktreeScan: true,
		}
	},
	"readonly": func(_ closedToolExtractCtx) ToolArgMappingResult {
		return ToolArgMappingResult{
			Known:          true,
			IsReadOnlyTool: true,
		}
	},
}

func closedToolStringGetter(args map[string]any) func(...string) string {
	return func(keys ...string) string {
		for _, k := range keys {
			if s, ok := args[k].(string); ok && strings.TrimSpace(s) != "" {
				return s
			}
		}
		return ""
	}
}

func newClosedToolPathRecorder(normPath func(string) string, res *ToolArgMappingResult, getRaw func(...string) string) (func(string, string), func(...string)) {
	addPath := func(raw, lexical string) {
		if p := normPath(lexical); p != "" && !containsPath(res.TouchedFiles, p) {
			res.TouchedFiles = append(res.TouchedFiles, p)
		}
		// Dedupe the two views independently. Distinct tool paths may clean
		// to the same lexical path but resolve to different workspace files.
		if raw != "" && !containsPath(res.RawTouchedFiles, raw) {
			res.RawTouchedFiles = append(res.RawTouchedFiles, raw)
		}
	}
	addArg := func(keys ...string) {
		path := getRaw(keys...)
		addPath(path, strings.TrimSpace(path))
	}
	return addPath, addArg
}

func runRegisteredClosedTool(spec closedToolSpec, getStr func(...string) string, addPath func(string, string), addArg func(...string), res *ToolArgMappingResult) (ToolArgMappingResult, bool) {
	handler, ok := closedToolHandlers[spec.kind]
	if !ok {
		return ToolArgMappingResult{}, false
	}
	out := handler(closedToolExtractCtx{spec: spec, getStr: getStr, addPath: addPath, addArg: addArg})
	if spec.kind == "patch" && len(res.TouchedFiles) == 0 && len(res.RawTouchedFiles) == 0 {
		addArg(spec.pathKeys...)
	}
	out.TouchedFiles = res.TouchedFiles
	out.RawTouchedFiles = res.RawTouchedFiles
	return out, true
}

// ExtractClosedToolArgs enforces RFC-001 v1.2.1 Table 4-3b closed tool parameter mapping.
// Unknown edit-like or non-readonly tools are NEVER silently ignored: UnknownEditTool is set true
// and NeedsWorktreeScan=true triggers bounded worktree scanning in S3.
func ExtractClosedToolArgs(host, toolName string, args map[string]any, repoRoot string) ToolArgMappingResult {
	name := strings.TrimSpace(toolName)
	if name == "" {
		return ToolArgMappingResult{}
	}
	getRaw := closedToolStringGetter(args)
	getStr := func(keys ...string) string { return strings.TrimSpace(getRaw(keys...)) }
	normPath := func(p string) string { return normalizeClosedToolPath(p, repoRoot) }
	var res ToolArgMappingResult
	addPath, addArg := newClosedToolPathRecorder(normPath, &res, getRaw)
	if spec, found := closedToolRegistry[host][name]; found {
		if out, ok := runRegisteredClosedTool(spec, getStr, addPath, addArg, &res); ok {
			return out
		}
	}
	res = ToolArgMappingResult{Known: false, UnknownEditTool: true, NeedsWorktreeScan: true}
	addArg("Path", "TargetFile", "file_path", "notebook_path", "path")
	return res
}

func normalizeClosedToolPath(p, repoRoot string) string {
	if p == "" {
		return ""
	}
	if filepath.IsAbs(p) && repoRoot != "" {
		if rel, err := filepath.Rel(repoRoot, p); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
		}
	}
	return filepath.ToSlash(strings.TrimPrefix(filepath.Clean(p), "./"))
}

// TailErrorExcerpt extracts at most maxLines trailing lines and maxBytes trailing bytes
// per RFC §4.3.1 Table 4-2 (tail 60 lines / <= 4 KB; envelope cmd_error_excerpt <= 2000 chars).
func TailErrorExcerpt(raw string, maxLines, maxBytes int) string {
	if maxLines <= 0 {
		maxLines = 60
	}
	if maxBytes <= 0 {
		maxBytes = 4096
	}
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	out := strings.Join(lines, "\n")
	if len(out) > maxBytes {
		out = out[len(out)-maxBytes:]
	}
	return strings.TrimSpace(out)
}

func truncateString(s string, maxLen int) string {
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	// Preserve UTF-8 validity by truncating on rune boundaries.
	r := []rune(s)
	if len(r) > maxLen {
		return string(r[:maxLen])
	}
	return s
}

func newEventID(host string, now time.Time) string {
	return fmt.Sprintf("evt_%s_%d", host, now.UTC().UnixNano())
}

func strPtr(s string) *string {
	return &s
}

func intPtr(v int) *int {
	return &v
}

func boolPtr(v bool) *bool {
	return &v
}
