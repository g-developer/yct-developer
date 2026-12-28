package stages

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
)

// HookEdit represents a single replacement hunk in MultiEdit/replace_file_content style hook payloads.
type HookEdit struct {
	FilePath           string `json:"file_path,omitempty"`
	TargetFile         string `json:"target_file,omitempty"`
	OldString          string `json:"old_string"`
	NewString          string `json:"new_string"`
	TargetContent      string `json:"target_content"`
	ReplacementContent string `json:"replacement_content"`
	ReplaceAll         bool   `json:"replace_all"`
	AllowMultiple      bool   `json:"allow_multiple"`
}

// HookInput optionally decodes Claude/Codex/AGY PreToolUse/PostToolUse JSON payloads from stdin.
type HookInput struct {
	SessionID string `json:"session_id"`
	HookEvent string `json:"hook_event_name"`
	ToolName  string `json:"tool_name"`
	ToolInput struct {
		FilePath           string     `json:"file_path"`
		TargetFile         string     `json:"target_file"`
		Path               string     `json:"path"`
		Content            *string    `json:"content"`
		CodeContent        *string    `json:"code_content"`
		OldString          string     `json:"old_string"`
		NewString          string     `json:"new_string"`
		TargetContent      string     `json:"target_content"`
		ReplacementContent string     `json:"replacement_content"`
		ReplaceAll         bool       `json:"replace_all"`
		AllowMultiple      bool       `json:"allow_multiple"`
		Edits              []HookEdit `json:"edits"`
		ReplacementChunks  []HookEdit `json:"replacement_chunks"`
		Patch              string     `json:"patch"`
		Input              string     `json:"input"`
		Command            string     `json:"command"`
	} `json:"tool_input"`
}

// MutationOp identifies the file operation inside an In-Flight hook payload.
type MutationOp string

const (
	MutationAdd    MutationOp = "add"
	MutationUpdate MutationOp = "update"
	MutationDelete MutationOp = "delete"
	MutationRename MutationOp = "rename"
)

// FileMutation captures one file operation reconstructed from a tool hook payload.
type FileMutation struct {
	Op         MutationOp `json:"op"`
	TargetFile string     `json:"target_file"`
	MoveTo     string     `json:"move_to,omitempty"`
	Content    []byte     `json:"-"`
	HasContent bool       `json:"has_content"`
	Error      string     `json:"error,omitempty"`
}

// HookMutation describes reconstructed post-edit bytes or why reconstruction failed.
type HookMutation struct {
	TargetFile string
	Content    []byte
	HasContent bool
	Error      string
}

// HookOptions configures In-Flight verification.
type HookOptions struct {
	CaptureFindings      bool
	CompareWriteProposal bool
	TargetFile           string
	InlineContent        []byte
	HasInline            bool
	Mutations            []FileMutation
	HookEvent            string
	PayloadError         string
	SessionID            string
	ReadOnly             bool
}

// ResolveInlineContent returns full buffered file bytes for backwards-compatible callers.
func (h HookInput) ResolveInlineContent(root, targetFile string) []byte {
	mut := h.ResolveHookMutation(root, targetFile)
	if mut.Error != "" || !mut.HasContent {
		return nil
	}
	return mut.Content
}

// ResolveHookMutation reconstructs the primary file mutation for backwards-compatible single-file callers.
func (h HookInput) ResolveHookMutation(root, targetFile string) HookMutation {
	muts := h.ResolveHookMutations(root, targetFile)
	if len(muts) == 0 {
		if targetFile == "" {
			targetFile = h.EffectiveFile()
		}
		return HookMutation{TargetFile: targetFile}
	}
	for _, m := range muts {
		if m.Error != "" {
			return HookMutation{TargetFile: m.TargetFile, Error: m.Error}
		}
	}
	first := muts[0]
	tf := first.TargetFile
	if first.Op == MutationRename && first.MoveTo != "" {
		tf = first.MoveTo
	}
	return HookMutation{
		TargetFile: tf,
		Content:    first.Content,
		HasContent: first.HasContent,
		Error:      first.Error,
	}
}

// ResolveHookMutations reconstructs one or more file mutations from Write (content/code_content),
// Edit/MultiEdit/ReplacementChunks, multi-file Codex apply_patch/unified diff, or mutating Bash commands.
func (h HookInput) ResolveHookMutations(root, targetFile string) []FileMutation {
	return resolveHookMutations(h, root, targetFile, os.ReadFile, false)
}

var exactWriteTools = map[string]bool{
	"write": true, "write_file": true, "write_to_file": true,
}

var exactEditTools = map[string]bool{
	"edit": true, "edit_file": true, "multiedit": true, "replace_file_content": true, "multi_replace_file_content": true,
}

func toolArgFlags(h HookInput) (fullContent, patch, replacement bool) {
	in := h.ToolInput
	fullContent = in.Content != nil || in.CodeContent != nil
	patch = in.Patch != "" || in.Input != "" || in.Command != ""
	replacement = in.OldString != "" || in.TargetContent != "" || len(in.Edits) > 0 || len(in.ReplacementChunks) > 0
	return fullContent, patch, replacement
}

func isValidExactToolRequest(toolLow string, h HookInput) bool {
	fullContent, patch, replacement := toolArgFlags(h)
	if exactWriteTools[toolLow] {
		return fullContent && !patch && !replacement && (h.ToolInput.Content == nil) != (h.ToolInput.CodeContent == nil)
	}
	if exactEditTools[toolLow] {
		return replacement && !patch && !fullContent
	}
	return toolLow == "apply_patch" && patch && !replacement && !fullContent
}

// ResolveExactHookMutations reconstructs post-images from frozen, caller-verified
// pre-images. read receives the original path spelling so it can bind the same
// directory entry as the tool. Approximate matches and already-applied edits are excluded.
func (h HookInput) ResolveExactHookMutations(read func(string) ([]byte, error)) []FileMutation {
	h.HookEvent = "PreToolUse"
	if !isValidExactToolRequest(strings.ToLower(h.ToolName), h) {
		return []FileMutation{{Error: "tool arguments do not identify an exact mutation"}}
	}
	return resolveHookMutations(h, "", "", read, true)
}

func resolveWriteMutation(h HookInput, root, targetFile string, read func(string) ([]byte, error), exact bool) ([]FileMutation, bool) {
	if h.ToolInput.Content == nil && h.ToolInput.CodeContent == nil {
		return nil, false
	}
	raw := ""
	if h.ToolInput.Content != nil {
		raw = *h.ToolInput.Content
	} else {
		raw = *h.ToolInput.CodeContent
	}
	if strings.TrimSpace(targetFile) == "" {
		return []FileMutation{{Error: "write hook payload missing target_file / file_path"}}, true
	}
	op := MutationUpdate
	abs := resolveAbsPath(root, targetFile)
	if !exact {
		if _, err := os.Stat(abs); os.IsNotExist(err) {
			op = MutationAdd
		}
	} else if _, err := read(abs); os.IsNotExist(err) {
		op = MutationAdd
	}
	return []FileMutation{{
		Op: op, TargetFile: targetFile, Content: []byte(raw), HasContent: true,
	}}, true
}

func resolvePatchMutation(h HookInput, root, targetFile string, read func(string) ([]byte, error), exact bool) ([]FileMutation, bool) {
	patchText := strings.TrimSpace(h.ToolInput.Patch)
	if patchText == "" {
		patchText = strings.TrimSpace(h.ToolInput.Input)
	}
	if patchText == "" && exact && strings.EqualFold(h.ToolName, "apply_patch") {
		patchText = strings.TrimSpace(h.ToolInput.Command)
	}
	if patchText == "" {
		return nil, false
	}
	isPatchPayload := containsAny(patchText, "*** Begin Patch", "*** Add File:", "*** Update File:", "*** Delete File:", "@@") ||
		strings.EqualFold(h.ToolName, "apply_patch")
	if !isPatchPayload {
		return nil, false
	}
	return applyCodexOrUnifiedMultiPatchWithReader(root, targetFile, patchText, read, exact)
}

func collectHookEdits(h HookInput) []HookEdit {
	edits := make([]HookEdit, 0, 1+len(h.ToolInput.Edits)+len(h.ToolInput.ReplacementChunks))
	edits = append(edits, h.ToolInput.Edits...)
	edits = append(edits, h.ToolInput.ReplacementChunks...)
	if len(edits) == 0 && (h.ToolInput.OldString != "" || h.ToolInput.TargetContent != "") {
		edits = append(edits, HookEdit{
			OldString:          h.ToolInput.OldString,
			NewString:          h.ToolInput.NewString,
			TargetContent:      h.ToolInput.TargetContent,
			ReplacementContent: h.ToolInput.ReplacementContent,
			ReplaceAll:         h.ToolInput.ReplaceAll,
			AllowMultiple:      h.ToolInput.AllowMultiple,
		})
	}
	return edits
}

func resolveEditHunkTarget(ed HookEdit, defaultTarget string) string {
	for _, cand := range []string{ed.FilePath, ed.TargetFile, defaultTarget} {
		if s := strings.TrimSpace(cand); s != "" {
			return s
		}
	}
	return ""
}

func isMissingOldString(h HookInput, src, oldStr, newStr string) bool {
	isPost := strings.EqualFold(h.HookEvent, "PostToolUse") || strings.EqualFold(h.HookEvent, "AfterTool")
	return !(isPost && newStr != "" && strings.Contains(src, newStr))
}

func applyEditReplacement(h HookInput, f string, idx int, ed HookEdit, buffers map[string]string) *FileMutation {
	oldStr, newStr := ed.OldString, ed.NewString
	if oldStr == "" && ed.TargetContent != "" {
		oldStr, newStr = ed.TargetContent, ed.ReplacementContent
	}
	if oldStr == "" {
		return &FileMutation{Op: MutationUpdate, TargetFile: f, Error: fmt.Sprintf("edit hunk #%d has empty old_string/target_content", idx+1)}
	}
	src := buffers[f]
	cnt := strings.Count(src, oldStr)
	if cnt == 0 {
		if !isMissingOldString(h, src, oldStr, newStr) {
			return nil
		}
		return &FileMutation{Op: MutationUpdate, TargetFile: f, Error: fmt.Sprintf("edit hunk #%d target text not found in %s (cannot validate unapplied edit)", idx+1, f)}
	}
	repAll := ed.ReplaceAll || ed.AllowMultiple
	if !repAll && cnt > 1 {
		return &FileMutation{Op: MutationUpdate, TargetFile: f, Error: fmt.Sprintf("edit hunk #%d matches %d sites in %s with replace_all=false", idx+1, cnt, f)}
	}
	if repAll {
		buffers[f] = strings.ReplaceAll(src, oldStr, newStr)
	} else {
		buffers[f] = strings.Replace(src, oldStr, newStr, 1)
	}
	return nil
}

type editHunkApplyState struct {
	root       string
	targetFile string
	read       func(string) ([]byte, error)
	buffers    map[string]string
	seenFile   map[string]bool
	order      []string
}

func applySingleEditHunk(h HookInput, idx int, ed HookEdit, st *editHunkApplyState) *FileMutation {
	f := resolveEditHunkTarget(ed, st.targetFile)
	if f == "" {
		return &FileMutation{Error: fmt.Sprintf("edit hunk #%d missing target_file / file_path", idx+1)}
	}
	if !st.seenFile[f] {
		disk, err := st.read(resolveAbsPath(st.root, f))
		if err != nil {
			return &FileMutation{Op: MutationUpdate, TargetFile: f, Error: fmt.Sprintf("cannot read %s to reconstruct edit: %v", f, err)}
		}
		st.buffers[f] = string(disk)
		st.seenFile[f] = true
		st.order = append(st.order, f)
	}
	return applyEditReplacement(h, f, idx, ed, st.buffers)
}

func resolveEditMutations(h HookInput, root, targetFile string, read func(string) ([]byte, error)) ([]FileMutation, bool) {
	edits := collectHookEdits(h)
	if len(edits) == 0 {
		return nil, false
	}
	st := &editHunkApplyState{
		root: root, targetFile: targetFile, read: read,
		buffers: make(map[string]string), seenFile: make(map[string]bool),
	}
	for idx, ed := range edits {
		if fail := applySingleEditHunk(h, idx, ed, st); fail != nil {
			return []FileMutation{*fail}, true
		}
	}
	out := make([]FileMutation, 0, len(st.order))
	for _, f := range st.order {
		out = append(out, FileMutation{Op: MutationUpdate, TargetFile: f, Content: []byte(st.buffers[f]), HasContent: true})
	}
	return out, true
}

var mutatingHookToolNames = map[string]bool{
	"write": true, "edit": true, "multiedit": true, "write_to_file": true,
	"replace_file_content": true, "multi_replace_file_content": true, "apply_patch": true,
}

func isBashToolInvocation(toolLow, command string) bool {
	return toolLow == "bash" || toolLow == "run_command" || toolLow == "shell" || (toolLow == "" && command != "")
}

func resolveNonStructuredMutation(h HookInput, targetFile string) []FileMutation {
	toolLow := strings.ToLower(strings.TrimSpace(h.ToolName))
	if isBashToolInvocation(toolLow, h.ToolInput.Command) && bashCommandMutatesFiles(h.ToolInput.Command) {
		return []FileMutation{{
			TargetFile: targetFile,
			Error:      "mutating Bash command cannot be reconstructed statically in PreToolUse; verify workspace with `yct-developer post`",
		}}
	}
	isPreEvent := h.HookEvent == "" || strings.EqualFold(h.HookEvent, "PreToolUse") || strings.EqualFold(h.HookEvent, "BeforeTool")
	if mutatingHookToolNames[toolLow] && isPreEvent {
		return []FileMutation{{
			TargetFile: targetFile,
			Error:      fmt.Sprintf("tool %q hook payload lacks reconstructible post-edit content", h.ToolName),
		}}
	}
	if targetFile != "" {
		return []FileMutation{{TargetFile: targetFile}}
	}
	return nil
}

func resolveHookMutations(h HookInput, root, targetFile string, read func(string) ([]byte, error), exact bool) []FileMutation {
	if targetFile == "" {
		targetFile = h.EffectiveFile()
	}
	if muts, handled := resolveWriteMutation(h, root, targetFile, read, exact); handled {
		return muts
	}
	if muts, handled := resolvePatchMutation(h, root, targetFile, read, exact); handled {
		return muts
	}
	if muts, handled := resolveEditMutations(h, root, targetFile, read); handled {
		return muts
	}
	return resolveNonStructuredMutation(h, targetFile)
}

func resolveAbsPath(root, targetFile string) string {
	if filepath.IsAbs(targetFile) || root == "" {
		return targetFile
	}
	return filepath.Join(root, targetFile)
}

// ParseHookInput decodes stdin hook JSON payload when non-empty.
func ParseHookInput(raw []byte) (HookInput, bool) {
	raw = []byte(strings.TrimSpace(string(raw)))
	if len(raw) == 0 {
		return HookInput{}, false
	}
	var hi HookInput
	if err := json.Unmarshal(raw, &hi); err != nil {
		return HookInput{}, false
	}
	return hi, true
}

// EffectiveFile picks the primary file path from HookInput fields (or patch target).
func (h HookInput) EffectiveFile() string {
	files := h.EffectiveFiles()
	if len(files) > 0 {
		return files[0]
	}
	return ""
}

// EffectiveFiles returns all file paths referenced by top-level fields, per-edit paths, or patch headers.
func (h HookInput) EffectiveFiles() []string {
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && s != "/dev/null" {
			out = appendUniqueStr(out, s)
		}
	}
	add(h.ToolInput.FilePath)
	add(h.ToolInput.TargetFile)
	add(h.ToolInput.Path)
	for _, ed := range h.ToolInput.Edits {
		add(ed.FilePath)
		add(ed.TargetFile)
	}
	for _, ed := range h.ToolInput.ReplacementChunks {
		add(ed.FilePath)
		add(ed.TargetFile)
	}
	patchText := h.ToolInput.Patch
	if patchText == "" {
		patchText = h.ToolInput.Input
	}
	for _, p := range eventbus.ExtractApplyPatchFiles(patchText) {
		add(p)
	}
	return out
}

func hasPartialOrPatchFields(h HookInput) bool {
	in := h.ToolInput
	if in.Patch != "" || in.Input != "" || in.Command != "" {
		return true
	}
	if in.OldString != "" || in.NewString != "" || in.TargetContent != "" || in.ReplacementContent != "" {
		return true
	}
	return in.ReplaceAll || in.AllowMultiple || len(in.Edits) > 0 || len(in.ReplacementChunks) > 0
}

// IsCompleteWriteProposal 只识别显式的整文件写入。调用方还要确认单文件更新。
func (h HookInput) IsCompleteWriteProposal() bool {
	if h.HookEvent != "PreToolUse" || !strings.EqualFold(h.ToolName, "Write") {
		return false
	}
	if (h.ToolInput.Content == nil) == (h.ToolInput.CodeContent == nil) {
		return false
	}
	return !hasPartialOrPatchFields(h)
}
