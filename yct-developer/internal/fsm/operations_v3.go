package fsm

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/stages"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

func v3OperationID(env eventbus.EnvelopeV2) string {
	if env.ToolCallID == nil || env.InheritedToolCallID || env.NeedsWorktreeScan || env.UnknownEditTool != "" || env.ToolTargetIsRemote {
		return ""
	}
	if strings.TrimSpace(*env.ToolCallID) == "" {
		return ""
	}
	return *env.ToolCallID
}

func exactEditTool(name string) bool {
	switch strings.ToLower(name) {
	case "write", "edit", "multiedit", "write_file", "edit_file", "write_to_file", "replace_file_content", "multi_replace_file_content", "apply_patch":
		return true
	}
	return false
}

func (c evidenceCoordinator) captureV3Operations(env eventbus.EnvelopeV2, targets []workspaceEditTarget, st *SessionStateV2, snap tokenize.SnapshotV2, pack *archgraph.VerifiedPack) {
	e := c.engine
	id := v3OperationID(env)
	if id == "" || env.ToolName == nil || !exactEditTool(*env.ToolName) {
		return
	}
	if slices.ContainsFunc(st.v3.operations, func(op v3Operation) bool { return op.ToolID == id }) {
		return
	}
	hook, ok := exactMutationInput(env)
	if !ok || !strings.EqualFold(hook.ToolName, *env.ToolName) {
		return
	}
	root, err := filepath.EvalSymlinks(e.opts.RepoRoot)
	if err != nil {
		return
	}
	images, ok := collectV3OperationImages(e.opts.RepoRoot, root, env.TouchedFiles)
	if !ok {
		return
	}
	pending, ok := resolvePendingV3Mutations(e.opts.RepoRoot, root, hook, targets, images)
	if !ok {
		return
	}
	appendCapturedV3Operations(captureV3OpsInput{
		engine: e, st: st, snap: snap, pack: pack, id: id, images: images, pending: pending,
	})
}

func collectV3OperationImages(configuredRoot, root string, touchedFiles []string) (map[string]v3FileImage, bool) {
	images := make(map[string]v3FileImage, len(touchedFiles))
	for _, name := range touchedFiles {
		rel := localEventPath(configuredRoot, root, name)
		if rel == "" {
			return nil, false
		}
		img, ok := readV3ImageOrMissing(root, rel)
		if !ok {
			return nil, false
		}
		images[rel] = img
	}
	return images, true
}

func readV3ImageOrMissing(root, rel string) (v3FileImage, bool) {
	path := filepath.Join(root, rel)
	raw, err := readV3OperationFile(root, rel)
	if err == nil {
		return v3FileImage{src: raw}, true
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return v3FileImage{}, false
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil || parent != filepath.Dir(path) {
		return v3FileImage{}, false
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		return v3FileImage{}, false
	}
	return v3FileImage{missing: true}, true
}

func buildV3MutationPathResolver(configuredRoot, root string, targets []workspaceEditTarget) func(string) string {
	boundPaths := make(map[string]string, len(targets))
	for _, target := range targets {
		boundPaths[target.raw] = localEventPath(configuredRoot, root, target.path)
	}
	return func(path string) string {
		if bound, ok := boundPaths[path]; ok {
			return bound
		}
		// Allow ordinary relative/absolute spellings of a frozen file, but
		// do not clean or resolve unobserved parent-traversal paths.
		return localEventPath(configuredRoot, root, path)
	}
}

func isValidPendingV3Mutation(mut stages.FileMutation, in v3FileImage, ok, duplicate bool) bool {
	if !ok || duplicate || !mut.HasContent || mut.Error != "" {
		return false
	}
	isMutOp := mut.Op == stages.MutationUpdate || mut.Op == stages.MutationAdd
	return isMutOp && (mut.Op == stages.MutationAdd) == in.missing
}

func resolvePendingV3Mutations(configuredRoot, root string, hook stages.HookInput, targets []workspaceEditTarget, images map[string]v3FileImage) (map[string]stages.FileMutation, bool) {
	mutationPath := buildV3MutationPathResolver(configuredRoot, root, targets)
	mutations := hook.ResolveExactHookMutations(func(path string) ([]byte, error) {
		in, ok := images[mutationPath(path)]
		if !ok {
			return nil, fmt.Errorf("unobserved mutation input %q", path)
		}
		if in.missing {
			return nil, fs.ErrNotExist
		}
		return in.src, nil
	})
	pending := make(map[string]stages.FileMutation, len(mutations))
	for _, mut := range mutations {
		rel := mutationPath(mut.TargetFile)
		in, ok := images[rel]
		if !isValidPendingV3Mutation(mut, in, ok, pending[rel].HasContent) {
			return nil, false
		}
		pending[rel] = mut
	}
	return pending, len(pending) == len(images)
}

type captureV3OpsInput struct {
	engine  *Engine
	st      *SessionStateV2
	snap    tokenize.SnapshotV2
	pack    *archgraph.VerifiedPack
	id      string
	images  map[string]v3FileImage
	pending map[string]stages.FileMutation
}

func appendCapturedV3Operations(in captureV3OpsInput) {
	paths := make([]string, 0, len(in.pending))
	for rel := range in.pending {
		paths = append(paths, rel)
	}
	slices.Sort(paths)
	observe := crosslang.NewWorkspaceObserver(in.engine.opts.RepoRoot)
	lockView := newV3LockView(in.images)
	for _, rel := range paths {
		img := in.images[rel]
		obs, _ := in.engine.observeV3(observeV3Input{
			file: rel, src: img.src, missing: img.missing, snap: in.snap, pack: in.pack, observe: observe, lockView: lockView,
		})
		in.st.v3.operations = append(in.st.v3.operations, v3Operation{
			File: rel, ToolID: in.id, Turn: in.st.TurnIndex, BeforeSHA: BlobSHA256(img.src),
			BeforeExists: !img.missing, AfterSHA: BlobSHA256(in.pending[rel].Content), Before: &obs,
		})
	}
}

type agyMutationToolHandler func(args map[string]any, hook *stages.HookInput) bool

func applyAGYWriteArgs(contentKey string) agyMutationToolHandler {
	return func(args map[string]any, hook *stages.HookInput) bool {
		content, ok := args[contentKey].(string)
		if !ok {
			return false
		}
		hook.ToolInput.Content = &content
		return true
	}
}

func applyAGYEditArgs(oldKey, newKey string) agyMutationToolHandler {
	return func(args map[string]any, hook *stages.HookInput) bool {
		old, oldOK := args[oldKey].(string)
		replacement, newOK := args[newKey].(string)
		if !oldOK || !newOK {
			return false
		}
		hook.ToolInput.OldString, hook.ToolInput.NewString = old, replacement
		hook.ToolInput.AllowMultiple, _ = args["AllowMultiple"].(bool)
		return true
	}
}

var agyMutationToolHandlers = map[string]agyMutationToolHandler{
	"write_file":           applyAGYWriteArgs("Content"),
	"write_to_file":        applyAGYWriteArgs("CodeContent"),
	"edit_file":            applyAGYEditArgs("Target", "Replacement"),
	"replace_file_content": applyAGYEditArgs("TargetContent", "ReplacementContent"),
}

func exactMutationInput(env eventbus.EnvelopeV2) (stages.HookInput, bool) {
	if env.Host != eventbus.HostAGY {
		return stages.ParseHookInput(env.MutationInput)
	}
	var payload eventbus.AGYPayload
	var hook stages.HookInput
	if err := json.Unmarshal(env.MutationInput, &payload); err != nil ||
		payload.ToolCall == nil || len(env.TouchedFiles) != 1 {
		return hook, false
	}
	hook.ToolName = payload.ToolCall.Name
	hook.ToolInput.FilePath = env.TouchedFiles[0]
	handler, ok := agyMutationToolHandlers[hook.ToolName]
	if !ok || !handler(payload.ToolCall.Args, &hook) {
		return hook, false
	}
	return hook, true
}

// 同一个原生调用的所有前像和真实后像都匹配后，才交给 S3 做归属。
func takeV3Operations(st *SessionStateV2, env eventbus.EnvelopeV2, targets []workspaceEditTarget, configuredRoot, root string) (map[string]*v3Observation, map[string]v3FileImage) {
	id := v3OperationID(env)
	if id == "" || (env.ToolInvocationOutcome != nil && *env.ToolInvocationOutcome != eventbus.OutcomeToolSucceeded) {
		return nil, nil
	}
	pending, valid := collectPendingV3Operations(st.v3.operations, id, root != "")
	if len(pending) == 0 {
		return nil, nil
	}
	touched, touchedOK := mapTouchedV3OperationFiles(configuredRoot, root, targets)
	valid = valid && touchedOK && len(touched) == len(pending)
	before := make(map[string]*v3Observation, len(pending))
	after := make(map[string]v3FileImage, len(pending))
	for _, i := range pending {
		if !consumeV3Operation(&st.v3.operations[i], root, valid, touched, before, after) {
			valid = false
		}
	}
	if !valid {
		// These live bytes remain usable for observation, not attribution.
		return nil, after
	}
	return before, after
}

func collectPendingV3Operations(ops []v3Operation, id string, valid bool) ([]int, bool) {
	var pending []int
	for i, op := range ops {
		if op.ToolID != id {
			continue
		}
		valid = valid && !op.Consumed
		if !op.Consumed {
			pending = append(pending, i)
		}
	}
	return pending, valid
}

func mapTouchedV3OperationFiles(configuredRoot, root string, targets []workspaceEditTarget) (map[string]bool, bool) {
	touched := make(map[string]bool, len(targets))
	valid := true
	for _, target := range targets {
		rel := localEventPath(configuredRoot, root, target.path)
		if rel == "" || touched[rel] {
			valid = false
		}
		touched[rel] = true
	}
	return touched, valid
}

func consumeV3Operation(
	op *v3Operation,
	root string,
	valid bool,
	touched map[string]bool,
	before map[string]*v3Observation,
	after map[string]v3FileImage,
) bool {
	pre := op.Before
	op.Consumed, op.Before = true, nil
	if !valid || !touched[op.File] || pre == nil || op.BeforeSHA != pre.Fingerprints.BlobSHA256 {
		return false
	}
	src, err := readV3OperationFile(root, op.File)
	if err != nil {
		return false
	}
	after[op.File] = v3FileImage{src: src}
	if op.AfterSHA != BlobSHA256(src) {
		return false
	}
	before[op.File] = pre
	return true
}

func readV3OperationFile(root, rel string) ([]byte, error) {
	path := filepath.Join(root, rel)
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	if real != path {
		return nil, fmt.Errorf("mutation input traverses symlink: %q", rel)
	}
	norm, raw, err := crosslang.ReadWorkspaceFile(root, rel)
	if err == nil && norm != rel {
		return nil, fmt.Errorf("mutation input identity changed: %q", rel)
	}
	return raw, err
}

func localEventPath(configuredRoot, root, name string) string {
	for _, part := range strings.Split(name, string(filepath.Separator)) {
		if part == ".." {
			return ""
		}
	}
	if filepath.IsAbs(name) {
		name = resolveAbsLocalEventPath(configuredRoot, root, name)
	}
	if name == "" {
		return ""
	}
	if canon, err := crosslang.CanonicalWorkspaceRelPath(root, name); err == nil && canon != "" {
		name = canon
	} else {
		name = filepath.ToSlash(filepath.Clean(name))
	}
	top, _, _ := strings.Cut(name, "/")
	if !validV3File(name) || strings.EqualFold(top, ".git") {
		return ""
	}
	return name
}

func resolveAbsLocalEventPath(configuredRoot, root, name string) string {
	if rel := localRelPath(root, name); rel != "" {
		return rel
	}
	if rel := localRelPath(configuredRoot, name); rel != "" {
		return rel
	}
	// macOS 的系统目录别名位于仓库外。仓库内部的链接由镜像读取拒绝。
	for _, alias := range []string{"/tmp", "/var"} {
		tail, ok := strings.CutPrefix(name, alias+"/")
		if !ok {
			continue
		}
		if real, err := filepath.EvalSymlinks(alias); err == nil && real == "/private"+alias {
			return localRelPath(root, filepath.Join(real, tail))
		}
		return ""
	}
	return ""
}

func localRelPath(base, path string) string {
	rel, err := filepath.Rel(base, path)
	if err != nil || !filepath.IsLocal(rel) {
		return ""
	}
	return rel
}
