package evidence

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/telemetry"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/fingerprints"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
)

func V3OperationID(env eventbus.EnvelopeV2) string {
	if env.ToolCallID == nil || env.InheritedToolCallID || env.NeedsWorktreeScan || env.UnknownEditTool != "" || env.ToolTargetIsRemote {
		return ""
	}
	if strings.TrimSpace(*env.ToolCallID) == "" {
		return ""
	}
	return *env.ToolCallID
}


func CaptureV3Operations(repoRoot string, env eventbus.EnvelopeV2, targets []WorkspaceEditTarget, st *state.SessionStateV2, snap tokenize.SnapshotV2, pack *archgraph.VerifiedPack) {
	id := V3OperationID(env)
	if id == "" || env.ToolName == nil || !telemetry.ExactEditTool(*env.ToolName) {
		return
	}
	if slices.ContainsFunc(st.V3.Operations, func(op state.V3Operation) bool { return op.ToolID == id }) {
		return
	}
	hook, ok := ExactMutationInput(env)
	if !ok || !strings.EqualFold(hook.ToolName, *env.ToolName) {
		return
	}
	root, err := filepath.EvalSymlinks(repoRoot)
	if err != nil {
		return
	}
	images, ok := collectV3OperationImages(repoRoot, root, env.TouchedFiles)
	if !ok {
		return
	}
	pending, ok := resolvePendingV3Mutations(repoRoot, root, hook, targets, images)
	if !ok {
		return
	}
	appendCapturedV3Operations(captureV3OpsInput{
		repoRoot: repoRoot, st: st, snap: snap, pack: pack, id: id, images: images, pending: pending,
	})
}

func collectV3OperationImages(configuredRoot, root string, touchedFiles []string) (map[string]fingerprints.V3FileImage, bool) {
	images := make(map[string]fingerprints.V3FileImage, len(touchedFiles))
	for _, name := range touchedFiles {
		rel := state.LocalEventPath(configuredRoot, root, name)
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

func readV3ImageOrMissing(root, rel string) (fingerprints.V3FileImage, bool) {
	path := filepath.Join(root, rel)
	raw, err := readV3OperationFile(root, rel)
	if err == nil {
		return fingerprints.V3FileImage{Src: raw}, true
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return fingerprints.V3FileImage{}, false
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil || parent != filepath.Dir(path) {
		return fingerprints.V3FileImage{}, false
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		return fingerprints.V3FileImage{}, false
	}
	return fingerprints.V3FileImage{Missing: true}, true
}

func buildV3MutationPathResolver(configuredRoot, root string, targets []WorkspaceEditTarget) func(string) string {
	boundPaths := make(map[string]string, len(targets))
	for _, target := range targets {
		boundPaths[target.Raw] = state.LocalEventPath(configuredRoot, root, target.Path)
	}
	return func(path string) string {
		if bound, ok := boundPaths[path]; ok {
			return bound
		}
		// Allow ordinary relative/absolute spellings of a frozen file, but
		// do not clean or resolve unobserved parent-traversal paths.
		return state.LocalEventPath(configuredRoot, root, path)
	}
}

func isValidPendingV3Mutation(mut stages.FileMutation, in fingerprints.V3FileImage, ok, duplicate bool) bool {
	if !ok || duplicate || !mut.HasContent || mut.Error != "" {
		return false
	}
	isMutOp := mut.Op == stages.MutationUpdate || mut.Op == stages.MutationAdd
	return isMutOp && (mut.Op == stages.MutationAdd) == in.Missing
}

func resolvePendingV3Mutations(configuredRoot, root string, hook stages.HookInput, targets []WorkspaceEditTarget, images map[string]fingerprints.V3FileImage) (map[string]stages.FileMutation, bool) {
	mutationPath := buildV3MutationPathResolver(configuredRoot, root, targets)
	mutations := hook.ResolveExactHookMutations(func(path string) ([]byte, error) {
		in, ok := images[mutationPath(path)]
		if !ok {
			return nil, fmt.Errorf("unobserved mutation input %q", path)
		}
		if in.Missing {
			return nil, fs.ErrNotExist
		}
		return in.Src, nil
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
	repoRoot string
	st      *state.SessionStateV2
	snap    tokenize.SnapshotV2
	pack    *archgraph.VerifiedPack
	id      string
	images  map[string]fingerprints.V3FileImage
	pending map[string]stages.FileMutation
}

func appendCapturedV3Operations(in captureV3OpsInput) {
	paths := make([]string, 0, len(in.pending))
	for rel := range in.pending {
		paths = append(paths, rel)
	}
	slices.Sort(paths)
	observe := crosslang.NewWorkspaceObserver(in.repoRoot)
	lockView := fingerprints.NewV3LockView(in.images)
	for _, rel := range paths {
		img := in.images[rel]
		obs, _ := ObserveV3(in.repoRoot, ObserveV3Input{
			File: rel, Src: img.Src, Missing: img.Missing, Snap: in.snap, Pack: in.pack, Observe: observe, LockView: lockView,
		})
		in.st.V3.Operations = append(in.st.V3.Operations, state.V3Operation{
			File: rel, ToolID: in.id, Turn: in.st.TurnIndex, BeforeSHA: state.BlobSHA256(img.Src),
			BeforeExists: !img.Missing, AfterSHA: state.BlobSHA256(in.pending[rel].Content), Before: &obs,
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

func ExactMutationInput(env eventbus.EnvelopeV2) (stages.HookInput, bool) {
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
func TakeV3Operations(st *state.SessionStateV2, env eventbus.EnvelopeV2, targets []WorkspaceEditTarget, configuredRoot, root string) (map[string]*state.V3Observation, map[string]fingerprints.V3FileImage) {
	id := V3OperationID(env)
	if id == "" || (env.ToolInvocationOutcome != nil && *env.ToolInvocationOutcome != eventbus.OutcomeToolSucceeded) {
		return nil, nil
	}
	pending, valid := collectPendingV3Operations(st.V3.Operations, id, root != "")
	if len(pending) == 0 {
		return nil, nil
	}
	touched, touchedOK := mapTouchedV3OperationFiles(configuredRoot, root, targets)
	valid = valid && touchedOK && len(touched) == len(pending)
	before := make(map[string]*state.V3Observation, len(pending))
	after := make(map[string]fingerprints.V3FileImage, len(pending))
	for _, i := range pending {
		if !consumeV3Operation(&st.V3.Operations[i], root, valid, touched, before, after) {
			valid = false
		}
	}
	if !valid {
		// These live bytes remain usable for observation, not attribution.
		return nil, after
	}
	return before, after
}

func collectPendingV3Operations(ops []state.V3Operation, id string, valid bool) ([]int, bool) {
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

func mapTouchedV3OperationFiles(configuredRoot, root string, targets []WorkspaceEditTarget) (map[string]bool, bool) {
	touched := make(map[string]bool, len(targets))
	valid := true
	for _, target := range targets {
		rel := state.LocalEventPath(configuredRoot, root, target.Path)
		if rel == "" || touched[rel] {
			valid = false
		}
		touched[rel] = true
	}
	return touched, valid
}

func consumeV3Operation(
	op *state.V3Operation,
	root string,
	valid bool,
	touched map[string]bool,
	before map[string]*state.V3Observation,
	after map[string]fingerprints.V3FileImage,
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
	after[op.File] = fingerprints.V3FileImage{Src: src}
	if op.AfterSHA != state.BlobSHA256(src) {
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

