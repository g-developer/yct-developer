package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

func buildAGYManagedEntry(snapshotArgs ...string) map[string]any {
	snapshot := firstSnapshotArg(snapshotArgs)
	cmd := func(ev string) string {
		return managedCommand("agy", ev, snapshot)
	}
	return map[string]any{
		"managedBy": "yct-developer",
		"SessionStart": []map[string]any{
			{"command": cmd("SessionStart"), "timeout": AGYTimeoutSec},
		},
		"PreInvocation": []map[string]any{
			{"command": cmd("PreInvocation"), "timeout": AGYTimeoutSec},
		},
		"PreToolUse": []map[string]any{
			{"matcher": AGYEditMatcher, "command": cmd("PreToolUse"), "timeout": AGYTimeoutSec},
		},
		"PostToolUse": []map[string]any{
			{"matcher": AGYEditMatcher, "command": cmd("PostToolUse"), "timeout": AGYTimeoutSec},
		},
		"Stop": []map[string]any{
			{"command": cmd("Stop"), "timeout": AGYTimeoutSec},
		},
	}
}

func isManagedAGYEntry(v any) (bool, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return false, nil
	}
	if mb, ok := m["managedBy"].(string); ok && mb == "yct-developer" {
		return true, nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return false, err
	}
	return strings.Contains(string(raw), "yct-developer event --host agy") && strings.Contains(string(raw), ManagedMarker), nil
}

type hookJSONState struct {
	target    string
	doc       map[string]any
	hooksObj  map[string]any
	existing  []byte
	exists    bool
	beforeSHA string
}

func applyAGYWithContext(_ context.Context, opts Options) (HostActionResult, error) {
	target := filepath.Join(opts.RepoRoot, ".agents", "hooks.json")
	doc, existing, exists, beforeSHA, err := loadHookJSONDoc(opts.RepoRoot, target, "AGY hooks.json")
	if err != nil {
		return HostActionResult{}, err
	}
	if prev, occupied := doc[AGYManagedKey]; occupied {
		managed, err := isManagedAGYEntry(prev)
		if err != nil {
			return HostActionResult{}, fmt.Errorf("identify managed AGY hooks in %s: %w", target, err)
		}
		if !managed {
			return HostActionResult{Host: "agy", TargetPath: target, Action: "refused"}, ErrOccupiedAGYKey
		}
	}
	if opts.isUninstall() {
		return uninstallAGY(opts, target, doc, existing, exists, beforeSHA)
	}
	return installAGY(opts, target, doc, existing, exists, beforeSHA)
}

func loadHookJSONDoc(repoRoot, target, label string) (map[string]any, []byte, bool, string, error) {
	if err := validateProjectHookTarget(repoRoot, target); err != nil {
		return nil, nil, false, "", err
	}
	existing, exists, beforeSHA, err := readFileAndSHA(target)
	if err != nil {
		return nil, nil, false, "", err
	}
	doc := make(map[string]any)
	if exists && len(bytes.TrimSpace(existing)) > 0 {
		if err := decodeHookObject(existing, &doc); err != nil {
			return nil, nil, false, "", fmt.Errorf("parse existing %s %s: %w", label, target, err)
		}
	}
	return doc, existing, exists, beforeSHA, nil
}

func uninstallAGY(opts Options, target string, doc map[string]any, existing []byte, exists bool, beforeSHA string) (HostActionResult, error) {
	if _, present := doc[AGYManagedKey]; !present {
		return HostActionResult{Host: "agy", TargetPath: target, Action: "skipped", Detail: "not installed"}, nil
	}
	delete(doc, AGYManagedKey)
	sanitizedDiff := fmt.Sprintf("--- %s [key:%s]\n- (removed managed yct-developer AGY hook key)\n", target, AGYManagedKey)
	if opts.isDryRun() {
		return HostActionResult{Host: "agy", TargetPath: target, Action: "dry_run", SanitizedDiff: sanitizedDiff}, nil
	}
	outBytes, err := uninstallJSONBytes(opts.RepoRoot, target, beforeSHA, doc, "agy")
	if err != nil {
		return HostActionResult{}, err
	}
	bak, err := writeWithDriftLockAndBackup(target, exists, existing, beforeSHA, outBytes, opts.BeforeWriteHook)
	if err != nil {
		return HostActionResult{}, err
	}
	return HostActionResult{Host: "agy", TargetPath: target, Action: "uninstalled", BackupPath: bak, SanitizedDiff: sanitizedDiff}, nil
}

func installAGY(opts Options, target string, doc map[string]any, existing []byte, exists bool, beforeSHA string) (HostActionResult, error) {
	managedObj := buildAGYManagedEntry(opts.SnapshotPath)
	doc[AGYManagedKey] = managedObj
	managedPretty, err := json.MarshalIndent(map[string]any{AGYManagedKey: managedObj}, "", "  ")
	if err != nil {
		return HostActionResult{}, fmt.Errorf("encode AGY hook preview: %w", err)
	}
	sanitizedDiff := fmt.Sprintf("+++ %s [managed key:%s only]\n%s\n", target, AGYManagedKey, string(managedPretty))
	if opts.isDryRun() {
		return HostActionResult{Host: "agy", TargetPath: target, Action: "dry_run", SanitizedDiff: sanitizedDiff}, nil
	}
	outBytes, err := marshalPrettyJSON(doc)
	if err != nil {
		return HostActionResult{}, err
	}
	if exists && bytes.Equal(existing, outBytes) {
		return HostActionResult{Host: "agy", TargetPath: target, Action: "installed", Detail: "already up to date (unchanged)", SanitizedDiff: sanitizedDiff}, nil
	}
	bak, err := writeWithDriftLockAndBackup(target, exists, existing, beforeSHA, outBytes, opts.BeforeWriteHook)
	if err != nil {
		return HostActionResult{}, err
	}
	return HostActionResult{Host: "agy", TargetPath: target, Action: "installed", BackupPath: bak, SanitizedDiff: sanitizedDiff}, nil
}

func isManagedClaudeHandler(h any) bool {
	m, ok := h.(map[string]any)
	if !ok {
		return false
	}
	cmd, _ := m["command"].(string)
	return strings.HasPrefix(strings.TrimSpace(cmd), "yct-developer event --host claude") &&
		strings.Contains(cmd, ManagedMarker)
}

func claudeConfigHasManagedHandlers(doc map[string]any) bool {
	return configHasManagedHandler(doc, isManagedClaudeHandler)
}

func configHasManagedHandler(doc map[string]any, match func(any) bool) bool {
	hooksObj, ok := doc["hooks"].(map[string]any)
	if !ok {
		return false
	}
	for _, evVal := range hooksObj {
		if groupsHaveManagedHandler(evVal, match) {
			return true
		}
	}
	return false
}

func groupsHaveManagedHandler(evVal any, match func(any) bool) bool {
	groups, ok := evVal.([]any)
	if !ok {
		return false
	}
	for _, g := range groups {
		gm, ok := g.(map[string]any)
		if !ok {
			continue
		}
		handlers, ok := gm["hooks"].([]any)
		if !ok {
			continue
		}
		for _, h := range handlers {
			if match(h) {
				return true
			}
		}
	}
	return false
}

func buildClaudeManagedGroup(spec claudeEventSpec, snapshotArgs ...string) map[string]any {
	snapshot := firstSnapshotArg(snapshotArgs)
	handler := map[string]any{
		"type":    "command",
		"command": managedCommand("claude", spec.Event, snapshot),
		"timeout": ClaudeTimeoutSec,
	}
	group := map[string]any{"hooks": []any{handler}}
	if spec.Matcher != "" {
		group["matcher"] = spec.Matcher
	}
	return group
}

// pruneManagedClaudeHandlers removes ONLY exact managed handlers from hooks.<Event>[],
// NEVER deleting or claiming third-party handlers even inside a mixed matcher group!
func pruneManagedClaudeHandlers(hooksObj map[string]any) bool {
	removedAny := false
	for evName, rawGroups := range hooksObj {
		groups, ok := rawGroups.([]any)
		if !ok {
			continue
		}
		keptGroups, eventRemoved := pruneClaudeEventGroups(groups)
		if !eventRemoved {
			continue
		}
		removedAny = true
		if len(keptGroups) == 0 {
			delete(hooksObj, evName)
		} else {
			hooksObj[evName] = keptGroups
		}
	}
	return removedAny
}

func pruneClaudeEventGroups(groups []any) ([]any, bool) {
	var keptGroups []any
	eventRemoved := false
	for _, rawG := range groups {
		keptGroup, removed, keep := pruneClaudeSingleGroup(rawG)
		if removed {
			eventRemoved = true
		}
		if keep {
			keptGroups = append(keptGroups, keptGroup)
		}
	}
	return keptGroups, eventRemoved
}

func pruneClaudeSingleGroup(rawG any) (any, bool, bool) {
	gm, ok := rawG.(map[string]any)
	if !ok {
		return rawG, false, true
	}
	handlers, ok := gm["hooks"].([]any)
	if !ok {
		return rawG, false, true
	}
	var keptHandlers []any
	groupRemoved := false
	for _, h := range handlers {
		if isManagedClaudeHandler(h) {
			groupRemoved = true
			continue
		}
		keptHandlers = append(keptHandlers, h)
	}
	if !groupRemoved {
		return rawG, false, true
	}
	if len(keptHandlers) == 0 {
		return nil, true, false
	}
	gmCopy := make(map[string]any, len(gm))
	for k, v := range gm {
		gmCopy[k] = v
	}
	gmCopy["hooks"] = keptHandlers
	return gmCopy, true, true
}

func applyClaude(_ context.Context, opts Options) (HostActionResult, error) {
	target := filepath.Join(opts.RepoRoot, ".claude", "settings.local.json")
	doc, existing, exists, beforeSHA, err := loadHookJSONDoc(opts.RepoRoot, target, "Claude settings")
	if err != nil {
		return HostActionResult{}, err
	}
	hooksObj, err := configHookEvents(doc, target)
	if err != nil {
		return HostActionResult{}, err
	}
	state := hookJSONState{
		target: target, doc: doc, hooksObj: hooksObj,
		existing: existing, exists: exists, beforeSHA: beforeSHA,
	}
	if opts.isUninstall() {
		return uninstallClaude(opts, state)
	}
	return installClaude(opts, state)
}

func uninstallClaude(opts Options, state hookJSONState) (HostActionResult, error) {
	for event := range state.hooksObj {
		if _, err := hookGroups(state.hooksObj, event); err != nil {
			return HostActionResult{}, fmt.Errorf("parse Claude hooks in %s: %w", state.target, err)
		}
	}
	if !pruneManagedClaudeHandlers(state.hooksObj) {
		return HostActionResult{Host: "claude", TargetPath: state.target, Action: "skipped", Detail: "not installed"}, nil
	}
	if len(state.hooksObj) == 0 {
		delete(state.doc, "hooks")
	} else {
		state.doc["hooks"] = state.hooksObj
	}
	sanitizedDiff := fmt.Sprintf("--- %s [managed hooks handlers only]\n- (removed exact managed yct-developer handlers; preserved all third-party handlers & non-hook keys)\n", state.target)
	if opts.isDryRun() {
		return HostActionResult{Host: "claude", TargetPath: state.target, Action: "dry_run", SanitizedDiff: sanitizedDiff}, nil
	}
	outBytes, err := uninstallJSONBytes(opts.RepoRoot, state.target, state.beforeSHA, state.doc, "claude")
	if err != nil {
		return HostActionResult{}, err
	}
	bak, err := writeWithDriftLockAndBackup(state.target, state.exists, state.existing, state.beforeSHA, outBytes, opts.BeforeWriteHook)
	if err != nil {
		return HostActionResult{}, err
	}
	return HostActionResult{Host: "claude", TargetPath: state.target, Action: "uninstalled", BackupPath: bak, SanitizedDiff: sanitizedDiff}, nil
}

func installClaude(opts Options, state hookJSONState) (HostActionResult, error) {
	pruneManagedClaudeHandlers(state.hooksObj)
	events := claudeManagedEvents()
	managedPreview := make(map[string]any, len(events))
	for _, spec := range events {
		grp := buildClaudeManagedGroup(spec, opts.SnapshotPath)
		managedPreview[spec.Event] = grp
		cur, err := hookGroups(state.hooksObj, spec.Event)
		if err != nil {
			return HostActionResult{}, fmt.Errorf("parse Claude hooks in %s: %w", state.target, err)
		}
		state.hooksObj[spec.Event] = append(cur, grp)
	}
	state.doc["hooks"] = state.hooksObj

	previewJSON, err := json.MarshalIndent(map[string]any{"managed_hooks": managedPreview}, "", "  ")
	if err != nil {
		return HostActionResult{}, fmt.Errorf("encode Claude hook preview: %w", err)
	}
	sanitizedDiff := fmt.Sprintf("+++ %s [managed hooks handlers only; non-hook keys redacted]\n%s\n", state.target, string(previewJSON))
	if opts.isDryRun() {
		return HostActionResult{Host: "claude", TargetPath: state.target, Action: "dry_run", SanitizedDiff: sanitizedDiff}, nil
	}
	outBytes, err := marshalPrettyJSON(state.doc)
	if err != nil {
		return HostActionResult{}, fmt.Errorf("encode Claude settings %s: %w", state.target, err)
	}
	if state.exists && bytes.Equal(state.existing, outBytes) {
		return HostActionResult{Host: "claude", TargetPath: state.target, Action: "installed", Detail: "already up to date (unchanged)", SanitizedDiff: sanitizedDiff}, nil
	}
	bak, err := writeWithDriftLockAndBackup(state.target, state.exists, state.existing, state.beforeSHA, outBytes, opts.BeforeWriteHook)
	if err != nil {
		return HostActionResult{}, err
	}
	return HostActionResult{Host: "claude", TargetPath: state.target, Action: "installed", BackupPath: bak, SanitizedDiff: sanitizedDiff}, nil
}

func isManagedCodexHandler(h any) bool {
	m, ok := h.(map[string]any)
	if !ok {
		return false
	}
	cmd, _ := m["command"].(string)
	return strings.HasPrefix(strings.TrimSpace(cmd), "yct-developer event --host codex") &&
		strings.Contains(cmd, ManagedMarker)
}

func codexConfigHasManagedHandlers(doc map[string]any) bool {
	return configHasManagedHandler(doc, isManagedCodexHandler)
}

func buildCodexManagedGroup(spec codexEventSpec, snapshotArgs ...string) map[string]any {
	snapshot := firstSnapshotArg(snapshotArgs)
	handler := map[string]any{
		"type":    "command",
		"command": managedCommand("codex", spec.Event, snapshot),
		"timeout": CodexTimeoutSec,
		"async":   false,
	}
	group := map[string]any{"hooks": []any{handler}}
	if spec.Matcher != "" {
		group["matcher"] = spec.Matcher
	}
	return group
}

func codexGroupClassification(rawG any) (hasManaged, hasForeign, managedBeforeForeign bool) {
	gm, ok := rawG.(map[string]any)
	if !ok {
		return false, true, false
	}
	handlers, ok := gm["hooks"].([]any)
	if !ok {
		return false, true, false
	}
	seenManaged := false
	for _, h := range handlers {
		if isManagedCodexHandler(h) {
			hasManaged = true
			seenManaged = true
		} else {
			hasForeign = true
			if seenManaged {
				managedBeforeForeign = true
			}
		}
	}
	return hasManaged, hasForeign, managedBeforeForeign
}

func codexEventHasTrustShiftRisk(groups []any) bool {
	seenManagedGroup := false
	for _, rawG := range groups {
		hasManaged, hasForeign, managedBeforeForeign := codexGroupClassification(rawG)
		if managedBeforeForeign || (hasForeign && seenManagedGroup) {
			return true
		}
		if hasManaged {
			seenManagedGroup = true
		}
	}
	return false
}

func pruneTailManagedCodexHandlers(hooksObj map[string]any) (bool, error) {
	for event := range hooksObj {
		groups, err := hookGroups(hooksObj, event)
		if err != nil {
			return false, err
		}
		if codexEventHasTrustShiftRisk(groups) {
			return false, ErrCodexTrustShiftRisk
		}
	}
	removedAny := false
	for evName, rawGroups := range hooksObj {
		groups, ok := rawGroups.([]any)
		if !ok {
			continue
		}
		keptGroups, eventRemoved, err := pruneTailCodexEventGroups(evName, groups)
		if err != nil {
			return false, err
		}
		if !eventRemoved {
			continue
		}
		removedAny = true
		if len(keptGroups) == 0 {
			delete(hooksObj, evName)
		} else {
			hooksObj[evName] = keptGroups
		}
	}
	return removedAny, nil
}

func pruneTailCodexEventGroups(evName string, groups []any) ([]any, bool, error) {
	var keptGroups []any
	eventRemoved := false
	for _, rawG := range groups {
		hasManaged, hasForeign, _ := codexGroupClassification(rawG)
		if !hasManaged {
			keptGroups = append(keptGroups, rawG)
			continue
		}
		eventRemoved = true
		if !hasForeign {
			continue
		}
		group, err := stripManagedCodexHandlers(rawG)
		if err != nil {
			return nil, false, fmt.Errorf("hooks.%s: %w", evName, err)
		}
		keptGroups = append(keptGroups, group)
	}
	return keptGroups, eventRemoved, nil
}

func stripManagedCodexHandlers(raw any) (map[string]any, error) {
	group, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("Codex hook group must be an object")
	}
	handlers, ok := group["hooks"].([]any)
	if !ok {
		return nil, errors.New("Codex hook group's hooks must be an array")
	}
	var kept []any
	for _, handler := range handlers {
		if !isManagedCodexHandler(handler) {
			kept = append(kept, handler)
		}
	}
	result := make(map[string]any, len(group))
	for k, v := range group {
		result[k] = v
	}
	result["hooks"] = kept
	return result, nil
}
