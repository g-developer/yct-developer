package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
)

func applyCodex(ctx context.Context, opts Options) (HostActionResult, error) {
	return applyCodexWithContext(ctx, opts)
}

func applyCodexWithContext(_ context.Context, opts Options) (HostActionResult, error) {
	target := filepath.Join(opts.RepoRoot, ".codex", "hooks.json")
	doc, existing, exists, beforeSHA, err := loadHookJSONDoc(opts.RepoRoot, target, "Codex hooks.json")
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
		return uninstallCodex(opts, state)
	}
	return installCodex(opts, state)
}

func uninstallCodex(opts Options, state hookJSONState) (HostActionResult, error) {
	removed, pErr := pruneTailManagedCodexHandlers(state.hooksObj)
	if pErr != nil {
		return HostActionResult{Host: "codex", TargetPath: state.target, Action: "refused", Detail: pErr.Error()}, pErr
	}
	if !removed {
		return HostActionResult{Host: "codex", TargetPath: state.target, Action: "skipped", Detail: "not installed"}, nil
	}
	if len(state.hooksObj) == 0 {
		delete(state.doc, "hooks")
	} else {
		state.doc["hooks"] = state.hooksObj
	}
	sanitizedDiff := fmt.Sprintf("--- %s [tail managed Codex handlers only; preceding third-party indices preserved]\n- (removed managed yct-developer Codex handlers)\n", state.target)
	if opts.isDryRun() {
		return HostActionResult{Host: "codex", TargetPath: state.target, Action: "dry_run", SanitizedDiff: sanitizedDiff}, nil
	}
	outBytes, err := uninstallJSONBytes(opts.RepoRoot, state.target, state.beforeSHA, state.doc, "codex")
	if err != nil {
		return HostActionResult{}, err
	}
	bak, err := writeWithDriftLockAndBackup(state.target, state.exists, state.existing, state.beforeSHA, outBytes, opts.BeforeWriteHook)
	if err != nil {
		return HostActionResult{}, err
	}
	return HostActionResult{Host: "codex", TargetPath: state.target, Action: "uninstalled", BackupPath: bak, SanitizedDiff: sanitizedDiff}, nil
}

func installCodex(opts Options, state hookJSONState) (HostActionResult, error) {
	events := codexManagedEvents()
	managedPreview := make(map[string]any, len(events))
	for _, spec := range events {
		cur, err := hookGroups(state.hooksObj, spec.Event)
		if err != nil {
			return HostActionResult{}, fmt.Errorf("parse Codex hooks in %s: %w", state.target, err)
		}
		if codexEventHasTrustShiftRisk(cur) {
			return HostActionResult{Host: "codex", TargetPath: state.target, Action: "refused", Detail: ErrCodexTrustShiftRisk.Error()}, ErrCodexTrustShiftRisk
		}
		kept, err := keepPrecedingCodexGroups(cur, spec.Event, state.target)
		if err != nil {
			return HostActionResult{}, err
		}
		grp := buildCodexManagedGroup(spec, opts.SnapshotPath)
		managedPreview[spec.Event] = grp
		state.hooksObj[spec.Event] = append(kept, grp)
	}
	state.doc["hooks"] = state.hooksObj

	previewJSON, err := json.MarshalIndent(map[string]any{"managed_codex_hooks_append_only": managedPreview}, "", "  ")
	if err != nil {
		return HostActionResult{}, fmt.Errorf("encode Codex hook preview: %w", err)
	}
	sanitizedDiff := fmt.Sprintf("+++ %s [APPEND-only tail managed Codex handlers; existing groups untouched]\n%s\n", state.target, string(previewJSON))
	if opts.isDryRun() {
		return HostActionResult{Host: "codex", TargetPath: state.target, Action: "dry_run", SanitizedDiff: sanitizedDiff}, nil
	}
	outBytes, err := marshalPrettyJSON(state.doc)
	if err != nil {
		return HostActionResult{}, err
	}
	if state.exists && bytes.Equal(state.existing, outBytes) {
		return HostActionResult{Host: "codex", TargetPath: state.target, Action: "installed", Detail: "already up to date (unchanged)", SanitizedDiff: sanitizedDiff}, nil
	}
	bak, err := writeWithDriftLockAndBackup(state.target, state.exists, state.existing, state.beforeSHA, outBytes, opts.BeforeWriteHook)
	if err != nil {
		return HostActionResult{}, err
	}
	return HostActionResult{
		Host:          "codex",
		TargetPath:    state.target,
		Action:        "installed",
		BackupPath:    bak,
		SanitizedDiff: sanitizedDiff,
		Detail:        "APPEND-only project .codex/hooks.json installed (requires Codex native trust approval; use `yct-developer wrap codex -- ...` for non-interactive codex exec)",
	}, nil
}

func keepPrecedingCodexGroups(cur []any, event, target string) ([]any, error) {
	kept := make([]any, 0, len(cur)+1)
	for _, rawG := range cur {
		hasManaged, hasForeign, _ := codexGroupClassification(rawG)
		if hasManaged && !hasForeign {
			continue
		}
		if hasManaged && hasForeign {
			group, err := stripManagedCodexHandlers(rawG)
			if err != nil {
				return nil, fmt.Errorf("hooks.%s in %s: %w", event, target, err)
			}
			kept = append(kept, group)
			continue
		}
		kept = append(kept, rawG)
	}
	return kept, nil
}
