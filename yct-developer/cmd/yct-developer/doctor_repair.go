package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/hooks"
)

type doctorAction struct {
	Kind        string                   `json:"kind"`
	Target      string                   `json:"target"`
	Status      string                   `json:"status"`
	Detail      string                   `json:"detail,omitempty"`
	Argv        []string                 `json:"argv,omitempty"`
	Source      string                   `json:"source,omitempty"`
	Host        string                   `json:"host,omitempty"`
	DependsOn   string                   `json:"depends_on,omitempty"`
	Results     []hooks.HostActionResult `json:"results,omitempty"`
	createdLink os.FileInfo
}

// 仅撤销本次新建且身份、链接内容均未变化的项目链接。
func (a *doctorAction) undoSkillLink(root string) error {
	project, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer project.Close()
	name, err := filepath.Rel(root, a.Target)
	if err != nil {
		return err
	}
	current, err := project.Lstat(name)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if current.Mode()&os.ModeSymlink == 0 || a.createdLink == nil || !os.SameFile(a.createdLink, current) {
		return fmt.Errorf("changed skill target preserved: %s", a.Target)
	}
	source, err := project.Readlink(name)
	if err != nil {
		return err
	}
	if source != a.Source {
		return fmt.Errorf("changed skill link preserved: %s", a.Target)
	}
	return project.Remove(name)
}

func (a *doctorAction) failSkillReadback(root, detail string) {
	a.Status = "failed"
	a.Detail = detail
	if err := a.undoSkillLink(root); err != nil {
		a.Detail += "; rollback failed: " + err.Error()
	} else {
		a.Detail += "; new link removed"
	}
}

type toolInstallerSpec struct {
	brewFormula  string
	goModule     string
	customManual func() string
}

var toolInstallerRegistry = map[string]toolInstallerSpec{
	"go":            {brewFormula: "go"},
	"git":           {brewFormula: "git"},
	"python3":       {brewFormula: "python@3.13"},
	"node":          {brewFormula: "node@22"},
	"java":          {brewFormula: "openjdk@21"},
	"staticcheck":   {brewFormula: "staticcheck", goModule: "honnef.co/go/tools/cmd/staticcheck@latest"},
	"golangci-lint": {brewFormula: "golangci-lint", goModule: "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest"},
	"ruff":          {brewFormula: "ruff"},
	"hadolint":      {brewFormula: "hadolint"},
	"codegraph": {customManual: func() string {
		return localYctCAManualOr("manual prerequisite: follow https://github.com/colbymchenry/codegraph#installation; download with curl -fL https://raw.githubusercontent.com/colbymchenry/codegraph/main/install.sh -o /tmp/codegraph-install.sh, inspect that file, then run sh /tmp/codegraph-install.sh and add $HOME/.local/bin to PATH")
	}},
	"yct-ca": {customManual: func() string {
		return localYctCAManualOr("manual prerequisite: from a trusted downloaded yct-ca skill source, run: bash scripts/install.sh; then add $HOME/.local/bin to PATH")
	}},
}

func localYctCAManualOr(fallback string) string {
	if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
		for _, dir := range []string{".skills", ".codex/skills", ".agents/skills", ".claude/skills"} {
			root := filepath.Join(home, dir, "yct-ca")
			if hasValidLocalYctCA(root) {
				quoted := "'" + strings.ReplaceAll(root, "'", "'\\''") + "'"
				return "manual prerequisite: run the checked local yct-ca installer (also installs missing CodeGraph): cd " + quoted + " && bash scripts/install.sh; then add $HOME/.local/bin to PATH"
			}
		}
	}
	return fallback
}

func hasValidLocalYctCA(root string) bool {
	raw, err := os.ReadFile(filepath.Join(root, "SKILL.md"))
	if err != nil {
		return false
	}
	recognized := false
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "name: yct-ca" {
			recognized = true
			break
		}
	}
	if !recognized {
		return false
	}
	installer, installErr := os.Stat(filepath.Join(root, "scripts", "install.sh"))
	cli, cliErr := os.Stat(filepath.Join(root, "scripts", "yct-ca"))
	return installErr == nil && installer.Mode().IsRegular() && cliErr == nil && cli.Mode().IsRegular()
}

func doctorInstaller(name string) ([]string, string) {
	spec, ok := toolInstallerRegistry[name]
	if !ok {
		return nil, "no trusted automatic installer available"
	}
	if spec.brewFormula != "" {
		for _, p := range []string{"brew", "/opt/homebrew/bin/brew", "/usr/local/bin/brew"} {
			if bin, err := exec.LookPath(p); err == nil {
				return []string{bin, "install", spec.brewFormula}, "known Homebrew formula; runtime selection is rechecked after install"
			}
		}
	}
	if spec.goModule != "" {
		if path, err := exec.LookPath("go"); err == nil {
			return []string{path, "install", spec.goModule}, "Go install fallback; add the configured GOBIN (or GOPATH/bin) to PATH if shadowed"
		}
	}
	if spec.customManual != nil {
		return nil, spec.customManual()
	}
	if spec.brewFormula != "" {
		return nil, "manual prerequisite: install Homebrew using its official instructions, then run: brew install " + spec.brewFormula
	}
	return nil, "no trusted automatic installer available"
}

func firstRefusedDetail(results []hooks.HostActionResult) (string, bool) {
	for _, r := range results {
		if r.Action == "refused" {
			return r.Detail, true
		}
	}
	return "", false
}

var skillActionStatusHandlers = map[string]func(root, checkedSkill, skillSource string, skillErr error, catalog doctorCheck, previewCatalog bool, a *doctorAction){
	"needed": func(root, checkedSkill, skillSource string, skillErr error, catalog doctorCheck, previewCatalog bool, a *doctorAction) {
		verified := catalog.Status == "ready" || previewCatalog && catalog.Status == "unverified"
		if skillErr != nil {
			a.Status = "manual"
			a.Detail = skillErr.Error()
		} else if skillSource == "" || (catalog.Status == "unverified" && !previewCatalog) {
			a.Status = "manual"
			a.Detail = "verify a trusted source with --check-python-catalog --skill-source /absolute/trusted/yct-developer"
		} else if !verified || catalog.Path != filepath.Join(checkedSkill, "scripts", "runtime_task_checklist.py") {
			a.Status = "blocked"
			a.Detail = "catalog verification required: " + catalog.Detail
		} else if err := hooks.RepairSkillLink(root, a.Target, checkedSkill, true); err != nil {
			a.Status = "blocked"
			a.Detail = err.Error()
		} else if previewCatalog {
			a.Detail = "requires a successful local catalog check before linking"
		}
	},
	"blocked": func(_, _, _ string, _ error, _ doctorCheck, _ bool, a *doctorAction) {
		a.Detail = "occupied or invalid skill path; preserve it and merge manually"
	},
}

func planHooksRepairAction(ctx context.Context, root, stable, host string, h hooks.HostReadiness, snapshot, catalogSnapshotRepair string) doctorAction {
	a := doctorAction{Kind: "hooks", Target: host, Status: h.Status, Detail: h.Detail}
	if h.Status != "needed" {
		return a
	}
	if err := hooks.CheckAutomaticRepair(ctx, root, host); err != nil {
		a.Status = "blocked"
		a.Detail = err.Error()
		return a
	}
	if host != "trae" && host != "trae-cn" && snapshot != "ready" {
		a.DependsOn = "snapshot"
		a.Detail = "after stable snapshot repair, preview managed events and snapshot with the existing installer, then apply; no hook mutation during this preview"
		if catalogSnapshotRepair == "manual" || catalogSnapshotRepair == "blocked" {
			a.Status = "blocked"
			a.Detail = "stable snapshot prerequisite unavailable; provide a checked --snapshot-source before managed hook repair"
		}
		return a
	}
	previewHooksDryRun(ctx, root, stable, host, &a)
	return a
}

func previewHooksDryRun(ctx context.Context, root, stable, host string, a *doctorAction) {
	opts := hooks.Options{
		RepoRoot:     root,
		Scope:        "project",
		Hosts:        []string{host},
		SnapshotPath: stable,
		Execution:    hooks.ExecDryRun,
		Trust:        hooks.TrustPolicy{Containment: hooks.ContainmentAutomaticRepair},
	}
	if host == "trae" || host == "trae-cn" {
		opts.SnapshotPath = ""
	}
	results, err := hooks.Apply(ctx, opts)
	a.Results = results
	if err != nil {
		a.Status = "blocked"
		a.Detail = err.Error()
	}
	if detail, refused := firstRefusedDetail(results); refused {
		a.Status = "blocked"
		a.Detail = detail
	}
}

type doctorRepairPlanInput struct {
	root           string
	stable         string
	source         string
	skillSource    string
	matrix         map[string]doctorCheck
	snapshot       doctorCheck
	hosts          map[string]hooks.HostReadiness
	catalog        doctorCheck
	previewCatalog bool
}

var repairToolOrder = []string{"go", "git", "python3", "node", "java", "staticcheck", "golangci-lint", "ruff", "hadolint", "yct-ca", "codegraph"}

func doctorRepairPlan(ctx context.Context, in doctorRepairPlanInput) []doctorAction {
	plan := make([]doctorAction, 0, len(repairToolOrder)+1+len(in.hosts)*3)
	checkedSkill, skillErr := hooks.CheckedSkillSource(in.skillSource)
	for _, name := range repairToolOrder {
		plan = append(plan, planToolRepairAction(name, in.matrix[name]))
	}
	snapAction := planSnapshotRepairAction(in.stable, in.source, checkedSkill, skillErr, in.snapshot)
	plan = append(plan, snapAction)
	return appendHostRepairActions(ctx, in, checkedSkill, skillErr, snapAction.Status, plan)
}

func planToolRepairAction(name string, v doctorCheck) doctorAction {
	a := doctorAction{Kind: "tool", Target: name, Status: "ready"}
	if name == "go" && v.Status == "compiler_mismatch" {
		a.Status = "manual"
		a.Detail = v.Detail + "; set GOROOT to the installed Go bundle matching the selected driver and put that bundle's bin directory first in PATH, or unset a stale GOROOT so the driver selects its own bundle; do not reinstall Go to repair this environment conflict"
		return a
	}
	if v.Status != "ready" {
		a.Status = "needed"
		a.Argv, a.Detail = doctorInstaller(name)
		if len(a.Argv) == 0 {
			a.Status = "manual"
		}
	}
	return a
}

func planSnapshotRepairAction(stable, source, checkedSkill string, skillErr error, snapshot doctorCheck) doctorAction {
	a := doctorAction{Kind: "snapshot", Target: stable, Status: "ready", Detail: "valid stable snapshot preserved"}
	if snapshot.Status == "ready" {
		return a
	}
	if snapshot.Status == "blocked" {
		a.Status = "blocked"
		a.Detail = snapshot.Detail
		return a
	}
	a.Status = "needed"
	a.Source = source
	if source == "" {
		if skillErr == nil {
			candidate := filepath.Join(checkedSkill, "catalog", "cards-v2.snapshot.json")
			if doctorSnapshot(candidate).Status == "ready" {
				a.Source = candidate
			}
		}
		if a.Source == "" {
			a.Status = "manual"
			a.Detail = "provide --snapshot-source /absolute/validated-release/cards-v2.snapshot.json; no complete production-decoded snapshot in a checked installed skill root"
			return a
		}
	}
	preview, err := hooks.RepairSnapshot(stable, a.Source, true)
	a.Detail = preview
	if err != nil {
		a.Status = "blocked"
		a.Detail = err.Error()
	}
	return a
}

func appendHostRepairActions(ctx context.Context, in doctorRepairPlanInput, checkedSkill string, skillErr error, snapshotRepairStatus string, plan []doctorAction) []doctorAction {
	for _, host := range []string{"codex", "claude", "agy", "trae", "trae-cn", "git"} {
		h := in.hosts[host]
		if h.Status == "not_installed" {
			continue
		}
		if host == "trae-cn" && in.hosts["trae"].Status != "not_installed" {
			continue
		}
		if h.SkillPath != "" {
			a := doctorAction{Kind: "skill", Host: host, Target: h.SkillPath, Status: h.SkillStatus, Source: checkedSkill}
			if handler, ok := skillActionStatusHandlers[h.SkillStatus]; ok {
				handler(in.root, checkedSkill, in.skillSource, skillErr, in.catalog, in.previewCatalog, &a)
			}
			plan = append(plan, a)
		}
		if h.Trust == "manual_required" || h.Trust == "manual_unverified" {
			plan = append(plan, doctorAction{Kind: "trust", Target: host, Status: "manual", Detail: h.Detail})
		}
		plan = append(plan, planHooksRepairAction(ctx, in.root, in.stable, host, h, in.snapshot.Status, snapshotRepairStatus))
	}
	return plan
}

var unrepairableActionStatus = map[string]bool{
	"manual":  true,
	"blocked": true,
}

var actionHandlers = map[string]func(ctx context.Context, root, stable string, a *doctorAction) (handledFailure bool, err error){
	"tool": func(ctx context.Context, root, _ string, a *doctorAction) (bool, error) {
		out, err := doctorCommand(ctx, root, 2*time.Minute, a.Argv)
		a.Detail = out
		if err != nil {
			return false, err
		}
		var probe doctorCheck
		if a.Target == "node" || a.Target == "java" {
			probe = doctorMatrixRuntime(ctx, a.Target)
		} else {
			probe = doctorTool(ctx, root, a.Target)
		}
		if probe.Status != "ready" {
			return false, fmt.Errorf("installer completed but consumer still unavailable: %s %s; check PATH/JAVA_HOME", probe.Status, probe.Detail)
		}
		a.Detail += "; selected " + probe.Path + " " + probe.Version
		return false, nil
	},
	"snapshot": func(_ context.Context, _, _ string, a *doctorAction) (bool, error) {
		var err error
		a.Detail, err = hooks.RepairSnapshot(a.Target, a.Source, false)
		if err == nil && doctorSnapshot(a.Target).Status != "ready" {
			err = fmt.Errorf("stable snapshot readback failed")
		}
		return false, err
	},
	"skill": func(_ context.Context, root, _ string, a *doctorAction) (bool, error) {
		err := hooks.RepairSkillLink(root, a.Target, a.Source, false)
		if err == nil {
			a.createdLink, err = os.Lstat(a.Target)
		}
		if err == nil {
			actual, checkErr := hooks.CheckedSkillSource(a.Target)
			if checkErr != nil || actual != a.Source {
				a.failSkillReadback(root, "linked skill readback did not match checked source "+a.Source)
				return true, nil
			}
		}
		return false, err
	},
	"hooks": func(ctx context.Context, root, stable string, a *doctorAction) (bool, error) {
		if a.Target != "trae" && a.Target != "trae-cn" && doctorSnapshot(stable).Status != "ready" {
			return false, fmt.Errorf("stable snapshot prerequisite unavailable")
		}
		opts := hooks.Options{
			RepoRoot:     root,
			Scope:        "project",
			Hosts:        []string{a.Target},
			SnapshotPath: stable,
			// A pending snapshot repair can only be previewed after its validation.
			Execution: hooks.ExecDryRun,
			Trust:     hooks.TrustPolicy{Containment: hooks.ContainmentAutomaticRepair},
		}
		if a.Target == "trae" || a.Target == "trae-cn" {
			opts.SnapshotPath = ""
		}
		var err error
		a.Results, err = hooks.Apply(ctx, opts)
		if detail, refused := firstRefusedDetail(a.Results); refused {
			err = fmt.Errorf("%s", detail)
		}
		if err == nil {
			opts.Execution = hooks.ExecApply
			a.Results, err = hooks.Apply(ctx, opts)
		}
		if detail, refused := firstRefusedDetail(a.Results); refused {
			err = fmt.Errorf("%s", detail)
		}
		if err == nil {
			states := hooks.InspectHosts(ctx, root, stable)
			if states[a.Target].Status != "ready" {
				err = fmt.Errorf("managed hook readback is %s", states[a.Target].Status)
			}
		}
		return false, err
	},
}

func applyDoctorPlan(ctx context.Context, root, stable string, plan []doctorAction, dryRun bool) bool {
	failed := false
	for i := range plan {
		a := &plan[i]
		if unrepairableActionStatus[a.Status] {
			failed = true
			continue
		}
		if a.Status != "needed" || dryRun {
			continue
		}
		handler, ok := actionHandlers[a.Kind]
		if !ok {
			a.Status = "repaired"
			continue
		}
		handledFailure, err := handler(ctx, root, stable, a)
		if handledFailure {
			failed = true
			continue
		}
		if err != nil {
			a.Status = "failed"
			a.Detail = strings.TrimSpace(a.Detail + "; " + err.Error())
			failed = true
		} else {
			a.Status = "repaired"
		}
	}
	return failed
}

func doctorMatrixRuntime(ctx context.Context, name string) doctorCheck {
	// Keep the repair probe on the same consumer resolver as the read-only report.
	if name == "node" {
		n := crosslang.ResolveNode(ctx)
		r := doctorCheck{Status: "ready", Path: n.Path, Version: n.Version, Detail: n.Detail}
		if n.Path == "" {
			r.Status = "unusable"
		}
		return r
	}
	j := crosslang.ResolveJDK(ctx)
	r := doctorCheck{Status: "ready", Path: j.Path, Version: j.Version, Detail: j.Detail}
	if j.Path == "" {
		r.Status = "unusable"
	}
	return r
}

func doctorStablePath(home string) string {
	return filepath.Join(home, ".local", "catalog", "cards-v2.snapshot.json")
}
