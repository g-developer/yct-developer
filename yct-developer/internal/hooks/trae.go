package hooks

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"
)

const traeStart = "<!-- BEGIN yct-developer managed instructions -->"
const traeEnd = "<!-- END yct-developer managed instructions -->"

func traeBlock() string {
	return traeStart + "\nBefore editing code, read the yct-developer SKILL.md and follow its Pre / In / Post workflow. Run yct-developer doctor --root . --json to inspect readiness. These are project instructions only; Trae has no native yct-developer hook enforcement. Never report a gate as passed without its execution evidence.\n" + traeEnd
}

func traeRange(content string) (int, int, error) {
	a, b := strings.Index(content, traeStart), strings.Index(content, traeEnd)
	if a < 0 && b < 0 {
		return -1, -1, nil
	}
	if a < 0 || b < a || strings.Count(content, traeStart) != 1 || strings.Count(content, traeEnd) != 1 {
		return 0, 0, fmt.Errorf("incomplete, reversed or duplicate Trae managed markers; merge manually")
	}
	return a, b + len(traeEnd), nil
}

func applyTrae(opts Options) (HostActionResult, error) {
	target := filepath.Join(opts.RepoRoot, ".trae", "rules", "project_rules.md")
	r := HostActionResult{Host: "trae", TargetPath: target, Detail: "instructions only; no native hook enforcement"}
	if err := validateProjectHookTarget(opts.RepoRoot, target); err != nil {
		return r, err
	}
	raw, exists, sha, err := readFileAndSHA(target)
	if err != nil {
		return r, err
	}
	out, skip, err := computeTraeContent(string(raw), opts.isUninstall())
	if err != nil {
		r.Action = "refused"
		r.Detail = err.Error()
		return r, err
	}
	if skip || bytes.Equal(raw, []byte(out)) {
		r.Action = "skipped"
		if !skip {
			r.Detail += "; already ready"
		}
		return r, nil
	}
	r.SanitizedDiff = traeSanitizedDiff(opts.isUninstall())
	if opts.isDryRun() {
		r.Action = "dry_run"
		return r, nil
	}
	r.BackupPath, err = writeWithDriftLockAndBackup(target, exists, raw, sha, []byte(out), opts.BeforeWriteHook)
	r.Action = "installed"
	if opts.isUninstall() {
		r.Action = "uninstalled"
	}
	return r, err
}

func computeTraeContent(cur string, uninstall bool) (string, bool, error) {
	a, b, err := traeRange(cur)
	if err != nil {
		return "", false, err
	}
	if uninstall {
		if a < 0 {
			return "", true, nil
		}
		return cur[:a] + cur[b:], false, nil
	}
	if a >= 0 {
		return cur[:a] + traeBlock() + cur[b:], false, nil
	}
	if cur != "" && !strings.HasSuffix(cur, "\n") {
		cur += "\n"
	}
	return cur + traeBlock(), false, nil
}

func traeSanitizedDiff(uninstall bool) string {
	if uninstall {
		return "remove only Trae managed instruction block\n"
	}
	return "managed Trae instruction block only:\n" + traeBlock() + "\n"
}
