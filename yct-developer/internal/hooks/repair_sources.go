package hooks

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

// ValidateRepairPath rejects symlinks, including intermediate directories.
func ValidateRepairPath(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	for p := abs; ; p = filepath.Dir(p) {
		info, e := os.Lstat(p)
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		if e == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink repair target refused: %s", p)
		}
		if e == nil && p == abs && !info.Mode().IsRegular() {
			return fmt.Errorf("non-regular repair target refused: %s", p)
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	return nil
}

// RepairSnapshot uses the installer's drift lock, atomic replacement and backup.
func RepairSnapshot(path, source string, dryRun bool) (string, error) {
	if err := ValidateRepairPath(path); err != nil {
		return "", err
	}
	if _, err := resolveSnapshotPath("", path); err == nil {
		return "already ready; valid stable snapshot preserved", nil
	}
	checked, err := resolveSnapshotPath("", source)
	if err != nil {
		return "", err
	}
	raw, err := os.ReadFile(checked)
	if err != nil {
		return "", err
	}
	if _, err := tokenize.DecodeSnapshotJSON(raw); err != nil {
		return "", err
	}
	old, exists, sha, err := readFileAndSHA(path)
	if err != nil {
		return "", err
	}
	if exists {
		if _, err := tokenize.DecodeSnapshotJSON(old); err == nil {
			return "already ready; valid stable snapshot preserved", nil
		}
	}
	if dryRun {
		return "validate source then atomically replace stable snapshot; back up corrupt original", nil
	}
	backup, err := writeWithDriftLockAndBackup(path, exists, old, sha, raw, nil)
	return backup, err
}

func CheckedSkillSource(explicit string) (string, error) {
	candidates := skillSourceCandidates(explicit)
	for _, p := range candidates {
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", err
		}
		if resolved, ok := verifySkillRoot(abs); ok {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("no checked local yct-developer skill source; provide --skill-source /absolute/skill/root")
}

func skillSourceCandidates(explicit string) []string {
	if explicit != "" {
		return []string{explicit}
	}
	home, e := os.UserHomeDir()
	if e != nil || !filepath.IsAbs(home) {
		return nil
	}
	dirs := []string{".skills", ".codex/skills", ".agents/skills", ".claude/skills", ".gemini/antigravity-cli/skills"}
	candidates := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		candidates = append(candidates, filepath.Join(home, dir, "yct-developer"))
	}
	return candidates
}

func verifySkillRoot(abs string) (string, bool) {
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", false
	}
	info, err := os.Stat(filepath.Join(resolved, "SKILL.md"))
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1024*1024 {
		return "", false
	}
	raw, err := os.ReadFile(filepath.Join(resolved, "SKILL.md"))
	if err != nil || !hasYctDeveloperSkillHeader(string(raw)) {
		return "", false
	}
	script, e := os.Stat(filepath.Join(resolved, "scripts", "plan_code_with_skill.py"))
	if e != nil || !script.Mode().IsRegular() {
		return "", false
	}
	return resolved, true
}

func hasYctDeveloperSkillHeader(content string) bool {
	for _, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) == "name: yct-developer" {
			return true
		}
	}
	return false
}

func RepairSkillLink(root, target, source string, dryRun bool) error {
	if err := validateProjectHookTarget(root, target); err != nil {
		return err
	}
	if _, err := os.Lstat(target); err == nil {
		return fmt.Errorf("existing skill path preserved: %s", target)
	} else if !os.IsNotExist(err) {
		return err
	}
	checked, err := CheckedSkillSource(source)
	if err != nil {
		return err
	}
	if dryRun {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	if err := validateProjectHookTarget(root, target); err != nil {
		return err
	}
	return os.Symlink(checked, target)
}
