package hooks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/worktree"
)

type HostReadiness struct {
	Status           string `json:"status"`
	Path             string `json:"path,omitempty"`
	Detail           string `json:"detail,omitempty"`
	Enforcement      string `json:"enforcement,omitempty"`
	Trust            string `json:"trust,omitempty"`
	SkillPath        string `json:"skill_path,omitempty"`
	SkillStatus      string `json:"skill_status,omitempty"`
	ConfigDetail     string `json:"config_detail,omitempty"`
	SnapshotPath     string `json:"snapshot_path,omitempty"`
	PolicyStopMode   string `json:"policy_stop_mode,omitempty"`
	StopMode         string `json:"stop_mode,omitempty"`
	StopModeOverride string `json:"stop_mode_override,omitempty"`
}

type hostReadinessSpec struct {
	binaryNames          []string
	presenceDirs         []string
	supersededBy         string
	excludeRelPath       string
	configDir            string
	configFile           string
	skillLocations       []string
	detectPresence       func(ctx context.Context, root string) bool
	automaticRepairCheck func(ctx context.Context, root string) error
	inspect              func(ctx context.Context, root, snapshot string, pol policy.Policy, polErr error, spec hostReadinessSpec) HostReadiness
	trustProbe           func(root string) (trust, detail string)
	managedComplete      func(doc map[string]any, snapshot string) bool
}

var hostReadinessOrder = []string{"codex", "claude", "agy", "trae", "trae-cn", "git"}

var getHostReadinessStrategies = sync.OnceValue(func() map[string]hostReadinessSpec {
	return map[string]hostReadinessSpec{
		"codex": {
			binaryNames:     []string{"codex"},
			presenceDirs:    []string{".codex"},
			excludeRelPath:  ".codex/hooks.json",
			configDir:       ".codex",
			configFile:      "hooks.json",
			skillLocations:  []string{".codex/skills", ".agents/skills"},
			inspect:         inspectNativeHookReadiness,
			trustProbe:      codexTrustProbe,
			managedComplete: codexManagedComplete,
		},
		"claude": {
			binaryNames:     []string{"claude"},
			presenceDirs:    []string{".claude"},
			excludeRelPath:  ".claude/settings.local.json",
			configDir:       ".claude",
			configFile:      "settings.local.json",
			skillLocations:  []string{".claude/skills"},
			inspect:         inspectNativeHookReadiness,
			trustProbe:      claudeTrustProbe,
			managedComplete: claudeManagedComplete,
		},
		"agy": {
			binaryNames:     []string{"antigravity", "agy"},
			presenceDirs:    []string{".gemini/antigravity-cli", ".gemini/antigravity", "/Applications/Antigravity.app"},
			excludeRelPath:  ".agents/hooks.json",
			configDir:       ".agents",
			configFile:      "hooks.json",
			skillLocations:  []string{".agents/skills", ".gemini/antigravity-cli/skills"},
			inspect:         inspectNativeHookReadiness,
			managedComplete: agyManagedComplete,
		},
		"trae": {
			binaryNames:  []string{"trae"},
			presenceDirs: []string{"/Applications/Trae.app"},
			inspect:      inspectTraeReadiness,
		},
		"trae-cn": {
			binaryNames:  []string{"trae-cn"},
			presenceDirs: []string{"/Applications/Trae CN.app"},
			supersededBy: "trae",
			inspect:      inspectTraeReadiness,
		},
		"git": {
			detectPresence:       detectGitRepoPresence,
			automaticRepairCheck: checkGitAutomaticRepair,
			inspect:              inspectGitReadiness,
		},
	}
})

func detectGitRepoPresence(ctx context.Context, root string) bool {
	cmd := exec.CommandContext(ctx, "git", "-C", root, "rev-parse", "--show-toplevel")
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	a, errA := filepath.EvalSymlinks(strings.TrimSpace(string(out)))
	if errA != nil {
		return false
	}
	b, errB := filepath.EvalSymlinks(root)
	if errB != nil {
		return false
	}
	return a != "" && a == b
}

func checkGitAutomaticRepair(ctx context.Context, root string) error {
	r, err := worktree.ResolveGitHooksPath(ctx, root)
	if err != nil {
		return err
	}
	return validateProjectHookTarget(root, r.EffectivePreCommit)
}

func codexTrustProbe(_ string) (string, string) {
	return "manual_unverified", "Codex native trust is read-only and positional; approve interactively or use wrap codex for non-interactive enforcement"
}

func claudeTrustProbe(root string) (string, string) {
	trusted, detail := checkClaudeWorkspaceTrust(root, "")
	if trusted {
		return "trusted", detail
	}
	return "manual_required", detail
}

func hasAnyBinary(bins []string) bool {
	for _, bin := range bins {
		if _, err := exec.LookPath(bin); err == nil {
			return true
		}
	}
	return false
}

func hasAnyPresenceDir(dirs []string, home string, homeOK bool) bool {
	for _, dir := range dirs {
		if !filepath.IsAbs(dir) {
			if !homeOK {
				continue
			}
			dir = filepath.Join(home, dir)
		}
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return true
		}
	}
	return false
}

func hostPresence(ctx context.Context, root string) map[string]bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	home, homeErr := os.UserHomeDir()
	homeOK := homeErr == nil && filepath.IsAbs(home)
	strategies := getHostReadinessStrategies()
	present := map[string]bool{}
	for _, host := range hostReadinessOrder {
		spec := strategies[host]
		if spec.detectPresence != nil {
			present[host] = spec.detectPresence(ctx, root)
			continue
		}
		present[host] = hasAnyBinary(spec.binaryNames) || hasAnyPresenceDir(spec.presenceDirs, home, homeOK)
	}
	return present
}

func DetectedHosts(ctx context.Context, root string) []string {
	p := hostPresence(ctx, root)
	strategies := getHostReadinessStrategies()
	out := []string{}
	for _, h := range hostReadinessOrder {
		if !p[h] {
			continue
		}
		if sup := strategies[h].supersededBy; sup != "" && p[sup] {
			continue
		}
		out = append(out, h)
	}
	return out
}

func ManagedExcludes(hosts []string) []string {
	strategies := getHostReadinessStrategies()
	out := []string{}
	for _, raw := range hosts {
		key := strings.ToLower(strings.TrimSpace(raw))
		if spec, ok := strategies[key]; ok && spec.excludeRelPath != "" {
			out = append(out, spec.excludeRelPath, spec.excludeRelPath+"*")
		}
	}
	return out
}

// CheckAutomaticRepair prevents doctor from writing shared Git metadata.
func CheckAutomaticRepair(ctx context.Context, root, host string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for _, entry := range ManagedExcludes([]string{host}) {
		if err := worktree.CheckLocalExcludeTarget(ctx, root, entry); err != nil {
			return err
		}
	}
	if spec, ok := getHostReadinessStrategies()[host]; ok && spec.automaticRepairCheck != nil {
		return spec.automaticRepairCheck(ctx, root)
	}
	return nil
}

func InspectHosts(ctx context.Context, root, snapshot string) map[string]HostReadiness {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	p := hostPresence(ctx, root)
	pol, _, polErr := policy.LoadEffective(root)
	strategies := getHostReadinessStrategies()
	out := map[string]HostReadiness{}
	for _, h := range hostReadinessOrder {
		if !p[h] {
			out[h] = HostReadiness{Status: "not_installed"}
			continue
		}
		spec := strategies[h]
		out[h] = spec.inspect(ctx, root, snapshot, pol, polErr, spec)
	}
	return out
}

func inspectTraeReadiness(_ context.Context, root, _ string, _ policy.Policy, _ error, _ hostReadinessSpec) HostReadiness {
	r := HostReadiness{
		Status:      "needed",
		Trust:       "not_applicable",
		Path:        filepath.Join(root, ".trae", "rules", "project_rules.md"),
		Enforcement: "instructions_only",
	}
	if err := validateProjectHookTarget(root, r.Path); err != nil {
		r.Status = "blocked"
		r.Detail = err.Error()
		return r
	}
	if raw, err := os.ReadFile(r.Path); err == nil {
		a, b, e := traeRange(string(raw))
		if e != nil {
			r.Status = "blocked"
			r.Detail = e.Error()
		} else if a >= 0 && string(raw[a:b]) == traeBlock() {
			r.Status = "ready"
		}
	} else if !os.IsNotExist(err) {
		r.Status = "blocked"
		r.Detail = err.Error()
	}
	return r
}

func inspectGitReadiness(ctx context.Context, root, snapshot string, _ policy.Policy, _ error, _ hostReadinessSpec) HostReadiness {
	r := HostReadiness{Status: "needed", Trust: "not_applicable", Enforcement: "pre_commit"}
	resolved, err := worktree.ResolveGitHooksPath(ctx, root)
	if err != nil {
		r.Status, r.Detail = "blocked", err.Error()
		return r
	}
	r.Path = resolved.EffectivePreCommit
	r.Detail = string(resolved.Manager)
	if resolved.Manager == worktree.HookManagerLefthook {
		return inspectLefthookReadiness(root, r)
	}
	inspectNativeGitPreCommitFile(root, snapshot, &r)
	if r.Status != "ready" {
		if err := checkGitAutomaticRepair(ctx, root); err != nil {
			r.Status, r.Detail = "blocked", err.Error()
		}
	}
	return r
}

func inspectLefthookReadiness(root string, r HostReadiness) HostReadiness {
	r.Path = filepath.Join(root, "lefthook-local.yml")
	if err := validateProjectHookTarget(root, r.Path); err != nil {
		r.Status, r.Detail = "blocked", err.Error()
		return r
	}
	if raw, err := os.ReadFile(r.Path); err == nil && string(raw) == lefthookLocalContent {
		r.Status = "ready"
		return r
	}
	r.Status = "blocked"
	r.Detail = "Lefthook detected; integrate yct-developer manually or explicitly use install-hooks --lefthook-local"
	return r
}

func inspectNativeGitPreCommitFile(root, snapshot string, r *HostReadiness) {
	_ = root
	raw, err := os.ReadFile(r.Path)
	if err != nil {
		if !os.IsNotExist(err) {
			r.Status, r.Detail = "blocked", err.Error()
		}
		return
	}
	a, b, markerErr := gitManagedRange(string(raw))
	if markerErr != nil {
		r.Status, r.Detail = "blocked", markerErr.Error()
		return
	}
	if a >= 0 && string(raw[a:b])+"\n" == buildGitManagedBlock(snapshot) {
		if info, e := os.Stat(r.Path); e == nil && info.Mode()&0o111 != 0 {
			r.Status = "ready"
		}
	}
}

func inspectNativeHookReadiness(_ context.Context, root, snapshot string, pol policy.Policy, polErr error, spec hostReadinessSpec) HostReadiness {
	r := HostReadiness{
		Status: "needed", Trust: "not_applicable",
		Path: filepath.Join(root, spec.configDir, spec.configFile), SnapshotPath: snapshot,
		ConfigDetail: "managed config missing", Enforcement: "native_hooks",
		PolicyStopMode: resolvePolicyStopMode(pol, polErr),
	}
	r.StopMode = r.PolicyStopMode
	if mode := strings.ToLower(strings.TrimSpace(os.Getenv("YCT_STOP_MODE"))); mode == "advisory" || mode == "enforce" {
		r.StopModeOverride, r.StopMode = mode, mode
	}
	r.SkillPath, r.SkillStatus = probeSkillReadiness(root, spec)
	if spec.trustProbe != nil {
		r.Trust, r.Detail = spec.trustProbe(root)
	}
	checkNativeHookConfigFile(root, snapshot, spec, &r)
	return r
}

func resolvePolicyStopMode(pol policy.Policy, polErr error) string {
	if polErr != nil {
		return "unknown"
	}
	return pol.Runtime.EffectiveStopMode()
}

func probeSkillReadiness(root string, spec hostReadinessSpec) (string, string) {
	skillPath := filepath.Join(root, spec.configDir, "skills", "yct-developer")
	if _, err := os.Lstat(skillPath); err == nil {
		if _, e := CheckedSkillSource(skillPath); e == nil {
			return skillPath, "ready"
		}
		return skillPath, "blocked"
	} else if !os.IsNotExist(err) {
		return skillPath, "blocked"
	}
	if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
		for _, location := range spec.skillLocations {
			path := filepath.Join(home, location, "yct-developer")
			if _, err := CheckedSkillSource(path); err == nil {
				return path, "ready"
			}
		}
	}
	return skillPath, "needed"
}

func checkNativeHookConfigFile(root, snapshot string, spec hostReadinessSpec, r *HostReadiness) {
	if err := validateProjectHookTarget(root, r.Path); err != nil {
		r.Status, r.Detail = "blocked", err.Error()
		return
	}
	raw, err := os.ReadFile(r.Path)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		r.Status, r.Detail = "blocked", err.Error()
		return
	}
	var doc map[string]any
	if err := decodeHookObject(raw, &doc); err != nil {
		r.Status, r.Detail = "blocked", err.Error()
		return
	}
	r.ConfigDetail = "managed event set, matcher, command, timeout or snapshot differs"
	if spec.managedComplete != nil && spec.managedComplete(doc, snapshot) {
		r.Status = "ready"
		r.ConfigDetail = "exact managed event set and snapshot path ready"
	}
}
