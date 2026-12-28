package stages

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func generatePlanID(title, summary string) string {
	var rnd [3]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		sum := sha256.Sum256([]byte(title + "|" + summary + "|" + time.Now().UTC().String()))
		copy(rnd[:], sum[:3])
	}
	return "plan-" + strconv.FormatInt(time.Now().UTC().UnixMilli(), 10) + "-" + hex.EncodeToString(rnd[:])
}

func persistPrePlanSnapshot(absRoot string, opts PreOptions, pol policy.Policy, ret RuleRetriever, plan PlanInput, rep *GateReport) error {
	plan.Approved = rep.ExitCode == 0
	if opts.ReadOnly {
		return nil
	}
	if plan.Approved {
		ret.MarkSeen(absRoot, policy.StagePreFlight, opts.SessionID, pol, rep.Retrieval.Rules)
	}
	if repBytes, mErr := json.Marshal(rep); mErr == nil {
		rSum := sha256.Sum256(repBytes)
		plan.ReportSHA256 = hex.EncodeToString(rSum[:16])
	}
	return savePlanSnapshot(absRoot, plan)
}

func shouldSkipUnapprovedOverwrite(path string, plan PlanInput) bool {
	if plan.Approved {
		return false
	}
	cur, ok := readPlanJSON(path)
	return ok && cur.Approved && (cur.GitBranch == "" || cur.GitBranch == plan.GitBranch)
}

func saveSessionPlanSnapshot(plansDir string, plan PlanInput, data []byte) error {
	sess := safeSessionSlug(plan.SessionID)
	if sess == "" || sess == "default" {
		return nil
	}
	sessPath := filepath.Join(plansDir, "latest-"+sess+".json")
	if shouldSkipUnapprovedOverwrite(sessPath, plan) {
		return nil
	}
	return writeAtomicFile(sessPath, data)
}

func savePlanSnapshot(root string, plan PlanInput) error {
	if err := validatePlanID(plan.ID); err != nil {
		return err
	}
	plansDir := filepath.Join(policy.RuntimeStateDir(root), "plans")
	if err := os.MkdirAll(plansDir, 0o755); err != nil {
		return err
	}
	plan.PlanSHA256 = ""
	if rawNoSum, err := json.Marshal(plan); err == nil {
		sum := sha256.Sum256(rawNoSum)
		plan.PlanSHA256 = hex.EncodeToString(sum[:16])
	}
	data, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomicFile(filepath.Join(plansDir, plan.ID+".json"), data); err != nil {
		return err
	}
	if err := saveSessionPlanSnapshot(plansDir, plan, data); err != nil {
		return err
	}
	latestPath := filepath.Join(plansDir, "latest.json")
	if shouldSkipUnapprovedOverwrite(latestPath, plan) {
		return nil
	}
	return writeAtomicFile(latestPath, data)
}

func writeAtomicFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".plan-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		if closeErr := tmp.Close(); closeErr != nil {
			return err
		}
		if rmErr := os.Remove(tmpName); rmErr != nil {
			return err
		}
		return err
	}
	if err := tmp.Close(); err != nil {
		if rmErr := os.Remove(tmpName); rmErr != nil {
			return err
		}
		return err
	}
	return os.Rename(tmpName, path)
}

func safeSessionSlug(sessionID string) string {
	raw := strings.TrimSpace(sessionID)
	if raw == "" {
		return ""
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, raw)
}

func readPlanJSON(path string) (PlanInput, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PlanInput{}, false
	}
	var plan PlanInput
	if err := json.Unmarshal(data, &plan); err != nil {
		return PlanInput{}, false
	}
	return plan, true
}

// LoadPlanSnapshot reads a saved Pre-Flight plan ("", "latest", or explicit id) from runtime state cache (with legacy fallback).
func LoadPlanSnapshot(root, planID string) (PlanInput, bool, error) {
	return LoadPlanSnapshotForSession(root, planID, "")
}

func planSearchDirs(root string) []string {
	primary := filepath.Join(policy.RuntimeStateDir(root), "plans")
	legacy := filepath.Join(root, ".yct-dev", "plans")
	if filepath.Clean(primary) == filepath.Clean(legacy) {
		return []string{primary}
	}
	return []string{primary, legacy}
}

func loadSessionPlanSnapshot(dirs []string, sessionID string) (PlanInput, bool, error) {
	sess := safeSessionSlug(sessionID)
	if sess == "" || sess == "default" {
		return PlanInput{}, false, nil
	}
	for _, dir := range dirs {
		sessPath := filepath.Join(dir, "latest-"+sess+".json")
		sessData, sessErr := os.ReadFile(sessPath)
		if sessErr == nil {
			var sp PlanInput
			if uErr := json.Unmarshal(sessData, &sp); uErr != nil {
				return PlanInput{}, false, fmt.Errorf("corrupt session Pre-Flight plan %s: %w", sessPath, uErr)
			}
			return sp, true, nil
		}
		if !os.IsNotExist(sessErr) {
			return PlanInput{}, false, sessErr
		}
	}
	return PlanInput{}, false, nil
}

func loadPlanFileFromDirs(dirs []string, id string, explicitID bool) (PlanInput, bool, error) {
	for _, dir := range dirs {
		data, err := os.ReadFile(filepath.Join(dir, id+".json"))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return PlanInput{}, false, err
		}
		var plan PlanInput
		if err := json.Unmarshal(data, &plan); err != nil {
			return PlanInput{}, false, err
		}
		if explicitID && strings.TrimSpace(plan.ID) != id {
			return PlanInput{}, false, fmt.Errorf("explicit Pre-Flight plan %q contains mismatched id %q", id, plan.ID)
		}
		return plan, true, nil
	}
	return PlanInput{}, false, nil
}

// LoadPlanSnapshotForSession distinguishes omitted planID ("", optional latest) from explicit "latest" or <id> (fail-closed when missing).
func LoadPlanSnapshotForSession(root, planID, sessionID string) (PlanInput, bool, error) {
	id := strings.TrimSpace(planID)
	requirePlan := id != ""
	explicitID := id != "" && id != "latest"
	dirs := planSearchDirs(root)

	if !explicitID {
		if sp, found, err := loadSessionPlanSnapshot(dirs, sessionID); found || err != nil {
			return sp, found, err
		}
		id = "latest"
	} else if err := validatePlanID(id); err != nil {
		return PlanInput{}, false, err
	}

	plan, found, err := loadPlanFileFromDirs(dirs, id, explicitID)
	if found || err != nil {
		return plan, found, err
	}
	if requirePlan {
		return PlanInput{}, false, fmt.Errorf("explicit Pre-Flight plan %q not found", id)
	}
	return PlanInput{}, false, nil
}
