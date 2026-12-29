package contracts

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

var validPlanIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ValidatePlanID verifies that plan IDs are safe single-component filenames.
func ValidatePlanID(id string) error {
	id = strings.TrimSpace(id)
	if !validPlanIDRe.MatchString(id) || id == "." || id == ".." || strings.Contains(id, "..") {
		return fmt.Errorf("invalid plan id %q: must match ^[A-Za-z0-9._-]{1,64}$ without '..'", id)
	}
	return nil
}

// ReadPlanJSON decodes a persisted PlanInput snapshot from path.
func ReadPlanJSON(path string) (PlanInput, bool) {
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

// PlanSearchDirs returns ordered primary and legacy plan snapshot directories for root.
func PlanSearchDirs(root string) []string {
	primary := filepath.Join(policy.RuntimeStateDir(root), "plans")
	legacy := filepath.Join(root, ".yct-dev", "plans")
	if filepath.Clean(primary) == filepath.Clean(legacy) {
		return []string{primary}
	}
	return []string{primary, legacy}
}

func loadSessionPlanSnapshot(dirs []string, sessionID string) (PlanInput, bool, error) {
	sess := SafeSessionSlug(sessionID)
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
	dirs := PlanSearchDirs(root)

	if !explicitID {
		if sp, found, err := loadSessionPlanSnapshot(dirs, sessionID); found || err != nil {
			return sp, found, err
		}
		id = "latest"
	} else if err := ValidatePlanID(id); err != nil {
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
