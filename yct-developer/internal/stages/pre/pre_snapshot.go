package pre

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"time"
	
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func generatePlanID(title, summary string) string {
	var rnd [3]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		sum := sha256.Sum256([]byte(title + "|" + summary + "|" + time.Now().UTC().String()))
		copy(rnd[:], sum[:3])
	}
	return "plan-" + strconv.FormatInt(time.Now().UTC().UnixMilli(), 10) + "-" + hex.EncodeToString(rnd[:])
}

func persistPrePlanSnapshot(absRoot string, opts contracts.PreOptions, pol policy.Policy, ret contracts.RuleRetriever, plan contracts.PlanInput, rep *contracts.GateReport) error {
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

func shouldSkipUnapprovedOverwrite(path string, plan contracts.PlanInput) bool {
	if plan.Approved {
		return false
	}
	cur, ok := contracts.ReadPlanJSON(path)
	return ok && cur.Approved && (cur.GitBranch == "" || cur.GitBranch == plan.GitBranch)
}

func saveSessionPlanSnapshot(plansDir string, plan contracts.PlanInput, data []byte) error {
	sess := contracts.SafeSessionSlug(plan.SessionID)
	if sess == "" || sess == "default" {
		return nil
	}
	sessPath := filepath.Join(plansDir, "latest-"+sess+".json")
	if shouldSkipUnapprovedOverwrite(sessPath, plan) {
		return nil
	}
	return contracts.WriteAtomicFile(sessPath, data)
}

func savePlanSnapshot(root string, plan contracts.PlanInput) error {
	if err := contracts.ValidatePlanID(plan.ID); err != nil {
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
	if err := contracts.WriteAtomicFile(filepath.Join(plansDir, plan.ID+".json"), data); err != nil {
		return err
	}
	if err := saveSessionPlanSnapshot(plansDir, plan, data); err != nil {
		return err
	}
	latestPath := filepath.Join(plansDir, "latest.json")
	if shouldSkipUnapprovedOverwrite(latestPath, plan) {
		return nil
	}
	return contracts.WriteAtomicFile(latestPath, data)
}

