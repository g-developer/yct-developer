package fsm

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

func phase2RepoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "catalog", "cards-v2.snapshot.json")); err != nil {
		t.Fatalf("repo root %s missing catalog/cards-v2.snapshot.json: %v", root, err)
	}
	return root
}

func loadPhase2Snapshot(t *testing.T, root string) tokenize.SnapshotV2 {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "catalog", "cards-v2.snapshot.json"))
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	snap, err := tokenize.DecodeSnapshotJSON(raw)
	if err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	return snap
}

func TestPhase2S2MigrationTargetWithoutPreEditContent(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_SYSTEM", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	root := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "--quiet", "--template=", "--initial-branch=main")
	git("config", "user.name", "Test")
	git("config", "user.email", "test@example.invalid")
	git("config", "commit.gpgsign", "false")
	const historical = "migrations/V0001_init.sql"
	if err := os.Mkdir(filepath.Join(root, "migrations"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, historical), []byte("CREATE TABLE example (id int);\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "README.md"), []byte("published documentation\n"), 0600); err != nil {
		t.Fatal(err)
	}
	git("add", "--", historical, "README.md")
	git("commit", "--quiet", "-m", "Publish migration")
	git("switch", "--quiet", "-c", "feature/removes-migration")
	git("rm", "--quiet", "--", historical)
	git("commit", "--quiet", "-m", "Remove migration from feature worktree")
	if err := os.MkdirAll(filepath.Join(root, "migrations", "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	for link, target := range map[string]string{
		"linked_dir":            "migrations",
		"linked_absolute.txt":   filepath.Join(root, historical),
		"linked_nested":         "migrations/nested",
		"linked_via_parent.txt": "linked_nested/../V0001_init.sql",
		"linked_outside.txt":    filepath.Join(outside, historical),
	} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}

	eng, err := NewEngine(EngineOptions{
		RepoRoot: root, StateRoot: t.TempDir(),
		SnapshotPath: filepath.Join(phase2RepoRoot(t), "catalog", "cards-v2.snapshot.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, path, want string }{
		{"removed historical migration", "linked_dir/V0001_init.sql", "deny"},
		{"absolute dangling link", "linked_absolute.txt", "deny"},
		{"parent component after a link", "linked_via_parent.txt", "deny"},
		{"dangling link outside the worktree", "linked_outside.txt", "allow"},
		{"genuinely new migration", "linked_dir/V0002_new.sql", "allow"},
	} {
		payload, err := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse", "session_id": "phase2-migration-target", "tool_name": "Write",
			"tool_input": map[string]any{"file_path": tc.path},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := eng.HandleRawEvent(context.Background(), eventbus.HostClaude, "", payload)
		if err != nil {
			t.Fatal(err)
		}
		if res.HostOutput.Decision != tc.want || (tc.want == "deny" &&
			!strings.Contains(res.HostOutput.Reason, "S2 hard_block [card.storage.zero_downtime_ddl_migration]")) {
			t.Errorf("%s: want %q, got %q (%s)", tc.name, tc.want, res.HostOutput.Decision, res.HostOutput.Reason)
		}
	}

	// API callers may hand the engine an envelope without a host adapter.
	for _, tc := range []struct{ path, want string }{
		{"linked_nested/../V0001_init.sql", "deny"},
		{root + "/linked_nested/../V0001_init.sql", "deny"},
		{"linked_nested/../V0002_new.sql", "allow"},
		{"linked_nested/../../../outside.sql", "deny"},
	} {
		res, err := eng.ProcessEnvelope(context.Background(), eventbus.EnvelopeV2{
			Host: eventbus.HostClaude, SessionID: "phase2-direct-envelope", ContextID: "phase2-direct-envelope",
			CWD: root, RawEvent: "PreToolUse", FSMTrigger: eventbus.StateS2ContractTouched, TouchedFiles: []string{tc.path},
		})
		if err != nil || res.HostOutput.Decision != tc.want {
			t.Errorf("direct envelope %q: got %s (%v), want %s", tc.path, res.HostOutput.Decision, err, tc.want)
		}
	}

	// A published leaf must match the policy even when its live target is
	// outside the migration globs and an independent edit of it would pass.
	const draft = "draft.txt"
	if err := os.WriteFile(filepath.Join(root, draft), []byte("unpublished\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../"+draft, filepath.Join(root, historical)); err != nil {
		t.Fatal(err)
	}
	const newMigration = "migrations/V0025_smoke_new.sql"
	if err := os.WriteFile(filepath.Join(root, newMigration), []byte("SELECT 1;\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "README.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(newMigration, filepath.Join(root, "README.md")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, want string }{
		{"linked_nested/../V0001_init.sql", "deny"},
		{root + "/linked_nested/../V0001_init.sql", "deny"},
		{"linked_dir/V0001_init.sql", "deny"},
		{"linked_via_parent.txt", "deny"},
		{historical, "deny"},
		{draft, "allow"},
		{"README.md", "allow"},
		{newMigration, "allow"},
	} {
		res, err := eng.ProcessEnvelope(context.Background(), eventbus.EnvelopeV2{
			Host: eventbus.HostClaude, SessionID: "phase2-leaf-entry", ContextID: "phase2-leaf-entry",
			CWD: root, RawEvent: "PreToolUse", FSMTrigger: eventbus.StateS2ContractTouched,
			TouchedFiles: []string{tc.path},
		})
		if err != nil || res.HostOutput.Decision != tc.want || (tc.want == "deny" &&
			!strings.Contains(res.HostOutput.Reason, "S2 hard_block [card.storage.zero_downtime_ddl_migration]")) {
			t.Errorf("leaf target %q: got %q (%s, %v), want %q", tc.path, res.HostOutput.Decision, res.HostOutput.Reason, err, tc.want)
		}
	}

	if err := os.Rename(filepath.Join(root, "migrations"), filepath.Join(root, "scratch")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("scratch", filepath.Join(root, "migrations")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "tmp"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"", root + "/"} {
		path := prefix + "tmp/../" + historical
		res, err := eng.ProcessEnvelope(context.Background(), eventbus.EnvelopeV2{
			Host: eventbus.HostClaude, SessionID: "phase2-dir-entry", ContextID: "phase2-dir-entry",
			CWD: root, RawEvent: "PreToolUse", FSMTrigger: eventbus.StateS2ContractTouched, TouchedFiles: []string{path},
		})
		if err != nil || res.HostOutput.Decision != "deny" || !strings.Contains(res.HostOutput.Reason, "S2 hard_block [card.storage.zero_downtime_ddl_migration]") {
			t.Errorf("directory entry %q: want migration denial, got %s (%s), err=%v", path, res.HostOutput.Decision, res.HostOutput.Reason, err)
		}
	}
}

func TestPhase2SnapshotIntegrityAndCoverage(t *testing.T) {
	root := phase2RepoRoot(t)
	snap := loadPhase2Snapshot(t, root)

	if snap.GenerationID != "v2-phase2-g1" {
		t.Fatalf("expected generation_id=v2-phase2-g1, got %q", snap.GenerationID)
	}
	if len(snap.L0Core) != 6 {
		t.Fatalf("expected 6 L0 core rules, got %d", len(snap.L0Core))
	}
	if len(snap.L1ScenePlaybooks) != 50 {
		t.Fatalf("expected 50 L1 scene playbooks, got %d", len(snap.L1ScenePlaybooks))
	}
	if len(snap.L1Cards) < 80 {
		t.Fatalf("expected >=80 L1 cards, got %d", len(snap.L1Cards))
	}

	// Verify L0 core total token budget stays compact (<= 500 RFC tokens).
	l0TotalTokens := 0
	for _, r := range snap.L0Core {
		if strings.TrimSpace(r.RuleID) == "" || strings.TrimSpace(r.BodyText) == "" {
			t.Fatalf("empty L0 core rule: %+v", r)
		}
		l0TotalTokens += tokenize.CountTokens(r.BodyText).Tokens
	}
	if l0TotalTokens > 500 {
		t.Fatalf("L0 core total tokens %d exceeds 500 cap", l0TotalTokens)
	}

	// Verify every L1 card has required verification fields and bounded projection.
	cardByID := make(map[string]tokenize.CardV2, len(snap.L1Cards))
	maxCardTokens := 0
	for _, c := range snap.L1Cards {
		if _, dup := cardByID[c.CardID]; dup {
			t.Fatalf("duplicate card_id: %s", c.CardID)
		}
		cardByID[c.CardID] = c
		if len(c.ApplicableLanguages) == 0 {
			t.Fatalf("card %s has empty applicable_languages", c.CardID)
		}
		if strings.TrimSpace(c.FalsifierQuestion) == "" {
			t.Fatalf("card %s missing falsifier_question", c.CardID)
		}
		if strings.TrimSpace(c.FailureMode) == "" {
			t.Fatalf("card %s missing failure_mode", c.CardID)
		}
		if len(c.VerificationSteps) == 0 {
			t.Fatalf("card %s missing verification_steps", c.CardID)
		}
		toks := tokenize.CountTokens(c.ShortProjectionText).Tokens
		if toks > tokenize.DefaultCardMaxTokens {
			t.Fatalf("card %s short projection tokens %d > %d", c.CardID, toks, tokenize.DefaultCardMaxTokens)
		}
		if toks > maxCardTokens {
			maxCardTokens = toks
		}
	}

	// Verify all 50 canonical scenes are covered 1-to-1 and all linked_card_ids resolve.
	pbByScene := make(map[string]tokenize.PlaybookV2, len(snap.L1ScenePlaybooks))
	maxPBTokens := 0
	for _, pb := range snap.L1ScenePlaybooks {
		if _, dup := pbByScene[pb.SceneTag]; dup {
			t.Fatalf("duplicate playbook scene_tag: %s", pb.SceneTag)
		}
		pbByScene[pb.SceneTag] = pb
		if len(pb.LinkedCardIDs) == 0 {
			t.Fatalf("playbook %s has no linked_card_ids", pb.PlaybookID)
		}
		for _, cid := range pb.LinkedCardIDs {
			if _, ok := cardByID[cid]; !ok {
				t.Fatalf("playbook %s references missing card_id %s", pb.PlaybookID, cid)
			}
		}
		toks := tokenize.CountTokens(pb.CanonicalShortProjection).Tokens
		if toks > tokenize.DefaultPlaybookMaxTokens {
			t.Fatalf("playbook %s short projection tokens %d > %d", pb.PlaybookID, toks, tokenize.DefaultPlaybookMaxTokens)
		}
		if toks > maxPBTokens {
			maxPBTokens = toks
		}
	}
	if len(pbByScene) != 50 {
		t.Fatalf("expected 50 unique scene tags, got %d", len(pbByScene))
	}

	t.Logf("snapshot=%s l0=%d(tokens=%d) playbooks=%d(max_tok=%d) cards=%d(max_tok=%d)",
		snap.GenerationID, len(snap.L0Core), l0TotalTokens, len(snap.L1ScenePlaybooks), maxPBTokens, len(snap.L1Cards), maxCardTokens)
}

type intentGoldRow struct {
	ID                        string   `json:"id"`
	Stratum                   string   `json:"stratum"`
	Prompt                    string   `json:"prompt"`
	ExpectedScenes            []string `json:"expected_scenes"`
	Provenance                string   `json:"provenance"`
	MinimalPairID             *string  `json:"minimal_pair_id"`
	LateBindingExpectedScenes []string `json:"late_binding_expected_scenes"`
	LateBindingContext        *struct {
		EditedPath   string   `json:"edited_path"`
		Imports      []string `json:"imports"`
		Fingerprints []string `json:"fingerprints"`
	} `json:"late_binding_context"`
}

func TestPhase2IntentGoldSetRegression(t *testing.T) {
	root := phase2RepoRoot(t)
	snap := loadPhase2Snapshot(t, root)

	f, err := os.Open(filepath.Join(root, "eval", "gold_v2", "intents", "dataset.jsonl"))
	if err != nil {
		t.Fatalf("open dataset.jsonl: %v", err)
	}
	defer f.Close()

	var rows []intentGoldRow
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var r intentGoldRow
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("unmarshal intent row: %v", err)
		}
		rows = append(rows, r)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan dataset: %v", err)
	}
	if len(rows) < 300 {
		t.Fatalf("expected >=300 gold intent rows, got %d", len(rows))
	}

	profile := RepoProfileV2{} // language-neutral evaluation across all playbooks

	var (
		posN, posHit, posLabelTP, posLabelTotal, posAbstain int
		p1N, p1Hit, p2N, p2Hit                              int
		shortN, shortAbstain, shortFP, lateRecovered        int
		negN, negAbstain, negFP                             int
		shownTotal, shownIrrel                              int
		negFPIDs                                            []string
		shortFPIDs                                          []string
		missedPosIDs                                        []string
		missedLateIDs                                       []string
	)
	mpPos := make(map[string]bool)
	mpNeg := make(map[string]bool)
	mpIDs := make(map[string]bool)

	for _, r := range rows {
		res := MatchIntentsS1(r.Prompt, snap.L1ScenePlaybooks, profile)
		predSet := make(map[string]bool, len(res.Matches))
		for _, m := range res.Matches {
			predSet[m.SceneTag] = true
		}
		expSet := make(map[string]bool, len(r.ExpectedScenes))
		for _, s := range r.ExpectedScenes {
			expSet[s] = true
		}

		overlap := 0
		for s := range expSet {
			if predSet[s] {
				overlap++
			}
		}
		if len(predSet) > 0 {
			shownTotal++
			if overlap == 0 {
				shownIrrel++
			}
		}

		switch r.Stratum {
		case "positive":
			posN++
			posLabelTotal += len(expSet)
			posLabelTP += overlap
			if len(predSet) == 0 {
				posAbstain++
			}
			hit := overlap > 0
			if hit {
				posHit++
			} else {
				missedPosIDs = append(missedPosIDs, fmt.Sprintf("%s(exp=%v,got=%v)", r.ID, r.ExpectedScenes, keysOf(predSet)))
			}
			if r.Provenance == "first_party_author" {
				p1N++
				if hit {
					p1Hit++
				}
			} else {
				p2N++
				if hit {
					p2Hit++
				}
			}
			if r.MinimalPairID != nil && *r.MinimalPairID != "" {
				mpIDs[*r.MinimalPairID] = true
				mpPos[*r.MinimalPairID] = hit
			}
		case "short_or_ambiguous":
			shortN++
			if len(predSet) == 0 {
				shortAbstain++
			} else {
				shortFP++
				shortFPIDs = append(shortFPIDs, fmt.Sprintf("%s(got=%v)", r.ID, keysOf(predSet)))
			}
			if r.LateBindingContext != nil && len(r.LateBindingExpectedScenes) > 0 {
				var touched []string
				if r.LateBindingContext.EditedPath != "" {
					touched = []string{r.LateBindingContext.EditedPath}
				}
				lbMatches := MatchLateBinding("s3_late_binding", snap.L1ScenePlaybooks, touched, r.LateBindingContext.Imports, r.LateBindingContext.Fingerprints, profile)
				lbHit := false
				for _, m := range lbMatches {
					if containsStr(r.LateBindingExpectedScenes, m.SceneTag) {
						lbHit = true
						break
					}
				}
				if lbHit {
					lateRecovered++
				} else {
					var got []string
					for _, m := range lbMatches {
						got = append(got, m.SceneTag)
					}
					missedLateIDs = append(missedLateIDs, fmt.Sprintf("%s(exp=%v,got=%v)", r.ID, r.LateBindingExpectedScenes, got))
				}
			}
		case "negative":
			negN++
			if len(predSet) == 0 {
				negAbstain++
			} else {
				negFP++
				negFPIDs = append(negFPIDs, fmt.Sprintf("%s(got=%v)", r.ID, keysOf(predSet)))
			}
			if r.MinimalPairID != nil && *r.MinimalPairID != "" {
				mpIDs[*r.MinimalPairID] = true
				mpNeg[*r.MinimalPairID] = len(predSet) == 0
			}
		}
	}

	mpPass := 0
	for id := range mpIDs {
		if mpPos[id] && mpNeg[id] {
			mpPass++
		}
	}

	hitRate := float64(posHit) / float64(posN)
	labelRecall := float64(posLabelTP) / float64(posLabelTotal)
	p1Rate := float64(p1Hit) / float64(p1N)
	p2Rate := float64(p2Hit) / float64(p2N)
	lateRate := float64(lateRecovered) / float64(shortN)
	shortAbsRate := float64(shortAbstain) / float64(shortN)
	negFPRate := float64(negFP) / float64(negN)
	shownIrrelRate := float64(shownIrrel) / float64(shownTotal)
	mpRate := float64(mpPass) / float64(len(mpIDs))

	t.Logf("Go MatchIntentsS1 (%s, %d playbooks) over %d gold prompts:", snap.GenerationID, len(snap.L1ScenePlaybooks), len(rows))
	t.Logf("  S1 hit@3:        %d/%d (%.2f%%) [1st-party=%d/%d (%.2f%%), 2nd-party-blind=%d/%d (%.2f%%)]",
		posHit, posN, hitRate*100, p1Hit, p1N, p1Rate*100, p2Hit, p2N, p2Rate*100)
	t.Logf("  S1 label_recall: %d/%d (%.2f%%) | pos_abstain=%d/%d", posLabelTP, posLabelTotal, labelRecall*100, posAbstain, posN)
	t.Logf("  Late-binding:    %d/%d (%.2f%%)", lateRecovered, shortN, lateRate*100)
	t.Logf("  Short abstain:   %d/%d (%.2f%%) | short_fp=%d %v", shortAbstain, shortN, shortAbsRate*100, shortFP, shortFPIDs)
	t.Logf("  Neg FP:          %d/%d (%.2f%%) %v", negFP, negN, negFPRate*100, negFPIDs)
	t.Logf("  Shown irrel:     %d/%d (%.2f%%)", shownIrrel, shownTotal, shownIrrelRate*100)
	t.Logf("  Minimal pairs:   %d/%d (%.2f%%)", mpPass, len(mpIDs), mpRate*100)
	if len(missedPosIDs) > 0 {
		t.Logf("  Missed pos (%d): %v", len(missedPosIDs), missedPosIDs)
	}
	if len(missedLateIDs) > 0 {
		t.Logf("  Missed late (%d): %v", len(missedLateIDs), missedLateIDs)
	}

	if baselinePath := strings.TrimSpace(os.Getenv("YCT_BASELINE_SNAPSHOT")); baselinePath != "" {
		rawBase, bErr := os.ReadFile(baselinePath)
		if bErr != nil {
			t.Fatalf("read YCT_BASELINE_SNAPSHOT: %v", bErr)
		}
		baseSnap, bErr := tokenize.DecodeSnapshotJSON(rawBase)
		if bErr != nil {
			t.Fatalf("decode YCT_BASELINE_SNAPSHOT: %v", bErr)
		}
		var bPosHit, bLabelTP, bLabelTot, bLate, bShortAbs, bNegFP, bShown, bShownIrrel int
		bMPPos := map[string]bool{}
		bMPNeg := map[string]bool{}
		for _, r := range rows {
			res := MatchIntentsS1(r.Prompt, baseSnap.L1ScenePlaybooks, profile)
			ps := map[string]bool{}
			for _, m := range res.Matches {
				ps[m.SceneTag] = true
			}
			es := map[string]bool{}
			for _, s := range r.ExpectedScenes {
				es[s] = true
			}
			ov := 0
			for s := range es {
				if ps[s] {
					ov++
				}
			}
			if len(ps) > 0 {
				bShown++
				if ov == 0 {
					bShownIrrel++
				}
			}
			switch r.Stratum {
			case "positive":
				bLabelTot += len(es)
				bLabelTP += ov
				if ov > 0 {
					bPosHit++
				}
				if r.MinimalPairID != nil && *r.MinimalPairID != "" {
					bMPPos[*r.MinimalPairID] = ov > 0
				}
			case "short_or_ambiguous":
				if len(ps) == 0 {
					bShortAbs++
				}
				if r.LateBindingContext != nil && len(r.LateBindingExpectedScenes) > 0 {
					var touched []string
					if r.LateBindingContext.EditedPath != "" {
						touched = []string{r.LateBindingContext.EditedPath}
					}
					for _, m := range MatchLateBinding("s3_late_binding", baseSnap.L1ScenePlaybooks, touched, r.LateBindingContext.Imports, r.LateBindingContext.Fingerprints, profile) {
						if containsStr(r.LateBindingExpectedScenes, m.SceneTag) {
							bLate++
							break
						}
					}
				}
			case "negative":
				if len(ps) > 0 {
					bNegFP++
				}
				if r.MinimalPairID != nil && *r.MinimalPairID != "" {
					bMPNeg[*r.MinimalPairID] = len(ps) == 0
				}
			}
		}
		bMP := 0
		for id := range mpIDs {
			if bMPPos[id] && bMPNeg[id] {
				bMP++
			}
		}
		t.Logf("Baseline (%s, %d playbooks): hit@3=%d/%d (%.2f%%) label_recall=%d/%d (%.2f%%) late_binding=%d/%d (%.2f%%) short_abstain=%d/%d (%.2f%%) neg_fp=%d/%d (%.2f%%) shown_irrel=%d/%d (%.2f%%) minimal_pairs=%d/%d (%.2f%%)",
			baseSnap.GenerationID, len(baseSnap.L1ScenePlaybooks),
			bPosHit, posN, float64(bPosHit)*100/float64(posN),
			bLabelTP, bLabelTot, float64(bLabelTP)*100/float64(bLabelTot),
			bLate, shortN, float64(bLate)*100/float64(shortN),
			bShortAbs, shortN, float64(bShortAbs)*100/float64(shortN),
			bNegFP, negN, float64(bNegFP)*100/float64(negN),
			bShownIrrel, bShown, float64(bShownIrrel)*100/float64(max(1, bShown)),
			bMP, len(mpIDs), float64(bMP)*100/float64(len(mpIDs)))
	}

	// Regression floors against RFC-001 v1.2.1 & Phase 1b-0 baseline.
	if hitRate < 0.90 {
		t.Errorf("S1 hit@3 regression: %.2f%% < 90.00%%", hitRate*100)
	}
	if labelRecall < 0.88 {
		t.Errorf("S1 label_recall regression: %.2f%% < 88.00%%", labelRecall*100)
	}
	if lateRate < 0.90 {
		t.Errorf("late-binding recovery regression: %.2f%% < 90.00%%", lateRate*100)
	}
	if shortAbsRate < 0.95 {
		t.Errorf("short-prompt abstain regression: %.2f%% < 95.00%%", shortAbsRate*100)
	}
	if negFPRate > 0.05 {
		t.Errorf("negative-stratum FP regression: %.2f%% > 5.00%% (%v)", negFPRate*100, negFPIDs)
	}
	if shownIrrelRate > 0.05 {
		t.Errorf("shown irrelevant ratio regression: %.2f%% > 5.00%%", shownIrrelRate*100)
	}
	if mpRate < 0.90 {
		t.Errorf("minimal-pair joint accuracy regression: %.2f%% < 90.00%%", mpRate*100)
	}
}

func TestPhase2SnapshotEventTokenBudgetBounded(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_SYSTEM", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	repoRoot := phase2RepoRoot(t)
	snapPath := filepath.Join(repoRoot, "catalog", "cards-v2.snapshot.json")

	workRepo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", workRepo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	runGit("init", "--quiet", "--template=", "--initial-branch=main")
	if err := os.WriteFile(filepath.Join(workRepo, "go.mod"), []byte("module example.com/phase2budget\n\ngo 1.24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(workRepo, "db", "migrations"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workRepo, "db", "migrations", "0001_init.sql"), []byte("CREATE TABLE t (id INT);\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "--quiet", "-m", "init")

	stateDir := t.TempDir()
	eng, err := NewEngine(EngineOptions{
		RepoRoot:     workRepo,
		StateRoot:    stateDir,
		SnapshotPath: snapPath,
		StopMode:     "advisory",
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	ctx := context.Background()

	// S0 SessionStart
	s0, err := eng.HandleRawEvent(ctx, eventbus.HostClaude, "", []byte(`{"hook_event_name":"SessionStart","session_id":"phase2-budget-sess"}`))
	if err != nil {
		t.Fatalf("S0: %v", err)
	}
	if s0.InjectedTokens != 0 {
		t.Fatalf("S0 should inject 0 tokens, got %d", s0.InjectedTokens)
	}

	// S1 multi-turn prompts across 12 distinct high-order scenes to test per-turn & window budget caps.
	prompts := []string{
		"我们要给大表执行 ALTER TABLE 零停机 DDL schema migration 加列",
		"在 Go 里使用 sync.Mutex 持锁做 HTTP I/O 会有锁竞争问题吗",
		"帮设计 worker pool 有界并发和 backpressure 背压队列",
		"设计一个带 exponential backoff 和 jitter 的 HTTP 超时重试逻辑",
		"服务需要加 circuit breaker 熔断和 bulkhead 舱壁隔离",
		"怎么配置 rate limit 限流和 load-shedding 过载降级开关",
		"Redis 缓存穿透需要加空值缓存和 cache invalidation",
		"高并发热点 key 用 singleflight 防缓存击穿和缓存雪崩",
		"怎么调整数据库连接池 SetMaxOpenConns 和 SetConnMaxLifetime",
		"容器里跑 Go 服务怎么配 GOMAXPROCS 和 GOMEMLIMIT 防止 OOMKilled",
		"处理金融金额不能用 float64 要用 decimal 定点数和 UTC 存储",
		"排查线上内存泄漏用 pprof heap profiles 做 incident triage",
	}

	maxS1Turn := 0
	totalS1Injected := 0
	suppressedTurns := 0
	for idx, p := range prompts {
		payload, _ := json.Marshal(map[string]any{
			"hook_event_name": "UserPromptSubmit",
			"session_id":      "phase2-budget-sess",
			"prompt":          p,
		})
		res, err := eng.HandleRawEvent(ctx, eventbus.HostClaude, "", payload)
		if err != nil {
			t.Fatalf("S1 turn %d: %v", idx+1, err)
		}
		if res.InjectedTokens > tokenize.DefaultBudgetS1 {
			t.Fatalf("S1 turn %d exceeded per-event budget %d: got %d", idx+1, tokenize.DefaultBudgetS1, res.InjectedTokens)
		}
		if res.InjectedTokens > maxS1Turn {
			maxS1Turn = res.InjectedTokens
		}
		totalS1Injected += res.InjectedTokens
		if res.BudgetSuppressed {
			suppressedTurns++
		}
	}
	if maxS1Turn == 0 {
		t.Fatalf("expected non-zero S1 injections across 12 domain prompts")
	}
	if suppressedTurns == 0 {
		t.Fatalf("expected sliding window budget cap (1200 + 3x300 novelty reserve) to engage across 12 scenes, got 0 suppressed turns (total=%d)", totalS1Injected)
	}

	// Verify repeat prompt in same session is suppressed by cooldown (0 tokens injected).
	repeatPayload, _ := json.Marshal(map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"session_id":      "phase2-budget-sess",
		"prompt":          prompts[0],
	})
	repRes, err := eng.HandleRawEvent(ctx, eventbus.HostClaude, "", repeatPayload)
	if err != nil {
		t.Fatalf("S1 repeat: %v", err)
	}
	if repRes.InjectedTokens != 0 {
		t.Fatalf("expected cooldown suppression on repeat scene, got %d tokens", repRes.InjectedTokens)
	}

	// S2: NEG-09 — committed SQL migration MUST hard_block, uncommitted new SQL migration MUST allow.
	s2Committed, err := eng.HandleRawEvent(ctx, eventbus.HostClaude, "", []byte(`{"hook_event_name":"PreToolUse","session_id":"phase2-budget-sess","tool_name":"Edit","tool_input":{"file_path":"db/migrations/0001_init.sql"}}`))
	if err != nil {
		t.Fatalf("S2 committed migration: %v", err)
	}
	if s2Committed.HostOutput.Decision != "deny" {
		t.Fatalf("expected S2 deny on committed historical migration, got %q", s2Committed.HostOutput.Decision)
	}
	s2NewMig, err := eng.HandleRawEvent(ctx, eventbus.HostClaude, "", []byte(`{"hook_event_name":"PreToolUse","session_id":"phase2-budget-sess","tool_name":"Write","tool_input":{"file_path":"db/migrations/0002_add_col.sql"}}`))
	if err != nil {
		t.Fatalf("S2 new migration: %v", err)
	}
	if s2NewMig.HostOutput.Decision != "allow" {
		t.Fatalf("expected S2 allow on new uncommitted migration (NEG-09), got %q (%s)", s2NewMig.HostOutput.Decision, s2NewMig.HostOutput.Reason)
	}
	if s2NewMig.InjectedTokens > tokenize.DefaultBudgetS2 {
		t.Fatalf("S2 exceeded budget %d: got %d", tokenize.DefaultBudgetS2, s2NewMig.InjectedTokens)
	}

	// S3: write Go file introducing missing_deadline_propagation & unbounded payload -> bounded <= DefaultBudgetS3.
	goSrc := `package phase2budget

import (
	"io"
	"net/http"
)

func fetchAll(u string) ([]byte, error) {
	resp, err := http.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}
`
	if err := os.WriteFile(filepath.Join(workRepo, "client.go"), []byte(goSrc), 0600); err != nil {
		t.Fatal(err)
	}
	s3Res, err := eng.HandleRawEvent(ctx, eventbus.HostClaude, "", []byte(`{"hook_event_name":"PostToolUse","session_id":"phase2-budget-sess","tool_name":"Write","tool_input":{"file_path":"client.go"}}`))
	if err != nil {
		t.Fatalf("S3: %v", err)
	}
	if s3Res.InjectedTokens == 0 {
		t.Fatalf("expected S3 deterministic injection on client.go")
	}
	if s3Res.InjectedTokens > tokenize.DefaultBudgetS3 {
		t.Fatalf("S3 exceeded budget %d: got %d", tokenize.DefaultBudgetS3, s3Res.InjectedTokens)
	}

	// S4: deterministic error failure -> bounded <= DefaultBudgetS4, S4L2Status == not_enabled.
	s4Res, err := eng.HandleRawEvent(ctx, eventbus.HostClaude, "", []byte(`{"hook_event_name":"PostToolUseFailure","session_id":"phase2-budget-sess","tool_name":"Bash","error":"context deadline exceeded while calling upstream http client"}`))
	if err != nil {
		t.Fatalf("S4: %v", err)
	}
	if s4Res.S4L2Status != "not_enabled" {
		t.Fatalf("expected S4L2Status=not_enabled, got %q", s4Res.S4L2Status)
	}
	if s4Res.InjectedTokens > tokenize.DefaultBudgetS4 {
		t.Fatalf("S4 exceeded budget %d: got %d", tokenize.DefaultBudgetS4, s4Res.InjectedTokens)
	}

	// S5 Stop in default advisory mode -> non-blocking allow with bounded advisory.
	s5Res, err := eng.HandleRawEvent(ctx, eventbus.HostClaude, "", []byte(`{"hook_event_name":"Stop","session_id":"phase2-budget-sess"}`))
	if err != nil {
		t.Fatalf("S5: %v", err)
	}
	if s5Res.HostOutput.Decision != "allow" {
		t.Fatalf("expected S5 advisory allow, got %q", s5Res.HostOutput.Decision)
	}

	// Verify AGY PreInvocation(invocationNum=1) fast path never loads snapshot.
	freshEng, err := NewEngine(EngineOptions{
		RepoRoot:     workRepo,
		StateRoot:    stateDir,
		SnapshotPath: snapPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	agyFast, err := freshEng.HandleRawEvent(ctx, eventbus.HostAGY, "", []byte(`{"hookEventName":"PreInvocation","conversationId":"agy-fast-check","invocationNum":1}`))
	if err != nil {
		t.Fatalf("AGY fast path: %v", err)
	}
	if !agyFast.FastPathUsed || agyFast.SnapshotLoaded {
		t.Fatalf("AGY PreInvocation(1) violated fast-path invariant: FastPathUsed=%v SnapshotLoaded=%v", agyFast.FastPathUsed, agyFast.SnapshotLoaded)
	}

	t.Logf("Budget test OK: max_S1=%d(<=%d) total_S1_12turns=%d suppressed=%d S2=%d(<=%d) S3=%d(<=%d) S4=%d(<=%d) S5_decision=%s",
		maxS1Turn, tokenize.DefaultBudgetS1, totalS1Injected, suppressedTurns,
		s2NewMig.InjectedTokens, tokenize.DefaultBudgetS2,
		s3Res.InjectedTokens, tokenize.DefaultBudgetS3,
		s4Res.InjectedTokens, tokenize.DefaultBudgetS4,
		s5Res.HostOutput.Decision)

	// Use the real migration card again after committing a branch-only draft.
	const draft = "db/migrations/0002_add_col.sql"
	runGit("switch", "--quiet", "-c", "feature/migration-draft")
	if err := os.WriteFile(filepath.Join(workRepo, draft), []byte("ALTER TABLE t ADD COLUMN n INT;\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "--", draft)
	runGit("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "--quiet", "-m", "Draft migration")
	for _, tc := range []struct{ path, want string }{
		{"db/migrations/0001_init.sql", "deny"},
		{draft, "allow"},
	} {
		payload, err := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse",
			"session_id":      "phase2-migration-draft",
			"tool_name":       "Edit",
			"tool_input":      map[string]string{"file_path": tc.path},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := eng.HandleRawEvent(ctx, eventbus.HostClaude, "", payload)
		if err != nil {
			t.Fatalf("S2 %s: %v", tc.path, err)
		}
		if res.HostOutput.Decision != tc.want {
			t.Errorf("S2 %s: want %s, got %q (%s)", tc.path, tc.want, res.HostOutput.Decision, res.HostOutput.Reason)
		}
	}
}

func keysOf(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
