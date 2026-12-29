package diff

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func phase1b0RepoRoot(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to resolve test file path")
	}
	// .../yct-developer/internal/stages/phase1b0_freeze_gate_test.go -> repo root (3 levels up from yct-developer/)
	root := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "eval")); err != nil {
		t.Fatalf("resolved repo root %s does not contain eval/: %v", root, err)
	}
	return root
}

func copyTreeForNegativeTest(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.Walk(src, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatalf("copyTreeForNegativeTest(%s -> %s): %v", src, dst, err)
	}
}

func TestPhase1b2BlockedUntilSpikeReportsFrozen(t *testing.T) {
	repoRoot := phase1b0RepoRoot(t)

	// Positive gate: real worktree must have all 5 frozen spike reports S-1..S-5.
	if err := ValidateSpikeReportsFrozen(repoRoot); err != nil {
		t.Fatalf("expected current worktree spike reports S-1..S-5 to pass freeze gate, got: %v", err)
	}

	// Negative 1: removing any single spike report S-1..S-5 MUST fail the gate.
	for _, spec := range spikeFreezeSpecs {
		t.Run("missing_"+spec.id, func(t *testing.T) {
			tmp := t.TempDir()
			copyTreeForNegativeTest(t, filepath.Join(repoRoot, "eval", "spikes"), filepath.Join(tmp, "eval", "spikes"))
			if err := os.Remove(filepath.Join(tmp, "eval", "spikes", spec.filename)); err != nil {
				t.Fatal(err)
			}
			if err := ValidateSpikeReportsFrozen(tmp); err == nil {
				t.Fatalf("expected freeze gate error when %s is missing", spec.filename)
			}
		})
	}

	// Negative 2: unfreezing status (FROZEN -> DRAFT) MUST fail the gate.
	t.Run("unfrozen_status_draft", func(t *testing.T) {
		tmp := t.TempDir()
		copyTreeForNegativeTest(t, filepath.Join(repoRoot, "eval", "spikes"), filepath.Join(tmp, "eval", "spikes"))
		p := filepath.Join(tmp, "eval", "spikes", "S-2.md")
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		mutated := strings.ReplaceAll(string(raw), "`FROZEN`", "`DRAFT`")
		if err := os.WriteFile(p, []byte(mutated), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ValidateSpikeReportsFrozen(tmp); err == nil {
			t.Fatal("expected freeze gate error when S-2.md status is DRAFT")
		}
	})

	// Negative 3: empty/stub spike report MUST fail the gate.
	t.Run("stub_report_rejected", func(t *testing.T) {
		tmp := t.TempDir()
		copyTreeForNegativeTest(t, filepath.Join(repoRoot, "eval", "spikes"), filepath.Join(tmp, "eval", "spikes"))
		p := filepath.Join(tmp, "eval", "spikes", "S-5.md")
		if err := os.WriteFile(p, []byte("# S-5\n| **Spike ID** | `S-5` |\n| **状态（Status）** | `FROZEN` |\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ValidateSpikeReportsFrozen(tmp); err == nil {
			t.Fatal("expected freeze gate error on stub S-5.md")
		}
	})
}

func TestIntentGoldFrozenBeforePlaybooks(t *testing.T) {
	repoRoot := phase1b0RepoRoot(t)

	// Positive gate: real worktree intents gold must pass all frozen invariants.
	if err := ValidateIntentGoldFrozen(repoRoot); err != nil {
		t.Fatalf("expected current worktree intent gold to pass freeze gate, got: %v", err)
	}

	cloneIntents := func(t *testing.T) string {
		t.Helper()
		tmp := t.TempDir()
		copyTreeForNegativeTest(t, filepath.Join(repoRoot, "eval", "gold_v2", "intents"), filepath.Join(tmp, "eval", "gold_v2", "intents"))
		return tmp
	}

	// Negative 1: tampered dataset (SHA-256 mismatch) MUST fail.
	t.Run("tampered_sha256_rejected", func(t *testing.T) {
		tmp := cloneIntents(t)
		p := filepath.Join(tmp, "eval", "gold_v2", "intents", "dataset.jsonl")
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, append(raw, '\n', ' '), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ValidateIntentGoldFrozen(tmp); err == nil {
			t.Fatal("expected error when dataset.jsonl SHA-256 is tampered")
		}
	})

	// Negative 2: insufficient entry count (<300) with re-signed manifest MUST still fail.
	t.Run("under_300_entries_rejected", func(t *testing.T) {
		tmp := cloneIntents(t)
		p := filepath.Join(tmp, "eval", "gold_v2", "intents", "dataset.jsonl")
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		trimmed := []byte(strings.Join(lines[:250], "\n") + "\n")
		if err := os.WriteFile(p, trimmed, 0o644); err != nil {
			t.Fatal(err)
		}
		resignIntentManifest(t, tmp, trimmed)
		if err := ValidateIntentGoldFrozen(tmp); err == nil {
			t.Fatal("expected error when dataset has <300 entries")
		}
	})

	// Negative 3: scene coverage gap (replacing one scene tag with another so one scene drops below 4) MUST fail.
	t.Run("scene_coverage_gap_rejected", func(t *testing.T) {
		tmp := cloneIntents(t)
		p := filepath.Join(tmp, "eval", "gold_v2", "intents", "dataset.jsonl")
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		mutated := []byte(strings.ReplaceAll(string(raw), `"deploy.config_and_feature_flags"`, `"deploy.container_and_runtime_limits"`))
		if err := os.WriteFile(p, mutated, 0o644); err != nil {
			t.Fatal(err)
		}
		resignIntentManifest(t, tmp, mutated)
		if err := ValidateIntentGoldFrozen(tmp); err == nil {
			t.Fatal("expected error when a canonical scene has <4 positive entries")
		}
	})

	// Negative 4: second-party provenance ratio <50% MUST fail.
	t.Run("low_second_party_provenance_rejected", func(t *testing.T) {
		tmp := cloneIntents(t)
		p := filepath.Join(tmp, "eval", "gold_v2", "intents", "dataset.jsonl")
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		mutated := []byte(strings.ReplaceAll(string(raw), `"second_party_independent_blind"`, `"first_party_author"`))
		if err := os.WriteFile(p, mutated, 0o644); err != nil {
			t.Fatal(err)
		}
		resignIntentManifest(t, tmp, mutated)
		if err := ValidateIntentGoldFrozen(tmp); err == nil {
			t.Fatal("expected error when second-party provenance ratio falls below 50%")
		}
	})

	// Negative 5: frozen_before_playbooks=false MUST fail.
	t.Run("unfrozen_manifest_flag_rejected", func(t *testing.T) {
		tmp := cloneIntents(t)
		mp := filepath.Join(tmp, "eval", "gold_v2", "intents", "manifest.json")
		raw, err := os.ReadFile(mp)
		if err != nil {
			t.Fatal(err)
		}
		mutated := strings.Replace(string(raw), `"frozen_before_playbooks": true`, `"frozen_before_playbooks": false`, 1)
		if err := os.WriteFile(mp, []byte(mutated), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ValidateIntentGoldFrozen(tmp); err == nil {
			t.Fatal("expected error when frozen_before_playbooks=false")
		}
	})
}

func resignIntentManifest(t *testing.T, repoRoot string, datasetBytes []byte) {
	t.Helper()
	mp := filepath.Join(repoRoot, "eval", "gold_v2", "intents", "manifest.json")
	raw, err := os.ReadFile(mp)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	obj["dataset_sha256"] = sha256Hex(datasetBytes)
	out, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mp, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestGoldFrozenBeforeCards(t *testing.T) {
	repoRoot := phase1b0RepoRoot(t)

	// Positive gate: real worktree Track B Gold must pass all integrity & provenance checks.
	if err := ValidateTrackBGoldFrozen(repoRoot); err != nil {
		t.Fatalf("expected current worktree Track B gold to pass freeze gate, got: %v", err)
	}

	cloneTrackB := func(t *testing.T) string {
		t.Helper()
		tmp := t.TempDir()
		copyTreeForNegativeTest(t, filepath.Join(repoRoot, "eval", "gold_v2", "neg"), filepath.Join(tmp, "eval", "gold_v2", "neg"))
		copyTreeForNegativeTest(t, filepath.Join(repoRoot, "eval", "gold_v2", "track_b"), filepath.Join(tmp, "eval", "gold_v2", "track_b"))
		return tmp
	}

	// Negative 1: tampered pos_cases.json digest MUST fail.
	t.Run("tampered_pos_digest_rejected", func(t *testing.T) {
		tmp := cloneTrackB(t)
		p := filepath.Join(tmp, "eval", "gold_v2", "track_b", "pos_cases.json")
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, append(raw, ' '), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ValidateTrackBGoldFrozen(tmp); err == nil {
			t.Fatal("expected error when pos_cases.json digest is tampered")
		}
	})

	// Negative 2: missing POS-12 or NEG-09 (even with re-signed manifest) MUST fail.
	t.Run("missing_neg09_rejected", func(t *testing.T) {
		tmp := cloneTrackB(t)
		p := filepath.Join(tmp, "eval", "gold_v2", "track_b", "neg_cases.json")
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		cases := doc["cases"].([]any)
		doc["cases"] = cases[:len(cases)-1]
		newNeg, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, newNeg, 0o644); err != nil {
			t.Fatal(err)
		}
		resignTrackBManifest(t, tmp, nil, newNeg)
		if err := ValidateTrackBGoldFrozen(tmp); err == nil {
			t.Fatal("expected error when NEG-09 is dropped from track_b neg_cases.json")
		}
	})

	// Negative 3: second-party blind ratio <50% MUST fail.
	t.Run("low_blind_provenance_rejected", func(t *testing.T) {
		tmp := cloneTrackB(t)
		posP := filepath.Join(tmp, "eval", "gold_v2", "track_b", "pos_cases.json")
		negP := filepath.Join(tmp, "eval", "gold_v2", "track_b", "neg_cases.json")
		pRaw, err := os.ReadFile(posP)
		if err != nil {
			t.Fatal(err)
		}
		nRaw, err := os.ReadFile(negP)
		if err != nil {
			t.Fatal(err)
		}
		pMut := []byte(strings.ReplaceAll(string(pRaw), `"second_party_independent_blind"`, `"first_party_author"`))
		nMut := []byte(strings.ReplaceAll(string(nRaw), `"second_party_independent_blind"`, `"first_party_author"`))
		if err := os.WriteFile(posP, pMut, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(negP, nMut, 0o644); err != nil {
			t.Fatal(err)
		}
		resignTrackBManifest(t, tmp, pMut, nMut)
		if err := ValidateTrackBGoldFrozen(tmp); err == nil {
			t.Fatal("expected error when Track B blind provenance ratio falls below 50%")
		}
	})

	// Negative 4: frozen_before_cards=false MUST fail.
	t.Run("unfrozen_cards_flag_rejected", func(t *testing.T) {
		tmp := cloneTrackB(t)
		mp := filepath.Join(tmp, "eval", "gold_v2", "track_b", "manifest.json")
		raw, err := os.ReadFile(mp)
		if err != nil {
			t.Fatal(err)
		}
		mutated := strings.Replace(string(raw), `"frozen_before_cards": true`, `"frozen_before_cards": false`, 1)
		if err := os.WriteFile(mp, []byte(mutated), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ValidateTrackBGoldFrozen(tmp); err == nil {
			t.Fatal("expected error when frozen_before_cards=false")
		}
	})
}

func resignTrackBManifest(t *testing.T, repoRoot string, posBytes, negBytes []byte) {
	t.Helper()
	mp := filepath.Join(repoRoot, "eval", "gold_v2", "track_b", "manifest.json")
	raw, err := os.ReadFile(mp)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	files := obj["files"].(map[string]any)
	if posBytes != nil {
		files["pos_cases"].(map[string]any)["sha256"] = sha256Hex(posBytes)
	}
	if negBytes != nil {
		files["neg_cases"].(map[string]any)["sha256"] = sha256Hex(negBytes)
	}
	out, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mp, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
