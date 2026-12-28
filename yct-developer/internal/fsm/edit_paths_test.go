package fsm

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

func TestS2S3PairParentTraversalEdit(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, tc := range []struct {
		name, host, version string
		duplicate           bool
	}{
		{name: SessionExpand, host: eventbus.HostClaude, version: SessionExpand},
		{name: SessionV3, host: eventbus.HostClaude, version: SessionV3},
		{name: "codex_response_legacy", host: eventbus.HostCodex, version: SessionExpand},
		{name: "codex_response_v3", host: eventbus.HostCodex, version: SessionV3},
		{name: "codex_duplicate_v3", host: eventbus.HostCodex, version: SessionV3, duplicate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			version := tc.version
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "src", "nested"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("src/nested", filepath.Join(root, "linked_nested")); err != nil {
				t.Fatal(err)
			}
			const (
				target = "src/client.go"
				decoy  = "client.go"
				raw    = "linked_nested/../client.go"
				before = "package client\n\nfunc Value() int { return 1 }\n"
				callID = "same-native-edit"
			)
			for name, content := range map[string]string{
				target: before,
				decoy:  "package decoy\n\nfunc Value() int { return 9 }\n",
			} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			engine, err := NewEngine(EngineOptions{
				RepoRoot: root, StateRoot: t.TempDir(), SessionVersion: version,
				SnapshotPath: filepath.Join(phase2RepoRoot(t), "catalog", "cards-v2.snapshot.json"),
			})
			if err != nil {
				t.Fatal(err)
			}
			run := func(event string) ProcessResult {
				t.Helper()
				input := map[string]any{
					"hook_event_name": event, "session_id": "s2-s3-path-pair", "tool_use_id": callID, "tool_name": "Edit",
					"tool_input": map[string]string{"file_path": raw, "old_string": "return 1", "new_string": "return 2"},
				}
				if tc.host == eventbus.HostCodex {
					input["tool_name"] = "apply_patch"
					if event == "PreToolUse" {
						input["tool_input"] = map[string]string{"command": "*** Begin Patch\n*** Update File: " + raw + "\n@@\n-func Value() int { return 1 }\n+func Value() int { return 2 }\n*** End Patch\n"}
					} else {
						input["tool_input"] = map[string]string{}
						response := "Exit code: 0\nM " + raw + "\n"
						if tc.duplicate {
							response += "M ./" + target + "\n"
						}
						input["tool_response"] = response
					}
				}
				payload, err := json.Marshal(input)
				if err != nil {
					t.Fatal(err)
				}
				res, err := engine.HandleRawEvent(context.Background(), tc.host, "", payload)
				if err != nil {
					t.Fatalf("%s: %v", event, err)
				}
				wantWire := []string{decoy}
				if event == "PostToolUse" && tc.duplicate {
					wantWire = append(wantWire, target)
				}
				if !slices.Equal(res.Envelope.TouchedFiles, wantWire) {
					t.Fatalf("%s changed the wire paths: got %v want %v", event, res.Envelope.TouchedFiles, wantWire)
				}
				return res
			}
			pre := run("PreToolUse")
			if pre.HostOutput.Decision != "allow" {
				t.Fatalf("ordinary edit blocked: %s", pre.HostOutput.Reason)
			}
			load := func() SessionStateV2 {
				t.Helper()
				st, exists, err := engine.store.LoadReadOnly(pre.Envelope.Host, pre.Envelope.ContextID, engine.RepoHash())
				if err != nil || !exists {
					t.Fatalf("missing edit session: exists=%t err=%v", exists, err)
				}
				return st
			}
			var legacyRecord string
			if version == SessionExpand {
				st := load()
				dir := evidenceCoordinator{engine: engine}.preEditDir(&st)
				legacyRecord = filepath.Join(dir, BlobSHA256([]byte(target))+".json")
				data, err := os.ReadFile(legacyRecord)
				if err != nil {
					t.Fatal(err)
				}
				var record preEditObservation
				if err := json.Unmarshal(data, &record); err != nil || record.ToolCallID != callID || record.Observation.BlobSHA256 != BlobSHA256([]byte(before)) {
					t.Fatalf("pre-edit observation did not bind the target: %+v, %v", record, err)
				}
				if _, err := os.Stat(filepath.Join(dir, BlobSHA256([]byte(decoy))+".json")); !os.IsNotExist(err) {
					t.Fatalf("observed the decoy before editing: %v", err)
				}
			}
			after := []byte(strings.Replace(before, "return 1", "return 2", 1))
			// Preserve the original traversal just as the tool does.
			if err := os.WriteFile(root+string(filepath.Separator)+raw, after, 0600); err != nil {
				t.Fatal(err)
			}
			post := run("PostToolUse")
			st := load()
			if got := st.FileFingerprints[target].BlobSHA256; len(st.FileFingerprints) != 1 || got != BlobSHA256(after) {
				t.Fatalf("S3 observed the wrong file or bytes: %+v", st.FileFingerprints)
			}
			if version == SessionV3 && post.validatedV3Edit != !tc.duplicate {
				t.Fatalf("exact pre/post validation=%t with duplicate targets=%t", post.validatedV3Edit, tc.duplicate)
			}
			if legacyRecord != "" {
				if _, err := os.Stat(legacyRecord); !os.IsNotExist(err) {
					t.Fatalf("S3 did not consume the same call's pre-edit observation: %v", err)
				}
			}
		})
	}
}

func TestS2NonMigrationContractsMatchAddressedEntry(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"tmp", "contracts"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "draft.txt"), []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../draft.txt", filepath.Join(root, "contracts", "new.json")); err != nil {
		t.Fatal(err)
	}
	const cardID = "card.test.json_contract"
	snap := tokenize.SnapshotV2{
		SchemaVersion: "2", GenerationID: "s2-contract-fixture",
		L1Cards: []tokenize.CardV2{{
			CardID: cardID, Title: "Protect JSON contracts", Status: "active", SeverityHint: "block",
			Activation: &tokenize.ReactiveActivationV2{TriggerSpecs: []tokenize.TriggerSpecV2{{
				Kind: "contract_path", ResponseMode: "hard_block", PathGlobs: []string{"contracts/*.json"}, PolicyRuleRef: "contracts",
			}}},
		}},
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(t.TempDir(), "snapshot.json")
	if err := os.WriteFile(snapshot, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "scratch", "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("scratch", filepath.Join(root, "contracts_alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../draft.txt", filepath.Join(root, "scratch", "new.json")); err != nil {
		t.Fatal(err)
	}
	snap.L1Cards[0].Activation.TriggerSpecs[0].PathGlobs = []string{"contracts/*.json", "contracts_alias/*.json"}
	rawUpdated, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snapshot, rawUpdated, 0600); err != nil {
		t.Fatal(err)
	}
	eng2, err := NewEngine(EngineOptions{RepoRoot: root, StateRoot: t.TempDir(), SnapshotPath: snapshot})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, want string }{
		{"contracts/new.json", "deny"},
		{"tmp/../contracts/new.json", "deny"},
		{"contracts_alias/nested/../new.json", "deny"},
		{"tmp/../contracts_alias/nested/../new.json", "deny"},
		{root + "/tmp/../contracts/new.json", "deny"},
		{"draft.txt", "allow"},
	} {
		res, err := eng2.ProcessEnvelope(context.Background(), eventbus.EnvelopeV2{
			Host: eventbus.HostClaude, SessionID: "s2-json-contract", ContextID: "s2-json-contract",
			CWD: root, RawEvent: "PreToolUse", FSMTrigger: eventbus.StateS2ContractTouched, TouchedFiles: []string{tc.path},
		})
		if err != nil || res.HostOutput.Decision != tc.want || (tc.want == "deny" &&
			!strings.Contains(res.HostOutput.Reason, "S2 hard_block ["+cardID+"]")) {
			t.Errorf("%q: want %s, got %s (%s), err=%v", tc.path, tc.want, res.HostOutput.Decision, res.HostOutput.Reason, err)
		}
	}
}

func TestS2HardBlockReentrySymlinkAndContendedSessionLock(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "repo")
	if err := os.MkdirAll(filepath.Join(root, "migrations", "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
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
	const hist = "migrations/V0001_init.sql"
	if err := os.WriteFile(filepath.Join(root, hist), []byte("CREATE TABLE t (id int);\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "--", hist)
	git("commit", "--quiet", "-m", "Publish migration")
	git("switch", "--quiet", "-c", "feature/reentry")
	if err := os.Symlink("../repo/"+hist, filepath.Join(root, "reentry_alias.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("migrations", filepath.Join(root, "mig_dir_link")); err != nil {
		t.Fatal(err)
	}

	stateRoot := t.TempDir()
	eng, err := NewEngine(EngineOptions{
		RepoRoot:       root,
		StateRoot:      stateRoot,
		SessionVersion: SessionExpand,
		SnapshotPath:   filepath.Join(phase2RepoRoot(t), "catalog", "cards-v2.snapshot.json"),
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, target := range []string{"reentry_alias.txt", "mig_dir_link/nested/../V0001_init.sql"} {
		res, err := eng.ProcessEnvelope(context.Background(), eventbus.EnvelopeV2{
			Host: eventbus.HostClaude, SessionID: "s2-hard-edge", ContextID: "s2-hard-edge",
			CWD: root, RawEvent: "PreToolUse", FSMTrigger: eventbus.StateS2ContractTouched, TouchedFiles: []string{target},
		})
		if err != nil || res.HostOutput.Decision != "deny" ||
			!strings.Contains(res.HostOutput.Reason, "S2 hard_block [card.storage.zero_downtime_ddl_migration]") {
			t.Fatalf("%q: want S2 hard_block deny, got %q (%s), err=%v", target, res.HostOutput.Decision, res.HostOutput.Reason, err)
		}
	}

	// Lock contention on legacy sessions must never allow an S2 hard-blocked edit.
	if err := os.MkdirAll(eng.store.SessionsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	lockPath := eng.store.LockFilePath(eventbus.HostAGY, "s2-locked-sess", eng.RepoHash())
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lockFile.Close()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)

	res, err := eng.ProcessEnvelope(context.Background(), eventbus.EnvelopeV2{
		Host: eventbus.HostAGY, SessionID: "s2-locked-sess", ContextID: "s2-locked-sess",
		CWD: root, RawEvent: "PreToolUse", FSMTrigger: eventbus.StateS2ContractTouched, TouchedFiles: []string{hist},
	})
	if err != nil {
		t.Fatalf("contended S2 hard block returned error: %v", err)
	}
	if res.LockTimedOut || res.HostOutput.Decision != "deny" ||
		!strings.Contains(res.HostOutput.Reason, "S2 hard_block [card.storage.zero_downtime_ddl_migration]") {
		t.Fatalf("locked S2 hard block bypassed: timedOut=%t decision=%q reason=%q", res.LockTimedOut, res.HostOutput.Decision, res.HostOutput.Reason)
	}
}

func TestS2NativePatchContentIsNotAPath(t *testing.T) {
	root := t.TempDir()
	eng, err := NewEngine(EngineOptions{RepoRoot: root, StateRoot: t.TempDir(), SnapshotPath: phase2SnapshotPath(t)})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ target, want string }{{"note.txt", "allow"}, {"../notes", "deny"}} {
		patch := "*** Begin Patch\n*** Add File: " + tc.target + "\n+++ ../notes\n*** End Patch\n"
		payload, err := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse", "session_id": "s2-native-patch", "tool_name": "apply_patch",
			"tool_input": map[string]string{"command": patch},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := eng.HandleRawEvent(context.Background(), eventbus.HostCodex, "", payload)
		if err != nil || res.HostOutput.Decision != tc.want || !slices.Equal(res.Envelope.RawTouchedFiles, []string{tc.target}) {
			t.Errorf("native target %q: want %s, got %s, paths=%v, err=%v", tc.target, tc.want, res.HostOutput.Decision, res.Envelope.RawTouchedFiles, err)
		}
	}
}

func TestS3DuplicatePathsCountAsOneCleanObservation(t *testing.T) {
	root := t.TempDir()
	eng, err := NewEngine(EngineOptions{RepoRoot: root, StateRoot: t.TempDir(), SnapshotPath: phase2SnapshotPath(t), SessionVersion: SessionExpand})
	if err != nil {
		t.Fatal(err)
	}
	const (
		file    = "client.go"
		session = "s3-one-clean-observation"
		cardID  = "card.performance.decimal_money_and_utc_clock"
		danger  = "func charge(amount float64) float64 {return amount * 1.01}"
	)
	write := func(src string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, file), []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
	}
	post := func(id, patch string) SessionStateV2 {
		t.Helper()
		payload, err := json.Marshal(map[string]any{
			"hook_event_name": "PostToolUse", "session_id": session, "tool_use_id": id, "tool_name": "apply_patch",
			"tool_input": map[string]string{"command": "*** Begin Patch\n" + patch + "*** End Patch\n"},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := eng.HandleRawEvent(context.Background(), eventbus.HostCodex, "", payload)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		wantWire := []string{file}
		switch id {
		case "clean-once":
			wantWire = append(wantWire, "alias.go")
		case "case-introduce":
			wantWire = []string{"Client.go"}
		case "case-clean-once":
			wantWire = []string{file, "Client.go"}
		}
		if !slices.Equal(res.Envelope.TouchedFiles, wantWire) {
			t.Fatalf("unexpected wire files for %s: got %v want %v", id, res.Envelope.TouchedFiles, wantWire)
		}
		st, exists, err := eng.store.LoadReadOnly(eventbus.HostCodex, session, eng.RepoHash())
		if err != nil || !exists {
			t.Fatalf("%s: session missing: exists=%t err=%v", id, exists, err)
		}
		return st
	}
	assertOpen := func(st SessionStateV2, want bool) {
		t.Helper()
		found, open := false, false
		for _, inst := range st.RuleInstances {
			if inst.EntityID == cardID {
				found = true
				open = open || inst.ObligationStatus == "open_required"
			}
		}
		if !found || open != want {
			t.Fatalf("wanted open=%t for %s; instances=%+v", want, cardID, st.RuleInstances)
		}
	}

	write("package client\n" + danger + "\n")
	assertOpen(post("introduce", "*** Update File: client.go\n@@\n+"+danger+"\n"), true)
	if err := os.Symlink(file, filepath.Join(root, "alias.go")); err != nil {
		t.Fatal(err)
	}
	write("package client\n")
	st := post("clean-once", "*** Update File: client.go\n@@\n-"+danger+"\n*** Update File: ./client.go\n*** Update File: alias.go\n")
	assertOpen(st, true)
	if sites := st.FileFingerprints[file].Sites; len(st.FileFingerprints) != 1 || len(sites) != 1 || sites[0].CleanAbsentCount != 1 {
		t.Fatalf("a single event did not produce exactly one clean observation: %+v", st.FileFingerprints)
	}
	st = post("clean-again", "*** Update File: client.go\n")
	assertOpen(st, false)
	if sites := st.FileFingerprints[file].Sites; len(sites) != 0 {
		t.Fatalf("a second clean event did not remove the site: %+v", sites)
	}

	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		write("package client\n" + danger + "\n")
		assertOpen(post("case-introduce", "*** Update File: Client.go\n@@\n+"+danger+"\n"), true)
		write("package client\n")
		st = post("case-clean-once", "*** Update File: client.go\n*** Update File: Client.go\n")
		if len(st.FileFingerprints) != 1 || len(st.FileFingerprints[file].Sites) != 1 || st.FileFingerprints[file].Sites[0].CleanAbsentCount != 1 {
			t.Fatalf("case variants counted as separate observations: %+v", st.FileFingerprints)
		}
	}
}
