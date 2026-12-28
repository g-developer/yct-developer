package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/deepaudit"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/fsm"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

func TestCrosslangCLIEntryAndClosure(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	marshal := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	run := func(stdin []byte, want int, args ...string) []byte {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Stdin = bytes.NewReader(stdin)
		var out, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			if e, ok := err.(*exec.ExitError); ok {
				code = e.ExitCode()
			} else {
				t.Fatal(err)
			}
		}
		if code != want {
			t.Fatalf("%v: exit=%d want=%d stdout=%s stderr=%s", args, code, want, out.Bytes(), stderr.Bytes())
		}
		t.Logf("%s: exit=%d", strings.Join(args[:1], " "), code)
		return out.Bytes()
	}
	cards := []tokenize.CardV2{
		{CardID: "card.generic.runtime", Title: "Runtime boundary review", Status: "active", Stack: "lang_agnostic", CrossLangSignals: []string{crosslang.SigLinuxContainerCgroupOOM}},
		{CardID: "card.inactive", Status: "retired", Stack: "lang_agnostic", CrossLangSignals: []string{crosslang.SigLinuxContainerCgroupOOM}},
	}
	snap := tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "test-entry", L1Cards: cards}
	root := t.TempDir()
	snapshot := filepath.Join(t.TempDir(), "cards.json")
	write(snapshot, marshal(snap))
	bad := []byte("FROM alpine:latest\nUSER app\nHEALTHCHECK CMD true\n")
	good := []byte("FROM alpine:3.20\nUSER app\nHEALTHCHECK CMD true\n")
	write(filepath.Join(root, "Dockerfile"), bad)
	auditArgs := []string{"deep-audit", "--root", root, "--snapshot", snapshot, "--no-external", "--json"}
	audit := func(want int, extra ...string) deepaudit.DeepAuditReport {
		t.Helper()
		args := append(append([]string{}, auditArgs...), extra...)
		raw := run(nil, want, args...)
		var rep deepaudit.DeepAuditReport
		if err := json.Unmarshal(raw, &rep); err != nil {
			t.Fatalf("report: %v %s", err, raw)
		}
		return rep
	}
	first := audit(0)
	if len(first.Obligations) != 1 {
		t.Fatalf("wanted one active card obligation: %+v", first.Obligations)
	}
	ob := first.Obligations[0]
	if ob.CardID != cards[0].CardID || ob.Anchor != "Dockerfile:FROM:1" {
		t.Fatalf("wrong anchor/card: %+v", ob)
	}

	t.Run("event_hosts_cooldown_and_boundaries", func(t *testing.T) {
		for _, host := range []string{"claude", "agy"} {
			t.Run(host, func(t *testing.T) {
				stateRoot := t.TempDir()
				event := func(name, path string, want int) []byte {
					t.Helper()
					var payload any
					if host == "claude" {
						payload = map[string]any{"hook_event_name": name, "session_id": "entry-review", "tool_name": "Write", "tool_input": map[string]any{"file_path": path}}
					} else {
						payload = map[string]any{"hookEventName": name, "conversationId": "entry-review", "terminationReason": "NO_TOOL_CALL", "fullyIdle": true, "toolCall": map[string]any{"name": "write_file", "args": map[string]any{"Path": path}}}
					}
					return run(marshal(payload), want, "event", "--host", host, "--root", root, "--state-dir", stateRoot, "--snapshot", snapshot, "--stop-mode", "enforce")
				}
				load := func() fsm.SessionStateV2 {
					t.Helper()
					files, err := filepath.Glob(filepath.Join(stateRoot, "sessions", "*.json"))
					if err != nil || len(files) != 1 {
						t.Fatalf("session files: %v %v", files, err)
					}
					b, err := os.ReadFile(files[0])
					if err != nil {
						t.Fatal(err)
					}
					var st fsm.SessionStateV2
					if err := json.Unmarshal(b, &st); err != nil {
						t.Fatal(err)
					}
					return st
				}
				write(filepath.Join(root, "Dockerfile"), good)
				event("PostToolUse", "Dockerfile", 0)
				if st := load(); st.SyncOpenRequiredCount() != 0 {
					t.Fatal("normal configuration created obligation")
				}
				write(filepath.Join(root, "Dockerfile"), bad)
				out := event("PostToolUse", "Dockerfile", 0)
				st := load()
				if st.SyncOpenRequiredCount() != 1 || !strings.Contains(st.RuleInstances[0].ScopeKey, ob.ObligationID+"@Dockerfile:FROM:1") {
					t.Fatalf("missing grounded ledger entry: %+v", st.RuleInstances)
				}
				if host == "claude" && !bytes.Contains(out, []byte(ob.Anchor)) {
					t.Fatalf("anchor not observable: %s", out)
				}
				if host == "agy" {
					out = run(marshal(map[string]any{"hookEventName": "PreInvocation", "conversationId": "entry-review", "invocationNum": 1}), 0, "event", "--host", host, "--root", root, "--state-dir", stateRoot)
					if !bytes.Contains(out, []byte(ob.Anchor)) {
						t.Fatalf("deferred injection missing: %s", out)
					}
				}
				out = event("PostToolUse", "Dockerfile", 0)
				if bytes.Contains(out, []byte(ob.ObligationID)) {
					t.Fatalf("repeat displayed obligation: %s", out)
				}
				st = load()
				if st.SyncOpenRequiredCount() != 1 || st.RuleInstances[0].DisplaySuppressedCount == 0 {
					t.Fatal("cooldown lost open obligation")
				}
				// 空输入和不可读文件不能核销既有义务。
				write(filepath.Join(root, "Dockerfile"), nil)
				event("PostToolUse", "Dockerfile", 0)
				if err := os.Remove(filepath.Join(root, "Dockerfile")); err != nil {
					t.Fatal(err)
				}
				event("PostToolUse", "Dockerfile", 0)
				outside := filepath.Join(t.TempDir(), "Dockerfile")
				write(outside, bad)
				event("PostToolUse", outside, 0)
				write(filepath.Join(root, "fixtures", "Dockerfile"), bad)
				event("PostToolUse", "fixtures/Dockerfile", 0)
				alias := filepath.Join(root, "Dockerfile.alias")
				_ = os.Remove(alias)
				if err := os.Symlink(filepath.Join(root, "fixtures", "Dockerfile"), alias); err != nil {
					t.Fatal(err)
				}
				event("PostToolUse", "Dockerfile.alias", 0)
				write(filepath.Join(root, "generated.go"), []byte("// Code generated by a tool. DO NOT EDIT.\npackage main\n"))
				event("PostToolUse", "generated.go", 0)
				if st := load(); st.SyncOpenRequiredCount() != 1 {
					t.Fatalf("boundary or empty input changed obligations: %+v", st.RuleInstances)
				}
				// Phase 2-3 tiered strong closure:
				// 1) Under stop_mode=advisory, audit_required stays non-blocking (advisory_summary).
				advisoryEvent := func(name string) []byte {
					var payload any
					if host == "claude" {
						payload = map[string]any{"hook_event_name": name, "session_id": "entry-review"}
					} else {
						payload = map[string]any{"hookEventName": name, "conversationId": "entry-review", "terminationReason": "NO_TOOL_CALL", "fullyIdle": true}
					}
					return run(marshal(payload), 0, "event", "--host", host, "--root", root, "--state-dir", stateRoot, "--snapshot", snapshot, "--stop-mode", "advisory")
				}
				out = advisoryEvent("Stop")
				var advStop map[string]any
				if err := json.Unmarshal(out, &advStop); err != nil {
					t.Fatal(err)
				}
				if advStop["decision"] == "block" || advStop["decision"] == "continue" {
					t.Fatalf("advisory Stop unexpectedly blocked: %s", out)
				}
				if st := load(); st.StopGuard.LastStopDecision != "advisory_summary" {
					t.Fatalf("advisory Stop did not record advisory_summary: %s", out)
				}

				// 2) Under stop_mode=enforce, open audit_required Track B obligation MUST block Stop!
				out = event("Stop", "", 0)
				var stop map[string]any
				if err := json.Unmarshal(out, &stop); err != nil {
					t.Fatal(err)
				}
				if host == "claude" && stop["decision"] != "block" {
					t.Fatalf("enforce Stop did not block open audit_required on claude: %s", out)
				}
				if host == "agy" && stop["decision"] != "continue" {
					t.Fatalf("enforce Stop did not continue open audit_required on agy: %s", out)
				}

				// 3) After submitting grounded SAFE evidence via `obligations --resolve`, enforce Stop allows!
				write(filepath.Join(root, "Dockerfile"), bad)
				resPayload := marshal([]crosslang.AnchorObligationResolution{{
					ObligationID:  ob.ObligationID,
					Verdict:       crosslang.VerdictSafe,
					EvidenceFile:  "Dockerfile",
					EvidenceLine:  1,
					EvidenceQuote: "FROM alpine:latest",
					Rationale:     "Reviewed container policy and confirmed pinned digest is applied in CI build arg",
				}})
				run(resPayload, 0, "obligations", "--root", root, "--host", host, "--session", "entry-review", "--state-dir", stateRoot, "--resolve", "-", "--json")
				out = event("Stop", "", 0)
				var resolvedStop map[string]any
				if err := json.Unmarshal(out, &resolvedStop); err != nil {
					t.Fatal(err)
				}
				if resolvedStop["decision"] == "block" || resolvedStop["decision"] == "continue" {
					t.Fatalf("enforce Stop still blocked after verified SAFE resolution: %s", out)
				}
			})
		}
		run(nil, 0, "event", "--host", "codex", "--root", root, "--state-dir", t.TempDir())
		gitRoot := t.TempDir()
		if out, err := exec.Command("git", "-C", gitRoot, "init", "--quiet").CombinedOutput(); err != nil {
			t.Fatalf("git init: %v %s", err, out)
		}
		run(nil, 0, "event", "--host", "git", "--event", "pre-commit", "--root", gitRoot, "--state-dir", t.TempDir(), "--snapshot", snapshot)
	})

	t.Run("full_obligations_and_stop", func(t *testing.T) {
		const count = 29
		const session = "review with ' quote"
		repo := filepath.Join(t.TempDir(), "worktree with ' quote")
		var compose strings.Builder
		compose.WriteString("services:\n")
		for i := 0; i < count; i++ {
			fmt.Fprintf(&compose, "  unit_%02d:\n    image: alpine:3.20\n    healthcheck: {test: [CMD, 'true']}\n", i)
		}
		write(filepath.Join(repo, "compose.yaml"), []byte(compose.String()))
		var audit deepaudit.DeepAuditReport
		raw := run(nil, 0, "deep-audit", "--root", repo, "--snapshot", snapshot, "--no-external", "--json")
		if err := json.Unmarshal(raw, &audit); err != nil || len(audit.Obligations) != count {
			t.Fatalf("expected %d grounded obligations: got %d, %v", count, len(audit.Obligations), err)
		}
		expected := make(map[string]crosslang.TrackBAnchorObligation, count)
		for _, ob := range audit.Obligations {
			expected[ob.ObligationID] = ob
		}
		if len(expected) != count {
			t.Fatal("audit emitted duplicate IDs")
		}
		for _, host := range []string{"claude", "agy"} {
			t.Run(host, func(t *testing.T) {
				state := filepath.Join(t.TempDir(), "state with ' quote")
				event := func(name string) []byte {
					t.Helper()
					var payload map[string]any
					if host == "claude" {
						payload = map[string]any{"hook_event_name": name, "session_id": session, "tool_name": "Write", "tool_input": map[string]any{"file_path": "compose.yaml"}}
					} else {
						payload = map[string]any{"hookEventName": name, "conversationId": session, "terminationReason": "NO_TOOL_CALL", "fullyIdle": true, "invocationNum": 1, "toolCall": map[string]any{"name": "write_file", "args": map[string]any{"Path": "compose.yaml"}}}
					}
					return run(marshal(payload), 0, "event", "--root", repo, "--host", host, "--state-dir", state, "--snapshot", snapshot)
				}
				check := func(output []byte, stop bool) {
					t.Helper()
					var response map[string]json.RawMessage
					if err := json.Unmarshal(output, &response); err != nil {
						t.Fatal(err)
					}
					if stop && host == "agy" && string(response["decision"]) != `"allow"` {
						t.Fatalf("advisory changed AGY Stop decision: %s", output)
					}
					printed := 0
					for id := range expected {
						if bytes.Contains(output, []byte(id)) {
							printed++
						}
					}
					if printed <= 0 || printed >= count || !bytes.Contains(output, []byte(fmt.Sprintf("shown %d/%d", printed, count))) {
						t.Fatalf("wrong coverage (actual %d/%d): %s", printed, count, output)
					}
					// JSON decoding preserves the shell quoting, including single quotes in paths and session IDs.
					const prefix = "Full list: "
					const suffix = " --open-only --json"
					var command string
					for _, item := range response {
						decoded := strings.ReplaceAll(string(item), `\\`, `\`)
						if _, after, ok := strings.Cut(decoded, prefix); ok {
							before, _, ok := strings.Cut(after, suffix)
							if ok {
								command = before + suffix
							}
						}
					}
					if command == "" || !strings.HasPrefix(command, "yct-developer obligations ") {
						t.Fatalf("missing query command: %s", output)
					}
					cmd := exec.Command("sh", "-c", command)
					cmd.Env = append(os.Environ(), "PATH="+filepath.Dir(bin)+":"+os.Getenv("PATH"))
					listing, err := cmd.CombinedOutput()
					if err != nil {
						t.Fatalf("query command: %v, %s", err, listing)
					}
					var list struct {
						Found       bool                      `json:"found"`
						Obligations []fsm.TrackBObligationRow `json:"obligations"`
					}
					if err := json.Unmarshal(listing, &list); err != nil || !list.Found || len(list.Obligations) != count {
						t.Fatalf("query not complete (got %d, err=%v): %s", len(list.Obligations), err, listing)
					}
					seen := make(map[string]bool, count)
					for _, row := range list.Obligations {
						ob, ok := expected[row.ObligationID]
						if !ok || seen[row.ObligationID] || row.CardID != ob.CardID || row.Anchor != ob.Anchor || row.Severity != ob.Severity || row.Status != "open_required" || row.Summary == "" {
							t.Errorf("unexpected obligation row: %+v", row)
						}
						seen[row.ObligationID] = true
					}
					t.Logf("%s stop=%t: shown %d/%d; query returned %d unique obligations", host, stop, printed, count, len(seen))
				}
				out := event("PostToolUse")
				if host == "agy" {
					out = event("PreInvocation")
				}
				check(out, false)
				check(event("Stop"), true)
			})
		}
		absent := filepath.Join(t.TempDir(), "no-state")
		out := run(nil, 0, "obligations", "--root", repo, "--host", "agy", "--session", session, "--state-dir", absent, "--json")
		if !bytes.Contains(out, []byte(`"found":false`)) {
			t.Fatalf("unexpected missing session output: %s", out)
		}
		if _, err := os.Stat(absent); !os.IsNotExist(err) {
			t.Fatalf("read-only query created state: %v", err)
		}
	})

	write(filepath.Join(root, "Dockerfile"), bad)
	valid := crosslang.AnchorObligationResolution{ObligationID: ob.ObligationID, Verdict: crosslang.VerdictSafe, EvidenceFile: "Dockerfile", EvidenceLine: 1, EvidenceQuote: "FROM alpine:latest", Rationale: "Reviewed actual runtime policy and deployment limits"}
	t.Run("go_parse_failure_preserves_prior_obligations", func(t *testing.T) {
		repo, state := t.TempDir(), t.TempDir()
		goSnapshot := filepath.Join(t.TempDir(), "cards.json")
		write(goSnapshot, marshal(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "test-go", L1Cards: []tokenize.CardV2{
			{CardID: "card.generic.network", Status: "active", Stack: "lang_agnostic", CrossLangSignals: []string{crosslang.SigNetMissingTimeout}},
			{CardID: "card.existing.deadline", Status: "active", Activation: &tokenize.ReactiveActivationV2{TriggerSpecs: []tokenize.TriggerSpecV2{{Kind: "code_transition", ResponseMode: "arm_obligation", Fingerprints: []string{"missing_deadline_propagation"}}}}},
		}}))
		payload := marshal(map[string]any{"hook_event_name": "PostToolUse", "session_id": "parse-review", "tool_name": "Write", "tool_input": map[string]any{"file_path": "client.go"}})
		args := []string{"event", "--host", "claude", "--root", repo, "--state-dir", state, "--snapshot", goSnapshot}
		write(filepath.Join(repo, "client.go"), []byte("package client\nimport \"net/http\"\nfunc Fetch() { http.Get(\"https://example.invalid\") }\n"))
		run(payload, 0, args...)
		load := func() fsm.SessionStateV2 {
			t.Helper()
			files, err := filepath.Glob(filepath.Join(state, "sessions", "*.json"))
			if err != nil || len(files) != 1 {
				t.Fatalf("session files: %v %v", files, err)
			}
			b, err := os.ReadFile(files[0])
			if err != nil {
				t.Fatal(err)
			}
			var st fsm.SessionStateV2
			if err := json.Unmarshal(b, &st); err != nil {
				t.Fatal(err)
			}
			return st
		}
		before := load()
		if before.SyncOpenRequiredCount() != 2 {
			t.Fatalf("expected legacy and crosslang obligations: %+v", before.RuleInstances)
		}
		write(filepath.Join(repo, "client.go"), []byte("package client\nfunc broken( {\n"))
		run(payload, 0, args...)
		after := load()
		if after.SyncOpenRequiredCount() != 2 || after.FileFingerprints["client.go"].ParseStatus != fsm.ParseStatusSyntaxError {
			t.Fatalf("parse failure lost obligations or appeared clean: %+v", after)
		}
	})
	t.Run("closure_positive_and_negative", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			change    func(*crosslang.AnchorObligationResolution)
			extra     bool
			code      int
			errorText string
		}{
			{name: "safe", code: 0},
			{name: "violated_without_plan", change: func(r *crosslang.AnchorObligationResolution) { r.Verdict = crosslang.VerdictViolated }, code: 1, errorText: "minimal_refactor_plan"},
			{name: "violated_with_plan", change: func(r *crosslang.AnchorObligationResolution) {
				r.Verdict = crosslang.VerdictViolated
				r.MinimalRefactorPlan = "Pin the base image to the approved runtime version"
			}, code: 0},
			{name: "deferred_without_owner", change: func(r *crosslang.AnchorObligationResolution) {
				r.Verdict = crosslang.VerdictDeferred
				r.DeferReason = "Await runtime owner review before changing image"
			}, code: 1, errorText: "owner_or_ticket"},
			{name: "deferred_remains_unresolved", change: func(r *crosslang.AnchorObligationResolution) {
				r.Verdict = crosslang.VerdictDeferred
				r.DeferReason = "Await runtime owner review before changing image"
				r.OwnerOrTicket = "runtime-team"
			}, code: 1},
			{name: "rationale_without_evidence", change: func(r *crosslang.AnchorObligationResolution) { r.EvidenceQuote = "" }, code: 1, errorText: "evidence_quote"},
			{name: "unknown_id", change: func(r *crosslang.AnchorObligationResolution) { r.ObligationID = "not-this-review" }, code: 1, errorText: "unknown obligation_id"},
			{name: "duplicate", extra: true, code: 1, errorText: "duplicate resolution"},
			{name: "wrong_file", change: func(r *crosslang.AnchorObligationResolution) { r.EvidenceFile = "other.conf" }, code: 1, errorText: "reviewed file"},
			{name: "wrong_line", change: func(r *crosslang.AnchorObligationResolution) { r.EvidenceLine = 2 }, code: 1, errorText: "real source line"},
			{name: "line_past_end_of_file", change: func(r *crosslang.AnchorObligationResolution) { r.EvidenceLine = 999 }, code: 1, errorText: "real source line"},
			{name: "invented_quote", change: func(r *crosslang.AnchorObligationResolution) { r.EvidenceQuote = "FROM invented:1" }, code: 1, errorText: "real source line"},
			{name: "path_escape", change: func(r *crosslang.AnchorObligationResolution) { r.EvidenceFile = "../outside.conf" }, code: 1, errorText: "escapes workspace"},
			{name: "symlink_escape", change: func(r *crosslang.AnchorObligationResolution) { r.EvidenceFile = "linked.conf" }, code: 1, errorText: "escapes workspace"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				write(filepath.Join(root, "other.conf"), bad)
				target := filepath.Join(t.TempDir(), "outside.conf")
				write(target, bad)
				link := filepath.Join(root, "linked.conf")
				_ = os.Remove(link)
				if err := os.Symlink(target, link); err != nil {
					t.Fatal(err)
				}
				r := valid
				if tc.change != nil {
					tc.change(&r)
				}
				resolutions := []crosslang.AnchorObligationResolution{r}
				if tc.extra {
					resolutions = append(resolutions, r)
				}
				path := filepath.Join(t.TempDir(), "resolutions.json")
				write(path, marshal(resolutions))
				rep := audit(tc.code, "--resolutions", path)
				if rep.Closure == nil {
					t.Fatal("missing closure report")
				}
				if tc.errorText != "" && !strings.Contains(strings.Join(rep.Closure.Errors, " "), tc.errorText) {
					t.Fatalf("wrong rejection: %+v", rep.Closure)
				}
				if tc.name == "safe" && (rep.Closure.SafeCount != 1 || rep.Closure.Resolved != 1) {
					t.Fatalf("safe not closed: %+v", rep.Closure)
				}
				if tc.name == "violated_with_plan" && (!rep.Closure.Passed || rep.Closure.Violated != 1 || rep.Closure.Resolved != 1) {
					t.Fatalf("grounded violation with plan not closed: %+v", rep.Closure)
				}
				if tc.name == "deferred_remains_unresolved" && (rep.Closure.Passed || len(rep.Closure.Errors) != 0) {
					t.Fatalf("valid deferral must remain open without validation errors: %+v", rep.Closure)
				}
				if strings.HasPrefix(tc.name, "deferred") && (rep.Closure.Deferred != 1 || rep.Closure.Resolved != 0 || len(rep.Closure.MissingIDs) != 1) {
					t.Fatalf("deferred treated as fixed: %+v", rep.Closure)
				}
			})
		}
		missing := filepath.Join(t.TempDir(), "missing.json")
		write(missing, []byte("[]"))
		rep := audit(1, "--resolutions", missing)
		if rep.Closure == nil || len(rep.Closure.MissingIDs) != 1 {
			t.Fatal("missing resolution accepted")
		}
	})

	t.Run("ids_ignore_order_and_distinguish_cards_and_sites", func(t *testing.T) {
		write(filepath.Join(root, "Dockerfile.second"), bad)
		cards = append(cards, tokenize.CardV2{CardID: "card.generic.other", Status: "active", Stack: "lang_agnostic", CrossLangSignals: []string{crosslang.SigLinuxContainerCgroupOOM}})
		snap.L1Cards = cards
		write(snapshot, marshal(snap))
		rep := audit(0)
		ids := map[string]bool{}
		found := false
		for _, o := range rep.Obligations {
			if ids[o.ObligationID] {
				t.Fatal("duplicate obligation id")
			}
			ids[o.ObligationID] = true
			if o.ObligationID == ob.ObligationID {
				found = true
			}
		}
		if len(ids) != 4 || !found {
			t.Fatalf("unstable or conflated ids: %+v", rep.Obligations)
		}
		snap.L1Cards = []tokenize.CardV2{cards[2], cards[0], cards[1]}
		write(snapshot, marshal(snap))
		for _, o := range audit(0).Obligations {
			if !ids[o.ObligationID] {
				t.Fatal("card order changed id")
			}
		}
	})
}
