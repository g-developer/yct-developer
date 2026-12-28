package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/fsm"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

func TestV3TopologyResolutionFollowsLiveRuleAndWitnesses(t *testing.T) {
	r := newRuntimeCLI(t, buildCLIBinary(t, captureGoCacheEnv(t)))
	work := t.TempDir()
	const declaration, consumer = "contract/reader.go", "present/view.go"
	const quote = "return r.Title() + r.Subtitle()"
	r.write("go.mod", "module example.test/review\n\ngo 1.23\n")
	r.write(declaration, "package contract\n\ntype Reader interface {\n Title() string\n Subtitle() string\n}\n")
	consumerSource := "package present\n\nimport \"example.test/review/contract\"\n\nfunc Caption(r contract.Reader) string {\n " + quote + "\n}\n"
	r.write(consumer, consumerSource)
	snap := tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "topology-review", L1Cards: []tokenize.CardV2{{
		CardID: "card.test.routing", Version: "1.0.0", Status: "active",
		TriggerFingerprints: []string{"cross_layer_state_routing"},
	}}}
	r.setSnapshot(snap)
	packPath, planPath := filepath.Join(work, "topology.json"), filepath.Join(work, "plan.json")
	writeJSON := func(path string, value any) {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	decode := func(raw []byte, value any) {
		t.Helper()
		if err := json.Unmarshal(raw, value); err != nil {
			t.Fatalf("decode %s: %v", raw, err)
		}
	}
	writeJSON(planPath, map[string]any{
		"id": "review-caption-reader", "title": "Review the local caption reader",
		"summary":      "Verify the two existing method calls against the interface declaration.",
		"target_files": []string{consumer}, "target_symbols": []string{"Caption"},
		"reuse_symbols":  []string{"contract.Reader"},
		"flow_outline":   "Caption accepts the existing Reader interface, calls Title and Subtitle, then concatenates the strings. Follow both calls to the Reader declaration.",
		"error_contract": "Neither Caption nor Reader returns an error. Report missing evidence and leave the finding unresolved if an anchor cannot be observed.",
	})
	r.run(nil, 0, "deep-audit", "--root", r.repo, "--snapshot", r.snapshot, "--no-external", "--json",
		"--out-json", filepath.Join(work, "native.json"), "--topology-out", packPath)
	pre := func(extra ...string) archgraph.Scope {
		t.Helper()
		args := []string{"pre", "--root", r.repo, "--plan", planPath, "--no-state", "--review", "--json",
			"--session-version", fsm.SessionV3, "--snapshot", r.snapshot, "--topology-in", packPath}
		cmd := exec.Command(r.bin, append(args, extra...)...)
		cmd.Env = r.env
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("pre %v: %v\n%s", extra, err, raw)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if data, ok := strings.CutPrefix(line, "go topology review: "); ok {
				var scope archgraph.Scope
				decode([]byte(data), &scope)
				return scope
			}
		}
		t.Fatalf("missing topology metadata: %s", raw)
		return archgraph.Scope{}
	}
	binding := func() archgraph.ResolutionBinding {
		t.Helper()
		scope := pre()
		if len(scope.ResolutionBindings) != 1 || len(scope.Findings) != 1 ||
			scope.Findings[0].Kind != "consumer_interface_usage" {
			t.Fatalf("unexpected topology metadata: %+v", scope)
		}
		return scope.ResolutionBindings[0]
	}
	issue := func(name string, b archgraph.ResolutionBinding, rationale string) string {
		t.Helper()
		input, out := filepath.Join(work, name+".input.json"), filepath.Join(work, name+".receipt.json")
		writeJSON(input, map[string]any{"version": archgraph.ResolutionVersion, "records": []any{map[string]any{
			"binding": b, "review": crosslang.AnchorObligationResolution{
				ObligationID: b.FindingID, Verdict: crosslang.VerdictSafe, EvidenceFile: consumer,
				EvidenceLine: 6, EvidenceQuote: quote, Rationale: rationale,
			},
		}}})
		pre("--topology-resolutions", input, "--topology-review-out", out)
		return out
	}
	store, err := fsm.NewVersionedSessionStore(r.state, nil, fsm.SessionV3)
	if err != nil {
		t.Fatal(err)
	}
	r1 := binding()
	if !strings.Contains(r1.RuleRevision, "card.test.routing@1.0.0") {
		t.Fatalf("R1 binding omitted the actual rule: %+v", r1)
	}
	receipt1 := issue("r1", r1, "Both calls use methods declared on Reader.")
	type resolution struct {
		Digest       string `json:"digest"`
		RuleRevision string `json:"rule_revision"`
	}
	var lastDiagnostic fsm.S3Diagnostic
	observe := func(id, operation, anchor, receipt, want string, wantFiles int) resolution {
		t.Helper()
		args := []string{"event", "--host", "claude", "--root", r.repo, "--state-dir", r.state,
			"--snapshot", r.snapshot, "--session-version", fsm.SessionV3, "--s3-timing"}
		if receipt != "" {
			args = append(args, "--topology-in", receipt)
		}
		payload, err := json.Marshal(map[string]any{
			"hook_event_name": "PostToolUse", "session_id": id, "cwd": r.repo,
			"tool_name": "Edit", "tool_use_id": operation, "tool_input": map[string]string{"file_path": anchor},
		})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(r.bin, args...)
		cmd.Env, cmd.Stdin = r.env, bytes.NewReader(payload)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if stdout, err := cmd.Output(); err != nil || !json.Valid(stdout) {
			t.Fatalf("event: %v stdout=%s stderr=%s", err, stdout, &stderr)
		}
		lastDiagnostic = fsm.S3Diagnostic{}
		for _, line := range strings.Split(stderr.String(), "\n") {
			var d fsm.S3Diagnostic
			if json.Unmarshal([]byte(line), &d) == nil && d.Kind == "s3_diagnostic" {
				lastDiagnostic = d
			}
		}
		if want == "valid" && (lastDiagnostic.GoVerificationMS == nil || lastDiagnostic.GoViewRecheckMS == nil ||
			lastDiagnostic.AnalysisState != "" || lastDiagnostic.EvidenceReconcileMS == nil) {
			t.Fatalf("missing timely Go view and reconciliation: %s", &stderr)
		}
		raw, err := os.ReadFile(store.V3SessionFilePath("claude", id, fsm.RepoRootHash(r.repo)))
		if err != nil {
			t.Fatal(err)
		}
		var state struct {
			Evidence []struct {
				File     string
				Topology []struct {
					IssueKey   string      `json:"issue_key"`
					Resolution *resolution `json:"resolution"`
					Validity   string      `json:"resolution_validity"`
				}
			}
		}
		decode(raw, &state)
		files, current := make(map[string]bool), []resolution{}
		for _, entry := range state.Evidence {
			for _, row := range entry.Topology {
				if row.IssueKey != r1.IssueKey {
					continue
				}
				files[entry.File] = true
				if row.Resolution != nil {
					current = append(current, *row.Resolution)
					if row.Validity != want {
						t.Fatalf("%s: validity=%q want=%q\n%s\n%s", operation, row.Validity, want, &stderr, raw)
					}
				} else if row.Validity == "valid" {
					t.Fatalf("%s: valid row has no resolution\n%s", operation, raw)
				}
			}
		}
		if want == "" && len(current) == 0 {
			return resolution{}
		}
		if len(current) != 1 || len(files) != wantFiles ||
			!strings.HasPrefix(current[0].Digest, archgraph.ResolutionVersion+":") {
			t.Fatalf("%s: expected one strict resolution and %d file observations\n%s", operation, wantFiles, raw)
		}
		return current[0]
	}
	const session = "topology-review"
	first := observe(session, "r1-consumer", consumer, receipt1, "valid", 1)
	if first.RuleRevision != r1.RuleRevision || observe(session, "r1-declaration", declaration, receipt1, "valid", 2) != first {
		t.Fatal("observing a second anchor changed the R1 receipt")
	}
	snap.L1Cards[0].Version = "2.0.0"
	r.setSnapshot(snap)
	r2 := binding()
	if r2.ViewIdentity != r1.ViewIdentity || r2.IssueKey != r1.IssueKey ||
		r2.FindingID != r1.FindingID || !strings.Contains(r2.RuleRevision, "card.test.routing@2.0.0") {
		t.Fatalf("only the rule version should change: R1=%+v R2=%+v", r1, r2)
	}
	if observe(session, "old-receipt", consumer, receipt1, "unverified", 2) != first {
		t.Fatal("the old receipt should keep its R1 identity")
	}
	observe("new-session", "old-receipt", consumer, receipt1, "", 0)
	receipt2 := issue("r2", r2, "Both calls use methods declared on Reader.")
	second := observe(session, "r2-consumer", consumer, receipt2, "valid", 2)
	if second.RuleRevision != r2.RuleRevision || second.Digest == first.Digest {
		t.Fatal("expected a new receipt under R2")
	}
	if observe(session, "r2-replay", declaration, receipt2, "valid", 2) != second {
		t.Fatal("replay changed the R2 receipt")
	}
	revised := issue("r2-revised", r2, "Caption calls Title and Subtitle directly on the declared Reader.")
	third := observe(session, "r2-revised", consumer, revised, "valid", 2)
	if third.RuleRevision != second.RuleRevision || third.Digest == second.Digest {
		t.Fatal("changing the review should change the receipt identity within R2")
	}
	if observe(session, "missing-pack", declaration, "", "unverified", 2) != third {
		t.Fatal("missing evidence at the other anchor should retain the unverified receipt")
	}
	observe(session, "restore", consumer, revised, "valid", 2)
	t.Run("slow_go_build_parameters", func(t *testing.T) {
		const operation = "slow-build-parameters"
		r.write(consumer, consumerSource+"// Before the edit.\n")
		r.event("claude", "PreToolUse", map[string]any{
			"hook_event_name": "PreToolUse", "session_id": session, "cwd": r.repo,
			"tool_name": "Write", "tool_use_id": operation,
			"tool_input": map[string]string{"file_path": consumer, "content": consumerSource},
		}, 0, "--session-version", fsm.SessionV3)
		r.write(consumer, consumerSource)
		goTool, err := exec.LookPath("go")
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		pidPath := filepath.Join(dir, "go-env.pid")
		slowGo := `#!/bin/sh
printf '%s\n' "$$" > "$YCT_TEST_GO_ENV_PID" || exit 1
if [ "$1" = probe ]; then
    exit 0
fi
if [ "$1" = env ]; then
    exec /bin/sleep 30
fi
exec "$YCT_TEST_GO" "$@"
`
		if err := os.WriteFile(filepath.Join(dir, "go"), []byte(slowGo), 0700); err != nil {
			t.Fatal(err)
		}
		env := r.env
		defer func() { r.env = env }()
		r.env = append(slices.Clone(env), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"YCT_TEST_GO="+goTool, "YCT_TEST_GO_ENV_PID="+pidPath)
		probe := exec.Command(filepath.Join(dir, "go"), "probe")
		probe.Dir, probe.Env = r.repo, r.env
		if output, err := probe.CombinedOutput(); err != nil {
			t.Fatalf("prepare controlled Go command: %v: %s", err, output)
		}
		if err := os.Remove(pidPath); err != nil {
			t.Fatal(err)
		}
		if observe(session, operation, consumer, revised, "unverified", 2) != third {
			t.Fatal("degraded observation replaced the earlier receipt")
		}
		pidRaw, err := os.ReadFile(pidPath)
		if err != nil {
			t.Fatalf("controlled go env was never launched: %v, %+v", err, lastDiagnostic)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(pidRaw)))
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Kill(pid, 0); err != syscall.ESRCH {
			t.Fatalf("controlled go env process %d was not reaped: %v", pid, err)
		}
		d := lastDiagnostic
		if d.Stage != "go_build_parameters" || d.Reason != "deadline_exceeded" ||
			d.EvaluationOutcome != "insufficient_evidence" || d.AnalysisState != "analysis_degraded" ||
			d.Scope != "local_touched_files" || !slices.Equal(d.Paths, []string{consumer}) ||
			!slices.Equal(d.FollowUp, []string{"Review", "Deep Audit"}) ||
			d.GoVerificationMS == nil || d.GoViewRecheckMS != nil || d.LocalObservationMS == nil ||
			d.EvidenceReconcileMS == nil || d.SessionCommitMS == nil || d.HostRenderMS == nil {
			t.Fatalf("unexpected deadline diagnostic: %+v", d)
		}
		raw, err := os.ReadFile(store.V3SessionFilePath("claude", session, fsm.RepoRootHash(r.repo)))
		if err != nil {
			t.Fatal(err)
		}
		var state struct {
			Operations []struct {
				ToolID   string `json:"tool_id"`
				Consumed bool   `json:"consumed"`
			}
			Coverage []struct {
				Predicate, Subject, State string
			}
		}
		decode(raw, &state)
		consumed := false
		for _, item := range state.Operations {
			consumed = consumed || (item.ToolID == operation && item.Consumed)
		}
		local, typesUnavailable := false, false
		for _, c := range state.Coverage {
			if c.Subject == consumer {
				local = local || (c.Predicate == "local-syntax" && c.State == "complete")
				typesUnavailable = typesUnavailable || (c.Predicate == "go-types" && c.State == "external_unavailable")
			}
		}
		if !consumed || !local || !typesUnavailable {
			t.Fatalf("degraded event did not retain local results and operation consumption: %s", raw)
		}
	})
	if err := os.Remove(filepath.Join(r.repo, declaration)); err != nil {
		t.Fatal(err)
	}
	if observe(session, "missing-file", declaration, revised, "unverified", 2) != third {
		t.Fatal("an unreadable witness should invalidate the related receipt")
	}
}

func TestV3StopRechecksResolvedBlock(t *testing.T) {
	r := newRuntimeCLI(t, buildCLIBinary(t, captureGoCacheEnv(t)))
	r.setSnapshot(tokenize.SnapshotV2{
		SchemaVersion: "2.1", GenerationID: "v3-stop-recheck",
		L1Cards: []tokenize.CardV2{{
			CardID: "card.test.lock-order", Version: "1.0.0", Status: "active", Stack: "lang_agnostic",
			CrossLangSignals: []string{crosslang.SigConcLockOrderInversion},
		}},
	})
	const prefix = "package sample\nimport \"sync\"\nvar a, b sync.Mutex\n" +
		"func forward() { a.Lock(); defer a.Unlock(); b.Lock(); defer b.Unlock() }\n"
	const good = prefix + "func reverse() { b.Lock(); b.Unlock(); a.Lock(); defer a.Unlock() }\n"
	const bad = prefix + "func reverse() { b.Lock(); defer b.Unlock(); a.Lock(); defer a.Unlock() }\n"
	const id = "stop-recheck"
	event := func(name, toolID, content string) []byte {
		t.Helper()
		payload := map[string]any{"hook_event_name": name, "session_id": id}
		if toolID != "" {
			payload["tool_name"], payload["tool_use_id"] = "Write", toolID
			payload["tool_input"] = map[string]string{"file_path": "lock.go", "content": content}
		}
		return r.event("claude", name, payload, 0, "--session-version", fsm.SessionV3, "--stop-mode", "enforce")
	}
	writePaired := func(toolID, content string) {
		event("PreToolUse", toolID, content)
		r.write("lock.go", content)
		event("PostToolUse", toolID, "")
	}
	r.write("lock.go", good)
	writePaired("introduce", bad)
	if out := event("Stop", "", ""); !bytes.Contains(out, []byte(`"decision":"block"`)) {
		t.Fatalf("introduced cycle should block: %s", out)
	}
	writePaired("repair", good)
	if out := event("Stop", "", ""); string(bytes.TrimSpace(out)) != "{}" {
		t.Fatalf("verified repair should allow Stop: %s", out)
	}
	r.write("lock.go", bad)
	event("PostToolUse", "unpaired", "")
	for range 2 {
		out := event("Stop", "", "")
		if !bytes.Contains(out, []byte(`"decision":"block"`)) || !bytes.Contains(out, []byte("[v3 stop recheck: block]")) {
			t.Fatalf("returning cycle should block without an open obligation: %s", out)
		}
	}
	store, err := fsm.NewVersionedSessionStore(r.state, nil, fsm.SessionV3)
	if err != nil {
		t.Fatal(err)
	}
	st, found, err := store.LoadReadOnly("claude", id, fsm.RepoRootHash(r.repo))
	if err != nil || !found {
		t.Fatalf("load v3 session: found=%v err=%v", found, err)
	}
	rows := st.TrackBObligations(false)
	if st.StopGuard.OpenRequiredCount != 0 || len(rows) != 1 || rows[0].Status != "resolved" {
		t.Fatalf("Stop recheck changed attribution: %+v", rows)
	}
}

func TestV3StopInheritsScopedJDBCBlock(t *testing.T) {
	r := newRuntimeCLI(t, buildCLIBinary(t, captureGoCacheEnv(t)))
	r.setSnapshot(tokenize.SnapshotV2{
		SchemaVersion: "2.1", GenerationID: "v3-jdbc-stop",
		L1Cards: []tokenize.CardV2{{
			CardID: "card.test.lock-io", Version: "1.0.0", Status: "active", Stack: "lang_agnostic",
			CrossLangSignals: []string{crosslang.SigConcIOUnderLock},
		}},
	})
	const body = `import java.sql.Connection;
import java.sql.PreparedStatement;
class Resource {
  private final Object lock = new Object();
  public boolean run(Connection db) throws java.sql.SQLException {
    synchronized (lock) {
      try (PreparedStatement stmt = db.prepareStatement("select 1")) {
        return RESULT;
      }
    }
  }
}
`
	const file = "Resource.java"
	const session = "jdbc-stop"
	args := []string{"--session-version", fsm.SessionV3, "--stop-mode", "enforce"}
	paired := func(id, after string) {
		t.Helper()
		payload := map[string]any{
			"session_id": session, "tool_name": "Write", "tool_use_id": id,
			"tool_input": map[string]string{"file_path": file, "content": after},
		}
		payload["hook_event_name"] = "PreToolUse"
		r.event("claude", "PreToolUse", payload, 0, args...)
		r.write(file, after)
		payload["hook_event_name"] = "PostToolUse"
		r.event("claude", "PostToolUse", payload, 0, args...)
	}
	stop := func() []byte {
		return r.event("claude", "Stop", map[string]any{"session_id": session, "hook_event_name": "Stop"}, 0, args...)
	}
	negative := strings.Replace(body, "RESULT", "false", 1)
	r.write(file, negative)
	paired("introduce", strings.Replace(body, "RESULT", "stmt.execute()", 1))
	if out := stop(); !bytes.Contains(out, []byte(`"decision":"block"`)) {
		t.Fatalf("paired JDBC block was lost: %s", out)
	}
	paired("remove", negative)
	if out := stop(); string(bytes.TrimSpace(out)) != "{}" {
		t.Fatalf("paired JDBC removal did not clear Stop: %s", out)
	}
}

func TestV3CLIIsolation(t *testing.T) {
	r := newRuntimeCLI(t, buildCLIBinary(t, captureGoCacheEnv(t)))
	r.env = append(r.env, "YCT_DEV_STATE_DIR="+r.state, fsm.SessionVersionEnv+"="+fsm.SessionExpand)
	const id = "a1-version-test"
	hash := fsm.RepoRootHash(r.repo)
	store, err := fsm.NewVersionedSessionStore(r.state, nil, fsm.SessionExpand)
	if err != nil {
		t.Fatal(err)
	}
	payload := func(name string) map[string]any {
		return map[string]any{"hook_event_name": name, "session_id": id, "stop_hook_active": true}
	}
	read := func(path string) []byte {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("legacy SAFE cannot close a v3 obligation", func(t *testing.T) {
		r.event("claude", "SessionStart", payload("SessionStart"), 0)
		r.mutateState("claude", func(st *fsm.SessionStateV2) {
			safe := "anchor_verified_safe"
			st.RuleInstances = []fsm.RuleInstanceV2{
				{EntityType: "L1_card", EntityID: "card.safe", ScopeKey: "track_b:tb-0123456789abcdef@client.go:client:2-2", ObligationStatus: "resolved", DisplayState: "RESOLVED", AutoResolvedReason: &safe, TrackBVerdict: "SAFE", TrackBEvidence: "client.go:2"},
				{EntityType: "L1_card", EntityID: "card.open", ScopeKey: "track_b:tb-0123456789abcdee@client.go:client:2-2", ObligationStatus: "open_required", DisplayState: "FIRED"},
			}
			st.SyncOpenRequiredCount()
		})
		legacy, v3 := store.SessionFilePath("claude", id, hash), store.V3SessionFilePath("claude", id, hash)
		before := read(legacy)
		status := []string{"session", "status", "--host", "claude", "--context", id, "--root", r.repo, "--state-dir", r.state, "--json"}
		if out := r.run(nil, 0, status...); bytes.Contains(out, []byte(`"version"`)) {
			t.Fatalf("legacy JSON shape changed: %s", out)
		}
		r.event("claude", "ContextCompact", payload("ContextCompact"), 0, "--session-version", fsm.SessionV3)
		canonical := read(v3)
		r.event("claude", "Stop", payload("Stop"), 2)
		if out := r.run(nil, 0, status...); !bytes.Contains(out, []byte(fsm.SessionV3Isolated)) || bytes.Contains(out, []byte(`"state"`)) {
			t.Fatalf("isolated status exposed legacy state: %s", out)
		}
		obligations := []string{"obligations", "--host", "claude", "--session", id, "--root", r.repo, "--state-dir", r.state, "--json"}
		r.run(nil, 2, append(obligations, "--resolve-json", `{"obligation_id":"tb-0123456789abcdef","verdict":"SAFE"}`)...)
		r.run(nil, 2, append(obligations, "--session-version", fsm.SessionV3, "--resolve-json", `{"obligation_id":"tb-0123456789abcdef","verdict":"SAFE"}`)...)
		if !bytes.Equal(read(v3), canonical) || !bytes.Equal(read(legacy), before) {
			t.Fatal("blocked operations modified a session")
		}
		r.event("claude", "Stop", payload("Stop"), 0, "--session-version", fsm.SessionV3)
		var report struct{ State fsm.SessionStateV2 }
		if err := json.Unmarshal(r.run(nil, 0, append(status, "--session-version", fsm.SessionV3)...), &report); err != nil {
			t.Fatal(err)
		}
		if report.State.SyncOpenRequiredCount() != 2 || report.State.RuleInstances[0].TrackBVerdict != "" ||
			report.State.RuleInstances[0].TrackBEvidence != "" || !bytes.Equal(read(legacy), before) {
			t.Fatalf("v3 imported old closure as authority: %+v", report.State.RuleInstances)
		}
		r.run(nil, 2, "session", "clear", "--host", "claude", "--context", id, "--root", r.repo, "--session-version", fsm.SessionV3)
		age := time.Now().Add(-48 * time.Hour)
		if err := os.Chtimes(v3, age, age); err != nil {
			t.Fatal(err)
		}
		if out := r.run(nil, 0, "session", "gc", "--session-version", fsm.SessionV3, "--json"); !bytes.Contains(out, []byte(`"removed":0`)) {
			t.Fatalf("paired v3 was collected: %s", out)
		}
		r.run(nil, 2, "session", "gc")
	})

	t.Run("opaque v3 blocks normal fast compact and delegated events", func(t *testing.T) {
		invalid := []byte("unreadable v3 payload")
		for _, host := range []string{"claude", "agy"} {
			write(store.V3SessionFilePath(host, id, hash), invalid)
		}
		r.event("claude", "Stop", payload("Stop"), 2, "--stop-mode", "enforce", "--max-stop-continuations", "1")
		r.event("claude", "ContextCompact", payload("ContextCompact"), 2)
		r.event("agy", "PreInvocation", map[string]any{"hookEventName": "PreInvocation", "conversationId": id, "invocationNum": 1}, 2)
		r.run(payload("Stop"), 2, "hook", "--root", r.repo, "--state-dir", r.state, "--mode", "stop")
		r.run(payload("Stop"), 2, "hook", "--root", r.repo, "--state-dir", r.state, "--mode", "stop", "--session-version", fsm.SessionV3)
		p := payload("SessionStart")
		p["session_id"] = "a1-other-context"
		r.event("claude", "SessionStart", p, 0)
		for _, host := range []string{"claude", "agy"} {
			if !bytes.Equal(read(store.V3SessionFilePath(host, id, hash)), invalid) {
				t.Fatalf("%s replaced opaque v3", host)
			}
		}
	})

	t.Run("bad legacy and explicit newer marker remain distinguishable", func(t *testing.T) {
		const badID = "a1-bad-legacy"
		p := payload("SessionStart")
		p["session_id"] = badID
		r.event("claude", "SessionStart", p, 0)
		legacy := store.SessionFilePath("claude", badID, hash)
		valid := read(legacy)
		unknown := append([]byte(`{"unknown_field":true,`), valid[1:]...)
		for _, raw := range [][]byte{unknown, []byte(`{"schema_version":"2.1",`), []byte(`{"schema_version":"3.0",`)} {
			write(legacy, raw)
			r.event("claude", "SessionStart", p, 2)
			r.event("claude", "SessionStart", p, 2, "--session-version", fsm.SessionV3)
			if !bytes.Equal(read(legacy), raw) {
				t.Fatalf("write replaced unusable legacy state: %s", raw)
			}
			if _, err := os.Stat(store.V3SessionFilePath("claude", badID, hash)); !os.IsNotExist(err) {
				t.Fatalf("created v3 from unusable legacy state: %v", err)
			}
		}
	})

	t.Run("wrap guards start and Stop", func(t *testing.T) {
		r.event("codex", "SessionStart", payload("SessionStart"), 0)
		legacy, v3 := store.SessionFilePath("codex", id, hash), store.V3SessionFilePath("codex", id, hash)
		path := filepath.Join(r.state, "child-ran")
		before := read(legacy)
		opaque := []byte("opaque v3")
		args := []string{"wrap", "codex", "--root", r.repo, "--state-dir", r.state, "--snapshot", r.snapshot,
			"--session", id, "--codex-bin", "/bin/sh", "--", "-c"}
		write(v3, opaque)
		r.run(nil, 2, append(args, "touch '"+path+"'")...)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("child ran before start guard: %v", err)
		}
		if !bytes.Equal(read(legacy), before) || !bytes.Equal(read(v3), opaque) {
			t.Fatal("blocked start changed session bytes")
		}
		if err := os.Remove(v3); err != nil {
			t.Fatal(err)
		}
		child := `test "$YCT_DEV_SESSION_VERSION" = "v2.1-expand" && "` + r.bin +
			`" event --session-version P3-V3 --root "` + r.repo + `" --host codex <<'PAYLOAD'
{"hook_event_name":"ContextCompact","session_id":"` + id + `"}
PAYLOAD`
		r.run(nil, 2, append(args, child)...)
		if !strings.Contains(string(read(v3)), `"schema_version": "3.0"`) {
			t.Fatal("child v3 commit did not cross the wrapper Stop guard")
		}
	})
}
