package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/deepaudit"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/fsm"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

const runtimeCleanGo = "package sample\nfunc client() {}\n"
const runtimeRiskGo = "package sample\nimport \"net/http\"\nfunc client() { _ = http.Client{} }\n"

type runtimeCLI struct {
	t                          *testing.T
	bin, repo, state, snapshot string
	env                        []string
}

func newRuntimeCLI(t *testing.T, bin string) *runtimeCLI {
	t.Helper()
	r := initRuntimeCLI(t, bin)
	r.write("client.go", runtimeCleanGo)
	r.git("add", "--", "client.go")
	r.git("commit", "--quiet", "-m", "Initial fixture")
	r.setSnapshot(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "runtime-regression", L1Cards: []tokenize.CardV2{{
		CardID: "card.runtime.timeout", Title: "Review client timeout", Status: "active", SeverityHint: "block",
		Activation: &tokenize.ReactiveActivationV2{CooldownScope: "on_reintroduce", TriggerSpecs: []tokenize.TriggerSpecV2{{Kind: "code_transition", ResponseMode: "arm_obligation", TrackARuleID: "go.http.timeout", Fingerprints: []string{"missing_deadline_propagation"}}}},
	}}})
	return r
}

func initRuntimeCLI(t *testing.T, bin string) *runtimeCLI {
	t.Helper()
	r := &runtimeCLI{t: t, bin: bin, repo: t.TempDir(), state: t.TempDir(), snapshot: filepath.Join(t.TempDir(), "snapshot.json")}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if !strings.HasPrefix(key, "GIT_") {
			r.env = append(r.env, entry)
		}
	}
	r.env = append(r.env, "HOME="+t.TempDir(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
	r.git("init", "--quiet")
	r.git("config", "user.name", "Runtime Test")
	r.git("config", "user.email", "runtime@example.invalid")
	r.git("config", "commit.gpgsign", "false")
	r.git("config", "core.hooksPath", t.TempDir())
	return r
}

func (r *runtimeCLI) write(path, body string) {
	r.t.Helper()
	p := filepath.Join(r.repo, path)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *runtimeCLI) setSnapshot(snap tokenize.SnapshotV2) {
	r.t.Helper()
	b, err := json.Marshal(snap)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(r.snapshot, b, 0600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *runtimeCLI) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.repo}, args...)...)
	cmd.Env = r.env
	b, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v %s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

func (r *runtimeCLI) run(stdin any, want int, args ...string) []byte {
	r.t.Helper()
	cmd := exec.Command(r.bin, args...)
	cmd.Env = r.env
	if stdin != nil {
		b, raw := stdin.([]byte)
		if !raw {
			var err error
			b, err = json.Marshal(stdin)
			if err != nil {
				r.t.Fatal(err)
			}
		}
		cmd.Stdin = bytes.NewReader(b)
	}
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if e, ok := err.(*exec.ExitError); ok {
			code = e.ExitCode()
		} else {
			r.t.Fatal(err)
		}
	}
	r.t.Logf("%s: exit=%d", strings.Join(args, " "), code)
	if code != want {
		r.t.Fatalf("exit=%d want=%d stdout=%s stderr=%s", code, want, out.Bytes(), stderr.Bytes())
	}
	return out.Bytes()
}

func (r *runtimeCLI) mutateState(host string, update func(*fsm.SessionStateV2)) {
	r.t.Helper()
	st := r.load(host)
	update(&st)
	paths, err := filepath.Glob(filepath.Join(r.state, "sessions", host+"-*.json"))
	if err != nil || len(paths) != 1 {
		r.t.Fatalf("session paths: %v %v", paths, err)
	}
	b, err := json.Marshal(st)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(paths[0], b, 0600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *runtimeCLI) event(host, name string, payload any, want int, extra ...string) []byte {
	r.t.Helper()
	args := []string{"event", "--host", host, "--event", name, "--root", r.repo, "--state-dir", r.state, "--snapshot", r.snapshot}
	return r.run(payload, want, append(args, extra...)...)
}

func (r *runtimeCLI) claude(name, path string, extra map[string]any) []byte {
	r.t.Helper()
	p := map[string]any{"hook_event_name": name, "session_id": "runtime-claude", "tool_name": "Write", "tool_input": map[string]any{"file_path": path}}
	for k, v := range extra {
		p[k] = v
	}
	return r.event("claude", name, p, 0)
}

func (r *runtimeCLI) load(host string) fsm.SessionStateV2 {
	r.t.Helper()
	paths, err := filepath.Glob(filepath.Join(r.state, "sessions", host+"-*.json"))
	if err != nil || len(paths) != 1 {
		r.t.Fatalf("session paths=%v err=%v", paths, err)
	}
	b, err := os.ReadFile(paths[0])
	if err != nil {
		r.t.Fatal(err)
	}
	var st fsm.SessionStateV2
	if err := json.Unmarshal(b, &st); err != nil {
		r.t.Fatal(err)
	}
	return st
}

func TestRuntimeCLIEntrySubjects(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	t.Run("TestPartialStagingStopVsPreCommitAuditDistinctVersions", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.claude("SessionStart", "", nil)
		r.write("client.go", runtimeRiskGo)
		r.git("add", "--", "client.go")
		r.write("client.go", runtimeCleanGo)
		indexBefore := r.git("write-tree")
		r.claude("Stop", "", nil)
		out := r.event("git", "pre-commit", nil, 2)
		if !bytes.Contains(out, []byte("client.go")) || !bytes.Contains(out, []byte(indexBefore)) {
			t.Fatalf("missing audited object/address: %s", out)
		}
		if r.git("write-tree") != indexBefore {
			t.Fatal("audit changed staged tree")
		}
		r.write("client.go", runtimeCleanGo)
		r.git("add", "--", "client.go")
		r.write("client.go", runtimeRiskGo)
		r.claude("PostToolUse", "client.go", nil)
		stop := r.claude("Stop", "", nil)
		if !bytes.Contains(stop, []byte("未闭合")) {
			t.Fatalf("Stop did not audit worktree: %s", stop)
		}
		r.event("git", "pre-commit", nil, 0)
	})
	t.Run("TestPrePushAndCIAuditCommittedVersion", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("client.go", runtimeRiskGo)
		r.git("add", "--", "client.go")
		r.git("commit", "--quiet", "-m", "Static review fixture")
		committed := r.git("rev-parse", "HEAD^{tree}")
		r.write("client.go", runtimeCleanGo)
		r.git("add", "--", "client.go")
		for _, host := range []string{"git", "ci"} {
			name := "pre-push"
			if host == "ci" {
				name = "ci-gate"
			}
			out := r.event(host, name, nil, 2)
			if !bytes.Contains(out, []byte(committed)) || !bytes.Contains(out, []byte("client.go")) {
				t.Fatalf("missing committed subject: %s", out)
			}
		}
		r.git("commit", "--quiet", "-m", "Clean fixture")
		r.write("client.go", runtimeRiskGo)
		r.git("add", "--", "client.go")
		r.event("git", "pre-push", nil, 0)
		r.event("ci", "ci-gate", nil, 0)
	})
	t.Run("TestPrePushReadsSelectedRefInsteadOfHEAD", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("client.go", runtimeRiskGo)
		r.git("add", "--", "client.go")
		r.git("commit", "--quiet", "-m", "Review branch fixture")
		riskCommit := r.git("rev-parse", "HEAD")
		riskTree := r.git("rev-parse", "HEAD^{tree}")
		r.write("client.go", runtimeCleanGo)
		r.git("add", "--", "client.go")
		r.git("commit", "--quiet", "-m", "Clean HEAD fixture")
		line := "refs/heads/review " + riskCommit + " refs/heads/review " + strings.Repeat("0", 40) + "\n"
		out := r.event("git", "pre-push", []byte(line), 2)
		if !bytes.Contains(out, []byte(riskTree)) {
			t.Fatalf("selected ref not reviewed: %s", out)
		}
		r.event("git", "pre-push", []byte("(delete) "+strings.Repeat("0", 40)+" refs/heads/review "+riskCommit+"\n"), 0)
		r.event("git", "pre-push", []byte("invalid ref update\n"), 2)
	})
	t.Run("TestGateClassificationUsesSubjectAttributes", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("client.go", runtimeRiskGo)
		r.git("add", "--", "client.go")
		r.write(".gitattributes", "client.go linguist-generated=true\n")
		r.event("git", "pre-commit", nil, 2)
		r.git("add", "--", ".gitattributes")
		r.write(".gitattributes", "")
		r.event("git", "pre-commit", nil, 0)
	})
	t.Run("TestHardBlockRequiresTrackARuleOrPolicy", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("client.go", runtimeRiskGo)
		r.git("add", "--", "client.go")
		var snap tokenize.SnapshotV2
		b, err := os.ReadFile(r.snapshot)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &snap); err != nil {
			t.Fatal(err)
		}
		snap.L1Cards[0].Activation.TriggerSpecs[0].TrackARuleID = ""
		r.setSnapshot(snap)
		r.event("git", "pre-commit", nil, 0)
		if err := os.WriteFile(r.snapshot, []byte("{"), 0600); err != nil {
			t.Fatal(err)
		}
		r.event("git", "pre-commit", nil, 2)
	})
}

func (r *runtimeCLI) agy(name string, extra map[string]any) []byte {
	r.t.Helper()
	p := map[string]any{"hookEventName": name, "conversationId": "runtime-agy"}
	for k, v := range extra {
		p[k] = v
	}
	return r.event("agy", name, p, 0)
}

func runtimePlaybook() tokenize.PlaybookV2 {
	return tokenize.PlaybookV2{PlaybookID: "playbook.cache.review", Status: "active", SceneTag: "cache.negative_and_invalidation", CooldownScope: "once_per_session", CanonicalShortProjection: "Review cache result handling", IntentSignals: tokenize.IntentSignalsV2{StrongSignals: []string{"空值缓存", "ttl"}, WeakSignals: []string{"缓存", "失效"}, NegativeContext: []string{"go build", "CI 超时", "deadline 是周五"}, MinWeightedScore: 1}, LateBindingHints: tokenize.LateBindingHintsV2{PathHints: []string{"**/order_cache.go"}}}
}

func TestRuntimeCLIStateRegression(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	t.Run("TestS2DenyOnlyForCommittedMigration", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("migrations/0003_order_history.sql", "CREATE TABLE order_history (id int);\n")
		r.git("add", "--", "migrations/0003_order_history.sql")
		r.git("commit", "--quiet", "-m", "Historical fixture")
		r.setSnapshot(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "migration-policy"})
		out := r.agy("PreToolUse", map[string]any{"toolCall": map[string]any{"name": "edit_file", "args": map[string]any{"Path": "migrations/0003_order_history.sql"}}})
		if bytes.Contains(out, []byte(`"deny"`)) {
			t.Fatalf("blocked without Track A/policy authority: %s", out)
		}
		r.setSnapshot(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "migration-policy", L1Cards: []tokenize.CardV2{{CardID: "card.migration", Status: "active", SeverityHint: "block", Activation: &tokenize.ReactiveActivationV2{TriggerSpecs: []tokenize.TriggerSpecV2{{Kind: "contract_path", ResponseMode: "hard_block", PathGlobs: []string{"migrations/*.sql"}, PolicyRuleRef: "project.migrations.immutable"}}}}}})
		out = r.agy("PreToolUse", map[string]any{"toolCall": map[string]any{"name": "edit_file", "args": map[string]any{"Path": "migrations/0003_order_history.sql"}}})
		if !bytes.Contains(out, []byte(`"deny"`)) {
			t.Fatalf("committed migration was allowed: %s", out)
		}
		r.write("migrations/0004_new.sql", "CREATE TABLE next_order (id int);\n")
		r.git("add", "--", "migrations/0004_new.sql")
		out = r.agy("PreToolUse", map[string]any{"toolCall": map[string]any{"name": "edit_file", "args": map[string]any{"Path": "migrations/0004_new.sql"}}})
		if bytes.Contains(out, []byte(`"deny"`)) {
			t.Fatalf("NEG-09 staged new migration blocked: %s", out)
		}
	})
	t.Run("TestS2MigrationBaselineInLinkedWorktree", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.git("branch", "-M", "main")
		const historical = "migrations/0003_order_history.sql"
		const draft = "migrations/0004_new.sql"
		r.write(historical, "CREATE TABLE order_history (id int);\n")
		r.git("add", "--", historical)
		r.git("commit", "--quiet", "-m", "Published migration")
		r.git("update-ref", "refs/remotes/origin/main", "HEAD")
		linked := filepath.Join(t.TempDir(), "feature")
		r.git("worktree", "add", "--quiet", "-b", "feature/migration-draft", linked)
		r.repo = linked
		r.write(draft, "CREATE TABLE next_order (id int);\n")
		r.git("add", "--", draft)
		r.git("commit", "--quiet", "-m", "Branch-only draft")
		r.setSnapshot(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "migration-baseline", L1Cards: []tokenize.CardV2{{
			CardID: "card.migration", Status: "active", SeverityHint: "block",
			Activation: &tokenize.ReactiveActivationV2{TriggerSpecs: []tokenize.TriggerSpecV2{{
				Kind: "contract_path", ResponseMode: "hard_block", PathGlobs: []string{"migrations/*.sql", "contracts/*.json"}, PolicyRuleRef: "project.migrations.immutable",
			}}},
		}}})
		for _, tc := range []struct{ path, wireDecision string }{
			{historical, "deny"},
			{draft, ""}, // Claude hook allows by omitting permissionDecision.
			{"contracts/new.json", "deny"},
		} {
			out := r.claude("PreToolUse", tc.path, nil)
			var response struct {
				Hook struct {
					Decision string `json:"permissionDecision"`
					Reason   string `json:"permissionDecisionReason"`
				} `json:"hookSpecificOutput"`
			}
			if err := json.Unmarshal(out, &response); err != nil {
				t.Fatalf("%s: bad hook response %s: %v", tc.path, out, err)
			}
			if response.Hook.Decision != tc.wireDecision || (tc.wireDecision == "deny" && !strings.Contains(response.Hook.Reason, "S2 hard_block [card.migration]")) {
				t.Errorf("%s: want wire decision %q, got %s", tc.path, tc.wireDecision, out)
			}
		}
	})
	t.Run("TestS2MigrationLifecycleThroughAliases", func(t *testing.T) {
		testRuntimeS2MigrationLifecycle(t, bin)
	})
	t.Run("TestS2PreservesToolParentTraversal", func(t *testing.T) {
		testRuntimeS2Parents(t, bin)
	})
	t.Run("TestParseFailureDoesNotAutoResolveAndReintroduce", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("client.go", runtimeRiskGo)
		if out := r.claude("PostToolUse", "client.go", nil); !bytes.Contains(out, []byte("missing_deadline_propagation")) {
			t.Fatalf("no first fire: %s", out)
		}
		first := r.load("claude")
		trusted := *first.FileFingerprints["client.go"].LastTrustedBlobSHA256
		r.write("client.go", "package sample\nfunc client( {\n")
		r.claude("PostToolUse", "client.go", nil)
		st := r.load("claude")
		if st.SyncOpenRequiredCount() != 1 || st.FileFingerprints["client.go"].ParseStatus != "syntax_error" || *st.FileFingerprints["client.go"].LastTrustedBlobSHA256 != trusted {
			t.Fatalf("parse failure cleared trusted state: %+v", st)
		}
		r.write("client.go", runtimeRiskGo)
		if out := r.claude("PostToolUse", "client.go", nil); bytes.Contains(out, []byte("missing_deadline_propagation")) {
			t.Fatalf("restored risk re-fired: %s", out)
		}
		r.write("client.go", runtimeCleanGo)
		r.claude("PostToolUse", "client.go", nil)
		st = r.load("claude")
		if st.SyncOpenRequiredCount() != 1 {
			t.Fatal("resolved after one clean parse")
		}
		r.claude("PostToolUse", "client.go", nil)
		st = r.load("claude")
		if st.SyncOpenRequiredCount() != 0 {
			t.Fatal("did not resolve after two clean parses")
		}
		r.write("client.go", runtimeRiskGo)
		out := r.claude("PostToolUse", "client.go", nil)
		st = r.load("claude")
		if st.SyncOpenRequiredCount() != 1 || st.RuleInstances[0].FiredCount != 2 || !bytes.Contains(out, []byte("missing_deadline_propagation")) {
			t.Fatalf("reintroduced site failed to re-fire: %s %+v", out, st.RuleInstances)
		}
	})
	t.Run("TestTwoCleanParsesMustBeConsecutive", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		for _, body := range []string{runtimeRiskGo, runtimeCleanGo, "package sample\nfunc broken( {", runtimeCleanGo} {
			r.write("client.go", body)
			r.claude("PostToolUse", "client.go", nil)
		}
		st := r.load("claude")
		if st.SyncOpenRequiredCount() != 1 {
			t.Fatal("syntax error counted toward consecutive clean parses")
		}
	})
	t.Run("TestSecondSiteSameFingerprintFires", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("client.go", runtimeRiskGo+"func other() { _ = http.Client{} }\n")
		r.claude("PostToolUse", "client.go", nil)
		st := r.load("claude")
		if st.SyncOpenRequiredCount() != 2 {
			t.Fatalf("two sites collapsed: %+v", st.RuleInstances)
		}
		r.write("client.go", runtimeRiskGo)
		r.claude("PostToolUse", "client.go", nil)
		r.claude("PostToolUse", "client.go", nil)
		st = r.load("claude")
		if st.SyncOpenRequiredCount() != 1 {
			t.Fatalf("fix-one-keep-one failed: %+v", st.RuleInstances)
		}
	})
	t.Run("TestFunctionSplitKeepsSiteIdentity", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("client.go", runtimeRiskGo)
		r.claude("PostToolUse", "client.go", nil)
		r.write("client.go", strings.ReplaceAll(runtimeRiskGo, "func client()", "func extracted()"))
		r.claude("PostToolUse", "client.go", nil)
		r.write("client.go", runtimeCleanGo)
		r.claude("PostToolUse", "client.go", nil)
		r.claude("PostToolUse", "client.go", nil)
		st := r.load("claude")
		if st.SyncOpenRequiredCount() != 0 {
			t.Fatalf("dangling pre-split obligation: %+v", st.RuleInstances)
		}
	})
	t.Run("TestForeignEditNotCreditedAsResolvedAcrossCLIProcesses", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("client.go", runtimeRiskGo)
		r.claude("PostToolUse", "client.go", nil)
		r.write("client.go", runtimeCleanGo)
		for i := 0; i < 2; i++ {
			r.claude("PreToolUse", "client.go", map[string]any{"tool_use_id": "our-edit"})
			r.claude("PostToolUse", "client.go", map[string]any{"tool_use_id": "our-edit"})
		}
		st := r.load("claude")
		if st.SyncOpenRequiredCount() != 1 {
			t.Fatalf("foreign removal credited to this edit: %+v", st.RuleInstances)
		}
	})
	t.Run("TestRenameMigratesRuleInstance", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("client.go", runtimeRiskGo)
		r.git("add", "--", "client.go")
		r.git("commit", "--quiet", "-m", "Move fixture")
		r.claude("PostToolUse", "client.go", nil)
		r.git("mv", "client.go", "renamed.go")
		r.claude("PostToolUse", "", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "git mv client.go renamed.go"}})
		st := r.load("claude")
		if st.SyncOpenRequiredCount() != 1 || !strings.HasPrefix(st.RuleInstances[0].ScopeKey, "renamed.go::") {
			t.Fatalf("rename lost attribution: %+v", st.RuleInstances)
		}
		if _, ok := st.FileFingerprints["client.go"]; ok {
			t.Fatal("old path retained")
		}
	})
	t.Run("TestAgyQueueSameTurnAndAtMostOnce", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.agy("PreInvocation", map[string]any{"invocationNum": 0, "lastUserInput": "改下这个 bug"})
		r.write("client.go", runtimeRiskGo)
		out := r.agy("PostToolUse", map[string]any{"stepIdx": 3, "toolCall": map[string]any{"name": "edit_file", "id": "call-3", "args": map[string]any{"Path": "client.go"}}})
		if strings.TrimSpace(string(out)) != "{}" {
			t.Fatalf("PostToolUse overwrote result: %s", out)
		}
		st := r.load("agy")
		if len(st.PendingInjections) != 1 || st.PendingInjections[0].ValidTurn != st.PendingInjections[0].CreatedAtTurn {
			t.Fatalf("invalid queue: %+v", st.PendingInjections)
		}
		out = r.agy("PreInvocation", map[string]any{"invocationNum": 1})
		if !bytes.Contains(out, []byte("missing_deadline_propagation")) {
			t.Fatalf("no queued output: %s", out)
		}
		out = r.agy("PreInvocation", map[string]any{"invocationNum": 2})
		if strings.TrimSpace(string(out)) != "{}" {
			t.Fatalf("duplicate queue delivery: %s", out)
		}
		r.write("other.go", strings.ReplaceAll(runtimeRiskGo, "client", "other"))
		r.agy("PostToolUse", map[string]any{"stepIdx": 4, "toolCall": map[string]any{"name": "edit_file", "id": "call-4", "args": map[string]any{"Path": "other.go"}}})
		r.agy("Stop", map[string]any{"terminationReason": "MAX_INVOCATIONS", "fullyIdle": true})
		r.agy("PreInvocation", map[string]any{"invocationNum": 0})
		out = r.agy("PreInvocation", map[string]any{"invocationNum": 1})
		if strings.TrimSpace(string(out)) != "{}" {
			t.Fatalf("queue crossed turns: %s", out)
		}
		st = r.load("agy")
		if len(st.PendingInjections) != 2 || st.PendingInjections[1].DeliveryState != "dropped_turn_ended" {
			t.Fatalf("loss not recorded: %+v", st.PendingInjections)
		}
	})
	t.Run("TestStopAdvisoryAndLoopGuards", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("client.go", runtimeRiskGo)
		r.claude("PostToolUse", "client.go", nil)
		out := r.claude("Stop", "", nil)
		if bytes.Contains(out, []byte(`"block"`)) {
			t.Fatalf("advisory blocked: %s", out)
		}
		p := map[string]any{"hook_event_name": "Stop", "session_id": "runtime-claude"}
		out = r.event("claude", "Stop", p, 0, "--stop-mode", "enforce")
		if !bytes.Contains(out, []byte(`"block"`)) {
			t.Fatalf("explicit enforce not applied: %s", out)
		}
		p["stop_hook_active"] = true
		out = r.event("claude", "Stop", p, 0, "--stop-mode", "enforce")
		if bytes.Contains(out, []byte(`"block"`)) {
			t.Fatalf("loop guard blocked: %s", out)
		}
		out = r.claude("Stop", "", nil)
		if bytes.Contains(out, []byte(`"block"`)) {
			t.Fatalf("stale enforce mode overrode default advisory: %s", out)
		}
		r.agy("PostToolUse", map[string]any{"toolCall": map[string]any{"name": "edit_file", "args": map[string]any{"Path": "client.go"}}})
		out = r.event("agy", "Stop", map[string]any{"hookEventName": "Stop", "conversationId": "runtime-agy", "terminationReason": "NO_TOOL_CALL", "fullyIdle": true}, 0, "--stop-mode", "enforce")
		if !bytes.Contains(out, []byte(`"continue"`)) {
			t.Fatalf("AGY guard fixture has no enforceable obligation: %s", out)
		}
		for _, reason := range []string{"MAX_INVOCATIONS", "MAX_FORCED_INVOCATIONS", "MAX_TOKEN_BUDGET_EXCEEDED", "ERROR", "USER_CANCELED", "TERMINAL_STEP_TYPE", "TERMINAL_CUSTOM_HOOK", "INJECTED_RESPONSE"} {
			p := map[string]any{"hookEventName": "Stop", "conversationId": "runtime-agy", "terminationReason": reason, "fullyIdle": true}
			out = r.event("agy", "Stop", p, 0, "--stop-mode", "enforce")
			if !bytes.Contains(out, []byte(`"allow"`)) {
				t.Fatalf("termination %s blocked: %s", reason, out)
			}
		}
		for _, flags := range []map[string]any{{"fullyIdle": false}, {"fullyIdle": true, "continuationActive": true}} {
			p := map[string]any{"hookEventName": "Stop", "conversationId": "runtime-agy", "terminationReason": "NO_TOOL_CALL"}
			for k, v := range flags {
				p[k] = v
			}
			out = r.event("agy", "Stop", p, 0, "--stop-mode", "enforce")
			if !bytes.Contains(out, []byte(`"allow"`)) {
				t.Fatalf("active continuation or non-idle host blocked: %s", out)
			}
		}
	})
	t.Run("TestIntentBoundaryAndLateBinding", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		pb := runtimePlaybook()
		r.setSnapshot(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "runtime-playbooks", L1ScenePlaybooks: []tokenize.PlaybookV2{pb}})
		for _, prompt := range []string{"改下这个 bug", "bottleneck little settle", "清 go build 缓存", "CI 超时", "deadline 是周五", "只讲缓存"} {
			out := r.claude("UserPromptSubmit", "", map[string]any{"prompt": prompt})
			if bytes.Contains(out, []byte(pb.CanonicalShortProjection)) {
				t.Fatalf("false positive for %s: %s", prompt, out)
			}
		}
		r.write("order_cache.go", runtimeCleanGo)
		out := r.claude("PostToolUse", "order_cache.go", nil)
		if !bytes.Contains(out, []byte(pb.CanonicalShortProjection)) {
			t.Fatalf("S3 did not recover scene: %s", out)
		}
		out = r.claude("PostToolUse", "order_cache.go", nil)
		if bytes.Contains(out, []byte(pb.CanonicalShortProjection)) {
			t.Fatalf("late-binding cooldown ignored: %s", out)
		}
		st := r.load("claude")
		if st.SyncOpenRequiredCount() != 0 {
			t.Fatal("scene intent armed a required obligation")
		}
	})
}

func testRuntimeS2MigrationLifecycle(t *testing.T, bin string) {
	const historical = "migrations/V0001_init.sql"
	const draft = "migrations/V0002_draft.sql"
	const card = "card.storage.zero_downtime_ddl_migration"
	r := initRuntimeCLI(t, bin)
	snapshot, err := filepath.Abs(filepath.Join("..", "..", "..", "catalog", "cards-v2.snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	r.snapshot = snapshot
	r.git("symbolic-ref", "HEAD", "refs/heads/main")
	check := func(stage, tool, path, want string) {
		t.Helper()
		if !filepath.IsAbs(path) {
			path = filepath.Join(r.repo, path)
		}
		out := r.claude("PreToolUse", path, map[string]any{"tool_name": tool, "cwd": r.repo})
		var response struct {
			Hook struct {
				Event    string `json:"hookEventName"`
				Decision string `json:"permissionDecision"`
				Reason   string `json:"permissionDecisionReason"`
			} `json:"hookSpecificOutput"`
		}
		if err := json.Unmarshal(out, &response); err != nil {
			t.Fatalf("%s: bad hook response %s: %v", stage, out, err)
		}
		validEvent := response.Hook.Event == "PreToolUse" || (want == "" && bytes.Equal(bytes.TrimSpace(out), []byte("{}")))
		if !validEvent || response.Hook.Decision != want ||
			(want == "deny" && !strings.Contains(response.Hook.Reason, "S2 hard_block ["+card+"]")) {
			t.Errorf("%s: want PreToolUse decision %q, got %s", stage, want, out)
		}
	}

	check("before first write", "Write", historical, "")
	r.write(historical, "CREATE TABLE initial (id int);\n")
	check("untracked first migration", "Edit", historical, "")
	r.git("add", "--", historical)
	check("staged first migration", "Edit", historical, "")
	r.git("commit", "--quiet", "-m", "Publish initial migration")
	check("published first migration", "Edit", historical, "deny")
	r.git("update-ref", "refs/remotes/origin/main", "HEAD")
	primary := r.repo
	linked := filepath.Join(t.TempDir(), "feature")
	r.git("worktree", "add", "--quiet", "-b", "feature/migration-alias", linked)
	r.repo = linked
	r.write(draft, "CREATE TABLE draft (id int);\n")
	for link, target := range map[string]string{
		"migrations/historical_alias.sql": filepath.Base(historical),
		"migrations/draft_alias.sql":      filepath.Base(draft),
		"linked_initial.txt":              historical,
	} {
		if err := os.Symlink(target, filepath.Join(r.repo, link)); err != nil {
			t.Fatal(err)
		}
	}
	r.git("add", "--", "migrations", "linked_initial.txt")
	r.git("commit", "--quiet", "-m", "Draft and in-worktree links")
	check("linked worktree historical migration", "Edit", historical, "deny")
	check("absolute path with repeated separators", "Edit", r.repo+"//"+historical, "deny")
	check("linked worktree unpublished draft", "Edit", draft, "")
	check("symlink to historical migration", "Edit", "migrations/historical_alias.sql", "deny")
	check("symlink outside migration glob", "MultiEdit", "linked_initial.txt", "deny")
	check("symlink to unpublished draft", "Edit", "migrations/draft_alias.sql", "")

	const mixedCase = "MIGRATIONS/v0001_init.SQL"
	upperRoot := filepath.Join(filepath.Dir(linked), "FEATURE")
	rootInfo, err := os.Stat(linked)
	if err != nil {
		t.Fatal(err)
	}
	upperInfo, err := os.Stat(upperRoot)
	if os.IsNotExist(err) {
		// A different directory with the same folded name is not a root alias.
		other := r.repo
		r.repo = upperRoot
		r.write(historical, "CREATE TABLE outside (id int);\n")
		r.repo = other
		check("case-sensitive outside directory", "Edit", filepath.Join(upperRoot, historical), "")
	} else if err == nil && os.SameFile(rootInfo, upperInfo) {
		check("same worktree under a different root spelling", "Edit", filepath.Join(upperRoot, historical), "deny")
	} else {
		t.Fatalf("could not establish worktree root identity: %v", err)
	}
	actual, err := os.Stat(filepath.Join(r.repo, historical))
	if err != nil {
		t.Fatal(err)
	}
	alias, err := os.Stat(filepath.Join(r.repo, mixedCase))
	aliasDecision := ""
	if os.IsNotExist(err) {
		r.write(mixedCase, "CREATE TABLE independent (id int);\n")
		check("distinct path on case-sensitive volume", "Edit", mixedCase, "")
		if err := os.Remove(filepath.Join(r.repo, mixedCase)); err != nil {
			t.Fatal(err)
		}
	} else if err == nil && os.SameFile(actual, alias) {
		aliasDecision = "deny"
		check("actual directory and filename case alias", "Edit", mixedCase, aliasDecision)
	} else {
		t.Fatalf("could not establish case behavior: %v", err)
	}

	const renamed = "migrations/V0001_init.SQL"
	r.git("mv", "--", historical, "migrations/intermediate.sql")
	r.git("mv", "--", "migrations/intermediate.sql", renamed)
	r.git("commit", "--quiet", "-m", "Store different case on the feature branch")
	check("case-only extension rename", "Edit", renamed, aliasDecision)

	r.git("rm", "--quiet", "--", renamed)
	r.git("commit", "--quiet", "-m", "Remove historical migration from feature")
	if _, err := os.Lstat(filepath.Join(r.repo, historical)); !os.IsNotExist(err) {
		t.Fatalf("historical path must be absent before the checks: %v", err)
	}
	check("first write after deletion", "Write", historical, "deny")
	check("first write with differently cased leaf", "Write", "migrations/v0001_init.sql", aliasDecision)
	check("first write with differently cased directory and extension", "Write", mixedCase, aliasDecision)
	check("dangling file link outside the migration glob", "Write", "linked_initial.txt", "deny")
	check("dangling file link within the migration glob", "Write", "migrations/historical_alias.sql", "deny")
	if aliasDecision == "deny" {
		check("dangling file link reached through the root alias", "Write", filepath.Join(upperRoot, "linked_initial.txt"), "deny")
	}
	if err := os.Symlink("migrations/V0003_new.sql", filepath.Join(r.repo, "linked_new.txt")); err != nil {
		t.Fatal(err)
	}
	check("dangling link to a new migration", "Write", "linked_new.txt", "")
	if err := os.Symlink(filepath.Base(draft), filepath.Join(r.repo, historical)); err != nil {
		t.Fatal(err)
	}
	check("published path now points at a draft", "Edit", historical, "deny")

	featureGitDir := r.git("rev-parse", "--absolute-git-dir")
	commonGitDir := r.git("rev-parse", "--path-format=absolute", "--git-common-dir")
	release := filepath.Join(filepath.Dir(linked), "release")
	r.repo = primary
	r.git("worktree", "add", "--quiet", "-b", "release/v1", release)
	r.repo = release
	r.write(draft, "CREATE TABLE released (id int);\n")
	r.git("add", "--", draft)
	r.git("commit", "--quiet", "-m", "Commit release-only migration")
	check("release with correct Git context", "Edit", draft, "deny")
	r.env = append(r.env, "GIT_DIR="+featureGitDir, "GIT_COMMON_DIR="+commonGitDir, "GIT_WORK_TREE="+linked)
	check("release with inherited feature worktree context", "Edit", draft, "deny")
	r.repo = linked
	check("same path is still a draft on feature", "Edit", draft, "")
}

func testRuntimeS2Parents(t *testing.T, bin string) {
	r := newRuntimeCLI(t, bin)
	snapshot, err := filepath.Abs(filepath.Join("..", "..", "..", "catalog", "cards-v2.snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	r.snapshot = snapshot
	r.git("branch", "-M", "main")
	const historical = "migrations/V0001_init.sql"
	const draft = "migrations/V0002_draft.sql"
	r.write(historical, "CREATE TABLE initial (id int);\n")
	r.git("add", "--", historical)
	r.git("commit", "--quiet", "-m", "Publish initial migration")
	r.git("switch", "--quiet", "-c", "feature/parent-traversal")
	r.git("rm", "--quiet", "--", historical)
	r.write(draft, "CREATE TABLE draft (id int);\n")
	r.write("shadow/"+historical, "CREATE TABLE independent (id int);\n")
	r.git("add", "--", draft, "shadow/"+historical)
	r.git("commit", "--quiet", "-m", "Commit unpublished drafts and remove historical path")
	for _, dir := range []string{"migrations/nested", "shadow/migrations/nested"} {
		if err := os.MkdirAll(filepath.Join(r.repo, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		"linked_nested":         "migrations/nested",
		"migrations/link_draft": "../shadow/migrations/nested",
	} {
		if err := os.Symlink(target, filepath.Join(r.repo, link)); err != nil {
			t.Fatal(err)
		}
	}

	for _, leafLink := range []bool{false, true} {
		if leafLink {
			if err := os.Symlink(filepath.Base(draft), filepath.Join(r.repo, historical)); err != nil {
				t.Fatal(err)
			}
		}
		checkRuntimeS2ParentPaths(t, r, leafLink)
	}
}

func checkRuntimeS2ParentPaths(t *testing.T, r *runtimeCLI, leafLink bool) {
	t.Helper()
	for _, host := range []string{"claude", "agy", "codex"} {
		for _, tc := range []struct{ path, decision, reason string }{
			{"linked_nested/../V0001_init.sql", "deny", "S2 hard_block [card.storage.zero_downtime_ddl_migration]"},
			{"linked_nested/../V0002_draft.sql", "allow", ""},
			{"migrations/link_draft/../V0001_init.sql", "allow", ""},
			{"linked_nested/../../../outside.sql", "deny", "worktree"},
		} {
			if leafLink && tc.path != "linked_nested/../V0001_init.sql" {
				continue
			}
			for _, absolute := range []bool{false, true} {
				path := tc.path
				if absolute {
					path = r.repo + "/" + path // Join would erase the input under test.
				}
				var raw []byte
				switch host {
				case "claude":
					tool := "Write"
					if absolute {
						tool = "Edit"
					}
					raw = r.claude("PreToolUse", path, map[string]any{"tool_name": tool})
				case "agy":
					tool, key := "write_file", "Path"
					if absolute {
						tool, key = "replace_file_content", "TargetFile"
					}
					raw = r.agy("PreToolUse", map[string]any{"toolCall": map[string]any{
						"name": tool, "args": map[string]any{key: path},
					}})
				case "codex":
					// Keep the legacy spelling collision. For the linked leaf,
					// add a second spelling of the same physical draft after it.
					patch := "*** Begin Patch\n*** Update File: " + filepath.Base(tc.path) + "\n*** Add File: " + path + "\n"
					if leafLink {
						patch += "*** Update File: linked_nested/../V0002_draft.sql\n"
					}
					raw = r.event(host, "PreToolUse", map[string]any{
						"hook_event_name": "PreToolUse", "session_id": "parent-traversal", "tool_name": "apply_patch",
						"tool_input": map[string]any{"command": patch + "*** End Patch\n"},
					}, 0)
				}
				var response struct {
					Decision string `json:"decision"`
					Reason   string `json:"reason"`
					Hook     struct {
						Decision string `json:"permissionDecision"`
						Reason   string `json:"permissionDecisionReason"`
					} `json:"hookSpecificOutput"`
				}
				if err := json.Unmarshal(raw, &response); err != nil {
					t.Fatalf("%s %q: bad hook response %s: %v", host, path, raw, err)
				}
				decision, reason := response.Decision, response.Reason
				if host != "agy" {
					decision, reason = response.Hook.Decision, response.Hook.Reason
					if decision == "" {
						decision = "allow"
					}
				}
				if decision != tc.decision || !strings.Contains(reason, tc.reason) {
					t.Errorf("%s %q: want %s (%s), got %s", host, path, tc.decision, tc.reason, raw)
				}
			}
		}
	}
}

func TestRuntimeCLIHostRegression(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	t.Run("TestRunCommandEditDetectedInUntrackedDirectory", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.claude("SessionStart", "", nil)
		r.write("new_service/client.go", runtimeRiskGo)
		out := r.claude("PostToolUse", "", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "edit new_service/client.go"}, "tool_response": map[string]any{"exit_code": 0}})
		if !bytes.Contains(out, []byte("missing_deadline_propagation")) {
			t.Fatalf("untracked directory hid source from command scan: %s", out)
		}
	})
	t.Run("TestQueueLossRecordedOnInvalidOutput", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.agy("PreInvocation", map[string]any{"invocationNum": 0})
		r.write("client.go", runtimeRiskGo)
		r.agy("PostToolUse", map[string]any{"toolCall": map[string]any{"name": "edit_file", "args": map[string]any{"Path": "client.go"}}})
		r.mutateState("agy", func(st *fsm.SessionStateV2) { st.PendingInjections[0].PayloadMarkdown = " " })
		if err := os.Remove(r.snapshot); err != nil {
			t.Fatal(err)
		}
		out := r.agy("PreInvocation", map[string]any{"invocationNum": 1})
		if strings.TrimSpace(string(out)) != "{}" {
			t.Fatalf("invalid queue emitted: %s", out)
		}
		st := r.load("agy")
		if st.PendingInjections[0].DeliveryState != "dropped_invalid_output" {
			t.Fatalf("false delivery receipt: %+v", st.PendingInjections)
		}
	})
	t.Run("TestS4GoAndSQLIsolation", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.setSnapshot(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "runtime-debug", L1Cards: []tokenize.CardV2{
			{CardID: "card.go.deadlock", Title: "Go goroutine diagnosis", Status: "active", ApplicableLanguages: []string{"go"}, ShortProjectionText: "GO_RUNTIME_ADVICE", Activation: &tokenize.ReactiveActivationV2{TriggerSpecs: []tokenize.TriggerSpecV2{{Kind: "error_pattern", ResponseMode: "nudge_inject", ErrorSignatures: []string{"go_runtime_deadlock", "data_race"}}}}},
			{CardID: "card.sql.deadlock", Title: "SQL transaction diagnosis", Status: "active", ApplicableLanguages: []string{"go", "sql"}, ShortProjectionText: "SQL_TX_ADVICE", Activation: &tokenize.ReactiveActivationV2{TriggerSpecs: []tokenize.TriggerSpecV2{{Kind: "error_pattern", ResponseMode: "nudge_inject", ErrorSignatures: []string{"sql_tx_deadlock"}}}}},
		}})
		for _, tc := range []struct{ session, errorText, want, absent string }{
			{"go-deadlock", "fatal error: all goroutines are asleep - deadlock!", "GO_RUNTIME_ADVICE", "SQL_TX_ADVICE"},
			{"go-race", "WARNING: DATA RACE", "GO_RUNTIME_ADVICE", "SQL_TX_ADVICE"},
			{"sql-deadlock", "Error 1213: Deadlock found when trying to get lock", "SQL_TX_ADVICE", "GO_RUNTIME_ADVICE"},
		} {
			out := r.event("claude", "PostToolUseFailure", map[string]any{"hook_event_name": "PostToolUseFailure", "session_id": tc.session, "tool_name": "Bash", "error": "Exit code 1\n" + tc.errorText}, 0)
			if !bytes.Contains(out, []byte(tc.want)) || bytes.Contains(out, []byte(tc.absent)) || !bytes.Contains(out, []byte("l2_status=not_enabled")) || !json.Valid(out) {
				t.Fatalf("wrong debug domain: %s", out)
			}
		}
		out := r.event("claude", "PostToolUseFailure", map[string]any{"hook_event_name": "PostToolUseFailure", "session_id": "tail-only", "tool_name": "Bash", "error": "Exit code 1\nWARNING: DATA RACE\n" + strings.Repeat("normal output\n", 65)}, 0)
		if bytes.Contains(out, []byte("GO_RUNTIME_ADVICE")) {
			t.Fatalf("matched outside tail: %s", out)
		}
		fullCard := strings.Repeat("x", 875)
		if tokenize.CountTokens(fullCard).Tokens != tokenize.DefaultCardMaxTokens {
			t.Fatal("fixture is not a full card")
		}
		r.setSnapshot(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "runtime-debug-full-card", L1Cards: []tokenize.CardV2{
			{CardID: "card.go.full", Status: "active", ApplicableLanguages: []string{"go"}, ShortProjectionText: fullCard, Activation: &tokenize.ReactiveActivationV2{TriggerSpecs: []tokenize.TriggerSpecV2{{Kind: "error_pattern", ResponseMode: "nudge_inject", ErrorSignatures: []string{"data_race"}}}}},
		}})
		out = r.event("claude", "PostToolUseFailure", map[string]any{"hook_event_name": "PostToolUseFailure", "session_id": "full-card", "tool_name": "Bash", "error": "Exit code 1\nWARNING: DATA RACE"}, 0)
		if !json.Valid(out) || !bytes.Contains(out, []byte(fullCard)) || !bytes.Contains(out, []byte("l2_status=not_enabled")) {
			t.Fatalf("status header suppressed a full card: %s", out)
		}
	})
	t.Run("TestAgyS4NeverGuessesUncorrelatedFailure", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		transcript := filepath.Join(t.TempDir(), "transcript.jsonl")
		if err := os.WriteFile(transcript, []byte("{\"step_index\":4,\"exit_code\":1,\"content\":\"WARNING: DATA RACE\"}\n"), 0600); err != nil {
			t.Fatal(err)
		}
		r.agy("PostToolUse", map[string]any{"stepIdx": 5, "transcriptPath": transcript, "toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "go test"}}})
		out := r.agy("PreInvocation", map[string]any{"invocationNum": 1})
		st := r.load("agy")
		if strings.TrimSpace(string(out)) != "{}" || len(st.PendingInjections) != 0 || len(st.RuleInstances) != 0 {
			t.Fatalf("guessed previous failure: %s %+v", out, st)
		}
	})
	t.Run("TestS5FastPathNotTakenAfterExternalEdit", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.claude("SessionStart", "", nil)
		baseline := r.load("claude").StopGuard.LastWorktreeSHA
		r.write("client.go", runtimeRiskGo)
		index := r.git("write-tree")
		out := r.claude("Stop", "", nil)
		st := r.load("claude")
		if st.SyncOpenRequiredCount() != 1 || !bytes.Contains(out, []byte("未闭合")) || st.StopGuard.LastWorktreeSHA == nil || *baseline == *st.StopGuard.LastWorktreeSHA {
			t.Fatalf("external edit fast-returned: %s %+v", out, st.StopGuard)
		}
		if r.git("write-tree") != index {
			t.Fatal("Stop mutated real index")
		}
	})
	t.Run("TestStopResolutionRearmsReintroducedSite", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("client.go", runtimeRiskGo)
		r.claude("PostToolUse", "client.go", nil)
		r.write("client.go", runtimeCleanGo)
		r.claude("Stop", "", nil)
		r.claude("Stop", "", nil)
		r.write("client.go", runtimeRiskGo)
		out := r.claude("PostToolUse", "client.go", nil)
		if !bytes.Contains(out, []byte("missing_deadline_propagation")) {
			t.Fatalf("S5 left stale reintroduction cooldown: %s", out)
		}
	})
	t.Run("TestPreExistingDirtyTreeMarkedNotCurrentTurn", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("client.go", runtimeRiskGo)
		r.claude("SessionStart", "", nil)
		r.claude("UserPromptSubmit", "", map[string]any{"prompt": "解释 Go context 原理"})
		out := r.claude("Stop", "", nil)
		st := r.load("claude")
		if st.StopGuard.BaselineDirtyFilesCount == 0 || (st.StopGuard.LastStopDecision != "noop" && !bytes.Contains(out, []byte("pre_existing_dirty"))) {
			t.Fatalf("dirty baseline attributed to turn: %s %+v", out, st.StopGuard)
		}
	})
	t.Run("TestSubagentContextGetsOwnPlaybook", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		pb := runtimePlaybook()
		r.setSnapshot(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "runtime-context", L1ScenePlaybooks: []tokenize.PlaybookV2{pb}})
		for _, agent := range []string{"", "child-1"} {
			out := r.claude("UserPromptSubmit", "", map[string]any{"prompt": "给服务加空值缓存", "agent_id": agent})
			if !bytes.Contains(out, []byte(pb.CanonicalShortProjection)) {
				t.Fatalf("context %s lost injection: %s", agent, out)
			}
		}
	})
	t.Run("TestOfflineDeepAuditShardsAndAvailableAnalyzer", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("service/go.mod", "module example.invalid/service\n\ngo 1.26.0\n")
		r.write("service/client.go", runtimeCleanGo)
		r.write("other/client.go", runtimeRiskGo)
		r.write("other/go.mod", "module example.invalid/other\n\ngo 1.26.0\n")
		r.write("other/broken.go", "package sample\nfunc broken( {\n")
		args := []string{"deep-audit", "--root", r.repo, "--snapshot", r.snapshot, "--modules", "service", "--langs", "go", "--json"}
		for _, offline := range []bool{true, false} {
			runArgs := append([]string{}, args...)
			if offline {
				runArgs = append(runArgs, "--no-external")
			}
			out := r.run(nil, 0, runArgs...)
			var report deepaudit.DeepAuditReport
			if err := json.Unmarshal(out, &report); err != nil {
				t.Fatal(err)
			}
			if report.FilesScanned != 1 || len(report.Modules) != 1 || report.Modules[0].Module != "service" {
				t.Fatalf("shard leaked: %s", out)
			}
			found := false
			for _, tool := range report.ExternalTools {
				if tool.Tool != "go_vet" {
					continue
				}
				found = true
				want := "completed"
				if offline {
					want = "not_run"
				}
				if string(tool.Status) != want {
					t.Fatalf("go vet status=%s want=%s detail=%s", tool.Status, want, tool.Detail)
				}
			}
			if !found {
				t.Fatalf("available analyzer omitted: %s", out)
			}
		}
	})
}

func TestRuntimeCLIHookRegression(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	t.Run("TestInstalledGitPreCommitPreservesIndex", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.git("config", "core.trustctime", "false")
		r.git("config", "core.checkStat", "minimal")
		r.write("racy.go", "package sample\nvar n = 1\n")
		racy := filepath.Join(r.repo, "racy.go")
		stamp := time.Unix(1700000000, 123456789)
		setTime := func(path string, at time.Time) {
			t.Helper()
			if err := os.Chtimes(path, at, at); err != nil {
				t.Fatal(err)
			}
		}
		setTime(racy, stamp)
		r.git("add", "--", "racy.go")
		r.git("commit", "--quiet", "-m", "Add tracked racy fixture")
		r.git("config", "--unset", "core.hooksPath")
		r.env = append(r.env, "GIT_OPTIONAL_LOCKS=1", "YCT_DEV_STATE_DIR="+r.state)
		r.run(nil, 0, "install-hooks", "--root", r.repo, "--scope", "project", "--hosts", "git", "--json")

		r.write("staged.go", "package sample\nvar staged = 1\n")
		r.git("add", "--", "staged.go")
		r.write("staged.go", "package sample\nvar staged = 2\n")
		r.write("racy.go", "package sample\nvar n = 2\n")
		setTime(racy, stamp)
		setTime(filepath.Join(r.repo, "client.go"), stamp.Add(10*time.Second))
		index := filepath.Join(r.repo, ".git", "index")
		setTime(index, stamp)
		snapshot := func() ([]byte, os.FileInfo, string) {
			t.Helper()
			if _, err := os.Lstat(index + ".lock"); !os.IsNotExist(err) {
				t.Fatalf("index lock present or could not be checked: %v", err)
			}
			b, err := os.ReadFile(index)
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(index)
			if err != nil {
				t.Fatal(err)
			}
			return b, info, r.git("--no-optional-locks", "ls-files", "--stage", "-z")
		}
		before, beforeInfo, beforeStaged := snapshot()
		racyInfo, err := os.Stat(racy)
		if err != nil || !racyInfo.ModTime().Equal(beforeInfo.ModTime()) || int64(len("package sample\nvar n = 1\n")) != racyInfo.Size() {
			t.Fatalf("same-time, same-size fixture not present: %v err=%v", racyInfo, err)
		}
		// 独立计算预期树。普通 write-tree 只能写到正对照使用的副本。
		expectedIndex := filepath.Join(t.TempDir(), "index")
		if err := os.WriteFile(expectedIndex, before, 0600); err != nil {
			t.Fatal(err)
		}
		ref := exec.Command("git", "--no-optional-locks", "write-tree")
		ref.Dir = r.repo
		ref.Env = append(r.env, "GIT_INDEX_FILE="+expectedIndex)
		wantTree, err := ref.CombinedOutput()
		if err != nil {
			t.Fatalf("compute expected staged tree: %v: %s", err, wantTree)
		}

		hook := exec.Command(filepath.Join(r.repo, ".git", "hooks", "pre-commit"))
		hook.Dir = r.repo
		hook.Env = append(r.env, "PATH="+filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := hook.CombinedOutput()
		want := "staged_tree_sha=" + strings.TrimSpace(string(wantTree)) + " required=0"
		if err != nil || !strings.Contains(string(out), want) {
			t.Fatalf("installed pre-commit: %v output=%s want %q", err, out, want)
		}
		after, afterInfo, afterStaged := snapshot()
		if sha256.Sum256(before) != sha256.Sum256(after) || !os.SameFile(beforeInfo, afterInfo) || !beforeInfo.ModTime().Equal(afterInfo.ModTime()) || beforeStaged != afterStaged {
			t.Fatalf("pre-commit changed the source index: sha256=%x -> %x, same inode=%v, mtime_ns=%d -> %d, same entries=%v",
				sha256.Sum256(before), sha256.Sum256(after), os.SameFile(beforeInfo, afterInfo), beforeInfo.ModTime().UnixNano(), afterInfo.ModTime().UnixNano(), beforeStaged == afterStaged)
		}
		t.Log(strings.TrimSpace(string(out)))

		status := strings.Split(r.git("status", "--porcelain"), "\n")
		// git() 删除首行的前导空格，此处验证路径与分期状态。
		if len(status) != 2 || status[0] != "M racy.go" || status[1] != "AM staged.go" {
			t.Fatalf("ordinary status did not see the racy and partially staged edits: %q", status)
		}
		control, controlInfo, controlStaged := snapshot()
		if sha256.Sum256(before) == sha256.Sum256(control) || os.SameFile(beforeInfo, controlInfo) || beforeInfo.ModTime().Equal(controlInfo.ModTime()) || beforeStaged != controlStaged {
			t.Fatal("positive control did not replace the index while keeping staged entries")
		}
	})
	t.Run("TestInstallHooksRespectsCoreHooksPath", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.git("config", "core.hooksPath", ".project-hooks")
		path := filepath.Join(r.repo, ".project-hooks", "pre-commit")
		original := "#!/bin/sh\necho third-party\n"
		r.write(".project-hooks/pre-commit", original)
		r.run(nil, 0, "install-hooks", "--root", r.repo, "--hosts", "git", "--json")
		b, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(b, []byte(original)) || !bytes.Contains(b, []byte("--event pre-commit")) {
			t.Fatalf("wrong hook consumer: %s %v", b, err)
		}
		if _, err := os.Stat(filepath.Join(r.repo, ".git", "hooks", "pre-commit")); !os.IsNotExist(err) {
			t.Fatalf("wrote ineffective hook path: %v", err)
		}
		r.run(nil, 0, "install-hooks", "--root", r.repo, "--hosts", "git", "--uninstall", "--json")
		b, err = os.ReadFile(path)
		if err != nil || strings.TrimSpace(string(b)) != strings.TrimSpace(original) {
			t.Fatalf("uninstall damaged third-party hook: %s %v", b, err)
		}
		r.run(nil, 2, "install-hooks", "--root", r.repo, "--scope", "global", "--hosts", "agy", "--json")
	})
	t.Run("TestInstallHooksPreservesMixedGroupAndRedactsDryRun", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		body := `{"env":{"fixture":"TEST_SENTINEL_NOT_CREDENTIAL"},"hooks":{"PostToolUse":[{"matcher":"Write","hooks":[{"type":"command","command":"echo third-party"}]}]}}`
		r.write(".claude/settings.local.json", body)
		out := r.run(nil, 0, "install-hooks", "--root", r.repo, "--hosts", "claude", "--dry-run", "--json")
		if bytes.Contains(out, []byte("TEST_SENTINEL_NOT_CREDENTIAL")) {
			t.Fatalf("dry-run disclosed unrelated settings: %s", out)
		}
		b, err := os.ReadFile(filepath.Join(r.repo, ".claude", "settings.local.json"))
		if err != nil || string(b) != body {
			t.Fatal("dry-run changed config")
		}
		r.run(nil, 0, "install-hooks", "--root", r.repo, "--hosts", "claude", "--json")
		if r.git("check-ignore", ".claude/settings.local.json") != ".claude/settings.local.json" {
			t.Fatal("local settings not ignored")
		}
		r.run(nil, 0, "install-hooks", "--root", r.repo, "--hosts", "claude", "--uninstall", "--json")
		b, err = os.ReadFile(filepath.Join(r.repo, ".claude", "settings.local.json"))
		if err != nil {
			t.Fatal(err)
		}
		var got, want any
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(body), &want); err != nil {
			t.Fatal(err)
		}
		gb, _ := json.Marshal(got)
		wb, _ := json.Marshal(want)
		if !bytes.Equal(gb, wb) {
			t.Fatalf("uninstall changed mixed config: %s", b)
		}
	})
	t.Run("TestInstallHooksRefusesOccupiedAgyKey", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		body := `{"yct-developer":{"command":"echo foreign"}}`
		r.write(".agents/hooks.json", body)
		r.run(nil, 2, "install-hooks", "--root", r.repo, "--hosts", "agy", "--json")
		b, err := os.ReadFile(filepath.Join(r.repo, ".agents", "hooks.json"))
		if err != nil || string(b) != body {
			t.Fatal("occupied AGY key overwritten")
		}
	})
}

func TestRuntimeCLINoveltyAndCompaction(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	r := newRuntimeCLI(t, bin)
	var playbooks []tokenize.PlaybookV2
	for i, scene := range []string{"cache.negative_and_invalidation", "resilience.timeout_and_retry", "storage.tx_and_locking", "contract.api_wire_compat"} {
		pb := runtimePlaybook()
		pb.PlaybookID = fmt.Sprintf("playbook.runtime.%d", i)
		pb.SceneTag = scene
		pb.IntentSignals = tokenize.IntentSignalsV2{StrongSignals: []string{fmt.Sprintf("runtime scenario %d", i)}, MinWeightedScore: 1}
		pb.CanonicalShortProjection = fmt.Sprintf("Review runtime scene number %d", i)
		playbooks = append(playbooks, pb)
	}
	var snap tokenize.SnapshotV2
	b, err := os.ReadFile(r.snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &snap); err != nil {
		t.Fatal(err)
	}
	snap.L1ScenePlaybooks = playbooks
	r.setSnapshot(snap)
	r.claude("UserPromptSubmit", "", map[string]any{"prompt": "改下这个 bug"})
	r.mutateState("claude", func(st *fsm.SessionStateV2) {
		st.TokenBudget.WindowInjectedTokens = 1200
		st.TokenBudget.BudgetExhausted = true
	})
	for i, pb := range playbooks {
		out := r.claude("UserPromptSubmit", "", map[string]any{"prompt": fmt.Sprintf("runtime scenario %d", i)})
		shown := bytes.Contains(out, []byte(pb.CanonicalShortProjection))
		if shown != (i < 3) {
			t.Fatalf("novelty reserve scene=%d shown=%v: %s", i, shown, out)
		}
	}
	r.write("client.go", runtimeRiskGo)
	if out := r.claude("PostToolUse", "client.go", nil); !bytes.Contains(out, []byte("missing_deadline_propagation")) {
		t.Fatalf("required obligation silenced by budget: %s", out)
	}
	st := r.load("claude")
	if st.TokenBudget.NoveltyReserveUsedScenes != 3 || st.TokenBudget.WindowInjectedTokens != 1200 || st.SyncOpenRequiredCount() != 1 {
		t.Fatalf("wrong novelty/required accounting: %+v", st.TokenBudget)
	}
	r.claude("PostCompact", "", nil)
	st = r.load("claude")
	if st.TokenBudget.WindowInjectedTokens != 0 || st.TokenBudget.CompactionResets != 1 || st.SyncOpenRequiredCount() != 1 {
		t.Fatalf("compaction lost obligations or retained budget: %+v", st)
	}
}

func TestRuntimeCLIRollingWindowBoundary(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	r := newRuntimeCLI(t, bin)
	pb := runtimePlaybook()
	pb.CooldownScope = "on_reintroduce"
	pb.CanonicalShortProjection = strings.Repeat("cache review ", 60)
	cost := tokenize.CountTokens(pb.CanonicalShortProjection).Tokens
	if cost > 300 || cost < 140 {
		t.Fatalf("invalid representative projection cost %d", cost)
	}
	r.setSnapshot(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "runtime-window", L1ScenePlaybooks: []tokenize.PlaybookV2{pb}})
	shown := 0
	for turn := 1; turn <= 9; turn++ {
		out := r.claude("UserPromptSubmit", "", map[string]any{"prompt": "给服务加空值缓存"})
		if bytes.Contains(out, []byte(strings.TrimSpace(pb.CanonicalShortProjection))) {
			shown++
		}
	}
	if shown == 0 {
		t.Fatal("fixture never delivered a projection")
	}
	before := r.load("claude")
	if before.TokenBudget.WindowInjectedTokens+tokenize.CountTokens(pb.CanonicalShortProjection).Tokens <= 1200 {
		t.Fatal("fixture failed to exhaust window")
	}
	out := r.claude("UserPromptSubmit", "", map[string]any{"prompt": "给服务加空值缓存"})
	if bytes.Contains(out, []byte(strings.TrimSpace(pb.CanonicalShortProjection))) {
		t.Fatal("turn 10 reset the entire window while turn 1 charges are still inside the last 10 turns")
	}
	out = r.claude("UserPromptSubmit", "", map[string]any{"prompt": "给服务加空值缓存"})
	if !bytes.Contains(out, []byte(strings.TrimSpace(pb.CanonicalShortProjection))) {
		t.Fatal("turn 11 did not release the expired turn 1 charge")
	}
}

func TestRuntimeCLIWindow80Turns(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	r := newRuntimeCLI(t, bin)
	pb := runtimePlaybook()
	pb.CooldownScope = "on_reintroduce"
	pb.CanonicalShortProjection = strings.Repeat("cache review ", 60)
	cost := tokenize.CountTokens(pb.CanonicalShortProjection).Tokens
	r.setSnapshot(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "runtime-window-long", L1ScenePlaybooks: []tokenize.PlaybookV2{pb}})
	charges := make(map[int]int)
	for turn := 1; turn <= 80; turn++ {
		if turn == 41 {
			r.claude("PostCompact", "", nil)
			charges = make(map[int]int)
			st := r.load("claude")
			if len(st.TokenBudget.WindowCharges) != 0 || st.TokenBudget.WindowInjectedTokens != 0 {
				t.Fatalf("compact retained charge history: %+v", st.TokenBudget)
			}
		}
		used := 0
		for at, tokens := range charges {
			if at <= turn-10 {
				delete(charges, at)
			} else {
				used += tokens
			}
		}
		wantShown := used+cost <= 1200
		out := r.claude("UserPromptSubmit", "", map[string]any{"prompt": "给服务加空值缓存"})
		shown := bytes.Contains(out, []byte(strings.TrimSpace(pb.CanonicalShortProjection)))
		if shown != wantShown {
			t.Fatalf("turn=%d shown=%v want=%v used=%d cost=%d", turn, shown, wantShown, used, cost)
		}
		if wantShown {
			charges[turn] = cost
			used += cost
		}
		st := r.load("claude")
		if st.TurnIndex != turn || st.TokenBudget.WindowInjectedTokens != used || len(st.TokenBudget.WindowCharges) > 10 || st.TokenBudget.NoveltyReserveUsedScenes != 0 {
			t.Fatalf("turn=%d model used=%d state=%+v", turn, used, st.TokenBudget)
		}
	}
}

func TestRuntimeCLIExplainPlaybook(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	r := newRuntimeCLI(t, bin)
	pb := runtimePlaybook()
	pb.Title = "Full explanation"
	pb.Claims = []tokenize.ClaimV2{{ClaimID: "explain-claim", Text: "Full rationale from the snapshot"}}
	r.setSnapshot(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "runtime-explain", L1ScenePlaybooks: []tokenize.PlaybookV2{pb}})
	for _, explicit := range []bool{true, false} {
		args := []string{"explain", "--root", r.repo, "--playbook", pb.PlaybookID}
		if explicit {
			args = append(args, "--snapshot", r.snapshot)
		} else {
			b, err := os.ReadFile(r.snapshot)
			if err != nil {
				t.Fatal(err)
			}
			r.write("catalog/cards-v2.snapshot.json", string(b))
		}
		out := r.run(nil, 0, args...)
		var got tokenize.PlaybookV2
		if err := json.Unmarshal(out, &got); err != nil || got.PlaybookID != pb.PlaybookID || len(got.Claims) != 1 || got.Claims[0].Text != pb.Claims[0].Text {
			t.Fatalf("explain did not expand snapshot: %s, %v", out, err)
		}
	}
	r.run(nil, 2, "explain", "--root", r.repo, "--playbook", "playbook.missing")
	if err := os.WriteFile(r.snapshot, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	r.run(nil, 2, "explain", "--root", r.repo, "--playbook", pb.PlaybookID, "--snapshot", r.snapshot)
}

func TestRuntimeCLIExternalGolangci(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	r := newRuntimeCLI(t, bin)
	r.write("go.mod", "module runtime.example/lint\n\ngo 1.26.0\n")
	r.write("client.go", "package sample\nfunc Client() {}\n")
	r.run(nil, 2, "deep-audit", "--root", r.repo, "--external", "--no-external", "--json")
	for _, broken := range []bool{false, true} {
		if broken {
			r.write("client.go", "package sample\nimport \"os\"\nfunc Client() { os.Chdir(\".\") }\n")
		}
		out := r.run(nil, 0, "deep-audit", "--root", r.repo, "--snapshot", r.snapshot, "--langs", "go", "--external", "--json")
		var rep deepaudit.DeepAuditReport
		if err := json.Unmarshal(out, &rep); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, tool := range rep.ExternalTools {
			t.Logf("external tool=%s status=%s command=%s detail=%s findings=%d", tool.Tool, tool.Status, tool.Command, tool.Detail, len(tool.Findings))
			if tool.Tool != "golangci-lint" {
				continue
			}
			found = true
			if _, err := exec.LookPath("golangci-lint"); err != nil {
				if tool.Status != "not_run" {
					t.Fatalf("missing tool not reported: %+v", tool)
				}
				continue
			}
			if tool.Status != "completed" || (broken && len(tool.Findings) == 0) {
				t.Fatalf("real golangci execution did not complete: %+v", tool)
			}
			if !broken && len(tool.Findings) != 0 {
				t.Fatalf("clean fixture has diagnostics: %+v", tool)
			}
			if broken && (tool.Findings[0].File != "client.go" || tool.Findings[0].Line != 3 || !strings.Contains(tool.Findings[0].Message, "Chdir")) {
				t.Fatalf("golangci diagnostic not preserved: %+v", tool.Findings)
			}
		}
		if !found {
			t.Fatal("golangci-lint result missing")
		}
	}
}

func TestRuntimeCLIWindowLegacyAndSameTurn(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	t.Run("legacy aggregate is held for a full window", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		pb := runtimePlaybook()
		pb.CooldownScope = "on_reintroduce"
		r.setSnapshot(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "runtime-legacy", L1ScenePlaybooks: []tokenize.PlaybookV2{pb}})
		r.claude("UserPromptSubmit", "", map[string]any{"prompt": "改下这个 bug"})
		r.mutateState("claude", func(st *fsm.SessionStateV2) {
			st.TurnIndex = 9
			st.ActiveScenes = []string{pb.SceneTag}
			st.TokenBudget.WindowInjectedTokens = 1200
			st.TokenBudget.WindowCharges = nil
		})
		for turn := 10; turn <= 19; turn++ {
			out := r.claude("UserPromptSubmit", "", map[string]any{"prompt": "给服务加空值缓存"})
			shown := bytes.Contains(out, []byte(pb.CanonicalShortProjection))
			if shown != (turn == 19) {
				t.Fatalf("legacy budget released at wrong turn %d: %s", turn, out)
			}
		}
	})
	t.Run("S1 and late binding share one turn charge", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		first := runtimePlaybook()
		second := runtimePlaybook()
		second.PlaybookID = "playbook.runtime.late"
		second.SceneTag = "resilience.timeout_and_retry"
		second.IntentSignals = tokenize.IntentSignalsV2{StrongSignals: []string{"runtime separate scene"}, MinWeightedScore: 1}
		second.CanonicalShortProjection = "Review timeout in late binding"
		r.setSnapshot(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "runtime-same-turn", L1ScenePlaybooks: []tokenize.PlaybookV2{first, second}})
		out := r.claude("UserPromptSubmit", "", map[string]any{"prompt": "给服务加空值缓存"})
		if !bytes.Contains(out, []byte(first.CanonicalShortProjection)) {
			t.Fatalf("S1 missing: %s", out)
		}
		r.write("order_cache.go", runtimeCleanGo)
		out = r.claude("PostToolUse", "order_cache.go", nil)
		if !bytes.Contains(out, []byte(second.CanonicalShortProjection)) {
			t.Fatalf("late binding missing: %s", out)
		}
		st := r.load("claude")
		want := tokenize.CountTokens(first.CanonicalShortProjection).Tokens + tokenize.CountTokens(second.CanonicalShortProjection).Tokens
		if st.TurnIndex != 1 || st.TokenBudget.WindowInjectedTokens != want || len(st.TokenBudget.WindowCharges) != 1 || st.TokenBudget.WindowCharges[0].Tokens != want {
			t.Fatalf("shared accounting differs: %+v want=%d", st.TokenBudget, want)
		}
		r.claude("PostToolUse", "order_cache.go", nil)
		if got := r.load("claude").TokenBudget.WindowInjectedTokens; got != want {
			t.Fatalf("same turn duplicate charged: %d", got)
		}
	})
}
