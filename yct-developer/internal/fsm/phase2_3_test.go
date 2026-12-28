package fsm

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
	"gopkg.in/yaml.v3"
)

func initTempGitRepo(t *testing.T) string {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_SYSTEM", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=tester", "GIT_COMMITTER_EMAIL=t@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "--quiet")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# seed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "--quiet", "-m", "seed")
	return repo
}

func phase2SnapshotPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(phase2RepoRoot(t), "catalog", "cards-v2.snapshot.json")
}

func TestHandleS5CatchesAndReconcilesNonGoFilesModifiedOutOfBand(t *testing.T) {
	ctx := context.Background()
	repo := initTempGitRepo(t)
	stateDir := t.TempDir()
	snapPath := phase2SnapshotPath(t)

	// Enable stop_mode=enforce via project-level .yct/policy.yaml!
	if err := os.MkdirAll(filepath.Join(repo, ".yct"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".yct", "policy.yaml"), []byte("runtime:\n  stop_mode: enforce\n  max_stop_continuations: 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	eng, err := NewEngine(EngineOptions{
		RepoRoot:     repo,
		StateRoot:    stateDir,
		SnapshotPath: snapPath,
	})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		relPath  string
		badCode  string
		goodCode string
	}{
		{
			name:     "java_lock_io_block",
			relPath:  "src/OrderService.java",
			badCode:  "public class OrderService {\n  private final Object mu = new Object();\n  public void place() throws Exception {\n    synchronized (mu) {\n      java.net.http.HttpClient.newHttpClient().send(null, null);\n    }\n  }\n}\n",
			goodCode: "public class OrderService {\n  public String status() {\n    return \"ok\";\n  }\n}\n",
		},
		{
			name:     "python_requests_missing_timeout",
			relPath:  "svc/client.py",
			badCode:  "import requests\ndef fetch(url):\n    return requests.get(url)\n",
			goodCode: "import requests\ndef fetch(url):\n    return requests.get(url, timeout=5)\n",
		},
		{
			name:     "typescript_unbounded_fetch",
			relPath:  "web/fetcher.ts",
			badCode:  "export async function load(url: string) {\n  return await fetch(url);\n}\n",
			goodCode: "export async function load(url: string) {\n  return await fetch(url, { signal: AbortSignal.timeout(5000) });\n}\n",
		},
		{
			name:     "infra_dockerfile_latest",
			relPath:  "Dockerfile",
			badCode:  "FROM alpine:latest\nUSER app\nHEALTHCHECK CMD true\n",
			goodCode: "FROM alpine:3.20\nUSER app\nHEALTHCHECK CMD true\n",
		},
		{
			name:     "infra_k8s_missing_limits",
			relPath:  "deploy/app.yaml",
			badCode:  "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          image: nginx:1.25\n",
			goodCode: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      terminationGracePeriodSeconds: 30\n      containers:\n        - name: web\n          image: nginx:1.25\n          readinessProbe:\n            httpGet:\n              path: /ready\n              port: 8080\n          livenessProbe:\n            httpGet:\n              path: /health\n              port: 8080\n          lifecycle:\n            preStop:\n              exec:\n                command: [\"sh\", \"-c\", \"sleep 5\"]\n          resources:\n            limits:\n              memory: 256Mi\n              cpu: 500m\n            requests:\n              memory: 128Mi\n              cpu: 250m\n",
		},
		{
			name:     "infra_nginx_missing_timeouts",
			relPath:  "conf/gateway.conf",
			badCode:  "upstream backend {\n  server 127.0.0.1:8080;\n}\nserver {\n  location / {\n    proxy_pass http://backend;\n  }\n}\n",
			goodCode: "worker_shutdown_timeout 30s;\nupstream backend {\n  server 127.0.0.1:8080 max_fails=3 fail_timeout=10s max_conns=100;\n  keepalive 32;\n}\nserver {\n  location / {\n    proxy_pass http://backend;\n    proxy_connect_timeout 3s;\n    proxy_read_timeout 10s;\n    proxy_send_timeout 10s;\n    proxy_http_version 1.1;\n    proxy_set_header Connection \"\";\n  }\n}\n",
		},
		{
			name:     "infra_sysctl_risk",
			relPath:  "ops/99-sysctl.conf",
			badCode:  "net.ipv4.tcp_tw_recycle = 1\nnet.ipv4.tcp_syncookies = 0\n",
			goodCode: "net.ipv4.tcp_tw_recycle = 0\nnet.ipv4.tcp_syncookies = 1\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sid := "s5-crosslang-" + tc.name
			fullPath := filepath.Join(repo, tc.relPath)
			if err := os.MkdirAll(filepath.Dir(fullPath), 0o700); err != nil {
				t.Fatal(err)
			}
			// Simulate shell / codex exec direct write WITHOUT any PostToolUse hook!
			if err := os.WriteFile(fullPath, []byte(tc.badCode), 0o600); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = os.Remove(fullPath) }()

			res1, err := eng.HandleRawEvent(ctx, eventbus.HostCodex, "", []byte(`{"hook_event_name":"Stop","session_id":"`+sid+`","cwd":"`+repo+`"}`))
			if err != nil {
				t.Fatalf("S5 stop on bad %s: %v", tc.relPath, err)
			}
			if res1.HostOutput.Decision != "block" {
				t.Fatalf("expected S5 enforce block on shell-modified %s, got decision=%q advisory=%s", tc.relPath, res1.HostOutput.Decision, res1.HostOutput.StopAdvisory)
			}
			st, found, err := eng.Store().LoadReadOnly(eventbus.HostCodex, sid, eng.RepoHash())
			if err != nil || !found || st.SyncOpenRequiredCount() == 0 {
				t.Fatalf("expected open Track B obligations persisted for %s: found=%v open=%d", tc.relPath, found, st.SyncOpenRequiredCount())
			}

			// Now fix the file on disk (again out-of-band!) and re-run Stop -> MUST reconcile & close!
			if err := os.WriteFile(fullPath, []byte(tc.goodCode), 0o600); err != nil {
				t.Fatal(err)
			}
			res2, err := eng.HandleRawEvent(ctx, eventbus.HostCodex, "", []byte(`{"hook_event_name":"Stop","session_id":"`+sid+`","cwd":"`+repo+`"}`))
			if err != nil {
				t.Fatalf("S5 stop on fixed %s: %v", tc.relPath, err)
			}
			if res2.HostOutput.Decision != "allow" {
				t.Fatalf("expected S5 allow after fixing %s, got decision=%q reason=%s", tc.relPath, res2.HostOutput.Decision, res2.HostOutput.Reason)
			}
			stAfter, _, _ := eng.Store().LoadReadOnly(eventbus.HostCodex, sid, eng.RepoHash())
			if stAfter.SyncOpenRequiredCount() != 0 {
				t.Fatalf("expected 0 open obligations after fixing %s, got %+v", tc.relPath, stAfter.TrackBObligations(true))
			}
		})
	}
}

func TestTieredStrongClosureResolutionsAndEscapeValves(t *testing.T) {
	ctx := context.Background()
	repo := initTempGitRepo(t)
	stateDir := t.TempDir()
	snapPath := phase2SnapshotPath(t)

	// Configure enforce with max_stop_continuations=2 via .yct/policy.yaml.
	if err := os.MkdirAll(filepath.Join(repo, ".yct"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".yct", "policy.yaml"), []byte("runtime:\n  stop_mode: enforce\n  max_stop_continuations: 2\n  allow_deferred_stop_pass: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	eng, err := NewEngine(EngineOptions{
		RepoRoot:     repo,
		StateRoot:    stateDir,
		SnapshotPath: snapPath,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("audit_required_rejects_forgery_and_closes_on_grounded_SAFE", func(t *testing.T) {
		pyPath := filepath.Join(repo, "svc_audit.py")
		pySrc := "import requests\ndef get_user(u):\n    return requests.get(u)\n"
		if err := os.WriteFile(pyPath, []byte(pySrc), 0o600); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Remove(pyPath) }()

		sid := "tiered-audit-1"
		stop1, err := eng.HandleRawEvent(ctx, eventbus.HostClaude, "", []byte(`{"hook_event_name":"Stop","session_id":"`+sid+`"}`))
		if err != nil || stop1.HostOutput.Decision != "block" {
			t.Fatalf("expected enforce block for Python audit_required: decision=%q err=%v", stop1.HostOutput.Decision, err)
		}
		st, _, _ := eng.Store().LoadReadOnly(eventbus.HostClaude, sid, eng.RepoHash())
		rows := st.TrackBObligations(true)
		if len(rows) == 0 {
			t.Fatalf("expected open Track B obligations")
		}
		ob := rows[0]

		// 1. Forged line / mismatched quote MUST be rejected with zero mutation.
		forged, err := ResolveTrackBObligations(ctx, eng.Store(), eventbus.HostClaude, sid, repo, []crosslang.AnchorObligationResolution{{
			ObligationID:  ob.ObligationID,
			Verdict:       crosslang.VerdictSafe,
			EvidenceFile:  "svc_audit.py",
			EvidenceLine:  3,
			EvidenceQuote: "requests.get(u, timeout=30)", // forged!
			Rationale:     "Claiming timeout is already set when it is not",
		}})
		if err != nil || forged.Passed || forged.Applied != 0 {
			t.Fatalf("expected forged resolution rejected: %+v err=%v", forged, err)
		}

		// 2. Manual ack attempt MUST be rejected (P0-B iron law).
		stLoaded, _, _ := eng.Store().LoadReadOnly(eventbus.HostClaude, sid, eng.RepoHash())
		if err := ResolveManualAck(&stLoaded, ob.CardID, "track_b:"+ob.ObligationID+"@"+ob.Anchor); err == nil {
			t.Fatalf("manual_ack MUST be rejected for open_required Track B obligation")
		}

		// 3. DEFERRED without owner MUST be rejected.
		badDef, err := ResolveTrackBObligations(ctx, eng.Store(), eventbus.HostClaude, sid, repo, []crosslang.AnchorObligationResolution{{
			ObligationID:  ob.ObligationID,
			Verdict:       crosslang.VerdictDeferred,
			EvidenceFile:  "svc_audit.py",
			EvidenceLine:  3,
			EvidenceQuote: "return requests.get(u)",
			DeferReason:   "Will add timeout in follow-up sprint",
		}})
		if err != nil || badDef.Passed {
			t.Fatalf("expected DEFERRED without owner rejected: %+v err=%v", badDef, err)
		}

		// 4. Valid DEFERRED with owner stays visibly open; blocks when allow_deferred_stop_pass=false, passes when true!
		var deferResolutions []crosslang.AnchorObligationResolution
		for _, r := range rows {
			_, _, lineStart, _, _ := ParseTrackBAnchor(r.Anchor)
			quote := "return requests.get(u)"
			if lineStart == 2 {
				quote = "def get_user(u):"
			}
			deferResolutions = append(deferResolutions, crosslang.AnchorObligationResolution{
				ObligationID:  r.ObligationID,
				Verdict:       crosslang.VerdictDeferred,
				EvidenceFile:  "svc_audit.py",
				EvidenceLine:  3,
				EvidenceQuote: quote,
				OwnerOrTicket: "ENG-404",
				DeferReason:   "Tracked in ENG-404 to standardize shared HTTP session timeout",
			})
		}
		defRes, err := ResolveTrackBObligations(ctx, eng.Store(), eventbus.HostClaude, sid, repo, deferResolutions)
		if err != nil || !defRes.Passed || defRes.DeferredCount != len(rows) {
			t.Fatalf("expected grounded DEFERRED accepted: %+v err=%v", defRes, err)
		}
		// Still blocked while allow_deferred_stop_pass=false!
		stopDefBlocked, err := eng.HandleRawEvent(ctx, eventbus.HostClaude, "", []byte(`{"hook_event_name":"Stop","session_id":"`+sid+`"}`))
		if err != nil || stopDefBlocked.HostOutput.Decision != "block" || !strings.Contains(stopDefBlocked.HostOutput.Reason, "DEFERRED owner=ENG-404") {
			t.Fatalf("expected DEFERRED blocked when allow_deferred_stop_pass=false: decision=%q reason=%s", stopDefBlocked.HostOutput.Decision, stopDefBlocked.HostOutput.Reason)
		}
		// Passes when allow_deferred_stop_pass=true, while still visibly distinguishing DEFERRED!
		allowDef := true
		engAllowDef, _ := NewEngine(EngineOptions{RepoRoot: repo, StateRoot: stateDir, SnapshotPath: snapPath, AllowDeferredStopPass: &allowDef})
		stopDefAllowed, err := engAllowDef.HandleRawEvent(ctx, eventbus.HostClaude, "", []byte(`{"hook_event_name":"Stop","session_id":"`+sid+`"}`))
		if err != nil || stopDefAllowed.HostOutput.Decision != "allow" || !strings.Contains(stopDefAllowed.HostOutput.StopAdvisory, "DEFERRED owner=ENG-404") {
			t.Fatalf("expected DEFERRED allowed with visible owner tag when allow_deferred=true: decision=%q adv=%s", stopDefAllowed.HostOutput.Decision, stopDefAllowed.HostOutput.StopAdvisory)
		}

		// 5. Grounded SAFE closes all open audit_required obligations -> Stop passes even with allow_deferred=false!
		var safeResolutions []crosslang.AnchorObligationResolution
		for _, r := range rows {
			safeResolutions = append(safeResolutions, crosslang.AnchorObligationResolution{
				ObligationID:  r.ObligationID,
				Verdict:       crosslang.VerdictSafe,
				EvidenceFile:  "svc_audit.py",
				EvidenceLine:  3,
				EvidenceQuote: "return requests.get(u)",
				Rationale:     "Verified caller wraps this helper in an external signal-enforced timeout boundary",
			})
		}
		safeRes, err := ResolveTrackBObligations(ctx, eng.Store(), eventbus.HostClaude, sid, repo, safeResolutions)
		if err != nil || !safeRes.Passed || safeRes.SafeCount != len(rows) {
			t.Fatalf("expected grounded SAFE resolution accepted: %+v err=%v", safeRes, err)
		}
		stopClean, err := eng.HandleRawEvent(ctx, eventbus.HostClaude, "", []byte(`{"hook_event_name":"Stop","session_id":"`+sid+`"}`))
		if err != nil || stopClean.HostOutput.Decision != "allow" {
			t.Fatalf("expected Stop allow after grounded SAFE closure: decision=%q reason=%s", stopClean.HostOutput.Decision, stopClean.HostOutput.Reason)
		}
	})

	t.Run("block_severity_cannot_be_waived_and_escape_valve_prevents_loop", func(t *testing.T) {
		javaPath := filepath.Join(repo, "LockIO.java")
		javaSrc := "public class LockIO {\n  private final Object mu = new Object();\n  public void run() throws Exception {\n    synchronized (mu) {\n      java.net.http.HttpClient.newHttpClient().send(null, null);\n    }\n  }\n}\n"
		if err := os.WriteFile(javaPath, []byte(javaSrc), 0o600); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Remove(javaPath) }()

		sid := "tiered-block-escape"
		// Stop #1 -> block (ContinuationCount -> 1)
		s1, err := eng.HandleRawEvent(ctx, eventbus.HostCodex, "", []byte(`{"hook_event_name":"Stop","session_id":"`+sid+`"}`))
		if err != nil || s1.HostOutput.Decision != "block" {
			t.Fatalf("expected Stop #1 block on severity=block: %+v err=%v", s1.HostOutput, err)
		}
		st, _, _ := eng.Store().LoadReadOnly(eventbus.HostCodex, sid, eng.RepoHash())
		var blockRow *TrackBObligationRow
		for _, r := range st.TrackBObligations(true) {
			if r.Severity == "block" {
				cp := r
				blockRow = &cp
				break
			}
		}
		if blockRow == nil {
			t.Fatalf("expected severity=block Track B obligation for LockIO.java, got %+v", st.TrackBObligations(true))
		}
		// Attempting to waive severity=block via SAFE MUST be 100% rejected!
		waive, err := ResolveTrackBObligations(ctx, eng.Store(), eventbus.HostCodex, sid, repo, []crosslang.AnchorObligationResolution{{
			ObligationID:  blockRow.ObligationID,
			Verdict:       crosslang.VerdictSafe,
			EvidenceFile:  "LockIO.java",
			EvidenceLine:  5,
			EvidenceQuote: "java.net.http.HttpClient.newHttpClient().send(null, null);",
			Rationale:     "Trying to waive a block-severity I/O inside synchronized lock",
		}})
		if err != nil || waive.Passed {
			t.Fatalf("severity=block MUST NOT be waivable via obligations --resolve: %+v err=%v", waive, err)
		}

		// Stop #2 -> block (ContinuationCount -> 2 == max_stop_continuations)
		s2, err := eng.HandleRawEvent(ctx, eventbus.HostCodex, "", []byte(`{"hook_event_name":"Stop","session_id":"`+sid+`"}`))
		if err != nil || s2.HostOutput.Decision != "block" {
			t.Fatalf("expected Stop #2 block: %+v err=%v", s2.HostOutput, err)
		}
		// Stop #3 -> escape valve triggers! Safely allows and records telemetry!
		s3, err := eng.HandleRawEvent(ctx, eventbus.HostCodex, "", []byte(`{"hook_event_name":"Stop","session_id":"`+sid+`"}`))
		if err != nil || s3.HostOutput.Decision != "allow" || !strings.Contains(s3.HostOutput.StopAdvisory, "max_stop_continuations_exceeded") {
			t.Fatalf("expected escape valve allow on Stop #3: decision=%q adv=%s err=%v", s3.HostOutput.Decision, s3.HostOutput.StopAdvisory, err)
		}
	})

	t.Run("advisory_severity_never_blocks_even_under_enforce", func(t *testing.T) {
		advRepo := initTempGitRepo(t)
		advSnap := tokenize.SnapshotV2{
			SchemaVersion: "2.1",
			GenerationID:  "test-adv-tier",
			L1Cards: []tokenize.CardV2{{
				CardID:           "card.adv.only",
				Title:            "Advisory hint",
				Status:           "active",
				Stack:            "lang_agnostic",
				SeverityHint:     "advisory",
				CrossLangSignals: []string{crosslang.SigLinuxContainerCgroupOOM},
			}},
		}
		advEng, err := NewEngine(EngineOptions{RepoRoot: advRepo, StateRoot: t.TempDir(), StopMode: "enforce", StopModeExplicit: true})
		if err != nil {
			t.Fatal(err)
		}
		advEng.SetSnapshot(advSnap)
		if err := os.WriteFile(filepath.Join(advRepo, "Dockerfile"), []byte("FROM alpine:latest\nUSER app\nHEALTHCHECK CMD true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Manually seed an advisory Track B row in session state and run Stop under enforce -> must NOT block!
		_, _ = advEng.HandleRawEvent(ctx, eventbus.HostClaude, "", []byte(`{"hook_event_name":"SessionStart","session_id":"adv-only-sess"}`))
		_, err = advEng.Store().WithSessionLock(ctx, eventbus.HostClaude, "adv-only-sess", "adv-only-sess", advEng.RepoHash(), nil, func(st *SessionStateV2) (bool, error) {
			inst := upsertRuleInstance(st, ruleInstanceUpsert{
				EntityType:       "L1_card",
				EntityID:         "card.adv.only",
				ScopeKey:         "track_b:ob_0000000000000000000000000000000000000000000000000000000000000001@Dockerfile:FROM:1",
				ObligationStatus: "open_required",
				DisplayState:     "FIRED",
			})
			inst.TrackBSeverity = "advisory"
			inst.TrackBSummary = "Advisory only note"
			return true, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		// Remove Dockerfile so S5 doesn't add audit_required from Dockerfile; test advisory row directly.
		_ = os.Remove(filepath.Join(advRepo, "Dockerfile"))
		sRes, err := advEng.HandleRawEvent(ctx, eventbus.HostClaude, "", []byte(`{"hook_event_name":"Stop","session_id":"adv-only-sess"}`))
		if err != nil || sRes.HostOutput.Decision != "allow" {
			t.Fatalf("advisory-tier obligation MUST NEVER block even under enforce: decision=%q reason=%s err=%v", sRes.HostOutput.Decision, sRes.HostOutput.Reason, err)
		}
	})
}

func TestDeliveryGateBlocksCrossLangTrackBBlockSeverity(t *testing.T) {
	ctx := context.Background()
	repo := initTempGitRepo(t)
	snap := loadPhase2Snapshot(t, phase2RepoRoot(t))
	for _, card := range []tokenize.CardV2{
		{CardID: "card.fixture.same_stack", Stack: "java", Status: "active"},
		{CardID: "card.fixture.other_stack", Stack: "go", Status: "active"},
		{CardID: "card.fixture.retired", Stack: "java", Status: "retired"},
	} {
		card.CrossLangSignals = []string{crosslang.SigConcIOUnderLock}
		snap.L1Cards = append(snap.L1Cards, card)
	}
	snapPath := filepath.Join(t.TempDir(), "snapshot.json")
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snapPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Stage a Java file with blocking I/O inside synchronized lock (Track B severity == block).
	javaRel := "service/PayLock.java"
	if err := os.MkdirAll(filepath.Join(repo, "service"), 0o700); err != nil {
		t.Fatal(err)
	}
	javaBad := "public class PayLock {\n  private final Object lock = new Object();\n  public void settle() throws Exception {\n    synchronized (lock) {\n      java.net.http.HttpClient.newHttpClient().send(null, null);\n    }\n  }\n}\n"
	if err := os.WriteFile(filepath.Join(repo, javaRel), []byte(javaBad), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "-C", repo, "add", javaRel)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git add: %v %s", err, out)
	}

	eng, err := NewEngine(EngineOptions{RepoRoot: repo, StateRoot: t.TempDir(), SnapshotPath: snapPath})
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.HandleRawEvent(ctx, eventbus.HostGit, "pre-commit", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 2 || res.HostOutput.Decision != "block" || !strings.Contains(res.HostOutput.StopAdvisory, "Track B BLOCK") {
		t.Fatalf("expected git pre-commit hard block on Java Track B block signal: exit=%d dec=%s out=%s", res.ExitCode, res.HostOutput.Decision, res.HostOutput.StopAdvisory)
	}
	for _, id := range []string{"card.concurrency.keep_slow_io_outside_lock", "card.fixture.same_stack"} {
		if !strings.Contains(res.HostOutput.StopAdvisory, "Track B BLOCK: "+id+" @ "+javaRel) {
			t.Errorf("pre-commit missing block for %s: %s", id, res.HostOutput.StopAdvisory)
		}
	}
	for _, id := range []string{"card.fixture.other_stack", "card.fixture.retired"} {
		if strings.Contains(res.HostOutput.StopAdvisory, id) {
			t.Errorf("pre-commit bound unexpected card %s: %s", id, res.HostOutput.StopAdvisory)
		}
	}
}

func TestS2ProactiveSceneTagsAreRegistered(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(phase2RepoRoot(t), "catalog", "v2-scenes.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Domains map[string][]struct{ Tag string }
	}
	if err := yaml.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	registered := map[string]bool{}
	for _, scenes := range catalog.Domains {
		for _, scene := range scenes {
			registered[scene.Tag] = true
		}
	}
	for _, rule := range preEditFeatureRules {
		for _, tag := range rule.sceneTags {
			if !registered[tag] {
				t.Errorf("S2 rule %s emits unregistered tag %q", rule.name, tag)
			}
		}
	}
}

func TestS2LegacyGhostSceneTagsAreDroppedOnStateRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	want := []string{"observability.healthcheck_and_readiness", "storage.schema_migration"}
	old := SessionStateV2{ActiveScenes: []string{
		"architecture.layering_and_boundaries", want[0], "refactoring.interface_segregation",
		"concurrency.subprocess_and_pipes", "deploy.container_limits_and_oom", want[1],
		"storage.zero_downtime_ddl", "observability.health_and_graceful_drain",
	}}
	if err := writeSessionAtomic(context.Background(), path, old); err != nil {
		t.Fatal(err)
	}
	st, loaded, err := readSessionFile(path)
	if err != nil || !loaded || !slices.Equal(st.ActiveScenes, want) {
		t.Fatalf("legacy session read: loaded=%t err=%v scenes=%v, want %v", loaded, err, st.ActiveScenes, want)
	}
}

func TestS2PreEditProactiveCrossLanguageInjectionBudgetAndCooldown(t *testing.T) {
	ctx := context.Background()
	repo := initTempGitRepo(t)
	snapPath := phase2SnapshotPath(t)

	cases := []struct {
		name     string
		file     string
		snippet  string
		wantHint bool
	}{
		{name: "go_mutex_lock", file: "internal/lock_mgr.go", snippet: "package p\nvar mu sync.Mutex\nfunc f(){ mu.Lock() }", wantHint: true},
		{name: "java_datasource_pool", file: "src/DbPoolConfig.java", snippet: "HikariDataSource ds = new HikariDataSource();", wantHint: true},
		{name: "python_subprocess_pipe", file: "ops/runner.py", snippet: "import subprocess\nsubprocess.Popen(['ls'], stdout=subprocess.PIPE)", wantHint: true},
		{name: "ts_retry_circuit", file: "web/retry_client.ts", snippet: "export async function fetchWithRetry() { return fetch('/api'); }", wantHint: true},
		{name: "go_architecture_domain", file: "internal/domain/order_repo.go", snippet: "type OrderRepository interface {}", wantHint: true},
		{name: "go_strategy_dispatch", file: "pkg/dispatch.go", snippet: "package p\ntype Strategy interface { Apply() int }\nfunc choose(kind int) int { switch kind {case 1:return 1;case 2:return 2;case 3:return 3;case 4:return 4;default:return 0} }\n", wantHint: true},
		{name: "go_known_len_prealloc", file: "pkg/collect.go", snippet: "package p\nfunc collect(src []int) []int { var out []int; for _, n := range src { out=append(out,n) }; return out }\n", wantHint: true},
		{name: "go_strategy_path_only_new_file", file: "pkg/policy_router.go", snippet: "", wantHint: true},
		{name: "go_prealloc_content_only_generic_path", file: "pkg/items.go", snippet: "package p\nfunc build(xs []string) []string { var out []string; for _, x := range xs { out = append(out, x) }; return out }\n", wantHint: true},
		{name: "java_strategy_dispatch", file: "src/RoutingStrategy.java", snippet: "interface RoutingStrategy { int route(int kind); }\n", wantHint: true},
		{name: "python_hot_loop_batch", file: "svc/batch_transform.py", snippet: "def transform(rows):\n    out = []\n    for r in rows:\n        out.append(r)\n    return out\n", wantHint: true},
		{name: "ts_strategy_and_prealloc", file: "web/selector_codec.ts", snippet: "export function pick(k: number) { switch (k) { case 1: return 'a'; case 2: return 'b'; case 3: return 'c'; default: return 'd'; } }\n", wantHint: true},
		{name: "infra_dockerfile", file: "Dockerfile", snippet: "FROM alpine:3.20\n", wantHint: true},
		{name: "infra_compose", file: "docker-compose.yml", snippet: "services:\n  api:\n    image: app:1\n", wantHint: true},
		{name: "infra_nginx", file: "ops/nginx.conf", snippet: "upstream app { server 127.0.0.1:8080; }\n", wantHint: true},
		{name: "infra_k8s", file: "k8s/deployment.yaml", snippet: "apiVersion: apps/v1\nkind: Deployment\n", wantHint: true},
		{name: "infra_sysctl", file: "ops/sysctl.conf", snippet: "vm.overcommit_memory = 0\n", wantHint: true},
		{name: "sql_migration", file: "db/migrations/0009_orders.sql", snippet: "ALTER TABLE orders ADD COLUMN status TEXT;\n", wantHint: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eng, err := NewEngine(EngineOptions{RepoRoot: repo, StateRoot: t.TempDir(), SnapshotPath: snapPath})
			if err != nil {
				t.Fatal(err)
			}
			sid := "s2-proactive-" + tc.name
			payload, _ := json.Marshal(map[string]any{
				"hook_event_name": "PreToolUse",
				"session_id":      sid,
				"cwd":             repo,
				"tool_name":       "Write",
				"tool_input": map[string]any{
					"file_path": tc.file,
					"content":   tc.snippet,
				},
			})
			res1, err := eng.HandleRawEvent(ctx, eventbus.HostClaude, "", payload)
			if err != nil {
				t.Fatalf("S2 %s: %v", tc.name, err)
			}
			if res1.HostOutput.Decision != "allow" {
				t.Fatalf("expected S2 allow, got %q (%s)", res1.HostOutput.Decision, res1.HostOutput.Reason)
			}
			if tc.wantHint && res1.InjectedTokens == 0 {
				t.Fatalf("expected proactive S2 injection for %s (%s), got 0 tokens", tc.name, tc.file)
			}
			if res1.InjectedTokens > tokenize.DefaultBudgetS2 {
				t.Fatalf("S2 exceeded budget %d: got %d tokens", tokenize.DefaultBudgetS2, res1.InjectedTokens)
			}
			// S2 proactive hints MUST NEVER arm open_required obligations before code is written!
			st, loaded, err := eng.Store().LoadReadOnly(eventbus.HostClaude, sid, eng.RepoHash())
			if err != nil || !loaded {
				t.Fatalf("read S2 session: loaded=%t err=%v", loaded, err)
			}
			if tc.name == "python_subprocess_pipe" && !slices.Contains(st.ActiveScenes, "concurrency.subprocess_and_pipe") {
				t.Fatalf("S2 did not persist the subprocess scene: %v", st.ActiveScenes)
			}
			if st.SyncOpenRequiredCount() != 0 {
				t.Fatalf("S2 proactive injection must keep open_required=0, got %d", st.SyncOpenRequiredCount())
			}
			// Cooldown check: repeating PreToolUse on same file in same session MUST NOT spam tokens!
			res2, err := eng.HandleRawEvent(ctx, eventbus.HostClaude, "", payload)
			if err != nil {
				t.Fatal(err)
			}
			if res2.InjectedTokens != 0 {
				t.Fatalf("S2 cooldown failed on repeat edit of %s: injected %d tokens", tc.file, res2.InjectedTokens)
			}
		})
	}
}

func TestCodexRemoteToolGuardSkipsLocalFileRead(t *testing.T) {
	ctx := context.Background()
	repo := initTempGitRepo(t)
	snapPath := phase2SnapshotPath(t)

	// Create a risky local file that WOULD trigger Track B if local reads happened.
	if err := os.WriteFile(filepath.Join(repo, "Dockerfile"), []byte("FROM alpine:latest\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(EngineOptions{RepoRoot: repo, StateRoot: t.TempDir(), SnapshotPath: snapPath})
	if err != nil {
		t.Fatal(err)
	}
	sid := "codex-remote-guard"
	res, err := eng.HandleRawEvent(ctx, eventbus.HostCodex, "", []byte(`{
		"hook_event_name":"PostToolUse",
		"session_id":"`+sid+`",
		"cwd":"`+repo+`",
		"tool_name":"apply_patch",
		"tool_target_is_remote":true,
		"tool_input":{"command":"*** Begin Patch\n*** Update File: Dockerfile\n*** End Patch"},
		"tool_response":"Exit code: 0\nM Dockerfile\n"
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if res.InjectedTokens != 0 {
		t.Fatalf("remote tool should not inject local file findings: %d tokens", res.InjectedTokens)
	}
	st, _, _ := eng.Store().LoadReadOnly(eventbus.HostCodex, sid, eng.RepoHash())
	if st.SyncOpenRequiredCount() != 0 {
		t.Fatalf("remote tool MUST NOT arm local obligations: got %d", st.SyncOpenRequiredCount())
	}
}
