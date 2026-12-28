package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/fsm"
)

func TestRuntimeCLITelemetryReconciliation(t *testing.T) {
	r := newRuntimeCLI(t, buildCLIBinary(t, captureGoCacheEnv(t)))
	start := time.Now().UTC()
	const session = "synthetic-reconcile-session"
	const patch = "*** Begin Patch\n*** Update File: client.go\n@@\n-func client() {}\n+func client() { println(1) }\n" +
		"*** Update File: second.go\n@@\n-func second() {}\n+func second() { println(2) }\n*** End Patch"
	ref := func(id, event, delivery string) fsm.TelemetryOpportunity {
		t.Helper()
		input := map[string]string{"context_id": session, "tool_call_id": id, "raw_event": event, "delivery_id": delivery}
		var label fsm.TelemetryOpportunity
		out := r.run(input, 0, "telemetry", "label", "--host", "codex", "--state-dir", r.state, "--root", r.repo)
		if err := json.Unmarshal(out, &label); err != nil {
			t.Fatal(err)
		}
		return label
	}
	dispatch := func(id, event, delivery string) {
		t.Helper()
		payload := map[string]any{
			"hook_event_name": event, "session_id": session, "tool_use_id": id, "tool_name": "apply_patch",
			"tool_input": map[string]string{"input": patch},
		}
		out := r.event("codex", event, payload, 0, "--session-version", fsm.SessionV3, "--telemetry-attempt", delivery)
		if string(bytes.TrimSpace(out)) != "{}" {
			t.Fatal("fixture unexpectedly emitted a host prompt")
		}
	}
	prepare := func(id string, matchAll bool) {
		t.Helper()
		r.write("client.go", "package sample\nfunc client() {}\n")
		r.write("second.go", "package sample\nfunc second() {}\n")
		dispatch(id, "PreToolUse", "")
		r.write("client.go", "package sample\nfunc client() { println(1) }\n")
		if matchAll {
			r.write("second.go", "package sample\nfunc second() { println(2) }\n")
		}
	}

	good := ref("synthetic-batch-good", "PostToolUse", "first")
	prepare("synthetic-batch-good", true)
	dispatch("synthetic-batch-good", "PostToolUse", "first")
	retry := ref("synthetic-batch-good", "PostToolUse", "retry")
	dispatch("synthetic-batch-good", "PostToolUse", "retry")
	if good.OperationKey != retry.OperationKey || good.AttemptID == retry.AttemptID {
		t.Fatal("delivery IDs must distinguish attempts for the same operation")
	}

	bad := ref("synthetic-batch-mismatch", "PostToolUse", "")
	prepare("synthetic-batch-mismatch", false)
	dispatch("synthetic-batch-mismatch", "PostToolUse", "")
	missing := ref("synthetic-no-callback", "PostToolUse", "")
	log := filepath.Join(r.state, "telemetry", "events.jsonl")
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{session, "synthetic-batch-good", "synthetic-batch-mismatch", "second.go", r.repo} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("raw callback input reached telemetry")
		}
	}
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		var event fsm.TelemetryEvent
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		if event.Lifecycle != "" && event.Display != "display_unknown" {
			t.Fatal("Codex did not provide a display receipt")
		}
	}

	input := fsm.TelemetryReconcileInput{
		TelemetryPartition: good.TelemetryPartition, WindowStart: start, WindowEnd: time.Now().UTC().Add(time.Second),
		Opportunities: []fsm.TelemetryOpportunity{good, retry, bad, missing},
	}
	reconcile := func() fsm.TelemetryReconcileReport {
		t.Helper()
		var report fsm.TelemetryReconcileReport
		out := r.run(input, 0, "telemetry", "reconcile", "--events", log)
		if err := json.Unmarshal(out, &report); err != nil {
			t.Fatal(err)
		}
		return report
	}
	check := func(want ...string) {
		t.Helper()
		report := reconcile()
		if report.Status != "estimated" || report.Issued != len(want) || len(report.Attempts) != len(want) {
			t.Fatalf("wrong denominator: %d, %d attempts", report.Issued, len(report.Attempts))
		}
		for i, status := range want {
			if report.Attempts[i].Status != status {
				t.Errorf("attempt %d: got %q, want %q", i, report.Attempts[i].Status, status)
			}
		}
	}
	check("completed_unreconciled", "observed_uncompleted", "observed_uncompleted", "missing")

	input.Results = []fsm.TelemetryReceipt{{
		TelemetryPartition: good.TelemetryPartition, TelemetryAttemptRef: good.TelemetryAttemptRef,
		TS: time.Now().UTC(), EventSequence: 3,
	}}
	input.WindowEnd = time.Now().UTC().Add(time.Second)
	check("reconciled", "observed_uncompleted", "observed_uncompleted", "missing")
	dispatch("synthetic-batch-good", "PostToolUse", "first")
	input.WindowEnd = time.Now().UTC().Add(time.Second)
	check("replayed", "observed_uncompleted", "observed_uncompleted", "missing")

	input.Results, input.Opportunities = nil, nil
	report := reconcile()
	if report.Status != "inestimable" || report.Issued != 0 || report.UnmatchedEvents == 0 {
		t.Fatalf("sink rows cannot establish opportunities: %s / %d / %d", report.Status, report.Issued, report.UnmatchedEvents)
	}
}
