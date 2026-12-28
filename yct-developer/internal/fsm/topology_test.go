package fsm

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

func TestS3BatchReconcilesMissingWitnessAfterEditedFile(t *testing.T) {
	ctx := context.Background()
	root, work := t.TempDir(), t.TempDir()
	rt := policy.DefaultPolicy().Runtime
	const edited, missing = "present/a.go", "contract/b.go"
	const quote = "return r.Title() + r.Subtitle()"
	write := func(path, source string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "go.mod"), "module example.test/batch\n\ngo 1.26.0\n")
	write(filepath.Join(root, edited), "package present\nimport \"example.test/batch/contract\"\n"+
		"func Caption(r contract.Reader) string {\n "+quote+"\n}\n")
	write(filepath.Join(root, missing), "package contract\ntype Reader interface { Title() string; Subtitle() string }\n")
	plain, receipt := filepath.Join(work, "topology.json"), filepath.Join(work, "receipt.json")
	generate := func(path string) {
		t.Helper()
		pack, err := archgraph.Generate(ctx, root, ".", nil, rt)
		if err != nil {
			t.Fatal(err)
		}
		if err := archgraph.Write(path, pack); err != nil {
			t.Fatal(err)
		}
	}
	generate(plain)
	snapshot := filepath.Join(work, "snapshot.json")
	snap, err := json.Marshal(tokenize.SnapshotV2{
		SchemaVersion: "2.1", GenerationID: "batch-review",
		L1Cards: []tokenize.CardV2{{
			CardID: "card.test.routing", Version: "1.0.0", Status: "active",
			TriggerFingerprints: []string{stateRoutingFingerprint},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	write(snapshot, string(snap))
	revision, _ := LoadTopologyRuleRevision(root, snapshot)
	verified, err := archgraph.ReadScoped(ctx, root, plain, rt, revision)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := verified.Restrict([]string{edited})
	if err != nil || len(scope.ResolutionBindings) != 1 {
		t.Fatalf("expected one typed finding to review: %+v, %v", scope, err)
	}
	binding := scope.ResolutionBindings[0]
	review, err := json.Marshal(map[string]any{
		"version": archgraph.ResolutionVersion, "records": []map[string]any{{
			"binding": binding, "review": crosslang.AnchorObligationResolution{
				ObligationID: binding.FindingID, Verdict: crosslang.VerdictSafe,
				EvidenceFile: edited, EvidenceLine: 4, EvidenceQuote: quote, Rationale: "Both methods belong to Reader.",
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(work, "review.json")
	write(input, string(review))
	if err := verified.WriteReview(ctx, input, receipt, rt, scope); err != nil {
		t.Fatal(err)
	}
	engine, err := NewEngine(EngineOptions{
		RepoRoot: root, StateRoot: work, SnapshotPath: snapshot, TopologyPath: receipt, SessionVersion: SessionV3,
	})
	if err != nil {
		t.Fatal(err)
	}
	observe := func(session, want string, files ...string) v3TopologyIssue {
		t.Helper()
		res, err := engine.ProcessEnvelope(ctx, eventbus.EnvelopeV2{
			Host: eventbus.HostClaude, RawEvent: "PostToolUse", FSMTrigger: eventbus.StateS3CodingInFlight,
			SessionID: session, ContextID: session, CWD: root, TouchedFiles: files,
		})
		if err != nil {
			t.Fatal(err)
		}
		st, found, err := engine.store.LoadReadOnly(eventbus.HostClaude, session, engine.RepoHash())
		if err != nil || !found {
			t.Fatalf("read committed session: found=%t, %v", found, err)
		}
		for _, row := range st.v3.evidence {
			for _, issue := range row.Topology {
				if issue.IssueKey == binding.IssueKey && row.File == missing && issue.Resolution != nil && issue.Validity == want {
					return issue
				}
			}
		}
		t.Fatalf("expected %s review at %s: %+v; diagnostic: %+v", want, missing, st.v3.evidence, res.S3Diagnostic)
		return v3TopologyIssue{}
	}
	first := observe("edit-only", "valid", missing)
	observe("edit-and-delete", "valid", missing)
	write(filepath.Join(root, edited), "package present\nfunc Caption() string { return \"Title\" }\n")
	if err := os.Remove(filepath.Join(root, missing)); err != nil {
		t.Fatal(err)
	}
	generate(receipt)
	control := observe("edit-only", "invalid", edited)
	batch := observe("edit-and-delete", "unverified", edited, missing)
	if *control.Resolution != *first.Resolution || *batch.Resolution != *first.Resolution ||
		len(batch.Witnesses) == 0 || slices.ContainsFunc(batch.Witnesses, func(w archgraph.ScopedFact) bool {
		return w.Coverage != archfacts.ExternalUnavailable || w.Digest != nil
	}) {
		t.Fatalf("missing witness should retain the receipt and its unavailable anchors: %+v", batch)
	}
}

func TestStateRoutingTopologyFromPairedGoEdit(t *testing.T) {
	root := t.TempDir()
	cache := t.TempDir()
	topology := filepath.Join(t.TempDir(), "topology.json")
	ctx := context.Background()
	write := func(path, content string) {
		t.Helper()
		abs := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.test/s3state\n\ngo 1.26.0\n")
	write("model/model.go", `package model
type State int
const (Open State = iota; Closed)
type Task struct { State State }
`)
	const writer = `package writer
import "example.test/s3state/model"
func Commit(task *model.Task) { task.State = model.Closed }
`
	write("writer/save.go", writer)
	const rel = "flow/route.go"
	const before = `package flow
import "example.test/s3state/model"
func Route(task *model.Task) {
	switch task.State { case model.Open: return }
}
`
	const readOnly = `package flow
import "example.test/s3state/model"
func Route(task *model.Task) {
	switch task.State { case model.Closed: return }
}
`
	const after = `package flow
import ("example.test/s3state/model"; "example.test/s3state/writer")
func Route(task *model.Task) {
	switch task.State { case model.Open: writer.Commit(task) }
}
`
	engine, err := NewEngine(EngineOptions{
		RepoRoot: root, StateRoot: cache, SnapshotPath: phase2SnapshotPath(t), TopologyPath: topology,
		StopMode: "enforce", StopModeExplicit: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Populate the existing blob cache before any topology-aware S3 observation.
	for _, text := range []string{before, after, readOnly} {
		cached := ExtractFileSitesCached(cache, engine.RepoHash(), rel, []byte(text))
		if cached.ParseStatus != ParseStatusOK {
			t.Fatalf("fixture parse status = %s", cached.ParseStatus)
		}
		for _, site := range cached.Sites {
			if site.Fingerprint == stateRoutingFingerprint {
				t.Fatal("blob cache emitted a topology fingerprint without a typed view")
			}
		}
	}
	generate := func() {
		t.Helper()
		pack, err := archgraph.Generate(ctx, root, ".", nil, policy.DefaultPolicy().Runtime)
		if err != nil {
			t.Fatal(err)
		}
		if len(pack.Limitations) != 0 {
			t.Fatal(pack.Limitations)
		}
		if err := archgraph.Write(topology, pack); err != nil {
			t.Fatal(err)
		}
	}
	fire := func(event, session, id string) ProcessResult {
		t.Helper()
		packet, err := json.Marshal(map[string]any{
			"hook_event_name": event, "session_id": session, "cwd": root,
			"tool_name": "Edit", "tool_use_id": id, "tool_input": map[string]string{"file_path": rel},
		})
		if err != nil {
			t.Fatal(err)
		}
		out, err := engine.HandleRawEvent(ctx, eventbus.HostClaude, "", packet)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	const title = "状态机须具名枚举穷尽路由并拒绝非法跃迁"
	matched := func(out ProcessResult) bool {
		return strings.Contains(strings.Join(out.HostOutput.InjectMessages, "\n"), stateRoutingFingerprint+"："+title)
	}
	t.Run("without-write-before", func(t *testing.T) {
		write(rel, after)
		generate()
		out := fire("PostToolUse", "unpaired-go", "1")
		if matched(out) || !strings.Contains(out.TopologyNotice, "no paired") {
			t.Fatalf("unpaired write triggered topology: %+v", out)
		}
	})
	t.Run("read-only-dispatch", func(t *testing.T) {
		write(rel, before)
		generate()
		fire("PreToolUse", "readonly-go", "1")
		write(rel, readOnly)
		generate()
		out := fire("PostToolUse", "readonly-go", "1")
		if matched(out) || out.TopologyNotice != "" {
			t.Fatalf("read-only update gave an unexpected topology result: %+v", out)
		}
	})
	t.Run("other-input-changed", func(t *testing.T) {
		write(rel, before)
		generate()
		fire("PreToolUse", "other-input-go", "1")
		write(rel, after)
		write("writer/save.go", writer+"\n// changed outside the edit\n")
		generate()
		out := fire("PostToolUse", "other-input-go", "1")
		if matched(out) || !strings.Contains(out.TopologyNotice, "outside the explicit edit") {
			t.Fatalf("cross-view comparison was accepted: %+v", out)
		}
		write("writer/save.go", writer)
	})
	t.Run("paired-write-selects-existing-card", func(t *testing.T) {
		const session = "paired-go"
		write(rel, before)
		generate()
		fire("PreToolUse", session, "1")
		write(rel, after)
		generate()
		out := fire("PostToolUse", session, "1")
		if !matched(out) || out.ExitCode != 0 {
			t.Fatalf("paired S3 did not produce the state routing card: %+v", out)
		}
		st, found, err := engine.Store().LoadReadOnly(eventbus.HostClaude, session, engine.RepoHash())
		if err != nil || !found {
			t.Fatalf("session not persisted: %v", err)
		}
		for _, rule := range st.RuleInstances {
			if rule.EntityID == "card.contract.exhaustive_state_transitions" && rule.ObligationStatus == "open_required" {
				t.Fatal("topology hint added a mandatory legacy record")
			}
		}
		again := fire("PostToolUse", session, "1")
		if matched(again) {
			t.Fatalf("consumed pre-edit observation fired again: %+v", again)
		}
	})
}
