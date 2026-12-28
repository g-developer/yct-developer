package fsm

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
)

func TestManualAckCannotResolveRequired(t *testing.T) {
	st := NewDefaultSessionState("claude", "manual-test", "manual-test", RepoRootHash(t.TempDir()), "test-generation", RepoProfileV2{})
	upsertRuleInstance(&st, ruleInstanceUpsert{
		EntityType:       "L1_card",
		EntityID:         "card.required",
		ScopeKey:         "client.go::client::site",
		ObligationStatus: "open_required",
		DisplayState:     "FIRED",
	})
	if err := ResolveManualAck(&st, "card.required", "client.go::client::site"); err == nil {
		t.Fatal("manual acknowledgement closed required obligation")
	}
	if st.SyncOpenRequiredCount() != 1 || st.RuleInstances[0].DisplayState != "FIRED" {
		t.Fatal("rejected acknowledgement mutated the ledger")
	}
}

func TestFlockTimeoutNoMutationNoInject(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	e, err := NewEngine(EngineOptions{RepoRoot: t.TempDir(), StateRoot: t.TempDir(), LockTimeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := e.HandleRawEvent(ctx, eventbus.HostAGY, "", []byte(`{"hookEventName":"PreInvocation","conversationId":"lock-test","invocationNum":0}`)); err != nil {
		t.Fatal(err)
	}
	path := e.store.SessionFilePath(eventbus.HostAGY, "lock-test", e.repoRootHash)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(e.store.LockFilePath(eventbus.HostAGY, "lock-test", e.repoRootHash), os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	got, err := e.HandleRawEvent(ctx, eventbus.HostAGY, "", []byte(`{"hookEventName":"PreInvocation","conversationId":"lock-test","invocationNum":1}`))
	if err != nil || !got.LockTimedOut || string(got.StdoutJSON) != "{}" || got.InjectedTokens != 0 || got.SnapshotLoaded {
		t.Fatalf("lock timeout injected or loaded snapshot: %+v %v", got, err)
	}
	after, err := os.ReadFile(path)
	if err != nil || string(after) != string(before) {
		t.Fatal("timeout changed session state")
	}
}

func TestS4L2DisabledUntilCalibrated(t *testing.T) {
	got, status := QueryS4L2Guarded(S4L2Enabled, []L2EvidenceCandidate{{PointID: "local-candidate", ApplicableLanguages: []string{"go"}}}, []string{"go"}, nil)
	if len(got) != 0 || status != "not_enabled" {
		t.Fatalf("Phase 1b queried L2: %+v %s", got, status)
	}
}
