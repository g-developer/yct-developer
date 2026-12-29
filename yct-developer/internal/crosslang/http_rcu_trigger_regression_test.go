package crosslang

import (
	"strings"
	"testing"
)

func TestHTTPWrapperPointerAliasRebindingHighOrder(t *testing.T) {
	rebindSrc := []byte(`package client

import (
	"io"
	"net/http"
)

type Wrap struct {
	Resp *http.Response
}

func RebindAlias(cli *http.Client, r1, r2 *http.Request, w *Wrap) {
	resp1, err := cli.Do(r1)
	if err != nil {
		return
	}
	resp2, err := cli.Do(r2)
	if err != nil {
		return
	}
	p := w
	p.Resp = resp1
	q := p
	q.Resp = resp2
	_, _ = io.Copy(io.Discard, io.LimitReader(p.Resp.Body, 1024))
	_ = p.Resp.Body.Close()
}

func SafeWrapperHelper(cli *http.Client, req *http.Request) error {
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	w := &Wrap{Resp: resp}
	defer closeAndDrainWrap(w)
	return nil
}

func closeAndDrainWrap(w *Wrap) {
	if w != nil && w.Resp != nil && w.Resp.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(w.Resp.Body, 1024))
		_ = w.Resp.Body.Close()
	}
}
`)
	sigs := AnalyzeGoFile("wrap.go", rebindSrc)
	var rebindSigs, safeSigs []HighLevelSignal
	for _, s := range sigs {
		if s.SignalID != SigNetLBHealthcheckOrDrainRisk {
			continue
		}
		switch s.SectionOrSymbol {
		case "RebindAlias":
			rebindSigs = append(rebindSigs, s)
		case "SafeWrapperHelper":
			safeSigs = append(safeSigs, s)
		}
	}
	if len(safeSigs) != 0 {
		t.Fatalf("unexpected body drain finding on SafeWrapperHelper: %+v", safeSigs)
	}
	if len(rebindSigs) != 1 || rebindSigs[0].GoHTTPBodyDrain == nil {
		t.Fatalf("expected exactly 1 body drain signal (for unclosed resp1) on RebindAlias, got %+v", rebindSigs)
	}
	if rebindSigs[0].GoHTTPBodyDrain.CloseObserved || rebindSigs[0].GoHTTPBodyDrain.DrainBounded {
		t.Fatalf("resp1 must NOT be marked closed or bounded after pointer-alias rebinding: %+v", rebindSigs[0].GoHTTPBodyDrain)
	}
}

func TestRCUAtomicTypeAndPreStoreInPlaceMutations(t *testing.T) {
	badCases := []struct {
		name string
		src  string
	}{
		{
			name: "append_uncloned_slice_atomic_pointer",
			src: `package rcu
import "sync/atomic"
type Table struct { Items []int }
func Update(p *atomic.Pointer[Table], x int) {
	old := p.Load()
	next := *old
	next.Items = append(next.Items, x)
	p.Store(&next)
}
`,
		},
		{
			name: "copy_uncloned_slice_atomic_value",
			src: `package rcu
import "sync/atomic"
type Table struct { Items []int }
func Update(v *atomic.Value, extra []int) {
	old := v.Load().(*Table)
	next := *old
	copy(next.Items, extra)
	v.Store(&next)
}
`,
		},
		{
			name: "clear_uncloned_map_struct_field_atomic",
			src: `package rcu
import "sync/atomic"
type Table struct { Meta map[string]int }
type Registry struct { cur atomic.Pointer[Table] }
func (r *Registry) Reset() {
	old := r.cur.Load()
	next := *old
	clear(next.Meta)
	r.cur.Store(&next)
}
`,
		},
		{
			name: "receiver_mutate_before_store",
			src: `package rcu
import "sync/atomic"
type Table struct { Items []int }
func (t *Table) Mutate(x int) { t.Items[0] = x }
func Update(p *atomic.Pointer[Table], x int) {
	old := p.Load()
	next := *old
	next.Mutate(x)
	p.Store(&next)
}
`,
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			sigs := AnalyzeGoFile(tc.name+".go", []byte(tc.src))
			var found bool
			for _, s := range sigs {
				if s.SignalID == SigLinuxUnboundedMemoryOrIO && strings.Contains(s.Detail, "RCU/CoW") {
					found = true
				}
			}
			if !found {
				t.Fatalf("%s: expected RCU/CoW signal, got %+v", tc.name, sigs)
			}
		})
	}

	safeSrc := []byte(`package rcu
import (
	"maps"
	"slices"
	"sync/atomic"
)
type Table struct {
	Items []int
	Meta  map[string]int
}
func (t *Table) Get(k string) int { return t.Meta[k] }
func SafeUpdate(p *atomic.Pointer[Table], x int) {
	old := p.Load()
	_ = old.Get("a")
	next := *old
	next.Items = slices.Clone(old.Items)
	next.Items = append(next.Items, x)
	next.Meta = maps.Clone(old.Meta)
	next.Meta["k"] = x
	p.Store(&next)
}
`)
	for _, s := range AnalyzeGoFile("safe_rcu.go", safeSrc) {
		if s.SignalID == SigLinuxUnboundedMemoryOrIO && strings.Contains(s.Detail, "RCU/CoW") {
			t.Fatalf("unexpected RCU/CoW false positive on cloned update: %+v", s)
		}
	}
}

func TestPLpgSQLTriggerJSONBWriteAmplification(t *testing.T) {
	badSQL := `
CREATE OR REPLACE FUNCTION public.refresh_parent_snapshot()
RETURNS TRIGGER AS $trg$
BEGIN
    UPDATE public.parent_snapshots
       SET payload = jsonb_set(payload, '{latest}', to_jsonb(NEW))
     WHERE id = NEW.parent_id;
    RETURN NEW;
END;
$trg$ LANGUAGE plpgsql;

CREATE TRIGGER trg_items_snapshot
AFTER INSERT OR UPDATE ON public.items
FOR EACH ROW EXECUTE FUNCTION public.refresh_parent_snapshot();

CREATE OR REPLACE FUNCTION audit_kv_changes()
RETURNS TRIGGER AS $$
DECLARE
    kv RECORD;
BEGIN
    FOR kv IN SELECT * FROM jsonb_each_text(to_jsonb(NEW)) LOOP
        INSERT INTO audit_kv_log(k, v) VALUES (kv.key, kv.value);
    END LOOP;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_audit_kv
AFTER UPDATE ON public.items
FOR EACH ROW EXECUTE PROCEDURE audit_kv_changes();
`
	sigs := AnalyzeFile("migrations/010_triggers.sql", []byte(badSQL))
	var triggerSigs []HighLevelSignal
	for _, s := range sigs {
		if s.SignalID == SigSQLTriggerJSONBWriteAmp {
			triggerSigs = append(triggerSigs, s)
		}
		if s.SignalID == SigSQLMigrationIndex || s.SignalID == SigSQLMigrationDrop || s.SignalID == SigSQLMigrationNotNull {
			t.Fatalf("existing migration rules must not misfire inside trigger body: %+v", s)
		}
	}
	if len(triggerSigs) != 2 {
		t.Fatalf("expected 2 %s signals, got %+v", SigSQLTriggerJSONBWriteAmp, triggerSigs)
	}
	issues := ProjectHighOrderIssues(sigs)
	if len(issues) < 2 {
		t.Fatalf("expected trigger JSONB write-amplification signals projected into HighOrderIssues, got %+v", issues)
	}

	cleanSQL := `
CREATE OR REPLACE FUNCTION stmt_level_refresh()
RETURNS TRIGGER AS $$
BEGIN
    UPDATE parent_snapshots SET payload = to_jsonb(NEW) WHERE id = 1;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_stmt_refresh
AFTER INSERT ON items
FOR EACH STATEMENT EXECUTE FUNCTION stmt_level_refresh();

CREATE OR REPLACE FUNCTION touch_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    -- jsonb_set(payload, '{}', to_jsonb(NEW)) in comment must be ignored
    NEW.updated_at := NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_touch_updated_at
BEFORE UPDATE ON items
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
`
	for _, s := range AnalyzeFile("migrations/011_clean_triggers.sql", []byte(cleanSQL)) {
		if s.SignalID == SigSQLTriggerJSONBWriteAmp {
			t.Fatalf("unexpected %s false positive on clean triggers: %+v", SigSQLTriggerJSONBWriteAmp, s)
		}
	}
}
