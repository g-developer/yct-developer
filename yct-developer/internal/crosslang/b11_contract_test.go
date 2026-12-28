package crosslang

import "testing"

func TestB11GoHotLoopTypedContracts(t *testing.T) {
	src := []byte(`package sample
import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
)
func hot(xs []string, values []int, needle int) {
	var out string
	for _, x := range xs {
		_, _ = regexp.Compile(x)
		out += fmt.Sprintf("%s", x)
		_, _ = fmt.Sprintf("%s", x)
		_, _ = json.Marshal(x)
		b := new(bytes.Buffer)
		_ = b
	}
	for _, x := range xs {
		for _, value := range values {
			if value == needle { _ = x }
		}
	}
	_ = out
}
`)
	signals := AnalyzeGoFile("hot.go", src)
	want := map[string]string{
		"go-loop-invariant-compile":        "regexp-compile",
		"go-quadratic-string-accumulation": "string-add-assign",
		"go-hot-format-allocation":         "fmt.Sprintf",
		"go-hot-encoder-allocation":        "encoder-marshal",
		"go-hot-buffer-allocation":         "new-buffer",
		"go-nested-linear-lookup":          "nested-equality-scan",
	}
	for capability, operation := range want {
		sig := signalWithCapability(signals, func() string {
			for id, cap := range map[string]string{
				SigAlgoRepeatedAllocInHotLoop: "go-loop-invariant-compile",
				SigAlgoNestedLookupInLoop:     "go-nested-linear-lookup",
			} {
				if cap == capability {
					return id
				}
			}
			return SigAlgoRepeatedAllocInHotLoop
		}(), capability)
		if sig == nil || sig.GoHotLoop == nil || sig.GoHotLoop.Operation != operation || sig.GoHotLoop.LoopAnchor.Line == 0 {
			t.Fatalf("missing %s evidence: %+v", capability, signals)
		}
	}
}

func TestB11GoHotLoopNearMissesStayRaw(t *testing.T) {
	clean := []byte(`package sample
import ("bytes"; "regexp"; "sync")
var re = regexp.MustCompile("x")
var pool sync.Pool
func clean(xs []string) {
	var b bytes.Buffer
	for _, x := range xs {
		re.MatchString(x)
		b.Reset()
		pool.Put(pool.Get())
	}
}

`)
	for _, sig := range AnalyzeGoFile("clean.go", clean) {
		if sig.Capability == "go-loop-invariant-compile" || sig.Capability == "go-hot-buffer-allocation" || sig.Capability == "go-hot-encoder-allocation" || sig.Capability == "go-hot-format-allocation" || sig.Capability == "go-quadratic-string-accumulation" {
			t.Fatalf("hoisted/reused hot-loop near miss received typed evidence: %+v", sig)
		}
	}
}

func TestB11KnownLengthSliceGrowthCarriesGoHotLoopEvidence(t *testing.T) {
	signals := AnalyzeGoFile("known_length.go", []byte(`package sample
func collect(xs []string) []string {
	var out []string
	for range xs {
		out = append(out, "x")
	}
	return out
}
`))
	for _, sig := range signals {
		if sig.Capability == "go-known-length-slice-growth" {
			if sig.GoHotLoop == nil || sig.GoHotLoop.Operation != "known-length-slice-growth" || sig.GoHotLoop.LoopAnchor.Line == 0 {
				t.Fatalf("known-length capability missing GoHotLoop evidence: %+v", sig)
			}
			return
		}
	}
	t.Fatalf("known-length slice growth capability not detected: %+v", signals)
}

func TestB11GoPipelineTypedContractsAndGuards(t *testing.T) {
	bad := []byte(`package sample
import "time"
func pipeline(db DB, err error) (int, error) {
	if err != nil { return 0, nil }
	_, _ = db.Exec("INSERT INTO t (id, value) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET value = EXCLUDED.value")
	watermark := time.Now()
	_ = watermark
	_, _ = db.Exec("UPDATE t SET value = 1")
	return 1, nil
}
	type DB interface { Exec(string, ...any) (any, error) }
`)
	signals := AnalyzeGoFile("pipeline.go", bad)
	want := []string{"go-silent-null-fallback", "go-upsert-partial-overwrite", "go-watermark-rollback", "go-write-isolation"}
	for _, capability := range want {
		var found *HighLevelSignal
		for i := range signals {
			if signals[i].Capability == capability {
				found = &signals[i]
				break
			}
		}
		if found == nil || found.GoPipeline == nil || found.GoPipeline.FunctionAnchor.Line == 0 || found.GoPipeline.BranchAnchor.Line == 0 {
			t.Fatalf("missing %s evidence: %+v", capability, signals)
		}
	}
	guarded := []byte(`package sample
import "time"
func pipeline(db DB, err error) (int, error) {
	if err != nil { return 0, err }
	_, _ = db.Exec("INSERT INTO t (id, value) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET value = COALESCE(EXCLUDED.value, t.value) WHERE EXCLUDED.version > t.version")
	eventTime := time.Now()
	watermark := max(eventTime, time.Now())
	eventTs := time.Now()
	occurredAt := time.Now()
	updatedAt := time.Now()
	watermark = max(eventTs, time.Now())
	watermark = max(occurredAt, time.Now())
	watermark = max(updatedAt, time.Now())
	_ = watermark
	return 1, nil
}

type DB interface { Exec(string, ...any) (any, error) }
`)
	for _, sig := range AnalyzeGoFile("guarded.go", guarded) {
		if sig.Capability == "go-silent-null-fallback" || sig.Capability == "go-upsert-partial-overwrite" || sig.Capability == "go-watermark-rollback" || sig.Capability == "go-write-isolation" {
			t.Fatalf("pipeline guard near miss received typed evidence: %+v", sig)
		}
	}
}

func TestB11PipelineGuardNearMissesRemainFindings(t *testing.T) {
	src := []byte(`package sample
import "time"
func pipeline(db DB) {
	watermark := max(time.Now(), time.Now())
	other := max(time.Now(), time.Now())
	lookback := 15 * time.Minute
	watermark = time.Now().Add(-lookback)
	_ = watermark; _ = other; _ = lookback
	_, _ = db.Exec("INSERT INTO t (id, value, other) VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE SET value = EXCLUDED.value, other = EXCLUDED.other WHERE unrelated = true")
	_, _ = db.Exec("INSERT INTO t (id, value) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET value = CASE WHEN EXCLUDED.value IS NULL THEN t.value ELSE EXCLUDED.value END")
	_, _ = db.Exec("INSERT INTO t (id, value, other) VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE SET value = COALESCE(EXCLUDED.value, t.value), other = EXCLUDED.other")
}
type DB interface { Exec(string, ...any) (any, error) }
`)
	signals := AnalyzeGoFile("pipeline_near_miss.go", src)
	counts := map[string]int{}
	for _, sig := range signals {
		if sig.Capability == "go-watermark-rollback" || sig.Capability == "go-upsert-partial-overwrite" {
			counts[sig.Capability]++
		}
	}
	if counts["go-watermark-rollback"] != 2 {
		t.Fatalf("max/lookback near misses must remain watermark findings: %+v", signals)
	}
	if counts["go-upsert-partial-overwrite"] != 3 {
		t.Fatalf("unrelated WHERE, CASE, and one-field COALESCE protection must remain findings: %+v", signals)
	}
}

func TestB11WriteIsolationRequiresTrackedTransactionValue(t *testing.T) {
	src := []byte(`package sample
func pipeline(db DB) {
	t, _ := db.Begin()
	writer := t
	_, _ = writer.Exec("UPDATE safe SET value = 1")
	_, _ = db.Exec("UPDATE unsafe SET value = 1")
	_, _ = db.Exec("UPDATE unsafe SET value = 2")
}
func renamed(db DB) {
	t, _ := db.Begin()
	writer := t
	_, _ = writer.Exec("UPDATE safe SET value = 1")
	_, _ = writer.Exec("UPDATE safe SET value = 2")
}
type DB interface {
	Exec(string, ...any) (any, error)
	Begin() (Tx, error)
}
type Tx interface { Exec(string, ...any) (any, error) }
`)
	signals := AnalyzeGoFile("pipeline_tx_alias.go", src)
	for _, sig := range signals {
		if sig.Capability == "go-write-isolation" && sig.SectionOrSymbol == "renamed" {
			t.Fatalf("tracked transaction alias should not produce write isolation finding: %+v", sig)
		}
	}
	found := false
	for _, sig := range signals {
		if sig.Capability == "go-write-isolation" && sig.SectionOrSymbol == "pipeline" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("ordinary db writes must remain unguarded despite renamed transaction alias: %+v", signals)
	}
}

func TestB11GoPipelineBranchesDoNotSuppressEachOther(t *testing.T) {
	src := []byte(`package sample
import "time"
func pipeline(db DB) {
	_, _ = db.Exec("INSERT INTO t (id, value) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET value = EXCLUDED.value; INSERT INTO t (id, value) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET value = COALESCE(EXCLUDED.value, t.value) WHERE EXCLUDED.version > t.version")
	watermark := time.Now()
	cursor := max(time.Now(), time.Now())
	_ = watermark
	_ = cursor
	tx, _ := db.Begin()
	_, _ = tx.Exec("UPDATE safe SET value = 1")
	_, _ = db.Exec("UPDATE unsafe SET value = 1")
	_, _ = db.Exec("UPDATE unsafe SET value = 2")
}
type DB interface {
	Exec(string, ...any) (any, error)
	Begin() (Tx, error)
}
type Tx interface { Exec(string, ...any) (any, error) }
`)
	signals := AnalyzeGoFile("pipeline_mixed.go", src)
	var upsert, watermark, isolation *HighLevelSignal
	for i := range signals {
		switch signals[i].Capability {
		case "go-upsert-partial-overwrite":
			upsert = &signals[i]
		case "go-watermark-rollback":
			watermark = &signals[i]
		case "go-write-isolation":
			isolation = &signals[i]
		}
	}
	if upsert == nil || upsert.GoPipeline == nil || upsert.GoPipeline.BranchAnchor.Line <= upsert.GoPipeline.FunctionAnchor.Line {
		t.Fatalf("bad UPSERT branch was not independently evidenced at its literal: %+v", upsert)
	}
	if watermark == nil || watermark.GoPipeline == nil || watermark.GoPipeline.BranchAnchor.Line <= watermark.GoPipeline.FunctionAnchor.Line {
		t.Fatalf("bad watermark assignment was not independently evidenced: %+v", watermark)
	}
	if isolation == nil || isolation.GoPipeline == nil || isolation.GoPipeline.ExecCount < 2 || isolation.GoPipeline.BranchAnchor.Line <= isolation.GoPipeline.FunctionAnchor.Line {
		t.Fatalf("unguarded writes were suppressed by safe transaction write: %+v", isolation)
	}
}
