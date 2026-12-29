package crosslang

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestP1ArchitectureLocksPoolsAndPythonFixes(t *testing.T) {
	// 1. AST field `.Name` switch must NOT emit repeated-routing FP, while 3 domain route sites DO emit with Lines.
	astVisitorSrc := []byte(`package asthelp
import "go/ast"
func walk(n *ast.Ident, s *ast.Ident, k *ast.Ident) string {
	switch n.Name {
	case "Alpha": return "1"
	}
	switch s.Name {
	case "Beta": return "2"
	}
	switch k.Name {
	case "Gamma": return "3"
	}
	return ""
}
`)
	for _, s := range AnalyzeGoFile("asthelp.go", astVisitorSrc) {
		if s.SignalID == SigArchFactoryRegistryGap {
			t.Fatalf("unexpected AST `.Name` false positive: %+v", s)
		}
	}

	// 2. Dual-instance lock without canonical ordering guard -> AB-BA block; with ID guard -> clean.
	transferBad := []byte(`package bank
import "sync"
type Account struct { ID int; mu sync.Mutex; bal int }
func TransferBad(from, to *Account, n int) {
	from.mu.Lock()
	defer from.mu.Unlock()
	to.mu.Lock()
	defer to.mu.Unlock()
	from.bal -= n
	to.bal += n
}
`)
	badLocks := AnalyzeGoPackageLockOrder([]GoPackageFile{{RelPath: "bank.go", Src: transferBad}})
	if len(badLocks) == 0 || badLocks[0].SignalID != SigConcLockOrderInversion {
		t.Fatalf("expected dual-instance AB-BA lock hazard, got %+v", badLocks)
	}

	transferGood := []byte(`package bank
import "sync"
type Account struct { ID int; mu sync.Mutex; bal int }
func TransferGood(from, to *Account, n int) {
	if from.ID > to.ID {
		from, to = to, from
	}
	from.mu.Lock()
	defer from.mu.Unlock()
	to.mu.Lock()
	defer to.mu.Unlock()
	from.bal -= n
	to.bal += n
}
`)
	if goodLocks := AnalyzeGoPackageLockOrder([]GoPackageFile{{RelPath: "bank.go", Src: transferGood}}); len(goodLocks) != 0 {
		t.Fatalf("ordered dual-instance lock triggered false positive: %+v", goodLocks)
	}

	// 3. Branch-nested blocking IO under lock, flock IO under lock, stampede, WaitGroup identity, and bare worker var.
	concSrc := []byte(`package svc
import (
	"net/http"
	"sync"
	"syscall"
)
type Svc struct { mu sync.Mutex; cache map[string]string }
func (s *Svc) branchIO(flag bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if flag {
		http.Get("https://example.com")
	}
}
func flockIO(fd int) {
	_ = syscall.Flock(fd, syscall.LOCK_EX)
	defer syscall.Flock(fd, syscall.LOCK_UN)
	http.Get("https://example.com")
}
func (s *Svc) stampede(k string) string {
	s.mu.Lock()
	v, ok := s.cache[k]
	s.mu.Unlock()
	if ok { return v }
	http.Get("https://example.com")
	s.mu.Lock()
	s.cache[k] = "x"
	s.mu.Unlock()
	return v
}
func bareWorkerVar(items []int) {
	workers := 4
	_ = workers
	for range items {
		go func() { http.Get("https://example.com") }()
	}
}
func wrongWGJoin(items []int) {
	var wg, other sync.WaitGroup
	cancel := func() {}
	for range items {
		wg.Add(1)
		go func() { defer wg.Done() }()
	}
	cancel()
	other.Wait()
}
`)
	concSigs := AnalyzeGoFile("conc.go", concSrc)
	var gotBranchIO, gotFlockIO, gotStampede, gotBareWorker, gotWrongWG bool
	for _, s := range concSigs {
		if s.SignalID == SigConcIOUnderLock && s.SectionOrSymbol == "Svc.branchIO" {
			gotBranchIO = true
		}
		if s.SignalID == SigConcIOUnderLock && s.SectionOrSymbol == "flockIO" {
			gotFlockIO = true
		}
		if s.SignalID == SigNetMissingCircuitOrBackpressure && s.SectionOrSymbol == "Svc.stampede" && strings.Contains(s.Detail, "stampede") {
			gotStampede = true
		}
		if s.SignalID == SigConcUnboundedQueueOrTasks && s.SectionOrSymbol == "bareWorkerVar" {
			gotBareWorker = true
		}
		if s.SignalID == SigConcTaskLeakOrNoCancel && s.SectionOrSymbol == "wrongWGJoin" {
			gotWrongWG = true
		}
	}
	if !gotBranchIO || !gotFlockIO || !gotStampede || !gotBareWorker || !gotWrongWG {
		t.Fatalf("missing P1 concurrency detections: branchIO=%v flockIO=%v stampede=%v bareWorker=%v wrongWG=%v",
			gotBranchIO, gotFlockIO, gotStampede, gotBareWorker, gotWrongWG)
	}

	// 4. sync.Pool defer Put safe vs post-Put Bytes() escape + no usesSyncPool string blindness.
	deferSafe := []byte(`package pooluse
import (
	"bytes"
	"sync"
)
func safeUse(p *sync.Pool) string {
	b := p.Get().(*bytes.Buffer)
	b.Reset()
	defer p.Put(b)
	if b.Cap() > 64 { return "" }
	b.WriteString("ok")
	return b.String()
}
`)
	for _, s := range AnalyzeGoFile("poolsafe.go", deferSafe) {
		if s.Capability == "go-pool-used-after-return" {
			t.Fatalf("defer p.Put triggered false go-pool-used-after-return: %+v", s)
		}
	}
	escapeUse := []byte(`package pooluse
import (
	"bytes"
	"sync"
)
func badEscape() []byte {
	var p sync.Pool
	b := p.Get().(*bytes.Buffer)
	b.Reset()
	p.Put(b)
	return b.Bytes()
}
func stringBlind(xs []string) {
	_ = "sync.Pool"
	for range xs {
		b := new(bytes.Buffer)
		_ = b
	}
}
`)
	var gotEscape, gotHotBuf bool
	for _, s := range AnalyzeGoFile("poolbad.go", escapeUse) {
		if s.Capability == "go-pool-used-after-return" && s.SectionOrSymbol == "badEscape" {
			gotEscape = true
		}
		if s.Capability == "go-hot-buffer-allocation" && s.SectionOrSymbol == "stringBlind" {
			gotHotBuf = true
		}
	}
	if !gotEscape || !gotHotBuf {
		t.Fatalf("missing P1 pool detections: escape=%v hotBuf=%v", gotEscape, gotHotBuf)
	}

	// 5. SQL PingContext must not mask unbounded Query.
	sqlSrc := []byte(`package dbpkg
import (
	"context"
	"database/sql"
)
func run(ctx context.Context, db *sql.DB) {
	db.SetMaxOpenConns(10)
	_ = db.PingContext(ctx)
	_, _ = db.Query("SELECT 1")
}
`)
	gotSQLWait := false
	for _, s := range AnalyzeGoFile("db.go", sqlSrc) {
		if s.Capability == "go-db-acquire-wait-unbounded" {
			gotSQLWait = true
		}
	}
	if !gotSQLWait {
		t.Fatalf("PingContext masked unbounded db.Query in go-db-acquire-wait-unbounded")
	}

	// 6. Python small tuple loop FP & multiprocessing.Pool FP.
	pyLoopSrc := []byte(`def eval_sides(items):
    for item in items:
        for side in ('positive', 'negative'):
            _ = (item, side)
`)
	for _, s := range AnalyzePythonFile("eval.py", pyLoopSrc, t.Context()) {
		if s.SignalID == SigAlgoNestedLookupInLoop {
			t.Fatalf("small constant tuple loop emitted nested-lookup FP: %+v", s)
		}
	}

	if pyBin, err := exec.LookPath("python3"); err == nil {
		bridge := filepath.Join("bridge", "python_bridge.py")
		cmd := exec.Command(pyBin, bridge)
		cmd.Stdin = strings.NewReader("import multiprocessing as mp\ndef work(x): return x\nwith mp.Pool(4) as pool:\n    pool.map(work, [1, 2])\n")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("python bridge failed: %v: %s", err, out)
		}
		if strings.Contains(string(out), "python-resource-fork-unsafe-pool") || strings.Contains(string(out), "python-resource-per-request-pool") {
			t.Fatalf("multiprocessing.Pool falsely flagged as HTTP/DB pool: %s", out)
		}
	}

	// 7. Non-blocking syscall.Flock LOCK_NB retry loop sleep and guarded atomic temp/write/rename
	// under flock must NOT fire conc_io_under_lock, whereas remote/HTTP I/O after break under held flock MUST fire.
	flockSafeSrc := []byte(`package lockpkg
import (
	"net/http"
	"os"
	"syscall"
	"time"
)
func retryFlockSafe(fd int, target string, data []byte) error {
	for {
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	tmp, err := os.CreateTemp("", "lock-*")
	if err != nil {
		return err
	}
	_, _ = tmp.Write(data)
	_ = tmp.Sync()
	_ = tmp.Close()
	return os.Rename(tmp.Name(), target)
}
func postBreakFlockIO(fd int) {
	for {
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	_, _ = http.Get("https://example.invalid")
}
`)
	var safeBad, realIO bool
	for _, s := range AnalyzeGoFile("flock_nb.go", flockSafeSrc) {
		if s.SignalID == SigConcIOUnderLock && s.SectionOrSymbol == "retryFlockSafe" {
			safeBad = true
		}
		if s.SignalID == SigConcIOUnderLock && s.SectionOrSymbol == "postBreakFlockIO" {
			realIO = true
		}
	}
	if safeBad || !realIO {
		t.Fatalf("LOCK_NB retry handling broken: safeBad=%v realIO=%v", safeBad, realIO)
	}
}
