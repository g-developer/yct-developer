package python

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/generic"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"strings"
)

type pyFunc struct {
	name      string
	indent    int
	startLine int
	endLine   int
	isEntry   bool
}

type pyProtoClass struct {
	name      string
	startLine int
	endLine   int
	methods   int
}

type pyLockScope struct {
	lock   string
	indent int // >=0 for `with` scope, -1 for explicit `.acquire()`
}

type pyMethodSource struct {
	bodySlice []string
	codeSlice []string
	bodyText  string
	codeText  string
	bodyLow   string
}

type pyBranchMetrics struct {
	cc          int
	elifChain   int
	maxElif     int
	maxElifLine int
	caseChain   int
	maxCase     int
	maxCaseLine int
}

type pyFuncWalker struct {
	ctx             *pyAuditCtx
	f               pyFunc
	src             pyMethodSource
	bm              pyBranchMetrics
	hasGuard        bool
	fLock           *generic.GenericFuncLockInfo
	loopIndent      int
	lockStack       []pyLockScope
	reportedBreaker bool
}

func (w *pyFuncWalker) activeLockNames() []string {
	out := make([]string, 0, len(w.lockStack))
	for _, s := range w.lockStack {
		out = protocol.AppendUniqueLock(out, s.lock)
	}
	return out
}

func (w *pyFuncWalker) emitLine(ln int, f pyFindingSpec) {
	f.sym, f.lStart, f.lEnd = w.f.name, ln, ln
	w.ctx.emit(f)
}

func inspectPythonFunc(ctx *pyAuditCtx, f pyFunc) *generic.GenericFuncLockInfo {
	bodySlice := ctx.lines[f.startLine-1 : f.endLine]
	codeSlice := ctx.codeLines[f.startLine-1 : f.endLine]
	bodyText := strings.Join(bodySlice, "\n")
	codeText := strings.Join(codeSlice, "\n")
	bodyLow := strings.ToLower(bodyText)

	w := &pyFuncWalker{
		ctx: ctx, f: f,
		src: pyMethodSource{
			bodySlice: bodySlice, codeSlice: codeSlice,
			bodyText: bodyText, codeText: codeText, bodyLow: bodyLow,
		},
		bm: pyBranchMetrics{
			cc: 1, maxElifLine: f.startLine, maxCaseLine: f.startLine,
		},
		hasGuard:   ctx.fileHasResilience || protocol.HasResilienceGuardText(bodyLow),
		fLock:      &generic.GenericFuncLockInfo{Sym: f.name, Line: f.startLine, DirectLocks: make(map[string]bool)},
		loopIndent: -1,
	}
	if fnLines := f.endLine - f.startLine + 1; fnLines > ctx.th.MaxFuncLines {
		ctx.emit(pyFindingSpec{
			sigID: protocol.SigArchOverlongFunction, dom: protocol.DomainArchitecture, sym: f.name, lStart: f.startLine, lEnd: f.endLine,
			sev: "advisory", conf: "high",
			detail: fmt.Sprintf("Python function %s spans %d lines (>%d threshold)", f.name, fnLines, ctx.th.MaxFuncLines),
			action: "Extract cohesive helper functions to preserve readability and unit-testability.",
		})
	}
	for offset, raw := range bodySlice {
		w.walkLine(offset, raw)
	}
	w.finalize()
	return w.fLock
}

func (w *pyFuncWalker) walkLine(offset int, raw string) {
	trim := strings.TrimSpace(raw)
	if trim == "" || strings.HasPrefix(trim, "#") {
		return
	}
	ln := w.f.startLine + offset
	ind := leadingSpaces(raw)
	code := w.src.codeSlice[offset]
	codeTrim := strings.TrimSpace(code)

	w.advanceScopeAndBranches(ind, code, codeTrim, ln)
	inspectPyFDAndSubprocess(w, codeTrim, offset, ln)
	inspectPyRequestsAndAiohttp(w, codeTrim, offset, ind, ln)
	inspectPyHttpxAndDBPools(w, codeTrim, offset, ind, ln)
	inspectPyExecutorAndWhileRetry(w, code, codeTrim, offset, ind, ln)
	w.trackLocksAndCalls(code, trim, offset, ind, ln)
	w.inspectForLoopOrHotLine(code, codeTrim, raw, offset, ind, ln)
	if pyExceptSilentRe.MatchString(code) && pyHandlerReturnsFallback(w.ctx.lines, w.ctx.codeLines, ln-1, w.f.endLine) {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigPipeSilentNullFallback, dom: protocol.DomainDataPipeline, sev: "audit_required", conf: "high",
			detail: "except handler silently returns zero/empty fallback instead of surfacing missing/error source status",
			action: "Propagate the error or return a structured status separating failure from valid zero.",
		})
	}
}

func (w *pyFuncWalker) advanceScopeAndBranches(ind int, code, codeTrim string, ln int) {
	if w.loopIndent >= 0 && ind <= w.loopIndent {
		w.loopIndent = -1
	}
	for len(w.lockStack) > 0 && w.lockStack[len(w.lockStack)-1].indent >= 0 && ind <= w.lockStack[len(w.lockStack)-1].indent {
		w.lockStack = w.lockStack[:len(w.lockStack)-1]
	}
	w.bm.cc += len(pyBranchTokRe.FindAllString(codeTrim, -1))
	trackPyBranchChains(w, code, codeTrim, ln)
}

func trackPyBranchChains(w *pyFuncWalker, code, codeTrim string, ln int) {
	if pyElifRe.MatchString(code) {
		w.bm.elifChain++
		if w.bm.elifChain+1 > w.bm.maxElif {
			w.bm.maxElif, w.bm.maxElifLine = w.bm.elifChain+1, ln
		}
	} else if strings.HasPrefix(codeTrim, "if ") {
		w.bm.elifChain = 0
	}
	if pyCaseBranchRe.MatchString(code) {
		w.bm.caseChain++
		if w.bm.caseChain > w.bm.maxCase {
			w.bm.maxCase, w.bm.maxCaseLine = w.bm.caseChain, ln
		}
	} else if strings.HasPrefix(codeTrim, "match ") {
		w.bm.caseChain = 0
	}
}

func inspectPyFDAndSubprocess(w *pyFuncWalker, codeTrim string, offset, ln int) {
	isOSOpen := strings.Contains(codeTrim, "os.open(")
	hasFDClose := isOSOpen && (strings.Contains(w.src.codeText, "os.close(") || strings.Contains(w.src.codeText, "os.fdopen("))
	if pyOpenRe.MatchString(codeTrim) && !strings.HasPrefix(codeTrim, "with ") &&
		!strings.Contains(w.src.codeText, ".close()") && !hasFDClose && !strings.HasPrefix(codeTrim, "return ") {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigLinuxFDOrResourceLeak, dom: protocol.DomainLinuxSystem, sev: "audit_required", conf: "high",
			detail: "open() called outside a `with` context manager without explicit close() (FD leak risk)",
			action: "Use `with open(...) as f:` so the file descriptor closes deterministically on exception.",
		})
	}
	checkPyFuncUnboundedRead(w, codeTrim, ln)
	if pySubprocRe.MatchString(codeTrim) {
		checkPyFuncSubprocessTimeout(w, codeTrim, offset, ln)
	}
}

func checkPyFuncUnboundedRead(w *pyFuncWalker, codeTrim string, ln int) {
	if (strings.Contains(codeTrim, ".read()") || strings.Contains(codeTrim, ".readlines()")) &&
		!protocol.HasAnySubstring(w.src.bodyLow, []string{"max_bytes", "max_size", "limit"}) {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigLinuxUnboundedMemoryOrIO, dom: protocol.DomainLinuxSystem, sev: "audit_required", conf: "high",
			detail: "unbounded .read()/.readlines() loads entire stream into memory without size cap (OOM risk)",
			action: "Pass an explicit byte limit to read(max_bytes) or stream line-by-line/in bounded chunks.",
		})
	}
}

func checkPyFuncSubprocessTimeout(w *pyFuncWalker, codeTrim string, offset, ln int) {
	win := protocol.PyCallWindow(w.src.bodySlice, offset, 12)
	isPopenGuarded := strings.Contains(codeTrim, "subprocess.Popen(") &&
		protocol.HasAnySubstring(w.src.codeText, []string{".wait(", ".communicate("}) && strings.Contains(w.src.bodyLow, "timeout")
	if strings.Contains(win, "timeout=") || isPopenGuarded {
		return
	}
	if strings.Contains(codeTrim, "subprocess.Popen(") && protocol.HasAnySubstring(w.src.bodyLow, []string{"deadline", "os.wait4"}) && strings.Contains(w.src.bodyLow, "timeout") {
		return
	}
	w.emitLine(ln, pyFindingSpec{
		sigID: protocol.SigLinuxUnboundedPipeProcess, dom: protocol.DomainLinuxSystem, sev: "audit_required", conf: "high",
		detail: "subprocess invocation lacks explicit timeout= (risks hung child process or pipe deadlock)",
		action: "Pass timeout=<seconds> and use communicate(timeout=...) instead of unbounded PIPE reads.",
	})
}

func inspectPyRequestsAndAiohttp(w *pyFuncWalker, codeTrim string, offset, ind, ln int) {
	if pyRequestsRe.MatchString(codeTrim) {
		win := protocol.PyCallWindow(w.src.bodySlice, offset, 4)
		if !strings.Contains(win, "timeout=") {
			w.emitLine(ln, pyFindingSpec{
				sigID: protocol.SigNetMissingTimeout, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
				detail: "HTTP client request lacks explicit timeout= parameter",
				action: "Always pass timeout=(connect_s, read_s) and reuse a pooled requests.Session / httpx.Client.",
			})
		}
		if w.loopIndent >= 0 && ind > w.loopIndent && strings.Contains(codeTrim, "requests.") && !strings.Contains(w.src.bodyText, "Session(") {
			w.emitLine(ln, pyFindingSpec{
				sigID: protocol.SigNetConnPoolOrKeepAliveMissing, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
				detail: "requests.<method> called inside loop without requests.Session opens a new connection per iteration",
				action: "Reuse a shared requests.Session with HTTPAdapter(pool_connections=..., pool_maxsize=...) across iterations.",
			})
		}
	}
	if strings.Contains(codeTrim, "aiohttp.ClientSession(") {
		inspectPyAiohttpSession(w, offset, ind, ln)
	}
	if strings.Contains(codeTrim, "aiohttp.TCPConnector(") {
		win := strings.Join(w.src.bodySlice[offset:min(len(w.src.bodySlice), offset+4)], " ")
		if !strings.Contains(win, "limit=") && !strings.Contains(win, "limit_per_host=") {
			w.emitLine(ln, pyFindingSpec{
				sigID: protocol.SigNetConnPoolOrKeepAliveMissing, dom: protocol.DomainNetworkLB, sev: "advisory", conf: "high",
				detail: "aiohttp.TCPConnector omits explicit limit / limit_per_host pool bounds",
				action: "Configure limit and limit_per_host explicitly to bound outbound socket fan-out.",
			})
		}
	}
}

func inspectPyAiohttpSession(w *pyFuncWalker, offset, ind, ln int) {
	win := strings.Join(w.src.bodySlice[offset:min(len(w.src.bodySlice), offset+5)], " ")
	if !strings.Contains(win, "timeout=") {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigNetMissingTimeout, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
			detail: "aiohttp.ClientSession created without explicit ClientTimeout",
			action: "Pass timeout=aiohttp.ClientTimeout(total=..., connect=...) and a bounded TCPConnector(limit=...).",
		})
	}
	if w.loopIndent >= 0 && ind > w.loopIndent {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigNetConnPoolOrKeepAliveMissing, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
			detail: "aiohttp.ClientSession constructed inside loop prevents connection pool reuse",
			action: "Hoist a single ClientSession with bounded TCPConnector(limit=...) outside the loop.",
		})
	}
}

func inspectPyHttpxAndDBPools(w *pyFuncWalker, codeTrim string, offset, ind, ln int) {
	if strings.Contains(codeTrim, "httpx.Client(") || strings.Contains(codeTrim, "httpx.AsyncClient(") {
		win := strings.Join(w.src.bodySlice[offset:min(len(w.src.bodySlice), offset+5)], " ")
		if !strings.Contains(win, "timeout=") {
			w.emitLine(ln, pyFindingSpec{
				sigID: protocol.SigNetMissingTimeout, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
				detail: "httpx.Client/AsyncClient constructed without explicit timeout=",
				action: "Pass explicit httpx.Timeout(...) and httpx.Limits(...) to bound socket waits and pool size.",
			})
		}
		if !strings.Contains(win, "limits=") || (w.loopIndent >= 0 && ind > w.loopIndent) {
			w.emitLine(ln, pyFindingSpec{
				sigID: protocol.SigNetConnPoolOrKeepAliveMissing, dom: protocol.DomainNetworkLB, sev: "advisory", conf: "high",
				detail: "httpx.Client/AsyncClient lacks explicit httpx.Limits(...) or is recreated inside loop",
				action: "Reuse a pooled httpx client configured with httpx.Limits(max_connections=..., max_keepalive_connections=...).",
			})
		}
	}
	if strings.Contains(codeTrim, "ClientTimeout(") || strings.Contains(codeTrim, "httpx.Timeout(") {
		win := strings.Join(w.src.bodySlice[offset:min(len(w.src.bodySlice), offset+4)], " ")
		if hasPyTimeoutInversion(win) {
			w.emitLine(ln, pyFindingSpec{
				sigID: protocol.SigNetConnPoolOrKeepAliveMissing, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
				detail: "HTTP client timeout inversion: connect/read timeout >= overall total timeout",
				action: "Keep per-phase connect/read timeouts strictly smaller than total timeout.",
			})
		}
	}
	inspectPySQLAndRedisPools(w, codeTrim, offset, ind, ln)
}

func inspectPySQLAndRedisPools(w *pyFuncWalker, codeTrim string, offset, ind, ln int) {
	if strings.Contains(codeTrim, "create_engine(") {
		win := strings.Join(w.src.bodySlice[offset:min(len(w.src.bodySlice), offset+6)], " ")
		if !protocol.HasAnySubstring(win, []string{"pool_size", "max_overflow", "pool_timeout", "poolclass"}) {
			w.emitLine(ln, pyFindingSpec{
				sigID: protocol.SigNetConnPoolOrKeepAliveMissing, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
				detail: "SQLAlchemy create_engine() omits pool_size/max_overflow/pool_timeout/pool_pre_ping configuration",
				action: "Configure pool_size, max_overflow, pool_timeout, pool_recycle, and pool_pre_ping=True explicitly.",
			})
		}
	}
	if strings.Contains(codeTrim, "redis.Redis(") || strings.Contains(codeTrim, "redis.StrictRedis(") {
		win := strings.Join(w.src.bodySlice[offset:min(len(w.src.bodySlice), offset+5)], " ")
		if !protocol.HasAnySubstring(win, []string{"connection_pool", "max_connections", "socket_timeout"}) {
			w.emitLine(ln, pyFindingSpec{
				sigID: protocol.SigNetConnPoolOrKeepAliveMissing, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
				detail: "redis.Redis() constructed without explicit connection_pool/max_connections or socket_timeout",
				action: "Share a bounded redis.ConnectionPool(max_connections=..., socket_timeout=..., socket_connect_timeout=...).",
			})
		}
	}
	if protocol.HasAnySubstring(codeTrim, []string{"psycopg2.connect(", "psycopg.connect(", "pymysql.connect("}) &&
		((w.loopIndent >= 0 && ind > w.loopIndent) || w.f.isEntry) && !strings.Contains(w.src.bodyLow, "pool") {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigNetConnPoolOrKeepAliveMissing, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
			detail: "raw DB connect() opened per request/iteration without a connection pool",
			action: "Acquire connections from a bounded pool (psycopg_pool.ConnectionPool / SQLAlchemy pooled engine).",
		})
	}
}

func checkPyFuncThreadPoolExecutor(w *pyFuncWalker, codeTrim string, ln int) {
	if !strings.Contains(codeTrim, "ThreadPoolExecutor(") && !strings.Contains(codeTrim, "ProcessPoolExecutor(") {
		return
	}
	if !strings.HasPrefix(codeTrim, "with ") && !strings.Contains(w.src.codeText, ".shutdown(") {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigConcTaskLeakOrNoCancel, dom: protocol.DomainConcurrency, sev: "audit_required", conf: "high",
			detail: "ThreadPoolExecutor/ProcessPoolExecutor created without `with` context manager or shutdown()",
			action: "Manage executor lifecycle with `with ThreadPoolExecutor(max_workers=...) as pool:`.",
		})
	}
	if !strings.Contains(codeTrim, "max_workers") {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigConcUnboundedQueueOrTasks, dom: protocol.DomainConcurrency, sev: "advisory", conf: "high",
			detail: "ThreadPoolExecutor/ProcessPoolExecutor omits explicit max_workers bound",
			action: "Pass an explicit max_workers limit and bound queued tasks with a semaphore or chunked submission.",
		})
	}
}

func inspectPyExecutorAndWhileRetry(w *pyFuncWalker, code, codeTrim string, offset, ind, ln int) {
	checkPyFuncThreadPoolExecutor(w, codeTrim, ln)
	if w.loopIndent >= 0 && ind > w.loopIndent && strings.Contains(codeTrim, ".submit(") &&
		!protocol.HasAnySubstring(w.src.bodyLow, []string{"semaphore", "max_pending", "chunk"}) {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigConcUnboundedQueueOrTasks, dom: protocol.DomainConcurrency, sev: "audit_required", conf: "high",
			detail: "executor.submit() called in unbounded loop without pending-task backpressure or Semaphore",
			action: "Bound queued futures using a Semaphore or sliding window of active futures (wait/FIRST_COMPLETED).",
		})
	}
	if pyWhileTrueRe.MatchString(code) {
		win := strings.ToLower(strings.Join(w.src.bodySlice[offset:min(len(w.src.bodySlice), offset+12)], "\n"))
		if protocol.HasAnySubstring(win, []string{"requests.", "httpx.", "retry"}) && !strings.Contains(win, "sleep(") && !strings.Contains(win, "backoff") {
			w.emitLine(ln, pyFindingSpec{
				sigID: protocol.SigNetRetryStormOrNoBackoff, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
				detail: "infinite retry loop without sleep/backoff or attempt cap (retry storm risk)",
				action: "Bound max retries and apply capped exponential backoff with jitter.",
			})
		}
	}
}

func (w *pyFuncWalker) trackLocksAndCalls(code, trim string, offset, ind, ln int) {
	if lm := pyLockWithRe.FindStringSubmatch(code); lm != nil && w.ctx.isLockName(lm[1]) {
		w.pushPyLock(lm[1], ind, ln, trim)
	} else if lm := pyLockAcqRe.FindStringSubmatch(code); lm != nil && w.ctx.isLockName(lm[1]) {
		w.pushPyLock(lm[1], -1, ln, trim)
	} else if lm := pyLockRelRe.FindStringSubmatch(code); lm != nil {
		w.popPyExplicitLock(lm[1])
	}
	if offset > 0 {
		w.recordLineCalls(code, trim, ln)
	}
	w.checkHeldLockAndCreateTask(code, ln)
}

func (w *pyFuncWalker) popPyExplicitLock(name string) {
	kept := w.lockStack[:0]
	for _, s := range w.lockStack {
		if s.lock == name && s.indent < 0 {
			continue
		}
		kept = append(kept, s)
	}
	w.lockStack = kept
}

func (w *pyFuncWalker) checkHeldLockAndCreateTask(code string, ln int) {
	heldNow := w.activeLockNames()
	if len(heldNow) > 0 {
		lockName := heldNow[len(heldNow)-1]
		if pyLockIORe.MatchString(code) {
			w.emitLine(ln, pyFindingSpec{
				sigID: protocol.SigConcIOUnderLock, dom: protocol.DomainConcurrency, sev: "block", conf: "high",
				detail: "blocking I/O executed while holding lock " + lockName,
				action: "Release the lock before executing network/DB/sleep I/O.",
			})
		} else if pyLockHeavyRe.MatchString(code) {
			w.emitLine(ln, pyFindingSpec{
				sigID: protocol.SigConcIOUnderLock, dom: protocol.DomainConcurrency, sev: "audit_required", conf: "high",
				detail: "heavy serialization/hashing executed while holding lock " + lockName,
				action: "Copy minimal data under lock, release the lock, and serialize/hash outside the critical section.",
			})
		}
	}
	if pyCreateTaskRe.MatchString(strings.TrimSpace(code)) && !strings.Contains(code, "=") && !strings.Contains(w.src.codeText, "add_done_callback") {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigConcTaskLeakOrNoCancel, dom: protocol.DomainConcurrency, sev: "audit_required", conf: "high",
			detail: "asyncio.create_task() reference is discarded (risks silent exception loss and GC cancellation)",
			action: "Store task references in a bounded TaskGroup or tracked set with done callbacks and shutdown cancel.",
		})
	}
}

func (w *pyFuncWalker) pushPyLock(lk string, indent, ln int, trim string) {
	w.fLock.DirectLocks[lk] = true
	for _, prev := range w.activeLockNames() {
		if prev != lk {
			w.fLock.DirectEdges = append(w.fLock.DirectEdges, generic.GenericLockEdge{
				From: prev, To: lk, Sym: w.f.name, Line: ln, Snippet: trim,
			})
		}
	}
	w.lockStack = append(w.lockStack, pyLockScope{lock: lk, indent: indent})
}

func (w *pyFuncWalker) recordLineCalls(code, trim string, ln int) {
	held := w.activeLockNames()
	for _, cm := range pyCallNameRe.FindAllStringSubmatch(code, -1) {
		callee := cm[1]
		if isPyBuiltinOrKeyword(callee) || callee == w.f.name {
			continue
		}
		w.fLock.AllCalls = protocol.AppendUniqueLock(w.fLock.AllCalls, callee)
		if len(held) > 0 {
			w.fLock.CallsHeld = append(w.fLock.CallsHeld, generic.GenericLockCallHeld{Held: append([]string(nil), held...), Callee: callee, Line: ln, Snippet: trim})
		}
	}
}

func (w *pyFuncWalker) inspectForLoopOrHotLine(code, codeTrim, raw string, offset, ind, ln int) {
	if pyForLoopRe.MatchString(code) {
		inspectPyFuncForLoop(w, codeTrim, offset, ind, ln)
		return
	}
	if w.loopIndent < 0 || ind <= w.loopIndent {
		return
	}
	if pyReCompileRe.MatchString(codeTrim) {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigAlgoRepeatedAllocInHotLoop, dom: protocol.DomainAlgorithmHotDS, sev: "audit_required", conf: "high",
			detail: "re.compile() called inside a loop wastes CPU and allocation overhead",
			action: "Hoist compiled regex pattern to module level or before the loop.",
		})
	}
	if strings.Contains(codeTrim, "json.dumps(") {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigAlgoRepeatedAllocInHotLoop, dom: protocol.DomainAlgorithmHotDS, sev: "advisory", conf: "medium",
			detail: "json.dumps() invoked repeatedly inside loop (check hoisting or batch serialization)",
			action: "Hoist invariant payload serialization outside the loop or batch encode.",
		})
	}
	if strings.Contains(raw, "+=") {
		parts := strings.SplitN(raw, "+=", 2)
		if len(parts) == 2 && (strings.Contains(parts[1], `"`) || strings.Contains(parts[1], "'") || strings.Contains(parts[1], "str(")) {
			w.emitLine(ln, pyFindingSpec{
				sigID: protocol.SigAlgoRepeatedAllocInHotLoop, dom: protocol.DomainAlgorithmHotDS, sev: "advisory", conf: "high",
				detail: "repeated string concatenation (+=) inside loop causes quadratic allocations",
				action: "Collect fragments in a list and join once with ''.join(parts).",
			})
		}
	}
	inspectPyFuncHotOps(w, codeTrim, ln)
}

func inspectPyFuncHotOps(w *pyFuncWalker, codeTrim string, ln int) {
	if isPyMembershipListScan(codeTrim, w.src.bodyLow) {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigAlgoNestedLookupInLoop, dom: protocol.DomainAlgorithmHotDS, sev: "advisory", conf: "medium",
			detail: "membership test against list/sequence inside loop causes O(N^2) scan",
			action: "Convert the lookup target to a set/dict before entering the loop.",
		})
		w.ctx.signals[len(w.ctx.signals)-1].Capability = "python-loop-membership"
	}
	if strings.Contains(codeTrim, ".pop(0)") || strings.Contains(codeTrim, ".insert(0,") {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigAlgoLargeContainerDegrade, dom: protocol.DomainAlgorithmHotDS, sev: "audit_required", conf: "high",
			detail: "list.pop(0) / list.insert(0, ...) inside loop degrades to O(N^2) element shifting",
			action: "Use collections.deque (popleft/appendleft) for O(1) queue/head operations.",
		})
	}
	if pyCreateTaskRe.MatchString(codeTrim) && !strings.Contains(w.src.bodyLow, "semaphore") {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigConcUnboundedQueueOrTasks, dom: protocol.DomainConcurrency, sev: "audit_required", conf: "high",
			detail: "asyncio.create_task spawned inside loop without asyncio.Semaphore concurrency bound",
			action: "Bound concurrent async tasks using asyncio.Semaphore or a bounded worker queue.",
		})
	}
}

func inspectPyFuncForLoop(w *pyFuncWalker, codeTrim string, offset, ind, ln int) {
	loopEnd := pyBlockEnd(w.ctx.lines, w.f.startLine-1+offset, w.f.endLine)
	loopCode := strings.Join(w.ctx.codeLines[w.f.startLine-1+offset:loopEnd], "\n")
	loopLow := strings.ToLower(loopCode)
	lowLine := strings.ToLower(codeTrim)
	isRetryFor := strings.Contains(lowLine, "attempt") || strings.Contains(lowLine, "retry")
	if isRetryFor && pyRemoteIORe.MatchString(loopCode) {
		checkPyFuncForRetry(w, loopCode, loopLow, ln)
	} else if !isRetryFor && !w.hasGuard && !w.reportedBreaker && pyRemoteIORe.MatchString(loopCode) {
		w.reportedBreaker = true
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigNetMissingCircuitOrBackpressure, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
			detail: "loop directly invokes downstream HTTP/RPC calls without circuit breaker, rate limiter, or semaphore backpressure",
			action: "Guard downstream loop calls with pybreaker/CircuitBreaker and asyncio.Semaphore/aiolimiter.",
		})
	}
	if w.loopIndent >= 0 && ind > w.loopIndent && !isSmallPyLiteralSequence(codeTrim) {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigAlgoNestedLookupInLoop, dom: protocol.DomainAlgorithmHotDS, sev: "advisory", conf: "medium",
			detail: "nested for-loop detected inside outer loop (verify against O(N^2) linear scan)",
			action: "Pre-index inner collection into a dict/set for O(1) membership lookup.",
		})
		w.ctx.signals[len(w.ctx.signals)-1].Capability = "python-nested-iteration"
	} else {
		w.loopIndent = ind
	}
}

func checkPyFuncForRetry(w *pyFuncWalker, loopCode, loopLow string, ln int) {
	hasSleep := strings.Contains(loopLow, "sleep(") || strings.Contains(loopLow, "backoff")
	hasJitter := strings.Contains(loopLow, "random.") || strings.Contains(loopLow, "jitter") || strings.Contains(loopLow, "wait_random")
	hasDetBackoff := strings.Contains(loopLow, "**") || strings.Contains(loopLow, "*= 2") || strings.Contains(loopLow, "1 <<")
	if !hasSleep {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigNetRetryStormOrNoBackoff, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
			detail: "retry loop calls remote I/O without backoff sleep (retry storm risk)",
			action: "Apply capped exponential backoff with random jitter between retry attempts.",
		})
	} else if !hasJitter && (pySleepConstRe.MatchString(loopCode) || hasDetBackoff) {
		w.emitLine(ln, pyFindingSpec{
			sigID: protocol.SigNetRetryStormOrNoBackoff, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
			detail: "retry loop uses fixed constant sleep or deterministic backoff without random jitter",
			action: "Add random jitter (e.g. random.uniform / tenacity wait_random_exponential) to prevent thundering herds.",
		})
	}
}

func (w *pyFuncWalker) finalize() {
	f := w.f
	th := w.ctx.th
	if f.isEntry && !w.hasGuard && !w.reportedBreaker && pyRemoteIORe.MatchString(w.src.codeText) {
		w.emitLine(f.startLine, pyFindingSpec{
			sigID: protocol.SigNetMissingCircuitOrBackpressure, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
			detail: fmt.Sprintf("Python handler/consumer %s directly invokes downstream HTTP/RPC without circuit breaker or rate limiter", f.name),
			action: "Wrap downstream calls with a circuit breaker (pybreaker) and bounded concurrency/rate limit (Semaphore / aiolimiter).",
		})
	}
	if w.bm.cc >= th.MaxCyclomaticComplexity {
		w.ctx.emit(pyFindingSpec{
			sigID: protocol.SigArchHighCyclomaticComplexity, dom: protocol.DomainArchitecture, sym: f.name, lStart: f.startLine, lEnd: f.endLine,
			sev: "audit_required", conf: "high",
			detail: fmt.Sprintf("Python function %s has cyclomatic complexity %d (>=%d threshold)", f.name, w.bm.cc, th.MaxCyclomaticComplexity),
			action: "Refactor branching logic into smaller helpers or strategy dispatch mappings.",
		})
	}
	if w.bm.maxElif >= th.MaxBranchChainIfElse {
		w.emitLine(w.bm.maxElifLine, pyFindingSpec{
			sigID: protocol.SigArchLargeBranchChain, dom: protocol.DomainArchitecture, sev: "advisory", conf: "high",
			detail: fmt.Sprintf("Python function %s has a %d-branch if/elif chain (>=%d)", f.name, w.bm.maxElif, th.MaxBranchChainIfElse),
			action: "Replace long if/elif chains with a dict dispatch table or polymorphic handler registry.",
		})
	} else if w.bm.maxCase >= th.MaxBranchChainSwitch {
		w.emitLine(w.bm.maxCaseLine, pyFindingSpec{
			sigID: protocol.SigArchLargeBranchChain, dom: protocol.DomainArchitecture, sev: "advisory", conf: "high",
			detail: fmt.Sprintf("Python function %s has a %d-case match/case chain (>=%d)", f.name, w.bm.maxCase, th.MaxBranchChainSwitch),
			action: "Replace large match/case dispatch with a dict registry or polymorphic Strategy table.",
		})
	}
	w.finalizePipelineWatermarkAndUpsert()
	generic.InspectGenericPipelineExtras(f.name, f.startLine, w.src.bodySlice, w.src.bodyLow, func(g generic.GenericPipelineFinding) {
		w.ctx.emit(pyFindingSpec{
			sigID: g.SignalID, dom: g.Domain, sym: g.Sym, lStart: g.Line, lEnd: g.Line,
			sev: g.Sev, conf: g.Conf, detail: g.Detail, action: g.Action,
		})
	})
	w.finalizePipelineDirtyWrites()
}
