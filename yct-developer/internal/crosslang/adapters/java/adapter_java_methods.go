package java

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/generic"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"strconv"
	"strings"
)

type javaSyncScope struct {
	lock  string
	depth int
}

const (
	javaFlagEntryPoint uint8 = 1 << iota
	javaFlagHasGuard
	javaFlagReportedBreaker
)

type javaMethodSource struct {
	bodySlice []string
	codeSlice []string
	bodyText  string
	codeText  string
	bodyLow   string
}

type javaMethodLocks struct {
	fLock         *generic.GenericFuncLockInfo
	syncStack     []javaSyncScope
	explicitLocks []string
	braceDepth    int
	loopDepth     int
	loopStartOff  int
}

type javaMethodJDBCState struct {
	executeLines     map[int]bool
	resourceLine     map[int]bool
	unpreallocCols   map[string]string
	reportedPrealloc map[string]bool
}

type javaMethodWalker struct {
	ctx      *javaAuditCtx
	name     string
	startIdx int
	endIdx   int
	src      javaMethodSource
	locks    javaMethodLocks
	jdbc     javaMethodJDBCState
	flags    uint8
}

func (w *javaMethodWalker) currentHeldLocks() []string {
	out := make([]string, 0, len(w.locks.syncStack)+len(w.locks.explicitLocks))
	for _, s := range w.locks.syncStack {
		out = protocol.AppendUniqueLock(out, s.lock)
	}
	for _, lk := range w.locks.explicitLocks {
		out = protocol.AppendUniqueLock(out, lk)
	}
	return out
}

func (w *javaMethodWalker) emitAt(ln int, f javaFindingSpec) {
	f.sym, f.lStart, f.lEnd = w.name, ln, ln
	w.ctx.emit(f)
}

func inspectJavaMethod(ctx *javaAuditCtx, startIdx int) (int, *generic.GenericFuncLockInfo) {
	name := javaMethodRe.FindStringSubmatch(ctx.lines[startIdx])[1]
	end := protocol.FindClosingBraceLine(ctx.codeLines, startIdx)
	bodySlice := ctx.lines[startIdx:min(len(ctx.lines), end+1)]
	codeSlice := ctx.codeLines[startIdx:min(len(ctx.codeLines), end+1)]
	bodyText := strings.Join(bodySlice, "\n")
	codeText := strings.Join(codeSlice, "\n")
	jdbcExec, jdbcRes, hasResource := javaJDBCExecuteLines(codeText, ctx.jdbcImports)
	ctx.methodCounts[name]++
	if hasResource && javaMethodRe.MatchString(ctx.codeLines[startIdx]) && end > startIdx && javaBalanced(codeText) {
		ctx.covered[name] = true
	}
	w := &javaMethodWalker{
		ctx: ctx, name: name, startIdx: startIdx, endIdx: end,
		src: javaMethodSource{
			bodySlice: bodySlice, codeSlice: codeSlice, bodyText: bodyText, codeText: codeText,
			bodyLow: strings.ToLower(bodyText),
		},
		locks: javaMethodLocks{
			fLock:        &generic.GenericFuncLockInfo{Sym: name, Line: startIdx + 1, DirectLocks: make(map[string]bool)},
			loopDepth:    -1,
			loopStartOff: -1,
		},
		jdbc: javaMethodJDBCState{
			executeLines: jdbcExec, resourceLine: jdbcRes,
			unpreallocCols: make(map[string]string), reportedPrealloc: make(map[string]bool),
		},
	}
	w.checkEntryAndComplexity()
	InspectJavaConnPool(JavaConnPoolConfig{ctx: ctx, name: name, startIdx: startIdx, codeSlice: codeSlice, codeText: codeText})
	if strings.Contains(ctx.lines[startIdx], " synchronized ") {
		w.locks.fLock.DirectLocks["this"] = true
		w.locks.syncStack = append(w.locks.syncStack, javaSyncScope{lock: "this", depth: -1})
	}
	for off, raw := range bodySlice {
		w.walkLine(off, raw)
	}
	w.finalize()
	return end, w.locks.fLock
}

func (w *javaMethodWalker) checkEntryAndComplexity() {
	lowName := strings.ToLower(w.name)
	if strings.HasPrefix(lowName, "handle") || strings.HasPrefix(lowName, "consume") || strings.HasPrefix(lowName, "onmessage") {
		w.flags |= javaFlagEntryPoint
	}
	if w.ctx.fileHasResilience || protocol.HasResilienceGuardText(w.src.bodyLow) {
		w.flags |= javaFlagHasGuard
	}
	for k := max(0, w.startIdx-4); k < w.startIdx; k++ {
		if javaEntryAnnotRe.MatchString(w.ctx.lines[k]) {
			w.flags |= javaFlagEntryPoint
		}
		if protocol.HasAnySubstring(w.ctx.lines[k], []string{"@CircuitBreaker", "@RateLimiter", "@Bulkhead"}) {
			w.flags |= javaFlagHasGuard
		}
	}
	w.checkSizeAndBranches()
}

func (w *javaMethodWalker) checkSizeAndBranches() {
	th := w.ctx.th
	if fnLines := w.endIdx - w.startIdx + 1; fnLines > th.MaxFuncLines {
		w.ctx.emit(javaFindingSpec{
			sigID: protocol.SigArchOverlongFunction, dom: protocol.DomainArchitecture, sym: w.name, lStart: w.startIdx + 1, lEnd: w.endIdx + 1,
			sev: "advisory", conf: "high",
			detail: fmt.Sprintf("Java method %s spans %d lines (>%d threshold)", w.name, fnLines, th.MaxFuncLines),
			action: "Extract smaller helper methods with single responsibility.",
		})
	}
	if cc := 1 + len(javaBranchTokRe.FindAllString(w.src.codeText, -1)); cc >= th.MaxCyclomaticComplexity {
		w.ctx.emit(javaFindingSpec{
			sigID: protocol.SigArchHighCyclomaticComplexity, dom: protocol.DomainArchitecture, sym: w.name, lStart: w.startIdx + 1, lEnd: w.endIdx + 1,
			sev: "audit_required", conf: "high",
			detail: fmt.Sprintf("Java method %s has cyclomatic complexity %d (>=%d)", w.name, cc, th.MaxCyclomaticComplexity),
			action: "Flatten nested conditionals and extract strategy handlers.",
		})
	}
	caseCount, elseIfCount := strings.Count(w.src.codeText, "case "), strings.Count(w.src.codeText, "else if")
	if caseCount >= th.MaxBranchChainSwitch {
		w.ctx.emit(javaFindingSpec{
			sigID: protocol.SigArchLargeBranchChain, dom: protocol.DomainArchitecture, sym: w.name, lStart: w.startIdx + 1, lEnd: w.endIdx + 1,
			sev: "advisory", conf: "high",
			detail: fmt.Sprintf("Java method %s has a %d-case switch chain (>=%d)", w.name, caseCount, th.MaxBranchChainSwitch),
			action: "Use enum polymorphism or a strategy Map<Key, Handler>.",
		})
	} else if elseIfCount+1 >= th.MaxBranchChainIfElse {
		w.ctx.emit(javaFindingSpec{
			sigID: protocol.SigArchLargeBranchChain, dom: protocol.DomainArchitecture, sym: w.name, lStart: w.startIdx + 1, lEnd: w.endIdx + 1,
			sev: "advisory", conf: "high",
			detail: fmt.Sprintf("Java method %s has a %d-branch if/else-if chain (>=%d)", w.name, elseIfCount+1, th.MaxBranchChainIfElse),
			action: "Replace long conditional dispatch with a strategy Map<Key, Handler> or enum polymorphism.",
		})
	}
}

func (w *javaMethodWalker) walkLine(off int, raw string) {
	trim := strings.TrimSpace(raw)
	if strings.HasPrefix(trim, "//") || strings.HasPrefix(trim, "*") {
		return
	}
	ln := w.startIdx + off + 1
	prevDepth := w.locks.braceDepth
	code := w.src.codeSlice[off]
	codeTrim := strings.TrimSpace(code)
	w.advanceBraces(code)
	if w.locks.loopDepth < 0 {
		if um := javaUnpreallocRe.FindStringSubmatch(code); um != nil {
			w.jdbc.unpreallocCols[um[1]] = um[2]
		}
	}
	w.trackLocksAndCalls(code, trim, off, prevDepth, ln)
	w.checkHeldLockAndPools(code, codeTrim, off, ln)
	checkJavaExecutorsAndFutures(w, codeTrim, ln)
	checkJavaMethodSubprocess(w, codeTrim, ln)
	checkJavaMethodIOAndHTTP(w, codeTrim, off, ln)
	w.checkLoopsAndFallback(codeTrim, trim, off, prevDepth, ln)
}

func (w *javaMethodWalker) advanceBraces(code string) {
	w.locks.braceDepth += strings.Count(code, "{") - strings.Count(code, "}")
	for len(w.locks.syncStack) > 0 && w.locks.syncStack[len(w.locks.syncStack)-1].depth >= 0 && w.locks.braceDepth <= w.locks.syncStack[len(w.locks.syncStack)-1].depth {
		w.locks.syncStack = w.locks.syncStack[:len(w.locks.syncStack)-1]
	}
	if w.locks.loopDepth >= 0 && w.locks.braceDepth <= w.locks.loopDepth {
		w.locks.loopDepth, w.locks.loopStartOff = -1, -1
	}
}

func (w *javaMethodWalker) trackLocksAndCalls(code, trim string, off, prevDepth, ln int) {
	if sm := javaSyncBlockRe.FindStringSubmatch(code); sm != nil {
		w.recordLockAcquire(sm[1], trim, ln)
		w.locks.syncStack = append(w.locks.syncStack, javaSyncScope{lock: sm[1], depth: prevDepth})
	}
	unlockLoc := javaExplicitUnlkRe.FindStringSubmatchIndex(code)
	if lm := javaExplicitLockRe.FindStringSubmatch(code); lm != nil {
		w.recordLockAcquire(lm[1], trim, ln)
		w.locks.explicitLocks = protocol.AppendUniqueLock(w.locks.explicitLocks, lm[1])
	}
	if off > 0 {
		w.recordJavaCalls(code, trim, ln, w.currentHeldLocks(), unlockLoc)
	}
	if unlockLoc != nil {
		w.locks.explicitLocks = protocol.RemoveStr(w.locks.explicitLocks, code[unlockLoc[2]:unlockLoc[3]])
	}
}

func (w *javaMethodWalker) recordLockAcquire(lk, trim string, ln int) {
	w.locks.fLock.DirectLocks[lk] = true
	for _, held := range w.currentHeldLocks() {
		if held != lk {
			w.locks.fLock.DirectEdges = append(w.locks.fLock.DirectEdges, generic.GenericLockEdge{
				From: held, To: lk, Sym: w.name, Line: ln, Snippet: trim,
			})
		}
	}
}

func (w *javaMethodWalker) recordJavaCalls(code, trim string, ln int, heldBeforeUnlock []string, unlockLoc []int) {
	for _, cmIdx := range javaCallIdentRe.FindAllStringSubmatchIndex(code, -1) {
		callee := code[cmIdx[2]:cmIdx[3]]
		if isJavaKeywordOrStd(callee) || callee == w.name {
			continue
		}
		w.locks.fLock.AllCalls = protocol.AppendUniqueLock(w.locks.fLock.AllCalls, callee)
		heldAtCall := heldBeforeUnlock
		if unlockLoc != nil && cmIdx[0] > unlockLoc[0] {
			heldAtCall = protocol.RemoveStr(heldBeforeUnlock, code[unlockLoc[2]:unlockLoc[3]])
		}
		if len(heldAtCall) > 0 {
			w.locks.fLock.CallsHeld = append(w.locks.fLock.CallsHeld, generic.GenericLockCallHeld{Held: append([]string(nil), heldAtCall...), Callee: callee, Line: ln, Snippet: trim})
		}
	}
}

func (w *javaMethodWalker) checkHeldLockAndPools(code, codeTrim string, off, ln int) {
	heldNow := w.currentHeldLocks()
	if len(heldNow) > 0 {
		lockName := heldNow[len(heldNow)-1]
		if javaLockIORe.MatchString(code) || w.jdbc.executeLines[off] {
			w.emitAt(ln, javaFindingSpec{
				sigID: protocol.SigConcIOUnderLock, dom: protocol.DomainConcurrency, sev: "block", conf: "high",
				detail: "blocking I/O executed while holding lock " + lockName,
				action: "Move remote/DB/sleep I/O outside synchronized/ReentrantLock critical sections to prevent lock convoy and deadlocks.",
			})
			if w.jdbc.executeLines[off] {
				w.ctx.signals[len(w.ctx.signals)-1].Capability = "java-jdbc-lock-syntax"
				w.ctx.signals[len(w.ctx.signals)-1].JDBCTryResource = w.jdbc.resourceLine[off]
			}
		} else if javaLockHeavyRe.MatchString(code) {
			w.emitAt(ln, javaFindingSpec{
				sigID: protocol.SigConcIOUnderLock, dom: protocol.DomainConcurrency, sev: "audit_required", conf: "high",
				detail: "heavy serialization/sorting executed while holding lock " + lockName,
				action: "Copy required state under lock, unlock first, and perform serialization or sorting outside the lock.",
			})
		}
	}
	if javaUnboundedPoolRe.MatchString(codeTrim) {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigConcUnboundedQueueOrTasks, dom: protocol.DomainConcurrency, sev: "audit_required", conf: "high",
			detail: "Executors factory or unbounded LinkedBlockingQueue<>() allows unbounded task queue or thread growth (OOM risk)",
			action: "Construct ThreadPoolExecutor explicitly with bounded BlockingQueue capacity and explicit RejectedExecutionHandler.",
		})
	}
}

func checkJavaExecutorsAndFutures(w *javaMethodWalker, codeTrim string, ln int) {
	if protocol.HasAnySubstring(codeTrim, []string{"Executors.new", "new ThreadPoolExecutor("}) &&
		!protocol.HasAnySubstring(codeTrim, []string{"return ", "try (", "try("}) &&
		!protocol.HasAnySubstring(w.src.codeText, []string{".shutdown(", ".shutdownNow("}) {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigConcTaskLeakOrNoCancel, dom: protocol.DomainConcurrency, sev: "audit_required", conf: "high",
			detail: "ExecutorService created in method scope without shutdown()/try-with-resources or returning ownership",
			action: "Shut down locally created executors in finally/try-with-resources or inject a managed shared executor.",
		})
	}
	if strings.Contains(codeTrim, "new Thread(") && strings.Contains(codeTrim, ".start()") &&
		!protocol.HasAnySubstring(w.src.codeText, []string{".join(", ".interrupt("}) {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigConcTaskLeakOrNoCancel, dom: protocol.DomainConcurrency, sev: "audit_required", conf: "high",
			detail: "raw Thread spawned with start() without lifecycle handle, join(), or interruption cancellation",
			action: "Submit bounded tasks to a managed ExecutorService with Future cancellation/timeouts instead of raw Threads.",
		})
	}
	checkJavaCompletableFutureCall(w, codeTrim, ln)
}

func checkJavaCompletableFutureCall(w *javaMethodWalker, codeTrim string, ln int) {
	if !protocol.HasAnySubstring(codeTrim, []string{"CompletableFuture.runAsync(", "CompletableFuture.supplyAsync("}) ||
		strings.HasPrefix(codeTrim, "return ") ||
		protocol.HasAnySubstring(w.src.codeText, []string{".orTimeout(", ".completeOnTimeout(", ".cancel(", "TimeUnit."}) {
		return
	}
	w.emitAt(ln, javaFindingSpec{
		sigID: protocol.SigConcTaskLeakOrNoCancel, dom: protocol.DomainConcurrency, sev: "audit_required", conf: "high",
		detail: "CompletableFuture async task lacks timeout/cancellation guard (orTimeout / completeOnTimeout / timed get)",
		action: "Attach .orTimeout(...) or bounded executor + cancellation handling to every async CompletableFuture.",
	})
}

func checkJavaMethodSubprocess(w *javaMethodWalker, codeTrim string, ln int) {
	if !strings.Contains(codeTrim, "new ProcessBuilder(") && !strings.Contains(codeTrim, "Runtime.getRuntime().exec(") {
		return
	}
	if strings.Contains(w.src.codeText, ".waitFor()") && !strings.Contains(w.src.codeText, "TimeUnit.") {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigLinuxUnboundedPipeProcess, dom: protocol.DomainLinuxSystem, sev: "audit_required", conf: "high",
			detail: "Java subprocess calls waitFor() without timeout (risks hung child process or stdout/stderr pipe deadlock)",
			action: "Drain stdout/stderr streams (or redirectErrorStream/inheritIO) and call waitFor(timeout, TimeUnit) with destroyForcibly().",
		})
		return
	}
	if !protocol.HasAnySubstring(w.src.codeText, []string{"getInputStream", "redirectOutput", "inheritIO"}) {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigLinuxUnboundedPipeProcess, dom: protocol.DomainLinuxSystem, sev: "audit_required", conf: "high",
			detail: "Java subprocess started without draining or redirecting stdout/stderr streams (OS pipe buffer deadlock risk)",
			action: "Drain stdout/stderr streams asynchronously or redirect them, and enforce waitFor(timeout, TimeUnit).",
		})
	}
}

func checkJavaMethodIOAndHTTP(w *javaMethodWalker, codeTrim string, off, ln int) {
	if javaResourceNewRe.MatchString(codeTrim) && !protocol.HasAnySubstring(codeTrim, []string{"try (", "try("}) && !strings.Contains(w.src.codeText, ".close()") {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigLinuxFDOrResourceLeak, dom: protocol.DomainLinuxSystem, sev: "audit_required", conf: "high",
			detail: "I/O stream or socket opened outside try-with-resources without close()",
			action: "Wrap resource creation in try-with-resources so FDs always close on exception.",
		})
	}
	if protocol.HasAnySubstring(codeTrim, []string{".readAllBytes()", "Files.readAllBytes("}) && !protocol.HasAnySubstring(w.src.bodyLow, []string{"maxbytes", "max_size", "limit"}) {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigLinuxUnboundedMemoryOrIO, dom: protocol.DomainLinuxSystem, sev: "audit_required", conf: "high",
			detail: "unbounded readAllBytes() loads entire stream/file into JVM heap without size cap (OOM risk)",
			action: "Validate content size upfront or read in bounded chunks with a strict max-byte limit.",
		})
	}
	checkJavaMethodHTTPTimeout(w, codeTrim, off, ln)
}

func checkJavaMethodHTTPTimeout(w *javaMethodWalker, codeTrim string, off, ln int) {
	if protocol.HasAnySubstring(codeTrim, []string{"HttpClient.newHttpClient()", ".openConnection()"}) &&
		!protocol.HasAnySubstring(w.src.codeText, []string{"connectTimeout", "setConnectTimeout", "setReadTimeout"}) {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigNetMissingTimeout, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
			detail: "Java HTTP client connection configured without connect/read timeout",
			action: "Configure connectTimeout and per-request timeout explicitly.",
		})
	}
	if strings.Contains(codeTrim, "HttpRequest.newBuilder") {
		win := strings.Join(w.src.codeSlice[off:min(len(w.src.codeSlice), off+6)], " ")
		if !strings.Contains(win, ".timeout(") && !strings.Contains(w.src.codeText, ".timeout(") {
			w.emitAt(ln, javaFindingSpec{
				sigID: protocol.SigNetMissingTimeout, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
				detail: "HttpRequest.newBuilder omits per-request .timeout(Duration) deadline",
				action: "Chain .timeout(Duration.ofSeconds(...)) on every outbound HttpRequest.",
			})
		}
	}
}

func (w *javaMethodWalker) checkLoopsAndFallback(codeTrim, trim string, off, prevDepth, ln int) {
	isLoopHeader := strings.HasPrefix(codeTrim, "for ") || strings.HasPrefix(codeTrim, "for(") ||
		strings.HasPrefix(codeTrim, "while ") || strings.HasPrefix(codeTrim, "while(")
	if isLoopHeader {
		w.checkJavaLoopHeader(codeTrim, off, prevDepth, ln)
	} else if w.locks.loopDepth >= 0 {
		checkJavaMethodHotLoopLine(w, codeTrim, ln)
	}
	if strings.Contains(trim, "catch (") || strings.Contains(trim, "catch(") {
		checkJavaMethodCatchFallback(w, off, ln)
	}
}

func checkJavaMethodCatchFallback(w *javaMethodWalker, off, ln int) {
	win := strings.Join(w.src.bodySlice[off:min(len(w.src.bodySlice), off+4)], "\n")
	if protocol.HasAnySubstring(win, []string{"return 0;", `return "";`, "return 0.0;"}) && !strings.Contains(win, "throw ") {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigPipeSilentNullFallback, dom: protocol.DomainDataPipeline, sev: "audit_required", conf: "high",
			detail: "catch block silently falls back to zero/empty value, masking upstream ingestion failure",
			action: "Propagate exception or return Optional/Result distinguishing missingness from real zero.",
		})
	}
}

func (w *javaMethodWalker) checkJavaLoopHeader(codeTrim string, off, prevDepth, ln int) {
	loopEnd := protocol.FindClosingBraceLine(w.ctx.codeLines, w.startIdx+off)
	loopWindow := strings.Join(w.ctx.codeLines[w.startIdx+off:min(len(w.ctx.codeLines), loopEnd+1)], "\n")
	loopLow := strings.ToLower(loopWindow)
	isWhileTrue := strings.HasPrefix(codeTrim, "while (true)") || strings.HasPrefix(codeTrim, "while(true)")
	isRetry := isWhileTrue || strings.Contains(strings.ToLower(codeTrim), "retry") || strings.Contains(strings.ToLower(codeTrim), "attempt")
	if isRetry && javaRemoteCallRe.MatchString(loopWindow) {
		checkJavaMethodRetryLoop(w, loopWindow, loopLow, isWhileTrue, ln)
	} else if !isRetry && w.flags&(javaFlagHasGuard|javaFlagReportedBreaker) == 0 && javaRemoteCallRe.MatchString(loopWindow) {
		w.flags |= javaFlagReportedBreaker
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigNetMissingCircuitOrBackpressure, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
			detail: "loop directly fans out downstream HTTP/RPC calls without circuit breaker, rate limiter, or bulkhead guard",
			action: "Wrap downstream fan-out with Resilience4j CircuitBreaker + Bulkhead/RateLimiter or bounded Semaphore.",
		})
	}
	if w.locks.loopDepth >= 0 {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigAlgoNestedLookupInLoop, dom: protocol.DomainAlgorithmHotDS, sev: "advisory", conf: "medium",
			detail: "nested loop detected inside outer loop (verify O(N^2) scan risk)",
			action: "Pre-index inner collection into a HashMap/HashSet before the outer loop.",
		})
	} else {
		w.locks.loopDepth, w.locks.loopStartOff = prevDepth, off
	}
}

func checkJavaMethodRetryLoop(w *javaMethodWalker, loopWindow, loopLow string, isWhileTrue bool, ln int) {
	hasSleep := strings.Contains(loopWindow, "Thread.sleep") || strings.Contains(loopWindow, ".sleep(") || strings.Contains(loopLow, "backoff")
	hasJitter := strings.Contains(loopLow, "random") || strings.Contains(loopLow, "jitter")
	hasDetBackoff := protocol.HasAnySubstring(loopLow, []string{"*= 2", "* 2", "1 <<", "math.pow(2"})
	if isWhileTrue && !strings.Contains(loopLow, "maxretries") && !strings.Contains(loopLow, "maxattempts") {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigNetRetryStormOrNoBackoff, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
			detail: "unbounded while(true) retry loop calls remote I/O without max attempt cap or jittered backoff",
			action: "Cap retry attempts and apply capped exponential backoff with randomized jitter.",
		})
	} else if !hasSleep {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigNetRetryStormOrNoBackoff, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
			detail: "retry loop invokes remote I/O without backoff delay (retry storm risk)",
			action: "Add capped exponential backoff with ThreadLocalRandom jitter between retries.",
		})
	} else if !hasJitter && (javaSleepConstRe.MatchString(loopWindow) || hasDetBackoff) {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigNetRetryStormOrNoBackoff, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
			detail: "retry loop uses fixed sleep or deterministic backoff without jitter (thundering herd risk)",
			action: "Add randomized jitter (e.g. ThreadLocalRandom) to capped exponential backoff.",
		})
	}
}

func checkJavaMethodHotLoopLine(w *javaMethodWalker, codeTrim string, ln int) {
	if javaPatternCompRe.MatchString(codeTrim) {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigAlgoRepeatedAllocInHotLoop, dom: protocol.DomainAlgorithmHotDS, sev: "audit_required", conf: "high",
			detail: "Pattern.compile() invoked inside loop causes repeated regex compilation",
			action: "Hoist Pattern to a private static final constant.",
		})
	}
	if strings.Contains(codeTrim, "new ObjectMapper(") {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigAlgoRepeatedAllocInHotLoop, dom: protocol.DomainAlgorithmHotDS, sev: "audit_required", conf: "high",
			detail: "new ObjectMapper() allocated repeatedly inside loop causes severe reflection and GC overhead",
			action: "Reuse a shared thread-safe static/injected ObjectMapper instance outside the loop.",
		})
	}
	if strings.Contains(codeTrim, "String.format(") {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigAlgoRepeatedAllocInHotLoop, dom: protocol.DomainAlgorithmHotDS, sev: "advisory", conf: "medium",
			detail: "String.format() called inside loop allocates formatter overhead per iteration",
			action: "Use StringBuilder with pre-sized capacity on hot loops.",
		})
	}
	if strings.Contains(codeTrim, ".contains(") && (strings.Contains(w.src.bodyText, "List<") || strings.Contains(w.src.bodyText, "ArrayList")) {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigAlgoNestedLookupInLoop, dom: protocol.DomainAlgorithmHotDS, sev: "advisory", conf: "medium",
			detail: "List.contains() inside loop causes O(N^2) linear scan",
			action: "Convert List to HashSet before loop iteration.",
		})
	}
	if strings.Contains(codeTrim, ".remove(0)") || strings.Contains(codeTrim, ".add(0,") {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigAlgoLargeContainerDegrade, dom: protocol.DomainAlgorithmHotDS, sev: "audit_required", conf: "high",
			detail: "List.remove(0) / add(0, ...) inside loop causes O(N^2) array shifting",
			action: "Use ArrayDeque (pollFirst/addFirst) instead of head-mutating an ArrayList inside a loop.",
		})
	}
	if strings.Contains(w.src.bodyText, "LinkedList") && strings.Contains(codeTrim, ".get(") {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigAlgoLargeContainerDegrade, dom: protocol.DomainAlgorithmHotDS, sev: "audit_required", conf: "high",
			detail: "indexed LinkedList.get(i) inside loop degrades traversal to O(N^2)",
			action: "Iterate via Iterator/for-each or switch to ArrayList/ArrayDeque.",
		})
	}
	checkJavaMethodUnpreallocLoop(w, codeTrim, ln)
}

func checkJavaMethodUnpreallocLoop(w *javaMethodWalker, codeTrim string, ln int) {
	if w.locks.braceDepth != w.locks.loopDepth+1 || w.locks.loopStartOff < 0 || strings.HasPrefix(codeTrim, "if ") || strings.HasPrefix(codeTrim, "if(") {
		return
	}
	loopEnd := protocol.FindClosingBraceLine(w.ctx.codeLines, w.startIdx+w.locks.loopStartOff)
	loopCode := strings.Join(w.ctx.codeLines[w.startIdx+w.locks.loopStartOff:min(len(w.ctx.codeLines), loopEnd+1)], "\n")
	if strings.Contains(loopCode, "continue;") || strings.Contains(loopCode, "break;") {
		return
	}
	for colVar, colType := range w.jdbc.unpreallocCols {
		if w.jdbc.reportedPrealloc[colVar] {
			continue
		}
		op := ".add("
		if colType == "HashMap" {
			op = ".put("
		}
		if strings.Contains(codeTrim, colVar+op) {
			w.jdbc.reportedPrealloc[colVar] = true
			w.emitAt(ln, javaFindingSpec{
				sigID: protocol.SigAlgoRepeatedAllocInHotLoop, dom: protocol.DomainAlgorithmHotDS, sev: "advisory", conf: "high",
				detail: colType + " " + strconv.Quote(colVar) + " grows unconditionally in loop without initial capacity preallocation",
				action: "Pre-size with new " + colType + "<>(source.size()) before the loop to avoid repeated resizing/rehashing.",
			})
		}
	}
}

func (w *javaMethodWalker) finalize() {
	ln := w.startIdx + 1
	if w.flags&javaFlagEntryPoint != 0 && w.flags&(javaFlagHasGuard|javaFlagReportedBreaker) == 0 && javaRemoteCallRe.MatchString(w.src.codeText) {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigNetMissingCircuitOrBackpressure, dom: protocol.DomainNetworkLB, sev: "audit_required", conf: "high",
			detail: fmt.Sprintf("Java handler/listener %s invokes downstream remote I/O without circuit breaker, rate limiter, or bulkhead", w.name),
			action: "Guard downstream dependencies with Resilience4j @CircuitBreaker/@Bulkhead or bounded Semaphore.",
		})
	}
	w.finalizePipelineWatermarkAndUpsert(ln)
	generic.InspectGenericPipelineExtras(w.name, ln, w.src.bodySlice, w.src.bodyLow, func(g generic.GenericPipelineFinding) {
		w.ctx.emit(javaFindingSpec{
			sigID: g.SignalID, dom: g.Domain, sym: g.Sym, lStart: g.Line, lEnd: g.Line,
			sev: g.Sev, conf: g.Conf, detail: g.Detail, action: g.Action,
		})
	})
	if strings.Count(w.src.codeText, ".executeUpdate(") >= 2 && !strings.Contains(w.src.bodyText, "setAutoCommit(false)") && !strings.Contains(w.ctx.text, "@Transactional") {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigPipeDirtyWriteIsolation, dom: protocol.DomainDataPipeline, sev: "audit_required", conf: "medium",
			detail: "Java method executes multiple executeUpdate() writes without explicit transaction boundary (@Transactional / setAutoCommit(false))",
			action: "Wrap multi-statement writes inside a single atomic transaction with rollback on failure.",
		})
	}
}

func (w *javaMethodWalker) finalizePipelineWatermarkAndUpsert(ln int) {
	if protocol.HasAnySubstring(w.src.bodyLow, []string{"watermark", "cursor"}) &&
		protocol.HasAnySubstring(w.src.bodyText, []string{"Instant.now()", "System.currentTimeMillis()"}) &&
		!strings.Contains(w.src.bodyLow, "max") && !strings.Contains(w.src.bodyLow, "lookback") {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigPipeWatermarkRollback, dom: protocol.DomainDataPipeline, sev: "audit_required", conf: "high",
			detail: "pipeline watermark updated from wall-clock now() without monotonic max(eventTime) guard",
			action: "Advance watermark monotonically from event timestamps with a bounded late-arrival lookback.",
		})
	}
	if strings.Contains(w.src.bodyLow, "on conflict") && strings.Contains(w.src.bodyLow, "do update set") &&
		!protocol.HasAnySubstring(w.src.bodyLow, []string{"coalesce(", "case when", "where "}) {
		w.emitAt(ln, javaFindingSpec{
			sigID: protocol.SigPipeIdempotencyKeyOverwrite, dom: protocol.DomainDataPipeline, sev: "audit_required", conf: "high",
			detail: "UPSERT overwrites columns unconditionally without COALESCE or monotonic version guard",
			action: "Guard upserts with COALESCE(EXCLUDED.col, table.col) and monotonic version predicates.",
		})
	}
}
