package crosslang

import (
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

type tsAuditEnv struct {
	text         string
	lines        []string
	codeLines    []string
	fileHasGuard bool
	th           policy.StructuralThresholds
	add          tsAddSignalFn
}

type tsFuncContext struct {
	env            tsAuditEnv
	name           string
	startIdx       int
	endIdx         int
	bodySlice      []string
	bodyText       string
	bodyLow        string
	hasGuard       bool
	hasSignalParam bool
}

func parseTSFuncHeader(codeLine string) (name string, offset int, ok bool) {
	m := tsFuncHeaderRe.FindStringSubmatch(codeLine)
	name = "<callback>"
	if m != nil {
		name = m[1] + m[2] + m[3]
		if m[2] != "" {
			offset = len(m[0])
		}
	} else if callback := tsCallbackRe.FindStringIndex(codeLine); callback != nil {
		offset = callback[1] - 1
	} else {
		return "", 0, false
	}
	if name == "" || name == "if" || name == "for" || name == "while" || name == "switch" || name == "catch" {
		return "", 0, false
	}
	if !strings.Contains(codeLine[offset:], "{") {
		return "", 0, false
	}
	return name, offset, true
}

func inspectTSFunctions(text string, lines, codeLines []string, th policy.StructuralThresholds, add tsAddSignalFn) []bool {
	fileHasGuard := hasResilienceGuardText(strings.ToLower(text))
	inFuncLine := make([]bool, len(lines))
	for i := 0; i < len(lines); i++ {
		name, offset, ok := parseTSFuncHeader(codeLines[i])
		if !ok {
			continue
		}
		end := closingBraceFrom(codeLines, i, offset)
		for k := i; k <= end && k < len(lines); k++ {
			inFuncLine[k] = true
		}
		bodySlice := lines[i:minInt(len(lines), end+1)]
		bodyText := strings.Join(bodySlice, "\n")
		bodyLow := strings.ToLower(bodyText)
		headerLine := lines[i]
		fc := &tsFuncContext{
			env: tsAuditEnv{
				text: text, lines: lines, codeLines: codeLines, fileHasGuard: fileHasGuard, th: th, add: add,
			},
			name: name, startIdx: i, endIdx: end, bodySlice: bodySlice, bodyText: bodyText, bodyLow: bodyLow,
			hasGuard:       fileHasGuard || hasResilienceGuardText(bodyLow),
			hasSignalParam: strings.Contains(headerLine, "AbortSignal") || strings.Contains(headerLine, "signal:") || strings.Contains(headerLine, "signal?:"),
		}
		fc.inspectFunction()
		i = end
	}
	return inFuncLine
}

func (fc *tsFuncContext) inspectFunction() {
	fc.checkComplexityAndMetrics()
	inspectTSConnPoolLines(fc.name, fc.startIdx, fc.bodySlice, fc.env.add)
	for off, raw := range fc.bodySlice {
		fc.checkResourceLine(fc.startIdx+off+1, off, raw)
	}
	reportedBreaker := fc.scanBodyLoopsAndCalls()
	fc.checkFunctionTailContracts(reportedBreaker)
}

func (fc *tsFuncContext) checkComplexityAndMetrics() {
	fnLines := fc.endIdx - fc.startIdx + 1
	if fnLines > 120 {
		effects := closureEffects(strings.Join(fc.env.codeLines[fc.startIdx:fc.endIdx+1], "\n"))
		if len(effects) >= 3 {
			fc.env.add(SigArchStatefulClosure, DomainArchitecture, fc.name, fc.startIdx+1, fc.endIdx+1, "audit_required", "high",
				fc.name+" shares "+strconv.Itoa(fnLines)+" lines across "+strings.Join(effects, ", "),
				"Separate request cancellation, resource disposal and rendering into independently testable lifecycles.")
		}
	}
	if fnLines > fc.env.th.MaxFuncLines {
		fc.env.add(SigArchOverlongFunction, DomainArchitecture, fc.name, fc.startIdx+1, fc.endIdx+1, "advisory", "high",
			"TS/JS function "+fc.name+" spans "+strconv.Itoa(fnLines)+" lines (>"+strconv.Itoa(fc.env.th.MaxFuncLines)+" threshold)",
			"Extract smaller focused functions for clarity and maintainability.")
	}
	cc := 1 + len(tsBranchTokRe.FindAllString(fc.bodyText, -1))
	if cc >= fc.env.th.MaxCyclomaticComplexity {
		fc.env.add(SigArchHighCyclomaticComplexity, DomainArchitecture, fc.name, fc.startIdx+1, fc.endIdx+1, "audit_required", "high",
			"TS/JS function "+fc.name+" has cyclomatic complexity "+strconv.Itoa(cc)+" (>="+strconv.Itoa(fc.env.th.MaxCyclomaticComplexity)+")",
			"Simplify branching with early returns or strategy map lookup.")
	}
	caseCount := strings.Count(fc.bodyText, "case ")
	elseIfCount := strings.Count(fc.bodyText, "else if")
	if caseCount >= fc.env.th.MaxBranchChainSwitch {
		fc.env.add(SigArchLargeBranchChain, DomainArchitecture, fc.name, fc.startIdx+1, fc.endIdx+1, "advisory", "high",
			"TS/JS function "+fc.name+" has a "+strconv.Itoa(caseCount)+"-case switch statement (>="+strconv.Itoa(fc.env.th.MaxBranchChainSwitch)+")",
			"Replace large switch dispatch with a typed Record<Key, Handler> map.")
	} else if elseIfCount+1 >= fc.env.th.MaxBranchChainIfElse {
		fc.env.add(SigArchLargeBranchChain, DomainArchitecture, fc.name, fc.startIdx+1, fc.endIdx+1, "advisory", "high",
			"TS/JS function "+fc.name+" has a "+strconv.Itoa(elseIfCount+1)+"-branch if/else-if chain (>="+strconv.Itoa(fc.env.th.MaxBranchChainIfElse)+")",
			"Replace long conditional dispatch with a typed Record<Key, Handler> strategy table.")
	}
}

func (fc *tsFuncContext) checkResourceLine(ln, off int, raw string) {
	trim := strings.TrimSpace(raw)
	if strings.HasPrefix(trim, "//") || strings.HasPrefix(trim, "*") {
		return
	}
	fc.checkAbortAndTimerLine(ln, off, trim)
	fc.checkDBAndFileResourceLine(ln, trim)
}

func (fc *tsFuncContext) checkAbortAndTimerLine(ln, off int, trim string) {
	if tsAbortCtrlRe.MatchString(trim) && !hasAnySubstring(fc.bodyText, []string{".abort(", "return controller", "return ac"}) {
		fc.env.add(SigConcTaskLeakOrNoCancel, DomainConcurrency, fc.name, ln, ln, "audit_required", "high",
			"AbortController created without calling abort() on timeout or cleanup (cancellation never fires)",
			"Wire controller.abort() in a timeout/cleanup handler (and clearTimeout in finally) or use AbortSignal.timeout(ms).")
	}
	if strings.Contains(trim, "setInterval(") && !strings.Contains(fc.bodyText, "clearInterval(") && !strings.HasPrefix(trim, "return ") {
		m := tsTimerAssignRe.FindStringSubmatch(trim)
		if len(m) < 2 || !tsModuleTeardownCleansTimer(fc.env.text, m[1]) {
			fc.env.add(SigConcTaskLeakOrNoCancel, DomainConcurrency, fc.name, ln, ln, "audit_required", "high",
				"setInterval() timer created without matching clearInterval() cleanup (timer/closure leak)",
				"Store timer handle and call clearInterval() during shutdown/unmount cleanup.")
		}
	}
	fc.checkChildProcessLine(ln, off, trim)
}

func (fc *tsFuncContext) checkChildProcessLine(ln, off int, trim string) {
	if !tsChildProcRe.MatchString(trim) || (!strings.Contains(fc.env.text, "child_process") && !strings.Contains(trim, "child_process.")) {
		return
	}
	win := pyCallWindow(fc.bodySlice, off, 6)
	if !hasAnySubstring(win, []string{"timeout", "maxBuffer", "signal"}) {
		fc.env.add(SigLinuxUnboundedPipeProcess, DomainLinuxSystem, fc.name, ln, ln, "audit_required", "high",
			"child_process invocation omits timeout/maxBuffer/signal bounds (hung subprocess or stdout buffer OOM risk)",
			"Pass explicit timeout, maxBuffer, and AbortSignal (or stream stdout with backpressure).")
	}
}

func (fc *tsFuncContext) checkDBAndFileResourceLine(ln int, trim string) {
	if tsUnpooledDBRe.MatchString(trim) && !strings.Contains(fc.bodyLow, "pool") {
		fc.env.add(SigNetConnPoolOrKeepAliveMissing, DomainNetworkLB, fc.name, ln, ln, "audit_required", "high",
			"unpooled single DB connection created instead of a bounded connection Pool",
			"Use a shared pg.Pool / mysql2.createPool with explicit max, idleTimeoutMillis, and connectionTimeoutMillis.")
	}
	if hasAnySubstring(trim, []string{"fs.openSync(", "fs.promises.open(", "openSync("}) &&
		!hasAnySubstring(fc.bodyText, []string{"closeSync(", ".close("}) {
		fc.env.add(SigLinuxFDOrResourceLeak, DomainLinuxSystem, fc.name, ln, ln, "audit_required", "high",
			"file descriptor opened with openSync/fs.promises.open without matching close() in finally",
			"Always close file handles in a try/finally block or use bounded streaming helpers.")
	}
	if strings.Contains(trim, "Buffer.concat(") && hasAnySubstring(fc.bodyLow, []string{"on('data'", `on("data"`}) &&
		!hasAnySubstring(fc.bodyLow, []string{"maxbytes", "max_bytes", "limit"}) {
		fc.env.add(SigLinuxUnboundedMemoryOrIO, DomainLinuxSystem, fc.name, ln, ln, "audit_required", "high",
			"unbounded stream data buffered with Buffer.concat without max byte limit (OOM risk)",
			"Enforce a strict cumulative byte limit while reading stream chunks and abort oversized payloads.")
	}
}

func isTSLoopLine(trim string) bool {
	return strings.HasPrefix(trim, "for ") || strings.HasPrefix(trim, "for(") ||
		strings.HasPrefix(trim, "while ") || strings.HasPrefix(trim, "while(")
}

func (fc *tsFuncContext) checkTSFetchLine(ln, off int, trim string) {
	if !tsFetchCallRe.MatchString(trim) {
		return
	}
	win := strings.Join(fc.bodySlice[off:minInt(len(fc.bodySlice), off+6)], " ")
	if fc.hasSignalParam && !strings.Contains(win, "signal") {
		fc.env.add(SigNetMissingTimeout, DomainNetworkLB, fc.name, ln, ln, "audit_required", "high",
			"fetch/axios call drops caller AbortSignal parameter (upstream cancellation/deadline not propagated)",
			"Forward the incoming signal (or AbortSignal.any([signal, AbortSignal.timeout(ms)])) into the outbound request.")
		return
	}
	if !strings.Contains(win, "signal") && !strings.Contains(win, "timeout") &&
		!strings.Contains(fc.bodyText, "AbortController") && !strings.Contains(fc.bodyText, "AbortSignal.timeout") {
		fc.env.add(SigNetMissingTimeout, DomainNetworkLB, fc.name, ln, ln, "audit_required", "high",
			"fetch/axios call lacks explicit AbortSignal.timeout / timeout configuration",
			"Bind AbortSignal.timeout(ms) or axios timeout so hung upstreams do not stall event-loop resources.")
	}
}

func (fc *tsFuncContext) checkTSPromiseAllLine(ln int, trim string, reportedBreaker *bool) {
	if !tsPromiseAllMapRe.MatchString(trim) || hasAnySubstring(fc.bodyLow, []string{"plimit", "p-limit", "concurrency", "chunksize", "chunk(", "batchsize"}) {
		return
	}
	fc.env.add(SigConcUnboundedQueueOrTasks, DomainConcurrency, fc.name, ln, ln, "audit_required", "high",
		"Promise.all/allSettled(items.map(...)) fans out unbounded concurrent async tasks without concurrency limit",
		"Use a bounded concurrency limiter (e.g. p-limit / worker pool) to provide backpressure.")
	if !fc.hasGuard && !*reportedBreaker && tsFetchCallRe.MatchString(trim) {
		*reportedBreaker = true
		fc.env.add(SigNetMissingCircuitOrBackpressure, DomainNetworkLB, fc.name, ln, ln, "audit_required", "high",
			"Promise.all fan-out calls downstream fetch/axios directly without circuit breaker or rate/concurrency backpressure",
			"Combine a concurrency limiter (p-limit) with a circuit breaker (opossum/cockatiel) for downstream fan-out.")
	}
}

func (fc *tsFuncContext) checkTSRetryLoop(ln, off int, trim string, reportedBreaker *bool) {
	loopEnd := findClosingBraceLine(fc.env.lines, fc.startIdx+off)
	loopWindow := strings.Join(fc.env.lines[fc.startIdx+off:minInt(len(fc.env.lines), loopEnd+1)], "\n")
	loopLow := strings.ToLower(loopWindow)
	isWhileTrue := strings.HasPrefix(trim, "while (true)") || strings.HasPrefix(trim, "while(true)")
	isRetry := isWhileTrue || strings.Contains(strings.ToLower(trim), "retry") || strings.Contains(strings.ToLower(trim), "attempt")
	if isRetry && hasAnySubstring(loopLow, []string{"fetch(", "axios.", "retry"}) {
		checkTSFuncRetryDelay(fc, ln, loopWindow, loopLow, isWhileTrue)
		return
	}
	if !isRetry && !fc.hasGuard && !*reportedBreaker && tsFetchCallRe.MatchString(loopWindow) {
		*reportedBreaker = true
		fc.env.add(SigNetMissingCircuitOrBackpressure, DomainNetworkLB, fc.name, ln, ln, "audit_required", "high",
			"loop directly invokes downstream fetch/axios calls without circuit breaker, rate limiter, or concurrency guard",
			"Guard downstream loop calls with a circuit breaker (opossum) and bounded rate/concurrency limiter.")
	}
}

func checkTSFuncRetryDelay(fc *tsFuncContext, ln int, loopWindow, loopLow string, isWhileTrue bool) {
	hasSleep := hasAnySubstring(loopLow, []string{"settimeout", "backoff", "sleep"})
	hasJitter := strings.Contains(loopLow, "math.random") || strings.Contains(loopLow, "jitter")
	hasDetBackoff := hasAnySubstring(loopLow, []string{"math.pow(2", "1 <<", "*= 2", "2 **"})
	if isWhileTrue && !hasSleep {
		fc.env.add(SigNetRetryStormOrNoBackoff, DomainNetworkLB, fc.name, ln, ln, "audit_required", "high",
			"unbounded retry loop lacks backoff delay and max-attempt cap",
			"Cap retry attempts and apply jittered exponential backoff with cancellation.")
	} else if !hasSleep && tsFetchCallRe.MatchString(loopWindow) {
		fc.env.add(SigNetRetryStormOrNoBackoff, DomainNetworkLB, fc.name, ln, ln, "audit_required", "high",
			"retry loop invokes fetch/axios without backoff delay (retry storm risk)",
			"Add capped exponential backoff with Math.random() jitter and AbortSignal cancellation.")
	} else if !hasJitter && (tsSetTimeoutConst.MatchString(loopWindow) || hasDetBackoff) {
		fc.env.add(SigNetRetryStormOrNoBackoff, DomainNetworkLB, fc.name, ln, ln, "audit_required", "high",
			"retry loop uses fixed constant delay or deterministic backoff without jitter (thundering herd risk)",
			"Randomize capped exponential backoff with Math.random() jitter and check AbortSignal.")
	}
}

func checkTSFuncHotLoopInnerLine(fc *tsFuncContext, ln int, trim string) {
	if tsNewRegExpRe.MatchString(trim) {
		fc.env.add(SigAlgoRepeatedAllocInHotLoop, DomainAlgorithmHotDS, fc.name, ln, ln, "audit_required", "high",
			"new RegExp() constructed inside a loop causes repeated compilation overhead",
			"Hoist RegExp instantiation outside the loop.")
	}
	if strings.Contains(trim, "JSON.stringify(") {
		fc.env.add(SigAlgoRepeatedAllocInHotLoop, DomainAlgorithmHotDS, fc.name, ln, ln, "advisory", "medium",
			"JSON.stringify() called repeatedly inside hot loop",
			"Hoist invariant serialization outside the loop or batch serialize.")
	}
	if parts := strings.SplitN(trim, "+=", 2); len(parts) == 2 && hasAnySubstring(parts[1], []string{`"`, "'", "`"}) {
		fc.env.add(SigAlgoRepeatedAllocInHotLoop, DomainAlgorithmHotDS, fc.name, ln, ln, "advisory", "high",
			"repeated string concatenation (+=) inside loop causes unnecessary string allocations",
			"Collect segments in an array and call parts.join('') after the loop.")
	}
	if tsLinearInLoopRe.MatchString(trim) {
		fc.env.add(SigAlgoNestedLookupInLoop, DomainAlgorithmHotDS, fc.name, ln, ln, "advisory", "medium",
			"Array includes/indexOf/find inside loop degrades to O(N^2)",
			"Convert lookup array to a Set/Map before entering the loop.")
	}
	if hasAnySubstring(trim, []string{".shift()", ".unshift(", ".splice(0, 1)", ".splice(0,1)"}) {
		fc.env.add(SigAlgoLargeContainerDegrade, DomainAlgorithmHotDS, fc.name, ln, ln, "audit_required", "high",
			"Array.shift()/unshift()/splice(0,1) inside loop shifts elements on every iteration (O(N^2))",
			"Track a head index cursor or use a ring buffer/deque instead of mutating index 0 in a loop.")
	}
}

func checkTSFuncCatchFallback(fc *tsFuncContext, ln, off int, trim string) {
	if !strings.Contains(trim, "catch") {
		return
	}
	win := strings.Join(fc.bodySlice[off:minInt(len(fc.bodySlice), off+4)], "\n")
	if hasAnySubstring(win, []string{"return 0;", "return 0\n", `return "";`, "return ''"}) && !strings.Contains(win, "throw") {
		fc.env.add(SigPipeSilentNullFallback, DomainDataPipeline, fc.name, ln, ln, "audit_required", "high",
			"catch block silently returns zero/empty value, conflating upstream failure with valid zero data",
			"Propagate error or return explicit tagged result { status: 'missing' | 'error' }.")
	}
}

func (fc *tsFuncContext) scanBodyLoopsAndCalls() bool {
	inLoopBraceDepth := -1
	braceDepth := 0
	reportedBreaker := false
	for off, raw := range fc.bodySlice {
		ln := fc.startIdx + off + 1
		trim := strings.TrimSpace(raw)
		if strings.HasPrefix(trim, "//") || strings.HasPrefix(trim, "*") {
			continue
		}
		prevDepth := braceDepth
		delta := strings.Count(raw, "{") - strings.Count(raw, "}")
		braceDepth += delta
		if inLoopBraceDepth >= 0 && braceDepth <= inLoopBraceDepth {
			inLoopBraceDepth = -1
		}
		fc.checkTSFetchLine(ln, off, trim)
		fc.checkTSPromiseAllLine(ln, trim, &reportedBreaker)
		if isTSLoopLine(trim) {
			fc.checkTSRetryLoop(ln, off, trim, &reportedBreaker)
			if inLoopBraceDepth >= 0 {
				fc.env.add(SigAlgoNestedLookupInLoop, DomainAlgorithmHotDS, fc.name, ln, ln, "advisory", "medium",
					"nested loop inside outer loop (verify O(N^2) linear scan risk)",
					"Pre-index inner array into a Map or Set before iterating.")
			} else {
				inLoopBraceDepth = prevDepth
			}
		} else if inLoopBraceDepth >= 0 {
			checkTSFuncHotLoopInnerLine(fc, ln, trim)
		}
		checkTSFuncCatchFallback(fc, ln, off, trim)
	}
	return reportedBreaker
}

func (fc *tsFuncContext) isTSEntryPointFunc() bool {
	lowName := strings.ToLower(fc.name)
	if strings.HasPrefix(lowName, "handle") || strings.HasPrefix(lowName, "consume") || strings.HasPrefix(lowName, "onmessage") {
		return true
	}
	return (fc.startIdx > 0 && tsRouteHandlerRe.MatchString(fc.env.lines[fc.startIdx-1])) || tsRouteHandlerRe.MatchString(fc.env.lines[fc.startIdx])
}

func (fc *tsFuncContext) checkFunctionTailContracts(reportedBreaker bool) {
	if fc.isTSEntryPointFunc() && !fc.hasGuard && !reportedBreaker && tsFetchCallRe.MatchString(fc.bodyText) {
		fc.env.add(SigNetMissingCircuitOrBackpressure, DomainNetworkLB, fc.name, fc.startIdx+1, fc.startIdx+1, "audit_required", "high",
			"TS/JS handler/consumer "+fc.name+" directly invokes downstream fetch/axios without circuit breaker or rate limiter",
			"Wrap external calls with a circuit breaker (opossum/cockatiel) and backpressure limiter.")
	}
	fc.checkTSWatermarkAndUpsert()
	inspectGenericPipelineExtras(fc.name, fc.startIdx+1, fc.bodySlice, fc.bodyLow, func(f genericPipelineFinding) {
		fc.env.add(f.signalID, f.domain, f.sym, f.line, f.line, f.sev, f.conf, f.detail, f.action)
	})
	if strings.Count(fc.bodyText, ".query(") >= 2 && hasAnySubstring(fc.bodyLow, []string{"insert ", "update ", "delete "}) &&
		!hasAnySubstring(fc.bodyLow, []string{"begin", "transaction", "rollback"}) {
		fc.env.add(SigPipeDirtyWriteIsolation, DomainDataPipeline, fc.name, fc.startIdx+1, fc.startIdx+1, "audit_required", "medium",
			"TS/JS function executes multiple DB write queries without an explicit BEGIN/COMMIT/ROLLBACK transaction boundary",
			"Wrap multi-statement writes in a single database transaction with ROLLBACK on error.")
	}
}

func (fc *tsFuncContext) checkTSWatermarkAndUpsert() {
	if hasAnySubstring(fc.bodyLow, []string{"watermark", "cursor", "checkpoint"}) &&
		hasAnySubstring(fc.bodyText, []string{"Date.now()", "new Date()"}) &&
		!hasAnySubstring(fc.bodyLow, []string{"math.max", "lookback"}) {
		fc.env.add(SigPipeWatermarkRollback, DomainDataPipeline, fc.name, fc.startIdx+1, fc.startIdx+1, "audit_required", "high",
			"pipeline watermark updated with wall-clock Date.now() without monotonic Math.max(eventTime) or lookback",
			"Advance watermark monotonically from processed event timestamps with a bounded lookback window.")
	}
	if strings.Contains(fc.bodyLow, "on conflict") && strings.Contains(fc.bodyLow, "do update set") &&
		!hasAnySubstring(fc.bodyLow, []string{"coalesce(", "case when", "where "}) {
		fc.env.add(SigPipeIdempotencyKeyOverwrite, DomainDataPipeline, fc.name, fc.startIdx+1, fc.startIdx+1, "audit_required", "high",
			"UPSERT overwrites columns unconditionally without COALESCE or monotonic version guard",
			"Guard upserts with COALESCE(EXCLUDED.col, table.col) and monotonic version predicates.")
	}
}
