package python

import (
	"context"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/bridge"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/generic"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"regexp"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

var (
	pyDefRe          = regexp.MustCompile(`^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`)
	pyClassRe        = regexp.MustCompile(`^(\s*)class\s+([A-Za-z_]\w*)(?:\s*\(([^)]*)\))?`)
	pyRequestsRe     = regexp.MustCompile(`\b(?:requests|httpx)\.(?:get|post|put|delete|patch|request)\s*\(`)
	pyRemoteIORe     = regexp.MustCompile(`\b(?:requests|httpx|session|client)\s*\.\s*(?:get|post|put|delete|patch|request|send)\s*\(`)
	pySubprocRe      = regexp.MustCompile(`\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\(`)
	pyOpenRe         = regexp.MustCompile(`\bopen\s*\(`)
	pyLockDeclRe     = regexp.MustCompile(`\b([A-Za-z_][\w.]*)\s*=\s*(?:threading\.(?:Lock|RLock)|asyncio\.Lock)\s*\(`)
	pyLockWithRe     = regexp.MustCompile(`\bwith\s+([A-Za-z_][\w.]*)\s*:`)
	pyLockAcqRe      = regexp.MustCompile(`\b([A-Za-z_][\w.]*)\.acquire\s*\(`)
	pyLockRelRe      = regexp.MustCompile(`\b([A-Za-z_][\w.]*)\.release\s*\(`)
	pyCreateTaskRe   = regexp.MustCompile(`\basyncio\.create_task\s*\(`)
	pyReCompileRe    = regexp.MustCompile(`\bre\.compile\s*\(`)
	pyWhileTrueRe    = regexp.MustCompile(`^\s*while\s+True\s*:`)
	pyForLoopRe      = regexp.MustCompile(`^\s*(?:async\s+)?for\s+`)
	pyElifRe         = regexp.MustCompile(`^\s*elif\b`)
	pyCaseBranchRe   = regexp.MustCompile(`^\s*case\s+`)
	pyBranchTokRe    = regexp.MustCompile(`\b(?:if|elif|for|while|except|and|or)\b`)
	pyExceptSilentRe = regexp.MustCompile(`^\s*except\b`)
	pyBareFallbackRe = regexp.MustCompile(`^return\s+(?:0(?:\.0+)?|None|""|'')(?:\s*(?:#.*)?)$`)
	pyNonCodeRe      = regexp.MustCompile(`(?s)"""(?:\\.|[^\\])*?"""|'''(?:\\.|[^'\\])*?'''|#[^\n]*|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'`)
	pyLockIORe       = regexp.MustCompile(`\b(?:time\s*\.\s*sleep|(?:cursor|session)\s*\.\s*execute(?:many|script)?|(?:httpx|requests)\s*\.\s*(?:get|post|put|delete|patch|request|head|options|stream)|urllib\.request\.urlopen|subprocess\.(?:run|Popen|call))\s*\(`)
	pyLockHeavyRe    = regexp.MustCompile(`\b(?:json\.dumps|json\.loads|yaml\.(?:dump|safe_dump|load|safe_load)|bcrypt\.hashpw|hashlib\.pbkdf2_hmac)\s*\(`)
	pyInListLookupRe = regexp.MustCompile(`\bin\s+[A-Za-z_]\w*(?:_list|s|items|records|rows)\b`)
	pyRouteDecoRe    = regexp.MustCompile(`^\s*@(?:app|router|bp|blueprint)\.(?:get|post|put|delete|patch|route)\b`)
	pyCallNameRe     = regexp.MustCompile(`\b(?:self\.)?([A-Za-z_]\w*)\s*\(`)
	pySleepConstRe   = regexp.MustCompile(`\b(?:time|asyncio)\.sleep\s*\(\s*\d+(?:\.\d+)?\s*\)`)
	pyFloatKVRe      = regexp.MustCompile(`\b(total|connect|sock_read|read)\s*=\s*(\d+(?:\.\d+)?)`)
)

var pyDomainInfraMarkers = []string{
	"psycopg", "sqlalchemy", "django.db", "pymongo", "redis", "fastapi",
	"flask", "aiohttp", "httpx", "requests", "grpc", ".infra.", ".adapters.", ".repositories.",
}

type pyAuditCtx struct {
	relPath           string
	lines             []string
	codeLines         []string
	th                policy.StructuralThresholds
	knownLockVars     map[string]bool
	fileHasResilience bool
	signals           []protocol.HighLevelSignal
}

type pyFindingSpec struct {
	sigID  string
	dom    protocol.Domain
	sym    string
	lStart int
	lEnd   int
	sev    string
	conf   string
	detail string
	action string
}

func (c *pyAuditCtx) snippetAt(line int) string {
	if line >= 1 && line <= len(c.lines) {
		return strings.TrimSpace(c.lines[line-1])
	}
	return ""
}

func (c *pyAuditCtx) emit(f pyFindingSpec) {
	if f.lEnd < f.lStart {
		f.lEnd = f.lStart
	}
	c.signals = append(c.signals, protocol.HighLevelSignal{
		SignalID: f.sigID, Domain: f.dom, AdapterKind: "python", File: c.relPath,
		SectionOrSymbol: f.sym, LineStart: f.lStart, LineEnd: f.lEnd,
		Severity: f.sev, Confidence: f.conf, Snippet: c.snippetAt(f.lStart),
		Detail: f.detail, SuggestedAction: f.action,
	})
}

func (c *pyAuditCtx) isLockName(nm string) bool {
	if c.knownLockVars[nm] {
		return true
	}
	return strings.Contains(strings.ToLower(nm), "lock")
}

// AnalyzePythonFile performs offline deterministic indentation-aware parsing to extract
// cross-language high-level signals across all 6 domains for Python source files.
func AnalyzePythonFile(relPath string, src []byte, contexts ...context.Context) []protocol.HighLevelSignal {
	return AnalyzePythonFileWithArchitecture(relPath, src, nil, contexts...)
}

func AnalyzePythonFileWithArchitecture(relPath string, src []byte, architecture func(protocol.HighLevelSignal), contexts ...context.Context) []protocol.HighLevelSignal {
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	codeLines := strings.Split(protocol.MaskNonCode(text, pyNonCodeRe), "\n")
	ctx := &pyAuditCtx{
		relPath:           relPath,
		lines:             lines,
		codeLines:         codeLines,
		th:                policy.DefaultStructuralThresholds(),
		knownLockVars:     collectKnownPyLocks(codeLines),
		fileHasResilience: protocol.HasResilienceGuardText(strings.ToLower(text)),
	}
	funcs, protoClasses := collectPythonSegments(lines)
	inspectPythonFileImports(ctx)
	inspectPythonProtoClasses(ctx, protoClasses)

	funcLockInfos := make([]*generic.GenericFuncLockInfo, 0, len(funcs))
	for _, f := range funcs {
		funcLockInfos = append(funcLockInfos, inspectPythonFunc(ctx, f))
	}
	ctx.signals = append(ctx.signals, generic.DetectInterProcLockCycles(relPath, "python", funcLockInfos, ctx.snippetAt)...)
	ctx.signals = append(ctx.signals, bridge.AnalyzeContractsWithArchitecture(relPath, "python", src, architecture, contexts...)...)
	return ctx.signals
}

func collectKnownPyLocks(codeLines []string) map[string]bool {
	known := make(map[string]bool)
	for _, cl := range codeLines {
		if lm := pyLockDeclRe.FindStringSubmatch(cl); lm != nil {
			known[lm[1]] = true
		}
	}
	return known
}

func pyHasRouteDecorator(lines []string, idx int) bool {
	for k := max(0, idx-3); k < idx; k++ {
		if pyRouteDecoRe.MatchString(lines[k]) {
			return true
		}
	}
	return false
}

type pySegmentState struct {
	currentClass string
	classIndent  int
	activeProto  *pyProtoClass
}

func collectPythonSegments(lines []string) ([]pyFunc, []*pyProtoClass) {
	var funcs []pyFunc
	var protoClasses []*pyProtoClass
	st := &pySegmentState{classIndent: -1}

	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		ind := leadingSpaces(line)
		if cm := pyClassRe.FindStringSubmatch(line); cm != nil {
			st.currentClass, st.classIndent, st.activeProto = cm[2], ind, nil
			if len(cm) >= 4 && (strings.Contains(cm[3], "Protocol") || strings.Contains(cm[3], "ABC")) {
				st.activeProto = &pyProtoClass{name: cm[2], startLine: i + 1, endLine: i + 1}
				protoClasses = append(protoClasses, st.activeProto)
			}
			continue
		}
		if ind <= st.classIndent {
			st.currentClass, st.classIndent, st.activeProto = "", -1, nil
		}
		if dm := pyDefRe.FindStringSubmatch(line); dm != nil {
			funcs = append(funcs, buildPyFuncEntry(lines, i, ind, dm[2], st))
		}
	}
	for idx := range funcs {
		funcs[idx].endLine = computePyFuncEnd(lines, funcs[idx].startLine, funcs[idx].indent)
	}
	return funcs, protoClasses
}

func buildPyFuncEntry(lines []string, i, ind int, rawName string, st *pySegmentState) pyFunc {
	name := rawName
	if st.currentClass != "" && ind > st.classIndent {
		name = st.currentClass + "." + name
		if st.activeProto != nil && !strings.HasPrefix(rawName, "__") {
			st.activeProto.methods++
			st.activeProto.endLine = i + 1
		}
	}
	lowNm := strings.ToLower(rawName)
	isEntry := strings.HasPrefix(lowNm, "handle_") || strings.HasPrefix(lowNm, "consume_") ||
		strings.HasPrefix(lowNm, "on_message") || pyHasRouteDecorator(lines, i)
	return pyFunc{name: name, indent: ind, startLine: i + 1, endLine: len(lines), isEntry: isEntry}
}

func computePyFuncEnd(lines []string, startLine, indent int) int {
	endLine := startLine
	for j := startLine; j < len(lines); j++ {
		trim := strings.TrimSpace(lines[j])
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if leadingSpaces(lines[j]) <= indent {
			break
		}
		endLine = j + 1
	}
	return endLine
}

func inspectPythonFileImports(ctx *pyAuditCtx) {
	lowPath := strings.ToLower("/" + strings.TrimPrefix(ctx.relPath, "/"))
	isDomain := protocol.IsDomainLayerPath(lowPath)
	currentMod := protocol.ExtractFeatureDomainName(ctx.relPath)
	importCount := 0
	for i, line := range ctx.lines {
		trim := strings.TrimSpace(line)
		if !strings.HasPrefix(trim, "import ") && !strings.HasPrefix(trim, "from ") {
			continue
		}
		importCount++
		low := strings.ToLower(trim)
		if isDomain && protocol.HasAnySubstring(low, pyDomainInfraMarkers) {
			ctx.emit(pyFindingSpec{
				sigID: protocol.SigArchCrossLayerCoupling, dom: protocol.DomainArchitecture, sym: "import", lStart: i + 1, lEnd: i + 1,
				sev: "audit_required", conf: "high",
				detail: "domain/core Python module directly imports infra/web dependency (" + trim + ")",
				action: "Define a Protocol/ABC in domain and inject the concrete adapter from the composition root.",
			})
			continue
		}
		if currentMod == "" {
			continue
		}
		normImp := strings.ReplaceAll(strings.TrimPrefix(strings.TrimPrefix(low, "from "), "import "), ".", "/")
		if sp := strings.IndexByte(normImp, ' '); sp > 0 {
			normImp = normImp[:sp]
		}
		if foreignMod, seg := protocol.DetectForeignStorageImport(currentMod, normImp); foreignMod != "" {
			ctx.emit(pyFindingSpec{
				sigID: protocol.SigArchCrossLayerCoupling, dom: protocol.DomainArchitecture, sym: "import", lStart: i + 1, lEnd: i + 1,
				sev: "audit_required", conf: "high",
				detail: "Python module " + strconv.Quote(currentMod) + " directly imports foreign module " + strconv.Quote(foreignMod) + " internal " + seg + " (" + trim + ")",
				action: "Depend on the foreign module's public service/protocol contract instead of its repository/store.",
			})
		}
	}
	if importCount >= ctx.th.MaxFileImports {
		ctx.emit(pyFindingSpec{
			sigID: protocol.SigArchExcessiveFanOut, dom: protocol.DomainArchitecture, sym: "imports", lStart: 1, lEnd: 1,
			sev: "advisory", conf: "medium",
			detail: "Python module imports " + strconv.Itoa(importCount) + " dependencies (>=" + strconv.Itoa(ctx.th.MaxFileImports) + " high fan-out)",
			action: "Split cohesive responsibilities into smaller modules to reduce import fan-out.",
		})
	}
}

func inspectPythonProtoClasses(ctx *pyAuditCtx, protoClasses []*pyProtoClass) {
	for _, pc := range protoClasses {
		if pc.methods > ctx.th.MaxInterfaceMethods {
			ctx.emit(pyFindingSpec{
				sigID: protocol.SigArchInterfaceBloat, dom: protocol.DomainArchitecture, sym: pc.name, lStart: pc.startLine, lEnd: pc.endLine,
				sev: "audit_required", conf: "high",
				detail: "Python Protocol/ABC " + pc.name + " declares " + strconv.Itoa(pc.methods) + " methods (>" + strconv.Itoa(ctx.th.MaxInterfaceMethods) + " ISP bloat threshold)",
				action: "Split bloated Protocol/ABC into small consumer-owned Protocols (1-4 methods).",
			})
		}
	}
}

func pyBlockEnd(lines []string, headerIdx, fnEndLine int) int {
	if headerIdx < 0 || headerIdx >= len(lines) {
		return headerIdx + 1
	}
	baseInd := leadingSpaces(lines[headerIdx])
	end := headerIdx + 1
	limit := min(len(lines), fnEndLine)
	for j := headerIdx + 1; j < limit; j++ {
		t := strings.TrimSpace(lines[j])
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if leadingSpaces(lines[j]) <= baseInd {
			break
		}
		end = j + 1
	}
	return end
}

func hasPyTimeoutInversion(win string) bool {
	matches := pyFloatKVRe.FindAllStringSubmatch(win, -1)
	vals := make(map[string]float64, len(matches))
	for _, m := range matches {
		if v, err := strconv.ParseFloat(m[2], 64); err == nil {
			vals[m[1]] = v
		}
	}
	total, hasTotal := vals["total"]
	if !hasTotal || total <= 0 {
		return false
	}
	return vals["connect"] >= total || vals["sock_read"] >= total || vals["read"] >= total
}

var pySmallTupleLitRe = regexp.MustCompile(`\bin\s+(?:\([^()]*\)|\[[^\[\]]*\]|\{[^{}]*\})\s*:?\s*$`)

func isSmallPyLiteralSequence(codeTrim string) bool {
	if pySmallTupleLitRe.MatchString(codeTrim) {
		if idx := strings.LastIndex(codeTrim, " in "); idx >= 0 {
			rhs := strings.TrimSpace(codeTrim[idx+4:])
			// Constant tuple/list/set with <= 4 elements cannot cause O(N^2) quadratic growth.
			if strings.Count(rhs, ",") <= 3 && !strings.Contains(rhs, " for ") {
				return true
			}
		}
	}
	return strings.Contains(codeTrim, "range(2)") || strings.Contains(codeTrim, "range(3)") ||
		strings.Contains(codeTrim, "range(4)") || strings.HasSuffix(codeTrim, ", () :") ||
		strings.HasSuffix(codeTrim, ", ()):") || strings.Contains(codeTrim, ", ())):")
}

var pyHashedTargetHints = []string{"set", "dict", "map", "seen", "lookup", "index", "known", "valid", "allowed"}

func isPyMembershipListScan(codeTrim, bodyLow string) bool {
	if isSmallPyLiteralSequence(codeTrim) || strings.Contains(codeTrim, "for ") {
		return false
	}
	m := pyInListLookupRe.FindString(codeTrim)
	if m == "" {
		return false
	}
	parts := strings.Fields(m)
	if len(parts) < 2 {
		return false
	}
	target := strings.ToLower(parts[len(parts)-1])
	return !protocol.HasAnySubstring(target, pyHashedTargetHints) && !isPyTargetHashed(target, bodyLow)
}

func isPyTargetHashed(target, bodyLow string) bool {
	return strings.Contains(bodyLow, target+" = set(") || strings.Contains(bodyLow, target+" = frozenset(") ||
		strings.Contains(bodyLow, target+" = {") || strings.Contains(bodyLow, target+": set[") ||
		strings.Contains(bodyLow, target+": dict[")
}

func isPyBuiltinOrKeyword(id string) bool {
	switch id {
	case "if", "elif", "for", "while", "with", "return", "print", "len", "range", "str", "int",
		"float", "dict", "list", "set", "tuple", "open", "sleep", "acquire", "release", "get", "post", "put", "delete", "append":
		return true
	}
	return false
}

var pyDiagnosticHints = []string{
	"add_file_warning(", "warnings.append(", "errors.append(", "issues.append(",
	"logger.", "logging.", "sys.stderr",
}

func pyHandlerReturnsFallback(lines, codeLines []string, start, end int) bool {
	if colon := strings.IndexByte(codeLines[start], ':'); colon >= 0 &&
		pyBareFallbackRe.MatchString(strings.TrimSpace(lines[start][colon+1:])) {
		return true
	}
	indent := leadingSpaces(codeLines[start])
	hasDiagnostic := false
	for i := start + 1; i < end; i++ {
		code := strings.TrimSpace(codeLines[i])
		if code == "" {
			continue
		}
		if leadingSpaces(codeLines[i]) <= indent {
			break
		}
		if protocol.HasAnySubstring(strings.ToLower(code), pyDiagnosticHints) {
			hasDiagnostic = true
		}
		if strings.HasPrefix(code, "return") && pyBareFallbackRe.MatchString(strings.TrimSpace(lines[i])) {
			return !hasDiagnostic
		}
	}
	return false
}

func leadingSpaces(line string) int {
	n := 0
	for _, ch := range line {
		if ch == ' ' {
			n++
		} else if ch == '\t' {
			n += 4
		} else {
			break
		}
	}
	return n
}

func (w *pyFuncWalker) finalizePipelineWatermarkAndUpsert() {
	if protocol.HasAnySubstring(w.src.bodyLow, []string{"watermark", "cursor", "checkpoint"}) &&
		protocol.HasAnySubstring(w.src.bodyLow, []string{"datetime.now(", "datetime.utcnow(", "time.time("}) &&
		!strings.Contains(w.src.bodyLow, "max(") && !strings.Contains(w.src.bodyLow, "lookback") {
		w.emitLine(w.f.startLine, pyFindingSpec{
			sigID: protocol.SigPipeWatermarkRollback, dom: protocol.DomainDataPipeline, sev: "audit_required", conf: "high",
			detail: "pipeline watermark updated from wall-clock now() without monotonic max(event_ts) or late-data lookback",
			action: "Derive watermark monotonically from processed event timestamps and retain a bounded lookback window.",
		})
	}
	if strings.Contains(w.src.bodyLow, "on conflict") && strings.Contains(w.src.bodyLow, "do update set") &&
		!protocol.HasAnySubstring(w.src.bodyLow, []string{"coalesce(", "case when", "where "}) {
		w.emitLine(w.f.startLine, pyFindingSpec{
			sigID: protocol.SigPipeIdempotencyKeyOverwrite, dom: protocol.DomainDataPipeline, sev: "audit_required", conf: "high",
			detail: "UPSERT overwrites existing columns without COALESCE/version guard",
			action: "Preserve non-null existing values with COALESCE(EXCLUDED.col, table.col) and monotonic version predicates.",
		})
	}
}

func (w *pyFuncWalker) finalizePipelineDirtyWrites() {
	if strings.Count(w.src.codeText, ".execute(") < 2 {
		return
	}
	if !protocol.HasAnySubstring(w.src.bodyLow, []string{"insert ", "update ", "delete "}) ||
		protocol.HasAnySubstring(w.src.bodyLow, []string{"begin", "transaction", "rollback"}) {
		return
	}
	w.emitLine(w.f.startLine, pyFindingSpec{
		sigID: protocol.SigPipeDirtyWriteIsolation, dom: protocol.DomainDataPipeline, sev: "audit_required", conf: "medium",
		detail: "Python function runs multiple DB write statements without an explicit transaction/rollback boundary",
		action: "Wrap multi-statement writes in a transaction context manager (with conn.transaction() / session.begin()).",
	})
}
