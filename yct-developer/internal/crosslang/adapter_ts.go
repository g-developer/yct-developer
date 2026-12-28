package crosslang

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

var (
	tsNonCodeRe       = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|\x60(?:\\.|[^\x60\\])*\x60`)
	tsTimerRe         = regexp.MustCompile(`\b(?:setTimeout|setInterval|requestAnimationFrame)\s*\(`)
	tsObserverRe      = regexp.MustCompile(`\bnew\s+(?:Mutation|Intersection|Resize)Observer\s*\(`)
	tsMutationRe      = regexp.MustCompile(`\.(?:(?:innerHTML|outerHTML|textContent|innerText)\s*=[^=]|(?:append|appendChild|replaceChildren|removeChild|insertBefore|setAttribute|insertAdjacentHTML|classList\.(?:add|remove|toggle))\s*\()`)
	tsCallbackRe      = regexp.MustCompile(`(?:=>|function\s*\([^)]*\))\s*\{`)
	tsFuncHeaderRe    = regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\s+([A-Za-z_$][\w$]*)|(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::[^={]+)?=>|function\b)|(?:public|private|protected)?\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::[^{]+)?\{)`)
	tsInterfaceRe     = regexp.MustCompile(`^\s*(?:export\s+)?interface\s+([A-Za-z_$][\w$]*)`)
	tsFetchCallRe     = regexp.MustCompile(`\b(?:fetch|axios\.(?:get|post|put|delete|patch|request))\s*\(`)
	tsPromiseAllMapRe = regexp.MustCompile(`Promise\.(?:all|allSettled)\s*\(\s*[A-Za-z_$][\w$.]*\.map\s*\(`)
	tsNewRegExpRe     = regexp.MustCompile(`\bnew\s+RegExp\s*\(`)
	tsLinearInLoopRe  = regexp.MustCompile(`\.(?:includes|indexOf|find)\s*\(`)
	tsBranchTokRe     = regexp.MustCompile(`\b(?:if|else\s+if|for|while|case|catch)\b|\?\s*[^:?]+:|&&|\|\|`)
	tsPgPoolRe        = regexp.MustCompile(`\bnew\s+(?:pg\.)?Pool\s*\(`)
	tsTimerAssignRe   = regexp.MustCompile(`^(?:(?:const|let|var)\s+|this\.)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:window\.)?setInterval\(`)
	tsHTTPAgentRe     = regexp.MustCompile(`\bnew\s+(?:https?|undici)\.(?:Agent)\s*\(`)
	tsAxiosCreateRe   = regexp.MustCompile(`\baxios\.create\s*\(`)
	tsAbortCtrlRe     = regexp.MustCompile(`\bnew\s+AbortController\s*\(\s*\)`)
	tsSetTimeoutConst = regexp.MustCompile(`\bsetTimeout\s*\([^,]+,\s*\d+\s*\)`)
	tsRouteHandlerRe  = regexp.MustCompile(`\b(?:app|router|fastify)\.(?:get|post|put|delete|patch|use)\s*\(`)
	tsChildProcRe     = regexp.MustCompile(`\b(?:child_process\.)?(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(`)
	tsUnpooledDBRe    = regexp.MustCompile(`\b(?:new\s+(?:pg\.)?Client|mysql2?\.createConnection|createConnection)\s*\(`)
)

var tsForbiddenDomainImportKeywords = []string{
	"express", "fastify", "koa", "@nestjs/common",
	"prisma", "typeorm", "sequelize", "drizzle-orm",
	"'pg'", `"pg"`, "ioredis", "axios",
	"/infra/", "/infrastructure/", "/adapters/", "/repositories/",
}

type tsAddSignalFn func(sigID string, dom Domain, sym string, lStart, lEnd int, sev, conf, detail, action string)

func tsModuleTeardownCleansTimer(fileText, timerHandle string) bool {
	if timerHandle == "" || !strings.Contains(fileText, "clearInterval("+timerHandle+")") {
		return false
	}
	return strings.Contains(fileText, "beforeunload") || strings.Contains(fileText, "unload") ||
		strings.Contains(fileText, "pagehide") || strings.Contains(fileText, "dispose")
}

// AnalyzeTypeScriptFile extracts cross-language high-level signals across all 6 domains
// from TypeScript/JavaScript source using an offline deterministic brace-aware parser.
func AnalyzeTypeScriptFile(relPath string, src []byte) []HighLevelSignal {
	return analyzeTypeScriptFileWithArchitecture(relPath, src, nil)
}

func makeTSAddSignal(relPath string, lines []string, signals *[]HighLevelSignal) tsAddSignalFn {
	return func(sigID string, dom Domain, sym string, lStart, lEnd int, sev, conf, detail, action string) {
		if lEnd < lStart {
			lEnd = lStart
		}
		snip := ""
		if lStart >= 1 && lStart <= len(lines) {
			snip = strings.TrimSpace(lines[lStart-1])
		}
		*signals = append(*signals, HighLevelSignal{
			SignalID: sigID, Domain: dom, AdapterKind: "typescript",
			File: relPath, SectionOrSymbol: sym, LineStart: lStart, LineEnd: lEnd,
			Severity: sev, Confidence: conf, Snippet: snip, Detail: detail, SuggestedAction: action,
		})
	}
}

func inspectTSImports(relPath string, lines []string, th policy.StructuralThresholds, add tsAddSignalFn) {
	lowPath := strings.ToLower("/" + strings.TrimPrefix(relPath, "/"))
	isDomain := isDomainLayerPath(lowPath)
	currentMod := extractFeatureDomainName(relPath)
	importCount := 0
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "import ") || strings.Contains(trim, "require(") {
			importCount++
		}
		if !strings.HasPrefix(trim, "import ") {
			continue
		}
		if isDomain && hasAnySubstring(strings.ToLower(trim), tsForbiddenDomainImportKeywords) {
			add(SigArchCrossLayerCoupling, DomainArchitecture, "import", i+1, i+1, "audit_required", "high",
				"domain/core TS module imports infrastructure dependency ("+trim+")",
				"Depend on narrow domain port interfaces instead of concrete transport/ORM adapters.")
			continue
		}
		if currentMod != "" {
			if m := tsImportFromRe.FindStringSubmatch(line); m != nil {
				if foreignMod, seg := detectForeignStorageImport(currentMod, "modules/"+strings.TrimLeft(m[1], "./")); foreignMod != "" {
					add(SigArchCrossLayerCoupling, DomainArchitecture, "import", i+1, i+1, "audit_required", "high",
						"TS module "+strconv.Quote(currentMod)+" directly imports foreign module "+strconv.Quote(foreignMod)+" internal "+seg+" ("+m[1]+")",
						"Communicate across bounded modules via public service interfaces instead of internal repositories/stores.")
				}
			}
		}
	}
	if importCount >= th.MaxFileImports {
		add(SigArchExcessiveFanOut, DomainArchitecture, "imports", 1, 1, "advisory", "medium",
			"TS/JS file imports "+strconv.Itoa(importCount)+" modules (>="+strconv.Itoa(th.MaxFileImports)+" high fan-out)",
			"Split cohesive responsibilities into smaller modules to reduce import fan-out.")
	}
}

func countTSInterfaceMembers(lines []string, start, end int) int {
	members := 0
	for j := start + 1; j < end && j < len(lines); j++ {
		t := strings.TrimSpace(lines[j])
		if t != "" && !strings.HasPrefix(t, "//") && !strings.HasPrefix(t, "*") && t != "}" && strings.Contains(t, "(") {
			members++
		}
	}
	return members
}

func inspectTSInterfaces(lines []string, th policy.StructuralThresholds, add tsAddSignalFn) {
	for i := 0; i < len(lines); i++ {
		im := tsInterfaceRe.FindStringSubmatch(lines[i])
		if im == nil {
			continue
		}
		name := im[1]
		end := findClosingBraceLine(lines, i)
		members := countTSInterfaceMembers(lines, i, end)
		if members > th.MaxInterfaceMethods {
			add(SigArchInterfaceBloat, DomainArchitecture, name, i+1, end+1, "audit_required", "high",
				"TypeScript interface "+name+" declares "+strconv.Itoa(members)+" methods (>"+strconv.Itoa(th.MaxInterfaceMethods)+" ISP bloat threshold)",
				"Split into cohesive consumer-owned interfaces (ISP).")
		}
	}
}

func inspectTSConnPoolLine(sym string, ln int, trim, win string, add tsAddSignalFn) {
	if tsPgPoolRe.MatchString(trim) &&
		!hasAnySubstring(win, []string{"max", "connectionTimeoutMillis", "idleTimeoutMillis"}) {
		add(SigNetConnPoolOrKeepAliveMissing, DomainNetworkLB, sym, ln, ln, "audit_required", "high",
			"pg.Pool constructed without explicit max, idleTimeoutMillis, or connectionTimeoutMillis",
			"Configure max, idleTimeoutMillis, and connectionTimeoutMillis explicitly on pg.Pool.")
	}
	if tsHTTPAgentRe.MatchString(trim) {
		inspectTSHTTPAgentLine(sym, ln, win, add)
	}
	if tsAxiosCreateRe.MatchString(trim) && !strings.Contains(win, "timeout") {
		add(SigNetMissingTimeout, DomainNetworkLB, sym, ln, ln, "audit_required", "high",
			"axios.create() omits default timeout configuration",
			"Specify explicit timeout (ms) and pooled keepAlive httpAgent/httpsAgent in axios.create().")
	}
}

func inspectTSHTTPAgentLine(sym string, ln int, win string, add tsAddSignalFn) {
	if strings.Contains(win, "keepAlive: false") || strings.Contains(win, "keepAlive:false") {
		add(SigNetConnPoolOrKeepAliveMissing, DomainNetworkLB, sym, ln, ln, "advisory", "high",
			"http(s).Agent sets keepAlive: false, preventing socket pooling and increasing TIME_WAIT churn",
			"Enable keepAlive: true with bounded maxSockets and freeSocketTimeout.")
	} else if !strings.Contains(win, "keepAlive") && !strings.Contains(win, "maxSockets") {
		add(SigNetConnPoolOrKeepAliveMissing, DomainNetworkLB, sym, ln, ln, "advisory", "high",
			"http(s).Agent omits keepAlive and maxSockets pool configuration",
			"Configure keepAlive: true and explicit maxSockets on shared http(s).Agent.")
	}
}

func inspectTSConnPoolLines(sym string, startIdx int, slice []string, add tsAddSignalFn) {
	for off, raw := range slice {
		trim := strings.TrimSpace(raw)
		if strings.HasPrefix(trim, "//") || strings.HasPrefix(trim, "*") {
			continue
		}
		win := strings.Join(slice[off:minInt(len(slice), off+7)], " ")
		inspectTSConnPoolLine(sym, startIdx+off+1, trim, win, add)
	}
}

func countTSTopLevelFunctions(codeLines []string) int {
	depth, functions := 0, 0
	for _, line := range codeLines {
		if depth == 0 {
			if m := tsFuncHeaderRe.FindStringSubmatch(line); m != nil && (m[1] != "" || m[2] != "") {
				functions++
			}
		}
		delta := strings.Count(line, "{") - strings.Count(line, "}")
		depth += delta
	}
	return functions
}

func analyzeTypeScriptFileWithArchitecture(relPath string, src []byte, architecture func(HighLevelSignal), contexts ...context.Context) []HighLevelSignal {
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	th := policy.DefaultStructuralThresholds()
	var signals []HighLevelSignal
	add := makeTSAddSignal(relPath, lines, &signals)

	inspectTSImports(relPath, lines, th, add)
	inspectTSInterfaces(lines, th, add)

	codeLines := strings.Split(maskNonCode(text, tsNonCodeRe), "\n")
	functions := countTSTopLevelFunctions(codeLines)
	if count := sourceLineCount(text); oversizedModule(count, functions) {
		sev, _ := oversizedModuleGrade(count, functions)
		add(SigArchGodFile, DomainArchitecture, "<module>", 1, count, sev, "high",
			moduleSizeDetail(count, functions), "Split the module by feature and lifecycle ownership.")
	}

	inFuncLine := inspectTSFunctions(text, lines, codeLines, th, add)
	for i := 0; i < len(lines); i++ {
		if inFuncLine[i] {
			continue
		}
		trim := strings.TrimSpace(lines[i])
		if tsPgPoolRe.MatchString(trim) || tsHTTPAgentRe.MatchString(trim) || tsAxiosCreateRe.MatchString(trim) {
			inspectTSConnPoolLines("<module>", i, lines[i:minInt(len(lines), i+7)], add)
		}
	}
	signals = append(signals, analyzePhase3ContractsWithArchitecture(relPath, "typescript", src, architecture, contexts...)...)
	return signals
}

func closureEffects(code string) []string {
	var effects []string
	for _, effect := range []struct {
		name    string
		pattern *regexp.Regexp
	}{{"cancellation", tsAbortCtrlRe}, {"timers", tsTimerRe}, {"observers", tsObserverRe}, {"network", tsFetchCallRe}, {"DOM mutation", tsMutationRe}} {
		if effect.pattern.MatchString(code) {
			effects = append(effects, effect.name)
		}
	}
	return effects
}

func findClosingBraceLine(lines []string, startIdx int) int {
	return closingBraceFrom(lines, startIdx, 0)
}

func scanLineBraceDepth(line string, depth int, started bool) (int, bool, bool) {
	for _, ch := range line {
		if ch == '{' {
			depth++
			started = true
		} else if ch == '}' {
			depth--
			if started && depth == 0 {
				return depth, started, true
			}
		}
	}
	return depth, started, false
}

func closingBraceFrom(lines []string, startIdx, offset int) int {
	depth := 0
	started := false
	for j := startIdx; j < len(lines); j++ {
		var closed bool
		depth, started, closed = scanLineBraceDepth(lines[j][offset:], depth, started)
		offset = 0
		if closed {
			return j
		}
	}
	return len(lines) - 1
}
