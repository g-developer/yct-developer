package multilang

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

var (
	tsEvalRe            = regexp.MustCompile(`\b(?:eval|Function)\s*\(`)
	tsInnerHTMLRe       = regexp.MustCompile(`dangerouslySetInnerHTML\s*[=:]|\.innerHTML\s*=`)
	tsIgnoreRe          = regexp.MustCompile(`@ts-ignore\b|@ts-nocheck\b`)
	tsEmptyCatchRe      = regexp.MustCompile(`catch\s*(?:\([^)]*\))?\s*\{\s*\}`)
	tsFetchRe           = regexp.MustCompile(`\bfetch\s*\(`)
	jsGuardBarrierRe    = regexp.MustCompile(`\b(?:return|throw|else|catch)\b`)
	jsAwaitCallRe       = regexp.MustCompile(`\bawait\s+`)
	pyBareExceptRe      = regexp.MustCompile(`^\s*except\s*(?:Exception\s*)?(?:as\s+\w+\s*)?:\s*$`)
	pyShellTrueRe       = regexp.MustCompile(`subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True`)
	pyUnsafeYAMLRe      = regexp.MustCompile(`yaml\.load\([^)]*\)`)
	pySafeYAMLLoaderRe  = regexp.MustCompile(`Loader\s*=\s*(?:yaml\.)?(?:CSafeLoader|SafeLoader)\b`)
	pyUnsafeExecRe      = regexp.MustCompile(`\b(?:eval|exec|pickle\.loads)\s*\(`)
	pyMutableDefaultRe  = regexp.MustCompile(`^\s*def\s+[A-Za-z_]\w*\([^#\n]*=\s*(?:\[\]|\{\})\s*[,)]`)
	pyRequestsNoTimeout = regexp.MustCompile(`requests\.(?:get|post|put|delete|request)\(`)
	javaEmptyCatchRe    = regexp.MustCompile(`catch\s*\([^)]+\)\s*\{\s*\}`)
	javaSQLConcatRe     = regexp.MustCompile(`(?:executeQuery|executeUpdate|execute|prepareStatement)\s*\([^;\n]*"\s*\+`)
)

func analyzeTSorJSFile(checkNodeSyntax bool) multiLangHandler {
	return func(ctx multiLangAnalyzeCtx) error {
		ctx.addTag("frontend")
		if checkNodeSyntax {
			ran, synErr := checkJSSyntaxWithNode(ctx.ctx, ctx.ext, ctx.text)
			if synErr != nil {
				return synErr
			}
			if ran {
				ctx.addTag("tier:syntax")
			} else {
				ctx.addTag("tier:heuristic")
			}
		} else {
			ctx.addTag("tier:heuristic")
		}
		if !ctx.isTest {
			analyzeJSorTS(ctx.text, ctx.lines, ctx.addTag, ctx.addFinding)
		}
		return nil
	}
}

func analyzeJSorTS(text string, lines []string, addTag func(string), addFinding func(string, int, string, string, string)) {
	for _, m := range tsEmptyCatchRe.FindAllStringIndex(text, 8) {
		ln := 1 + strings.Count(text[:m[0]], "\n")
		addTag("error_handling")
		addFinding(policy.RuleMultiLangPitfall, ln, "empty_catch",
			"empty JS/TS catch block silently drops async/runtime errors", "high")
	}
	braceDepth, maxBraceDepth := 0, 0
	inBlockComment := false
	for i, line := range lines {
		ln := i + 1
		if tsIgnoreRe.MatchString(line) {
			addTag("types")
			addFinding(policy.RuleMultiLangPitfall, ln, "@ts-ignore",
				"@ts-ignore/@ts-nocheck suppresses type contract checks; use @ts-expect-error with justification or fix types", "medium")
		}
		var skip bool
		inBlockComment, skip = stepCStyleCommentState(strings.TrimSpace(line), inBlockComment)
		if skip {
			continue
		}
		braceDepth = braceDepth + strings.Count(line, "{") - strings.Count(line, "}")
		if braceDepth > maxBraceDepth {
			maxBraceDepth = braceDepth
		}
		checkJSLineIssues(lines, i, ln, line, addTag, addFinding)
	}
	if maxBraceDepth >= 6 {
		addTag("design")
		addFinding(policy.RuleFunctionComplexityWarn, 1, "deep_js_nesting",
			"JS/TS module reaches brace nesting depth >= 6; decompose helper components/handlers", "medium")
	}
	checkJSBootstrapWaterfall(lines, addTag, addFinding)
}

func stepCStyleCommentState(trim string, inBlockComment bool) (nextInComment, skip bool) {
	if inBlockComment {
		return !strings.Contains(trim, "*/"), true
	}
	if strings.HasPrefix(trim, "/*") {
		return !strings.Contains(trim, "*/"), true
	}
	return false, strings.HasPrefix(trim, "//")
}

func checkJSLineIssues(lines []string, i, ln int, line string, addTag func(string), addFinding func(string, int, string, string, string)) {
	if tsEvalRe.MatchString(line) {
		addTag("security")
		addFinding(policy.RuleMultiLangSecurity, ln, "eval/Function",
			"avoid dynamic eval()/new Function() in JS/TS; code injection vector", "high")
	}
	if tsInnerHTMLRe.MatchString(line) {
		addTag("security")
		addFinding(policy.RuleMultiLangSecurity, ln, "innerHTML",
			"raw innerHTML / dangerouslySetInnerHTML assignment risks XSS; sanitize or render text safely", "high")
	}
	if tsFetchRe.MatchString(line) {
		win := multiLineWindow(lines, i, 5)
		if !strings.Contains(win, "signal") && !strings.Contains(win, "AbortSignal") {
			addTag("http_client")
			addFinding(policy.RuleMultiLangPitfall, ln, "fetch_no_signal",
				"fetch() without AbortController/AbortSignal.timeout risks hung requests", "medium")
		}
	}
}

type jsWaterfallState struct {
	inInitFn         bool
	initBraces       int
	segmentAwaits    int
	segmentFirstLine int
	maxSegmentAwaits int
	maxSegmentLine   int
	hasPromiseAll    bool
	inBlockComment   bool
}

func stripJSInlineComment(trim string, inBlockComment bool) (string, bool) {
	if inBlockComment {
		if idx := strings.Index(trim, "*/"); idx >= 0 {
			return strings.TrimSpace(trim[idx+2:]), false
		}
		return "", true
	}
	if strings.HasPrefix(trim, "/*") {
		if idx := strings.Index(trim, "*/"); idx >= 0 {
			trim = strings.TrimSpace(trim[idx+2:])
		} else {
			return "", true
		}
	}
	if strings.HasPrefix(trim, "//") || trim == "" {
		return "", false
	}
	// Strip trailing single-line comment when not inside a URL literal (e.g. "https://").
	if idx := strings.Index(trim, "//"); idx >= 0 && (idx == 0 || trim[idx-1] != ':') {
		trim = strings.TrimSpace(trim[:idx])
	}
	return trim, false
}

func isJSInitHeader(code, low string) bool {
	if !strings.Contains(low, "async") || !strings.Contains(code, "{") {
		return false
	}
	return astcore.ContainsAnySub(low, "function init", "async function bootstrap", "async function refresh", "domcontentloaded", "bootstrap(")
}

func checkJSBootstrapWaterfall(lines []string, addTag func(string), addFinding func(string, int, string, string, string)) {
	var st jsWaterfallState
	for i, line := range lines {
		var code string
		code, st.inBlockComment = stripJSInlineComment(strings.TrimSpace(line), st.inBlockComment)
		if code == "" {
			continue
		}
		stepJSWaterfallLine(i+1, code, &st, addTag, addFinding)
	}
}

func stepJSWaterfallLine(ln int, code string, st *jsWaterfallState, addTag func(string), addFinding func(string, int, string, string, string)) {
	low := strings.ToLower(code)
	if !st.inInitFn && isJSInitHeader(code, low) {
		*st = jsWaterfallState{inInitFn: true, inBlockComment: st.inBlockComment}
	}
	if !st.inInitFn {
		return
	}
	st.initBraces = st.initBraces + strings.Count(code, "{") - strings.Count(code, "}")
	if strings.Contains(low, "promise.all") || strings.Contains(low, "promise.allsettled") {
		st.hasPromiseAll = true
	}
	updateJSWaterfallAwaits(ln, low, st)
	if st.initBraces <= 0 {
		flushJSWaterfall(st, addTag, addFinding)
	}
}

func updateJSWaterfallAwaits(ln int, low string, st *jsWaterfallState) {
	isAwaitNet := jsAwaitCallRe.MatchString(low) && astcore.ContainsAnySub(low, "fetch(", "request(", "bootstrap", "load")
	if isAwaitNet {
		st.segmentAwaits++
		if st.segmentFirstLine == 0 {
			st.segmentFirstLine = ln
		}
		if st.segmentAwaits > st.maxSegmentAwaits {
			st.maxSegmentAwaits = st.segmentAwaits
			st.maxSegmentLine = st.segmentFirstLine
		}
		return
	}
	if st.segmentAwaits > 0 && jsGuardBarrierRe.MatchString(low) {
		// Auth/guard short-circuit (return/throw) or mutually exclusive branch (else/catch) separates dependent stages.
		st.segmentAwaits = 0
		st.segmentFirstLine = 0
	}
}

func flushJSWaterfall(st *jsWaterfallState, addTag func(string), addFinding func(string, int, string, string, string)) {
	if st.maxSegmentAwaits >= 2 && !st.hasPromiseAll {
		addTag("performance")
		addFinding(policy.RuleMultiLangPitfall, st.maxSegmentLine, "first_screen_waterfall",
			"frontend initialization awaits sequential network calls without Promise.all/progressive streaming; risks slow first-screen load", "medium")
	}
	st.inInitFn = false
}

const nodeSyntaxTimeout = 10 * time.Second

func runNodeSyntaxTemp(parentCtx context.Context, nodeBin, useExt, src string) (bool, string, bool, error) {
	tmp, tErr := os.CreateTemp("", "yct-js-*"+useExt)
	if tErr != nil {
		return false, "", false, tErr
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	_, _ = tmp.WriteString(src)
	_ = tmp.Close()
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(parentCtx, nodeSyntaxTimeout)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, nodeBin, "--check", tmpName)
	cmd.Stdout = &out
	cmd.Stderr = &out
	runErr := cmd.Run()
	return true, strings.TrimSpace(out.String()), ctx.Err() != nil, runErr
}

func runNodeSyntaxStdin(parentCtx context.Context, nodeBin, src string) (bool, error) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(parentCtx, nodeSyntaxTimeout)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, nodeBin, "-e", `const vm=require("vm"),fs=require("fs"),s=fs.readFileSync(0,"utf8");try{new vm.Script(s)}catch(e){if(/Cannot use import statement|Unexpected token 'export'/.test(e.message))process.exit(0);console.error(e.message);process.exit(1)}`)
	cmd.Stdin = strings.NewReader(src)
	cmd.Stdout = &out
	cmd.Stderr = &out
	if sErr := cmd.Run(); sErr != nil {
		if ctx.Err() != nil {
			return false, nil
		}
		if msgStr := strings.TrimSpace(out.String()); msgStr != "" {
			return true, fmt.Errorf("JS syntax error: %s", firstLineSummary(msgStr, sErr))
		}
		return false, nil
	}
	return true, nil
}

func checkJSSyntaxWithNode(ctx context.Context, ext, src string) (bool, error) {
	if strings.TrimSpace(src) == "" {
		return true, nil
	}
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		return false, nil
	}
	ran, msg, timedOut, runErr := runNodeSyntaxTemp(ctx, nodeBin, ext, src)
	if ran && runErr != nil && !timedOut && ext == ".js" && strings.Contains(msg, "Cannot use import statement outside a module") {
		ran, msg, timedOut, runErr = runNodeSyntaxTemp(ctx, nodeBin, ".mjs", src)
	}
	if !ran {
		return runNodeSyntaxStdin(ctx, nodeBin, src)
	}
	if runErr != nil {
		// Timeout or signal kill without syntax-checker output means node could not
		// complete verification, not that the JS file has a syntax error.
		if timedOut || strings.TrimSpace(msg) == "" {
			return false, nil
		}
		return true, fmt.Errorf("JS syntax error: %s", firstLineSummary(msg, runErr))
	}
	return true, nil
}

func analyzePython(lines []string, addTag func(string), addFinding func(string, int, string, string, string)) {
	inDocstring := ""
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		var skip bool
		inDocstring, skip = stepPythonDocstring(trim, inDocstring)
		if skip || strings.HasPrefix(trim, "#") {
			continue
		}
		checkPythonLine(lines, i, i+1, line, addTag, addFinding)
	}
}

func stepPythonDocstring(trim, inDocstring string) (string, bool) {
	if inDocstring != "" {
		if strings.Contains(trim, inDocstring) {
			return "", true
		}
		return inDocstring, true
	}
	if strings.HasPrefix(trim, `"""`) || strings.HasPrefix(trim, `'''`) {
		delim := trim[:3]
		if strings.Count(trim, delim) == 1 {
			return delim, true
		}
		return "", true
	}
	return "", false
}

func checkPythonLine(lines []string, i, ln int, line string, addTag func(string), addFinding func(string, int, string, string, string)) {
	if pyBareExceptRe.MatchString(line) && i+1 < len(lines) {
		nextTrim := strings.TrimSpace(lines[i+1])
		if nextTrim == "pass" || nextTrim == "..." || strings.HasPrefix(nextTrim, "return None") {
			addTag("error_handling")
			addFinding(policy.RuleMultiLangPitfall, ln, "except:pass",
				"silent except/pass swallows errors and hides failures; catch specific exceptions and log/propagate", "high")
		}
	}
	if pyMutableDefaultRe.MatchString(line) {
		addTag("pitfall")
		addFinding(policy.RuleMultiLangPitfall, ln, "mutable_default",
			"Python mutable default argument ([]/{}) shares state across calls; default to None", "high")
	}
	win := multiLineWindow(lines, i, 6)
	checkPythonSecurityLine(ln, line, win, addTag, addFinding)
}

func checkPythonSecurityLine(ln int, line, win string, addTag func(string), addFinding func(string, int, string, string, string)) {
	if strings.Contains(line, "subprocess.") && pyShellTrueRe.MatchString(win) {
		addTag("security")
		addFinding(policy.RuleMultiLangSecurity, ln, "shell=True",
			"subprocess(..., shell=True) risks command injection; pass argv list with shell=False", "high")
	}
	if strings.Contains(line, "yaml.load(") && pyUnsafeYAMLRe.MatchString(win) && !pySafeYAMLLoaderRe.MatchString(win) {
		addTag("security")
		addFinding(policy.RuleMultiLangSecurity, ln, "yaml.load",
			"yaml.load without SafeLoader/CSafeLoader allows arbitrary object execution; use yaml.safe_load", "high")
	}
	if pyUnsafeExecRe.MatchString(line) {
		addTag("security")
		addFinding(policy.RuleMultiLangSecurity, ln, "unsafe_eval_pickle",
			"eval/exec/pickle.loads executes untrusted payloads; use ast.literal_eval or JSON", "high")
	}
	if pyRequestsNoTimeout.MatchString(line) && !strings.Contains(win, "timeout") {
		addTag("http_client")
		addFinding(policy.RuleMultiLangPitfall, ln, "requests.timeout",
			"requests call omits timeout=...; hung servers block worker threads indefinitely", "medium")
	}
}

func analyzeJava(text string, lines []string, addTag func(string), addFinding func(string, int, string, string, string)) {
	for _, m := range javaEmptyCatchRe.FindAllStringIndex(text, 5) {
		line := 1 + strings.Count(text[:m[0]], "\n")
		addTag("errors")
		addFinding(policy.RuleMultiLangPitfall, line, "empty_catch",
			"empty Java catch block silently drops exceptions", "high")
	}
	inSync, syncDepth := false, 0
	inBlockComment := false
	for i, line := range lines {
		var skip bool
		inBlockComment, skip = stepCStyleCommentState(strings.TrimSpace(line), inBlockComment)
		if skip {
			continue
		}
		inSync, syncDepth = stepJavaLine(i+1, line, inSync, syncDepth, addTag, addFinding)
	}
}

func stepJavaLine(ln int, line string, inSync bool, syncDepth int, addTag func(string), addFinding func(string, int, string, string, string)) (bool, int) {
	if !inSync && strings.Contains(line, "synchronized") {
		inSync = true
		syncDepth = 0
	}
	if inSync {
		opens := strings.Count(line, "{")
		closes := strings.Count(line, "}")
		syncDepth = syncDepth + opens - closes
		if strings.Contains(line, "Thread.sleep") {
			addTag("concurrency")
			addFinding(policy.RuleMultiLangPitfall, ln, "sleep_in_synchronized",
				"Thread.sleep inside synchronized block stalls lock waiters", "high")
		}
		if (opens > 0 || closes > 0) && syncDepth <= 0 {
			inSync = false
			syncDepth = 0
		}
	}
	if javaSQLConcatRe.MatchString(line) {
		addTag("sql")
		addFinding(policy.RuleMultiLangSecurity, ln, "java_sql_concat",
			"SQL string concatenation in JDBC query; use PreparedStatement parameters", "high")
	}
	return inSync, syncDepth
}
