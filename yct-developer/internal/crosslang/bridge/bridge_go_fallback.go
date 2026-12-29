package bridge

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
)

func collectGoBridgeOSNames(file *ast.File) map[string]bool {
	osNames := map[string]bool{"os": true}
	for _, imp := range file.Imports {
		if strings.Trim(imp.Path.Value, `"`) == "os" && imp.Name != nil && imp.Name.Name != "_" {
			osNames[imp.Name.Name] = true
		}
	}
	return osNames
}

func isGoOSFileFactory(expr ast.Expr, osNames map[string]bool) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := ast.Unparen(sel.X).(*ast.Ident)
	return ok && osNames[pkg.Name] && (sel.Sel.Name == "Create" || sel.Sel.Name == "Open" || sel.Sel.Name == "OpenFile")
}

func recordOSFileAssign(decl *ast.AssignStmt, osNames map[string]bool, handles map[*ast.Object]bool) {
	for i, rhs := range decl.Rhs {
		if i < len(decl.Lhs) && isGoOSFileFactory(rhs, osNames) {
			if id, ok := ast.Unparen(decl.Lhs[i]).(*ast.Ident); ok && id.Obj != nil {
				handles[id.Obj] = true
			}
		}
	}
}

func recordOSFileValueSpec(decl *ast.ValueSpec, osNames map[string]bool, handles map[*ast.Object]bool) {
	for i, name := range decl.Names {
		if i < len(decl.Values) && name != nil && name.Obj != nil && isGoOSFileFactory(decl.Values[i], osNames) {
			handles[name.Obj] = true
		}
	}
}

func collectGoOSFileHandles(file *ast.File, osNames map[string]bool) map[*ast.Object]bool {
	handles := make(map[*ast.Object]bool)
	ast.Inspect(file, func(node ast.Node) bool {
		if decl, ok := node.(*ast.AssignStmt); ok {
			recordOSFileAssign(decl, osNames, handles)
		} else if decl, ok := node.(*ast.ValueSpec); ok {
			recordOSFileValueSpec(decl, osNames, handles)
		}
		return true
	})
	return handles
}

func goBridgeCallLowerName(call *ast.CallExpr) string {
	if id, ok := call.Fun.(*ast.Ident); ok {
		return strings.ToLower(id.Name)
	}
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		return strings.ToLower(sel.Sel.Name)
	}
	return ""
}

func isGoBridgeConsumerName(name string) bool {
	low := strings.ToLower(name)
	return strings.HasPrefix(low, "consume") || strings.HasPrefix(low, "handle") ||
		strings.HasPrefix(low, "process") || strings.HasPrefix(low, "receive")
}

func hasGoDurabilityBoundary(text string) bool {
	if strings.Contains(text, "fsync") || strings.Contains(text, "atomic") || strings.Contains(text, "journal") {
		return true
	}
	return strings.Contains(text, ".sync(") && (strings.Contains(text, "os.rename") || strings.Contains(text, "createtemp"))
}

type goBridgeInspectCtx struct {
	fset          *token.FileSet
	text          string
	hasConsumer   bool
	hasDurability bool
	osNames       map[string]bool
	handles       map[*ast.Object]bool
	facts         []phase3BridgeFact
}

func (c *goBridgeInspectCtx) addFact(kind, symbol string, pos token.Pos, detail string) {
	c.facts = append(c.facts, phase3BridgeFact{
		Kind: kind, Symbol: symbol, Line: c.fset.Position(pos).Line, Detail: detail,
	})
}

func (c *goBridgeInspectCtx) inspectPersistenceCall(call *ast.CallExpr, sel *ast.SelectorExpr) {
	if pkg, ok := ast.Unparen(sel.X).(*ast.Ident); ok && c.osNames[pkg.Name] && (sel.Sel.Name == "WriteFile" || sel.Sel.Name == "Create") {
		c.addFact("persistence-local-crash-consistency-gap", "persistence", call.Pos(), "local write has no durability boundary")
		return
	}
	if sel.Sel.Name == "WriteString" {
		if receiver, ok := ast.Unparen(sel.X).(*ast.Ident); ok && receiver.Obj != nil && c.handles[receiver.Obj] {
			c.addFact("persistence-local-crash-consistency-gap", "persistence", call.Pos(), "local write has no durability boundary")
		}
	}
}

func (c *goBridgeInspectCtx) inspectCall(call *ast.CallExpr) {
	name := goBridgeCallLowerName(call)
	if c.hasConsumer && (name == "publish" || name == "send" || name == "produce" || name == "outbox") &&
		!protocol.HasAnySubstring(c.text, []string{"idempot", "dedup", "unique"}) {
		c.addFact("distributed-consumer-idempotency-scope-gap", "distributed", call.Pos(), "consumer side effect has no visible idempotency scope")
	}
	if c.hasDurability {
		return
	}
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
		c.inspectPersistenceCall(call, sel)
	}
}

func runGoPhase3Bridge(src []byte) (phase3BridgeOutput, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "phase3.go", src, parser.ParseComments)
	if err != nil {
		return phase3BridgeOutput{}, err
	}
	text := strings.ToLower(string(src))
	osNames := collectGoBridgeOSNames(file)
	ctx := &goBridgeInspectCtx{
		fset:          fset,
		text:          text,
		hasDurability: hasGoDurabilityBoundary(text),
		osNames:       osNames,
		handles:       collectGoOSFileHandles(file, osNames),
	}
	ast.Inspect(file, func(node ast.Node) bool {
		if fn, ok := node.(*ast.FuncDecl); ok && isGoBridgeConsumerName(fn.Name.Name) {
			ctx.hasConsumer = true
		}
		if call, ok := node.(*ast.CallExpr); ok {
			ctx.inspectCall(call)
		}
		return true
	})
	if len(ctx.facts) == 0 && ctx.hasConsumer && strings.Count(text, "publish")+strings.Count(text, "send")+strings.Count(text, "save") >= 2 &&
		!protocol.HasAnySubstring(text, []string{"rollback", "transaction", "retry"}) {
		ctx.facts = append(ctx.facts, phase3BridgeFact{Kind: "distributed-compensation-partial-failure-gap", Symbol: "distributed", Line: 1, Detail: "multiple side effects have no compensation path"})
	}
	return phase3BridgeOutput{Runtime: "go-ast", Facts: ctx.facts}, nil
}

type phase3FallbackContext struct {
	text  string
	lines []string
	add   func(id, cap, sym string, line int, detail string)
	first func(re *regexp.Regexp, start, end int) int
	has   func(s string) bool
}

var phase3FallbackAnalyzers = map[string]func(phase3FallbackContext){
	"python": func(c phase3FallbackContext) {
		asyncDef := regexp.MustCompile(`^\s*async\s+def\s+([A-Za-z_]\w*)\s*\(`)
		call := regexp.MustCompile(`\b([A-Za-z_]\w*)\s*\(`)
		for i, line := range c.lines {
			trim := strings.TrimSpace(line)
			if strings.HasPrefix(trim, "async def ") {
				end := i + 1
				indent := len(line) - len(strings.TrimLeft(line, " \t"))
				for end < len(c.lines) {
					t := strings.TrimSpace(c.lines[end])
					if t != "" && len(c.lines[end])-len(strings.TrimLeft(c.lines[end], " \t")) <= indent && !strings.HasPrefix(t, "#") {
						break
					}
					end++
				}
				body := strings.ToLower(strings.Join(c.lines[i:end], "\n"))
				if (strings.Contains(body, "time.sleep(") || strings.Contains(body, "requests.") || strings.Contains(body, "httpx.") || strings.Contains(body, "subprocess.") || strings.Contains(body, "open(")) && !strings.Contains(body, "to_thread") && !strings.Contains(body, "run_in_executor") {
					name := "async-function"
					if m := asyncDef.FindStringSubmatch(line); m != nil {
						name = m[1]
					}
					c.add(PythonAsyncSignal, "python-event-loop-blocking-call", name, i+1, "async function contains synchronous blocking I/O")
				}
				if m := asyncDef.FindStringSubmatch(line); m != nil {
					name := m[1]
					bodyCalls := strings.Join(c.lines[i+1:end], "\n")
					for _, match := range call.FindAllStringSubmatch(bodyCalls, -1) {
						if match[1] == name && !strings.Contains(body, "await "+name+"(") {
							c.add(PythonAsyncSignal, "python-event-loop-unawaited-coroutine", name, i+1, "coroutine call is not awaited")
							break
						}
					}
				}
				if strings.Contains(body, "except asyncio.cancellederror") && (strings.Contains(body, "pass") || strings.Contains(body, "return")) && !strings.Contains(body, "raise") {
					c.add(PythonAsyncSignal, "python-event-loop-cancel-swallowed", "cancelled-error", i+1, "CancelledError is swallowed without re-raising")
				}
				if strings.Contains(body, "await ") {
					before, after := strings.SplitN(body, "await ", 2)[0], strings.SplitN(body, "await ", 2)[1]
					for _, name := range []string{"state", "status", "items", "cache", "result"} {
						if strings.Contains(before, name+" =") && strings.Contains(after, name+" =") {
							c.add(PythonAsyncSignal, "python-shared-state-cross-await-race", name, i+1, "shared state is written on both sides of an await without a visible lock")
							break
						}
					}
				}
			}
			if strings.HasPrefix(trim, "import ") || strings.HasPrefix(trim, "from ") {
				if len(line)-len(strings.TrimLeft(line, " \t")) > 0 {
					c.add(PythonBoundarySignal, "python-module-runtime-import-cycle", "import", i+1, "runtime import is nested inside a function")
				}
			}
		}
		if m := regexp.MustCompile(`(?m)^[A-Za-z_]\w*\s*=.*\b(?:Pool|Client|Session)\s*\(`).FindStringIndex(c.text); m != nil && !c.has("lifespan") && !c.has("startup") && !c.has("shutdown") {
			c.add(PythonResourceSignal, "python-resource-unowned-global", "module", strings.Count(c.text[:m[0]], "\n")+1, "module-level pool/client has no visible lifecycle owner")
		}
		if regexp.MustCompile(`(?m)^\s*@(?:app|router|bp)\.|^\s*async\s+def\s+(?:get|post|put|delete|patch)`).FindStringIndex(c.text) != nil && regexp.MustCompile(`\b(?:Pool|Client|Session)\s*\(`).FindStringIndex(c.text) != nil {
			c.add(PythonResourceSignal, "python-resource-per-request-pool", "route", 1, "request path constructs a pool/client")
		}
		if c.has("multiprocessing") && regexp.MustCompile(`\b(?:Pool|Client|Session)\s*=`).MatchString(c.text) {
			c.add(PythonResourceSignal, "python-resource-fork-unsafe-pool", "module", 1, "global pool/client is combined with multiprocessing")
		}
		if c.has("asyncio.run(") && regexp.MustCompile(`\b(?:Client|Session|Lock)\s*=`).MatchString(c.text) {
			c.add(PythonResourceSignal, "python-resource-cross-loop-reuse", "module", 1, "async resource is reused across asyncio.run loops")
		}
		if regexp.MustCompile(`\b(?:cast\s*\(\s*Any|:\s*Any\b|#\s*type:\s*ignore)`).MatchString(c.text) {
			c.add(PythonBoundarySignal, "python-boundary-unvalidated-cast-any", "boundary", c.first(regexp.MustCompile(`\b(?:cast\s*\(\s*Any|:\s*Any\b|#\s*type:\s*ignore)`), 0, len(c.lines)), "boundary uses Any/cast without validation")
		}
	},
	"typescript": func(c phase3FallbackContext) {
		client := c.has("'use client'") || c.has(`"use client"`)
		if client && regexp.MustCompile(`(?m)^\s*import .*from ['"].*(?:server|backend|\/api\/internal)`).MatchString(c.text) {
			c.add(TypeScriptBoundarySignal, "typescript-boundary-client-imports-server", "module", 1, "client module imports a server-only boundary")
		}
		if client && regexp.MustCompile(`\b(?:Date|Map|Set|BigInt|Function)\b`).MatchString(c.text) && c.has("props") {
			c.add(TypeScriptBoundarySignal, "typescript-boundary-server-value-to-client", "module", 1, "client boundary carries a non-serializable server value")
		}
		for i, line := range c.lines {
			if strings.Contains(line, "useEffect(") {
				end := i + 1
				depth := 0
				for end < len(c.lines) {
					depth += strings.Count(c.lines[end], "{") - strings.Count(c.lines[end], "}")
					if depth < 0 {
						break
					}
					end++
				}
				body := strings.ToLower(strings.Join(c.lines[i:end], "\n"))
				if (strings.Contains(body, "addeventlistener") || strings.Contains(body, "setinterval(") || strings.Contains(body, "subscribe(") || strings.Contains(body, "new websocket")) && !strings.Contains(body, "return ()") && !strings.Contains(body, "return()=>") {
					c.add(TypeScriptEffectSignal, "typescript-resource-missing-cleanup", "useEffect", i+1, "effect allocates an external resource without cleanup")
				}
				if strings.Contains(body, "set") && strings.Contains(body, "fetch(") && !strings.Contains(body, "abortcontroller") && !strings.Contains(body, "cancelled") {
					c.add(TypeScriptEffectSignal, "typescript-async-stale-commit", "useEffect", i+1, "async effect can commit after a newer render")
				}
				if strings.Contains(body, "fetch(") && !strings.Contains(body, "abortcontroller") {
					c.add(TypeScriptEffectSignal, "typescript-async-lost-cancellation", "useEffect", i+1, "fetch in effect has no AbortController cancellation")
				}
			}
		}
		if regexp.MustCompile(`\b(?:dangerouslySetInnerHTML|innerHTML\s*=)`).MatchString(c.text) && !regexp.MustCompile(`(?i)sanitize|DOMPurify|escapeHtml`).MatchString(c.text) {
			c.add(TypeScriptEffectSignal, "typescript-security-raw-html-xss", "module", c.first(regexp.MustCompile(`\b(?:dangerouslySetInnerHTML|innerHTML\s*=)`), 0, len(c.lines)), "raw HTML sink lacks a visible sanitizer")
		}
		if regexp.MustCompile(`\bas\s+(?:any|unknown\s+as\s+[A-Za-z_$])`).MatchString(c.text) {
			c.add(TypeScriptUnknownSignal, "typescript-boundary-unchecked-as-cast", "boundary", c.first(regexp.MustCompile(`\bas\s+(?:any|unknown\s+as\s+[A-Za-z_$])`), 0, len(c.lines)), "unchecked TypeScript assertion at a boundary")
		}
		if client && regexp.MustCompile(`(?m)^\s*const\s+\w+\s*=\s*(?:create|init|connect)\w*\(`).MatchString(c.text) {
			c.add(TypeScriptUnknownSignal, "typescript-module-runtime-init-cycle", "module", 1, "client module performs top-level runtime initialization")
		}
	},
	"java": func(c phase3FallbackContext) {
		controller := regexp.MustCompile(`@(?:RestController|Controller)`).MatchString(c.text)
		if controller && regexp.MustCompile(`\b(?:Repository|EntityManager|JdbcTemplate|DataSource)\b`).MatchString(c.text) {
			c.add(JavaLayeredSignal, "java-layer-direct-storage-access", "controller", c.first(regexp.MustCompile(`\b(?:Repository|EntityManager|JdbcTemplate|DataSource)\b`), 0, len(c.lines)), "controller directly owns a storage dependency")
		}
		if regexp.MustCompile(`@Transactional`).MatchString(c.text) && regexp.MustCompile(`\bthis\.[A-Za-z_]\w*\s*\(`).MatchString(c.text) && !regexp.MustCompile(`\bselfProxy\b|\bAopContext\.currentProxy`).MatchString(c.text) {
			c.add(JavaSpringSignal, "java-tx-self-invocation", "transaction", c.first(regexp.MustCompile(`@Transactional`), 0, len(c.lines)), "transactional class invokes a method through itself")
		}
		if strings.Count(c.text, "@Bean") > 1 && !strings.Contains(c.text, "@Qualifier") {
			c.add(JavaSpringSignal, "java-di-ambiguous-binding", "beans", c.first(regexp.MustCompile(`@Bean`), 0, len(c.lines)), "multiple bean declarations have no qualifier evidence")
		}
		if regexp.MustCompile(`@Transactional\([^)]*(?:REQUIRED|REQUIRES_NEW|NESTED)`).MatchString(c.text) && regexp.MustCompile(`catch\s*\([^)]*Exception`).MatchString(c.text) {
			c.add(JavaSpringSignal, "java-tx-propagation-mismatch", "transaction", c.first(regexp.MustCompile(`@Transactional`), 0, len(c.lines)), "nested transaction propagation and caught failure paths are inconsistent")
		}
		if regexp.MustCompile(`@Transactional`).MatchString(c.text) && regexp.MustCompile(`catch\s*\([^)]*Exception`).MatchString(c.text) && !regexp.MustCompile(`rollbackFor|setRollbackOnly|throw\s+new`).MatchString(c.text) {
			c.add(JavaSpringSignal, "java-tx-rollback-mismatch", "transaction", c.first(regexp.MustCompile(`catch\s*\(`), 0, len(c.lines)), "transaction catches an exception without rollback evidence")
		}
		if regexp.MustCompile(`catch\s*\([^)]*\)\s*\{\s*\}`).MatchString(c.text) || regexp.MustCompile(`new\s+\w+Exception\s*\(\s*e\.getMessage\s*\(\)\s*\)`).MatchString(c.text) {
			c.add(JavaExceptionSignal, "java-error-empty-catch-cause-dropped", "catch", c.first(regexp.MustCompile(`catch\s*\(`), 0, len(c.lines)), "catch block is empty or drops the original cause")
		}
		if strings.Count(c.text, "class ") > 1 && strings.Contains(c.text, "@Autowired") {
			c.add(JavaSpringSignal, "java-di-constructor-cycle", "dependency-injection", c.first(regexp.MustCompile(`@Autowired`), 0, len(c.lines)), "multiple Spring classes in one source unit have constructor injection edges")
		}
	},
}

func emitPhase3CommonFallbackContracts(c phase3FallbackContext) {
	if regexp.MustCompile(`(?i)\b(?:consume|handle|process|receive)\b`).MatchString(c.text) &&
		regexp.MustCompile(`(?i)\b(?:publish|send|produce|outbox)\b`).MatchString(c.text) &&
		!regexp.MustCompile(`(?i)idempot(?:ency|ent)|dedup|unique.*key`).MatchString(c.text) {
		c.add(DistributedSignal, "distributed-consumer-idempotency-scope-gap", "distributed",
			c.first(regexp.MustCompile(`(?i)\b(?:publish|send|produce|outbox)\b`), 0, len(c.lines)),
			"consumer side effect has no visible idempotency or deduplication scope")
	}
	if len(regexp.MustCompile(`(?i)\b(?:publish|send|charge|save|insert|update)\b`).FindAllStringIndex(c.text, -1)) >= 2 &&
		!regexp.MustCompile(`(?i)compensat|saga|rollback|transaction|retry`).MatchString(c.text) {
		c.add(DistributedSignal, "distributed-compensation-partial-failure-gap", "distributed", 1,
			"multiple side effects have no compensation or partial-failure path")
	}
	if regexp.MustCompile(`(?i)\b(?:os\.(?:WriteFile|Create)|Files\.write|writeFileSync|fs\.writeFile)`).MatchString(c.text) &&
		!regexp.MustCompile(`(?i)fsync|sync\s*\(|atomic.?rename|rename\s*\(|journal`).MatchString(c.text) {
		c.add(PersistenceSignal, "persistence-local-crash-consistency-gap", "persistence",
			c.first(regexp.MustCompile(`(?i)\b(?:os\.(?:WriteFile|Create)|Files\.write|writeFileSync|fs\.writeFile)`), 0, len(c.lines)),
			"local write has no fsync, journal, or atomic rename boundary")
	}
	if regexp.MustCompile(`(?i)currentTerm|votedFor|commitIndex|lastLogIndex|raft`).MatchString(c.text) {
		if regexp.MustCompile(`(?i)commitIndex\s*[><]\s*lastLogIndex`).MatchString(c.text) ||
			!regexp.MustCompile(`(?i)fsync|persist|stable storage|write.*term|term.*log`).MatchString(c.text) {
			c.add("arch_consensus_invariant_gap", "architecture-consensus-raft-cap-invariant", "consensus",
				c.first(regexp.MustCompile(`(?i)currentTerm|votedFor|commitIndex|lastLogIndex|raft`), 0, len(c.lines)),
				"Raft/CAP source lacks explicit term/log durability or commit-index bound evidence")
		}
	}
}

// analyzePhase3ContractsFallback is retained only for an unavailable native
// bridge. Its output is explicitly marked as fallback by analyzePhase3Contracts.
func analyzePhase3ContractsFallback(relPath, language string, src []byte) []protocol.HighLevelSignal {
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	low := strings.ToLower(text)
	var out []protocol.HighLevelSignal
	add := func(id, cap, sym string, line int, detail string) {
		if line < 1 {
			line = 1
		}
		out = append(out, protocol.HighLevelSignal{
			SignalID: id, Domain: protocol.DomainArchitecture, AdapterKind: language, File: relPath,
			SectionOrSymbol: sym, LineStart: line, LineEnd: line, Severity: "advisory",
			Confidence: "medium", Snippet: strings.TrimSpace(lines[line-1]), Capability: cap,
			Detail: detail, SuggestedAction: "Review the contract boundary and make the invariant explicit.",
		})
	}
	first := func(re *regexp.Regexp, start, end int) int {
		start = max(0, start)
		end = min(len(lines), end)
		for i := start; i < end; i++ {
			if re.MatchString(lines[i]) {
				return i + 1
			}
		}
		return 0
	}
	has := func(s string) bool { return strings.Contains(low, strings.ToLower(s)) }
	ctx := phase3FallbackContext{text: text, lines: lines, add: add, first: first, has: has}
	if analyzer := phase3FallbackAnalyzers[language]; analyzer != nil {
		analyzer(ctx)
	}
	emitPhase3CommonFallbackContracts(ctx)
	return out
}
