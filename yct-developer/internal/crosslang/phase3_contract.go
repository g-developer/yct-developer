package crosslang

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

const (
	phase3PythonAsyncSignal    = "python_asyncio_loop_blocking_or_race"
	phase3PythonResourceSignal = "python_fastapi_lifespan_and_pool"
	phase3PythonBoundarySignal = "python_boundary_typing_and_layout"
	phase3TypeScriptBoundary   = "ts_nextjs_server_client_boundary"
	phase3TypeScriptEffect     = "ts_react_effect_cleanup_and_xss_guard"
	phase3TypeScriptUnknown    = "ts_unknown_boundary_assertion"
	phase3JavaLayeredSignal    = "java_layered_controller_dao_bypass"
	phase3JavaSpringSignal     = "java_spring_di_cycle_or_tx_proxy"
	phase3JavaExceptionSignal  = "java_exception_hierarchy_swallow"
	phase3DistributedSignal    = "arch_non_atomic_outbox_publish"
	phase3PersistenceSignal    = "linux_resource_close_missing"
)

//go:embed phase3_python_bridge.py
var phase3PythonBridge []byte

//go:embed phase3_ts_bridge.js
var phase3TypeScriptBridge []byte

//go:embed phase3_java_bridge.java
var phase3JavaBridge []byte

type phase3BridgeFact struct {
	File    string `json:"file,omitempty"`
	Methods int    `json:"methods,omitempty"`
	Kind    string `json:"kind"`
	Symbol  string `json:"symbol,omitempty"`
	Line    int    `json:"line,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

type phase3BridgeOutput struct {
	ArchitectureError string             `json:"architecture_error,omitempty"`
	Runtime           string             `json:"runtime"`
	Facts             []phase3BridgeFact `json:"facts"`
}

const (
	phase3BridgeTimeout     = 10 * time.Second
	phase3BridgeOutputLimit = 1 << 20
)

type phase3BridgeBuffer struct {
	bytes.Buffer
	limit    int
	exceeded bool
}

func (b *phase3BridgeBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.limit {
		b.exceeded = true
		return 0, fmt.Errorf("bridge output exceeds %d bytes", b.limit)
	}
	return b.Buffer.Write(p)
}

func formatBridgeRunError(ctx context.Context, name string, err error, stdout, stderr *phase3BridgeBuffer) error {
	if stdout.exceeded || stderr.exceeded {
		return fmt.Errorf("native bridge output exceeds %d bytes", phase3BridgeOutputLimit)
	}
	if ctx.Err() != nil {
		return fmt.Errorf("native bridge command %s: %w", name, ctx.Err())
	}
	if detail := strings.TrimSpace(stderr.String()); detail != "" {
		return fmt.Errorf("native bridge command %s failed: %w: %s", name, err, detail)
	}
	return fmt.Errorf("native bridge command %s failed: %w", name, err)
}

func wrapBridgeArchitectureError(stdoutBytes []byte, stderrText string) ([]byte, error) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(stdoutBytes, &envelope); err != nil || envelope == nil {
		return nil, fmt.Errorf("native architecture coverage incomplete: %s", strings.TrimSpace(stderrText))
	}
	detail, mErr := json.Marshal(strings.TrimSpace(stderrText))
	if mErr != nil {
		return nil, fmt.Errorf("native architecture coverage incomplete: %w", mErr)
	}
	envelope["architecture_error"] = detail
	return json.Marshal(envelope)
}

func runPhase3BridgeCommand(ctx context.Context, name string, args []string, stdin []byte) ([]byte, error) {
	if ctx == nil {
		return nil, fmt.Errorf("missing context.Context for native bridge command %s", name)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	cmd.WaitDelay = time.Second
	var stdout, stderr phase3BridgeBuffer
	stdout.limit = phase3BridgeOutputLimit
	stderr.limit = phase3BridgeOutputLimit
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, formatBridgeRunError(ctx, name, err, &stdout, &stderr)
	}
	if stdout.exceeded || stderr.exceeded {
		return nil, fmt.Errorf("native bridge output exceeds %d bytes", phase3BridgeOutputLimit)
	}
	// 原生架构 callback 失败时，bridge 保留其它事实并以 stderr 报错。
	// 将该真实错误放入内部 envelope，避免退出 0 被误判为架构覆盖完整。
	if strings.Contains(stderr.String(), "architecture AST unavailable:") {
		return wrapBridgeArchitectureError(stdout.Bytes(), stderr.String())
	}
	return stdout.Bytes(), nil
}

// analyzePhase3Contracts consumes facts from a language-native bridge. The
// regex detector above is deliberately a conservative, explicit fallback only.
func analyzePhase3Contracts(relPath, language string, src []byte) []HighLevelSignal {
	return analyzePhase3ContractsWithArchitecture(relPath, language, src, nil)
}

func emitPhase3UnavailableFallback(relPath, language string, src []byte, err error, architecture func(HighLevelSignal)) []HighLevelSignal {
	if architecture != nil {
		reason := "native bridge returned no runtime identity"
		if err != nil {
			reason = err.Error()
		}
		architecture(HighLevelSignal{
			SignalID: highOrderCoverageGap, File: relPath, AdapterKind: language,
			LineStart: 1, Detail: reason, SuggestedAction: "Restore the native bridge and repeat the same scoped analysis.",
		})
	}
	out := analyzePhase3ContractsFallback(relPath, language, src)
	for i := range out {
		out[i].Confidence = "fallback"
		out[i].Detail = "native AST bridge unavailable; conservative fallback: " + out[i].Detail
	}
	return out
}

func emitPhase3ArchCallback(relPath, language string, src []byte, bridge phase3BridgeOutput, architecture func(HighLevelSignal)) {
	if architecture == nil {
		return
	}
	if bridge.ArchitectureError != "" {
		architecture(HighLevelSignal{
			SignalID: highOrderCoverageGap, File: relPath, AdapterKind: language,
			LineStart: 1, Detail: bridge.ArchitectureError,
			SuggestedAction: "Restore complete native architecture analysis and repeat the same scoped observation.",
		})
	}
	for _, hint := range phase3ArchitectureFacts(relPath, language, src, bridge, func(reason string) {
		architecture(HighLevelSignal{
			SignalID: highOrderCoverageGap, File: relPath, AdapterKind: language,
			LineStart: 1, Detail: reason, SuggestedAction: "Repair native architecture fact provenance before accepting this observation.",
		})
	}) {
		architecture(hint)
	}
}

func analyzePhase3ContractsWithArchitecture(relPath, language string, src []byte, architecture func(HighLevelSignal), contexts ...context.Context) []HighLevelSignal {
	path := ""
	if architecture != nil {
		path = relPath
	}
	var parentCtx context.Context
	if len(contexts) > 0 {
		parentCtx = contexts[0]
	}
	bridge, err := runPhase3NativeBridgeWithArchitecture(parentCtx, language, src, path)
	if err != nil || bridge.Runtime == "" {
		return emitPhase3UnavailableFallback(relPath, language, src, err, architecture)
	}
	emitPhase3ArchCallback(relPath, language, src, bridge, architecture)
	legacy := bridge
	legacy.Facts = nil
	for _, fact := range bridge.Facts {
		if _, architectureFact := phase3ArchitectureFactIDs[fact.Kind]; !architectureFact {
			legacy.Facts = append(legacy.Facts, fact)
		}
	}
	return phase3FactsToSignals(relPath, language, src, legacy)
}

func runPhase3NativeBridge(ctx context.Context, language string, src []byte) (phase3BridgeOutput, error) {
	return runPhase3NativeBridgeWithArchitecture(ctx, language, src, "")
}

func decodePhase3BridgeOutput(raw []byte, err error) (phase3BridgeOutput, error) {
	if err != nil {
		return phase3BridgeOutput{}, err
	}
	var out phase3BridgeOutput
	if err := json.Unmarshal(raw, &out); err != nil {
		return phase3BridgeOutput{}, fmt.Errorf("native bridge returned invalid JSON: %w", err)
	}
	return out, nil
}

var phase3NativeBridgeRunners = map[string]func(ctx context.Context, src []byte, relPath string) (phase3BridgeOutput, error){
	"python": func(ctx context.Context, src []byte, relPath string) (phase3BridgeOutput, error) {
		interpreter := ""
		if _, lookErr := exec.LookPath("python3.11"); lookErr == nil {
			interpreter = "python3.11"
		} else if _, lookErr = exec.LookPath("python3"); lookErr == nil {
			interpreter = "python3"
		}
		if interpreter == "" {
			return phase3BridgeOutput{}, fmt.Errorf("python native bridge unavailable: python3.11 and python3 not found")
		}
		args := []string{"-I", "-c", string(phase3PythonBridge)}
		if relPath != "" {
			args = append(args, relPath)
		}
		return decodePhase3BridgeOutput(runPhase3BridgeCommand(ctx, interpreter, args, src))
	},
	"typescript": func(ctx context.Context, src []byte, relPath string) (phase3BridgeOutput, error) {
		node := phase3NodeV22(ctx)
		if node == "" {
			return phase3BridgeOutput{}, fmt.Errorf("typescript native bridge unavailable: Node v22 not found")
		}
		args := []string{"--input-type=commonjs", "-e", string(phase3TypeScriptBridge)}
		if relPath != "" {
			args = append([]string{"--expose-internals"}, args...)
			args = append(args, "--", relPath)
		}
		return decodePhase3BridgeOutput(runPhase3BridgeCommand(ctx, node, args, src))
	},
	"java": func(ctx context.Context, src []byte, relPath string) (phase3BridgeOutput, error) {
		return decodePhase3BridgeOutput(runJavaPhase3BridgeWithArchitecture(ctx, src, relPath))
	},
	"go": func(_ context.Context, src []byte, _ string) (phase3BridgeOutput, error) {
		return runGoPhase3Bridge(src)
	},
}

func runPhase3NativeBridgeWithArchitecture(parent context.Context, language string, src []byte, relPath string) (phase3BridgeOutput, error) {
	ctx := parent
	if ctx != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, phase3BridgeTimeout)
		defer cancel()
	}
	runner := phase3NativeBridgeRunners[language]
	if runner == nil {
		return phase3BridgeOutput{}, fmt.Errorf("native bridge unsupported for %s", language)
	}
	return runner(ctx, src, relPath)
}

func phase3NodeV22(ctx context.Context) string {
	return ResolveNode(ctx).Path
}

func runJavaPhase3Bridge(ctx context.Context, src []byte) ([]byte, error) {
	return runJavaPhase3BridgeWithArchitecture(ctx, src, "")
}

func runJavaPhase3BridgeWithArchitecture(ctx context.Context, src []byte, relPath string) ([]byte, error) {
	runtime := ResolveJDK(ctx)
	if runtime.Path == "" {
		return nil, fmt.Errorf("java native bridge unavailable: %s", runtime.Detail)
	}
	java, javac := runtime.Path, runtime.Compiler
	tmp, err := os.MkdirTemp("", "yct-phase3-java-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	javaFile := filepath.Join(tmp, "Phase3AstBridge.java")
	if err := os.WriteFile(javaFile, phase3JavaBridge, 0o600); err != nil {
		return nil, err
	}
	if _, err := runPhase3BridgeCommand(ctx, javac, []string{"-d", tmp, javaFile}, nil); err != nil {
		return nil, fmt.Errorf("javac native bridge failed: %w", err)
	}
	args := []string{"-cp", tmp, "Phase3AstBridge"}
	if relPath != "" {
		args = append(args, relPath)
	}
	output, err := runPhase3BridgeCommand(ctx, java, args, src)
	if err != nil {
		return nil, fmt.Errorf("java native bridge failed: %w", err)
	}
	return output, nil
}

func phase3FactsToSignals(relPath, language string, src []byte, bridge phase3BridgeOutput) []HighLevelSignal {
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	out := make([]HighLevelSignal, 0, len(bridge.Facts))
	detailPrefix := "native " + language + " AST bridge (" + bridge.Runtime + "): "
	for _, fact := range bridge.Facts {
		capability, signalID := phase3FactMapping(fact.Kind)
		if capability == "" {
			continue
		}
		line := fact.Line
		if line < 1 {
			line = 1
		}
		snippet := ""
		if line <= len(lines) {
			snippet = strings.TrimSpace(lines[line-1])
		}
		out = append(out, HighLevelSignal{
			SignalID: signalID, Domain: DomainArchitecture, AdapterKind: language,
			File: relPath, SectionOrSymbol: fact.Symbol, LineStart: line, LineEnd: line,
			Severity: "advisory", Confidence: "high", Snippet: snippet, Capability: capability,
			Detail:          detailPrefix + fact.Detail,
			SuggestedAction: "Review the contract boundary and make the invariant explicit.",
		})
	}
	return out
}

var phase3ArchitectureFactIDs = map[string]string{
	"architecture-factory-registry-gap":   SigArchFactoryRegistryGap,
	"architecture-state-magic":            SigArchStateMagicInAdapter,
	"architecture-transition-asymmetry":   SigArchStateTransitionAsymmetry,
	"architecture-native-cross-layer":     SigArchNativeCrossLayer,
	"architecture-native-interface-bloat": SigArchNativeInterfaceBloat,
}

// 架构提示只投影到审计回调，不经过 canonical 事实映射。
func phase3ArchitectureFacts(relPath, language string, src []byte, bridge phase3BridgeOutput, gaps ...func(string)) []HighLevelSignal {
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	var out []HighLevelSignal
	detailPrefix := "native " + language + " AST bridge (" + bridge.Runtime + "): "
	maxIface := policy.DefaultStructuralThresholds().MaxInterfaceMethods
	for _, fact := range bridge.Facts {
		id, ok := phase3ArchitectureFactIDs[fact.Kind]
		if !ok {
			continue
		}
		if fact.File != relPath || fact.Line < 1 || fact.Line > len(lines) || fact.Detail == "" {
			if len(gaps) > 0 && gaps[0] != nil {
				gaps[0]("native " + language + " architecture fact " + fact.Kind + " has invalid source provenance (file=" + strconv.Quote(fact.File) + " line=" + strconv.Itoa(fact.Line) + ")")
			}
			continue
		}
		if id == SigArchNativeInterfaceBloat && fact.Methods <= maxIface {
			continue
		}
		out = append(out, HighLevelSignal{
			SignalID: id, Domain: DomainArchitecture, AdapterKind: language,
			File: relPath, SectionOrSymbol: fact.Symbol, LineStart: fact.Line, LineEnd: fact.Line,
			Severity: "audit_required", Confidence: "high", Snippet: strings.TrimSpace(lines[fact.Line-1]),
			Detail:          detailPrefix + fact.Detail,
			SuggestedAction: "Review the shared dispatch, state, or dependency boundary at this source anchor.",
		})
	}
	return out
}

func phase3FactMapping(kind string) (string, string) {
	pair, ok := map[string][2]string{
		"python-event-loop-blocking-call":              {"python-event-loop-blocking-call", phase3PythonAsyncSignal},
		"python-event-loop-unawaited-coroutine":        {"python-event-loop-unawaited-coroutine", phase3PythonAsyncSignal},
		"python-event-loop-cancel-swallowed":           {"python-event-loop-cancel-swallowed", phase3PythonAsyncSignal},
		"python-shared-state-cross-await-race":         {"python-shared-state-cross-await-race", phase3PythonAsyncSignal},
		"python-module-runtime-import-cycle":           {"python-module-runtime-import-cycle", phase3PythonBoundarySignal},
		"python-resource-unowned-global":               {"python-resource-unowned-global", phase3PythonResourceSignal},
		"python-resource-per-request-pool":             {"python-resource-per-request-pool", phase3PythonResourceSignal},
		"python-resource-fork-unsafe-pool":             {"python-resource-fork-unsafe-pool", phase3PythonResourceSignal},
		"python-resource-cross-loop-reuse":             {"python-resource-cross-loop-reuse", phase3PythonResourceSignal},
		"python-boundary-unvalidated-cast-any":         {"python-boundary-unvalidated-cast-any", phase3PythonBoundarySignal},
		"typescript-boundary-client-imports-server":    {"typescript-boundary-client-imports-server", phase3TypeScriptBoundary},
		"typescript-boundary-server-value-to-client":   {"typescript-boundary-server-value-to-client", phase3TypeScriptBoundary},
		"typescript-resource-missing-cleanup":          {"typescript-resource-missing-cleanup", phase3TypeScriptEffect},
		"typescript-async-stale-commit":                {"typescript-async-stale-commit", phase3TypeScriptEffect},
		"typescript-async-lost-cancellation":           {"typescript-async-lost-cancellation", phase3TypeScriptEffect},
		"typescript-security-raw-html-xss":             {"typescript-security-raw-html-xss", phase3TypeScriptEffect},
		"typescript-boundary-unchecked-as-cast":        {"typescript-boundary-unchecked-as-cast", phase3TypeScriptUnknown},
		"typescript-module-runtime-init-cycle":         {"typescript-module-runtime-init-cycle", phase3TypeScriptUnknown},
		"java-layer-direct-storage-access":             {"java-layer-direct-storage-access", phase3JavaLayeredSignal},
		"java-tx-self-invocation":                      {"java-tx-self-invocation", phase3JavaSpringSignal},
		"java-di-ambiguous-binding":                    {"java-di-ambiguous-binding", phase3JavaSpringSignal},
		"java-tx-propagation-mismatch":                 {"java-tx-propagation-mismatch", phase3JavaSpringSignal},
		"java-tx-rollback-mismatch":                    {"java-tx-rollback-mismatch", phase3JavaSpringSignal},
		"java-error-empty-catch-cause-dropped":         {"java-error-empty-catch-cause-dropped", phase3JavaExceptionSignal},
		"java-di-constructor-cycle":                    {"java-di-constructor-cycle", phase3JavaSpringSignal},
		"distributed-consumer-idempotency-scope-gap":   {"distributed-consumer-idempotency-scope-gap", phase3DistributedSignal},
		"distributed-compensation-partial-failure-gap": {"distributed-compensation-partial-failure-gap", phase3DistributedSignal},
		"persistence-local-crash-consistency-gap":      {"persistence-local-crash-consistency-gap", phase3PersistenceSignal},
	}[kind]
	if !ok {
		return "", ""
	}
	return pair[0], pair[1]
}
