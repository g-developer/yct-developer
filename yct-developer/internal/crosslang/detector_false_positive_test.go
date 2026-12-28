package crosslang

import "testing"

func TestGoDetectorsSuppressRealSafePatterns(t *testing.T) {
	// 1. defer func() { _ = f.Close() }(), defer helper(f), and strings.Contains(..., "os.Open(").
	srcFD := []byte(`package sample
import (
	"os"
	"strings"
)

func safeDeferClosure(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return nil
}

func safeHelperDefer(path string) error {
	closeInput := func(in *os.File) { _ = in.Close() }
	tty, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer closeInput(tty)
	return nil
}

func analyzerPatternCheck(callText string) bool {
	return strings.Contains(callText, "os.Open(")
}
`)
	for _, sig := range AnalyzeGoFile("safe_fd.go", srcFD) {
		if sig.SignalID == SigLinuxFDOrResourceLeak {
			t.Fatalf("unexpected FD leak false positive: %+v", sig)
		}
	}

	// 2. Caller-owned tx parameter / struct tx field and non-SQL diagnostic text.
	srcSQL := []byte(`package sample
import "context"

type Tx interface{ Exec(context.Context, string, ...any) (any, error) }
type state struct{ tx Tx }

func helperInTx(ctx context.Context, tx Tx) error {
	_, _ = tx.Exec(ctx, "INSERT INTO a VALUES(1)")
	_, _ = tx.Exec(ctx, "UPDATE b SET x=2")
	return nil
}

func (st state) execViaField(ctx context.Context) {
	_, _ = st.tx.Exec(ctx, "INSERT INTO a VALUES(1)")
	_, _ = st.tx.Exec(ctx, "UPDATE b SET x=2")
}

func diagnosticProse() string {
	return "ON CONFLICT DO UPDATE SET has no field-preserving COALESCE or monotonic version guard"
}
`)
	for _, sig := range AnalyzeGoFile("safe_sql.go", srcSQL) {
		if sig.SignalID == SigPipeDirtyWriteIsolation || sig.SignalID == SigPipeIdempotencyKeyOverwrite {
			t.Fatalf("unexpected DB/SQL false positive: %+v", sig)
		}
	}
}

func TestTSModuleTeardownClearIntervalSuppressed(t *testing.T) {
	srcJS := []byte(`const pollTimer = setInterval(async () => {
  await refresh();
}, 15000);

window.addEventListener('beforeunload', () => {
  clearInterval(pollTimer);
});
`)
	for _, sig := range AnalyzeTypeScriptFile("workbench.js", srcJS) {
		if sig.SignalID == SigConcTaskLeakOrNoCancel {
			t.Fatalf("unexpected setInterval leak false positive: %+v", sig)
		}
	}
}

func TestPythonDetectorsSuppressSafePatternsAndKeepTruePositives(t *testing.T) {
	safePy := []byte(`import os
import subprocess

def safe_os_open(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        with os.fdopen(fd, "rb") as f:
            return f.read(1024)
    finally:
        pass

def safe_multiline_subproc(cmd, cwd, env, timeout=30):
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )

def warned_except(path, warnings):
    try:
        return path.read_text(encoding="utf-8")[:100]
    except UnicodeDecodeError:
        warnings.append("bad utf8")
        return ""
`)
	for _, sig := range AnalyzePythonFile("safe_patterns.py", safePy, t.Context()) {
		switch sig.SignalID {
		case SigLinuxFDOrResourceLeak, SigLinuxUnboundedPipeProcess, SigPipeSilentNullFallback:
			t.Fatalf("unexpected Python false positive: %+v", sig)
		}
	}

	unsafePy := []byte(`import subprocess

def leaky_open(path):
    f = open(path, "r")
    return f.readline()

def unguarded_run(cmd):
    return subprocess.run(cmd, capture_output=True)

def silent_drop(fn):
    try:
        return fn()
    except Exception:
        return None
`)
	got := make(map[string]bool)
	for _, sig := range AnalyzePythonFile("unsafe_patterns.py", unsafePy, t.Context()) {
		got[sig.SignalID] = true
	}
	for _, want := range []string{SigLinuxFDOrResourceLeak, SigLinuxUnboundedPipeProcess, SigPipeSilentNullFallback} {
		if !got[want] {
			t.Fatalf("expected Python true positive %s, got %+v", want, got)
		}
	}

	// Deferred function-local imports must not trigger module-load circular import cycles.
	deferredCycle := AnalyzeWorkspacePackageGraph("/repo", []WorkspaceSourceFile{
		{RelPath: "scripts/a.py", LangKind: "python", Content: []byte("from b import helper\n")},
		{RelPath: "scripts/b.py", LangKind: "python", Content: []byte("def fn():\n    from a import x\n    return x\n")},
	})
	for _, sig := range deferredCycle {
		if sig.SignalID == SigArchCrossLayerCoupling {
			t.Fatalf("unexpected deferred Python import cycle false positive: %+v", sig)
		}
	}
}
