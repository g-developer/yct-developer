package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/fsm"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/hooks"
)

type hostStdinMode uint8

const (
	hostStdinNone hostStdinMode = iota
	hostStdinAlways
	hostStdinPrePush
)

type hostEventPolicy struct {
	timeout    time.Duration
	stdinMode  hostStdinMode
	failClosed bool
}

var hostEventPolicies = map[string]hostEventPolicy{
	fsm.HostAGY:    {timeout: hooks.AGYTimeoutSec * time.Second, stdinMode: hostStdinAlways},
	fsm.HostClaude: {timeout: hooks.ClaudeTimeoutSec * time.Second, stdinMode: hostStdinAlways},
	fsm.HostCodex:  {timeout: hooks.CodexTimeoutSec * time.Second, stdinMode: hostStdinAlways},
	fsm.HostGit:    {failClosed: true, stdinMode: hostStdinPrePush},
	fsm.HostCI:     {failClosed: true},
}

type eventCmdOpts struct {
	host             string
	rawEvent         string
	root             string
	stateDir         string
	sessionVersion   string
	snapshot         string
	topologyPath     string
	stopMode         string
	allowDeferred    bool
	maxStopCont      int
	telemetryAttempt string
	s3Timing         bool
	engOpts          fsm.EngineOptions
}

func applyExplicitStopFlags(fs *flag.FlagSet, stopMode string, allowDeferred bool, engOpts *fsm.EngineOptions) {
	stopModeExplicit := false
	allowDeferredExplicit := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "stop-mode":
			stopModeExplicit = true
		case "allow-deferred":
			allowDeferredExplicit = true
		}
	})
	engOpts.StopModeExplicit = stopModeExplicit
	if stopModeExplicit {
		engOpts.StopMode = stopMode
	}
	if allowDeferredExplicit {
		v := allowDeferred
		engOpts.AllowDeferredStopPass = &v
	}
}

func cmdEvent(ctx context.Context, args []string) int {
	start := time.Now()
	o, code, ok := parseEventCmdOpts(args)
	if !ok {
		return code
	}
	hostPolicy := hostEventPolicies[o.host]
	if hostPolicy.timeout > 0 {
		ctx = fsm.WithTelemetryDeadline(ctx, start.Add(hostPolicy.timeout))
	}
	rawStdin, code, ok := readEventStdin(hostPolicy, o.rawEvent)
	if !ok {
		return code
	}
	eng, err := fsm.NewEngine(o.engOpts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "event: init fsm: %v\n", err)
		return failOpenOrClosed(hostPolicy.failClosed)
	}
	ctx = enrichEventContext(ctx, o, start)
	res, err := eng.HandleRawEvent(ctx, o.host, o.rawEvent, rawStdin)
	if err != nil {
		return handleEventError(err, res.S3Diagnostic, o.s3Timing, o.sessionVersion, hostPolicy.failClosed)
	}
	return emitEventSuccess(res, o.s3Timing)
}

func parseEventCmdOpts(args []string) (eventCmdOpts, int, bool) {
	var o eventCmdOpts
	fs := flag.NewFlagSet("event", flag.ContinueOnError)
	fs.StringVar(&o.host, "host", "", "host adapter: agy|claude|codex|git|ci")
	fs.StringVar(&o.rawEvent, "event", "", "optional raw event hint (e.g. pre-commit, PostToolUse, Stop)")
	fs.StringVar(&o.root, "root", ".", "repository root")
	fs.StringVar(&o.stateDir, "state-dir", "", "optional override for SessionStateV2 state directory (default ~/.yct-dev)")
	sv := sessionVersionFlag(fs)
	fs.StringVar(&o.snapshot, "snapshot", "", "optional path to catalog/cards-v2.snapshot.json")
	fs.StringVar(&o.topologyPath, "topology-in", "", "read verified Go topology for a scoped edit or advisory Stop")
	fs.StringVar(&o.stopMode, "stop-mode", "advisory", "stop gate mode: advisory (DEC-07 default) | enforce (opt-in)")
	fs.BoolVar(&o.allowDeferred, "allow-deferred", false, "allow grounded DEFERRED obligations (with owner+reason+evidence) to pass Stop under enforce")
	fs.IntVar(&o.maxStopCont, "max-stop-continuations", 0, "optional per-turn Stop continuation ceiling (>0; defaults to env/policy or 3)")
	fs.StringVar(&o.telemetryAttempt, "telemetry-attempt", "", "optional independent host delivery ID for a prelabelled callback")
	fs.BoolVar(&o.s3Timing, "s3-timing", false, "emit local P3-V3 S3 timing as JSON on stderr")
	_ = fs.String("managed-by", "", "managed hook ownership marker")
	if code, ok := parseSubcommandFlags(fs, args); !ok {
		return o, code, false
	}
	selectedVersion, err := fsm.ParseSessionVersion(*sv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "event:", err)
		return o, 2, false
	}
	o.host = strings.ToLower(strings.TrimSpace(o.host))
	if o.host == "" {
		fmt.Fprintln(os.Stderr, "event requires --host <agy|claude|codex|git|ci>")
		return o, 2, false
	}
	o.sessionVersion = selectedVersion
	o.engOpts = fsm.EngineOptions{
		RepoRoot:             o.root,
		StateRoot:            o.stateDir,
		SessionVersion:       selectedVersion,
		TopologyPath:         o.topologyPath,
		SnapshotPath:         o.snapshot,
		MaxStopContinuations: o.maxStopCont,
	}
	applyExplicitStopFlags(fs, o.stopMode, o.allowDeferred, &o.engOpts)
	return o, 0, true
}

func readEventStdin(hostPolicy hostEventPolicy, rawEvent string) ([]byte, int, bool) {
	if hostPolicy.stdinMode != hostStdinAlways && !(hostPolicy.stdinMode == hostStdinPrePush && rawEvent == "pre-push") {
		return nil, 0, true
	}
	info, err := os.Stdin.Stat()
	if err != nil || (info.Mode()&os.ModeCharDevice) != 0 {
		return nil, 0, true
	}
	const maxBytes = 4 << 20
	data, rErr := io.ReadAll(io.LimitReader(os.Stdin, maxBytes+1))
	if rErr != nil {
		fmt.Fprintf(os.Stderr, "event: read stdin: %v\n", rErr)
		return nil, failOpenOrClosed(hostPolicy.failClosed), false
	}
	if len(data) > maxBytes {
		if hostPolicy.failClosed {
			fmt.Fprintln(os.Stderr, "event: pre-push input exceeds 4 MiB")
			return nil, 2, false
		}
		fmt.Fprintln(os.Stderr, "event: stdin payload exceeds 4 MiB; failing open")
		fmt.Println("{}")
		return nil, 0, false
	}
	return data, 0, true
}

func enrichEventContext(ctx context.Context, o eventCmdOpts, start time.Time) context.Context {
	if o.telemetryAttempt != "" {
		ctx = fsm.WithTelemetryAttempt(ctx, o.telemetryAttempt)
	}
	if o.sessionVersion == fsm.SessionV3 {
		ctx = fsm.WithS3CLIStart(ctx, start)
	}
	return ctx
}

func failOpenOrClosed(failClosed bool) int {
	if failClosed {
		return 2
	}
	fmt.Println("{}")
	return 0
}

func writeEventS3Diagnostic(d *fsm.S3Diagnostic, s3Timing bool) {
	if d != nil && (s3Timing || d.AnalysisState == "analysis_degraded") {
		if encErr := json.NewEncoder(os.Stderr).Encode(d); encErr != nil {
			fmt.Fprintf(os.Stderr, "event s3 diagnostic encode: %v\n", encErr)
		}
	}
}

func handleEventError(err error, diag *fsm.S3Diagnostic, s3Timing bool, selectedVersion string, failClosed bool) int {
	fmt.Fprintf(os.Stderr, "event: %v\n", err)
	writeEventS3Diagnostic(diag, s3Timing)
	// Host hooks MUST fail-open with valid `{}` on internal errors (except git/ci hard gate).
	if failClosed || selectedVersion == fsm.SessionV3 ||
		errors.Is(err, fsm.ErrSessionVersionMismatch) || errors.Is(err, fsm.ErrSessionState) {
		return 2
	}
	fmt.Println("{}")
	return 0
}

func emitEventSuccess(res fsm.ProcessResult, s3Timing bool) int {
	if res.TopologyNotice != "" {
		fmt.Fprintln(os.Stderr, "go topology:", res.TopologyNotice)
	}
	if len(res.StdoutJSON) > 0 {
		if _, wErr := os.Stdout.Write(res.StdoutJSON); wErr != nil {
			fmt.Fprintf(os.Stderr, "event stdout: %v\n", wErr)
		} else if res.StdoutJSON[len(res.StdoutJSON)-1] != '\n' {
			if _, nlErr := os.Stdout.Write([]byte("\n")); nlErr != nil {
				fmt.Fprintf(os.Stderr, "event stdout newline: %v\n", nlErr)
			}
		}
	}
	if res.ExitCode == 2 && strings.TrimSpace(res.HostOutput.Reason) != "" {
		fmt.Fprintln(os.Stderr, res.HostOutput.Reason)
	}
	writeEventS3Diagnostic(res.S3Diagnostic, s3Timing)
	return res.ExitCode
}

var telemetryHandlers = map[string]func(context.Context, []string) int{
	"rotate-key": cmdTelemetryRotateKey,
	"label":      cmdTelemetryLabel,
	"reconcile":  cmdTelemetryReconcile,
}

func cmdTelemetry(ctx context.Context, args []string) int {
	if len(args) != 0 {
		if fn, ok := telemetryHandlers[args[0]]; ok {
			return fn(ctx, args[1:])
		}
	}
	fmt.Fprintln(os.Stderr, "usage: yct-developer telemetry <rotate-key|label|reconcile>")
	return 2
}

func cmdTelemetryRotateKey(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("telemetry rotate-key", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "", "explicit local state directory")
	if code, ok := parseSubcommandFlags(fs, args); !ok {
		return code
	}
	if strings.TrimSpace(*stateDir) == "" || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "telemetry rotate-key requires an explicit --state-dir")
		return 2
	}
	epoch, err := fsm.NewTelemetryLogger(*stateDir).RotateKey(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "telemetry rotate-key:", err)
		return 1
	}
	if err := json.NewEncoder(os.Stdout).Encode(epoch); err != nil {
		return 1
	}
	return 0
}

type sessionCmdOpts struct {
	action         string
	host           string
	contextID      string
	root           string
	stateDir       string
	sessionVersion string
	showVersion    bool
	ttlHours       int
	asJSON         bool
}

func cmdSession(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: yct-developer session <status|clear|gc> [--host <h>] [--context <id>] [--root <dir>] [--state-dir <dir>] [--ttl-hours <24>] [--session-version <v2.1-expand|P3-V3>] [--show-version] [--json]")
		return 1
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	if action == "-h" || action == "--help" || action == "help" {
		fmt.Println("usage: yct-developer session <status|clear|gc> [--host <h>] [--context <id>] [--root <dir>] [--state-dir <dir>] [--ttl-hours <24>] [--session-version <v2.1-expand|P3-V3>] [--show-version] [--json]")
		return 0
	}
	o, code, ok := parseSessionCmdOpts(action, args[1:])
	if !ok {
		return code
	}
	store, err := fsm.NewVersionedSessionStore(o.stateDir, nil, o.sessionVersion)
	if err != nil {
		fmt.Fprintf(os.Stderr, "session store: %v\n", err)
		return 2
	}
	repoHash := fsm.RepoRootHash(o.root)
	switch o.action {
	case "status":
		return runSessionStatus(store, o, repoHash)
	case "clear":
		return runSessionClear(ctx, store, o, repoHash)
	case "gc":
		return runSessionGC(ctx, store, o)
	default:
		fmt.Fprintf(os.Stderr, "unknown session action %q (want status|clear|gc)\n", o.action)
		return 1
	}
}

func parseSessionCmdOpts(action string, args []string) (sessionCmdOpts, int, bool) {
	o := sessionCmdOpts{action: action}
	fs := flag.NewFlagSet("session", flag.ContinueOnError)
	fs.StringVar(&o.host, "host", "agy", "host name: agy|claude|codex|git|ci")
	fs.StringVar(&o.contextID, "context", "default", "context_id (or session_id for main thread)")
	fs.StringVar(&o.root, "root", ".", "repository root")
	fs.StringVar(&o.stateDir, "state-dir", "", "optional override for SessionStateV2 state directory")
	sv := sessionVersionFlag(fs)
	fs.BoolVar(&o.showVersion, "show-version", false, "include the version label in JSON output")
	fs.IntVar(&o.ttlHours, "ttl-hours", 24, "expiry TTL in hours for gc")
	fs.BoolVar(&o.asJSON, "json", false, "emit structured JSON output")
	if code, ok := parseSubcommandFlags(fs, args); !ok {
		return o, code, false
	}
	o.sessionVersion = *sv
	return o, 0, true
}

func runSessionStatus(store *fsm.SessionStore, o sessionCmdOpts, repoHash string) int {
	st, found, err := store.LoadReadOnly(o.host, o.contextID, repoHash)
	if errors.Is(err, fsm.ErrSessionVersionMismatch) {
		if o.asJSON {
			if encErr := encodeStdoutJSON(false, sessionVersionReport(fsm.SessionV3Isolated)); encErr != nil {
				return 1
			}
		} else {
			fmt.Println(fsm.ErrSessionVersionMismatch)
		}
		return 0
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "session status: %v\n", err)
		return 2
	}
	if o.asJSON {
		report := map[string]any{"found": found, "state": st}
		if o.showVersion || store.Version() == fsm.SessionV3 {
			report["version"] = store.Version()
		}
		if err := encodeStdoutJSON(true, report); err != nil {
			return 1
		}
		return 0
	}
	if !found {
		fmt.Printf("[session] %s not found (host=%s context=%s repo=%s)\n", store.Version(), o.host, o.contextID, repoHash[:12])
		return 0
	}
	fmt.Printf("[session] %s host=%s context=%s state=%s turn=%d open_required=%d window_tokens=%d/%d stop_mode=%s\n",
		store.Version(), st.Host, st.ContextID, st.CurrentState, st.TurnIndex, st.StopGuard.OpenRequiredCount,
		st.TokenBudget.WindowInjectedTokens, st.TokenBudget.WindowLimitTokens, st.StopGuard.StopMode)
	return 0
}

func runSessionClear(ctx context.Context, store *fsm.SessionStore, o sessionCmdOpts, repoHash string) int {
	if err := store.ClearContext(ctx, o.host, o.contextID, repoHash); err != nil {
		fmt.Fprintf(os.Stderr, "session clear: %v\n", err)
		return 2
	}
	if o.asJSON {
		if err := encodeStdoutJSON(false, map[string]any{"cleared": true, "host": o.host, "context": o.contextID}); err != nil {
			return 1
		}
		return 0
	}
	fmt.Printf("[session] cleared host=%s context=%s\n", o.host, o.contextID)
	return 0
}

func runSessionGC(ctx context.Context, store *fsm.SessionStore, o sessionCmdOpts) int {
	removed, err := store.GCExpiredContext(ctx, time.Duration(o.ttlHours)*time.Hour)
	if err != nil {
		fmt.Fprintf(os.Stderr, "session gc: %v\n", err)
		return 2
	}
	if o.asJSON {
		if err := encodeStdoutJSON(false, map[string]any{"removed": removed, "ttl_hours": o.ttlHours}); err != nil {
			return 1
		}
		return 0
	}
	fmt.Printf("[session] gc removed=%d ttl_hours=%d\n", removed, o.ttlHours)
	return 0
}
