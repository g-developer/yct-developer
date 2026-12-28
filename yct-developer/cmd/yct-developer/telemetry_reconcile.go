package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/fsm"
)

func cmdTelemetryLabel(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("telemetry label", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "", "explicit local state directory")
	host := fs.String("host", "", "host adapter: agy|claude|codex")
	root := fs.String("root", "", "explicit repository root")
	if code, ok := parseSubcommandFlags(fs, args); !ok {
		return code
	}
	var opportunity struct {
		ContextID  string `json:"context_id"`
		ToolCallID string `json:"tool_call_id"`
		RawEvent   string `json:"raw_event"`
		DeliveryID string `json:"delivery_id"`
	}
	if fs.NArg() != 0 || strings.TrimSpace(*stateDir) == "" || strings.TrimSpace(*root) == "" || *host == "" ||
		!readTelemetryInput(&opportunity) {
		fmt.Fprintln(os.Stderr, "telemetry label requires --state-dir, --root, --host and a JSON opportunity on stdin (context_id, tool_call_id, raw_event, optional delivery_id)")
		return 2
	}
	label, err := fsm.NewTelemetryLogger(*stateDir).LabelOpportunity(ctx, *host, *root, opportunity.ContextID,
		opportunity.ToolCallID, opportunity.RawEvent, opportunity.DeliveryID)
	return writeTelemetryResult("label", label, err)
}

func cmdTelemetryReconcile(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("telemetry reconcile", flag.ContinueOnError)
	var paths []string
	fs.Func("events", "explicit JSONL file, repeat in oldest-first rotation order", func(path string) error {
		paths = append(paths, path)
		return nil
	})
	if code, ok := parseSubcommandFlags(fs, args); !ok {
		return code
	}
	var input fsm.TelemetryReconcileInput
	if fs.NArg() != 0 || !readTelemetryInput(&input) {
		fmt.Fprintln(os.Stderr, "telemetry reconcile requires a JSON window on stdin (host, scope, key_gen, window_start, window_end, opportunities, results)")
		return 2
	}
	report, err := fsm.ReconcileTelemetry(ctx, input, paths)
	return writeTelemetryResult("reconcile", report, err)
}

func readTelemetryInput(dest any) bool {
	const maxBytes = 4 << 20
	input, err := io.ReadAll(io.LimitReader(os.Stdin, maxBytes+1))
	if err != nil || len(input) > maxBytes {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.DisallowUnknownFields()
	return decoder.Decode(dest) == nil && decoder.Decode(new(json.RawMessage)) == io.EOF
}

func writeTelemetryResult(command string, value any, err error) int {
	if err == nil {
		err = json.NewEncoder(os.Stdout).Encode(value)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "telemetry "+command+":", err)
		return 1
	}
	return 0
}
