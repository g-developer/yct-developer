package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/fsm"
)

type obligationsCmdOpts struct {
	root           string
	host           string
	session        string
	stateDir       string
	sessionVersion string
	openOnly       bool
	resolveFile    string
	resolveInline  string
	asJSON         bool
}

func cmdObligations(ctx context.Context, args []string) int {
	opts, code, ok := parseObligationsOpts(args)
	if !ok {
		return code
	}
	store, err := fsm.NewVersionedSessionStore(opts.stateDir, nil, opts.sessionVersion)
	if err != nil {
		fmt.Fprintf(os.Stderr, "obligations: %v\n", err)
		return 2
	}
	// Resolution mode: validate grounded disk evidence via crosslang.ValidateAnchorResolutions and persist to session state.
	if strings.TrimSpace(opts.resolveFile) != "" || strings.TrimSpace(opts.resolveInline) != "" {
		return runObligationsResolve(ctx, store, opts)
	}
	return runObligationsList(store, opts)
}

func parseObligationsOpts(args []string) (obligationsCmdOpts, int, bool) {
	var o obligationsCmdOpts
	fs := flag.NewFlagSet("obligations", flag.ContinueOnError)
	fs.StringVar(&o.root, "root", ".", "repository root")
	fs.StringVar(&o.host, "host", "", "host: claude, agy, or codex")
	fs.StringVar(&o.session, "session", "", "session context ID")
	fs.StringVar(&o.stateDir, "state-dir", "", "optional session state directory")
	sv := sessionVersionFlag(fs)
	fs.BoolVar(&o.openOnly, "open-only", false, "only list open obligations")
	fs.StringVar(&o.resolveFile, "resolve", "", "path to JSON file (or '-' for stdin) with SAFE/VIOLATED/DEFERRED anchor resolutions")
	fs.StringVar(&o.resolveInline, "resolve-json", "", "inline JSON array or object of SAFE/VIOLATED/DEFERRED anchor resolutions")
	fs.BoolVar(&o.asJSON, "json", false, "emit structured JSON")
	if code, ok := parseSubcommandFlags(fs, args); !ok {
		return o, code, false
	}
	o.sessionVersion = *sv
	o.host = strings.ToLower(strings.TrimSpace(o.host))
	if (o.host != "claude" && o.host != "agy" && o.host != "codex") || strings.TrimSpace(o.session) == "" || strings.TrimSpace(o.root) == "" {
		fmt.Fprintln(os.Stderr, "obligations: --host <claude|agy|codex> and --session <id> are required; --root must not be empty")
		return o, 2, false
	}
	if strings.TrimSpace(o.resolveFile) != "" && strings.TrimSpace(o.resolveInline) != "" {
		fmt.Fprintln(os.Stderr, "obligations: --resolve and --resolve-json are mutually exclusive")
		return o, 2, false
	}
	return o, 0, true
}

func runObligationsResolve(ctx context.Context, store *fsm.SessionStore, opts obligationsCmdOpts) int {
	resolutions, pErr := loadObligationResolutions(opts.resolveFile, opts.resolveInline)
	if pErr != nil {
		fmt.Fprintf(os.Stderr, "obligations --resolve: %v\n", pErr)
		return 2
	}
	res, rErr := fsm.ResolveTrackBObligations(ctx, store, opts.host, opts.session, opts.root, resolutions)
	if rErr != nil {
		fmt.Fprintf(os.Stderr, "obligations --resolve: %v\n", rErr)
		return 2
	}
	if opts.asJSON {
		if err := encodeStdoutJSON(true, res); err != nil {
			fmt.Fprintf(os.Stderr, "obligations: %v\n", err)
			return 2
		}
	} else {
		printObligationResolveSummary(res)
	}
	if !res.Found || !res.Passed {
		return 2
	}
	return 0
}

func printObligationResolveSummary(res fsm.TrackBResolveResult) {
	if !res.Found {
		fmt.Println("[Track B] session not found")
		return
	}
	if !res.Passed {
		fmt.Printf("[Track B] resolution REJECTED (errors=%d remaining_block=%d remaining_audit_required=%d)\n",
			len(res.Errors), res.RemainingBlock, res.RemainingAuditRequired)
		for _, e := range res.Errors {
			fmt.Printf("  - ERROR: %s\n", e)
		}
		return
	}
	fmt.Printf("[Track B] resolution APPLIED (applied=%d safe=%d violated=%d deferred=%d remaining_block=%d remaining_audit_required=%d remaining_open=%d)\n",
		res.Applied, res.SafeCount, res.ViolatedCount, res.DeferredCount,
		res.RemainingBlock, res.RemainingAuditRequired, res.RemainingOpenRequired)
	for _, row := range res.Obligations {
		fmt.Println(formatObligationRow(row))
	}
}

func runObligationsList(store *fsm.SessionStore, opts obligationsCmdOpts) int {
	// Read-only listing mode (NEVER creates state directory).
	st, found, err := store.LoadReadOnly(opts.host, opts.session, fsm.RepoRootHash(opts.root))
	if errors.Is(err, fsm.ErrSessionVersionMismatch) {
		if opts.asJSON {
			if encErr := json.NewEncoder(os.Stdout).Encode(sessionVersionReport(fsm.SessionV3Isolated)); encErr != nil {
				fmt.Fprintf(os.Stderr, "obligations: encode session report: %v\n", encErr)
			}
		} else {
			fmt.Println(fsm.ErrSessionVersionMismatch)
		}
		return 0
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "obligations: %v\n", err)
		return 2
	}
	rows := st.TrackBObligations(opts.openOnly)
	if opts.asJSON {
		return emitObligationsListJSON(store, found, rows)
	}
	if !found {
		fmt.Println("[Track B] session not found")
		return 0
	}
	fmt.Printf("[Track B] %s %d obligations\n", store.Version(), len(rows))
	for _, row := range rows {
		fmt.Println(formatObligationRow(row))
	}
	return 0
}

func emitObligationsListJSON(store *fsm.SessionStore, found bool, rows []fsm.TrackBObligationRow) int {
	var version string
	if store.Version() == fsm.SessionV3 {
		version = store.Version()
	}
	if err := json.NewEncoder(os.Stdout).Encode(struct {
		Found       bool                      `json:"found"`
		Obligations []fsm.TrackBObligationRow `json:"obligations"`
		Version     string                    `json:"version,omitempty"`
	}{found, rows, version}); err != nil {
		fmt.Fprintf(os.Stderr, "obligations: %v\n", err)
		return 2
	}
	return 0
}

func formatObligationRow(row fsm.TrackBObligationRow) string {
	meta := fmt.Sprintf("%s; %s", row.Severity, row.Status)
	if row.Verdict != "" {
		meta += "; verdict=" + row.Verdict
	}
	if row.PredicateID != "" {
		meta += "; predicate_id=" + row.PredicateID
	}
	if row.OwnerOrTicket != "" {
		meta += "; owner=" + row.OwnerOrTicket
	}
	if row.Evidence != "" {
		meta += "; evidence=" + row.Evidence
	}
	return fmt.Sprintf("%s %s @ %s [%s] %s", row.ObligationID, row.CardID, row.Anchor, meta, row.Summary)
}

func readObligationResolutionBytes(filePath, inline string) ([]byte, error) {
	const maxBytes = 4 << 20
	if strings.TrimSpace(inline) != "" {
		return []byte(inline), nil
	}
	if strings.TrimSpace(filePath) == "-" {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read stdin: %w", err)
		}
		if len(raw) > maxBytes {
			return nil, fmt.Errorf("stdin payload exceeds 4 MiB")
		}
		return raw, nil
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", filePath, err)
	}
	if len(raw) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds 4 MiB", filePath)
	}
	return raw, nil
}

func loadObligationResolutions(filePath, inline string) ([]crosslang.AnchorObligationResolution, error) {
	raw, err := readObligationResolutionBytes(filePath, inline)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty resolution payload")
	}
	if trimmed[0] == '{' {
		var single crosslang.AnchorObligationResolution
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&single); err != nil {
			return nil, fmt.Errorf("decode resolution object: %w", err)
		}
		return []crosslang.AnchorObligationResolution{single}, nil
	}
	var list []crosslang.AnchorObligationResolution
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&list); err != nil {
		return nil, fmt.Errorf("decode resolutions array: %w", err)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("resolutions array is empty")
	}
	return list, nil
}
