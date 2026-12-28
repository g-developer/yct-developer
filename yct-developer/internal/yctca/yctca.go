package yctca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// CmdRunner abstracts subprocess execution for unit testing and timeouts.
type CmdRunner interface {
	Run(ctx context.Context, dir, name string, args ...string) (stdout []byte, stderr []byte, err error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, dir, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return outBuf.Bytes(), errBuf.Bytes(), err
}

// Client wraps installed yct-ca and codegraph CLIs plus Serena routing hints.
type Client struct {
	Runner        CmdRunner
	YctCABin      string
	CodeGraphBin  string
	DefaultTimout time.Duration
}

// NewClient constructs a Client using PATH-resolved yct-ca and codegraph binaries.
func NewClient() *Client {
	yctBin, err := exec.LookPath("yct-ca")
	if err != nil {
		yctBin = "yct-ca"
		if home, e := os.UserHomeDir(); e == nil {
			canonical := filepath.Join(home, ".skills", "yct-ca", "scripts", "yct-ca")
			if p, e := exec.LookPath(canonical); e == nil {
				yctBin = p
			}
		}
	}
	cgBin, err := exec.LookPath("codegraph")
	if err != nil {
		cgBin = "codegraph"
	}
	return &Client{
		Runner:        execRunner{},
		YctCABin:      yctBin,
		CodeGraphBin:  cgBin,
		DefaultTimout: 8 * time.Second,
	}
}

// CoverageSummary captures index freshness from `yct-ca coverage --summary --json`.
type CoverageSummary struct {
	ToolBoundaryGaps  int              `json:"tool_boundary_gaps"`
	ActionableGaps    int              `json:"actionable_gaps"`
	ErrorCount        int              `json:"error_count"`
	GapSamples        []map[string]any `json:"gap_samples,omitempty"`
	UnverifiedSamples []map[string]any `json:"unverified_samples,omitempty"`
	DiagnosticExit    bool             `json:"diagnostic_exit,omitempty"`
	Root              string           `json:"root"`
	Files             int              `json:"files"`
	CodeGraphIndexed  int              `json:"codegraph_indexed"`
	SerenaIndexed     int              `json:"serena_indexed"`
	Stale             int              `json:"stale"`
	Gaps              int              `json:"gaps"`
	Unverified        int              `json:"unverified,omitempty"`
	PolicyState       string           `json:"policy_state"`
	CodeGraphReady    bool             `json:"codegraph_ready"`
	StructuralRoute   string           `json:"structural_route"`
	Warning           string           `json:"warning,omitempty"`
	Errors            []string         `json:"errors,omitempty"`
}

type coverageRaw struct {
	Gaps       []map[string]any `json:"gaps"`
	Unverified []map[string]any `json:"unverified"`
	Root       string           `json:"root"`
	Errors     []string         `json:"errors"`
	Summary    struct {
		ToolBoundaryGaps int             `json:"tool_boundary_gaps"`
		ActionableGaps   int             `json:"actionable_gaps"`
		Files            int             `json:"files"`
		CodeGraphIndexed int             `json:"codegraph_indexed"`
		SerenaIndexed    int             `json:"serena_indexed"`
		Stale            int             `json:"stale"`
		Gaps             int             `json:"gaps"`
		Unverified       int             `json:"unverified"`
		Errors           json.RawMessage `json:"errors"`
		CodeGraphPolicy  struct {
			State string `json:"state"`
		} `json:"codegraph_policy"`
	} `json:"summary"`
}

// Coverage checks index freshness and computes whether structural routing is degraded.
func (c *Client) Coverage(ctx context.Context, root string) CoverageSummary {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	ctx, cancel := context.WithTimeout(ctx, c.DefaultTimout)
	defer cancel()

	out, errOut, runErr := c.Runner.Run(ctx, absRoot, c.YctCABin, "coverage", "--summary", "--json", "--root", absRoot)
	summary := CoverageSummary{Root: absRoot, StructuralRoute: "degraded(unavailable)"}
	if runErr != nil && len(bytes.TrimSpace(out)) == 0 {
		summary.Warning = strings.TrimSpace(fmt.Sprintf("yct-ca coverage failed: %v %s", runErr, string(errOut)))
		return summary
	}

	var parsed coverageRaw
	if err := json.Unmarshal(out, &parsed); err != nil {
		summary.Warning = fmt.Sprintf("decode yct-ca coverage json: %v", err)
		return summary
	}
	if !coverageRootsMatch(parsed.Root, absRoot) {
		summary.StructuralRoute = "degraded(error)"
		summary.Warning = fmt.Sprintf("coverage returned root %q, expected %q", parsed.Root, absRoot)
		return summary
	}
	populateCoverageFields(&summary, parsed)
	if err := decodeCoverageErrors(&summary, parsed); err != nil {
		summary.StructuralRoute = "degraded(error)"
		summary.Warning = fmt.Sprintf("decode coverage summary.errors: %v", err)
		return summary
	}
	finalizeCoverageRoute(&summary, errOut, runErr)
	return summary
}

func coverageRootsMatch(parsedRoot, absRoot string) bool {
	if parsedRoot == "" {
		return true
	}
	actualRoot, expectedRoot := filepath.Clean(parsedRoot), filepath.Clean(absRoot)
	if actual, err := filepath.EvalSymlinks(actualRoot); err == nil {
		if expected, err := filepath.EvalSymlinks(expectedRoot); err == nil {
			actualRoot, expectedRoot = actual, expected
		}
	}
	return actualRoot == expectedRoot
}

func populateCoverageFields(summary *CoverageSummary, parsed coverageRaw) {
	summary.Files = parsed.Summary.Files
	summary.CodeGraphIndexed = parsed.Summary.CodeGraphIndexed
	summary.SerenaIndexed = parsed.Summary.SerenaIndexed
	summary.Stale = parsed.Summary.Stale
	summary.Gaps = parsed.Summary.Gaps
	summary.Unverified = parsed.Summary.Unverified
	summary.PolicyState = parsed.Summary.CodeGraphPolicy.State
	summary.ToolBoundaryGaps = parsed.Summary.ToolBoundaryGaps
	summary.ActionableGaps = parsed.Summary.ActionableGaps
	summary.GapSamples = takeCoverageSamples(parsed.Gaps, 8)
	summary.UnverifiedSamples = takeCoverageSamples(parsed.Unverified, 8)
}

func takeCoverageSamples(rows []map[string]any, limit int) []map[string]any {
	if len(rows) == 0 {
		return nil
	}
	n := len(rows)
	if n > limit {
		n = limit
	}
	out := make([]map[string]any, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, coverageRow(rows[i]))
	}
	return out
}

func decodeCoverageErrors(summary *CoverageSummary, parsed coverageRaw) error {
	allErrors := append([]string(nil), parsed.Errors...)
	var errorRows []string
	if json.Unmarshal(parsed.Summary.Errors, &errorRows) == nil {
		allErrors = append(allErrors, errorRows...)
		summary.ErrorCount = len(errorRows)
	} else if len(parsed.Summary.Errors) > 0 {
		if err := json.Unmarshal(parsed.Summary.Errors, &summary.ErrorCount); err != nil {
			return err
		}
	}
	if len(allErrors) > summary.ErrorCount {
		summary.ErrorCount = len(allErrors)
	}
	summary.Errors = allErrors
	return nil
}

func finalizeCoverageRoute(summary *CoverageSummary, errOut []byte, runErr error) {
	var exit *exec.ExitError
	hasGaps := summary.Gaps > 0 || summary.Unverified > 0 || summary.ToolBoundaryGaps > 0 || summary.ActionableGaps > 0
	strictDiag := runErr != nil && errors.As(runErr, &exit) && exit.ExitCode() == 1 && summary.ErrorCount == 0 && hasGaps
	summary.DiagnosticExit = strictDiag
	if strictDiag {
		summary.Warning = "strict diagnostic exit 1: valid coverage JSON reports gaps or unverified files; no indexing performed"
	} else if runErr != nil {
		summary.Warning = strings.TrimSpace(fmt.Sprintf("yct-ca coverage exited with error: %v %s", runErr, string(errOut)))
	}
	applyCoverageRouteState(summary, runErr, strictDiag)
}

func applyCoverageRouteState(summary *CoverageSummary, runErr error, strictDiag bool) {
	if summary.ErrorCount > 0 {
		summary.StructuralRoute = "degraded(error)"
		if summary.Warning == "" {
			summary.Warning = strings.Join(summary.Errors, "; ")
		}
		return
	}
	if runErr != nil && !strictDiag {
		summary.StructuralRoute = "degraded(error)"
		return
	}
	applyHealthyCoverageRoute(summary)
}

func applyHealthyCoverageRoute(summary *CoverageSummary) {
	if summary.Unverified > 0 {
		summary.StructuralRoute = "degraded(unverified)"
		return
	}
	if summary.CodeGraphIndexed == 0 {
		summary.StructuralRoute = "degraded(no-index)"
		return
	}
	if summary.Stale > 0 || summary.ActionableGaps > 0 || summary.ToolBoundaryGaps > 0 ||
		(summary.Gaps > 0 && summary.SerenaIndexed == 0) {
		summary.StructuralRoute = "degraded(stale-or-gaps)"
		summary.CodeGraphReady = false
		return
	}
	summary.CodeGraphReady = true
	summary.StructuralRoute = "codegraph+serena"
}

func coverageRow(row map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range []string{"path", "serena", "codegraph", "reason"} {
		if v, ok := row[key]; ok {
			out[key] = v
		}
	}
	for _, key := range []string{"serena_reason", "codegraph_reason"} {
		if v, ok := row[key].(string); ok {
			text := []rune(v)
			if len(text) > 512 {
				v = string(text[:512]) + "…"
			}
			out[key] = v
		}
	}
	return out
}

// SerenaDirective provides concrete next-step instructions for Serena symbol/reference binding.
type SerenaDirective struct {
	Tool   string `json:"tool"`
	Target string `json:"target"`
	Reason string `json:"reason"`
}

// BuildSerenaDirectives emits exact Serena follow-up actions per yct-ca routing rules.
func BuildSerenaDirectives(symbols []string, cov CoverageSummary) []SerenaDirective {
	var out []SerenaDirective
	for _, sym := range symbols {
		sym = strings.TrimSpace(sym)
		if sym == "" {
			continue
		}
		out = append(out, SerenaDirective{
			Tool:   "find_referencing_symbols",
			Target: sym,
			Reason: "bind exact receiver/interface callers before changing signature or behavior",
		})
	}
	if cov.StructuralRoute != "codegraph+serena" && len(out) == 0 {
		out = append(out, SerenaDirective{
			Tool:   "get_symbols_overview",
			Target: cov.Root,
			Reason: fmt.Sprintf("CodeGraph route is %s; use Serena symbol lookup", cov.StructuralRoute),
		})
	}
	return out
}
