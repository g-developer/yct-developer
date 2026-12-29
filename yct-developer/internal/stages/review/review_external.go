package review

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"
	"unicode"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
)

func applyExternalReviewerIfConfigured(ctx context.Context, absRoot string, rt policy.RuntimeConfig, rawJSON []byte, res *contracts.ReviewResult) {
	var extArgv []string
	if len(rt.ReviewerArgv) > 0 {
		extArgv = rt.ReviewerArgv
	} else if cmdStr := strings.TrimSpace(rt.ReviewerCmd); cmdStr != "" {
		extArgv = splitShellArgs(cmdStr)
	}
	if len(extArgv) == 0 {
		return
	}
	extFindings, extVerdict, extSummary := invokeExternalReviewer(ctx, absRoot, extArgv, rt.ReviewerTimeoutMS, rt.ReviewerFailMode, rawJSON)
	res.Reviewer = "builtin-redteam+external-cmd"
	res.Findings = append(res.Findings, extFindings...)
	if extSummary != "" {
		res.Summary = extSummary
	}
	if extVerdict == "block" {
		res.Verdict = "block"
	} else if (extVerdict == "warn" || extVerdict == "unavailable") && res.Verdict != "block" {
		res.Verdict = extVerdict
	}
}

func toggleShellQuote(quote, r rune, cur *strings.Builder) rune {
	if quote == 0 {
		return r
	}
	if quote == r {
		return 0
	}
	cur.WriteRune(r)
	return quote
}

func splitShellArgs(s string) []string {
	var args []string
	var cur strings.Builder
	var quote rune
	escaped := false
	for _, r := range s {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if r == '\'' || r == '"' {
			quote = toggleShellQuote(quote, r, &cur)
			continue
		}
		if quote == 0 && unicode.IsSpace(r) {
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

func invokeExternalReviewer(ctx context.Context, absRoot string, parts []string, timeoutMS int, failMode string, inputJSON []byte) ([]contracts.ReviewFinding, string, string) {
	if len(parts) == 0 {
		return nil, "", ""
	}
	if timeoutMS <= 0 {
		timeoutMS = 15000
	}
	failSev := policy.SeverityWarn
	if strings.EqualFold(strings.TrimSpace(failMode), "block") {
		failSev = policy.SeverityBlock
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(runCtx, parts[0], parts[1:]...)
	cmd.Dir = absRoot
	cmd.Stdin = bytes.NewReader(inputJSON)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return []contracts.ReviewFinding{{
			Severity:    failSev,
			Description: fmt.Sprintf("external reviewer command %q unavailable/failed: %v (%s)", parts[0], err, trimRunesReview(strings.TrimSpace(errBuf.String()), 200)),
		}}, "unavailable", "external reviewer failed"
	}
	rawOut := bytes.TrimSpace(outBuf.Bytes())
	if len(rawOut) == 0 {
		return []contracts.ReviewFinding{{
			Severity:    failSev,
			Description: fmt.Sprintf("external reviewer command %q returned empty stdout; refusing silent pass", parts[0]),
		}}, "unavailable", "external reviewer empty output"
	}
	var parsed struct {
		Verdict  string          `json:"verdict"`
		Findings []contracts.ReviewFinding `json:"findings"`
		Summary  string          `json:"summary"`
	}
	if err := json.Unmarshal(rawOut, &parsed); err != nil {
		return []contracts.ReviewFinding{{
			Severity:    failSev,
			Description: fmt.Sprintf("external reviewer emitted invalid JSON: %v (%s)", err, trimRunesReview(string(rawOut), 240)),
		}}, "unavailable", "external reviewer invalid JSON"
	}
	verdict := strings.ToLower(strings.TrimSpace(parsed.Verdict))
	if verdict == "" {
		verdict = "warn"
	}
	return parsed.Findings, verdict, parsed.Summary
}
