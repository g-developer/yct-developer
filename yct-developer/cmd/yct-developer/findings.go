package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/deepaudit"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/findings"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/stages"
)

type findingsOutput struct {
	path          string
	top           string
	out           string
	limits        map[string]int
	topology      []archgraph.Finding
	semanticGraph *archgraph.SemanticGraph
	typeCoverage  []archgraph.Coverage
	topologyState string
}

type findingsWriteInput struct {
	stage        string
	root         string
	raw          []findings.Finding
	deduplicated []findings.Finding
	coverage     *findings.CoverageSummary
	evidence     any
	infraGraph   *archgraph.InfraSemanticGraph
}

func registerFindingsOutput(fs *flag.FlagSet) *findingsOutput {
	opts := &findingsOutput{}
	fs.StringVar(&opts.path, "findings-out", "", "write p3-findings/1 JSON outside the workspace")
	fs.StringVar(&opts.top, "findings-top", "", "default details per layer, e.g. C0=2,C1=0")
	return opts
}

func (o *findingsOutput) prepare(root string, protected ...string) bool {
	if o.path == "" && o.top == "" {
		return true
	}
	if err := o.validate(root, protected); err != nil {
		fmt.Fprintf(os.Stderr, "findings: %v\n", err)
		return false
	}
	return true
}

func (o *findingsOutput) validate(root string, protected []string) error {
	if o.path == "" {
		return fmt.Errorf("--findings-top requires --findings-out")
	}
	target, err := topologyOutputPath(root, o.path, protected...)
	if err != nil {
		return err
	}
	if err := checkFindingsTarget(target, protected); err != nil {
		return err
	}
	limits, err := parseFindingsTopLimits(o.top)
	if err != nil {
		return err
	}
	o.limits = limits
	o.out = target
	return nil
}

func checkFindingsTarget(target string, protected []string) error {
	info, err := os.Lstat(target)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("--findings-out must not be a symbolic link")
	}
	if stdout, err := os.Stdout.Stat(); err == nil && stdout.Mode().IsRegular() && sameOutputFile(info, stdout) {
		return fmt.Errorf("--findings-out must differ from redirected stdout")
	}
	for _, path := range protected {
		if path != "" && findingsPathConflict(target, info, path) {
			return fmt.Errorf("--findings-out must differ from %q", path)
		}
	}
	return nil
}

var allowedFindingsLayers = map[string]bool{
	"C0": true, "C1": true, "A1": true, "A2": true, "A3": true,
}

func parseFindingsTopLimits(top string) (map[string]int, error) {
	limits := make(map[string]int)
	if top == "" {
		return limits, nil
	}
	for _, entry := range strings.Split(top, ",") {
		name, value, ok := strings.Cut(entry, "=")
		if !allowedFindingsLayers[name] {
			return nil, fmt.Errorf("unknown layer %q in --findings-top", name)
		}
		limit, err := strconv.Atoi(value)
		_, duplicate := limits[name]
		if !ok || err != nil || limit < 0 || duplicate {
			return nil, fmt.Errorf("invalid layer limit %q in --findings-top", entry)
		}
		limits[name] = limit
	}
	return limits, nil
}

// A native writer can follow a symlink even when its target does not exist yet.
func findingsPathConflict(target string, info os.FileInfo, path string) bool {
	if other, err := os.Stat(path); err == nil && sameOutputFile(info, other) {
		return true
	}
	seen := make(map[string]bool)
	for {
		resolved, err := pairOutputPath(path)
		if err != nil {
			// 写入者不会创建缺失的父目录。
			return !os.IsNotExist(err)
		}
		if resolved == target || seen[resolved] {
			return true
		}
		seen[resolved] = true
		next, conflict, done := followConflictSymlink(resolved)
		if done {
			return conflict
		}
		path = next
	}
}

func followConflictSymlink(resolved string) (next string, conflict bool, done bool) {
	entry, err := os.Lstat(resolved)
	if err != nil {
		return "", !os.IsNotExist(err), true
	}
	if entry.Mode()&os.ModeSymlink == 0 {
		return "", false, true
	}
	link, err := os.Readlink(resolved)
	if err != nil {
		return "", true, true
	}
	if !filepath.IsAbs(link) && filepath.VolumeName(link) == "" && !os.IsPathSeparator(link[0]) {
		dir, _ := filepath.Split(resolved)
		link = dir + link
	}
	return link, false, false
}

func sameOutputFile(target, other os.FileInfo) bool {
	return target != nil && os.SameFile(target, other)
}

func (o *findingsOutput) gate(rep stages.GateReport) {
	if o.out == "" {
		return
	}
	deduplicated := findings.Issues(rep.Issues)
	for i, issue := range rep.Issues {
		if rep.FailOnNewOnly && issue.Scope == "baseline" {
			continue
		}
		if issue.Severity == policy.SeverityBlock || (rep.EffectiveStrict && issue.Severity == policy.SeverityAuditRequired && !issue.Waived) {
			deduplicated[i].NativeRequired = 1
		}
	}
	o.write(findingsWriteInput{
		stage:        string(rep.Stage),
		root:         rep.Root,
		raw:          findings.Issues(*rep.RawIssues),
		deduplicated: deduplicated,
		evidence: struct {
			Status stages.GateStatus             `json:"status"`
			Exit   int                           `json:"exit_code"`
			Audit  stages.FileAuditSummary       `json:"file_audit"`
			Checks map[string]stages.CheckStatus `json:"checks"`
		}{rep.Status, rep.ExitCode, rep.FileAudit, rep.Checks},
	})
}

func (o *findingsOutput) deep(rep deepaudit.DeepAuditReport, noExternal bool) {
	if o.out == "" {
		return
	}
	requiredByPred := make(map[[3]string]int)
	requiredFallback := make(map[[2]string]int)
	for _, obligation := range rep.Obligations {
		if obligation.PredicateID != "" {
			requiredByPred[[3]string{obligation.PredicateID, obligation.SignalID, obligation.Anchor}]++
		} else {
			requiredFallback[[2]string{obligation.SignalID, obligation.Anchor}]++
		}
	}
	deduplicated := findings.Signals(rep.Signals)
	for i, sig := range rep.Signals {
		if deduplicated[i].PredicateID != "" {
			pk := [3]string{deduplicated[i].PredicateID, sig.SignalID, sig.Anchor()}
			if n := requiredByPred[pk]; n > 0 {
				deduplicated[i].NativeRequired += n
				delete(requiredByPred, pk)
			}
		}
		fk := [2]string{sig.SignalID, sig.Anchor()}
		if n := requiredFallback[fk]; n > 0 {
			deduplicated[i].NativeRequired += n
			delete(requiredFallback, fk)
		}
	}
	gaps := findings.InfraScopeGaps(rep.InfraScopeGaps)
	raw := append(findings.Signals(rep.RawSignals), gaps...)
	deduplicated = append(deduplicated, gaps...)
	if len(rep.ArchitectureHints) > 0 {
		hintRaw := findings.Signals(rep.ArchitectureHints)
		hintDedup := findings.Signals(crosslang.DeduplicateSignals(rep.ArchitectureHints))
		raw = append(raw, hintRaw...)
		deduplicated = append(deduplicated, hintDedup...)
	}
	if o.semanticGraph != nil {
		architecture := findings.ArchitectureCandidates(o.semanticGraph)
		raw = append(raw, architecture...)
		deduplicated = append(deduplicated, architecture...)
		rows, diagnostics := findings.GoSQLPoolConfig(o.semanticGraph, rep.BaseCoverage)
		for _, err := range diagnostics {
			fmt.Fprintf(os.Stderr, "go semantic graph: degraded: %v\n", err)
		}
		raw = append(raw, rows...)
		deduplicated = append(deduplicated, rows...)
	}
	o.write(findingsWriteInput{
		stage:        "deep-audit",
		root:         rep.RepoRoot,
		raw:          raw,
		deduplicated: deduplicated,
		coverage:     findings.LocalCoverage(rep.BaseCoverage, rep.TruncatedByLimit),
		evidence: struct {
			Scanned   int  `json:"files_scanned"`
			Skipped   int  `json:"files_skipped"`
			Truncated bool `json:"truncated_by_limit"`
		}{rep.FilesScanned, rep.FilesSkipped, rep.TruncatedByLimit},
		infraGraph: archgraph.ProjectInfraFacts(rep.InfraFacts),
	})
}

func (o *findingsOutput) write(in findingsWriteInput) {
	topology := findings.Topology(o.topology)
	p := findings.New(in.stage, in.root, append(in.raw, topology...), append(in.deduplicated, topology...), o.limits)
	p.BaseCoverage, p.NativeEvidence, p.TypeCoverage = in.coverage, in.evidence, o.typeCoverage
	p.InfraSemanticGraph = in.infraGraph
	if o.topologyState != "" {
		p.TopologyState = o.topologyState
	}
	if err := writeFindings(o.out, p); err != nil {
		fmt.Fprintf(os.Stderr, "findings: %v\n", err)
	}
}

func writeFindings(path string, p findings.Presentation) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".yct-findings-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	err = enc.Encode(p)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
