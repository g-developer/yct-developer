package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/fsm"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/stages"
)

type topologyOutput struct {
	path         string
	module       string
	semanticPath string
}

func registerTopologyOutput(fs *flag.FlagSet) *topologyOutput {
	opts := &topologyOutput{}
	fs.StringVar(&opts.path, "topology-out", "", "write independent Go topology evidence outside the workspace")
	fs.StringVar(&opts.module, "topology-module", ".", "workspace-relative Go module for --topology-out")
	return opts
}

func topologyDiagnostic(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "go topology: degraded: %v\n", err)
	}
}

func topologyOutputPath(root, output string, otherPaths ...string) (string, error) {
	return goEvidenceOutputPath(root, output, "topology", otherPaths...)
}

func goEvidenceOutputPath(root, output, label string, otherPaths ...string) (string, error) {
	repo, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	repo, err = filepath.EvalSymlinks(repo)
	if err != nil {
		return "", err
	}
	out, err := pairOutputPath(output)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(repo, out)
	if err != nil || filepath.IsLocal(rel) {
		return "", fmt.Errorf("%s output must be outside the workspace", label)
	}
	for _, other := range otherPaths {
		if other != "" && outputPathConflicts(out, other) {
			return "", fmt.Errorf("%s output must differ from %q", label, other)
		}
	}
	return out, nil
}

func semanticGraphOutputPath(root, output string, protected ...string) (string, error) {
	out, err := goEvidenceOutputPath(root, output, "semantic graph", protected...)
	if err != nil {
		return "", err
	}
	info, _ := os.Lstat(out)
	if stdout, err := os.Stdout.Stat(); err == nil && stdout.Mode().IsRegular() && sameOutputFile(info, stdout) {
		return "", fmt.Errorf("semantic graph output must differ from redirected stdout")
	}
	for _, other := range protected {
		if other != "" && findingsPathConflict(out, info, other) {
			return "", fmt.Errorf("semantic graph output must differ from %q", other)
		}
	}
	return out, nil
}

func (opts *topologyOutput) write(ctx context.Context, root string, loads *stages.GoLoads, findings *findingsOutput, otherPaths ...string) {
	if opts.path == "" && opts.semanticPath == "" && findings.out == "" {
		return
	}
	out, ok := opts.resolveWriteTarget(root, findings, otherPaths...)
	if !ok {
		return
	}
	pol, _, err := policy.LoadEffective(root)
	if err != nil {
		opts.generationDiagnostic(err)
		return
	}
	module := resolveTopologyModule(root, opts.module)
	pack, coverage, err := opts.generateEvidence(ctx, root, module, loads, pol.Runtime, findings)
	if err != nil {
		opts.generationDiagnostic(err)
		return
	}
	if out == "" {
		return
	}
	emitTopologyPack(out, pack, coverage, findings)
}

func (opts *topologyOutput) resolveWriteTarget(root string, findings *findingsOutput, otherPaths ...string) (string, bool) {
	if opts.path == "" {
		return "", true
	}
	findings.topologyState = "unavailable"
	out, err := topologyOutputPath(root, opts.path, otherPaths...)
	if err != nil {
		topologyDiagnostic(err)
		if opts.semanticPath == "" {
			return "", false
		}
		return "", true
	}
	return out, true
}

func (opts *topologyOutput) generateEvidence(ctx context.Context, root, module string, loads *stages.GoLoads, rt policy.RuntimeConfig, findings *findingsOutput) (*archgraph.TopologyEvidencePack, []archgraph.Coverage, error) {
	if opts.semanticPath == "" && findings.out == "" {
		return archgraph.GenerateWithCoverage(ctx, root, module, loads, rt)
	}
	pack, graph, err := archgraph.GenerateWithSemanticGraph(ctx, root, module, loads, rt)
	if err != nil {
		return nil, nil, err
	}
	if findings.out != "" {
		findings.semanticGraph = graph
	}
	if opts.semanticPath != "" {
		if writeErr := archgraph.WriteSemanticGraph(opts.semanticPath, graph); writeErr != nil {
			fmt.Fprintf(os.Stderr, "go semantic graph: degraded: %v\n", writeErr)
		} else {
			fmt.Fprintf(os.Stderr, "go semantic graph: wrote %s\n", opts.semanticPath)
		}
	}
	return pack, graph.TypeCoverage, nil
}

func emitTopologyPack(out string, pack *archgraph.TopologyEvidencePack, coverage []archgraph.Coverage, findings *findingsOutput) {
	findings.topologyState = "observed"
	findings.topology, findings.typeCoverage = pack.Findings, coverage
	if err := archgraph.Write(out, pack); err != nil {
		topologyDiagnostic(err)
		return
	}
	fmt.Fprintf(os.Stderr, "go topology: wrote %s (%d findings, %d scope limitations)\n", out, len(pack.Findings), len(pack.Limitations))
	raw, err := json.Marshal(coverage)
	if err != nil {
		fmt.Fprintf(os.Stderr, "go topology coverage: marshal failed: %v\n", err)
		return
	}
	fmt.Fprintf(os.Stderr, "go topology coverage: %s\n", raw)
}

func (opts *topologyOutput) generationDiagnostic(err error) {
	if opts.path != "" {
		topologyDiagnostic(err)
	}
	if opts.semanticPath != "" {
		fmt.Fprintf(os.Stderr, "go semantic graph: degraded: %v\n", err)
	}
}

type topologyInput struct {
	pack     *archgraph.VerifiedPack
	scope    archgraph.Scope
	runtime  policy.RuntimeConfig
	snapshot string
}

func readTopology(ctx context.Context, root, path, snapshot string, files []string, version string) (*topologyInput, error) {
	pol, _, err := policy.LoadEffective(root)
	if err != nil {
		return nil, err
	}
	var pack *archgraph.VerifiedPack
	var selected string
	if version == fsm.SessionV3 {
		var revision string
		revision, selected = fsm.LoadTopologyRuleRevision(root, snapshot)
		pack, err = archgraph.ReadScoped(ctx, root, path, pol.Runtime, revision)
	} else {
		pack, err = archgraph.Read(ctx, root, path, pol.Runtime)
	}
	if err != nil {
		return nil, err
	}
	scope, err := pack.Restrict(files)
	if err != nil {
		return nil, err
	}
	return &topologyInput{pack, scope, pol.Runtime, selected}, nil
}

func (input *topologyInput) emit(stage string) {
	raw, _ := json.Marshal(input.scope)
	fmt.Fprintf(os.Stderr, "go topology %s: %s\n", stage, raw)
}

func inTopology(ctx context.Context, root, path string, opts stages.HookOptions, version string) *archgraph.Scope {
	if path == "" {
		return nil
	}
	files, err := collectTopologyScopeFiles(opts)
	if err != nil {
		topologyDiagnostic(err)
		return nil
	}
	input, err := readTopology(ctx, root, path, "", files, version)
	if err != nil {
		topologyDiagnostic(err)
		return nil
	}
	if err := verifyTopologyMutationContents(input.pack, opts); err != nil {
		topologyDiagnostic(err)
		return nil
	}
	input.emit("in")
	return &input.scope
}

func collectTopologyScopeFiles(opts stages.HookOptions) ([]string, error) {
	if opts.PayloadError != "" {
		return nil, fmt.Errorf("Go edit scope unavailable: %s", opts.PayloadError)
	}
	files := make([]string, 0, 1+len(opts.Mutations))
	files = append(files, opts.TargetFile)
	for _, mutation := range opts.Mutations {
		files = append(files, mutation.TargetFile)
		if mutation.Op == stages.MutationDelete || mutation.Op == stages.MutationRename {
			return nil, fmt.Errorf("prospective deletions and renames are outside disk topology evidence")
		}
	}
	return files, nil
}

func verifyTopologyMutationContents(pack *archgraph.VerifiedPack, opts stages.HookOptions) error {
	for _, mutation := range opts.Mutations {
		if mutation.HasContent && !pack.MatchesContents(mutation.TargetFile, mutation.Content) {
			return fmt.Errorf("prospective edit differs from verified disk topology: %s", mutation.TargetFile)
		}
	}
	if opts.HasInline && !pack.MatchesContents(opts.TargetFile, opts.InlineContent) {
		return fmt.Errorf("prospective edit differs from verified disk topology: %s", opts.TargetFile)
	}
	return nil
}

func writeTopologyReview(ctx context.Context, root string, input *topologyInput, source, resolutions, output string) error {
	out, err := topologyOutputPath(root, output, source, resolutions, input.snapshot)
	if err != nil {
		return err
	}
	return input.pack.WriteReview(ctx, resolutions, out, input.runtime, input.scope)
}

func resolveTopologyModule(root, module string) string {
	clean := filepath.ToSlash(filepath.Clean(module))
	if clean != "." {
		return module
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
		return module
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return module
	}
	var found string
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, entry.Name(), "go.mod")); err == nil {
			if found != "" {
				return module // Multiple nested Go modules; preserve explicit flag requirement.
			}
			found = entry.Name()
		}
	}
	if found != "" {
		return found
	}
	return module
}

func topologySelected(module string, modules, langs []string) bool {
	if len(langs) != 0 && !slices.ContainsFunc(langs, func(lang string) bool { return strings.EqualFold("go", lang) }) {
		return false
	}
	for _, filter := range modules {
		filter = filepath.ToSlash(filepath.Clean(filter))
		if filter == "." || module == filter || strings.HasPrefix(module, filter+"/") {
			return true
		}
	}
	return len(modules) == 0
}
