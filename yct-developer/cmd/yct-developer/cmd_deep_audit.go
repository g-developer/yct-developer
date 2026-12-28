package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/deepaudit"
)

type deepAuditCmdOpts struct {
	root        string
	modulesCSV  string
	langsCSV    string
	snapshot    string
	resolutions string
	outJSON     string
	outMD       string
	noExternal  bool
	maxFiles    int
	asJSON      bool
	pairFlags   *pairFlags
	topology    *topologyOutput
	findings    *findingsOutput
}

func cmdDeepAudit(ctx context.Context, args []string) int {
	o, code, ok := parseDeepAuditCmdOpts(args)
	if !ok {
		return code
	}
	protected, ok := prepareDeepAuditOutputs(o)
	if !ok {
		return 2
	}
	pair := o.pairFlags.begin(ctx, o.root, false, o.outJSON, o.outMD, o.findings.out)
	rep, err := deepaudit.Run(ctx, deepaudit.Options{
		CaptureFindings: o.findings.out != "",
		RepoRoot:        o.root,
		SnapshotPath:    o.snapshot,
		Modules:         splitCSV(o.modulesCSV),
		Languages:       splitCSV(o.langsCSV),
		SkipExternal:    o.noExternal,
		MaxFiles:        o.maxFiles,
		ResolutionsPath: o.resolutions,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "deep-audit failed: %v\n", err)
		return 2
	}
	_ = protected
	if !writeDeepAuditFiles(o, rep) {
		return 2
	}
	runDeepAuditTopology(ctx, o)
	pair.finish(ctx, nil, &rep)
	o.findings.deep(rep, o.noExternal)
	return emitDeepAuditStdout(rep, o.asJSON)
}

func parseDeepAuditCmdOpts(args []string) (deepAuditCmdOpts, int, bool) {
	var o deepAuditCmdOpts
	fs := flag.NewFlagSet("deep-audit", flag.ContinueOnError)
	fs.StringVar(&o.root, "root", ".", "repository root to audit")
	fs.StringVar(&o.modulesCSV, "modules", "", "optional comma-separated module shard filter")
	fs.StringVar(&o.langsCSV, "langs", "", "optional comma-separated language/infra filter")
	fs.StringVar(&o.snapshot, "snapshot", "", "optional path to catalog/cards-v2.snapshot.json")
	fs.StringVar(&o.resolutions, "resolutions", "", "engineer-supplied JSON array of Track B evidence resolutions")
	fs.StringVar(&o.outJSON, "out-json", "", "optional path to write structured JSON report")
	fs.StringVar(&o.outMD, "out-md", "", "optional path to write Markdown deep health report")
	fs.BoolVar(&o.noExternal, "no-external", false, "pure offline deterministic mode (skip spawning external analyzers)")
	external := fs.Bool("external", false, "run installed external analyzers")
	fs.IntVar(&o.maxFiles, "max-files", 5000, "maximum files to scan")
	fs.BoolVar(&o.asJSON, "json", false, "emit structured JSON report to stdout")
	o.pairFlags = registerPairFlags(fs)
	o.topology = registerTopologyOutput(fs)
	fs.StringVar(&o.topology.semanticPath, "semantic-graph-out", "", "write Go interface consumption and construction evidence outside the workspace")
	o.findings = registerFindingsOutput(fs)
	if code, ok := parseSubcommandFlags(fs, args); !ok {
		return o, code, false
	}
	if *external && o.noExternal {
		fmt.Fprintln(os.Stderr, "--external and --no-external are mutually exclusive")
		return o, 2, false
	}
	return o, 0, true
}

func prepareDeepAuditOutputs(o deepAuditCmdOpts) ([]string, bool) {
	protected := append([]string{o.pairFlags.out, o.pairFlags.peer, o.topology.path, o.outJSON, o.outMD, o.resolutions},
		deepaudit.SnapshotPaths(o.root, o.snapshot)...)
	if o.topology.semanticPath != "" {
		out, err := semanticGraphOutputPath(o.root, o.topology.semanticPath, protected...)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return nil, false
		}
		o.topology.semanticPath = out
		protected = append(protected, out)
	}
	if !o.findings.prepare(o.root, protected...) {
		return nil, false
	}
	return protected, true
}

func writeDeepAuditFiles(o deepAuditCmdOpts, rep deepaudit.DeepAuditReport) bool {
	if strings.TrimSpace(o.outJSON) != "" {
		b, err := deepaudit.MarshalJSONIndent(rep)
		if err != nil {
			fmt.Fprintf(os.Stderr, "deep-audit marshal json: %v\n", err)
			return false
		}
		if err := writeAtomicFileReport(o.outJSON, b, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "deep-audit write --out-json: %v\n", err)
			return false
		}
	}
	if strings.TrimSpace(o.outMD) != "" {
		md := deepaudit.RenderMarkdown(rep)
		if err := writeAtomicFileReport(o.outMD, []byte(md), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "deep-audit write --out-md: %v\n", err)
			return false
		}
	}
	return true
}

func runDeepAuditTopology(ctx context.Context, o deepAuditCmdOpts) {
	effectiveModule := resolveTopologyModule(o.root, o.topology.module)
	_, statErr := os.Stat(filepath.Join(o.root, effectiveModule, "go.mod"))
	hasGoMod := statErr == nil
	if o.topology.path == "" && o.topology.semanticPath == "" && (o.findings.out == "" || !hasGoMod) {
		return
	}
	if topologySelected(effectiveModule, splitCSV(o.modulesCSV), splitCSV(o.langsCSV)) {
		otherPaths := append([]string{o.pairFlags.out, o.pairFlags.peer, o.outJSON, o.outMD, o.resolutions, o.snapshot, o.topology.semanticPath, o.findings.out},
			deepaudit.SnapshotPaths(o.root, o.snapshot)...)
		o.topology.write(ctx, o.root, nil, o.findings, otherPaths...)
		return
	}
	if o.topology.path != "" {
		o.findings.topologyState = "unavailable"
		topologyDiagnostic(fmt.Errorf("Go topology module outside selected deep-audit language or module scope"))
	}
	if o.topology.semanticPath != "" {
		fmt.Fprintln(os.Stderr, "go semantic graph: degraded: Go module outside selected deep-audit language or module scope")
	}
}

func emitDeepAuditStdout(rep deepaudit.DeepAuditReport, asJSON bool) int {
	if asJSON {
		b, err := deepaudit.MarshalJSONIndent(rep)
		if err != nil {
			fmt.Fprintf(os.Stderr, "deep-audit marshal json: %v\n", err)
			return 2
		}
		if _, err := os.Stdout.Write(b); err != nil {
			fmt.Fprintf(os.Stderr, "deep-audit write stdout: %v\n", err)
			return 2
		}
	} else {
		fmt.Print(deepaudit.RenderMarkdown(rep))
	}
	if rep.Closure != nil && !rep.Closure.Passed {
		return 1
	}
	return 0
}

func resolveSymlinkWriteTarget(path string) (string, error) {
	cur := path
	for range 16 {
		info, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return cur, nil
			}
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return cur, nil
		}
		link, err := os.Readlink(cur)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(link) {
			link = filepath.Join(filepath.Dir(cur), link)
		}
		cur = filepath.Clean(link)
	}
	return "", fmt.Errorf("too many symbolic links resolving %q", path)
}

func writeAtomicFileReport(path string, data []byte, perm os.FileMode) error {
	targetPath, err := resolveSymlinkWriteTarget(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmpName, err := writeTempReportFile(dir, data, perm)
	if err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		if rErr := os.Remove(tmpName); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
			return errors.Join(err, rErr)
		}
		return err
	}
	return nil
}

func writeTempReportFile(dir string, data []byte, perm os.FileMode) (string, error) {
	tmp, err := os.CreateTemp(dir, ".yct-report-*.tmp")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	cleanup := func(cause error) (string, error) {
		if cErr := tmp.Close(); cErr != nil {
			cause = errors.Join(cause, cErr)
		}
		if rErr := os.Remove(tmpName); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
			cause = errors.Join(cause, rErr)
		}
		return "", cause
	}
	if err := tmp.Chmod(perm); err != nil {
		return cleanup(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return cleanup(err)
	}
	if err := tmp.Sync(); err != nil {
		return cleanup(err)
	}
	if err := tmp.Close(); err != nil {
		if rErr := os.Remove(tmpName); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
			return "", errors.Join(err, rErr)
		}
		return "", err
	}
	return tmpName, nil
}
