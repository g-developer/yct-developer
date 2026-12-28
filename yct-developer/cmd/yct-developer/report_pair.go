package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/deepaudit"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/stages"
)

const pairReportVersion = "1"

type pairFlags struct {
	out  string
	peer string
}

func registerPairFlags(fs *flag.FlagSet) *pairFlags {
	p := &pairFlags{}
	fs.StringVar(&p.out, "pair-out", "", "write a versioned report for a clean Git view outside the repository")
	fs.StringVar(&p.peer, "pair-with", "", "merge the other track's --pair-out report for the same Git view (requires --pair-out)")
	return p
}

type pairSourceView struct {
	Root   string `json:"root"`
	Commit string `json:"commit"`
}

type pairReport struct {
	Version   string                      `json:"version"`
	Source    pairSourceView              `json:"source"`
	Post      *stages.GateReport          `json:"post,omitempty"`
	DeepAudit *deepaudit.DeepAuditReport  `json:"deep_audit,omitempty"`
	Merged    *[]crosslang.UnifiedFinding `json:"merged_findings,omitempty"`
}

type reportPair struct {
	out           string
	report        pairReport
	nativeOutputs []string
}

func pairDiagnostic(err error) {
	fmt.Fprintf(os.Stderr, "report pairing: %v\n", err)
}

func (p pairFlags) begin(ctx context.Context, root string, isPost bool, nativeOutputs ...string) *reportPair {
	if p.out == "" && p.peer == "" {
		return nil
	}
	pair, err := p.prepare(ctx, root, isPost)
	if err != nil {
		pairDiagnostic(err)
		return nil
	}
	pair.nativeOutputs = nativeOutputs
	if err := pair.checkNativeOutputs(); err != nil {
		pairDiagnostic(err)
		return nil
	}
	return pair
}

func (p *reportPair) checkNativeOutputs() error {
	for _, output := range p.nativeOutputs {
		if strings.TrimSpace(output) == "" {
			continue
		}
		if outputPathConflicts(p.out, output) {
			return fmt.Errorf("--pair-out must differ from native report outputs")
		}
	}
	return nil
}

func (p pairFlags) prepare(ctx context.Context, root string, isPost bool) (*reportPair, error) {
	if p.out == "" {
		return nil, fmt.Errorf("--pair-with requires --pair-out")
	}
	view, err := capturePairSourceView(ctx, root)
	if err != nil {
		return nil, err
	}
	out, err := pairOutputPath(p.out)
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(view.Root, out)
	if err != nil || !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return nil, fmt.Errorf("--pair-out must be outside the Git root")
	}
	pair := &reportPair{out: out, report: pairReport{Version: pairReportVersion, Source: view}}
	if p.peer == "" {
		return pair, nil
	}
	if err := loadPeerPairReport(p.peer, view, isPost, pair); err != nil {
		return nil, err
	}
	return pair, nil
}

func loadPeerPairReport(peerPath string, view pairSourceView, isPost bool, pair *reportPair) error {
	raw, err := os.ReadFile(peerPath)
	if err != nil {
		return err
	}
	var peer pairReport
	if err := json.Unmarshal(raw, &peer); err != nil {
		return fmt.Errorf("read --pair-with: %w", err)
	}
	if peer.Version != pairReportVersion || peer.Source != view {
		return fmt.Errorf("peer report version or Git source view differs")
	}
	return attachPeerReport(peer, view.Root, isPost, pair)
}

func attachPeerReport(peer pairReport, viewRoot string, isPost bool, pair *reportPair) error {
	if isPost {
		if peer.DeepAudit == nil || peer.DeepAudit.SchemaVersion != deepaudit.ReportSchemaVersion ||
			!samePairRoot(viewRoot, peer.DeepAudit.RepoRoot) {
			return fmt.Errorf("peer report has no deep-audit result for this Git root")
		}
		pair.report.DeepAudit = peer.DeepAudit
		return nil
	}
	if peer.Post == nil || peer.Post.Stage != policy.StagePostFlight || !samePairRoot(viewRoot, peer.Post.Root) {
		return fmt.Errorf("peer report has no post result for this Git root")
	}
	pair.report.Post = peer.Post
	return nil
}

func pairOutputPath(path string) (string, error) {
	dir, base, err := resolvePairOutputDir(path)
	if err != nil {
		return "", err
	}
	// 保留原始父目录，先解析链接再处理路径中的 ..。
	actual, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("cannot resolve report parent %q: %v", dir, err)
	}
	canonical, err := os.Stat(resolved)
	if err != nil || !actual.IsDir() || !os.SameFile(actual, canonical) {
		return "", fmt.Errorf("cannot confirm report parent identity: %q", dir)
	}
	return filepath.Join(resolved, base), nil
}

func resolvePairOutputDir(path string) (string, string, error) {
	dir, base := filepath.Split(path)
	if base == "" || base == "." || base == ".." {
		return "", "", fmt.Errorf("report path must name a file: %q", path)
	}
	if !filepath.IsAbs(path) {
		if filepath.VolumeName(path) != "" || os.IsPathSeparator(path[0]) {
			return "", "", fmt.Errorf("cannot resolve report path %q", path)
		}
		cwd, err := os.Getwd()
		if err != nil {
			return "", "", err
		}
		dir = cwd + string(os.PathSeparator) + dir
	}
	return dir, base, nil
}

func outputPathConflicts(out, other string) bool {
	info, err := os.Lstat(out)
	return (err != nil && !os.IsNotExist(err)) || findingsPathConflict(out, info, other)
}

func (p *reportPair) finish(ctx context.Context, post *stages.GateReport, deep *deepaudit.DeepAuditReport) {
	if p == nil {
		return
	}
	if err := p.write(ctx, post, deep); err != nil {
		pairDiagnostic(err)
	}
}

func (p *reportPair) write(ctx context.Context, post *stages.GateReport, deep *deepaudit.DeepAuditReport) error {
	view, err := capturePairSourceView(ctx, p.report.Source.Root)
	if err != nil {
		return err
	}
	if view != p.report.Source {
		return fmt.Errorf("Git source view changed while generating report")
	}
	if err := p.attachTrackResults(view.Root, post, deep); err != nil {
		return err
	}
	if p.report.Post != nil && p.report.DeepAudit != nil {
		merged := stages.MergePostAndDeepAuditFindings(*p.report.Post, p.report.DeepAudit.Signals)
		p.report.Merged = &merged
	}
	return writePairReportAtomically(p.out, p.report, p.checkNativeOutputs)
}

func (p *reportPair) attachTrackResults(root string, post *stages.GateReport, deep *deepaudit.DeepAuditReport) error {
	if post != nil {
		if !samePairRoot(root, post.Root) {
			return fmt.Errorf("post result root changed while generating report")
		}
		p.report.Post = post
	}
	if deep != nil {
		if !samePairRoot(root, deep.RepoRoot) {
			return fmt.Errorf("deep-audit result root changed while generating report")
		}
		p.report.DeepAudit = deep
	}
	return nil
}

func writePairReportAtomically(out string, report pairReport, preRenameCheck func() error) error {
	f, err := os.CreateTemp(filepath.Dir(out), ".yct-pair-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	err = enc.Encode(report)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := preRenameCheck(); err != nil {
		return err
	}
	return os.Rename(f.Name(), out)
}

func samePairRoot(canonical, path string) bool {
	if path == "" {
		return false
	}
	resolved, err := filepath.EvalSymlinks(path)
	return err == nil && canonical == resolved
}

// 只接受可由 Git 标识的完整检出。用索引路径验证属性，不遍历源码。
func capturePairSourceView(ctx context.Context, root string) (pairSourceView, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return pairSourceView{}, err
	}
	root, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return pairSourceView{}, err
	}
	top, err := runPairGit(ctx, root, nil, "rev-parse", "--show-toplevel")
	if err != nil {
		return pairSourceView{}, err
	}
	if !samePairRoot(root, strings.TrimSuffix(string(top), "\n")) {
		return pairSourceView{}, fmt.Errorf("--root must be the Git worktree root")
	}
	head, err := runPairGit(ctx, root, nil, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		return pairSourceView{}, err
	}
	index, err := runPairGit(ctx, root, nil, "ls-files", "-v", "--stage", "-z")
	if err != nil {
		return pairSourceView{}, err
	}
	paths, err := collectPairIndexPaths(index)
	if err != nil {
		return pairSourceView{}, err
	}
	if err := verifyPairAttributes(ctx, root, paths); err != nil {
		return pairSourceView{}, err
	}
	status, err := runPairGit(ctx, root, nil, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored=matching")
	if err != nil {
		return pairSourceView{}, err
	}
	if len(status) != 0 {
		return pairSourceView{}, fmt.Errorf("Git worktree must be clean, including untracked and ignored paths")
	}
	return pairSourceView{Root: root, Commit: strings.TrimSpace(string(head))}, nil
}

func runPairGit(ctx context.Context, root string, input []byte, args ...string) ([]byte, error) {
	prefix := []string{
		"--no-optional-locks", "--no-replace-objects", "-C", root,
		"-c", "core.autocrlf=false", "-c", "core.fsmonitor=false",
		"-c", "core.ignorestat=false", "-c", "core.checkStat=default", "-c", "core.trustctime=true",
	}
	cmd := exec.CommandContext(ctx, "git", append(prefix, args...)...)
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	return out, nil
}

func collectPairIndexPaths(index []byte) ([]byte, error) {
	var paths []byte
	for entry := range bytes.SplitSeq(index, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		header, path, ok := bytes.Cut(entry, []byte{'\t'})
		if !ok || !(bytes.HasPrefix(header, []byte("H 100644 ")) || bytes.HasPrefix(header, []byte("H 100755 "))) ||
			!bytes.HasSuffix(header, []byte(" 0")) {
			return nil, fmt.Errorf("Git index has unsupported entries (links, submodules, or hidden files)")
		}
		paths = append(paths, path...)
		paths = append(paths, 0)
	}
	return paths, nil
}

func verifyPairAttributes(ctx context.Context, root string, paths []byte) error {
	attrs, err := runPairGit(ctx, root, paths, "check-attr", "-z", "--stdin", "filter", "working-tree-encoding", "eol", "text", "ident")
	if err != nil {
		return err
	}
	fields := bytes.Split(attrs, []byte{0})
	for i := 2; i < len(fields)-1; i += 3 {
		if string(fields[i]) != "unspecified" && string(fields[i]) != "unset" {
			return fmt.Errorf("Git worktree has a checkout-transforming attribute (%s)", fields[i-1])
		}
	}
	return nil
}
