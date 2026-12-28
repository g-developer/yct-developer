package archgraph

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func Read(ctx context.Context, root, path string, rt policy.RuntimeConfig) (*VerifiedPack, error) {
	return read(ctx, root, path, rt, false, "")
}

// ReadScoped rederives typed evidence for the explicit pack before using its
// package coverage or accepting a scoped review.
func ReadScoped(ctx context.Context, root, path string, rt policy.RuntimeConfig, ruleRevision string) (*VerifiedPack, error) {
	return read(ctx, root, path, rt, true, ruleRevision)
}

func read(ctx context.Context, root, path string, rt policy.RuntimeConfig, scoped bool, ruleRevision string) (*VerifiedPack, error) {
	if err := ctx.Err(); err != nil {
		return nil, verificationError("topology_input", err)
	}
	raw, err := readJSON(path)
	if err != nil {
		return nil, verificationError("topology_input", err)
	}
	pack, envelope, err := decodeTopologyInput(raw, scoped)
	if err != nil {
		return nil, verificationError("topology_input", err)
	}
	var goEnv *goEnvSource
	if scoped {
		goEnv = new(goEnvSource)
	}
	if err := pack.verifyViewAndGoEnv(ctx, root, rt, goEnv); err != nil {
		return nil, verificationError("topology_witness_verification", err)
	}
	verified := &VerifiedPack{pack: &pack, ruleRevision: ruleRevision}
	if scoped {
		if err := verifyScopedLiveView(ctx, root, rt, goEnv, verified); err != nil {
			return nil, err
		}
	}
	if err := verifyLoadedPackReviews(ctx, verified, envelope); err != nil {
		return nil, verificationError("topology_review_verification", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, verificationError("topology_review_verification", err)
	}
	return verified, nil
}

func decodeTopologyInput(raw []byte, scoped bool) (TopologyEvidencePack, *resolutionPack, error) {
	var pack TopologyEvidencePack
	if scoped {
		var header struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(raw, &header) == nil && header.Version == ResolutionVersion {
			envelope := new(resolutionPack)
			if err := strictDecode(raw, envelope); err != nil {
				return pack, nil, fmt.Errorf("decode topology resolution pack: %w", err)
			}
			if len(envelope.Topology.Reviews) != 0 {
				return pack, nil, fmt.Errorf("topology resolution pack cannot contain legacy reviews")
			}
			return envelope.Topology, envelope, nil
		}
	}
	if err := strictDecode(raw, &pack); err != nil {
		return pack, nil, fmt.Errorf("decode topology pack: %w", err)
	}
	return pack, nil, nil
}

func verifyScopedLiveView(ctx context.Context, root string, rt policy.RuntimeConfig, goEnv *goEnvSource, verified *VerifiedPack) error {
	var source sourceCoverage
	actual, err := generateView(ctx, viewGenerateOptions{
		repo: root, module: verified.pack.View.Module, rt: rt, meta: &source, expectedGoEnv: goEnv,
	})
	if err != nil {
		return err
	}
	if actual.Identity != verified.pack.Identity {
		return verificationError("topology_fact_comparison", fmt.Errorf("topology pack facts differ from the live Go build view"))
	}
	verified.source = &source
	verified.goEnv = goEnv
	verified.pack.View.parameters = actual.View.parameters
	return nil
}

func verifyLoadedPackReviews(ctx context.Context, verified *VerifiedPack, envelope *resolutionPack) error {
	if envelope != nil {
		var err error
		verified.strictProofs, verified.strictReviews, err = validateResolutionsFor(ctx, verified, envelope.Version, envelope.Records, verified.pack.Findings)
		if err != nil {
			return err
		}
	}
	if len(verified.pack.Reviews) > 0 {
		if err := validateReviewsFor(verified, verified.pack.Reviews); err != nil {
			return err
		}
	}
	return nil
}

// RecheckScopedFiles compares the source inputs, Go environment file and
// classifier against the scoped verification's view. The caller keeps the Go
// process environment and toolchain fixed across both reads.
func (v *VerifiedPack) RecheckScopedFiles(ctx context.Context, root string, rt policy.RuntimeConfig) error {
	if v.source == nil || v.pack.Classifier != classifierID(rt) {
		return verificationError("topology_classifier", fmt.Errorf("Go source classification parameters changed"))
	}
	p := v.pack.View
	repo, dir, err := viewDirectory(ctx, root, p.Module)
	if err != nil {
		return verificationError("topology_module_directory", err)
	}
	if repo != p.Root {
		return verificationError("topology_module_directory", fmt.Errorf("topology workspace root changed"))
	}
	if err := recheckGoWorkAndFiles(ctx, p, repo, dir); err != nil {
		return err
	}
	if v.goEnv == nil {
		return verificationError("go_env_source", fmt.Errorf("Go environment file was not verified"))
	}
	current, err := readGoEnvSource(ctx, v.goEnv.path)
	if err != nil {
		return err
	}
	if err := v.goEnv.requireSame(current); err != nil {
		return err
	}
	return ctx.Err()
}

func recheckGoWorkAndFiles(ctx context.Context, p GoView, repo, dir string) error {
	if !slices.Contains(p.parameters, "GOWORK=off") {
		if err := checkNoGoWork(ctx, dir); err != nil {
			return verificationError("topology_workspace", err)
		}
	}
	files, err := captureViewFiles(ctx, repo, p.Module, dir)
	if err != nil {
		return verificationError("topology_file_set", err)
	}
	if !maps.Equal(files, p.Files) {
		return verificationError("topology_file_set", fmt.Errorf("topology source view changed"))
	}
	return verifyEmbeddedFiles(ctx, p)
}

// RecheckExplicitGoFiles verifies only the explicitly observed Go files against
// the view already validated by ReadScoped. It deliberately does not reread the
// whole view or Go environment.
func (v *VerifiedPack) RecheckExplicitGoFiles(ctx context.Context, names []string, observed map[string][]byte) error {
	for _, name := range names {
		if err := recheckExplicitGoFile(ctx, v, name, observed); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func recheckExplicitGoFile(ctx context.Context, v *VerifiedPack, name string, observed map[string][]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rel := filepath.ToSlash(filepath.Clean(name))
	if filepath.IsAbs(name) {
		var err error
		rel, err = filepath.Rel(v.pack.View.Root, name)
		if err != nil {
			return verificationError("topology_file_set", err)
		}
		rel = filepath.ToSlash(filepath.Clean(rel))
	}
	if !localPath(rel) || filepath.Ext(rel) != ".go" {
		return verificationError("topology_file_set", fmt.Errorf("invalid explicit Go source file %q", name))
	}
	expected, ok := v.pack.View.Files[rel]
	if !ok {
		return verificationError("topology_file_set", fmt.Errorf("explicit Go source file is outside the verified view: %q", rel))
	}
	content, ok := observed[rel]
	if !ok {
		return verificationError("topology_file_set", fmt.Errorf("explicit Go source file was not readable: %q", rel))
	}
	if digest(content) != expected {
		return verificationError("topology_file_set", fmt.Errorf("explicit Go source file changed: %q", rel))
	}
	return nil
}

func (p *TopologyEvidencePack) verifyView(ctx context.Context, root string, rt policy.RuntimeConfig) error {
	return p.verifyViewAndGoEnv(ctx, root, rt, nil)
}

func (p *TopologyEvidencePack) verifyViewAndGoEnv(ctx context.Context, root string, rt policy.RuntimeConfig, goEnv *goEnvSource) error {
	if err := p.verifyPackHeaderAndView(ctx, root, rt, goEnv); err != nil {
		return err
	}
	if err := p.verifySourceFilesAndWitnesses(); err != nil {
		return err
	}
	expected := p.deriveFindings()
	if !slices.EqualFunc(expected, p.Findings, func(a, b Finding) bool {
		return a.ID == b.ID && a.Kind == b.Kind && a.Subject == b.Subject && slices.Equal(a.WitnessAnchors, b.WitnessAnchors)
	}) {
		return fmt.Errorf("topology finding identity or required witness list differs")
	}
	return p.verifyWitnessAnchors(ctx, expected)
}

func (p *TopologyEvidencePack) verifyPackHeaderAndView(ctx context.Context, root string, rt policy.RuntimeConfig, goEnv *goEnvSource) error {
	if p.Version != PackVersion {
		return fmt.Errorf("unsupported topology pack version %q", p.Version)
	}
	if p.Identity != p.identity() {
		return fmt.Errorf("topology identity changed")
	}
	if p.Classifier != classifierID(rt) {
		return fmt.Errorf("Go source classification parameters changed")
	}
	view, err := captureView(ctx, root, p.View.Module, goEnv)
	if err != nil {
		return verificationError("go_view_capture", err)
	}
	if p.View.Root != view.Root || p.View.Build != view.Build || !maps.Equal(p.View.Files, view.Files) {
		return fmt.Errorf("topology source or build view changed")
	}
	return verifyEmbeddedFiles(ctx, p.View)
}

func (p *TopologyEvidencePack) verifySourceFilesAndWitnesses() error {
	for _, name := range p.SourceFiles {
		if !localPath(name) || filepath.Ext(name) != ".go" || p.View.Files[name] == "" {
			return fmt.Errorf("invalid topology scope file %q", name)
		}
	}
	if err := verifyConditionalIOWitnesses(p.Topology.IO); err != nil {
		return err
	}
	if err := verifyConcreteDepWitnesses(p.Topology.ConcreteDependencies, p.Topology.IO); err != nil {
		return err
	}
	return verifyStateWriteWitnesses(p.Topology.StateWrites)
}

func verifyConditionalIOWitnesses(paths []IOPath) error {
	for _, path := range paths {
		if err := verifyConditionalIOPath(path); err != nil {
			return err
		}
	}
	return nil
}

func verifyConditionalIOPath(path IOPath) error {
	if len(path.Edges) < 2 || path.Edges[0].Kind != "direct" || path.Edges[0].Guard == nil ||
		path.Edges[len(path.Edges)-1].Kind != "concrete_io" || path.Edges[0].From != path.Entry.ID {
		return fmt.Errorf("incomplete conditional I/O witness for %s", path.Entry.ID)
	}
	for i := 1; i < len(path.Edges); i++ {
		if path.Edges[i-1].To != path.Edges[i].From {
			return fmt.Errorf("disconnected conditional I/O witness for %s", path.Entry.ID)
		}
	}
	return nil
}

func verifyConcreteDepWitnesses(deps []ConcreteDependency, ioPaths []IOPath) error {
	for _, dep := range deps {
		if dep.Type == "" || !slices.ContainsFunc(ioPaths, func(path IOPath) bool {
			return reflect.DeepEqual(path, dep.Path)
		}) {
			return fmt.Errorf("missing conditional I/O witness for concrete dependency %s", dep.Type)
		}
	}
	return nil
}

func verifyStateWriteWitnesses(writes []archfacts.StateWrite) error {
	for _, write := range writes {
		if write.Routing.From == nil || write.Write.WriteAt == nil ||
			write.Routing.Function != write.Edge.From || write.Write.Function != write.Edge.To ||
			write.Routing.ObjectType != write.Write.ObjectType || write.Routing.Field != write.Write.Field ||
			write.Routing.StateType != write.Write.StateType {
			return fmt.Errorf("incomplete state-write witness for %s", write.Edge.From)
		}
	}
	return nil
}

func (p *TopologyEvidencePack) verifyWitnessAnchors(ctx context.Context, expected []Finding) error {
	lines := make(map[string][]string)
	for _, finding := range expected {
		if err := p.verifyAnchorList(ctx, lines, finding.WitnessAnchors); err != nil {
			return err
		}
	}
	if err := p.verifyAnchorList(ctx, lines, p.Topology.otherAnchors()); err != nil {
		return err
	}
	return ctx.Err()
}

func (p *TopologyEvidencePack) verifyAnchorList(ctx context.Context, lines map[string][]string, anchors []archfacts.Anchor) error {
	for _, at := range anchors {
		if err := p.verifyAnchor(ctx, lines, at); err != nil {
			return err
		}
	}
	return nil
}

func (p *TopologyEvidencePack) verifyAnchor(ctx context.Context, lines map[string][]string, at archfacts.Anchor) error {
	if !isValidAnchorLocation(p.View.Files, at) {
		return fmt.Errorf("invalid topology source anchor %+v", at)
	}
	source, err := p.loadAnchorLines(ctx, lines, at.File)
	if err != nil {
		return err
	}
	if at.Line > len(source) || at.Column > len(source[at.Line-1]) {
		return fmt.Errorf("topology anchor outside source: %s:%d:%d", at.File, at.Line, at.Column)
	}
	return nil
}

func isValidAnchorLocation(files map[string]string, at archfacts.Anchor) bool {
	return localPath(at.File) && filepath.Ext(at.File) == ".go" && at.Line >= 1 && at.Column >= 1 && files[at.File] != ""
}

func (p *TopologyEvidencePack) loadAnchorLines(ctx context.Context, lines map[string][]string, file string) ([]string, error) {
	if source, ok := lines[file]; ok {
		return source, nil
	}
	raw, err := readViewSource(ctx, p.View.Root, file)
	if err != nil {
		return nil, err
	}
	if p.View.Files[file] != digest(raw) {
		return nil, fmt.Errorf("topology source anchor changed: %s", file)
	}
	source := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	lines[file] = source
	return source, nil
}
