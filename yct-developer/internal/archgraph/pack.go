package archgraph

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

const PackVersion = "go-topology/1"

type Coverage = archfacts.Coverage

// Revise when the production topology predicates in deriveFindings change.
const topologyPredicateVersion = "1"

type Finding struct {
	ID             string             `json:"id"`
	Kind           string             `json:"kind"`
	Subject        string             `json:"subject"`
	WitnessAnchors []archfacts.Anchor `json:"witness_anchors"`
}

type TopologyEvidencePack struct {
	Version     string                                 `json:"version"`
	View        GoView                                 `json:"view"`
	Classifier  string                                 `json:"classifier_sha256"`
	SourceFiles []string                               `json:"source_files"`
	Identity    string                                 `json:"identity"`
	Limitations []string                               `json:"limitations"`
	Topology    Topology                               `json:"topology"`
	Findings    []Finding                              `json:"findings"`
	Reviews     []crosslang.AnchorObligationResolution `json:"reviews"`
}

type viewGenerateOptions struct {
	repo          string
	module        string
	loads         *analyzer.GoLoads
	rt            policy.RuntimeConfig
	meta          *sourceCoverage
	semantic      bool
	expectedGoEnv *goEnvSource
}

func Generate(ctx context.Context, repo, module string, loads *analyzer.GoLoads, rt policy.RuntimeConfig) (*TopologyEvidencePack, error) {
	return generate(ctx, repo, module, loads, rt, nil, false)
}

func generate(ctx context.Context, repo, module string, loads *analyzer.GoLoads, rt policy.RuntimeConfig, meta *sourceCoverage, semantic bool) (*TopologyEvidencePack, error) {
	return generateView(ctx, viewGenerateOptions{
		repo: repo, module: module, loads: loads, rt: rt, meta: meta, semantic: semantic,
	})
}

func generateView(ctx context.Context, opts viewGenerateOptions) (*TopologyEvidencePack, error) {
	var goEnv *goEnvSource
	if opts.expectedGoEnv != nil {
		goEnv = new(goEnvSource)
	}
	view, err := captureAndVerifyGoEnv(ctx, opts.repo, opts.module, goEnv, opts.expectedGoEnv)
	if err != nil {
		return nil, err
	}
	ws, facts, err := loadWorkspaceAndFacts(ctx, &view, opts)
	if err != nil {
		return nil, err
	}
	pack, err := buildTopologyPack(view, ws, facts, opts.rt)
	if err != nil {
		return nil, err
	}
	if err := pack.verifyViewAndGoEnv(ctx, opts.repo, opts.rt, goEnv); err != nil {
		return nil, err
	}
	if opts.expectedGoEnv != nil {
		if err := opts.expectedGoEnv.requireSame(*goEnv); err != nil {
			return nil, err
		}
	}
	if opts.meta != nil {
		*opts.meta = newSourceCoverage(ws, facts, view)
	}
	return pack, nil
}

func captureAndVerifyGoEnv(ctx context.Context, repo, module string, goEnv, expectedGoEnv *goEnvSource) (GoView, error) {
	view, err := captureView(ctx, repo, module, goEnv)
	if err != nil {
		return GoView{}, verificationError("go_view_capture", err)
	}
	if expectedGoEnv != nil {
		if err := expectedGoEnv.requireSame(*goEnv); err != nil {
			return GoView{}, err
		}
	}
	return view, nil
}

func loadWorkspaceAndFacts(ctx context.Context, view *GoView, opts viewGenerateOptions) (*analyzer.GoWorkspace, archfacts.Go, error) {
	loads := opts.loads
	if loads == nil {
		loads = analyzer.NewGoLoads(ctx)
	}
	if err := ctx.Err(); err != nil {
		return nil, archfacts.Go{}, verificationError("go_package_load", err)
	}
	ws := loads.Workspace(filepath.Join(view.Root, opts.module))
	if err := ctx.Err(); err != nil {
		return nil, archfacts.Go{}, verificationError("go_package_load", err)
	}
	embedded, err := collectEmbeddedFiles(ctx, view.Root, ws)
	if err != nil {
		return nil, archfacts.Go{}, err
	}
	view.EmbeddedFiles = embedded
	collect := archfacts.GoWorkspace
	if opts.semantic {
		collect = archfacts.GoWorkspaceWithSemanticFacts
	}
	return ws, collect(view.Root, ws, opts.rt), nil
}

func buildTopologyPack(view GoView, ws *analyzer.GoWorkspace, facts archfacts.Go, rt policy.RuntimeConfig) (*TopologyEvidencePack, error) {
	limitations, err := view.checkLoaded(ws, facts.TypeCoverage)
	if err != nil {
		return nil, err
	}
	limitations = append(limitations, facts.Unknown...)
	slices.Sort(limitations)
	pack := &TopologyEvidencePack{
		Version: PackVersion, View: view, Classifier: classifierID(rt),
		Limitations: slices.Compact(limitations), Topology: Build(facts), SourceFiles: facts.Files,
	}
	slices.Sort(pack.SourceFiles)
	pack.SourceFiles = slices.Compact(pack.SourceFiles)
	pack.Identity = pack.identity()
	pack.Findings = pack.deriveFindings()
	return pack, nil
}

func classifierID(rt policy.RuntimeConfig) string {
	raw, _ := json.Marshal(rt.ThirdPartyDirs)
	return digest(raw)
}

type VerifiedPack struct {
	pack          *TopologyEvidencePack
	source        *sourceCoverage
	goEnv         *goEnvSource
	ruleRevision  string
	strictProofs  map[string]resolutionProof
	strictReviews []crosslang.AnchorObligationResolution
}

// VerificationError identifies the failed stage without exposing its input.
type VerificationError struct {
	Stage string
	cause error
}

func (e *VerificationError) Error() string { return e.cause.Error() }
func (e *VerificationError) Unwrap() error { return e.cause }

func verificationError(stage string, err error) error {
	return &VerificationError{Stage: stage, cause: err}
}

func Write(path string, pack *TopologyEvidencePack) error {
	return writePack(path, ".yct-topology-*", pack)
}

func writePack(path, pattern string, pack any) error {
	f, err := os.CreateTemp(filepath.Dir(path), pattern)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	writeErr := enc.Encode(pack)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (p TopologyEvidencePack) identity() string {
	p.Identity = ""
	p.Findings = nil
	p.Reviews = nil
	raw, _ := json.Marshal(p)
	return digest(raw)
}
