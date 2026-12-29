package pack

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph/view"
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
	View        view.GoView                            `json:"view"`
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
	meta          *SourceCoverage
	semantic      bool
	expectedGoEnv *view.GoEnvSource
}

func Generate(ctx context.Context, repo, module string, loads *analyzer.GoLoads, rt policy.RuntimeConfig) (*TopologyEvidencePack, error) {
	return GenerateRaw(ctx, repo, module, loads, rt, nil, false)
}

func GenerateRaw(ctx context.Context, repo, module string, loads *analyzer.GoLoads, rt policy.RuntimeConfig, meta *SourceCoverage, semantic bool) (*TopologyEvidencePack, error) {
	return generateView(ctx, viewGenerateOptions{
		repo: repo, module: module, loads: loads, rt: rt, meta: meta, semantic: semantic,
	})
}

func generateView(ctx context.Context, opts viewGenerateOptions) (*TopologyEvidencePack, error) {
	var goEnv *view.GoEnvSource
	if opts.expectedGoEnv != nil {
		goEnv = new(view.GoEnvSource)
	}
	gv, err := captureAndVerifyGoEnv(ctx, opts.repo, opts.module, goEnv, opts.expectedGoEnv)
	if err != nil {
		return nil, err
	}
	ws, facts, err := loadWorkspaceAndFacts(ctx, &gv, opts)
	if err != nil {
		return nil, err
	}
	pack, err := buildTopologyPack(gv, ws, facts, opts.rt)
	if err != nil {
		return nil, err
	}
	if err := pack.verifyViewAndGoEnv(ctx, opts.repo, opts.rt, goEnv); err != nil {
		return nil, err
	}
	if opts.expectedGoEnv != nil {
		if err := opts.expectedGoEnv.RequireSame(*goEnv); err != nil {
			return nil, err
		}
	}
	if opts.meta != nil {
		*opts.meta = newSourceCoverage(ws, facts, gv)
	}
	return pack, nil
}

func captureAndVerifyGoEnv(ctx context.Context, repo, module string, goEnv, expectedGoEnv *view.GoEnvSource) (view.GoView, error) {
	gv, err := view.CaptureView(ctx, repo, module, goEnv)
	if err != nil {
		return view.GoView{}, view.NewVerificationError("go_view_capture", err)
	}
	if expectedGoEnv != nil {
		if err := expectedGoEnv.RequireSame(*goEnv); err != nil {
			return view.GoView{}, err
		}
	}
	return gv, nil
}

func loadWorkspaceAndFacts(ctx context.Context, gv *view.GoView, opts viewGenerateOptions) (*analyzer.GoWorkspace, archfacts.Go, error) {
	loads := opts.loads
	if loads == nil {
		loads = analyzer.NewGoLoads(ctx)
	}
	if err := ctx.Err(); err != nil {
		return nil, archfacts.Go{}, view.NewVerificationError("go_package_load", err)
	}
	ws := loads.Workspace(filepath.Join(gv.Root, opts.module))
	if err := ctx.Err(); err != nil {
		return nil, archfacts.Go{}, view.NewVerificationError("go_package_load", err)
	}
	embedded, err := view.CollectEmbeddedFiles(ctx, gv.Root, ws)
	if err != nil {
		return nil, archfacts.Go{}, err
	}
	gv.EmbeddedFiles = embedded
	collect := archfacts.GoWorkspace
	if opts.semantic {
		collect = archfacts.GoWorkspaceWithSemanticFacts
	}
	return ws, collect(gv.Root, ws, opts.rt), nil
}

func buildTopologyPack(gv view.GoView, ws *analyzer.GoWorkspace, facts archfacts.Go, rt policy.RuntimeConfig) (*TopologyEvidencePack, error) {
	limitations, err := gv.CheckLoaded(ws, facts.TypeCoverage)
	if err != nil {
		return nil, err
	}
	limitations = append(limitations, facts.Unknown...)
	slices.Sort(limitations)
	pack := &TopologyEvidencePack{
		Version: PackVersion, View: gv, Classifier: classifierID(rt),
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
	return view.Digest(raw)
}

type VerifiedPack struct {
	pack          *TopologyEvidencePack
	source        *SourceCoverage
	goEnv         *view.GoEnvSource
	ruleRevision  string
	strictProofs  map[string]resolutionProof
	strictReviews []crosslang.AnchorObligationResolution
}

func Write(path string, pack *TopologyEvidencePack) error {
	return WritePack(path, ".yct-topology-*", pack)
}

func WritePack(path, pattern string, pack any) error {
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
	return view.Digest(raw)
}
