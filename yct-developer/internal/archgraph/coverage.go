package archgraph

import (
	"context"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"golang.org/x/tools/go/packages"
)

type sourceCoverage struct {
	facts            archfacts.Go
	pkgs             map[string]*packages.Package
	build            []string
	globalIncomplete bool
}

func newSourceCoverage(ws *analyzer.GoWorkspace, facts archfacts.Go, view GoView) sourceCoverage {
	out := sourceCoverage{
		facts: facts, pkgs: make(map[string]*packages.Package), build: view.parameters,
		globalIncomplete: ws.Err != nil,
	}
	for _, pkg := range ws.Packages {
		out.pkgs[pkg.PkgPath] = pkg
	}
	return out
}

func GenerateWithCoverage(ctx context.Context, repo, module string, loads *analyzer.GoLoads, rt policy.RuntimeConfig) (*TopologyEvidencePack, []archfacts.Coverage, error) {
	var source sourceCoverage
	pack, err := generate(ctx, repo, module, loads, rt, &source, false)
	if err != nil {
		return nil, nil, err
	}
	return pack, source.coverage(), nil
}

func (s *sourceCoverage) coverage() []archfacts.Coverage {
	out := make([]archfacts.Coverage, 0, len(s.pkgs))
	for pkg, state := range s.facts.TypeCoverage {
		out = append(out, archfacts.Coverage{Predicate: "go-types", Subject: pkg, State: state})
	}
	slices.SortFunc(out, func(a, b archfacts.Coverage) int { return strings.Compare(a.Subject, b.Subject) })
	return out
}

func (s *sourceCoverage) completePackage(name string) bool {
	if s.globalIncomplete || s.facts.TypeCoverage[name] != archfacts.Complete {
		return false
	}
	seen := make(map[*packages.Package]bool)
	return s.completePackageNode(s.pkgs[name], seen)
}

func (s *sourceCoverage) completePackageNode(pkg *packages.Package, seen map[*packages.Package]bool) bool {
	if !isTypedPackageValid(pkg) {
		return false
	}
	if seen[pkg] {
		return true
	}
	seen[pkg] = true
	if state, local := s.facts.TypeCoverage[pkg.PkgPath]; local && state != archfacts.Complete {
		return false
	}
	for _, dep := range pkg.Imports {
		if !s.completePackageNode(dep, seen) {
			return false
		}
	}
	return true
}

func isTypedPackageValid(pkg *packages.Package) bool {
	return pkg != nil && pkg.Types != nil && !pkg.IllTyped && len(pkg.Errors) == 0
}

func (s *sourceCoverage) completeFinding(f Finding) bool {
	for _, at := range f.WitnessAnchors {
		if !s.completePackage(s.facts.FilePackages[at.File]) {
			return false
		}
	}
	return len(f.WitnessAnchors) > 0
}
