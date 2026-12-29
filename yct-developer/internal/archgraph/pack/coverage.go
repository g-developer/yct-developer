package pack

import (
	"context"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"golang.org/x/tools/go/packages"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph/view"
)

type SourceCoverage struct {
	facts            archfacts.Go
	pkgs             map[string]*packages.Package
	build            []string
	globalIncomplete bool
}

func newSourceCoverage(ws *analyzer.GoWorkspace, facts archfacts.Go, gv view.GoView) SourceCoverage {
	out := SourceCoverage{
		facts: facts, pkgs: make(map[string]*packages.Package), build: gv.Parameters(),
		globalIncomplete: ws.Err != nil,
	}
	for _, pkg := range ws.Packages {
		out.pkgs[pkg.PkgPath] = pkg
	}
	return out
}

func GenerateWithCoverage(ctx context.Context, repo, module string, loads *analyzer.GoLoads, rt policy.RuntimeConfig) (*TopologyEvidencePack, []archfacts.Coverage, error) {
	var source SourceCoverage
	pack, err := GenerateRaw(ctx, repo, module, loads, rt, &source, false)
	if err != nil {
		return nil, nil, err
	}
	return pack, source.Coverage(), nil
}

// Facts returns the underlying typed Go facts captured for this source coverage snapshot.
func (s *SourceCoverage) Facts() archfacts.Go { return s.facts }

func (s *SourceCoverage) Coverage() []archfacts.Coverage {
	out := make([]archfacts.Coverage, 0, len(s.pkgs))
	for pkg, state := range s.facts.TypeCoverage {
		out = append(out, archfacts.Coverage{Predicate: "go-types", Subject: pkg, State: state})
	}
	slices.SortFunc(out, func(a, b archfacts.Coverage) int { return strings.Compare(a.Subject, b.Subject) })
	return out
}

func (s *SourceCoverage) completePackage(name string) bool {
	if s.globalIncomplete || s.facts.TypeCoverage[name] != archfacts.Complete {
		return false
	}
	seen := make(map[*packages.Package]bool)
	return s.completePackageNode(s.pkgs[name], seen)
}

func (s *SourceCoverage) completePackageNode(pkg *packages.Package, seen map[*packages.Package]bool) bool {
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

func (s *SourceCoverage) completeFinding(f Finding) bool {
	for _, at := range f.WitnessAnchors {
		if !s.completePackage(s.facts.FilePackages[at.File]) {
			return false
		}
	}
	return len(f.WitnessAnchors) > 0
}
