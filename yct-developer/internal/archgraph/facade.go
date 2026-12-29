// Package archgraph builds consumer views from resolved architecture facts.
package archgraph

import (
	"context"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph/pack"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph/rules"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph/view"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

const (
	InfraSemanticGraphVersion = rules.InfraSemanticGraphVersion
	PackVersion               = pack.PackVersion
	ResolutionVersion         = pack.ResolutionVersion
	SemanticGraphVersion      = rules.SemanticGraphVersion
)

type (
	GoView            = view.GoView
	VerificationError = view.VerificationError

	ConcreteDependency     = pack.ConcreteDependency
	Coverage               = pack.Coverage
	EnumDispatch           = pack.EnumDispatch
	FileFacts              = pack.FileFacts
	Finding                = pack.Finding
	IOPath                 = pack.IOPath
	ImportSCC              = pack.ImportSCC
	ProtocolInterpretation = pack.ProtocolInterpretation
	ResolutionBinding      = pack.ResolutionBinding
	RoleEvidence           = pack.RoleEvidence
	Scope                  = pack.Scope
	ScopedFact             = pack.ScopedFact
	StateScope             = pack.StateScope
	StateSite              = pack.StateSite
	Topology               = pack.Topology
	TopologyEvidencePack   = pack.TopologyEvidencePack
	VerifiedPack           = pack.VerifiedPack

	BoundaryAssessment         = rules.BoundaryAssessment
	DependencyAssessment       = rules.DependencyAssessment
	DispatchEvidence           = rules.DispatchEvidence
	DispatchSite               = rules.DispatchSite
	FileCloseResultEvidence    = rules.FileCloseResultEvidence
	InfraSemanticGraph         = rules.InfraSemanticGraph
	InterfaceConsumer          = rules.InterfaceConsumer
	LoopFileCloseEvidence      = rules.LoopFileCloseEvidence
	PackageComponents          = rules.PackageComponents
	PoolConfigEvidence         = rules.PoolConfigEvidence
	PostconditionAssessment    = rules.PostconditionAssessment
	ProgramEntity              = rules.ProgramEntity
	ReceiverComponents         = rules.ReceiverComponents
	ResponsibilityCandidate    = rules.ResponsibilityCandidate
	ResponsibilityClusterFacts = rules.ResponsibilityClusterFacts
	ResponsibilityComponent    = rules.ResponsibilityComponent
	ResponsibilityFieldUse     = rules.ResponsibilityFieldUse
	ResponsibilitySite         = rules.ResponsibilitySite
	SQLHTTPOrderEvidence       = rules.SQLHTTPOrderEvidence
	SemanticAuditCandidate     = rules.SemanticAuditCandidate
	SemanticEdge               = rules.SemanticEdge
	SemanticGraph              = rules.SemanticGraph
	SubprocessContextEvidence  = rules.SubprocessContextEvidence
	TypeBranchEvidence         = rules.TypeBranchEvidence
)

func Generate(ctx context.Context, repo, module string, loads *analyzer.GoLoads, rt policy.RuntimeConfig) (*TopologyEvidencePack, error) {
	return pack.Generate(ctx, repo, module, loads, rt)
}

func GenerateWithCoverage(ctx context.Context, repo, module string, loads *analyzer.GoLoads, rt policy.RuntimeConfig) (*TopologyEvidencePack, []archfacts.Coverage, error) {
	return pack.GenerateWithCoverage(ctx, repo, module, loads, rt)
}

func GenerateWithSemanticGraph(ctx context.Context, repo, module string, loads *analyzer.GoLoads, rt policy.RuntimeConfig) (*TopologyEvidencePack, *SemanticGraph, error) {
	return rules.GenerateWithSemanticGraph(ctx, repo, module, loads, rt)
}

func Write(path string, p *TopologyEvidencePack) error {
	return pack.Write(path, p)
}

func WriteSemanticGraph(path string, graph *SemanticGraph) error {
	return rules.WriteSemanticGraph(path, graph)
}

func ConditionalIO(facts archfacts.Go) []IOPath {
	return pack.ConditionalIO(facts)
}

// ProjectInfraFacts uses the shared vocabulary for declarations in scanned files.
func ProjectInfraFacts(facts []archfacts.InfraFact) *InfraSemanticGraph {
	return rules.ProjectInfraFacts(facts)
}

func Build(facts archfacts.Go) Topology {
	return pack.Build(facts)
}

func Read(ctx context.Context, root, path string, rt policy.RuntimeConfig) (*VerifiedPack, error) {
	return pack.Read(ctx, root, path, rt)
}

// ReadScoped rederives typed evidence for the explicit pack before using its
// package coverage or accepting a scoped review.
func ReadScoped(ctx context.Context, root, path string, rt policy.RuntimeConfig, ruleRevision string) (*VerifiedPack, error) {
	return pack.ReadScoped(ctx, root, path, rt, ruleRevision)
}
