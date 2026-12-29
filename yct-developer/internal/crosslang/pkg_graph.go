package crosslang

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/arch"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
)

// WorkspaceSourceFile carries a discovered repository file for package-level cross-file analysis.
type WorkspaceSourceFile = protocol.WorkspaceSourceFile

// GoImportSite is a physical source location for one edge of a Go package cycle.
type GoImportSite = protocol.GoImportSite

// AnalyzeWorkspacePackageGraph analyzes cross-file package/module dependency graphs.
func AnalyzeWorkspacePackageGraph(repoRoot string, files []WorkspaceSourceFile) []HighLevelSignal {
	return arch.AnalyzeWorkspacePackageGraph(repoRoot, files)
}

// ObserveWorkspacePackageGraph returns the graph emissions before deduplication.
func ObserveWorkspacePackageGraph(repoRoot string, files []WorkspaceSourceFile) []HighLevelSignal {
	return arch.ObserveWorkspacePackageGraph(repoRoot, files)
}

func analyzeGoPackageGraph(repoRoot string, files []WorkspaceSourceFile) []HighLevelSignal {
	return arch.AnalyzeGoPackageGraph(repoRoot, files)
}

func findDependencyCycles(adj map[string]map[string]arch.DepEdge, lang, severity, label string) []HighLevelSignal {
	return arch.FindDependencyCycles(adj, lang, severity, label)
}
