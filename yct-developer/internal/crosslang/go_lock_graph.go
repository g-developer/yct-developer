package crosslang

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
)

// GoPackageFile pairs a repo-relative Go source path with its raw file bytes for package-level analysis.
type GoPackageFile = protocol.GoPackageFile

// GoLockWitness records one lock-order witness between two mutex identifiers.
type GoLockWitness = protocol.GoLockWitness

// UnconditionalGoFile is the same build-neutral check used by fixed-tree analysis.
func UnconditionalGoFile(file string, src []byte) bool {
	return protocol.UnconditionalGoFile(file, src)
}

// AnalyzeFixedGoLockOrder groups unconditional Go sources from one immutable tree.
func AnalyzeFixedGoLockOrder(sources []WorkspaceSourceFile, changed map[string]bool) ([]HighLevelSignal, error) {
	return golang.AnalyzeFixedGoLockOrder(sources, changed)
}

// AnalyzeGoPackage runs single-file Go analysis across all files in a Go package together with lock-order analysis.
func AnalyzeGoPackage(files []GoPackageFile) []HighLevelSignal {
	return golang.AnalyzeGoPackage(files)
}

// ObserveGoPackage returns file and package-graph emissions before deduplication.
func ObserveGoPackage(files []GoPackageFile) []HighLevelSignal {
	return golang.ObserveGoPackage(files)
}

// AnalyzeGoPackageLockOrder runs package-level lock-order cycle detection.
func AnalyzeGoPackageLockOrder(files []GoPackageFile) []HighLevelSignal {
	return golang.AnalyzeGoPackageLockOrder(files)
}

// AnalyzeGoPackageLockOrderWithCoverage builds a package-level lock order graph across files.
func AnalyzeGoPackageLockOrderWithCoverage(files []GoPackageFile) ([]HighLevelSignal, archfacts.CoverageState) {
	return golang.AnalyzeGoPackageLockOrderWithCoverage(files)
}

func buildLockCycleSignal(cycle []string, adj map[string]map[string]golang.LockEdgeOrigin) HighLevelSignal {
	return golang.BuildLockCycleSignal(cycle, adj)
}
