package crosslang

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/linux"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
)

const GoDirectLoopSpawnCapability = protocol.GoDirectLoopSpawnCapability

// AnalyzeGoFile extracts cross-language high-level signals across all 6 domains from Go source using go/ast.
func AnalyzeGoFile(relPath string, src []byte) []HighLevelSignal {
	return golang.AnalyzeGoFile(relPath, src)
}

func analyzeGoFileWithOwnership(relPath string, src []byte, ownership *TableOwnershipIndex) ([]HighLevelSignal, archfacts.CoverageState) {
	return golang.AnalyzeGoFileWithOwnership(relPath, src, ownership)
}

func inspectGoCircuitBreakerState(env astutil.GoInspectEnv) {
	golang.InspectGoCircuitBreakerState(env)
}

func inspectGoConcurrencySignals(env astutil.GoInspectEnv, lockBearingTypes map[string]bool) {
	golang.InspectGoConcurrencySignals(env, lockBearingTypes)
}

func inspectGoForeignSchemaSQL(in golang.ForeignSQLInspectInput) {
	golang.InspectGoForeignSchemaSQL(in)
}

func inspectGoHTTPBodyDrain(env astutil.GoInspectEnv) {
	golang.InspectGoHTTPBodyDrain(env)
}

func inspectGoLinuxSignals(env astutil.GoInspectEnv) {
	linux.InspectGoLinuxSignals(env)
}

func inspectGoMutexAndLifecycleSignals(env astutil.GoInspectEnv, lockBearingTypes map[string]bool) {
	golang.InspectGoMutexAndLifecycleSignals(env, lockBearingTypes)
}

func inspectGoNetworkSignals(env astutil.GoInspectEnv) {
	golang.InspectGoNetworkSignals(env)
}

func inspectGoPipelineSignals(env astutil.GoInspectEnv) {
	golang.InspectGoPipelineSignals(env)
}

func inspectGoRetryAmplification(env astutil.GoInspectEnv) {
	golang.InspectGoRetryAmplification(env)
}
