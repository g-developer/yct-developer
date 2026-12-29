package crosslang

import (
	"go/ast"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/perf"
)

func inspectGoConnPoolSignals(env astutil.GoInspectEnv) {
	perf.InspectGoConnPoolSignals(env)
}

func inspectGoPhase3AlgorithmSignals(env astutil.GoInspectEnv, loop ast.Stmt, body *ast.BlockStmt, knownSource string) {
	perf.InspectGoPhase3AlgorithmSignals(env, loop, body, knownSource)
}

func inspectGoPoolLifecycleSignals(env astutil.GoInspectEnv, body *ast.BlockStmt) {
	perf.InspectGoPoolLifecycleSignals(env, body)
}

func inspectGoPreallocAndHotLoopSignals(env astutil.GoInspectEnv) {
	perf.InspectGoPreallocAndHotLoopSignals(env)
}
