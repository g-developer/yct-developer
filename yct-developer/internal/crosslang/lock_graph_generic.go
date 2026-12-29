package crosslang

import "github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/generic"

func detectInterProcLockCycles(
	relPath, adapterKind string,
	funcs []*generic.GenericFuncLockInfo,
	snippetAt func(int) string,
) []HighLevelSignal {
	return generic.DetectInterProcLockCycles(relPath, adapterKind, funcs, snippetAt)
}
