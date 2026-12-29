package crosslang

import "github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/generic"

func inspectGenericPipelineExtras(
	sym string,
	startLine int,
	bodyLines []string,
	bodyLow string,
	emit func(generic.GenericPipelineFinding),
) {
	generic.InspectGenericPipelineExtras(sym, startLine, bodyLines, bodyLow, emit)
}
