package crosslang

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/infra"
)

func analyzeNginxProxyScopes(file string, blocks []*infra.NginxDirective, report func(InfraScopeGap), fact func(archfacts.InfraFact)) []HighLevelSignal {
	return infra.AnalyzeNginxProxyScopes(file, blocks, report, fact)
}
