package crosslang

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/infra"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/sql"
)

// InfraKind classifies recognized infrastructure configuration files.
type InfraKind = protocol.InfraKind

const (
	InfraUnknown       = protocol.InfraUnknown
	InfraDockerfile    = protocol.InfraDockerfile
	InfraDockerCompose = protocol.InfraDockerCompose
	InfraNginx         = protocol.InfraNginx
	InfraKubernetes    = protocol.InfraKubernetes
	InfraSQL           = protocol.InfraSQL
	InfraSysctl        = protocol.InfraSysctl

	ComposeStopSignalCapability = protocol.ComposeStopSignalCapability
)

// DetectInfraKind identifies whether relPath/src belongs to one of the 6 supported infra config types.
func DetectInfraKind(relPath string, src []byte) InfraKind {
	return infra.DetectInfraKind(relPath, src)
}

// AnalyzeInfraFile runs the matching infrastructure thin adapter and emits anchored HighLevelSignals.
func AnalyzeInfraFile(relPath string, src []byte) []HighLevelSignal {
	return infra.AnalyzeInfraFile(relPath, src)
}

// ObserveLegacyConfig returns evidence only for the locally parsed producer scope.
func ObserveLegacyConfig(root, file string, src []byte) (string, []HighLevelSignal, map[string]int) {
	return infra.ObserveLegacyConfig(root, file, src)
}

func analyzeInfraFile(relPath string, src []byte, readRelated func(string) ([]byte, error), gap func(InfraScopeGap), fact func(archfacts.InfraFact)) []HighLevelSignal {
	return infra.AnalyzeInfraFileWithCoverage(relPath, src, readRelated, gap, fact)
}

func analyzeDockerCompose(relPath string, src []byte, readRelated func(string) ([]byte, error), observe func(string)) []HighLevelSignal {
	return infra.AnalyzeDockerCompose(relPath, src, readRelated, observe)
}

func analyzeDockerfile(relPath string, src []byte, gap func(InfraScopeGap), fact func(archfacts.InfraFact)) []HighLevelSignal {
	return infra.AnalyzeDockerfile(relPath, src, gap, fact)
}

func analyzeKubernetesYAML(relPath string, src []byte, observe func(string), gap func(InfraScopeGap), fact func(archfacts.InfraFact)) []HighLevelSignal {
	return infra.AnalyzeKubernetesYAML(relPath, src, observe, gap, fact)
}

func analyzeNginxConf(relPath string, src []byte, observe func(string), gap func(InfraScopeGap), fact func(archfacts.InfraFact)) []HighLevelSignal {
	return infra.AnalyzeNginxConf(relPath, src, observe, gap, fact)
}

func analyzeSQLInfra(relPath string, src []byte) []HighLevelSignal {
	return sql.AnalyzeSQLInfra(relPath, src)
}

func analyzeSysctlConf(relPath string, src []byte) []HighLevelSignal {
	return infra.AnalyzeSysctlConf(relPath, src)
}
