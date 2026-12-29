package crosslang

import "github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/adapters/java"

// AnalyzeJavaFile extracts cross-language signals from Java source using structural heuristics.
func AnalyzeJavaFile(relPath string, src []byte) []HighLevelSignal {
	return java.AnalyzeJavaFile(relPath, src)
}

// AnalyzeJavaJDBCEvidence extracts Java JDBC resource-management evidence signals.
func AnalyzeJavaJDBCEvidence(relPath string, src []byte) ([]HighLevelSignal, map[string]bool) {
	return java.AnalyzeJavaJDBCEvidence(relPath, src)
}

func inspectJavaConnPool(cfg java.JavaConnPoolConfig) {
	java.InspectJavaConnPool(cfg)
}
