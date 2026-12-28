package policy

import (
	"fmt"
	"path/filepath"
	"strings"
)

// CanonicalRuleFamily unifies semantically overlapping Track A (post) and Track B (deep-audit)
// architecture/structural rules onto a single threshold source and deterministic dedup identity.
type CanonicalRuleFamily string

const (
	FamilyFunctionComplexity CanonicalRuleFamily = "arch.function_complexity"
	FamilyInterfaceISP       CanonicalRuleFamily = "arch.interface_isp"
	FamilyStructSRP          CanonicalRuleFamily = "arch.struct_srp"
	FamilyStrategyBranch     CanonicalRuleFamily = "arch.strategy_branch"
	FamilyDependencyBoundary CanonicalRuleFamily = "arch.dependency_boundary"
	FamilyImportFanOut       CanonicalRuleFamily = "arch.import_fan_out"
)

// StructuralThresholds holds the single-source structural and complexity defaults shared by
// Track A (internal/analyzer + internal/stages) and Track B (internal/crosslang + internal/deepaudit).
type StructuralThresholds struct {
	MaxFuncLines            int
	MaxNestingDepth         int
	MaxCyclomaticComplexity int
	MaxInterfaceMethods     int
	MaxStructFields         int
	MaxTypeMethods          int
	MaxFuncParams           int
	MaxBranchChainSwitch    int
	MaxBranchChainIfElse    int
	MaxBranchChainIfElseEq  int
	MaxFileImports          int
	MaxPkgInternalImports   int
}

// DefaultStructuralThresholds returns the single-source canonical structural thresholds.
func DefaultStructuralThresholds() StructuralThresholds {
	return StructuralThresholds{
		MaxFuncLines:            80,
		MaxNestingDepth:         4,
		MaxCyclomaticComplexity: 12,
		MaxInterfaceMethods:     5,
		MaxStructFields:         12,
		MaxTypeMethods:          15,
		MaxFuncParams:           6,
		MaxBranchChainSwitch:    5,
		MaxBranchChainIfElse:    5,
		MaxBranchChainIfElseEq:  4,
		MaxFileImports:          16,
		MaxPkgInternalImports:   12,
	}
}

// EffectiveThresholds resolves RuntimeConfig overrides on top of DefaultStructuralThresholds.
func (r RuntimeConfig) EffectiveThresholds() StructuralThresholds {
	t := DefaultStructuralThresholds()
	if r.MaxFuncLines > 0 {
		t.MaxFuncLines = r.MaxFuncLines
	}
	if r.MaxNestingDepth > 0 {
		t.MaxNestingDepth = r.MaxNestingDepth
	}
	if r.MaxStructFields > 0 {
		t.MaxStructFields = r.MaxStructFields
	}
	if r.MaxTypeMethods > 0 {
		t.MaxTypeMethods = r.MaxTypeMethods
	}
	if r.MaxFuncParams > 0 {
		t.MaxFuncParams = r.MaxFuncParams
	}
	return t
}

// CanonicalFamilySpec defines the authoritative mapping between Track A rule IDs and Track B signal IDs.
type CanonicalFamilySpec struct {
	Family         CanonicalRuleFamily
	TrackARules    []string
	TrackBSignals  []string
	SymbolScoped   bool // true => dedup key scopes by (family, file, normalized symbol); false => also includes line
	ThresholdLabel string
}

var canonicalFamilySpecs = []CanonicalFamilySpec{
	{
		Family:         FamilyFunctionComplexity,
		TrackARules:    []string{RuleFunctionComplexityWarn},
		TrackBSignals:  []string{"arch_overlong_function", "arch_high_cyclomatic_complexity"},
		SymbolScoped:   true,
		ThresholdLabel: "max_func_lines=80, max_nesting_depth=4, max_cyclomatic_complexity=12",
	},
	{
		Family:         FamilyInterfaceISP,
		TrackARules:    []string{RuleLargeInterfaceISP},
		TrackBSignals:  []string{"arch_interface_bloat"},
		SymbolScoped:   true,
		ThresholdLabel: "max_interface_methods=5 (>5)",
	},
	{
		Family:         FamilyStructSRP,
		TrackARules:    []string{RuleGodStructSRP},
		TrackBSignals:  []string{"arch_god_struct"},
		SymbolScoped:   true,
		ThresholdLabel: "max_struct_fields=12, max_type_methods=15",
	},
	{
		Family:         FamilyStrategyBranch,
		TrackARules:    []string{RuleStrategyBranchSmell},
		TrackBSignals:  []string{"arch_large_branch_chain"},
		SymbolScoped:   false,
		ThresholdLabel: "switch>=5, if_else>=5 (eq_chain>=4)",
	},
	{
		Family:         FamilyDependencyBoundary,
		TrackARules:    []string{RuleDependencyLayerRisk},
		TrackBSignals:  []string{"arch_cross_layer_coupling"},
		SymbolScoped:   false,
		ThresholdLabel: "layer_rules + cross_module_storage + pkg_import_cycles",
	},
	{
		Family:         FamilyImportFanOut,
		TrackARules:    nil,
		TrackBSignals:  []string{"arch_excessive_fan_out"},
		SymbolScoped:   true,
		ThresholdLabel: "max_file_imports=16, max_pkg_internal_imports=12",
	},
}

var (
	ruleToCanonicalFamily   map[string]CanonicalFamilySpec
	signalToCanonicalFamily map[string]CanonicalFamilySpec
)

func init() {
	ruleToCanonicalFamily = make(map[string]CanonicalFamilySpec, len(canonicalFamilySpecs))
	signalToCanonicalFamily = make(map[string]CanonicalFamilySpec, len(canonicalFamilySpecs)*2)
	for _, spec := range canonicalFamilySpecs {
		for _, r := range spec.TrackARules {
			ruleToCanonicalFamily[r] = spec
		}
		for _, s := range spec.TrackBSignals {
			signalToCanonicalFamily[s] = spec
		}
	}
}

// AllCanonicalFamilies returns a copy of the single-source canonical family table.
func AllCanonicalFamilies() []CanonicalFamilySpec {
	out := make([]CanonicalFamilySpec, len(canonicalFamilySpecs))
	copy(out, canonicalFamilySpecs)
	return out
}

// CanonicalFamilyForRule resolves a Track A policy rule ID to its canonical family, if any.
func CanonicalFamilyForRule(ruleID string) (CanonicalFamilySpec, bool) {
	spec, ok := ruleToCanonicalFamily[strings.TrimSpace(ruleID)]
	return spec, ok
}

// CanonicalFamilyForSignal resolves a Track B cross-language signal ID to its canonical family, if any.
func CanonicalFamilyForSignal(signalID string) (CanonicalFamilySpec, bool) {
	spec, ok := signalToCanonicalFamily[strings.TrimSpace(signalID)]
	return spec, ok
}

// NormalizeCanonicalSymbol strips pointer/receiver syntax and path prefixes so Track A
// symbols (`(*Svc).Handle`, `Handle`, `import:net/http`) and Track B symbols (`Svc.Handle`,
// `Handle`, `import:net/http`) produce identical dedup keys for the same site.
func NormalizeCanonicalSymbol(sym string) string {
	s := strings.TrimSpace(sym)
	if s == "" {
		return "<root>"
	}
	s = strings.TrimPrefix(s, "import:")
	s = strings.Trim(s, `"`)
	// Strip Go receiver wrappers like `(*Service).Handle` -> `Service.Handle`
	if strings.HasPrefix(s, "(") {
		if idx := strings.Index(s, ")."); idx > 1 {
			recv := strings.TrimSpace(strings.TrimPrefix(s[1:idx], "*"))
			rest := strings.TrimSpace(s[idx+2:])
			if recv != "" && rest != "" {
				s = recv + "." + rest
			}
		}
	}
	s = strings.TrimPrefix(s, "*")
	return s
}

// ShortCanonicalSymbol returns the unqualified method/function suffix (e.g. `Svc.Handle` -> `Handle`)
// used when Track A emits an unqualified function name while Track B emits `Recv.Method` on the same anchor.
func ShortCanonicalSymbol(sym string) string {
	norm := NormalizeCanonicalSymbol(sym)
	if strings.Contains(norm, "/") {
		return norm
	}
	if dot := strings.LastIndex(norm, "."); dot >= 0 && dot+1 < len(norm) {
		return norm[dot+1:]
	}
	return norm
}

// BuildCanonicalDedupKey constructs a deterministic deduplication key shared by Track A and Track B.
// For symbol-scoped families (function complexity, interface ISP, struct SRP, import fan-out),
// the key omits line numbers so line-start drift between AST nodes still collapses cleanly.
// For line-scoped families (strategy branch, dependency boundary), line is included to distinguish
// multiple independent switches or forbidden imports in the same function/file.
func BuildCanonicalDedupKey(family CanonicalRuleFamily, file, symbol string, line int, symbolScoped bool) string {
	normFile := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(strings.TrimSpace(file)), "./"))
	if normFile == "." {
		normFile = ""
	}
	normSym := ShortCanonicalSymbol(symbol)
	if family == FamilyDependencyBoundary {
		normSym = NormalizeCanonicalSymbol(symbol)
		// Track A uses import path as Symbol while Track B uses "import:<path>" or "import";
		// line-anchoring on the exact import/call line keeps cross-track matching exact even if symbol phrasing differs.
		if line > 0 {
			return fmt.Sprintf("%s|%s|L%d", family, normFile, line)
		}
		return fmt.Sprintf("%s|%s|%s", family, normFile, normSym)
	}
	if symbolScoped {
		return fmt.Sprintf("%s|%s|%s", family, normFile, normSym)
	}
	return fmt.Sprintf("%s|%s|%s|L%d", family, normFile, normSym, line)
}
