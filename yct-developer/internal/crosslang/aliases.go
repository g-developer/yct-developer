package crosslang

import (
	"context"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/arch"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/bridge"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/generic"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/sql"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
)

// Exported type aliases preserved across subpackages.
type (
	TrackAFindingView          = protocol.TrackAFindingView
	UnifiedFinding             = protocol.UnifiedFinding
	TrackBAnchorObligation     = protocol.TrackBAnchorObligation
	AnchorVerdict              = protocol.AnchorVerdict
	AnchorObligationResolution = protocol.AnchorObligationResolution
	AnchorClosureValidation    = protocol.AnchorClosureValidation
	InfraScopeGap              = protocol.InfraScopeGap
	RuntimeSelection           = bridge.RuntimeSelection
	TableOwnershipIndex        = sql.TableOwnershipIndex
)

// Exported constants preserved across subpackages.
const (
	VerdictSafe     = protocol.VerdictSafe
	VerdictViolated = protocol.VerdictViolated
	VerdictDeferred = protocol.VerdictDeferred

	SigGoRequestFanout         = protocol.SigGoRequestFanout
	SigGoSpawnRecovery         = protocol.SigGoSpawnRecovery
	SigGoRequestContext        = protocol.SigGoRequestContext
	SigGoMetricCardinality     = protocol.SigGoMetricCardinality
	SigGoDomainAmbient         = protocol.SigGoDomainAmbient
	SigGoTransactionRetry      = protocol.SigGoTransactionRetry
	SigGoMiddlewareOrder       = protocol.SigGoMiddlewareOrder
	SigGoLogicClone            = protocol.SigGoLogicClone
	SigSQLMigrationDrop        = protocol.SigSQLMigrationDrop
	SigSQLMigrationNotNull     = protocol.SigSQLMigrationNotNull
	SigSQLMigrationIndex       = protocol.SigSQLMigrationIndex
	SigSQLTriggerJSONBWriteAmp = protocol.SigSQLTriggerJSONBWriteAmp
)

// Unexported bridge signal ID aliases used by root projection rules and root tests.
const (
	phase3PythonAsyncSignal    = bridge.PythonAsyncSignal
	phase3PythonResourceSignal = bridge.PythonResourceSignal
	phase3PythonBoundarySignal = bridge.PythonBoundarySignal
	phase3TypeScriptBoundary   = bridge.TypeScriptBoundarySignal
	phase3TypeScriptEffect     = bridge.TypeScriptEffectSignal
	phase3TypeScriptUnknown    = bridge.TypeScriptUnknownSignal
	phase3JavaLayeredSignal    = bridge.JavaLayeredSignal
	phase3JavaSpringSignal     = bridge.JavaSpringSignal
	phase3JavaExceptionSignal  = bridge.JavaExceptionSignal
	phase3DistributedSignal    = bridge.DistributedSignal
	phase3PersistenceSignal    = bridge.PersistenceSignal
)

// PopulateCanonicalMeta annotates a HighLevelSignal with its CanonicalFamily and DedupKey.
func PopulateCanonicalMeta(s *HighLevelSignal) {
	protocol.PopulateCanonicalMeta(s)
}

// DeduplicateSignals populates canonical metadata and deterministically folds duplicate/stacked signals.
func DeduplicateSignals(signals []HighLevelSignal) []HighLevelSignal {
	return protocol.DeduplicateSignals(signals)
}

// MergeTrackAAndTrackB combines Track A findings and Track B signals into a deduplicated list.
func MergeTrackAAndTrackB(trackA []TrackAFindingView, trackB []HighLevelSignal) []UnifiedFinding {
	return protocol.MergeTrackAAndTrackB(trackA, trackB)
}

// ValidateAnchorResolutions strictly enforces Track B mandatory anchor evidence closure.
func ValidateAnchorResolutions(repoRoot string, obligations []TrackBAnchorObligation, resolutions []AnchorObligationResolution) AnchorClosureValidation {
	return protocol.ValidateAnchorResolutions(repoRoot, obligations, resolutions)
}

// BindSignalsToLangAgnosticCards maps signals to active cards.
func BindSignalsToLangAgnosticCards(signals []HighLevelSignal, cards []tokenize.CardV2) []TrackBAnchorObligation {
	return protocol.BindSignalsToLangAgnosticCards(signals, cards)
}

// CanonicalWorkspaceRelPath normalizes on-disk directory/file casing within root without resolving symlinks.
func CanonicalWorkspaceRelPath(root, name string) (string, error) {
	return protocol.CanonicalWorkspaceRelPath(root, name)
}

// ReadWorkspaceFile resolves lexical and symlink boundaries before reading a regular file.
func ReadWorkspaceFile(root, name string) (string, []byte, error) {
	return protocol.ReadWorkspaceFile(root, name)
}

// ResolveWorkspaceFile identifies the regular file without reading its content.
func ResolveWorkspaceFile(root, name string) (string, string, error) {
	return protocol.ResolveWorkspaceFile(root, name)
}

// ResolveNode locates a usable Node >= 22 runtime.
func ResolveNode(ctx context.Context) RuntimeSelection {
	return bridge.ResolveNode(ctx)
}

// ResolveJDK locates a usable paired java/javac >= 17 runtime.
func ResolveJDK(ctx context.Context) RuntimeSelection {
	return bridge.ResolveJDK(ctx)
}

// BuildTableOwnershipIndexFromFiles builds a TableOwnershipIndex from a complete source inventory.
func BuildTableOwnershipIndexFromFiles(files []WorkspaceSourceFile) *TableOwnershipIndex {
	return sql.BuildTableOwnershipIndexFromFiles(files)
}

// BuildTableOwnershipIndexFromRoot reads regular first-party production sources inside root.
func BuildTableOwnershipIndexFromRoot(root string) *TableOwnershipIndex {
	return sql.BuildTableOwnershipIndexFromRoot(root)
}

// BuildTableOwnershipIndexFromOverlay indexes candidate sources without reading superseded or deleted files.
func BuildTableOwnershipIndexFromOverlay(root string, overlay map[string][]byte, deletes map[string]bool) *TableOwnershipIndex {
	return sql.BuildTableOwnershipIndexFromOverlay(root, overlay, deletes)
}

// AnalyzeRepoLayoutHygiene returns deduplicated package/repo layout hygiene signals.
func AnalyzeRepoLayoutHygiene(ctx context.Context, root string, files []WorkspaceSourceFile) []HighLevelSignal {
	return arch.AnalyzeRepoLayoutHygiene(ctx, root, files)
}

// ObserveRepoLayoutHygiene detects package file bloat, nested duplicate Go modules, and milestone-numbered files.
func ObserveRepoLayoutHygiene(ctx context.Context, root string, files []WorkspaceSourceFile) []HighLevelSignal {
	return arch.ObserveRepoLayoutHygiene(ctx, root, files)
}

// AnalyzeGoLogicClones detects substantial normalized Go function clones across files.
func AnalyzeGoLogicClones(ctx context.Context, files []WorkspaceSourceFile) ([]HighLevelSignal, error) {
	return arch.AnalyzeGoLogicClones(ctx, files)
}

// AnalyzeMultiLangLogicClones detects substantial normalized Python and TypeScript/JS structural clones.
func AnalyzeMultiLangLogicClones(ctx context.Context, files []WorkspaceSourceFile) ([]HighLevelSignal, error) {
	return generic.AnalyzeMultiLangLogicClones(ctx, files)
}

// AnalyzeGoRepeatedSwitchDispatch detects repeated multi-arm switch/if-else chains on the same type/tag across files.
func AnalyzeGoRepeatedSwitchDispatch(ctx context.Context, files []WorkspaceSourceFile) ([]HighLevelSignal, error) {
	return arch.AnalyzeGoRepeatedSwitchDispatch(ctx, files)
}
