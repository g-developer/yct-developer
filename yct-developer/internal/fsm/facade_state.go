package fsm

import (
	"context"
	"os"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
)

func NewDefaultSessionState(host, sessionID, contextID, repoRootHash, generationID string, profile RepoProfileV2) SessionStateV2 {
	return state.NewDefaultSessionState(host, sessionID, contextID, repoRootHash, generationID, profile)
}

func RepoRootHash(repoRoot string) string {
	return state.RepoRootHash(repoRoot)
}

func CollisionFreeSessionFilename(host, contextID, repoRootHash string) string {
	return state.CollisionFreeSessionFilename(host, contextID, repoRootHash)
}

func DefaultStateRoot() (string, error) {
	return state.DefaultStateRoot()
}

func NewSessionStore(stateRoot string, tel *TelemetryLogger) (*SessionStore, error) {
	return state.NewSessionStore(stateRoot, tel)
}

func NewVersionedSessionStore(stateRoot string, tel *TelemetryLogger, option string) (*SessionStore, error) {
	return state.NewVersionedSessionStore(stateRoot, tel, option)
}

func CooldownKey(contextID, entityID, scopeKey string) string {
	return state.CooldownKey(contextID, entityID, scopeKey)
}

func ParseSessionVersion(option string) (string, error) {
	return state.ParseSessionVersion(option)
}

func ParseTrackBAnchor(anchor string) (file, section string, lineStart, lineEnd int, ok bool) {
	return state.ParseTrackBAnchor(anchor)
}

func ResolveTrackBObligations(ctx context.Context, store *SessionStore, host, contextID, repoRoot string, resolutions []crosslang.AnchorObligationResolution) (TrackBResolveResult, error) {
	return state.ResolveTrackBObligations(ctx, store, host, contextID, repoRoot, resolutions)
}

func WithS3CLIStart(ctx context.Context, start time.Time) context.Context {
	return state.WithS3CLIStart(ctx, start)
}

func newS3Diagnostic(ctx context.Context, version string, env eventbus.EnvelopeV2, start time.Time) (*S3Diagnostic, time.Time) {
	return state.NewS3Diagnostic(ctx, version, env, start)
}

func durationMS(d time.Duration) *float64 {
	return state.DurationMS(d)
}

func syncSessionFile(f *os.File) error {
	return state.SyncSessionFile(f)
}

func writeSessionAtomic(ctx context.Context, path string, payload any) error {
	return state.WriteSessionAtomic(ctx, path, payload)
}

func readSessionFile(path string) (SessionStateV2, bool, error) {
	return state.ReadSessionFile(path)
}

func cardCanBlockSite(card tokenize.CardV2, site SiteObservationV2) bool {
	return state.CardCanBlockSite(card, site)
}

func containsStr(sl []string, target string) bool {
	return state.ContainsStr(sl, target)
}

func localEventPath(configuredRoot, root, name string) string {
	return state.LocalEventPath(configuredRoot, root, name)
}
