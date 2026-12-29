package evidence

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/fingerprints"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
)

const StateRoutingFingerprint = "cross_layer_state_routing"

// LoadTopologyRuleRevision uses the same snapshot selection as event delivery.

// TopologyConfig carries repository and snapshot/topology settings for topology verification.
type TopologyConfig struct {
	RepoRoot     string
	SnapshotPath string
	TopologyPath string
	StoreVersion string
	LazySnapshot func() (tokenize.SnapshotV2, error)
}

func LoadTopologyRuleRevision(root, path string) (revision, snapshotPath string) {
	snap, selected, err := LoadSnapshot(root, path)
	if err != nil {
		return "", selected
	}
	return TopologyRuleRevision(snap, true), selected
}

type TopologyProducer struct {
	ID  string
	Run func(string, *archgraph.StateScope, *archgraph.StateScope) []state.SiteObservationV2
}

var topologyProducers = []TopologyProducer{
	{StateRoutingFingerprint, StateRoutingSites},
}

// RegisterTopologyProducers sets the root-anchored topology producers slice.
func RegisterTopologyProducers(producers []TopologyProducer) {
	topologyProducers = append([]TopologyProducer(nil), producers...)
}

func StateRoutingSites(rel string, before, after *archgraph.StateScope) []state.SiteObservationV2 {
	if before == nil || after == nil || before.OtherInputs != after.OtherInputs {
		return nil
	}
	seen := make(map[string]bool, len(before.Sites))
	for _, old := range before.Sites {
		seen[old.Identity] = true
	}
	var out []state.SiteObservationV2
	for _, current := range after.Sites {
		if seen[current.Identity] {
			continue
		}
		seen[current.Identity] = true
		cid := fingerprints.StableConstructID(StateRoutingFingerprint, current.Identity)
		out = append(out, state.SiteObservationV2{
			SiteID: "site_" + cid[:12], RelPath: rel, QualifiedSymbol: current.Symbol,
			ConstructIdentity: cid, Fingerprint: StateRoutingFingerprint, Confidence: "medium",
		})
	}
	return out
}

func LoadTopology(ctx context.Context, cfg TopologyConfig) (*archgraph.VerifiedPack, error) {
	pol, _, err := policy.LoadEffective(cfg.RepoRoot)
	if err != nil {
		return nil, err
	}
	if cfg.StoreVersion == state.SessionV3 {
		snap, err := cfg.LazySnapshot()
		var revision string
		if err == nil {
			revision = TopologyRuleRevision(snap, true)
		}
		return archgraph.ReadScoped(ctx, cfg.RepoRoot, cfg.TopologyPath, pol.Runtime, revision)
	}
	return archgraph.Read(ctx, cfg.RepoRoot, cfg.TopologyPath, pol.Runtime)
}

func V3Topology(ctx context.Context, cfg TopologyConfig, env eventbus.EnvelopeV2) (*archgraph.VerifiedPack, string) {
	if cfg.StoreVersion != state.SessionV3 || cfg.TopologyPath == "" || env.ToolTargetIsRemote ||
		env.Host == eventbus.HostGit || env.Host == eventbus.HostCI {
		return nil, ""
	}
	pack, err := LoadTopology(ctx, cfg)
	if err != nil {
		return pack, "degraded: " + err.Error()
	}
	return pack, ""
}

func PrepareTopology(cfg TopologyConfig, ctx context.Context, env eventbus.EnvelopeV2, d *state.S3Diagnostic, start time.Time,
	snap tokenize.SnapshotV2, rt policy.RuntimeConfig, policyErr error) *archgraph.VerifiedPack {
		if d == nil || cfg.TopologyPath == "" {
		return nil
	}
	if S3CanSkipGoTopology(env) {
		return nil
	}
	ctx, cancel := context.WithDeadline(ctx, start.Add(state.S3TopologyPrepare))
	defer cancel()
	if err := s3TopologyBudgetErr(ctx); err != nil {
		DegradeTopology(cfg.RepoRoot, env, d, "go_verification_not_started", err)
		return nil
	}
	if policyErr != nil {
		DegradeTopology(cfg.RepoRoot, env, d, "topology_policy", policyErr)
		return nil
	}
	begin := time.Now()
	pack, err := archgraph.ReadScoped(ctx, cfg.RepoRoot, cfg.TopologyPath, rt, TopologyRuleRevision(snap, true))
	d.GoVerificationMS = state.DurationMS(time.Since(begin))
	if budgetErr := s3TopologyBudgetErr(ctx); budgetErr != nil && !errors.Is(err, budgetErr) {
		err = budgetErr
	}
	if err != nil {
		DegradeTopology(cfg.RepoRoot, env, d, "go_verification", err)
		return nil
	}
	return pack
}

func S3CanSkipGoTopology(env eventbus.EnvelopeV2) bool {
	if env.NeedsWorktreeScan || len(env.TouchedFiles) == 0 || strings.Contains(os.Getenv("GOFLAGS"), "-overlay=") {
		return false
	}
	for _, touched := range env.TouchedFiles {
		ext := strings.ToLower(filepath.Ext(strings.TrimSpace(touched)))
		switch ext {
		case ".go", "", ".mod", ".sum", ".overlay":
			return false
		case ".yaml", ".yml", ".sql", ".json", ".toml", ".ini", ".cfg", ".conf", ".md", ".txt",
			".js", ".jsx", ".mjs", ".ts", ".tsx", ".py", ".java", ".c", ".cc", ".cpp", ".h", ".hpp",
			".css", ".html", ".xml", ".sh", ".bash", ".zsh", ".env":
		default:
			return false
		}
	}
	return true
}

func DegradeTopology(repoRoot string, env eventbus.EnvelopeV2, d *state.S3Diagnostic, stage string, err error) {
	var verification *archgraph.VerificationError
	for errors.As(err, &verification) {
		stage, err = verification.Stage, verification.Unwrap()
	}
	reason := "verification_failed"
	if errors.Is(err, context.DeadlineExceeded) {
		reason = "deadline_exceeded"
	} else if errors.Is(err, context.Canceled) {
		reason = "canceled"
	}
	d.Degrade(repoRoot, env, stage, reason)
}

func RecheckS3Topology(cfg TopologyConfig, ctx context.Context, env eventbus.EnvelopeV2, d *state.S3Diagnostic, start time.Time,
	pack *archgraph.VerifiedPack, rt policy.RuntimeConfig, files []state.S3FileObservation) {
	begin := time.Now()
	defer func() { d.GoViewRecheckMS = state.DurationMS(time.Since(begin)) }()
	if !hasAvailableObservedFiles(files) && !s3CanUseExplicitGoRecheck(env) {
		return
	}
	limit, cancel := context.WithDeadline(ctx, MinTime(begin.Add(state.S3ViewRecheck), start.Add(state.S3ViewRecheckLimit)))
	defer cancel()
	pack, stage, viewOnly, err := runTopologyViewRecheck(limit, cfg, env, pack, rt, files)
	if err != nil {
		DegradeTopology(cfg.RepoRoot, env, d, stage, err)
		return
	}
	if viewOnly {
		return
	}
	applyTopologyFileFacts(limit, cfg, env, d, pack, files)
}

func hasAvailableObservedFiles(files []state.S3FileObservation) bool {
	return slices.ContainsFunc(files, func(file state.S3FileObservation) bool { return !file.Unavailable })
}

func runTopologyViewRecheck(
	limit context.Context,
	cfg TopologyConfig,
	env eventbus.EnvelopeV2,
	pack *archgraph.VerifiedPack,
	rt policy.RuntimeConfig,
	files []state.S3FileObservation,
) (*archgraph.VerifiedPack, string, bool, error) {
	stage := "go_view_recheck"
	if err := s3TopologyBudgetErr(limit); err != nil {
		return pack, stage, false, err
	}
	viewOnly := false
	if pack == nil {
		// A scoped verification can time out while loading packages. Re-read the
		// already persisted view without package loading so explicit file hashes
		// still get a bounded same-view check. This is not typed verification.
		var err error
		pack, err = archgraph.Read(limit, cfg.RepoRoot, cfg.TopologyPath, rt)
		if err != nil {
			return nil, stage, false, err
		}
		viewOnly = true
	}
	if s3CanUseExplicitGoRecheck(env) {
		return pack, stage, viewOnly, recheckExplicitGoFiles(limit, cfg, env, pack, files)
	}
	if !viewOnly {
		stage, err := recheckScopedTopologyFiles(limit, cfg, pack, rt)
		return pack, stage, false, err
	}
	return pack, stage, viewOnly, nil
}

func recheckExplicitGoFiles(limit context.Context, cfg TopologyConfig, env eventbus.EnvelopeV2, pack *archgraph.VerifiedPack, files []state.S3FileObservation) error {
	observed := make(map[string][]byte, len(files))
	for _, file := range files {
		if !file.Unavailable {
			observed[file.Name] = file.Src
		}
	}
	root, err := filepath.EvalSymlinks(cfg.RepoRoot)
	if err != nil {
		return err
	}
	names := make([]string, len(env.TouchedFiles))
	for i, touched := range env.TouchedFiles {
		names[i] = state.LocalEventPath(cfg.RepoRoot, root, touched)
	}
	return pack.RecheckExplicitGoFiles(limit, names, observed)
}

func recheckScopedTopologyFiles(limit context.Context, cfg TopologyConfig, pack *archgraph.VerifiedPack, rt policy.RuntimeConfig) (string, error) {
	live, _, err := policy.LoadEffective(cfg.RepoRoot)
	if err != nil {
		return "topology_policy", err
	}
	if err := s3TopologyBudgetErr(limit); err != nil {
		return "topology_policy", err
	}
	if !slices.Equal(rt.ThirdPartyDirs, live.Runtime.ThirdPartyDirs) {
		return "topology_classifier", fmt.Errorf("Go source classification changed during local observation")
	}
	return "go_view_recheck", pack.RecheckScopedFiles(limit, cfg.RepoRoot, live.Runtime)
}

func applyTopologyFileFacts(limit context.Context, cfg TopologyConfig, env eventbus.EnvelopeV2, d *state.S3Diagnostic, pack *archgraph.VerifiedPack, files []state.S3FileObservation) {
	facts := make([]archgraph.FileFacts, len(files))
	for i, file := range files {
		if s3TopologyBudgetErr(limit) != nil {
			break
		}
		if !file.Unavailable && filepath.Ext(file.Name) == ".go" {
			facts[i] = pack.FactsForFileContext(limit, file.Name, file.Src)
		}
	}
	if err := s3TopologyBudgetErr(limit); err != nil {
		DegradeTopology(cfg.RepoRoot, env, d, "topology_file_facts", err)
		return
	}
	for i, typed := range facts {
		if files[i].Unavailable {
			continue
		}
		mergeFileTopologyFacts(&files[i].After, files[i].Name, typed)
	}
}

func mergeFileTopologyFacts(obs *state.V3Observation, subject string, typed archgraph.FileFacts) {
	obs.State, obs.Topology = typed.State, typed.Facts
	if typed.State != nil {
		obs.Coverage = slices.DeleteFunc(obs.Coverage, func(c archfacts.Coverage) bool {
			return c.Predicate == "go-types" && c.Subject == subject
		})
	}
	obs.Coverage = append(obs.Coverage, typed.Coverage...)
	for _, finding := range typed.Facts {
		obs.Coverage = append(obs.Coverage, archfacts.Coverage{Predicate: finding.Kind, Subject: finding.Subject, State: finding.Coverage})
	}
}

func s3CanUseExplicitGoRecheck(env eventbus.EnvelopeV2) bool {
	if env.NeedsWorktreeScan || len(env.TouchedFiles) == 0 || strings.Contains(os.Getenv("GOFLAGS"), "-overlay=") {
		return false
	}
	for _, touched := range env.TouchedFiles {
		if filepath.Ext(strings.TrimSpace(touched)) != ".go" {
			return false
		}
	}
	return true
}

func s3TopologyBudgetErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func MinTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func EventStateScope(cfg TopologyConfig, ctx context.Context, env eventbus.EnvelopeV2, rel string, src []byte) (*archgraph.StateScope, string) {
	if cfg.TopologyPath == "" || filepath.Ext(rel) != ".go" {
		return nil, ""
	}
	if env.ToolTargetIsRemote || env.NeedsWorktreeScan || len(env.TouchedFiles) != 1 ||
		env.ToolCallID == nil || *env.ToolCallID == "" {
		return nil, "degraded: state routing requires an explicit single-file Go edit and tool call ID"
	}
	pack, err := LoadTopology(ctx, cfg)
	if err != nil {
		return nil, "degraded: " + err.Error()
	}
	scope, err := pack.StateScope(rel, src)
	if err != nil {
		return nil, "degraded: " + err.Error()
	}
	return scope, ""
}

type TopologyS3Input struct {
	Env    eventbus.EnvelopeV2
	Rel    string
	Src    []byte
	Pre    *PreEditObservation
	Next   state.BlobFingerprintResult
	Snap   tokenize.SnapshotV2
	Notice *string
}

func TopologyS3(cfg TopologyConfig, ctx context.Context, in TopologyS3Input) []tokenize.PackEntity {
		if cfg.TopologyPath == "" || filepath.Ext(in.Rel) != ".go" {
		return nil
	}
	if in.Pre == nil || in.Pre.Topology == nil || in.Pre.Observation.ParseStatus != state.ParseStatusOK || in.Next.ParseStatus != state.ParseStatusOK {
		if in.Notice != nil {
			*in.Notice = "degraded: no paired verified Go source observation"
		}
		return nil
	}
	if in.Pre.Observation.BlobSHA256 == in.Next.BlobSHA256 {
		return nil
	}
	after, notice := EventStateScope(cfg, ctx, in.Env, in.Rel, in.Src)
	if notice != "" && in.Notice != nil {
		*in.Notice = notice
	}
	if after == nil {
		return nil
	}
	return TopologyEntities(in.Rel, in.Pre.Topology, after, in.Snap, in.Notice)
}

func TopologyEntities(rel string, before, after *archgraph.StateScope, snap tokenize.SnapshotV2, notice *string) []tokenize.PackEntity {
	if before == nil || after == nil {
		return nil
	}
	if before.OtherInputs != after.OtherInputs {
		if notice != nil {
			*notice = "degraded: Go view changed outside the explicit edit"
		}
		return nil
	}
	var entities []tokenize.PackEntity
	for _, producer := range topologyProducers {
		for _, site := range producer.Run(rel, before, after) {
			for _, card := range MatchCardsForCodeTransition(snap.L1Cards, site) {
				entities = append(entities, tokenize.PackEntity{
					ID: card.CardID, Kind: "L1_card", Priority: 80,
					Text:      fmt.Sprintf("[yct-developer S3] %s::%s 新增 %s：%s。请按 Go 拓扑证据核对状态路由。", rel, site.QualifiedSymbol, site.Fingerprint, card.Title),
					MaxTokens: tokenize.DefaultCardMaxTokens,
				})
			}
		}
	}
	return entities
}

func TopologyStop(cfg TopologyConfig, ctx context.Context, env eventbus.EnvelopeV2) string {
	if cfg.TopologyPath == "" || env.ToolTargetIsRemote || env.Host == eventbus.HostGit || env.Host == eventbus.HostCI {
		return ""
	}
	pack, err := LoadTopology(ctx, cfg)
	if err != nil {
		return "degraded: " + err.Error()
	}
	return "advisory: " + pack.Summary()
}

const EmptyLocalSnapshotGeneration = "v2-empty-local"

// LoadSnapshot loads and decodes SnapshotV2 from path or standard repo/executable relative locations.
func LoadSnapshot(root, path string) (tokenize.SnapshotV2, string, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		candidates := []string{
			filepath.Join(root, "catalog", "cards-v2.snapshot.json"),
		}
		if exe, err := os.Executable(); err == nil {
			candidates = append(candidates, filepath.Join(filepath.Dir(exe), "..", "catalog", "cards-v2.snapshot.json"))
		}
		for _, cand := range candidates {
			if info, sErr := os.Stat(cand); sErr == nil && !info.IsDir() {
				p = cand
				break
			}
		}
	}
	if p == "" {
		return tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: EmptyLocalSnapshotGeneration}, "", nil
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return tokenize.SnapshotV2{}, p, err
	}
	snap, err := tokenize.DecodeSnapshotJSON(raw)
	if err != nil {
		return tokenize.SnapshotV2{}, p, err
	}
	return snap, p, nil
}
