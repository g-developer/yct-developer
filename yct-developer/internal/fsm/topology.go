package fsm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

const stateRoutingFingerprint = "cross_layer_state_routing"

// LoadTopologyRuleRevision uses the same snapshot selection as event delivery.
func LoadTopologyRuleRevision(root, path string) (revision, snapshotPath string) {
	snap, selected, err := loadSnapshot(root, path)
	if err != nil {
		return "", selected
	}
	return topologyRuleRevision(snap, true), selected
}

var topologyProducers = []struct {
	id  string
	run func(string, *archgraph.StateScope, *archgraph.StateScope) []SiteObservationV2
}{
	{stateRoutingFingerprint, stateRoutingSites},
}

func stateRoutingSites(rel string, before, after *archgraph.StateScope) []SiteObservationV2 {
	if before == nil || after == nil || before.OtherInputs != after.OtherInputs {
		return nil
	}
	seen := make(map[string]bool, len(before.Sites))
	for _, old := range before.Sites {
		seen[old.Identity] = true
	}
	var out []SiteObservationV2
	for _, current := range after.Sites {
		if seen[current.Identity] {
			continue
		}
		seen[current.Identity] = true
		cid := stableConstructID(stateRoutingFingerprint, current.Identity)
		out = append(out, SiteObservationV2{
			SiteID: "site_" + cid[:12], RelPath: rel, QualifiedSymbol: current.Symbol,
			ConstructIdentity: cid, Fingerprint: stateRoutingFingerprint, Confidence: "medium",
		})
	}
	return out
}

func (c evidenceCoordinator) loadTopology(ctx context.Context) (*archgraph.VerifiedPack, error) {
	e := c.engine
	pol, _, err := policy.LoadEffective(e.opts.RepoRoot)
	if err != nil {
		return nil, err
	}
	if e.store.version == SessionV3 {
		snap, err := e.loadSnapshotLazy()
		var revision string
		if err == nil {
			revision = topologyRuleRevision(snap, true)
		}
		return archgraph.ReadScoped(ctx, e.opts.RepoRoot, e.opts.TopologyPath, pol.Runtime, revision)
	}
	return archgraph.Read(ctx, e.opts.RepoRoot, e.opts.TopologyPath, pol.Runtime)
}

func (c evidenceCoordinator) v3Topology(ctx context.Context, env eventbus.EnvelopeV2, res *ProcessResult) *archgraph.VerifiedPack {
	e := c.engine
	if e.store.version != SessionV3 || e.opts.TopologyPath == "" || env.ToolTargetIsRemote ||
		env.Host == eventbus.HostGit || env.Host == eventbus.HostCI {
		return nil
	}
	pack, err := c.loadTopology(ctx)
	if err != nil {
		res.TopologyNotice = "degraded: " + err.Error()
	}
	return pack
}

func (r s3StageRunner) prepareTopology(ctx context.Context, env eventbus.EnvelopeV2, d *S3Diagnostic, start time.Time,
	snap tokenize.SnapshotV2, rt policy.RuntimeConfig, policyErr error) *archgraph.VerifiedPack {
	e := r.engine
	if d == nil || e.opts.TopologyPath == "" {
		return nil
	}
	if s3CanSkipGoTopology(env) {
		return nil
	}
	ctx, cancel := context.WithDeadline(ctx, start.Add(s3TopologyPrepare))
	defer cancel()
	if err := s3TopologyBudgetErr(ctx); err != nil {
		r.degradeTopology(env, d, "go_verification_not_started", err)
		return nil
	}
	if policyErr != nil {
		r.degradeTopology(env, d, "topology_policy", policyErr)
		return nil
	}
	begin := time.Now()
	pack, err := archgraph.ReadScoped(ctx, e.opts.RepoRoot, e.opts.TopologyPath, rt, topologyRuleRevision(snap, true))
	d.GoVerificationMS = durationMS(time.Since(begin))
	if budgetErr := s3TopologyBudgetErr(ctx); budgetErr != nil && !errors.Is(err, budgetErr) {
		err = budgetErr
	}
	if err != nil {
		r.degradeTopology(env, d, "go_verification", err)
		return nil
	}
	return pack
}

func s3CanSkipGoTopology(env eventbus.EnvelopeV2) bool {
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

func (r s3StageRunner) degradeTopology(env eventbus.EnvelopeV2, d *S3Diagnostic, stage string, err error) {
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
	d.degrade(r.engine.opts.RepoRoot, env, stage, reason)
}

func (e *Engine) recheckS3Topology(ctx context.Context, env eventbus.EnvelopeV2, d *S3Diagnostic, start time.Time,
	pack *archgraph.VerifiedPack, rt policy.RuntimeConfig, files []s3FileObservation) {
	begin := time.Now()
	defer func() { d.GoViewRecheckMS = durationMS(time.Since(begin)) }()
	if !hasAvailableObservedFiles(files) && !s3CanUseExplicitGoRecheck(env) {
		return
	}
	limit, cancel := context.WithDeadline(ctx, minTime(begin.Add(s3ViewRecheck), start.Add(s3ViewRecheckLimit)))
	defer cancel()
	pack, stage, viewOnly, err := runTopologyViewRecheck(limit, e, env, pack, rt, files)
	if err != nil {
		s3StageRunner{engine: e}.degradeTopology(env, d, stage, err)
		return
	}
	if viewOnly {
		return
	}
	applyTopologyFileFacts(limit, e, env, d, pack, files)
}

func hasAvailableObservedFiles(files []s3FileObservation) bool {
	return slices.ContainsFunc(files, func(file s3FileObservation) bool { return !file.unavailable })
}

func runTopologyViewRecheck(
	limit context.Context,
	e *Engine,
	env eventbus.EnvelopeV2,
	pack *archgraph.VerifiedPack,
	rt policy.RuntimeConfig,
	files []s3FileObservation,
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
		pack, err = archgraph.Read(limit, e.opts.RepoRoot, e.opts.TopologyPath, rt)
		if err != nil {
			return nil, stage, false, err
		}
		viewOnly = true
	}
	if s3CanUseExplicitGoRecheck(env) {
		return pack, stage, viewOnly, recheckExplicitGoFiles(limit, e, env, pack, files)
	}
	if !viewOnly {
		stage, err := recheckScopedTopologyFiles(limit, e, pack, rt)
		return pack, stage, false, err
	}
	return pack, stage, viewOnly, nil
}

func recheckExplicitGoFiles(limit context.Context, e *Engine, env eventbus.EnvelopeV2, pack *archgraph.VerifiedPack, files []s3FileObservation) error {
	observed := make(map[string][]byte, len(files))
	for _, file := range files {
		if !file.unavailable {
			observed[file.name] = file.src
		}
	}
	root, err := filepath.EvalSymlinks(e.opts.RepoRoot)
	if err != nil {
		return err
	}
	names := make([]string, len(env.TouchedFiles))
	for i, touched := range env.TouchedFiles {
		names[i] = localEventPath(e.opts.RepoRoot, root, touched)
	}
	return pack.RecheckExplicitGoFiles(limit, names, observed)
}

func recheckScopedTopologyFiles(limit context.Context, e *Engine, pack *archgraph.VerifiedPack, rt policy.RuntimeConfig) (string, error) {
	live, _, err := policy.LoadEffective(e.opts.RepoRoot)
	if err != nil {
		return "topology_policy", err
	}
	if err := s3TopologyBudgetErr(limit); err != nil {
		return "topology_policy", err
	}
	if !slices.Equal(rt.ThirdPartyDirs, live.Runtime.ThirdPartyDirs) {
		return "topology_classifier", fmt.Errorf("Go source classification changed during local observation")
	}
	return "go_view_recheck", pack.RecheckScopedFiles(limit, e.opts.RepoRoot, live.Runtime)
}

func applyTopologyFileFacts(limit context.Context, e *Engine, env eventbus.EnvelopeV2, d *S3Diagnostic, pack *archgraph.VerifiedPack, files []s3FileObservation) {
	facts := make([]archgraph.FileFacts, len(files))
	for i, file := range files {
		if s3TopologyBudgetErr(limit) != nil {
			break
		}
		if !file.unavailable && filepath.Ext(file.name) == ".go" {
			facts[i] = pack.FactsForFileContext(limit, file.name, file.src)
		}
	}
	if err := s3TopologyBudgetErr(limit); err != nil {
		s3StageRunner{engine: e}.degradeTopology(env, d, "topology_file_facts", err)
		return
	}
	for i, typed := range facts {
		if files[i].unavailable {
			continue
		}
		mergeFileTopologyFacts(&files[i].after, files[i].name, typed)
	}
}

func mergeFileTopologyFacts(obs *v3Observation, subject string, typed archgraph.FileFacts) {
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

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (c evidenceCoordinator) eventStateScope(ctx context.Context, env eventbus.EnvelopeV2, rel string, src []byte, res *ProcessResult) *archgraph.StateScope {
	e := c.engine
	if e.opts.TopologyPath == "" || filepath.Ext(rel) != ".go" {
		return nil
	}
	if env.ToolTargetIsRemote || env.NeedsWorktreeScan || len(env.TouchedFiles) != 1 ||
		env.ToolCallID == nil || *env.ToolCallID == "" {
		res.TopologyNotice = "degraded: state routing requires an explicit single-file Go edit and tool call ID"
		return nil
	}
	pack, err := c.loadTopology(ctx)
	if err != nil {
		res.TopologyNotice = "degraded: " + err.Error()
		return nil
	}
	scope, err := pack.StateScope(rel, src)
	if err != nil {
		res.TopologyNotice = "degraded: " + err.Error()
		return nil
	}
	return scope
}

type topologyS3Input struct {
	env  eventbus.EnvelopeV2
	rel  string
	src  []byte
	pre  *preEditObservation
	next BlobFingerprintResult
	snap tokenize.SnapshotV2
	res  *ProcessResult
}

func (r s3StageRunner) topologyS3(ctx context.Context, in topologyS3Input) []tokenize.PackEntity {
	e := r.engine
	if e.opts.TopologyPath == "" || filepath.Ext(in.rel) != ".go" {
		return nil
	}
	if in.pre == nil || in.pre.Topology == nil || in.pre.Observation.ParseStatus != ParseStatusOK || in.next.ParseStatus != ParseStatusOK {
		in.res.TopologyNotice = "degraded: no paired verified Go source observation"
		return nil
	}
	if in.pre.Observation.BlobSHA256 == in.next.BlobSHA256 {
		return nil
	}
	after := evidenceCoordinator{engine: e}.eventStateScope(ctx, in.env, in.rel, in.src, in.res)
	if after == nil {
		return nil
	}
	return topologyEntities(in.rel, in.pre.Topology, after, in.snap, in.res)
}

func topologyEntities(rel string, before, after *archgraph.StateScope, snap tokenize.SnapshotV2, res *ProcessResult) []tokenize.PackEntity {
	if before == nil || after == nil {
		return nil
	}
	if before.OtherInputs != after.OtherInputs {
		res.TopologyNotice = "degraded: Go view changed outside the explicit edit"
		return nil
	}
	var entities []tokenize.PackEntity
	for _, producer := range topologyProducers {
		for _, site := range producer.run(rel, before, after) {
			for _, card := range matchCardsForCodeTransition(snap.L1Cards, site) {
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

func (h lifecycleHelper) topologyStop(ctx context.Context, env eventbus.EnvelopeV2, res *ProcessResult) {
	e := h.engine
	if e.opts.TopologyPath == "" || env.ToolTargetIsRemote || env.Host == eventbus.HostGit || env.Host == eventbus.HostCI {
		return
	}
	pack, err := evidenceCoordinator{engine: e}.loadTopology(ctx)
	if err != nil {
		res.TopologyNotice = "degraded: " + err.Error()
		return
	}
	res.TopologyNotice = "advisory: " + pack.Summary()
}
