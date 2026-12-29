package fsm

import (
	"context"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/evidence"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
)

const stateRoutingFingerprint = evidence.StateRoutingFingerprint

// LoadTopologyRuleRevision uses the same snapshot selection as event delivery.
func LoadTopologyRuleRevision(root, path string) (revision, snapshotPath string) {
	return evidence.LoadTopologyRuleRevision(root, path)
}

var topologyProducers = []struct {
	id  string
	run func(string, *archgraph.StateScope, *archgraph.StateScope) []SiteObservationV2
}{
	{stateRoutingFingerprint, stateRoutingSites},
}

func init() {
	reg := make([]evidence.TopologyProducer, len(topologyProducers))
	for i, p := range topologyProducers {
		reg[i] = evidence.TopologyProducer{ID: p.id, Run: p.run}
	}
	evidence.RegisterTopologyProducers(reg)
}

func stateRoutingSites(rel string, before, after *archgraph.StateScope) []SiteObservationV2 {
	return evidence.StateRoutingSites(rel, before, after)
}

func (e *Engine) topologyConfig() evidence.TopologyConfig {
	var storeVer string
	if e.store != nil {
		storeVer = e.store.RawVersion()
	}
	return evidence.TopologyConfig{
		RepoRoot:     e.opts.RepoRoot,
		SnapshotPath: e.opts.SnapshotPath,
		TopologyPath: e.opts.TopologyPath,
		StoreVersion: storeVer,
		LazySnapshot: e.loadSnapshotLazy,
	}
}

func (c evidenceCoordinator) loadTopology(ctx context.Context) (*archgraph.VerifiedPack, error) {
	return evidence.LoadTopology(ctx, c.engine.topologyConfig())
}

func (c evidenceCoordinator) v3Topology(ctx context.Context, env eventbus.EnvelopeV2, res *ProcessResult) *archgraph.VerifiedPack {
	pack, notice := evidence.V3Topology(ctx, c.engine.topologyConfig(), env)
	if notice != "" {
		res.TopologyNotice = notice
	}
	return pack
}

func (r s3StageRunner) prepareTopology(ctx context.Context, env eventbus.EnvelopeV2, d *S3Diagnostic, start time.Time,
	snap tokenize.SnapshotV2, rt policy.RuntimeConfig, policyErr error) *archgraph.VerifiedPack {
	return evidence.PrepareTopology(r.engine.topologyConfig(), ctx, env, d, start, snap, rt, policyErr)
}

func (e *Engine) recheckS3Topology(ctx context.Context, env eventbus.EnvelopeV2, d *S3Diagnostic, start time.Time,
	pack *archgraph.VerifiedPack, rt policy.RuntimeConfig, files []s3FileObservation) {
	evidence.RecheckS3Topology(e.topologyConfig(), ctx, env, d, start, pack, rt, files)
}

func (c evidenceCoordinator) eventStateScope(ctx context.Context, env eventbus.EnvelopeV2, rel string, src []byte, res *ProcessResult) *archgraph.StateScope {
	scope, notice := evidence.EventStateScope(c.engine.topologyConfig(), ctx, env, rel, src)
	if notice != "" {
		res.TopologyNotice = notice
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
	var notice string
	entities := evidence.TopologyS3(r.engine.topologyConfig(), ctx, evidence.TopologyS3Input{
		Env: in.env, Rel: in.rel, Src: in.src, Pre: in.pre, Next: in.next, Snap: in.snap, Notice: &notice,
	})
	if notice != "" {
		in.res.TopologyNotice = notice
	}
	return entities
}

func topologyEntities(rel string, before, after *archgraph.StateScope, snap tokenize.SnapshotV2, res *ProcessResult) []tokenize.PackEntity {
	var notice string
	entities := evidence.TopologyEntities(rel, before, after, snap, &notice)
	if notice != "" {
		res.TopologyNotice = notice
	}
	return entities
}

func (h lifecycleHelper) topologyStop(ctx context.Context, env eventbus.EnvelopeV2, res *ProcessResult) {
	if notice := evidence.TopologyStop(h.engine.topologyConfig(), ctx, env); notice != "" {
		res.TopologyNotice = notice
	}
}
