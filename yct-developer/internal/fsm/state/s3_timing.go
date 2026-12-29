package state

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
)

// 为争锁后的收尾和 CLI 计时之外的开销预留空间，并覆盖 macOS/GOMAXPROCS 限流下 scoped Go 包加载耗时。
const (
	S3LockAdmission    = 150 * time.Millisecond
	S3TopologyPrepare  = 350 * time.Millisecond
	S3ViewRecheck      = 50 * time.Millisecond
	S3ViewRecheckLimit = 450 * time.Millisecond
)

type s3CLIStartKey struct{}
type S3SessionLockKey struct{}

type S3SessionLock struct {
	AdmitBy time.Time
	Timing  *S3Diagnostic
}

// WithS3CLIStart marks the earliest time observed by the event command.
func WithS3CLIStart(ctx context.Context, start time.Time) context.Context {
	return context.WithValue(ctx, s3CLIStartKey{}, start)
}

// S3Diagnostic is per-call metadata. Stage timings are present only when measured.
type S3Diagnostic struct {
	Kind                string   `json:"kind"`
	CLIPrepareMS        *float64 `json:"cli_prepare_ms,omitempty"`
	SnapshotPolicyMS    *float64 `json:"snapshot_policy_ms,omitempty"`
	SnapshotStatus      string   `json:"snapshot_status,omitempty"`
	FlockWaitMS         *float64 `json:"flock_wait_ms,omitempty"`
	SessionLoadMS       *float64 `json:"session_load_ms,omitempty"`
	SessionCommitMS     *float64 `json:"session_commit_ms,omitempty"`
	S3AnalysisMS        *float64 `json:"s3_analysis_ms,omitempty"`
	GoVerificationMS    *float64 `json:"go_verification_ms,omitempty"`
	GoViewRecheckMS     *float64 `json:"go_view_recheck_ms,omitempty"`
	LocalObservationMS  *float64 `json:"local_observation_ms,omitempty"`
	EvidenceReconcileMS *float64 `json:"evidence_reconcile_ms,omitempty"`
	AnalysisPolicyMS    *float64 `json:"analysis_policy_ms,omitempty"`
	TelemetryMS         *float64 `json:"telemetry_ms,omitempty"`
	HostRenderMS        *float64 `json:"host_render_ms,omitempty"`
	KnownElapsedMS      *float64 `json:"known_elapsed_ms,omitempty"`
	EvaluationOutcome   string   `json:"evaluation_outcome,omitempty"`
	AnalysisState       string   `json:"analysis_state,omitempty"`
	Reason              string   `json:"reason,omitempty"`
	Stage               string   `json:"stage,omitempty"`
	Scope               string   `json:"scope,omitempty"`
	Paths               []string `json:"paths,omitempty"`
	FollowUp            []string `json:"follow_up,omitempty"`
}

func NewS3Diagnostic(ctx context.Context, version string, env eventbus.EnvelopeV2, start time.Time) (*S3Diagnostic, time.Time) {
	if !isS3DiagnosticEligible(version, env) {
		return nil, start
	}
	d := &S3Diagnostic{Kind: "s3_diagnostic"}
	if cliStart, ok := ctx.Value(s3CLIStartKey{}).(time.Time); ok && !cliStart.IsZero() && !cliStart.After(start) {
		d.CLIPrepareMS = DurationMS(start.Sub(cliStart))
		return d, cliStart
	}
	return d, start
}

func isS3DiagnosticEligible(version string, env eventbus.EnvelopeV2) bool {
	if version != SessionV3 || env.FSMTrigger != eventbus.StateS3CodingInFlight ||
		env.RawEvent != "PostToolUse" || env.ToolTargetIsRemote {
		return false
	}
	if env.ToolName == nil && len(env.TouchedFiles) == 0 && !env.NeedsWorktreeScan {
		return false
	}
	switch env.Host {
	case eventbus.HostAGY, eventbus.HostClaude, eventbus.HostCodex:
		return true
	default:
		return false
	}
}

func DurationMS(d time.Duration) *float64 {
	ms := float64(d) / float64(time.Millisecond)
	return &ms
}

func (d *S3Diagnostic) StageStart() time.Time {
	if d != nil {
		return time.Now()
	}
	return time.Time{}
}

func (d *S3Diagnostic) Degrade(repo string, env eventbus.EnvelopeV2, stage, reason string) {
	d.EvaluationOutcome = "insufficient_evidence"
	d.AnalysisState = "analysis_degraded"
	d.Stage, d.Reason = stage, reason
	d.Scope, d.Paths = "", nil
	d.FollowUp = []string{"Review", "Deep Audit"}
	if len(env.TouchedFiles) == 0 {
		if env.NeedsWorktreeScan {
			d.Scope = "bounded_local_worktree_scan"
		}
		return
	}
	d.Paths = collectLocalTouchedPaths(repo, env.TouchedFiles)
	if len(d.Paths) > 0 {
		d.Scope = "local_touched_files"
	}
}

func collectLocalTouchedPaths(repo string, touchedFiles []string) []string {
	root, err := filepath.EvalSymlinks(repo)
	if err != nil {
		return nil
	}
	paths := make([]string, 0, len(touchedFiles))
	seen := make(map[string]bool, len(touchedFiles))
	for _, touched := range touchedFiles {
		rel := LocalEventPath(repo, root, touched)
		if rel == "" || strings.ContainsFunc(rel, unicode.IsControl) || seen[rel] {
			continue
		}
		path := filepath.Join(root, rel)
		real, err := filepath.EvalSymlinks(path)
		if err != nil || real != path {
			continue
		}
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
			seen[rel] = true
			paths = append(paths, rel)
		}
	}
	return paths
}
