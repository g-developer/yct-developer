package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// rawPolicy captures optional overlay fields so partial project overrides only touch declared keys.
type rawPolicy struct {
	Version   *int             `yaml:"version"`
	Mode      *Mode            `yaml:"mode"`
	CI        *rawCI           `yaml:"ci"`
	Retrieval *rawRetrieval    `yaml:"retrieval"`
	Runtime   *rawRuntime      `yaml:"runtime"`
	Exec      *rawExecLimits   `yaml:"execution_limits"`
	Gates     *rawGatesOverlay `yaml:"gates"`
}

type rawCI struct {
	StrictRequired *bool `yaml:"strict_required"`
}

type rawRetrieval struct {
	QdrantURL          *string                 `yaml:"qdrant_url"`
	Collection         *string                 `yaml:"collection"`
	MetaCollection     *string                 `yaml:"meta_collection"`
	CandidatePoolK     *int                    `yaml:"candidate_pool_k"`
	TopK               *int                    `yaml:"top_k"`
	MaxTopK            *int                    `yaml:"max_top_k"`
	DedupWithinSession *bool                   `yaml:"dedup_within_session"`
	TimeoutMS          *int                    `yaml:"timeout_ms"`
	KnowledgeDirs      []string                `yaml:"knowledge_dirs"`
	StageWeights       map[string]StageWeights `yaml:"stage_weights"`
}

type rawRuntime struct {
	YctCADegradeIfStale   *bool       `yaml:"yct_ca_degrade_if_stale"`
	FailOnDegradedCA      *bool       `yaml:"fail_on_degraded_yct_ca"`
	ReviewerCmd           *string     `yaml:"reviewer_cmd"`
	ReviewerArgv          []string    `yaml:"reviewer_argv"`
	ReviewerTimeoutMS     *int        `yaml:"reviewer_timeout_ms"`
	ReviewerFailMode      *string     `yaml:"reviewer_fail_mode"`
	ConfidenceFloor       *string     `yaml:"confidence_floor"`
	FanInWarnThreshold    *int        `yaml:"fan_in_warn_threshold"`
	MaxFuncLines          *int        `yaml:"max_func_lines"`
	MaxNestingDepth       *int        `yaml:"max_nesting_depth"`
	MaxStructFields       *int        `yaml:"max_struct_fields"`
	MaxTypeMethods        *int        `yaml:"max_type_methods"`
	MaxFuncParams         *int        `yaml:"max_func_params"`
	ScopeDriftExtraMax    *int        `yaml:"scope_drift_extra_files"`
	DomainVocab           []string    `yaml:"domain_vocab"`
	GuardKeys             []string    `yaml:"guard_keys"`
	ThirdPartyDirs        []string    `yaml:"third_party_dirs"`
	OutboxProducerCalls   []string    `yaml:"outbox_producer_calls"`
	OutboxConsumerMarkers []string    `yaml:"outbox_consumer_markers"`
	LayerRules            []LayerRule `yaml:"layer_rules"`
	StopMode              *string     `yaml:"stop_mode"`
	MaxStopContinuations  *int        `yaml:"max_stop_continuations"`
	AllowDeferredStopPass *bool       `yaml:"allow_deferred_stop_pass"`
}

type rawExecLimits struct {
	Nice             *int                    `yaml:"nice"`
	MaxParallelJobs  *int                    `yaml:"max_parallel_jobs"`
	StepTimeoutS     *int                    `yaml:"step_timeout_s"`
	Languages        map[string]rawLangLimit `yaml:"languages"`
	GoMaxProcs       *int                    `yaml:"go_max_procs"`
	GoTestP          *int                    `yaml:"go_test_p"`
	GoTestCPU        *int                    `yaml:"go_test_cpu"`
	VitestMaxWorkers *int                    `yaml:"vitest_max_workers"`
}

type rawLangLimit struct {
	Enabled           *bool             `yaml:"enabled"`
	Jobs              *int              `yaml:"jobs"`
	MaxProcs          *int              `yaml:"max_procs"`
	BuildParallel     *int              `yaml:"build_parallel"`
	TestCPU           *int              `yaml:"test_cpu"`
	MaxWorkers        *int              `yaml:"max_workers"`
	MaxHeapMB         *int              `yaml:"max_heap_mb"`
	UVThreadpoolSize  *int              `yaml:"uv_threadpool_size"`
	NodeMaxOldSpaceMB *int              `yaml:"node_max_old_space_mb"`
	Env               map[string]string `yaml:"env"`
}

type rawGatesOverlay struct {
	PreFlight  map[string]Severity `yaml:"pre_flight"`
	InFlight   map[string]Severity `yaml:"in_flight"`
	PostFlight map[string]Severity `yaml:"post_flight"`
}

func decodeRawPolicy(data []byte) (rawPolicy, error) {
	var raw rawPolicy
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return raw, nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(trimmed))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil && !errors.Is(err, io.EOF) {
		return raw, fmt.Errorf("parse policy yaml: %w", err)
	}
	return raw, nil
}

func mergeStageWeights(dst, src StageWeights) StageWeights {
	setIfNonZero(&dst.ArchitecturePattern, src.ArchitecturePattern)
	setIfNonZero(&dst.ContractReuse, src.ContractReuse)
	setIfNonZero(&dst.Pitfall, src.Pitfall)
	setIfNonZero(&dst.LanguagePitfall, src.LanguagePitfall)
	setIfNonZero(&dst.IdiomPattern, src.IdiomPattern)
	setIfNonZero(&dst.DefectAudit, src.DefectAudit)
	setIfNonZero(&dst.ConformancePlanDrift, src.ConformancePlanDrift)
	return dst
}

func setIfNonZero(dst *float64, val float64) {
	if val != 0 {
		*dst = val
	}
}

func setIfPtr[T any](dst *T, ptr *T) {
	if ptr != nil {
		*dst = *ptr
	}
}

func copyNonEmptySlice[T any](dst *[]T, src []T) {
	if len(src) > 0 {
		*dst = append([]T(nil), src...)
	}
}

func mergeLayerRules(existing, incoming []LayerRule) []LayerRule {
	if len(incoming) == 0 {
		return existing
	}
	out := append([]LayerRule(nil), existing...)
	indexByMatch := make(map[string]int, len(out))
	for i, r := range out {
		indexByMatch[strings.TrimSuffix(filepath.ToSlash(r.LayerPathMatch), "/")] = i
	}
	for _, r := range incoming {
		key := strings.TrimSuffix(filepath.ToSlash(r.LayerPathMatch), "/")
		idx, ok := indexByMatch[key]
		if !ok {
			indexByMatch[key] = len(out)
			out = append(out, r)
			continue
		}
		cur := out[idx]
		if r.LayerPathMatch != "" {
			cur.LayerPathMatch = r.LayerPathMatch
		}
		copyNonEmptySlice(&cur.AllowImports, r.AllowImports)
		copyNonEmptySlice(&cur.ForbiddenImports, r.ForbiddenImports)
		copyNonEmptySlice(&cur.ForbiddenSQLSchemas, r.ForbiddenSQLSchemas)
		out[idx] = cur
	}
	return out
}

func canonicalGateMap(in map[string]Severity) map[string]Severity {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]Severity, len(in))
	for k, v := range in {
		out[k] = v.Canonical()
	}
	return out
}

func rawGatesEqualPreset(rg *rawGatesOverlay, preset GatesConfig) bool {
	if rg == nil {
		return false
	}
	return maps.Equal(canonicalGateMap(rg.PreFlight), canonicalGateMap(preset.PreFlight)) &&
		maps.Equal(canonicalGateMap(rg.InFlight), canonicalGateMap(preset.InFlight)) &&
		maps.Equal(canonicalGateMap(rg.PostFlight), canonicalGateMap(preset.PostFlight))
}

func applyModePresetNonClobbering(p *Policy, newMode Mode) {
	prevPreset := ForMode(p.Mode)
	nextPreset := ForMode(newMode)
	p.Mode = nextPreset.Mode
	if p.Runtime.ReviewerFailMode == "" {
		p.Runtime.ReviewerFailMode = nextPreset.Runtime.ReviewerFailMode
	}
	syncStage := func(cur, prev, next map[string]Severity) {
		for k, nv := range next {
			cv, hasCur := cur[k]
			pv, hasPrev := prev[k]
			if !hasCur || !hasPrev || cv.Canonical() == pv.Canonical() {
				cur[k] = nv.Canonical()
			}
		}
	}
	syncStage(p.Gates.PreFlight, prevPreset.Gates.PreFlight, nextPreset.Gates.PreFlight)
	syncStage(p.Gates.InFlight, prevPreset.Gates.InFlight, nextPreset.Gates.InFlight)
	syncStage(p.Gates.PostFlight, prevPreset.Gates.PostFlight, nextPreset.Gates.PostFlight)
}

// ApplyOverlay reads YAML data and overlays only specified fields onto p.
func (p *Policy) ApplyOverlay(data []byte) error {
	raw, err := decodeRawPolicy(data)
	if err != nil {
		return err
	}
	if raw.Mode != nil {
		if !raw.Mode.Valid() {
			return fmt.Errorf("invalid policy mode %q", *raw.Mode)
		}
		applyModePresetNonClobbering(p, *raw.Mode)
	}
	p.applyRawFields(raw)
	return nil
}

func (p *Policy) applyRawFields(raw rawPolicy) {
	setIfPtr(&p.Version, raw.Version)
	if raw.CI != nil {
		setIfPtr(&p.CI.StrictRequired, raw.CI.StrictRequired)
	}
	if raw.Retrieval != nil {
		p.applyRawRetrieval(raw.Retrieval)
	}
	if raw.Runtime != nil {
		p.applyRawRuntime(raw.Runtime)
	}
	if raw.Exec != nil {
		p.applyRawExec(raw.Exec)
	}
	if raw.Gates != nil && !(raw.Mode != nil && *raw.Mode != ModeBalanced && rawGatesEqualPreset(raw.Gates, ForMode(ModeBalanced).Gates)) {
		applyGateStageOverlay(p.Gates.PreFlight, raw.Gates.PreFlight)
		applyGateStageOverlay(p.Gates.InFlight, raw.Gates.InFlight)
		applyGateStageOverlay(p.Gates.PostFlight, raw.Gates.PostFlight)
	}
}

func applyGateStageOverlay(dst, src map[string]Severity) {
	for k, v := range src {
		dst[k] = v.Canonical()
	}
}

func (p *Policy) applyRawRetrieval(r *rawRetrieval) {
	setIfPtr(&p.Retrieval.QdrantURL, r.QdrantURL)
	setIfPtr(&p.Retrieval.Collection, r.Collection)
	setIfPtr(&p.Retrieval.MetaCollection, r.MetaCollection)
	setIfPtr(&p.Retrieval.CandidatePoolK, r.CandidatePoolK)
	setIfPtr(&p.Retrieval.TopK, r.TopK)
	setIfPtr(&p.Retrieval.MaxTopK, r.MaxTopK)
	setIfPtr(&p.Retrieval.DedupWithinSession, r.DedupWithinSession)
	setIfPtr(&p.Retrieval.TimeoutMS, r.TimeoutMS)
	copyNonEmptySlice(&p.Retrieval.KnowledgeDirs, r.KnowledgeDirs)
	for k, v := range r.StageWeights {
		p.Retrieval.StageWeights[k] = mergeStageWeights(p.Retrieval.StageWeights[k], v)
	}
}

func (p *Policy) applyRawRuntime(rt *rawRuntime) {
	setIfPtr(&p.Runtime.YctCADegradeIfStale, rt.YctCADegradeIfStale)
	setIfPtr(&p.Runtime.FailOnDegradedCA, rt.FailOnDegradedCA)
	setIfPtr(&p.Runtime.ReviewerCmd, rt.ReviewerCmd)
	copyNonEmptySlice(&p.Runtime.ReviewerArgv, rt.ReviewerArgv)
	setIfPtr(&p.Runtime.ReviewerTimeoutMS, rt.ReviewerTimeoutMS)
	setIfPtr(&p.Runtime.ReviewerFailMode, rt.ReviewerFailMode)
	setIfPtr(&p.Runtime.ConfidenceFloor, rt.ConfidenceFloor)
	setIfPtr(&p.Runtime.FanInWarnThreshold, rt.FanInWarnThreshold)
	setIfPtr(&p.Runtime.MaxFuncLines, rt.MaxFuncLines)
	setIfPtr(&p.Runtime.MaxNestingDepth, rt.MaxNestingDepth)
	setIfPtr(&p.Runtime.MaxStructFields, rt.MaxStructFields)
	setIfPtr(&p.Runtime.MaxTypeMethods, rt.MaxTypeMethods)
	setIfPtr(&p.Runtime.MaxFuncParams, rt.MaxFuncParams)
	setIfPtr(&p.Runtime.ScopeDriftExtraMax, rt.ScopeDriftExtraMax)
	copyNonEmptySlice(&p.Runtime.DomainVocab, rt.DomainVocab)
	copyNonEmptySlice(&p.Runtime.GuardKeys, rt.GuardKeys)
	copyNonEmptySlice(&p.Runtime.ThirdPartyDirs, rt.ThirdPartyDirs)
	copyNonEmptySlice(&p.Runtime.OutboxProducerCalls, rt.OutboxProducerCalls)
	copyNonEmptySlice(&p.Runtime.OutboxConsumerMarkers, rt.OutboxConsumerMarkers)
	if len(rt.LayerRules) > 0 {
		p.Runtime.LayerRules = mergeLayerRules(p.Runtime.LayerRules, rt.LayerRules)
	}
	if rt.StopMode != nil {
		p.Runtime.StopMode = strings.ToLower(strings.TrimSpace(*rt.StopMode))
	}
	setIfPtr(&p.Runtime.MaxStopContinuations, rt.MaxStopContinuations)
	setIfPtr(&p.Runtime.AllowDeferredStopPass, rt.AllowDeferredStopPass)
}

func (p *Policy) applyRawExec(ex *rawExecLimits) {
	setIfPtr(&p.ExecutionLimits.Nice, ex.Nice)
	setIfPtr(&p.ExecutionLimits.MaxParallelJobs, ex.MaxParallelJobs)
	setIfPtr(&p.ExecutionLimits.StepTimeoutS, ex.StepTimeoutS)
	if p.ExecutionLimits.Languages == nil {
		p.ExecutionLimits.Languages = map[string]LanguageExecutionLimit{}
	}
	for lang, rl := range ex.Languages {
		key := strings.ToLower(strings.TrimSpace(lang))
		p.ExecutionLimits.Languages[key] = mergeRawLangLimit(p.ExecutionLimits.Languages[key], rl, p.ExecutionLimits.Languages)
		if _, exists := p.ExecutionLimits.Languages[key]; !exists && rl.Enabled == nil {
			cur := p.ExecutionLimits.Languages[key]
			cur.Enabled = true
			p.ExecutionLimits.Languages[key] = cur
		}
	}
	applyLegacyExecAliases(&p.ExecutionLimits, ex)
}

func mergeRawLangLimit(cur LanguageExecutionLimit, rl rawLangLimit, existing map[string]LanguageExecutionLimit) LanguageExecutionLimit {
	_ = existing
	if rl.Enabled != nil {
		cur.Enabled = *rl.Enabled
	} else if !cur.Enabled {
		cur.Enabled = true
	}
	setIfPtr(&cur.Jobs, rl.Jobs)
	setIfPtr(&cur.MaxProcs, rl.MaxProcs)
	setIfPtr(&cur.BuildParallel, rl.BuildParallel)
	setIfPtr(&cur.TestCPU, rl.TestCPU)
	setIfPtr(&cur.MaxWorkers, rl.MaxWorkers)
	setIfPtr(&cur.MaxHeapMB, rl.MaxHeapMB)
	setIfPtr(&cur.UVThreadpoolSize, rl.UVThreadpoolSize)
	setIfPtr(&cur.NodeMaxOldSpaceMB, rl.NodeMaxOldSpaceMB)
	if len(rl.Env) > 0 {
		if cur.Env == nil {
			cur.Env = map[string]string{}
		}
		for k, v := range rl.Env {
			cur.Env[k] = v
		}
	}
	return cur
}

func applyLegacyExecAliases(lim *ExecutionLimits, ex *rawExecLimits) {
	if ex.GoMaxProcs != nil || ex.GoTestP != nil || ex.GoTestCPU != nil {
		goLim := lim.Languages["go"]
		goLim.Enabled = true
		setIfPtr(&goLim.MaxProcs, ex.GoMaxProcs)
		setIfPtr(&goLim.BuildParallel, ex.GoTestP)
		setIfPtr(&goLim.TestCPU, ex.GoTestCPU)
		lim.Languages["go"] = goLim
	}
	if ex.VitestMaxWorkers != nil {
		feLim := lim.Languages["frontend"]
		feLim.Enabled = true
		setIfPtr(&feLim.MaxWorkers, ex.VitestMaxWorkers)
		lim.Languages["frontend"] = feLim
	}
}

// LoadEffective loads default policy, overlays global ~/.yct-dev/policy.yaml if present,
// then overlays <root>/.yct/policy.yaml and <root>/.yct-dev/policy.yaml if present, and validates invariants.
func LoadEffective(root string) (Policy, []string, error) {
	type overlayFile struct {
		path string
		raw  rawPolicy
	}
	var overlays []overlayFile
	sources := make([]string, 0, 3)

	loadFile := func(path string) error {
		data, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return fmt.Errorf("%s: %w", path, err)
		}
		raw, err := decodeRawPolicy(data)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		overlays = append(overlays, overlayFile{path: path, raw: raw})
		sources = append(sources, path)
		return nil
	}

	for _, candidate := range policyCandidatePaths(root) {
		if err := loadFile(candidate); err != nil {
			return Policy{}, sources, err
		}
	}

	effectiveMode := ModeBalanced
	for _, ov := range overlays {
		if ov.raw.Mode == nil {
			continue
		}
		if !ov.raw.Mode.Valid() {
			return Policy{}, sources, fmt.Errorf("%s: invalid policy mode %q", ov.path, *ov.raw.Mode)
		}
		effectiveMode = *ov.raw.Mode
	}

	p := ForMode(effectiveMode)
	for _, ov := range overlays {
		p.applyRawFields(ov.raw)
	}
	if err := p.Validate(); err != nil {
		return p, sources, err
	}
	return p, sources, nil
}

func policyCandidatePaths(root string) []string {
	var paths []string
	if globalPath, err := GlobalPolicyPath(); err == nil {
		paths = append(paths, globalPath)
	}
	if strings.TrimSpace(root) != "" {
		paths = append(paths, AltProjectPolicyPath(root), ProjectPolicyPath(root))
	}
	return paths
}

// WriteDefault writes an initialized concise override policy YAML file to targetPath.
// Keeping gates empty by default ensures changing `mode: strict` takes immediate effect.
func WriteDefault(targetPath string, overwrite bool) error {
	if !overwrite {
		if _, err := os.Stat(targetPath); err == nil {
			return fmt.Errorf("policy already exists at %s (pass --force to overwrite)", targetPath)
		}
	}
	if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
		return err
	}
	p := DefaultPolicy()
	type defaultYAML struct {
		Version         int             `yaml:"version"`
		Mode            Mode            `yaml:"mode"`
		Retrieval       RetrievalConfig `yaml:"retrieval"`
		Runtime         RuntimeConfig   `yaml:"runtime"`
		ExecutionLimits ExecutionLimits `yaml:"execution_limits"`
	}
	out, err := yaml.Marshal(defaultYAML{
		Version:         p.Version,
		Mode:            p.Mode,
		Retrieval:       p.Retrieval,
		Runtime:         p.Runtime,
		ExecutionLimits: p.ExecutionLimits,
	})
	if err != nil {
		return err
	}
	header := "# yct-developer severity & retrieval policy (top_k default 10, hard max 16)\n" +
		"# Set mode to balanced | strict | fast; add optional gates overrides below (per-rule presets follow mode).\n"
	return writeDurablePolicyFile(targetPath, append([]byte(header), out...))
}

func writeDurablePolicyFile(targetPath string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(targetPath), ".policy-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func(cause error) error {
		return errors.Join(cause, tmp.Close(), os.Remove(tmpName))
	}
	if err := tmp.Chmod(0o644); err != nil {
		return cleanup(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return cleanup(err)
	}
	if err := tmp.Sync(); err != nil {
		return cleanup(err)
	}
	if err := tmp.Close(); err != nil {
		return errors.Join(err, os.Remove(tmpName))
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return errors.Join(err, os.Remove(tmpName))
	}
	return nil
}

var inlineAllowRe = regexp.MustCompile(`yct(?:-dev)?:allow\s+([a-z0-9_]+)(?:\s+reason=(?:"([^"]*)"|([^\s,;]+)))?`)

// InlineAllow describes an inline rule exemption comment.
type InlineAllow struct {
	RuleID string `json:"rule_id"`
	Reason string `json:"reason"`
}

// ParseInlineAllow parses `// yct-dev:allow <rule_id> reason="..."` and `// yct:allow <rule_id> reason=...` comments.
func ParseInlineAllow(line string) (InlineAllow, bool) {
	m := inlineAllowRe.FindStringSubmatch(line)
	if len(m) < 2 {
		return InlineAllow{}, false
	}
	reason := ""
	if len(m) >= 3 && strings.TrimSpace(m[2]) != "" {
		reason = strings.TrimSpace(m[2])
	} else if len(m) >= 4 && strings.TrimSpace(m[3]) != "" {
		reason = strings.TrimSpace(m[3])
	}
	return InlineAllow{
		RuleID: m[1],
		Reason: reason,
	}, true
}
