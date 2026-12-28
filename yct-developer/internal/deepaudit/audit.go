package deepaudit

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/runner"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

const ReportSchemaVersion = "2.1"

// Options configures an offline sharded full-repository deep health audit.
type Options struct {
	RepoRoot        string
	SnapshotPath    string
	Modules         []string      // optional module shard prefix filters
	Languages       []string      // optional language/infra filters (go, python, typescript, java, dockerfile, docker_compose, nginx, kubernetes, sql, sysctl)
	SkipExternal    bool          // pure offline deterministic mode (skip spawning external analyzers, still transparently report 4-state not_run)
	ExternalTimeout time.Duration // per-tool bounded timeout (default 20s)
	MaxFiles        int           // max files to analyze (default 5000; <=0 uses default)
	MaxFileBytes    int64         // skip files larger than this (default 2 MiB)
	CaptureFindings bool
	ResolutionsPath string // optional engineer-supplied JSON array; obligations are rebuilt from disk
}

// ModuleShardSummary summarizes findings for one discovered module/directory shard.
type ModuleShardSummary struct {
	Module          string         `json:"module"`
	FilesScanned    int            `json:"files_scanned"`
	Languages       []string       `json:"languages"`
	SignalCount     int            `json:"signal_count"`
	ObligationCount int            `json:"obligation_count"`
	SeverityCounts  map[string]int `json:"severity_counts"`
	DomainCounts    map[string]int `json:"domain_counts"`
}

// LanguageShardSummary summarizes scanned files and signals for one language or infra adapter.
type LanguageShardSummary struct {
	Language    string `json:"language"`
	Files       int    `json:"files"`
	SignalCount int    `json:"signal_count"`
}

// DomainSummary summarizes signals and Track B anchor obligations for one of the 6 universal domains.
type DomainSummary struct {
	Domain          crosslang.Domain `json:"domain"`
	Label           string           `json:"label"`
	SignalCount     int              `json:"signal_count"`
	ObligationCount int              `json:"obligation_count"`
}

// DeepAuditReport is the structured JSON output of `yct-developer deep-audit`.
type DeepAuditReport struct {
	HighOrderIssues      []crosslang.HighOrderIssue         `json:"high_order_issues"`
	HighOrderGaps        []crosslang.HighOrderGap           `json:"high_order_gaps"`
	SchemaVersion        string                             `json:"schema_version"`
	GeneratedAt          string                             `json:"generated_at"`
	RepoRoot             string                             `json:"repo_root"`
	SnapshotGeneration   string                             `json:"snapshot_generation"`
	LoadedLangCards      int                                `json:"loaded_lang_agnostic_cards"`
	FilesScanned         int                                `json:"files_scanned"`
	FilesSkipped         int                                `json:"files_skipped"`
	TruncatedByLimit     bool                               `json:"truncated_by_limit,omitempty"`
	SkippedByClass       map[string]int                     `json:"skipped_by_class"`
	SeverityCounts       map[string]int                     `json:"severity_counts"`
	Modules              []ModuleShardSummary               `json:"modules"`
	Languages            []LanguageShardSummary             `json:"languages"`
	Domains              []DomainSummary                    `json:"domains"`
	ExternalTools        []runner.ExternalToolResult        `json:"external_tools"`
	Signals              []crosslang.HighLevelSignal        `json:"signals"`
	ArchitecturePanorama *ArchitecturePanorama              `json:"architecture_panorama,omitempty"`
	Obligations          []crosslang.TrackBAnchorObligation `json:"obligations"`
	DurationMS           int64                              `json:"duration_ms"`
	Closure              *crosslang.AnchorClosureValidation `json:"closure,omitempty"`
	RawSignals           []crosslang.HighLevelSignal        `json:"-"`
	ArchitectureHints    []crosslang.HighLevelSignal        `json:"-"`
	BaseCoverage         []archfacts.Coverage               `json:"-"`
	InfraScopeGaps       []crosslang.InfraScopeGap          `json:"-"`
	InfraFacts           []archfacts.InfraFact              `json:"-"`
}

type discoveredFile struct {
	relPath  string
	absPath  string
	module   string
	langKind string
	content  []byte
}

// Run executes an offline sharded deep health audit over opts.RepoRoot.
func Run(ctx context.Context, opts Options) (DeepAuditReport, error) {
	start := time.Now()
	absRoot, err := normalizeAuditOptions(&opts)
	if err != nil {
		return DeepAuditReport{}, err
	}
	rtCfg := loadAuditRuntimeConfig(absRoot)
	snap, snapGen, langCards, err := loadAuditSnapshot(absRoot, opts)
	if err != nil {
		return DeepAuditReport{}, err
	}

	disc, err := discoverAuditFiles(ctx, absRoot, opts, analyzer.NewRepoFileClassifier(absRoot, rtCfg))
	if err != nil {
		return DeepAuditReport{}, err
	}
	sigPass, err := runAuditSignalPass(ctx, absRoot, opts, disc)
	if err != nil {
		return DeepAuditReport{}, err
	}

	obligations := crosslang.BindSignalsToLangAgnosticCards(sigPass.allSignals, snap.L1Cards)
	closure, err := evaluateAuditClosure(absRoot, opts, obligations, disc, sigPass)
	if err != nil {
		return DeepAuditReport{}, err
	}

	selectedGoModDirs := resolveSelectedGoModDirs(sigPass.filesByLang["go"], disc.goModDirs)
	externalTools := orchestrateExternalAnalyzers(ctx, absRoot, selectedGoModDirs, sigPass.filesByLang, opts)
	if externalTools == nil {
		externalTools = []runner.ExternalToolResult{}
	}

	return assembleAuditReport(auditReportInput{
		absRoot:       absRoot,
		snapGen:       snapGen,
		langCards:     langCards,
		start:         start,
		disc:          disc,
		sigPass:       sigPass,
		obligations:   obligations,
		closure:       closure,
		externalTools: externalTools,
	}), nil
}

func normalizeAuditOptions(opts *Options) (string, error) {
	if strings.TrimSpace(opts.RepoRoot) == "" {
		opts.RepoRoot = "."
	}
	absRoot, err := filepath.Abs(opts.RepoRoot)
	if err != nil {
		return "", fmt.Errorf("resolve repo root: %w", err)
	}
	absRoot, err = filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", fmt.Errorf("resolve repo root symlinks: %w", err)
	}
	info, err := os.Stat(absRoot)
	if err != nil {
		return "", fmt.Errorf("stat repo root: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("repo root %q is not a directory", absRoot)
	}
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = 5000
	}
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = 2 << 20
	}
	if opts.ExternalTimeout <= 0 {
		opts.ExternalTimeout = 20 * time.Second
	}
	return absRoot, nil
}

func loadAuditRuntimeConfig(absRoot string) policy.RuntimeConfig {
	pol, _, err := policy.LoadEffective(absRoot)
	if err != nil {
		return policy.RuntimeConfig{}
	}
	return pol.Runtime
}

func loadAuditSnapshot(absRoot string, opts Options) (tokenize.SnapshotV2, string, int, error) {
	snap, snapGen := loadSnapshotOptional(absRoot, opts.SnapshotPath)
	if (opts.SnapshotPath != "" || opts.ResolutionsPath != "") && snapGen == "builtin-fallback" {
		return tokenize.SnapshotV2{}, "", 0, fmt.Errorf("a readable, valid rule snapshot is required for this review")
	}
	langCards := 0
	for _, c := range snap.L1Cards {
		if c.Status == "active" && c.Stack == "lang_agnostic" {
			langCards++
		}
	}
	return snap, snapGen, langCards, nil
}

type auditSignalPassResult struct {
	allSignals        []crosslang.HighLevelSignal
	rawSignals        []crosslang.HighLevelSignal
	architectureHints []crosslang.HighLevelSignal
	highOrderSignals  []crosslang.HighLevelSignal
	highOrderGaps     []crosslang.HighOrderGap
	baseCoverage      []archfacts.Coverage
	infraScopeGaps    []crosslang.InfraScopeGap
	infraFacts        []archfacts.InfraFact
	workspaceGaps     []crosslang.HighOrderGap
	filesByLang       map[string][]string
	fileToModule      map[string]string
	modFiles          map[string]int
	modLangSet        map[string]map[string]bool
	modSignals        map[string]int
	modSev            map[string]map[string]int
	modDom            map[string]map[string]int
	langSignals       map[string]int
	sevCounts         map[string]int
}

func runAuditSignalPass(ctx context.Context, absRoot string, opts Options, disc auditDiscoveryResult) (auditSignalPassResult, error) {
	ownership := crosslang.BuildTableOwnershipIndexFromFiles(disc.ownershipFiles)
	ownership.RepoScoped = ownership.RepoScoped && disc.ownershipComplete
	res := auditSignalPassResult{
		highOrderGaps: []crosslang.HighOrderGap{},
		filesByLang:   make(map[string][]string),
		fileToModule:  make(map[string]string, len(disc.filtered)),
		modFiles:      make(map[string]int),
		modLangSet:    make(map[string]map[string]bool),
		modSignals:    make(map[string]int),
		modSev:        make(map[string]map[string]int),
		modDom:        make(map[string]map[string]int),
		langSignals:   make(map[string]int),
		sevCounts:     map[string]int{"block": 0, "audit_required": 0, "advisory": 0},
	}
	reportInfraGap, reportInfraFact := buildAuditInfraCallbacks(opts, &res)
	obsCtx := auditFileObserveCtx{
		absRoot:         absRoot,
		opts:            opts,
		ownership:       ownership,
		reportInfraGap:  reportInfraGap,
		reportInfraFact: reportInfraFact,
		res:             &res,
	}
	wsFiles := make([]crosslang.WorkspaceSourceFile, 0, len(disc.filtered))
	for _, f := range disc.filtered {
		wsFiles = append(wsFiles, observeDiscoveredAuditFile(ctx, obsCtx, f))
	}
	workspaceSignals, workspaceGaps, err := crosslang.NewHighOrderScope(true, nil, nil).ObserveWorkspace(ctx, absRoot, wsFiles)
	res.workspaceGaps = workspaceGaps
	res.highOrderGaps = append(res.highOrderGaps, workspaceGaps...)
	if err != nil {
		return res, fmt.Errorf("analyze workspace high-order evidence: %w", err)
	}
	if opts.CaptureFindings {
		res.rawSignals = append(res.rawSignals, workspaceSignals...)
	}
	res.highOrderSignals = append(res.highOrderSignals, workspaceSignals...)
	res.allSignals = crosslang.DeduplicateSignals(append(res.allSignals, workspaceSignals...))
	tallyAuditSignalCounts(&res)
	return res, nil
}

func buildAuditInfraCallbacks(opts Options, res *auditSignalPassResult) (func(crosslang.InfraScopeGap), func(archfacts.InfraFact)) {
	if !opts.CaptureFindings {
		return nil, nil
	}
	reportGap := func(gap crosslang.InfraScopeGap) {
		res.infraScopeGaps = append(res.infraScopeGaps, gap)
	}
	var reportFact func(archfacts.InfraFact)
	if opts.SkipExternal {
		reportFact = func(fact archfacts.InfraFact) {
			res.infraFacts = append(res.infraFacts, fact)
		}
	}
	return reportGap, reportFact
}

type auditFileObserveCtx struct {
	absRoot         string
	opts            Options
	ownership       *crosslang.TableOwnershipIndex
	reportInfraGap  func(crosslang.InfraScopeGap)
	reportInfraFact func(archfacts.InfraFact)
	res             *auditSignalPassResult
}

func observeDiscoveredAuditFile(
	ctx context.Context,
	obs auditFileObserveCtx,
	f discoveredFile,
) crosslang.WorkspaceSourceFile {
	absRoot, opts, ownership, res := obs.absRoot, obs.opts, obs.ownership, obs.res
	res.fileToModule[f.relPath] = f.module
	res.filesByLang[f.langKind] = append(res.filesByLang[f.langKind], f.relPath)
	res.modFiles[f.module]++
	if res.modLangSet[f.module] == nil {
		res.modLangSet[f.module] = make(map[string]bool)
	}
	res.modLangSet[f.module][f.langKind] = true

	sigs, state := crosslang.ObserveWorkspaceFileWithArchitectureEvidenceContext(ctx, absRoot, f.relPath, f.content, obs.reportInfraGap, obs.reportInfraFact, func(hint crosslang.HighLevelSignal) {
		if hint.SignalID == "native-architecture-unavailable" {
			res.highOrderGaps = append(res.highOrderGaps, crosslang.HighOrderGap{File: hint.File, Reason: hint.Detail})
		} else {
			res.architectureHints = append(res.architectureHints, hint)
		}
	}, ownership)
	res.highOrderSignals = append(res.highOrderSignals, sigs...)
	if state == archfacts.Truncated {
		res.highOrderGaps = append(res.highOrderGaps, crosslang.HighOrderGap{File: f.relPath, Reason: "local observation coverage: " + string(state)})
	}
	if opts.CaptureFindings {
		res.rawSignals = append(res.rawSignals, sigs...)
	}
	if opts.CaptureFindings || opts.ResolutionsPath != "" {
		res.baseCoverage = append(res.baseCoverage, archfacts.Coverage{Predicate: "local-syntax", Subject: f.relPath, State: state})
	}
	res.allSignals = append(res.allSignals, crosslang.DeduplicateSignals(sigs)...)
	return crosslang.WorkspaceSourceFile{RelPath: f.relPath, LangKind: f.langKind, Content: f.content}
}

func tallyAuditSignalCounts(res *auditSignalPassResult) {
	for _, s := range res.allSignals {
		mod := res.fileToModule[s.File]
		if mod != "" {
			res.modSignals[mod]++
			if res.modSev[mod] == nil {
				res.modSev[mod] = make(map[string]int)
			}
			res.modSev[mod][s.Severity]++
			if res.modDom[mod] == nil {
				res.modDom[mod] = make(map[string]int)
			}
			res.modDom[mod][string(s.Domain)]++
		}
		res.langSignals[s.AdapterKind]++
		res.sevCounts[s.Severity]++
	}
}

func evaluateAuditClosure(
	absRoot string,
	opts Options,
	obligations []crosslang.TrackBAnchorObligation,
	disc auditDiscoveryResult,
	sigPass auditSignalPassResult,
) (*crosslang.AnchorClosureValidation, error) {
	if opts.ResolutionsPath == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(opts.ResolutionsPath)
	if err != nil {
		return nil, fmt.Errorf("read resolutions: %w", err)
	}
	var resolutions []crosslang.AnchorObligationResolution
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&resolutions); err != nil {
		return nil, fmt.Errorf("decode resolutions: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("resolutions must contain one JSON array")
	}
	validated := crosslang.ValidateAnchorResolutions(absRoot, obligations, resolutions)
	if disc.hasIncompleteDiscovery(sigPass.workspaceGaps) {
		validated.Passed = false
		validated.Errors = append(validated.Errors, "review incomplete: files were skipped or truncated")
	}
	for _, coverage := range sigPass.baseCoverage {
		if coverage.State == archfacts.SyntaxInvalid {
			validated.Passed = false
			validated.Errors = append(validated.Errors, "review incomplete: syntax invalid in "+coverage.Subject)
		} else if coverage.State == archfacts.Truncated {
			validated.Passed = false
			validated.Errors = append(validated.Errors, "review incomplete: observation truncated in "+coverage.Subject)
		}
	}
	return &validated, nil
}

func resolveSelectedGoModDirs(goFiles []string, goModDirs map[string]bool) map[string]bool {
	selected := make(map[string]bool)
	for _, rel := range goFiles {
		for dir := filepath.ToSlash(filepath.Dir(rel)); ; dir = filepath.ToSlash(filepath.Dir(dir)) {
			if goModDirs[dir] {
				selected[dir] = true
				break
			}
			if dir == "." {
				break
			}
		}
	}
	return selected
}

// SnapshotPaths lists the catalog inputs in the order used by deep-audit.
func SnapshotPaths(repoRoot, explicitPath string) []string {
	if strings.TrimSpace(explicitPath) != "" {
		return []string{explicitPath}
	}
	candidates := []string{filepath.Join(repoRoot, "catalog", "cards-v2.snapshot.json")}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "..", "catalog", "cards-v2.snapshot.json"))
	}
	return candidates
}

func loadSnapshotOptional(repoRoot, explicitPath string) (tokenize.SnapshotV2, string) {
	for _, p := range SnapshotPaths(repoRoot, explicitPath) {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		snap, err := tokenize.DecodeSnapshotJSON(raw)
		if err == nil {
			return snap, snap.GenerationID
		}
	}
	return tokenize.SnapshotV2{}, "builtin-fallback"
}
