package fsm

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/worktree"
)

// 阻断权必须来自当前卡片的确定性规则，不能由会话账本或启发式风险升级。
func cardCanBlockSite(card tokenize.CardV2, site SiteObservationV2) bool {
	if card.Status != "active" || card.SeverityHint != "block" || card.Activation == nil {
		return false
	}
	for _, spec := range card.Activation.TriggerSpecs {
		if specCanBlockSite(spec, site) {
			return true
		}
	}
	return false
}

func specCanBlockSite(spec tokenize.TriggerSpecV2, site SiteObservationV2) bool {
	if spec.Kind != "code_transition" || spec.ResponseMode != "arm_obligation" {
		return false
	}
	if !containsStr(spec.Fingerprints, site.Fingerprint) {
		return false
	}
	if spec.MinConfidence == "high" && site.Confidence != "high" {
		return false
	}
	return spec.TrackARuleID != "" || spec.PolicyRuleRef != ""
}

// Git/CI 从入口固定的树对象重算，不消费 Stop 工作树账本，也不改写其消警状态。
func (r s3StageRunner) auditDeliveryTree(ctx context.Context, env eventbus.EnvelopeV2, st *SessionStateV2, snap tokenize.SnapshotV2, out *eventbus.HostOutput, res *ProcessResult) int {
	if env.DeliveryRefsProvided {
		summaries := make([]string, 0, len(env.DeliveryCommits))
		code := 0
		for _, commit := range env.DeliveryCommits {
			var part eventbus.HostOutput
			if result := auditDeliveryCommitTree(ctx, r.engine, commitAuditInput{
				env: env, commit: commit, state: st, snapshot: snap, hostOut: &part, result: res,
			}); result != 0 {
				code = result
			}
			summaries = append(summaries, part.StopAdvisory)
		}
		out.Decision = "allow"
		if code != 0 {
			out.Decision = "block"
		}
		out.StopAdvisory = strings.Join(summaries, "\n")
		return code
	}
	return auditDeliveryCommitTree(ctx, r.engine, commitAuditInput{
		env: env, commit: "HEAD", state: st, snapshot: snap, hostOut: out, result: res,
	})
}

type commitAuditInput struct {
	env      eventbus.EnvelopeV2
	commit   string
	state    *SessionStateV2
	snapshot tokenize.SnapshotV2
	hostOut  *eventbus.HostOutput
	result   *ProcessResult
}

func failCommitAudit(out *eventbus.HostOutput, rawEvent, label, sha string, err error) int {
	out.Decision = "block"
	out.StopAdvisory = fmt.Sprintf("[yct-developer %s] %s=%s review incomplete: %v", rawEvent, label, sha, err)
	return 2
}

func auditDeliveryCommitTree(ctx context.Context, e *Engine, in commitAuditInput) int {
	env, st, snap, out, res := in.env, in.state, in.snapshot, in.hostOut, in.result
	label, sha, err := resolveCommitTreeSHA(ctx, e, env, in.commit, res)
	if err != nil {
		return failCommitAudit(out, env.RawEvent, label, sha, err)
	}
	files, err := worktree.ListTreeFiles(ctx, e.opts.RepoRoot, sha)
	if err != nil {
		return failCommitAudit(out, env.RawEvent, label, sha, err)
	}
	fileSet := buildStringSet(files)
	snap, err = loadCommitTreeSnapshot(ctx, e, sha, files, snap, res)
	if err != nil {
		return failCommitAudit(out, env.RawEvent, label, sha, err)
	}
	changed, err := resolveDeliveryChangedFiles(ctx, e, env, files, fileSet)
	if err != nil {
		return failCommitAudit(out, env.RawEvent, label, sha, err)
	}
	if res.SnapshotLoaded && len(snap.GenerationID) >= 4 {
		st.KnowledgeGenerationID = snap.GenerationID
	}
	sources, readRelated, err := collectDeliverySources(ctx, e, sha, files, fileSet)
	if err != nil {
		return failCommitAudit(out, env.RawEvent, label, sha, err)
	}
	packageSignals, err := buildDeliveryLockSignals(sources, changed)
	if err != nil {
		return failCommitAudit(out, env.RawEvent, label, sha, err)
	}
	baselineGaps := newDeliveryBaselineGapChecker(ctx, e, env, snap.L1Cards)
	gaps, advisories, blocking, err := evaluateDeliverySources(deliverySourceEvalInput{
		engine:         e,
		sources:        sources,
		changed:        changed,
		snap:           snap,
		readRelated:    readRelated,
		packageSignals: packageSignals,
		baselineGaps:   baselineGaps,
	})
	if err != nil {
		return failCommitAudit(out, env.RawEvent, label, sha, err)
	}
	return writeDeliveryAuditResult(out, deliveryAuditSummary{
		rawEvent: env.RawEvent, label: label, sha: sha, blocking: blocking, gaps: gaps, advisories: advisories,
	})
}

func buildStringSet(items []string) map[string]bool {
	set := make(map[string]bool, len(items))
	for _, item := range items {
		set[item] = true
	}
	return set
}

func resolveCommitTreeSHA(ctx context.Context, e *Engine, env eventbus.EnvelopeV2, commit string, res *ProcessResult) (string, string, error) {
	if env.Host == eventbus.HostGit && env.RawEvent == "pre-commit" {
		sha, err := worktree.ComputeStagedTreeSHA(ctx, e.opts.RepoRoot)
		res.StagedTreeSHA = sha
		return "staged_tree_sha", sha, err
	}
	sha, err := worktree.CommitTreeSHA(ctx, e.opts.RepoRoot, commit)
	return "commit_tree_sha", sha, err
}

func loadCommitTreeSnapshot(ctx context.Context, e *Engine, sha string, files []string, snap tokenize.SnapshotV2, res *ProcessResult) (tokenize.SnapshotV2, error) {
	if strings.TrimSpace(e.opts.SnapshotPath) == "" {
		loaded, err := deliveryTreeSnapshot(ctx, e, sha, files)
		if err != nil {
			return tokenize.SnapshotV2{}, fmt.Errorf("delivery snapshot: %w", err)
		}
		res.SnapshotLoaded = true
		return loaded, nil
	}
	if strings.TrimSpace(snap.GenerationID) == "" {
		return tokenize.SnapshotV2{}, fmt.Errorf("explicit snapshot has empty generation_id")
	}
	return snap, nil
}

func resolveDeliveryChangedFiles(ctx context.Context, e *Engine, env eventbus.EnvelopeV2, files []string, fileSet map[string]bool) (map[string]bool, error) {
	changed := make(map[string]bool, len(files))
	if env.Host == eventbus.HostGit && env.RawEvent == "pre-commit" {
		staged, err := worktree.ListStagedFiles(ctx, e.opts.RepoRoot)
		if err != nil {
			return nil, fmt.Errorf("list staged files: %w", err)
		}
		for _, rel := range staged {
			changed[rel] = fileSet[rel]
		}
		return changed, nil
	}
	for _, rel := range files {
		changed[rel] = true
	}
	return changed, nil
}

func collectDeliverySources(
	ctx context.Context,
	e *Engine,
	sha string,
	files []string,
	fileSet map[string]bool,
) ([]crosslang.WorkspaceSourceFile, func(string) ([]byte, error), error) {
	classificationRoot, cleanup, err := worktree.TreeClassificationRoot(ctx, e.opts.RepoRoot, sha, files)
	if err != nil {
		return nil, nil, err
	}
	defer cleanup()
	pol, _, err := policy.LoadEffective(classificationRoot)
	if err != nil {
		return nil, nil, err
	}
	classifier := analyzer.NewRepoFileClassifier(classificationRoot, pol.Runtime)
	treeBytes := make(map[string][]byte)
	readRelated := func(rel string) ([]byte, error) {
		if !fileSet[rel] {
			return nil, fs.ErrNotExist
		}
		if raw, ok := treeBytes[rel]; ok {
			return raw, nil
		}
		raw, err := worktree.ReadTreeFile(ctx, e.opts.RepoRoot, sha, rel)
		if err == nil {
			treeBytes[rel] = raw
		}
		return raw, err
	}
	var sources []crosslang.WorkspaceSourceFile
	for _, rel := range files {
		src, ok, err := loadFirstPartyDeliverySource(rel, classifier, readRelated)
		if err != nil {
			return nil, nil, err
		}
		if ok {
			sources = append(sources, crosslang.WorkspaceSourceFile{RelPath: rel, Content: src})
		}
	}
	return sources, readRelated, nil
}

func loadFirstPartyDeliverySource(rel string, classifier *analyzer.RepoFileClassifier, readRelated func(string) ([]byte, error)) ([]byte, bool, error) {
	if !isCandidateAdapterPath(rel) || shouldSkipRelSourceDir(classifier, rel) {
		return nil, false, nil
	}
	src, err := readRelated(rel)
	if err != nil {
		return nil, false, err
	}
	if crosslang.AdapterLanguageForFile(rel, src) == "" {
		return nil, false, nil
	}
	if classifier.ClassifyFile(rel, src).Classification != analyzer.FileClassFirstParty {
		return nil, false, nil
	}
	return src, true, nil
}

func shouldSkipRelSourceDir(classifier *analyzer.RepoFileClassifier, rel string) bool {
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		if classifier.ShouldSkipWalkDirForSource(strings.Join(parts[:i], "/")) {
			return true
		}
	}
	return false
}

func buildDeliveryLockSignals(sources []crosslang.WorkspaceSourceFile, changed map[string]bool) (map[string][]crosslang.HighLevelSignal, error) {
	packageSignals := make(map[string][]crosslang.HighLevelSignal)
	lockSignals, err := crosslang.AnalyzeFixedGoLockOrder(sources, changed)
	if err != nil {
		return nil, err
	}
	for _, signal := range lockSignals {
		target := signal.File
		if !changed[target] {
			target = signal.GoLockOrderCycle.MatchingFile(func(file string) bool { return changed[file] })
			if target == "" {
				continue
			}
		}
		packageSignals[target] = append(packageSignals[target], signal)
	}
	return packageSignals, nil
}

type deliverySourceEvalInput struct {
	engine         *Engine
	sources        []crosslang.WorkspaceSourceFile
	changed        map[string]bool
	snap           tokenize.SnapshotV2
	readRelated    func(string) ([]byte, error)
	packageSignals map[string][]crosslang.HighLevelSignal
	baselineGaps   func(string) map[string]bool
}

func evaluateDeliverySources(in deliverySourceEvalInput) ([]string, []deliveryAdvisory, int, error) {
	e, sources, changed, snap, readRelated, packageSignals := in.engine, in.sources, in.changed, in.snap, in.readRelated, in.packageSignals
	ownership := crosslang.BuildTableOwnershipIndexFromFiles(sources)
	txResolver, dependentSet := buildDeliveryTxContext(sources, changed, readRelated)
	var gaps []string
	var advisories []deliveryAdvisory
	blocking := 0
	for _, source := range sources {
		rel, src := source.RelPath, source.Content
		obs := ExtractFileSitesWithTxResolver(e.opts.StateRoot, e.repoRootHash, rel, src, txResolver)
		if obs.ParseStatus != ParseStatusOK {
			return nil, nil, 0, fmt.Errorf("%s: parse_status=%s", rel, obs.ParseStatus)
		}
		if !changed[rel] {
			if dependentSet[rel] {
				b, g, adv := evaluateDeliveryTrackA(filterTxBoundarySites(obs.Sites), snap.L1Cards)
				if b > 0 && in.baselineGaps != nil {
					g, b = filterOutBaselineGaps(g, in.baselineGaps(rel))
				}
				blocking += b
				gaps = append(gaps, g...)
				advisories = append(advisories, adv...)
			}
			continue
		}
		b, g, adv := evaluateDeliveryTrackA(obs.Sites, snap.L1Cards)
		blocking += b
		gaps = append(gaps, g...)
		advisories = append(advisories, adv...)

		raw, state := crosslang.ObserveFileWithRelatedFiles(rel, src, readRelated, ownership)
		if state == archfacts.Truncated {
			return nil, nil, 0, fmt.Errorf("%s: go-lock-order %s", rel, state)
		}
		signals := append(crosslang.DeduplicateSignals(raw), packageSignals[rel]...)
		b, g, adv = evaluateDeliveryTrackB(signals, snap.L1Cards)
		blocking += b
		gaps = append(gaps, g...)
		advisories = append(advisories, adv...)
	}
	return gaps, advisories, blocking, nil
}

func buildDeliveryTxContext(
	sources []crosslang.WorkspaceSourceFile,
	changed map[string]bool,
	readRelated func(string) ([]byte, error),
) (*analyzer.TxPackageResolver, map[string]bool) {
	srcByPath := make(map[string][]byte, len(sources))
	var allGo, changedGo []string
	for _, s := range sources {
		srcByPath[s.RelPath] = s.Content
		if strings.HasSuffix(s.RelPath, ".go") && !strings.HasSuffix(s.RelPath, "_test.go") {
			allGo = append(allGo, s.RelPath)
			if changed[s.RelPath] {
				changedGo = append(changedGo, s.RelPath)
			}
		}
	}
	hintRel := ""
	if len(changedGo) > 0 {
		hintRel = changedGo[0]
	} else if len(allGo) > 0 {
		hintRel = allGo[0]
	}
	reader := analyzer.NewTreeGoSourceReader(allGo, func(rel string) ([]byte, error) {
		if raw, ok := srcByPath[rel]; ok {
			return raw, nil
		}
		return readRelated(rel)
	})
	resolver := analyzer.NewTxPackageResolver(reader, hintRel)
	depSet := make(map[string]bool)
	for _, dep := range analyzer.FindDependentGoFiles(reader, allGo, changedGo, hintRel) {
		depSet[dep] = true
	}
	return resolver, depSet
}

func filterTxBoundarySites(sites []SiteObservationV2) []SiteObservationV2 {
	var out []SiteObservationV2
	for _, s := range sites {
		if s.Fingerprint == txBoundaryFingerprint {
			out = append(out, s)
		}
	}
	return out
}

func filterOutBaselineGaps(gaps []string, baseline map[string]bool) ([]string, int) {
	if len(baseline) == 0 {
		return gaps, len(gaps)
	}
	out := make([]string, 0, len(gaps))
	for _, g := range gaps {
		if !baseline[g] {
			out = append(out, g)
		}
	}
	return out, len(out)
}

type deliveryBaselineChecker struct {
	ctx         context.Context
	engine      *Engine
	cards       []tokenize.CardV2
	initialized bool
	headSHA     string
	headFileSet map[string]bool
	headRead    func(string) ([]byte, error)
	headReader  analyzer.GoSourceReader
}

// Lazy HEAD baseline checker suppresses pre-existing Track A gaps in unmodified dependent files during pre-commit.
func newDeliveryBaselineGapChecker(
	ctx context.Context,
	e *Engine,
	env eventbus.EnvelopeV2,
	cards []tokenize.CardV2,
) func(string) map[string]bool {
	if env.Host != eventbus.HostGit || env.RawEvent != "pre-commit" || e.opts.RepoRoot == "" {
		return nil
	}
	checker := &deliveryBaselineChecker{ctx: ctx, engine: e, cards: cards}
	return checker.gapsFor
}

func (c *deliveryBaselineChecker) init() {
	c.initialized = true
	headSHA, err := worktree.CommittedTreeSHA(c.ctx, c.engine.opts.RepoRoot)
	if err != nil {
		return
	}
	headFiles, err := worktree.ListTreeFiles(c.ctx, c.engine.opts.RepoRoot, headSHA)
	if err != nil {
		return
	}
	c.headSHA = headSHA
	c.headFileSet = buildStringSet(headFiles)
	var headGo []string
	for _, f := range headFiles {
		if strings.HasSuffix(f, ".go") && !strings.HasSuffix(f, "_test.go") {
			headGo = append(headGo, f)
		}
	}
	cache := make(map[string][]byte)
	c.headRead = func(p string) ([]byte, error) {
		if !c.headFileSet[p] {
			return nil, fs.ErrNotExist
		}
		if raw, ok := cache[p]; ok {
			return raw, nil
		}
		raw, err := worktree.ReadTreeFile(c.ctx, c.engine.opts.RepoRoot, c.headSHA, p)
		if err == nil {
			cache[p] = raw
		}
		return raw, err
	}
	c.headReader = analyzer.NewTreeGoSourceReader(headGo, c.headRead)
}

func (c *deliveryBaselineChecker) gapsFor(rel string) map[string]bool {
	if !c.initialized {
		c.init()
	}
	if c.headRead == nil || !c.headFileSet[rel] {
		return nil
	}
	headSrc, err := c.headRead(rel)
	if err != nil {
		return nil
	}
	headResolver := analyzer.NewTxPackageResolver(c.headReader, rel)
	obs := ExtractFileSitesWithTxResolver(c.engine.opts.StateRoot, c.engine.repoRootHash, rel, headSrc, headResolver)
	if obs.ParseStatus != ParseStatusOK {
		return nil
	}
	_, headGapList, _ := evaluateDeliveryTrackA(filterTxBoundarySites(obs.Sites), c.cards)
	return buildStringSet(headGapList)
}

func evaluateDeliveryTrackA(sites []SiteObservationV2, cards []tokenize.CardV2) (int, []string, []deliveryAdvisory) {
	var gaps []string
	var advisories []deliveryAdvisory
	blocking := 0
	for _, site := range sites {
		for _, card := range matchCardsForCodeTransition(cards, site) {
			if cardCanBlockSite(card, site) {
				gaps = append(gaps, "Track A BLOCK: "+card.CardID+" @ "+SiteScopeKey(site))
				blocking++
			} else {
				advisories = append(advisories, deliveryAdvisory{Track: "Track A", Severity: card.SeverityHint, CardID: card.CardID, Anchor: SiteScopeKey(site)})
			}
		}
	}
	return blocking, gaps, advisories
}

func evaluateDeliveryTrackB(signals []crosslang.HighLevelSignal, cards []tokenize.CardV2) (int, []string, []deliveryAdvisory) {
	var gaps []string
	var advisories []deliveryAdvisory
	blocking := 0
	for _, ob := range crosslang.BindSignalsToLangAgnosticCards(signals, cards) {
		if strings.EqualFold(ob.Severity, "block") {
			gaps = append(gaps, "Track B BLOCK: "+ob.CardID+" @ "+ob.Anchor)
			blocking++
		} else {
			advisories = append(advisories, deliveryAdvisory{Track: "Track B", Severity: ob.Severity, CardID: ob.CardID, Anchor: ob.Anchor})
		}
	}
	return blocking, gaps, advisories
}

type deliveryAuditSummary struct {
	rawEvent   string
	label      string
	sha        string
	blocking   int
	gaps       []string
	advisories []deliveryAdvisory
}

func writeDeliveryAuditResult(out *eventbus.HostOutput, in deliveryAuditSummary) int {
	out.Decision = "allow"
	if in.blocking > 0 {
		out.Decision = "block"
	}
	advisoryLines := summarizeDeliveryAdvisories(in.advisories)
	body := strings.Join(in.gaps, "\n")
	if len(advisoryLines) > 0 {
		if body != "" {
			body += "\n"
		}
		body += "advisory_summary:\n" + strings.Join(advisoryLines, "\n")
	}
	out.StopAdvisory = fmt.Sprintf("[yct-developer %s] %s=%s required=%d\n%s", in.rawEvent, in.label, in.sha, in.blocking, body)
	if in.blocking > 0 {
		return 2
	}
	return 0
}

type deliveryAdvisory struct {
	Track    string
	Severity string
	CardID   string
	Anchor   string
}

type deliveryAdvisoryKey struct {
	Track    string
	Severity string
	CardID   string
}

func summarizeDeliveryAdvisories(items []deliveryAdvisory) []string {
	counts := make(map[deliveryAdvisoryKey]int, len(items))
	anchors := make(map[deliveryAdvisoryKey]map[string]bool, len(items))
	for _, item := range items {
		if strings.TrimSpace(item.Severity) == "" {
			item.Severity = "advisory"
		}
		key := deliveryAdvisoryKey{Track: item.Track, Severity: item.Severity, CardID: item.CardID}
		counts[key]++
		if item.Anchor != "" {
			if anchors[key] == nil {
				anchors[key] = make(map[string]bool)
			}
			anchors[key][item.Anchor] = true
		}
	}
	keys := make([]deliveryAdvisoryKey, 0, len(counts))
	for item := range counts {
		keys = append(keys, item)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Severity != keys[j].Severity {
			return keys[i].Severity < keys[j].Severity
		}
		if keys[i].CardID != keys[j].CardID {
			return keys[i].CardID < keys[j].CardID
		}
		return keys[i].Track < keys[j].Track
	})
	lines := make([]string, 0, len(keys))
	var b strings.Builder
	for _, item := range keys {
		anchorList := make([]string, 0, len(anchors[item]))
		for anchor := range anchors[item] {
			anchorList = append(anchorList, anchor)
		}
		sort.Strings(anchorList)
		b.Reset()
		b.WriteString("- ")
		b.WriteString(item.Track)
		b.WriteByte(' ')
		b.WriteString(item.Severity)
		b.WriteString(": ")
		b.WriteString(item.CardID)
		b.WriteString(" count=")
		b.WriteString(strconv.Itoa(counts[item]))
		b.WriteString(" severity=")
		b.WriteString(item.Severity)
		b.WriteString(" card_id=")
		b.WriteString(item.CardID)
		b.WriteString(" anchors=")
		b.WriteString(strings.Join(anchorList, ","))
		lines = append(lines, b.String())
	}
	return lines
}

// 默认交付快照与代码来自同一树；技能安装目录仍可提供仓外快照。
func deliveryTreeSnapshot(ctx context.Context, e *Engine, sha string, files []string) (tokenize.SnapshotV2, error) {
	const rel = "catalog/cards-v2.snapshot.json"
	if containsStr(files, rel) {
		raw, err := worktree.ReadTreeFile(ctx, e.opts.RepoRoot, sha, rel)
		if err != nil {
			return tokenize.SnapshotV2{}, err
		}
		return tokenize.DecodeSnapshotJSON(raw)
	}
	if exe, err := os.Executable(); err == nil {
		candidate, err := filepath.EvalSymlinks(filepath.Join(filepath.Dir(exe), "..", rel))
		if os.IsNotExist(err) {
			return tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "v2-empty-local"}, nil
		}
		if err != nil {
			return tokenize.SnapshotV2{}, err
		}
		root, err := filepath.EvalSymlinks(e.opts.RepoRoot)
		if err != nil {
			return tokenize.SnapshotV2{}, err
		}
		within, err := filepath.Rel(root, candidate)
		if err != nil {
			return tokenize.SnapshotV2{}, err
		}
		if within != ".." && !strings.HasPrefix(within, ".."+string(filepath.Separator)) {
			return tokenize.SnapshotV2{}, fmt.Errorf("%s is absent from reviewed tree; refusing worktree snapshot", rel)
		}
		raw, err := os.ReadFile(candidate)
		if err != nil {
			return tokenize.SnapshotV2{}, err
		}
		return tokenize.DecodeSnapshotJSON(raw)
	}
	return tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "v2-empty-local"}, nil
}
