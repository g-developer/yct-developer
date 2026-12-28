package fsm

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

type ChangeClass string

const (
	introduced       ChangeClass = "introduced"
	worsened         ChangeClass = "worsened"
	touchedUnchanged ChangeClass = "touched_unchanged"
	unchangedLegacy  ChangeClass = "unchanged_legacy"
	removed          ChangeClass = "removed"
	unattributable   ChangeClass = "unattributable"
)

type v3Resolution struct {
	Digest       string `json:"digest"`
	RuleRevision string `json:"rule_revision"`
}

type v3Issue struct {
	IssueKey          string                           `json:"issue_key"`
	Finding           crosslang.TrackBAnchorObligation `json:"finding"`
	Fact              archfacts.FactDigest             `json:"fact"`
	RuleRevision      string                           `json:"rule_revision"`
	Change            ChangeClass                      `json:"change"`
	Present           bool                             `json:"present"`
	Resolution        *v3Resolution                    `json:"resolution,omitempty"`
	Validity          string                           `json:"resolution_validity,omitempty"`
	localGoStopSignal string
}

type v3FileEvidence struct {
	File     string                      `json:"file"`
	Signals  []crosslang.HighLevelSignal `json:"signals"`
	Issues   []v3Issue                   `json:"issues"`
	Topology []v3TopologyIssue           `json:"topology,omitempty"`
	Sites    []SiteObservationV2         `json:"sites,omitempty"`
}

type v3Operation struct {
	File         string         `json:"file"`
	ToolID       string         `json:"tool_id"`
	Turn         int            `json:"turn"`
	BeforeSHA    string         `json:"before_sha256"`
	BeforeExists bool           `json:"before_exists"`
	AfterSHA     string         `json:"after_sha256"`
	Consumed     bool           `json:"consumed"`
	Before       *v3Observation `json:"before,omitempty"`
}

type v3ObservationInternal struct {
	local        archfacts.LocalGo
	pkg          archfacts.LocalGo
	revisions    map[string]string
	topologyRule string
}

type v3Observation struct {
	Fingerprints BlobFingerprintResult  `json:"fingerprints"`
	Coverage     []archfacts.Coverage   `json:"coverage"`
	Issues       []v3Issue              `json:"issues"`
	LockInputs   string                 `json:"lock_inputs,omitempty"`
	Semantics    string                 `json:"semantics,omitempty"`
	Build        string                 `json:"build,omitempty"`
	SignalKeys   []string               `json:"signal_keys,omitempty"`
	State        *archgraph.StateScope  `json:"state_scope,omitempty"`
	Topology     []archgraph.ScopedFact `json:"topology,omitempty"`

	internal v3ObservationInternal
}

type sessionV3Data struct {
	evidence   []v3FileEvidence
	coverage   []archfacts.Coverage
	operations []v3Operation
}

type observeV3Input struct {
	file     string
	src      []byte
	missing  bool
	snap     tokenize.SnapshotV2
	pack     *archgraph.VerifiedPack
	observe  func(string, []byte) []crosslang.HighLevelSignal
	lockView *v3LockView
}

func (e *Engine) observeV3(in observeV3Input) (v3Observation, []crosslang.HighLevelSignal) {
	fp := ExtractFileSitesWithTxResolver("", "", in.file, in.src, newDiskTxResolver(e.opts.RepoRoot, in.file))
	fp.Sites = emptySlice(fp.Sites)
	obs := v3Observation{
		Fingerprints: fp,
		Issues:       []v3Issue{},
		internal:     v3ObservationInternal{revisions: make(map[string]string, len(in.snap.L1Cards))},
	}
	signals, raw, packageSignals, scopes, state := collectV3Signals(e, in, &obs)
	appendLegacyScopeCoverage(&obs, in.file, scopes)
	obs.Coverage = append(obs.Coverage, archfacts.Coverage{Predicate: "local-syntax", Subject: in.file, State: state})
	for _, card := range in.snap.L1Cards {
		obs.internal.revisions[card.CardID] = card.Version
	}
	obs.internal.topologyRule = topologyRuleRevision(in.snap, false)
	seen := make(map[string]int, len(signals)+len(packageSignals))
	appendV3Findings(&obs, in.file, in.snap, signals, "local-syntax", seen)
	appendV3Findings(&obs, in.file, in.snap, packageSignals, "go-lock-order", seen)
	return obs, append(raw, packageSignals...)
}

func collectV3Signals(e *Engine, in observeV3Input, obs *v3Observation) (
	signals, raw, packageSignals []crosslang.HighLevelSignal,
	scopes map[string]string,
	state archfacts.CoverageState,
) {
	state = archfacts.UnsupportedDomain
	if filepath.Ext(in.file) == ".go" {
		signals, raw, packageSignals, state = observeV3Go(e, in, obs)
		return signals, raw, packageSignals, nil, state
	}
	if in.missing {
		return nil, nil, nil, nil, state
	}
	if strings.EqualFold(filepath.Ext(in.file), ".java") {
		var covered map[string]bool
		signals, covered = crosslang.AnalyzeJavaJDBCEvidence(in.file, in.src)
		raw = signals
		scopes = make(map[string]string, len(covered))
		for method := range covered {
			scopes[method] = "java-jdbc-lock-syntax"
		}
		return signals, raw, nil, scopes, state
	}
	return observeV3ConfigOrOther(e, in)
}

func observeV3Go(e *Engine, in observeV3Input, obs *v3Observation) (
	signals, raw, packageSignals []crosslang.HighLevelSignal,
	state archfacts.CoverageState,
) {
	var err error
	state = archfacts.Complete
	if in.missing {
		obs.Fingerprints.ParseStatus = ParseStatusOK
		obs.internal.local.Build = archfacts.LocalBuild()
	} else if obs.internal.local, err = archfacts.ParseLocalGo(in.file, in.src); err != nil {
		state = archfacts.SyntaxInvalid
	} else {
		raw = in.observe(in.file, in.src)
		signals = crosslang.DeduplicateSignals(raw)
	}
	if state == archfacts.Complete {
		pkg := evidenceCoordinator{engine: e}.localGoPackage(in.file, in.src, in.missing, in.lockView)
		obs.internal.pkg, packageSignals, obs.LockInputs = pkg.facts, pkg.signals, pkg.inputs
		if pkg.state != archfacts.Complete {
			obs.internal.pkg = obs.internal.local
		}
		obs.Build = (archfacts.FactDigest{Build: archfacts.LocalBuild()}).ID()
		obs.Semantics = obs.internal.local.Semantics()
		obs.Coverage = append(obs.Coverage, archfacts.Coverage{Predicate: "go-lock-order", Subject: in.file, State: pkg.state})
	}
	attachV3PackFacts(obs, in.file, in.src, in.pack)
	return signals, raw, packageSignals, state
}

func attachV3PackFacts(obs *v3Observation, file string, src []byte, pack *archgraph.VerifiedPack) {
	if pack != nil {
		typed := pack.FactsForFile(file, src)
		obs.Coverage = append(obs.Coverage, typed.Coverage...)
		for _, finding := range typed.Facts {
			obs.Coverage = append(obs.Coverage, archfacts.Coverage{Predicate: finding.Kind, Subject: finding.Subject, State: finding.Coverage})
		}
		obs.State, obs.Topology = typed.State, typed.Facts
	}
	if obs.State == nil {
		obs.Coverage = append(obs.Coverage, archfacts.Coverage{Predicate: "go-types", Subject: file, State: archfacts.ExternalUnavailable})
	}
}

func observeV3ConfigOrOther(e *Engine, in observeV3Input) (
	signals, raw, packageSignals []crosslang.HighLevelSignal,
	scopes map[string]string,
	state archfacts.CoverageState,
) {
	capability, configSignals, covered := crosslang.ObserveLegacyConfig(e.opts.RepoRoot, in.file, in.src)
	if capability == "" {
		raw = in.observe(in.file, in.src)
		return crosslang.DeduplicateSignals(raw), raw, nil, nil, archfacts.UnsupportedDomain
	}
	scopes = make(map[string]string, len(covered))
	for subject, occurrences := range covered {
		if occurrences == 1 {
			scopes[subject] = capability
		}
	}
	return configSignals, configSignals, nil, scopes, archfacts.UnsupportedDomain
}

func appendLegacyScopeCoverage(obs *v3Observation, file string, scopes map[string]string) {
	if len(scopes) == 0 {
		return
	}
	subjects := make([]string, 0, len(scopes))
	for subject := range scopes {
		subjects = append(subjects, subject)
	}
	slices.Sort(subjects)
	for _, subject := range subjects {
		obs.Coverage = append(obs.Coverage, archfacts.Coverage{
			Predicate: scopedLegacyCapability(scopes[subject], subject), Subject: file, State: archfacts.Complete,
		})
	}
}

func appendV3Findings(
	obs *v3Observation,
	file string,
	snap tokenize.SnapshotV2,
	signals []crosslang.HighLevelSignal,
	capability string,
	seen map[string]int,
) {
	scope := filepath.ToSlash(filepath.Dir(file))
	for _, signal := range signals {
		producer, subject := resolveV3SignalIdentity(obs, file, scope, capability, signal)
		obs.SignalKeys = append(obs.SignalKeys, signal.SignalID+"|"+subject)
		obs.Coverage = append(obs.Coverage, archfacts.Coverage{
			Predicate: signal.SignalID, Subject: subject, State: obs.coverageFor(producer),
		})
		bound := crosslang.BindSignalsToLangAgnosticCards([]crosslang.HighLevelSignal{signal}, snap.L1Cards)
		for _, finding := range bound {
			issue := buildV3Issue(obs, subject, scope, producer, signal, finding)
			insertOrUpgradeV3Issue(obs, seen, issue)
		}
	}
}

func resolveV3SignalIdentity(obs *v3Observation, file, scope, capability string, signal crosslang.HighLevelSignal) (string, string) {
	local := obs.internal.local
	producer := capability
	if capability == "go-lock-order" {
		local = obs.internal.pkg
	}
	legacy := legacyLocalSignal(signal)
	if legacy {
		producer = scopedLegacyCapability(signal.Capability, signal.SectionOrSymbol)
	}
	if signal.GoOwnership {
		producer = "go-table-ownership"
	}
	subject := scope + ":" + local.Package + ":" + lockSubject(signal, local)
	if legacy {
		subject = file + ":" + producer
	}
	return producer, subject
}

func buildV3Issue(
	obs *v3Observation,
	subject, scope, producer string,
	signal crosslang.HighLevelSignal,
	finding crosslang.TrackBAnchorObligation,
) v3Issue {
	keyParts, err := json.Marshal([]string{finding.CardID, finding.SignalID, subject})
	if err != nil {
		keyParts = []byte(finding.CardID + "|" + finding.SignalID + "|" + subject)
	}
	key := "ob_" + BlobSHA256(keyParts)
	finding.ObligationID = key
	issue := v3Issue{
		IssueKey: key, Finding: finding, RuleRevision: obs.internal.revisions[finding.CardID], Present: true,
		Change:            unattributable,
		localGoStopSignal: signal.Capability,
		Fact:              archfacts.FactDigest{Subject: subject, Capability: producer, Scope: scope, Severity: finding.Severity},
	}
	issue.Fact = obs.observedFact(issue, signal.LockOrder)
	return issue
}

func insertOrUpgradeV3Issue(obs *v3Observation, seen map[string]int, issue v3Issue) {
	if pos, duplicate := seen[issue.IssueKey]; duplicate {
		previous := obs.Issues[pos]
		oldStop, newStop := v3MandatoryStop(previous), v3MandatoryStop(issue)
		if (!oldStop && newStop) ||
			(oldStop == newStop && severityRank(issue.Finding.Severity) > severityRank(previous.Finding.Severity)) {
			obs.Issues[pos] = issue
		}
		return
	}
	seen[issue.IssueKey] = len(obs.Issues)
	obs.Issues = append(obs.Issues, issue)
}

func scopedLegacyCapability(capability, subject string) string { return capability + ":" + subject }

func legacyLocalSignal(signal crosslang.HighLevelSignal) bool {
	switch signal.Capability {
	case "java-jdbc-lock-syntax":
		return signal.JDBCTryResource
	case "nginx-location-directives", "k8s-prestop-grace", crosslang.ComposeStopSignalCapability:
		return true
	}
	return false
}

func legacyLocalCapability(capability string) bool {
	producer, _, scoped := strings.Cut(capability, ":")
	return scoped && (producer == "java-jdbc-lock-syntax" || producer == "nginx-location-directives" ||
		producer == "k8s-prestop-grace" || producer == crosslang.ComposeStopSignalCapability)
}

func (o v3Observation) observedFact(issue v3Issue, order []crosslang.GoLockWitness) archfacts.FactDigest {
	fact := archfacts.FactDigest{
		Subject: issue.Fact.Subject, Scope: issue.Fact.Scope, Capability: issue.Fact.Capability, Severity: issue.Fact.Severity,
	}
	local := o.internal.local
	if fact.Capability == "go-lock-order" {
		local = o.internal.pkg
	}
	fact.Build = local.Build
	if legacyLocalCapability(fact.Capability) {
		fact.Dependencies = []string{o.Fingerprints.BlobSHA256}
		return fact.Canonical()
	}
	names := []string{issue.Finding.SectionOrSymbol}
	var stepBuf bytes.Buffer
	stepEnc := json.NewEncoder(&stepBuf)
	stepEnc.SetEscapeHTML(false)
	for _, step := range canonicalLockOrder(order, local) {
		stepBuf.Reset()
		if err := stepEnc.Encode(step); err == nil {
			fact.Sequence = append(fact.Sequence, strings.TrimSuffix(stepBuf.String(), "\n"))
		}
		names = append(names, step.Function, step.Callee)
	}
	if len(order) == 0 && !issue.Present && issue.Finding.SignalID == crosslang.SigConcLockOrderInversion {
		// Recheck absence against the current lock program, including a formerly
		// involved function that no longer anchors a cycle.
		for name := range local.Decls {
			names = append(names, name)
		}
	}
	fact.Dependencies = append(slices.Clone(local.Imports), local.DeclarationDependencies(names...)...)
	if len(fact.Sequence) == 0 {
		fact.Sequence = nil
	}
	return fact.Canonical()
}

func (o v3Observation) coverageFor(predicate string) archfacts.CoverageState {
	for _, c := range o.Coverage {
		if c.Predicate == predicate {
			return c.State
		}
	}
	return archfacts.ExternalUnavailable
}

func (o v3Observation) absenceCoverage(issue v3Issue) archfacts.CoverageState {
	if issue.Finding.SignalID == crosslang.SigConcLockOrderInversion &&
		o.coverageFor("local-syntax") == archfacts.Complete {
		return o.coverageFor("go-lock-order")
	}
	return o.coverageFor(issue.Fact.Capability)
}

func (o v3Observation) comparable(before *v3Observation, predicate string) bool {
	return before != nil && before.coverageFor(predicate) == archfacts.Complete && o.coverageFor(predicate) == archfacts.Complete &&
		before.Build == o.Build &&
		(predicate != "go-lock-order" || before.LockInputs == o.LockInputs)
}
