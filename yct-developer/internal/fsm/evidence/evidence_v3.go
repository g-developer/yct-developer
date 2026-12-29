package evidence

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/fingerprints"
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
)

type ObserveV3Input struct {
	File     string
	Src      []byte
	Missing  bool
	Snap     tokenize.SnapshotV2
	Pack     *archgraph.VerifiedPack
	Observe  func(string, []byte) []crosslang.HighLevelSignal
	LockView *fingerprints.V3LockView
}

func ObserveV3(repoRoot string, in ObserveV3Input) (state.V3Observation, []crosslang.HighLevelSignal) {
	fp := fingerprints.ExtractFileSitesWithTxResolver("", "", in.File, in.Src, fingerprints.NewDiskTxResolver(repoRoot, in.File))
	fp.Sites = state.EmptySlice(fp.Sites)
	obs := state.V3Observation{
		Fingerprints: fp,
		Issues:       []state.V3Issue{},
		Internal:     state.V3ObservationInternal{Revisions: make(map[string]string, len(in.Snap.L1Cards))},
	}
	signals, raw, packageSignals, scopes, covState := collectV3Signals(repoRoot, in, &obs)
	appendLegacyScopeCoverage(&obs, in.File, scopes)
	obs.Coverage = append(obs.Coverage, archfacts.Coverage{Predicate: "local-syntax", Subject: in.File, State: covState})
	for _, card := range in.Snap.L1Cards {
		obs.Internal.Revisions[card.CardID] = card.Version
	}
	obs.Internal.TopologyRule = TopologyRuleRevision(in.Snap, false)
	seen := make(map[string]int, len(signals)+len(packageSignals))
	appendV3Findings(&obs, in.File, in.Snap, signals, "local-syntax", seen)
	appendV3Findings(&obs, in.File, in.Snap, packageSignals, "go-lock-order", seen)
	return obs, append(raw, packageSignals...)
}

func collectV3Signals(repoRoot string, in ObserveV3Input, obs *state.V3Observation) (
	signals, raw, packageSignals []crosslang.HighLevelSignal,
	scopes map[string]string,
	covState archfacts.CoverageState,
) {
	covState = archfacts.UnsupportedDomain
	if filepath.Ext(in.File) == ".go" {
		signals, raw, packageSignals, covState = observeV3Go(repoRoot, in, obs)
		return signals, raw, packageSignals, nil, covState
	}
	if in.Missing {
		return nil, nil, nil, nil, covState
	}
	if strings.EqualFold(filepath.Ext(in.File), ".java") {
		var covered map[string]bool
		signals, covered = crosslang.AnalyzeJavaJDBCEvidence(in.File, in.Src)
		raw = signals
		scopes = make(map[string]string, len(covered))
		for method := range covered {
			scopes[method] = "java-jdbc-lock-syntax"
		}
		return signals, raw, nil, scopes, covState
	}
	return observeV3ConfigOrOther(repoRoot, in)
}

func observeV3Go(repoRoot string, in ObserveV3Input, obs *state.V3Observation) (
	signals, raw, packageSignals []crosslang.HighLevelSignal,
	covState archfacts.CoverageState,
) {
	var err error
	covState = archfacts.Complete
	if in.Missing {
		obs.Fingerprints.ParseStatus = state.ParseStatusOK
		obs.Internal.Local.Build = archfacts.LocalBuild()
	} else if obs.Internal.Local, err = archfacts.ParseLocalGo(in.File, in.Src); err != nil {
		covState = archfacts.SyntaxInvalid
	} else {
		raw = in.Observe(in.File, in.Src)
		signals = crosslang.DeduplicateSignals(raw)
	}
	if covState == archfacts.Complete {
		pkg := fingerprints.LocalGoPackage(repoRoot, in.File, in.Src, in.Missing, in.LockView)
		obs.Internal.Pkg, packageSignals, obs.LockInputs = pkg.Facts, pkg.Signals, pkg.Inputs
		if pkg.State != archfacts.Complete {
			obs.Internal.Pkg = obs.Internal.Local
		}
		obs.Build = (archfacts.FactDigest{Build: archfacts.LocalBuild()}).ID()
		obs.Semantics = obs.Internal.Local.Semantics()
		obs.Coverage = append(obs.Coverage, archfacts.Coverage{Predicate: "go-lock-order", Subject: in.File, State: pkg.State})
	}
	attachV3PackFacts(obs, in.File, in.Src, in.Pack)
	return signals, raw, packageSignals, covState
}

func attachV3PackFacts(obs *state.V3Observation, file string, src []byte, pack *archgraph.VerifiedPack) {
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

func observeV3ConfigOrOther(repoRoot string, in ObserveV3Input) (
	signals, raw, packageSignals []crosslang.HighLevelSignal,
	scopes map[string]string,
	covState archfacts.CoverageState,
) {
	capability, configSignals, covered := crosslang.ObserveLegacyConfig(repoRoot, in.File, in.Src)
	if capability == "" {
		raw = in.Observe(in.File, in.Src)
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

func appendLegacyScopeCoverage(obs *state.V3Observation, file string, scopes map[string]string) {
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
	obs *state.V3Observation,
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
			Predicate: signal.SignalID, Subject: subject, State: CoverageFor(*obs, producer),
		})
		bound := crosslang.BindSignalsToLangAgnosticCards([]crosslang.HighLevelSignal{signal}, snap.L1Cards)
		for _, finding := range bound {
			issue := buildV3Issue(obs, subject, scope, producer, signal, finding)
			insertOrUpgradeV3Issue(obs, seen, issue)
		}
	}
}

func resolveV3SignalIdentity(obs *state.V3Observation, file, scope, capability string, signal crosslang.HighLevelSignal) (string, string) {
	local := obs.Internal.Local
	producer := capability
	if capability == "go-lock-order" {
		local = obs.Internal.Pkg
	}
	legacy := legacyLocalSignal(signal)
	if legacy {
		producer = scopedLegacyCapability(signal.Capability, signal.SectionOrSymbol)
	}
	if signal.GoOwnership {
		producer = "go-table-ownership"
	}
	subject := scope + ":" + local.Package + ":" + fingerprints.LockSubject(signal, local)
	if legacy {
		subject = file + ":" + producer
	}
	return producer, subject
}

func buildV3Issue(
	obs *state.V3Observation,
	subject, scope, producer string,
	signal crosslang.HighLevelSignal,
	finding crosslang.TrackBAnchorObligation,
) state.V3Issue {
	keyParts, err := json.Marshal([]string{finding.CardID, finding.SignalID, subject})
	if err != nil {
		keyParts = []byte(finding.CardID + "|" + finding.SignalID + "|" + subject)
	}
	key := "ob_" + state.BlobSHA256(keyParts)
	finding.ObligationID = key
	issue := state.V3Issue{
		IssueKey: key, Finding: finding, RuleRevision: obs.Internal.Revisions[finding.CardID], Present: true,
		Change:            state.ChangeUnattributable,
		LocalGoStopSignal: signal.Capability,
		Fact:              archfacts.FactDigest{Subject: subject, Capability: producer, Scope: scope, Severity: finding.Severity},
	}
	issue.Fact = ObservedFact(*obs, issue, signal.LockOrder)
	return issue
}

func insertOrUpgradeV3Issue(obs *state.V3Observation, seen map[string]int, issue state.V3Issue) {
	if pos, duplicate := seen[issue.IssueKey]; duplicate {
		previous := obs.Issues[pos]
		oldStop, newStop := V3MandatoryStop(previous), V3MandatoryStop(issue)
		if (!oldStop && newStop) ||
			(oldStop == newStop && SeverityRank(issue.Finding.Severity) > SeverityRank(previous.Finding.Severity)) {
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

func LegacyLocalCapability(capability string) bool {
	producer, _, scoped := strings.Cut(capability, ":")
	return scoped && (producer == "java-jdbc-lock-syntax" || producer == "nginx-location-directives" ||
		producer == "k8s-prestop-grace" || producer == crosslang.ComposeStopSignalCapability)
}

func ObservedFact(o state.V3Observation, issue state.V3Issue, order []crosslang.GoLockWitness) archfacts.FactDigest {
	fact := archfacts.FactDigest{
		Subject: issue.Fact.Subject, Scope: issue.Fact.Scope, Capability: issue.Fact.Capability, Severity: issue.Fact.Severity,
	}
	local := o.Internal.Local
	if fact.Capability == "go-lock-order" {
		local = o.Internal.Pkg
	}
	fact.Build = local.Build
	if LegacyLocalCapability(fact.Capability) {
		fact.Dependencies = []string{o.Fingerprints.BlobSHA256}
		return fact.Canonical()
	}
	names := []string{issue.Finding.SectionOrSymbol}
	var stepBuf bytes.Buffer
	stepEnc := json.NewEncoder(&stepBuf)
	stepEnc.SetEscapeHTML(false)
	for _, step := range fingerprints.CanonicalLockOrder(order, local) {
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

func CoverageFor(o state.V3Observation, predicate string) archfacts.CoverageState {
	for _, c := range o.Coverage {
		if c.Predicate == predicate {
			return c.State
		}
	}
	return archfacts.ExternalUnavailable
}

func AbsenceCoverage(o state.V3Observation, issue state.V3Issue) archfacts.CoverageState {
	if issue.Finding.SignalID == crosslang.SigConcLockOrderInversion &&
		CoverageFor(o, "local-syntax") == archfacts.Complete {
		return CoverageFor(o, "go-lock-order")
	}
	return CoverageFor(o, issue.Fact.Capability)
}

func Comparable(o state.V3Observation, before *state.V3Observation, predicate string) bool {
	return before != nil && CoverageFor(*before, predicate) == archfacts.Complete && CoverageFor(o, predicate) == archfacts.Complete &&
		before.Build == o.Build &&
		(predicate != "go-lock-order" || before.LockInputs == o.LockInputs)
}
