package pack

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph/view"
)

type ScopedFact struct {
	IssueKey        string                  `json:"issue_key"`
	Kind            string                  `json:"kind"`
	Subject         string                  `json:"subject"`
	Anchors         []archfacts.Anchor      `json:"anchors"`
	Coverage        archfacts.CoverageState `json:"coverage"`
	Digest          *archfacts.FactDigest   `json:"fact,omitempty"`
	Reviewed        bool                    `json:"-"`
	StrictReview    bool                    `json:"-"`
	ReviewDigest    string                  `json:"-"`
	ReviewRule      string                  `json:"-"`
	ReviewWitnesses []ScopedFact            `json:"-"`
}

type FileFacts struct {
	Coverage []archfacts.Coverage `json:"coverage"`
	Facts    []ScopedFact         `json:"facts"`
	State    *StateScope          `json:"-"`
}

// FactsForFile uses only a rederived scoped pack and the exact observed bytes.
func (v *VerifiedPack) FactsForFile(file string, content []byte) FileFacts {
	return v.FactsForFileContext(context.Background(), file, content)
}

func (v *VerifiedPack) FactsForFileContext(ctx context.Context, file string, content []byte) FileFacts {
	var out FileFacts
	if v.source == nil || (ctx != nil && ctx.Err() != nil) {
		return out
	}
	rel, err := packSourceFile(v, file)
	if err != nil || v.pack.View.Files[rel] != view.Digest(content) {
		return out
	}
	out.Coverage = v.source.Coverage()
	if state, err := v.StateScope(rel, content); err == nil {
		out.State = state
	}
	var findings []Finding
	for _, finding := range v.pack.Findings {
		if slices.ContainsFunc(finding.WitnessAnchors, func(at archfacts.Anchor) bool { return at.File == rel }) {
			findings = append(findings, finding)
		}
	}
	out.Facts = scopedFactsContext(v, ctx, findings)
	return out
}

func scopedFactsContext(v *VerifiedPack, ctx context.Context, findings []Finding) []ScopedFact {
	out := make([]ScopedFact, 0, len(findings))
	parsed := make(map[string]archfacts.LocalGo)
	for _, finding := range findings {
		if ctx != nil && ctx.Err() != nil {
			return nil
		}
		out = append(out, scopedFactContext(v, ctx, finding, parsed))
	}
	return out
}

func packIssueKey(v *VerifiedPack, f Finding) string {
	key, err := json.Marshal([]string{v.pack.View.Module, f.Kind, f.Subject})
	if err != nil {
		return "topology_"
	}
	return "topology_" + view.Digest(key)
}

func closesReview(r crosslang.AnchorObligationResolution) bool {
	return r.Verdict == crosslang.VerdictSafe || r.Verdict == crosslang.VerdictViolated
}

func scopedFactContext(v *VerifiedPack, ctx context.Context, f Finding, parsed map[string]archfacts.LocalGo) ScopedFact {
	fact := ScopedFact{
		IssueKey: packIssueKey(v, f), Kind: f.Kind, Subject: f.Subject, Anchors: f.WitnessAnchors,
		Coverage: archfacts.Partial, StrictReview: v.strictProofs != nil,
	}
	if !v.source.completeFinding(f) {
		return fact
	}
	d, ok := findingDigest(v, ctx, f, parsed)
	if !ok {
		fact.Coverage = archfacts.ExternalUnavailable
		return fact
	}
	fact.Coverage, fact.Digest = archfacts.Complete, &d
	if fact.StrictReview {
		proof, ok := v.strictProofs[fact.IssueKey]
		if ok {
			fact.Reviewed, fact.ReviewDigest = true, proof.digest
			fact.ReviewRule, fact.ReviewWitnesses = v.ruleRevision, proof.witnesses
		}
	} else {
		fact.Reviewed = slices.ContainsFunc(v.pack.Reviews, func(r crosslang.AnchorObligationResolution) bool {
			return r.ObligationID == f.ID && closesReview(r)
		})
	}
	return fact
}

func findingDigest(v *VerifiedPack, ctx context.Context, f Finding, parsed map[string]archfacts.LocalGo) (archfacts.FactDigest, bool) {
	pkg := v.source.facts.FilePackages[f.WitnessAnchors[0].File]
	fact := archfacts.FactDigest{
		Subject: f.Subject, Capability: f.Kind, Scope: pkg, Build: v.source.build, Severity: "audit_required",
	}
	files, ok := collectFindingAnchorFiles(v, ctx, f, &fact, parsed)
	if !ok {
		return fact, false
	}
	// Go edge order is the witness order in the topology. Declaration input is
	// a set because its order within or across files does not establish causality.
	appendFindingSequence(v, f, &fact)
	appendFindingDeclDeps(v, files, parsed, &fact)
	return fact.Canonical(), true
}

func collectFindingAnchorFiles(v *VerifiedPack, ctx context.Context, f Finding, fact *archfacts.FactDigest, parsed map[string]archfacts.LocalGo) (map[string]bool, bool) {
	files := make(map[string]bool, len(f.WitnessAnchors))
	for _, at := range f.WitnessAnchors {
		if files[at.File] {
			continue
		}
		files[at.File] = true
		p := v.source.facts.FilePackages[at.File]
		fact.Signatures = append(fact.Signatures, v.source.facts.Signatures[p]...)
		appendPackageImportDeps(v, p, fact)
		if !ensureParsedLocalGo(v, ctx, at.File, parsed) {
			return nil, false
		}
	}
	return files, true
}

func appendPackageImportDeps(v *VerifiedPack, pkgPath string, fact *archfacts.FactDigest) {
	for path, imported := range v.source.pkgs[pkgPath].Imports {
		if imported == nil || imported.Module == nil {
			continue
		}
		mod := imported.Module
		version := mod.Path + "@" + mod.Version
		if mod.Replace != nil {
			version = version + "=>" + mod.Replace.Path + "@" + mod.Replace.Version
		}
		fact.Dependencies = append(fact.Dependencies, path+"="+version)
	}
}

func ensureParsedLocalGo(v *VerifiedPack, ctx context.Context, file string, parsed map[string]archfacts.LocalGo) bool {
	if _, ok := parsed[file]; ok {
		return true
	}
	raw, err := view.ReadViewSource(ctx, v.pack.View.Root, file)
	if err != nil || view.Digest(raw) != v.pack.View.Files[file] {
		return false
	}
	local, err := archfacts.ParseLocalGo(file, raw)
	if err != nil {
		return false
	}
	parsed[file] = local
	return true
}

func appendCallSequence(fact *archfacts.FactDigest, call archfacts.Call) {
	raw, err := json.Marshal([]string{call.From, call.To, call.Package, call.Kind, call.Interface})
	if err != nil {
		return
	}
	fact.Sequence = append(fact.Sequence, string(raw))
}

func appendFindingSequence(v *VerifiedPack, f Finding, fact *archfacts.FactDigest) {
	anchors := make(map[archfacts.Anchor]bool, len(f.WitnessAnchors))
	for _, at := range f.WitnessAnchors {
		anchors[at] = true
	}
	switch f.Kind {
	case "conditional_concrete_io", "conditional_concrete_dependency":
		appendIOFindingSequence(v, f.Subject, anchors, fact)
	case "assembled_port":
		appendPortFindingSequence(v, f.Subject, anchors, fact)
	case "cross_package_state_write":
		appendStateWriteFindingSequence(v, f.Subject, anchors, fact)
	}
}

func appendIOFindingSequence(v *VerifiedPack, subject string, anchors map[archfacts.Anchor]bool, fact *archfacts.FactDigest) {
	for _, path := range v.pack.Topology.IO {
		first := path.Edges[0]
		if (subject == path.Entry.ID || strings.HasPrefix(subject, path.Entry.ID+" → ")) &&
			anchors[first.At] && anchors[path.Edges[len(path.Edges)-1].At] {
			appendIOPathCalls(fact, path.Edges)
		}
	}
}

func appendIOPathCalls(fact *archfacts.FactDigest, edges []archfacts.Call) {
	for _, edge := range edges {
		appendCallSequence(fact, edge)
	}
}

func appendPortFindingSequence(v *VerifiedPack, subject string, anchors map[archfacts.Anchor]bool, fact *archfacts.FactDigest) {
	for _, port := range v.pack.Topology.Ports {
		if port.Dispatch.From == subject && anchors[port.Dispatch.At] {
			appendCallSequence(fact, port.Assembly)
			appendCallSequence(fact, port.Dispatch)
			fact.Sequence = append(fact.Sequence, port.Adapter)
		}
	}
}

func appendStateWriteFindingSequence(v *VerifiedPack, subject string, anchors map[archfacts.Anchor]bool, fact *archfacts.FactDigest) {
	var encBuf bytes.Buffer
	enc := json.NewEncoder(&encBuf)
	enc.SetEscapeHTML(false)
	for _, write := range v.pack.Topology.StateWrites {
		if write.Edge.From+" → "+write.Edge.To != subject || !anchors[write.Edge.At] {
			continue
		}
		appendCallSequence(fact, write.Edge)
		encBuf.Reset()
		err := enc.Encode([]string{
			write.Routing.ObjectType, write.Routing.Field, write.Routing.StateType,
			caseValue(write.Routing.From), caseValue(write.Routing.Event),
			caseValue(write.Write.From), caseValue(write.Write.Event), caseValue(write.Write.To),
		})
		if err != nil {
			continue
		}
		fact.Sequence = append(fact.Sequence, strings.TrimSuffix(encBuf.String(), "\n"))
	}
}

func appendFindingDeclDeps(v *VerifiedPack, files map[string]bool, parsed map[string]archfacts.LocalGo, fact *archfacts.FactDigest) {
	for file := range files {
		local := parsed[file]
		names := make([]string, 0, len(local.Decls))
		for name := range local.Decls {
			names = append(names, name)
		}
		packagePath := filepath.ToSlash(v.source.facts.FilePackages[file])
		fact.Dependencies = append(fact.Dependencies, local.Imports...)
		for _, decl := range local.DeclarationDependencies(names...) {
			fact.Dependencies = append(fact.Dependencies, packagePath+":"+decl)
		}
	}
}
