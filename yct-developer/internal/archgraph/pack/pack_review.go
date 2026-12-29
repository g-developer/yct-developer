package pack

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph/view"
)

func validateReviewsFor(v *VerifiedPack, reviews []crosslang.AnchorObligationResolution) error {
	p := v.pack
	if v.source == nil && len(p.Limitations) > 0 {
		return fmt.Errorf("incomplete Go topology view cannot close reviews: %s", strings.Join(p.Limitations, "; "))
	}
	findings := make(map[string]Finding, len(p.Findings))
	for _, f := range p.Findings {
		findings[f.ID] = f
	}
	obligations := make([]crosslang.TrackBAnchorObligation, 0, len(reviews))
	seen := make(map[string]bool, len(reviews))
	for _, review := range reviews {
		ob, err := buildReviewObligationFor(v, review, findings, seen)
		if err != nil {
			return err
		}
		obligations = append(obligations, ob)
	}
	validation := crosslang.ValidateAnchorResolutions(p.View.Root, obligations, reviews)
	if len(validation.Errors) > 0 {
		return errors.New(strings.Join(validation.Errors, "\n"))
	}
	// DEFERRED has valid evidence but intentionally remains unresolved.
	return nil
}

func buildReviewObligationFor(
	v *VerifiedPack,
	review crosslang.AnchorObligationResolution,
	findings map[string]Finding,
	seen map[string]bool,
) (crosslang.TrackBAnchorObligation, error) {
	f, ok := findings[review.ObligationID]
	if !ok || seen[f.ID] {
		return crosslang.TrackBAnchorObligation{}, fmt.Errorf("unknown or duplicate topology review %q", review.ObligationID)
	}
	if v.source != nil && !v.source.completeFinding(f) {
		return crosslang.TrackBAnchorObligation{}, fmt.Errorf("incomplete Go evidence for review %s", f.ID)
	}
	seen[f.ID] = true
	i := slices.IndexFunc(f.WitnessAnchors, func(at archfacts.Anchor) bool {
		return at.File == review.EvidenceFile && at.Line == review.EvidenceLine
	})
	if i < 0 {
		return crosslang.TrackBAnchorObligation{}, fmt.Errorf("review %s must reference a witness anchor for its finding", f.ID)
	}
	at := f.WitnessAnchors[i]
	return crosslang.TrackBAnchorObligation{
		ObligationID: f.ID, Domain: crosslang.DomainArchitecture, Severity: "audit_required",
		Anchor: at.File + ":" + strconv.Itoa(at.Line), File: at.File, LineStart: at.Line, LineEnd: at.Line,
	}, nil
}

func (v *VerifiedPack) Review(ctx context.Context, path string, rt policy.RuntimeConfig, scope Scope) (*TopologyEvidencePack, error) {
	raw, err := readJSON(path)
	if err != nil {
		return nil, err
	}
	return reviewPack(v, ctx, raw, rt, scope)
}

func reviewPack(v *VerifiedPack, ctx context.Context, raw []byte, rt policy.RuntimeConfig, scope Scope) (*TopologyEvidencePack, error) {
	var submitted []crosslang.AnchorObligationResolution
	if err := strictDecode(raw, &submitted); err != nil {
		return nil, err
	}
	if len(submitted) == 0 {
		return nil, fmt.Errorf("no topology review records supplied")
	}
	pack := *v.pack
	reviews, err := mergeReviewedRecords(pack.Reviews, submitted, scope.Findings)
	if err != nil {
		return nil, err
	}
	if err := validateReviewsFor(v, submitted); err != nil {
		return nil, err
	}
	if err := pack.verifyView(ctx, pack.View.Root, rt); err != nil {
		return nil, err
	}
	pack.Reviews = reviews
	return &pack, nil
}

func mergeReviewedRecords(existing, submitted []crosslang.AnchorObligationResolution, scopeFindings []Finding) ([]crosslang.AnchorObligationResolution, error) {
	reviews := slices.Clone(existing)
	for _, record := range submitted {
		if !slices.ContainsFunc(scopeFindings, func(f Finding) bool { return f.ID == record.ObligationID }) {
			return nil, fmt.Errorf("review %s is outside the selected topology scope", record.ObligationID)
		}
		i := slices.IndexFunc(reviews, func(r crosslang.AnchorObligationResolution) bool { return r.ObligationID == record.ObligationID })
		if i < 0 {
			reviews = append(reviews, record)
		} else {
			reviews[i] = record
		}
	}
	return reviews, nil
}

type Scope struct {
	Findings           []Finding                              `json:"findings"`
	Reviews            []crosslang.AnchorObligationResolution `json:"reviews"`
	Coverage           []archfacts.Coverage                   `json:"coverage,omitempty"`
	Facts              []ScopedFact                           `json:"facts,omitempty"`
	ResolutionBindings []ResolutionBinding                    `json:"resolution_bindings,omitempty"`
}

func (v *VerifiedPack) Restrict(files []string) (Scope, error) {
	if v.source == nil && len(v.pack.Limitations) != 0 {
		return Scope{}, fmt.Errorf("incomplete Go topology view: %s", strings.Join(v.pack.Limitations, "; "))
	}
	inScope := collectInScopeFilesFor(v, files)
	if len(inScope) == 0 {
		return Scope{}, fmt.Errorf("no explicit file in the verified Go source scope")
	}
	var scope Scope
	if v.source != nil {
		scope.Coverage = v.source.Coverage()
	}
	for _, finding := range v.pack.Findings {
		if slices.ContainsFunc(finding.WitnessAnchors, func(at archfacts.Anchor) bool { return inScope[at.File] }) {
			scope.Findings = append(scope.Findings, finding)
		}
	}
	collectScopedBindingsFor(v, &scope)
	reviews := v.pack.Reviews
	if v.strictProofs != nil {
		reviews = v.strictReviews
	}
	scope.Reviews = filterScopedReviews(reviews, scope.Findings)
	return scope, nil
}

func collectInScopeFilesFor(v *VerifiedPack, files []string) map[string]bool {
	inScope := make(map[string]bool, len(files))
	for _, file := range files {
		if rel, err := packSourceFile(v, file); err == nil {
			inScope[rel] = true
		}
	}
	return inScope
}

func collectScopedBindingsFor(v *VerifiedPack, scope *Scope) {
	if v.source == nil {
		return
	}
	scope.Facts = scopedFactsContext(v, nil, scope.Findings)
	for i, finding := range scope.Findings {
		if binding, ok := resolutionBindingFor(v, finding, scope.Facts[i]); ok {
			scope.ResolutionBindings = append(scope.ResolutionBindings, binding)
		}
	}
}

func filterScopedReviews(reviews []crosslang.AnchorObligationResolution, findings []Finding) []crosslang.AnchorObligationResolution {
	var out []crosslang.AnchorObligationResolution
	for _, record := range reviews {
		if slices.ContainsFunc(findings, func(f Finding) bool { return f.ID == record.ObligationID }) {
			out = append(out, record)
		}
	}
	return out
}

func packSourceFile(v *VerifiedPack, name string) (string, error) {
	if filepath.IsAbs(name) {
		full, err := filepath.EvalSymlinks(name)
		if err != nil {
			return "", err
		}
		name, err = filepath.Rel(v.pack.View.Root, full)
		if err != nil {
			return "", err
		}
	}
	name = filepath.ToSlash(filepath.Clean(name))
	if !view.LocalPath(name) || !slices.Contains(v.pack.SourceFiles, name) {
		return "", fmt.Errorf("file outside verified Go source scope: %q", name)
	}
	return name, nil
}

func (v *VerifiedPack) MatchesContents(name string, content []byte) bool {
	rel, err := packSourceFile(v, name)
	return err == nil && v.pack.View.Files[rel] == view.Digest(content)
}
