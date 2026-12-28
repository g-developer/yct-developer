package findings

import (
	"sort"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/stages"
)

type RootCauseSummary = stages.RootCauseSummary
type PackageHealthDelta = stages.PackageHealthDelta

const maxTopRootCauses = 10

type rootBucket struct {
	summary RootCauseSummary
	files   map[string]bool
	rules   map[string]bool
}

func summarizePresentation(dedup []Finding) ([]RootCauseSummary, []PackageHealthDelta) {
	if len(dedup) == 0 {
		return nil, nil
	}
	roots := make(map[string]*rootBucket)
	pkgs := make(map[string]*PackageHealthDelta)
	for _, row := range dedup {
		accumulateFindingSummary(row, roots, pkgs)
	}
	return buildSortedRootCauses(roots), buildSortedPackageDeltas(pkgs)
}

func accumulateFindingSummary(row Finding, roots map[string]*rootBucket, pkgs map[string]*PackageHealthDelta) {
	file, ruleID, waived, isBaseline := findingSummaryIdentity(row)
	pkg := stages.PackageDirForFile(file)
	ph, ok := pkgs[pkg]
	if !ok {
		ph = &PackageHealthDelta{Package: pkg}
		pkgs[pkg] = ph
	}
	ph.Total++
	if waived || isBaseline {
		ph.BaselineOrWaived++
	} else {
		ph.DiffOrNew++
		ph.NetDelta++
	}
	recordFindingComplexity(ph, row.ComplexityAttribution)
	if waived {
		return
	}
	recordPackageSeverity(ph, row.Severity)
	recordRootBucket(roots, ruleID, file, row.Severity)
}

func recordFindingComplexity(ph *PackageHealthDelta, attr analyzer.ComplexityAttribution) {
	switch attr {
	case analyzer.ComplexityNewOrWorsened:
		ph.ComplexityWorsened++
	case analyzer.ComplexityExisting:
		ph.ComplexityExisting++
	}
}

func recordPackageSeverity(ph *PackageHealthDelta, severity string) {
	switch severity {
	case "block":
		ph.Block++
	case "audit_required":
		ph.AuditRequired++
	default:
		ph.Advisory++
	}
}

func recordRootBucket(roots map[string]*rootBucket, ruleID, file, severity string) {
	key, label := stages.RootCauseForRule(ruleID)
	rb, ok := roots[key]
	if !ok {
		rb = &rootBucket{
			summary: RootCauseSummary{Key: key, Label: label},
			files:   make(map[string]bool),
			rules:   make(map[string]bool),
		}
		roots[key] = rb
	}
	rb.summary.Count++
	switch severity {
	case "block":
		rb.summary.Blocking++
	case "audit_required":
		rb.summary.Audit++
	default:
		rb.summary.Advisory++
	}
	if file != "" {
		rb.files[file] = true
	}
	if ruleID != "" {
		rb.rules[ruleID] = true
	}
}

func buildSortedRootCauses(roots map[string]*rootBucket) []RootCauseSummary {
	topRoots := make([]RootCauseSummary, 0, len(roots))
	for _, rb := range roots {
		rb.summary.Files = sortedKeysLimit(rb.files, 8)
		rb.summary.Rules = sortedKeysLimit(rb.rules, 8)
		topRoots = append(topRoots, rb.summary)
	}
	sort.Slice(topRoots, func(i, j int) bool {
		if topRoots[i].Blocking != topRoots[j].Blocking {
			return topRoots[i].Blocking > topRoots[j].Blocking
		}
		if topRoots[i].Audit != topRoots[j].Audit {
			return topRoots[i].Audit > topRoots[j].Audit
		}
		if topRoots[i].Count != topRoots[j].Count {
			return topRoots[i].Count > topRoots[j].Count
		}
		return topRoots[i].Key < topRoots[j].Key
	})
	if len(topRoots) > maxTopRootCauses {
		topRoots = topRoots[:maxTopRootCauses]
	}
	return topRoots
}

func buildSortedPackageDeltas(pkgs map[string]*PackageHealthDelta) []PackageHealthDelta {
	pkgList := make([]PackageHealthDelta, 0, len(pkgs))
	for _, ph := range pkgs {
		pkgList = append(pkgList, *ph)
	}
	sort.Slice(pkgList, func(i, j int) bool {
		if pkgList[i].NetDelta != pkgList[j].NetDelta {
			return pkgList[i].NetDelta > pkgList[j].NetDelta
		}
		if pkgList[i].Block != pkgList[j].Block {
			return pkgList[i].Block > pkgList[j].Block
		}
		if pkgList[i].AuditRequired != pkgList[j].AuditRequired {
			return pkgList[i].AuditRequired > pkgList[j].AuditRequired
		}
		return pkgList[i].Package < pkgList[j].Package
	})
	return pkgList
}

func findingSummaryIdentity(row Finding) (file, ruleID string, waived, isBaseline bool) {
	if row.Issue != nil {
		file = row.Issue.File
		ruleID = row.Issue.RuleID
		waived = row.Issue.Waived
		isBaseline = row.Issue.Scope == "baseline"
	} else if row.Signal != nil {
		file = row.Signal.File
		ruleID = row.Signal.SignalID
	} else if row.Topology != nil {
		if len(row.Topology.WitnessAnchors) > 0 {
			file = row.Topology.WitnessAnchors[0].File
		}
		ruleID = row.Topology.Kind
	} else if row.ScopeCoverage != nil {
		file = row.ScopeCoverage.File
		ruleID = row.ScopeCoverage.Predicate
	}
	if ruleID == "" {
		ruleID = row.PredicateID
	}
	return file, ruleID, waived, isBaseline
}

func sortedKeysLimit(m map[string]bool, limit int) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
