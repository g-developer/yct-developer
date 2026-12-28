package deepaudit

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/runner"
)

type auditReportInput struct {
	absRoot       string
	snapGen       string
	langCards     int
	start         time.Time
	disc          auditDiscoveryResult
	sigPass       auditSignalPassResult
	obligations   []crosslang.TrackBAnchorObligation
	closure       *crosslang.AnchorClosureValidation
	externalTools []runner.ExternalToolResult
}

func assembleAuditReport(in auditReportInput) DeepAuditReport {
	allSignals := in.sigPass.allSignals
	if allSignals == nil {
		allSignals = []crosslang.HighLevelSignal{}
	}
	obligations := in.obligations
	if obligations == nil {
		obligations = []crosslang.TrackBAnchorObligation{}
	}
	modules := buildModuleShardSummaries(in.sigPass, obligations)
	languages := buildLanguageShardSummaries(in.sigPass)
	domains := buildDomainSummaries(allSignals, obligations)
	panorama := BuildArchitecturePanorama(append(append([]crosslang.HighLevelSignal(nil), allSignals...), in.sigPass.architectureHints...), modules)

	return DeepAuditReport{
		HighOrderIssues:      crosslang.ProjectHighOrderIssues(append(in.sigPass.highOrderSignals, in.sigPass.architectureHints...)),
		HighOrderGaps:        in.sigPass.highOrderGaps,
		SchemaVersion:        ReportSchemaVersion,
		GeneratedAt:          time.Now().UTC().Format(time.RFC3339),
		RepoRoot:             in.absRoot,
		SnapshotGeneration:   in.snapGen,
		LoadedLangCards:      in.langCards,
		FilesScanned:         len(in.disc.filtered),
		FilesSkipped:         in.disc.filesSkipped,
		TruncatedByLimit:     in.disc.truncated,
		SkippedByClass:       in.disc.skippedByClass,
		SeverityCounts:       in.sigPass.sevCounts,
		Modules:              modules,
		Languages:            languages,
		Domains:              domains,
		ExternalTools:        in.externalTools,
		Signals:              allSignals,
		ArchitecturePanorama: &panorama,
		RawSignals:           in.sigPass.rawSignals,
		ArchitectureHints:    in.sigPass.architectureHints,
		BaseCoverage:         in.sigPass.baseCoverage,
		InfraScopeGaps:       in.sigPass.infraScopeGaps,
		InfraFacts:           in.sigPass.infraFacts,
		Obligations:          obligations,
		DurationMS:           time.Since(in.start).Milliseconds(),
		Closure:              in.closure,
	}
}

func buildModuleShardSummaries(sigPass auditSignalPassResult, obligations []crosslang.TrackBAnchorObligation) []ModuleShardSummary {
	modObs := make(map[string]int, len(sigPass.modFiles))
	for _, ob := range obligations {
		if m, ok := sigPass.fileToModule[ob.File]; ok {
			modObs[m]++
		}
	}
	modNames := make([]string, 0, len(sigPass.modFiles))
	for m := range sigPass.modFiles {
		modNames = append(modNames, m)
	}
	sort.Strings(modNames)
	modules := make([]ModuleShardSummary, 0, len(modNames))
	for _, m := range modNames {
		langs := make([]string, 0, len(sigPass.modLangSet[m]))
		for l := range sigPass.modLangSet[m] {
			langs = append(langs, l)
		}
		sort.Strings(langs)
		sc := sigPass.modSev[m]
		if sc == nil {
			sc = map[string]int{}
		}
		dc := sigPass.modDom[m]
		if dc == nil {
			dc = map[string]int{}
		}
		modules = append(modules, ModuleShardSummary{
			Module:          m,
			FilesScanned:    sigPass.modFiles[m],
			Languages:       langs,
			SignalCount:     sigPass.modSignals[m],
			ObligationCount: modObs[m],
			SeverityCounts:  sc,
			DomainCounts:    dc,
		})
	}
	return modules
}

func buildLanguageShardSummaries(sigPass auditSignalPassResult) []LanguageShardSummary {
	langNames := make([]string, 0, len(sigPass.filesByLang))
	for l := range sigPass.filesByLang {
		langNames = append(langNames, l)
	}
	sort.Strings(langNames)
	languages := make([]LanguageShardSummary, 0, len(langNames))
	for _, l := range langNames {
		languages = append(languages, LanguageShardSummary{
			Language:    l,
			Files:       len(sigPass.filesByLang[l]),
			SignalCount: sigPass.langSignals[l],
		})
	}
	return languages
}

func buildDomainSummaries(allSignals []crosslang.HighLevelSignal, obligations []crosslang.TrackBAnchorObligation) []DomainSummary {
	domSigs := make(map[crosslang.Domain]int, 6)
	domObs := make(map[crosslang.Domain]int, 6)
	for _, s := range allSignals {
		domSigs[s.Domain]++
	}
	for _, ob := range obligations {
		domObs[ob.Domain]++
	}
	allDomains := []struct {
		id    crosslang.Domain
		label string
	}{
		{crosslang.DomainArchitecture, "Architecture & Design Patterns"},
		{crosslang.DomainLinuxSystem, "Linux Design & System Tuning"},
		{crosslang.DomainNetworkLB, "Networking & Load Balancing"},
		{crosslang.DomainConcurrency, "Concurrency & Deadlocks"},
		{crosslang.DomainAlgorithmHotDS, "Algorithmic Complexity & Hot Data Structures"},
		{crosslang.DomainDataPipeline, "Multi-Source Data Pipeline Consistency"},
	}
	domains := make([]DomainSummary, 0, len(allDomains))
	for _, d := range allDomains {
		domains = append(domains, DomainSummary{
			Domain:          d.id,
			Label:           d.label,
			SignalCount:     domSigs[d.id],
			ObligationCount: domObs[d.id],
		})
	}
	return domains
}

// RenderMarkdown renders a DeepAuditReport as a structured Markdown health report with
// executive summary, 4-state external tool matrix, module/domain shards, anchored findings,
// and mandatory Track B source/config anchor evidence obligations.
func RenderMarkdown(rep DeepAuditReport) string {
	var b strings.Builder
	renderMarkdownClosure(&b, rep.Closure)
	renderMarkdownHeader(&b, rep)
	renderMarkdownExternalAndShards(&b, rep)
	renderMarkdownPanorama(&b, rep.ArchitecturePanorama)
	renderMarkdownSignalsAndObligations(&b, rep)
	return b.String()
}

func renderMarkdownClosure(b *strings.Builder, c *crosslang.AnchorClosureValidation) {
	if c == nil {
		return
	}
	fmt.Fprintf(b, "Closure passed=%t SAFE=%d VIOLATED=%d DEFERRED=%d resolved=%d\n\n", c.Passed, c.SafeCount, c.Violated, c.Deferred, c.Resolved)
	for _, id := range c.MissingIDs {
		fmt.Fprintf(b, "- Unresolved: `%s`\n", id)
	}
	for _, err := range c.Errors {
		fmt.Fprintf(b, "- Error: %s\n", err)
	}
}

func renderMarkdownHeader(b *strings.Builder, rep DeepAuditReport) {
	fmt.Fprintf(b, "# yct-developer Deep Audit Report\n\n")
	fmt.Fprintf(b, "- **Repository**: `%s`\n", rep.RepoRoot)
	fmt.Fprintf(b, "- **Generated At**: `%s`\n", rep.GeneratedAt)
	fmt.Fprintf(b, "- **Snapshot Generation**: `%s` (`lang_agnostic` cards loaded: %d)\n", rep.SnapshotGeneration, rep.LoadedLangCards)
	fmt.Fprintf(b, "- **Files Scanned / Skipped**: %d / %d (duration: %d ms)\n", rep.FilesScanned, rep.FilesSkipped, rep.DurationMS)
	fmt.Fprintf(b, "- **Findings**: total=%d (block=%d, audit_required=%d, advisory=%d)\n",
		len(rep.Signals), rep.SeverityCounts["block"], rep.SeverityCounts["audit_required"], rep.SeverityCounts["advisory"])
	fmt.Fprintf(b, "- **Track B Anchor Obligations**: %d (must close as `SAFE` / `VIOLATED` / `DEFERRED` with grounded evidence)\n\n", len(rep.Obligations))
}

func renderMarkdownExternalAndShards(b *strings.Builder, rep DeepAuditReport) {
	fmt.Fprintf(b, "## 1. External Analyzers (4-State Degradation Model)\n\n")
	if len(rep.ExternalTools) == 0 {
		fmt.Fprintf(b, "_No external analyzers applicable for scanned file set._\n\n")
	} else {
		fmt.Fprintf(b, "| Tool | Status | Outcome | Findings | Duration (ms) | Detail |\n")
		fmt.Fprintf(b, "|------|--------|---------|----------|---------------|--------|\n")
		for _, t := range rep.ExternalTools {
			fmt.Fprintf(b, "| `%s` | `%s` | `%s` | %d | %d | %s |\n",
				t.Tool, t.Status, t.OutcomeClass, len(t.Findings), t.DurationMS, escapeMDCell(t.Detail))
		}
		fmt.Fprintf(b, "\n")
	}
	fmt.Fprintf(b, "## 2. Module Shards Summary\n\n")
	if len(rep.Modules) == 0 {
		fmt.Fprintf(b, "_No modules matched filter._\n\n")
	} else {
		fmt.Fprintf(b, "| Module Shard | Files | Languages / Infra | Signals | Track B Obligations |\n")
		fmt.Fprintf(b, "|--------------|-------|-------------------|---------|---------------------|\n")
		for _, m := range rep.Modules {
			fmt.Fprintf(b, "| `%s` | %d | %s | %d | %d |\n",
				m.Module, m.FilesScanned, strings.Join(m.Languages, ", "), m.SignalCount, m.ObligationCount)
		}
		fmt.Fprintf(b, "\n")
	}
	fmt.Fprintf(b, "## 3. Cross-Language High-Level Domains\n\n")
	fmt.Fprintf(b, "| Domain | Signals | Track B Obligations |\n")
	fmt.Fprintf(b, "|--------|---------|---------------------|\n")
	for _, d := range rep.Domains {
		fmt.Fprintf(b, "| %s (`%s`) | %d | %d |\n", d.Label, d.Domain, d.SignalCount, d.ObligationCount)
	}
	fmt.Fprintf(b, "\n")
}

func renderMarkdownPanorama(b *strings.Builder, panorama *ArchitecturePanorama) {
	if panorama == nil {
		panorama = &ArchitecturePanorama{}
	}
	fmt.Fprintf(b, "## 4. System Architecture Hotspot Matrix & Design Pattern Panorama\n\n")
	fmt.Fprintf(b, "### Module Hotspots\n\n")
	fmt.Fprintf(b, "| Module | Submodule | Findings | Severities | Patterns | Root Causes |\n|--------|-----------|----------|------------|----------|-------------|\n")
	for _, h := range panorama.ModuleHotspots {
		fmt.Fprintf(b, "| `%s` | `%s` | %d | %s | %s | %s |\n", h.Module, h.Submodule, h.FindingCount, formatCountMap(h.SeverityCounts), formatCountMap(h.PatternCounts), strings.Join(h.RootCauses, ", "))
	}
	if len(panorama.ModuleHotspots) == 0 {
		fmt.Fprintf(b, "| _none_ | _none_ | 0 |  |  |  |\n")
	}
	fmt.Fprintf(b, "\n### Fixed Design Pattern Rows\n\n| Pattern | Findings | Modules | Files | Signal IDs |\n|---------|----------|---------|-------|------------|\n")
	for _, p := range panorama.Patterns {
		fmt.Fprintf(b, "| `%s` (%s) | %d | %s | %s | %s |\n", p.Key, p.Label, p.Count, strings.Join(p.Modules, ", "), strings.Join(p.Files, ", "), strings.Join(p.SignalIDs, ", "))
	}
	fmt.Fprintf(b, "\n### Root Causes\n\n")
	for _, r := range panorama.RootCauses {
		fmt.Fprintf(b, "- `%s` **%s**: %d findings; modules=%s; files=%s; signals=%s\n", r.Key, r.Label, r.Count, strings.Join(r.Modules, ", "), strings.Join(r.Files, ", "), strings.Join(r.SignalIDs, ", "))
	}
	if len(panorama.RootCauses) == 0 {
		fmt.Fprintf(b, "_No root causes recorded._\n")
	}
	fmt.Fprintf(b, "\n")
}

func renderMarkdownSignalsAndObligations(b *strings.Builder, rep DeepAuditReport) {
	fmt.Fprintf(b, "## 5. Anchored Findings\n\n")
	if len(rep.Signals) == 0 {
		fmt.Fprintf(b, "_0 high-level cross-language architecture/system signals detected._\n\n")
	} else {
		for i, s := range rep.Signals {
			fmt.Fprintf(b, "%d. **[%s]** `%s` (`%s`, adapter=`%s`) @ `%s`\n",
				i+1, strings.ToUpper(s.Severity), s.SignalID, s.Domain, s.AdapterKind, s.Anchor())
			fmt.Fprintf(b, "   - Detail: %s\n", s.Detail)
			if s.SuggestedAction != "" {
				fmt.Fprintf(b, "   - Action: %s\n", s.SuggestedAction)
			}
			if s.Snippet != "" {
				fmt.Fprintf(b, "   - Evidence: `%s`\n", escapeMDCell(truncateInline(s.Snippet, 140)))
			}
		}
		fmt.Fprintf(b, "\n")
	}
	fmt.Fprintf(b, "## 6. Track B Mandatory Anchor Evidence Obligations\n\n")
	if len(rep.Obligations) == 0 {
		fmt.Fprintf(b, "_No open Track B anchor obligations._\n")
		return
	}
	fmt.Fprintf(b, "Every item below MUST be closed with one of `SAFE` (citing verified source/config line), `VIOLATED` (citing minimal refactor plan), or `DEFERRED` (with reason + owner/ticket):\n\n")
	for _, ob := range rep.Obligations {
		fmt.Fprintf(b, "- [ ] `%s` | **%s** (`%s`) @ `%s`\n", ob.ObligationID, ob.CardID, strings.ToUpper(ob.Severity), ob.Anchor)
		fmt.Fprintf(b, "  - Falsifier: %s\n", ob.FalsifierQuestion)
	}
}

// MarshalJSONIndent formats the DeepAuditReport as indented UTF-8 JSON.
func MarshalJSONIndent(rep DeepAuditReport) ([]byte, error) {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func escapeMDCell(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}

func formatCountMap(values map[string]int) string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+strconv.Itoa(values[k]))
	}
	return strings.Join(parts, ", ")
}
