package deepaudit

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
)

func TestArchitecturePanoramaAggregatesModulesPatternsAndRootCauses(t *testing.T) {
	modules := []ModuleShardSummary{
		{Module: "service", FilesScanned: 3},
		{Module: "worker", FilesScanned: 1},
	}
	signals := []crosslang.HighLevelSignal{
		{SignalID: crosslang.SigArchFactoryRegistryGap, File: "service/internal/collector/routes.go", Severity: "audit_required"},
		{SignalID: crosslang.SigArchFactoryRegistryGap, File: "service/internal/collector/other.go", Severity: "advisory"},
		{SignalID: crosslang.SigArchStateTransitionAsymmetry, File: "service/internal/workflow/transitions.go", Severity: "audit_required"},
		{SignalID: crosslang.SigArchCrossLayerCoupling, File: "service/internal/api/handler.go", Severity: "audit_required", Detail: "foreign module storage access crosses boundary"},
		{SignalID: crosslang.SigNetMissingTimeout, File: "worker/client.go", Severity: "block"},
	}

	got := BuildArchitecturePanorama(signals, modules)
	if len(got.Patterns) != len(panoramaPatterns) {
		t.Fatalf("pattern rows=%d want=%d", len(got.Patterns), len(panoramaPatterns))
	}
	count := func(key string) int {
		for _, row := range got.Patterns {
			if row.Key == key {
				return row.Count
			}
		}
		return -1
	}
	if count("creational.factory") != 2 || count("behavioral.state_machine") != 1 ||
		count("structural.anti_corruption_layer") != 1 || count("resilience.network") != 1 {
		t.Fatalf("unexpected pattern counts: %+v", got.Patterns)
	}
	wantHotspots := map[string]int{
		"service/internal/api":       1,
		"service/internal/collector": 2,
		"service/internal/workflow":  1,
		"worker/.":                   1,
	}
	if len(got.ModuleHotspots) != len(wantHotspots) {
		t.Fatalf("hotspots=%d want=%d: %+v", len(got.ModuleHotspots), len(wantHotspots), got.ModuleHotspots)
	}
	gotHotspots := make(map[string]int)
	for _, hotspot := range got.ModuleHotspots {
		key := hotspot.Module + "/" + hotspot.Submodule
		if _, exists := gotHotspots[key]; exists {
			t.Fatalf("duplicate hotspot %q: %+v", key, got.ModuleHotspots)
		}
		gotHotspots[key] = hotspot.FindingCount
	}
	if !reflect.DeepEqual(gotHotspots, wantHotspots) {
		t.Fatalf("hotspot counts=%v want=%v", gotHotspots, wantHotspots)
	}
	rootCount := 0
	for _, root := range got.RootCauses {
		if root.Key == "repeated_route_dispatch" {
			rootCount = root.Count
		}
	}
	if rootCount != 2 {
		t.Fatalf("repeated route root count=%d want=2: %+v", rootCount, got.RootCauses)
	}
	if !reflect.DeepEqual(got, BuildArchitecturePanorama(signals, modules)) {
		t.Fatal("panorama is not deterministic")
	}
}

func TestArchitecturePanoramaNativeJSONMarkdownAndLegacyDecode(t *testing.T) {
	panorama := BuildArchitecturePanorama([]crosslang.HighLevelSignal{{
		SignalID: crosslang.SigArchFactoryRegistryGap,
		File:     "service/routes.go",
		Severity: "audit_required",
	}}, []ModuleShardSummary{{Module: "service"}})
	report := DeepAuditReport{SchemaVersion: ReportSchemaVersion, ArchitecturePanorama: &panorama}
	raw, err := MarshalJSONIndent(report)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["architecture_panorama"]; !ok {
		t.Fatalf("native JSON omitted architecture_panorama: %s", raw)
	}

	var legacy DeepAuditReport
	if err := json.Unmarshal([]byte(`{"schema_version":"2.1","signals":[]}`), &legacy); err != nil {
		t.Fatalf("legacy JSON failed to decode: %v", err)
	}

	markdown := RenderMarkdown(report)
	if !strings.Contains(markdown, "System Architecture Hotspot Matrix & Design Pattern Panorama") ||
		!strings.Contains(markdown, "creational.factory") {
		t.Fatalf("Markdown omitted architecture panorama:\n%s", markdown)
	}
}
