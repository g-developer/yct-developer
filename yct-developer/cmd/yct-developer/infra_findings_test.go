package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/findings"
)

func TestDockerFinalImageReferenceFindingBinding(t *testing.T) {
	rows := findings.Signals(crosslang.AnalyzeInfraFile("Dockerfile", []byte("FROM alpine:latest AS builder\nFROM ubuntu AS final\n")))
	var bound *findings.Finding
	for i := range rows {
		if rows[i].Capability == "docker-final-image-reference" {
			bound = &rows[i]
		}
	}
	if bound == nil || bound.Binding == nil || bound.Binding.Predicate != "infra.image.mutable_final_stage_tag" ||
		bound.EvidenceVersion != "docker-final-image-reference/1" || bound.DockerImageReference == nil ||
		bound.DockerImageReference.Image != "ubuntu" || bound.DockerImageReference.IsFinalStage != true {
		t.Fatalf("missing Docker final image contract binding: %+v", rows)
	}
	for _, row := range rows {
		if row.Signal != nil && row.Signal.File == "Dockerfile" && row.Signal.LineStart == 1 && row.Binding != nil {
			t.Fatalf("builder signal received final-stage binding: %+v", row)
		}
	}
}

func TestDeepAuditCLIInfraSemanticGraph(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	root, out := t.TempDir(), t.TempDir()
	fixtures := map[string]string{
		"nginx.conf": `stream { upstream stream_only { server 127.0.0.1:90; } }
http {
    upstream api { server 127.0.0.1:80; keepalive 8; }
    server { location /same { proxy_pass http://api; } location /dynamic { proxy_pass http://$backend; } }
    server { include missing.conf; location /same { proxy_pass http://api; } }
    server { location /foreign { proxy_pass http://stream_only; } }
}
	`,

		"Dockerfile": `FROM scratch AS builder
USER 42
FROM scratch AS runtime_base
USER 1001
FROM runtime_base AS final
COPY --from=builder /example /app
`,
		"Dockerfile.external": "FROM alpine:3.20 AS final\n",
		"Dockerfile.mutable":  "FROM ubuntu AS builder\nFROM alpine:latest AS final\n",
		"Dockerfile.frontend": "# syntax=example.invalid/dockerfile:1\nFROM scratch\nUSER 42\n",
		"nginx-include.conf": `http {
  server {
    location /review {
      if ($sample) {
        include missing-for-review.conf;
      }
    }
  }
}
`,
		"nginx-incomplete.conf": "http {\n  server {\n    location /draft {\n      root /srv/www;\n",
		"nginx-quoted.conf":     `http { upstream "workers" { server 127.0.0.1:8123; } server { location "/quoted" { proxy_pass "http://workers"; } } }` + "\n",
		"Dockerfile.incomplete": "FROM scratch AS\n",
		"Dockerfile.dynamic":    "ARG BASE\nFROM ${BASE} AS final\nUSER 1001\n",
	}
	for path, src := range fixtures {
		if err := os.WriteFile(filepath.Join(root, path), []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := filepath.Join(out, "snapshot.json")
	if err := os.WriteFile(snapshot, []byte(`{"schema_version":"2.1","generation_id":"infra-graph"}`), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(label string, flags ...string) (map[string]json.RawMessage, []byte) {
		t.Helper()
		path := filepath.Join(out, label+".findings.json")
		args := []string{"deep-audit", "--root", root, "--snapshot", snapshot, "--no-external", "--json"}
		if label != "default" {
			args = append(args, "--findings-out", path)
		}
		cmd := exec.Command(bin, append(args, flags...)...)
		native, err := cmd.Output()
		if err != nil {
			t.Fatalf("deep-audit %s: %v, stdout=%s", label, err, native)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(native, &fields); err != nil {
			t.Fatal(err)
		}
		if fields["infra_semantic_graph"] != nil {
			t.Fatal("graph leaked into native report")
		}
		delete(fields, "generated_at")
		delete(fields, "duration_ms")
		normalized, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if label == "default" {
			return nil, normalized
		}
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		fields = nil
		if err := json.Unmarshal(body, &fields); err != nil {
			t.Fatal(err)
		}
		return fields, normalized
	}
	fields, native := run("opt-in")
	_, defaultNative := run("default")
	if string(native) != string(defaultNative) {
		t.Fatal("findings opt-in changed native analysis")
	}
	control, _ := run("filtered", "--langs", "sql")
	if _, hasGraph := control["infra_semantic_graph"]; hasGraph {
		t.Fatal("graph appeared outside the selected scan")
	}
	var graph archgraph.InfraSemanticGraph
	if err := json.Unmarshal(fields["infra_semantic_graph"], &graph); err != nil {
		t.Fatal(err)
	}
	var coverage findings.CoverageSummary
	if err := json.Unmarshal(fields["base_coverage"], &coverage); err != nil ||
		coverage.Denominator == nil || *coverage.Denominator != len(fixtures) {
		t.Fatalf("unexpected coverage: %+v, %v", coverage, err)
	}
	if graph.Version != "infra-semantic-graph/1" {
		t.Fatalf("unexpected graph version: %q", graph.Version)
	}
	var raw []findings.Finding
	if err := json.Unmarshal(fields["raw_findings"], &raw); err != nil {
		t.Fatal(err)
	}
	var mutableFound bool
	for _, row := range raw {
		if row.Signal != nil && row.Signal.File == "Dockerfile.mutable" && row.Binding != nil &&
			row.Binding.Predicate == "infra.image.mutable_final_stage_tag" &&
			row.EvidenceVersion == "docker-final-image-reference/1" && row.DockerImageReference != nil &&
			row.DockerImageReference.Image == "alpine" && row.DockerImageReference.Tag != nil &&
			*row.DockerImageReference.Tag == "latest" {
			mutableFound = true
		}
	}
	if !mutableFound {
		t.Fatal("CLI findings omitted the selected final-stage Docker image contract")
	}
	entities := make(map[string]archgraph.ProgramEntity)
	legacyEntities := make(map[string]bool)
	for _, edge := range graph.Edges {
		if edge.EvidenceVersion != dockerFinalDeclarationEvidence {
			legacyEntities[edge.Source], legacyEntities[edge.Target] = true, true
		}
	}
	for _, entity := range graph.Entities {
		if entities[entity.ID].ID != "" || (entity.Name == "builder" && legacyEntities[entity.ID]) ||
			entity.Name == "USER 42" || entity.Name == "upstream:stream_only" {
			t.Fatalf("unexpected entity: %+v", entity)
		}
		entities[entity.ID] = entity
	}
	edgeAt := func(t *testing.T, scope, file string, line int, reason string) archgraph.SemanticEdge {
		t.Helper()
		var matches []archgraph.SemanticEdge
		for _, edge := range graph.Edges {
			if edge.AnalysisScope == scope && len(edge.EvidenceAnchors) > 0 &&
				edge.EvidenceAnchors[0].File == file && edge.EvidenceAnchors[0].Line == line &&
				strings.Contains(edge.Reason, reason) && (reason != "" || edge.Reason == "") {
				matches = append(matches, edge)
			}
		}
		if len(matches) != 1 {
			t.Fatalf("%s %s:%d %q: got %+v", scope, file, line, reason, matches)
		}
		return matches[0]
	}
	const proxy = "nginx-local-proxy-pass"
	t.Run("Include", func(t *testing.T) {
		const imports = "nginx-local-include"
		const reason = "unresolved include at line 5"
		standalone := edgeAt(t, imports, "nginx-include.conf", 5, reason)
		if standalone.Kind != "Import" || standalone.ResolutionState != "unknown" ||
			standalone.EvidenceAnchors[0].Column != 9 || standalone.Source != "nginx:nginx-include.conf:4:7" {
			t.Errorf("include outside its owning if scope: %+v", standalone)
		}
		include := edgeAt(t, imports, "nginx.conf", 5, reason)
		pass := edgeAt(t, proxy, "nginx.conf", 5, reason)
		want := archfacts.Anchor{File: "nginx.conf", Line: 5, Column: 14}
		if include.EvidenceAnchors[0] != want || !slices.Contains(pass.EvidenceAnchors, want) ||
			include.Reason != pass.Reason {
			t.Errorf("proxy missing its include cause: %+v / %+v", include, pass)
		}
	})
	t.Run("QuotedColumns", func(t *testing.T) {
		const file = "nginx-quoted.conf"
		pass := edgeAt(t, proxy, file, 1, "")
		if pass.EvidenceAnchors[0].Column != 84 || pass.Source != "nginx:nginx-quoted.conf:1:63" ||
			entities[pass.Target].Name != "upstream:workers" || entities[pass.Source].Name != "location:/quoted" {
			t.Errorf("wrong quoted proxy location or target: %+v", pass)
		}
		for _, edge := range graph.Edges {
			if edge.AnalysisScope == "nginx-local-scope" && edge.Target == pass.Source {
				if edge.Source != "nginx:nginx-quoted.conf:1:54" || entities[edge.Source].Name != "server" {
					t.Errorf("wrong server for quoted location: %+v", edge)
				}
				return
			}
		}
		t.Error("missing scope edge for quoted location")
	})
	t.Run("IncompleteScopes", func(t *testing.T) {
		sources := []string{"nginx:nginx-incomplete.conf:0:0", "nginx:nginx-incomplete.conf:1:1", "nginx:nginx-incomplete.conf:2:3"}
		for index, source := range sources {
			line := index + 1
			edge := edgeAt(t, "nginx-local-scope", "nginx-incomplete.conf", line, "unclosed nginx block")
			if edge.Source != source || edge.ResolutionState != "unknown" || edge.Target != "" ||
				edge.EvidenceAnchors[0].Column != 2*index+1 {
				t.Errorf("wrong incomplete scope at line %d: %+v", line, edge)
			}
		}
	})
	t.Run("FinalStage", func(t *testing.T) {
		stage := edgeAt(t, "dockerfile-default-final-stage", "Dockerfile.incomplete", 1, "Unsupported FROM syntax")
		if stage.ResolutionState != "unknown" || stage.Target != "" || stage.EvidenceAnchors[0].Column != 1 {
			t.Errorf("incomplete FROM identified a final stage: %+v", stage)
		}
		dynamic := edgeAt(t, "dockerfile-default-final-stage", "Dockerfile.dynamic", 2, "")
		base := edgeAt(t, "dockerfile-default-final-base", "Dockerfile.dynamic", 2, "Dynamic FROM image")
		user := edgeAt(t, "dockerfile-default-final-user", "Dockerfile.dynamic", 3, "")
		if entities[dynamic.Target].Name != "final" || base.Source != dynamic.Target ||
			base.ResolutionState != "unknown" || base.Target != "" ||
			user.Source != dynamic.Target || entities[user.Target].Name != "USER 1001" {
			t.Errorf("dynamic image changed the declared stage or USER: %+v / %+v / %+v", dynamic, base, user)
		}
	})
	for _, edge := range graph.Edges {
		version := graph.Version
		switch edge.AnalysisScope {
		case "dockerfile-default-final-entrypoint", "dockerfile-default-final-cmd",
			"dockerfile-default-final-healthcheck", "dockerfile-default-final-copy-from":
			version = dockerFinalDeclarationEvidence
		}
		if len(edge.EvidenceAnchors) == 0 || edge.EvidenceAnchors[0].Column < 1 ||
			edge.EvidenceVersion != version || edge.FrameworkOrigin == "" || entities[edge.Source].ID == "" {
			t.Fatalf("missing edge evidence: %+v", edge)
		}
		switch edge.ResolutionState {
		case "resolved":
			if entities[edge.Target].ID == "" || edge.Confidence != "high" {
				t.Fatalf("missing resolved target: %+v", edge)
			}
		case "unknown":
			if edge.Target != "" || edge.Reason == "" || edge.Confidence != "unknown" {
				t.Fatalf("missing unknown evidence: %+v", edge)
			}
		default:
			t.Fatalf("unexpected resolution state: %+v", edge)
		}
	}

	local := edgeAt(t, proxy, "nginx.conf", 4, "")
	dynamic := edgeAt(t, proxy, "nginx.conf", 4, "dynamic proxy_pass")
	unknown := edgeAt(t, proxy, "nginx.conf", 5, "unresolved include")
	edgeAt(t, proxy, "nginx.conf", 6, "no unique local upstream")
	if local.Source == dynamic.Source || local.Source == unknown.Source ||
		entities[local.Source].Name != "location:/same" || entities[unknown.Source].Name != "location:/same" ||
		entities[local.Target].Name != "upstream:api" {
		t.Fatalf("wrong location or upstream identity: %+v / %+v / %+v", local, dynamic, unknown)
	}
	parentOf := func(target string) string {
		t.Helper()
		for _, edge := range graph.Edges {
			if edge.AnalysisScope == "nginx-local-scope" && edge.Target == target {
				return edge.Source
			}
		}
		t.Fatalf("missing parent of %s", target)
		return ""
	}
	if parentOf(local.Source) != parentOf(dynamic.Source) || parentOf(local.Source) == parentOf(unknown.Source) ||
		parentOf(parentOf(local.Source)) != parentOf(local.Target) {
		t.Fatal("scope tree merged declarations or linked an upstream from a different scope")
	}

	base := edgeAt(t, "dockerfile-default-final-base", "Dockerfile", 5, "")
	user := edgeAt(t, "dockerfile-default-final-user", "Dockerfile", 4, "")
	copyFrom := edgeAt(t, "dockerfile-default-final-copy-from", "Dockerfile", 6, "")
	if entities[base.Source].Name != "final" || entities[base.Target].Name != "runtime_base" ||
		base.Source != user.Source || entities[user.Target].Name != "USER 1001" ||
		!slices.ContainsFunc(base.EvidenceAnchors, func(at archfacts.Anchor) bool { return at.Line == 3 }) {
		t.Fatalf("wrong final stage inheritance: %+v / %+v", base, user)
	}
	if copyFrom.Source != base.Source || entities[copyFrom.Target].Name != "builder" || legacyEntities[copyFrom.Target] {
		t.Fatalf("COPY source entered the legacy final-stage view: %+v", copyFrom)
	}
	edgeAt(t, "dockerfile-default-final-base", "Dockerfile.external", 1, "External base image")
	edgeAt(t, "dockerfile-default-final-user", "Dockerfile.external", 1, "External base image")
	edgeAt(t, "dockerfile-default-final-stage", "Dockerfile.frontend", 1, "Unsupported Dockerfile syntax frontend")
}

const dockerFinalDeclarationEvidence = "dockerfile-final-declaration/1"

func TestDeepAuditCLIDockerFinalDeclarations(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	root, out := t.TempDir(), t.TempDir()
	fixtures := map[string]string{
		"Dockerfile": `FROM scratch AS builder
USER 42
ENTRYPOINT ["builder-secret"]
CMD builder-secret
HEALTHCHECK NONE
COPY --from=external:1 /old /elsewhere
FROM scratch AS runtime_base
  USER 1001
  ENTRYPOINT ["startup-secret"]
  CMD serve-secret
  HEALTHCHECK --interval=10s CMD ["probe-secret"]
FROM runtime_base AS final
  COPY --from=BUILDER /binary /app
  COPY --from=builder \
    ["/binary", "/other"]
  COPY --from=0 /binary /numeric
  COPY --from=external:1 /binary /remote
  COPY --from=${BUILD_FROM} /binary /dynamic
  COPY --from=missing /binary /missing
  COPY --from /binary /invalid
  COPY --from=builder /only-one
  COPY --from=builder --from=runtime_base /binary /ambiguous
  COPY --chown=42 --from=builder /binary /unsupported
  COPY ["--from=builder", "/text"]
  COPY /prefix/--from=builder /path
  COPY --exclude="text --from=builder here" /binary /not-a-flag
  COPY --exclude="sample name" --from=builder /binary /unsupported
  ONBUILD COPY --from=builder /binary /next
`,
		"Dockerfile.clear": `FROM scratch AS base
ENTRYPOINT ["base-secret"]
CMD ["base-secret"]
HEALTHCHECK CMD base-probe-secret
FROM base AS final
  ENTRYPOINT local-startup-secret
  HEALTHCHECK NONE
`,
		"Dockerfile.override": `FROM scratch AS base
ENTRYPOINT base-secret
CMD base-secret
FROM base AS child
CMD []
ENTRYPOINT []
FROM child AS final
`,
		"Dockerfile.local-cmd": `FROM scratch AS final
CMD ["local-cmd-secret"]
ENTRYPOINT local-entrypoint-secret
`,
		"Dockerfile.external": `FROM alpine:3.20 AS final
ENTRYPOINT ["external-secret"]
`,
		"Dockerfile.dynamic": `ARG BASE
FROM ${BASE} AS final
`,
		"Dockerfile.onbuild": `FROM scratch AS base
CMD ["base-secret"]
ENTRYPOINT ["base-secret"]
HEALTHCHECK CMD base-probe-secret
ONBUILD ENTRYPOINT ["trigger-secret"]
ONBUILD CMD ["trigger-secret"]
ONBUILD HEALTHCHECK CMD trigger-probe-secret
FROM base AS final
`,
		"Dockerfile.invalid": `FROM scratch AS base
CMD old-secret
FROM base AS final
ENTRYPOINT ["invalid-secret", null]
CMD
HEALTHCHECK CMD []
`,
		"Dockerfile.invalid-base": `FROM Invalid/Image AS invalid_base
ENTRYPOINT ["/app"]
CMD ["serve"]
HEALTHCHECK CMD ["/probe"]
FROM invalid_base AS middle
FROM middle AS final
`,
		"Dockerfile.invalid-health": `FROM scratch AS final
USER 1001
HEALTHCHECK CMD ["/probe", null]
`,
		"Dockerfile.valid-health": `FROM scratch AS final
USER 1001
HEALTHCHECK --interval=3s CMD ["/probe", ""]
`,
		"Dockerfile.duplicate": `FROM scratch AS builder
FROM scratch AS builder
FROM scratch AS final
COPY --from=builder /binary /unknown
`,
		"Dockerfile.scratch": `FROM scratch
`,
		"Dockerfile.incomplete": `FROM scratch AS
ENTRYPOINT ["hidden-secret"]
COPY --from=builder /binary /unseen
`,
		"Dockerfile.frontend": `# syntax=example.invalid/dockerfile:1
FROM scratch
ENTRYPOINT ["hidden-secret"]
`,
		"nginx.conf": `http {
  upstream local { server 127.0.0.1:8080; }
  server { location /example { proxy_pass http://local; } }
}
`,
	}
	for name, data := range fixtures {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, reportPath := filepath.Join(out, "snapshot.json"), filepath.Join(out, "findings.json")
	if err := os.WriteFile(snapshot, []byte(`{"schema_version":"2.1","generation_id":"docker-final-declarations","l1_cards":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "deep-audit", "--root", root, "--snapshot", snapshot, "--no-external", "--json", "--findings-out", reportPath)
	if stdout, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("deep-audit: %v\n%s", err, stdout)
	}
	body, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte("-secret")) {
		t.Fatal("findings exposed fixture command text")
	}
	var report findings.Presentation
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatal(err)
	}
	graph := report.InfraSemanticGraph
	if graph == nil || graph.Version != "infra-semantic-graph/1" {
		t.Fatalf("unexpected graph: %+v", graph)
	}

	const entrypoint, cmdScope, health, copyFrom = "entrypoint", "cmd", "healthcheck", "copy-from"
	type key struct {
		file, scope string
		line        int
	}
	type declaration struct {
		finalLine, column        int
		targetLine, targetColumn int
		name, reason             string
	}
	want := map[key]declaration{
		{"Dockerfile", entrypoint, 9}:           {12, 3, 9, 3, "ENTRYPOINT exec", ""},
		{"Dockerfile", cmdScope, 10}:            {12, 3, 10, 3, "CMD shell", ""},
		{"Dockerfile", health, 11}:              {12, 3, 11, 3, "HEALTHCHECK CMD", ""},
		{"Dockerfile", copyFrom, 13}:            {12, 3, 1, 1, "builder", ""},
		{"Dockerfile", copyFrom, 14}:            {12, 3, 1, 1, "builder", ""},
		{"Dockerfile.clear", entrypoint, 6}:     {5, 3, 6, 3, "ENTRYPOINT shell", ""},
		{"Dockerfile.clear", cmdScope, 6}:       {5, 3, 6, 3, "ENTRYPOINT shell", ""},
		{"Dockerfile.clear", health, 7}:         {5, 3, 7, 3, "HEALTHCHECK NONE", ""},
		{"Dockerfile.override", entrypoint, 6}:  {7, 1, 6, 1, "ENTRYPOINT reset", ""},
		{"Dockerfile.override", cmdScope, 5}:    {7, 1, 5, 1, "CMD reset", ""},
		{"Dockerfile.local-cmd", entrypoint, 3}: {1, 1, 3, 1, "ENTRYPOINT shell", ""},
		{"Dockerfile.local-cmd", cmdScope, 2}:   {1, 1, 2, 1, "CMD exec", ""},
		{"Dockerfile.external", entrypoint, 2}:  {1, 1, 2, 1, "ENTRYPOINT exec", ""},
		{"Dockerfile.external", cmdScope, 1}:    {1, 1, 0, 0, "", "External base image"},
		{"Dockerfile.external", health, 1}:      {1, 1, 0, 0, "", "External base image"},
		{"Dockerfile.dynamic", entrypoint, 2}:   {2, 1, 0, 0, "", "Dynamic FROM"},
		{"Dockerfile.dynamic", cmdScope, 2}:     {2, 1, 0, 0, "", "Dynamic FROM"},
		{"Dockerfile.dynamic", health, 2}:       {2, 1, 0, 0, "", "Dynamic FROM"},
		{"Dockerfile.onbuild", entrypoint, 5}:   {8, 1, 0, 0, "", "ONBUILD ENTRYPOINT"},
		{"Dockerfile.onbuild", cmdScope, 6}:     {8, 1, 0, 0, "", "ONBUILD CMD"},
		{"Dockerfile.onbuild", health, 7}:       {8, 1, 0, 0, "", "ONBUILD HEALTHCHECK"},
		{"Dockerfile.invalid", entrypoint, 4}:   {3, 1, 0, 0, "", "Unsupported ENTRYPOINT"},
		{"Dockerfile.invalid", cmdScope, 5}:     {3, 1, 0, 0, "", "Unsupported CMD"},
		{"Dockerfile.invalid", health, 6}:       {3, 1, 0, 0, "", "Unsupported HEALTHCHECK"},
		{"Dockerfile.duplicate", copyFrom, 4}:   {3, 1, 0, 0, "", "unambiguous preceding local stage"},

		{"Dockerfile.invalid-base", entrypoint, 1}: {6, 1, 0, 0, "", "Unsupported FROM image reference"},
		{"Dockerfile.invalid-base", cmdScope, 1}:   {6, 1, 0, 0, "", "Unsupported FROM image reference"},
		{"Dockerfile.invalid-base", health, 1}:     {6, 1, 0, 0, "", "Unsupported FROM image reference"},
		{"Dockerfile.invalid-health", health, 3}:   {1, 1, 0, 0, "", "Unsupported HEALTHCHECK"},
		{"Dockerfile.valid-health", health, 3}:     {1, 1, 3, 1, "HEALTHCHECK CMD", ""},
	}
	for line := 16; line <= 23; line++ {
		want[key{"Dockerfile", copyFrom, line}] = declaration{12, 3, 0, 0, "", "unambiguous preceding local stage"}
	}
	want[key{"Dockerfile", copyFrom, 27}] = declaration{12, 3, 0, 0, "", "unambiguous preceding local stage"}
	entities := make(map[string]string)
	for _, node := range graph.Entities {
		entities[node.ID] = node.Name
	}
	entityID := func(at archfacts.Anchor) string {
		return fmt.Sprintf("dockerfile:%s:%d:%d", at.File, at.Line, at.Column)
	}
	for _, edge := range graph.Edges {
		if edge.EvidenceVersion != dockerFinalDeclarationEvidence {
			continue
		}
		if edge.FrameworkOrigin != "dockerfile" || len(edge.EvidenceAnchors) == 0 {
			t.Fatalf("Docker declaration lacks origin or anchors: %+v", edge)
		}
		at := edge.EvidenceAnchors[0]
		scope, scoped := strings.CutPrefix(edge.AnalysisScope, "dockerfile-default-final-")
		k := key{at.File, scope, at.Line}
		row, ok := want[k]
		if !scoped || !ok || at.Column != row.column {
			t.Fatalf("unexpected declaration: %+v", edge)
		}
		delete(want, k)
		final := archfacts.Anchor{File: at.File, Line: row.finalLine, Column: 1}
		kind := "Reads"
		if scope == copyFrom {
			kind = "DependsOn"
		}
		if edge.Kind != kind || edge.Source != entityID(final) || !slices.Contains(edge.EvidenceAnchors, final) {
			t.Fatalf("wrong final stage or relation: %+v", edge)
		}
		if row.reason != "" {
			if edge.Target != "" || edge.ResolutionState != "unknown" || edge.Confidence != "unknown" ||
				!strings.Contains(edge.Reason, row.reason) {
				t.Fatalf("wrong unknown declaration for %+v: %+v", k, edge)
			}
			continue
		}
		target := archfacts.Anchor{File: at.File, Line: row.targetLine, Column: row.targetColumn}
		if edge.Target != entityID(target) || entities[edge.Target] != row.name ||
			edge.ResolutionState != "resolved" || edge.Confidence != "high" || edge.Reason != "" ||
			!slices.Contains(edge.EvidenceAnchors, target) {
			t.Fatalf("wrong declaration source for %+v: %+v", k, edge)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing declarations: %+v", want)
	}
}

func TestDeepAuditCLISQLQueryContracts(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	root, out := t.TempDir(), t.TempDir()
	fixtures := map[string]string{
		"unbounded.sql":   "SELECT * FROM users;\n",
		"where.sql":       "SELECT * FROM users WHERE id = 1;\n",
		"limit.sql":       "SELECT * FROM users LIMIT 10;\n",
		"leading.sql":     "SELECT id FROM users WHERE name LIKE '%foo';\n",
		"prefix.sql":      "SELECT id FROM users WHERE name LIKE 'foo%';\n",
		"deep-offset.sql": "SELECT id FROM users OFFSET 1000;\n",
	}
	for name, source := range fixtures {
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := filepath.Join(out, "snapshot.json")
	reportPath := filepath.Join(out, "findings.json")
	if err := os.WriteFile(snapshot, []byte(`{"schema_version":"2.1","generation_id":"sql-contracts","l1_cards":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "deep-audit", "--root", root, "--snapshot", snapshot, "--no-external", "--langs", "sql", "--json", "--findings-out", reportPath)
	nativeOutput, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("deep-audit SQL contracts: %v\n%s", err, nativeOutput)
	}
	if !bytes.Contains(nativeOutput, []byte(`"algo_large_container_degradation"`)) {
		t.Fatal("native SQL signal output was removed")
	}
	body, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	var report findings.Presentation
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatal(err)
	}
	var rawSQL int
	var deepOffset bool
	for _, row := range report.Raw {
		if row.Signal == nil || row.Signal.AdapterKind != "sql" {
			continue
		}
		rawSQL++
		if row.Signal.File == "deep-offset.sql" {
			deepOffset = true
		}
	}
	if rawSQL != 3 || !deepOffset {
		t.Fatalf("raw SQL signals changed: count=%d deep_offset=%v", rawSQL, deepOffset)
	}
	var bound []findings.Finding
	for _, row := range report.Deduplicated {
		if row.Binding == nil || row.Binding.Signal != "algo_large_container_degradation" {
			continue
		}
		bound = append(bound, row)
	}
	if len(bound) != 2 {
		t.Fatalf("expected two SQL contract bindings, got %d: %+v", len(bound), bound)
	}
	seen := make(map[string]findings.Finding, len(bound))
	for _, row := range bound {
		seen[row.Binding.Capability] = row
		if row.EvidenceVersion != "sql-query-declaration/1" || row.SQLQueryDeclaration == nil {
			t.Fatalf("SQL binding lacks declaration evidence: %+v", row)
		}
	}
	unbounded, ok := seen["sql-unbounded-select-star"]
	if !ok || unbounded.SQLQueryDeclaration.QueryKind != "unbounded_select_star" ||
		unbounded.SQLQueryDeclaration.Table != "users" || unbounded.SQLQueryDeclaration.HasWhere || unbounded.SQLQueryDeclaration.HasLimit {
		t.Fatalf("wrong unbounded declaration: %+v", unbounded)
	}
	leading, ok := seen["sql-leading-wildcard"]
	if !ok || leading.SQLQueryDeclaration.QueryKind != "leading_wildcard" || leading.SQLQueryDeclaration.Subject == "" {
		t.Fatalf("wrong leading-wildcard declaration: %+v", leading)
	}
	for _, row := range report.Deduplicated {
		if row.Signal == nil || row.Signal.AdapterKind != "sql" {
			continue
		}
		if row.Signal.File == "where.sql" || row.Signal.File == "limit.sql" || row.Signal.File == "prefix.sql" || row.Signal.File == "deep-offset.sql" {
			if row.Binding != nil {
				t.Fatalf("unexpected SQL contract binding for %s: %+v", row.Signal.File, row)
			}
		}
	}
}

func TestDeepAuditCLIFindingsOutEmitsArchitectureCandidatesAndFindingKind(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	root, out := t.TempDir(), t.TempDir()
	files := map[string]string{
		"go.mod": "module example.invalid/clifindings\n\ngo 1.24\n",
		"domain/port.go": `package domain

type Store interface {
	Load(id string) string
}

type SQLStore struct{}

func (SQLStore) Load(id string) string { return id }
`,
		"handler/handler.go": `package handler

import "database/sql"

func Handle(kind string, db *sql.DB) string {
	_ = db
	switch kind {
	case "a":
		if kind == "a" {
			return "a"
		}
		return "a2"
	case "b":
		if kind == "b" {
			return "b"
		}
		return "b2"
	case "c":
		if kind == "c" {
			return "c"
		}
		return "c2"
	default:
		return "other"
	}
}
`,
	}
	for rel, src := range files {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	findingsPath := filepath.Join(out, "findings.json")
	cmd := exec.Command(bin, "deep-audit", "--root", root, "--no-external", "--findings-out", findingsPath, "--json")
	nativeOut, err := cmd.Output()
	if err != nil {
		t.Fatalf("deep-audit failed: %v, out=%s", err, nativeOut)
	}
	var native map[string]json.RawMessage
	if err := json.Unmarshal(nativeOut, &native); err != nil {
		t.Fatal(err)
	}
	if native["architecture_candidates"] != nil {
		t.Fatalf("stdout leaked architecture_candidates into native report")
	}
	body, err := os.ReadFile(findingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var report findings.Presentation
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatalf("decode findings report: %v", err)
	}
	hasArchCandidate := false
	hasKind := false
	for _, row := range report.Deduplicated {
		if row.FindingKind != "" {
			hasKind = true
		}
		if row.PredicateID != "" && (strings.HasPrefix(row.PredicateID, "go.iface.") || strings.HasPrefix(row.PredicateID, "arch.")) {
			hasArchCandidate = true
		}
	}
	if !hasArchCandidate {
		t.Fatalf("expected architecture candidate finding when --findings-out is set without --semantic-graph-out, got: %+v", report.Deduplicated)
	}
	if !hasKind {
		t.Fatalf("expected non-empty FindingKind on findings report rows: %+v", report.Deduplicated)
	}
}
