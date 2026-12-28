package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/deepaudit"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/findings"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/stages"
)

func TestPhase3ReportPairCLI(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	root := t.TempDir()
	outDir := t.TempDir()
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_AUTHOR_NAME", "fixture")
	t.Setenv("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
	t.Setenv("GIT_COMMITTER_NAME", "fixture")
	t.Setenv("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
	t.Setenv("YCT_DEV_STATE_DIR", t.TempDir())
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(full, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	git(root, "init", "--quiet")
	write(filepath.Join(root, "go.mod"), "module example.invalid/reportpair\n\ngo 1.26.0\n")
	var src strings.Builder
	src.WriteString(`package domain
import "net/http"
type FatPort interface { A(); B(); C(); D(); E(); F() }
func ComplexRoute(kind string, n int) int {
	_ = http.StatusOK
	switch kind {
	case "a":
		x := 1
		n += x
	case "b":
		x := 2
		n += x
	case "c":
		x := 3
		n += x
	case "d":
		x := 4
		n += x
	case "e":
		x := 5
		n += x
	}
`)
	for range 12 {
		src.WriteString("\tif n > 0 {\n\t\tn++\n\t}\n")
	}
	for range 45 {
		src.WriteString("n++\n")
	}
	src.WriteString("return n\n}\n")
	write(filepath.Join(root, "internal/domain/service.go"), src.String())
	write(filepath.Join(root, "internal/api/handler.go"), `package api
import "net/http"
func HandleSync(client *http.Client, req *http.Request) {
	_, _ = client.Do(req)
}
`)
	write(filepath.Join(root, "internal/ingest/source.go"), `package ingest
import "strconv"
func LoadCount(source string) (int, error) {
	value, err := strconv.Atoi(source)
	if err != nil {
		return 0, nil
	}
	return value, nil
}
`)
	write(filepath.Join(root, ".gitignore"), "ignored.go\n")
	git(root, "add", ".")
	git(root, "commit", "--quiet", "-m", "report fixture")

	snapshot, err := filepath.Abs(filepath.Join("..", "..", "..", "catalog", "cards-v2.snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	resolutions := filepath.Join(outDir, "unresolved.json")
	write(resolutions, "[]")
	run := func(dir, track string, wantCode int, extra ...string) ([]byte, string) {
		t.Helper()
		args := []string{track, "--root", dir, "--json"}
		if track == "post" {
			args = append(args, "--audit", "--skip-exec", "--no-state")
		} else {
			args = append(args, "--snapshot", snapshot, "--no-external", "--resolutions", resolutions)
		}
		cmd := exec.Command(bin, append(args, extra...)...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		raw, err := cmd.Output()
		var exit *exec.ExitError
		if err == nil && wantCode != 0 || err != nil && (!errors.As(err, &exit) || exit.ExitCode() != wantCode) {
			t.Fatalf("%v: want exit %d, got %v\nstdout: %s\nstderr: %s", cmd.Args, wantCode, err, raw, stderr.String())
		}
		return raw, stderr.String()
	}
	load := func(path string) pairReport {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var report pairReport
		if err := json.Unmarshal(raw, &report); err != nil {
			t.Fatal(err)
		}
		return report
	}
	parse := func(raw []byte, dst any) {
		t.Helper()
		var keys map[string]json.RawMessage
		if err := json.Unmarshal(raw, &keys); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"version", "source", "merged_findings"} {
			if _, exists := keys[key]; exists {
				t.Fatalf("native report acquired pair key %q", key)
			}
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatal(err)
		}
	}

	postPath := filepath.Join(outDir, "post.json")
	deepPath := filepath.Join(outDir, "deep.json")
	defaultPost, stderr := run(root, "post", 2)
	if stderr != "" {
		t.Fatalf("default post: %s", stderr)
	}
	defaultDeep, stderr := run(root, "deep-audit", 1)
	if stderr != "" {
		t.Fatalf("default deep-audit: %s", stderr)
	}
	t.Run("native-json-dangling-link", func(t *testing.T) {
		native := filepath.Join(outDir, "native-link.json")
		target := filepath.Join(outDir, "new-report.json")
		if err := os.Symlink(filepath.Base(target), native); err != nil {
			t.Fatal(err)
		}
		raw, stderr := run(root, "deep-audit", 1, "--out-json", native, "--pair-out", target)
		if !strings.Contains(stderr, "--pair-out must differ from native report outputs") {
			t.Fatalf("expected native output conflict: %s", stderr)
		}
		for _, path := range []string{native, target} {
			saved, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var report, stdout deepaudit.DeepAuditReport
			parse(saved, &report)
			parse(raw, &stdout)
			if report.SchemaVersion != deepaudit.ReportSchemaVersion || report.Closure == nil ||
				report.Closure.Passed || !reflect.DeepEqual(report, stdout) {
				t.Fatalf("native output differs from stdout at %s", path)
			}
		}
	})
	read := func(t *testing.T, path string) []byte {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	t.Run("findings-preserve-pair-and-native-projection", func(t *testing.T) {
		path := filepath.Join(outDir, "findings.json")
		paired := filepath.Join(outDir, "paired-findings.json")
		raw, stderr := run(root, "deep-audit", 1, "--pair-out", paired, "--findings-out", path, "--findings-top", "C0=0")
		if stderr != "" {
			t.Fatal(stderr)
		}
		var view findings.Presentation
		if err := json.Unmarshal(read(t, path), &view); err != nil {
			t.Fatal(err)
		}
		if view.SchemaVersion != "p3-findings/1" || view.ComplexitySummary != (findings.Counts{Raw: 2, Deduplicated: 1}) {
			t.Fatalf("unexpected complexity summary: %+v", view.ComplexitySummary)
		}
		if view.Layers["C0"].Displayed != 0 || view.Layers["A2"].Displayed == 0 || view.NativeRequired == 0 {
			t.Fatalf("incorrect presentation or obligation counts: %+v", view.Layers)
		}
		var native, baseline deepaudit.DeepAuditReport
		parse(raw, &native)
		parse(defaultDeep, &baseline)
		if view.NativeRequired != len(native.Obligations) || !reflect.DeepEqual(native.Signals, baseline.Signals) ||
			!reflect.DeepEqual(native.Obligations, baseline.Obligations) {
			t.Fatal("presentation changed native projection or obligations")
		}
		original := read(t, path)
		_, stderr = run(root, "deep-audit", 2, "--out-json", path, "--findings-out", path)
		if !strings.Contains(stderr, "must differ") || !bytes.Equal(read(t, path), original) {
			t.Fatalf("report collision was not rejected before writing: %s", stderr)
		}
		target := filepath.Join(outDir, "missing-findings.json")
		link := filepath.Join(outDir, "native-findings-link.json")
		if err := os.Symlink(filepath.Base(target), link); err != nil {
			t.Fatal(err)
		}
		_, stderr = run(root, "deep-audit", 2, "--out-json", link, "--findings-out", target)
		if _, err := os.Stat(target); !os.IsNotExist(err) || !strings.Contains(stderr, "must differ") {
			t.Fatalf("dangling native output escaped conflict protection: %v, %s", err, stderr)
		}
		fallback := filepath.Join(filepath.Dir(bin), "..", "catalog", "cards-v2.snapshot.json")
		originalSnapshot := read(t, snapshot)
		write(fallback, string(originalSnapshot))
		_, stderr = run(root, "deep-audit", 2, "--snapshot", "", "--findings-out", fallback)
		if !strings.Contains(stderr, "must differ") || !bytes.Equal(read(t, fallback), originalSnapshot) {
			t.Fatalf("findings changed the implicit snapshot: %s", stderr)
		}
	})

	t.Run("findings-protect-redirected-native-report", func(t *testing.T) {
		target := filepath.Join(outDir, "redirected-post.json")
		write(target, string(defaultPost))
		alias := filepath.Join(outDir, "redirected-post-link.json")
		if err := os.Link(target, alias); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{target, alias} {
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bin, "post", "--root", root, "--audit", "--skip-exec", "--no-state", "--json", "--findings-out", target)
			var stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = f, &stderr
			err = cmd.Run()
			if closeErr := f.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(stderr.String(), "redirected stdout") {
				t.Fatalf("expected stdout collision for %s: %v, %s", path, err, &stderr)
			}
			if !bytes.Equal(read(t, target), defaultPost) {
				t.Fatal("findings replaced the redirected native report")
			}
		}
	})

	t.Run("deep-closure-requires-local-syntax", func(t *testing.T) {
		fixture := t.TempDir()
		file := filepath.Join(fixture, "source.go")
		write(file, "package fixture\nfunc Healthy() {}\n")
		raw, _ := run(fixture, "deep-audit", 0)
		var healthy deepaudit.DeepAuditReport
		parse(raw, &healthy)
		if healthy.Closure == nil || !healthy.Closure.Passed {
			t.Fatalf("healthy review did not close: %+v", healthy.Closure)
		}
		write(file, "package fixture\nfunc Broken(\n")
		for _, extra := range [][]string{nil, {"--findings-out", filepath.Join(outDir, "syntax.findings.json")}} {
			raw, _ := run(fixture, "deep-audit", 1, extra...)
			var broken deepaudit.DeepAuditReport
			parse(raw, &broken)
			if len(broken.Obligations) != 0 || broken.Closure == nil || broken.Closure.Passed ||
				len(broken.Closure.Errors) != 1 || !strings.Contains(broken.Closure.Errors[0], "source.go") {
				t.Fatalf("missing syntax evidence must prevent closure: %+v", broken.Closure)
			}
		}
	})

	t.Run("topology-snapshot-alias", func(t *testing.T) {
		target := filepath.Join(outDir, "snapshot-copy.json")
		alias := filepath.Join(outDir, "snapshot-input.json")
		original := read(t, snapshot)
		write(target, string(original))
		if err := os.Symlink(filepath.Base(target), alias); err != nil {
			t.Fatal(err)
		}
		raw, stderr := run(root, "deep-audit", 1, "--snapshot", alias, "--topology-out", target)
		if !strings.Contains(stderr, "topology output must differ from") || strings.Contains(stderr, "go topology: wrote") {
			t.Fatalf("expected topology rejection: %s", stderr)
		}
		if !bytes.Equal(read(t, target), original) {
			t.Fatal("topology changed the snapshot")
		}
		var report, baseline deepaudit.DeepAuditReport
		parse(raw, &report)
		parse(defaultDeep, &baseline)
		if report.SnapshotGeneration != baseline.SnapshotGeneration || len(report.Obligations) == 0 ||
			!reflect.DeepEqual(report.Obligations, baseline.Obligations) || !reflect.DeepEqual(report.Closure, baseline.Closure) {
			t.Fatal("snapshot alias changed the native audit obligations or closure")
		}
	})
	t.Run("topology-native-json-dangling-link", func(t *testing.T) {
		native := filepath.Join(outDir, "topology-native-link.json")
		target := filepath.Join(outDir, "topology-native-target.json")
		if err := os.Symlink(filepath.Base(target), native); err != nil {
			t.Fatal(err)
		}
		raw, stderr := run(root, "deep-audit", 1, "--out-json", native, "--topology-out", target)
		if !strings.Contains(stderr, "topology output must differ from") || strings.Contains(stderr, "go topology: wrote") {
			t.Fatalf("expected topology rejection: %s", stderr)
		}
		var nativeReport deepaudit.DeepAuditReport
		parse(raw, &nativeReport)
		if nativeReport.SchemaVersion != deepaudit.ReportSchemaVersion || !bytes.Equal(read(t, target), raw) {
			t.Fatal("native JSON did not survive the topology conflict")
		}

		pairPath := filepath.Join(outDir, "separate-pair.json")
		topologyPath := filepath.Join(outDir, "separate-topology.json")
		raw, stderr = run(root, "deep-audit", 1, "--out-json", native, "--topology-out", topologyPath, "--pair-out", pairPath)
		if !strings.Contains(stderr, "go topology: wrote") || strings.Contains(stderr, "degraded:") {
			t.Fatalf("expected topology output: %s", stderr)
		}
		var topology archgraph.TopologyEvidencePack
		if err := json.Unmarshal(read(t, topologyPath), &topology); err != nil {
			t.Fatal(err)
		}
		parse(raw, &nativeReport)
		pair := load(pairPath)
		if topology.Version != archgraph.PackVersion || topology.Identity == "" || pair.Version != pairReportVersion ||
			pair.DeepAudit == nil || !reflect.DeepEqual(*pair.DeepAudit, nativeReport) || !bytes.Equal(read(t, target), raw) {
			t.Fatal("separate topology, pair, and native JSON outputs were not preserved")
		}
	})
	t.Run("semantic-graph-keeps-known-uses-and-unknown-assembly", func(t *testing.T) {
		fixture := t.TempDir()
		write(filepath.Join(fixture, "go.mod"), "module example.invalid/field\n\ngo 1.26.0\n")
		write(filepath.Join(fixture, "source.go"), `package field
type Port interface { Read(); Write() }
type Memory struct{}
func (*Memory) Read() {}
func (*Memory) Write() {}
type Reader struct { port Port }
func NewReader(p Port) *Reader { return &Reader{port: p} }
func (r *Reader) First() { r.port.Read() }
func (r *Reader) Last() { p := r.port; p.Write() }
func Assemble(unknown Port) {
	NewReader(&Memory{})
	NewReader(unknown)
}
`)
		topologyPath := filepath.Join(outDir, "field.topology.json")
		graphPath := filepath.Join(outDir, "field.semantic.json")
		run(fixture, "deep-audit", 0, "--topology-out", topologyPath)
		oldTopology := read(t, topologyPath)
		run(fixture, "deep-audit", 0, "--topology-out", topologyPath, "--semantic-graph-out", graphPath)
		if !bytes.Equal(oldTopology, read(t, topologyPath)) {
			t.Fatal("semantic graph changed the same-view topology pack")
		}
		var graph archgraph.SemanticGraph
		if err := json.Unmarshal(read(t, graphPath), &graph); err != nil {
			t.Fatal(err)
		}
		rows := graph.InterfaceConsumers
		if graph.Version != archgraph.SemanticGraphVersion || len(rows) != 1 ||
			rows[0].Consumer != "Type:example.invalid/field.Reader" ||
			!slices.Equal(rows[0].ObservedMethods, []string{"Read", "Write"}) {
			t.Fatalf("interface calls did not aggregate by receiver: %+v", rows)
		}
		var resolved, unknown, unresolvedReceiver int
		for _, edge := range graph.Edges {
			switch {
			case edge.Kind == "Injects" && edge.ResolutionState == "resolved" &&
				edge.Source == "Type:*example.invalid/field.Memory" && edge.Field != nil && edge.Field.Name == "port" &&
				edge.AssemblyAt != nil && edge.AssemblyAt.Line == 11:
				resolved++
			case edge.Kind == "Injects" && edge.ResolutionState == "unknown" && edge.Source == "" &&
				edge.AssemblyAt != nil && edge.AssemblyAt.Line == 12:
				unknown++
			case edge.Kind == "DependsOn" && edge.ResolutionState == "unknown" &&
				len(edge.EvidenceAnchors) == 1 && edge.EvidenceAnchors[0].Line == 9:
				unresolvedReceiver++
			}
		}
		if resolved != 1 || unknown != 1 || unresolvedReceiver != 1 {
			t.Fatalf("expected separate initialization and receiver evidence: %+v", graph.Edges)
		}

		nativeAlias := filepath.Join(outDir, "field-native-link.json")
		absent := filepath.Join(outDir, "field-native-graph-conflict.json")
		if err := os.Symlink(filepath.Base(absent), nativeAlias); err != nil {
			t.Fatal(err)
		}
		_, stderr := run(fixture, "deep-audit", 2, "--out-json", nativeAlias, "--semantic-graph-out", absent)
		if _, err := os.Lstat(absent); !os.IsNotExist(err) || !strings.Contains(stderr, "semantic graph output must differ") {
			t.Fatalf("expected collision before the native write: %v, %s", err, stderr)
		}
	})
	for _, tc := range []struct {
		track, path string
		exit        int
	}{
		{"post", postPath, 2},
		{"deep-audit", deepPath, 1},
	} {
		raw, stderr := run(root, tc.track, tc.exit, "--pair-out", tc.path)
		if stderr != "" {
			t.Fatal(stderr)
		}
		single := load(tc.path)
		if single.Version != pairReportVersion || single.Source.Commit == "" || single.Merged != nil {
			t.Fatalf("unexpected unpaired report: %+v", single)
		}
		if tc.track == "post" {
			var native, baseline stages.GateReport
			parse(raw, &native)
			parse(defaultPost, &baseline)
			if single.Post == nil || single.DeepAudit != nil || !reflect.DeepEqual(native, *single.Post) ||
				native.Status != baseline.Status || native.Counts != baseline.Counts || !reflect.DeepEqual(native.Issues, baseline.Issues) {
				t.Fatal("pair export changed the native post report")
			}
		} else {
			var native, baseline deepaudit.DeepAuditReport
			parse(raw, &native)
			parse(defaultDeep, &baseline)
			if single.DeepAudit == nil || single.Post != nil || !reflect.DeepEqual(native, *single.DeepAudit) ||
				!reflect.DeepEqual(native.Signals, baseline.Signals) || !reflect.DeepEqual(native.Obligations, baseline.Obligations) ||
				!reflect.DeepEqual(native.Closure, baseline.Closure) {
				t.Fatal("pair export changed the native deep-audit report")
			}
		}
	}

	postOnly, deepOnly := load(postPath), load(deepPath)
	for _, tc := range []struct {
		track, peer string
		exit        int
	}{
		{"post", deepPath, 2},
		{"deep-audit", postPath, 1},
	} {
		t.Run(tc.track, func(t *testing.T) {
			out := filepath.Join(outDir, tc.track+"-merged.json")
			raw, stderr := run(root, tc.track, tc.exit, "--pair-with", tc.peer, "--pair-out", out)
			if stderr != "" {
				t.Fatal(stderr)
			}
			paired := load(out)
			if paired.Source != postOnly.Source || paired.Source != deepOnly.Source ||
				paired.Merged == nil || paired.Post == nil || paired.DeepAudit == nil {
				t.Fatalf("incomplete pair: %+v", paired)
			}
			if tc.track == "post" {
				var native stages.GateReport
				parse(raw, &native)
				if !reflect.DeepEqual(native, *paired.Post) {
					t.Fatal("paired post was changed")
				}
			} else {
				var native deepaudit.DeepAuditReport
				parse(raw, &native)
				if !reflect.DeepEqual(native, *paired.DeepAudit) {
					t.Fatal("paired deep-audit was changed")
				}
			}
			if paired.Post.ExitCode != 2 || paired.Post.Counts.Block < 1 ||
				!reflect.DeepEqual(paired.Post.Issues, postOnly.Post.Issues) {
				t.Fatal("original Track A gate was changed")
			}
			if len(paired.DeepAudit.Obligations) == 0 || paired.DeepAudit.Closure == nil || paired.DeepAudit.Closure.Passed ||
				!reflect.DeepEqual(paired.DeepAudit.Obligations, deepOnly.DeepAudit.Obligations) ||
				!reflect.DeepEqual(paired.DeepAudit.Closure, deepOnly.DeepAudit.Closure) ||
				!reflect.DeepEqual(paired.DeepAudit.Domains, deepOnly.DeepAudit.Domains) {
				t.Fatal("Track B domains, obligations, or closure were lost")
			}
			domains := make(map[crosslang.Domain]int)
			for _, domain := range paired.DeepAudit.Domains {
				domains[domain.Domain] = domain.SignalCount
			}
			if domains[crosslang.DomainArchitecture] == 0 || domains[crosslang.DomainDataPipeline] == 0 {
				t.Fatalf("required Track B domains are absent: %+v", domains)
			}
			if !slices.ContainsFunc(paired.Post.Issues, func(issue stages.Issue) bool {
				return issue.RuleID == policy.RuleLargeInterfaceISP && issue.Severity == policy.SeverityAdvisory
			}) {
				t.Fatal("expected original Track A advisory for interface segregation")
			}
			var interfaceISP, architectureBlock, network, pipeline int
			for _, finding := range *paired.Merged {
				switch finding.CanonicalFamily {
				case string(policy.FamilyInterfaceISP):
					if finding.Symbol == "FatPort" && finding.Severity == "audit_required" &&
						len(finding.TrackARules) > 0 && len(finding.TrackBSignals) > 0 && finding.Anchor != "" {
						interfaceISP++
					}
				case string(policy.FamilyDependencyBoundary):
					if finding.Severity == "block" && len(finding.TrackARules) > 0 {
						architectureBlock++
					}
				}
				if slices.Contains(finding.TrackBSignals, crosslang.SigNetMissingCircuitOrBackpressure) {
					network++
				}
				if slices.Contains(finding.TrackBSignals, crosslang.SigPipeSilentNullFallback) {
					pipeline++
				}
			}
			if interfaceISP != 1 || architectureBlock != 1 || network != 1 || pipeline != 1 {
				t.Fatalf("required overlapping and track-specific findings missing: %+v", *paired.Merged)
			}
		})
	}

	reject := func(dir, want string) {
		t.Helper()
		out := filepath.Join(outDir, "rejected.json")
		_, stderr := run(dir, "post", 2, "--pair-with", deepPath, "--pair-out", out)
		if !strings.Contains(stderr, want) {
			t.Fatalf("want pairing rejection %q, got %q", want, stderr)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("rejected pair produced an output: %v", err)
		}
	}
	t.Run("wrong-root-same-commit", func(t *testing.T) {
		clone := t.TempDir()
		git(clone, "clone", "--quiet", "--local", root, ".")
		reject(clone, "Git source view differs")
	})
	t.Run("ignored-source", func(t *testing.T) {
		path := filepath.Join(root, "ignored.go")
		write(path, "package other\n")
		reject(root, "worktree must be clean")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("stale-commit", func(t *testing.T) {
		write(filepath.Join(root, "README.md"), "# next view\n")
		git(root, "add", "README.md")
		git(root, "commit", "--quiet", "-m", "next view")
		reject(root, "Git source view differs")
	})
}
