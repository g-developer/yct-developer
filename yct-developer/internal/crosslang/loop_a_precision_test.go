package crosslang

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loopABlocks(signals []HighLevelSignal, id string) []HighLevelSignal {
	var blocks []HighLevelSignal
	for _, sig := range signals {
		if sig.SignalID == id && sig.Severity == "block" {
			blocks = append(blocks, sig)
		}
	}
	return blocks
}

func TestLoopAJavaExecuteUnderLock(t *testing.T) {
	for _, tc := range []struct {
		name, imports, param, local, call string
		want                              int
	}{
		{"memory table", "", "MemoryTable target", "", "target.execute()", 0},
		{"unrelated Statement import", "import other.Statement;", "Statement target", "", "target.execute()", 0},
		{"unknown receiver", "import java.sql.Statement;", "MemoryTable target, Statement jdbc", "", "target.execute()", 0},
		{"imported PreparedStatement", "import java.sql.PreparedStatement;", "PreparedStatement target", "", "target.execute()", 1},
		{"qualified Statement", "", "java.sql.Statement target", "", "target.execute(\"SELECT 1\")", 1},
		{"declared local", "import java.sql.Statement;", "", "final Statement target = connection.createStatement();", "target.execute(\"SELECT 1\")", 1},
		{"out of scope local", "import java.sql.Statement;", "", "{ Statement target = connection.createStatement(); }\nMemoryTable target = new MemoryTable();", "target.execute()", 0},
		{"sleep", "", "", "", "Thread.sleep(1)", 1},
		{"executeQuery", "", "java.sql.Statement target", "", "target.executeQuery(\"SELECT 1\")", 1},
		{"executeUpdate", "", "java.sql.Statement target", "", "target.executeUpdate(\"UPDATE t SET n = 1\")", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := tc.imports + "\nclass Caller {\n" +
				"  public void run(" + tc.param + ") throws Exception {\n" +
				"    " + tc.local + "\n    synchronized (mu) {\n" +
				"      " + tc.call + ";\n    }\n  }\n}\n"
			got := loopABlocks(AnalyzeFile("Caller.java", []byte(src)), SigConcIOUnderLock)
			if len(got) != tc.want || (len(got) > 0 && got[0].Snippet != tc.call+";") {
				t.Fatalf("want %d block(s) at %q, got %+v", tc.want, tc.call, got)
			}
		})
	}
}

func TestLoopAJavaResourceExecuteUnderLock(t *testing.T) {
	for _, tc := range []struct {
		name, parameters, resources, body, after, anchor string
	}{
		{"JDBC resource", "", "PreparedStatement statement = connection.prepareStatement(\"select 1\")", "statement.execute();", "", "statement.execute();"},
		{"JDBC second resource", "", "Closeable other = open();\nfinal java.sql.PreparedStatement statement = connection.prepareStatement(\"select 1\")", "statement.execute();", "", "statement.execute();"},
		{"memory variable after try", "", "Closeable other = open();\nPreparedStatement statement = connection.prepareStatement(\"select 1\")", "", "MemoryTable statement = new MemoryTable();\nstatement.execute();", ""},
		{"previously declared JDBC in resource initializer", "PreparedStatement statement", "Closeable other = adapt(statement.execute())", "", "", "try (Closeable other = adapt(statement.execute())) {"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "import java.sql.PreparedStatement;\nclass Caller {\n" +
				"  public void run(" + tc.parameters + ") throws Exception {\n    synchronized (mu) {\n" +
				"      try (" + tc.resources + ") {\n        " + tc.body + "\n      }\n" +
				"      " + tc.after + "\n    }\n  }\n}\n"
			got := loopABlocks(AnalyzeFile("Caller.java", []byte(src)), SigConcIOUnderLock)
			if tc.anchor == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected JDBC block: %+v", got)
				}
			} else if len(got) != 1 || got[0].Snippet != tc.anchor {
				t.Fatalf("want one block at %q, got %+v", tc.anchor, got)
			}
		})
	}
}

func TestLoopAKubernetesPreStopScope(t *testing.T) {
	const header = `apiVersion: v1
kind: ConfigMap
metadata:
  name: prior
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      terminationGracePeriodSeconds: 30 # Pod-wide grace
      containers:
        - name: api
          image: api:1
`
	const preStop = `          lifecycle:
            preStop:
              exec:
`
	const sidecar = `        - name: helper
          image: sidecar:1
          command: [sh, -c, "sleep 45"]
`
	for _, tc := range []struct {
		name, tail, anchor string
	}{
		{"regular sidecar command", preStop + "                command: [true]\n" + sidecar, ""},
		{"shell hook without readiness", preStop + "                command: [sh, -c, \"sleep 45\"]\n", "command: [sh, -c, \"sleep 45\"]"},
		{"later container hook", preStop + "                command: [sleep, '5']\n" + sidecar + preStop +
			"                command:\n                  - /bin/sleep\n                  - '45'\n", "- /bin/sleep"},
		{"probe grace belongs to probe", `          readinessProbe:
            exec:
              command: [true]
          livenessProbe:
            terminationGracePeriodSeconds: 90
            exec:
              command: [true]
` + preStop + "                command: [sleep, '45']\n", "command: [sleep, '45']"},
		{"sleep mentioned in argument", preStop + "                command: [echo, 'sleep 45']\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := header + tc.tail
			got := loopABlocks(AnalyzeFile("deployment.yaml", []byte(src)), SigNetLBHealthcheckOrDrainRisk)
			if tc.anchor == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected drain blocks: %+v", got)
				}
				return
			}
			line := 1 + strings.Count(src[:strings.Index(src, tc.anchor)], "\n")
			if len(got) != 1 || got[0].LineStart != line || got[0].LineEnd != line ||
				!strings.Contains(got[0].Detail, "drain budget inversion") {
				t.Fatalf("want one inversion at line %d, got %+v", line, got)
			}
		})
	}
}

func TestLoopANginxRetryDirectiveScope(t *testing.T) {
	for _, tc := range []struct {
		name, directives string
		want             int
	}{
		{"trailing comment", "proxy_next_upstream off; # non_idempotent", 0},
		{"commented out directive", "# proxy_next_upstream error non_idempotent;", 0},
		{"other directive", "proxy_next_upstream error;\n proxy_set_header X-Mode non_idempotent;", 0},
		{"quoted foreign directive", "add_header X-Mode '}; proxy_next_upstream error non_idempotent;';", 0},
		{"whole quoted phrase", "add_header X-Mode \"proxy_next_upstream error non_idempotent;\";", 0},
		{"exact argument", "proxy_next_upstream error non_idempotent;", 1},
		{"quoted argument", "proxy_next_upstream error \"non_idempotent\";", 1},
		{"multiline after quoted brace", "add_header X-Mode '}';\n proxy_next_upstream error\n non_idempotent;", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "server {\n location /api/ {\n  " + tc.directives + "\n  proxy_pass http://api;\n }\n}\n"
			got := loopABlocks(AnalyzeFile("nginx.conf", []byte(src)), SigNetRetryStormOrNoBackoff)
			if len(got) != tc.want {
				t.Fatalf("want %d retry block(s), got %+v", tc.want, got)
			}
		})
	}
}

func TestLoopAComposeFindingUsesEvidenceSource(t *testing.T) {
	const base = "deploy/compose.yaml"
	const overlay = "deploy/compose.prod.yaml"
	view := map[string][]byte{
		base: []byte(`x-drain: &unsafe-drain
  stop_signal: SIGKILL
  stop_grace_period: 0s
services:
  inherited:
    <<: *unsafe-drain
  replaced:
    stop_signal: SIGTERM
    stop_grace_period: 30s
`),
		overlay: []byte(`services:
  inherited:
    image: api:1
  replaced:
    stop_signal: SIGKILL
    stop_grace_period: 0s
`),
	}
	signals := AnalyzeFileWithRelatedFiles(overlay, view[overlay], func(file string) ([]byte, error) {
		if src, ok := view[file]; ok {
			return src, nil
		}
		return nil, fs.ErrNotExist
	})
	type anchor struct {
		service, file, snippet string
		line                   int
	}
	want := map[anchor]bool{
		{"service:inherited", base, "stop_signal: SIGKILL", 2}:    true,
		{"service:inherited", base, "stop_grace_period: 0s", 3}:   true,
		{"service:replaced", overlay, "stop_signal: SIGKILL", 5}:  true,
		{"service:replaced", overlay, "stop_grace_period: 0s", 6}: true,
	}
	for _, sig := range loopABlocks(signals, SigNetLBHealthcheckOrDrainRisk) {
		key := anchor{sig.SectionOrSymbol, sig.File, sig.Snippet, sig.LineStart}
		if !want[key] || sig.LineEnd != sig.LineStart {
			t.Fatalf("unexpected Compose drain evidence: %+v", sig)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Fatalf("missing Compose drain evidence: %+v", want)
	}
	root := t.TempDir()
	basePath := filepath.Join(root, base)
	if err := os.MkdirAll(filepath.Dir(basePath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(basePath, view[base], 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, overlayFile, replacement string
		covered                        bool
	}{
		{"owned-block", overlay, "    stop_signal: SIGKILL\n", true},
		{"recovers-to-base-value", overlay, "", true},
		{"literal-safe", overlay, "    stop_signal: SIGINT\n", true},
		{"unknown-overlay-base", "unowned/compose.prod.yaml", "    stop_signal: SIGKILL\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := strings.Replace(string(view[overlay]), "    stop_signal: SIGKILL\n", tc.replacement, 1)
			capability, raw, covered := ObserveLegacyConfig(root, tc.overlayFile, []byte(src))
			if capability != ComposeStopSignalCapability || (covered["service:replaced"] == 1) != tc.covered || covered["service:inherited"] != 0 {
				t.Fatalf("unexpected stop_signal coverage: %s %+v", capability, covered)
			}
			ownedBlock := false
			for _, sig := range raw {
				if sig.Capability == ComposeStopSignalCapability && sig.SectionOrSymbol == "service:replaced" {
					ownedBlock = sig.File == tc.overlayFile && sig.Severity == "block"
				}
			}
			if ownedBlock != strings.Contains(tc.replacement, "SIGKILL") {
				t.Fatalf("unexpected stop_signal block: %+v", raw)
			}
		})
	}
	for _, sig := range signals {
		if sig.SignalID == SigNetLBHealthcheckOrDrainRisk && sig.Severity == "advisory" &&
			sig.File == overlay && sig.SectionOrSymbol == "service:inherited" &&
			sig.LineStart == 2 && sig.LineEnd == 2 && sig.Snippet == "inherited:" {
			return
		}
	}
	t.Fatalf("missing local anchor for missing healthcheck: %+v", signals)
}
