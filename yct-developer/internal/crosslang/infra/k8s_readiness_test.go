package infra_test

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

func TestKubernetesReadinessAPIIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, api, kind string
		supported       bool
	}{
		{"core pod", "apiVersion: v1", "Pod", true},
		{"custom pod", "apiVersion: example.test/v1", "Pod", false},
		{"apps pod", "apiVersion: apps/v1", "Pod", false},
		{"missing API", "", "Pod", false},
		{"null API", "apiVersion: null", "Pod", false},
		{"apps deployment", "apiVersion: apps/v1", "Deployment", true},
		{"older deployment", "apiVersion: apps/v1beta1", "Deployment", false},
		{"core deployment", "apiVersion: v1", "Deployment", false},
		{"apps stateful set", "apiVersion: apps/v1", "StatefulSet", true},
		{"custom stateful set", "apiVersion: example.test/v1", "StatefulSet", false},
		{"apps daemon set", "apiVersion: apps/v1", "DaemonSet", true},
		{"older daemon set", "apiVersion: extensions/v1beta1", "DaemonSet", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const file = "workloads.yaml"
			src := "apiVersion: v1\nkind: ConfigMap\n---\n" + tc.api +
				"\nkind: " + tc.kind + "\nmetadata: {name: app}\nspec:\n"
			if tc.kind == "Pod" {
				src += "  containers: [{name: worker}]\n"
			} else {
				src += "  template:\n    spec:\n      containers: [{name: worker}]\n"
			}
			var gaps []crosslang.InfraScopeGap
			signals, _ := crosslang.ObserveWorkspaceFileWithInfraCoverage("", file, []byte(src), func(gap crosslang.InfraScopeGap) {
				gaps = append(gaps, gap)
			})
			subject := tc.kind + ":app"
			audits := 0
			for _, signal := range signals {
				if signal.SignalID != crosslang.SigNetLBHealthcheckOrDrainRisk {
					continue
				}
				audits++
				if !tc.supported || signal.SectionOrSymbol != subject || signal.File != file ||
					signal.Severity != "audit_required" || signal.LineStart != 5 || signal.LineEnd != 5 {
					t.Errorf("unexpected readiness signal: %+v", signal)
				}
			}
			if tc.supported {
				if audits != 1 || len(gaps) != 0 {
					t.Errorf("want one readiness audit and no gaps, got %d audits and %+v", audits, gaps)
				}
				return
			}
			if len(gaps) != 1 || gaps[0].Predicate != "k8s-readiness-declaration" || gaps[0].Subject != subject ||
				gaps[0].State != archfacts.Partial || gaps[0].File != file || gaps[0].Reason == "" ||
				gaps[0].LineStart != 5 || gaps[0].LineEnd != 5 {
				t.Errorf("want one anchored readiness gap, got %+v", gaps)
			}
		})
	}
}

func TestKubernetesReadinessDocumentScope(t *testing.T) {
	const src = `apiVersion: v1
kind: Pod
metadata:
  name: documented
  annotations:
    example: "readinessProbe: httpGet"
spec:
  # readinessProbe: an example
  initContainers:
    - name: init
      readinessProbe: {exec: {command: [true]}}
  containers:
    - name: app
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: with-probe
spec:
  template:
    spec:
      terminationGracePeriodSeconds: 30
      containers:
        - name: app
          "readinessProbe" : {httpGet: {port: 8080}}
        - name: sidecar
---
apiVersion: v1
kind: Pod
metadata:
  name: no-probe
spec: {containers: [{name: app}]}
---
apiVersion: v1
kind: Pod
metadata:
  name: external-gate
spec:
  readinessGates: [{conditionType: example.test/ready}]
  containers: [{name: app}]
---
apiVersion: v1
kind: Pod
metadata:
  name: unresolved-scope
spec:
  containers: pending
`
	wantSignals := map[string]string{"Pod:documented": "kind: Pod", "Pod:no-probe": "kind: Pod"}
	wantGaps := map[string]string{"Pod:external-gate": "  readinessGates:", "Pod:unresolved-scope": "  containers: pending"}
	checkAnchor := func(subject, marker string, start, end int) {
		t.Helper()
		lines := strings.Split(src, "\n")
		if marker == "" || start < 1 || start > len(lines) || end != start || !strings.HasPrefix(lines[start-1], marker) {
			t.Errorf("%s: unexpected anchor %d-%d, want %q", subject, start, end, marker)
		}
	}
	signals, _ := crosslang.ObserveWorkspaceFileWithInfraCoverage("", "workloads.yaml", []byte(src), func(gap crosslang.InfraScopeGap) {
		if gap.File != "workloads.yaml" || gap.State != archfacts.Partial || gap.Reason == "" {
			t.Errorf("unexpected gap: %+v", gap)
		}
		checkAnchor(gap.Subject, wantGaps[gap.Subject], gap.LineStart, gap.LineEnd)
		delete(wantGaps, gap.Subject)
	})
	for _, s := range signals {
		if s.SignalID != crosslang.SigNetLBHealthcheckOrDrainRisk {
			continue
		}
		if s.Severity != "audit_required" || s.Capability != "k8s-readiness-declaration" {
			t.Errorf("unexpected readiness signal: %+v", s)
		}
		checkAnchor(s.SectionOrSymbol, wantSignals[s.SectionOrSymbol], s.LineStart, s.LineEnd)
		delete(wantSignals, s.SectionOrSymbol)
	}
	if len(wantSignals) != 0 || len(wantGaps) != 0 {
		t.Errorf("missing readiness signals %v or gaps %v", wantSignals, wantGaps)
	}
	capability, _, covered := crosslang.ObserveLegacyConfig("", "workloads.yaml", []byte(src))
	if capability != "k8s-prestop-grace" || len(covered) != 1 || covered["Deployment:with-probe"] != 1 {
		t.Errorf("unexpected legacy coverage: %s %v", capability, covered)
	}
}

func TestKubernetesReadinessUnresolvedDeclarations(t *testing.T) {
	for _, tc := range []struct {
		name, spec string
		gap        bool
	}{
		{"unknown probe action", "containers: [{name: app, readinessProbe: {futureAction: {}}}]", true},
		{"null probe", "containers: [{name: app, readinessProbe: null}]", true},
		{"invalid action", "containers: [{name: app, readinessProbe: {exec: {command: [true, 3]}}}]", true},
		{"multiple actions", "containers: [{name: app, readinessProbe: {tcpSocket: {port: web}, grpc: {port: 8080}}}]", true},
		{"duplicate probe keys", "containers: [{name: app, readinessProbe: null, readinessProbe: {grpc: {port: 8080}}}]", true},
		{"empty container list", "containers: []", true},
		{"mixed container list", "containers: [{name: app}, pending]", true},
		{"valid exec declaration", "containers: [{name: app, readinessProbe: {exec: {command: ['true']}}}]", false},
		{"valid tcp declaration", "containers: [{name: app, readinessProbe: {tcpSocket: {port: web}}}]", false},
		{"valid grpc declaration", "containers: [{name: app, readinessProbe: {grpc: {port: 8080}}}]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := []byte("apiVersion: v1\nkind: Pod\nmetadata: {name: app}\nspec:\n  " + tc.spec + "\n")
			var gaps []crosslang.InfraScopeGap
			signals, _ := crosslang.ObserveWorkspaceFileWithInfraCoverage("", "pod.yaml", src, func(gap crosslang.InfraScopeGap) {
				gaps = append(gaps, gap)
			})
			for _, s := range signals {
				if s.SignalID == crosslang.SigNetLBHealthcheckOrDrainRisk {
					t.Fatalf("unexpected readiness signal: %+v", s)
				}
			}
			if tc.gap {
				if len(gaps) != 1 || gaps[0].State != archfacts.Partial || gaps[0].Subject != "Pod:app" || gaps[0].LineStart != 5 {
					t.Fatalf("want one anchored partial coverage row, got %+v", gaps)
				}
			} else if len(gaps) != 0 {
				t.Fatalf("unexpected coverage gaps: %+v", gaps)
			}
		})
	}
}

func TestKubernetesReadinessRequiresRootWorkload(t *testing.T) {
	const src = `apiVersion: v1
kind: ConfigMap
data:
  kind: Pod
spec:
  containers: [{name: app}]
---edge: value
`
	signals, _ := crosslang.ObserveWorkspaceFileWithInfraCoverage("", "config.yaml", []byte(src), func(gap crosslang.InfraScopeGap) {
		t.Errorf("unexpected readiness coverage: %+v", gap)
	})
	for _, s := range signals {
		if s.SignalID == crosslang.SigNetLBHealthcheckOrDrainRisk {
			t.Errorf("nested kind produced a readiness signal: %+v", s)
		}
	}
}

func TestKubernetesReadinessDrainBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, manifest string
		gapLine        int
		drain, cgroup  bool
	}{
		{"empty container", `apiVersion: v1
kind: Pod
metadata: {name: app}
spec:
  containers: [{}]
`, 5, false, true},
		{"unsupported API with annotation", `apiVersion: example.test/v1
kind: Deployment
metadata:
  name: app
  annotations: {example: "readinessProbe: httpGet"}
spec:
  template:
    spec:
      containers: [{name: app, resources: {limits: {memory: 128Mi}}}]
`, 2, false, true},
		{"invalid probe", `apiVersion: apps/v1
kind: Deployment
metadata: {name: app}
spec:
  template:
    spec:
      containers:
        - name: app
          readinessProbe: {httpGet: {}}
`, 9, false, true},
		{"duplicate container name", `apiVersion: apps/v1
kind: Deployment
metadata: {name: app}
spec:
  template:
    spec:
      containers:
        - name: app
          readinessProbe: {httpGet: {port: 8080}}
        - name: app
`, 10, false, true},
		{"indirect container name", `apiVersion: apps/v1
kind: Deployment
metadata: {name: &app app}
spec:
  template:
    spec:
      containers:
        - name: *app
          readinessProbe: {httpGet: {port: 8080}}
`, 8, false, true},
		{"declared probe", `apiVersion: apps/v1
kind: Deployment
metadata: {name: app}
spec:
  template:
    spec:
      containers:
        - name: app
          readinessProbe: {httpGet: {port: 8080}}
`, 0, true, true},
		{"declared probe in separate readiness view", `apiVersion: apps/v1
kind: Deployment
metadata: {name: app}
---notes: rollout
spec:
  template:
    spec:
      terminationGracePeriodSeconds: 30
      containers:
        - name: app
          readinessProbe: {httpGet: {port: 8080}}
`, 0, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const file = "workloads.yaml"
			var gaps []crosslang.InfraScopeGap
			signals, _ := crosslang.ObserveWorkspaceFileWithInfraCoverage("", file, []byte(tc.manifest), func(gap crosslang.InfraScopeGap) {
				gaps = append(gaps, gap)
			})
			network, cgroup := 0, 0
			for _, signal := range signals {
				switch signal.SignalID {
				case crosslang.SigNetLBHealthcheckOrDrainRisk:
					network++
					if !tc.drain || signal.Severity != "audit_required" || signal.Capability != "" ||
						!strings.Contains(signal.Detail, "lacks preStop drain hook") {
						t.Errorf("unexpected network signal: %+v", signal)
					}
				case crosslang.SigLinuxContainerCgroupOOM:
					cgroup++
				}
			}
			if (network == 1) != tc.drain || network > 1 || (cgroup == 1) != tc.cgroup || cgroup > 1 {
				t.Errorf("unexpected network/cgroup signal counts: %d/%d", network, cgroup)
			}
			if tc.gapLine == 0 {
				if len(gaps) != 0 {
					t.Errorf("unexpected gaps: %+v", gaps)
				}
				return
			}
			foundAnchor := false
			for _, gap := range gaps {
				if gap.Predicate != "k8s-readiness-declaration" || gap.State != archfacts.Partial || gap.File != file ||
					gap.LineStart != gap.LineEnd || gap.Reason == "" {
					t.Errorf("unexpected gap: %+v", gap)
				}
				foundAnchor = foundAnchor || gap.LineStart == tc.gapLine
			}
			if !foundAnchor {
				t.Errorf("want partial coverage at line %d, got %+v", tc.gapLine, gaps)
			}
		})
	}
}

func TestKubernetesReadinessPreservesLegacyDocumentBoundary(t *testing.T) {
	const src = `apiVersion: v1
kind: Pod
metadata:
  name: app
spec:
  containers: [{name: app}]
---edge: "limits: memory:"
`
	signals, _ := crosslang.ObserveWorkspaceFileWithInfraCoverage("", "pod.yaml", []byte(src), func(gap crosslang.InfraScopeGap) {
		t.Errorf("unexpected readiness coverage: %+v", gap)
	})
	cgroup, readiness := 0, 0
	for _, signal := range signals {
		if signal.SectionOrSymbol != "Pod:app" || signal.LineStart != 2 || signal.LineEnd != 2 {
			t.Errorf("unexpected signal anchor: %+v", signal)
		}
		switch signal.SignalID {
		case crosslang.SigLinuxContainerCgroupOOM:
			cgroup++
		case crosslang.SigNetLBHealthcheckOrDrainRisk:
			readiness++
		}
	}
	if cgroup != 1 || readiness != 1 {
		t.Errorf("want one cgroup signal and one readiness audit, got %d and %d", cgroup, readiness)
	}
}
