package infra_test

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"slices"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

func TestDockerfileDefaultFinalConfiguration(t *testing.T) {
	const ready = "USER 1001:0\nHEALTHCHECK CMD [\"/probe\"]\n"
	const readyBase = "FROM scratch AS base\n" + ready
	cases := []struct {
		name, src, subject string
		signals, gaps      []string
	}{
		{
			name: "copy only", src: readyBase + "\n# final begins below\nFROM scratch\nCOPY --from=base /probe /probe\n",
			signals: []string{"USER:6-6:audit_required", "HEALTHCHECK:6-6:advisory"},
		},
		{
			name: "transitive inheritance", src: readyBase + "FROM BASE AS middle\nFROM middle\n",
		},
		{
			name: "final overrides", src: readyBase + "FROM base AS final\nUSER app\nUSER 0:1234\nHEALTHCHECK NONE\n",
			signals: []string{"USER:6-6:audit_required", "HEALTHCHECK:7-7:advisory"},
		},
		{
			name:    "explicit sources inherited across stages",
			src:     "FROM scratch AS base\nUSER root:group\nHEALTHCHECK NONE\nFROM base AS middle\nFROM middle\n",
			signals: []string{"USER:2-2:audit_required", "HEALTHCHECK:3-3:advisory"},
		},
		{
			name: "last instruction replaces risk",
			src:  "FROM scratch\nUSER root\nHEALTHCHECK NONE\n" + ready,
		},
		{
			name: "unrelated stage cannot replace local configuration",
			src:  readyBase + "FROM scratch AS unrelated\nUSER root\nHEALTHCHECK NONE\nFROM base AS final\n",
		},
		{
			name: "dynamic base and user", subject: "Dockerfile:stage:final",
			src:  "ARG BASE=scratch\nFROM ${BASE} AS final\nARG APP_UID=1001\nUSER ${APP_UID}\n",
			gaps: []string{"dockerfile-base:2-2", "dockerfile-user:4-4", "dockerfile-healthcheck:2-2"},
		},
		{
			name: "external config inherited", subject: "Dockerfile:stage:line-4",
			src:  "FROM example.invalid/image:1 AS base\nUSER 1001\nFROM scratch AS other\nFROM base\n",
			gaps: []string{"dockerfile-healthcheck:1-1"},
		},
		{
			name: "dynamic base locally overridden", subject: "Dockerfile:stage:line-4",
			src:  "FROM ${BASE} AS base\n" + ready + "FROM base\n",
			gaps: []string{"dockerfile-base:1-1"},
		},
		{
			name: "unsupported USER and HEALTHCHECK do not fall back", subject: "Dockerfile:stage:line-4",
			src:  readyBase + "FROM base\nUSER root group\nHEALTHCHECK --unknown=1 CMD /probe\n",
			gaps: []string{"dockerfile-user:5-5", "dockerfile-healthcheck:6-6"},
		},
		{
			name: "ONBUILD only affects child", subject: "Dockerfile:stage:line-5",
			src:  readyBase + "ONBUILD USER 0\nFROM base\n",
			gaps: []string{"dockerfile-user:4-4"},
		},
		{
			name: "external reference policies and continuation",
			src: "FROM --platform=$BUILDPLATFORM \\\n# skip comment inside continuation\n\tregistry.invalid:5000/team/app AS untagged\n" +
				"FROM registry.invalid:5000/team/app:latest AS floating\n" +
				"FROM registry.invalid:5000/team/app:3 AS tagged\n" +
				"FROM registry.invalid:5000/team/app:latest@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef AS digest\n" +
				"from\tDIGEST\nUSER \\\n  0:1234\nHEALTHCHECK --interval=3s CMD \\\n  [\"/probe\"]\n",
			signals: []string{"FROM:1-3:audit_required", "FROM:4-4:audit_required", "USER:8-9:audit_required"},
		},
		{
			name: "RUN heredoc body cannot introduce a stage", subject: "Dockerfile:stage:default-final",
			src:     "FROM alpine:latest\nRUN <<'EOF'\nFROM fake:latest\nUSER root\nHEALTHCHECK NONE\nEOF\n",
			signals: []string{"FROM:1-1:audit_required"},
			gaps:    []string{"dockerfile-base:2-2", "dockerfile-user:2-2", "dockerfile-healthcheck:2-2"},
		},
		{
			name: "COPY heredoc body cannot introduce a stage", subject: "Dockerfile:stage:default-final",
			src:  readyBase + "COPY <<-EOF /probe\n\tFROM fake:latest\n\tEOF\n",
			gaps: []string{"dockerfile-base:4-4", "dockerfile-user:4-4", "dockerfile-healthcheck:4-4"},
		},
		{
			name:    "standard syntax keeps final stage evidence",
			src:     "# syntax=docker/dockerfile:1\nFROM scratch AS release\nCOPY payload.txt /payload.txt\n",
			signals: []string{"USER:2-2:audit_required", "HEALTHCHECK:2-2:advisory"},
		},
		{
			name: "custom frontend obscures Dockerfile semantics", subject: "Dockerfile:stage:default-final",
			src:  "# syntax=build.example.invalid/frontend:2\nFROM scratch AS release\nCOPY payload.txt /payload.txt\n",
			gaps: []string{"dockerfile-base:1-1", "dockerfile-user:1-1", "dockerfile-healthcheck:1-1"},
		},
		{
			name: "syntax tag with standard prefix is unsupported", subject: "Dockerfile:stage:default-final",
			src:  "# escape=\\\n# SYNTAX=docker/dockerfile:1-labs\nFROM alpine:latest\n",
			gaps: []string{"dockerfile-base:2-2", "dockerfile-user:2-2", "dockerfile-healthcheck:2-2"},
		},
		{
			name:    "syntax after an ordinary comment is not a directive",
			src:     "# release image\n# syntax=build.example.invalid/frontend:2\nFROM scratch AS release\n",
			signals: []string{"USER:3-3:audit_required", "HEALTHCHECK:3-3:advisory"},
		},
		{
			name: "custom escape hides instruction boundaries", subject: "Dockerfile:stage:default-final",
			src:  "# syntax=docker/dockerfile:1\n# escape=`\nFROM fake:latest\n",
			gaps: []string{"dockerfile-base:2-2", "dockerfile-user:2-2", "dockerfile-healthcheck:2-2"},
		},
		{
			name: "ordinary comments and quoted shell text are not heredocs",
			src:  readyBase + "# escape=`\nRUN echo '<<EOF'\n# FROM fake:latest\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gaps []string
			observed, state := crosslang.ObserveWorkspaceFileWithInfraCoverage("", "Dockerfile", []byte(tc.src), func(gap crosslang.InfraScopeGap) {
				if gap.File != "Dockerfile" || gap.Subject != tc.subject || gap.State != archfacts.Partial || gap.Reason == "" {
					t.Errorf("unexpected scope evidence: %+v", gap)
				}
				gaps = append(gaps, fmt.Sprintf("%s:%d-%d", gap.Predicate, gap.LineStart, gap.LineEnd))
			})
			var signals []string
			for _, sig := range observed {
				id := crosslang.SigLinuxContainerCgroupOOM
				if sig.SectionOrSymbol == "HEALTHCHECK" {
					id = crosslang.SigNetLBHealthcheckOrDrainRisk
				}
				if sig.SignalID != id || sig.File != "Dockerfile" || sig.Snippet == "" {
					t.Errorf("unexpected signal: %+v", sig)
				}
				signals = append(signals, fmt.Sprintf("%s:%d-%d:%s", sig.SectionOrSymbol, sig.LineStart, sig.LineEnd, sig.Severity))
			}
			if !slices.Equal(signals, tc.signals) || !slices.Equal(gaps, tc.gaps) || state != archfacts.UnsupportedDomain {
				t.Fatalf("signals %v, gaps %v, state %s; want %v, %v, unsupported_domain", signals, gaps, state, tc.signals, tc.gaps)
			}
		})
	}
}

func TestDockerfileFinalImageReferenceCapabilityFollowsSelectedExternalStage(t *testing.T) {
	for _, tc := range []struct {
		name, src          string
		wantImage, wantTag string
		wantCapability     bool
	}{
		{
			name:      "unpinned selected final stage",
			src:       "FROM alpine:latest AS builder\nFROM ubuntu AS final\n",
			wantImage: "ubuntu", wantCapability: true,
		},
		{
			name:      "builder stage is not final",
			src:       "FROM ubuntu AS builder\nFROM builder AS final\n",
			wantImage: "", wantCapability: false,
		},
		{
			name:      "explicit version tag",
			src:       "FROM ubuntu:24.04 AS final\n",
			wantImage: "", wantCapability: false,
		},
		{
			name:      "immutable digest",
			src:       "FROM ubuntu@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef AS final\n",
			wantImage: "", wantCapability: false,
		},
		{
			name:      "dynamic reference remains unresolved",
			src:       "ARG BASE\nFROM ${BASE} AS final\n",
			wantImage: "", wantCapability: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var matched []crosslang.HighLevelSignal
			for _, sig := range crosslang.AnalyzeInfraFile("Dockerfile", []byte(tc.src)) {
				if sig.SignalID == crosslang.SigLinuxContainerCgroupOOM {
					matched = append(matched, sig)
				}
			}
			var declared *crosslang.DockerImageReferenceDeclaration
			for _, sig := range matched {
				if sig.Capability == "docker-final-image-reference" {
					declared = sig.DockerImageReference
				}
			}
			if (declared != nil) != tc.wantCapability {
				t.Fatalf("signals=%+v, want capability=%v", matched, tc.wantCapability)
			}
			if tc.wantImage != "" {
				if declared == nil || declared.Image != tc.wantImage || declared.Tag != nil || !declared.IsFinalStage {
					t.Fatalf("declaration=%+v, want image=%q and no tag", declared, tc.wantImage)
				}
			}
		})
	}
}
