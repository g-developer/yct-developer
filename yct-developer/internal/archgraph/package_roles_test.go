package archgraph

import (
	"context"
	"slices"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestDIPRequiresStateChangeForMappedEnum(t *testing.T) {
	const ui = `package ui
import "example.test/roleproof/fileio"

type Format int
const (Short Format = iota; Long)

func Label(f Format) string {
	switch f {
	case Short: return "compact"
	case Long: return "expanded"
	default: return ""
	}
}

func Preview(s *fileio.Store) ([]byte, error) { return s.Read() }
`
	const sameEnum = `package ui
type View struct { Format Format }
func Expand(v *View, allowed bool) {
	switch v.Format {
	case Short:
		if allowed { v.Format = Long }
	}
}
`
	const core = `package core
import "example.test/roleproof/fileio"

type State int
const (Pending State = iota; Approved)
func CanChange(state State) bool {
	switch state {
	case Pending: return true
	case Approved: return false
	default: return false
	}
}

type Service struct { store *fileio.Store }
func NewService(store *fileio.Store) *Service { return &Service{store: store} }
`
	const coreTransition = `package core
type Review struct { State State }
func Approve(r *Review, qualified bool) {
	switch r.State {
	case Pending:
		if qualified { r.State = Approved }
	}
}
`
	for _, tc := range []struct {
		name, pkg, source, transition string
		write, domain                 bool
		scopes                        []string
	}{
		{
			name: "display_mapping", pkg: "ui", source: ui,
			scopes: []string{"go-concrete-direct_call", "go-concrete-signature_type"},
		},
		{
			name: "different_enum", pkg: "ui", source: ui, write: true,
			transition: `package ui
type Phase int
const (Waiting Phase = iota; Ready)
type Job struct { Phase Phase }
func Prepare(j *Job) {
	switch j.Phase {
	case Waiting: j.Phase = Ready
	}
}
`,
			scopes: []string{"go-concrete-direct_call", "go-concrete-signature_type"},
		},
		{
			name: "shadowed_enum", pkg: "ui", source: ui, write: true,
			transition: `package ui
func Expand() {
	type Format int
	const (Short Format = iota; Long)
	type View struct { Format Format }
	v := &View{Format: Short}
	switch v.Format {
	case Short: v.Format = Long
	}
}
`,
			scopes: []string{"go-concrete-direct_call", "go-concrete-signature_type"},
		},
		{
			name: "equal_enum_values", pkg: "ui", source: ui, write: true,
			transition: `package ui
const Alias Format = Short
type View struct { Format Format }
func Keep(v *View) {
	switch v.Format {
	case Short: v.Format = Alias
	}
}
`,
			scopes: []string{"go-concrete-direct_call", "go-concrete-signature_type"},
		},
		{
			name: "same_enum", pkg: "ui", source: ui, transition: sameEnum, write: true, domain: true,
			scopes: []string{"go-concrete-direct_call", "go-concrete-signature_type"},
		},
		{
			name: "core_mapping_only", pkg: "core", source: core,
			scopes: []string{"go-concrete-constructor_field", "go-concrete-field_type", "go-concrete-signature_type"},
		},
		{
			name: "core_same_enum", pkg: "core", source: core, transition: coreTransition, write: true, domain: true,
			scopes: []string{"go-concrete-constructor_field", "go-concrete-field_type", "go-concrete-signature_type"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const module = "example.test/roleproof"
			root := t.TempDir()
			files := map[string]string{
				"go.mod": "module " + module + "\n\ngo 1.26\n",
				"fileio/store.go": `package fileio
import "os"
type Store struct { path string }
func (s *Store) Read() ([]byte, error) { return os.ReadFile(s.path) }
`,
				tc.pkg + "/source.go": tc.source,
			}
			if tc.transition != "" {
				files[tc.pkg+"/transition.go"] = tc.transition
			}
			writeFiles(t, root, files)
			pack, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
			if err != nil {
				t.Fatal(err)
			}

			wantRole := "unknown"
			wantDIP := DependencyAssessment{"insufficient_evidence", "package_roles_unproven"}
			if tc.domain {
				wantRole = "domain"
				wantDIP = DependencyAssessment{"confirmed_violation", "core_uses_concrete_io_adapter"}
			}
			pkg := module + "/" + tc.pkg
			index := slices.IndexFunc(graph.PackageRoles, func(role archfacts.PackageRoleInference) bool {
				return role.Package == pkg
			})
			if index < 0 {
				t.Fatalf("missing role for %s", pkg)
			}
			role := graph.PackageRoles[index]
			if role.Role != wantRole {
				t.Errorf("role = %+v, want %s", role, wantRole)
			}
			if !slices.ContainsFunc(role.Evidence, func(signal archfacts.RoleSignal) bool {
				return signal.Kind == "enum_decision" && signal.At.File == tc.pkg+"/source.go"
			}) {
				t.Errorf("missing mapping evidence: %+v", role.Evidence)
			}
			wantWrites := 0
			if tc.write {
				wantWrites = 1
			}
			if got := len(pack.Topology.Matrix); got != wantWrites {
				t.Errorf("unexpected transition facts: %+v", pack.Topology.Matrix)
			}

			var scopes []string
			for _, edge := range graph.Edges {
				if edge.Kind != "DependsOn" || edge.Target != "Type:"+module+"/fileio.Store" {
					continue
				}
				scopes = append(scopes, edge.AnalysisScope)
				if edge.ResolutionState != "resolved" || edge.DIP == nil || *edge.DIP != wantDIP {
					t.Errorf("dependency = %+v, assessment = %+v, want resolved with %+v", edge, edge.DIP, wantDIP)
				}
				if len(edge.EvidenceAnchors) != 2 || edge.EvidenceAnchors[0].File != tc.pkg+"/source.go" ||
					edge.EvidenceAnchors[1].File != "fileio/store.go" {
					t.Errorf("missing use or declaration anchor: %+v", edge.EvidenceAnchors)
				}
			}
			slices.Sort(scopes)
			if !slices.Equal(scopes, tc.scopes) {
				t.Errorf("dependency scopes = %v, want %v", scopes, tc.scopes)
			}
		})
	}
}
