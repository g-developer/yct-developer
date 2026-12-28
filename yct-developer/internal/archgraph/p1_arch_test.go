package archgraph

import (
	"context"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestP1SamePkgMultiFileDispatchAndFieldConsumerISP(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod": "module example.test/p1arch\n\ngo 1.26.0\n",
		"model/kind.go": `package model
type Kind int
const (
	Alpha Kind = iota
	Beta
)
func HandleAlpha() {}
func HandleBeta() {}
`,
		"app/dispatch_a.go": `package app
import "example.test/p1arch/model"
type Req struct { Mode model.Kind }
func RouteA(r *Req) {
	switch r.Mode {
	case model.Alpha:
		println("a")
		model.HandleAlpha()
	case model.Beta:
		println("b")
		model.HandleBeta()
	}
}
`,
		"app/dispatch_b.go": `package app
import "example.test/p1arch/model"
func RouteB(r *Req) {
	switch r.Mode {
	case model.Alpha:
		println("a2")
		model.HandleAlpha()
	case model.Beta:
		println("b2")
		model.HandleBeta()
	}
}
`,
		"svc/store.go": `package svc
type BigStore interface {
	Get(id string) string
	Put(id, val string)
	Delete(id string)
	List() []string
}
type Service struct { store BigStore }
func NewService(s BigStore) *Service { return &Service{store: s} }
func (s *Service) Read(id string) string { return s.store.Get(id) }
`,
	})

	_, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
	if err != nil {
		t.Fatalf("GenerateWithSemanticGraph failed: %v", err)
	}
	var gotDispatch, gotISP bool
	for _, c := range graph.AuditCandidates {
		if c.Rule == "arch.pattern.scattered_behavioral_dispatch" {
			gotDispatch = true
		}
		if c.Rule == "arch.pattern.consumer_isp_low_utilization" {
			gotISP = true
		}
	}
	if !gotDispatch || !gotISP {
		t.Fatalf("expected same-pkg multi-file scattered_behavioral_dispatch=%v and struct-field consumer_isp_low_utilization=%v; got=%+v",
			gotDispatch, gotISP, graph.AuditCandidates)
	}
}
