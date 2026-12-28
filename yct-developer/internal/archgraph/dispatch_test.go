package archgraph

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestGoBehaviorDispatchRequiresReachableStableCalls(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod": "module example.test/behavior\n\ngo 1.26.0\n",
		"model/mode.go": `package model
type Mode int
const (A Mode = iota; B)
func First() bool { return true }
func Second() bool { return false }
`,
		"app/table.go": `package app
import "example.test/behavior/model"

func Static(key model.Mode) bool {
	routes := map[model.Mode]func() bool{model.A: model.First, model.B: model.Second}
	send := routes[key]
	if send == nil { return false }
	return send()
}

func Plugin(key model.Mode, routes map[model.Mode]func() bool) bool {
	return routes[key]()
}

func Escape(key model.Mode) bool {
	routes := map[model.Mode]func(any) bool{model.A: Consume, model.B: Consume}
	alias := routes
	return routes[key](alias)
}

func Consume(any) bool { return true }

func Dynamic(key model.Mode, route func() bool) bool {
	routes := map[model.Mode]func() bool{model.A: model.First, model.B: route}
	return routes[key]()
}

func RebindTable(key model.Mode) bool {
	routes := map[model.Mode]func() bool{model.A: model.First, model.B: model.Second}
	routes = map[model.Mode]func() bool{model.A: model.Second}
	return routes[key]()
}

func RebindEntry(key model.Mode) bool {
	routes := map[model.Mode]func() bool{model.A: model.First, model.B: model.Second}
	routes[model.A] = model.Second
	return routes[key]()
}

func RebindHandler(key model.Mode) bool {
	routes := map[model.Mode]func() bool{model.A: model.First, model.B: model.Second}
	send := routes[key]
	send = model.Second
	return send()
}

func RebindKey(key model.Mode) bool {
	key++
	switch key {
	case model.A: return model.First()
	case model.B: return model.Second()
	}
	return false
}

func Unreachable(key model.Mode, flag bool) bool {
	return flag && model.First()
	switch key {
	case model.A: return model.First()
	case model.B: return model.Second()
	}
	return false
}

func ShortCircuit(key model.Mode, flag bool) bool {
	switch key {
	case model.A: return false && model.First()
	case model.B: return flag || model.Second()
	}
	return false
}

func DistinctKeys(key, other model.Mode) bool {
	if key == model.A { return model.First() } else if other == model.B { return model.Second() }
	return false
}
`,
		"flow/route.go": `package flow
import "example.test/behavior/model"
func Forward(key model.Mode) bool {
	if model.A == key { return model.First() } else if key == model.B { return model.Second() }
	return false
}
`,
		"other/route.go": `package other
import "example.test/behavior/model"
func Reverse(key model.Mode) bool {
	switch key {
	case model.B: return model.First()
	case model.A: return model.Second()
	}
	return false
}
`,
		"broken/type.go": "package broken\nvar _ int = \"bad\"\n",
	})

	_, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "Function:example.test/behavior/"
	expected := map[string][]string{
		prefix + "app.Static":    {prefix + "model.First", prefix + "model.Second"},
		prefix + "app.Plugin":    {""},
		prefix + "app.Escape":    {""},
		prefix + "app.Dynamic":   {""},
		prefix + "flow.Forward":  {prefix + "model.First", prefix + "model.Second"},
		prefix + "other.Reverse": {prefix + "model.First", prefix + "model.Second"},
	}
	actual := make(map[string][]string)
	for _, edge := range graph.Edges {
		if edge.Kind != "Dispatches" {
			continue
		}
		actual[edge.Source] = append(actual[edge.Source], edge.Target)
		if edge.Target == "" && (edge.ResolutionState != "unknown" || edge.Reason == "" || len(edge.EvidenceAnchors) != 3 || edge.Dispatch.Case != nil) {
			t.Errorf("unknown table lost its evidence: %+v", edge)
		}
	}
	for source, targets := range actual {
		if !slices.Equal(targets, expected[source]) {
			t.Errorf("%s dispatch targets = %v, want %v", source, targets, expected[source])
		}
		delete(expected, source)
	}
	if len(expected) > 0 {
		t.Errorf("missing dispatches: %v", expected)
	}
	var groups []SemanticAuditCandidate
	for _, candidate := range graph.AuditCandidates {
		if candidate.Rule == "arch.pattern.scattered_behavioral_dispatch" {
			groups = append(groups, candidate)
		}
	}
	if len(groups) != 1 {
		t.Fatalf("got candidates %+v", graph.AuditCandidates)
	}
	group := groups[0]
	if group.Outcome != "probable_violation" || group.Rule != "arch.pattern.scattered_behavioral_dispatch" ||
		len(group.Sites) != 2 || group.Sites[0].Source != prefix+"app.Static" || group.Sites[1].Source != prefix+"flow.Forward" {
		t.Errorf("unexpected group: %+v", group)
	}
}

func TestGoBehaviorDispatchRetainsUnprovenRouteEvidence(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.test/behavior\n\ngo 1.26.0\n",
		"model/mode.go": `package model
type Mode int
const (Email Mode = iota; Text)
func SendEmail() error { return nil }
func SendText() error { return nil }
`,
		"actions/route.go": `package actions
type EmailDelivery struct{}
func (EmailDelivery) Deliver() bool { return true }
type TextDelivery struct{}
func (TextDelivery) Deliver() bool { return false }
type Route[T interface{ Deliver() bool }] struct{}
func (Route[T]) Run() bool { var delivery T; return delivery.Deliver() }
func Other() bool { return false }
`,
		"app/route.go": `package app
import ("example.test/behavior/actions"; "example.test/behavior/model")

func FailsBeforeSwitch(mode model.Mode) error {
	var absent *error
	fallback := *absent
	switch mode {
	case model.Email: return model.SendEmail()
	case model.Text: return model.SendText()
	}
	return fallback
}

func Changed(mode model.Mode) error {
	routes := map[model.Mode]func() error{model.Email: model.SendEmail, model.Text: model.SendText}
	alias := routes
	alias[model.Email] = model.SendText
	handler := routes[mode]
	if handler == nil { return nil }
	return handler()
}

func SendGeneric(mode model.Mode) bool {
	switch mode {
	case model.Email: return actions.Route[actions.EmailDelivery]{}.Run()
	case model.Text: return actions.Other()
	}
	return false
}
`,
		"other/route.go": `package other
import ("example.test/behavior/actions"; "example.test/behavior/model")
func SendGeneric(mode model.Mode) bool {
	switch mode {
	case model.Email: return actions.Route[actions.TextDelivery]{}.Run()
	case model.Text: return actions.Other()
	}
	return false
}
`,
	}
	writeFiles(t, root, files)
	_, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if graph.Version != "semantic-graph/4" {
		t.Errorf("unexpected dispatch version: %s", graph.Version)
	}
	for _, candidate := range graph.AuditCandidates {
		if candidate.Rule == "arch.pattern.scattered_behavioral_dispatch" || candidate.Rule == "arch.pattern.registry_label_drift" {
			t.Errorf("unexpected dispatch candidate: %+v", candidate)
		}
	}
	for _, coverage := range graph.TypeCoverage {
		if coverage.State != "complete" {
			t.Fatalf("fixture must fully type-check: %+v", coverage)
		}
	}
	const prefix = "Function:example.test/behavior/"
	type dispatchKey struct{ source, value string }
	type dispatchWant struct {
		target, reason string
		anchors        []string
	}
	expected := map[dispatchKey]dispatchWant{
		{"app.FailsBeforeSwitch", ""}: {"", "unproven_dispatch_prefix", []string{"switch mode", "fallback := *absent"}},
		{"app.Changed", ""}:           {"", "unproven_behavior_table_source", []string{"routes[mode]", "handler()", "alias[model.Email] ="}},
		{"app.SendGeneric", "0"}:      {"", "unproven_generic_receiver_instance", []string{"actions.Route[actions.EmailDelivery]{}.Run()", "func (Route[T]) Run"}},
		{"other.SendGeneric", "0"}:    {"", "unproven_generic_receiver_instance", []string{"actions.Route[actions.TextDelivery]{}.Run()", "func (Route[T]) Run"}},
		{"app.SendGeneric", "1"}:      {prefix + "actions.Other", "", []string{"actions.Other()"}},
		{"other.SendGeneric", "1"}:    {prefix + "actions.Other", "", []string{"actions.Other()"}},
	}
	atSource := func(at archfacts.Anchor, fragment string) bool {
		lines := strings.Split(files[at.File], "\n")
		return at.Line > 0 && at.Line <= len(lines) && at.Column > 0 &&
			at.Column <= len(lines[at.Line-1]) && strings.HasPrefix(lines[at.Line-1][at.Column-1:], fragment)
	}
	for _, edge := range graph.Edges {
		if edge.Kind != "Dispatches" {
			continue
		}
		key := dispatchKey{strings.TrimPrefix(edge.Source, prefix), edge.Dispatch.Value}
		want, ok := expected[key]
		if !ok {
			t.Errorf("unexpected dispatch: %+v", edge)
			continue
		}
		delete(expected, key)
		state := "resolved"
		if want.reason != "" {
			state = "unknown"
		}
		if edge.Target != want.target || edge.Reason != want.reason || edge.ResolutionState != state {
			t.Errorf("wrong dispatch for %+v: %+v", key, edge)
		}
		for _, fragment := range want.anchors {
			if !slices.ContainsFunc(edge.EvidenceAnchors, func(at archfacts.Anchor) bool { return atSource(at, fragment) }) {
				t.Errorf("dispatch %+v has no anchor at %q: %+v", key, fragment, edge.EvidenceAnchors)
			}
		}
	}
	if len(expected) != 0 {
		t.Errorf("missing dispatch evidence: %v", expected)
	}
}
