package pack

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph/view"
)

type StateSite struct {
	Identity string `json:"identity"`
	Symbol   string `json:"symbol"`
}

// StateScope captures the typed observation of one editable Go file and the
// identity of every other input. Only call-paired events can compare two scopes.
type StateScope struct {
	OtherInputs string      `json:"other_inputs_sha256"`
	Sites       []StateSite `json:"sites"`
}

func (v *VerifiedPack) StateScope(file string, content []byte) (*StateScope, error) {
	if v.source == nil && len(v.pack.Limitations) > 0 {
		return nil, fmt.Errorf("incomplete Go topology cannot establish state routing")
	}
	rel, err := packSourceFile(v, file)
	if err != nil {
		return nil, err
	}
	if v.source != nil && !v.source.completePackage(v.source.facts.FilePackages[rel]) {
		return nil, fmt.Errorf("incomplete Go topology for %s", rel)
	}
	if v.pack.View.Files[rel] != view.Digest(content) {
		return nil, fmt.Errorf("edited Go bytes do not match verified topology")
	}
	return &StateScope{
		OtherInputs: stateScopeOtherInputsFor(v, rel),
		Sites:       collectStateSitesFor(v, rel),
	}, nil
}

func stateScopeOtherInputsFor(v *VerifiedPack, rel string) string {
	other := make(map[string]string, len(v.pack.View.Files))
	for name, hash := range v.pack.View.Files {
		if name != rel {
			other[name] = hash
		}
	}
	raw, err := json.Marshal([]any{v.pack.Version, v.pack.View.Root, v.pack.View.Module, v.pack.View.Build, v.pack.Classifier, rel, other})
	if err != nil {
		return ""
	}
	return view.Digest(raw)
}

func collectStateSitesFor(v *VerifiedPack, rel string) []StateSite {
	var sites []StateSite
	var idBuf bytes.Buffer
	idEnc := json.NewEncoder(&idBuf)
	idEnc.SetEscapeHTML(false)
	for _, link := range v.pack.Topology.StateWrites {
		symbol, ok := stateWriteSymbol(rel, link)
		if !ok || !stateWritePackagesCompleteFor(v, link) {
			continue
		}
		idBuf.Reset()
		err := idEnc.Encode([]string{
			link.Edge.From, link.Edge.To, link.Routing.ObjectType, link.Routing.Field, link.Routing.StateType,
			caseValue(link.Routing.From), caseValue(link.Routing.Event), caseValue(link.Write.From), caseValue(link.Write.Event), caseValue(link.Write.To),
		})
		if err != nil {
			continue
		}
		sites = append(sites, StateSite{view.Digest(bytes.TrimSuffix(idBuf.Bytes(), []byte("\n"))), symbol})
	}
	return sites
}

func stateWriteSymbol(rel string, link archfacts.StateWrite) (string, bool) {
	switch rel {
	case link.Edge.At.File:
		return link.Edge.From, true
	case link.Write.WriteAt.File:
		return link.Edge.To, true
	default:
		return "", false
	}
}

func stateWritePackagesCompleteFor(v *VerifiedPack, link archfacts.StateWrite) bool {
	if v.source == nil {
		return true
	}
	return v.source.completePackage(v.source.facts.FilePackages[link.Edge.At.File]) &&
		v.source.completePackage(v.source.facts.FilePackages[link.Write.WriteAt.File])
}

func caseValue(value *archfacts.EnumCase) string {
	if value == nil {
		return ""
	}
	return value.Value
}

func (v *VerifiedPack) Summary() string {
	if len(v.pack.Limitations) > 0 {
		return fmt.Sprintf("incomplete Go topology (%d scope limitations)", len(v.pack.Limitations))
	}
	return fmt.Sprintf("%d source-backed findings, %d review records", len(v.pack.Findings), len(v.pack.Reviews))
}
