// Package p3bindings exposes the validated Phase 3 runtime predicate bindings.
package p3bindings

import (
	_ "embed"
	"encoding/json"
	"sort"
	"sync"
)

// Binding is one branch-evidenced Phase 3 predicate binding.
type Binding struct {
	Predicate      string `json:"predicate_id"`
	Version        int    `json:"predicate_version"`
	Layer          string `json:"primary_layer"`
	Leaf           string `json:"leaf_signal_id"`
	Card           string `json:"card_id"`
	Maturity       string `json:"maturity"`
	SeverityPolicy string `json:"severity_policy"`
	StopPolicy     string `json:"stop_policy"`
	Signal         string `json:"legacy_signal_id"`
	Capability     string `json:"capability"`
}

//go:embed bindings.json
var bindingData []byte

type bindingCatalog struct {
	rows []Binding
	err  error
}

var loadCatalog = sync.OnceValue(func() bindingCatalog {
	var rows []Binding
	if err := json.Unmarshal(bindingData, &rows); err != nil {
		return bindingCatalog{err: err}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Signal != rows[j].Signal {
			return rows[i].Signal < rows[j].Signal
		}
		if rows[i].Capability != rows[j].Capability {
			return rows[i].Capability < rows[j].Capability
		}
		return rows[i].Predicate < rows[j].Predicate
	})
	return bindingCatalog{rows: rows}
})

// LoadError reports whether the embedded binding table could be decoded.
func LoadError() error { return loadCatalog().err }

// All returns a copy of every runtime binding in deterministic order.
func All() []Binding {
	cat := loadCatalog()
	return append([]Binding(nil), cat.rows...)
}

// Lookup returns every binding for a legacy signal and capability pair.
// Multiple predicates may intentionally share one pair, so callers must not
// replace this slice with a single map value.
func Lookup(signal, capability string) []Binding {
	cat := loadCatalog()
	if cat.err != nil || signal == "" || capability == "" {
		return nil
	}
	var out []Binding
	for _, row := range cat.rows {
		if row.Signal == signal && row.Capability == capability {
			out = append(out, row)
		}
	}
	return out
}

// ByPredicate returns the binding for an exact predicate ID, if present.
func ByPredicate(predicate string) (Binding, bool) {
	cat := loadCatalog()
	if cat.err != nil || predicate == "" {
		return Binding{}, false
	}
	for _, row := range cat.rows {
		if row.Predicate == predicate {
			return row, true
		}
	}
	return Binding{}, false
}
