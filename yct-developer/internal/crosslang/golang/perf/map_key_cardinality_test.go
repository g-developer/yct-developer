package perf_test

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"strings"
	"testing"
)

func TestHotLoopMapKeyCardinality(t *testing.T) {
	cases := []struct {
		name, body string
		want       bool
	}{
		{"direct", "m[x] = 1", true},
		{"field", "m[x.ID] = 1", true},
		{"alias", "key := x; m[key] = 1", true},
		{"field alias", "key := x.ID; m[key] = 1", true},
		{"overwrite reduced", "key := s.TrimPrefix(x, prefix); key = x; m[key] = 1", true},
		{"later reduction", "key := x; m[key] = 1; key = s.TrimSuffix(x, suffix)", true},
		{"branch shadow", "key := x; if ok { key := s.Fields(x); _ = key }; m[key] = 1", true},
		{"var cut tuple", "var key, _, _ = s.Cut(x, sep); m[key] = 1", false},
		{"reduced then branch shadow", "key := s.TrimPrefix(x, prefix); if ok { key := x; _ = key }; m[key] = 1", false},
		{"shadow strings package", "s := custom; m[s.TrimPrefix(x, prefix)] = 1", true},
		{"cut tuple", "year, _, _ := s.Cut(x, sep); m[year] = 1", false},
		{"split", "m[s.Split(x, sep)[0]] = 1", false},
		{"splitn alias", "parts := s.SplitN(x, sep, 2); key := parts[0]; m[key] = 1", false},
		{"fields", "m[s.Fields(x)[0]] = 1", false},
		{"trim prefix", "key := s.TrimPrefix(x, prefix); m[key] = 1", false},
		{"trim suffix", "m[s.TrimSuffix(x, suffix)] = 1", false},
		{"path dir", "m[p.Dir(x)] = 1", false},
		{"filepath dir", "dir := fp.Dir(x); alias := dir; m[alias] = 1", false},
		{"prefix slice", "key := x[:n]; m[key] = 1", false},
		{"var alias", "var key = x[:n]; m[key] = 1", false},
		{"overwrite direct", "key := x; key = x[:n]; m[key] = 1", false},
		{"branch mutation", "key := x; if ok { key = x[:n] }; m[key] = 1", true},
		{"branch restores raw", "key := x[:n]; if ok { key = x }; m[key] = 1", true},
		{"branch init assignment", "key := x[:n]; if key = x; ok {}; m[key] = 1", true},
		{"nested block write", "key := x[:n]; { key = x }; m[key] = 1", true},
		{"unrelated branch write", "key := x[:n]; other := x; if ok { other = x }; m[key] = 1", false},
		{"nested range assignment", "key := x[:n]; for _, key = range xs {}; m[key] = 1", true},
		{"compound reduced rhs", "key := x[:n]; key += s.TrimPrefix(x, prefix); m[key] = 1", true},
		{"direct conditional write", "if ok { m[x] = 1 }", false},
		{"read before branch", "key := x[:n]; m[key] = 1; if ok { key = x }", false},
		{"reduction after branch", "key := x; if ok { key = x }; key = x[:n]; m[key] = 1", false},
		{"mixed short declaration", "key := x[:n]; key, other := x, x[:n]; _ = other; m[key] = 1", true},
		{"parallel assignment reads old values", "key := x[:n]; other := x; key, other = other, key; m[other] = 1", false},
		{"raw plus reduced", "m[x + s.TrimPrefix(x, prefix)] = 1", true},
		{"reduced plus raw", "m[s.TrimPrefix(x, prefix) + x] = 1", true},
		{"call retains raw", "m[join(x, s.TrimPrefix(x, prefix))] = 1", true},
		{"unknown call of reduced", "m[unknown(x[:n])] = 1", true},
		{"index retains raw", "m[x[s.TrimPrefix(x, prefix)]] = 1", true},
		{"compound raw binding", "key := x; key += s.TrimPrefix(x, prefix); m[key] = 1", true},
		{"compound reduced binding", "key := x[:n]; key += x; m[key] = 1", true},
		{"package time name", "m[s.Format(x)] = 1", true},
		{"value only reduced", "m[x] = s.Fields(x)", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := []byte(fmt.Sprintf("package p\nimport (s \"strings\"; p \"path\"; fp \"path/filepath\")\nfunc collect(xs []string) {\n m := make(map[string]int)\n for _, x := range xs {\n %s\n }\n}", tc.body))
			var maps []crosslang.HighLevelSignal
			for _, sig := range crosslang.AnalyzeGoFile("internal/alpha/collect.go", src) {
				if sig.SignalID == crosslang.SigAlgoRepeatedAllocInHotLoop && strings.Contains(sig.Detail, "map \"m\"") {
					maps = append(maps, sig)
				}
			}
			if tc.want {
				if len(maps) != 1 || maps[0].LineStart != 6 || !strings.Contains(maps[0].SuggestedAction, "len(xs)") {
					t.Fatalf("missing map capacity site: %+v", maps)
				}
			} else if len(maps) != 0 {
				t.Fatalf("reduced key capacity: %+v", maps)
			}
		})
	}
}

func TestHotLoopMapKeyTimeReceiver(t *testing.T) {
	cases := []struct {
		name, importPath, params, setup, rangeClause, body string
		want                                               bool
	}{
		{"year", "time", "xs []tm.Time", "", "_, x := range xs", "m[x.Year()] = 1", false},
		{"month", "time", "xs []tm.Time", "", "_, x := range xs", "m[x.Month()] = 1", false},
		{"weekday", "time", "xs []tm.Time", "", "_, x := range xs", "m[x.Weekday()] = 1", false},
		{"hour", "time", "xs []tm.Time", "", "_, x := range xs", "m[x.Hour()] = 1", false},
		{"truncate", "time", "xs []tm.Time", "", "_, x := range xs", "m[x.Truncate(tm.Hour)] = 1", false},
		{"format", "time", "xs []tm.Time", "", "_, x := range xs", "m[x.Format(tm.RFC3339)] = 1", false},
		{"nested increment", "time", "xs []tm.Time, ok bool", "", "_, x := range xs", "key := x.Hour(); if ok { key++ }; m[key] = 1", true},
		{"parameter", "time", "xs []int, x tm.Time", "", "range xs", "m[x.Year()] = 1", false},
		{"default import", "time", "xs []time.Time", "", "_, x := range xs", "m[x.Year()] = 1", false},
		{"time key alias", "time", "xs []tm.Time", "", "_, x := range xs", "key := x.Year(); m[key] = 1", false},
		{"body local", "time", "xs []int", "", "range xs", "var x tm.Time; m[x.Year()] = 1", false},
		{"pointer parameter", "time", "xs []int, x *tm.Time", "", "range xs", "m[x.Format(tm.RFC3339)] = 1", false},
		{"local", "time", "xs []int", "var x tm.Time", "range xs", "m[x.Month()] = 1", false},
		{"pointer local", "time", "xs []int", "var x *tm.Time", "range xs", "m[x.Hour()] = 1", false},
		{"local slice", "time", "", "var xs []tm.Time", "_, x := range xs", "m[x.Year()] = 1", false},
		{"pointer slice", "time", "xs []*tm.Time", "", "_, x := range xs", "m[x.Hour()] = 1", false},
		{"map key", "time", "xs map[tm.Time]Item", "", "x := range xs", "m[x.Year()] = 1", false},
		{"map value", "time", "xs map[string]tm.Time", "", "_, x := range xs", "m[x.Year()] = 1", false},
		{"map custom value", "time", "xs map[tm.Time]Item", "", "_, x := range xs", "m[x.Format(\"\")] = 1", true},
		{"map custom key", "time", "xs map[Item]tm.Time", "", "x := range xs", "m[x.Format(\"\")] = 1", true},
		{"custom format retains ID", "time", "xs []Item", "", "_, x := range xs", "m[x.Format(\"\")] = 1", true},
		{"unknown interface", "time", "xs []interface{ Format(string) string }", "", "_, x := range xs", "m[x.Format(\"\")] = 1", true},
		{"shadow receiver", "time", "xs []Item, x tm.Time", "", "_, x := range xs", "m[x.Format(\"\")] = 1", true},
		{"shadow range source", "time", "xs []tm.Time", "xs := []Item{}", "_, x := range xs", "m[x.Format(\"\")] = 1", true},
		{"unproven field", "time", "xs []struct{ Stamp tm.Time }", "", "_, x := range xs", "m[x.Stamp.Year()] = 1", true},
		{"external time package", "example.org/time", "xs []tm.Time", "", "_, x := range xs", "m[x.Year()] = 1", true},
		{"range assignment", "time", "xs []Item", "var x Item", "_, x = range xs", "m[x.Format(\"\")] = 1", true},
		{"local type alias", "time", "xs []int", "type Stamp = tm.Time; var x Stamp", "range xs", "m[x.Year()] = 1", true},
		{"shadow import", "time", "xs []int", "tm := Item{}", "range xs", "m[tm.Format(\"\")] = 1", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setup := tc.setup
			if tc.name == "shadow range source" {
				setup = "{ " + setup
			}
			end := ""
			if tc.name == "shadow range source" {
				end = "}"
			}
			pkg := "tm"
			if tc.name == "default import" {
				pkg = "time"
			}
			importAlias := pkg
			if pkg == "time" {
				importAlias = ""
			}
			src := []byte(fmt.Sprintf("package p\nimport %s %q\ntype Item struct{ ID string }; func (x Item) Format(string) string { return x.ID }; var _ %s.Time\nfunc collect(%s) {\n m := make(map[any]int)\n %s\n for %s {\n %s\n }\n%s}\n", importAlias, tc.importPath, pkg, tc.params, setup, tc.rangeClause, tc.body, end))
			var maps []crosslang.HighLevelSignal
			for _, sig := range crosslang.AnalyzeGoFile("internal/alpha/collect.go", src) {
				if sig.SignalID == crosslang.SigAlgoRepeatedAllocInHotLoop && strings.Contains(sig.Detail, "map \"m\"") {
					maps = append(maps, sig)
				}
			}
			if tc.want {
				if len(maps) != 1 || maps[0].LineStart != 8 || !strings.Contains(maps[0].SuggestedAction, "len(xs)") {
					t.Fatalf("missing map capacity site: %+v", maps)
				}
			} else if len(maps) != 0 {
				t.Fatalf("reduced time key capacity: %+v", maps)
			}
		})
	}
}

func TestReducedMapKeyPreservesSliceCapacity(t *testing.T) {
	src := []byte("package p\nimport \"strings\"\nfunc collect(xs []string) {\n m := make(map[string]int)\n var out []string\n for _, x := range xs {\n  key, _, _ := strings.Cut(x, \":\")\n  m[key] = 1\n  out = append(out, x)\n }\n}")
	var allocs []crosslang.HighLevelSignal
	for _, sig := range crosslang.AnalyzeGoFile("internal/alpha/collect.go", src) {
		if sig.SignalID == crosslang.SigAlgoRepeatedAllocInHotLoop {
			allocs = append(allocs, sig)
		}
	}
	if len(allocs) != 1 || allocs[0].LineStart != 9 || !strings.Contains(allocs[0].Detail, "slice") {
		t.Fatalf("slice regression: %+v", allocs)
	}
}
