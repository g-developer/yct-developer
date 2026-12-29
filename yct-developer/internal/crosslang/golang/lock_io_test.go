package golang_test

import (
	"context"
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"os"
	"path/filepath"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func TestLockIOCallKinds(t *testing.T) {
	// 同一份源码分别走单文件、包级和跨语言入口，防止三个入口口径漂移。
	const header = `package sample
import (
	"sync"
	web "net/http"
	"time"
)
type Once struct{}
func (*Once) Do(func()) {}
type S struct{ mu sync.Mutex; seed sync.Once; once Once; c *web.Client }
var _ = web.StatusOK
var _ = time.Now
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/sample\n\ngo 1.25.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := header
	cases := []struct {
		name, call string
		block      bool
	}{
		{"SyncOnce", "s.seed.Do(func(){})", false},
		{"LocalOnce", "var init sync.Once; init.Do(func(){})", false},
		{"PointerOnce", "init := &sync.Once{}; init.Do(func(){})", false},
		{"NewOnce", "init := new(sync.Once); init.Do(func(){})", false},
		{"VarOnce", "var init = new(sync.Once); init.Do(func(){})", false},
		{"CustomOnce", "s.once.Do(func(){})", true},
		{"Callback", "s.seed.Do(func(){ web.Get(\"/\") })", true},
		{"DefaultGet", "web.DefaultClient.Get(\"/\")", true},
		{"DefaultPost", "web.DefaultClient.Post(\"/\", \"\", nil)", true},
		{"ClientHead", "s.c.Head(\"/\")", true},
		{"ServeFile", "web.ServeFile(nil,nil,\"file\")", true},
		{"ServeContent", "web.ServeContent(nil,nil,\"file\",time.Time{},nil)", true},
		{"Status", "web.StatusText(200)", false},
	}
	for _, tc := range cases {
		src += fmt.Sprintf("func (s *S) %s() { s.mu.Lock(); defer s.mu.Unlock(); %s }\n", tc.name, tc.call)
		src += fmt.Sprintf("func (s *S) %sHelper() { %s }\n", tc.name, tc.call)
		src += fmt.Sprintf("func (s *S) %sCaller() { s.mu.Lock(); defer s.mu.Unlock(); s.%sHelper() }\n", tc.name, tc.name)
	}
	path := filepath.Join(dir, "sample.go")
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	rt := policy.DefaultPolicy().Runtime
	single, err := analyzer.AnalyzeGoFile(path, []byte(src), rt)
	if err != nil {
		t.Fatal(err)
	}
	pkg, errs, err := analyzer.AnalyzeGoPackageSemanticsDetailed(context.Background(), dir, rt)
	if err != nil || len(errs) > 0 {
		t.Fatalf("type check failed: %v %v", err, errs)
	}
	findings := func(fs []analyzer.Finding) map[string]int {
		out := map[string]int{}
		for _, f := range fs {
			if f.RuleID == policy.RuleIOInsideLock {
				out[f.Symbol]++
			}
		}
		return out
	}
	direct, indirect := findings(single.Findings), findings(pkg)
	signals := map[string]int{}
	for _, sig := range crosslang.AnalyzeGoFile("sample.go", []byte(src)) {
		if sig.SignalID == crosslang.SigConcIOUnderLock {
			signals[sig.SectionOrSymbol]++
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := 0
			if tc.block {
				want = 1
			}
			if a, b, c := direct[tc.name], indirect["S."+tc.name+"Caller"], signals["S."+tc.name]; a != want || b != want || c != want {
				t.Fatalf("expected %d, single=%d package=%d crosslang=%d", want, a, b, c)
			}
		})
	}
}
