package golang_test

import (
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
)

func TestGoSubprocessCommandSignals(t *testing.T) {
	tests := []struct {
		name string
		src  string
		line int
	}{
		{"direct", `package subprocess
import "os/exec"

func construct() *exec.Cmd {
	return exec.Command("fixture-helper")
}
`, 5},
		{"aliased", `package subprocess
import child "os/exec"

func construct() *child.Cmd {
	return child.Command("fixture-helper")
}
`, 5},
		{"contextual", `package subprocess
import (
	"context"
	"os/exec"
)

func construct(ctx context.Context) *exec.Cmd {
	return exec.CommandContext(ctx, "fixture-helper")
}
`, 0},
		{"text", `package subprocess
import "strings"

func construct() string {
	return strings.TrimSpace("exec.Command(fixture-helper)")
}
`, 0},
		{"shadowed", `package subprocess
import "os/exec"

var _ *exec.Cmd
type localAPI struct{}
func (localAPI) Command(name string) string { return name }

func construct() string {
	exec := localAPI{}
	return exec.Command("fixture-helper")
}
`, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var matches []crosslang.HighLevelSignal
			for _, signal := range crosslang.AnalyzeGoFile("subprocess.go", []byte(tt.src)) {
				if signal.SignalID == crosslang.SigLinuxUnboundedPipeProcess {
					matches = append(matches, signal)
				}
			}
			if tt.line == 0 {
				if len(matches) != 0 {
					t.Fatalf("unexpected command signal: %+v", matches)
				}
				return
			}
			if len(matches) != 1 {
				t.Fatalf("want one command signal, got %+v", matches)
			}
			signal := matches[0]
			if signal.SectionOrSymbol != "construct" || signal.LineStart != tt.line || signal.LineEnd != tt.line ||
				signal.Domain != crosslang.DomainLinuxSystem || signal.Severity != "audit_required" {
				t.Fatalf("want a Linux audit on construct:%d, got %+v", tt.line, signal)
			}
		})
	}
}
