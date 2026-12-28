package crosslang

import (
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

func TestRecognizedAdaptersAreCompleteEvenWithoutSignals(t *testing.T) {
	cases := []struct {
		name, path, source string
	}{
		{"python", "scripts/empty.py", "value = 1\n"},
		{"javascript", "web/empty.js", "const value = 1;\n"},
		{"java", "src/Empty.java", "class Empty {}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, state := ObserveWorkspaceFile("", tc.path, []byte(tc.source))
			if state != archfacts.Complete {
				t.Fatalf("coverage = %q, want complete", state)
			}
		})
	}
}

func TestUnknownAdapterRemainsUnsupported(t *testing.T) {
	_, state := ObserveWorkspaceFile("", "notes.bin", []byte("opaque"))
	if state != archfacts.UnsupportedDomain {
		t.Fatalf("coverage = %q, want unsupported_domain", state)
	}
}
