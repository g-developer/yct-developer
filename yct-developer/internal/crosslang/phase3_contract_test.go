package crosslang

import (
	"strings"
	"testing"
)

func TestPhase3GoPersistenceWriteStringRequiresFileHandle(t *testing.T) {
	bufferSource := []byte(`package sample

import "bytes"

func build() string {
	var buf bytes.Buffer
	buf.WriteString("x")
	return buf.String()
}
`)
	for _, signal := range AnalyzeFile("buffer.go", bufferSource) {
		if signal.SignalID == phase3PersistenceSignal {
			t.Fatalf("bytes.Buffer.WriteString must not look like durable-file persistence: %+v", signal)
		}
	}

	fileSource := []byte(`package sample

import "os"

func write() error {
	f, err := os.Create("out")
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString("x")
	return err
}
`)
	found := false
	for _, signal := range AnalyzeFile("file.go", fileSource) {
		if signal.SignalID == phase3PersistenceSignal && strings.Contains(signal.Detail, "native go AST bridge") {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("os.File.WriteString must retain the native persistence signal")
	}
	if res := ValidateAnchorResolutions("", nil, nil); res.Passed || len(res.Errors) == 0 {
		t.Fatal("empty workspace root accepted as verified")
	}
}
