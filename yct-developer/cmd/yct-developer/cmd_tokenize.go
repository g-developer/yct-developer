package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

func cmdInternalTokenize(args []string) int {
	return runInternalTokenize(args, os.Stdin, os.Stdout, os.Stderr)
}

func runInternalTokenize(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("internal-tokenize", flag.ContinueOnError)
	fs.SetOutput(stderr)
	countMode := fs.Bool("count", false, "count tokens using canonical formula ceil(cjk_chars*1.0 + non_cjk_utf8_bytes/3.5)")
	filePath := fs.String("file", "", "read input text from file path")
	textArg := fs.String("text", "", "inline input text")
	prefix := fs.String("prefix", "", "optional host prefix prepended before counting or tokenizing")
	asJSON := fs.Bool("json", false, "emit structured JSON output")
	if code, ok := parseSubcommandFlags(fs, args); !ok {
		return code
	}

	hasTextFlag := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "text" {
			hasTextFlag = true
		}
	})

	input, code := readTokenizeInput(hasTextFlag, *textArg, *filePath, fs.Args(), stdin, stderr)
	if code != 0 {
		return code
	}

	fullText := *prefix + input
	if *countMode {
		return writeTokenCountOutput(fullText, *asJSON, stdout, stderr)
	}
	return writeTokenListOutput(fullText, *asJSON, stdout, stderr)
}

func readTokenizeInput(hasText bool, textArg, filePath string, positional []string, stdin io.Reader, stderr io.Writer) (string, int) {
	const maxInputBytes = 4 << 20
	if hasText {
		return textArg, 0
	}
	if strings.TrimSpace(filePath) != "" {
		raw, err := os.ReadFile(filePath)
		if err != nil {
			fmt.Fprintf(stderr, "internal-tokenize: read file %q: %v\n", filePath, err)
			return "", 2
		}
		if len(raw) > maxInputBytes {
			fmt.Fprintf(stderr, "internal-tokenize: input file exceeds 4 MiB limit\n")
			return "", 2
		}
		return string(raw), 0
	}
	if len(positional) > 0 {
		return strings.Join(positional, " "), 0
	}
	if stdin == nil {
		return "", 0
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, maxInputBytes+1))
	if err != nil {
		fmt.Fprintf(stderr, "internal-tokenize: read stdin: %v\n", err)
		return "", 2
	}
	if len(raw) > maxInputBytes {
		fmt.Fprintf(stderr, "internal-tokenize: stdin exceeds 4 MiB limit\n")
		return "", 2
	}
	return string(raw), 0
}

func writeTokenCountOutput(fullText string, asJSON bool, stdout, stderr io.Writer) int {
	tc := tokenize.CountTokens(fullText)
	if !asJSON {
		fmt.Fprintf(stdout, "%d\n", tc.Tokens)
		return 0
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(tc); err != nil {
		fmt.Fprintf(stderr, "internal-tokenize: encode json: %v\n", err)
		return 1
	}
	return 0
}

func writeTokenListOutput(fullText string, asJSON bool, stdout, stderr io.Writer) int {
	toks := tokenize.Tokenize(fullText)
	if toks == nil {
		toks = []string{}
	}
	payload := struct {
		Tokens           []string `json:"tokens"`
		Count            int      `json:"count"`
		TokenizerVersion string   `json:"tokenizer_version"`
	}{
		Tokens:           toks,
		Count:            len(toks),
		TokenizerVersion: tokenize.TokenizerVersion,
	}
	enc := json.NewEncoder(stdout)
	if asJSON {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(payload); err != nil {
		fmt.Fprintf(stderr, "internal-tokenize: encode tokens json: %v\n", err)
		return 1
	}
	return 0
}
