package protocol

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	// GoForeignSQLTableRe matches schema-qualified SQL table references inside Go strings.
	GoForeignSQLTableRe = regexp.MustCompile(`(?i)\b(INSERT\s+INTO|UPDATE|DELETE\s+FROM|FROM|JOIN)\s+([a-z][a-z0-9_]*)\.([a-z][a-z0-9_]*)\b`)

	// TsImportFromRe matches ES module and CommonJS require import targets.
	TsImportFromRe = regexp.MustCompile(`(?:^\s*import\b[^'"]*from\s+|^\s*export\b[^'"]*from\s+|\brequire\s*\(\s*)['"]([^'"]+)['"]`)

	SQLSchemaNamespacePrefixes = []string{"pub_", "priv_", "app_", "svc_", "mod_", "ext_", "internal_", "core_", "sys_"}
	SQLSchemaNamespaceSuffixes = []string{"_pub", "_priv", "_db", "_schema"}
	SQLReadOnlyViewSuffixes    = []string{"_view", "_v", "_read_model", "_contract"}
)

// MaskNonCode keeps positions stable for line-based thin adapters.
func MaskNonCode(src string, pattern *regexp.Regexp) string {
	return pattern.ReplaceAllStringFunc(src, func(nonCode string) string {
		masked := []byte(nonCode)
		for i, b := range masked {
			if b != '\n' {
				masked[i] = ' '
			}
		}
		return string(masked)
	})
}

// HasAnySubstring reports whether text contains any token in tokens.
func HasAnySubstring(text string, tokens []string) bool {
	for _, tok := range tokens {
		if strings.Contains(text, tok) {
			return true
		}
	}
	return false
}

// AppendUniqueLock appends v to sl if not already present.
func AppendUniqueLock(sl []string, v string) []string {
	for _, x := range sl {
		if x == v {
			return sl
		}
	}
	return append(sl, v)
}

// RemoveStr returns sl without any element equal to target.
func RemoveStr(sl []string, target string) []string {
	out := sl[:0]
	for _, s := range sl {
		if s != target {
			out = append(out, s)
		}
	}
	return out
}

// FindClosingBraceLine finds the line index of the matching '}' starting from startIdx.
func FindClosingBraceLine(lines []string, startIdx int) int {
	return ClosingBraceFrom(lines, startIdx, 0)
}

func scanLineBraceDepth(line string, depth int, started bool) (int, bool, bool) {
	for _, ch := range line {
		if ch == '{' {
			depth++
			started = true
		} else if ch == '}' {
			depth--
			if started && depth == 0 {
				return depth, started, true
			}
		}
	}
	return depth, started, false
}

// ClosingBraceFrom finds the line index of the matching '}' starting from (startIdx, offset).
func ClosingBraceFrom(lines []string, startIdx, offset int) int {
	depth := 0
	started := false
	for j := startIdx; j < len(lines); j++ {
		var closed bool
		depth, started, closed = scanLineBraceDepth(lines[j][offset:], depth, started)
		offset = 0
		if closed {
			return j
		}
	}
	return len(lines) - 1
}

// PyCallWindow collects up to maxLines from offset until parentheses balance.
func PyCallWindow(lines []string, offset, maxLines int) string {
	if offset < 0 || offset >= len(lines) {
		return ""
	}
	parts := make([]string, 0, maxLines)
	balance := 0
	for k := 0; k < maxLines && offset+k < len(lines); k++ {
		line := lines[offset+k]
		parts = append(parts, line)
		delta := strings.Count(line, "(") - strings.Count(line, ")")
		balance += delta
		if balance <= 0 {
			break
		}
	}
	return strings.Join(parts, " ")
}

// IsGenericSharedSegment reports whether a path segment names a generic utility/shared layer.
func IsGenericSharedSegment(seg string) bool {
	switch strings.ToLower(strings.TrimSpace(seg)) {
	case "", ".", "common", "shared", "util", "utils", "helper", "helpers", "types", "errors",
		"config", "cfg", "platform", "infra", "infrastructure", "core", "kernel", "model", "models",
		"domain", "pkg", "cmd", "app", "test", "tests", "testdata", "fixtures", "application", "configuration":
		return true
	}
	return false
}

// SourceLineCount counts lines in text.
func SourceLineCount(text string) int {
	return strings.Count(strings.TrimSuffix(text, "\n"), "\n") + 1
}

// OversizedModuleGrade classifies oversized source files into severity tiers.
func OversizedModuleGrade(lines, functions int) (string, bool) {
	if lines > 1200 || functions > 35 {
		return "audit_required", true
	}
	if lines > 800 || functions > 25 {
		return "advisory", true
	}
	return "", false
}

// OversizedModule reports whether lines/functions exceed module size thresholds.
func OversizedModule(lines, functions int) bool {
	_, oversized := OversizedModuleGrade(lines, functions)
	return oversized
}

// ModuleSizeDetail formats the human-readable module size diagnostic detail.
func ModuleSizeDetail(lines, functions int) string {
	return fmt.Sprintf("File spans %d lines and %d top-level functions (advisory >800 lines or >25 functions; audit_required >1200 lines or >35 functions)", lines, functions)
}
