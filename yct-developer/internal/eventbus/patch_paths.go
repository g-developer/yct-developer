package eventbus

import (
	"regexp"
	"strconv"
	"strings"
)

var patchPathPrefixes = []string{
	"*** Update File: ",
	"*** Delete File: ",
	"*** Move to: ",
}

var unifiedHunkCountRe = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// ParseUnifiedHunkCounts parses `@@ -old[,oldCount] +new[,newCount] @@` line counts.
// Per unified diff conventions, omitted counts default to 1.
func ParseUnifiedHunkCounts(line string) (oldCount, newCount int, ok bool) {
	m := unifiedHunkCountRe.FindStringSubmatch(line)
	if len(m) == 0 {
		return 0, 0, false
	}
	return parseHunkCount(m[2]), parseHunkCount(m[4]), true
}

func parseHunkCount(raw string) int {
	if raw == "" {
		return 1
	}
	if n, err := strconv.Atoi(raw); err == nil {
		return n
	}
	return 1
}

func hunkDeltaMask(line string) (decOld, decNew, ok bool) {
	if strings.HasPrefix(line, `\ No newline at end of file`) {
		return false, false, true
	}
	if line == "" || line[0] == ' ' {
		return true, true, true
	}
	if line[0] == '-' {
		return true, false, true
	}
	if line[0] == '+' {
		return false, true, true
	}
	return false, false, false
}

// ConsumeHunkContentLine reports whether line is part of an active unified/Codex hunk body
// and updates remaining old/new counts when applicable.
func ConsumeHunkContentLine(line string, inHunk bool, oldRem, newRem *int) bool {
	if !inHunk || (*oldRem == 0 && *newRem == 0) {
		return false
	}
	decOld, decNew, ok := hunkDeltaMask(line)
	if !ok {
		return false
	}
	if decOld && *oldRem > 0 {
		*oldRem--
	}
	if decNew && *newRem > 0 {
		*newRem--
	}
	return true
}

type patchPathEntry struct {
	raw    string
	legacy string
}

type patchPathExtractor struct {
	out            []patchPathEntry
	seenLegacy     map[string]bool
	seenRaw        map[string]bool
	inCodexAdd     bool
	inCodexSection bool
	inUnifiedHunk  bool
	oldRem         int
	newRem         int
}

func (e *patchPathExtractor) add(raw string, unifiedDiff bool) {
	trimmed := strings.TrimSpace(raw)
	legacy := strings.TrimPrefix(strings.TrimPrefix(trimmed, "a/"), "b/")
	if unifiedDiff && (strings.HasPrefix(trimmed, "a/") || strings.HasPrefix(trimmed, "b/")) {
		trimmed = trimmed[2:]
	}
	if trimmed == "" || trimmed == "/dev/null" || legacy == "/dev/null" {
		return
	}
	if e.seenRaw == nil {
		e.seenRaw = make(map[string]bool)
		e.seenLegacy = make(map[string]bool)
	}
	if e.seenRaw[trimmed] && e.seenLegacy[legacy] {
		return
	}
	e.seenRaw[trimmed] = true
	e.seenLegacy[legacy] = true
	e.out = append(e.out, patchPathEntry{raw: trimmed, legacy: legacy})
}

func (e *patchPathExtractor) stepHunk(line string) bool {
	if !e.inUnifiedHunk {
		return false
	}
	if e.oldRem > 0 || e.newRem > 0 {
		if ConsumeHunkContentLine(line, true, &e.oldRem, &e.newRem) {
			return true
		}
		e.inUnifiedHunk = false
		return false
	}
	if isUncountedHunkBodyLine(line) {
		return true
	}
	e.inUnifiedHunk = false
	return false
}

func isUncountedHunkBodyLine(line string) bool {
	if line == "" || line[0] == ' ' {
		return true
	}
	isDelta := line[0] == '+' || line[0] == '-'
	return isDelta && !strings.HasPrefix(line, "--- ") && !strings.HasPrefix(line, "+++ ")
}

func (e *patchPathExtractor) consumeControlOrHeader(line string) bool {
	if line == "*** Begin Patch" || line == "*** End Patch" || line == "*** End of File" {
		e.inCodexAdd, e.inUnifiedHunk = false, false
		e.oldRem, e.newRem = 0, 0
		if line == "*** End Patch" {
			e.inCodexSection = false
		}
		return true
	}
	if target, ok := strings.CutPrefix(line, "*** Add File: "); ok {
		e.inCodexAdd, e.inCodexSection = true, true
		e.add(target, false)
		return true
	}
	if raw, ok := extractPatchLinePath(line); ok && !strings.HasPrefix(line, "diff --git ") {
		e.inCodexAdd, e.inCodexSection = false, true
		e.add(raw, false)
		return true
	}
	return false
}

func (e *patchPathExtractor) step(line string) {
	if e.stepHunk(line) || (e.inCodexAdd && strings.HasPrefix(line, "+")) {
		return
	}
	if e.consumeControlOrHeader(line) {
		return
	}
	if strings.HasPrefix(line, "diff --git ") {
		e.inCodexAdd, e.inCodexSection = false, false
		if fields := strings.Fields(line); len(fields) >= 4 {
			e.add(fields[3], true)
		}
		return
	}
	if strings.HasPrefix(line, "+++ ") && !e.inCodexSection {
		e.inCodexAdd = false
		e.add(strings.TrimPrefix(line, "+++ "), true)
		return
	}
	if strings.HasPrefix(line, "@@") {
		e.inCodexAdd, e.inUnifiedHunk = false, true
		e.oldRem, e.newRem, _ = ParseUnifiedHunkCounts(line)
	}
}

// ExtractApplyPatchFiles parses Codex `apply_patch` and unified diff target file paths deterministically,
// ignoring content lines inside `@@` hunks and `*** Add File:` bodies (such as `+++ ../notes`).
func ExtractApplyPatchFiles(patchText string) []string {
	var out []string
	VisitApplyPatchPaths(patchText, func(_, legacy string) {
		if legacy != "" && !containsPath(out, legacy) {
			out = append(out, legacy)
		}
	})
	return out
}

// VisitApplyPatchPaths walks both the raw tool path (preserving `a/`/`b/` for native Codex headers)
// and the legacy normalized envelope spelling while ignoring hunk content lines.
func VisitApplyPatchPaths(patchText string, visit func(raw, legacy string)) {
	if strings.TrimSpace(patchText) == "" {
		return
	}
	ext := &patchPathExtractor{}
	for _, line := range strings.Split(strings.ReplaceAll(patchText, "\r\n", "\n"), "\n") {
		ext.step(line)
	}
	for _, entry := range ext.out {
		visit(entry.raw, entry.legacy)
	}
}

func extractPatchLinePath(line string) (string, bool) {
	for _, prefix := range patchPathPrefixes {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix), true
		}
	}
	if strings.HasPrefix(line, "diff --git ") {
		if fields := strings.Fields(line); len(fields) >= 4 {
			return fields[3], true
		}
	}
	return "", false
}
