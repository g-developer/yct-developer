package in

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
)

type patchSection struct {
	op           contracts.MutationOp
	target       string
	moveTo       string
	addLines     []string
	hunks        [][]string
	hunkOldStart []int
}

var unifiedHunkHeaderRe = regexp.MustCompile(`^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@`)

type patchParseState struct {
	cur           *patchSection
	pendingMinus  string
	defaultTarget string
	sections      []*patchSection
	curHunk       []string
	curOldStart   int
	inCodex       bool
	hunkOldRem    int
	hunkNewRem    int
}

func (s *patchParseState) flushHunk() {
	if s.cur != nil && len(s.curHunk) > 0 {
		s.cur.hunks = append(s.cur.hunks, s.curHunk)
		s.cur.hunkOldStart = append(s.cur.hunkOldStart, s.curOldStart)
		s.curHunk = nil
		s.curOldStart = 0
	}
}

func (s *patchParseState) flushSection() {
	s.flushHunk()
	if s.cur != nil && (s.cur.target != "" || s.cur.op != "") {
		s.sections = append(s.sections, s.cur)
		s.cur = nil
	}
}

func (s *patchParseState) ensureSection(op contracts.MutationOp, target string) {
	s.flushSection()
	s.cur = &patchSection{op: op, target: strings.TrimSpace(target)}
}

func applyPatchPlusHeader(line string, st *patchParseState) {
	raw := strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
	if raw == "/dev/null" {
		t := st.pendingMinus
		if t == "" {
			t = st.defaultTarget
		}
		st.ensureSection(contracts.MutationDelete, t)
		st.pendingMinus = ""
		return
	}
	target := strings.TrimPrefix(raw, "b/")
	op := contracts.MutationUpdate
	if st.pendingMinus == "/dev/null" {
		op = contracts.MutationAdd
	}
	if st.cur == nil || (st.cur.target != "" && st.cur.target != target) {
		st.ensureSection(op, target)
	} else {
		st.cur.target = target
		if op == contracts.MutationAdd {
			st.cur.op = contracts.MutationAdd
		}
	}
	st.pendingMinus = ""
}

func applyPatchRenameFrom(line string, st *patchParseState) {
	raw := strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(line, "rename from ")), "a/")
	if st.cur == nil {
		st.ensureSection(contracts.MutationRename, raw)
		return
	}
	st.cur.target = raw
	st.cur.op = contracts.MutationRename
}

func applyCodexControlDirective(line string, st *patchParseState) bool {
	switch line {
	case "*** Begin Patch":
		return true
	case "*** End Patch":
		st.flushSection()
		return true
	case "*** End of File":
		st.flushHunk()
		return true
	}
	if strings.HasPrefix(line, "*** Delete File: ") {
		st.inCodex = true
		st.hunkOldRem, st.hunkNewRem = 0, 0
		st.ensureSection(contracts.MutationDelete, strings.TrimPrefix(line, "*** Delete File: "))
		st.pendingMinus = ""
		return true
	}
	return false
}

func applyCodexFileDirective(line string, st *patchParseState) bool {
	switch {
	case strings.HasPrefix(line, "*** Add File: "):
		st.inCodex = true
		st.hunkOldRem, st.hunkNewRem = 0, 0
		st.ensureSection(contracts.MutationAdd, strings.TrimPrefix(line, "*** Add File: "))
		st.pendingMinus = ""
		return true
	case strings.HasPrefix(line, "*** Update File: "):
		st.inCodex = true
		st.hunkOldRem, st.hunkNewRem = 0, 0
		st.ensureSection(contracts.MutationUpdate, strings.TrimPrefix(line, "*** Update File: "))
		st.pendingMinus = ""
		return true
	case strings.HasPrefix(line, "*** Move to: "):
		if st.cur != nil {
			st.cur.moveTo = strings.TrimSpace(strings.TrimPrefix(line, "*** Move to: "))
			if st.cur.moveTo != "" && st.cur.moveTo != st.cur.target {
				st.cur.op = contracts.MutationRename
			}
		}
		return true
	default:
		return applyCodexControlDirective(line, st)
	}
}

func applyGitPatchDirective(line string, st *patchParseState) bool {
	switch {
	case strings.HasPrefix(line, "diff --git "):
		st.inCodex = false
		st.hunkOldRem, st.hunkNewRem = 0, 0
		st.pendingMinus = ""
		if parts := strings.Fields(line); len(parts) >= 4 {
			st.ensureSection(contracts.MutationUpdate, strings.TrimPrefix(parts[3], "b/"))
		}
		return true
	case strings.HasPrefix(line, "rename from "):
		applyPatchRenameFrom(line, st)
		return true
	case strings.HasPrefix(line, "rename to "):
		raw := strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(line, "rename to ")), "b/")
		if st.cur != nil {
			st.cur.moveTo = raw
			st.cur.op = contracts.MutationRename
		}
		return true
	}
	return false
}

func startUnifiedPatchHunk(line string, st *patchParseState) {
	if st.cur == nil {
		st.ensureSection(contracts.MutationUpdate, st.defaultTarget)
	}
	st.flushHunk()
	st.curHunk = []string{}
	st.curOldStart = parseHunkOldStart(line)
	st.hunkOldRem, st.hunkNewRem, _ = eventbus.ParseUnifiedHunkCounts(line)
}

func applyUnifiedPatchDirective(line string, st *patchParseState) bool {
	if strings.HasPrefix(line, "@@") {
		startUnifiedPatchHunk(line, st)
		return true
	}
	if st.inCodex || st.hunkOldRem > 0 || st.hunkNewRem > 0 {
		return false
	}
	if strings.HasPrefix(line, "--- ") {
		st.pendingMinus = strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(line, "--- ")), "a/")
		return true
	}
	if strings.HasPrefix(line, "+++ ") {
		applyPatchPlusHeader(line, st)
		return true
	}
	return false
}

func applyBuiltinPatchDirective(line string, st *patchParseState) bool {
	if (st.hunkOldRem > 0 || st.hunkNewRem > 0) && eventbus.ConsumeHunkContentLine(line, true, &st.hunkOldRem, &st.hunkNewRem) {
		return false
	}
	if st.cur != nil && st.cur.op == contracts.MutationAdd && strings.HasPrefix(line, "+") {
		return false
	}
	return applyCodexFileDirective(line, st) ||
		applyGitPatchDirective(line, st) ||
		applyUnifiedPatchDirective(line, st)
}

func appendAddPatchBodyLine(line string, st *patchParseState) {
	if strings.HasPrefix(line, "+") {
		st.cur.addLines = append(st.cur.addLines, line[1:])
		return
	}
	if line != "" {
		st.cur.addLines = append(st.cur.addLines, line)
	}
}

func appendUpdatePatchBodyLine(line string, st *patchParseState) {
	if len(line) > 0 && (line[0] == '+' || line[0] == '-') && st.curHunk == nil {
		st.curHunk = []string{}
	}
	if len(st.cur.hunks) == 0 && st.curHunk == nil {
		return
	}
	if line == "" || line[0] == ' ' || line[0] == '+' || line[0] == '-' {
		st.curHunk = append(st.curHunk, line)
	}
}

func appendPatchBodyLine(line string, st *patchParseState) {
	if st.cur == nil {
		return
	}
	if st.cur.op == contracts.MutationAdd {
		appendAddPatchBodyLine(line, st)
		return
	}
	if st.cur.op == contracts.MutationUpdate || st.cur.op == contracts.MutationRename {
		appendUpdatePatchBodyLine(line, st)
	}
}

func extractHunkBeforeAfter(hk []string) (string, string) {
	var beforeLines, afterLines []string
	for _, hl := range hk {
		if len(hl) == 0 {
			beforeLines = append(beforeLines, "")
			afterLines = append(afterLines, "")
			continue
		}
		switch hl[0] {
		case ' ':
			beforeLines = append(beforeLines, hl[1:])
			afterLines = append(afterLines, hl[1:])
		case '-':
			beforeLines = append(beforeLines, hl[1:])
		case '+':
			afterLines = append(afterLines, hl[1:])
		}
	}
	return strings.Join(beforeLines, "\n"), strings.Join(afterLines, "\n")
}

func buildAddSectionBody(sec *patchSection, addBuf *strings.Builder) string {
	if len(sec.addLines) > 0 {
		return strings.Join(sec.addLines, "\n") + "\n"
	}
	if len(sec.hunks) == 0 {
		return ""
	}
	addBuf.Reset()
	for _, hk := range sec.hunks {
		for _, hl := range hk {
			if strings.HasPrefix(hl, "+") {
				addBuf.WriteString(hl[1:])
				addBuf.WriteByte('\n')
			}
		}
	}
	return strings.TrimSuffix(addBuf.String(), "\n")
}

func applyUpdateOrRenameSection(root, target string, sec *patchSection, read func(string) ([]byte, error), exact bool, memFiles map[string]string) (contracts.FileMutation, []contracts.FileMutation) {
	src, cached := memFiles[target]
	if !cached {
		disk, err := read(contracts.ResolveAbsPath(root, target))
		if err != nil {
			return contracts.FileMutation{}, []contracts.FileMutation{{
				Op: sec.op, TargetFile: target, MoveTo: sec.moveTo,
				Error: fmt.Sprintf("cannot read %s for patch reconstruction: %v", target, err),
			}}
		}
		src = string(disk)
	}
	if sec.op == contracts.MutationUpdate && len(sec.hunks) == 0 {
		return contracts.FileMutation{}, []contracts.FileMutation{{Op: sec.op, TargetFile: target, Error: "apply_patch for " + target + " contained no parsed hunks"}}
	}
	if sec.op == contracts.MutationRename && sec.moveTo == "" && len(sec.hunks) == 0 {
		return contracts.FileMutation{}, []contracts.FileMutation{{Op: sec.op, TargetFile: target, Error: "rename patch for " + target + " missing destination move_to"}}
	}
	var fail []contracts.FileMutation
	src, fail = applyPatchSectionHunks(sec, target, src, exact)
	if len(fail) > 0 {
		return contracts.FileMutation{}, fail
	}
	dest := target
	if sec.op == contracts.MutationRename && sec.moveTo != "" {
		delete(memFiles, target)
		dest = sec.moveTo
	}
	memFiles[dest] = src
	return contracts.FileMutation{Op: sec.op, TargetFile: target, MoveTo: sec.moveTo, Content: []byte(src), HasContent: true}, nil
}

func ApplyCodexOrUnifiedMultiPatchWithReader(root, defaultTarget, patchText string, read func(string) ([]byte, error), exact bool) ([]contracts.FileMutation, bool) {
	lines := strings.Split(strings.ReplaceAll(patchText, "\r\n", "\n"), "\n")
	st := &patchParseState{defaultTarget: defaultTarget}
	for _, line := range lines {
		if !applyBuiltinPatchDirective(line, st) {
			appendPatchBodyLine(line, st)
		}
	}
	st.flushSection()
	if len(st.sections) == 0 {
		return nil, false
	}
	memFiles := make(map[string]string, len(st.sections))
	out := make([]contracts.FileMutation, 0, len(st.sections))
	var addBuf strings.Builder
	for _, sec := range st.sections {
		target := sec.target
		if target == "" {
			target = defaultTarget
		}
		if target == "" {
			return []contracts.FileMutation{{Error: "apply_patch payload missing target file path"}}, true
		}
		switch sec.op {
		case contracts.MutationDelete:
			delete(memFiles, target)
			out = append(out, contracts.FileMutation{Op: contracts.MutationDelete, TargetFile: target})
		case contracts.MutationAdd:
			body := buildAddSectionBody(sec, &addBuf)
			memFiles[target] = body
			out = append(out, contracts.FileMutation{Op: contracts.MutationAdd, TargetFile: target, Content: []byte(body), HasContent: true})
		case contracts.MutationUpdate, contracts.MutationRename:
			mut, fail := applyUpdateOrRenameSection(root, target, sec, read, exact, memFiles)
			if len(fail) > 0 {
				return fail, true
			}
			out = append(out, mut)
		}
	}
	return out, true
}

func exactPatchOffset(src, block string) (int, bool) {
	if block == "" {
		return 0, false
	}
	offset := -1
	for i := 0; i < len(src); {
		end := i + len(block)
		if strings.HasPrefix(src[i:], block) && (end == len(src) || src[end] == '\n') {
			if offset >= 0 {
				return 0, false
			}
			offset = i
		}
		next := strings.IndexByte(src[i:], '\n')
		if next < 0 {
			break
		}
		i += next + 1
	}
	return offset, offset >= 0
}

func applySinglePatchHunk(sec *patchSection, target, src string, idx int, hk []string, exact bool) (string, []contracts.FileMutation) {
	oldBlock, newBlock := extractHunkBeforeAfter(hk)
	oldStart := 0
	if idx < len(sec.hunkOldStart) {
		oldStart = sec.hunkOldStart[idx]
	}
	if exact {
		start, found := exactPatchOffset(src, oldBlock)
		if !found || strings.Contains(src, "\r") {
			return "", []contracts.FileMutation{{TargetFile: target, Error: fmt.Sprintf("patch hunk #%d has no unique full-line match", idx+1)}}
		}
		end := start + len(oldBlock)
		if newBlock == "" && end < len(src) {
			end++
		}
		return src[:start] + newBlock + src[end:], nil
	}
	if oldBlock == "" {
		if src == "" {
			return newBlock, nil
		}
		return "", []contracts.FileMutation{{Op: sec.op, TargetFile: target, MoveTo: sec.moveTo, Error: fmt.Sprintf("patch hunk #%d did not match %s", idx+1, target)}}
	}
	if !strings.Contains(src, oldBlock) {
		return "", []contracts.FileMutation{{Op: sec.op, TargetFile: target, MoveTo: sec.moveTo, Error: fmt.Sprintf("patch hunk #%d did not match %s", idx+1, target)}}
	}
	return replaceNearestMatch(src, oldBlock, newBlock, oldStart), nil
}

func applyPatchSectionHunks(sec *patchSection, target, src string, exact bool) (string, []contracts.FileMutation) {
	for i, hk := range sec.hunks {
		var fail []contracts.FileMutation
		src, fail = applySinglePatchHunk(sec, target, src, i, hk, exact)
		if len(fail) > 0 {
			return "", fail
		}
	}
	return src, nil
}

func parseHunkOldStart(line string) int {
	m := unifiedHunkHeaderRe.FindStringSubmatch(line)
	if len(m) >= 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

func replaceNearestMatch(src, oldBlock, newBlock string, oldStart int) string {
	first := strings.Index(src, oldBlock)
	if first < 0 || oldStart <= 0 {
		return strings.Replace(src, oldBlock, newBlock, 1)
	}
	if !strings.Contains(src[first+len(oldBlock):], oldBlock) {
		return src[:first] + newBlock + src[first+len(oldBlock):]
	}
	bestOff := first
	bestDist := 1<<30 - 1
	searchFrom := 0
	for {
		idx := strings.Index(src[searchFrom:], oldBlock)
		if idx < 0 {
			break
		}
		absOff := searchFrom + idx
		dist := (strings.Count(src[:absOff], "\n") + 1) - oldStart
		if dist < 0 {
			dist = -dist
		}
		if dist < bestDist {
			bestDist = dist
			bestOff = absOff
		}
		step := absOff + len(oldBlock)
		if step <= searchFrom {
			step = absOff + 1
		}
		searchFrom = step
	}
	return src[:bestOff] + newBlock + src[bestOff+len(oldBlock):]
}

func applyCodexOrUnifiedMultiPatch(root, defaultTarget, patchText string) ([]contracts.FileMutation, bool) {
	return ApplyCodexOrUnifiedMultiPatchWithReader(root, defaultTarget, patchText, os.ReadFile, false)
}
