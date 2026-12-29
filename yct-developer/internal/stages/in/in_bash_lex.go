package in

import (
	"strings"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
)

type shellQuoteTracker struct {
	inSingle bool
	inDouble bool
	escaped  bool
}

func (q *shellQuoteTracker) step(c byte) (consumed bool) {
	if q.escaped {
		q.escaped = false
		return true
	}
	if c == '\\' && !q.inSingle {
		q.escaped = true
		return true
	}
	if c == '\'' && !q.inDouble {
		q.inSingle = !q.inSingle
		return true
	}
	if c == '"' && !q.inSingle {
		q.inDouble = !q.inDouble
		return true
	}
	return false
}

func (q *shellQuoteTracker) unquoted() bool {
	return !q.inSingle && !q.inDouble
}

func scanParenSubstitution(cmd string, start int) (string, int, bool) {
	depth := 1
	var q shellQuoteTracker
	for j := start; j < len(cmd) && depth > 0; j++ {
		ch := cmd[j]
		if q.step(ch) || !q.unquoted() {
			continue
		}
		if ch == '(' {
			depth++
		} else if ch == ')' {
			depth--
			if depth == 0 {
				return cmd[start:j], j, j > start
			}
		}
	}
	return "", start, false
}

func scanBacktickSubstitution(cmd string, start int) (string, int, bool) {
	for j := start; j < len(cmd); j++ {
		if cmd[j] == '\\' && j+1 < len(cmd) {
			j++
			continue
		}
		if cmd[j] == '`' {
			return cmd[start:j], j, j > start
		}
	}
	return "", start, false
}

func extractSubstAt(cmd string, i int) (string, int, bool) {
	if cmd[i] == '$' && i+1 < len(cmd) && cmd[i+1] == '(' {
		return scanParenSubstitution(cmd, i+2)
	}
	if cmd[i] == '`' {
		return scanBacktickSubstitution(cmd, i+1)
	}
	return "", i, false
}

func extractCommandSubstitutions(cmd string) []string {
	var subs []string
	var q shellQuoteTracker
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if q.escaped {
			q.escaped = false
			continue
		}
		if c == '\\' && !q.inSingle {
			q.escaped = true
			continue
		}
		if c == '\'' {
			q.inSingle = !q.inSingle
			continue
		}
		if q.inSingle {
			continue
		}
		if sub, end, ok := extractSubstAt(cmd, i); ok {
			subs = append(subs, sub)
			i = end
		}
	}
	return subs
}

var interpreterWritePatterns = []string{
	".write(", ".write_text(", ".write_bytes(", "writefile", "appendfile",
	"fs.write", "fs.cp", "fs.rename", "fs.rm", "copyfilesync", "rmsync",
	"mkdirsync", "renamesync", "writefilesync", "unlinksync", "child_process",
	"execsync", "spawnsync", "shutil.", "os.system", "subprocess.",
	"os.replace", "os.rename", "os.remove", "os.unlink",
	"path.unlink", "path.rmdir", "pathlib.", "io.open", "unlink(",
}

var interpreterWriteOpenModes = []string{
	"'w'", `"w"`, "'a'", `"a"`, "'x'", "w+", "r+",
}

func containsInterpreterWritePattern(s string) bool {
	low := strings.ToLower(s)
	if contracts.ContainsAny(low, interpreterWritePatterns...) {
		return true
	}
	return strings.Contains(low, "open(") && contracts.ContainsAny(low, interpreterWriteOpenModes...)
}

func skipOptionalSpaces(cmd string, j int) int {
	for j < len(cmd) && (cmd[j] == ' ' || cmd[j] == '\t') {
		j++
	}
	return j
}

func skipFDOverride(cmd string, j int) (int, bool) {
	if j >= len(cmd) || cmd[j] != '&' {
		return j, false
	}
	k := j + 1
	for k < len(cmd) && cmd[k] >= '0' && cmd[k] <= '9' {
		k++
	}
	if k > j+1 {
		return k - 1, true
	}
	return j, false
}

func skipIgnorableRedirect(cmd string, gtIdx int) (int, bool) {
	j := gtIdx + 1
	if j < len(cmd) && cmd[j] == '>' {
		j++
	}
	j = skipOptionalSpaces(cmd, j)
	if end, ok := skipFDOverride(cmd, j); ok {
		return end, true
	}
	if strings.HasPrefix(cmd[j:], "/dev/null") {
		end := j + len("/dev/null")
		if end == len(cmd) || strings.ContainsRune(" \t;&|\n", rune(cmd[end])) {
			return end - 1, true
		}
	}
	return gtIdx, false
}

func hasUnquotedFileRedirection(cmd string) bool {
	var q shellQuoteTracker
	for i := 0; i < len(cmd); i++ {
		if q.step(cmd[i]) || !q.unquoted() {
			continue
		}
		if cmd[i] == '>' {
			nextIdx, skip := skipIgnorableRedirect(cmd, i)
			if !skip {
				return true
			}
			i = nextIdx
		}
	}
	return false
}

func isShellSeparator(c byte) bool {
	return c == ';' || c == '\n' || c == '|' || c == '&'
}

func splitShellSegments(cmd string) []string {
	var segs []string
	var cur strings.Builder
	var q shellQuoteTracker
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		prevEsc := q.escaped
		if q.step(c) {
			cur.WriteByte(c)
			continue
		}
		if !prevEsc && q.unquoted() && isShellSeparator(c) {
			if s := strings.TrimSpace(cur.String()); s != "" {
				segs = append(segs, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		segs = append(segs, s)
	}
	return segs
}

func stepTokenQuoteOrSep(c byte, q *shellQuoteTracker, cur *strings.Builder) (sep bool, hasTok bool) {
	if q.escaped {
		cur.WriteByte(c)
		q.escaped = false
		return false, true
	}
	if q.step(c) {
		return false, true
	}
	if q.unquoted() && (c == ' ' || c == '\t') {
		return true, false
	}
	cur.WriteByte(c)
	return false, true
}

func tokenizeShellArgs(seg string) []string {
	var args []string
	var cur strings.Builder
	var q shellQuoteTracker
	hasToken := false
	flush := func() {
		if hasToken || cur.Len() > 0 {
			args = append(args, cur.String())
			cur.Reset()
			hasToken = false
		}
	}
	for i := 0; i < len(seg); i++ {
		sep, tok := stepTokenQuoteOrSep(seg[i], &q, &cur)
		if sep {
			flush()
			continue
		}
		if tok {
			hasToken = true
		}
	}
	flush()
	return args
}

func isShellEnvAssign(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	name := tok[:eq]
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (i > 0 && c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func mutateTeeCommand(rest []string, _ int) bool {
	for _, tok := range rest {
		if !strings.HasPrefix(tok, "-") && tok != "/dev/null" {
			return true
		}
	}
	return len(rest) == 0
}

func mutateDDCommand(rest []string, _ int) bool {
	for _, tok := range rest {
		if strings.HasPrefix(tok, "of=") && tok != "of=/dev/null" {
			return true
		}
	}
	return false
}

func curlOutputsToFile(rest []string, i int, tok string) bool {
	if tok == "-O" || tok == "--remote-name" {
		return true
	}
	if strings.HasPrefix(tok, "--output=") && tok != "--output=/dev/null" && tok != "--output=-" {
		return true
	}
	return (tok == "-o" || tok == "--output") && i+1 < len(rest) && rest[i+1] != "/dev/null" && rest[i+1] != "-"
}

func mutateCurlCommand(rest []string, _ int) bool {
	for i, tok := range rest {
		if curlOutputsToFile(rest, i, tok) {
			return true
		}
	}
	return false
}

func wgetOutputsToStdoutOrNull(rest []string, i int, tok string) bool {
	if tok == "--spider" || tok == "-O-" || tok == "--output-document=-" {
		return true
	}
	return (tok == "-O" || tok == "--output-document") && i+1 < len(rest) && (rest[i+1] == "-" || rest[i+1] == "/dev/null")
}

func mutateWgetCommand(rest []string, _ int) bool {
	for i, tok := range rest {
		if wgetOutputsToStdoutOrNull(rest, i, tok) {
			return false
		}
	}
	return true
}
