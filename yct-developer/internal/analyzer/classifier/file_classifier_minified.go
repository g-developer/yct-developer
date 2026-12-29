package classifier

import (
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"
)

var (
	minifiedSuffixes = []string{
		".min.js", ".min.mjs", ".min.cjs", ".min.css",
		".bundle.js", ".bundle.mjs", ".bundle.cjs",
		".chunk.js", ".chunk.mjs", ".chunk.cjs",
	}
	minifiedScriptExts = map[string]bool{
		".js": true, ".mjs": true, ".cjs": true, ".css": true,
		".ts": true, ".tsx": true, ".jsx": true,
	}
	minifiedPunctChars = map[byte]bool{
		';': true, '{': true, '}': true, '(': true, ')': true, '[': true, ']': true,
		'.': true, ',': true, ':': true, '?': true, '=': true, '!': true, '&': true,
		'|': true, '+': true, '-': true, '*': true, '/': true, '<': true, '>': true,
	}
	venvDirNames = map[string]bool{
		".venv": true, ".virtualenv": true, ".tox": true, ".nox": true, ".conda": true, ".direnv": true,
	}
	pythonCacheDirNames = map[string]bool{
		"__pycache__": true, ".pytest_cache": true, ".mypy_cache": true,
		".ruff_cache": true, ".hypothesis": true, ".eggs": true, ".uv": true,
	}
)

func isMinifiedOrBundle(rel string, src []byte) (bool, string) {
	base := path.Base(strings.ToLower(rel))
	for _, suf := range minifiedSuffixes {
		if strings.HasSuffix(base, suf) {
			return true, "minified_or_bundle_suffix:" + suf
		}
	}
	if !minifiedScriptExts[strings.ToLower(path.Ext(base))] || len(src) == 0 {
		return false, ""
	}
	if looksLikeMinifiedBundle(string(src)) {
		return true, "minified_lexical_signature"
	}
	return false, ""
}

type minifiedLexMode uint8

const (
	lexCode minifiedLexMode = iota
	lexBlockComment
	lexSingleQuote
	lexDoubleQuote
	lexTemplate
)

type minifiedScanStats struct {
	nonEmptyLines   int
	totalRawRunes   int
	totalCodeRunes  int
	maxRawRunes     int
	maxCodeRunes    int
	totalPunct      int
	totalNonWSCode  int
	regularComments int
	longLines       int
	dataDominated   int
	mode            minifiedLexMode
}

type minifiedLineLex struct {
	mode      minifiedLexMode
	escaped   bool
	codeRunes int
	strRunes  int
	punct     int
	nonWSCode int
}

// looksLikeMinifiedBundle applies strict lexical criteria (RFC §4.1.1):
//   - no regular comments (excluding license banner /*! and //# sourceMappingURL)
//   - single line > 500 chars AND non-empty mean line length > 160 chars
//   - high code punctuation density outside string literals
//   - explicitly excludes first-party source whose long lines are dominated by string literals / inline SVG / base64
func looksLikeMinifiedBundle(text string) bool {
	var st minifiedScanStats
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		scanMinifiedLine(line, &st)
	}
	return st.matches()
}

func (st *minifiedScanStats) matches() bool {
	if st.nonEmptyLines == 0 || st.regularComments > 0 || st.maxRawRunes <= 500 || st.maxCodeRunes <= 500 {
		return false
	}
	avgRaw := float64(st.totalRawRunes) / float64(st.nonEmptyLines)
	avgCode := float64(st.totalCodeRunes) / float64(st.nonEmptyLines)
	if avgRaw <= 160 || avgCode <= 160 || (st.longLines > 0 && st.dataDominated*2 >= st.longLines) || st.totalNonWSCode < 300 {
		return false
	}
	return float64(st.totalPunct)/float64(st.totalNonWSCode) >= 0.14
}

func scanMinifiedLine(line string, st *minifiedScanStats) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || sourceMapComment.MatchString(trimmed) {
		return
	}
	if isLicenseBannerAtCodeMode(trimmed, st) {
		return
	}
	rawLen := utf8.RuneCountInString(line)
	st.nonEmptyLines++
	st.totalRawRunes += rawLen
	st.maxRawRunes = max(st.maxRawRunes, rawLen)

	var lex minifiedLineLex
	lexMinifiedLine(line, st, &lex)

	st.totalCodeRunes += lex.codeRunes
	st.totalPunct += lex.punct
	st.totalNonWSCode += lex.nonWSCode
	st.maxCodeRunes = max(st.maxCodeRunes, lex.codeRunes)
	if rawLen > 500 {
		st.longLines++
		if lineHasDataHint(line) || float64(lex.strRunes) >= 0.45*float64(rawLen) {
			st.dataDominated++
		}
	}
}

func isLicenseBannerAtCodeMode(trimmed string, st *minifiedScanStats) bool {
	return st.mode != lexBlockComment && st.mode != lexTemplate &&
		strings.HasPrefix(trimmed, "/*!") && strings.HasSuffix(trimmed, "*/")
}

func lineHasDataHint(line string) bool {
	low := strings.ToLower(line)
	return strings.Contains(low, "<svg") || strings.Contains(low, "data:image/") ||
		strings.Contains(low, ";base64,") || strings.Contains(low, `xmlns="http://www.w3.org/2000/svg"`)
}

type minifiedModeStepper func(line string, i int, st *minifiedScanStats, lex *minifiedLineLex) (int, bool)

var minifiedModeSteppers = sync.OnceValue(func() map[minifiedLexMode]minifiedModeStepper {
	return map[minifiedLexMode]minifiedModeStepper{
		lexBlockComment: func(line string, i int, st *minifiedScanStats, _ *minifiedLineLex) (int, bool) {
			return stepBlockCommentChar(line, i, st), false
		},
		lexTemplate: func(line string, i int, st *minifiedScanStats, lex *minifiedLineLex) (int, bool) {
			stepStringLiteralChar(line[i], st, lex)
			return 1, false
		},
		lexCode: func(line string, i int, st *minifiedScanStats, lex *minifiedLineLex) (int, bool) {
			if lex.mode != lexCode {
				stepStringLiteralChar(line[i], st, lex)
				return 1, false
			}
			return stepMinifiedCodeChar(line, i, st, lex)
		},
	}
})

func lexMinifiedLine(line string, st *minifiedScanStats, lex *minifiedLineLex) {
	steppers := minifiedModeSteppers()
	for i := 0; i < len(line); {
		stepper := steppers[st.mode]
		if stepper == nil {
			stepper = steppers[lexCode]
		}
		advance, stop := stepper(line, i, st, lex)
		if stop {
			return
		}
		i += advance
	}
}

func stepBlockCommentChar(line string, i int, st *minifiedScanStats) int {
	if i+1 < len(line) && line[i] == '*' && line[i+1] == '/' {
		st.mode = lexCode
		return 2
	}
	return 1
}

func stepStringLiteralChar(c byte, st *minifiedScanStats, lex *minifiedLineLex) {
	if lex.escaped {
		lex.escaped = false
		lex.strRunes++
		return
	}
	if c == '\\' {
		lex.escaped = true
		lex.strRunes++
		return
	}
	if lex.mode == lexCode && c == '`' {
		st.mode = lexCode
		lex.codeRunes++
		return
	}
	if (lex.mode == lexSingleQuote && c == '\'') || (lex.mode == lexDoubleQuote && c == '"') {
		lex.mode = lexCode
		lex.codeRunes++
		return
	}
	lex.strRunes++
}

func stepMinifiedCodeChar(line string, i int, st *minifiedScanStats, lex *minifiedLineLex) (int, bool) {
	c := line[i]
	if c == '/' && i+1 < len(line) {
		if advance, stop, handled := stepMinifiedCommentStart(line, i, st); handled {
			return advance, stop
		}
	}
	if openQuoteToken(c, st, lex) {
		lex.codeRunes++
		return 1, false
	}
	_, sz := utf8.DecodeRuneInString(line[i:])
	lex.codeRunes++
	if c != ' ' && c != '\t' {
		lex.nonWSCode++
		if minifiedPunctChars[c] {
			lex.punct++
		}
	}
	return sz, false
}

func stepMinifiedCommentStart(line string, i int, st *minifiedScanStats) (int, bool, bool) {
	next := line[i+1]
	if next == '/' {
		if !sourceMapComment.MatchString(strings.TrimSpace(line[i:])) {
			st.regularComments++
		}
		return 0, true, true
	}
	if next == '*' {
		isBanner := i == 0 && i+2 < len(line) && line[i+2] == '!'
		if !isBanner {
			st.regularComments++
		}
		st.mode = lexBlockComment
		return 2, false, true
	}
	return 0, false, false
}

func openQuoteToken(c byte, st *minifiedScanStats, lex *minifiedLineLex) bool {
	switch c {
	case '\'':
		lex.mode = lexSingleQuote
		return true
	case '"':
		lex.mode = lexDoubleQuote
		return true
	case '`':
		st.mode = lexTemplate
		return true
	}
	return false
}

func isCommentLine(trimmed string) bool {
	return strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") ||
		strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "--")
}

// isVirtualEnvOrCacheDir reports whether rel (a repo-relative directory path) is a Python/tool
// virtual environment, site-packages, or cache directory that holds third-party dependencies.
func isVirtualEnvOrCacheDir(c *RepoFileClassifier, rel string) bool {
	if rel == "" {
		return false
	}
	rawSegs := strings.Split(strings.Trim(rel, "/"), "/")
	for i, rawSeg := range rawSegs {
		if isVirtualEnvDirSegment(c, strings.ToLower(rawSeg), rawSegs, i) {
			return true
		}
	}
	// Arbitrary-named virtual environment directory containing pyvenv.cfg marker at this directory level.
	return hasVirtualEnvMarker(c, rel)
}

func isVirtualEnvDirSegment(c *RepoFileClassifier, seg string, rawSegs []string, idx int) bool {
	if isFixedVenvDirSegment(seg) {
		return true
	}
	if seg != "venv" && seg != "virtualenv" && seg != "env" {
		return false
	}
	prefix := strings.Join(rawSegs[:idx+1], "/")
	if hasVirtualEnvMarker(c, prefix) {
		return true
	}
	return idx == 0 && (seg == "venv" || seg == "virtualenv") && c.absRoot == ""
}

func isFixedVenvDirSegment(seg string) bool {
	return venvDirNames[seg] || pythonCacheDirNames[seg] ||
		seg == "site-packages" || seg == "dist-packages" || strings.HasSuffix(seg, ".egg-info")
}

func hasVirtualEnvMarker(c *RepoFileClassifier, relDir string) bool {
	if c == nil || c.absRoot == "" || relDir == "" {
		return false
	}
	if c.subVendor != nil {
		key := "venv:" + relDir
		c.subVendor.mu.Lock()
		defer c.subVendor.mu.Unlock()
		if cached, ok := c.subVendor.entries[key]; ok {
			return cached
		}
		found := checkVirtualEnvMarkerDir(c.absRoot, relDir)
		c.subVendor.entries[key] = found
		return found
	}
	return checkVirtualEnvMarkerDir(c.absRoot, relDir)
}

func checkVirtualEnvMarkerDir(absRoot, relDir string) bool {
	dir := filepath.Join(absRoot, filepath.FromSlash(relDir))
	for _, marker := range []string{
		"pyvenv.cfg",
		filepath.Join("bin", "activate"),
		filepath.Join("Scripts", "activate"),
		filepath.Join("Scripts", "python.exe"),
	} {
		if info, err := os.Stat(filepath.Join(dir, marker)); err == nil && !info.IsDir() {
			return true
		}
	}
	return hasPythonSitePackagesLib(dir)
}

func hasPythonSitePackagesLib(dir string) bool {
	libEntries, err := os.ReadDir(filepath.Join(dir, "lib"))
	if err != nil {
		return false
	}
	for _, ent := range libEntries {
		if ent.IsDir() && strings.HasPrefix(strings.ToLower(ent.Name()), "python") {
			if info, sErr := os.Stat(filepath.Join(dir, "lib", ent.Name(), "site-packages")); sErr == nil && info.IsDir() {
				return true
			}
		}
	}
	return false
}

func isUnderVirtualEnvOrCache(c *RepoFileClassifier, rel string) (bool, string) {
	clean := strings.Trim(rel, "/")
	if clean == "" {
		return false, ""
	}
	parts := strings.Split(clean, "/")
	dirCount := len(parts)
	if dirCount > 1 {
		dirCount--
	}
	cleanLow := strings.ToLower(clean)
	for i := 0; i < dirCount; i++ {
		if ok, reason := classifyVirtualEnvPathSegment(c, parts, i, cleanLow); ok {
			return true, reason
		}
	}
	return false, ""
}

func classifyFixedVenvSegment(segLow string) (bool, string) {
	if venvDirNames[segLow] {
		return true, "python_virtualenv_dir:" + segLow
	}
	if pythonCacheDirNames[segLow] {
		return true, "python_cache_dir:" + segLow
	}
	if segLow == "site-packages" || segLow == "dist-packages" {
		return true, "python_site_packages"
	}
	if strings.HasSuffix(segLow, ".egg-info") {
		return true, "python_egg_info"
	}
	return false, ""
}

func classifyVirtualEnvPathSegment(c *RepoFileClassifier, parts []string, idx int, cleanLow string) (bool, string) {
	segLow := strings.ToLower(parts[idx])
	if ok, reason := classifyFixedVenvSegment(segLow); ok {
		return true, reason
	}
	prefix := strings.Join(parts[:idx+1], "/")
	if segLow == "venv" || segLow == "virtualenv" || segLow == "env" {
		if isNamedVirtualEnvSegment(c, segLow, prefix, idx, cleanLow) {
			return true, "python_virtualenv_dir:" + segLow
		}
	}
	if idx < 2 && hasVirtualEnvMarker(c, prefix) {
		return true, "python_virtualenv_pyvenv_cfg"
	}
	return false, ""
}

func isNamedVirtualEnvSegment(c *RepoFileClassifier, segLow, prefix string, idx int, cleanLow string) bool {
	if hasVirtualEnvMarker(c, prefix) {
		return true
	}
	if idx != 0 || (segLow != "venv" && segLow != "virtualenv") {
		return false
	}
	return c.absRoot == "" || strings.Contains(cleanLow, "/site-packages/") || strings.Contains(cleanLow, "/lib/python")
}
