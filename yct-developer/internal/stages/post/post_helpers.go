package post

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/runner"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
)

func matchesPatternTarget(targets []string, pkg, symbol string) bool {
	if len(targets) == 0 {
		return true
	}
	for _, raw := range targets {
		target := strings.TrimPrefix(contracts.NormalizeTargetSym(raw), pkg+".")
		if target != "" && (target == symbol || strings.HasPrefix(symbol, target+".")) {
			return true
		}
	}
	return false
}

func pkgDirFromRel(rel string) string {
	dir := filepath.ToSlash(filepath.Dir(rel))
	if dir == "." {
		return "."
	}
	return "./" + dir
}

var outcomeRankMap = map[string]int{
	"fail": 3, "skip": 2, "pass": 1,
}

func worseOutcomeStr(cur, next string) string {
	if outcomeRankMap[next] > outcomeRankMap[cur] {
		return next
	}
	return cur
}




func groupPackagesByModule(repoRoot string, pkgs []string, concurrent map[string]bool) map[string]*modPkgGroup {
	out := make(map[string]*modPkgGroup)
	for _, pkg := range pkgs {
		absPkgDir := repoRoot
		if pkg != "." {
			absPkgDir = filepath.Join(repoRoot, strings.TrimPrefix(pkg, "./"))
		}
		modRoot := runner.FindGoModuleRoot(absPkgDir, repoRoot)
		if modRoot == "" {
			continue
		}
		relPkg, err := filepath.Rel(modRoot, absPkgDir)
		if err != nil {
			continue
		}
		relPkg = filepath.ToSlash(relPkg)
		if relPkg != "." {
			relPkg = "./" + relPkg
		}
		grp, ok := out[modRoot]
		if !ok {
			grp = &modPkgGroup{}
			out[modRoot] = grp
		}
		grp.all = append(grp.all, relPkg)
		if concurrent[pkg] {
			grp.concurrent = append(grp.concurrent, relPkg)
		}
	}
	return out
}

func fileLineCount(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	return strings.Count(string(data), "\n") + 1
}


func filterExistingPkgDirs(absRoot string, pkgs []string) []string {
	var out []string
	for _, p := range pkgs {
		if contracts.DirExists(absRoot, p) {
			out = append(out, p)
		}
	}
	return out
}

var (
	webHTTPPathContains = []string{"/webui/", "/frontend/", "/e2e/", "/httpserver/"}
	webHTTPPathSuffixes = []string{".tsx", ".jsx", ".vue", "_handler.go", "/handlers.go", "/server.go", "/router.go"}
)

func isWebOrHTTPFilePath(rel string) bool {
	low := strings.ToLower(filepath.ToSlash(rel))
	if strings.Contains(low, "internal/crosslang/") || strings.HasSuffix(low, "_test.go") {
		return false
	}
	if strings.HasPrefix(low, "web/") {
		return true
	}
	for _, sub := range webHTTPPathContains {
		if strings.Contains(low, sub) {
			return true
		}
	}
	for _, suf := range webHTTPPathSuffixes {
		if strings.HasSuffix(low, suf) {
			return true
		}
	}
	return false
}


func readPackageProdGoFiles(absPkgDir string) map[string][]byte {
	out := make(map[string][]byte)
	entries, err := os.ReadDir(absPkgDir)
	if err != nil {
		return out
	}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
			continue
		}
		if data, rErr := os.ReadFile(filepath.Join(absPkgDir, ent.Name())); rErr == nil {
			out[ent.Name()] = data
		}
	}
	return out
}

func matchesWantTestPkg(pkgs []string, wantPkg string) bool {
	for _, pkgRel := range pkgs {
		if pkgRel == wantPkg || strings.HasSuffix(pkgRel, "/"+wantPkg) || strings.HasSuffix(wantPkg, "/"+pkgRel) {
			return true
		}
	}
	return false
}

type commentStripSpec struct {
	stripBlockComments bool
	linePrefix         string
	guardURL           bool
}

var (
	cStyleCommentSpec = commentStripSpec{stripBlockComments: true, linePrefix: "//", guardURL: true}
	hashCommentSpec   = commentStripSpec{linePrefix: "#"}
	sqlCommentSpec    = commentStripSpec{stripBlockComments: true, linePrefix: "--"}
	cssCommentSpec    = commentStripSpec{stripBlockComments: true}

	nonGoCommentStyleRegistry = map[string]commentStripSpec{
		".js": cStyleCommentSpec, ".jsx": cStyleCommentSpec, ".mjs": cStyleCommentSpec, ".cjs": cStyleCommentSpec,
		".ts": cStyleCommentSpec, ".tsx": cStyleCommentSpec, ".java": cStyleCommentSpec,
		".c": cStyleCommentSpec, ".cc": cStyleCommentSpec, ".cpp": cStyleCommentSpec, ".cxx": cStyleCommentSpec,
		".h": cStyleCommentSpec, ".hpp": cStyleCommentSpec,
		".css": cssCommentSpec, ".sql": sqlCommentSpec,
		".py": hashCommentSpec, ".sh": hashCommentSpec, ".yaml": hashCommentSpec, ".yml": hashCommentSpec,
	}
)

func isGoExtension(ext string) bool {
	return ext == ".go"
}

func stripNonGoComments(ext, src string) string {
	spec := nonGoCommentStyleRegistry[ext]
	clean := src
	if spec.stripBlockComments {
		clean = nonGoBlockCommentRe.ReplaceAllString(clean, " ")
	}
	var out strings.Builder
	for _, line := range strings.Split(clean, "\n") {
		trim := strings.TrimSpace(line)
		if spec.linePrefix != "" {
			if strings.HasPrefix(trim, spec.linePrefix) {
				continue
			}
			if idx := strings.Index(line, spec.linePrefix); idx >= 0 {
				if !spec.guardURL || idx == 0 || line[idx-1] != ':' {
					line = line[:idx]
				}
			}
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	return out.String()
}

// extractNonGoReferencedSymbols extracts identifier/selector references from non-Go files
// after stripping comments and omitting bare function/class declaration headers so duplicate redeclarations
// cannot spoof reuse_symbols while legitimate calls, imports, callbacks, types, SQL tables, and JSON keys match.
func extractNonGoReferencedSymbols(ext, src string) []string {
	stripped := stripNonGoComments(ext, src)
	seen := make(map[string]bool)
	var out []string
	add := func(tok string) {
		if tok == "" || len(tok) < 2 || seen[tok] {
			return
		}
		seen[tok] = true
		out = append(out, tok)
	}
	for _, line := range strings.Split(stripped, "\n") {
		scanLine := line
		if m := contracts.NonGoJSDeclRe.FindStringSubmatchIndex(line); len(m) >= 4 {
			scanLine = line[:m[2]] + " " + line[m[3]:]
		} else if m := contracts.NonGoPyDeclRe.FindStringSubmatchIndex(line); len(m) >= 4 {
			scanLine = line[:m[2]] + " " + line[m[3]:]
		}
		for _, tok := range nonGoIdentTokenRe.FindAllString(scanLine, -1) {
			add(tok)
			if dot := strings.LastIndex(tok, "."); dot >= 0 && dot+1 < len(tok) {
				add(tok[dot+1:])
			}
		}
	}
	return out
}
