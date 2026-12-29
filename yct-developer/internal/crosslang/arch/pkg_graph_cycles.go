package arch

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"path"
	"regexp"
	"sort"
	"strings"
)

var (
	pyFromImportRe   = regexp.MustCompile(`^\s*from\s+(\.+[A-Za-z0-9_.]*|[A-Za-z_][A-Za-z0-9_.]*)\s+import\b`)
	pyBareImportRe   = regexp.MustCompile(`^\s*import\s+([A-Za-z_][A-Za-z0-9_.]*)`)
	javaPkgDeclRe    = regexp.MustCompile(`^\s*package\s+([A-Za-z_][A-Za-z0-9_.]*)\s*;`)
	javaImportDeclRe = regexp.MustCompile(`^\s*import\s+(?:static\s+)?([A-Za-z_][A-Za-z0-9_.]*)(?:\.\*)?\s*;`)
)

type scriptModuleLangSpec struct {
	cycleLabel  string
	register    func(relPath string, pyModToFile map[string]string)
	scanImports func(raw, trim, dir string, ln int, knownFiles map[string]bool, pyModToFile map[string]string, addDep func(string, int, string))
}

var scriptModuleLangRegistry = map[string]scriptModuleLangSpec{
	"python": {
		cycleLabel: "Python module import cycle",
		register: func(relPath string, pyModToFile map[string]string) {
			mod := strings.TrimSuffix(relPath, ".py")
			mod = strings.TrimSuffix(mod, "/__init__")
			pyModToFile[strings.ReplaceAll(mod, "/", ".")] = relPath
			if strings.HasPrefix(mod, "src/") {
				pyModToFile[strings.ReplaceAll(strings.TrimPrefix(mod, "src/"), "/", ".")] = relPath
			}
		},
		scanImports: func(raw, trim, dir string, ln int, knownFiles map[string]bool, pyModToFile map[string]string, addDep func(string, int, string)) {
			// Function-local / TYPE_CHECKING indented imports do not create module-init cycles.
			if raw != strings.TrimLeft(raw, " \t") {
				return
			}
			if m := pyFromImportRe.FindStringSubmatch(raw); m != nil {
				addDep(resolvePythonImportTarget(dir, m[1], knownFiles, pyModToFile), ln, trim)
			} else if m := pyBareImportRe.FindStringSubmatch(raw); m != nil {
				addDep(resolvePythonImportTarget(dir, m[1], knownFiles, pyModToFile), ln, trim)
			}
		},
	},
	"typescript": {
		cycleLabel: "TypeScript/JS module import cycle",
		scanImports: func(raw, trim, dir string, ln int, knownFiles map[string]bool, _ map[string]string, addDep func(string, int, string)) {
			if m := protocol.TsImportFromRe.FindStringSubmatch(raw); m != nil {
				addDep(resolveTSImportTarget(dir, m[1], knownFiles), ln, trim)
			}
		},
	},
}

type scriptImportScanState struct {
	lang        string
	spec        scriptModuleLangSpec
	hasSpec     bool
	knownFiles  map[string]bool
	pyModToFile map[string]string
	adj         map[string]map[string]depEdge
}

func scanScriptFileImports(st *scriptImportScanState, f protocol.WorkspaceSourceFile) {
	if !st.hasSpec || st.spec.scanImports == nil {
		return
	}
	lines := strings.Split(strings.ReplaceAll(string(f.Content), "\r\n", "\n"), "\n")
	dir := path.Dir(f.RelPath)
	for idx, raw := range lines {
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "//") {
			continue
		}
		st.spec.scanImports(raw, trim, dir, idx+1, st.knownFiles, st.pyModToFile, func(toFile string, line int, snippet string) {
			if toFile == "" || toFile == f.RelPath {
				return
			}
			if st.adj[f.RelPath] == nil {
				st.adj[f.RelPath] = make(map[string]depEdge)
			}
			if _, exists := st.adj[f.RelPath][toFile]; !exists {
				st.adj[f.RelPath][toFile] = depEdge{fromNode: f.RelPath, toNode: toFile, file: f.RelPath, line: line, snippet: snippet, lang: st.lang}
			}
		})
	}
}

func analyzeScriptModuleCycles(files []protocol.WorkspaceSourceFile, lang string) []protocol.HighLevelSignal {
	var subset []protocol.WorkspaceSourceFile
	spec, hasSpec := scriptModuleLangRegistry[lang]
	st := &scriptImportScanState{
		lang:        lang,
		spec:        spec,
		hasSpec:     hasSpec,
		knownFiles:  make(map[string]bool),
		pyModToFile: make(map[string]string),
		adj:         make(map[string]map[string]depEdge),
	}
	for _, f := range files {
		if f.LangKind != lang {
			continue
		}
		subset = append(subset, f)
		st.knownFiles[f.RelPath] = true
		if hasSpec && spec.register != nil {
			spec.register(f.RelPath, st.pyModToFile)
		}
	}
	if len(subset) < 2 {
		return nil
	}
	sort.Slice(subset, func(i, j int) bool { return subset[i].RelPath < subset[j].RelPath })
	for _, f := range subset {
		scanScriptFileImports(st, f)
	}
	label := spec.cycleLabel
	if label == "" {
		label = "Python module import cycle"
	}
	signals := FindDependencyCycles(st.adj, lang, "audit_required", label)
	for i := range signals {
		signals[i].Capability = "script-module-import-cycle"
	}
	return signals
}

func resolvePythonImportTarget(dir, spec string, knownFiles map[string]bool, pyModToFile map[string]string) string {
	if strings.HasPrefix(spec, ".") {
		dots := 0
		for dots < len(spec) && spec[dots] == '.' {
			dots++
		}
		baseDir := dir
		for k := 1; k < dots; k++ {
			baseDir = path.Dir(baseDir)
		}
		rest := strings.ReplaceAll(spec[dots:], ".", "/")
		for _, c := range []string{path.Clean(path.Join(baseDir, rest+".py")), path.Clean(path.Join(baseDir, rest, "__init__.py"))} {
			if knownFiles[c] {
				return c
			}
		}
		return ""
	}
	if f, ok := pyModToFile[spec]; ok {
		return f
	}
	rel := path.Clean(path.Join(dir, strings.ReplaceAll(spec, ".", "/")+".py"))
	if knownFiles[rel] {
		return rel
	}
	return ""
}

func resolveTSImportTarget(dir, spec string, knownFiles map[string]bool) string {
	if !strings.HasPrefix(spec, "./") && !strings.HasPrefix(spec, "../") {
		return ""
	}
	base := path.Clean(path.Join(dir, spec))
	noExt := strings.TrimSuffix(strings.TrimSuffix(base, ".js"), ".mjs")
	for _, cand := range []string{
		base,
		base + ".ts", base + ".tsx", base + ".js", base + ".jsx", base + ".mjs",
		noExt + ".ts", noExt + ".tsx",
		path.Join(base, "index.ts"), path.Join(base, "index.tsx"), path.Join(base, "index.js"),
	} {
		if knownFiles[cand] {
			return cand
		}
	}
	return ""
}

func resolveJavaImportPkg(imp string, pkgPresent map[string]bool) string {
	if pkgPresent[imp] {
		return imp
	}
	if dot := strings.LastIndexByte(imp, '.'); dot > 0 {
		parent := imp[:dot]
		if pkgPresent[parent] {
			return parent
		}
	}
	return ""
}

func scanJavaFileImports(f protocol.WorkspaceSourceFile, fromPkg string, pkgPresent map[string]bool, adj map[string]map[string]depEdge) {
	if fromPkg == "" {
		return
	}
	lines := strings.Split(strings.ReplaceAll(string(f.Content), "\r\n", "\n"), "\n")
	for idx, raw := range lines {
		m := javaImportDeclRe.FindStringSubmatch(raw)
		if m == nil {
			continue
		}
		toPkg := resolveJavaImportPkg(m[1], pkgPresent)
		if toPkg == "" || toPkg == fromPkg {
			continue
		}
		if adj[fromPkg] == nil {
			adj[fromPkg] = make(map[string]depEdge)
		}
		if _, exists := adj[fromPkg][toPkg]; !exists {
			adj[fromPkg][toPkg] = depEdge{
				fromNode: fromPkg, toNode: toPkg, file: f.RelPath,
				line: idx + 1, snippet: strings.TrimSpace(raw), lang: "java",
			}
		}
	}
}

func analyzeJavaPackageCycles(files []protocol.WorkspaceSourceFile) []protocol.HighLevelSignal {
	var javaFiles []protocol.WorkspaceSourceFile
	pkgPresent := make(map[string]bool)
	filePkg := make(map[string]string)
	for _, f := range files {
		if f.LangKind != "java" {
			continue
		}
		javaFiles = append(javaFiles, f)
		for _, raw := range strings.Split(strings.ReplaceAll(string(f.Content), "\r\n", "\n"), "\n") {
			if m := javaPkgDeclRe.FindStringSubmatch(raw); m != nil {
				filePkg[f.RelPath] = m[1]
				pkgPresent[m[1]] = true
				break
			}
		}
	}
	if len(pkgPresent) < 2 {
		return nil
	}
	sort.Slice(javaFiles, func(i, j int) bool { return javaFiles[i].RelPath < javaFiles[j].RelPath })
	adj := make(map[string]map[string]depEdge)
	for _, f := range javaFiles {
		scanJavaFileImports(f, filePkg[f.RelPath], pkgPresent, adj)
	}
	return FindDependencyCycles(adj, "java", "audit_required", "Java package dependency cycle")
}

func buildDepCycleSignal(curPath []string, adj map[string]map[string]depEdge, lang, severity, label string) protocol.HighLevelSignal {
	var anchor depEdge
	var imports []protocol.GoImportSite
	if lang == "go" {
		imports = make([]protocol.GoImportSite, 0, len(curPath))
	}
	for i := 0; i < len(curPath); i++ {
		edge := adj[curPath[i]][curPath[(i+1)%len(curPath)]]
		imports = append(imports, edge.goImports...)
		if edge.file > anchor.file || (edge.file == anchor.file && edge.line > anchor.line) {
			anchor = edge
		}
	}
	cycleChain := strings.Join(append(append([]string(nil), curPath...), curPath[0]), " -> ")
	return protocol.HighLevelSignal{
		SignalID:        protocol.SigArchCrossLayerCoupling,
		Domain:          protocol.DomainArchitecture,
		AdapterKind:     lang,
		File:            anchor.file,
		SectionOrSymbol: "cycle:" + curPath[0],
		LineStart:       anchor.line,
		LineEnd:         anchor.line,
		Severity:        severity,
		Confidence:      "high",
		Snippet:         anchor.snippet,
		Detail:          fmt.Sprintf("%s detected: %s", label, cycleChain),
		SuggestedAction: "Break the dependency cycle by extracting shared interfaces/contracts into an acyclic leaf package or inverting one edge.",
		GoImportCycle:   imports,
	}
}

func sortedDepNeighbors(m map[string]depEdge) []string {
	neighbors := make([]string, 0, len(m))
	for nxt := range m {
		neighbors = append(neighbors, nxt)
	}
	sort.Strings(neighbors)
	return neighbors
}

type depCycleSearch struct {
	adj      map[string]map[string]depEdge
	seen     map[string]bool
	lang     string
	severity string
	label    string
	signals  []protocol.HighLevelSignal
}

func (s *depCycleSearch) searchFrom(start string) {
	var curPath []string
	inPath := make(map[string]bool)
	var dfs func(cur string)
	dfs = func(cur string) {
		if len(curPath) >= 8 {
			return
		}
		curPath = append(curPath, cur)
		inPath[cur] = true
		for _, nxt := range sortedDepNeighbors(s.adj[cur]) {
			if nxt == start && len(curPath) >= 2 {
				canon := strings.Join(curPath, "->")
				if !s.seen[canon] {
					s.seen[canon] = true
					s.signals = append(s.signals, buildDepCycleSignal(curPath, s.adj, s.lang, s.severity, s.label))
				}
				continue
			}
			if nxt > start && !inPath[nxt] {
				dfs(nxt)
			}
		}
		delete(inPath, cur)
		curPath = curPath[:len(curPath)-1]
	}
	dfs(start)
}

func FindDependencyCycles(adj map[string]map[string]depEdge, lang, severity, label string) []protocol.HighLevelSignal {
	nodes := make([]string, 0, len(adj))
	for n := range adj {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)
	search := &depCycleSearch{
		adj:      adj,
		seen:     make(map[string]bool),
		lang:     lang,
		severity: severity,
		label:    label,
		signals:  make([]protocol.HighLevelSignal, 0, len(nodes)),
	}
	for _, start := range nodes {
		search.searchFrom(start)
	}
	return search.signals
}
