package multilang

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/classifier"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

var (
	goHTTPRouteRe   = regexp.MustCompile(`\.\s*(?:HandleFunc|Handle|Get|Post|Put|Patch|Delete|GET|POST|PUT|PATCH|DELETE)\s*\(\s*["` + "`" + `]((?:(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+)?/[^"` + "`" + `\s]+)["` + "`" + `]`)
	goMapRouteKeyRe = regexp.MustCompile(`["` + "`" + `]((?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/[^"` + "`" + `\s]+)["` + "`" + `]\s*:`)
	feAPIFetchRe    = regexp.MustCompile(`(?is)\b(?:fetch|request|apiFetch|apiRequest|load|command|download|axios\.(?:get|post|put|patch|delete)|api\.(?:get|post|put|patch|delete))\s*\(\s*["` + "`" + `'](/api/[^"` + "`" + `'?#\s]+)["` + "`" + `'?#](?:\s*,\s*([^)]*))?`)
	nginxLocRe      = regexp.MustCompile(`(?im)^\s*location\s+(?:=\s+|~\*?\s+)?(/api/[^\s{;]+)`)
	tplParamRe      = regexp.MustCompile(`\$\{[^}]+\}`)
	feMethodFieldRe = regexp.MustCompile(`(?i)\bmethod\s*:\s*["']([A-Za-z]+)["']`)
)

// AnalyzeCrossEndHTTPContracts cross-checks static frontend `/api/...` fetch paths against
// registered Go HTTP server routes in the repository to catch broken UI->API contract drift.
func AnalyzeCrossEndHTTPContracts(root string, scopeFiles []string) []astcore.Finding {
	if root == "" {
		return nil
	}
	goFiles, feFiles, nginxConfs := collectHTTPContractFiles(root, scopeFiles)
	if len(goFiles) == 0 || len(feFiles) == 0 {
		return nil
	}
	index := buildBackendRouteIndex(root, goFiles, nginxConfs)
	// Only enforce when repo exposes an explicit Go HTTP /api route surface.
	if index.apiRouteCount < 2 {
		return nil
	}
	findings := make([]astcore.Finding, 0, len(feFiles))
	seen := make(map[string]bool)
	for _, rel := range feFiles {
		findings = append(findings, checkFrontendHTTPContracts(root, rel, index, seen)...)
	}
	return findings
}

type backendRouteIndex struct {
	routes        map[string]bool
	methodRoutes  map[string]bool
	methodTracked map[string]bool
	prefixRoutes  []string
	apiRouteCount int
}

type httpContractScanLists struct {
	classifier  *classifier.RepoFileClassifier
	scopeSet    map[string]bool
	hasWebScope bool
	goFiles     []string
	feFiles     []string
	nginxConfs  []string
}

func collectHTTPContractFiles(root string, scopeFiles []string) (goFiles, feFiles, nginxConfs []string) {
	scopeSet := make(map[string]bool, len(scopeFiles))
	for _, sf := range scopeFiles {
		scopeSet[filepath.ToSlash(strings.TrimPrefix(sf, "./"))] = true
	}
	lists := &httpContractScanLists{
		classifier:  classifier.NewRepoFileClassifier(root, policy.RuntimeConfig{}),
		scopeSet:    scopeSet,
		hasWebScope: anyWebScopeFile(scopeFiles),
	}
	if wErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rErr := filepath.Rel(root, path)
		if rErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && lists.classifier.ShouldSkipWalkDir(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		classifyHTTPContractFile(rel, lists)
		return nil
	}); wErr != nil {
		return nil, nil, nil
	}
	return lists.goFiles, lists.feFiles, lists.nginxConfs
}

func classifyHTTPContractFile(rel string, lists *httpContractScanLists) {
	low := strings.ToLower(rel)
	if strings.HasSuffix(low, ".go") {
		if cls := lists.classifier.ClassifyFile(rel, nil); cls.Classification != classifier.FileClassTestFixture && cls.Classification != classifier.FileClassVendored {
			lists.goFiles = append(lists.goFiles, rel)
		}
		return
	}
	if strings.HasSuffix(low, ".conf") && strings.Contains(low, "nginx") {
		lists.nginxConfs = append(lists.nginxConfs, rel)
		return
	}
	if isFrontendScriptExt(low) && lists.classifier.ClassifyFile(rel, nil).Classification == classifier.FileClassFirstParty {
		if len(lists.scopeSet) == 0 || lists.scopeSet[rel] || !lists.hasWebScope {
			lists.feFiles = append(lists.feFiles, rel)
		}
	}
}

func isFrontendScriptExt(low string) bool {
	return strings.HasSuffix(low, ".js") || strings.HasSuffix(low, ".mjs") ||
		strings.HasSuffix(low, ".ts") || strings.HasSuffix(low, ".tsx") || strings.HasSuffix(low, ".jsx")
}

func buildBackendRouteIndex(root string, goFiles, nginxConfs []string) backendRouteIndex {
	idx := backendRouteIndex{
		routes:        make(map[string]bool),
		methodRoutes:  make(map[string]bool),
		methodTracked: make(map[string]bool),
	}
	for _, rel := range goFiles {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			continue
		}
		addGoFileRoutes(string(raw), &idx)
	}
	for _, rel := range nginxConfs {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			continue
		}
		addNginxRoutes(string(raw), &idx)
	}
	return idx
}

func addGoFileRoutes(rawStr string, idx *backendRouteIndex) {
	addGoRouteMatches(rawStr, goHTTPRouteRe, idx)
	addGoRouteMatches(rawStr, goMapRouteKeyRe, idx)
}

func addGoRouteMatches(rawStr string, re *regexp.Regexp, idx *backendRouteIndex) {
	for _, m := range re.FindAllStringSubmatch(rawStr, -1) {
		if len(m) < 2 {
			continue
		}
		meth, rt := splitHTTPMethodAndRoute(m[1])
		if meth == "" {
			// Check Chi/Fiber/Gorilla style `.Get(...)` / `.Post(...)`
			meth = inferRouterMethodFromMatch(m[0])
		}
		registerBackendRoute(rt, meth, idx)
	}
}

func registerBackendRoute(rt, meth string, idx *backendRouteIndex) {
	norm := normalizeRoutePattern(rt)
	if norm == "" {
		return
	}
	idx.routes[norm] = true
	if meth != "" {
		idx.methodRoutes[meth+" "+norm] = true
		idx.methodTracked[norm] = true
	}
	if strings.HasPrefix(norm, "/api/") {
		idx.apiRouteCount++
	}
	if strings.HasSuffix(rt, "/") && len(norm) > 1 {
		idx.prefixRoutes = append(idx.prefixRoutes, strings.TrimSuffix(norm, "/"))
	}
}

func addNginxRoutes(rawStr string, idx *backendRouteIndex) {
	for _, m := range nginxLocRe.FindAllStringSubmatch(rawStr, -1) {
		if len(m) < 2 {
			continue
		}
		norm := normalizeRoutePattern(m[1])
		if norm != "" {
			idx.routes[norm] = true
			idx.prefixRoutes = append(idx.prefixRoutes, strings.TrimSuffix(norm, "/"))
		}
	}
}

func checkFrontendHTTPContracts(root, rel string, idx backendRouteIndex, seen map[string]bool) []astcore.Finding {
	raw, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		return nil
	}
	rawStr := string(raw)
	var findings []astcore.Finding
	for _, loc := range feAPIFetchRe.FindAllStringSubmatchIndex(rawStr, -1) {
		if f, ok := checkSingleFrontendHTTPCall(rel, rawStr, loc, idx, seen); ok {
			findings = append(findings, f)
		}
	}
	return findings
}

func checkSingleFrontendHTTPCall(rel, rawStr string, loc []int, idx backendRouteIndex, seen map[string]bool) (astcore.Finding, bool) {
	if len(loc) < 4 {
		return astcore.Finding{}, false
	}
	// Ignore string checks like path.startsWith('/api/...') or path.includes('/api/...')
	if loc[0]-2 >= 0 && rawStr[loc[0]-1] == '.' {
		return astcore.Finding{}, false
	}
	fullMatch := rawStr[loc[0]:loc[1]]
	pathStr := rawStr[loc[2]:loc[3]]
	optsStr := ""
	if len(loc) >= 6 && loc[4] >= 0 && loc[5] > loc[4] {
		optsStr = rawStr[loc[4]:loc[5]]
	}
	feMethod := inferFrontendCallMethod(fullMatch, optsStr)
	normFE := normalizeRoutePattern(tplParamRe.ReplaceAllString(pathStr, "{param}"))
	if normFE == "" || matchesBackendRouteWithMethod(feMethod, normFE, idx.routes, idx.methodRoutes, idx.methodTracked, idx.prefixRoutes) {
		return astcore.Finding{}, false
	}
	k := rel + "|" + feMethod + "|" + normFE
	if seen[k] {
		return astcore.Finding{}, false
	}
	seen[k] = true
	msg := "frontend calls HTTP endpoint \"" + normFE + "\", which has no matching Go route handler in repository"
	if feMethod != "" {
		msg = "frontend calls HTTP endpoint \"" + feMethod + " " + normFE + "\", which has no matching Go route handler in repository"
	}
	return astcore.Finding{
		RuleID:     policy.RulePlanVsCodeDrift,
		File:       rel,
		Line:       strings.Count(rawStr[:loc[0]], "\n") + 1,
		Symbol:     normFE,
		Message:    msg,
		Confidence: "high",
	}, true
}

func anyWebScopeFile(scope []string) bool {
	for _, s := range scope {
		if isFrontendScriptExt(strings.ToLower(s)) {
			return true
		}
	}
	return false
}

var httpMethodSubstrings = []struct {
	needle string
	method string
}{
	{".get(", "GET"},
	{".post(", "POST"},
	{".put(", "PUT"},
	{".patch(", "PATCH"},
	{".delete(", "DELETE"},
	{"command(", "POST"},
	{"load(", "GET"},
	{"download(", "GET"},
}

func inferRouterMethodFromMatch(matchText string) string {
	low := strings.ToLower(matchText)
	for _, entry := range httpMethodSubstrings[:5] {
		if strings.Contains(low, entry.needle) {
			return entry.method
		}
	}
	return ""
}

func inferFrontendCallMethod(callPrefix, optsText string) string {
	if mm := feMethodFieldRe.FindStringSubmatch(optsText); len(mm) >= 2 {
		return strings.ToUpper(mm[1])
	}
	low := strings.ToLower(callPrefix)
	for _, entry := range httpMethodSubstrings {
		if strings.Contains(low, entry.needle) {
			return entry.method
		}
	}
	return ""
}

func routePartsMatch(rParts, feParts []string) bool {
	if len(rParts) != len(feParts) {
		return false
	}
	for i := range rParts {
		if rParts[i] != "{*}" && feParts[i] != "{*}" && rParts[i] != feParts[i] {
			return false
		}
	}
	return true
}

func matchesBackendRouteWithMethod(feMethod, fePath string, exact map[string]bool, methodRoutes map[string]bool, methodTracked map[string]bool, prefixes []string) bool {
	if !matchesBackendRoute(fePath, exact, prefixes) {
		return false
	}
	if feMethod == "" || len(methodRoutes) == 0 {
		return true
	}
	// If backend registered explicit method(s) for any matching exact route pattern, verify method matches.
	feParts := strings.Split(fePath, "/")
	matchedTrackedRoute := false
	for r := range methodTracked {
		if routePartsMatch(strings.Split(r, "/"), feParts) {
			matchedTrackedRoute = true
			if methodRoutes[feMethod+" "+r] {
				return true
			}
		}
	}
	return !matchedTrackedRoute
}

func splitHTTPMethodAndRoute(route string) (string, string) {
	route = strings.TrimSpace(route)
	if sp := strings.IndexByte(route, ' '); sp > 0 && sp < len(route)-1 {
		meth := strings.ToUpper(route[:sp])
		switch meth {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
			return meth, strings.TrimSpace(route[sp+1:])
		}
	}
	return "", route
}

func normalizeRoutePattern(path string) string {
	if q := strings.IndexByte(path, '?'); q >= 0 {
		path = path[:q]
	}
	path = strings.TrimSpace(path)
	if !strings.HasPrefix(path, "/") {
		return ""
	}
	parts := strings.Split(strings.TrimSuffix(path, "/"), "/")
	for i := range parts {
		if (strings.HasPrefix(parts[i], "{") && strings.HasSuffix(parts[i], "}")) || strings.HasPrefix(parts[i], ":") {
			parts[i] = "{*}"
		}
	}
	joined := strings.Join(parts, "/")
	if joined == "" {
		return "/"
	}
	return joined
}

func matchesBackendRoute(fePath string, exact map[string]bool, prefixes []string) bool {
	if exact[fePath] {
		return true
	}
	feParts := strings.Split(fePath, "/")
	for r := range exact {
		if routePartsMatch(strings.Split(r, "/"), feParts) {
			return true
		}
	}
	for _, pref := range prefixes {
		if pref != "/api" && (fePath == pref || strings.HasPrefix(fePath, pref+"/")) {
			return true
		}
	}
	return false
}
