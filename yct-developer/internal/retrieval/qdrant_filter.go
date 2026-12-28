package retrieval

import (
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func ruleMatchesReqLangs(itemLang string, reqLangs []string) bool {
	if len(reqLangs) == 0 {
		return true
	}
	l := strings.ToLower(strings.TrimSpace(itemLang))
	if l == "" || l == "generic" || l == "any" {
		return true
	}
	for _, rl := range reqLangs {
		if rl == l {
			return true
		}
	}
	return false
}

var stackNoiseRules = []struct {
	docKey   string
	depKeys  []string
	onlyLang string
}{
	{"redis", []string{"redis"}, ""},
	{"mongodb", []string{"mongo"}, ""},
	{"mongoose", []string{"mongo"}, "typescript"},
	{"pymongo", []string{"pymongo", "mongo"}, "python"},
	{"mysql", []string{"mysql"}, ""},
	{"myisam", []string{"mysql"}, ""},
	{"innodb", []string{"mysql"}, ""},
	{"tidb", []string{"mysql", "tidb"}, ""},
	{"mariadb", []string{"mysql", "mariadb"}, ""},
	{"sqlite", []string{"sqlite"}, ""},
	{"fastapi", []string{"fastapi"}, "python"},
	{"django", []string{"django"}, "python"},
	{"flask", []string{"flask"}, "python"},
	{"pydantic", []string{"pydantic"}, "python"},
	{"sqlalchemy", []string{"sqlalchemy"}, "python"},
	{"gin", []string{"gin-gonic/gin", "gin"}, ""},
	{"echo", []string{"labstack/echo"}, ""},
	{"fiber", []string{"gofiber/fiber"}, ""},
	{"chi", []string{"go-chi/chi"}, ""},
	{"spring", []string{"spring"}, "java"},
	{"hibernate", []string{"hibernate", "jpa"}, "java"},
	{"mybatis", []string{"mybatis"}, "java"},
	{"prisma", []string{"prisma"}, "typescript"},
	{"typeorm", []string{"typeorm"}, "typescript"},
	{"nestjs", []string{"nestjs", "@nestjs"}, "typescript"},
	{"react", []string{"\"react\"", "react-dom"}, "typescript"},
	{"next.js", []string{"\"next\""}, "typescript"},
	{"nextjs", []string{"\"next\""}, "typescript"},
	{"vue", []string{"\"vue\""}, "typescript"},
}

func stackNoisePenalty(item RuleItem, docText string, queryTokens map[string]struct{}, depText string, reqLangs []string) bool {
	if item.Source != "qdrant" {
		return false
	}
	langSet := make(map[string]bool, len(reqLangs))
	for _, l := range reqLangs {
		langSet[strings.ToLower(l)] = true
	}
	lowBook := strings.ToLower(item.BookTitle)
	if isForeignLanguageBook(lowBook, langSet, queryTokens) || isUnrequestedWireChapter(lowBook, docText, queryTokens) {
		return true
	}
	return matchesMissingStackDep(lowBook, docText, queryTokens, depText, langSet)
}

func isForeignLanguageBook(lowBook string, langSet map[string]bool, queryTokens map[string]struct{}) bool {
	if len(langSet) == 0 {
		return false
	}
	foreignBookHints := []struct {
		bookTokens []string
		lang       string
	}{
		{[]string{"javascript", "js精粹", "nodejs", "node.js"}, "javascript"},
		{[]string{"typescript"}, "typescript"},
		{[]string{"effective java", "java核心", "java并发", "深入理解java", "thinking in java"}, "java"},
		{[]string{"fluent python", "effective python", "python核心", "python编程"}, "python"},
	}
	for _, fb := range foreignBookHints {
		if containsAnyBookToken(lowBook, fb.bookTokens) && !langSet[fb.lang] {
			if _, ok := queryTokens[fb.lang]; !ok {
				return true
			}
		}
	}
	return false
}

func containsAnyBookToken(lowBook string, tokens []string) bool {
	for _, bt := range tokens {
		if strings.Contains(lowBook, bt) {
			return true
		}
	}
	return false
}

func isUnrequestedWireChapter(lowBook, docText string, queryTokens map[string]struct{}) bool {
	isWire := strings.Contains(lowBook, "tcp_ip") || strings.Contains(lowBook, "tcp/ip") ||
		strings.Contains(docText, "t/tcp") || strings.Contains(docText, "ccnew") ||
		strings.Contains(docText, "nntp")
	if !isWire {
		return false
	}
	_, okTCP := queryTokens["tcp"]
	_, okProto := queryTokens["nntp"]
	_, okWire := queryTokens["packet"]
	return !okTCP && !okProto && !okWire
}

func matchesMissingStackDep(lowBook, docText string, queryTokens map[string]struct{}, depText string, langSet map[string]bool) bool {
	hasLang := len(langSet) > 0
	for _, st := range stackNoiseRules {
		if !strings.Contains(docText, st.docKey) && !strings.Contains(lowBook, st.docKey) {
			continue
		}
		if _, inQuery := queryTokens[st.docKey]; inQuery {
			continue
		}
		if depText == "" && (st.onlyLang == "" || (hasLang && langSet[st.onlyLang])) {
			continue
		}
		if !containsAnyBookToken(depText, st.depKeys) {
			return true
		}
	}
	return false
}

func stageCategoryWeight(cat string, w policy.StageWeights) float64 {
	weights := map[string]float64{
		"architecture_pattern":   w.ArchitecturePattern,
		"contract_reuse":         w.ContractReuse,
		"pitfall":                w.Pitfall,
		"language_pitfall":       w.LanguagePitfall,
		"idiom_pattern":          w.IdiomPattern,
		"defect_audit":           w.DefectAudit,
		"conformance_plan_drift": w.ConformancePlanDrift,
	}
	if val, ok := weights[cat]; ok {
		return val
	}
	return 0.2
}
