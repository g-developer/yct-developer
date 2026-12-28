package crosslang

import (
	"strings"
)

type javaJDBCScanState struct {
	code                 string
	imports              map[string]bool
	hits                 map[int]bool
	resourceHits         map[int]bool
	activeResourceBodies map[int]map[string]bool
	scopes               []map[string]bool
	line                 int
	pos                  int
	resourceBody         int
	resources            map[string]bool
	hasResource          bool
}

// javaJDBCExecuteLines resolves directly declared parameters, block locals and try resources.
func javaJDBCExecuteLines(code string, imports map[string]bool) (hits map[int]bool, resourceHits map[int]bool, hasResource bool) {
	s := &javaJDBCScanState{
		code: code, imports: imports,
		resourceHits:         make(map[int]bool),
		activeResourceBodies: make(map[int]map[string]bool),
		scopes:               []map[string]bool{{}},
		resourceBody:         -1,
	}
	for _, m := range javaJDBCTokenRe.FindAllStringSubmatchIndex(code, -1) {
		delta := strings.Count(code[s.pos:m[0]], "\n")
		s.line += delta
		s.pos = m[0]
		if s.pos < s.resourceBody && m[8] < 0 {
			continue
		}
		s.handleToken(m)
	}
	return s.hits, s.resourceHits, s.hasResource
}

func (s *javaJDBCScanState) handleToken(m []int) {
	ch := s.code[m[0]]
	if ch == '{' {
		scope := make(map[string]bool)
		if s.pos == s.resourceBody {
			scope = s.resources
			s.activeResourceBodies[len(s.scopes)] = s.resources
			s.hasResource = s.hasResource || len(s.resources) > 0
		}
		s.scopes = append(s.scopes, scope)
		return
	}
	if ch == '}' {
		if len(s.scopes) > 1 {
			delete(s.activeResourceBodies, len(s.scopes)-1)
			s.scopes = s.scopes[:len(s.scopes)-1]
		}
		return
	}
	if m[2] >= 0 {
		s.handleDecl(m)
		return
	}
	if m[8] >= 0 {
		s.recordReceiverHit(m)
		return
	}
	s.resourceBody, s.resources = javaJDBCTryResources(s.code, m[1], s.imports)
}

func (s *javaJDBCScanState) handleDecl(m []int) {
	if len(s.scopes) > 1 {
		prefix := strings.TrimRight(s.code[:m[0]], " \t\n")
		if strings.HasSuffix(prefix, "final") {
			prefix = strings.TrimRight(strings.TrimSuffix(prefix, "final"), " \t\n")
		}
		if !strings.HasSuffix(prefix, "{") && !strings.HasSuffix(prefix, ";") && !strings.HasSuffix(prefix, "}") {
			return
		}
	}
	if isJavaJDBCType(s.code[m[2]:m[3]], s.code[m[4]:m[5]], s.imports) {
		s.scopes[len(s.scopes)-1][s.code[m[6]:m[7]]] = true
	}
}

func (s *javaJDBCScanState) recordReceiverHit(m []int) {
	receiver := s.code[m[8]:m[9]]
	for i, scope := range s.scopes {
		if !scope[receiver] {
			continue
		}
		if s.hits == nil {
			s.hits = make(map[int]bool)
		}
		at := s.line + strings.Count(s.code[m[0]:m[1]], "\n")
		s.hits[at] = true
		if s.activeResourceBodies[i][receiver] {
			s.resourceHits[at] = true
		}
		return
	}
}

func isJavaJDBCType(qualifier, name string, imports map[string]bool) bool {
	pkg := strings.Join(strings.Fields(qualifier), "")
	return pkg == "java.sql." || (pkg == "" && imports[name])
}

func javaJDBCTryResources(code string, start int, imports map[string]bool) (int, map[string]bool) {
	resources := make(map[string]bool)
	addRes := func(end int) {
		if m := javaJDBCResourceRe.FindStringSubmatch(code[start:end]); m != nil && isJavaJDBCType(m[1], m[2], imports) {
			resources[m[3]] = true
		}
	}
	depth := 0
	for i := start; i < len(code); i++ {
		done, body, nextStart := stepJavaTryChar(code, i, start, &depth, addRes)
		if done {
			return body, resources
		}
		start = nextStart
	}
	return -1, nil
}

func stepJavaTryChar(code string, i, start int, depth *int, addRes func(int)) (bool, int, int) {
	switch code[i] {
	case '(', '[', '{':
		*depth++
	case ')', ']', '}':
		if *depth == 0 {
			body := i + 1
			for body < len(code) && strings.ContainsRune(" \t\n\r\f", rune(code[body])) {
				body++
			}
			if code[i] == ')' && body < len(code) && code[body] == '{' {
				addRes(i)
				return true, body, start
			}
			return true, -1, start
		}
		*depth--
	case ';':
		if *depth == 0 {
			addRes(i)
			return false, -1, i + 1
		}
	}
	return false, -1, start
}

func javaBalanced(code string) bool {
	opened := make([]byte, 0, 16)
	for i := range len(code) {
		switch code[i] {
		case '{', '[', '(':
			opened = append(opened, code[i])
		case '}', ']', ')':
			if len(opened) == 0 || strings.IndexByte("{[(", opened[len(opened)-1]) != strings.IndexByte("}])", code[i]) {
				return false
			}
			opened = opened[:len(opened)-1]
		case '"', '\'':
			return false
		}
	}
	return len(opened) == 0 && !strings.Contains(code, "/*")
}
