package analyzer

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func checkCompositeResilience(
	node *ast.CompositeLit,
	fnName string,
	isTest bool,
	addTag func(string),
	addFinding func(string, token.Pos, string, string, string),
) {
	if isTest {
		return
	}
	typeName := exprName(node.Type)
	if typeName == "http.Server" && !compositeHasKey(node, "ReadHeaderTimeout") && !compositeHasKey(node, "ReadTimeout") {
		addTag("http_server")
		addFinding(policy.RuleHTTPServerNoTimeouts, node.Pos(), fnName,
			"http.Server constructed without ReadHeaderTimeout/ReadTimeout; vulnerable to Slowloris connection exhaustion",
			"high")
	}
}

type callSecurityCheckCtx struct {
	node            *ast.CallExpr
	callee          string
	fnName          string
	mathRandAlias   string
	cryptoRandAlias string
	hasLimitReader  bool
	loopDepth       int
	modernGoTimerGC bool
	isTest          bool
	addTag          func(string)
	addFinding      func(string, token.Pos, string, string, string)
}

var callSecurityHandlers = map[string]func(callSecurityCheckCtx){
	"http.ListenAndServe":    checkHTTPListenAndServe,
	"http.ListenAndServeTLS": checkHTTPListenAndServe,
	"time.After":             checkTimeAfterInLoop,
	"io.ReadAll":             checkUnboundedReadAll,
	"ioutil.ReadAll":         checkUnboundedReadAll,
}

func checkHTTPListenAndServe(ctx callSecurityCheckCtx) {
	ctx.addTag("http_server")
	ctx.addFinding(policy.RuleHTTPServerNoTimeouts, ctx.node.Pos(), ctx.fnName,
		fmt.Sprintf("%s creates http.Server without ReadHeaderTimeout/ReadTimeout; construct http.Server with explicit timeouts", ctx.callee),
		"high")
}

func checkTimeAfterInLoop(ctx callSecurityCheckCtx) {
	if ctx.loopDepth > 0 && !ctx.modernGoTimerGC {
		ctx.addTag("concurrency")
		ctx.addFinding(policy.RuleTimerLeakInLoop, ctx.node.Pos(), ctx.fnName,
			fmt.Sprintf("time.After called inside loop in %s allocates uncollected timers per iteration (Go <1.23); use reusable time.NewTimer", ctx.fnName),
			"high")
	}
}

func checkUnboundedReadAll(ctx callSecurityCheckCtx) {
	if ctx.hasLimitReader || len(ctx.node.Args) == 0 {
		return
	}
	argName := exprName(ctx.node.Args[0])
	argLow := strings.ToLower(argName)
	if !strings.Contains(argLow, "newreader") && !strings.Contains(argLow, "limit") && !strings.Contains(argLow, "bytes.") {
		ctx.addTag("security")
		ctx.addFinding(policy.RuleUnboundedReadAll, ctx.node.Pos(), ctx.fnName,
			fmt.Sprintf("%s reads %s without io.LimitReader/http.MaxBytesReader bound; risks memory OOM", ctx.callee, argName),
			"medium")
	}
}

func checkCallSecurityAndResilience(ctx callSecurityCheckCtx) {
	if ctx.isTest {
		return
	}
	if handler, ok := callSecurityHandlers[ctx.callee]; ok {
		handler(ctx)
	}
	if ctx.mathRandAlias != "" && strings.HasPrefix(ctx.callee, ctx.mathRandAlias+".") &&
		(ctx.cryptoRandAlias == "" || ctx.mathRandAlias != ctx.cryptoRandAlias) {
		lowFn := strings.ToLower(ctx.fnName)
		if containsSecurityWord(lowFn) {
			ctx.addTag("security")
			ctx.addFinding(policy.RuleWeakCryptoRand, ctx.node.Pos(), ctx.fnName,
				fmt.Sprintf("non-cryptographic %s used inside security-sensitive function %s; use crypto/rand", ctx.callee, ctx.fnName),
				"high")
		}
	}
}

func bodyMentionsLimitReader(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			c := exprName(x.Fun)
			low := strings.ToLower(c)
			if c == "io.LimitReader" || c == "http.MaxBytesReader" ||
				strings.Contains(low, "readlimited") || strings.Contains(low, "limitreader") || strings.Contains(low, "maxbytes") {
				found = true
				return false
			}
		case *ast.CompositeLit:
			c := exprName(x.Type)
			low := strings.ToLower(c)
			if c == "io.LimitedReader" || strings.HasSuffix(low, ".limitedreader") || low == "limitedreader" {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func containsSecurityWord(s string) bool {
	for _, kw := range []string{"token", "secret", "password", "passwd", "nonce", "apikey", "api_key", "salt", "session", "otp", "totp", "authcode"} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}
