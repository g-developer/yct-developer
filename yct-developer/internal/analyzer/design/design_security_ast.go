package design

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

// CheckCompositeResilience checks composite literals (e.g. http.Server) for missing resilience settings.
func CheckCompositeResilience(
	node *ast.CompositeLit,
	fnName string,
	isTest bool,
	addTag func(string),
	addFinding func(string, token.Pos, string, string, string),
) {
	if isTest {
		return
	}
	typeName := astcore.ExprName(node.Type)
	if typeName == "http.Server" && !astcore.CompositeHasKey(node, "ReadHeaderTimeout") && !astcore.CompositeHasKey(node, "ReadTimeout") {
		addTag("http_server")
		addFinding(policy.RuleHTTPServerNoTimeouts, node.Pos(), fnName,
			"http.Server constructed without ReadHeaderTimeout/ReadTimeout; vulnerable to Slowloris connection exhaustion",
			"high")
	}
}

// CallSecurityCheckCtx carries context for CheckCallSecurityAndResilience.
type CallSecurityCheckCtx struct {
	Node            *ast.CallExpr
	Callee          string
	FnName          string
	MathRandAlias   string
	CryptoRandAlias string
	HasLimitReader  bool
	LoopDepth       int
	ModernGoTimerGC bool
	IsTest          bool
	AddTag          func(string)
	AddFinding      func(string, token.Pos, string, string, string)
}

var callSecurityHandlers = map[string]func(CallSecurityCheckCtx){
	"http.ListenAndServe":    checkHTTPListenAndServe,
	"http.ListenAndServeTLS": checkHTTPListenAndServe,
	"time.After":             checkTimeAfterInLoop,
	"io.ReadAll":             checkUnboundedReadAll,
	"ioutil.ReadAll":         checkUnboundedReadAll,
}

func checkHTTPListenAndServe(ctx CallSecurityCheckCtx) {
	ctx.AddTag("http_server")
	ctx.AddFinding(policy.RuleHTTPServerNoTimeouts, ctx.Node.Pos(), ctx.FnName,
		fmt.Sprintf("%s creates http.Server without ReadHeaderTimeout/ReadTimeout; construct http.Server with explicit timeouts", ctx.Callee),
		"high")
}

func checkTimeAfterInLoop(ctx CallSecurityCheckCtx) {
	if ctx.LoopDepth > 0 && !ctx.ModernGoTimerGC {
		ctx.AddTag("concurrency")
		ctx.AddFinding(policy.RuleTimerLeakInLoop, ctx.Node.Pos(), ctx.FnName,
			fmt.Sprintf("time.After called inside loop in %s allocates uncollected timers per iteration (Go <1.23); use reusable time.NewTimer", ctx.FnName),
			"high")
	}
}

func checkUnboundedReadAll(ctx CallSecurityCheckCtx) {
	if ctx.HasLimitReader || len(ctx.Node.Args) == 0 {
		return
	}
	argName := astcore.ExprName(ctx.Node.Args[0])
	argLow := strings.ToLower(argName)
	if !strings.Contains(argLow, "newreader") && !strings.Contains(argLow, "limit") && !strings.Contains(argLow, "bytes.") {
		ctx.AddTag("security")
		ctx.AddFinding(policy.RuleUnboundedReadAll, ctx.Node.Pos(), ctx.FnName,
			fmt.Sprintf("%s reads %s without io.LimitReader/http.MaxBytesReader bound; risks memory OOM", ctx.Callee, argName),
			"medium")
	}
}

// CheckCallSecurityAndResilience checks call expressions for timeout, timer leak, unbounded read, and weak rand risks.
func CheckCallSecurityAndResilience(ctx CallSecurityCheckCtx) {
	if ctx.IsTest {
		return
	}
	if handler, ok := callSecurityHandlers[ctx.Callee]; ok {
		handler(ctx)
	}
	if ctx.MathRandAlias != "" && strings.HasPrefix(ctx.Callee, ctx.MathRandAlias+".") &&
		(ctx.CryptoRandAlias == "" || ctx.MathRandAlias != ctx.CryptoRandAlias) {
		lowFn := strings.ToLower(ctx.FnName)
		if containsSecurityWord(lowFn) {
			ctx.AddTag("security")
			ctx.AddFinding(policy.RuleWeakCryptoRand, ctx.Node.Pos(), ctx.FnName,
				fmt.Sprintf("non-cryptographic %s used inside security-sensitive function %s; use crypto/rand", ctx.Callee, ctx.FnName),
				"high")
		}
	}
}

func containsSecurityWord(s string) bool {
	for _, kw := range []string{"token", "secret", "password", "passwd", "nonce", "apikey", "api_key", "salt", "session", "otp", "totp", "authcode"} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}
