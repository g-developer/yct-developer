package crosslang

import (
	"fmt"
	"go/ast"
	"go/token"
	"strconv"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

var goDurationUnitMap = map[string]time.Duration{
	"Nanosecond":  time.Nanosecond,
	"Microsecond": time.Microsecond,
	"Millisecond": time.Millisecond,
	"Second":      time.Second,
	"Minute":      time.Minute,
	"Hour":        time.Hour,
}

// parseGoDurationExpr evaluates simple positive Go time.Duration constant expressions
// such as `5 * time.Second`, `time.Second * 5`, `500 * time.Millisecond`, `time.Minute`.
func parseGoDurationExpr(expr ast.Expr) (time.Duration, bool) {
	return parseGoDurationWithPackage(expr, func(id *ast.Ident) bool { return id.Name == "time" })
}

func parseGoDurationBinary(e *ast.BinaryExpr, isTimePackage func(*ast.Ident) bool) (time.Duration, bool) {
	if e.Op == token.MUL {
		if n, ok := parseGoIntLit(e.X); ok {
			if d, ok := parseGoDurationWithPackage(e.Y, isTimePackage); ok {
				return time.Duration(n) * d, true
			}
		}
		if n, ok := parseGoIntLit(e.Y); ok {
			if d, ok := parseGoDurationWithPackage(e.X, isTimePackage); ok {
				return time.Duration(n) * d, true
			}
		}
	}
	if e.Op == token.ADD {
		if d1, ok1 := parseGoDurationWithPackage(e.X, isTimePackage); ok1 {
			if d2, ok2 := parseGoDurationWithPackage(e.Y, isTimePackage); ok2 {
				return d1 + d2, true
			}
		}
	}
	return 0, false
}

func parseGoDurationWithPackage(expr ast.Expr, isTimePackage func(*ast.Ident) bool) (time.Duration, bool) {
	if expr == nil {
		return 0, false
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.SelectorExpr:
		id, ok := ast.Unparen(e.X).(*ast.Ident)
		if !ok || !isTimePackage(id) {
			return 0, false
		}
		d, ok := goDurationUnitMap[e.Sel.Name]
		return d, ok
	case *ast.BinaryExpr:
		return parseGoDurationBinary(e, isTimePackage)
	case *ast.BasicLit:
		if e.Kind == token.INT && e.Value == "0" {
			return 0, true
		}
	}
	return 0, false
}

func parseGoIntLit(expr ast.Expr) (int64, bool) {
	if expr == nil {
		return 0, false
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		if e.Kind == token.INT {
			v, err := strconv.ParseInt(strings.ReplaceAll(e.Value, "_", ""), 0, 64)
			return v, err == nil
		}
	case *ast.UnaryExpr:
		if e.Op == token.SUB {
			if v, ok := parseGoIntLit(e.X); ok {
				return -v, true
			}
		}
	}
	return 0, false
}

func compositeFieldExpr(lit *ast.CompositeLit, field string) (ast.Expr, token.Pos, bool) {
	if lit == nil {
		return nil, token.NoPos, false
	}
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if k, ok := kv.Key.(*ast.Ident); ok && k.Name == field {
			return kv.Value, kv.Pos(), true
		}
	}
	return nil, token.NoPos, false
}

func unwrapCompositeLit(expr ast.Expr) *ast.CompositeLit {
	if expr == nil {
		return nil
	}
	e := ast.Unparen(expr)
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = ast.Unparen(u.X)
	}
	lit, _ := e.(*ast.CompositeLit)
	return lit
}

const (
	pgxFieldMaxConns uint8 = 1 << iota
	pgxFieldMinConns
	pgxFieldLife
	pgxFieldIdle
)

type goConnPoolInspector struct {
	env             goInspectEnv
	seenTransports  map[*ast.CompositeLit]bool
	pgxMaxConns     int64
	pgxMinConns     int64
	pgxMaxConnsLine int
	pgxMaxLife      time.Duration
	pgxMaxIdle      time.Duration
	pgxIdleLine     int
	pgxSeen         uint8
}

func (ins *goConnPoolInspector) inspectTransportReuse(tr *ast.CompositeLit, ln int) {
	if isOneShotLocalTransport(ins.env.fn, tr) {
		return
	}
	col := ins.env.fset.Position(tr.Pos()).Column
	if v, _, ok := compositeFieldExpr(tr, "DisableKeepAlives"); ok {
		if id, ok := ast.Unparen(v).(*ast.Ident); ok && id.Name == "true" {
			ins.env.add(SigNetConnPoolOrKeepAliveMissing, DomainNetworkLB, ins.env.sym, ln, ln, "advisory", "high",
				"http.Transport sets DisableKeepAlives: true, preventing connection pool reuse and causing TIME_WAIT exhaustion",
				"Enable HTTP keep-alive with tuned MaxIdleConnsPerHost, MaxConnsPerHost, and IdleConnTimeout.")
			ins.env.mark("go-http-transport-reuse", func(sig *HighLevelSignal) {
				sig.GoHTTPTransport = &GoHTTPTransportDeclaration{
					TransportAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col}, DisableKeepAlives: true,
				}
			})
			return
		}
	}
	_, _, hasPerHost := compositeFieldExpr(tr, "MaxIdleConnsPerHost")
	_, _, hasMaxConns := compositeFieldExpr(tr, "MaxConnsPerHost")
	_, _, hasIdleTimeout := compositeFieldExpr(tr, "IdleConnTimeout")
	if !hasPerHost && !hasMaxConns && !hasIdleTimeout {
		ins.env.add(SigNetConnPoolOrKeepAliveMissing, DomainNetworkLB, ins.env.sym, ln, ln, "advisory", "high",
			"http.Transport omits MaxIdleConnsPerHost, MaxConnsPerHost, and IdleConnTimeout (Go default MaxIdleConnsPerHost=2 causes connection churn under load)",
			"Set MaxIdleConnsPerHost, MaxConnsPerHost, and IdleConnTimeout explicitly (or clone http.DefaultTransport and tune pool fields).")
		ins.env.mark("go-http-transport-reuse", func(sig *HighLevelSignal) {
			sig.GoHTTPTransport = &GoHTTPTransportDeclaration{
				TransportAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col},
			}
		})
	}
}

func (ins *goConnPoolInspector) inspectTransportPoolInversion(tr *ast.CompositeLit, ln int) {
	maxIdleExpr, _, ok1 := compositeFieldExpr(tr, "MaxIdleConns")
	perHostExpr, pPos, ok2 := compositeFieldExpr(tr, "MaxIdleConnsPerHost")
	if !ok1 || !ok2 {
		return
	}
	maxIdle, okA := parseGoIntLit(maxIdleExpr)
	perHost, okB := parseGoIntLit(perHostExpr)
	if !okA || !okB || maxIdle <= 0 || perHost <= maxIdle {
		return
	}
	pLine := ins.env.fset.Position(pPos).Line
	ins.env.add(SigNetConnPoolOrKeepAliveMissing, DomainNetworkLB, ins.env.sym, pLine, pLine, "audit_required", "high",
		fmt.Sprintf("http.Transport pool inversion: MaxIdleConnsPerHost (%d) exceeds MaxIdleConns (%d)", perHost, maxIdle),
		"Ensure MaxIdleConns >= MaxIdleConnsPerHost so idle connections are not immediately evicted.")
	ins.env.mark("go-http-transport-reuse", func(sig *HighLevelSignal) {
		sig.GoHTTPTransport = &GoHTTPTransportDeclaration{
			TransportAnchor:        archfacts.Anchor{File: sig.File, Line: ln, Column: ins.env.fset.Position(tr.Pos()).Column},
			MaxIdleConnsPerHostSet: true,
		}
	})
}

type timeoutInversionSpec struct {
	signalID    string
	ln, col     int
	pos         token.Pos
	phaseName   string
	phaseText   string
	overallText string
	kind        string
	detail      string
	action      string
}

func (ins *goConnPoolInspector) emitTimeoutInversion(sp timeoutInversionSpec) {
	pLine := ins.env.fset.Position(sp.pos).Line
	ins.env.add(sp.signalID, DomainNetworkLB, ins.env.sym, pLine, pLine, "audit_required", "high", sp.detail, sp.action)
	ins.env.mark("go-timeout-inversion", func(sig *HighLevelSignal) {
		sig.GoTimeoutInversion = &GoTimeoutInversionDeclaration{
			TransportAnchor: archfacts.Anchor{File: sig.File, Line: sp.ln, Column: sp.col},
			PhaseName:       sp.phaseName, PhaseTimeoutText: sp.phaseText,
			OverallTimeoutText: sp.overallText, InversionKind: sp.kind,
		}
	})
}

func (ins *goConnPoolInspector) inspectTransportTimeouts(tr *ast.CompositeLit, ln int, clientTimeout time.Duration, overallTimeoutText string) {
	col := ins.env.fset.Position(tr.Pos()).Column
	for _, field := range []string{"ResponseHeaderTimeout", "TLSHandshakeTimeout", "ExpectContinueTimeout"} {
		v, pos, ok := compositeFieldExpr(tr, field)
		if !ok {
			continue
		}
		if d, okD := parseGoDurationExpr(v); okD && d >= clientTimeout {
			ins.emitTimeoutInversion(timeoutInversionSpec{
				signalID: SigNetConnPoolOrKeepAliveMissing, ln: ln, col: col, pos: pos,
				phaseName: field, phaseText: goNodeText(ins.env.fset, ins.env.src, v),
				overallText: overallTimeoutText, kind: "transport_phase_ge_client_overall",
				detail: "http.Client/Transport timeout inversion: " + field + " (" + d.String() + ") >= Client.Timeout (" + clientTimeout.String() + ")",
				action: "Set per-phase Transport timeouts strictly smaller than overall http.Client.Timeout.",
			})
		}
	}
	dialExpr, _, ok := compositeFieldExpr(tr, "DialContext")
	if !ok {
		return
	}
	ast.Inspect(dialExpr, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok || !isSelectorType(cl.Type, "net", "Dialer") {
			return true
		}
		if tv, pos, okT := compositeFieldExpr(cl, "Timeout"); okT {
			if d, okD := parseGoDurationExpr(tv); okD && d >= clientTimeout {
				ins.emitTimeoutInversion(timeoutInversionSpec{
					signalID: SigNetMissingTimeout, ln: ln, col: col, pos: pos,
					phaseName: "Dialer.Timeout", phaseText: goNodeText(ins.env.fset, ins.env.src, tv),
					overallText: overallTimeoutText, kind: "dialer_timeout_ge_client_overall",
					detail: fmt.Sprintf("http.Client/Transport timeout inversion: net.Dialer.Timeout (%s) >= Client.Timeout (%s)", d, clientTimeout),
					action: "Keep net.Dialer.Timeout strictly below overall http.Client.Timeout so dial failures fail fast.",
				})
			}
		}
		return false
	})
}

func (ins *goConnPoolInspector) inspectTransport(tr *ast.CompositeLit, clientTimeout time.Duration, hasClientTimeout bool, overallTimeoutText string) {
	if tr == nil || ins.seenTransports[tr] {
		return
	}
	ins.seenTransports[tr] = true
	ln := ins.env.fset.Position(tr.Pos()).Line
	ins.inspectTransportReuse(tr, ln)
	ins.inspectTransportPoolInversion(tr, ln)
	if hasClientTimeout && clientTimeout > 0 {
		ins.inspectTransportTimeouts(tr, ln, clientTimeout, overallTimeoutText)
	}
}

func (ins *goConnPoolInspector) inspectHTTPClient(node *ast.CompositeLit) {
	ln := ins.env.fset.Position(node.Pos()).Line
	timeoutExpr, _, hasTimeout := compositeFieldExpr(node, "Timeout")
	clientTimeout, parsedClientTimeout := parseGoDurationExpr(timeoutExpr)
	overallTimeoutText := ""
	if hasTimeout {
		overallTimeoutText = goNodeText(ins.env.fset, ins.env.src, timeoutExpr)
	} else {
		ins.env.add(SigNetMissingTimeout, DomainNetworkLB, ins.env.sym, ln, ln, "audit_required", "high",
			"http.Client constructed without explicit Timeout risks hung sockets and worker starvation",
			"Configure explicit Timeout (and Transport Dial/TLS/ResponseHeaderTimeout) plus request ctx deadline.")
	}
	if trExpr, _, hasTr := compositeFieldExpr(node, "Transport"); hasTr {
		if trLit := unwrapCompositeLit(trExpr); trLit != nil && isSelectorType(trLit.Type, "http", "Transport") {
			ins.inspectTransport(trLit, clientTimeout, hasTimeout && parsedClientTimeout, overallTimeoutText)
		}
	}
}

func (ins *goConnPoolInspector) inspectRedisOptions(node *ast.CompositeLit) {
	ln := ins.env.fset.Position(node.Pos()).Line
	poolExpr, _, hasPool := compositeFieldExpr(node, "PoolSize")
	minIdleExpr, minPos, hasMinIdle := compositeFieldExpr(node, "MinIdleConns")
	_, _, hasDial := compositeFieldExpr(node, "DialTimeout")
	_, _, hasRead := compositeFieldExpr(node, "ReadTimeout")
	_, _, hasWrite := compositeFieldExpr(node, "WriteTimeout")
	if !hasPool && !hasDial && !hasRead && !hasWrite {
		ins.env.add(SigNetConnPoolOrKeepAliveMissing, DomainNetworkLB, ins.env.sym, ln, ln, "audit_required", "high",
			"redis.Options omits PoolSize and Dial/Read/Write timeouts (defaults risk pool starvation or hung sockets)",
			"Set PoolSize, MinIdleConns, DialTimeout, ReadTimeout, and WriteTimeout explicitly.")
	}
	if hasPool && hasMinIdle {
		if ps, ok1 := parseGoIntLit(poolExpr); ok1 && ps > 0 {
			if mi, ok2 := parseGoIntLit(minIdleExpr); ok2 && mi > ps {
				pLine := ins.env.fset.Position(minPos).Line
				ins.env.add(SigNetConnPoolOrKeepAliveMissing, DomainNetworkLB, ins.env.sym, pLine, pLine, "audit_required", "high",
					fmt.Sprintf("redis.Options pool inversion: MinIdleConns (%d) exceeds PoolSize (%d)", mi, ps),
					"Ensure MinIdleConns <= PoolSize.")
			}
		}
	}
}

func (ins *goConnPoolInspector) recordPgxAssign(node *ast.AssignStmt) {
	if len(node.Lhs) != 1 || len(node.Rhs) != 1 {
		return
	}
	sel, ok := ast.Unparen(node.Lhs[0]).(*ast.SelectorExpr)
	if !ok {
		return
	}
	switch sel.Sel.Name {
	case "MaxConns", "MinConns":
		ins.recordPgxIntSetting(sel.Sel.Name, node)
	case "MaxConnLifetime", "MaxConnIdleTime":
		ins.recordPgxDurSetting(sel.Sel.Name, node)
	}
}

func (ins *goConnPoolInspector) recordPgxIntSetting(field string, node *ast.AssignStmt) {
	v, ok := parseGoIntLit(node.Rhs[0])
	if !ok {
		return
	}
	if field == "MaxConns" {
		ins.pgxMaxConns, ins.pgxMaxConnsLine = v, ins.env.fset.Position(node.Pos()).Line
		ins.pgxSeen |= pgxFieldMaxConns
	} else {
		ins.pgxMinConns = v
		ins.pgxSeen |= pgxFieldMinConns
	}
}

func (ins *goConnPoolInspector) recordPgxDurSetting(field string, node *ast.AssignStmt) {
	d, ok := parseGoDurationExpr(node.Rhs[0])
	if !ok {
		return
	}
	if field == "MaxConnLifetime" {
		ins.pgxMaxLife = d
		ins.pgxSeen |= pgxFieldLife
	} else {
		ins.pgxMaxIdle, ins.pgxIdleLine = d, ins.env.fset.Position(node.Pos()).Line
		ins.pgxSeen |= pgxFieldIdle
	}
}

func (ins *goConnPoolInspector) inspectPoolCall(node *ast.CallExpr) {
	sel, ok := ast.Unparen(node.Fun).(*ast.SelectorExpr)
	if !ok {
		return
	}
	id, ok := ast.Unparen(sel.X).(*ast.Ident)
	if !ok {
		return
	}
	ln := ins.env.fset.Position(node.Pos()).Line
	if id.Name == "sql" && sel.Sel.Name == "Open" {
		if !strings.Contains(ins.env.bodyText, "SetMaxOpenConns") && !strings.Contains(ins.env.bodyText, "SetConnMaxLifetime") {
			ins.env.add(SigNetConnPoolOrKeepAliveMissing, DomainNetworkLB, ins.env.sym, ln, ln, "audit_required", "medium",
				"sql.Open without SetMaxOpenConns/SetConnMaxLifetime leaves DB connection pool unbounded",
				"Configure SetMaxOpenConns, SetMaxIdleConns, and SetConnMaxLifetime explicitly.")
		}
		return
	}
	if id.Name == "pgxpool" {
		ins.inspectPgxPoolCall(sel.Sel.Name, ln)
	}
}

func (ins *goConnPoolInspector) inspectPgxPoolCall(method string, ln int) {
	if method == "New" {
		ins.env.add(SigNetConnPoolOrKeepAliveMissing, DomainNetworkLB, ins.env.sym, ln, ln, "audit_required", "high",
			"pgxpool.New uses default pool sizing without ParseConfig + MaxConns/MaxConnLifetime/MaxConnIdleTime tuning",
			"Use pgxpool.ParseConfig + explicit MaxConns, MinConns, MaxConnLifetime, MaxConnIdleTime, and pgxpool.NewWithConfig.")
	} else if method == "ParseConfig" && !hasAnySubstring(ins.env.bodyText, []string{"MaxConns", "MaxConnLifetime", "MaxConnIdleTime"}) {
		ins.env.add(SigNetConnPoolOrKeepAliveMissing, DomainNetworkLB, ins.env.sym, ln, ln, "audit_required", "high",
			"pgxpool.ParseConfig result does not configure MaxConns, MaxConnLifetime, or MaxConnIdleTime",
			"Tune cfg.MaxConns, cfg.MinConns, cfg.MaxConnLifetime, and cfg.MaxConnIdleTime before NewWithConfig.")
	}
}

func (ins *goConnPoolInspector) inspectCompositeLitNode(node *ast.CompositeLit) {
	if isSelectorType(node.Type, "http", "Client") {
		ins.inspectHTTPClient(node)
	} else if isSelectorType(node.Type, "http", "Transport") {
		ins.inspectTransport(node, 0, false, "")
	} else if isSelectorType(node.Type, "redis", "Options") || isSelectorType(node.Type, "redis", "UniversalOptions") || isSelectorType(node.Type, "redis", "FailoverOptions") {
		ins.inspectRedisOptions(node)
	}
}

func (ins *goConnPoolInspector) inspectPgxBounds(env goInspectEnv) {
	if ins.pgxSeen&(pgxFieldMaxConns|pgxFieldMinConns) == (pgxFieldMaxConns|pgxFieldMinConns) && ins.pgxMaxConns > 0 && ins.pgxMinConns > ins.pgxMaxConns {
		env.add(SigNetConnPoolOrKeepAliveMissing, DomainNetworkLB, env.sym, ins.pgxMaxConnsLine, ins.pgxMaxConnsLine, "audit_required", "high",
			fmt.Sprintf("pgxpool inversion: MinConns (%d) exceeds MaxConns (%d)", ins.pgxMinConns, ins.pgxMaxConns),
			"Ensure MinConns <= MaxConns.")
	}
	if ins.pgxSeen&(pgxFieldLife|pgxFieldIdle) == (pgxFieldLife|pgxFieldIdle) && ins.pgxMaxLife > 0 && ins.pgxMaxIdle > ins.pgxMaxLife {
		env.add(SigNetConnPoolOrKeepAliveMissing, DomainNetworkLB, env.sym, ins.pgxIdleLine, ins.pgxIdleLine, "audit_required", "high",
			fmt.Sprintf("pgxpool timeout inversion: MaxConnIdleTime (%s) exceeds MaxConnLifetime (%s)", ins.pgxMaxIdle, ins.pgxMaxLife),
			"Ensure MaxConnIdleTime <= MaxConnLifetime.")
	}
}

// inspectGoConnPoolSignals detects missing connection pool bounds and timeout inversions across
// database/sql, pgxpool, go-redis, and net/http Transport/Client configurations.
func inspectGoConnPoolSignals(env goInspectEnv) {
	ins := &goConnPoolInspector{
		env:            env,
		seenTransports: make(map[*ast.CompositeLit]bool),
	}
	ast.Inspect(env.fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			ins.inspectCompositeLitNode(node)
		case *ast.AssignStmt:
			ins.recordPgxAssign(node)
		case *ast.CallExpr:
			ins.inspectPoolCall(node)
		}
		return true
	})

	inspectGoSQLPoolSettings(env.fset, env.fn, env.sym, env.imports, env.add, env.decorate)
	ins.inspectPgxBounds(env)
}
