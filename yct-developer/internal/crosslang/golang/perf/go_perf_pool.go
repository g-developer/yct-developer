package perf

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strings"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

const (
	pgxFieldMaxConns uint8 = 1 << iota
	pgxFieldMinConns
	pgxFieldLife
	pgxFieldIdle
)

type goConnPoolInspector struct {
	env             astutil.GoInspectEnv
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
	if astutil.IsOneShotLocalTransport(ins.env.Fn, tr) {
		return
	}
	col := ins.env.Fset.Position(tr.Pos()).Column
	if v, _, ok := astutil.CompositeFieldExpr(tr, "DisableKeepAlives"); ok {
		if id, ok := ast.Unparen(v).(*ast.Ident); ok && id.Name == "true" {
			ins.env.Add(protocol.SigNetConnPoolOrKeepAliveMissing, protocol.DomainNetworkLB, ins.env.Sym, ln, ln, "advisory", "high",
				"http.Transport sets DisableKeepAlives: true, preventing connection pool reuse and causing TIME_WAIT exhaustion",
				"Enable HTTP keep-alive with tuned MaxIdleConnsPerHost, MaxConnsPerHost, and IdleConnTimeout.")
			ins.env.Mark("go-http-transport-reuse", func(sig *protocol.HighLevelSignal) {
				sig.GoHTTPTransport = &protocol.GoHTTPTransportDeclaration{
					TransportAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col}, DisableKeepAlives: true,
				}
			})
			return
		}
	}
	_, _, hasPerHost := astutil.CompositeFieldExpr(tr, "MaxIdleConnsPerHost")
	_, _, hasMaxConns := astutil.CompositeFieldExpr(tr, "MaxConnsPerHost")
	_, _, hasIdleTimeout := astutil.CompositeFieldExpr(tr, "IdleConnTimeout")
	if !hasPerHost && !hasMaxConns && !hasIdleTimeout {
		ins.env.Add(protocol.SigNetConnPoolOrKeepAliveMissing, protocol.DomainNetworkLB, ins.env.Sym, ln, ln, "advisory", "high",
			"http.Transport omits MaxIdleConnsPerHost, MaxConnsPerHost, and IdleConnTimeout (Go default MaxIdleConnsPerHost=2 causes connection churn under load)",
			"Set MaxIdleConnsPerHost, MaxConnsPerHost, and IdleConnTimeout explicitly (or clone http.DefaultTransport and tune pool fields).")
		ins.env.Mark("go-http-transport-reuse", func(sig *protocol.HighLevelSignal) {
			sig.GoHTTPTransport = &protocol.GoHTTPTransportDeclaration{
				TransportAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col},
			}
		})
	}
}

func (ins *goConnPoolInspector) inspectTransportPoolInversion(tr *ast.CompositeLit, ln int) {
	maxIdleExpr, _, ok1 := astutil.CompositeFieldExpr(tr, "MaxIdleConns")
	perHostExpr, pPos, ok2 := astutil.CompositeFieldExpr(tr, "MaxIdleConnsPerHost")
	if !ok1 || !ok2 {
		return
	}
	maxIdle, okA := astutil.ParseGoIntLit(maxIdleExpr)
	perHost, okB := astutil.ParseGoIntLit(perHostExpr)
	if !okA || !okB || maxIdle <= 0 || perHost <= maxIdle {
		return
	}
	pLine := ins.env.Fset.Position(pPos).Line
	ins.env.Add(protocol.SigNetConnPoolOrKeepAliveMissing, protocol.DomainNetworkLB, ins.env.Sym, pLine, pLine, "audit_required", "high",
		fmt.Sprintf("http.Transport pool inversion: MaxIdleConnsPerHost (%d) exceeds MaxIdleConns (%d)", perHost, maxIdle),
		"Ensure MaxIdleConns >= MaxIdleConnsPerHost so idle connections are not immediately evicted.")
	ins.env.Mark("go-http-transport-reuse", func(sig *protocol.HighLevelSignal) {
		sig.GoHTTPTransport = &protocol.GoHTTPTransportDeclaration{
			TransportAnchor:        archfacts.Anchor{File: sig.File, Line: ln, Column: ins.env.Fset.Position(tr.Pos()).Column},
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
	pLine := ins.env.Fset.Position(sp.pos).Line
	ins.env.Add(sp.signalID, protocol.DomainNetworkLB, ins.env.Sym, pLine, pLine, "audit_required", "high", sp.detail, sp.action)
	ins.env.Mark("go-timeout-inversion", func(sig *protocol.HighLevelSignal) {
		sig.GoTimeoutInversion = &protocol.GoTimeoutInversionDeclaration{
			TransportAnchor: archfacts.Anchor{File: sig.File, Line: sp.ln, Column: sp.col},
			PhaseName:       sp.phaseName, PhaseTimeoutText: sp.phaseText,
			OverallTimeoutText: sp.overallText, InversionKind: sp.kind,
		}
	})
}

func (ins *goConnPoolInspector) inspectTransportTimeouts(tr *ast.CompositeLit, ln int, clientTimeout time.Duration, overallTimeoutText string) {
	col := ins.env.Fset.Position(tr.Pos()).Column
	for _, field := range []string{"ResponseHeaderTimeout", "TLSHandshakeTimeout", "ExpectContinueTimeout"} {
		v, pos, ok := astutil.CompositeFieldExpr(tr, field)
		if !ok {
			continue
		}
		if d, okD := astutil.ParseGoDurationExpr(v); okD && d >= clientTimeout {
			ins.emitTimeoutInversion(timeoutInversionSpec{
				signalID: protocol.SigNetConnPoolOrKeepAliveMissing, ln: ln, col: col, pos: pos,
				phaseName: field, phaseText: protocol.GoNodeText(ins.env.Fset, ins.env.Src, v),
				overallText: overallTimeoutText, kind: "transport_phase_ge_client_overall",
				detail: "http.Client/Transport timeout inversion: " + field + " (" + d.String() + ") >= Client.Timeout (" + clientTimeout.String() + ")",
				action: "Set per-phase Transport timeouts strictly smaller than overall http.Client.Timeout.",
			})
		}
	}
	dialExpr, _, ok := astutil.CompositeFieldExpr(tr, "DialContext")
	if !ok {
		return
	}
	ast.Inspect(dialExpr, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok || !astutil.IsSelectorType(cl.Type, "net", "Dialer") {
			return true
		}
		if tv, pos, okT := astutil.CompositeFieldExpr(cl, "Timeout"); okT {
			if d, okD := astutil.ParseGoDurationExpr(tv); okD && d >= clientTimeout {
				ins.emitTimeoutInversion(timeoutInversionSpec{
					signalID: protocol.SigNetMissingTimeout, ln: ln, col: col, pos: pos,
					phaseName: "Dialer.Timeout", phaseText: protocol.GoNodeText(ins.env.Fset, ins.env.Src, tv),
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
	ln := ins.env.Fset.Position(tr.Pos()).Line
	ins.inspectTransportReuse(tr, ln)
	ins.inspectTransportPoolInversion(tr, ln)
	if hasClientTimeout && clientTimeout > 0 {
		ins.inspectTransportTimeouts(tr, ln, clientTimeout, overallTimeoutText)
	}
}

func (ins *goConnPoolInspector) inspectHTTPClient(node *ast.CompositeLit) {
	ln := ins.env.Fset.Position(node.Pos()).Line
	timeoutExpr, _, hasTimeout := astutil.CompositeFieldExpr(node, "Timeout")
	clientTimeout, parsedClientTimeout := astutil.ParseGoDurationExpr(timeoutExpr)
	overallTimeoutText := ""
	if hasTimeout {
		overallTimeoutText = protocol.GoNodeText(ins.env.Fset, ins.env.Src, timeoutExpr)
	} else {
		ins.env.Add(protocol.SigNetMissingTimeout, protocol.DomainNetworkLB, ins.env.Sym, ln, ln, "audit_required", "high",
			"http.Client constructed without explicit Timeout risks hung sockets and worker starvation",
			"Configure explicit Timeout (and Transport Dial/TLS/ResponseHeaderTimeout) plus request ctx deadline.")
	}
	if trExpr, _, hasTr := astutil.CompositeFieldExpr(node, "Transport"); hasTr {
		if trLit := astutil.UnwrapCompositeLit(trExpr); trLit != nil && astutil.IsSelectorType(trLit.Type, "http", "Transport") {
			ins.inspectTransport(trLit, clientTimeout, hasTimeout && parsedClientTimeout, overallTimeoutText)
		}
	}
}

func (ins *goConnPoolInspector) inspectRedisOptions(node *ast.CompositeLit) {
	ln := ins.env.Fset.Position(node.Pos()).Line
	poolExpr, _, hasPool := astutil.CompositeFieldExpr(node, "PoolSize")
	minIdleExpr, minPos, hasMinIdle := astutil.CompositeFieldExpr(node, "MinIdleConns")
	_, _, hasDial := astutil.CompositeFieldExpr(node, "DialTimeout")
	_, _, hasRead := astutil.CompositeFieldExpr(node, "ReadTimeout")
	_, _, hasWrite := astutil.CompositeFieldExpr(node, "WriteTimeout")
	if !hasPool && !hasDial && !hasRead && !hasWrite {
		ins.env.Add(protocol.SigNetConnPoolOrKeepAliveMissing, protocol.DomainNetworkLB, ins.env.Sym, ln, ln, "audit_required", "high",
			"redis.Options omits PoolSize and Dial/Read/Write timeouts (defaults risk pool starvation or hung sockets)",
			"Set PoolSize, MinIdleConns, DialTimeout, ReadTimeout, and WriteTimeout explicitly.")
	}
	if hasPool && hasMinIdle {
		if ps, ok1 := astutil.ParseGoIntLit(poolExpr); ok1 && ps > 0 {
			if mi, ok2 := astutil.ParseGoIntLit(minIdleExpr); ok2 && mi > ps {
				pLine := ins.env.Fset.Position(minPos).Line
				ins.env.Add(protocol.SigNetConnPoolOrKeepAliveMissing, protocol.DomainNetworkLB, ins.env.Sym, pLine, pLine, "audit_required", "high",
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
	v, ok := astutil.ParseGoIntLit(node.Rhs[0])
	if !ok {
		return
	}
	if field == "MaxConns" {
		ins.pgxMaxConns, ins.pgxMaxConnsLine = v, ins.env.Fset.Position(node.Pos()).Line
		ins.pgxSeen |= pgxFieldMaxConns
	} else {
		ins.pgxMinConns = v
		ins.pgxSeen |= pgxFieldMinConns
	}
}

func (ins *goConnPoolInspector) recordPgxDurSetting(field string, node *ast.AssignStmt) {
	d, ok := astutil.ParseGoDurationExpr(node.Rhs[0])
	if !ok {
		return
	}
	if field == "MaxConnLifetime" {
		ins.pgxMaxLife = d
		ins.pgxSeen |= pgxFieldLife
	} else {
		ins.pgxMaxIdle, ins.pgxIdleLine = d, ins.env.Fset.Position(node.Pos()).Line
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
	ln := ins.env.Fset.Position(node.Pos()).Line
	if id.Name == "sql" && sel.Sel.Name == "Open" {
		if !strings.Contains(ins.env.BodyText, "SetMaxOpenConns") && !strings.Contains(ins.env.BodyText, "SetConnMaxLifetime") {
			ins.env.Add(protocol.SigNetConnPoolOrKeepAliveMissing, protocol.DomainNetworkLB, ins.env.Sym, ln, ln, "audit_required", "medium",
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
		ins.env.Add(protocol.SigNetConnPoolOrKeepAliveMissing, protocol.DomainNetworkLB, ins.env.Sym, ln, ln, "audit_required", "high",
			"pgxpool.New uses default pool sizing without ParseConfig + MaxConns/MaxConnLifetime/MaxConnIdleTime tuning",
			"Use pgxpool.ParseConfig + explicit MaxConns, MinConns, MaxConnLifetime, MaxConnIdleTime, and pgxpool.NewWithConfig.")
	} else if method == "ParseConfig" && !protocol.HasAnySubstring(ins.env.BodyText, []string{"MaxConns", "MaxConnLifetime", "MaxConnIdleTime"}) {
		ins.env.Add(protocol.SigNetConnPoolOrKeepAliveMissing, protocol.DomainNetworkLB, ins.env.Sym, ln, ln, "audit_required", "high",
			"pgxpool.ParseConfig result does not configure MaxConns, MaxConnLifetime, or MaxConnIdleTime",
			"Tune cfg.MaxConns, cfg.MinConns, cfg.MaxConnLifetime, and cfg.MaxConnIdleTime before NewWithConfig.")
	}
}

func (ins *goConnPoolInspector) inspectCompositeLitNode(node *ast.CompositeLit) {
	if astutil.IsSelectorType(node.Type, "http", "Client") {
		ins.inspectHTTPClient(node)
	} else if astutil.IsSelectorType(node.Type, "http", "Transport") {
		ins.inspectTransport(node, 0, false, "")
	} else if astutil.IsSelectorType(node.Type, "redis", "Options") || astutil.IsSelectorType(node.Type, "redis", "UniversalOptions") || astutil.IsSelectorType(node.Type, "redis", "FailoverOptions") {
		ins.inspectRedisOptions(node)
	}
}

func (ins *goConnPoolInspector) inspectPgxBounds(env astutil.GoInspectEnv) {
	if ins.pgxSeen&(pgxFieldMaxConns|pgxFieldMinConns) == (pgxFieldMaxConns|pgxFieldMinConns) && ins.pgxMaxConns > 0 && ins.pgxMinConns > ins.pgxMaxConns {
		env.Add(protocol.SigNetConnPoolOrKeepAliveMissing, protocol.DomainNetworkLB, env.Sym, ins.pgxMaxConnsLine, ins.pgxMaxConnsLine, "audit_required", "high",
			fmt.Sprintf("pgxpool inversion: MinConns (%d) exceeds MaxConns (%d)", ins.pgxMinConns, ins.pgxMaxConns),
			"Ensure MinConns <= MaxConns.")
	}
	if ins.pgxSeen&(pgxFieldLife|pgxFieldIdle) == (pgxFieldLife|pgxFieldIdle) && ins.pgxMaxLife > 0 && ins.pgxMaxIdle > ins.pgxMaxLife {
		env.Add(protocol.SigNetConnPoolOrKeepAliveMissing, protocol.DomainNetworkLB, env.Sym, ins.pgxIdleLine, ins.pgxIdleLine, "audit_required", "high",
			fmt.Sprintf("pgxpool timeout inversion: MaxConnIdleTime (%s) exceeds MaxConnLifetime (%s)", ins.pgxMaxIdle, ins.pgxMaxLife),
			"Ensure MaxConnIdleTime <= MaxConnLifetime.")
	}
}

// inspectGoConnPoolSignals detects missing connection pool bounds and timeout inversions across
// database/sql, pgxpool, go-redis, and net/http Transport/Client configurations.
func InspectGoConnPoolSignals(env astutil.GoInspectEnv) {
	ins := &goConnPoolInspector{
		env:            env,
		seenTransports: make(map[*ast.CompositeLit]bool),
	}
	ast.Inspect(env.Fn.Body, func(n ast.Node) bool {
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

	InspectGoSQLPoolSettings(env.Fset, env.Fn, env.Sym, env.Imports, env.Add, env.Decorate)
	ins.inspectPgxBounds(env)
}
