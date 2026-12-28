package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"
)

// ConcreteTypeBranch records a bounded comparison at method entry.
type ConcreteTypeBranch struct {
	Source, Abstraction BoundaryEntity
	Anchors             []Anchor
	Reason              string
	Field               InterfaceField
	Witnesses           []ConcreteTypeWrite
}

type ConcreteTypeWrite struct {
	Type                    BoundaryEntity
	CaseAt, TypeAt, WriteAt Anchor
	Value                   string
}

type concreteBranchProver struct {
	root         string
	declarations map[*types.TypeName]Anchor
	state        map[*types.Var]Anchor
	writes       map[string][]stateAssignment
	domain       map[string]bool
}

func concreteTypeBranches(root string, functions map[string]functionSource, declarations map[*types.TypeName]Anchor, writes map[string][]stateAssignment, roles []PackageRoleInference) []ConcreteTypeBranch {
	domain := make(map[string]bool, len(roles))
	for _, role := range roles {
		domain[role.Package] = role.Role == "domain"
	}
	state := make(map[*types.Var]Anchor)
	sources := orderedFunctions(functions)
	for _, src := range sources {
		if domain[src.pkg.PkgPath] {
			recordReachableStateFields(root, src, writes[src.fn.FullName()], state)
		}
	}
	prover := concreteBranchProver{root: root, declarations: declarations, state: state, writes: writes, domain: domain}
	out := make([]ConcreteTypeBranch, 0, len(sources))
	for _, src := range sources {
		out = append(out, prover.inspectFunction(src)...)
	}
	return out
}

func (p concreteBranchProver) inspectFunction(src functionSource) []ConcreteTypeBranch {
	body := concreteBranchEntry(src.decl.Body.List)
	var out []ConcreteTypeBranch
	ast.Inspect(src.decl.Body, func(node ast.Node) bool {
		if _, isLit := node.(*ast.FuncLit); isLit {
			return false
		}
		sw, ok := node.(*ast.TypeSwitchStmt)
		if !ok {
			return true
		}
		fact, iface := concreteTypeSwitch(p.root, src, sw, p.declarations)
		if iface == nil {
			return true
		}
		p.evaluateSwitchFact(src, body, sw, iface, &fact)
		out = append(out, fact)
		return true
	})
	return out
}

func (p concreteBranchProver) evaluateSwitchFact(src functionSource, body []ast.Stmt, sw *ast.TypeSwitchStmt, iface *types.Interface, fact *ConcreteTypeBranch) {
	if fact.Reason != "" {
		return
	}
	if reason := p.invalidSwitchContextReason(src, body, sw); reason != "" {
		fact.Reason = reason
		return
	}
	proveConcreteTypeWrites(concreteTypeWriteRequest{
		root:         p.root,
		src:          src,
		sw:           sw,
		iface:        iface,
		declarations: p.declarations,
		state:        p.state,
		writes:       stateWritesByAnchor(p.writes[src.fn.FullName()]),
		fact:         fact,
	})
}

func (p concreteBranchProver) invalidSwitchContextReason(src functionSource, body []ast.Stmt, sw *ast.TypeSwitchStmt) string {
	if !p.domain[src.pkg.PkgPath] {
		return "unproven_core_package_role"
	}
	if len(body) == 0 || body[0] != sw || sw.Init != nil || !linearEntry(src) {
		return "unproven_type_switch_entry"
	}
	if src.fn.Signature().TypeParams().Len() != 0 || src.fn.Signature().RecvTypeParams().Len() != 0 {
		return "unsupported_generic_type_switch"
	}
	if !preservesBranchWrites(src.pkg.TypesInfo, body[1:]) {
		return "unproven_final_receiver_state"
	}
	return ""
}

func concreteBranchEntry(body []ast.Stmt) []ast.Stmt {
	start := 0
	for start < len(body) {
		if _, empty := body[start].(*ast.EmptyStmt); !empty && !emptyLocalDeclaration(body[start]) {
			break
		}
		start++
	}
	return body[start:]
}

func preservesBranchWrites(info *types.Info, tail []ast.Stmt) bool {
	for _, stmt := range tail {
		if _, empty := stmt.(*ast.EmptyStmt); empty {
			continue
		}
		ret, isRet := stmt.(*ast.ReturnStmt)
		if !isRet || !hasConstantReturnValues(info, ret.Results) {
			return false
		}
	}
	return true
}

func hasConstantReturnValues(info *types.Info, results []ast.Expr) bool {
	for _, result := range results {
		if info.Types[result].Value == nil {
			return false
		}
	}
	return true
}

func stateWritesByAnchor(writes []stateAssignment) map[Anchor]stateAssignment {
	byAnchor := make(map[Anchor]stateAssignment, len(writes))
	for _, write := range writes {
		byAnchor[*write.WriteAt] = write
	}
	return byAnchor
}

func recordReachableStateFields(root string, src functionSource, writes []stateAssignment, state map[*types.Var]Anchor) {
	body := concreteBranchEntry(src.decl.Body.List)
	if len(body) == 0 || len(writes) == 0 {
		return
	}
	sw, ok := body[0].(*ast.SwitchStmt)
	if !ok || sw.Init != nil || sw.Tag == nil {
		return
	}
	field, object := directStateField(src, sw.Tag)
	if field == nil || object != src.fn.Signature().Recv() || state[field].File != "" || !linearEntry(src) {
		return
	}
	recordSwitchStateFieldWrite(concreteSwitchWriteCtx{
		root: root, src: src, byAnchor: stateWritesByAnchor(writes), object: object, field: field, state: state,
	}, sw)
}

type concreteSwitchWriteCtx struct {
	root     string
	src      functionSource
	byAnchor map[Anchor]stateAssignment
	object   *types.Var
	field    *types.Var
	state    map[*types.Var]Anchor
}

func recordSwitchStateFieldWrite(ctx concreteSwitchWriteCtx, sw *ast.SwitchStmt) {
	seen := make(map[string]bool)
	for _, stmt := range sw.Body.List {
		clause, ok := stmt.(*ast.CaseClause)
		if !ok {
			return
		}
		matched, stop := recordClauseStateFieldWrite(ctx, clause, seen)
		if matched || stop {
			return
		}
	}
}

func recordClauseStateFieldWrite(ctx concreteSwitchWriteCtx, clause *ast.CaseClause, seen map[string]bool) (matched, stop bool) {
	info := ctx.src.pkg.TypesInfo
	for _, item := range clause.List {
		from := info.Types[item].Value
		if from == nil {
			return false, true
		}
		value := from.ExactString()
		if len(clause.List) == 1 && !seen[value] {
			write, to := concreteCaseWrite(ctx.root, ctx.src, clause, ctx.byAnchor)
			if write.object == ctx.object && write.field == ctx.field && write.From != nil && write.To != nil && value != to {
				ctx.state[ctx.field] = *write.WriteAt
				return true, false
			}
		}
		seen[value] = true
	}
	return false, false
}

func concreteTypeSwitch(root string, src functionSource, sw *ast.TypeSwitchStmt, declarations map[*types.TypeName]Anchor) (ConcreteTypeBranch, *types.Interface) {
	expr := typeSwitchExpr(sw)
	assertion, ok := ast.Unparen(expr).(*ast.TypeAssertExpr)
	if !ok {
		return ConcreteTypeBranch{}, nil
	}
	info := src.pkg.TypesInfo
	typ := info.TypeOf(assertion.X)
	if typ == nil {
		return ConcreteTypeBranch{}, nil
	}
	iface, ok := typ.Underlying().(*types.Interface)
	if !ok || iface.NumMethods() == 0 || !switchHasConcreteCase(info, sw.Body.List) {
		return ConcreteTypeBranch{}, nil
	}
	return buildConcreteTypeBranchFact(root, src, sw, typ, assertion.X, declarations), iface
}

func typeSwitchExpr(sw *ast.TypeSwitchStmt) ast.Expr {
	switch guard := sw.Assign.(type) {
	case *ast.ExprStmt:
		return guard.X
	case *ast.AssignStmt:
		return guard.Rhs[0]
	default:
		return nil
	}
}

func switchHasConcreteCase(info *types.Info, stmts []ast.Stmt) bool {
	for _, stmt := range stmts {
		clause, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		for _, item := range clause.List {
			if t := info.Types[item]; t.IsType() && !types.IsInterface(t.Type) {
				return true
			}
		}
	}
	return false
}

func buildConcreteTypeBranchFact(root string, src functionSource, sw *ast.TypeSwitchStmt, typ types.Type, target ast.Expr, declarations map[*types.TypeName]Anchor) ConcreteTypeBranch {
	fact := ConcreteTypeBranch{
		Source:  boundaryFunction(src),
		Anchors: []Anchor{exprAnchor(root, src, sw)},
	}
	if named := namedType(typ); named != nil {
		if at := declarations[named.Obj()]; at.File != "" {
			fact.Abstraction = BoundaryEntity{"Interface", typeID(named), named.Obj().Pkg().Path()}
			fact.Anchors = append(fact.Anchors, at)
		}
	}
	param, _ := identObject(src, target).(*types.Var)
	if fact.Abstraction.Name == "" {
		fact.Reason = "unproven_first_party_abstraction"
	} else if param == nil || !isParameter(src.fn, param) {
		fact.Reason = "unproven_abstraction_parameter"
	} else {
		fact.Anchors = append(fact.Anchors, anchor(root, src.pkg.Fset, param.Pos()))
	}
	return fact
}

type concreteTypeWriteRequest struct {
	root         string
	src          functionSource
	sw           *ast.TypeSwitchStmt
	iface        *types.Interface
	declarations map[*types.TypeName]Anchor
	state        map[*types.Var]Anchor
	writes       map[Anchor]stateAssignment
	fact         *ConcreteTypeBranch
}

type witnessedTypeWrite struct {
	ConcreteTypeWrite
	kind *types.TypeName
}

type typeFieldWitnessTracker struct {
	first            *witnessedTypeWrite
	sameValOtherKind *witnessedTypeWrite
	diffVal          *witnessedTypeWrite
}

func (tr *typeFieldWitnessTracker) firstConflict(w witnessedTypeWrite) (witnessedTypeWrite, bool) {
	for _, slot := range []*witnessedTypeWrite{tr.first, tr.sameValOtherKind, tr.diffVal} {
		if slot != nil && slot.kind != w.kind && slot.Value != w.Value {
			return *slot, true
		}
	}
	return witnessedTypeWrite{}, false
}

func (tr *typeFieldWitnessTracker) checkAndRecord(w witnessedTypeWrite) (witnessedTypeWrite, bool) {
	if tr.first == nil {
		cp := w
		tr.first = &cp
		return witnessedTypeWrite{}, false
	}
	if prev, ok := tr.firstConflict(w); ok {
		return prev, true
	}
	cp := w
	if w.Value == tr.first.Value {
		if w.kind != tr.first.kind && tr.sameValOtherKind == nil {
			tr.sameValOtherKind = &cp
		}
	} else if tr.diffVal == nil {
		tr.diffVal = &cp
	}
	return witnessedTypeWrite{}, false
}

func proveConcreteTypeWrites(req concreteTypeWriteRequest) {
	recv, owner, reason := resolveConcreteReceiverOwner(req.src, req.declarations)
	if reason != "" {
		req.fact.Reason = reason
		return
	}
	byField := make(map[*types.Var]*typeFieldWitnessTracker)
	earlierInterfaces := make([]*types.Interface, 0, len(req.sw.Body.List))
	for _, stmt := range req.sw.Body.List {
		clause, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		clauseInterfaces, matched := matchClauseConcreteWrites(req, recv, owner, clause, earlierInterfaces, byField)
		if matched {
			return
		}
		earlierInterfaces = append(earlierInterfaces, clauseInterfaces...)
	}
	req.fact.Reason = "unproven_distinct_receiver_state_writes"
}

func resolveConcreteReceiverOwner(src functionSource, declarations map[*types.TypeName]Anchor) (*types.Var, *types.Named, string) {
	recv := src.fn.Signature().Recv()
	if recv == nil {
		return nil, nil, "unproven_core_receiver"
	}
	owner := objectType(recv.Type())
	if owner == nil || declarations[owner.Obj()].File == "" {
		return nil, nil, "unproven_core_receiver"
	}
	return recv, owner, ""
}

func matchClauseConcreteWrites(
	req concreteTypeWriteRequest,
	recv *types.Var,
	owner *types.Named,
	clause *ast.CaseClause,
	earlierInterfaces []*types.Interface,
	byField map[*types.Var]*typeFieldWitnessTracker,
) ([]*types.Interface, bool) {
	var clauseInterfaces []*types.Interface
	write, value := concreteCaseWrite(req.root, req.src, clause, req.writes)
	info := req.src.pkg.TypesInfo
	for _, item := range clause.List {
		t := info.TypeOf(item)
		if probe, ok := t.Underlying().(*types.Interface); ok {
			clauseInterfaces = append(clauseInterfaces, probe)
			continue
		}
		current, obj, ok := buildCandidateConcreteWrite(req, candidateConcreteWriteInput{
			recv: recv, write: write, value: value, item: item, typ: t,
		}, earlierInterfaces)
		if !ok {
			continue
		}
		tracker := byField[write.field]
		if tracker == nil {
			tracker = &typeFieldWitnessTracker{}
			byField[write.field] = tracker
		}
		if prev, conflict := tracker.checkAndRecord(witnessedTypeWrite{current, obj}); conflict {
			req.fact.Field = InterfaceField{
				Owner: typeID(owner), Module: req.src.pkg.PkgPath,
				Name: write.field.Name(), At: anchor(req.root, req.src.pkg.Fset, write.field.Pos()),
			}
			req.fact.Anchors = append(req.fact.Anchors, req.declarations[owner.Obj()], req.fact.Field.At, req.state[write.field])
			req.fact.Witnesses = []ConcreteTypeWrite{prev.ConcreteTypeWrite, current}
			return nil, true
		}
	}
	return clauseInterfaces, false
}

type candidateConcreteWriteInput struct {
	recv  *types.Var
	write stateAssignment
	value string
	item  ast.Expr
	typ   types.Type
}

func buildCandidateConcreteWrite(
	req concreteTypeWriteRequest,
	in candidateConcreteWriteInput,
	earlierInterfaces []*types.Interface,
) (ConcreteTypeWrite, *types.TypeName, bool) {
	if in.write.object != in.recv || req.state[in.write.field].File == "" {
		return ConcreteTypeWrite{}, nil, false
	}
	named := objectType(in.typ)
	if named == nil || !types.Implements(in.typ, req.iface) {
		return ConcreteTypeWrite{}, nil, false
	}
	obj := named.Obj()
	decl := req.declarations[obj]
	if decl.File == "" || dominatedByInterface(in.typ, earlierInterfaces) {
		return ConcreteTypeWrite{}, nil, false
	}
	return ConcreteTypeWrite{
		Type:   BoundaryEntity{"Type", semanticTypeID(req.root, req.src.pkg.Fset, types.Unalias(in.typ)), obj.Pkg().Path()},
		CaseAt: exprAnchor(req.root, req.src, in.item), TypeAt: decl, WriteAt: *in.write.WriteAt, Value: in.value,
	}, obj, true
}

func dominatedByInterface(t types.Type, interfaces []*types.Interface) bool {
	for _, probe := range interfaces {
		if types.Implements(t, probe) {
			return true
		}
	}
	return false
}

func concreteCaseWrite(root string, src functionSource, clause *ast.CaseClause, writes map[Anchor]stateAssignment) (stateAssignment, string) {
	// 单条直接赋值把 case 匹配和写入相连。其余分支体留给审计者判断。
	if len(clause.Body) == 1 {
		if assign, ok := clause.Body[0].(*ast.AssignStmt); ok && assign.Tok == token.ASSIGN && len(assign.Lhs) == 1 && len(assign.Rhs) == 1 {
			write, found := writes[exprAnchor(root, src, assign.Lhs[0])]
			if value := src.pkg.TypesInfo.Types[assign.Rhs[0]].Value; found && value != nil {
				return write, value.ExactString()
			}
		}
	}
	return stateAssignment{}, ""
}
