// Package model defines the core fact types, AST source wrappers, and shared
// structural helpers for Go architecture and runtime fact extraction.
package model

import (
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"

	"golang.org/x/tools/go/packages"
)

type Anchor struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

type Call struct {
	From      string  `json:"from"`
	To        string  `json:"to,omitempty"`
	Package   string  `json:"target_package,omitempty"`
	Kind      string  `json:"kind"`
	At        Anchor  `json:"at"`
	Guard     *Anchor `json:"guard,omitempty"`
	Interface string  `json:"interface,omitempty"`
}

type Binding struct {
	Dispatch       Call   `json:"dispatch"`
	Assembly       Call   `json:"assembly"`
	Adapter        string `json:"adapter"`
	Implementation Anchor `json:"implementation"`
}

type Function struct {
	ID      string `json:"id"`
	Package string `json:"package"`
	At      Anchor `json:"at"`
}

type Import struct {
	From string `json:"from"`
	To   string `json:"to"`
	At   Anchor `json:"at"`
}

// PackageArchFacts captures package-level declarations, imports, roles, and structural cohesion facts.
type PackageArchFacts struct {
	Functions               map[string]Function
	Files                   []string
	FilePackages            map[string]string
	TypeCoverage            map[string]CoverageState
	Signatures              map[string][]string
	Imports                 []Import
	Unknown                 []string
	PackageRoles            []PackageRoleInference
	Architecture            []ArchitectureFact
	ReceiverCohesion        []ReceiverCohesion
	PackageFunctionClusters []PackageFunctionCluster
}

// CallGraphFacts captures call edges, bindings, state transitions, and dispatch facts.
type CallGraphFacts struct {
	Calls                []Call
	Bindings             []Binding
	ConcreteUses         []ConcreteUse
	Dispatch             []Dispatch
	StateWrites          []StateWrite
	Transitions          []Transition
	BehavioralDispatches []BehavioralDispatch
	EnumValues           map[string][]EnumCase
}

// InterfaceContractFacts captures interface contracts, DTO flows, protocols, and dependency facts.
type InterfaceContractFacts struct {
	Interfaces            []InterfaceUse
	DTOFlows              []DTOFlow
	Protocols             []Protocol
	ConsumerCalls         []InterfaceConsumerCall
	FieldInjections       []FieldInjection
	ContractSubstitutions []ContractSubstitution
	ConcreteTypeBranches  []ConcreteTypeBranch
	ConcreteDependencies  []ConcreteDependencyFact
}

// ResourceLifecycleFacts captures runtime boundaries, pools, HTTP/SQL orderings, and resource close facts.
type ResourceLifecycleFacts struct {
	Boundaries         []BoundaryFact
	PoolConfigs        []PoolConfigFact
	HTTPTransports     []HTTPTransportFact
	HTTPRequests       []HTTPRequestFact
	SQLHTTPOrders      []SQLHTTPOrderFact
	LoopFileCloses     []LoopFileCloseFact
	FileCloseResults   []FileCloseResultFact
	SubprocessContexts []SubprocessContextFact
	GinContextFlows    []GinContextFlowFact
}

type Go struct {
	PackageArchFacts
	CallGraphFacts
	InterfaceContractFacts
	ResourceLifecycleFacts
}

// ArchitectureFact is a typed, source-backed witness for a phase-three
// architecture predicate. A non-empty Reason keeps the fact unresolved.
type ArchitectureFact struct {
	Rule    string         `json:"rule"`
	Scope   string         `json:"scope"`
	Reason  string         `json:"reason,omitempty"`
	Source  BoundaryEntity `json:"source"`
	Target  BoundaryEntity `json:"target,omitempty"`
	Anchors []Anchor       `json:"anchors"`
}

type BehavioralDispatch struct {
	Source, Discriminator BoundaryEntity
	At, TypeAt            Anchor
	Form, Reason          string
	Routes                []BehavioralRoute
	LookupAt, CallAt      Anchor
	PrefixAt              Anchor
	Default               bool
}

type BehavioralRoute struct {
	Case     EnumCase
	Value    string
	Target   BoundaryEntity
	TargetAt Anchor
	CallAt   Anchor
	Reason   string
}

type ConcreteDependencyFact struct {
	SourcePackage   string
	SourceKind      string
	Source          string
	TargetPackage   string
	Type            string
	UseKind         string
	Use             Anchor
	Declaration     Anchor
	Reason          string
	AssemblyContext bool
}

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

type ConcreteUse struct {
	Type        string `json:"type"`
	Declaration Anchor `json:"declaration"`
	Use         Anchor `json:"use"`
	Call        Call   `json:"-"`
}

// ContractSubstitution records one assembly path in the selected production view.
type ContractSubstitution struct {
	Entry, Port, Implementation BoundaryEntity
	Injection                   FieldInjection
	Anchors                     []Anchor
	Invocation, Panic           Anchor
	Writer                      *WriterPostcondition
	Reason                      string
}

// WriterPostcondition records the short-write proof for a resolved standard io.Writer dispatch.
type WriterPostcondition struct {
	Use, Method, Guard, Return Anchor
	Reason                     string
}

type DTOFlow struct {
	Direction    string  `json:"direction"`
	Transfer     string  `json:"transfer"`
	WireType     string  `json:"wire_type"`
	ConsumerType string  `json:"consumer_type"`
	Boundary     Call    `json:"boundary"`
	Crossing     Call    `json:"crossing"`
	Mapping      *Anchor `json:"mapping,omitempty"`
}

type FileCloseResultFact struct {
	Function, File BoundaryEntity
	Mode, Result   string
	Reason         string
	Anchors        []Anchor
}

// GinContextFlowFact records a request-boundary context misuse with source anchors.
type GinContextFlowFact struct {
	Kind           string `json:"kind"`
	Function       string `json:"function"`
	ContextAt      Anchor `json:"context_at"`
	OperationAt    Anchor `json:"operation_at"`
	DownstreamAt   Anchor `json:"downstream_at,omitempty"`
	ContextName    string `json:"context_name"`
	FrameworkState string `json:"framework_state"`
}

type HTTPInitialOrigin struct {
	Scheme   string `json:"scheme"`
	Hostname string `json:"hostname"`
	Port     string `json:"port,omitempty"`
}

type HTTPRequestEvidence struct {
	Method        string             `json:"method"`
	InitialOrigin *HTTPInitialOrigin `json:"initial_origin,omitempty"`
	OriginGap     string             `json:"origin_gap,omitempty"`
}

type HTTPRequestFact struct {
	Caller, Client BoundaryEntity
	Detail         HTTPRequestEvidence
	Anchors        []Anchor
	Reason         string
}

type HTTPTransportSelection struct {
	Selection                   string        `json:"selection"`
	DeclaredMaxIdleConnsPerHost *int64        `json:"declared_max_idle_conns_per_host,omitempty"`
	StandardIdleDefault         *HTTPConstant `json:"standard_idle_default,omitempty"`
}

type HTTPConstant struct {
	Symbol string `json:"symbol"`
	Value  int64  `json:"value"`
}

type HTTPTransportFact struct {
	Client, Source BoundaryEntity
	Detail         HTTPTransportSelection
	Anchors        []Anchor
	Reason         string
}

type InterfaceConsumerCall struct {
	ConsumerType    string
	ConsumerModule  string
	Interface       string
	InterfaceModule string
	Method          string
	MethodID        string
	Caller          string
	At              Anchor
	Field           InterfaceField
	UnknownReason   string
	UnknownReceiver bool
}

type InterfaceField struct {
	Owner  string `json:"owner"`
	Module string `json:"module"`
	Name   string `json:"name"`
	At     Anchor `json:"declaration"`
}

type FieldInjection struct {
	Field        InterfaceField
	Constructor  string
	Concrete     string
	Module       string
	Anchors      []Anchor
	AssemblyAt   *Anchor
	Reason       string
	concreteType *types.Named
	argument     ast.Expr
}

// SetConcreteType records the resolved concrete named type for a field injection.
func (f *FieldInjection) SetConcreteType(t *types.Named) { f.concreteType = t }

// ConcreteType returns the resolved concrete named type, if any.
func (f FieldInjection) ConcreteType() *types.Named { return f.concreteType }

// SetArgument records the call argument AST expression for a field injection.
func (f *FieldInjection) SetArgument(arg ast.Expr) { f.argument = arg }

// Argument returns the call argument AST expression, if any.
func (f FieldInjection) Argument() ast.Expr { return f.argument }

type LoopFileCloseFact struct {
	Function, File BoundaryEntity
	Reason         string
	Anchors        []Anchor
}

type PackageRoleInference struct {
	Package  string       `json:"package"`
	Role     string       `json:"role"`
	Evidence []RoleSignal `json:"evidence"`
	Gaps     []string     `json:"gaps,omitempty"`
}

type RoleSignal struct {
	Kind string `json:"kind"`
	Type string `json:"type,omitempty"`
	At   Anchor `json:"at"`
}

type PoolConfigValue struct {
	Setter   Anchor  `json:"setter"`
	Argument Anchor  `json:"argument"`
	Field    string  `json:"field,omitempty"`
	Source   *Anchor `json:"initializer,omitempty"`
	Declared *int64  `json:"declared,omitempty"`
}

type PoolConfigFact struct {
	Caller, Receiver BoundaryEntity
	Open, Idle       PoolConfigValue
	ConstructorCall  *Anchor
	Constructor      *Anchor
	Anchors          []Anchor
	Reason           string
}

type ResponsibilityMember struct {
	Entity BoundaryEntity
	At     Anchor
}

type ResponsibilityFieldUse struct {
	Method string
	Field  InterfaceField
	At     Anchor
	Access string
	Guard  *Anchor
}

type ResponsibilityGap struct {
	Method string `json:"method,omitempty"`
	Reason string `json:"reason"`
	At     Anchor `json:"at"`
}

type ResponsibilityComponent struct {
	Members []ResponsibilityMember
	Fields  []ResponsibilityFieldUse
	Calls   []Call
	Roots   []string
}

type ReceiverCohesion struct {
	Receiver   BoundaryEntity
	At         Anchor
	Components []ResponsibilityComponent
	Gaps       []ResponsibilityGap
}

type PackageFunctionCluster struct {
	Package string
	ResponsibilityComponent
}

type SQLHTTPOrderFact struct {
	Transaction, Method BoundaryEntity
	HoldState           string
	Reason              string
	Anchors             []Anchor
}

type SubprocessContextFact struct {
	Function, Command           BoundaryEntity
	Constructor, Origin, Reason string
	Anchors                     []Anchor
}

// FunctionSource pairs a typed function declaration with its owning package and anchor.
type FunctionSource struct {
	Fn   *types.Func
	Decl *ast.FuncDecl
	Pkg  *packages.Package
	At   Anchor
}

// CallSource pairs a resolved Call fact with its AST expression and enclosing FunctionSource.
type CallSource struct {
	Call
	Expr      *ast.CallExpr
	Fn        *types.Func
	Param     int
	GuardExpr ast.Expr
	Source    FunctionSource
}

// GoSourceFile pairs a loaded package with one of its first-party AST files.
type GoSourceFile struct {
	Pkg  *packages.Package
	File *ast.File
}

// AnchorAt resolves a token position to a workspace-relative Anchor.
func AnchorAt(root string, fset *token.FileSet, pos token.Pos) Anchor {
	p := fset.PositionFor(pos, false)
	rel, err := filepath.Rel(root, p.Filename)
	if err != nil || !filepath.IsLocal(rel) {
		return Anchor{}
	}
	return Anchor{filepath.ToSlash(rel), p.Line, p.Column}
}

// FunctionCalls extracts non-builtin call sites within a function body (excluding nested FuncLits).
func FunctionCalls(root string, src FunctionSource) []CallSource {
	var calls []CallSource
	info := src.Pkg.TypesInfo
	signature := src.Fn.Signature()
	ast.PreorderStack(src.Decl.Body, nil, func(node ast.Node, stack []ast.Node) bool {
		if _, ok := node.(*ast.FuncLit); ok {
			return false
		}
		expr, ok := node.(*ast.CallExpr)
		if !ok || info.Types[expr.Fun].IsType() {
			return true
		}
		if cs, ok := buildCallSource(root, src, info, signature, expr, stack); ok {
			calls = append(calls, cs)
		}
		return true
	})
	return calls
}

func buildCallSource(root string, src FunctionSource, info *types.Info, signature *types.Signature, expr *ast.CallExpr, stack []ast.Node) (CallSource, bool) {
	callee := CalledFunction(info, expr.Fun)
	call := Call{From: src.Fn.FullName(), At: AnchorAt(root, src.Pkg.Fset, expr.Pos()), Kind: "unresolved"}
	param := -1
	if callee != nil && callee.Pkg() != nil {
		call.Kind, call.To, call.Package = "direct", callee.Origin().FullName(), callee.Pkg().Path()
		call.Interface, param = interfaceDispatchParam(src, info, signature, expr)
		if call.Interface != "" {
			call.Kind = "interface"
		}
		call.Kind = ClassifySpecialCallKind(callee, call.Package, call.Kind)
	} else if IsBuiltinCall(info, expr.Fun) {
		return CallSource{}, false
	}
	guard, guardAt := EnclosingCallGuard(root, src, stack)
	call.Guard = guardAt
	return CallSource{call, expr, callee, param, guard, src}, true
}

func interfaceDispatchParam(src FunctionSource, info *types.Info, signature *types.Signature, expr *ast.CallExpr) (string, int) {
	selector, ok := ast.Unparen(expr.Fun).(*ast.SelectorExpr)
	if !ok {
		return "", -1
	}
	selection := info.Selections[selector]
	if selection == nil || !types.IsInterface(selection.Recv()) {
		return "", -1
	}
	iface := TypeID(selection.Recv())
	if id, ok := ast.Unparen(selector.X).(*ast.Ident); ok && selection.Kind() == types.MethodVal {
		for i := 0; i < signature.Params().Len(); i++ {
			if info.Uses[id] == signature.Params().At(i) && StableVariable(src, signature.Params().At(i)) {
				return iface, i
			}
		}
	}
	return iface, -1
}

// FunctionKind classifies a function declaration as "Method" or "Function".
func FunctionKind(fn *types.Func) string {
	if fn.Signature().Recv() != nil {
		return "Method"
	}
	return "Function"
}

// NamedType unwraps type aliases and returns the underlying *types.Named, if any.
func NamedType(t types.Type) *types.Named {
	named, _ := types.Unalias(t).(*types.Named)
	return named
}

// ObjectType unwraps one pointer layer and aliases to return the underlying *types.Named.
func ObjectType(t types.Type) *types.Named {
	if ptr, ok := types.Unalias(t).(*types.Pointer); ok {
		t = ptr.Elem()
	}
	return NamedType(t)
}

// StatementsThroughReturn returns the prefix of stmts up to and including the first ReturnStmt.
func StatementsThroughReturn(stmts []ast.Stmt) []ast.Stmt {
	for i, stmt := range stmts {
		if _, returns := stmt.(*ast.ReturnStmt); returns {
			return stmts[:i+1]
		}
	}
	return stmts
}
