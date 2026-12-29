package archfacts

import "github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"

type (
	Anchor                   = model.Anchor
	ArchitectureFact         = model.ArchitectureFact
	BehavioralDispatch       = model.BehavioralDispatch
	BehavioralRoute          = model.BehavioralRoute
	Binding                  = model.Binding
	BoundaryEntity           = model.BoundaryEntity
	BoundaryFact             = model.BoundaryFact
	Call                     = model.Call
	CallGraphFacts           = model.CallGraphFacts
	ConcreteDependencyFact   = model.ConcreteDependencyFact
	ConcreteTypeBranch       = model.ConcreteTypeBranch
	ConcreteTypeWrite        = model.ConcreteTypeWrite
	ConcreteUse              = model.ConcreteUse
	ContractSubstitution     = model.ContractSubstitution
	Coverage                 = model.Coverage
	CoverageState            = model.CoverageState
	DTOFlow                  = model.DTOFlow
	Dispatch                 = model.Dispatch
	EnumCase                 = model.EnumCase
	FactDigest               = model.FactDigest
	FieldInjection           = model.FieldInjection
	FileCloseResultFact      = model.FileCloseResultFact
	Function                 = model.Function
	GinContextFlowFact       = model.GinContextFlowFact
	Go                       = model.Go
	Guard                    = model.Guard
	HTTPConstant             = model.HTTPConstant
	HTTPInitialOrigin        = model.HTTPInitialOrigin
	HTTPRequestEvidence      = model.HTTPRequestEvidence
	HTTPRequestFact          = model.HTTPRequestFact
	HTTPTransportFact        = model.HTTPTransportFact
	HTTPTransportSelection   = model.HTTPTransportSelection
	Import                   = model.Import
	InfraFact                = model.InfraFact
	InfraNode                = model.InfraNode
	InfraRelation            = model.InfraRelation
	InterfaceConsumerCall    = model.InterfaceConsumerCall
	InterfaceContractFacts   = model.InterfaceContractFacts
	InterfaceField           = model.InterfaceField
	InterfaceUse             = model.InterfaceUse
	KubernetesDeclaration    = model.KubernetesDeclaration
	KubernetesIngressBackend = model.KubernetesIngressBackend
	KubernetesLabel          = model.KubernetesLabel
	LocalGo                  = model.LocalGo
	LoopFileCloseFact        = model.LoopFileCloseFact
	MethodUse                = model.MethodUse
	NginxPolicyDeclaration   = model.NginxPolicyDeclaration
	PackageArchFacts         = model.PackageArchFacts
	PackageFunctionCluster   = model.PackageFunctionCluster
	PackageRoleInference     = model.PackageRoleInference
	PoolConfigFact           = model.PoolConfigFact
	PoolConfigValue          = model.PoolConfigValue
	Protocol                 = model.Protocol
	ReceiverCohesion         = model.ReceiverCohesion
	ResourceLifecycleFacts   = model.ResourceLifecycleFacts
	ResponsibilityComponent  = model.ResponsibilityComponent
	ResponsibilityFieldUse   = model.ResponsibilityFieldUse
	ResponsibilityGap        = model.ResponsibilityGap
	ResponsibilityMember     = model.ResponsibilityMember
	RoleSignal               = model.RoleSignal
	SQLHTTPOrderFact         = model.SQLHTTPOrderFact
	StateWrite               = model.StateWrite
	SubprocessContextFact    = model.SubprocessContextFact
	Transition               = model.Transition
	WriterPostcondition      = model.WriterPostcondition
)

const (
	Complete            = model.Complete
	Partial             = model.Partial
	SyntaxInvalid       = model.SyntaxInvalid
	Truncated           = model.Truncated
	ExternalUnavailable = model.ExternalUnavailable
	UnsupportedDomain   = model.UnsupportedDomain
)

const (
	NginxScope                = model.NginxScope
	NginxProxy                = model.NginxProxy
	DockerFinalStage          = model.DockerFinalStage
	DockerFinalBase           = model.DockerFinalBase
	DockerFinalUser           = model.DockerFinalUser
	NginxInclude              = model.NginxInclude
	KubernetesServiceSelector = model.KubernetesServiceSelector
	KubernetesSliceService    = model.KubernetesSliceService
	KubernetesWorkloadLabels  = model.KubernetesWorkloadLabels
	NginxLocalPolicy          = model.NginxLocalPolicy
	DockerFinalEntrypoint     = model.DockerFinalEntrypoint
	DockerFinalCmd            = model.DockerFinalCmd
	DockerFinalHealthcheck    = model.DockerFinalHealthcheck
	DockerFinalCopyFrom       = model.DockerFinalCopyFrom
	KubernetesIngressService  = model.KubernetesIngressService
)

func LocalBuild() []string {
	return model.LocalBuild()
}

func ParseLocalGo(file string, src []byte) (LocalGo, error) {
	return model.ParseLocalGo(file, src)
}
