package archfacts

type InfraRelation uint8

const (
	NginxScope InfraRelation = iota
	NginxProxy
	DockerFinalStage
	DockerFinalBase
	DockerFinalUser
	NginxInclude
	KubernetesServiceSelector
	KubernetesSliceService
	KubernetesWorkloadLabels
	NginxLocalPolicy
	DockerFinalEntrypoint
	DockerFinalCmd
	DockerFinalHealthcheck
	DockerFinalCopyFrom
	KubernetesIngressService
)

// InfraNode identifies a local declaration by its source position.
type InfraNode struct {
	At    Anchor
	Name  string
	Entry bool
}

type InfraFact struct {
	Relation    InfraRelation
	Source      InfraNode
	Target      InfraNode
	At          Anchor
	Cause       Anchor
	Reason      string
	Evidence    []Anchor
	Kubernetes  *KubernetesDeclaration
	NginxPolicy *NginxPolicyDeclaration
}

type NginxPolicyDeclaration struct {
	Directive     string   `json:"directive"`
	Scope         string   `json:"declaration_scope"`
	ScopeAt       Anchor   `json:"declaration_scope_at"`
	DeclarationAt Anchor   `json:"declaration_at"`
	Value         string   `json:"value,omitempty"`
	ResolverAddrs []string `json:"resolver_addresses,omitempty"`
}

// KubernetesDeclaration is a single YAML document's local evidence.
type KubernetesDeclaration struct {
	Kind        string
	Namespace   string
	NamespaceAt Anchor
	ServiceName string
	Labels      []KubernetesLabel
	Backends    []KubernetesIngressBackend
	// IngressTargetEvidence uses the original Service positions, which may differ
	// from the positions retained for legacy graph identities and evidence.
	IngressTargetEvidence []Anchor
}

type KubernetesIngressBackend struct {
	ServiceName string
	At          Anchor
	PortAt      Anchor
	PortFieldAt Anchor
	Reason      string
}

type KubernetesLabel struct {
	Key   string
	Value string
	At    Anchor
}
