package archgraph

import (
	"slices"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

type consumerMatrixKey struct {
	consumer string
	iface    string
}

type consumerUsageMatrix struct {
	methods  map[string]map[string]archfacts.Anchor
	declared []string
	module   string
	at       archfacts.Anchor
}

func (g *SemanticGraph) projectConsumerISPCandidates(facts archfacts.Go, roles map[string]string, complete func(string) bool, entity archEntityFunc) {
	matrices := buildConsumerUsageMatrices(facts, roles, complete)
	for key, m := range matrices {
		g.evaluateConsumerUsageMatrix(key, m, entity)
	}
}

func buildConsumerUsageMatrices(facts archfacts.Go, roles map[string]string, complete func(string) bool) map[consumerMatrixKey]*consumerUsageMatrix {
	matrices := make(map[consumerMatrixKey]*consumerUsageMatrix)
	callers := make(map[[2]string][]string, len(facts.ConsumerCalls))
	for _, use := range facts.ConsumerCalls {
		if use.ConsumerType != "" {
			ck := [2]string{use.Caller, use.Interface}
			callers[ck] = append(callers[ck], use.ConsumerType)
		}
		if !isScopedConsumerMatrixCall(use, roles, complete) {
			continue
		}
		key := consumerMatrixKey{use.ConsumerType, use.Interface}
		m := matrices[key]
		if m == nil {
			m = &consumerUsageMatrix{methods: make(map[string]map[string]archfacts.Anchor), module: use.ConsumerModule, at: use.At}
			matrices[key] = m
		}
		if m.methods[use.Caller] == nil {
			m.methods[use.Caller] = make(map[string]archfacts.Anchor)
		}
		m.methods[use.Caller][use.Method] = use.At
		m.at = use.At
	}
	for _, use := range facts.Interfaces {
		assignMatrixDeclared(matrices, callers[[2]string{use.Consumer, use.Interface}], use)
	}
	return matrices
}

func isScopedConsumerMatrixCall(use archfacts.InterfaceConsumerCall, roles map[string]string, complete func(string) bool) bool {
	if use.UnknownReason != "" || use.UnknownReceiver || use.ConsumerType == "" {
		return false
	}
	if use.InterfaceModule != use.ConsumerModule || !complete(use.ConsumerModule) {
		return false
	}
	return roles[use.ConsumerModule] != "composition_root"
}

func assignMatrixDeclared(matrices map[consumerMatrixKey]*consumerUsageMatrix, consumerTypes []string, use archfacts.InterfaceUse) {
	for _, consumerType := range consumerTypes {
		if m := matrices[consumerMatrixKey{consumerType, use.Interface}]; m != nil {
			m.declared = append([]string(nil), use.Declared...)
		}
	}
}

func (g *SemanticGraph) evaluateConsumerUsageMatrix(key consumerMatrixKey, m *consumerUsageMatrix, entity archEntityFunc) {
	if len(m.declared) < 4 {
		return
	}
	used := collectMatrixUsedMethods(m.methods)
	if len(used)*2 <= len(m.declared) {
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: "arch.pattern.consumer_isp_low_utilization", Outcome: "probable_violation",
			Discriminator: entity("Interface", key.iface, m.module),
			Consumers:     []string{entity("Type", key.consumer, m.module)},
			Methods:       sortedStrings(used),
			Sites:         []DispatchSite{{Source: entity("Type", key.consumer, m.module), At: m.at}},
		})
	}
	if len(m.methods) < 2 {
		return
	}
	if clusters, ok := collectDisjointConsumerClusters(m.methods); ok {
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: "arch.pattern.consumer_method_disjoint_clusters", Outcome: "probable_violation",
			Discriminator: entity("Interface", key.iface, m.module),
			Consumers:     []string{entity("Type", key.consumer, m.module)},
			Methods:       clusters,
			Sites:         []DispatchSite{{Source: entity("Type", key.consumer, m.module), At: m.at}},
		})
	}
}

func collectMatrixUsedMethods(callerMethods map[string]map[string]archfacts.Anchor) map[string]bool {
	used := make(map[string]bool)
	for _, methods := range callerMethods {
		for method := range methods {
			used[method] = true
		}
	}
	return used
}

func collectDisjointConsumerClusters(callerMethods map[string]map[string]archfacts.Anchor) ([]string, bool) {
	var clusters []string
	seen := make(map[string]bool)
	for caller, methods := range callerMethods {
		for method := range methods {
			if seen[method] {
				return nil, false
			}
			seen[method] = true
			clusters = append(clusters, caller+":"+method)
		}
	}
	if len(seen) < 2 {
		return nil, false
	}
	slices.Sort(clusters)
	return clusters, true
}

type providerIfaceContext struct {
	impls      map[string]map[string]bool
	seams      map[string]bool
	consumers  map[string][]archfacts.InterfaceConsumerCall
	decls      map[string]archfacts.InterfaceUse
	legalPorts map[string]bool
	roles      map[string]string
	injections []archfacts.FieldInjection
	complete   func(string) bool
	entity     archEntityFunc
}

func projectGoInterfaceCandidates(g *SemanticGraph, facts archfacts.Go, roles map[string]string, complete func(string) bool, entity archEntityFunc) {
	seams, consumers := collectInterfaceConsumers(facts.ConsumerCalls)
	ctx := providerIfaceContext{
		impls:      collectBindingImpls(facts.Bindings),
		seams:      seams,
		consumers:  consumers,
		decls:      collectInterfaceDecls(facts.Interfaces),
		legalPorts: collectLegalPorts(facts.PackageRoles),
		roles:      roles,
		injections: facts.FieldInjections,
		complete:   complete,
		entity:     entity,
	}
	interfaces := make([]string, 0, len(consumers))
	for iface := range consumers {
		interfaces = append(interfaces, iface)
	}
	slices.Sort(interfaces)
	for _, iface := range interfaces {
		g.evaluateProviderInterfaceCandidate(iface, ctx)
	}
}

func collectBindingImpls(bindings []archfacts.Binding) map[string]map[string]bool {
	impls := make(map[string]map[string]bool, len(bindings))
	for _, binding := range bindings {
		key := interfaceKey(binding.Dispatch.Interface)
		if key == "" || binding.Adapter == "" {
			continue
		}
		if impls[key] == nil {
			impls[key] = make(map[string]bool)
		}
		// Binding.Adapter identifies the implementing method. Count receiver
		// types instead, otherwise a two-method interface looks like it has two
		// implementations even when both methods belong to one concrete type.
		impls[key][implementationType(binding.Adapter)] = true
	}
	return impls
}

func collectInterfaceConsumers(calls []archfacts.InterfaceConsumerCall) (map[string]bool, map[string][]archfacts.InterfaceConsumerCall) {
	seams := make(map[string]bool, len(calls))
	consumers := make(map[string][]archfacts.InterfaceConsumerCall, len(calls))
	for _, use := range calls {
		key := interfaceKey(use.Interface)
		if use.InterfaceModule == use.ConsumerModule && use.UnknownReason == "" && !use.UnknownReceiver {
			seams[key] = true
		}
		consumers[key] = append(consumers[key], use)
	}
	return seams, consumers
}

func collectInterfaceDecls(ifaces []archfacts.InterfaceUse) map[string]archfacts.InterfaceUse {
	decls := make(map[string]archfacts.InterfaceUse, len(ifaces))
	for _, use := range ifaces {
		decls[interfaceKey(use.Interface)] = use
	}
	return decls
}

func collectLegalPorts(roles []archfacts.PackageRoleInference) map[string]bool {
	legalPort := make(map[string]bool, len(roles))
	for _, role := range roles {
		markLegalPortsFromRole(legalPort, role.Evidence)
	}
	return legalPort
}

func markLegalPortsFromRole(legalPort map[string]bool, evidence []archfacts.RoleSignal) {
	for _, item := range evidence {
		if item.Kind == "port_declaration" {
			legalPort[interfaceKey(item.Type)] = true
		}
	}
}

func (g *SemanticGraph) evaluateProviderInterfaceCandidate(iface string, ctx providerIfaceContext) {
	uses := ctx.consumers[iface]
	if len(uses) == 0 || ctx.seams[iface] {
		return
	}
	use, ok := firstValidConsumerCall(uses, ctx.complete)
	if !ok || !isProviderOwnedCandidateModule(use, iface, ctx) {
		return
	}
	decl, ok := ctx.decls[iface]
	if !ok || len(decl.Declared) == 0 {
		return
	}
	implSet := ctx.impls[iface]
	if len(implSet) != 1 {
		return
	}
	g.emitProviderInterfaceCandidates(providerIfaceMatch{
		iface: iface,
		use:   use,
		decl:  decl,
		impl:  sortedStrings(implSet)[0],
	}, ctx)
}

type providerIfaceMatch struct {
	iface string
	use   archfacts.InterfaceConsumerCall
	decl  archfacts.InterfaceUse
	impl  string
}

func isProviderOwnedCandidateModule(use archfacts.InterfaceConsumerCall, iface string, ctx providerIfaceContext) bool {
	module := use.InterfaceModule
	// These predicates are specifically about an interface owned by the
	// provider. A consumer-owned interface is a valid seam even when it has
	// one implementation.
	if module == "" || module == use.ConsumerModule || !ctx.complete(module) {
		return false
	}
	return ctx.roles[module] != "composition_root" && !ctx.legalPorts[iface]
}

func (g *SemanticGraph) emitProviderInterfaceCandidates(m providerIfaceMatch, ctx providerIfaceContext) {
	module := m.use.InterfaceModule
	at := m.decl.Declaration
	consumer := ctx.entity("Type", m.use.ConsumerType, m.use.ConsumerModule)
	ifaceID := ctx.entity("Interface", m.iface, module)
	evidence := []string{"implementation:" + m.impl, "consumer_seam:absent", "interface_at:" + anchorKey(at)}
	for _, rule := range []string{"go.iface.provider_single_impl_pollution", "go.iface.missing_consumer_seam", "design.interface_without_semantic_variation"} {
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: rule, Outcome: "probable_violation", Discriminator: ifaceID,
			Consumers: []string{consumer}, Methods: append([]string(nil), m.decl.Declared...),
			Sites: []DispatchSite{{Source: ifaceID, At: at}}, Evidence: evidence,
		})
	}
	if binding, ok := firstRedundantAbstractionBinding(ctx.injections, module); ok {
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: "design.redundant_abstraction_layer", Outcome: "probable_violation", Discriminator: ifaceID,
			Consumers: []string{consumer},
			Sites:     []DispatchSite{{Source: ifaceID, At: at}, {Source: ctx.entity("Type", binding.Field.Owner, binding.Field.Module), At: binding.Field.At}},
			Evidence:  []string{"implementation:" + m.impl, "field_injection:" + binding.Field.Name, "interface_at:" + anchorKey(at), "field_at:" + anchorKey(binding.Field.At)},
		})
	}
}

func firstValidConsumerCall(uses []archfacts.InterfaceConsumerCall, complete func(string) bool) (archfacts.InterfaceConsumerCall, bool) {
	for _, candidate := range uses {
		if candidate.UnknownReason == "" && candidate.ConsumerType != "" && complete(candidate.ConsumerModule) {
			return candidate, true
		}
	}
	return archfacts.InterfaceConsumerCall{}, false
}

func firstRedundantAbstractionBinding(injections []archfacts.FieldInjection, module string) (archfacts.FieldInjection, bool) {
	for _, binding := range injections {
		if binding.Concrete != "" && binding.Reason == "" && binding.Field.Module != module {
			return binding, true
		}
	}
	return archfacts.FieldInjection{}, false
}

func implementationType(method string) string {
	if index := strings.LastIndexByte(method, '.'); index >= 0 {
		return method[:index]
	}
	return method
}

func interfaceKey(value string) string {
	if index := strings.IndexByte(value, '@'); index >= 0 {
		return value[:index]
	}
	return value
}
