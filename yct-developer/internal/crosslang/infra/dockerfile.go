package infra

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"regexp"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

type dockerInstruction struct {
	start, end int
	column     int
	snippet    string
}

type dockerConfigValue struct {
	source dockerInstruction
	risk   string
	gap    string
	value  string
}

type dockerStage struct {
	name               string
	from               dockerInstruction
	fromImage          string
	base, user, health dockerConfigValue
	onBuildUser        dockerConfigValue
	onBuildHealth      dockerConfigValue
	localBase          dockerInstruction
	localBaseName      string
	baseUnknown        string
	fromProblem        string
	declarations       dockerDeclarations
	duplicateName      bool
}

type dockerCmdState uint8

const (
	dockerCmdDefault dockerCmdState = iota
	dockerCmdClearedByEntrypoint
	dockerCmdExplicit
	dockerCmdUnknownTrigger
)

type dockerDeclarations struct {
	entrypoint, cmd, health       dockerConfigValue
	onBuildEntrypoint, onBuildCmd dockerConfigValue
	invalidBase                   dockerConfigValue
	cmdState                      dockerCmdState
	copies                        []archfacts.InfraFact
}

var (
	dockerDirective = regexp.MustCompile(`(?i)^#[ \t]*(syntax|escape|check)[ \t]*=[ \t]*(.*)$`)
	dockerStageName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]*$`)
	dockerImageRef  = regexp.MustCompile(`^(?:(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:]+\])(?::[0-9]+)?/)?[a-z0-9]+(?:[._-]+[a-z0-9]+)*(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)*(?::[a-zA-Z0-9_][a-zA-Z0-9_.-]*)?(?:@[a-zA-Z][a-zA-Z0-9_+.-]*:[a-fA-F0-9]{32,})?$`)
	dockerUserGroup = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*\$?(?::[a-zA-Z0-9_][a-zA-Z0-9_.-]*\$?)?$`)
)

type dockerAnalyzeState struct {
	file     string
	report   func(protocol.InfraScopeGap)
	fact     func(archfacts.InfraFact)
	previous map[string]dockerStage
	stage    dockerStage
	signals  []protocol.HighLevelSignal
}

type dockerSignalMeta struct {
	id, section, severity, confidence, detail, action string
	domain                                            protocol.Domain
}

func (st *dockerAnalyzeState) addSignal(source dockerInstruction, m dockerSignalMeta) {
	st.signals = append(st.signals, protocol.HighLevelSignal{
		SignalID: m.id, Domain: m.domain, AdapterKind: string(protocol.InfraDockerfile), File: st.file,
		SectionOrSymbol: m.section, LineStart: source.start, LineEnd: source.end,
		Severity: m.severity, Confidence: m.confidence, Snippet: source.snippet,
		Detail: m.detail, SuggestedAction: m.action,
	})
}

func (st *dockerAnalyzeState) emitGap(subject, predicate string, value dockerConfigValue) {
	if st.report != nil && value.gap != "" {
		st.report(protocol.InfraScopeGap{
			Coverage: archfacts.Coverage{Predicate: predicate, Subject: subject, State: archfacts.Partial},
			File:     st.file, LineStart: value.source.start, LineEnd: value.source.end, Reason: value.gap,
		})
	}
}

func (st *dockerAnalyzeState) handleFrom(source dockerInstruction, args string) {
	if st.stage.name != "" {
		st.stage.duplicateName = st.previous[st.stage.name].from.start != 0
		st.stage.declarations.copies = nil
		st.previous[st.stage.name] = st.stage
	}
	image, name, problem := dockerFrom(args)
	st.stage = dockerStage{name: name, from: source, fromImage: image}
	if problem != "" {
		st.stage.base = dockerConfigValue{source: source, gap: problem}
		st.stage.user, st.stage.health = st.stage.base, st.stage.base
		st.stage.baseUnknown = problem
		st.stage.declarations.inheritUnknown(st.stage.base)
		if image == "" {
			st.stage.fromProblem = problem
		}
		return
	}
	if image == "scratch" {
		st.stage.user.risk = "Default final Dockerfile stage has no USER configured (defaults to root)"
		st.stage.health.risk = "Default final Dockerfile stage has no HEALTHCHECK configured"
		return
	}
	if base, local := st.previous[strings.ToLower(image)]; local {
		st.applyLocalBaseStage(source, name, base)
		return
	}
	st.applyExternalBaseStage(source, image)
}

func (st *dockerAnalyzeState) applyLocalBaseStage(source dockerInstruction, name string, base dockerStage) {
	st.stage.base, st.stage.user, st.stage.health = base.base, base.user, base.health
	st.stage.localBase, st.stage.localBaseName = base.from, base.name
	if base.onBuildUser.gap != "" {
		st.stage.user = base.onBuildUser
	}
	if base.onBuildHealth.gap != "" {
		st.stage.health = base.onBuildHealth
	}
	st.stage.declarations.inherit(base, source, name)
}

func (st *dockerAnalyzeState) applyExternalBaseStage(source dockerInstruction, image string) {
	if !dockerImageRef.MatchString(image) {
		st.stage.base = dockerConfigValue{source: source, gap: "Unsupported FROM image reference"}
		st.stage.user, st.stage.health = st.stage.base, st.stage.base
		st.stage.baseUnknown = st.stage.base.gap
		st.stage.fromProblem = st.stage.base.gap
		st.stage.declarations.inheritUnknown(st.stage.base)
		return
	}
	imageConfig := dockerConfigValue{source: source, gap: "External base image configuration is unavailable in Dockerfile text"}
	st.stage.user, st.stage.health = imageConfig, imageConfig
	st.stage.baseUnknown = imageConfig.gap
	st.stage.declarations.inheritUnknown(imageConfig)
	lastPart := image[strings.LastIndexByte(image, '/')+1:]
	_, tag, tagged := strings.Cut(lastPart, ":")
	if !strings.Contains(image, "@") && (!tagged || tag == "latest") {
		st.addSignal(source, dockerSignalMeta{
			id: protocol.SigLinuxContainerCgroupOOM, domain: protocol.DomainLinuxSystem, section: "FROM",
			severity: "audit_required", confidence: "high",
			detail: "Dockerfile base image uses unpinned or :latest tag (non-reproducible runtime/glibc drift)",
			action: "Pin base image to an explicit version tag or immutable @sha256 digest.",
		})
	}
}

func (st *dockerAnalyzeState) handleOnBuild(source dockerInstruction, args string) {
	trigger, _ := dockerOperation(args)
	switch strings.ToUpper(trigger) {
	case "USER":
		st.stage.onBuildUser = dockerConfigValue{source: source, gap: "Inherited ONBUILD USER trigger is outside static evaluation"}
	case "HEALTHCHECK":
		st.stage.onBuildHealth = dockerConfigValue{source: source, gap: "Inherited ONBUILD HEALTHCHECK trigger is outside static evaluation"}
	case "ENTRYPOINT":
		st.stage.declarations.onBuildEntrypoint = dockerConfigValue{source: source, gap: "Inherited ONBUILD ENTRYPOINT trigger is outside static evaluation"}
	case "CMD":
		st.stage.declarations.onBuildCmd = dockerConfigValue{source: source, gap: "Inherited ONBUILD CMD trigger is outside static evaluation"}
	}
}

var dockerInstructionHandlers = map[string]func(*dockerAnalyzeState, dockerInstruction, string){
	"FROM": func(st *dockerAnalyzeState, source dockerInstruction, args string) {
		st.handleFrom(source, args)
	},
	"USER": func(st *dockerAnalyzeState, source dockerInstruction, args string) {
		st.stage.user = dockerEffectiveUser(source, args)
		if st.fact != nil && st.stage.user.gap == "" {
			st.stage.user.value = args
		}
	},
	"HEALTHCHECK": func(st *dockerAnalyzeState, source dockerInstruction, args string) {
		st.stage.health, st.stage.declarations.health = dockerEffectiveHealthcheck(source, args)
	},
	"ENTRYPOINT": func(st *dockerAnalyzeState, source dockerInstruction, args string) {
		if st.fact != nil {
			st.stage.declarations.entrypoint = dockerStartupDeclaration(source, "ENTRYPOINT", args)
			if st.stage.declarations.cmdState == dockerCmdDefault {
				st.stage.declarations.cmdState = dockerCmdClearedByEntrypoint
			}
		}
	},
	"CMD": func(st *dockerAnalyzeState, source dockerInstruction, args string) {
		if st.fact != nil {
			st.stage.declarations.cmd = dockerStartupDeclaration(source, "CMD", args)
			st.stage.declarations.cmdState = dockerCmdExplicit
		}
	},
	"COPY": func(st *dockerAnalyzeState, source dockerInstruction, args string) {
		if st.fact != nil {
			if copyFrom, ok := dockerCopyFrom(st.file, source, args, st.stage.name, st.previous); ok {
				st.stage.declarations.copies = append(st.stage.declarations.copies, copyFrom)
			}
		}
	},
	"ONBUILD": func(st *dockerAnalyzeState, source dockerInstruction, args string) {
		st.handleOnBuild(source, args)
	},
}

func parseDockerMutableImageTag(fromImage string) (imageName, digest string, declaredTag *string, ok bool) {
	withoutDigest, digest, hasDigest := strings.Cut(fromImage, "@")
	lastPart := withoutDigest[strings.LastIndexByte(withoutDigest, '/')+1:]
	_, tag, tagged := strings.Cut(lastPart, ":")
	if hasDigest || (tagged && tag != "latest") {
		return "", "", nil, false
	}
	imageName = withoutDigest
	if tagged {
		imageName = strings.TrimSuffix(withoutDigest, ":"+tag)
		declaredTag = &tag
	}
	return imageName, digest, declaredTag, true
}

func (st *dockerAnalyzeState) hasValidFinalImageForCapability(boundary dockerConfigValue) bool {
	return boundary.gap == "" && st.stage.fromProblem == "" && st.stage.localBase.start == 0 &&
		st.stage.fromImage != "" && st.stage.fromImage != "scratch" && dockerImageRef.MatchString(st.stage.fromImage)
}

func (st *dockerAnalyzeState) attachFinalImageCapability(boundary dockerConfigValue) {
	if !st.hasValidFinalImageForCapability(boundary) {
		return
	}
	imageName, digest, declaredTag, ok := parseDockerMutableImageTag(st.stage.fromImage)
	if !ok {
		return
	}
	for i := len(st.signals) - 1; i >= 0; i-- {
		sig := &st.signals[i]
		if sig.SignalID != protocol.SigLinuxContainerCgroupOOM || sig.LineStart != st.stage.from.start || sig.LineEnd != st.stage.from.end {
			continue
		}
		sig.Capability = "docker-final-image-reference"
		sig.DockerImageReference = &protocol.DockerImageReferenceDeclaration{
			Image: imageName, Tag: declaredTag, ImmutableDigest: digest,
			DeclarationAnchor: st.stage.from.anchor(st.file), IsFinalStage: true,
		}
		return
	}
}

func (st *dockerAnalyzeState) finalizeStageChecks(boundary dockerConfigValue) {
	if boundary.gap != "" {
		subject := st.file + ":stage:default-final"
		st.emitGap(subject, "dockerfile-base", boundary)
		st.emitGap(subject, "dockerfile-user", boundary)
		st.emitGap(subject, "dockerfile-healthcheck", boundary)
		return
	}
	if st.stage.from.start == 0 {
		return
	}
	name := st.stage.name
	if name == "" {
		name = "line-" + strconv.Itoa(st.stage.from.start)
	}
	subject := st.file + ":stage:" + name
	st.emitGap(subject, "dockerfile-base", st.stage.base)
	st.emitGap(subject, "dockerfile-user", st.stage.user)
	st.emitGap(subject, "dockerfile-healthcheck", st.stage.health)
	st.emitStageRiskSignal(st.stage.user, dockerSignalMeta{
		id: protocol.SigLinuxContainerCgroupOOM, domain: protocol.DomainLinuxSystem, section: "USER",
		severity: "audit_required", confidence: "high",
		action: "Create and switch to an unprivileged non-root USER before ENTRYPOINT/CMD.",
	})
	st.emitStageRiskSignal(st.stage.health, dockerSignalMeta{
		id: protocol.SigNetLBHealthcheckOrDrainRisk, domain: protocol.DomainNetworkLB, section: "HEALTHCHECK",
		severity: "advisory", confidence: "medium",
		action: "Define a lightweight HEALTHCHECK or document external Kubernetes readiness/liveness probes.",
	})
}

func (st *dockerAnalyzeState) emitStageRiskSignal(val dockerConfigValue, m dockerSignalMeta) {
	if val.risk == "" {
		return
	}
	anchor := val.source
	if anchor.start == 0 {
		anchor = st.stage.from
	}
	m.detail = val.risk
	st.addSignal(anchor, m)
}

func AnalyzeDockerfile(file string, src []byte, report func(protocol.InfraScopeGap), fact func(archfacts.InfraFact)) []protocol.HighLevelSignal {
	st := &dockerAnalyzeState{
		file:     file,
		report:   report,
		fact:     fact,
		previous: make(map[string]dockerStage),
	}
	boundary := walkDockerInstructions(src, func(source dockerInstruction, op, args string) {
		if handler, ok := dockerInstructionHandlers[strings.ToUpper(op)]; ok {
			handler(st, source, args)
		}
	})
	if st.fact != nil {
		observeDockerFinalStage(st.fact, file, st.stage, boundary)
	}
	st.attachFinalImageCapability(boundary)
	st.finalizeStageChecks(boundary)
	return st.signals
}

func (d dockerInstruction) anchor(file string) archfacts.Anchor {
	return archfacts.Anchor{File: file, Line: d.start, Column: d.column}
}

func observeDockerFinalStage(fact func(archfacts.InfraFact), file string, stage dockerStage, boundary dockerConfigValue) {
	root := archfacts.InfraNode{At: archfacts.Anchor{File: file}, Name: file}
	if boundary.gap != "" {
		fact(archfacts.InfraFact{
			Relation: archfacts.DockerFinalStage, Source: root, At: boundary.source.anchor(file), Reason: boundary.gap,
		})
		return
	}
	if stage.from.start == 0 {
		return
	}
	if stage.fromProblem != "" {
		fact(archfacts.InfraFact{
			Relation: archfacts.DockerFinalStage, Source: root, At: stage.from.anchor(file), Reason: stage.fromProblem,
		})
		return
	}
	name := stage.name
	if name == "" {
		name = fmt.Sprintf("line-%d", stage.from.start)
	}
	final := archfacts.InfraNode{At: stage.from.anchor(file), Name: name}
	fact(archfacts.InfraFact{Relation: archfacts.DockerFinalStage, Source: root, Target: final, At: final.At})
	emitDockerFinalBaseAndUser(fact, file, final, stage)
	observeDockerDeclarations(fact, final, stage.declarations)
}

func emitDockerFinalBaseAndUser(fact func(archfacts.InfraFact), file string, final archfacts.InfraNode, stage dockerStage) {
	base := archfacts.InfraFact{Relation: archfacts.DockerFinalBase, Source: final, At: final.At, Reason: stage.baseUnknown}
	if stage.localBase.start != 0 {
		base.Target = archfacts.InfraNode{At: stage.localBase.anchor(file), Name: stage.localBaseName}
	}
	if base.Target.Name != "" || base.Reason != "" {
		fact(base)
	}

	user := archfacts.InfraFact{
		Relation: archfacts.DockerFinalUser, Source: final, At: stage.user.source.anchor(file), Reason: stage.user.gap,
	}
	if stage.user.value != "" {
		user.Target = archfacts.InfraNode{At: user.At, Name: "USER " + stage.user.value}
	}
	if user.Target.Name != "" || user.Reason != "" {
		fact(user)
	}
}

func (d *dockerDeclarations) inheritUnknown(value dockerConfigValue) {
	d.entrypoint, d.cmd, d.health = value, value, value
	d.cmdState = dockerCmdUnknownTrigger
}

func (d *dockerDeclarations) inherit(base dockerStage, from dockerInstruction, name string) {
	if base.duplicateName || base.name == name {
		d.inheritUnknown(dockerConfigValue{source: from, gap: "Ambiguous local FROM stage name"})
		return
	}
	parent := base.declarations
	d.invalidBase = parent.invalidBase
	if base.fromProblem != "" {
		d.invalidBase = dockerConfigValue{source: base.from, gap: base.fromProblem}
	}
	if d.invalidBase.gap != "" {
		return
	}
	d.entrypoint, d.cmd, d.health = parent.entrypoint, parent.effectiveCmd(), parent.health
	if parent.onBuildEntrypoint.gap != "" {
		d.entrypoint, d.cmd = parent.onBuildEntrypoint, parent.onBuildEntrypoint
	}
	if parent.onBuildCmd.gap != "" {
		d.cmd, d.cmdState = parent.onBuildCmd, dockerCmdUnknownTrigger
	}
	if base.onBuildHealth.gap != "" {
		d.health = base.onBuildHealth
	}
}

func (d dockerDeclarations) effectiveCmd() dockerConfigValue {
	if d.cmdState == dockerCmdClearedByEntrypoint {
		// 未声明本地 CMD 时，ENTRYPOINT 本身是清空 CMD 的证据锚。
		return d.entrypoint
	}
	return d.cmd
}

func observeDockerDeclarations(fact func(archfacts.InfraFact), final archfacts.InfraNode, declarations dockerDeclarations) {
	if declarations.invalidBase.gap != "" {
		declarations.inheritUnknown(declarations.invalidBase)
	}
	health := declarations.health
	if health.source.start != 0 && health.gap == "" {
		health.value = "HEALTHCHECK CMD"
		if health.risk != "" {
			health.value = "HEALTHCHECK NONE"
		}
	}
	for _, config := range []struct {
		relation archfacts.InfraRelation
		value    dockerConfigValue
	}{
		{archfacts.DockerFinalEntrypoint, declarations.entrypoint},
		{archfacts.DockerFinalCmd, declarations.effectiveCmd()},
		{archfacts.DockerFinalHealthcheck, health},
	} {
		if config.value.value == "" && config.value.gap == "" {
			continue
		}
		at := config.value.source.anchor(final.At.File)
		fact(archfacts.InfraFact{
			Relation: config.relation, Source: final, At: at, Reason: config.value.gap,
			Target: archfacts.InfraNode{At: at, Name: config.value.value},
		})
	}
	for _, copyFrom := range declarations.copies {
		copyFrom.Source = final
		fact(copyFrom)
	}
}
