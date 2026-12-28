package crosslang

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"gopkg.in/yaml.v3"
)

// InfraKind classifies recognized infrastructure configuration files.
type InfraKind string

const (
	InfraUnknown       InfraKind = ""
	InfraDockerfile    InfraKind = "dockerfile"
	InfraDockerCompose InfraKind = "docker_compose"
	InfraNginx         InfraKind = "nginx"
	InfraKubernetes    InfraKind = "kubernetes"
	InfraSQL           InfraKind = "sql"
	InfraSysctl        InfraKind = "sysctl"
)

var composeBaseNames = []string{"compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"}

type composeBaseSource struct {
	services *yaml.Node
	direct   map[string]*yaml.Node
	file     string
	lines    []string
	nodes    map[*yaml.Node]bool
}

const ComposeStopSignalCapability = "compose-stop-signal"

var (
	infraDurRe        = regexp.MustCompile(`^(\d+(?:\.\d+)?)\s*(ms|s|m|h)?$`)
	k8sPreStopSleepRe = regexp.MustCompile(`^\s*(?:exec\s+)?(?:/[^\s]+/)?sleep\s+(?:"(\d+)"|'(\d+)'|(\d+))(?:[\s;&|]|$)`)
)

type k8sResourceLimitsState uint8

const (
	k8sResourceLimitsUnavailable k8sResourceLimitsState = iota
	k8sResourceLimitsComplete
	k8sResourceLimitsIncomplete
)

var (
	sqlLeadingWildRe  = regexp.MustCompile(`(?i)\bLIKE\s+'%[^']`)
	sqlLockTableRe    = regexp.MustCompile(`(?i)\bLOCK\s+TABLE\b`)
	sqlBeginTxRe      = regexp.MustCompile(`(?i)^\s*BEGIN(?:\s+TRANSACTION)?\s*;`)
	sqlMultiSrcCoalRe = regexp.MustCompile(`(?i)\bCOALESCE\s*\(\s*([a-z_][a-z0-9_]*)\.[a-z0-9_]+\s*,\s*([a-z_][a-z0-9_]*)\.[a-z0-9_]+\s*\)`)
)

var infraKindRules = []struct {
	exts  map[string]bool
	match func(base string, src []byte) bool
	kind  InfraKind
}{
	{
		match: func(base string, _ []byte) bool {
			return base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile")
		},
		kind: InfraDockerfile,
	},
	{
		exts: map[string]bool{".yml": true, ".yaml": true},
		match: func(base string, _ []byte) bool {
			return strings.HasPrefix(base, "docker-compose") || strings.HasPrefix(base, "compose.")
		},
		kind: InfraDockerCompose,
	},
	{
		exts: map[string]bool{".conf": true},
		match: func(base string, src []byte) bool {
			return strings.HasPrefix(base, "nginx") || strings.Contains(string(src), "proxy_pass")
		},
		kind: InfraNginx,
	},
	{
		exts:  map[string]bool{".conf": true, ".sysctl": true, "": true},
		match: func(base string, _ []byte) bool { return strings.Contains(base, "sysctl") },
		kind:  InfraSysctl,
	},
	{
		exts: map[string]bool{".sql": true},
		kind: InfraSQL,
	},
	{
		exts: map[string]bool{".yml": true, ".yaml": true},
		match: func(_ string, src []byte) bool {
			s := string(src)
			return strings.Contains(s, "apiVersion:") && strings.Contains(s, "kind:")
		},
		kind: InfraKubernetes,
	},
}

// DetectInfraKind identifies whether relPath/src belongs to one of the 6 supported infra config types.
func DetectInfraKind(relPath string, src []byte) InfraKind {
	base := strings.ToLower(path.Base(relPath))
	ext := strings.ToLower(path.Ext(base))
	for _, rule := range infraKindRules {
		if rule.exts != nil && !rule.exts[ext] {
			continue
		}
		if rule.match == nil || rule.match(base, src) {
			return rule.kind
		}
	}
	return InfraUnknown
}

// AnalyzeInfraFile runs the matching infrastructure thin adapter and emits anchored HighLevelSignals.
func AnalyzeInfraFile(relPath string, src []byte) []HighLevelSignal {
	return analyzeInfraFile(relPath, src, nil, nil, nil)
}

var infraFileAnalyzers = map[InfraKind]func(relPath string, src []byte, readRelated func(string) ([]byte, error), gap func(InfraScopeGap), fact func(archfacts.InfraFact)) []HighLevelSignal{
	InfraDockerfile: func(relPath string, src []byte, _ func(string) ([]byte, error), gap func(InfraScopeGap), fact func(archfacts.InfraFact)) []HighLevelSignal {
		return analyzeDockerfile(relPath, src, gap, fact)
	},
	InfraDockerCompose: func(relPath string, src []byte, readRelated func(string) ([]byte, error), _ func(InfraScopeGap), _ func(archfacts.InfraFact)) []HighLevelSignal {
		return analyzeDockerCompose(relPath, src, readRelated, nil)
	},
	InfraNginx: func(relPath string, src []byte, _ func(string) ([]byte, error), gap func(InfraScopeGap), fact func(archfacts.InfraFact)) []HighLevelSignal {
		return analyzeNginxConf(relPath, src, nil, gap, fact)
	},
	InfraKubernetes: func(relPath string, src []byte, _ func(string) ([]byte, error), gap func(InfraScopeGap), fact func(archfacts.InfraFact)) []HighLevelSignal {
		return analyzeKubernetesYAML(relPath, src, nil, gap, fact)
	},
	InfraSQL: func(relPath string, src []byte, _ func(string) ([]byte, error), _ func(InfraScopeGap), _ func(archfacts.InfraFact)) []HighLevelSignal {
		return analyzeSQLInfra(relPath, src)
	},
	InfraSysctl: func(relPath string, src []byte, _ func(string) ([]byte, error), _ func(InfraScopeGap), _ func(archfacts.InfraFact)) []HighLevelSignal {
		return analyzeSysctlConf(relPath, src)
	},
}

func analyzeInfraFile(relPath string, src []byte, readRelated func(string) ([]byte, error), gap func(InfraScopeGap), fact func(archfacts.InfraFact)) []HighLevelSignal {
	fn := infraFileAnalyzers[DetectInfraKind(relPath, src)]
	if fn == nil {
		return nil
	}
	return fn(relPath, src, readRelated, gap, fact)
}

// ObserveLegacyConfig returns evidence only for the locally parsed producer scope.
func ObserveLegacyConfig(root, file string, src []byte) (string, []HighLevelSignal, map[string]int) {
	covered := make(map[string]int)
	observe := func(subject string) { covered[subject]++ }
	switch DetectInfraKind(file, src) {
	case InfraDockerCompose:
		readRelated := func(name string) ([]byte, error) {
			_, raw, err := ReadWorkspaceFile(root, name)
			return raw, err
		}
		return ComposeStopSignalCapability, analyzeDockerCompose(file, src, readRelated, observe), covered
	case InfraNginx:
		return "nginx-location-directives", analyzeNginxConf(file, src, observe, nil, nil), covered
	case InfraKubernetes:
		return "k8s-prestop-grace", analyzeKubernetesYAML(file, src, observe, nil, nil), covered
	default:
		return "", nil, nil
	}
}

func composeServices(src []byte) (*yaml.Node, map[string]*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, nil, err
	}
	if len(doc.Content) == 0 {
		return nil, nil, fmt.Errorf("empty Compose document")
	}
	root := doc.Content[0]
	services := composeField(root, "services")
	if services == nil || services.Kind != yaml.MappingNode {
		return nil, nil, fmt.Errorf("Compose services must be a mapping")
	}
	return services, directComposeFields(directComposeFields(root)["services"]), nil
}

// 仅用于声明证据。兼容发射仍走原有的 alias、merge 和 overlay 解析。
func directComposeFields(node *yaml.Node) map[string]*yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode || node.Tag != "!!map" {
		return nil
	}
	fields := make(map[string]*yaml.Node, len(node.Content)/2)
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i]
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || isComposeMergeKey(key) || fields[key.Value] != nil {
			return nil
		}
		fields[key.Value] = node.Content[i+1]
	}
	return fields
}

func isComposeMergeKey(key *yaml.Node) bool {
	return key != nil && (key.Tag == "!!merge" || key.Value == "<<")
}

func unwrapComposeAlias(node *yaml.Node) *yaml.Node {
	var seen map[*yaml.Node]bool
	for node != nil && node.Kind == yaml.AliasNode {
		if seen == nil {
			seen = make(map[*yaml.Node]bool, 2)
		}
		if seen[node] {
			return nil
		}
		seen[node] = true
		node = node.Alias
	}
	return node
}

func composeField(node *yaml.Node, key string) *yaml.Node {
	return composeFieldVisited(node, key, make(map[*yaml.Node]bool))
}

func composeFieldVisited(node *yaml.Node, key string, visited map[*yaml.Node]bool) *yaml.Node {
	node = unwrapComposeAlias(node)
	if node == nil || node.Kind != yaml.MappingNode || visited[node] {
		return nil
	}
	visited[node] = true
	if hit := composeDirectMapField(node, key); hit != nil {
		return hit
	}
	// Fallback to YAML merge keys `<<: *anchor` or `<<: [*a, *b]` in spec order (first match wins).
	for i := 0; i+1 < len(node.Content); i += 2 {
		if !isComposeMergeKey(node.Content[i]) {
			continue
		}
		if hit := composeMergeField(node.Content[i+1], key, visited); hit != nil {
			return hit
		}
	}
	return nil
}

func composeDirectMapField(node *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(node.Content); i += 2 {
		if !isComposeMergeKey(node.Content[i]) && node.Content[i].Value == key {
			return unwrapComposeAlias(node.Content[i+1])
		}
	}
	return nil
}

func composeMergeField(raw *yaml.Node, key string, visited map[*yaml.Node]bool) *yaml.Node {
	merged := unwrapComposeAlias(raw)
	if merged == nil {
		return nil
	}
	switch merged.Kind {
	case yaml.MappingNode:
		return composeFieldVisited(merged, key, visited)
	case yaml.SequenceNode:
		for _, elem := range merged.Content {
			if hit := composeFieldVisited(elem, key, visited); hit != nil {
				return hit
			}
		}
	}
	return nil
}

// Compose overlays merge mappings; an explicitly replaced parent prevents inheritance.
func effectiveComposeField(overlay, base *yaml.Node, keys ...string) *yaml.Node {
	if overlay == nil {
		overlay, base = base, nil
	}
	if overlay == nil || len(keys) == 0 || overlay.Tag == "!reset" {
		return overlay
	}
	overlay = unwrapComposeAlias(overlay)
	if overlay == nil || overlay.Kind != yaml.MappingNode {
		return nil
	}
	if overlay.Tag == "!override" {
		base = nil
	}
	return effectiveComposeField(composeField(overlay, keys[0]), composeField(base, keys[0]), keys[1:]...)
}

func (b *composeBaseSource) recordNodes(node *yaml.Node) {
	if node == nil || b.nodes[node] {
		return
	}
	b.nodes[node] = true
	for _, child := range node.Content {
		b.recordNodes(child)
	}
	b.recordNodes(node.Alias)
}

func composeOverlayBase(relPath string, readRelated func(string) ([]byte, error)) (composeBaseSource, string) {
	for _, name := range composeBaseNames {
		if strings.EqualFold(path.Base(relPath), name) {
			return composeBaseSource{}, ""
		}
	}
	if readRelated == nil {
		return composeBaseSource{}, "overlay_without_base"
	}
	for _, name := range composeBaseNames {
		basePath := path.Join(path.Dir(relPath), name)
		raw, err := readRelated(basePath)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return composeBaseSource{}, "overlay_base_unavailable"
		}
		base, direct, err := composeServices(raw)
		if err != nil {
			return composeBaseSource{}, "overlay_base_unavailable"
		}
		source := composeBaseSource{
			services: base,
			direct:   direct,
			file:     basePath,
			lines:    strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n"),
			nodes:    make(map[*yaml.Node]bool),
		}
		source.recordNodes(base)
		return source, ""
	}
	return composeBaseSource{}, "overlay_without_base"
}

func composeLimitValue(node *yaml.Node) bool {
	if node == nil || node.Tag == "!reset" || node.Tag == "!!null" {
		return false
	}
	value := strings.TrimSpace(node.Value)
	if value == "" {
		return false
	}
	if n, err := strconv.ParseFloat(strings.TrimRight(value, "kKmMgGbB"), 64); err == nil {
		return n > 0
	}
	return node.Kind == yaml.ScalarNode
}
