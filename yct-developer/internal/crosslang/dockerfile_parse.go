package crosslang

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

func dockerStartupDeclaration(source dockerInstruction, op, args string) dockerConfigValue {
	value := dockerConfigValue{source: source, gap: "Unsupported " + op + " declaration"}
	switch {
	case args == "", strings.HasPrefix(args, "--"):
		return value
	case strings.HasPrefix(args, "["):
		command, valid := dockerStringArray(args)
		if !valid {
			return value
		}
		value.value = op + " exec"
		if len(command) == 0 {
			value.value = op + " reset"
		}
	default:
		value.value = op + " shell"
	}
	value.gap = ""
	return value
}

func dockerStringArray(args string) ([]*string, bool) {
	var items []*string
	if json.Unmarshal([]byte(args), &items) != nil {
		return nil, false
	}
	for _, item := range items {
		if item == nil {
			return nil, false
		}
	}
	return items, true
}

func parseDockerCopyFlags(args string) (name string, flags, fromFlags int, rest string) {
	for strings.HasPrefix(args, "--") {
		flag, next := dockerCopyFlag(args)
		if flag == "--" {
			break
		}
		flags++
		if key, value, _ := strings.Cut(flag, "="); key == "--from" {
			fromFlags++
			name = value
		}
		args = next
	}
	return name, flags, fromFlags, args
}

func dockerCopyFrom(file string, source dockerInstruction, args, stageName string, previous map[string]dockerStage) (archfacts.InfraFact, bool) {
	name, flags, fromFlags, rest := parseDockerCopyFlags(args)
	if fromFlags == 0 {
		return archfacts.InfraFact{}, false
	}
	result := archfacts.InfraFact{
		Relation: archfacts.DockerFinalCopyFrom, At: source.anchor(file),
		Reason: "COPY --from does not identify a supported, unambiguous preceding local stage",
	}
	base, local := previous[strings.ToLower(name)]
	validStage := flags == 1 && dockerStageName.MatchString(name) && local &&
		base.name != stageName && !base.duplicateName && base.fromProblem == ""
	if validStage && dockerCopyOperands(rest) {
		result.Target = archfacts.InfraNode{At: base.from.anchor(file), Name: base.name}
		result.Reason = ""
	}
	return result, true
}

// 只划分前导 flag，避免把带引号的 flag 值中的文字当成另一个 flag。
func dockerCopyFlag(args string) (flag, rest string) {
	var quote byte
	for i := 0; i < len(args); i++ {
		c := args[i]
		switch {
		case c == '\\' && quote != '\'':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == ' ' || c == '\t':
			return args[:i], strings.TrimSpace(args[i:])
		}
	}
	return args, ""
}

func dockerCopyOperands(args string) bool {
	if strings.HasPrefix(args, "[") {
		items, valid := dockerStringArray(args)
		if !valid || len(items) < 2 {
			return false
		}
		for _, item := range items {
			if *item == "" {
				return false
			}
		}
		return true
	}
	return !strings.ContainsAny(args, "\"'\\") && len(strings.Fields(args)) >= 2
}

func dockerFrom(args string) (image, name, problem string) {
	fields := strings.Fields(args)
	if len(fields) > 0 {
		if value, ok := strings.CutPrefix(fields[0], "--platform="); ok && value != "" {
			fields = fields[1:]
		}
	}
	if len(fields) == 3 && strings.EqualFold(fields[1], "as") && dockerStageName.MatchString(fields[2]) {
		name = strings.ToLower(fields[2])
	} else if len(fields) != 1 {
		return "", "", "Unsupported FROM syntax"
	}
	image = fields[0]
	if strings.Contains(image, "$") {
		return image, name, "Dynamic FROM image depends on build-time values"
	}
	return image, name, ""
}

func dockerEffectiveUser(source dockerInstruction, args string) dockerConfigValue {
	value := dockerConfigValue{source: source}
	if !dockerUserGroup.MatchString(args) {
		value.gap = "Dynamic or unsupported USER instruction"
		return value
	}
	account, _, _ := strings.Cut(args, ":")
	if account == "root" || strings.Trim(account, "0") == "" {
		value.risk = "Default final Dockerfile stage configures root as USER"
	}
	return value
}

func dockerHealthcheckExec(rest string, value, unsupported dockerConfigValue) (dockerConfigValue, dockerConfigValue) {
	if !strings.HasPrefix(rest, "[") {
		return value, value
	}
	if command, valid := dockerStringArray(rest); valid && len(command) > 0 && *command[0] != "" {
		return value, value
	}
	// 旧报告保留 Go 将后续 null 项解码为空字符串的行为。
	var command []string
	if json.Unmarshal([]byte(rest), &command) == nil && len(command) > 0 && command[0] != "" {
		return value, unsupported
	}
	return unsupported, unsupported
}

func dockerEffectiveHealthcheck(source dockerInstruction, args string) (legacy, declaration dockerConfigValue) {
	value := dockerConfigValue{source: source}
	if strings.EqualFold(args, "NONE") {
		value.risk = "Default final Dockerfile stage explicitly disables HEALTHCHECK"
		return value, value
	}
	unsupported := dockerConfigValue{source: source, gap: "Unsupported HEALTHCHECK instruction"}
	op, rest := dockerOperation(args)
	for strings.HasPrefix(op, "--") && validDockerHealthOption(op) {
		op, rest = dockerOperation(rest)
	}
	if !strings.EqualFold(op, "CMD") || rest == "" {
		return unsupported, unsupported
	}
	return dockerHealthcheckExec(rest, value, unsupported)
}

func validDockerHealthOption(option string) bool {
	key, value, _ := strings.Cut(option, "=")
	switch key {
	case "--interval", "--timeout", "--start-period", "--start-interval":
		duration, err := time.ParseDuration(value)
		return err == nil && duration >= time.Millisecond
	case "--retries":
		retries, err := strconv.Atoi(value)
		return err == nil && retries > 0
	default:
		return false
	}
}

func dockerOperation(line string) (op, args string) {
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		return line[:i], strings.TrimSpace(line[i:])
	}
	return line, ""
}

func checkDockerDirective(raw, trimmed string, lineNum int) (matched bool, errVal dockerConfigValue) {
	match := dockerDirective.FindStringSubmatch(trimmed)
	if match == nil {
		return false, dockerConfigValue{}
	}
	at := dockerInstruction{start: lineNum, end: lineNum, column: len(raw) - len(strings.TrimLeft(raw, " \t")) + 1}
	if strings.EqualFold(match[1], "syntax") && match[2] != "docker/dockerfile:1" {
		return true, dockerConfigValue{source: at, gap: "Unsupported Dockerfile syntax frontend prevents static interpretation"}
	}
	if strings.EqualFold(match[1], "escape") && match[2] != "\\" {
		return true, dockerConfigValue{source: at, gap: "Unsupported Dockerfile escape directive obscures instruction boundaries"}
	}
	return true, dockerConfigValue{}
}

type dockerWalkState struct {
	logical    strings.Builder
	source     dockerInstruction
	directives bool
}

func (ws *dockerWalkState) stepLine(i int, raw string, visit func(dockerInstruction, string, string)) (dockerConfigValue, bool) {
	trimmed := strings.TrimSpace(raw)
	if ws.directives {
		matched, errVal := checkDockerDirective(raw, trimmed, i+1)
		if errVal.gap != "" {
			return errVal, true
		}
		if matched {
			return dockerConfigValue{}, false
		}
		ws.directives = false
	}
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return dockerConfigValue{}, false
	}
	if ws.source.start == 0 {
		ws.source = dockerInstruction{start: i + 1, column: len(raw) - len(strings.TrimLeft(raw, " \t")) + 1, snippet: trimmed}
		raw = strings.TrimLeft(raw, " \t")
	}
	ws.source.end = i + 1
	line := strings.TrimRight(raw, " \t")
	if strings.HasSuffix(line, "\\") && !strings.HasSuffix(line, "\\\\") {
		ws.logical.WriteString(line[:len(line)-1])
		return dockerConfigValue{}, false
	}
	ws.logical.WriteString(line)
	op, args := dockerOperation(strings.TrimSpace(ws.logical.String()))
	if dockerMayStartHeredoc(op, args) {
		return dockerConfigValue{source: ws.source, gap: "Dockerfile heredoc obscures the default final stage"}, true
	}
	visit(ws.source, op, args)
	ws.source = dockerInstruction{}
	ws.logical.Reset()
	return dockerConfigValue{}, false
}

// 遇到无法确定边界的语法时停止扫描，已识别的外部 FROM 仍可审计。
func walkDockerInstructions(src []byte, visit func(dockerInstruction, string, string)) dockerConfigValue {
	lines := strings.Split(strings.TrimPrefix(strings.ReplaceAll(string(src), "\r\n", "\n"), "\ufeff"), "\n")
	ws := &dockerWalkState{directives: true}
	for i, raw := range lines {
		if errVal, stop := ws.stepLine(i, raw, visit); stop {
			return errVal
		}
	}
	if ws.source.start != 0 {
		return dockerConfigValue{source: ws.source, gap: "Unterminated Dockerfile continuation obscures instruction boundaries"}
	}
	return dockerConfigValue{}
}

func argsContainUnquotedHeredoc(args string) bool {
	var quote byte
	for i := 0; i < len(args); i++ {
		c := args[i]
		if c == '\\' && quote != '\'' {
			i++
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '<' && i+1 < len(args) && args[i+1] == '<' {
			return true
		}
	}
	return false
}

func dockerMayStartHeredoc(op, args string) bool {
	if strings.EqualFold(op, "ONBUILD") {
		op, args = dockerOperation(args)
	}
	upper := strings.ToUpper(op)
	if upper != "RUN" && upper != "COPY" && upper != "ADD" {
		return false
	}
	return argsContainUnquotedHeredoc(args)
}
