package stages

import (
	"path/filepath"
	"strings"
	"sync/atomic"
)

// bashCommandMutatesFiles parses shell tokens/redirections outside quotes to detect side-effectful file writes
// without false-blocking pure inspection invocations such as `python -c "print(1)"`.
func bashCommandMutatesFiles(cmd string) bool {
	return bashCommandMutatesFilesDepth(cmd, 0)
}

func bashCommandMutatesFilesDepth(cmd string, depth int) bool {
	if depth > 6 || strings.TrimSpace(cmd) == "" {
		return false
	}
	if hasUnquotedFileRedirection(cmd) {
		return true
	}
	for _, sub := range extractCommandSubstitutions(cmd) {
		if bashCommandMutatesFilesDepth(sub, depth+1) {
			return true
		}
	}
	for _, seg := range splitShellSegments(cmd) {
		if segmentMutatesFiles(seg, depth) {
			return true
		}
	}
	return false
}

func segmentMutatesFiles(seg string, depth int) bool {
	trimSeg := strings.TrimSpace(seg)
	if strings.HasPrefix(trimSeg, "(") && strings.HasSuffix(trimSeg, ")") && len(trimSeg) >= 2 {
		return bashCommandMutatesFilesDepth(trimSeg[1:len(trimSeg)-1], depth+1)
	}
	return bashTokensMutateFiles(tokenizeShellArgs(trimSeg), depth)
}

type bashMutatorFunc func(rest []string, depth int) bool

var bashEnvValueFlags = map[string]bool{
	"-u": true, "-C": true, "-S": true, "--unset": true, "--chdir": true,
}

func mutateEnvCommand(rest []string, depth int) bool {
	i := 0
	for i < len(rest) {
		arg := rest[i]
		if arg == "--" {
			i++
			break
		}
		if bashEnvValueFlags[arg] {
			i += 2
			continue
		}
		if strings.HasPrefix(arg, "-") || isShellEnvAssign(arg) {
			i++
			continue
		}
		break
	}
	return i < len(rest) && bashTokensMutateFiles(rest[i:], depth+1)
}

func mutateTimeoutCommand(rest []string, depth int) bool {
	i := skipValuedFlags(rest, "-s", "-k", "--signal", "--kill-after")
	if i < len(rest) {
		i++
	}
	return i < len(rest) && bashTokensMutateFiles(rest[i:], depth+1)
}

var bashMutatorCache atomic.Pointer[map[string]bashMutatorFunc]

func buildBashMutatorMap() map[string]bashMutatorFunc {
	alwaysWrite := func([]string, int) bool { return true }
	evalMutator := func(rest []string, depth int) bool {
		return len(rest) > 0 && bashCommandMutatesFilesDepth(strings.Join(rest, " "), depth+1)
	}
	return map[string]bashMutatorFunc{
		"env":         mutateEnvCommand,
		"command":     mutateAfterFlags,
		"nohup":       mutateAfterFlags,
		"time":        mutateAfterFlags,
		"exec":        mutateAfterFlags,
		"sh":          mutateShellDashC,
		"bash":        mutateShellDashC,
		"zsh":         mutateShellDashC,
		"dash":        mutateShellDashC,
		"ksh":         mutateShellDashC,
		"fish":        mutateShellDashC,
		"apply_patch": alwaysWrite,
		"patch":       alwaysWrite,
		"rm":          alwaysWrite,
		"mv":          alwaysWrite,
		"cp":          alwaysWrite,
		"install":     alwaysWrite,
		"touch":       alwaysWrite,
		"truncate":    alwaysWrite,
		"mkdir":       alwaysWrite,
		"rmdir":       alwaysWrite,
		"nice":        mutateAfterValuedFlags("-n", "-u", "-g", "-C"),
		"sudo":        mutateAfterValuedFlags("-n", "-u", "-g", "-C"),
		"timeout":     mutateTimeoutCommand,
		"stdbuf":      mutateAfterValuedFlags("-i", "-o", "-e"),
		"eval":        evalMutator,
		"tee":         mutateTeeCommand,
		"dd":          mutateDDCommand,
		"curl":        mutateCurlCommand,
		"wget":        mutateWgetCommand,
		"git":         mutateGitCommand,
		"sed":         mutateSedCommand,
		"gsed":        mutateSedCommand,
		"perl":        mutatePerlCommand,
		"python":      mutateInterpreterCommand,
		"python3":     mutateInterpreterCommand,
		"node":        mutateInterpreterCommand,
		"nodejs":      mutateInterpreterCommand,
		"ruby":        mutateInterpreterCommand,
		"pwsh":        mutateInterpreterCommand,
	}
}

func lookupBashMutator(prog string) bashMutatorFunc {
	mPtr := bashMutatorCache.Load()
	if mPtr == nil {
		m := buildBashMutatorMap()
		bashMutatorCache.Store(&m)
		mPtr = &m
	}
	return (*mPtr)[prog]
}

func skipValuedFlags(rest []string, valueFlags ...string) int {
	valSet := make(map[string]bool, len(valueFlags))
	for _, f := range valueFlags {
		valSet[f] = true
	}
	i := 0
	for i < len(rest) && strings.HasPrefix(rest[i], "-") {
		if valSet[rest[i]] && i+1 < len(rest) {
			i += 2
			continue
		}
		i++
	}
	return i
}

func mutateAfterFlags(rest []string, depth int) bool {
	i := skipValuedFlags(rest)
	return i < len(rest) && bashTokensMutateFiles(rest[i:], depth+1)
}

func mutateAfterValuedFlags(flags ...string) bashMutatorFunc {
	return func(rest []string, depth int) bool {
		i := skipValuedFlags(rest, flags...)
		return i < len(rest) && bashTokensMutateFiles(rest[i:], depth+1)
	}
}

func mutateShellDashC(rest []string, depth int) bool {
	for i, tok := range rest {
		isC := tok == "-c" || (strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && strings.Contains(tok, "c"))
		if isC && i+1 < len(rest) && bashCommandMutatesFilesDepth(rest[i+1], depth+1) {
			return true
		}
	}
	return false
}

func lookupGitSubcommandMutator(sub string) func(srest []string) bool {
	switch sub {
	case "mv", "rm", "restore", "am":
		return func([]string) bool { return true }
	case "apply":
		return gitApplyMutates
	case "clean":
		return gitCleanMutates
	case "reset", "checkout":
		return hasPathOrResetArg
	}
	return nil
}

func gitApplyMutates(srest []string) bool {
	for _, flag := range srest {
		if flag == "--check" || flag == "--stat" || flag == "--numstat" || flag == "--summary" {
			return false
		}
	}
	return true
}

func gitCleanMutates(srest []string) bool {
	for _, flag := range srest {
		if flag == "--force" || (strings.HasPrefix(flag, "-") && strings.ContainsAny(flag, "fd")) {
			return true
		}
	}
	return false
}

func hasPathOrResetArg(srest []string) bool {
	for _, arg := range srest {
		if arg == "--hard" || arg == "--merge" || arg == "--" || strings.Contains(arg, "/") || strings.Contains(arg, ".") {
			return true
		}
	}
	return false
}

func mutateGitCommand(rest []string, _ int) bool {
	gi := skipValuedFlags(rest, "-C", "-c", "--git-dir", "--work-tree", "--namespace")
	if gi >= len(rest) {
		return false
	}
	if fn := lookupGitSubcommandMutator(rest[gi]); fn != nil {
		return fn(rest[gi+1:])
	}
	return false
}

func mutateSedCommand(rest []string, _ int) bool {
	for _, tok := range rest {
		if tok == "-i" || strings.HasPrefix(tok, "-i") || strings.HasPrefix(tok, "--in-place") {
			return true
		}
	}
	return false
}

func mutatePerlCommand(rest []string, _ int) bool {
	for _, tok := range rest {
		isInPlace := strings.HasPrefix(tok, "-") && (tok == "-i" || strings.HasPrefix(tok, "-i") || (strings.Contains(tok, "i") && strings.Contains(tok, "p")))
		if isInPlace || containsInterpreterWritePattern(tok) {
			return true
		}
	}
	return false
}

func mutateInterpreterCommand(rest []string, _ int) bool {
	return containsInterpreterWritePattern(strings.Join(rest, " "))
}

func bashTokensMutateFiles(fields []string, depth int) bool {
	if depth > 6 || len(fields) == 0 {
		return false
	}
	idx := 0
	for idx < len(fields) && isShellEnvAssign(fields[idx]) {
		idx++
	}
	if idx >= len(fields) {
		return false
	}
	if handler := lookupBashMutator(filepath.Base(fields[idx])); handler != nil {
		return handler(fields[idx+1:], depth)
	}
	return false
}
