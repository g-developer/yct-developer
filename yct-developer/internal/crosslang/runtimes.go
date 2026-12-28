package crosslang

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// RuntimeSelection is shared by doctor and the Phase 3 consumers.
type RuntimeSelection struct {
	Path     string `json:"path,omitempty"`
	Compiler string `json:"compiler,omitempty"`
	Version  string `json:"version,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

func probeNodeCandidate(ctx context.Context, candidate string) (RuntimeSelection, string, bool) {
	path, err := exec.LookPath(candidate)
	if err != nil {
		return RuntimeSelection{}, "", false
	}
	out, err := runPhase3BridgeCommand(ctx, path, []string{"--version"}, nil)
	v := strings.TrimSpace(string(out))
	major, parseErr := strconv.Atoi(strings.Split(strings.TrimPrefix(v, "v"), ".")[0])
	if err == nil && parseErr == nil && major >= 22 {
		return RuntimeSelection{Path: path, Version: v}, "", true
	}
	return RuntimeSelection{}, fmt.Sprintf("%s: %s %v", path, v, err), false
}

func ResolveNode(ctx context.Context) RuntimeSelection {
	if ctx == nil {
		return RuntimeSelection{Detail: "missing context.Context"}
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var failures []string
	for _, candidate := range []string{"node", "/opt/homebrew/opt/node@22/bin/node", "/opt/homebrew/bin/node", "/usr/local/opt/node@22/bin/node", "/usr/local/bin/node"} {
		sel, failure, ok := probeNodeCandidate(ctx, candidate)
		if ok {
			return sel
		}
		if failure != "" {
			failures = append(failures, failure)
		}
	}
	return RuntimeSelection{Detail: "Node >=22 required; " + strings.Join(failures, "; ")}
}

func collectJDKBinDirs() []string {
	var bins []string
	if home := os.Getenv("JAVA_HOME"); home != "" {
		bins = append(bins, filepath.Join(home, "bin"))
	}
	bins = append(bins, "/Applications/Android Studio.app/Contents/jbr/Contents/Home/bin")
	if path, err := exec.LookPath("javac"); err == nil {
		if resolved, err := filepath.EvalSymlinks(path); err == nil {
			bins = append(bins, filepath.Dir(resolved))
		}
	}
	patterns := []string{"/Library/Java/JavaVirtualMachines/*/Contents/Home/bin", "/usr/lib/jvm/*/bin", "/opt/homebrew/opt/openjdk*/bin", "/usr/local/opt/openjdk*/bin"}
	if home, err := os.UserHomeDir(); err == nil {
		patterns = append(patterns, filepath.Join(home, "Library/Java/JavaVirtualMachines/*/Contents/Home/bin"))
	}
	for _, pattern := range patterns {
		if matches, globErr := filepath.Glob(pattern); globErr == nil {
			bins = append(bins, matches...)
		}
	}
	return bins
}

func probeJDKBinDir(ctx context.Context, bin string) (RuntimeSelection, string, bool) {
	java, javac := filepath.Join(bin, "java"), filepath.Join(bin, "javac")
	if _, err := exec.LookPath(java); err != nil {
		return RuntimeSelection{}, "", false
	}
	if _, err := exec.LookPath(javac); err != nil {
		return RuntimeSelection{}, "", false
	}
	j, je := runPhase3BridgeCommand(ctx, java, []string{"--version"}, nil)
	c, ce := runPhase3BridgeCommand(ctx, javac, []string{"--version"}, nil)
	jf, cf := strings.Fields(string(j)), strings.Fields(string(c))
	if je == nil && ce == nil && len(jf) > 1 && len(cf) > 1 && jf[1] == cf[1] {
		major, parseErr := strconv.Atoi(strings.Split(jf[1], ".")[0])
		if parseErr == nil && major >= 17 {
			return RuntimeSelection{Path: java, Compiler: javac, Version: jf[1]}, "", true
		}
	}
	return RuntimeSelection{}, fmt.Sprintf("%s: java=%v javac=%v (matching JDK >=17 required)", bin, je, ce), false
}

func ResolveJDK(ctx context.Context) RuntimeSelection {
	if ctx == nil {
		return RuntimeSelection{Detail: "missing context.Context"}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var failures []string
	for _, bin := range collectJDKBinDirs() {
		sel, failure, ok := probeJDKBinDir(ctx, bin)
		if ok {
			return sel
		}
		if failure != "" {
			failures = append(failures, failure)
		}
	}
	return RuntimeSelection{Detail: "No usable paired java/javac; " + strings.Join(failures, "; ")}
}
