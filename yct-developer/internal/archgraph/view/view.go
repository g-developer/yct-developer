// Package view captures and verifies the bounded Go source view, embedded
// inputs, and build environment.
package view

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"golang.org/x/tools/go/packages"
)

// VerificationError identifies the failed stage without exposing its input.
type VerificationError struct {
	Stage string
	cause error
}

func (e *VerificationError) Error() string { return e.cause.Error() }
func (e *VerificationError) Unwrap() error { return e.cause }

// NewVerificationError constructs a VerificationError for the named verification stage.
func NewVerificationError(stage string, err error) error {
	return &VerificationError{Stage: stage, cause: err}
}

type GoView struct {
	Root          string            `json:"root"`
	Module        string            `json:"module"`
	Build         string            `json:"build_sha256"`
	Files         map[string]string `json:"files"`
	EmbeddedFiles map[string]string `json:"embedded_files,omitempty"`
	parameters    []string
}

// Parameters returns the sorted Go build environment parameters captured with the view.
func (v GoView) Parameters() []string { return v.parameters }

// SetParameters updates the captured Go build environment parameters on the view.
func (v *GoView) SetParameters(params []string) { v.parameters = params }

func Digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func canonicalRoot(root string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

func LocalPath(name string) bool {
	return filepath.IsLocal(name) && filepath.ToSlash(filepath.Clean(name)) == name &&
		!strings.ContainsAny(name, ":\\\x00")
}

func CaptureView(ctx context.Context, root, module string, goEnv *GoEnvSource) (GoView, error) {
	repo, dir, err := ViewDirectory(ctx, root, module)
	if err != nil {
		return GoView{}, err
	}
	if err := checkGoPackagesDriver(); err != nil {
		return GoView{}, err
	}
	config, env, err := readGoEnvJSON(ctx, dir)
	if err != nil {
		return GoView{}, err
	}
	if err := resolveGoEnvFromConfig(ctx, dir, env, goEnv); err != nil {
		return GoView{}, err
	}
	if err := validateGoBuildEnv(module, dir, env); err != nil {
		return GoView{}, err
	}
	files, err := CaptureViewFiles(ctx, repo, module, dir)
	if err != nil {
		return GoView{}, err
	}
	view := GoView{
		Root: repo, Module: module, Build: Digest(config), Files: files,
		EmbeddedFiles: map[string]string{}, parameters: formatGoViewParameters(env),
	}
	return view, ctx.Err()
}

func checkGoPackagesDriver() error {
	if driver := os.Getenv("GOPACKAGESDRIVER"); driver != "off" {
		_, lookErr := exec.LookPath("gopackagesdriver")
		if driver != "" || lookErr == nil {
			return fmt.Errorf("Go package driver view is unsupported")
		}
	}
	return nil
}

func readGoEnvJSON(ctx context.Context, dir string) ([]byte, map[string]string, error) {
	cmd := exec.CommandContext(ctx, "go", "env", "-json",
		"GOOS", "GOARCH", "GO386", "GOAMD64", "GOARM", "GOARM64", "GOMIPS", "GOMIPS64", "GOPPC64", "GORISCV64", "GOWASM",
		"GOEXPERIMENT", "CGO_ENABLED", "GOFLAGS", "GOWORK", "GOENV", "GOROOT", "GOVERSION", "GOTOOLCHAIN", "GOMOD", "GOMODCACHE")
	cmd.Dir = dir
	// Allow ample time for pipe draining under CI CPU contention while still
	// bounding hung grandchild pipes after context cancellation.
	cmd.WaitDelay = time.Second
	config, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, nil, NewVerificationError("go_build_parameters", fmt.Errorf("read Go build parameters: %w", err))
	}
	var env map[string]string
	if err := json.Unmarshal(config, &env); err != nil {
		return nil, nil, fmt.Errorf("decode Go build parameters: %w", err)
	}
	return config, env, nil
}

func resolveGoEnvFromConfig(ctx context.Context, dir string, env map[string]string, goEnv *GoEnvSource) error {
	if goEnv == nil {
		return nil
	}
	path, ok := env["GOENV"]
	if !ok {
		return NewVerificationError("go_env_source", fmt.Errorf("Go did not report its environment file"))
	}
	if os.Getenv("GOENV") == "off" && (path == "" || path == "off") {
		path = "off"
	} else if path != "" && !filepath.IsAbs(path) {
		// Preserve the path Go opened, including ".." after a symlink.
		path = dir + string(filepath.Separator) + path
	}
	resolved, err := ReadGoEnvSource(ctx, path)
	if err != nil {
		return err
	}
	*goEnv = resolved
	return nil
}

func validateGoBuildEnv(module, dir string, env map[string]string) error {
	if env["GOWORK"] != "" && env["GOWORK"] != "off" {
		return fmt.Errorf("active go.work view is unsupported")
	}
	if env["GOMOD"] != filepath.Join(dir, "go.mod") {
		return fmt.Errorf("no Go module at %s", module)
	}
	for _, flag := range strings.Fields(env["GOFLAGS"]) {
		if !strings.HasPrefix(flag, "-tags=") && flag != "-mod=readonly" && flag != "-mod=vendor" {
			return fmt.Errorf("unsupported Go build flag (including alternate modules or overlays)")
		}
	}
	return nil
}

func formatGoViewParameters(env map[string]string) []string {
	params := make([]string, 0, len(env))
	for key, value := range env {
		if key == "GOMOD" || key == "GOMODCACHE" || key == "GOROOT" || key == "GOENV" {
			continue
		}
		params = append(params, key+"="+value)
	}
	slices.Sort(params)
	return params
}

func ViewDirectory(ctx context.Context, root, module string) (repo, dir string, err error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	repo, err = canonicalRoot(root)
	if err != nil {
		return "", "", err
	}
	if !LocalPath(module) {
		return "", "", fmt.Errorf("Go module path is outside or not relative to the workspace: %q", module)
	}
	dir = filepath.Join(repo, module)
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return "", "", fmt.Errorf("Go module directory unavailable or symlinked: %s", module)
	}
	return repo, dir, ctx.Err()
}

func CheckNoGoWork(ctx context.Context, dir string) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := os.Lstat(filepath.Join(dir, "go.work")); !os.IsNotExist(err) {
			return fmt.Errorf("cannot verify absence of go.work")
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
}

func (v GoView) CheckLoaded(ws *analyzer.GoWorkspace, coverage map[string]archfacts.CoverageState) ([]string, error) {
	var limitations []string
	for _, pkg := range ws.Packages {
		if msg, ok := v.checkPackageEmbedFiles(pkg, coverage); !ok {
			limitations = append(limitations, msg)
		}
		msg, err := v.checkPackageCompiledFiles(pkg, ws, coverage)
		if err != nil {
			return nil, err
		}
		if msg != "" {
			limitations = append(limitations, msg)
		}
	}
	return limitations, nil
}

func (v GoView) checkPackageEmbedFiles(pkg *packages.Package, coverage map[string]archfacts.CoverageState) (string, bool) {
	for _, full := range pkg.EmbedFiles {
		real, relErr := filepath.EvalSymlinks(full)
		rel, err := filepath.Rel(v.Root, real)
		if relErr != nil || err != nil || !LocalPath(filepath.ToSlash(rel)) || v.EmbeddedFiles[filepath.ToSlash(rel)] == "" {
			coverage[pkg.PkgPath] = archfacts.UnsupportedDomain
			return "embedded input could not be verified in the supported Go source view: " + pkg.PkgPath, false
		}
	}
	return "", true
}

func (v GoView) checkPackageCompiledFiles(pkg *packages.Package, ws *analyzer.GoWorkspace, coverage map[string]archfacts.CoverageState) (string, error) {
	for _, full := range pkg.CompiledGoFiles {
		rel, err := filepath.Rel(v.Root, full)
		if err != nil || !LocalPath(filepath.ToSlash(rel)) || v.Files[filepath.ToSlash(rel)] == "" {
			coverage[pkg.PkgPath] = archfacts.ExternalUnavailable
			return "compiler-generated or out-of-view input: " + pkg.PkgPath, nil
		}
		parsed := ws.SourceHashes[full]
		if parsed == "" {
			coverage[pkg.PkgPath] = archfacts.Partial
			return "compiled source could not be verified: " + filepath.ToSlash(rel), nil
		}
		if parsed != v.Files[filepath.ToSlash(rel)] {
			return "", fmt.Errorf("loaded Go source does not match disk view: %s", rel)
		}
	}
	return "", nil
}
