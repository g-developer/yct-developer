package analyzer

import (
	"context"
	"go/ast"
	"go/token"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/diff"
)

// diff wrappers.

func IsExternallyImportablePackage(pkgRelDir, pkgName string) bool {
	return diff.IsExternallyImportablePackage(pkgRelDir, pkgName)
}

func RepoIdentity(ctx context.Context, root string) (isGit bool, branch, headSHA string) {
	return diff.RepoIdentity(ctx, root)
}

func IsGitAncestor(ctx context.Context, root, ancestor, descendant string) bool {
	return diff.IsGitAncestor(ctx, root, ancestor, descendant)
}

func CollectDiffChangedLines(ctx context.Context, root, baseRef string) map[string]map[int]bool {
	return diff.CollectDiffChangedLines(ctx, root, baseRef)
}

func CollectDiffLineChanges(ctx context.Context, root, baseRef string) (lines, deletedAfter map[string]map[int]bool, err error) {
	return diff.CollectDiffLineChanges(ctx, root, baseRef)
}

func CollectChangedWorkspace(ctx context.Context, root, baseRef string) ChangedWorkspace {
	return diff.CollectChangedWorkspace(ctx, root, baseRef)
}

func GitHeadIsUnborn(ctx context.Context, root string) bool {
	return diff.GitHeadIsUnborn(ctx, root)
}

func DetectExportedSignatureBreaks(ctx context.Context, root, filePath string, currSrc []byte) []SignatureBreak {
	return diff.DetectExportedSignatureBreaks(ctx, root, filePath, currSrc)
}

func DetectExportedSignatureBreaksAtBase(ctx context.Context, root, baseRef, filePath, oldRel string, currSrc []byte) []SignatureBreak {
	return diff.DetectExportedSignatureBreaksAtBase(ctx, root, baseRef, filePath, oldRel, currSrc)
}

func DetectPackageSignatureBreaks(ctx context.Context, root, baseRef, pkgRelDir string, currFiles map[string][]byte) []SignatureBreak {
	return diff.DetectPackageSignatureBreaks(ctx, root, baseRef, pkgRelDir, currFiles)
}

func ExtractGoWireShape(rel string, fset *token.FileSet, f *ast.File) *GoWireShape {
	return diff.ExtractGoWireShape(rel, fset, f)
}

func ChangedGoWireFields(before, after *GoWireShape) []string {
	return diff.ChangedGoWireFields(before, after)
}
