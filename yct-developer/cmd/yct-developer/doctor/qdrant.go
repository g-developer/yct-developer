package doctor

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/hooks"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/retrieval"
)

func resolveDoctorCatalogRoot(absRoot, skillSource string, hosts map[string]hooks.HostReadiness) string {
	candidates := []string{skillSource, absRoot}
	for _, host := range []string{"agy", "claude", "codex", "trae", "trae-cn"} {
		if h, ok := hosts[host]; ok && h.SkillPath != "" {
			if real, err := filepath.EvalSymlinks(h.SkillPath); err == nil {
				candidates = append(candidates, real)
			}
			candidates = append(candidates, h.SkillPath)
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, "skills", "yct-developer"))
	}
	for _, cand := range candidates {
		cand = strings.TrimSpace(cand)
		if cand == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(cand, "catalog", "source-map.json")); err == nil {
			return cand
		}
	}
	return ""
}

// InspectAndCheckParity inspects the Qdrant schema and checks catalog parity.
func InspectAndCheckParity(ctx context.Context, pol policy.Policy, catalogRoot string) retrieval.SchemaCheckReport {
	rep := retrieval.InspectQdrantSchemaWithMeta(ctx, pol.Retrieval.QdrantURL, pol.Retrieval.Collection, pol.Retrieval.MetaCollection)
	retrieval.CheckQdrantCatalogParity(&rep, catalogRoot)
	return rep
}
