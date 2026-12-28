package hooks

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
)

func marshalPrettyJSON(v any) ([]byte, error) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// SortedHostNames normalizes and deduplicates a comma-separated host list.
func SortedHostNames(csv string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, part := range strings.Split(csv, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func decodeHookObject(raw []byte, doc *map[string]any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(doc); err != nil {
		return err
	}
	if *doc == nil {
		return fmt.Errorf("hook configuration must be a JSON object")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return fmt.Errorf("hook configuration has trailing JSON data")
	}
	return nil
}

func configHookEvents(doc map[string]any, target string) (map[string]any, error) {
	raw, present := doc["hooks"]
	if !present {
		return make(map[string]any), nil
	}
	events, ok := raw.(map[string]any)
	if !ok || events == nil {
		return nil, fmt.Errorf("hooks in %s must be a JSON object", target)
	}
	return events, nil
}

func hookGroups(events map[string]any, event string) ([]any, error) {
	raw, present := events[event]
	if !present {
		return nil, nil
	}
	groups, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("hooks.%s must be a JSON array", event)
	}
	for i, value := range groups {
		group, ok := value.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("hooks.%s[%d] must be a JSON object", event, i)
		}
		if _, ok := group["hooks"].([]any); !ok {
			return nil, fmt.Errorf("hooks.%s[%d].hooks must be a JSON array", event, i)
		}
	}
	return groups, nil
}

func uninstallJSONBytes(root, target, beforeSHA string, prunedDoc map[string]any, host string) ([]byte, error) {
	if validateProjectHookTarget(root, target) == nil {
		if entries, err := os.ReadDir(filepath.Dir(target)); err == nil {
			prefix := filepath.Base(target) + ".yct-bak."
			matcher := preInstallBackupSpec{
				root: root, target: target, prefix: prefix, beforeSHA: beforeSHA, prunedDoc: prunedDoc, host: host,
			}
			for i := len(entries) - 1; i >= 0; i-- {
				if raw, ok := matchVerifiedPreInstallBackup(matcher, entries[i].Name()); ok {
					return raw, nil
				}
			}
		}
	}
	return marshalPrettyJSON(prunedDoc)
}

type preInstallBackupSpec struct {
	root      string
	target    string
	prefix    string
	beforeSHA string
	prunedDoc map[string]any
	host      string
}

func matchVerifiedPreInstallBackup(spec preInstallBackupSpec, name string) ([]byte, bool) {
	backupPath, metaPath, ok := validatedBackupArtifactPaths(spec, name)
	if !ok {
		return nil, false
	}
	metaRaw, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, false
	}
	var meta BackupMeta
	if json.Unmarshal(metaRaw, &meta) != nil || !matchesBackupMeta(meta, spec, backupPath) {
		return nil, false
	}
	raw, err := os.ReadFile(backupPath)
	if err != nil || sha256Hex(raw) != meta.PreInstallSHA256 {
		return nil, false
	}
	var bakDoc map[string]any
	if decodeHookObject(raw, &bakDoc) != nil || backupDocStillManaged(bakDoc, spec.host) || !reflect.DeepEqual(bakDoc, spec.prunedDoc) {
		return nil, false
	}
	return raw, true
}

func validatedBackupArtifactPaths(spec preInstallBackupSpec, name string) (string, string, bool) {
	if !strings.HasPrefix(name, spec.prefix) || !strings.HasSuffix(name, ".meta.json") {
		return "", "", false
	}
	stamp := strings.TrimSuffix(strings.TrimPrefix(name, spec.prefix), ".meta.json")
	if _, err := time.Parse("20060102T150405.000Z", stamp); err != nil {
		return "", "", false
	}
	metaPath := filepath.Join(filepath.Dir(spec.target), name)
	backupPath := strings.TrimSuffix(metaPath, ".meta.json")
	if !isRegularProjectFile(spec.root, spec.target) || !isRegularProjectFile(spec.root, metaPath) || !isRegularProjectFile(spec.root, backupPath) {
		return "", "", false
	}
	return backupPath, metaPath, true
}

func matchesBackupMeta(meta BackupMeta, spec preInstallBackupSpec, backupPath string) bool {
	return meta.TargetPath == spec.target &&
		meta.BackupPath == backupPath &&
		meta.PostInstallSHA256 != "" &&
		meta.PostInstallSHA256 == spec.beforeSHA
}

func isRegularProjectFile(root, path string) bool {
	if validateProjectHookTarget(root, path) != nil {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func backupDocStillManaged(bakDoc map[string]any, host string) bool {
	switch host {
	case "agy":
		managed, err := isManagedAGYEntry(bakDoc[AGYManagedKey])
		return err != nil || managed
	case "claude":
		return claudeConfigHasManagedHandlers(bakDoc)
	case "codex":
		return codexConfigHasManagedHandlers(bakDoc)
	default:
		return true
	}
}
