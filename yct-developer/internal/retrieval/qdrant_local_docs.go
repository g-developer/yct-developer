package retrieval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func loadLocalRuleDocs(configuredDirs []string, root string) []RuleItem {
	dirs := collectLocalRuleDirs(configuredDirs, root)
	var out []RuleItem
	for _, dir := range dirs {
		if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			out = append(out, loadSingleLocalRuleFile(p, d.Name())...)
			return nil
		}); err != nil {
			continue
		}
	}
	return out
}

func collectLocalRuleDirs(configuredDirs []string, root string) []string {
	var dirs []string
	seenDir := make(map[string]bool)
	addDir := func(d string) {
		if strings.TrimSpace(d) == "" {
			return
		}
		abs, err := filepath.Abs(d)
		if err != nil {
			abs = d
		}
		if seenDir[abs] {
			return
		}
		if st, err := os.Stat(abs); err == nil && st.IsDir() {
			seenDir[abs] = true
			dirs = append(dirs, abs)
		}
	}
	for _, d := range configuredDirs {
		if !filepath.IsAbs(d) && root != "" {
			addDir(filepath.Join(root, d))
		} else {
			addDir(d)
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		addDir(filepath.Join(home, ".yct-dev", "rules"))
	}
	if root != "" {
		addDir(filepath.Join(root, ".yct-dev", "rules"))
		addDir(filepath.Join(root, ".ai", "rules"))
	}
	return dirs
}

func loadSingleLocalRuleFile(path, name string) []RuleItem {
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 512*1024 {
		return nil
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".json":
		return decodeLocalJSONRules(data)
	case ".md", ".markdown":
		return parseMarkdownRules(path, string(data))
	default:
		return nil
	}
}

func decodeLocalJSONRules(data []byte) []RuleItem {
	var arr []RuleItem
	if json.Unmarshal(data, &arr) == nil {
		out := make([]RuleItem, 0, len(arr))
		for _, item := range arr {
			if item.ID != "" && item.Title != "" {
				item.Source = "local-json"
				out = append(out, item)
			}
		}
		return out
	}
	var single RuleItem
	if json.Unmarshal(data, &single) == nil && single.ID != "" && single.Title != "" {
		single.Source = "local-json"
		return []RuleItem{single}
	}
	return nil
}

func parseMarkdownRules(filePath, content string) []RuleItem {
	base := strings.TrimSuffix(filepath.Base(filePath), filepath.Ext(filePath))
	lines := strings.Split(content, "\n")
	var out []RuleItem
	var title string
	var body strings.Builder
	idx := 0
	flush := func() {
		if title == "" {
			return
		}
		idx++
		txt := strings.TrimSpace(body.String())
		if txt == "" {
			txt = title
		}
		if len(txt) > 360 {
			txt = txt[:360]
		}
		out = append(out, RuleItem{
			ID:       "md_" + sanitizeRuleID(base) + "_" + strconv.Itoa(idx),
			Title:    title,
			Summary:  txt,
			Action:   txt,
			Category: "idiom_pattern",
			Stages:   []string{"pre_flight", "in_flight", "post_flight"},
			Keywords: []string{base},
			Source:   "local-md",
		})
		body.Reset()
	}
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "## ") {
			flush()
			title = strings.TrimSpace(strings.TrimPrefix(trim, "## "))
			continue
		}
		if title != "" && trim != "" && !strings.HasPrefix(trim, "```") {
			if body.Len() > 0 {
				body.WriteByte(' ')
			}
			body.WriteString(trim)
		}
	}
	flush()
	return out
}

func sanitizeRuleID(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			return unicode.ToLower(r)
		}
		return '_'
	}, s)
}

func sessionFileName(stage policy.Stage, sessionID string) string {
	raw := strings.TrimSpace(sessionID)
	if raw == "" {
		raw = "default"
	}
	sum := sha256.Sum256([]byte(string(stage) + ":" + raw))
	safe := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, raw)
	if len(safe) > 24 {
		safe = safe[:24]
	}
	if safe == "" {
		safe = "default"
	}
	st := strings.TrimPrefix(string(stage), "stage_")
	if st == "" {
		st = "all"
	}
	return fmt.Sprintf("%s_%s_%s.json", st, safe, hex.EncodeToString(sum[:4]))
}

func sessionPath(root string, stage policy.Stage, sessionID string) string {
	return filepath.Join(policy.RuntimeStateDir(root), "sessions", sessionFileName(stage, sessionID))
}

func legacySessionPath(root string, stage policy.Stage, sessionID string) string {
	return filepath.Join(root, ".yct-dev", "sessions", sessionFileName(stage, sessionID))
}

func loadSeenRules(root string, stage policy.Stage, sessionID string) map[string]bool {
	data, err := os.ReadFile(sessionPath(root, stage, sessionID))
	if err != nil {
		data, err = os.ReadFile(legacySessionPath(root, stage, sessionID))
		if err != nil {
			return map[string]bool{}
		}
	}
	var ids []string
	if err := json.Unmarshal(data, &ids); err != nil {
		return map[string]bool{}
	}
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out
}

func saveSeenRules(root string, stage policy.Stage, sessionID string, seen map[string]bool) error {
	p := sessionPath(root, stage, sessionID)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	data, err := json.MarshalIndent(ids, "", "  ")
	if err != nil {
		return err
	}
	return writeTempJSONAndRename(p, data)
}

func writeTempJSONAndRename(targetPath string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(targetPath), ".sess-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		if cErr := tmp.Close(); cErr != nil {
			err = fmt.Errorf("%w (close: %v)", err, cErr)
		}
		if rErr := os.Remove(tmpName); rErr != nil && !os.IsNotExist(rErr) {
			err = fmt.Errorf("%w (remove: %v)", err, rErr)
		}
		return err
	}
	if err := tmp.Close(); err != nil {
		if rErr := os.Remove(tmpName); rErr != nil && !os.IsNotExist(rErr) {
			return fmt.Errorf("%w (remove: %v)", err, rErr)
		}
		return err
	}
	return os.Rename(tmpName, targetPath)
}
