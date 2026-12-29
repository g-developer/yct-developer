package classifier

import (
	"bytes"
	"context"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/gitindex"
)

var gitAttrTokenValues = map[string]struct {
	isVendored bool
	val        bool
}{
	"linguist-vendored":        {isVendored: true, val: true},
	"linguist-vendored=true":   {isVendored: true, val: true},
	"-linguist-vendored":       {isVendored: true, val: false},
	"linguist-vendored=false":  {isVendored: true, val: false},
	"linguist-generated":       {isVendored: false, val: true},
	"linguist-generated=true":  {isVendored: false, val: true},
	"-linguist-generated":      {isVendored: false, val: false},
	"linguist-generated=false": {isVendored: false, val: false},
}

func parseGitAttributes(attrPath string) []gitAttrRule {
	data, err := os.ReadFile(attrPath)
	if err != nil || len(data) == 0 {
		return nil
	}
	var rules []gitAttrRule
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if r, ok := parseGitAttrLine(line); ok {
			rules = append(rules, r)
		}
	}
	return rules
}

func parseGitAttrLine(line string) (gitAttrRule, bool) {
	trim := strings.TrimSpace(line)
	if trim == "" || strings.HasPrefix(trim, "#") {
		return gitAttrRule{}, false
	}
	fields := strings.Fields(trim)
	if len(fields) < 2 {
		return gitAttrRule{}, false
	}
	r := gitAttrRule{pattern: filepath.ToSlash(strings.TrimPrefix(fields[0], "/"))}
	for _, tok := range fields[1:] {
		spec, ok := gitAttrTokenValues[tok]
		if !ok {
			continue
		}
		v := spec.val
		if spec.isVendored {
			r.vendored = &v
		} else {
			r.generated = &v
		}
	}
	return r, r.vendored != nil || r.generated != nil
}

func isGitAttrVendored(c *RepoFileClassifier, rel string) bool {
	matched := false
	for _, r := range c.gitAttrRules {
		if r.vendored != nil && matchGitAttrPattern(r.pattern, rel) {
			matched = *r.vendored
		}
	}
	return matched
}

func isGitAttrGenerated(c *RepoFileClassifier, rel string) bool {
	matched := false
	for _, r := range c.gitAttrRules {
		if r.generated != nil && matchGitAttrPattern(r.pattern, rel) {
			matched = *r.generated
		}
	}
	return matched
}

func matchGitAttrPattern(pattern, rel string) bool {
	pat := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(pattern)), "/")
	rel = strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(rel)), "/")
	if pat == "" || rel == "" {
		return false
	}
	for _, dirSuf := range []string{"/**", "/*", "/"} {
		if strings.HasSuffix(pat, dirSuf) {
			pref := strings.TrimSuffix(pat, dirSuf)
			return rel == pref || strings.HasPrefix(rel, pref+"/")
		}
	}
	if ok, err := path.Match(pat, rel); err == nil && ok {
		return true
	}
	if !strings.Contains(pat, "/") {
		ok, err := path.Match(pat, path.Base(rel))
		return err == nil && ok
	}
	return false
}

func parseSimpleGitIgnore(ignorePath string) []string {
	data, err := os.ReadFile(ignorePath)
	if err != nil || len(data) == 0 {
		return nil
	}
	var pats []string
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "!") {
			continue
		}
		pats = append(pats, strings.TrimPrefix(filepath.ToSlash(trim), "/"))
	}
	return pats
}

func matchesSimpleGitIgnore(c *RepoFileClassifier, rel string) bool {
	rel = strings.TrimPrefix(filepath.ToSlash(rel), "/")
	for _, pat := range c.gitIgnorePatterns {
		cleanPat := strings.TrimSuffix(pat, "/")
		if rel == cleanPat || strings.HasPrefix(rel, cleanPat+"/") || matchGitAttrPattern(pat, rel) {
			return true
		}
	}
	return false
}

func ensureTrackedBuildFiles(c *RepoFileClassifier) {
	if c.trackedBuildLoaded {
		return
	}
	c.trackedBuildLoaded = true
	c.trackedBuildFiles = make(map[string]bool)
	if !c.isGitRepo || c.absRoot == "" {
		return
	}
	baseCtx := c.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, 2*time.Second)
	defer cancel()
	out, err := gitindex.Command(ctx, c.absRoot, "", "ls-files", "-z", "--", "build", "dist", "target").Output()
	if err != nil || len(out) == 0 {
		return
	}
	for _, part := range bytes.Split(out, []byte{0}) {
		if p := filepath.ToSlash(strings.TrimPrefix(string(part), "./")); p != "" {
			c.trackedBuildFiles[p] = true
		}
	}
}

func hasTrackedFilesUnder(c *RepoFileClassifier, dir string) bool {
	ensureTrackedBuildFiles(c)
	pref := strings.TrimSuffix(dir, "/") + "/"
	for f := range c.trackedBuildFiles {
		if strings.HasPrefix(f, pref) && !isGitIgnored(c, f) {
			return true
		}
	}
	return false
}

func isTrackedBuildFile(c *RepoFileClassifier, rel string) bool {
	ensureTrackedBuildFiles(c)
	return c.trackedBuildFiles[rel]
}

func isGitIgnored(c *RepoFileClassifier, rel string) bool {
	if v, ok := c.ignoredCache[rel]; ok {
		return v
	}
	if !c.isGitRepo || c.absRoot == "" {
		v := matchesSimpleGitIgnore(c, rel)
		c.ignoredCache[rel] = v
		return v
	}
	baseCtx := c.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, 2*time.Second)
	defer cancel()
	err := gitindex.Command(ctx, c.absRoot, "", "check-ignore", "-q", "--", rel).Run()
	ignored := err == nil
	c.ignoredCache[rel] = ignored
	return ignored
}
