package sql

import (
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
)

// TableOwnershipIndex contains physical-table writers, not inferred schema owners.
type TableOwnershipIndex struct {
	WritersByTable map[string]map[string]bool
	RepoModules    map[string]bool
	RepoScoped     bool
	// 复用本次扫描已解析的包和接收者，单文件观察不再额外遍历仓库。
	packageReceivers map[string]map[string]bool
	writeIndexInEdit func(start, end int) *TableOwnershipIndex
}

// LimitWritesToEdit resolves repository ownership only for SQL touched by the candidate edit.
func (idx *TableOwnershipIndex) LimitWritesToEdit(touched func(start, end int) bool, repository func() *TableOwnershipIndex) {
	idx.writeIndexInEdit = func(start, end int) *TableOwnershipIndex {
		if !touched(start, end) {
			return nil
		}
		return repository()
	}
}

type SQLTableAccess struct {
	Verb, Schema, Table string
	Write               bool
}

func SQLTableAccesses(raw string) []SQLTableAccess {
	matches := protocol.GoForeignSQLTableRe.FindAllStringSubmatch(raw, -1)
	accesses := make([]SQLTableAccess, 0, len(matches))
	for _, m := range matches {
		verb := strings.ToUpper(strings.Join(strings.Fields(m[1]), " "))
		isWrite := verb == "INSERT INTO" || verb == "UPDATE" || verb == "DELETE FROM"
		accesses = append(accesses, SQLTableAccess{verb, strings.ToLower(m[2]), strings.ToLower(m[3]), isWrite})
	}
	return accesses
}

func ownershipSourceEligible(c *analyzer.RepoFileClassifier, rel string, src []byte) bool {
	if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, "../") || !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
		return false
	}
	for dir := filepath.Dir(rel); dir != "."; dir = filepath.Dir(dir) {
		if c.ShouldSkipWalkDirForSource(filepath.ToSlash(dir)) {
			return false
		}
	}
	return c.ClassifyFile(rel, src).Classification == analyzer.FileClassFirstParty
}

func IsSharedOutboxTable(table string) bool {
	for _, name := range []string{"outbox", "outbox_events", "outbox_messages"} {
		if table == name || strings.HasSuffix(table, "_"+name) {
			return true
		}
	}
	return false
}

func sqlNameRoot(name string) string {
	name = protocol.NormalizeSQLSchemaDomain(name)
	if i := strings.IndexByte(name, '_'); i >= 0 {
		name = name[:i]
	}
	for _, suffix := range []string{"gateway", "service", "worker", "module", "gw"} {
		if strings.HasSuffix(name, suffix) && len(name) > len(suffix) {
			return strings.TrimSuffix(name, suffix)
		}
	}
	return name
}

func defaultSQLDecision(write bool) (string, string, string) {
	if write {
		return "audit_required", "high", ""
	}
	return "advisory", "medium", ""
}

func sortedOtherWriters(writers map[string]bool, mod string) []string {
	var others []string
	for writer := range writers {
		if writer != mod {
			others = append(others, writer)
		}
	}
	sort.Strings(others)
	return others
}

func formatOtherWritersSuffix(write bool, others []string) string {
	if write {
		return "; other writing modules: " + strings.Join(others, ", ")
	}
	return "; writing modules: " + strings.Join(others, ", ")
}

func (idx *TableOwnershipIndex) SQLDecision(mod string, a SQLTableAccess) (string, string, string) {
	if idx == nil {
		return defaultSQLDecision(a.Write)
	}
	writers := idx.WritersByTable[a.Schema+"."+a.Table]
	if others := sortedOtherWriters(writers, mod); len(others) > 0 {
		sev, conf, _ := defaultSQLDecision(a.Write)
		return sev, conf, formatOtherWritersSuffix(a.Write, others)
	}
	if !idx.RepoScoped {
		return defaultSQLDecision(a.Write)
	}
	if !a.Write && writers[mod] {
		return "", "", ""
	}
	schemaMod := protocol.NormalizeSQLSchemaDomain(a.Schema)
	if idx.RepoModules[schemaMod] && (!a.Write || sqlNameRoot(mod) != sqlNameRoot(a.Table)) {
		return "advisory", "medium", "; physical schema matches repository module " + strconv.Quote(schemaMod) + "; verify logical ownership"
	}
	return "", "", ""
}

// HasPackageReceiver reports whether dir declared receiver name during repo indexing.
func (idx *TableOwnershipIndex) HasPackageReceiver(dir, name string) bool {
	if idx == nil {
		return false
	}
	return idx.packageReceivers[dir][name]
}

// PackageReceiversMap exposes indexed per-directory receiver sets.
func (idx *TableOwnershipIndex) PackageReceiversMap() map[string]map[string]bool {
	if idx == nil {
		return nil
	}
	return idx.packageReceivers
}

// ResolveWriteIndexInEdit runs the scoped edit-boundary resolver when configured.
func (idx *TableOwnershipIndex) ResolveWriteIndexInEdit(start, end int) *TableOwnershipIndex {
	if idx != nil && idx.writeIndexInEdit != nil {
		return idx.writeIndexInEdit(start, end)
	}
	return idx
}
