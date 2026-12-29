package protocol

import (
	"path"
	"strings"
)

// IsDomainLayerPath reports whether lowPath resides under a domain/model/core layer segment.
func IsDomainLayerPath(lowPath string) bool {
	for _, seg := range []string{"/domain/", "/model/", "/core/", "/kernel/", "/entity/", "/entities/"} {
		if strings.Contains(lowPath, seg) {
			return true
		}
	}
	return false
}

// IsGoForbiddenInfraImport reports whether impPath targets concrete infra/transport/persistence packages.
func IsGoForbiddenInfraImport(impPath string) bool {
	low := strings.ToLower(impPath)
	for _, kw := range []string{
		"net/http", "database/sql", "github.com/jackc/pgx",
		"github.com/redis/", "github.com/go-redis/",
		"gorm.io/", "entgo.io/", "github.com/jmoiron/sqlx",
		"gin-gonic", "labstack/echo", "gofiber/fiber", "google.golang.org/grpc",
		"/infra/", "/infrastructure/", "/adapter/", "/adapters/",
		"/transport/", "/delivery/", "/handler/", "/handlers/",
		"/repository/", "/repositories/", "/store/",
	} {
		if strings.Contains(low, kw) || strings.HasSuffix(low, strings.TrimSuffix(kw, "/")) {
			return true
		}
	}
	return false
}

// ExtractFeatureDomainName extracts the feature/module domain name from relPath.
func ExtractFeatureDomainName(relPath string) string {
	norm := strings.Trim(path.Clean(relPath), "/")
	parts := strings.Split(norm, "/")
	for i := 0; i+1 < len(parts); i++ {
		switch strings.ToLower(parts[i]) {
		case "internal", "modules", "services", "domains", "features":
			cand := strings.ToLower(parts[i+1])
			if !IsGenericSharedSegment(cand) && !strings.Contains(cand, ".") {
				return cand
			}
		}
	}
	return ""
}

// DetectForeignStorageImport detects an import reaching into another module's repository/store package.
func DetectForeignStorageImport(currentMod, impPath string) (string, string) {
	low := strings.ToLower(impPath)
	parts := strings.Split(strings.Trim(low, "/"), "/")
	storageNames := map[string]bool{
		"repo": true, "repository": true, "repositories": true,
		"store": true, "stores": true, "dao": true, "persistence": true, "db": true,
	}
	for i := 0; i+2 < len(parts); i++ {
		switch parts[i] {
		case "internal", "modules", "services", "domains", "features":
			targetMod := parts[i+1]
			if targetMod == "" || targetMod == currentMod || IsGenericSharedSegment(targetMod) {
				continue
			}
			for j := i + 2; j < len(parts); j++ {
				if storageNames[parts[j]] {
					return targetMod, parts[j]
				}
			}
		}
	}
	return "", ""
}

// HasResilienceGuardText reports whether lowercased source text mentions recognized resilience guards.
func HasResilienceGuardText(low string) bool {
	for _, kw := range []string{
		"gobreaker", "circuitbreaker", "circuit_breaker", "breaker",
		"hystrix", "resilience4j", "pybreaker", "opossum", "cockatiel",
		"rate.newlimiter", "ratelimiter", "rate_limiter", "limiter.wait", "limiter.allow",
		"semaphore", "bulkhead", "setlimit(", "weighted", "aiolimiter",
		"plimit", "p-limit", "bottleneck", "tokenbucket", "backpressure",
		"maxinflight", "max_in_flight",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// NormalizeSQLSchemaDomain strips common environment/visibility affixes from a SQL schema name.
func NormalizeSQLSchemaDomain(schema string) string {
	s := strings.ToLower(strings.TrimSpace(schema))
	for _, pfx := range SQLSchemaNamespacePrefixes {
		if strings.HasPrefix(s, pfx) && len(s) > len(pfx) {
			s = strings.TrimPrefix(s, pfx)
			break
		}
	}
	for _, sfx := range SQLSchemaNamespaceSuffixes {
		if strings.HasSuffix(s, sfx) && len(s) > len(sfx) {
			s = strings.TrimSuffix(s, sfx)
			break
		}
	}
	return s
}

// IsPublicContractSQLSchema reports whether schema is a published contract namespace.
func IsPublicContractSQLSchema(schema string) bool {
	s := strings.ToLower(strings.TrimSpace(schema))
	return strings.HasPrefix(s, "pub_") || strings.HasSuffix(s, "_pub")
}

// IsReadOnlyContractSQLView reports whether table follows read-only view naming conventions.
func IsReadOnlyContractSQLView(table string) bool {
	t := strings.ToLower(strings.TrimSpace(table))
	if strings.HasPrefix(t, "v_") || strings.HasPrefix(t, "vw_") {
		return true
	}
	for _, sfx := range SQLReadOnlyViewSuffixes {
		if strings.HasSuffix(t, sfx) {
			return true
		}
	}
	return false
}
