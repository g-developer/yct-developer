package retrieval

import (
	"context"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

// QueryRequest describes the stage, language, text query, AST tags, repo dependencies, and session identity.
type QueryRequest struct {
	Stage     policy.Stage
	Language  string
	Languages []string
	QueryText string
	Tags      []string
	RepoDeps  []string
	SessionID string
	ReadOnly  bool
}

// QueryResult captures ranked Top-K rules plus retrieval provenance and dedup counts.
type QueryResult struct {
	QdrantStatus               string          `json:"qdrant_status"` // "online" | "online(no-coverage:...)" | "online(empty)" | "offline-fallback"
	SearchMode                 string          `json:"search_mode,omitempty"`
	TopKApplied                int             `json:"top_k_applied"`
	MaxTopK                    int             `json:"max_top_k"`
	CandidateCnt               int             `json:"candidate_count"`
	QdrantCnt                  int             `json:"qdrant_count"`
	DedupSkipped               int             `json:"dedup_skipped"`
	CoverageGap                bool            `json:"coverage_gap,omitempty"`
	CoverageGaps               []string        `json:"coverage_gaps,omitempty"`
	RequestedLangs             []string        `json:"requested_languages,omitempty"`
	ApplicableConstraintsTotal int             `json:"applicable_constraints_total,omitempty"`
	ApplicableConstraints      []RuleItem      `json:"applicable_constraints,omitempty"` // deduplicated core constraints capped to top_k_applied, distinct from ranked rules
	CoreRules                  []RuleItem      `json:"-"`                                // internal alias matching ApplicableConstraints
	PreviouslySeen             []RuleItem      `json:"-"`                                // scored rules skipped by session dedup (kept for multi-turn pre validation)
	SeenIDs                    map[string]bool `json:"-"`                                // session-scoped seen rule IDs loaded for this stage+session
	Rules                      []RuleItem      `json:"rules"`
}

// SchemaCheckReport summarizes live Qdrant collection/metadata alignment.
type SchemaCheckReport struct {
	URL               string         `json:"url"`
	Collection        string         `json:"collection"`
	Status            string         `json:"status"`
	PointsCount       int            `json:"points_count"`
	HasDense          bool           `json:"has_dense_vector"`
	HasSparse         bool           `json:"has_sparse_vector"`
	MetaStatus        string         `json:"meta_status"`
	SchemaVersion     string         `json:"schema_version,omitempty"`
	BuiltAt           string         `json:"built_at,omitempty"`
	SourceMapSHA      string         `json:"source_map_sha256,omitempty"`
	AssetMapSHA       string         `json:"asset_map_sha256,omitempty"`
	RuleCount         int            `json:"rule_count,omitempty"`
	ExpectedSourceSHA string         `json:"expected_source_map_sha256,omitempty"`
	ExpectedAssetSHA  string         `json:"expected_asset_map_sha256,omitempty"`
	Stale             bool           `json:"stale,omitempty"`
	StaleReason       string         `json:"stale_reason,omitempty"`
	IDFTokens         int            `json:"idf_tokens"`
	SignalCoverage    map[string]int `json:"signal_coverage,omitempty"`
	LanguageCoverage  map[string]int `json:"language_coverage,omitempty"`
	Warnings          []string       `json:"warnings,omitempty"`
}

// Engine executes hybrid Qdrant sparse/filter + built-in multi-way retrieval with session deduplication.
type idfFlight struct {
	done chan struct{}
	val  map[string]float64
	ok   bool
}

type Engine struct {
	HTTPClient *http.Client
	Corpus     []RuleItem

	idfMu       sync.Mutex
	idfByKey    map[string]map[string]float64
	idfNegative map[string]time.Time
	idfInflight map[string]*idfFlight
}

var qdrantSignalAliases = map[string][]string{
	"mutex":          {"mutex_lock", "mutex_with_blocking_io", "go_lock_no_blocking_io", "concurrency_sync"},
	"goroutine":      {"goroutine_concurrency", "concurrency_sync", "go_wg_add_in_goroutine", "go_time_after_in_loop"},
	"concurrency":    {"concurrency_sync", "goroutine_concurrency", "mutex_lock"},
	"channel":        {"goroutine_concurrency", "concurrency_sync"},
	"interface":      {"design_interface"},
	"exported_api":   {"design_interface", "design_factory_constructor"},
	"factory":        {"design_factory_constructor"},
	"strategy":       {"switch_branching", "go_switch_strategy_smell"},
	"singleton":      {"design_singleton_once", "go_global_mutable_state"},
	"global_state":   {"go_global_mutable_state"},
	"srp":            {"design_interface", "go_god_struct_srp"},
	"error_handling": {"ignored_error", "go_no_ignored_error"},
	"sql":            {"sql_database", "sql_tx", "sql_query", "sql_string_concat", "go_sql_select_star", "go_db_n_plus_one_in_loop", "go_tx_blocking_external_io", "go_sql_no_string_concat"},
	"sql_tx":         {"sql_tx", "go_tx_blocking_external_io", "sql_database"},
	"n_plus_one":     {"go_db_n_plus_one_in_loop", "sql_query"},
	"redis":          {"redis_cache", "go_redis_unsafe_op"},
	"http_client":    {"http_client_no_timeout", "http_client", "http_network", "go_http_client_timeout", "unclosed_http_body", "go_close_http_body"},
	"http_server":    {"http_network", "http_client"},
	"precision":      {"decimal_precision"},
	"defer":          {"defer_in_loop", "go_defer_in_loop"},
	"file_io":        {"permissive_file_mode", "file_io", "go_private_file_permissions"},
	"security":       {"crypto_security", "go_weak_rand_security", "permissive_file_mode", "net_parse_ip"},
	"exec":           {"exec_command_without_context", "exec_command", "go_exec_use_context"},
	"architecture":   {"layer_handler", "go_layer_boundary_violation", "design_interface"},
	"design":         {"design_interface", "design_factory_constructor", "switch_branching"},
	"fsm":            {"switch_branching", "go_switch_strategy_smell", "design_interface"},
	"state_machine":  {"switch_branching", "go_switch_strategy_smell"},
	"event":          {"go_tx_blocking_external_io", "concurrency_sync"},
	"outbox":         {"sql_tx", "go_tx_blocking_external_io"},
	"kernel_pattern": {"mutex_with_blocking_io", "go_lock_no_blocking_io", "concurrency_sync"},
	"slice":          {"go_slice_prealloc"},
}

var domainSynonyms = map[string][]string{
	"deadlock":  {"mutex", "lock", "unlock", "defer", "hierarchy", "死锁", "临界区"},
	"injection": {"sql", "concat", "placeholder", "shell", "参数化"},
	"leak":      {"close", "body", "goroutine", "timer", "defer", "泄漏"},
	"precision": {"float", "decimal", "money", "ledger", "精度", "金额"},
	"slowloris": {"timeout", "readheadertimeout", "http.server", "超时"},
	"oom":       {"limitreader", "maxbytesreader", "readall", "concurrency"},
	"srp":       {"struct", "fields", "methods", "cohesion", "单一职责"},
	"dip":       {"layer", "interface", "domain", "adapter", "依赖倒置"},
	"lsp":       {"interface", "contract", "nil", "error", "里氏"},
	"fsm":       {"state", "status", "transition", "lifecycle", "状态机"},
	"state":     {"fsm", "transition", "terminal", "idempotent", "状态"},
	"event":     {"outbox", "dlq", "idempotency", "consumer", "backpressure", "幂等"},
	"kernel":    {"rcu", "top-half", "bottom-half", "snapshot", "atomic", "hierarchy", "epoll", "mmap", "sendfile", "splice", "futex", "cgroup", "oom", "ulimit", "nofile", "somaxconn", "fsync", "o_direct", "page_cache", "spinlock", "false_sharing"},
	"epoll":     {"reactor", "nonblocking", "level", "edge", "fd", "nofile", "kqueue", "就绪通知", "多路复用"},
	"mmap":      {"munmap", "zero-copy", "sendfile", "splice", "sigbus", "page_cache", "内存映射"},
	"cgroup":    {"oom", "memory", "cpu", "gomemlimit", "gomaxprocs", "ulimit", "nofile", "容器"},
	"tcp":       {"time_wait", "so_reuseport", "somaxconn", "keepalive", "nodelay", "backlog", "linger", "连接池"},
	"fsync":     {"o_direct", "writeback", "rename", "durability", "wal", "page_cache", "落盘"},
	"cache":     {"rcu", "snapshot", "atomic", "once", "singleton", "缓存"},
	"tx":        {"transaction", "rollback", "commit", "isolation", "事务"},
	"database":  {"transaction", "sql", "query", "index", "postgres", "数据库"},
}

// NewEngine initializes a retrieval Engine with the built-in corpus and bounded HTTP timeout.
func NewEngine() *Engine {
	return &Engine{
		HTTPClient: &http.Client{Timeout: 1200 * time.Millisecond},
		Corpus:     BuiltinCorpus(),
	}
}

// Query fetches Qdrant candidates (using sparse BM25 vector search + core priority + filtered scroll),
// merges local docs and built-in corpus, reranks with remote/local IDF & AST signals, diversifies books/topics,
// deduplicates within session, and caps strictly to effective Top-K (default 10, hard max 16).
func (e *Engine) Query(ctx context.Context, req QueryRequest, pol policy.Policy, root string) QueryResult {
	topK, maxK, candLimit := resolveRetrievalLimits(pol)
	reqLangs := normalizedRequestLangs(req)
	qCtx, cancel := context.WithTimeout(ctx, time.Duration(resolveTimeoutMS(pol))*time.Millisecond)
	defer cancel()

	if len(req.RepoDeps) == 0 && root != "" {
		req.RepoDeps = readRepoDependencies(root)
	}
	metaCol := resolveMetaCollection(pol)
	if schemaErrRes, mismatched := e.checkQuerySchemaCompat(qCtx, pol.Retrieval.QdrantURL, metaCol, topK, maxK, reqLangs); mismatched {
		return schemaErrRes
	}
	idfRemote := e.ensureMetaIDF(qCtx, pol.Retrieval.QdrantURL, metaCol, true)
	qdrantItems, qStatus, searchMode, covGap := e.fetchQdrantCandidates(qCtx, pol.Retrieval.QdrantURL, pol.Retrieval.Collection, candLimit, req, reqLangs, idfRemote)
	localItems := loadLocalRuleDocs(pol.Retrieval.KnowledgeDirs, root)

	allItems := mergeRuleCorpora(e.Corpus, localItems, qdrantItems)
	scored := rankRules(allItems, req, reqLangs, pol.Retrieval.StageWeights[string(req.Stage)], idfRemote, candLimit)

	depText := strings.ToLower(strings.Join(req.RepoDeps, " "))
	qTokens := expandQuerySynonyms(tokenize(req.QueryText))
	scored = filterNoiseScoredRules(scored, qTokens, depText, reqLangs, topK)
	coreRules, applicableTotal := extractCoreConstraintRules(scored, qTokens, depText, reqLangs, topK)
	covGaps, covGap := collectQueryCoverageGaps(qStatus, reqLangs, qdrantItems, covGap)

	seenMap := loadQuerySeenMap(pol, req, root)
	selected, previouslySeen, dedupSkipped := selectStageRulesWithDedup(scored, seenMap, topK, req.Stage)
	seenCopy := copySeenMap(seenMap)
	persistQuerySeenMap(pol, req, root, selected, seenMap)

	return QueryResult{
		QdrantStatus:               qStatus,
		SearchMode:                 searchMode,
		TopKApplied:                topK,
		MaxTopK:                    maxK,
		CandidateCnt:               len(scored),
		QdrantCnt:                  len(qdrantItems),
		DedupSkipped:               dedupSkipped,
		CoverageGap:                covGap,
		CoverageGaps:               covGaps,
		RequestedLangs:             reqLangs,
		ApplicableConstraintsTotal: applicableTotal,
		ApplicableConstraints:      coreRules,
		CoreRules:                  coreRules,
		PreviouslySeen:             previouslySeen,
		SeenIDs:                    seenCopy,
		Rules:                      selected,
	}
}

func resolveTimeoutMS(pol policy.Policy) int {
	if pol.Retrieval.TimeoutMS > 0 {
		return pol.Retrieval.TimeoutMS
	}
	return 1200
}

func resolveMetaCollection(pol policy.Policy) string {
	if metaCol := strings.TrimSpace(pol.Retrieval.MetaCollection); metaCol != "" {
		return metaCol
	}
	return "yct_meta_v1"
}

func (e *Engine) checkQuerySchemaCompat(qCtx context.Context, qdrantURL, metaCol string, topK, maxK int, reqLangs []string) (QueryResult, bool) {
	metaSchema := e.fetchMetaSchemaVersion(qCtx, qdrantURL, metaCol)
	if metaSchema == "" {
		return QueryResult{}, false
	}
	if compatErr := CheckV1CollectionSchemaCompat(metaSchema); compatErr != nil {
		return QueryResult{
			QdrantStatus:   "error:schema-version-mismatch(" + metaSchema + ")",
			SearchMode:     "schema-mismatch-aborted",
			TopKApplied:    topK,
			MaxTopK:        maxK,
			CoverageGap:    true,
			CoverageGaps:   []string{compatErr.Error()},
			RequestedLangs: reqLangs,
			Rules:          []RuleItem{},
		}, true
	}
	return QueryResult{}, false
}

func filterNoiseScoredRules(scored []RuleItem, qTokens map[string]struct{}, depText string, reqLangs []string, topK int) []RuleItem {
	filtered := make([]RuleItem, 0, len(scored))
	for _, it := range scored {
		docText := strings.ToLower(it.Title + " " + it.Summary + " " + it.Action + " " + strings.Join(it.Keywords, " "))
		if ruleMatchesReqLangs(it.Language, reqLangs) && !stackNoisePenalty(it, docText, qTokens, depText, reqLangs) {
			filtered = append(filtered, it)
		}
	}
	if len(filtered) >= topK {
		return filtered
	}
	return scored
}

func extractCoreConstraintRules(scored []RuleItem, qTokens map[string]struct{}, depText string, reqLangs []string, topK int) ([]RuleItem, int) {
	var coreRules []RuleItem
	seenCoreID := make(map[string]bool)
	seenCoreBody := make(map[string]bool)
	for _, it := range scored {
		if !strings.EqualFold(it.Tier, "core") {
			continue
		}
		if seenCoreID[it.ID] || (it.BodySHA != "" && seenCoreBody[it.BodySHA]) {
			continue
		}
		docText := strings.ToLower(it.Title + " " + it.Summary + " " + it.Action + " " + strings.Join(it.Keywords, " "))
		if !ruleMatchesReqLangs(it.Language, reqLangs) || stackNoisePenalty(it, docText, qTokens, depText, reqLangs) {
			continue
		}
		seenCoreID[it.ID] = true
		if it.BodySHA != "" {
			seenCoreBody[it.BodySHA] = true
		}
		coreRules = append(coreRules, it)
	}
	total := len(coreRules)
	if len(coreRules) > topK {
		coreRules = coreRules[:topK]
	}
	return coreRules, total
}

func collectQueryCoverageGaps(qStatus string, reqLangs []string, qdrantItems []RuleItem, covGap bool) ([]string, bool) {
	if !strings.HasPrefix(qStatus, "online") || len(reqLangs) == 0 {
		return nil, covGap
	}
	qdrantLangSeen := make(map[string]bool, len(qdrantItems))
	for _, qi := range qdrantItems {
		if l := strings.ToLower(strings.TrimSpace(qi.Language)); l != "" {
			qdrantLangSeen[l] = true
		}
	}
	var covGaps []string
	for _, rl := range reqLangs {
		if rl != "" && rl != "generic" && rl != "any" && !qdrantLangSeen[rl] {
			covGaps = append(covGaps, "no-qdrant-coverage:"+rl)
		}
	}
	if len(covGaps) > 0 {
		covGap = true
	}
	return covGaps, covGap
}

func loadQuerySeenMap(pol policy.Policy, req QueryRequest, root string) map[string]bool {
	if pol.Retrieval.DedupWithinSession && req.SessionID != "" && root != "" {
		return loadSeenRules(root, req.Stage, req.SessionID)
	}
	return make(map[string]bool)
}

type stageRetrievalPolicy struct {
	freezePreFilter bool
	dropSeenOnDedup bool
	topicCap        int
}

func stagePolicyFor(stage policy.Stage) stageRetrievalPolicy {
	policies := map[policy.Stage]stageRetrievalPolicy{
		policy.StagePreFlight: {freezePreFilter: true, dropSeenOnDedup: true, topicCap: 2},
	}
	if pol, ok := policies[stage]; ok {
		return pol
	}
	return stageRetrievalPolicy{topicCap: 3}
}

func selectStageRulesWithDedup(scored []RuleItem, seenMap map[string]bool, topK int, stage policy.Stage) ([]RuleItem, []RuleItem, int) {
	stPol := stagePolicyFor(stage)
	rankPool := scored
	if stPol.freezePreFilter && len(seenMap) > 0 {
		// Freeze the relevance window before suppressing seen suggestions. Do not promote lower-ranked rules merely to refill it.
		rankPool, _, _ = selectTopKWithDedup(scored, nil, topK, stage)
	}
	selected, previouslySeen, dedupSkipped := selectTopKWithDedup(rankPool, seenMap, topK, stage)
	if stPol.dropSeenOnDedup && dedupSkipped > 0 {
		unseen := selected[:0]
		for _, rule := range selected {
			if !rule.AlreadySeen {
				unseen = append(unseen, rule)
			}
		}
		selected = unseen
	}
	return selected, previouslySeen, dedupSkipped
}

func copySeenMap(seenMap map[string]bool) map[string]bool {
	out := make(map[string]bool, len(seenMap))
	for k, v := range seenMap {
		out[k] = v
	}
	return out
}

func persistQuerySeenMap(pol policy.Policy, req QueryRequest, root string, selected []RuleItem, seenMap map[string]bool) {
	if req.ReadOnly || !pol.Retrieval.DedupWithinSession || req.SessionID == "" || root == "" {
		return
	}
	for _, item := range selected {
		seenMap[item.ID] = true
	}
	if err := saveSeenRules(root, req.Stage, req.SessionID, seenMap); err != nil {
		return
	}
}

// MarkSeen persists rules into the stage-scoped session deduplication cache after an approved stage run.
func (e *Engine) MarkSeen(root string, stage policy.Stage, sessionID string, pol policy.Policy, rules []RuleItem) {
	if !pol.Retrieval.DedupWithinSession || strings.TrimSpace(sessionID) == "" || strings.TrimSpace(root) == "" || len(rules) == 0 {
		return
	}
	seenMap := loadSeenRules(root, stage, sessionID)
	for _, item := range rules {
		if item.ID != "" {
			seenMap[item.ID] = true
		}
	}
	_ = saveSeenRules(root, stage, sessionID, seenMap)
}

// SeenRuleIDs returns a copy of rule IDs previously marked seen in the given stage and session.
func (e *Engine) SeenRuleIDs(root string, stage policy.Stage, sessionID string) map[string]bool {
	if strings.TrimSpace(sessionID) == "" || strings.TrimSpace(root) == "" {
		return map[string]bool{}
	}
	return loadSeenRules(root, stage, sessionID)
}

// ExpandTags expands AST/domain tags to canonical Qdrant ast_signals using stage retrieval aliases.
func ExpandTags(tags []string) map[string]struct{} {
	return expandedTagSet(tags)
}

func resolveRetrievalLimits(pol policy.Policy) (topK, maxK, candLimit int) {
	topK = pol.Retrieval.TopK
	if topK <= 0 {
		topK = policy.DefaultTopK
	}
	maxK = pol.Retrieval.MaxTopK
	if maxK <= 0 || maxK > policy.HardMaxTopK {
		maxK = policy.HardMaxTopK
	}
	if topK > maxK {
		topK = maxK
	}
	candLimit = pol.Retrieval.CandidatePoolK
	if candLimit < topK {
		candLimit = 40
	}
	return topK, maxK, candLimit
}

func mergeRuleCorpora(builtin, local, qdrant []RuleItem) []RuleItem {
	merged := make(map[string]RuleItem, len(builtin)+len(local)+len(qdrant))
	for _, r := range builtin {
		r.Source = "builtin"
		merged[r.ID] = r
	}
	for _, lr := range local {
		merged[lr.ID] = lr
	}
	for _, qr := range qdrant {
		qr.Source = "qdrant"
		merged[qr.ID] = qr
	}
	all := make([]RuleItem, 0, len(merged))
	for _, item := range merged {
		all = append(all, item)
	}
	return all
}

func rankRules(allItems []RuleItem, req QueryRequest, reqLangs []string, weights policy.StageWeights, idfRemote map[string]float64, candLimit int) []RuleItem {
	queryTokens := expandQuerySynonyms(tokenize(req.QueryText))
	tagSet := expandedTagSet(req.Tags)
	depText := strings.ToLower(strings.Join(req.RepoDeps, " "))
	idfLocal := computeCorpusIDF(allItems)
	idfMap := make(map[string]float64, len(idfLocal)+len(idfRemote))
	for k, v := range idfLocal {
		idfMap[k] = v
	}
	for k, v := range idfRemote {
		if v > 0 {
			idfMap[k] = v
		}
	}
	scored := make([]RuleItem, 0, len(allItems))
	scoreIn := ruleScoreInput{
		stage:       string(req.Stage),
		reqLangs:    reqLangs,
		queryTokens: queryTokens,
		tagSet:      tagSet,
		depText:     depText,
		weights:     weights,
		idf:         idfMap,
	}
	for _, item := range allItems {
		scoreIn.item = item
		item.Score = math.Round(scoreRule(scoreIn)*1000) / 1000
		scored = append(scored, item)
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].Score != scored[j].Score {
			return scored[i].Score > scored[j].Score
		}
		return scored[i].ID < scored[j].ID
	})
	limit := candLimit * 2
	if limit < 80 {
		limit = 80
	}
	if len(scored) > limit {
		scored = scored[:limit]
	}
	return scored
}

func selectTopKWithDedup(scored []RuleItem, seenMap map[string]bool, topK int, stage policy.Stage) ([]RuleItem, []RuleItem, int) {
	var unseen, previouslySeen []RuleItem
	dedupSkipped := 0
	for _, item := range scored {
		if seenMap[item.ID] {
			item.AlreadySeen = true
			previouslySeen = append(previouslySeen, item)
			dedupSkipped++
			continue
		}
		unseen = append(unseen, item)
	}
	selected := make([]RuleItem, 0, topK)
	pickCtx := &rulePoolPickCtx{
		selected:     &selected,
		selectedIDs:  make(map[string]bool, topK),
		selectedBody: make(map[string]bool, topK),
		bookCount:    make(map[string]int),
		topicCount:   make(map[string]int),
		stagePol:     stagePolicyFor(stage),
		topK:         topK,
	}

	// Exhaust all unseen rules (diverse pass, then backfill) before reusing previouslySeen rules.
	for _, pool := range [][]RuleItem{unseen, previouslySeen} {
		for _, enforceDiversity := range []bool{true, false} {
			if pickPoolRules(pool, enforceDiversity, pickCtx) {
				return selected, previouslySeen, dedupSkipped
			}
		}
	}
	return selected, previouslySeen, dedupSkipped
}

type rulePoolPickCtx struct {
	selected     *[]RuleItem
	selectedIDs  map[string]bool
	selectedBody map[string]bool
	bookCount    map[string]int
	topicCount   map[string]int
	stagePol     stageRetrievalPolicy
	topK         int
}

func pickPoolRules(pool []RuleItem, enforceDiversity bool, ctx *rulePoolPickCtx) bool {
	for _, item := range pool {
		if len(*ctx.selected) >= ctx.topK {
			return true
		}
		if ctx.selectedIDs[item.ID] || (item.BodySHA != "" && ctx.selectedBody[item.BodySHA]) {
			continue
		}
		if enforceDiversity && !canPickWithDiversity(item, ctx.stagePol.topicCap, ctx.bookCount, ctx.topicCount) {
			continue
		}
		ctx.selectedIDs[item.ID] = true
		if item.BodySHA != "" {
			ctx.selectedBody[item.BodySHA] = true
		}
		if item.BookTitle != "" {
			ctx.bookCount[item.BookTitle]++
		}
		if item.Topic != "" {
			ctx.topicCount[item.Topic]++
		}
		*ctx.selected = append(*ctx.selected, item)
	}
	return len(*ctx.selected) >= ctx.topK
}

func canPickWithDiversity(item RuleItem, topicCap int, bookCount, topicCount map[string]int) bool {
	if strings.EqualFold(item.Tier, "core") || item.Source == "builtin" {
		return true
	}
	if item.BookTitle != "" && bookCount[item.BookTitle] >= 1 {
		return false
	}
	if item.Topic != "" && topicCount[item.Topic] >= topicCap {
		return false
	}
	return true
}
