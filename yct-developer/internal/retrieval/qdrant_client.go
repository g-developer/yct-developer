package retrieval

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

type qdrantSparseVec struct {
	Indices []uint32  `json:"indices"`
	Values  []float64 `json:"values"`
}

type qdrantQueryReq struct {
	Query       qdrantSparseVec `json:"query"`
	Using       string          `json:"using"`
	Filter      map[string]any  `json:"filter,omitempty"`
	Limit       int             `json:"limit"`
	WithPayload bool            `json:"with_payload"`
	WithVector  bool            `json:"with_vector"`
}

type qdrantScrollReq struct {
	Filter      map[string]any `json:"filter,omitempty"`
	Limit       int            `json:"limit"`
	WithPayload bool           `json:"with_payload"`
	WithVector  bool           `json:"with_vector"`
}

type qdrantPoint struct {
	ID      any            `json:"id"`
	Score   float64        `json:"score"`
	Payload map[string]any `json:"payload"`
}

type qdrantPointsResp struct {
	Result struct {
		Points []qdrantPoint `json:"points"`
	} `json:"result"`
}

func (e *Engine) ensureMetaIDF(ctx context.Context, baseURL, metaCollection string, preferLocalIdentity bool) map[string]float64 {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if metaCollection == "" {
		metaCollection = "yct_meta_v1"
	}
	cacheKey := baseURL + "|" + metaCollection
	fl, cached, done := e.acquireIDFFlight(ctx, cacheKey)
	if done {
		return cached
	}

	var loaded map[string]float64
	var ok bool
	defer func() { e.finishIDFFlight(cacheKey, fl, loaded, ok) }()

	if baseURL == "" || e.HTTPClient == nil {
		return nil
	}
	loaded, ok = e.fetchRemoteIDFMap(ctx, baseURL, metaCollection, preferLocalIdentity)
	return loaded
}

func (e *Engine) acquireIDFFlight(ctx context.Context, cacheKey string) (*idfFlight, map[string]float64, bool) {
	e.idfMu.Lock()
	if m, ok := e.idfByKey[cacheKey]; ok {
		e.idfMu.Unlock()
		return nil, m, true
	}
	if until, ok := e.idfNegative[cacheKey]; ok && time.Now().Before(until) {
		e.idfMu.Unlock()
		return nil, nil, true
	}
	if e.idfInflight == nil {
		e.idfInflight = make(map[string]*idfFlight)
	}
	if fl, inFlight := e.idfInflight[cacheKey]; inFlight {
		e.idfMu.Unlock()
		select {
		case <-fl.done:
			return nil, fl.val, true
		case <-ctx.Done():
			return nil, nil, true
		}
	}
	fl := &idfFlight{done: make(chan struct{})}
	e.idfInflight[cacheKey] = fl
	e.idfMu.Unlock()
	return fl, nil, false
}

func (e *Engine) finishIDFFlight(cacheKey string, fl *idfFlight, loaded map[string]float64, ok bool) {
	e.idfMu.Lock()
	defer e.idfMu.Unlock()
	delete(e.idfInflight, cacheKey)
	if ok {
		if e.idfByKey == nil {
			e.idfByKey = make(map[string]map[string]float64)
		}
		e.idfByKey[cacheKey] = loaded
		delete(e.idfNegative, cacheKey)
	} else {
		if e.idfNegative == nil {
			e.idfNegative = make(map[string]time.Time)
		}
		e.idfNegative[cacheKey] = time.Now().Add(5 * time.Second)
	}
	fl.val, fl.ok = loaded, ok
	close(fl.done)
}

func (e *Engine) fetchRemoteIDFMap(ctx context.Context, baseURL, metaCollection string, preferLocalIdentity bool) (map[string]float64, bool) {
	reqBody, marshalErr := json.Marshal(qdrantScrollReq{
		Filter: map[string]any{
			"must": []map[string]any{
				{"key": "record_type", "match": map[string]any{"value": "idf"}},
			},
		},
		Limit:       2,
		WithPayload: true,
		WithVector:  false,
	})
	if marshalErr != nil {
		return nil, false
	}
	var parsed qdrantPointsResp
	if !doQdrantJSONRequest(ctx, qdrantJSONRequest{
		client:              e.HTTPClient,
		method:              http.MethodPost,
		endpoint:            baseURL + "/collections/" + metaCollection + "/points/scroll",
		body:                reqBody,
		dst:                 &parsed,
		maxBytes:            8 << 20,
		preferLocalIdentity: preferLocalIdentity,
	}) {
		return nil, false
	}
	loaded := make(map[string]float64)
	for _, pt := range parsed.Result.Points {
		if rawJSON, okStr := pt.Payload["idf_map_json"].(string); okStr && rawJSON != "" {
			if json.Unmarshal([]byte(rawJSON), &loaded) == nil {
				break
			}
			loaded = make(map[string]float64)
		}
	}
	return loaded, true
}

type qdrantCandidateAcc struct {
	seenIDs    map[string]bool
	seenBodies map[string]bool
	items      []RuleItem
	online     bool
	mode       string
}

func (a *qdrantCandidateAcc) addBatch(batch []RuleItem) {
	for _, item := range batch {
		if a.seenIDs[item.ID] || (item.BodySHA != "" && a.seenBodies[item.BodySHA]) {
			continue
		}
		a.seenIDs[item.ID] = true
		if item.BodySHA != "" {
			a.seenBodies[item.BodySHA] = true
		}
		a.items = append(a.items, item)
	}
}

type qdrantCandidateFetch struct {
	engine      *Engine
	baseURL     string
	collection  string
	limit       int
	qreq        QueryRequest
	reqLangs    []string
	mustClauses []map[string]any
	acc         *qdrantCandidateAcc
}

func (e *Engine) fetchQdrantCandidates(
	ctx context.Context,
	baseURL, collection string,
	limit int,
	qreq QueryRequest,
	reqLangs []string,
	idfRemote map[string]float64,
) ([]RuleItem, string, string, bool) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" || collection == "" || e.HTTPClient == nil {
		return nil, "offline-fallback", "builtin-only", false
	}
	cfg := &qdrantCandidateFetch{
		engine:      e,
		baseURL:     baseURL,
		collection:  collection,
		limit:       limit,
		qreq:        qreq,
		reqLangs:    reqLangs,
		mustClauses: buildQdrantMustClauses(qreq),
		acc: &qdrantCandidateAcc{
			seenIDs:    make(map[string]bool, limit),
			seenBodies: make(map[string]bool, limit),
			items:      make([]RuleItem, 0, limit),
			mode:       "scroll",
		},
	}
	sparseVec := buildQuerySparseVector(qreq, idfRemote)
	sparseCount := runSparseCandidateQuery(ctx, cfg, sparseVec)
	runFallbackCandidateScrolls(ctx, cfg, sparseCount)
	return finalizeCandidateFetchResult(cfg.acc, reqLangs)
}

func runSparseCandidateQuery(ctx context.Context, cfg *qdrantCandidateFetch, sparseVec qdrantSparseVec) int {
	if len(sparseVec.Indices) == 0 {
		return 0
	}
	coreMust := append(append([]map[string]any(nil), cfg.mustClauses...), map[string]any{
		"key":   "tier",
		"match": map[string]any{"value": "core"},
	})
	coreBatch, coreOK := queryQdrantSparse(ctx, cfg.engine.HTTPClient, cfg.baseURL, cfg.collection, sparseVec, map[string]any{"must": coreMust}, 12)
	if coreOK {
		cfg.acc.online = true
		cfg.acc.mode = "sparse-hybrid"
		cfg.acc.addBatch(coreBatch)
	}
	var stageFilter map[string]any
	if len(cfg.mustClauses) > 0 {
		stageFilter = map[string]any{"must": cfg.mustClauses}
	}
	stageBatch, stageOK := queryQdrantSparse(ctx, cfg.engine.HTTPClient, cfg.baseURL, cfg.collection, sparseVec, stageFilter, cfg.limit)
	if stageOK {
		cfg.acc.online = true
		cfg.acc.mode = "sparse-hybrid"
	}
	cfg.acc.addBatch(stageBatch)
	sparseCount := len(cfg.acc.items)
	if coreOK && len(coreBatch) == 0 && !batchContainsCoreTier(stageBatch) {
		backfillCoreBatch(ctx, cfg, coreMust, stageBatch)
	}
	return sparseCount
}

func batchContainsCoreTier(batch []RuleItem) bool {
	for _, item := range batch {
		if strings.EqualFold(item.Tier, "core") {
			return true
		}
	}
	return false
}

func backfillCoreBatch(ctx context.Context, cfg *qdrantCandidateFetch, coreMust []map[string]any, stageBatch []RuleItem) {
	should := buildQdrantShouldClauses(cfg.qreq)
	if len(should) == 0 {
		return
	}
	filter := map[string]any{"must": coreMust, "should": should}
	if batch, ok := scrollQdrantBatch(ctx, cfg.engine.HTTPClient, cfg.baseURL, cfg.collection, filter, 12); ok && len(batch) > 0 {
		clear(cfg.acc.seenIDs)
		clear(cfg.acc.seenBodies)
		cfg.acc.items = cfg.acc.items[:0]
		cfg.acc.addBatch(batch)
		cfg.acc.addBatch(stageBatch)
	}
}

func scrollAndCollectQdrant(ctx context.Context, cfg *qdrantCandidateFetch, filter map[string]any) {
	if batch, ok := scrollQdrantBatch(ctx, cfg.engine.HTTPClient, cfg.baseURL, cfg.collection, filter, cfg.limit); ok {
		cfg.acc.online = true
		cfg.acc.addBatch(batch)
	}
}

func runFallbackCandidateScrolls(ctx context.Context, cfg *qdrantCandidateFetch, sparseCount int) {
	if sparseCount < cfg.limit/2 {
		if shouldClauses := buildQdrantShouldClauses(cfg.qreq); len(shouldClauses) > 0 {
			f := map[string]any{"should": shouldClauses}
			if len(cfg.mustClauses) > 0 {
				f["must"] = cfg.mustClauses
			}
			scrollAndCollectQdrant(ctx, cfg, f)
		}
	}
	if len(cfg.acc.items) == 0 && len(cfg.mustClauses) > 0 {
		scrollAndCollectQdrant(ctx, cfg, map[string]any{"must": cfg.mustClauses})
	}
	// Never run an unfiltered scroll when requested languages have zero Qdrant points.
	if len(cfg.acc.items) == 0 && len(cfg.reqLangs) == 0 && len(cfg.mustClauses) == 0 {
		scrollAndCollectQdrant(ctx, cfg, nil)
	}
}

func finalizeCandidateFetchResult(acc *qdrantCandidateAcc, reqLangs []string) ([]RuleItem, string, string, bool) {
	if !acc.online {
		return nil, "offline-fallback", "builtin-only", false
	}
	if len(acc.items) == 0 {
		if len(reqLangs) > 0 {
			return nil, fmt.Sprintf("online(no-coverage:%s)", strings.Join(reqLangs, ",")), acc.mode, true
		}
		return nil, "online(empty)", acc.mode, true
	}
	return acc.items, "online", acc.mode, false
}

func normalizedRequestLangs(req QueryRequest) []string {
	langSet := make(map[string]bool)
	var langs []string
	for _, l := range append([]string{req.Language}, req.Languages...) {
		l = strings.ToLower(strings.TrimSpace(l))
		if l != "" && l != "generic" && l != "any" && !langSet[l] {
			langSet[l] = true
			langs = append(langs, l)
		}
	}
	return langs
}

func buildQuerySparseVector(qreq QueryRequest, idfMap map[string]float64) qdrantSparseVec {
	rawSignalText := strings.Join(qreq.Tags, " ") + " " + strings.Join(qreq.RepoDeps, " ")
	combinedText := qreq.QueryText + " " + rawSignalText
	exactToks := tokenizeOrdered(combinedText)
	expandedMap := expandQuerySynonyms(tokenize(combinedText))
	for sig := range expandedTagSet(qreq.Tags) {
		expandedMap[sig] = struct{}{}
	}
	weights := make(map[uint32]float64)
	exactSet := make(map[string]bool, len(exactToks))
	for _, tok := range exactToks {
		exactSet[tok] = true
		mult := 1.0
		if len([]rune(tok)) >= 3 {
			mult = 1.55
		}
		addSparseTokenWeight(weights, idfMap, tok, mult, 2.2)
	}
	for tok := range expandedMap {
		if !exactSet[tok] {
			addSparseTokenWeight(weights, idfMap, tok, 0.45, 1.8)
		}
	}
	return sortedSparseVecFromWeights(weights)
}

func addSparseTokenWeight(weights map[uint32]float64, idfMap map[string]float64, tok string, mult, defIDF float64) {
	if len([]rune(tok)) < 2 || isNoiseQueryToken(tok) {
		return
	}
	idf := defIDF
	if idfMap != nil {
		if v, ok := idfMap[tok]; ok && v > 0 {
			idf = v
		}
	}
	w := idf * mult
	tid := tokenToSparseID(tok)
	if w > weights[tid] {
		weights[tid] = w
	}
}

func sortedSparseVecFromWeights(weights map[uint32]float64) qdrantSparseVec {
	indices := make([]uint32, 0, len(weights))
	for idx := range weights {
		indices = append(indices, idx)
	}
	sort.Slice(indices, func(i, j int) bool { return indices[i] < indices[j] })
	values := make([]float64, 0, len(indices))
	for _, idx := range indices {
		values = append(values, weights[idx])
	}
	return qdrantSparseVec{Indices: indices, Values: values}
}

func pointsToRuleItems(points []qdrantPoint) []RuleItem {
	out := make([]RuleItem, 0, len(points))
	for _, pt := range points {
		item := payloadToRuleItem(pt.ID, pt.Payload)
		if item.ID != "" && item.Title != "" {
			item.Score = pt.Score
			out = append(out, item)
		}
	}
	return out
}

func buildQdrantMustClauses(qreq QueryRequest) []map[string]any {
	var must []map[string]any
	langs := normalizedRequestLangs(QueryRequest{Language: qreq.Language, Languages: qreq.Languages})
	if len(langs) == 1 {
		must = append(must, map[string]any{
			"key":   "language",
			"match": map[string]any{"value": langs[0]},
		})
	} else if len(langs) > 1 {
		must = append(must, map[string]any{
			"key":   "language",
			"match": map[string]any{"any": langs},
		})
	}
	if stageVals := stageAliasValues(qreq.Stage); len(stageVals) > 0 {
		must = append(must, map[string]any{
			"key":   "stages",
			"match": map[string]any{"any": stageVals},
		})
	}
	return must
}
