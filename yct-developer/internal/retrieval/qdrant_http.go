package retrieval

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type qdrantCircuitState int

const (
	qdrantBreakerClosed qdrantCircuitState = iota
	qdrantBreakerOpen
	qdrantBreakerHalfOpen
)

type qdrantCircuitBreaker struct {
	mu          sync.Mutex
	state       qdrantCircuitState
	failures    int
	openedUntil time.Time
	probing     bool
}

var qdrantEndpointBreakers sync.Map // endpoint host -> *qdrantCircuitBreaker

var breakerAllowHandlers = map[qdrantCircuitState]func(*qdrantCircuitBreaker, time.Time) bool{
	qdrantBreakerClosed: func(*qdrantCircuitBreaker, time.Time) bool {
		return true
	},
	qdrantBreakerOpen: func(b *qdrantCircuitBreaker, now time.Time) bool {
		if now.Before(b.openedUntil) {
			return false
		}
		b.state = qdrantBreakerHalfOpen
		b.probing = true
		return true
	},
	qdrantBreakerHalfOpen: func(b *qdrantCircuitBreaker, _ time.Time) bool {
		if b.probing {
			return false
		}
		b.probing = true
		return true
	},
}

var breakerFailThreshold = map[qdrantCircuitState]int{
	qdrantBreakerClosed:   3,
	qdrantBreakerHalfOpen: 1,
	qdrantBreakerOpen:     1,
}

func breakerForQdrantEndpoint(endpoint string) *qdrantCircuitBreaker {
	key := endpoint
	if i := strings.Index(endpoint, "/collections/"); i > 0 {
		key = endpoint[:i]
	}
	if v, ok := qdrantEndpointBreakers.Load(key); ok {
		if b, valid := v.(*qdrantCircuitBreaker); valid {
			return b
		}
	}
	b := &qdrantCircuitBreaker{}
	actual, _ := qdrantEndpointBreakers.LoadOrStore(key, b)
	if existing, valid := actual.(*qdrantCircuitBreaker); valid {
		return existing
	}
	return b
}

func (b *qdrantCircuitBreaker) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if fn, ok := breakerAllowHandlers[b.state]; ok {
		return fn(b, now)
	}
	return true
}

func (b *qdrantCircuitBreaker) record(now time.Time, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ok {
		b.state = qdrantBreakerClosed
		b.failures = 0
		b.probing = false
		return
	}
	b.probing = false
	b.failures++
	thresh := breakerFailThreshold[b.state]
	if thresh <= 0 {
		thresh = 3
	}
	if b.failures >= thresh {
		b.state = qdrantBreakerOpen
		b.openedUntil = now.Add(5 * time.Second)
	}
}

func (b *qdrantCircuitBreaker) Execute(fn func() (*http.Response, error)) (*http.Response, error) {
	if !b.allow(time.Now()) {
		return nil, context.DeadlineExceeded
	}
	resp, err := fn()
	if err != nil {
		b.record(time.Now(), false)
		return nil, err
	}
	return resp, nil
}

func queryQdrantSparse(
	ctx context.Context,
	client *http.Client,
	baseURL, collection string,
	vec qdrantSparseVec,
	filter map[string]any,
	limit int,
) ([]RuleItem, bool) {
	if limit <= 0 || len(vec.Indices) == 0 {
		return nil, false
	}
	body, err := json.Marshal(qdrantQueryReq{
		Query:       vec,
		Using:       "sparse",
		Filter:      filter,
		Limit:       limit,
		WithPayload: true,
		WithVector:  false,
	})
	if err != nil {
		return nil, false
	}
	var parsed qdrantPointsResp
	if !doQdrantJSON(ctx, client, http.MethodPost, baseURL+"/collections/"+collection+"/points/query", body, &parsed) {
		return nil, false
	}
	return pointsToRuleItems(parsed.Result.Points), true
}

func scrollQdrantBatch(
	ctx context.Context,
	client *http.Client,
	baseURL, collection string,
	filter map[string]any,
	batchLimit int,
) ([]RuleItem, bool) {
	if batchLimit <= 0 {
		return nil, true
	}
	body, err := json.Marshal(qdrantScrollReq{
		Filter:      filter,
		Limit:       batchLimit,
		WithPayload: true,
		WithVector:  false,
	})
	if err != nil {
		return nil, false
	}
	var parsed qdrantPointsResp
	if !doQdrantJSON(ctx, client, http.MethodPost, baseURL+"/collections/"+collection+"/points/scroll", body, &parsed) {
		return nil, false
	}
	return pointsToRuleItems(parsed.Result.Points), true
}

func doQdrantJSON(ctx context.Context, client *http.Client, method, endpoint string, body []byte, dst any) bool {
	return doQdrantJSONRequest(ctx, qdrantJSONRequest{
		client:   client,
		method:   method,
		endpoint: endpoint,
		body:     body,
		dst:      dst,
		maxBytes: 4 << 20,
	})
}

type qdrantJSONRequest struct {
	client              *http.Client
	method              string
	endpoint            string
	body                []byte
	dst                 any
	maxBytes            int64
	preferLocalIdentity bool
}

func doQdrantJSONRequest(ctx context.Context, cfg qdrantJSONRequest) bool {
	breaker := breakerForQdrantEndpoint(cfg.endpoint)
	req, err := buildQdrantHTTPRequest(ctx, cfg)
	if err != nil {
		return false
	}
	resp, err := breaker.Execute(func() (*http.Response, error) {
		return cfg.client.Do(req)
	})
	if err != nil {
		return false
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
	}()
	return decodeQdrantHTTPResponse(req, resp, breaker, cfg.maxBytes, cfg.dst)
}

func buildQdrantHTTPRequest(ctx context.Context, cfg qdrantJSONRequest) (*http.Request, error) {
	var rdr io.Reader
	if cfg.body != nil {
		rdr = bytes.NewReader(cfg.body)
	}
	req, err := http.NewRequestWithContext(ctx, cfg.method, cfg.endpoint, rdr)
	if err != nil {
		return nil, err
	}
	if cfg.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cfg.preferLocalIdentity {
		host := req.URL.Hostname()
		if strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback() {
			// 环回 IDF 冷读省去 gzip 开销，为同一截止时间内的后续检索留出时间。
			req.Header.Set("Accept-Encoding", "identity")
		}
	}
	return req, nil
}

func decodeQdrantHTTPResponse(req *http.Request, resp *http.Response, breaker *qdrantCircuitBreaker, maxBytes int64, dst any) bool {
	var responseBody io.Reader = resp.Body
	if req.Header.Get("Accept-Encoding") == "identity" && !resp.Uncompressed && strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		zr, err := gzip.NewReader(resp.Body)
		if err != nil {
			breaker.record(time.Now(), false)
			return false
		}
		defer zr.Close()
		responseBody = zr
	}
	raw, err := io.ReadAll(io.LimitReader(responseBody, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes || resp.StatusCode >= 300 {
		breaker.record(time.Now(), resp.StatusCode > 0 && resp.StatusCode < 500)
		return false
	}
	breaker.record(time.Now(), true)
	return json.Unmarshal(raw, dst) == nil
}
