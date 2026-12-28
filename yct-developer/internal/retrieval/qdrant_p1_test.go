package retrieval

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEnsureMetaIDFCoalescesConcurrentRequestsAndNegativeCaches(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(40 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"points":[{"payload":{"idf_map_json":"{\"lock\":1.5}"}}]}}`))
	}))
	defer srv.Close()

	eng := NewEngine()
	eng.HTTPClient = &http.Client{Timeout: time.Second}

	const workers = 10
	var wg sync.WaitGroup
	wg.Add(workers)
	results := make([]map[string]float64, workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			results[idx] = eng.ensureMetaIDF(context.Background(), srv.URL, "yct_meta_v1", false)
		}(i)
	}
	wg.Wait()

	if got := hits.Load(); got != 1 {
		t.Fatalf("expected singleflight coalescing of concurrent IDF fetches (1 HTTP hit), got %d", got)
	}
	for i, m := range results {
		if m["lock"] != 1.5 {
			t.Fatalf("worker %d missing IDF map: %+v", i, m)
		}
	}

	// Negative cache prevents repeated stampede when Qdrant fails.
	var failHits atomic.Int32
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		failHits.Add(1)
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	_ = eng.ensureMetaIDF(context.Background(), failSrv.URL, "yct_meta_v1", false)
	_ = eng.ensureMetaIDF(context.Background(), failSrv.URL, "yct_meta_v1", false)
	if got := failHits.Load(); got != 1 {
		t.Fatalf("expected negative cache to throttle immediate retry stampede (1 HTTP hit), got %d", got)
	}
}
