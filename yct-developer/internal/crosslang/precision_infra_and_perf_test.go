package crosslang

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/infra"
	"gopkg.in/yaml.v3"
)

func TestGoForeignSchemaSQLNormalizationAndReadOnlyViews(t *testing.T) {
	// Own-domain prefixed/suffixed schemas, system schemas, public contract schemas, and read-only views must yield 0 FPs.
	cleanSrc := []byte(`package adapter

func ownAndContractReads(tx any) {
	_ = "SELECT id FROM priv_orders.order_records WHERE id = $1"
	_ = "INSERT INTO priv_orders.order_records (id) VALUES ($1)"
	_ = "UPDATE pub_orders.order_summaries SET status = 'ok' WHERE id = $1"
	_ = "DELETE FROM app_orders.draft_orders WHERE id = $1"
	_ = "SELECT id FROM svc_orders.entries JOIN orders_priv.items ON true"
	_ = "SELECT id FROM mod_orders.a JOIN ext_orders.b ON true JOIN internal_orders.c ON true JOIN core_orders.d ON true"
	_ = "SELECT id FROM orders_pub.a JOIN orders_db.b ON true JOIN orders_schema.c ON true"
	_ = "SELECT * FROM sys_audit.events JOIN public.tenants ON true JOIN information_schema.tables ON true"
	// Cross-domain read-only access to public schema or explicit read-only contract views is allowed.
	_ = "SELECT sku FROM pub_catalog.catalog_items WHERE active = true"
	_ = "SELECT sku FROM catalog_pub.catalog_items WHERE active = true"
	_ = "SELECT status FROM priv_billing.v_account_summary_v1 WHERE account_id = $1"
	_ = "SELECT status FROM priv_billing.vw_account_summary WHERE account_id = $1"
	_ = "SELECT status FROM priv_billing.balance_view WHERE account_id = $1"
	_ = "SELECT status FROM priv_billing.balance_v WHERE account_id = $1"
	_ = "SELECT status FROM priv_billing.account_read_model WHERE account_id = $1"
	_ = "SELECT status FROM priv_billing.billing_contract WHERE account_id = $1"
}
`)
	if got := AnalyzeFile("internal/orders/adapter/pg_orders.go", cleanSrc); countSignal(got, SigArchCrossLayerCoupling) != 0 {
		t.Fatalf("expected 0 cross-layer coupling FPs on own-domain schemas and read-only contracts, got %+v", got)
	}

	// True positives: foreign writes stay audit_required/high (even on pub_* or v_*),
	// foreign private base-table reads downgrade to advisory/medium,
	// and multi-table SQL starting with an own-domain table must NOT break early!
	mixedSrc := []byte(`package adapter

func mixedForeignAccess(tx any) {
	// Line 5: direct foreign INSERT -> audit_required / high
	_ = ` + "`" + `
		INSERT INTO priv_billing.audit_entries (id) VALUES ($1)
	` + "`" + `
	// Line 9: direct foreign UPDATE -> audit_required / high
	_ = ` + "`" + `
		UPDATE priv_billing.account_balances SET total = $1 WHERE id = $2
	` + "`" + `
	// Line 13: direct foreign DELETE -> audit_required / high
	_ = "DELETE FROM priv_billing.stale_records WHERE id = $1"
	// Line 15: writing a foreign public schema still triggers audit_required / high
	_ = "UPDATE pub_catalog.catalog_items SET active = false WHERE id = $1"
	// Line 17: own-domain UPDATE followed by foreign private read in WHERE -> must NOT break on own table!
	_ = "UPDATE priv_orders.draft_items SET state = 'ok' WHERE acct_id IN (SELECT id FROM priv_accounts.accounts JOIN priv_accounts.accounts ON true)"
	// Line 19: direct foreign private base-table read -> advisory / medium
	_ = "SELECT balance FROM priv_billing.account_balances WHERE id = $1"
}
`)
	sigs := AnalyzeFile("internal/orders/adapter/pg_orders.go", mixedSrc)
	var writes, privReads []HighLevelSignal
	for _, s := range sigs {
		if s.SignalID != SigArchCrossLayerCoupling {
			continue
		}
		if s.Severity == "audit_required" && s.Confidence == "high" {
			writes = append(writes, s)
		} else if s.Severity == "advisory" && s.Confidence == "medium" {
			privReads = append(privReads, s)
		} else {
			t.Fatalf("unexpected severity/confidence on cross-layer SQL signal: %+v", s)
		}
	}
	if len(writes) != 4 {
		t.Fatalf("expected 4 audit_required foreign write signals (INSERT/UPDATE/DELETE/pub UPDATE), got %d: %+v", len(writes), writes)
	}
	if len(privReads) != 2 {
		t.Fatalf("expected 2 advisory foreign private read signals (deduped multi-table + direct read), got %d: %+v", len(privReads), privReads)
	}
	for _, r := range privReads {
		if !strings.Contains(r.Detail, "reads foreign private base table") {
			t.Fatalf("expected clear foreign private read detail, got %q", r.Detail)
		}
	}
}

func TestDockerComposeYAMLMergeKeyInheritanceAndResets(t *testing.T) {
	dir := t.TempDir()
	baseYAML := `x-common-hardening: &common-hardening
  restart: unless-stopped
  stop_grace_period: 45s
  deploy:
    resources:
      limits:
        memory: 256m
        cpus: "0.5"

x-common-health: &common-health
  healthcheck:
    test: ["CMD", "/app/healthz"]
    interval: 10s
    timeout: 3s

services:
  api:
    <<: [*common-hardening, *common-health]
    image: example/api:1.2
    ports:
      - "8080:8080"
  worker:
    <<: *common-hardening
    image: example/worker:1.2
    ports:
      - "8081:8081"
    healthcheck:
      test: ["CMD", "/app/worker-health"]
      interval: 15s
      timeout: 5s
`
	overlayCleanYAML := `services:
  api:
    cpu_shares: 512
    environment:
      LOG_LEVEL: info
  worker:
    cpu_shares: 256
`
	overlayResetYAML := `services:
  api:
    stop_grace_period: !reset null
`
	overlayOverrideBadHealthYAML := `services:
  api:
    healthcheck: !override
      test: ["CMD", "/app/healthz"]
      interval: 5s
      timeout: 10s
`
	if err := os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(baseYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docker-compose.prod.yml"), []byte(overlayCleanYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docker-compose.reset.yml"), []byte(overlayResetYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docker-compose.override-hc.yml"), []byte(overlayOverrideBadHealthYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	if got := AnalyzeWorkspaceFile(dir, "docker-compose.yml", []byte(baseYAML)); len(got) != 0 {
		t.Fatalf("expected 0 signals when stop_grace_period/limits/healthcheck inherited via <<, got %+v", got)
	}
	if got := AnalyzeWorkspaceFile(dir, "docker-compose.prod.yml", []byte(overlayCleanYAML)); len(got) != 0 {
		t.Fatalf("expected 0 signals on overlay inheriting << values from base compose, got %+v", got)
	}

	resetSigs := AnalyzeWorkspaceFile(dir, "docker-compose.reset.yml", []byte(overlayResetYAML))
	if !hasSignal(resetSigs, SigNetLBHealthcheckOrDrainRisk) {
		t.Fatalf("expected !reset stop_grace_period on port-exposed service to trigger drain risk, got %+v", resetSigs)
	}

	overrideSigs := AnalyzeWorkspaceFile(dir, "docker-compose.override-hc.yml", []byte(overlayOverrideBadHealthYAML))
	if !hasSignal(overrideSigs, SigNetLBHealthcheckOrDrainRisk) {
		t.Fatalf("expected !override inverted healthcheck timeout>=interval to trigger, got %+v", overrideSigs)
	}

	// Merge precedence: explicit direct key beats <<, and first item in << sequence beats later items.
	precedenceYAML := []byte(`x-zero-drain: &zero-drain
  stop_grace_period: 0s

x-safe-drain: &safe-drain
  stop_grace_period: 30s

services:
  seq_safe:
    <<: [*safe-drain, *zero-drain]
    image: example/a:1.0
    mem_limit: 256m
    ports: ["8080:8080"]
    healthcheck:
      test: ["CMD", "/h"]
      interval: 10s
      timeout: 3s
  explicit_zero:
    <<: *safe-drain
    stop_grace_period: 0s
    image: example/b:1.0
    mem_limit: 256m
    ports: ["8081:8081"]
    healthcheck:
      test: ["CMD", "/h"]
      interval: 10s
      timeout: 3s
  explicit_sigkill:
    <<: *safe-drain
    stop_signal: SIGKILL
    image: example/c:1.0
    mem_limit: 256m
    ports: ["8082:8082"]
    healthcheck:
      test: ["CMD", "/h"]
      interval: 10s
      timeout: 3s
  missing_grace:
    image: example/d:1.0
    mem_limit: 256m
    ports: ["8083:8083"]
    healthcheck:
      test: ["CMD", "/h"]
      interval: 10s
      timeout: 3s
`)
	precSigs := AnalyzeFile("docker-compose.yml", precedenceYAML)
	bySvc := make(map[string][]HighLevelSignal)
	for _, s := range precSigs {
		bySvc[s.SectionOrSymbol] = append(bySvc[s.SectionOrSymbol], s)
	}
	if len(bySvc["service:seq_safe"]) != 0 {
		t.Fatalf("expected first merge item (*safe-drain) to win over *zero-drain, got %+v", bySvc["service:seq_safe"])
	}
	if len(bySvc["service:explicit_zero"]) != 1 || bySvc["service:explicit_zero"][0].Severity != "block" {
		t.Fatalf("expected explicit stop_grace_period: 0s to override merge and block, got %+v", bySvc["service:explicit_zero"])
	}
	if len(bySvc["service:explicit_sigkill"]) != 1 || bySvc["service:explicit_sigkill"][0].Severity != "block" {
		t.Fatalf("expected stop_signal: SIGKILL to block, got %+v", bySvc["service:explicit_sigkill"])
	}
	if len(bySvc["service:missing_grace"]) != 1 || bySvc["service:missing_grace"][0].Severity != "advisory" {
		t.Fatalf("expected genuinely missing stop_grace_period to emit advisory, got %+v", bySvc["service:missing_grace"])
	}

	// Cycle protection: cyclic merge nodes must return nil cleanly without infinite recursion.
	nA := &yaml.Node{Kind: yaml.MappingNode}
	nB := &yaml.Node{Kind: yaml.MappingNode}
	nA.Content = []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!merge", Value: "<<"}, nB}
	nB.Content = []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!merge", Value: "<<"}, nA}
	if got := infra.ComposeField(nA, "stop_grace_period"); got != nil {
		t.Fatalf("expected nil on cyclic merge nodes, got %+v", got)
	}
}

func TestPipelineMultiSourceMetricDriftPrecision(t *testing.T) {
	// 1. False positives that MUST be eliminated:
	//    (a) non-numeric document/metadata selection;
	//    (b) explicit cross-check / divergence / spread / math.Abs reconciliation.
	goClean := []byte(`package pipe

import (
	"math"
	"strings"
)

type docRecord struct {
	URL        string
	ReportKind string
}

func selectDocuments(items []docRecord) (docRecord, docRecord) {
	var primary, secondary docRecord
	for _, it := range items {
		if primary.URL == "" {
			primary = it
			if !strings.HasPrefix(primary.ReportKind, "Q") {
				break
			}
		} else if it.ReportKind == "ANNUAL" || it.ReportKind == "SEMI" {
			secondary = it
			break
		}
	}
	return primary, secondary
}

func crossCheckedPrices(primaryPrice, secondaryPrice float64) float64 {
	if primaryPrice == 0 {
		return secondaryPrice
	}
	if math.Abs(primaryPrice-secondaryPrice) > 0.01 {
		return 0
	}
	return primaryPrice
}

func delegatedCrossCheck(primary, secondary []float64) []float64 {
	if len(primary) == 0 || len(secondary) == 0 {
		return nil
	}
	return crossCheckDualSeries(primary, secondary)
}

func crossCheckDualSeries(a, b []float64) []float64 { return a }
`)
	if got := AnalyzeFile("pipe_clean.go", goClean); hasSignal(got, SigPipeMultiSourceMetricDrift) {
		t.Fatalf("expected 0 multi-source metric drift FPs on metadata selection & reconciled prices, got %+v", got)
	}

	// 2. True positives across all 4 languages MUST still be detected.
	goBad := []byte(`package pipe
func mergePrice(primaryPrice, secondaryPrice float64) float64 {
	p := primaryPrice
	if p == 0 {
		p = secondaryPrice
	}
	return p
}
`)
	pyBad := []byte(`def resolve_latency(primary_latency, fallback_latency):
    return primary_latency or fallback_latency
`)
	tsBad := []byte(`export function mergeScore(primaryScore: number | null, secondaryScore: number): number {
  return primaryScore ?? secondaryScore;
}
`)
	javaBad := []byte(`class Metrics {
	public double pickRate(Double primaryRate, double fallbackRate) {
		return primaryRate == null ? fallbackRate : primaryRate;
	}
}
`)
	for name, tc := range map[string]struct {
		file string
		src  []byte
	}{
		"go":         {"drift_bad.go", goBad},
		"python":     {"drift_bad.py", pyBad},
		"typescript": {"drift_bad.ts", tsBad},
		"java":       {"DriftBad.java", javaBad},
	} {
		got := AnalyzeFile(tc.file, tc.src)
		if !hasSignal(got, SigPipeMultiSourceMetricDrift) {
			t.Fatalf("expected %s multi-source numeric drift TP to fire, got %+v", name, got)
		}
	}
}

func TestGoPerfPoolPrecisionFixes(t *testing.T) {
	// 1. bytes.Buffer.Bytes() escaping to struct field, map, slice, outer var, return, or local alias must NOT suggest Reset reuse.
	bufEscapeClean := []byte(`package perf

import "bytes"

type asset struct {
	gz []byte
}

func retainInStructAndContainers(inputs [][]byte) (map[string]asset, [][]byte, []byte) {
	outMap := make(map[string]asset, len(inputs))
	outSlices := make([][]byte, 0, len(inputs))
	var last []byte
	for _, raw := range inputs {
		var b1 bytes.Buffer
		b1.Write(raw)
		outMap[string(raw)] = asset{gz: b1.Bytes()}

		b2 := new(bytes.Buffer)
		b2.Write(raw)
		outSlices = append(outSlices, b2.Bytes())

		b3 := &bytes.Buffer{}
		b3.Write(raw)
		aliased := b3.Bytes()
		last = aliased
	}
	return outMap, outSlices, last
}
`)
	if got := AnalyzeFile("buf_escape_clean.go", bufEscapeClean); hasSignal(got, SigAlgoRepeatedAllocInHotLoop) {
		t.Fatalf("expected 0 buffer-reuse warnings when buf.Bytes() escapes without copy, got %+v", got)
	}

	// Non-escaping or safely copied bytes.Buffer inside loop MUST still be detected.
	bufNonEscapeBad := []byte(`package perf

import (
	"bytes"
	"io"
)

func nonEscapingBuffers(w io.Writer, inputs [][]byte) ([][]byte, []string) {
	cloned := make([][]byte, 0, len(inputs))
	strs := make([]string, 0, len(inputs))
	for _, raw := range inputs {
		var b1 bytes.Buffer
		b1.Write(raw)
		_, _ = w.Write(b1.Bytes())

		var b2 bytes.Buffer
		b2.Write(raw)
		cloned = append(cloned, bytes.Clone(b2.Bytes()))

		var b3 bytes.Buffer
		b3.Write(raw)
		cloned = append(cloned, append([]byte(nil), b3.Bytes()...))

		var b4 bytes.Buffer
		b4.Write(raw)
		strs = append(strs, string(b4.Bytes()))
	}
	return cloned, strs
}
`)
	if got := AnalyzeFile("buf_nonescape_bad.go", bufNonEscapeBad); countSignal(got, SigAlgoRepeatedAllocInHotLoop) != 4 {
		t.Fatalf("expected 4 hot-loop buffer warnings on non-escaping/copied buffers, got %d: %+v", countSignal(got, SigAlgoRepeatedAllocInHotLoop), got)
	}

	// 2. Multi-loop map: populated in an earlier scan loop, then patched in a small follow-up loop -> 0 misleading prealloc warnings.
	multiLoopMapClean := []byte(`package perf

type rowIter interface {
	Next() bool
	Key() string
}

func scanThenPatch(rows rowIter, extras []string) map[string]int {
	entries := make(map[string]int)
	for rows.Next() {
		k := rows.Key()
		if k != "" {
			entries[k] = 1
		}
	}
	for _, extra := range extras {
		entries[extra] = 2
	}
	return entries
}
`)
	if got := AnalyzeFile("multiloop_map_clean.go", multiLoopMapClean); hasSignal(got, SigAlgoRepeatedAllocInHotLoop) {
		t.Fatalf("expected 0 prealloc warnings on map already populated by prior loop, got %+v", got)
	}

	// 3. One-shot local http.Transport with CloseIdleConnections and no escape -> 0 pool-sizing advisories,
	//    while escaped transports and pool/timeout inversions MUST still be detected!
	oneShotClean := []byte(`package probe

import (
	"context"
	"net"
	"net/http"
	"time"
)

func probeOnce(ctx context.Context, addr string, timeout time.Duration) error {
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(dctx, "tcp", addr)
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1/healthz", nil)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func probeInline(ctx context.Context, timeout time.Duration) error {
	client := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	defer client.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1/healthz", nil)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}
`)
	if got := AnalyzeFile("probe_clean.go", oneShotClean); hasSignal(got, SigNetConnPoolOrKeepAliveMissing) {
		t.Fatalf("expected 0 conn-pool advisories on one-shot local transport with CloseIdleConnections, got %+v", got)
	}

	transportStillBad := []byte(`package probe

import (
	"net/http"
	"time"
)

type holder struct {
	c *http.Client
}

var pkgClient *http.Client

func returnedClientWithClose() *http.Client {
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	return &http.Client{Timeout: 5 * time.Second, Transport: tr}
}

func (h *holder) storedOnReceiver() {
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	c := &http.Client{Timeout: 5 * time.Second, Transport: tr}
	h.c = c
}

func storedOnPackageVar() {
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	c := &http.Client{Timeout: 5 * time.Second, Transport: tr}
	pkgClient = c
}

func oneShotWithInversion() {
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:          5,
			MaxIdleConnsPerHost:   20,
			ResponseHeaderTimeout: 5 * time.Second,
		},
	}
	defer client.CloseIdleConnections()
	_ = client
}
`)
	badSigs := AnalyzeFile("probe_bad.go", transportStillBad)
	checkSignalSymbols(t, badSigs, SigNetConnPoolOrKeepAliveMissing,
		"returnedClientWithClose", "holder.storedOnReceiver", "storedOnPackageVar", "oneShotWithInversion")
}
