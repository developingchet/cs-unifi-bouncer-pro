package lapimetrics

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/capabilities"
	"github.com/rs/zerolog"
)

// newTestReporter constructs a Reporter for testing, pointing at the given httptest server.
func newTestReporter(t *testing.T, srv *httptest.Server, interval time.Duration) *Reporter {
	t.Helper()
	return NewReporter(srv.URL, "test-key", "1.2.3", interval, srv.Client(), zerolog.Nop())
}

// payloadCapture holds a decoded remediation_components entry.
type payloadCapture struct {
	Type                string                 `json:"type"`
	Version             string                 `json:"version"`
	Os                  map[string]interface{} `json:"os"`
	Features            []interface{}          `json:"features"`
	UtcStartupTimestamp float64                `json:"utc_startup_timestamp"`
	Metrics             []metricsBucketCapture `json:"metrics"`
}

type metricsBucketCapture struct {
	Meta  map[string]interface{} `json:"meta"`
	Items []metricSnapshot       `json:"items"`
}

type metricSnapshot struct {
	Name   string                 `json:"name"`
	Value  int64                  `json:"value"`
	Unit   string                 `json:"unit"`
	Labels map[string]interface{} `json:"labels,omitempty"`
}

// captureHandler records all POST requests to track payloads.
type captureHandler struct {
	mu       sync.Mutex
	requests []payloadCapture
}

func (ch *captureHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	// Decode the payload to extract remediation_components
	var envelope struct {
		RemediationComponents []payloadCapture `json:"remediation_components"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		http.Error(w, "unmarshal error", http.StatusBadRequest)
		return
	}

	ch.mu.Lock()
	ch.requests = append(ch.requests, envelope.RemediationComponents...)
	ch.mu.Unlock()

	w.WriteHeader(http.StatusOK)
	w.Write([]byte("{}"))
}

func (ch *captureHandler) lastPayload() *payloadCapture {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if len(ch.requests) == 0 {
		return nil
	}
	return &ch.requests[len(ch.requests)-1]
}

func (ch *captureHandler) allPayloads() []payloadCapture {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	result := make([]payloadCapture, len(ch.requests))
	copy(result, ch.requests)
	return result
}

// TestNewReporter_IntervalClamping verifies interval clamping behavior.
func TestNewReporter_IntervalClamping(t *testing.T) {
	tests := []struct {
		name     string
		input    time.Duration
		expected time.Duration
	}{
		{
			name:     "5m clamped to 10m",
			input:    5 * time.Minute,
			expected: 10 * time.Minute,
		},
		{
			name:     "10m unchanged",
			input:    10 * time.Minute,
			expected: 10 * time.Minute,
		},
		{
			name:     "30m unchanged",
			input:    30 * time.Minute,
			expected: 30 * time.Minute,
		},
		{
			name:     "0 unchanged (disabled)",
			input:    0,
			expected: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewReporter("http://localhost", "key", "1.0.0", tt.input, http.DefaultClient, zerolog.Nop())
			if r.interval != tt.expected {
				t.Errorf("got interval %v, want %v", r.interval, tt.expected)
			}
		})
	}
}

// TestRecordBan_IncrementsCounters verifies that RecordBan increments both origin/type and processed counters.
func TestRecordBan_IncrementsCounters(t *testing.T) {
	ch := &captureHandler{}
	srv := httptest.NewServer(ch)
	defer srv.Close()

	r := newTestReporter(t, srv, 10*time.Minute)

	// Record bans
	r.RecordBan("CAPI", "ban")
	r.RecordBan("CAPI", "ban")
	r.RecordBan("CAPI", "ban")
	r.RecordBan("cscli", "ban")

	// Push to fake server
	if err := r.push(context.Background()); err != nil {
		t.Fatalf("push failed: %v", err)
	}

	payload := ch.lastPayload()
	if payload == nil {
		t.Fatal("no payload received")
	}

	// Find the metrics
	capiCount := int64(0)
	cscliCount := int64(0)
	processedCount := int64(0)

	for _, m := range payload.Metrics[0].Items {
		switch m.Name {
		case "blocked":
			if m.Labels["origin"] == "CAPI" && m.Labels["remediation_type"] == "ban" {
				capiCount = m.Value
			}
			if m.Labels["origin"] == "cscli" && m.Labels["remediation_type"] == "ban" {
				cscliCount = m.Value
			}
		case "processed":
			processedCount = m.Value
		}
	}

	if capiCount != 3 {
		t.Errorf("CAPI ban count: got %d, want 3", capiCount)
	}
	if cscliCount != 1 {
		t.Errorf("cscli ban count: got %d, want 1", cscliCount)
	}
	if processedCount != 4 {
		t.Errorf("processed count: got %d, want 4", processedCount)
	}
}

// TestRecordDeletion_OnlyIncreasesProcessed verifies deletion only touches processed counter.
func TestRecordDeletion_OnlyIncreasesProcessed(t *testing.T) {
	ch := &captureHandler{}
	srv := httptest.NewServer(ch)
	defer srv.Close()

	r := newTestReporter(t, srv, 10*time.Minute)

	r.RecordDeletion()
	r.RecordDeletion()

	if err := r.push(context.Background()); err != nil {
		t.Fatalf("push failed: %v", err)
	}

	payload := ch.lastPayload()
	if payload == nil {
		t.Fatal("no payload received")
	}

	// Check no "blocked" entries exist
	processedCount := int64(0)
	for _, m := range payload.Metrics[0].Items {
		if m.Name == "blocked" {
			t.Fatalf("unexpected blocked metric found: %v", m)
		}
		if m.Name == "processed" {
			processedCount = m.Value
		}
	}

	if processedCount != 2 {
		t.Errorf("processed count: got %d, want 2", processedCount)
	}
}

// TestPush_CountersResetAfterPush verifies counters reset after each push.
func TestPush_CountersResetAfterPush(t *testing.T) {
	ch := &captureHandler{}
	srv := httptest.NewServer(ch)
	defer srv.Close()

	r := newTestReporter(t, srv, 10*time.Minute)

	// First push
	r.RecordBan("CAPI", "ban")
	r.RecordBan("CAPI", "ban")
	if err := r.push(context.Background()); err != nil {
		t.Fatalf("first push failed: %v", err)
	}

	payload1 := ch.lastPayload()
	var firstProcessed int64
	for _, m := range payload1.Metrics[0].Items {
		if m.Name == "processed" {
			firstProcessed = m.Value
			break
		}
	}
	if firstProcessed != 2 {
		t.Errorf("first push processed: got %d, want 2", firstProcessed)
	}

	// Second push with one more ban
	r.RecordBan("CAPI", "ban")
	if err := r.push(context.Background()); err != nil {
		t.Fatalf("second push failed: %v", err)
	}

	payload2 := ch.lastPayload()
	var secondProcessed int64
	for _, m := range payload2.Metrics[0].Items {
		if m.Name == "processed" {
			secondProcessed = m.Value
			break
		}
	}
	if secondProcessed != 1 {
		t.Errorf("second push processed: got %d, want 1 (not cumulative)", secondProcessed)
	}
}

// TestPush_PayloadStructure verifies the exact JSON structure sent to the server.
func TestPush_PayloadStructure(t *testing.T) {
	ch := &captureHandler{}
	srv := httptest.NewServer(ch)
	defer srv.Close()

	r := newTestReporter(t, srv, 10*time.Minute)
	r.RecordBan("CAPI", "ban")
	r.RecordDeletion()

	if err := r.push(context.Background()); err != nil {
		t.Fatalf("push failed: %v", err)
	}

	payload := ch.lastPayload()
	if payload == nil {
		t.Fatal("no payload received")
	}

	// Check type
	if payload.Type != capabilities.BouncerType {
		t.Errorf("type: got %q, want %q", payload.Type, capabilities.BouncerType)
	}

	// Check version
	if payload.Version != "1.2.3" {
		t.Errorf("version: got %q, want %q", payload.Version, "1.2.3")
	}

	// Check os.name is non-empty
	osName, ok := payload.Os["name"]
	if !ok || osName == "" {
		t.Errorf("os.name missing or empty")
	}

	// Check features is empty array, not null
	if payload.Features == nil {
		t.Errorf("features is nil, want empty array")
	}
	if len(payload.Features) != 0 {
		t.Errorf("features length: got %d, want 0", len(payload.Features))
	}

	// Check utc_startup_timestamp is at component level (not inside meta)
	startupTS := payload.UtcStartupTimestamp
	if startupTS <= 0 {
		t.Errorf("utc_startup_timestamp: got %v, want > 0", startupTS)
	}

	// Check metrics[0].meta fields
	if len(payload.Metrics) == 0 {
		t.Fatal("metrics is empty")
	}
	bucketMeta := payload.Metrics[0].Meta

	// Extract and verify window_size_seconds > 0
	windowSizeRaw := bucketMeta["window_size_seconds"]
	var windowSize int64
	switch v := windowSizeRaw.(type) {
	case float64:
		windowSize = int64(v)
	case json.Number:
		i, _ := v.Int64()
		windowSize = i
	default:
		t.Fatalf("window_size_seconds has unexpected type %T", windowSizeRaw)
	}
	if windowSize <= 0 {
		t.Errorf("window_size_seconds: got %d, want > 0", windowSize)
	}

	nowTS, ok := bucketMeta["utc_now_timestamp"].(float64)
	if !ok {
		t.Errorf("utc_now_timestamp missing or wrong type")
	}
	if nowTS < startupTS {
		t.Errorf("utc_now_timestamp (%v) < utc_startup_timestamp (%v)", nowTS, startupTS)
	}

	// Check processed entry always present in items
	var foundProcessed bool
	for _, m := range payload.Metrics[0].Items {
		if m.Name == "processed" {
			foundProcessed = true
			if m.Value != 2 {
				t.Errorf("processed: got %d, want 2", m.Value)
			}
			break
		}
	}
	if !foundProcessed {
		t.Errorf("processed metric not found")
	}
}

// The reported window is the time the counts cover: since startup or the last
// delivery, including the time before a push that failed.
func TestPush_WindowCoversCountedTime(t *testing.T) {
	capture := &captureHandler{}
	fail := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		capture.ServeHTTP(w, r)
	}))
	defer srv.Close()
	r := newTestReporter(t, srv, 30*time.Minute)
	r.windowStart = time.Now().Add(-45 * time.Minute)
	if err := r.push(context.Background()); err == nil {
		t.Fatal("push succeeded against a failing LAPI")
	}
	fail = false
	for range 2 {
		if err := r.push(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	var windows []float64
	for _, req := range capture.requests {
		windows = append(windows, req.Metrics[0].Meta["window_size_seconds"].(float64))
	}
	if len(windows) != 2 || windows[0] < 2700 || windows[0] > 2760 || windows[1] < 1 || windows[1] > 60 {
		t.Fatalf("windows = %v seconds, want about 2700, then a few", windows)
	}
}

// TestPush_UserAgentHeader verifies the User-Agent header.
func TestPush_UserAgentHeader(t *testing.T) {
	var capturedUserAgent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedUserAgent = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("{}"))
	}))
	defer srv.Close()

	r := newTestReporter(t, srv, 10*time.Minute)
	if err := r.push(context.Background()); err != nil {
		t.Fatalf("push failed: %v", err)
	}

	expected := "crowdsec-unifi-bouncer/v1.2.3"
	if capturedUserAgent != expected {
		t.Errorf("User-Agent: got %q, want %q", capturedUserAgent, expected)
	}
}

// TestPush_APIKeyHeader verifies the X-Api-Key header.
func TestPush_APIKeyHeader(t *testing.T) {
	var capturedKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedKey = r.Header.Get("X-Api-Key")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("{}"))
	}))
	defer srv.Close()

	r := newTestReporter(t, srv, 10*time.Minute)
	if err := r.push(context.Background()); err != nil {
		t.Fatalf("push failed: %v", err)
	}

	if capturedKey != "test-key" {
		t.Errorf("X-Api-Key: got %q, want %q", capturedKey, "test-key")
	}
}

// TestPush_Non2xxRetriesCounters verifies rejected metrics remain queued.
func TestPush_Non2xxRetriesCounters(t *testing.T) {
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 1 {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	r := newTestReporter(t, srv, 10*time.Minute)
	r.RecordBan("CAPI", "ban")

	if err := r.push(context.Background()); err == nil {
		t.Fatal("push with 500 must return an error")
	}
	if r.blocked[originKey{"CAPI", "ban"}] != 1 || r.processed != 1 {
		t.Fatalf("rejected metrics were lost: blocked=%v processed=%d", r.blocked, r.processed)
	}
	if err := r.push(context.Background()); err != nil {
		t.Fatalf("retry push failed: %v", err)
	}
	if r.blocked[originKey{"CAPI", "ban"}] != 0 || r.processed != 0 {
		t.Fatalf("delivered metrics were not cleared: blocked=%v processed=%d", r.blocked, r.processed)
	}
	if requests != 2 {
		t.Fatalf("requests = %d, want 2", requests)
	}
}

// TestRun_DisabledWhenIntervalZero verifies Run returns immediately when interval is 0.
func TestRun_DisabledWhenIntervalZero(t *testing.T) {
	ch := &captureHandler{}
	srv := httptest.NewServer(ch)
	defer srv.Close()

	r := newTestReporter(t, srv, 0)
	r.RecordBan("CAPI", "ban")

	// Use a channel to detect if Run hangs
	done := make(chan bool, 1)
	go func() {
		r.Run(context.Background())
		done <- true
	}()

	// Should complete within 100ms (not hang)
	select {
	case <-done:
		// OK
	case <-time.After(100 * time.Millisecond):
		t.Fatal("Run(ctx) did not return immediately when interval=0")
	}

	// No requests should have been sent
	if len(ch.allPayloads()) > 0 {
		t.Errorf("Run with interval=0 sent requests, want none")
	}
}

// TestRun_PushesOnTick verifies Run pushes metrics periodically.
func TestRun_PushesOnTick(t *testing.T) {
	ch := &captureHandler{}
	srv := httptest.NewServer(ch)
	defer srv.Close()

	r := newTestReporter(t, srv, 30*time.Minute)
	// Override interval for test to make it very short and avoid the clamp
	r.interval = 50 * time.Millisecond

	r.RecordBan("CAPI", "ban")

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	// Start Run in a goroutine
	done := make(chan error, 1)
	go func() {
		r.Run(ctx)
		done <- nil
	}()

	// Wait for Run to finish or timeout
	select {
	case <-done:
	case <-time.After(600 * time.Millisecond):
		t.Fatal("Run did not return within timeout")
	}

	// Should have received at least one push (plus the final push on context done)
	payloads := ch.allPayloads()
	if len(payloads) < 1 {
		t.Fatalf("expected at least 1 push, got %d", len(payloads))
	}

	// Verify metrics in the first payload
	foundBan := false
	for _, m := range payloads[0].Metrics[0].Items {
		if m.Name == "blocked" && m.Labels["origin"] == "CAPI" && m.Labels["remediation_type"] == "ban" {
			foundBan = true
			if m.Value != 1 {
				t.Errorf("first push CAPI ban count: got %d, want 1", m.Value)
			}
			break
		}
	}
	if !foundBan {
		t.Errorf("CAPI ban metric not found in first push")
	}
}

// TestConcurrentRecordBan verifies concurrent recording doesn't race and counts correctly.
func TestConcurrentRecordBan(t *testing.T) {
	ch := &captureHandler{}
	srv := httptest.NewServer(ch)
	defer srv.Close()

	r := newTestReporter(t, srv, 10*time.Minute)

	// Spin up 50 goroutines, each calling RecordBan 100 times
	const numGoroutines = 50
	const numCalls = 100
	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < numCalls; j++ {
				r.RecordBan("CAPI", "ban")
			}
		}()
	}

	wg.Wait()

	// Push and verify counts
	if err := r.push(context.Background()); err != nil {
		t.Fatalf("push failed: %v", err)
	}

	payload := ch.lastPayload()
	if payload == nil {
		t.Fatal("no payload received")
	}

	expectedTotal := int64(numGoroutines * numCalls)
	var bannedCount, processedCount int64

	for _, m := range payload.Metrics[0].Items {
		if m.Name == "blocked" && m.Labels["origin"] == "CAPI" && m.Labels["remediation_type"] == "ban" {
			bannedCount = m.Value
		}
		if m.Name == "processed" {
			processedCount = m.Value
		}
	}

	if bannedCount != expectedTotal {
		t.Errorf("blocked[CAPI][ban]: got %d, want %d", bannedCount, expectedTotal)
	}
	if processedCount != expectedTotal {
		t.Errorf("processed: got %d, want %d", processedCount, expectedTotal)
	}
}
