package falcon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	httpruntime "github.com/go-openapi/runtime"
	httptransport "github.com/go-openapi/runtime/client"
	"golang.org/x/oauth2"

	"github.com/crowdstrike/gofalcon/falcon/models"
)

// fakeTransport returns responses from a pre-configured sequence, repeating the
// last entry once exhausted. It also records the body read on each call.
type fakeTransport struct {
	responses []*http.Response
	errors    []error
	calls     int
	bodies    []string
}

func (f *fakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil && req.Body != http.NoBody {
		b, _ := io.ReadAll(req.Body)
		f.bodies = append(f.bodies, string(b))
	} else {
		f.bodies = append(f.bodies, "")
	}
	i := f.calls
	if i >= len(f.responses) {
		i = len(f.responses) - 1
	}
	f.calls++
	return f.responses[i], f.errors[i]
}

func fakeResp(code int) *http.Response {
	return &http.Response{
		StatusCode: code,
		Body:       io.NopCloser(strings.NewReader("")),
		Header:     make(http.Header),
	}
}

func fastRetry(maxTries uint) *RetryConfig {
	return &RetryConfig{
		MaxTries:        maxTries,
		InitialInterval: time.Millisecond,
		MaxInterval:     5 * time.Millisecond,
	}
}

func TestRetryTransport(t *testing.T) {
	tests := map[string]struct {
		responses  []*http.Response
		errors     []error
		wantStatus int
		wantErr    bool
		wantCalls  int
	}{
		"no retry on 2xx": {
			responses:  []*http.Response{fakeResp(200)},
			errors:     []error{nil},
			wantStatus: 200,
			wantCalls:  1,
		},
		"no retry on 4xx": {
			responses:  []*http.Response{fakeResp(400)},
			errors:     []error{nil},
			wantStatus: 400,
			wantCalls:  1,
		},
		"retries on 429": {
			responses:  []*http.Response{fakeResp(429), fakeResp(200)},
			errors:     []error{nil, nil},
			wantStatus: 200,
			wantCalls:  2,
		},
		"retries on 5xx": {
			responses:  []*http.Response{fakeResp(503), fakeResp(503), fakeResp(200)},
			errors:     []error{nil, nil, nil},
			wantStatus: 200,
			wantCalls:  3,
		},
		"returns the last 5xx after MaxTries": {
			responses:  []*http.Response{fakeResp(503)},
			errors:     []error{nil},
			wantStatus: 503,
			wantCalls:  3,
		},
		"returns the last 429 after MaxTries": {
			responses:  []*http.Response{fakeResp(429)},
			errors:     []error{nil},
			wantStatus: 429,
			wantCalls:  3,
		},
		"returns the last network error after MaxTries": {
			responses: []*http.Response{nil},
			errors:    []error{errors.New("connection refused")},
			wantErr:   true,
			wantCalls: 3,
		},
		"retries on network error": {
			responses:  []*http.Response{nil, fakeResp(200)},
			errors:     []error{errors.New("connection refused"), nil},
			wantStatus: 200,
			wantCalls:  2,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			fake := &fakeTransport{responses: tc.responses, errors: tc.errors}
			rt := &retryTransport{T: fake, config: fastRetry(3)}

			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com", nil)
			resp, err := rt.RoundTrip(req)

			if tc.wantErr && err == nil {
				t.Fatal("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tc.wantErr && resp.StatusCode != tc.wantStatus {
				t.Fatalf("expected status %d, got %d", tc.wantStatus, resp.StatusCode)
			}
			if fake.calls != tc.wantCalls {
				t.Fatalf("expected %d calls, got %d", tc.wantCalls, fake.calls)
			}
		})
	}
}

func TestRetryTransport_ContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	fake := &fakeTransport{
		responses: []*http.Response{nil, nil, nil},
		errors:    []error{errors.New("err"), errors.New("err"), errors.New("err")},
	}
	rt := &retryTransport{
		T:      &cancelAfterNTransport{wrapped: fake, n: 2, cancel: cancel},
		config: fastRetry(10),
	}

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.com", nil)
	_, err := rt.RoundTrip(req)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got: %v", err)
	}
}

// TestRetryTransport_UnlimitedRetriesUntilContextCancellation verifies that
// MaxTries:0 keeps retrying until context cancellation and is not subject to
// any internal elapsed-time limit imposed by the backoff library.
func TestRetryTransport_UnlimitedRetriesUntilContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	fake := &fakeTransport{
		responses: []*http.Response{nil, nil, nil, nil, nil},
		errors:    []error{errors.New("err"), errors.New("err"), errors.New("err"), errors.New("err"), errors.New("err")},
	}
	rt := &retryTransport{
		T:      &cancelAfterNTransport{wrapped: fake, n: 4, cancel: cancel},
		config: &RetryConfig{MaxTries: 0, InitialInterval: time.Millisecond, MaxInterval: 5 * time.Millisecond},
	}

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.com", nil)
	_, err := rt.RoundTrip(req)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got: %v", err)
	}
	if fake.calls < 4 {
		t.Fatalf("expected at least 4 calls before cancellation, got %d", fake.calls)
	}
}

// TestRetryTransport_NoElapsedTimeLimit verifies that the retries are not cut
// short by the 15-minute default MaxElapsedTime of the backoff library: with a
// first wait longer than that, the retry still waits, until the context is
// cancelled.
func TestRetryTransport_NoElapsedTimeLimit(t *testing.T) {
	for _, maxTries := range []uint{0, 5} {
		t.Run(fmt.Sprintf("MaxTries %d", maxTries), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			time.AfterFunc(100*time.Millisecond, cancel)

			fake := &fakeTransport{responses: []*http.Response{fakeResp(503)}, errors: []error{nil}}
			rt := &retryTransport{
				T:      fake,
				config: &RetryConfig{MaxTries: maxTries, InitialInterval: 40 * time.Minute, MaxInterval: time.Hour},
			}

			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.com", nil)
			if _, err := rt.RoundTrip(req); !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled, got %v after %d call(s)", err, fake.calls)
			}
		})
	}
}

// cancelAfterNTransport cancels the context after n calls.
type cancelAfterNTransport struct {
	wrapped http.RoundTripper
	n       int
	calls   int
	cancel  context.CancelFunc
}

func (c *cancelAfterNTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c.calls++
	if c.calls >= c.n {
		c.cancel()
	}
	return c.wrapped.RoundTrip(req)
}

func TestRetryTransport_BodyReplayedOnRetry(t *testing.T) {
	body := "hello falcon"
	fake := &fakeTransport{
		responses: []*http.Response{fakeResp(503), fakeResp(200)},
		errors:    []error{nil, nil},
	}
	rt := &retryTransport{T: fake, config: fastRetry(3)}

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://example.com", bytes.NewBufferString(body))
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fake.calls != 2 {
		t.Fatalf("expected 2 calls, got %d", fake.calls)
	}
	for i, b := range fake.bodies {
		if b != body {
			t.Errorf("call %d: expected body %q, got %q", i, body, b)
		}
	}
}

func fakeRespWithRetryAfter(code int, retryAfter string) *http.Response {
	r := fakeResp(code)
	r.Header.Set("X-RateLimit-RetryAfter", retryAfter)
	return r
}

func TestRetryTransport_UsesRetryAfterHeader(t *testing.T) {
	retryAt := fmt.Sprintf("%d", time.Now().Add(1*time.Second).Unix())
	fake := &fakeTransport{
		responses: []*http.Response{fakeRespWithRetryAfter(429, retryAt), fakeResp(200)},
		errors:    []error{nil, nil},
	}
	rt := &retryTransport{T: fake, config: fastRetry(3)}

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com", nil)
	resp, err := rt.RoundTrip(req)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}
	if fake.calls != 2 {
		t.Fatalf("expected 2 calls, got %d", fake.calls)
	}
}

func TestParseRetryAfter(t *testing.T) {
	tests := map[string]struct {
		header   string
		wantMin  time.Duration
		wantMax  time.Duration
		wantZero bool
	}{
		"future epoch": {
			header:  fmt.Sprintf("%d", time.Now().Add(30*time.Second).Unix()),
			wantMin: 25 * time.Second,
			wantMax: 35 * time.Second,
		},
		"near-future epoch clamps to 1s": {
			header:  fmt.Sprintf("%d", time.Now().Unix()+1),
			wantMin: 1 * time.Millisecond,
			wantMax: 2 * time.Second,
		},
		"past epoch": {
			header:   fmt.Sprintf("%d", time.Now().Add(-10*time.Second).Unix()),
			wantZero: true,
		},
		"empty string": {
			header:   "",
			wantZero: true,
		},
		"non-numeric": {
			header:   "not-a-number",
			wantZero: true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := parseRetryAfter(tc.header)
			if tc.wantZero {
				if got != 0 {
					t.Fatalf("expected 0, got %v", got)
				}
				return
			}
			if got < tc.wantMin || got > tc.wantMax {
				t.Fatalf("expected duration in [%v, %v], got %v", tc.wantMin, tc.wantMax, got)
			}
		})
	}
}

func TestRetryTransport_RetryAfterMissingHeaderFallsBack(t *testing.T) {
	fake := &fakeTransport{
		responses: []*http.Response{fakeResp(429), fakeResp(200)},
		errors:    []error{nil, nil},
	}
	rt := &retryTransport{T: fake, config: fastRetry(3)}

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com", nil)
	resp, err := rt.RoundTrip(req)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}
	if fake.calls != 2 {
		t.Fatalf("expected 2 calls, got %d", fake.calls)
	}
}

func TestRetryTransport_RetryAfterInvalidHeaderFallsBack(t *testing.T) {
	fake := &fakeTransport{
		responses: []*http.Response{fakeRespWithRetryAfter(429, "not-a-number"), fakeResp(200)},
		errors:    []error{nil, nil},
	}
	rt := &retryTransport{T: fake, config: fastRetry(3)}

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com", nil)
	resp, err := rt.RoundTrip(req)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}
	if fake.calls != 2 {
		t.Fatalf("expected 2 calls, got %d", fake.calls)
	}
}

func TestRetryTransport_5xxDoesNotUseRetryAfter(t *testing.T) {
	retryAt := fmt.Sprintf("%d", time.Now().Add(30*time.Second).Unix())
	resp503 := fakeResp(503)
	resp503.Header.Set("X-RateLimit-RetryAfter", retryAt)

	fake := &fakeTransport{
		responses: []*http.Response{resp503, fakeResp(200)},
		errors:    []error{nil, nil},
	}
	rt := &retryTransport{T: fake, config: fastRetry(3)}

	start := time.Now()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com", nil)
	resp, err := rt.RoundTrip(req)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("5xx should use exponential backoff, not retry-after; elapsed %v", elapsed)
	}
}

func TestRetryTransport_SharedCooldownGatesSubsequentRequests(t *testing.T) {
	fake := &fakeTransport{
		responses: []*http.Response{fakeResp(200), fakeResp(200)},
		errors:    []error{nil, nil},
	}
	rt := &retryTransport{T: fake, config: fastRetry(3)}

	rt.setCooldown(500 * time.Millisecond)

	rt.mu.Lock()
	cooldownSet := !rt.cooldownUntil.IsZero()
	rt.mu.Unlock()

	if !cooldownSet {
		t.Fatal("expected cooldownUntil to be set after setCooldown")
	}

	start := time.Now()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com/gated", nil)
	resp, err := rt.RoundTrip(req)
	waited := time.Since(start)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if waited < 400*time.Millisecond {
		t.Fatalf("expected request to be gated by cooldown, but only waited %v", waited)
	}
}

func TestRetryTransport_SharedCooldownConcurrentRequests(t *testing.T) {
	transport := &funcTransport{fn: func(req *http.Request) (*http.Response, error) {
		return fakeResp(200), nil
	}}
	rt := &retryTransport{T: transport, config: fastRetry(5)}

	rt.setCooldown(500 * time.Millisecond)

	var wg sync.WaitGroup
	var gatedCount atomic.Int32

	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com/gated", nil)
			resp, err := rt.RoundTrip(req)
			elapsed := time.Since(start)
			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}
			if resp.StatusCode != 200 {
				t.Errorf("expected 200, got %d", resp.StatusCode)
				return
			}
			if elapsed >= 400*time.Millisecond {
				gatedCount.Add(1)
			}
		}()
	}

	wg.Wait()

	if gatedCount.Load() == 0 {
		t.Fatal("expected at least one concurrent request to be gated by cooldown")
	}
}

func TestRetryTransport_CooldownRespectsContextCancellation(t *testing.T) {
	rt := &retryTransport{
		T:      &fakeTransport{responses: []*http.Response{fakeResp(200)}, errors: []error{nil}},
		config: fastRetry(3),
	}

	rt.mu.Lock()
	rt.cooldownUntil = time.Now().Add(10 * time.Second)
	rt.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.com", nil)
	_, err := rt.RoundTrip(req)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got: %v", err)
	}
}

// funcTransport is a test helper that calls a function for each RoundTrip.
type funcTransport struct {
	fn func(*http.Request) (*http.Response, error)
}

func (f *funcTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f.fn(req)
}

func fakeRespWithRemaining(code int, remaining string) *http.Response {
	r := fakeResp(code)
	r.Header.Set("X-Ratelimit-Remaining", remaining)
	return r
}

func TestRoundTripper_ProactiveThrottle_NoDelay(t *testing.T) {
	t.Parallel()
	fake := &fakeTransport{
		responses: []*http.Response{fakeRespWithRemaining(200, "50"), fakeRespWithRemaining(200, "49")},
		errors:    []error{nil, nil},
	}
	rt := &roundTripper{T: fake, UserAgent: "test"}
	rt.remaining.Store(-1)

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com", nil)
	start := time.Now()
	_, _ = rt.RoundTrip(req)
	if time.Since(start) > 50*time.Millisecond {
		t.Fatal("unexpected delay on first request with unknown remaining")
	}

	req2, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com", nil)
	start = time.Now()
	_, _ = rt.RoundTrip(req2)
	if time.Since(start) > 50*time.Millisecond {
		t.Fatal("unexpected delay when remaining=50")
	}
}

func TestRoundTripper_ProactiveThrottle_ModerateDelay(t *testing.T) {
	t.Parallel()
	fake := &fakeTransport{
		responses: []*http.Response{fakeRespWithRemaining(200, "7")},
		errors:    []error{nil},
	}
	rt := &roundTripper{T: fake, UserAgent: "test"}
	rt.remaining.Store(8)

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com", nil)
	start := time.Now()
	_, _ = rt.RoundTrip(req)
	elapsed := time.Since(start)
	if elapsed < 150*time.Millisecond || elapsed > 400*time.Millisecond {
		t.Fatalf("expected ~200ms delay, got %v", elapsed)
	}
}

func TestRoundTripper_ProactiveThrottle_StrongDelay(t *testing.T) {
	t.Parallel()
	fake := &fakeTransport{
		responses: []*http.Response{fakeRespWithRemaining(200, "2")},
		errors:    []error{nil},
	}
	rt := &roundTripper{T: fake, UserAgent: "test"}
	rt.remaining.Store(3)

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com", nil)
	start := time.Now()
	_, _ = rt.RoundTrip(req)
	elapsed := time.Since(start)
	if elapsed < 400*time.Millisecond || elapsed > 750*time.Millisecond {
		t.Fatalf("expected ~500ms delay, got %v", elapsed)
	}
}

func TestRoundTripper_ProactiveThrottle_ContextCancelled(t *testing.T) {
	t.Parallel()
	fake := &fakeTransport{
		responses: []*http.Response{fakeResp(200)},
		errors:    []error{nil},
	}
	rt := &roundTripper{T: fake, UserAgent: "test"}
	rt.remaining.Store(1)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.com", nil)
	start := time.Now()
	_, err := rt.RoundTrip(req)
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got: %v", err)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("expected prompt cancellation, but waited %v", elapsed)
	}
}

func TestRoundTripper_ProactiveThrottle_UnparseableHeader(t *testing.T) {
	t.Parallel()
	fake := &fakeTransport{
		responses: []*http.Response{fakeRespWithRemaining(200, "abc")},
		errors:    []error{nil},
	}
	rt := &roundTripper{T: fake, UserAgent: "test"}
	rt.remaining.Store(-1)

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com", nil)
	start := time.Now()
	_, _ = rt.RoundTrip(req)
	if time.Since(start) > 50*time.Millisecond {
		t.Fatal("unexpected delay with unparseable header")
	}
	if rt.remaining.Load() != -1 {
		t.Fatalf("expected remaining to stay -1, got %d", rt.remaining.Load())
	}
}

func TestWaitForCooldown_PreflightDeadlineExceeded(t *testing.T) {
	t.Parallel()
	rt := &retryTransport{
		T:      &fakeTransport{responses: []*http.Response{fakeResp(200)}, errors: []error{nil}},
		config: fastRetry(3),
	}
	rt.mu.Lock()
	rt.cooldownUntil = time.Now().Add(10 * time.Second)
	rt.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := rt.waitForCooldown(ctx)
	elapsed := time.Since(start)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got: %v", err)
	}
	if elapsed > 10*time.Millisecond {
		t.Fatalf("expected immediate return from preflight check, but waited %v", elapsed)
	}
	if !strings.Contains(err.Error(), "exceeds context deadline") {
		t.Fatalf("expected descriptive error message, got: %v", err)
	}
}

// capturedLog is one record received by captureHandler.
type capturedLog struct {
	level    slog.Level
	message  string
	attrs    map[string]slog.Value
	ctxValue any
}

// captureHandler records every slog record it receives, along with the value
// stored under logCtxKey in the record's context.
type captureHandler struct {
	mu      sync.Mutex
	records []capturedLog
}

type logCtxKey struct{}

func (h *captureHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *captureHandler) Handle(ctx context.Context, r slog.Record) error {
	attrs := make(map[string]slog.Value)
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value
		return true
	})
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, capturedLog{
		level:    r.Level,
		message:  r.Message,
		attrs:    attrs,
		ctxValue: ctx.Value(logCtxKey{}),
	})
	return nil
}

// WithAttrs and WithGroup are unused by the code under test.
func (h *captureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(string) slog.Handler      { return h }

func (h *captureHandler) captured() []capturedLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]capturedLog(nil), h.records...)
}

// captureDefaultSlog routes the default slog logger to a captureHandler for the
// rest of the test. slog.SetDefault also redirects the standard log package,
// and restoring the original slog logger does not undo that, so the log
// package's output and flags are restored separately.
func captureDefaultSlog(t *testing.T) *captureHandler {
	t.Helper()
	h := &captureHandler{}
	origLogger := slog.Default()
	origOutput, origFlags := log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(origLogger)
		log.SetOutput(origOutput)
		log.SetFlags(origFlags)
	})
	slog.SetDefault(slog.New(h))
	return h
}

// wantLog describes one record expected by TestTransportsLogThroughSlog.
type wantLog struct {
	level   slog.Level
	message string
	// attrs maps each expected attribute to its value as slog prints it. An
	// empty string accepts any value.
	attrs map[string]string
}

// TestTransportsLogThroughSlog checks what the retry and rate-limit transports
// log to the default slog logger: a warning before each retry, and debug
// records for rate-limit pacing, all with the request's context. It replaces
// the process-wide default logger, so it does not run in parallel.
func TestTransportsLogThroughSlog(t *testing.T) {
	const path = "/devices/queries/devices/v1"

	// retrying builds the warning logged before a retry. An empty status means
	// the attempt got no response, so the record carries no status attribute.
	retrying := func(attempt, status, errText string) wantLog {
		attrs := map[string]string{"method": "GET", "path": path, "attempt": attempt, "wait": "", "error": errText}
		if status != "" {
			attrs["status"] = status
		}
		return wantLog{
			level:   slog.LevelWarn,
			message: "retrying CrowdStrike API request",
			attrs:   attrs,
		}
	}
	viaRetry := func(maxTries uint, fake *fakeTransport) func(*http.Request) (*http.Response, error) {
		return func(req *http.Request) (*http.Response, error) {
			rt := &retryTransport{T: fake, config: fastRetry(maxTries)}
			return rt.RoundTrip(req)
		}
	}

	tests := map[string]struct {
		roundTrip func(req *http.Request) (*http.Response, error)
		// wantStatus is the status of the response RoundTrip returns. Zero
		// means 200.
		wantStatus int
		want       []wantLog
	}{
		"proactive rate-limit delay": {
			roundTrip: func(req *http.Request) (*http.Response, error) {
				rt := &roundTripper{T: &funcTransport{fn: func(*http.Request) (*http.Response, error) {
					return fakeResp(200), nil
				}}, UserAgent: "test"}
				rt.remaining.Store(8)
				return rt.RoundTrip(req)
			},
			want: []wantLog{{
				level:   slog.LevelDebug,
				message: "approaching CrowdStrike API rate limits, delaying request",
				attrs:   map[string]string{"remaining": "8", "delay": "200ms"},
			}},
		},
		"rate limited": {
			roundTrip: viaRetry(3, &fakeTransport{
				responses: []*http.Response{fakeResp(429), fakeResp(200)},
				errors:    []error{nil, nil},
			}),
			want: []wantLog{retrying("1", "429", "retryable HTTP status: 429")},
		},
		"server errors": {
			roundTrip: viaRetry(3, &fakeTransport{
				responses: []*http.Response{fakeResp(503), fakeResp(502), fakeResp(200)},
				errors:    []error{nil, nil, nil},
			}),
			want: []wantLog{
				retrying("1", "503", "retryable HTTP status: 503"),
				retrying("2", "502", "retryable HTTP status: 502"),
			},
		},
		"network error": {
			roundTrip: viaRetry(3, &fakeTransport{
				responses: []*http.Response{nil, fakeResp(200)},
				errors:    []error{errors.New("connection refused"), nil},
			}),
			want: []wantLog{retrying("1", "", "connection refused")},
		},
		"network error after a rate limit": {
			roundTrip: viaRetry(3, &fakeTransport{
				responses: []*http.Response{fakeResp(429), nil, fakeResp(200)},
				errors:    []error{nil, errors.New("connection refused"), nil},
			}),
			want: []wantLog{
				retrying("1", "429", "retryable HTTP status: 429"),
				retrying("2", "", "connection refused"),
			},
		},
		"no retry log after the last attempt": {
			roundTrip: viaRetry(2, &fakeTransport{
				responses: []*http.Response{fakeResp(503)},
				errors:    []error{nil},
			}),
			wantStatus: 503,
			want:       []wantLog{retrying("1", "503", "retryable HTTP status: 503")},
		},
		"rate-limit cooldown": {
			roundTrip: func(req *http.Request) (*http.Response, error) {
				fake := &fakeTransport{responses: []*http.Response{fakeResp(200)}, errors: []error{nil}}
				rt := &retryTransport{T: fake, config: fastRetry(3)}
				rt.setCooldown(20 * time.Millisecond)
				return rt.RoundTrip(req)
			},
			want: []wantLog{{
				level:   slog.LevelDebug,
				message: "waiting for rate-limit cooldown before sending request",
				attrs:   map[string]string{"wait": ""},
			}},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			h := captureDefaultSlog(t)

			ctx := context.WithValue(context.Background(), logCtxKey{}, name)
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com"+path, nil)
			if err != nil {
				t.Fatalf("NewRequestWithContext: %v", err)
			}
			resp, err := tc.roundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			wantStatus := tc.wantStatus
			if wantStatus == 0 {
				wantStatus = http.StatusOK
			}
			if resp.StatusCode != wantStatus {
				t.Fatalf("expected status %d, got %d", wantStatus, resp.StatusCode)
			}

			records := h.captured()
			if len(records) != len(tc.want) {
				t.Fatalf("got %d log records, want %d: %+v", len(records), len(tc.want), records)
			}
			for i, want := range tc.want {
				got := records[i]
				if got.level != want.level {
					t.Errorf("record %d: level = %v, want %v", i, got.level, want.level)
				}
				if got.message != want.message {
					t.Errorf("record %d: message = %q, want %q", i, got.message, want.message)
				}
				if got.ctxValue != name {
					t.Errorf("record %d: handler saw context value %v, want the request's context (%q)", i, got.ctxValue, name)
				}
				if len(got.attrs) != len(want.attrs) {
					t.Errorf("record %d: attrs = %v, want keys of %v", i, got.attrs, want.attrs)
				}
				for key, wantValue := range want.attrs {
					value, ok := got.attrs[key]
					if !ok {
						t.Errorf("record %d: missing attr %q in %v", i, key, got.attrs)
						continue
					}
					if wantValue != "" && value.String() != wantValue {
						t.Errorf("record %d: attr %q = %q, want %q", i, key, value.String(), wantValue)
					}
				}
			}
		})
	}
}

func TestDownloadAwareJSONConsumer(t *testing.T) {
	jsonArray := `[{"a":1},{"b":2}]`
	jsonObject := `{"n":123}`

	// writerTarget cases assert raw bytes are streamed verbatim into an io.Writer,
	// which is how the report-download endpoints pass their payload. A plain
	// JSONConsumer would instead try to json-decode into the writer and fail.
	t.Run("io.Writer target streams JSON array verbatim", func(t *testing.T) {
		var buf bytes.Buffer
		if err := downloadAwareConsumer(httpruntime.JSONConsumer()).Consume(strings.NewReader(jsonArray), &buf); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if buf.String() != jsonArray {
			t.Fatalf("expected %q, got %q", jsonArray, buf.String())
		}
	})

	t.Run("io.Writer target streams JSON object verbatim", func(t *testing.T) {
		var buf bytes.Buffer
		if err := downloadAwareConsumer(httpruntime.JSONConsumer()).Consume(strings.NewReader(jsonObject), &buf); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if buf.String() != jsonObject {
			t.Fatalf("expected %q, got %q", jsonObject, buf.String())
		}
	})

	t.Run("non-writer target decodes as JSON with UseNumber", func(t *testing.T) {
		var out struct {
			N json.Number `json:"n"`
		}
		if err := downloadAwareConsumer(httpruntime.JSONConsumer()).Consume(strings.NewReader(jsonObject), &out); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if out.N != json.Number("123") {
			t.Fatalf("expected json.Number 123, got %q", out.N)
		}
	})
}

func TestDownloadAwareCSVConsumer(t *testing.T) {
	// rawCSV uses CRLF row terminators and a quoted field containing a comma.
	// A csv.Reader -> csv.Writer round-trip (what the default CSVConsumer does for
	// an io.Writer target) rewrites CRLF to LF and may re-quote fields, so this
	// payload proves the download path streams the exact bytes instead.
	rawCSV := "a,b\r\nc,\"d,e\"\r\n"

	t.Run("io.Writer target streams CSV verbatim", func(t *testing.T) {
		var buf bytes.Buffer
		if err := downloadAwareConsumer(httpruntime.CSVConsumer()).Consume(strings.NewReader(rawCSV), &buf); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if buf.String() != rawCSV {
			t.Fatalf("expected %q, got %q", rawCSV, buf.String())
		}
	})

	t.Run("io.ReaderFrom target streams CSV verbatim", func(t *testing.T) {
		var target readerFromBuffer
		if err := downloadAwareConsumer(httpruntime.CSVConsumer()).Consume(strings.NewReader(rawCSV), &target); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if target.buf.String() != rawCSV {
			t.Fatalf("expected %q, got %q", rawCSV, target.buf.String())
		}
	})

	t.Run("non-writer target decodes CSV into records", func(t *testing.T) {
		var records [][]string
		if err := downloadAwareConsumer(httpruntime.CSVConsumer()).Consume(strings.NewReader(rawCSV), &records); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := [][]string{{"a", "b"}, {"c", "d,e"}}
		if !reflect.DeepEqual(records, want) {
			t.Fatalf("expected %v, got %v", want, records)
		}
	})
}

// readerFromBuffer is an io.ReaderFrom that is not itself an io.Writer, so it
// exercises the consumer's io.ReaderFrom branch rather than the io.Writer one.
type readerFromBuffer struct {
	buf bytes.Buffer
}

func (r *readerFromBuffer) ReadFrom(src io.Reader) (int64, error) {
	return r.buf.ReadFrom(src)
}

func TestDownloadAwareYAMLConsumer(t *testing.T) {
	// Generated models carry only json struct tags. A tag-unaware YAML decoder
	// maps fields by lowercased Go field name, so snake_case wire names such as
	// created_timestamp and trace_id silently drop and decode as nil. Decoding
	// into a real generated model here proves the consumer routes YAML through
	// JSON so those json tags drive the mapping.
	const configYAML = `meta:
  trace_id: trace-123
resources:
  - id: cfg-1
    name: my-config
    created_timestamp: "2024-01-02T03:04:05Z"
`
	consumer := downloadAwareConsumer(yamlJSONConsumer())

	t.Run("snake_case YAML populates json-tagged model fields", func(t *testing.T) {
		var payload models.DomainEntitiesConfigurationsResponseV1
		if err := consumer.Consume(strings.NewReader(configYAML), &payload); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if payload.Meta == nil || payload.Meta.TraceID == nil {
			t.Fatalf("meta.trace_id not decoded: %+v", payload.Meta)
		}
		if got := *payload.Meta.TraceID; got != "trace-123" {
			t.Fatalf("expected trace_id trace-123, got %q", got)
		}

		if len(payload.Resources) != 1 {
			t.Fatalf("expected 1 resource, got %d", len(payload.Resources))
		}
		res := payload.Resources[0]
		if res.ID == nil || *res.ID != "cfg-1" {
			t.Fatalf("expected id cfg-1, got %v", res.ID)
		}
		if res.Name == nil || *res.Name != "my-config" {
			t.Fatalf("expected name my-config, got %v", res.Name)
		}

		wantTS, err := time.Parse(time.RFC3339, "2024-01-02T03:04:05Z")
		if err != nil {
			t.Fatalf("parse expected timestamp: %v", err)
		}
		if res.CreatedTimestamp == nil || !time.Time(*res.CreatedTimestamp).Equal(wantTS) {
			t.Fatalf("expected created_timestamp %s, got %v", wantTS, res.CreatedTimestamp)
		}
	})

	t.Run("io.Writer target streams YAML verbatim", func(t *testing.T) {
		// Download endpoints that advertise YAML pass an io.Writer target; the
		// download-aware wrapper must stream the exact bytes rather than decode.
		var buf bytes.Buffer
		if err := consumer.Consume(strings.NewReader(configYAML), &buf); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if buf.String() != configYAML {
			t.Fatalf("expected verbatim YAML, got %q", buf.String())
		}
	})
}

func TestBinaryDownloadMediaTypes(t *testing.T) {
	got := binaryDownloadMediaTypes()

	t.Run("covers the download and streaming binary types", func(t *testing.T) {
		// These are the produced content types that the go-openapi runtime does
		// not register a consumer for by default. Without registration the runtime
		// returns a "no consumer" error for the download or stream.
		want := []string{
			"application/gzip",
			"application/msword",
			"application/pdf",
			"application/vnd.ms-excel",
			"application/vnd.openxmlformats-officedocument.presentationml.presentation",
			"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
			"application/vnd.openxmlformats-officedocument.wordprocessingml.document",
			"application/x-7z-compressed",
			"application/zip",
			"binary/octet-stream",
			"image/bmp",
			"image/gif",
			"image/jpeg",
			"image/jpg",
			"image/png",
			"text/event-stream",
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("expected %v, got %v", want, got)
		}
	})

	t.Run("excludes types that need structured decoding", func(t *testing.T) {
		// These content types decode into typed models (or, for a download target,
		// stream through the download-aware consumer), and text/plain is served by
		// the runtime's default text consumer. Byte-streaming them here would clobber
		// that handling.
		excluded := map[string]struct{}{
			"application/json":        {},
			"application/schema+json": {},
			"application/x-ndjson":    {},
			"application/yaml":        {},
			"application/x-yaml":      {},
			"text/csv":                {},
			"text/plain":              {},
		}
		for _, mediaType := range got {
			if _, bad := excluded[mediaType]; bad {
				t.Fatalf("media type %q must not be in binaryDownloadMediaTypes", mediaType)
			}
		}
	})

	t.Run("byte-stream consumer preserves binary payloads verbatim", func(t *testing.T) {
		// The registered consumer must stream raw bytes into the string payload
		// without decoding. Bytes here include a NUL and high bytes that a text or
		// CSV round-trip would alter.
		raw := string([]byte{0x00, 0xFF, 0x0D, 0x0A, 'P', 'K', 0x03, 0x04})
		var payload string
		if err := httpruntime.ByteStreamConsumer().Consume(strings.NewReader(raw), &payload); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if payload != raw {
			t.Fatalf("expected %q, got %q", raw, payload)
		}
	})
}

func TestRegisterDownloadConsumers(t *testing.T) {
	// producedMediaTypes are the content types the swagger spec advertises in a
	// response `produces` block that the go-openapi runtime does not resolve to a
	// consumer on its own. If a new endpoint introduces another such type, this
	// test fails until registerDownloadConsumers covers it, guarding against the
	// "no consumer" download regressions that PRs #725 and #731 addressed.
	producedMediaTypes := []string{
		"application/gzip",
		"application/json",
		"application/msword",
		"application/pdf",
		"application/schema+json",
		"application/vnd.ms-excel",
		"application/vnd.openxmlformats-officedocument.presentationml.presentation",
		"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		"application/vnd.openxmlformats-officedocument.wordprocessingml.document",
		"application/x-7z-compressed",
		"application/x-ndjson",
		"application/x-yaml",
		"application/yaml",
		"application/zip",
		"binary/octet-stream",
		"image/bmp",
		"image/gif",
		"image/jpeg",
		"image/jpg",
		"image/png",
		"text/csv",
		"text/event-stream",
		// charset params must be stripped before lookup, as the runtime does.
		"application/json; charset=utf-8",
	}

	transport := httptransport.New("example.com", "/", []string{"https"})
	registerDownloadConsumers(transport)

	for _, mediaType := range producedMediaTypes {
		t.Run(mediaType, func(t *testing.T) {
			key, _, err := mime.ParseMediaType(mediaType)
			if err != nil {
				t.Fatalf("parse media type %q: %v", mediaType, err)
			}
			if _, ok := transport.Consumers[key]; !ok {
				t.Fatalf("no consumer registered for produced media type %q", mediaType)
			}
		})
	}
}

func TestCredentialHost(t *testing.T) {
	t.Parallel()
	const apiHost = "gw.example.com"
	tests := map[string]struct {
		url  string
		want bool
	}{
		"api host":                   {"https://gw.example.com/x", true},
		"api host over http":         {"http://gw.example.com/x", false},
		"api host on another port":   {"https://gw.example.com:8443/x", false},
		"us-1":                       {"https://api.crowdstrike.com/x", true},
		"us-1 on 443":                {"https://api.crowdstrike.com:443/x", true},
		"us-2 on 443":                {"https://api.us-2.crowdstrike.com:443/x", true},
		"us-3":                       {"https://api.us-3.crowdstrike.com/x", true},
		"eu-1":                       {"https://api.eu-1.crowdstrike.com/x", true},
		"sa-1":                       {"https://api.sa-1.crowdstrike.com/x", true},
		"gov-1":                      {"https://api.laggar.gcw.crowdstrike.com/x", true},
		"gov-2":                      {"https://api.us-gov-2.crowdstrike.mil/x", true},
		"cloud host over http":       {"http://api.crowdstrike.com/x", false},
		"cloud host on another port": {"https://api.crowdstrike.com:8443/x", false},
		"cloud host as prefix":       {"https://api.crowdstrike.com.evil.example.com/x", false},
		"subdomain of a cloud host":  {"https://evil.api.crowdstrike.com/x", false},
		"cloud host as userinfo":     {"https://api.crowdstrike.com@evil.example.com/x", false},
		"other crowdstrike host":     {"https://falcon.crowdstrike.com/x", false},
		"presigned storage host":     {"https://example-bucket.s3.us-west-2.amazonaws.com/x", false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u, err := url.Parse(tc.url)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.url, err)
			}
			if got := credentialHost(u, apiHost); got != tc.want {
				t.Fatalf("credentialHost(%q, %q) = %v, want %v", tc.url, apiHost, got, tc.want)
			}
		})
	}
}

// redirectHop is one request received by a redirectTestServer.
type redirectHop struct {
	host          string
	path          string
	authorization string
	body          string
}

// redirectTestServer is a TLS server that every hostname resolves to, so
// redirects between hosts can be followed without leaving the test. Requests
// for redirects[host+path] get a 307 to that URL, paths under /oauth2/token
// issue a token, and everything else returns 200.
type redirectTestServer struct {
	srv       *httptest.Server
	redirects map[string]string

	mu   sync.Mutex
	hops []redirectHop
}

func newRedirectTestServer(t *testing.T, redirects map[string]string) *redirectTestServer {
	t.Helper()
	s := &redirectTestServer{redirects: redirects}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *redirectTestServer) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.hops = append(s.hops, redirectHop{host: r.Host, path: r.URL.Path, authorization: r.Header.Get("Authorization"), body: string(body)})
	s.mu.Unlock()

	if target, ok := s.redirects[r.Host+r.URL.Path]; ok {
		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/oauth2/token") {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"issued-token","token_type":"bearer","expires_in":1799}`)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// recorded returns the requests received so far.
func (s *redirectTestServer) recorded() []redirectHop {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]redirectHop(nil), s.hops...)
}

// context returns a context whose oauth2.HTTPClient sends every request to
// the test server. TLS still verifies the server's certificate, but against
// example.com, one of the names the httptest certificate covers.
func (s *redirectTestServer) context(t *testing.T) context.Context {
	t.Helper()
	return tlsTestServerContext(t, s.srv)
}

// tlsTestServerContext returns a context whose oauth2.HTTPClient sends every
// request to srv, whatever host it names. TLS still verifies the server's
// certificate, but against example.com, one of the names the httptest
// certificate covers.
func tlsTestServerContext(t *testing.T, srv *httptest.Server) context.Context {
	t.Helper()
	base, ok := srv.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected httptest transport %T", srv.Client().Transport)
	}
	tr := base.Clone()
	tr.TLSClientConfig.ServerName = "example.com"
	addr := srv.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	return context.WithValue(context.Background(), oauth2.HTTPClient, &http.Client{Transport: tr})
}

func TestAPICallRedirectCredentials(t *testing.T) {
	t.Parallel()
	const apiHost = "gw.example.com"
	tests := map[string]struct {
		method   string
		target   string
		retry    bool
		wantAuth bool
	}{
		"same host keeps the token":          {method: http.MethodGet, target: "https://gw.example.com/final", wantAuth: true},
		"same host POST keeps the token":     {method: http.MethodPost, target: "https://gw.example.com/final", wantAuth: true},
		"cloud API host on 443 keeps it":     {method: http.MethodGet, target: "https://api.crowdstrike.com:443/final", wantAuth: true},
		"other host drops the token":         {method: http.MethodGet, target: "https://storage.example.com/final", wantAuth: false},
		"other host POST drops the token":    {method: http.MethodPost, target: "https://storage.example.com/final", wantAuth: false},
		"other port drops the token":         {method: http.MethodGet, target: "https://gw.example.com:8443/final", wantAuth: false},
		"look-alike host drops the token":    {method: http.MethodGet, target: "https://gw.example.com.evil.example.com/final", wantAuth: false},
		"non-API CrowdStrike host drops it":  {method: http.MethodGet, target: "https://falcon.crowdstrike.com/final", wantAuth: false},
		"drops the token behind retry layer": {method: http.MethodPost, target: "https://storage.example.com/final", retry: true, wantAuth: false},
		"keeps same-host token behind retry": {method: http.MethodPost, target: "https://gw.example.com/final", retry: true, wantAuth: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newRedirectTestServer(t, map[string]string{apiHost + "/start": tc.target})
			ac := &ApiConfig{AccessToken: "static-token", HostOverride: apiHost, Context: s.context(t)}
			if tc.retry {
				ac.RetryConfig = fastRetry(2)
			}
			c := accessTokenHTTPClient(ac)

			req, err := http.NewRequestWithContext(context.Background(), tc.method, "https://"+apiHost+"/start", strings.NewReader("payload"))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			_ = resp.Body.Close()

			hops := s.recorded()
			if len(hops) != 2 {
				t.Fatalf("expected the request and one redirect hop, got %+v", hops)
			}
			if hops[0].authorization != "Bearer static-token" {
				t.Fatalf("request to the API host should carry the token, got %q", hops[0].authorization)
			}
			if gotAuth := hops[1].authorization != ""; gotAuth != tc.wantAuth {
				t.Fatalf("redirect hop to %s: authorization present = %v, want %v", hops[1].host, gotAuth, tc.wantAuth)
			}
		})
	}
}

func TestTokenRequestRedirectCredentials(t *testing.T) {
	t.Parallel()
	const (
		apiHost = "gw.example.com"
		secret  = "test-client-secret"
	)
	tests := map[string]struct {
		target  string
		wantErr bool
	}{
		"no redirect":                    {target: ""},
		"same-host redirect followed":    {target: "https://gw.example.com/oauth2/token-moved"},
		"cloud API host followed":        {target: "https://api.crowdstrike.com:443/oauth2/token"},
		"other host refused":             {target: "https://evil.example.com/oauth2/token", wantErr: true},
		"look-alike host refused":        {target: "https://gw.example.com.evil.example.com/oauth2/token", wantErr: true},
		"other port on api host refused": {target: "https://gw.example.com:8443/oauth2/token", wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			redirects := map[string]string{}
			if tc.target != "" {
				redirects[apiHost+"/oauth2/token"] = tc.target
			}
			s := newRedirectTestServer(t, redirects)
			c := clientCredentialsHTTPClient(&ApiConfig{ClientId: "test-id", ClientSecret: secret, HostOverride: apiHost, Context: s.context(t)})

			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+apiHost+"/sensors", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := c.Do(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr && !strings.Contains(err.Error(), "refusing redirect") {
				t.Fatalf("expected a refused redirect, got %v", err)
			}

			trusted := map[string]bool{apiHost: true, "api.crowdstrike.com:443": true}
			for _, h := range s.recorded() {
				if !trusted[h.host] && (strings.Contains(h.body, secret) || h.authorization != "") {
					t.Fatalf("credentials reached %s%s", h.host, h.path)
				}
			}
		})
	}
}

// TestRetryTransport_ExhaustedRetriesReturnLastResponse checks what the
// authenticated client returns once RetryConfig runs out of attempts on a 429
// or 5xx: the last response, unread, with its headers and no error. The
// generated client builds its typed error from that response, as it does
// without retries.
func TestRetryTransport_ExhaustedRetriesReturnLastResponse(t *testing.T) {
	t.Parallel()
	const (
		retryAfter = "1795016299"
		body       = `{"errors":[{"message":"slow down"}]}`
	)
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()
			var requests atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("X-RateLimit-Limit", "6000")
				w.Header().Set("X-RateLimit-Remaining", "0")
				// An epoch in the past, so the retry falls back to the short
				// test backoff instead of waiting for it.
				w.Header().Set("X-RateLimit-RetryAfter", retryAfter)
				w.WriteHeader(status)
				_, _ = io.WriteString(w, body)
			}))
			t.Cleanup(srv.Close)

			c := accessTokenHTTPClient(&ApiConfig{
				AccessToken:  "static-token",
				HostOverride: "gw.example.com",
				Context:      tlsTestServerContext(t, srv),
				RetryConfig:  fastRetry(3),
			})
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://gw.example.com/devices/queries/devices/v1", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Fatalf("expected the last response, got error %v", err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != status {
				t.Errorf("status = %d, want %d", resp.StatusCode, status)
			}
			if got := resp.Header.Get("X-RateLimit-RetryAfter"); got != retryAfter {
				t.Errorf("X-RateLimit-RetryAfter = %q, want %q", got, retryAfter)
			}
			if got, err := io.ReadAll(resp.Body); err != nil || string(got) != body {
				t.Errorf("body = %q (err %v), want %q", got, err, body)
			}
			if got := requests.Load(); got != 3 {
				t.Errorf("server got %d requests, want 3 (MaxTries)", got)
			}
		})
	}
}

// TestRetryTransport_TokenRejection checks that RetryConfig does not retry the
// token endpoint refusing the credentials. oauth2.Transport fetches the token
// beneath the retry layer, so the refusal reaches it as an error, not a
// response. Other token failures may pass and are still retried.
func TestRetryTransport_TokenRejection(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		status       int
		wantAttempts int32
	}{
		"400 unknown client ID": {status: http.StatusBadRequest, wantAttempts: 1},
		"401 no credentials":    {status: http.StatusUnauthorized, wantAttempts: 1},
		"403 wrong secret":      {status: http.StatusForbidden, wantAttempts: 1},
		"408 is retried":        {status: http.StatusRequestTimeout, wantAttempts: 3},
		"429 is retried":        {status: http.StatusTooManyRequests, wantAttempts: 3},
		"503 is retried":        {status: http.StatusServiceUnavailable, wantAttempts: 3},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var tokenRequests, apiRequests atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasPrefix(r.URL.Path, "/oauth2/token") {
					apiRequests.Add(1)
					w.WriteHeader(http.StatusOK)
					return
				}
				tokenRequests.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = fmt.Fprintf(w, `{"errors":[{"code":%d,"message":"refused"}]}`, tc.status)
			}))
			t.Cleanup(srv.Close)

			c := clientCredentialsHTTPClient(&ApiConfig{
				ClientId:     "test-id",
				ClientSecret: "test-secret",
				HostOverride: "gw.example.com",
				Context:      tlsTestServerContext(t, srv),
				RetryConfig:  fastRetry(3),
			})
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://gw.example.com/devices/queries/devices/v1", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := c.Do(req)
			if resp != nil {
				_ = resp.Body.Close()
			}

			var re *oauth2.RetrieveError
			if !errors.As(err, &re) || re.Response == nil {
				t.Fatalf("expected an *oauth2.RetrieveError, got %v", err)
			}
			if re.Response.StatusCode != tc.status {
				t.Errorf("token status = %d, want %d", re.Response.StatusCode, tc.status)
			}
			// oauth2 sends the credentials both ways it knows on every
			// attempt, so each attempt is two token requests.
			if got := tokenRequests.Load(); got != 2*tc.wantAttempts {
				t.Errorf("token requests = %d, want %d (%d attempts)", got, 2*tc.wantAttempts, tc.wantAttempts)
			}
			if got := apiRequests.Load(); got != 0 {
				t.Errorf("API requests = %d, want 0", got)
			}
		})
	}
}
