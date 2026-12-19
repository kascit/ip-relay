package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHandlerHealthAuthAllowlistAndHeaderStrip(t *testing.T) {
	var seenReq *http.Request
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seenReq = r.Clone(context.Background())
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
		}, nil
	})

	h := newHandler("test-node", []byte("s3cr3t"), map[string]bool{"api.groq.com": true}, rt)

	// 1. /health
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Relay-Node") != "test-node" {
		t.Fatalf("unexpected health response: code=%d node=%q", rec.Code, rec.Header().Get("X-Relay-Node"))
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["ok"] != true {
		t.Fatalf("unexpected health body: %q", rec.Body.String())
	}

	// 2. Unauthorized
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/r/api.groq.com/openai/v1/models", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// 3. Disallowed host
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/r/evil.example/v1/models", nil)
	req.Header.Set("X-Relay-Secret", "s3cr3t")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}

	// 4. Allowed host strips secret & forwarding headers, rewrites cleanly
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/r/api.groq.com/openai/v1/models?x=1", nil)
	req.Header.Set("X-Relay-Secret", "s3cr3t")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Set("CF-Connecting-IP", "1.2.3.4")
	req.Header.Set("Authorization", "Bearer upstream-tok")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Relay-Node") != "test-node" {
		t.Fatalf("expected 200 with X-Relay-Node, got %d (%q)", rec.Code, rec.Header().Get("X-Relay-Node"))
	}
	if seenReq == nil || seenReq.URL.String() != "https://api.groq.com/openai/v1/models?x=1" {
		t.Fatalf("unexpected upstream url: %v", seenReq)
	}
	if seenReq.Header.Get("X-Relay-Secret") != "" || seenReq.Header.Get("X-Forwarded-For") != "" || seenReq.Header.Get("CF-Connecting-IP") != "" {
		t.Fatalf("privacy/relay headers leaked upstream: %v", seenReq.Header)
	}
	if seenReq.Header.Get("Authorization") != "Bearer upstream-tok" {
		t.Fatalf("Authorization header not preserved")
	}
}

func TestServeWithRebindGracefulShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	h := newHandler("test-node", []byte("s3cr3t"), map[string]bool{}, http.DefaultTransport)

	go func() {
		done <- serveWithRebind(ctx, "127.0.0.1:0", "test-node", 0, h, nil)
	}()

	time.Sleep(100 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected clean shutdown, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serveWithRebind did not shut down cleanly on context cancel")
	}
}
