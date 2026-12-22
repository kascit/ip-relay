package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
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

	h := newHandler("test-node", []byte("s3cr3t"), map[string]bool{"api.groq.com": true}, rt, defaultMaxBodyBytes)

	// 1. /health GET, HEAD, and disallowed POST
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Relay-Node") != "test-node" {
		t.Fatalf("unexpected health response: code=%d node=%q", rec.Code, rec.Header().Get("X-Relay-Node"))
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["ok"] != true {
		t.Fatalf("unexpected health body: %q", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/health", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("expected 200 empty HEAD /health, got code=%d len=%d", rec.Code, rec.Body.Len())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/health", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /health, got %d", rec.Code)
	}

	// 2. Unauthorized
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/r/api.groq.com/openai/v1/models", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// 3. Disallowed host & port injection attempt
	for _, badPath := range []string{"/r/evil.example/v1/models", "/r/api.groq.com:8443/v1/models", "/r/"} {
		rec = httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, badPath, nil)
		req.Header.Set("X-Relay-Secret", "s3cr3t")
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for %q, got %d", badPath, rec.Code)
		}
	}

	// 4. Allowed host strips secret & forwarding headers, rewrites cleanly, preserves encoded paths
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/r/api.groq.com/openai/v1/models/a%2Fb?x=1", nil)
	req.Header.Set("X-Relay-Secret", "s3cr3t")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Set("CF-Connecting-IP", "1.2.3.4")
	req.Header.Set("Proxy-Connection", "keep-alive")
	req.Header.Set("Authorization", "Bearer upstream-tok")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Relay-Node") != "test-node" {
		t.Fatalf("expected 200 with X-Relay-Node, got %d (%q)", rec.Code, rec.Header().Get("X-Relay-Node"))
	}
	if seenReq == nil || seenReq.URL.String() != "https://api.groq.com/openai/v1/models/a%2Fb?x=1" {
		t.Fatalf("unexpected upstream url: %v", seenReq)
	}
	if seenReq.Header.Get("X-Relay-Secret") != "" || seenReq.Header.Get("X-Forwarded-For") != "" ||
		seenReq.Header.Get("CF-Connecting-IP") != "" || seenReq.Header.Get("Proxy-Connection") != "" {
		t.Fatalf("privacy/relay headers leaked upstream: %v", seenReq.Header)
	}
	if seenReq.Header.Get("Authorization") != "Bearer upstream-tok" {
		t.Fatalf("Authorization header not preserved")
	}
}

func TestHandlerBodyLimitEnforced(t *testing.T) {
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		_, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
		}, nil
	})
	h := newHandler("test-node", []byte("s3cr3t"), map[string]bool{"api.groq.com": true}, rt, 16)

	// Known Content-Length over limit -> immediate 413
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/r/api.groq.com/v1/chat", strings.NewReader(strings.Repeat("x", 32)))
	req.Header.Set("X-Relay-Secret", "s3cr3t")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized Content-Length, got %d", rec.Code)
	}

	// Unknown Content-Length (chunked) over limit -> MaxBytesReader 413
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/r/api.groq.com/v1/chat", io.NopCloser(strings.NewReader(strings.Repeat("y", 32))))
	req.ContentLength = -1
	req.Header.Set("X-Relay-Secret", "s3cr3t")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized chunked body, got %d", rec.Code)
	}
}

func TestFallbackResolverRotatesAndPreservesTransport(t *testing.T) {
	var seen []string
	addrs := []string{"1.1.1.1:53", "[2606:4700:4700::1111]:53", "8.8.8.8:53"}
	r := newFallbackResolver(addrs, func(_ context.Context, network, addr string) (net.Conn, error) {
		seen = append(seen, network+" "+addr)
		if strings.HasPrefix(addr, "[") {
			return nil, errors.New("ENETUNREACH")
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})

	// Call 1 (udp): tries index 0 -> succeeds on 1.1.1.1:53
	c, err := r.Dial(context.Background(), "udp4", "ignored:53")
	if err != nil {
		t.Fatalf("call 1 failed: %v", err)
	}
	_ = c.Close()

	// Call 2 (tcp): starts at index 1 (IPv6 fails ENETUNREACH) -> falls through to index 2 (8.8.8.8:53) with tcp
	c, err = r.Dial(context.Background(), "tcp6", "ignored:53")
	if err != nil {
		t.Fatalf("call 2 failed: %v", err)
	}
	_ = c.Close()

	want := []string{
		"udp 1.1.1.1:53",
		"tcp [2606:4700:4700::1111]:53",
		"tcp 8.8.8.8:53",
	}
	if len(seen) != len(want) {
		t.Fatalf("unexpected dial sequence: got %v, want %v", seen, want)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("dial[%d] = %q, want %q", i, seen[i], want[i])
		}
	}
}

func TestServeWithRebindRecoversAfterListenerFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var listeners []net.Listener
	var listens atomic.Int32
	var bounces atomic.Int32

	h := newHandler("test-node", []byte("s3cr3t"), map[string]bool{}, http.DefaultTransport, defaultMaxBodyBytes)
	done := make(chan error, 1)

	go func() {
		done <- serveWithRebindListen(ctx, "127.0.0.1:0", "test-node", 0, h, func() {
			bounces.Add(1)
		}, func(ctx context.Context, network, addr string) (net.Listener, error) {
			var lc net.ListenConfig
			ln, err := lc.Listen(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			mu.Lock()
			listeners = append(listeners, ln)
			mu.Unlock()
			listens.Add(1)
			return ln, nil
		})
	}()

	// Wait for initial listener
	deadline := time.Now().Add(3 * time.Second)
	for listens.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if listens.Load() < 1 {
		t.Fatal("initial listener did not start")
	}

	// Simulate Android Tailscale tun1 teardown by forcibly closing listener #1
	mu.Lock()
	_ = listeners[0].Close()
	mu.Unlock()

	// Wait for automatic rebind (minBackoff = 1s)
	deadline = time.Now().Add(4 * time.Second)
	for listens.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if listens.Load() < 2 || bounces.Load() < 1 {
		t.Fatalf("expected rebind after listener failure (listens=%d bounces=%d)", listens.Load(), bounces.Load())
	}

	// Verify rebound listener serves /health
	mu.Lock()
	addr := listeners[1].Addr().String()
	mu.Unlock()
	resp, err := http.Get("http://" + addr + "/health")
	if err != nil {
		t.Fatalf("health check on rebound listener failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on rebound listener, got %d", resp.StatusCode)
	}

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

func TestServeWithRebindDrainsInFlightRequestOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	inHandler := make(chan struct{})
	releaseHandler := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(inHandler)
		<-releaseHandler
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("drained"))
	})

	addrCh := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- serveWithRebindListen(ctx, "127.0.0.1:0", "drain-node", 0, h, nil,
			func(ctx context.Context, network, addr string) (net.Listener, error) {
				var lc net.ListenConfig
				ln, err := lc.Listen(ctx, network, addr)
				if err == nil {
					addrCh <- ln.Addr().String()
				}
				return ln, err
			})
	}()

	addr := <-addrCh
	respCh := make(chan *http.Response, 1)
	errCh := make(chan error, 1)
	go func() {
		resp, err := http.Get("http://" + addr + "/slow")
		if err != nil {
			errCh <- err
			return
		}
		respCh <- resp
	}()

	<-inHandler
	cancel()

	// Shutdown must wait for the in-flight request rather than forcibly closing it.
	select {
	case err := <-done:
		t.Fatalf("serveWithRebind exited prematurely before in-flight request drained (err=%v)", err)
	case <-time.After(150 * time.Millisecond):
	}

	close(releaseHandler)

	select {
	case err := <-errCh:
		t.Fatalf("in-flight request failed during graceful shutdown: %v", err)
	case resp := <-respCh:
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "drained" {
			t.Fatalf("unexpected drained response: code=%d body=%q", resp.StatusCode, string(body))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for drained response")
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil shutdown error, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serveWithRebind did not exit after draining")
	}
}

func TestHandlerAuthConstantTimeSHA256(t *testing.T) {
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
		}, nil
	})
	h := newHandler("test-node", []byte("s3cr3t-value"), map[string]bool{"api.groq.com": true}, rt, defaultMaxBodyBytes)

	for _, bad := range []string{"", "s", "s3cr3t-valu", "s3cr3t-value-extra", "S3CR3T-VALUE"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/r/api.groq.com/v1/models", nil)
		if bad != "" {
			req.Header.Set("X-Relay-Secret", bad)
		}
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for secret %q, got %d", bad, rec.Code)
		}
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/r/api.groq.com/v1/models", nil)
	req.Header.Set("X-Relay-Secret", "s3cr3t-value")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid secret, got %d", rec.Code)
	}
}

func TestResolveBindAddr(t *testing.T) {
	cases := []struct {
		bindAddr string
		port     string
		want     string
	}{
		{"", "", "127.0.0.1:18080"},
		{"  ", "  ", "127.0.0.1:18080"},
		{"", "10000", "0.0.0.0:10000"},
		{"100.81.179.24:18080", "10000", "100.81.179.24:18080"},
		{"0.0.0.0:18080", "", "0.0.0.0:18080"},
	}
	for _, tc := range cases {
		if got := resolveBindAddr(tc.bindAddr, tc.port); got != tc.want {
			t.Fatalf("resolveBindAddr(%q, %q) = %q, want %q", tc.bindAddr, tc.port, got, tc.want)
		}
	}
}

func TestHealthcheckHelpers(t *testing.T) {
	cases := []struct {
		bindAddr string
		want     string
		wantErr  bool
	}{
		{"0.0.0.0:19090", "http://127.0.0.1:19090/health", false},
		{":19090", "http://127.0.0.1:19090/health", false},
		{"[::]:19090", "http://[::1]:19090/health", false},
		{"[::0]:19090", "http://[::1]:19090/health", false},
		{" 100.81.179.24 :18080", "http://100.81.179.24:18080/health", false},
		{"100.81.179.24:18080", "http://100.81.179.24:18080/health", false},
		{"[::1]:18080", "http://[::1]:18080/health", false},
		{"invalid", "", true},
		{"127.0.0.1:0", "", true},
		{"127.0.0.1:99999", "", true},
	}
	for _, tc := range cases {
		got, err := healthcheckURL(tc.bindAddr)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("expected error for healthcheckURL(%q), got %q", tc.bindAddr, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("healthcheckURL(%q) = (%q, %v), want (%q, nil)", tc.bindAddr, got, err, tc.want)
		}
	}

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()
	if code := runHealthcheck(okSrv.URL + "/health"); code != 0 {
		t.Fatalf("expected exit code 0 for healthy server, got %d", code)
	}

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, okSrv.URL+"/health", http.StatusFound)
	}))
	defer redirSrv.Close()
	if code := runHealthcheck(redirSrv.URL + "/health"); code != 1 {
		t.Fatalf("expected exit code 1 when /health redirects, got %d", code)
	}

	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer badSrv.Close()
	if code := runHealthcheck(badSrv.URL + "/health"); code != 1 {
		t.Fatalf("expected exit code 1 for unhealthy server, got %d", code)
	}
	if code := runHealthcheck("http://127.0.0.1:1/health"); code != 1 {
		t.Fatalf("expected exit code 1 for unreachable server, got %d", code)
	}
}
