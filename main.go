package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultMaxBodyBytes           int64 = 64 << 20 // 64 MiB (accommodates base64 vision payloads, bounds memory)
	defaultResponseHeaderTimeout        = 90 * time.Second
	defaultIdleConnTimeout              = 30 * time.Second // <= mobile CGNAT TCP idle timeout
)

var hopAndPrivacyHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"proxy-connection":    true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
	"x-relay-secret":      true,
	"x-real-ip":           true,
	"true-client-ip":      true,
	"forwarded":           true,
	"cdn-loop":            true,
}

// Dual-stack public DNS resolvers for Android/Termux (lacks /etc/resolv.conf).
// Rotates across IPv4 and IPv6 resolvers so a single stalled resolver or 464XLAT blip
// never pins retries to a dead server.
var fallbackDNSAddrs = []string{
	"1.1.1.1:53",
	"[2606:4700:4700::1111]:53",
	"8.8.8.8:53",
	"[2001:4860:4860::8888]:53",
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envDurationSec(key string, fallback time.Duration, minSec, maxSec int) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < minSec || n > maxSec {
		log.Printf("ignoring invalid %s=%q (valid %d..%d); using %s", key, raw, minSec, maxSec, fallback)
		return fallback
	}
	return time.Duration(n) * time.Second
}

func envInt64Range(key string, fallback, minVal, maxVal int64) int64 {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < minVal || n > maxVal {
		log.Printf("ignoring invalid %s=%q (valid %d..%d); using %d", key, raw, minVal, maxVal, fallback)
		return fallback
	}
	return n
}

func parseAllowlist(raw string) map[string]bool {
	out := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		h := strings.ToLower(strings.TrimSpace(part))
		if h != "" {
			out[h] = true
		}
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func normalizeDNSNetwork(network string) string {
	if strings.HasPrefix(network, "tcp") {
		return "tcp"
	}
	return "udp"
}

func newFallbackResolver(addrs []string, dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) *net.Resolver {
	if len(addrs) == 0 {
		addrs = fallbackDNSAddrs
	}
	if dialFn == nil {
		d := &net.Dialer{Timeout: 4 * time.Second}
		dialFn = d.DialContext
	}
	var counter uint64
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			proto := normalizeDNSNetwork(network)
			start := int((atomic.AddUint64(&counter, 1) - 1) % uint64(len(addrs)))
			var lastErr error
			for i := 0; i < len(addrs); i++ {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				addr := addrs[(start+i)%len(addrs)]
				conn, err := dialFn(ctx, proto, addr)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

func resolveBindAddr(bindAddr, port string) string {
	if b := strings.TrimSpace(bindAddr); b != "" {
		return b
	}
	if p := strings.TrimSpace(port); p != "" {
		return "0.0.0.0:" + p
	}
	return "127.0.0.1:18080"
}

func healthcheckURL(bindAddr string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(bindAddr))
	if err != nil {
		return "", errors.New("invalid BIND_ADDR for healthcheck")
	}
	portNum, err := strconv.Atoi(strings.TrimSpace(port))
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", errors.New("invalid port in BIND_ADDR for healthcheck")
	}
	host = strings.TrimSpace(host)
	if host == "" {
		host = "127.0.0.1"
	} else if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		if ip.To4() != nil {
			host = "127.0.0.1"
		} else {
			host = "::1"
		}
	}
	return "http://" + net.JoinHostPort(host, strconv.Itoa(portNum)) + "/health", nil
}

func runHealthcheck(urlStr string) int {
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(urlStr)
	if err != nil {
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusOK {
		return 0
	}
	return 1
}

func newHandler(nodeName string, secretBytes []byte, allowedHosts map[string]bool, transport http.RoundTripper, maxBodyBytes int64) http.Handler {
	secretDigest := sha256.Sum256(secretBytes)
	proxy := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1, // immediate streaming for SSE
		Rewrite: func(pr *httputil.ProxyRequest) {
			trimmed := strings.TrimPrefix(pr.In.URL.Path, "/r/")
			slash := strings.IndexByte(trimmed, '/')
			targetHost := trimmed
			targetPath := "/"
			if slash >= 0 {
				targetHost = trimmed[:slash]
				targetPath = trimmed[slash:]
			}

			targetRawPath := ""
			if pr.In.URL.RawPath != "" && strings.HasPrefix(pr.In.URL.RawPath, "/r/") {
				rawTrimmed := strings.TrimPrefix(pr.In.URL.RawPath, "/r/")
				if rawSlash := strings.IndexByte(rawTrimmed, '/'); rawSlash >= 0 && strings.EqualFold(rawTrimmed[:rawSlash], targetHost) {
					targetRawPath = rawTrimmed[rawSlash:]
				}
			}

			targetURL := &url.URL{
				Scheme: "https",
				Host:   strings.ToLower(targetHost),
			}
			pr.SetURL(targetURL)
			pr.Out.URL.Path = targetPath
			pr.Out.URL.RawPath = targetRawPath
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.Host = targetURL.Host

			// Strip relay secret & proxy/forwarding headers so upstream sees clean egress IP
			for k := range pr.Out.Header {
				kl := strings.ToLower(k)
				if hopAndPrivacyHeaders[kl] || strings.HasPrefix(kl, "cf-") || strings.HasPrefix(kl, "x-forwarded-") {
					pr.Out.Header.Del(k)
				}
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Set("X-Relay-Node", nodeName)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				w.Header().Set("X-Relay-Node", nodeName)
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
					"error": "request_too_large",
					"node":  nodeName,
				})
				return
			}
			log.Printf("upstream error (%q): %v", r.URL.Path, err)
			w.Header().Set("X-Relay-Node", nodeName)
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"error": "upstream_error",
				"node":  nodeName,
			})
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		w.Header().Set("X-Relay-Node", nodeName)
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":    true,
			"node":  nodeName,
			"proto": "ip-relay/1",
		})
	})

	mux.HandleFunc("/r/", func(w http.ResponseWriter, r *http.Request) {
		providedDigest := sha256.Sum256([]byte(r.Header.Get("X-Relay-Secret")))
		if subtle.ConstantTimeCompare(providedDigest[:], secretDigest[:]) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}

		trimmed := strings.TrimPrefix(r.URL.Path, "/r/")
		slash := strings.IndexByte(trimmed, '/')
		host := trimmed
		if slash >= 0 {
			host = trimmed[:slash]
		}
		host = strings.ToLower(host)
		if host == "" || !allowedHosts[host] {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "host_not_allowed"})
			return
		}

		if maxBodyBytes > 0 {
			if r.ContentLength > maxBodyBytes {
				w.Header().Set("X-Relay-Node", nodeName)
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
					"error": "request_too_large",
					"node":  nodeName,
				})
				return
			}
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
			}
		}

		proxy.ServeHTTP(w, r)
	})

	return mux
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// serveWithRebind listens on bindAddr and automatically rebinds with bounded exponential
// backoff if the underlying network interface / VPN socket is torn down (e.g. Android
// Tailscale tun1 reconnect causing accept4 EINVAL or boot-time EADDRNOTAVAIL).
func serveWithRebind(
	ctx context.Context,
	bindAddr, nodeName string,
	allowedCount int,
	handler http.Handler,
	onBounce func(),
) error {
	return serveWithRebindListen(ctx, bindAddr, nodeName, allowedCount, handler, onBounce, nil)
}

func serveWithRebindListen(
	ctx context.Context,
	bindAddr, nodeName string,
	allowedCount int,
	handler http.Handler,
	onBounce func(),
	listenFn func(ctx context.Context, network, addr string) (net.Listener, error),
) error {
	const (
		minBackoff    = 1 * time.Second
		maxBackoff    = 15 * time.Second
		healthyWindow = 30 * time.Second
	)
	backoff := minBackoff
	if listenFn == nil {
		lc := net.ListenConfig{KeepAlive: 30 * time.Second}
		listenFn = lc.Listen
	}

	for {
		if ctx.Err() != nil {
			return nil
		}

		ln, err := listenFn(ctx, "tcp", bindAddr)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			log.Printf("ip-relay [%s] listen on %s failed (%v); retrying in %s", nodeName, bindAddr, err, backoff)
			if !sleepContext(ctx, backoff) {
				return nil
			}
			backoff = min(backoff*2, maxBackoff)
			continue
		}

		startedAt := time.Now()
		srv := &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}

		serveDone := make(chan struct{})
		shutdownDone := make(chan struct{})
		go func() {
			defer close(shutdownDone)
			select {
			case <-ctx.Done():
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = srv.Shutdown(shutdownCtx)
			case <-serveDone:
			}
		}()

		log.Printf("ip-relay [%s] listening on %s (%d allowed hosts)", nodeName, ln.Addr().String(), allowedCount)
		err = srv.Serve(ln)
		close(serveDone)

		if ctx.Err() != nil || errors.Is(err, http.ErrServerClosed) {
			<-shutdownDone
			return nil
		}

		<-shutdownDone
		_ = srv.Close()

		if time.Since(startedAt) >= healthyWindow {
			backoff = minBackoff
		}
		if onBounce != nil {
			onBounce()
		}
		log.Printf("ip-relay [%s] listener stopped (%v); rebinding in %s", nodeName, err, backoff)
		if !sleepContext(ctx, backoff) {
			return nil
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

func main() {
	healthcheckFlag := flag.Bool("healthcheck", false, "probe local /health endpoint and exit 0 on HTTP 200")
	flag.Parse()

	bindAddr := resolveBindAddr(os.Getenv("BIND_ADDR"), os.Getenv("PORT"))
	if *healthcheckFlag {
		hcURL, err := healthcheckURL(bindAddr)
		if err != nil {
			log.Printf("healthcheck config error: %v", err)
			os.Exit(1)
		}
		os.Exit(runHealthcheck(hcURL))
	}

	// Android/Termux lacks /etc/resolv.conf; use rotating dual-stack public DNS for static Go binaries.
	if _, err := os.Stat("/etc/resolv.conf"); err != nil {
		net.DefaultResolver = newFallbackResolver(fallbackDNSAddrs, nil)
	}

	secret := strings.TrimSpace(os.Getenv("RELAY_SECRET"))
	if secret == "" {
		log.Fatal("RELAY_SECRET must be set (fail-closed)")
	}
	secretBytes := []byte(secret)

	nodeName := envOr("NODE_NAME", "ip-relay")
	allowedHosts := parseAllowlist(envOr(
		"ALLOWED_HOSTS",
		"generativelanguage.googleapis.com,api.groq.com,openrouter.ai,api.openai.com,api.anthropic.com,api.x.ai",
	))
	maxBodyBytes := envInt64Range("MAX_BODY_BYTES", defaultMaxBodyBytes, 1024, 256<<20)
	respHeaderTimeout := envDurationSec("RESPONSE_HEADER_TIMEOUT_SEC", defaultResponseHeaderTimeout, 5, 300)
	idleConnTimeout := envDurationSec("IDLE_CONN_TIMEOUT_SEC", defaultIdleConnTimeout, 5, 300)

	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       idleConnTimeout,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: respHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	handler := newHandler(nodeName, secretBytes, allowedHosts, transport, maxBodyBytes)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := serveWithRebind(ctx, bindAddr, nodeName, len(allowedHosts), handler, transport.CloseIdleConnections); err != nil {
		log.Fatal(err)
	}
	log.Printf("ip-relay [%s] shut down cleanly", nodeName)
}
