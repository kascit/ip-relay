package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

var hopAndPrivacyHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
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

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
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

func newHandler(nodeName string, secretBytes []byte, allowedHosts map[string]bool, transport http.RoundTripper) http.Handler {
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

			targetURL := &url.URL{
				Scheme: "https",
				Host:   strings.ToLower(targetHost),
			}
			pr.SetURL(targetURL)
			pr.Out.URL.Path = targetPath
			pr.Out.URL.RawPath = ""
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
			log.Printf("upstream error (%s): %v", r.URL.Path, err)
			w.Header().Set("X-Relay-Node", nodeName)
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"error": "upstream_error",
				"node":  nodeName,
			})
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Relay-Node", nodeName)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":    true,
			"node":  nodeName,
			"proto": "ip-relay/1",
		})
	})

	mux.HandleFunc("/r/", func(w http.ResponseWriter, r *http.Request) {
		provided := []byte(r.Header.Get("X-Relay-Secret"))
		if len(provided) != len(secretBytes) || subtle.ConstantTimeCompare(provided, secretBytes) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}

		trimmed := strings.TrimPrefix(r.URL.Path, "/r/")
		slash := strings.IndexByte(trimmed, '/')
		host := trimmed
		if slash >= 0 {
			host = trimmed[:slash]
		}
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" || !allowedHosts[host] {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "host_not_allowed"})
			return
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
// Tailscale tun0 reconnect causing accept4 EINVAL or boot-time EADDRNOTAVAIL).
func serveWithRebind(
	ctx context.Context,
	bindAddr, nodeName string,
	allowedCount int,
	handler http.Handler,
	onBounce func(),
) error {
	const (
		minBackoff    = 1 * time.Second
		maxBackoff    = 15 * time.Second
		healthyWindow = 30 * time.Second
	)
	backoff := minBackoff
	lc := net.ListenConfig{KeepAlive: 30 * time.Second}

	for {
		if ctx.Err() != nil {
			return nil
		}

		ln, err := lc.Listen(ctx, "tcp", bindAddr)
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
		}

		serveDone := make(chan struct{})
		go func() {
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
			return nil
		}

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
	// Android/Termux lacks /etc/resolv.conf; fall back to public DNS for static Go binaries.
	if _, err := os.Stat("/etc/resolv.conf"); err != nil {
		net.DefaultResolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 5 * time.Second}
				if c, err := d.DialContext(ctx, "udp", "1.1.1.1:53"); err == nil {
					return c, nil
				}
				return d.DialContext(ctx, "udp", "8.8.8.8:53")
			},
		}
	}

	secret := strings.TrimSpace(os.Getenv("RELAY_SECRET"))
	if secret == "" {
		log.Fatal("RELAY_SECRET must be set (fail-closed)")
	}
	secretBytes := []byte(secret)

	bindAddr := envOr("BIND_ADDR", "")
	if bindAddr == "" {
		bindAddr = "0.0.0.0:" + envOr("PORT", "18080")
	}
	nodeName := envOr("NODE_NAME", "ip-relay")
	allowedHosts := parseAllowlist(envOr(
		"ALLOWED_HOSTS",
		"generativelanguage.googleapis.com,api.groq.com,openrouter.ai,api.openai.com,api.anthropic.com,api.x.ai",
	))

	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	handler := newHandler(nodeName, secretBytes, allowedHosts, transport)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := serveWithRebind(ctx, bindAddr, nodeName, len(allowedHosts), handler, transport.CloseIdleConnections); err != nil {
		log.Fatal(err)
	}
	log.Printf("ip-relay [%s] shut down cleanly", nodeName)
}
