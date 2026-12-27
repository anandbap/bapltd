package main

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"bap-gateway/internal/httptransport"
)

type backendResponse struct {
	http.ResponseWriter
	status int
}

func (w *backendResponse) WriteHeader(status int) {
	if status < 200 {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	if w.status == 0 {
		w.status = status
		w.ResponseWriter.WriteHeader(status)
	}
}

func (w *backendResponse) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *backendResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// backendTransport keeps idle connections for a busy backend. Go keeps 2 per host, so under load
// nearly every call opened a new one, and calls failed under load.
func backendTransport() http.RoundTripper {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConns, t.MaxIdleConnsPerHost = 0, 512 // 0: only the per-host limit applies
	return httptransport.Hybrid(t)
}

// backendUnavailable logs why the call failed; the caller is told only that it did.
func backendUnavailable(w http.ResponseWriter, r *http.Request, err error) {
	log.Printf("[BAP-GATEWAY-PEP] backend call failed: %s %s: %v", r.Method, r.URL.Host, err)
	writeJSON(w, http.StatusBadGateway, map[string]string{"error": "protected backend unavailable"})
}

// protectedBackend is an explicitly configured resource route. The backend
// must reject direct calls lacking the independent gateway service credential.
// Loopback binding alone does not isolate it from sibling local processes.
func protectedBackend(cfg GatewayConfig) (http.HandlerFunc, error) {
	target, err := url.Parse(cfg.BackendURL)
	if err != nil || target.Host == "" || target.User != nil || target.RawQuery != "" || target.Fragment != "" || (target.Path != "" && target.Path != "/") ||
		(target.Scheme != "http" && target.Scheme != "https") {
		return nil, fmt.Errorf("backend-url must be an explicit HTTP(S) origin without credentials, query or fragment")
	}
	if !strings.HasPrefix(cfg.BackendPrefix, "/") || !strings.HasSuffix(cfg.BackendPrefix, "/") || cfg.BackendPrefix == "/" || strings.ContainsAny(cfg.BackendPrefix, "{}?#") {
		return nil, fmt.Errorf("backend-prefix must be a non-root path ending in /")
	}
	if len(cfg.BackendToken) < 32 {
		return nil, fmt.Errorf("protected backend requires BAP_BACKEND_TOKEN of at least 32 characters")
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = backendTransport()
	director := proxy.Director
	proxy.Director = func(r *http.Request) {
		director(r)
		// The backend receives its service credential, never the agent's grant/proof.
		r.Header.Del("Authorization")
		// The grant and its proofs are bound to the gateway; they are not
		// forwarded to the backend.
		for _, h := range []string{"DPoP", "Signature", "Signature-Input", "X-BAP-Presenter-Proof"} {
			r.Header.Del(h)
		}
		r.Header.Del("X-BAP-Gateway-Token")
		r.Header.Del("X-BAP-Admin-Token")
		r.Header.Set("X-BAP-Backend-Token", cfg.BackendToken)
		r.Host = target.Host
	}
	proxy.ErrorHandler = backendUnavailable
	return pepGuard(cfg, proxy.ServeHTTP), nil
}
