package identityd

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// attachFixture is a service whose agent is this test process, in front of a stub gateway.
func attachFixture(t *testing.T, gateway http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	tokens := &atomic.Int32{}
	svc, _ := childRunFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		tokens.Add(1)
		_, _ = io.WriteString(w, `{"token":"identity-token","expires_at":"`+time.Now().Add(5*time.Minute).UTC().Format(time.RFC3339)+`"}`)
	})
	gw := httptest.NewServer(gateway)
	t.Cleanup(gw.Close)
	svc.cfg.Gateway, svc.cfg.GatewayAudience = gw.URL, "urn:bap:gateway"
	local := httptest.NewServer(svc.Handler())
	t.Cleanup(local.Close)
	return local, tokens
}

func send(t *testing.T, req *http.Request) (*http.Response, string) {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func TestAPlainRequestArrivesWithTheCallersProof(t *testing.T) {
	var got []http.Header
	var paths []string
	local, tokens := attachFixture(t, func(w http.ResponseWriter, r *http.Request) {
		got, paths = append(got, r.Header.Clone()), append(paths, r.URL.RequestURI())
		_, _ = io.WriteString(w, "ok")
	})
	for range 2 {
		req, _ := http.NewRequest(http.MethodGet, local.URL+"/gw/api/orders?id=7", nil)
		for _, h := range []string{"Authorization", "DPoP", "Signature", "Signature-Input", "Content-Digest"} {
			req.Header.Set(h, "forged")
		}
		req.Header.Set("X-BAP-Target-URL", "https://example.test/x")
		if resp, body := send(t, req); resp.StatusCode != http.StatusOK || body != "ok" {
			t.Fatalf("%d %s", resp.StatusCode, body)
		}
	}
	h := got[0]
	if paths[0] != "/api/orders?id=7" || h.Get("Authorization") != "DPoP identity-token" || h.Get("DPoP") == "" || h.Get("DPoP") == "forged" {
		t.Fatalf("%s %v", paths[0], h)
	}
	if !strings.Contains(h.Get("Signature-Input"), "x-bap-target-url") || h.Get("Signature") == "forged" || h.Get("Content-Digest") != "" {
		t.Fatalf("%v", h)
	}
	if tokens.Load() != 1 {
		t.Fatalf("asked for %d tokens", tokens.Load())
	}
}

func TestTheProxyRefusesWhatIsNotALocalProgram(t *testing.T) {
	var reached atomic.Int32
	local, _ := attachFixture(t, func(http.ResponseWriter, *http.Request) { reached.Add(1) })
	for name, change := range map[string]func(*http.Request){
		"a web page":     func(r *http.Request) { r.Header.Set("Origin", "https://evil.test") },
		"a rebound name": func(r *http.Request) { r.Host = "evil.test" },
	} {
		req, _ := http.NewRequest(http.MethodGet, local.URL+"/gw/api", nil)
		change(req)
		if resp, _ := send(t, req); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
	}
	req, _ := http.NewRequest(http.MethodPost, local.URL+"/gw/api", strings.NewReader(strings.Repeat("a", 8<<20+1)))
	if resp, _ := send(t, req); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("large body: %d", resp.StatusCode)
	}
	if reached.Load() != 0 {
		t.Fatal("the gateway was reached")
	}
}

func TestACallerThatIsNoInstanceIsNotForwarded(t *testing.T) {
	if !Supported {
		t.Skip("not supported on this platform")
	}
	var reached atomic.Int32
	gw := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer gw.Close()
	local := httptest.NewServer(New(Config{Gateway: gw.URL}).Handler())
	defer local.Close()
	req, _ := http.NewRequest(http.MethodGet, local.URL+"/gw/api", nil)
	if resp, body := send(t, req); resp.StatusCode != http.StatusForbidden || reached.Load() != 0 {
		t.Fatalf("pid %d: %d %s", os.Getpid(), resp.StatusCode, body)
	}
}

func TestARedirectIsReturnedAndAStreamArrivesInPieces(t *testing.T) {
	release := make(chan struct{})
	local, _ := attachFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "https://elsewhere.test/", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		<-release
	})
	defer close(release)
	req, _ := http.NewRequest(http.MethodGet, local.URL+"/gw/moved", nil)
	if resp, _ := send(t, req); resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "https://elsewhere.test/" {
		t.Fatalf("%d", resp.StatusCode)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Get(local.URL + "/gw/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// The gateway has not finished, so this only returns if the first piece was passed on.
	if line, err := bufio.NewReader(resp.Body).ReadString('\n'); line != "first\n" {
		t.Fatalf("%q %v", line, err)
	}
}

func TestWithNoGatewayTheProxySaysSo(t *testing.T) {
	local := httptest.NewServer(New(Config{}).Handler())
	defer local.Close()
	req, _ := http.NewRequest(http.MethodGet, local.URL+"/gw/api", nil)
	if resp, body := send(t, req); resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "--gateway") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}
