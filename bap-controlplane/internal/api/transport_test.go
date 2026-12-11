package api

import (
	"bytes"
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/tlsutil"
)

type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureLog(t *testing.T) *logBuffer {
	t.Helper()
	captured, previous := &logBuffer{}, log.Writer()
	log.SetOutput(captured)
	t.Cleanup(func() { log.SetOutput(previous) })
	return captured
}

func transportServer(t *testing.T, s *Server, mode string) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.TLS = &tls.Config{}
	tlsutil.ApplyTransport(ts.TLS, mode)
	tlsutil.ReportRefusals(ts.TLS, mode, s.RecordTransportRefusal)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

// transportClient dials a new connection for every request, so that each one handshakes.
func transportClient(ts *httptest.Server, change func(*tls.Config)) *http.Client {
	cfg := ts.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	if change != nil {
		change(cfg)
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
}

func transportGet(t *testing.T, c *http.Client, url string) (*tls.ConnectionState, error) {
	t.Helper()
	resp, err := c.Get(url + "/health")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// A TLS 1.3 session ticket arrives after the handshake: reading the body collects it.
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.TLS, nil
}

func ingestOne(t *testing.T, c *http.Client, url, body string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url+"/api/v1/audit/ingest", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-BAP-Admin-Token", "admin-secret-test")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ingest: HTTP %d", resp.StatusCode)
	}
}

func eventNamed(events []audit.Event, match func(audit.Event) bool) *audit.Event {
	for i := range events {
		if match(events[i]) {
			return &events[i]
		}
	}
	return nil
}

func isRefusal(e audit.Event) bool { return e.Executable == "transport.handshake" }

func TestRequireHybridRefusesAndRecordsClassicalClients(t *testing.T) {
	for name, classical := range map[string]func(*tls.Config){
		"classical group only": func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} },
		"TLS 1.2":              func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 },
	} {
		t.Run(name, func(t *testing.T) {
			logged := captureLog(t)
			dir := t.TempDir()
			s := durableFixture(t, dir)
			ts := transportServer(t, s, tlsutil.RequireHybrid)
			if state, err := transportGet(t, transportClient(ts, classical), ts.URL); err == nil {
				t.Fatalf("classical client accepted with %s", state.CurveID)
			}
			event := eventNamed(s.auditStore.List(0), isRefusal)
			if event == nil || event.Decision != "deny" || !strings.Contains(event.Reason, "require-hybrid") {
				t.Fatalf("refusal not audited: %+v", event)
			}
			if !strings.Contains(logged.String(), "[transport] REFUSED") {
				t.Fatalf("refusal not logged: %s", logged.String())
			}
			// Committed without waiting for a later API request.
			var stored int
			if err := s.durable.db.QueryRow(`SELECT COUNT(*) FROM authority_audit WHERE event_id=?`, event.EventID).Scan(&stored); err != nil || stored != 1 {
				t.Fatalf("refusal not committed: %d %v", stored, err)
			}
			// A repeat within the minute is refused again but adds no event.
			before := len(s.auditStore.List(0))
			if _, err := transportGet(t, transportClient(ts, classical), ts.URL); err == nil {
				t.Fatal("classical client accepted on retry")
			}
			if after := len(s.auditStore.List(0)); after != before {
				t.Fatalf("refusals are not rate limited: %d then %d events", before, after)
			}
		})
	}
}

func TestRequireHybridKeepsTheGroupAcrossResumption(t *testing.T) {
	captureLog(t)
	s := durableFixture(t, t.TempDir())
	ts := transportServer(t, s, tlsutil.RequireHybrid)
	cache := tls.NewLRUClientSessionCache(4)
	client := transportClient(ts, func(c *tls.Config) { c.ClientSessionCache = cache })
	first, err := transportGet(t, client, ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	second, err := transportGet(t, client, ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	if first.DidResume || !second.DidResume {
		t.Fatalf("expected the second connection to resume: %v then %v", first.DidResume, second.DidResume)
	}
	if second.CurveID != tls.X25519MLKEM768 || second.Version != tls.VersionTLS13 {
		t.Fatalf("resumed with %s %s", tls.VersionName(second.Version), second.CurveID)
	}
	// Holding a ticket from a hybrid session does not let a classical key exchange in.
	classical := transportClient(ts, func(c *tls.Config) {
		c.ClientSessionCache, c.CurvePreferences = cache, []tls.CurveID{tls.X25519}
	})
	if _, err := transportGet(t, classical, ts.URL); err == nil {
		t.Fatal("classical resumption accepted")
	}
}

func TestAuditIngestRecordsTheObservedKeyExchange(t *testing.T) {
	s := durableFixture(t, t.TempDir())
	ts := transportServer(t, s, tlsutil.Observe)
	hybrid := transportClient(ts, nil)
	classical := transportClient(ts, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} })
	// A reporter's own claim is replaced by what this process saw.
	ingestOne(t, hybrid, ts.URL, `[{"event_id":"kx-hybrid","decision":"allow","tls_key_exchange":"claimed"}]`)
	ingestOne(t, classical, ts.URL, `[{"event_id":"kx-classical","decision":"allow","tls_key_exchange":"X25519MLKEM768"}]`)

	for id, want := range map[string]string{"kx-hybrid": "X25519MLKEM768", "kx-classical": "X25519"} {
		event := eventNamed(s.auditStore.List(0), func(e audit.Event) bool { return e.EventID == id })
		if event == nil || event.KeyExchange != want || event.HashVersion != 6 {
			t.Fatalf("%s: want %s, got %+v", id, want, event)
		}
	}
	if eventNamed(s.auditStore.List(0), isRefusal) != nil {
		t.Fatal("observe mode refused a classical client")
	}
	if valid, err := s.auditStore.VerifyChain(); !valid {
		t.Fatal(err)
	}
}

func TestAuditIngestWithoutTLSRecordsNoKeyExchange(t *testing.T) {
	s := durableFixture(t, t.TempDir())
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	ingestOne(t, ts.Client(), ts.URL, `[{"event_id":"kx-plain","decision":"allow","tls_key_exchange":"X25519MLKEM768"}]`)
	event := eventNamed(s.auditStore.List(0), func(e audit.Event) bool { return e.EventID == "kx-plain" })
	if event == nil || event.KeyExchange != "" || event.HashVersion != 2 {
		t.Fatalf("a TLS terminator's leg must stay unrecorded: %+v", event)
	}
}

func TestAuditIngestKeepsTheGatewayObservation(t *testing.T) {
	s := durableFixture(t, t.TempDir())
	token := strings.Repeat("g", 32)
	if err := s.SetTelemetrySecurity(token); err != nil {
		t.Fatal(err)
	}
	w := call(s, http.MethodPost, "/api/v1/audit/ingest", []audit.Event{{EventID: "kx-gateway", Decision: "allow", KeyExchange: "SecP256r1MLKEM768"}},
		map[string]string{"Authorization": "Bearer " + token})
	if w.Code != http.StatusOK {
		t.Fatalf("ingest: %d %s", w.Code, w.Body.String())
	}
	event := eventNamed(s.auditStore.List(0), func(e audit.Event) bool { return e.EventID == "kx-gateway" })
	if event == nil || event.KeyExchange != "SecP256r1MLKEM768" || event.ReportingLayer != "gateway" {
		t.Fatalf("gateway observation lost: %+v", event)
	}
}
