package api

import (
	"sync/atomic"
	"net/http/httptest"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/otc"
	"bap-controlplane/internal/policy"
	"bap-controlplane/internal/registry"
	"bap-controlplane/internal/session"
)

func durableFixture(t *testing.T, dir string) *Server {
	t.Helper()
	sessions, err := session.NewStoreWithDB(filepath.Join(dir, "authority.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sessions.Close() })
	pol := policy.NewStore("permit(principal, action, resource);", "{}")
	signer, err := policy.LoadOrCreateSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	pol.SetSigner(signer)
	s := NewServer(registry.NewStore("bap.internal"), otc.NewStore(), authz.NewTokenMinter("stable-test-secret-long-enough-for-pilot", time.Minute), pol, nil, sessions)
	s.SetAdminSecurity("admin-secret-test", false)
	if err := s.EnableDurability(true); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDurableAuthorityRestart(t *testing.T) {
	dir := t.TempDir()
	s := durableFixture(t, dir)
	token, _ := enroll(t, s, "developer", "instance", "asset")
	_, rec, _ := recPost(t, s, token, map[string]any{"action": "dev:go:test"})
	if w := settingsCall(s, "POST", adminRecPrefix+"/"+rec.ID+"/approve", map[string]any{"note": "reviewed"}, true); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	sess, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: "frozen-session", AppID: "developer", InstanceID: "instance"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.sessionStore.RevokeTarget(sess.SessionID, "test freeze"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.auditStore.Ingest([]audit.Event{{EventID: "stable-event", SessionID: sess.SessionID, Source: "broker", Decision: "allow", FullCommand: "git status"}}); err != nil {
		t.Fatal(err)
	}
	if w := call(s, "GET", "/health", nil, nil); w.Code != 200 || w.Header().Get("X-BAP-Durability") != "committed" {
		t.Fatal(w.Code, w.Body.String())
	}
	version := s.policyStore.GetBundle().Version
	count := len(s.auditStore.List(0))
	s.sessionStore.Close()
	restarted := durableFixture(t, dir)
	if b := syncBundle(t, restarted, token); b.Version != version || len(b.ApprovedEffects) != 1 {
		t.Fatalf("policy lost: %+v", b)
	}
	if _, err := restarted.workstationIdentity(requestWithBearer(token)); err != nil {
		t.Fatalf("enrollment lost: %v", err)
	}
	if got, err := restarted.sessionStore.Get("frozen-session"); err != nil || got.Status != "revoked" {
		t.Fatalf("freeze lost: %+v %v", got, err)
	}
	if n, err := restarted.auditStore.Ingest([]audit.Event{{EventID: "stable-event"}}); err != nil || n != 0 || len(restarted.auditStore.List(0)) != count {
		t.Fatalf("dedup lost: %d %v", n, err)
	}
	if valid, err := restarted.auditStore.VerifyChain(); !valid {
		t.Fatal(err)
	}
}

func TestDurabilityDoesNotAcknowledgeFailedCommit(t *testing.T) {
	s := durableFixture(t, t.TempDir())
	// Simulate loss of writable durable storage after startup. The request must not return the
	// successful enrollment code produced by the handler, and subsequent work must fail closed.
	if _, err := s.durable.db.Exec(`DROP TABLE authority_checkpoint`); err != nil {
		t.Fatal(err)
	}
	w := settingsCall(s, "POST", "/api/v1/agents/pre-register", map[string]any{"app_id": "test", "agent_name": "test", "owner_email": "owner@example.test"}, true)
	if w.Code != 503 || strings.Contains(w.Body.String(), "LTD-OTC") {
		t.Fatalf("unsafe ack: %d %s", w.Code, w.Body.String())
	}
	if again := call(s, "GET", "/health", nil, nil); again.Code != 503 {
		t.Fatal("poisoned authority remained ready")
	}
}

func TestDurabilityRejectsChangedSigningIdentity(t *testing.T) {
	dir := t.TempDir()
	s := durableFixture(t, dir)
	s.sessionStore.Close()
	sessions, err := session.NewStoreWithDB(filepath.Join(dir, "authority.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sessions.Close()
	other := NewServer(registry.NewStore("bap.internal"), otc.NewStore(), authz.NewTokenMinter("different-key", time.Minute), policy.NewStore("", ""), nil, sessions)
	if err := other.EnableDurability(false); err == nil {
		t.Fatal("changed signing identity accepted")
	}
}

func requestWithBearer(token string) *http.Request {
	r, _ := http.NewRequest("GET", "http://localhost/", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}

func TestDurableCheckpointRejectsCorruption(t *testing.T) {
	dir := t.TempDir()
	s := durableFixture(t, dir)
	if _, err := s.durable.db.Exec(`UPDATE authority_checkpoint SET payload=? WHERE id=1`, json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableDurability(false); err == nil {
		t.Fatal("corrupt checkpoint accepted")
	}
}

// The ephemeral-authority opt-in passes allowInitialize=true; it must only create a new authority when
// no checkpoint exists and must never accept a corrupt one.
func TestInitializeAllowanceStillRejectsCorruptCheckpoint(t *testing.T) {
	dir := t.TempDir()
	s := durableFixture(t, dir)
	if _, err := s.durable.db.Exec(`UPDATE authority_checkpoint SET payload=? WHERE id=1`, json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableDurability(true); err == nil {
		t.Fatal("corrupt checkpoint accepted when initialization was allowed")
	}
}

func TestMissingCheckpointRequiresExplicitInitialization(t *testing.T) {
	sessions, err := session.NewStoreWithDB(filepath.Join(t.TempDir(), "new.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sessions.Close()
	s := NewServer(registry.NewStore("bap.internal"), otc.NewStore(), authz.NewTokenMinter("fixture-key", time.Minute), policy.NewStore("", ""), nil, sessions)
	if err := s.EnableDurability(false); err == nil {
		t.Fatal("missing authority initialized silently")
	}
}

func TestDurabilityFencesASecondWriter(t *testing.T) {
	dir := t.TempDir()
	first := durableFixture(t, dir)
	second := durableFixture(t, dir)
	if w := call(first, "GET", "/health", nil, nil); w.Code != 503 {
		t.Fatal("stale writer acknowledged authority")
	}
	if w := call(second, "GET", "/health", nil, nil); w.Code != 200 {
		t.Fatal("current writer unavailable")
	}
}

func TestDurableAuthorityFollowsAuthenticatedRotation(t *testing.T) {
	dir := t.TempDir()
	first := durableFixture(t, dir)
	next, err := first.policyStore.Signer().RotateTo(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	first.sessionStore.Close()
	sessions, err := session.NewStoreWithDB(filepath.Join(dir, "authority.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sessions.Close()
	pol := policy.NewStore("permit(principal, action, resource);", "{}")
	pol.SetSigner(next)
	restarted := NewServer(registry.NewStore("bap.internal"), otc.NewStore(), authz.NewTokenMinter("stable-test-secret-long-enough-for-pilot", time.Minute), pol, nil, sessions)
	if err := restarted.EnableDurability(false); err != nil {
		t.Fatalf("authenticated rotation refused: %v", err)
	}
}

func TestDurableGroupCommitConcurrentRequests(t *testing.T) {
	dir := t.TempDir()
	s := durableFixture(t, dir)
	startGen := s.durable.generation

	const n = 48
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			w := settingsCall(s, "POST", "/api/v1/agents/pre-register", map[string]any{
				"app_id":      "app-group",
				"agent_name":  "agent-group",
				"owner_email": "owner@example.test",
			}, true)
			if w.Code != http.StatusCreated || w.Header().Get("X-BAP-Durability") != "committed" {
				errs <- fmt.Errorf("req %d: status=%d dur=%q body=%s", idx, w.Code, w.Header().Get("X-BAP-Durability"), w.Body.String())
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	endGen := s.durable.generation
	if endGen <= startGen {
		t.Fatalf("expected generation to advance, start=%d end=%d", startGen, endGen)
	}
	t.Logf("48 concurrent durable pre-register requests committed in %d SQLite transactions", endGen-startGen)
	// Verify all state committed durably and survives restart.
	s.sessionStore.Close()
	restarted := durableFixture(t, dir)
	if restarted.durable.generation < endGen {
		t.Fatalf("restarted generation=%d < committed=%d", restarted.durable.generation, endGen)
	}
}

// Under steady traffic no request may be left serving the others: its own client would time out.
func TestSteadyTrafficStarvesNoRequest(t *testing.T) {
	s := durableFixture(t, t.TempDir())
	handler := s.Handler()
	var slowest atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for range 16 {
		wg.Go(func() {
			for time.Since(start) < 3*time.Second {
				begin := time.Now()
				handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
				for took := int64(time.Since(begin)); ; {
					old := slowest.Load()
					if took <= old || slowest.CompareAndSwap(old, took) {
						break
					}
				}
			}
		})
	}
	wg.Wait()
	if got := time.Duration(slowest.Load()); got > time.Second {
		t.Fatalf("one request took %v", got)
	}
}

// A sign-in in progress is part of the checkpoint: whichever server loads it can finish it.
func TestDeviceSignInSurvivesAReload(t *testing.T) {
	dir := t.TempDir()
	s := durableFixture(t, dir)
	started := settingsCall(s, "POST", "/api/v1/auth/oidc/device-code", map[string]any{"client_id": "test", "app_id": "developer"}, false)
	var code struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
	}
	if err := json.Unmarshal(started.Body.Bytes(), &code); err != nil || code.DeviceCode == "" {
		t.Fatal(started.Code, started.Body.String())
	}
	s.sessionStore.Close()
	s = durableFixture(t, dir)
	if w := settingsCall(s, "POST", "/api/v1/auth/oidc/device-verify", map[string]any{"user_code": code.UserCode, "user_email": "dev@example.com"}, true); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	s.sessionStore.Close()
	s = durableFixture(t, dir)
	if w := settingsCall(s, "POST", "/api/v1/auth/oidc/device-token", map[string]any{"device_code": code.DeviceCode}, false); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
}
