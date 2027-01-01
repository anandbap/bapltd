package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/authority"
	"bap-controlplane/internal/evidence"
	"bap-controlplane/internal/resourceguard"
	"bap-controlplane/internal/workload"
	proto "bap-controlplane/pkg/workloadproto"

	_ "modernc.org/sqlite"
)

func doManagedReq(t *testing.T, ts *httptest.Server, method, path, adminToken string, body any) (int, []byte) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, ts.URL+path, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if adminToken != "" {
		req.Header.Set("Authorization", "Bearer "+adminToken)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var raw bytes.Buffer
	_, _ = raw.ReadFrom(resp.Body)
	return resp.StatusCode, raw.Bytes()
}

func TestManagedWorkloadEndToEnd(t *testing.T) {
	s := NewServer(nil, nil, nil, nil, nil)
	s.adminToken = "managed-admin-secret"
	ts := httptest.NewServer(s.mux)
	defer ts.Close()

	// 1. Fetch issuer public key (unauthenticated discovery)
	code, raw := doManagedReq(t, ts, http.MethodGet, "/api/v1/managed/pubkey", "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /pubkey status=%d body=%s", code, raw)
	}
	var pubResp struct {
		IssuerID  string `json:"issuer_id"`
		PublicKey []byte `json:"public_key"`
	}
	if err := json.Unmarshal(raw, &pubResp); err != nil {
		t.Fatal(err)
	}
	issuerPubAny, err := proto.ParsePublicKey(pubResp.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub := issuerPubAny.(ed25519.PublicKey)

	// Admin endpoints must reject unauthenticated callers.
	code, _ = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/definitions", "", map[string]string{"name": "x"})
	if code != http.StatusUnauthorized && code != http.StatusForbidden {
		t.Fatalf("expected 401/403 without admin token, got %d", code)
	}

	// 2. Approve agent definition
	execHash := proto.Digest([]byte("order-agent-binary-v1"))
	profileDigest := proto.Digest([]byte("profile-v1"))
	def := workload.Definition{
		Name:             "order-agent",
		Version:          "1.0.0",
		ExecutableHashes: []string{execHash},
		ProfileDigests:   []string{profileDigest},
		ApprovedBy:       "secops@bap.internal",
		Ceiling: []authority.Rule{{
			Operation: "orders.write",
			Resource:  "orders://orders-api/*",
			MaxTTL:    10 * time.Minute,
			MaxUses:   5,
		}},
	}
	code, raw = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/definitions", "managed-admin-secret", def)
	if code != http.StatusCreated {
		t.Fatalf("POST /definitions status=%d body=%s", code, raw)
	}

	// 3. Enroll host launcher key
	launcherPub, launcherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	launcherPKIX, err := proto.MarshalPublicKey(launcherPub)
	if err != nil {
		t.Fatal(err)
	}
	code, raw = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/hosts", "managed-admin-secret", map[string]any{
		"host_id":             "host-1",
		"launcher_public_key": launcherPKIX,
	})
	if code != http.StatusCreated {
		t.Fatalf("POST /hosts status=%d body=%s", code, raw)
	}

	// 4. Challenge + Attested registration (and negative tampered binary check)
	code, raw = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/challenge", "", map[string]string{"host_id": "host-1"})
	if code != http.StatusOK {
		t.Fatalf("POST /challenge status=%d body=%s", code, raw)
	}
	var chalResp struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(raw, &chalResp)

	_, instancePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	instancePKIX, err := proto.MarshalPublicKey(instancePriv.Public())
	if err != nil {
		t.Fatal(err)
	}

	tamperedAtt, err := proto.Sign(launcherPriv, proto.KindAttestation, proto.Attestation{
		HostID:         "host-1",
		InstanceID:     "inst-1",
		Definition:     "order-agent",
		Version:        "1.0.0",
		ExecutableHash: proto.Digest([]byte("tampered")),
		ProfileDigest:  profileDigest,
		PublicKey:      instancePKIX,
		Nonce:          chalResp.Nonce,
		ObservedAt:     time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	code, _ = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/register", "", map[string]string{"attestation": tamperedAtt})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for tampered attestation, got %d", code)
	}

	// Fresh challenge for valid registration
	code, raw = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/challenge", "", map[string]string{"host_id": "host-1"})
	if code != http.StatusOK {
		t.Fatalf("POST /challenge 2 status=%d body=%s", code, raw)
	}
	_ = json.Unmarshal(raw, &chalResp)

	validAtt, err := proto.Sign(launcherPriv, proto.KindAttestation, proto.Attestation{
		HostID:         "host-1",
		InstanceID:     "inst-1",
		Definition:     "order-agent",
		Version:        "1.0.0",
		ExecutableHash: execHash,
		ProfileDigest:  profileDigest,
		PublicKey:      instancePKIX,
		Nonce:          chalResp.Nonce,
		ObservedAt:     time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	code, raw = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/register", "", map[string]string{"attestation": validAtt})
	if code != http.StatusOK {
		t.Fatalf("POST /register status=%d body=%s", code, raw)
	}
	var regResp struct {
		Credential string `json:"credential"`
	}
	_ = json.Unmarshal(raw, &regResp)
	cred := regResp.Credential

	// 5. Renew credential with PoP (and reject wrong key)
	_, roguePriv, _ := ed25519.GenerateKey(rand.Reader)
	badRenewProof, _ := proto.Sign(roguePriv, proto.KindCallProof, proto.CallProof{
		InstanceID: "inst-1",
		Purpose:    proto.PurposeRenew,
		Nonce:      proto.NewID("nonce"),
		IssuedAt:   time.Now().UTC(),
	})
	code, _ = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/renew", "", map[string]string{
		"credential": cred,
		"proof":      badRenewProof,
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong PoP key on renew, got %d", code)
	}

	goodRenewProof, _ := proto.Sign(instancePriv, proto.KindCallProof, proto.CallProof{
		InstanceID: "inst-1",
		Purpose:    proto.PurposeRenew,
		BodyDigest: proto.Digest(nil),
		Nonce:      proto.NewID("nonce"),
		IssuedAt:   time.Now().UTC(),
	})
	code, raw = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/renew", "", map[string]string{
		"credential": cred,
		"proof":      goodRenewProof,
	})
	if code != http.StatusOK {
		t.Fatalf("POST /renew status=%d body=%s", code, raw)
	}
	_ = json.Unmarshal(raw, &regResp)
	cred = regResp.Credential

	// 6. Delegate narrower scope (only orders/acct-1/*) and set resource policy requiring approval
	code, raw = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/delegations", "managed-admin-secret", authority.Delegation{
		InstanceID: "inst-1",
		Delegator:  "alice@bap.internal",
		ExpiresAt:  time.Now().UTC().Add(10 * time.Minute),
		Rules: []authority.Rule{{
			Operation: "orders.write",
			Resource:  "orders://orders-api/acct-1/*",
			MaxTTL:    10 * time.Minute,
			MaxUses:   3,
		}},
	})
	if code != http.StatusOK {
		t.Fatalf("POST /delegations status=%d body=%s", code, raw)
	}

	code, raw = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/policies", "managed-admin-secret", map[string]any{
		"audience": "orders-api",
		"rules": []authority.Rule{{
			Operation:        "orders.write",
			Resource:         "orders://orders-api/*",
			MaxTTL:           10 * time.Minute,
			MaxUses:          5,
			RequiresApproval: true,
		}},
	})
	if code != http.StatusOK {
		t.Fatalf("POST /policies status=%d body=%s", code, raw)
	}

	// 7. Authorize request -> initially requires approval
	authReq := authority.Request{
		SchemaVersion: authority.SchemaVersion,
		InstanceID:    "inst-1",
		Delegator:     "alice@bap.internal",
		Justification: "Create order for acct-1",
		Intent: &authority.Intent{
			Operation: "orders.write",
			Resource:  "orders://orders-api/acct-1/order-1",
		},
		Requested: authority.Requested{
			Operations: []string{"orders.write"},
			Resource:   "orders://orders-api/acct-1/*",
			TTL:        5 * time.Minute,
			MaxUses:    2,
		},
	}
	callBytes, _ := json.Marshal(workload.AuthorizeCall{Audience: "orders-api", Request: authReq})
	authProof, _ := proto.Sign(instancePriv, proto.KindCallProof, proto.CallProof{
		InstanceID: "inst-1",
		Purpose:    proto.PurposeAuthorize,
		BodyDigest: proto.Digest(callBytes),
		Nonce:      proto.NewID("nonce"),
		IssuedAt:   time.Now().UTC(),
	})
	code, raw = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/authorize", "", map[string]any{
		"credential": cred,
		"proof":      authProof,
		"audience":   "orders-api",
		"request":    authReq,
	})
	if code != http.StatusOK {
		t.Fatalf("POST /authorize 1 status=%d body=%s", code, raw)
	}
	var authRes workload.AuthorizeResult
	_ = json.Unmarshal(raw, &authRes)
	if authRes.Decision.Outcome != authority.RequireApproval || authRes.Grant != "" {
		t.Fatalf("expected require_approval without grant, got %+v", authRes)
	}

	// 8. Admin approves decision, then re-authorize -> gets signed grant
	code, raw = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/approvals", "managed-admin-secret", map[string]any{
		"decision_id": authRes.DecisionID,
		"approver":    "lead@bap.internal",
		"ttl_seconds": 300,
	})
	if code != http.StatusOK {
		t.Fatalf("POST /approvals status=%d body=%s", code, raw)
	}

	authProof2, _ := proto.Sign(instancePriv, proto.KindCallProof, proto.CallProof{
		InstanceID: "inst-1",
		Purpose:    proto.PurposeAuthorize,
		BodyDigest: proto.Digest(callBytes),
		Nonce:      proto.NewID("nonce"),
		IssuedAt:   time.Now().UTC(),
	})
	code, raw = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/authorize", "", map[string]any{
		"credential": cred,
		"proof":      authProof2,
		"audience":   "orders-api",
		"request":    authReq,
	})
	if code != http.StatusOK {
		t.Fatalf("POST /authorize 2 status=%d body=%s", code, raw)
	}
	_ = json.Unmarshal(raw, &authRes)
	if authRes.Grant == "" {
		t.Fatalf("expected signed grant after approval, got %+v", authRes)
	}

	var grantPayload proto.Grant
	if err := proto.Open(issuerPub, proto.KindGrant, authRes.Grant, &grantPayload); err != nil {
		t.Fatalf("grant verification failed: %v", err)
	}

	// 9. Enforce at real resourceguard.Guard backed by SQLite + live /api/v1/managed/status
	rgDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	rgDB.SetMaxOpenConns(1)
	defer rgDB.Close()

	_, rgPriv, _ := ed25519.GenerateKey(rand.Reader)
	rgPKIX, _ := proto.MarshalPublicKey(rgPriv.Public())
	committedCount := 0
	guard, err := resourceguard.New(resourceguard.Config{
		Audience:  "orders-api",
		Issuer:    pubResp.IssuerID,
		IssuerKey: issuerPub,
		Key:       rgPriv,
		DB:        rgDB,
		Status: func(ctx context.Context) (string, error) {
			c, body := doManagedReq(t, ts, http.MethodGet, "/api/v1/managed/status", "managed-admin-secret", nil)
			if c != http.StatusOK {
				return "", http.ErrHandlerTimeout
			}
			var sr struct {
				Status string `json:"status"`
			}
			_ = json.Unmarshal(body, &sr)
			return sr.Status, nil
		},
		Apply: func(ctx context.Context, tx *sql.Tx, w resourceguard.Write) (string, error) {
			committedCount++
			return "created", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	writeBody := []byte(`{"item":"widget","qty":1}`)

	// Wrong proof key must be denied.
	rogueWriteProof, _ := proto.Sign(roguePriv, proto.KindWriteProof, proto.WriteProof{
		GrantDigest:    proto.Digest([]byte(authRes.Grant)),
		Audience:       "orders-api",
		Operation:      "orders.write",
		Resource:       "orders://orders-api/acct-1/order-1",
		IdempotencyKey: "idem-bad-key",
		BodyDigest:     proto.Digest(writeBody),
		IssuedAt:       time.Now().UTC(),
	})
	if _, err := guard.Execute(ctx, resourceguard.Write{
		Grant:          authRes.Grant,
		Proof:          rogueWriteProof,
		Operation:      "orders.write",
		Resource:       "orders://orders-api/acct-1/order-1",
		IdempotencyKey: "idem-bad-key",
		Body:           writeBody,
	}); err == nil || !strings.Contains(err.Error(), resourceguard.ReasonInvalidProof) {
		t.Fatalf("expected invalid proof denial, got %v", err)
	}

	// Out-of-scope resource (acct-2) must be denied.
	oosProof, _ := proto.Sign(instancePriv, proto.KindWriteProof, proto.WriteProof{
		GrantDigest:    proto.Digest([]byte(authRes.Grant)),
		Audience:       "orders-api",
		Operation:      "orders.write",
		Resource:       "orders://orders-api/acct-2/order-9",
		IdempotencyKey: "idem-oos",
		BodyDigest:     proto.Digest(writeBody),
		IssuedAt:       time.Now().UTC(),
	})
	if _, err := guard.Execute(ctx, resourceguard.Write{
		Grant:          authRes.Grant,
		Proof:          oosProof,
		Operation:      "orders.write",
		Resource:       "orders://orders-api/acct-2/order-9",
		IdempotencyKey: "idem-oos",
		Body:           writeBody,
	}); err == nil || !strings.Contains(err.Error(), resourceguard.ReasonOutsideScope) {
		t.Fatalf("expected out_of_scope denial, got %v", err)
	}

	// Valid PoP write succeeds and is idempotent on retry.
	goodWriteProof, _ := proto.Sign(instancePriv, proto.KindWriteProof, proto.WriteProof{
		GrantDigest:    proto.Digest([]byte(authRes.Grant)),
		Audience:       "orders-api",
		Operation:      "orders.write",
		Resource:       "orders://orders-api/acct-1/order-1",
		IdempotencyKey: "idem-1",
		BodyDigest:     proto.Digest(writeBody),
		IssuedAt:       time.Now().UTC(),
	})
	out1, err := guard.Execute(ctx, resourceguard.Write{
		Grant:          authRes.Grant,
		Proof:          goodWriteProof,
		Operation:      "orders.write",
		Resource:       "orders://orders-api/acct-1/order-1",
		IdempotencyKey: "idem-1",
		Body:           writeBody,
	})
	if err != nil || out1.Replayed || out1.Receipt == "" {
		t.Fatalf("expected committed outcome, got out=%+v err=%v", out1, err)
	}
	out2, err := guard.Execute(ctx, resourceguard.Write{
		Grant:          authRes.Grant,
		Proof:          goodWriteProof,
		Operation:      "orders.write",
		Resource:       "orders://orders-api/acct-1/order-1",
		IdempotencyKey: "idem-1",
		Body:           writeBody,
	})
	if err != nil || !out2.Replayed || out2.Receipt != out1.Receipt {
		t.Fatalf("expected idempotent replay with same receipt, got out=%+v err=%v", out2, err)
	}
	if committedCount != 1 {
		t.Fatalf("expected Apply to run once, ran %d times", committedCount)
	}

	// 10. Revoke grant via HTTP -> new write is denied as revoked.
	code, raw = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/grants/revoke", "managed-admin-secret", map[string]string{
		"grant_id": grantPayload.GrantID,
		"reason":   "test revocation",
	})
	if code != http.StatusOK {
		t.Fatalf("POST /grants/revoke status=%d body=%s", code, raw)
	}
	revokedProof, _ := proto.Sign(instancePriv, proto.KindWriteProof, proto.WriteProof{
		GrantDigest:    proto.Digest([]byte(authRes.Grant)),
		Audience:       "orders-api",
		Operation:      "orders.write",
		Resource:       "orders://orders-api/acct-1/order-1",
		IdempotencyKey: "idem-2",
		BodyDigest:     proto.Digest(writeBody),
		IssuedAt:       time.Now().UTC(),
	})
	if _, err := guard.Execute(ctx, resourceguard.Write{
		Grant:          authRes.Grant,
		Proof:          revokedProof,
		Operation:      "orders.write",
		Resource:       "orders://orders-api/acct-1/order-1",
		IdempotencyKey: "idem-2",
		Body:           writeBody,
	}); err == nil || !strings.Contains(err.Error(), resourceguard.ReasonRevoked) {
		t.Fatalf("expected revoked denial after grant revocation, got %v", err)
	}

	// 11. Reconcile evidence across issuer + resource guard via HTTP
	rgEvents, err := guard.Events(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// A key nobody enrolled cannot vouch for a receipt.
	unenrolled, _ := doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/evidence/reconcile", "managed-admin-secret", map[string]any{
		"resource_keys": map[string][]byte{guard.Observer(): rgPKIX},
	})
	if unenrolled != http.StatusBadRequest {
		t.Fatalf("reconcile with an unenrolled key status=%d, want 400", unenrolled)
	}
	code, raw = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/resource-keys", "managed-admin-secret", map[string]any{
		"observer":   guard.Observer(),
		"public_key": rgPKIX,
	})
	if code != http.StatusCreated {
		t.Fatalf("POST /resource-keys status=%d body=%s", code, raw)
	}
	code, raw = doManagedReq(t, ts, http.MethodPost, "/api/v1/managed/evidence/reconcile", "managed-admin-secret", map[string]any{
		"include_issuer": true,
		"streams": []evidence.Stream{{
			Observer: guard.Observer(),
			Events:   rgEvents,
		}},
		"resource_keys": map[string][]byte{
			guard.Observer(): rgPKIX,
		},
	})
	if code != http.StatusOK {
		t.Fatalf("POST /evidence/reconcile status=%d body=%s", code, raw)
	}
	var report evidence.Report
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if !report.Consistent {
		t.Fatalf("expected consistent evidence report, got %+v", report)
	}
	_ = crypto.Hash(0)
}
