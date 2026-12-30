package passkey

import (
	"errors"
	"testing"
	"time"
)

func testStore(t *testing.T) (*Store, func(Request) Record, Key) {
	t.Helper()
	private, key := testKey(t)
	s := NewStore()
	s.now = func() time.Time { return time.Date(2026, 12, 29, 10, 1, 0, 0, time.UTC) }
	if err := s.Add(Credential{Key: key}); err != nil {
		t.Fatal(err)
	}
	return s, func(r Request) Record { return sign(t, private, r, verified, testRPID, testOrigin, "webauthn.get") }, key
}

func TestRevokedKeyIsNotReturned(t *testing.T) {
	s, answer, key := testStore(t)
	rec := answer(testRequest())
	if err := s.Pending(rec.Request, rec.Nonce); err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke(key.CredentialID, "admin@example.test"); err != nil {
		t.Fatal(err)
	}
	if keys := s.KeysFor(key.User); len(keys) != 0 {
		t.Fatalf("keys after revocation: %d", len(keys))
	}
	if err := s.Complete(rec); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("a revoked key approved: %v", err)
	}
	if err := s.Add(Credential{Key: key}); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("a revoked credential was enrolled again: %v", err)
	}
}

func TestUserMatchIgnoresCase(t *testing.T) {
	s, _, _ := testStore(t)
	if len(s.KeysFor("DEV@Example.Test")) != 1 {
		t.Fatal("the key was not found under another spelling")
	}
}

func TestPendingCompletesOnce(t *testing.T) {
	s, answer, _ := testStore(t)
	rec := answer(testRequest())
	if err := s.Pending(rec.Request, rec.Nonce); err != nil {
		t.Fatal(err)
	}
	changed := testRequest()
	changed.Command = "something else"
	if err := s.Complete(answer(changed)); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("a record for another command: %v", err)
	}
	if err := s.Complete(rec); err != nil {
		t.Fatal(err)
	}
	if err := s.Complete(rec); !errors.Is(err, ErrNotPending) {
		t.Fatalf("a second completion: %v", err)
	}
	got, ok := s.Get(rec.Request.RequestID)
	if !ok || got.Status != StatusApproved || got.Record == nil || s.List()[0].LastUsedAt == nil {
		t.Fatalf("after approval: %+v", got)
	}
}

func TestExpiredPendingCannotComplete(t *testing.T) {
	s, answer, _ := testStore(t)
	rec := answer(testRequest())
	if err := s.Pending(rec.Request, rec.Nonce); err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Date(2026, 12, 29, 10, 5, 0, 0, time.UTC) }
	if err := s.Complete(rec); !errors.Is(err, ErrNotPending) {
		t.Fatalf("expired: %v", err)
	}
	if got, _ := s.Get(rec.Request.RequestID); got.Status != StatusExpired {
		t.Fatalf("status %q", got.Status)
	}
}

func TestCheckpointKeepsPasskeys(t *testing.T) {
	s, answer, key := testStore(t)
	rec := answer(testRequest())
	if err := s.Pending(rec.Request, rec.Nonce); err != nil {
		t.Fatal(err)
	}
	raw, err := s.MarshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	restored := NewStore()
	restored.now = s.now
	if err := restored.RestoreCheckpoint(raw); err != nil {
		t.Fatal(err)
	}
	if len(restored.KeysFor(key.User)) != 1 {
		t.Fatal("the key was lost")
	}
	if err := restored.Complete(rec); err != nil {
		t.Fatal(err)
	}
	if err := restored.RestoreCheckpoint([]byte(`{}`)); err == nil {
		t.Fatal("an empty checkpoint was accepted")
	}
}
