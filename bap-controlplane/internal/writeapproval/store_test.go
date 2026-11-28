package writeapproval

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func operation() Operation {
	return Operation{Subject: "agent", InstanceID: "machine", SessionID: "session", UserEmail: "dev@example.test",
		Action: "core_banking.transfer", Resource: "/api/v1/core-banking/transfer", Digest: "sha256:" + strings.Repeat("a", 64)}
}

// testStore returns a store whose clock the test moves.
func testStore() (*Store, *time.Time) {
	s := NewStore()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	return s, &now
}

func open(t *testing.T, s *Store, op Operation) Request {
	t.Helper()
	r, err := s.Open(op)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestApprovalAllowsExactlyThatWriteOnce(t *testing.T) {
	s, _ := testStore()
	op := operation()
	first := open(t, s, op)
	if first.Status != Pending || open(t, s, op).ID != first.ID {
		t.Fatalf("asking again made another request: %+v", first)
	}
	if _, err := s.Use(op, "grant-1"); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("pending request was used: %v", err)
	}
	if _, err := s.Decide(first.ID, true, "approver@example.test", 0); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Operation){
		"subject":  func(o *Operation) { o.Subject = "other" },
		"instance": func(o *Operation) { o.InstanceID = "other" },
		"session":  func(o *Operation) { o.SessionID = "other" },
		"user":     func(o *Operation) { o.UserEmail = "other@example.test" },
		"action":   func(o *Operation) { o.Action = "core_banking.write" },
		"resource": func(o *Operation) { o.Resource = "/api/v1/core-banking/other" },
		"body":     func(o *Operation) { o.Digest = "sha256:" + strings.Repeat("b", 64) },
	} {
		other := op
		change(&other)
		if _, err := s.Use(other, "grant-1"); !errors.Is(err, ErrNoApproval) {
			t.Errorf("approval covered another %s: %v", name, err)
		}
	}
	used, err := s.Use(op, "grant-1")
	if err != nil || used.Status != Used || used.GrantID != "grant-1" || used.DecidedBy != "approver@example.test" || used.UsedAt == nil {
		t.Fatalf("use: %+v %v", used, err)
	}
	if _, err := s.Use(op, "grant-2"); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("approval was used twice: %v", err)
	}
	if next := open(t, s, op); next.ID == first.ID || next.Status != Pending {
		t.Fatalf("a repeat of a used write needs a new decision: %+v", next)
	}
}

func TestOnlyOneConcurrentUseSucceeds(t *testing.T) {
	s, _ := testStore()
	r := open(t, s, operation())
	if _, err := s.Decide(r.ID, true, "approver", time.Minute); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.Use(operation(), "grant")
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	succeeded := 0
	for err := range results {
		if err == nil {
			succeeded++
		}
	}
	if succeeded != 1 {
		t.Fatalf("%d uses succeeded", succeeded)
	}
}

func TestExpiry(t *testing.T) {
	s, now := testStore()
	r := open(t, s, operation())
	*now = now.Add(pendingLifetime)
	if got, _ := s.Get(r.ID); got.Status != Expired {
		t.Fatalf("status %s", got.Status)
	}
	if _, err := s.Decide(r.ID, true, "approver", 0); !errors.Is(err, ErrNotPending) {
		t.Fatalf("expired request was decided: %v", err)
	}
	second := open(t, s, operation())
	if second.ID == r.ID {
		t.Fatal("expired request was returned")
	}
	if _, err := s.Decide(second.ID, true, "approver", time.Minute); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Minute)
	if _, err := s.Use(operation(), "grant"); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("expired approval was used: %v", err)
	}
	*now = now.Add(retention + time.Second)
	open(t, s, operation())
	if got := len(s.List()); got != 1 {
		t.Fatalf("old requests kept: %d", got)
	}
}

func TestDenialStandsForAWhile(t *testing.T) {
	s, now := testStore()
	r := open(t, s, operation())
	*now = now.Add(pendingLifetime - time.Second)
	if _, err := s.Decide(r.ID, false, "approver", 0); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(pendingLifetime - time.Second)
	if again := open(t, s, operation()); again.ID != r.ID || again.Status != Denied {
		t.Fatalf("asking again reopened a denial: %+v", again)
	}
	if _, err := s.Use(operation(), "grant"); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("denied write was used: %v", err)
	}
	*now = now.Add(time.Second)
	if again := open(t, s, operation()); again.ID == r.ID || again.Status != Pending {
		t.Fatalf("denial never lapsed: %+v", again)
	}
}

func TestRefusedInput(t *testing.T) {
	s, _ := testStore()
	for name, change := range map[string]func(*Operation){
		"no subject":  func(o *Operation) { o.Subject = " " },
		"no instance": func(o *Operation) { o.InstanceID = "" },
		"no session":  func(o *Operation) { o.SessionID = "" },
		"no action":   func(o *Operation) { o.Action = "" },
		"no resource": func(o *Operation) { o.Resource = "" },
		"no digest":   func(o *Operation) { o.Digest = "" },
		"bad digest":  func(o *Operation) { o.Digest = "sha256:short" },
	} {
		op := operation()
		change(&op)
		if _, err := s.Open(op); !errors.Is(err, ErrIncomplete) {
			t.Errorf("%s: %v", name, err)
		}
	}
	r := open(t, s, operation())
	if _, err := s.Decide(r.ID, true, "  ", 0); !errors.Is(err, ErrApproverRequired) {
		t.Errorf("no approver: %v", err)
	}
	for _, lifetime := range []time.Duration{-time.Second, MaxApprovalLifetime + time.Second} {
		if _, err := s.Decide(r.ID, true, "approver", lifetime); !errors.Is(err, ErrLifetime) {
			t.Errorf("lifetime %s: %v", lifetime, err)
		}
	}
	if _, err := s.Decide("wa-unknown", true, "approver", 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown request: %v", err)
	}
	if _, err := s.Decide(r.ID, false, "approver", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Decide(r.ID, true, "approver", 0); !errors.Is(err, ErrNotPending) {
		t.Errorf("second decision: %v", err)
	}
}

func TestPendingLimitIsPerWorkstation(t *testing.T) {
	s, _ := testStore()
	numbered := func(n int) Operation {
		op := operation()
		op.Resource = fmt.Sprintf("/api/v1/core-banking/%d", n)
		return op
	}
	for i := 0; i < maxPendingPerInstance; i++ {
		open(t, s, numbered(i))
	}
	if _, err := s.Open(numbered(maxPendingPerInstance)); !errors.Is(err, ErrTooManyPending) {
		t.Fatalf("limit not applied: %v", err)
	}
	open(t, s, numbered(0)) // an existing request is still returned
	other := numbered(maxPendingPerInstance)
	other.InstanceID = "another-machine"
	open(t, s, other)
}

func TestCheckpointKeepsDecisions(t *testing.T) {
	s, now := testStore()
	spent := operation()
	r := open(t, s, spent)
	if _, err := s.Decide(r.ID, true, "approver", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Use(spent, "grant"); err != nil {
		t.Fatal(err)
	}
	waiting := operation()
	waiting.Digest = "sha256:" + strings.Repeat("c", 64)
	w := open(t, s, waiting)
	if _, err := s.Decide(w.ID, true, "approver", 0); err != nil {
		t.Fatal(err)
	}
	raw, err := s.MarshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	restored := NewStore()
	restored.now = func() time.Time { return *now }
	if err := restored.RestoreCheckpoint(raw); err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Use(spent, "grant-again"); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("a used approval came back: %v", err)
	}
	if _, err := restored.Use(waiting, "grant-2"); err != nil {
		t.Fatalf("approval lost: %v", err)
	}
	for _, bad := range []string{`{}`, `{"Requests":{"wa-1":null}}`, `{"Requests":{"wa-1":{"id":"wa-2"}}}`} {
		if err := restored.RestoreCheckpoint([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestReturnedRequestsAreCopies(t *testing.T) {
	s, _ := testStore()
	r := open(t, s, operation())
	decided, err := s.Decide(r.ID, true, "approver", 0)
	if err != nil {
		t.Fatal(err)
	}
	*decided.DecidedAt = time.Time{}
	decided.Status = Denied
	if got, _ := s.Get(r.ID); got.Status != Approved || got.DecidedAt.IsZero() {
		t.Fatalf("a caller changed the store: %+v", got)
	}
}
