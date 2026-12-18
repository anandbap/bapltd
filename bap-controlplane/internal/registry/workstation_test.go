package registry

import (
	"sync"
	"testing"
	"time"

	"bap-controlplane/pkg/types"
)

func workstationFixture() types.RegisteredAgent {
	return types.RegisteredAgent{
		AppID: "workstation-laptop", Hostname: "dev-laptop",
		UserEmail: "alice@example.test", EnrolledBinaryHash: "release-one",
		PermittedScopes: []string{"cli:exec"}, Groups: []string{"developers"},
	}
}

func TestWorkstationReloginPreservesIdentityAndRefreshesMetadata(t *testing.T) {
	s := NewStore("test")
	req := workstationFixture()
	first, err := s.EnrollWorkstation(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Deregister(first.AgentID); err != nil {
		t.Fatal(err)
	}
	req.EnrolledBinaryHash = "release-two"
	req.AppID = "workstation-desktop"
	req.DeviceType = "desktop"
	req.UserEmail = "ALICE@example.test"
	req.Hostname = "DEV-LAPTOP"
	req.Groups = []string{"engineering"}
	second, err := s.EnrollWorkstation(req)
	if err != nil {
		t.Fatal(err)
	}
	if first.AgentID != second.AgentID || first.InstanceID != second.InstanceID ||
		first.SPIFFEID != second.SPIFFEID || !first.CreatedAt.Equal(second.CreatedAt) {
		t.Fatal("relogin replaced the workstation identity")
	}
	if len(s.List()) != 1 || second.Status != types.StatusActive || second.RevokedAt != nil ||
		second.EnrolledBinaryHash != "release-two" || second.DeviceType != "desktop" || second.Groups[0] != "engineering" {
		t.Fatal("relogin did not refresh the canonical workstation")
	}
	if s.WorkstationBlocked(second.InstanceID, second.AppID, true) {
		t.Fatal("re-enrolled workstation is still blocked")
	}
}

func TestConcurrentWorkstationEnrollmentCreatesOneRecord(t *testing.T) {
	s := NewStore("test")
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.EnrollWorkstation(workstationFixture()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if len(s.List()) != 1 {
		t.Fatal("concurrent login created duplicates")
	}
}

func TestWorkstationLoginCannotClearAdministrativeRestrictions(t *testing.T) {
	for _, status := range []types.AgentStatus{types.StatusRevoked, types.StatusQuarantined} {
		t.Run(string(status), func(t *testing.T) {
			s := NewStore("test")
			a, err := s.EnrollWorkstation(workstationFixture())
			if err != nil {
				t.Fatal(err)
			}
			if status == types.StatusRevoked {
				err = s.Revoke(a.AgentID)
			} else {
				_, err = s.QuarantineTarget(a.AgentID, "test")
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.EnrollWorkstation(workstationFixture()); err == nil {
				t.Fatal("login cleared an administrative restriction")
			}
		})
	}
}

func TestWorkstationLoginKeepsDistinctOwnersHostsAndApps(t *testing.T) {
	for _, field := range []string{"owner", "host", "app", "missing-host"} {
		t.Run(field, func(t *testing.T) {
			s := NewStore("test")
			req := workstationFixture()
			if _, err := s.EnrollWorkstation(req); err != nil {
				t.Fatal(err)
			}
			switch field {
			case "owner":
				req.UserEmail = "bob@example.test"
			case "host":
				req.Hostname = "other-laptop"
			case "app":
				req.AppID = "unrelated-service"
			case "missing-host":
				req.Hostname = ""
			}
			if _, err := s.EnrollWorkstation(req); err != nil {
				t.Fatal(err)
			}
			if len(s.List()) != 2 {
				t.Fatal("distinct workstation registrations merged")
			}
		})
	}
}

func TestWorkstationLoginSupersedesHistoricalDuplicates(t *testing.T) {
	s := NewStore("test")
	req := workstationFixture()
	first, err := s.EnrollWorkstation(req)
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := s.PreRegister(types.PreRegisterRequest{AppID: req.AppID, OwnerEmail: req.UserEmail})
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err = s.EnrollWithClaims(duplicate.AgentID, "old-binary", "", req.Hostname, "windows", "amd64", "old-instance",
		req.UserEmail, "", nil, "oidc", "google")
	if err != nil {
		t.Fatal(err)
	}
	// Establish age explicitly: Windows clock resolution can give adjacent
	// registrations equal timestamps, invoking the agent-ID tie breaker.
	s.mu.Lock()
	s.agents[duplicate.AgentID].CreatedAt = first.CreatedAt.Add(time.Second)
	s.mu.Unlock()
	current, err := s.EnrollWorkstation(req)
	if err != nil {
		t.Fatal(err)
	}
	if current.AgentID != first.AgentID {
		t.Fatalf("expected oldest registration %s, got %s", first.AgentID, current.AgentID)
	}
	if listed, visible := len(s.List()), len(s.ListVisible(time.Hour, nil)); listed != 1 || visible != 1 {
		t.Fatalf("historical duplicate remains visible: listed=%d visible=%d", listed, visible)
	}
	old, err := s.Get(duplicate.AgentID)
	if err != nil || old.SupersededBy != current.AgentID || old.Status != types.StatusDeregistered {
		t.Fatal("duplicate identity was not retained as a tombstone")
	}
	if !s.WorkstationBlocked("old-instance", req.AppID, false) {
		t.Fatal("superseded identity can still report")
	}
	// An old client retry must not create another visible workstation row.
	s.EnsureSessionAgent(req.AppID, "old-instance", "", req.UserEmail, req.Hostname)
	if len(s.List()) != 1 {
		t.Fatal("old session recreated a duplicate")
	}
}

func TestWorkstationDuplicateTimestampTieIsDeterministic(t *testing.T) {
	s := NewStore("test")
	req := workstationFixture()
	created := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	s.mu.Lock()
	for _, id := range []string{"agent-b", "agent-a"} {
		s.agents[id] = &types.RegisteredAgent{
			AgentID: id, AppID: req.AppID, Hostname: req.Hostname,
			UserEmail: req.UserEmail, InstanceID: id + "-instance",
			Status: types.StatusActive, CreatedAt: created,
		}
	}
	s.mu.Unlock()
	// Repeat selection to cover map iteration order and already-superseded
	// records without relying on wall-clock precision or randomly generated IDs.
	for i := 0; i < 20; i++ {
		current, err := s.EnrollWorkstation(req)
		if err != nil {
			t.Fatal(err)
		}
		if current.AgentID != "agent-a" || len(s.List()) != 1 {
			t.Fatalf("timestamp tie selected an inconsistent primary: %s", current.AgentID)
		}
	}
}

func TestWorkstationLoginPromotesRecoveredIdentity(t *testing.T) {
	s := NewStore("test")
	req := workstationFixture()
	recovered := s.EnsureSessionAgent(req.AppID, "recovered-instance", "", req.UserEmail, req.Hostname)
	current, err := s.EnrollWorkstation(req)
	if err != nil {
		t.Fatal(err)
	}
	if current.AgentID != recovered.AgentID || current.RecoveryOnly || len(current.PermittedScopes) == 0 || len(s.List()) != 1 {
		t.Fatal("verified login did not promote the recovered workstation")
	}
}

func TestWorkstationLoginPromotesRecoveredIdentityWithoutHostname(t *testing.T) {
	s := NewStore("test")
	req := workstationFixture()
	req.Hostname = "DESKTOP-E63V3UH"
	// Mirrors handleAuditIngest calling EnsureSessionAgent with hostname == "" after server restart.
	instanceID := deterministicInstanceID(req.Hostname, req.UserEmail)
	recovered := s.EnsureSessionAgent(req.AppID, instanceID, "", req.UserEmail, "")
	current, err := s.EnrollWorkstation(req)
	if err != nil {
		t.Fatal(err)
	}
	if current.AgentID != recovered.AgentID || current.InstanceID != instanceID || current.RecoveryOnly || len(s.List()) != 1 {
		t.Fatalf("force login created duplicate instead of promoting recovered workstation: recovered=%s current=%s list=%d",
			recovered.AgentID, current.AgentID, len(s.List()))
	}
}

func TestWorkstationForceLoginWithDifferentIdentitySupersedesOldOnSameProofKey(t *testing.T) {
	s := NewStore("test")
	req := workstationFixture()
	req.Hostname = "DESKTOP-E63V3UH"
	req.PublicKey = "machine-proof-key-1"
	req.UserEmail = "alice@github.test"
	first, err := s.EnrollWorkstation(req)
	if err != nil {
		t.Fatal(err)
	}

	// Same physical laptop (same Hostname + same persistent PublicKey) logs in under a new IdP/email.
	req.UserEmail = "alice@google.test"
	second, err := s.EnrollWorkstation(req)
	if err != nil {
		t.Fatal(err)
	}
	if second.AgentID == first.AgentID || second.InstanceID == first.InstanceID {
		t.Fatalf("expected distinct identity for new user email, got same agent=%s instance=%s", second.AgentID, second.InstanceID)
	}
	if len(s.List()) != 1 {
		t.Fatalf("expected only 1 active workstation for DESKTOP-E63V3UH, got %d", len(s.List()))
	}
	old, err := s.Get(first.AgentID)
	if err != nil || old.Status != types.StatusDeregistered || old.SupersededBy != second.AgentID {
		t.Fatalf("expected old registration to be superseded by %s, got %+v", second.AgentID, old)
	}
}

// An approved sign-in binds the proof key the client sent (ADR-012); a later
// sign-in without one keeps it, so grants stay bound to the workstation.
func TestWorkstationLoginBindsTheProofKey(t *testing.T) {
	s := NewStore("test")
	req := workstationFixture()
	req.PublicKey = "first-key"
	first, err := s.EnrollWorkstation(req)
	if err != nil || first.PublicKey != "first-key" {
		t.Fatalf("first login: %v, key %q", err, first.PublicKey)
	}
	req.PublicKey = ""
	kept, err := s.EnrollWorkstation(req)
	if err != nil || kept.PublicKey != "first-key" {
		t.Fatalf("login without a key: %v, key %q", err, kept.PublicKey)
	}
	req.PublicKey = "rotated-key"
	rotated, err := s.EnrollWorkstation(req)
	if err != nil || rotated.PublicKey != "rotated-key" || rotated.AgentID != first.AgentID {
		t.Fatalf("login with a new key: %v, key %q", err, rotated.PublicKey)
	}
}
