package tenancy

import (
	"strings"
	"testing"
	"time"

	"bap-layers"
)

func level(l layers.Level) *layers.Level { return &l }

func TestAnEnclaveEditStaysInsideTheRealm(t *testing.T) {
	s := New()
	payments := addEnclave(t, s, "payments")
	realm := s.Realm().ID
	if err := s.EditRealm(map[string]*layers.RealmRule{
		layers.ControlInterpreters: {Level: layers.Passkey, Mode: layers.ModeDefault, Floor: layers.Typed},
	}); err != nil {
		t.Fatal(err)
	}
	for control, l := range map[string]layers.Level{
		layers.ControlGitPush:      layers.Allow, // looser than a locked rule
		layers.ControlInterpreters: layers.Allow, // below the floor
		"git_push":                 layers.Deny,  // no such control
		layers.FloorCredentials:    layers.Deny,  // fixed
	} {
		err := s.EditEnclave(payments, EnclaveEdit{Set: map[string]*layers.Level{control: level(l)}})
		if err == nil || !strings.Contains(err.Error(), control) {
			t.Errorf("%s=%s: %v", control, l, err)
		}
	}
	before, _ := s.Layer(payments)
	if len(before.Set) != 0 || before.Version != 1 {
		t.Fatalf("a refused edit changed the layer: %+v", before)
	}

	freeze := true
	if err := s.EditEnclave(payments, EnclaveEdit{
		Set:        map[string]*layers.Level{layers.ControlInterpreters: level(layers.Typed), layers.ControlGitPush: level(layers.Deny)},
		KillSwitch: &freeze, SensitivePaths: &[]string{"deploy/**"},
	}); err != nil {
		t.Fatal(err)
	}
	// Null goes back to inheriting.
	if err := s.EditEnclave(payments, EnclaveEdit{Set: map[string]*layers.Level{layers.ControlGitPush: nil}}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Layer(payments)
	if got.Version != 3 || len(got.Set) != 1 || got.Set[layers.ControlInterpreters] != layers.Typed || !got.KillSwitch || len(got.SensitivePaths) != 1 {
		t.Fatalf("%+v", got)
	}
	if err := s.EditEnclave(realm, EnclaveEdit{}); err == nil {
		t.Fatal("the realm was edited as an enclave")
	}
}

// Tightening the Realm must not stop an Enclave from changing its other controls.
func TestAnOldEnclaveEntryDoesNotBlockNewOnes(t *testing.T) {
	s := New()
	payments := addEnclave(t, s, "payments")
	if err := s.EditEnclave(payments, EnclaveEdit{Set: map[string]*layers.Level{layers.ControlGitPush: level(layers.Passkey)}}); err != nil {
		t.Fatal(err)
	}
	if err := s.EditRealm(map[string]*layers.RealmRule{layers.ControlGitPush: {Level: layers.Deny}}); err != nil {
		t.Fatal(err)
	}
	if err := s.EditEnclave(payments, EnclaveEdit{Set: map[string]*layers.Level{layers.ControlBuildTest: level(layers.Typed)}}); err != nil {
		t.Fatal(err)
	}
}

func TestARealmEditChangesOnlyWhatItNames(t *testing.T) {
	s := New()
	realm := s.Realm().ID
	if err := s.EditRealm(map[string]*layers.RealmRule{layers.ControlUnmatched: nil, layers.ControlInstallers: {Level: layers.Passkey}}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Layer(realm)
	if _, ok := got.Rules[layers.ControlUnmatched]; ok || got.Version != 2 || got.Rules[layers.ControlInstallers].Level != layers.Passkey || got.Rules[layers.ControlInspect].Level != layers.Allow {
		t.Fatalf("%+v", got)
	}
	for name, patch := range map[string]map[string]*layers.RealmRule{
		"unknown control":   {"nonsense": {Level: layers.Deny}},
		"floor control":     {layers.FloorPolicyFiles: {Level: layers.Allow}},
		"switch as level":   {layers.ControlAuditMode: {Level: layers.Typed}},
		"floor over level":  {layers.ControlGitPush: {Level: layers.Typed, Mode: layers.ModeDefault, Floor: layers.Deny}},
		"deleting nonsense": {"nonsense": nil},
	} {
		if err := s.EditRealm(patch); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestExceptionsNameARealTargetAndCanBeRevoked(t *testing.T) {
	s := New()
	payments := addEnclave(t, s, "payments")
	if _, err := s.Enrol("asset-a", payments); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	x := layers.Exception{Control: layers.ControlInstallers, Level: layers.Typed, Reason: "vendor upgrade", GrantedBy: "boss", GrantedAt: now, ExpiresAt: now.Add(time.Hour)}
	for _, target := range []string{"", "machine:never-seen", "enclave-nowhere"} {
		bad := x
		bad.Target = target
		if _, err := s.AddException(bad); err == nil {
			t.Errorf("target %q was accepted", target)
		}
	}
	noReason := x
	noReason.Target, noReason.Reason = payments, " "
	if _, err := s.AddException(noReason); err == nil {
		t.Error("an exception without a reason was accepted")
	}
	var ids []string
	for _, target := range []string{payments, "machine:asset-a", s.Realm().ID} {
		x.Target = target
		id, err := s.AddException(x)
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		ids = append(ids, id)
	}
	if err := s.RevokeException(ids[0]); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeException(ids[0]); err == nil {
		t.Fatal("revoked twice")
	}
	got, _ := s.Layer(s.Realm().ID)
	if len(got.Exceptions) != 2 || got.Version != 5 {
		t.Fatalf("%+v", got)
	}
}
