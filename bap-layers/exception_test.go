package layers

import (
	"testing"
	"time"
)

func exception(control, target string, level Level) Exception {
	return Exception{ID: "x-" + target, Control: control, Target: target, Level: level, Reason: "release night",
		GrantedBy: "admin@example.test", GrantedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
}

// excepted is a machine "m1" in enclave "e" under the baseline, with these exceptions.
func excepted(exceptions ...Exception) Stack {
	realm := realmLayer(Baseline("r").Rules)
	realm.Exceptions = exceptions
	st := stack(realm, enclaveLayer("e", "r", nil))
	st.Machine = "m1"
	return st
}

func TestExceptionLoosensLocked(t *testing.T) {
	for _, target := range []string{"r", "e", "machine:m1"} {
		got := Evaluate(excepted(exception(ControlInstallers, target, Allow)), []string{ControlInstallers}, now)
		want := Decision{Level: Allow, Control: ControlInstallers, Node: "r", Version: 3, Source: SourceException, ExceptionID: "x-" + target}
		if got != want {
			t.Errorf("%s: got %+v", target, got)
		}
	}
}

func TestExpiredExceptionIgnored(t *testing.T) {
	expired := exception(ControlInstallers, "e", Allow)
	expired.ExpiresAt = now
	early := exception(ControlInstallers, "e", Allow)
	early.GrantedAt, early.ExpiresAt = now.Add(time.Hour), now.Add(2*time.Hour)
	for name, x := range map[string]Exception{"expired": expired, "not yet granted": early} {
		if got := Evaluate(excepted(x), []string{ControlInstallers}, now); got.Level != Deny || got.Source != SourceRealm {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestExceptionForOtherTargetIgnored(t *testing.T) {
	st := excepted(exception(ControlInstallers, "other", Allow), exception(ControlInstallers, "machine:m2", Allow),
		exception(ControlExfilTools, "e", Allow))
	if got := Evaluate(st, []string{ControlInstallers}, now); got.Level != Deny {
		t.Fatalf("got %+v", got)
	}
	st = excepted(exception(ControlInstallers, "machine:", Allow))
	st.Machine = ""
	if got := Evaluate(st, []string{ControlInstallers}, now); got.Level != Deny {
		t.Fatalf("a stack with no machine matched: %+v", got)
	}
}

func TestExceptionNeverLiftsAHardDeny(t *testing.T) {
	frozen := excepted(exception(ControlInstallers, "e", Allow))
	frozen.Chain[1].Layer.KillSwitch = true
	expired := excepted(exception(ControlInstallers, "e", Allow))
	expired.Chain[1].Layer.ExpiresAt = now
	unlisted := excepted(exception("made-up", "e", Allow))
	for name, c := range map[string]struct {
		st      Stack
		control string
	}{"frozen": {frozen, ControlInstallers}, "expired layer": {expired, ControlInstallers}, "not permitted": {unlisted, "made-up"}} {
		if got := Evaluate(c.st, []string{c.control}, now); got.Level != Deny || got.Source == SourceException {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestNarrowestTargetWins(t *testing.T) {
	for _, c := range []struct{ enclave, machine Level }{{Allow, Deny}, {Deny, Allow}} {
		st := excepted(exception(ControlGitPush, "machine:m1", c.machine), exception(ControlGitPush, "e", c.enclave),
			exception(ControlGitPush, "r", c.enclave))
		if got := Evaluate(st, []string{ControlGitPush}, now); got.Level != c.machine || got.ExceptionID != "x-machine:m1" {
			t.Errorf("machine %s over enclave %s: got %+v", c.machine, c.enclave, got)
		}
	}
}

func TestEqualTargetsStricterWins(t *testing.T) {
	loose, strict := exception(ControlGitPush, "e", Allow), exception(ControlGitPush, "e", Deny)
	for _, st := range []Stack{excepted(loose, strict), excepted(strict, loose)} {
		if got := Evaluate(st, []string{ControlGitPush}, now); got.Level != Deny {
			t.Errorf("got %+v", got)
		}
	}
}

func TestEnclaveExceptionsIgnored(t *testing.T) {
	st := excepted()
	st.Chain[1].Layer.Exceptions = []Exception{exception(ControlInstallers, "e", Allow)}
	if got := Evaluate(st, []string{ControlInstallers}, now); got.Level != Deny {
		t.Fatalf("got %+v", got)
	}
}

func checkWith(x Exception) error {
	l := *realmLayer(Baseline("r").Rules)
	l.Exceptions = []Exception{x}
	return l.Check()
}

func TestExceptionTooLongFailsCheck(t *testing.T) {
	for _, c := range []struct {
		control string
		longest time.Duration
	}{{ControlAuditMode, 24 * time.Hour}, {ControlGitPush, 90 * 24 * time.Hour}} {
		x := exception(c.control, "e", Allow)
		x.ExpiresAt = x.GrantedAt.Add(c.longest)
		if err := checkWith(x); err != nil {
			t.Errorf("%s at the limit: %v", c.control, err)
		}
		x.ExpiresAt = x.ExpiresAt.Add(time.Second)
		if checkWith(x) == nil {
			t.Errorf("%s over the limit passed", c.control)
		}
	}
}

func TestExceptionNeedsReasonAndGrantor(t *testing.T) {
	for name, spoil := range map[string]func(*Exception){
		"id":         func(x *Exception) { x.ID = "" },
		"control":    func(x *Exception) { x.Control = "" },
		"floor":      func(x *Exception) { x.Control = FloorCredentials },
		"target":     func(x *Exception) { x.Target = "" },
		"level":      func(x *Exception) { x.Level = Unset },
		"reason":     func(x *Exception) { x.Reason = "  " },
		"grantor":    func(x *Exception) { x.GrantedBy = "" },
		"granted at": func(x *Exception) { x.GrantedAt = time.Time{} },
		"expiry":     func(x *Exception) { x.ExpiresAt = x.GrantedAt },
	} {
		x := exception(ControlGitPush, "e", Allow)
		spoil(&x)
		if checkWith(x) == nil {
			t.Errorf("exception without a good %s passed", name)
		}
	}
}
