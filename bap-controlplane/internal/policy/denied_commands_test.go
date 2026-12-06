package policy

import "testing"

func TestDeniedCommandsSurviveResetAndPresets(t *testing.T) {
	st, _ := newPermStore(t)
	if err := st.SetPermissionTier("cmd.certutil", "deny"); err != nil {
		t.Fatal(err)
	}
	// Order matters: reset comes last, so that only the ban is left for the check below.
	for _, step := range []struct {
		name   string
		change func() error
	}{
		{"preset", func() error { return st.SetPermissionPreset("push-only") }},
		{"reset", st.ResetPermissionTiers},
	} {
		if err := step.change(); err != nil || st.PermissionTiers()["cmd.certutil"] != "deny" {
			t.Fatalf("%s lifted a ban: %v %v", step.name, st.PermissionTiers(), err)
		}
	}
	if err := st.SetPermissionTier("cmd.certutil", "allow"); err != nil || len(st.PermissionTiers()) != 0 {
		t.Fatalf("allow must remove the entry: %v %v", st.PermissionTiers(), err)
	}
	for _, id := range []string{"cmd.", "cmd.a:b", "cmd.a,b", "cmd.a b", "cmd.../x"} {
		if st.SetPermissionTier(id, "deny") == nil {
			t.Errorf("%q must be rejected", id)
		}
	}
	if st.SetPermissionTier("cmd.certutil", "approve") == nil {
		t.Error("approve is not a deny-list state")
	}
}
