package policy

import "testing"

func TestOnlyCommandsCanBeDenied(t *testing.T) {
	st := NewStore("permit(principal, action, resource);", "")
	if err := st.SetPermissionTier("cmd.certutil", "deny"); err != nil || st.PermissionTiers()["cmd.certutil"] != "deny" {
		t.Fatalf("%v %v", st.PermissionTiers(), err)
	}
	if st.SetPermissionTier("git-push", "allow") == nil {
		t.Fatal("a level was set outside the Realm and Enclave layers")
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
