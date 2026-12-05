//go:build unlinkaudit

package authz

import "testing"

func TestUnlinkAuditBuildEnforcesAuditConfiguration(t *testing.T) {
	for _, mode := range []string{"audit", "shadow"} {
		if IsShadowMode(mode) {
			t.Errorf("%q: a -tags unlinkaudit build must enforce", mode)
		}
	}
}
