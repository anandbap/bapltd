//go:build !unlinkaudit

package authz

import "testing"

func TestAuditModeIsLinkedByDefault(t *testing.T) {
	for _, mode := range []string{"audit", "shadow", " AUDIT "} {
		if !IsShadowMode(mode) {
			t.Errorf("%q: a default build must offer audit mode", mode)
		}
	}
	for _, mode := range []string{"", "enforce", "prod"} {
		if IsShadowMode(mode) {
			t.Errorf("%q: not audit mode", mode)
		}
	}
}
