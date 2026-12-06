package api

import "testing"

func TestRetireHostKeyGrantsSwitch(t *testing.T) {
	for _, tc := range []struct {
		val  string
		want bool
	}{{"", false}, {"0", false}, {"no", false}, {"1", true}, {"true", true}, {" ON ", true}} {
		t.Setenv("BAP_RETIRE_HOST_KEY_GRANTS", tc.val)
		if got := RetireHostKeyGrants(); got != tc.want {
			t.Errorf("BAP_RETIRE_HOST_KEY_GRANTS=%q: got %v, want %v", tc.val, got, tc.want)
		}
	}
}
