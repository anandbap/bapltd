package api

import "testing"

func TestRetireHostKeyGrantsSwitch(t *testing.T) {
	for _, tc := range []struct {
		env  string
		prod bool
		want bool
	}{
		{"", false, false}, {"", true, true}, // default follows the mode
		{"1", false, true}, {"true", false, true}, {" ON ", false, true},
		{"0", true, false}, {"off", true, false}, // explicit setting wins
		{"garbage", true, true}, {"garbage", false, false},
	} {
		t.Setenv("BAP_RETIRE_HOST_KEY_GRANTS", tc.env)
		s := &Server{}
		if tc.prod {
			s.SetEnvironmentMode("prod")
		}
		if got := s.retireHostKeyGrants(); got != tc.want {
			t.Errorf("env=%q prod=%v: got %v, want %v", tc.env, tc.prod, got, tc.want)
		}
	}
}
