package cmd

import (
	"strings"
	"testing"
)

func TestAccessAdviceFollowsTheStatus(t *testing.T) {
	for data, want := range map[string]string{
		`{"status":"active","until":"2026-12-26T16:40:27Z"}`: "Access is approved until",
		`{"status":"pending"}`:                               "Waiting for an administrator",
		`not json`:                                           "Waiting for an administrator",
	} {
		if got := accessAdvice([]byte(data)); !strings.HasPrefix(got, want) {
			t.Errorf("%s: %s", data, got)
		}
	}
}
