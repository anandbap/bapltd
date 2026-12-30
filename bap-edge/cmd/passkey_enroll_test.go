package cmd

import "testing"

func TestSameControlPlane(t *testing.T) {
	for _, c := range []struct {
		server, address string
		want            bool
	}{
		{"http://localhost:8080", "http://localhost:8080/my/passkeys/enroll?ticket=x", true},
		{"http://127.0.0.1:8080", "http://localhost:8080/my/passkeys/enroll", true},
		{"https://cp.example.test", "https://cp.example.test/my/passkeys/enroll", true},
		{"https://cp.example.test", "https://evil.test/my/passkeys/enroll", false},
		{"https://cp.example.test", "http://cp.example.test/my/passkeys/enroll", false},
		{"http://localhost:8080", "http://localhost:9999/my/passkeys/enroll", false},
		{"https://cp.example.test", "https://cp.example.test@evil.test/", false},
		{"http://localhost:8080", "file:///c:/x", false},
	} {
		if got := sameControlPlane(c.server, c.address); got != c.want {
			t.Errorf("%s -> %s: %v", c.server, c.address, got)
		}
	}
}
