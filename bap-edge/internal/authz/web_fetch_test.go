package authz

import "testing"

func TestFetchableURL(t *testing.T) {
	for _, ok := range []string{"https://example.com", "http://localhost:8080/x?q=1", "https://Example.com/Path"} {
		if !fetchableURL(ok) {
			t.Errorf("refused %q", ok)
		}
	}
	for _, bad := range []string{
		"", "example.com", "file:///etc/passwd", "ftp://example.com", "https://", "https://user:pw@example.com",
		"HTTPS://example.com",
		"https://example.com/*", "https://exa mple.com", "http://169.254.169.254/latest", "http://metadata.google.internal/x",
	} {
		if fetchableURL(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

// A grant for one URL must not reach a longer URL, which may be on another host or carry data.
func TestURLGrantsMatchExactly(t *testing.T) {
	const granted = "https://docs.example.com/a"
	if !resourceMatchesGrant(granted, granted) {
		t.Fatal("exact URL refused")
	}
	for _, tc := range []struct{ allowed, attempted string }{
		{"https://docs.example.com", "https://docs.example.com.attacker.test/"},
		{granted, granted + "?leak=data"},
		{granted, granted + "b"},
		{"http://example.com/Token", "http://example.com/token"},
	} {
		if resourceMatchesGrant(tc.allowed, tc.attempted) {
			t.Errorf("grant %q covered %q", tc.allowed, tc.attempted)
		}
	}
	if !resourceMatchesGrant("https://docs.example.com/*", "https://docs.example.com/a/b") {
		t.Error("an explicit wildcard no longer covers its subtree")
	}
}
