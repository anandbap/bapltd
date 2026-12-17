package authz

import "testing"

func TestDecomposeGofmt(t *testing.T) {
	cases := []struct {
		name         string
		cmd          string
		wantAction   string
		wantResource string
	}{
		{"list files needing format", "gofmt -l .", "fs:file:read", "file://."},
		{"diff only", "gofmt -d cmd/a.go", "fs:file:read", "file://cmd/a.go"},
		{"no flags prints to stdout", "gofmt cmd/a.go", "fs:file:read", "file://cmd/a.go"},
		{"stdin is a read", "gofmt -l", "fs:file:read", "file://stdin"},
		{"format in place", "gofmt -w cmd/a.go cmd/b.go", "fs:file:write", "file://cmd/a.go"},
		{"explicit true", "gofmt -w=true cmd/a.go", "fs:file:write", "file://cmd/a.go"},
		{"explicit false is only a read", "gofmt -w=false cmd/a.go", "fs:file:read", "file://cmd/a.go"},
		{"rewrite rule is not a path", "gofmt -r a->b -d x.go", "fs:file:read", "file://x.go"},
		{"simplify and list", "gofmt -s -l ./internal", "fs:file:read", "file://internal"},
	}
	for _, c := range cases {
		got := Decompose("gofmt", c.cmd, "")
		if got.CanonicalAction != c.wantAction || got.CanonicalResource != c.wantResource {
			t.Errorf("%s: %q -> %s on %s; want %s on %s", c.name, c.cmd, got.CanonicalAction, got.CanonicalResource, c.wantAction, c.wantResource)
		}
	}
}

// What must still need a human. These are the cases where treating gofmt as a plain format would
// let it touch something outside the workspace or write somewhere unexpected.
func TestDecomposeGofmtStillAsksAHumanWhenNotProvablySafe(t *testing.T) {
	for name, cmd := range map[string]string{
		"absolute path":          "gofmt -w /etc/hosts",
		"windows absolute path":  `gofmt -w C:\Windows\x.go`,
		"escapes the workspace":  "gofmt -w ../other/x.go",
		"one of several escapes": "gofmt -l a.go ../b.go",
		"home directory":         "gofmt -w ~/x.go",
		"variable expansion":     "gofmt -w $HOME/x.go",
		"writes a profile":       "gofmt -cpuprofile out.prof -l .",
		"unknown flag":           "gofmt -bogus .",
		"write with no path":     "gofmt -w",
		// Known limitation, safe direction: a quoted rule containing spaces is not one word to the
		// tokenizer, so it reads as unknown flags and a human decides.
		"spaced rewrite rule": "gofmt -r 'a -> b' -d x.go",
	} {
		got := Decompose("gofmt", cmd, "")
		if got.CanonicalAction != "cli:gofmt:exec" {
			t.Errorf("%s: %q -> %s on %s; must fall through to cli:gofmt:exec for a human", name, cmd, got.CanonicalAction, got.CanonicalResource)
		}
	}
}
